import logging
import os
import sys
import threading
import time
from typing import Dict, Any, Optional

from ..__version__ import __version__
from .service_health import ServiceHealthTracker, ServiceHealthState
from .ipc_server import NamedPipeServer
from ..core.protection_heatmap import SecurityEventTypes
from ..security.dns_engine.filter_engine import DnsFilterEngine
from ..security.dns_engine.proxy_server import LocalDnsProxy
from ..security.dns_engine.models import DomainCategory, BlockEvent, SecurityEvent
from ..security.dns_engine.upstream_resolver import UpstreamProvider
from ..security.network_monitor.dns_configurator import DnsConfigurator
from ..security.network_monitor.adapter_monitor import NetworkAdapterMonitor
from ..security.network_monitor.wfp_manager import WfpFirewallManager
from ..security.browser_control.browser_policy_manager import WindowsBrowserPolicyManager
from ..storage.database.db_manager import DatabaseManager


class SafeNetProtectionService:
    """
    Windows Security Background Service Coordinator.
    Runs persistently, coordinates DNS filtering proxy (127.0.0.1:53),
    network adapter monitor, firewall anti-bypass rules, and serves IPC requests.
    """

    def __init__(self, db_path: Optional[str] = None, dns_port: int = 53, manage_network_adapters: bool = False, pipe_name: Optional[str] = None):
        logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
        self.logger = logging.getLogger("SafeNet.Service")

        self.db = DatabaseManager(db_path)
        self.filter_engine = DnsFilterEngine()
        self.health_tracker = ServiceHealthTracker()
        self.manage_network_adapters = manage_network_adapters

        # Connect block events directly to database
        self.filter_engine.on_block_event_listener = self._on_block_event

        # Sync policy toggles & user lists from database
        self._sync_policy_toggles_from_db()
        self._sync_custom_rules_from_db()

        # Initialize Local DNS Proxy
        self.dns_proxy = LocalDnsProxy(
            filter_engine=self.filter_engine,
            host="127.0.0.1",
            port=dns_port
        )

        # Network Monitor & Firewall
        self.dns_configurator = DnsConfigurator()
        self.adapter_monitor = NetworkAdapterMonitor(
            configurator=self.dns_configurator,
            on_network_change_callback=self._on_network_changed
        )
        self.firewall_mgr = WfpFirewallManager()
        self.browser_policy_mgr = WindowsBrowserPolicyManager()

        # Initialize Named Pipe IPC server
        self.ipc_server = NamedPipeServer(
            request_handler=self.handle_ipc_request,
            pipe_name=pipe_name or r"\\.\pipe\SafeNetSecurityPipe"
        )
        self._stop_event = threading.Event()

    def _sync_policy_toggles_from_db(self) -> None:
        db_toggles = self.db.get_policy_toggles()
        for cat in DomainCategory:
            if cat.value in db_toggles:
                self.filter_engine.set_category_enabled(cat, db_toggles[cat.value])

        # Apply saved upstream resolver preference
        try:
            idx = int(self.db.get_pref("upstream_dns_idx", "0") or 0)
            provider_key = ("CLOUDFLARE_FAMILY", "QUAD9_SECURITY", "CLEANBROWSING_FAMILY")[idx if 0 <= idx < 3 else 0]
            if hasattr(self, "dns_proxy") and self.dns_proxy and hasattr(self.dns_proxy, "upstream_resolver"):
                self.dns_proxy.upstream_resolver.current_provider = UpstreamProvider[provider_key]
        except Exception:
            pass

    def _sync_custom_rules_from_db(self) -> None:
        for entry in self.db.get_allowlist_entries():
            self.filter_engine.add_allowed_domain(entry["domain"])
        for rule in self.db.get_custom_block_rules():
            self.filter_engine.trie.insert(rule["domain"], DomainCategory.CUSTOM_BLOCKED)

    def _on_block_event(self, event: BlockEvent) -> None:
        self.health_tracker.queries_blocked += 1
        self.db.record_block_event(event)
        self.logger.info(f"BLOCKED: {event.domain} [{event.category.value}] -> {event.action_taken}")

    def _on_network_changed(self, active_adapters: list) -> None:
        adapter_str = ", ".join(active_adapters) if active_adapters else "Disconnected"
        self.health_tracker.active_adapter = adapter_str
        self.logger.info(f"Network adapter state updated: {adapter_str}")

    def handle_ipc_request(self, req: Dict[str, Any]) -> Dict[str, Any]:
        action = req.get("action", "")

        if action == "PING":
            return {"status": "PONG", "timestamp": int(time.time() * 1000)}

        elif action == "GET_STATUS":
            self.health_tracker.queries_processed = self.filter_engine.total_queries_processed
            self.health_tracker.queries_blocked = self.filter_engine.total_queries_blocked

            policy_toggles = {
                cat.value: self.filter_engine.is_category_enabled(cat)
                for cat in DomainCategory
            }

            return {
                "status": "OK",
                "version": __version__,
                "health": self.health_tracker.to_dict(),
                "policies": policy_toggles,
                "safesearch_enforced": self.filter_engine.enforce_safesearch,
                "adult_queries_blocked": self.filter_engine.adult_queries_blocked,
                "allowlist_count": len(self.filter_engine._allowlist),
                "rule_count": self.filter_engine.trie.rule_count
            }

        elif action == "TOGGLE_CATEGORY":
            cat_str = req.get("category", "")
            enabled = bool(req.get("enabled", True))
            try:
                cat = DomainCategory(cat_str)
                self.filter_engine.set_category_enabled(cat, enabled)
                self.db.set_policy_toggle(cat.value, enabled)
                return {"status": "OK", "category": cat_str, "enabled": enabled}
            except Exception as e:
                return {"status": "ERROR", "message": f"Invalid category: {cat_str}"}

        elif action == "GET_BLOCK_EVENTS":
            limit = int(req.get("limit", 50))
            events = self.db.get_recent_block_events(limit)
            return {"status": "OK", "events": events}

        elif action == "PURGE_EVENTS":
            self.db.purge_event_history()
            return {"status": "OK", "message": "Event history purged"}

        elif action == "ADD_CUSTOM_BLOCK":
            dom = str(req.get("domain", "")).strip()
            if dom:
                self.db.add_custom_block_rule(dom, "custom_blocked")
                self.filter_engine.trie.insert(dom, DomainCategory.CUSTOM_BLOCKED)
            return {"status": "OK", "rule_count": self.filter_engine.trie.rule_count}

        elif action == "REMOVE_CUSTOM_BLOCK":
            dom = str(req.get("domain", "")).strip()
            if dom:
                self.db.remove_custom_block_rule(dom)
                # Rebuild trie cleanly from seeds + remaining user rules
                self.filter_engine.trie.clear()
                self.filter_engine.seed_initial_block_rules()
                self._sync_custom_rules_from_db()
            return {"status": "OK", "rule_count": self.filter_engine.trie.rule_count}

        elif action == "ADD_ALLOWLIST":
            dom = str(req.get("domain", "")).strip()
            if dom:
                self.db.add_allowlist_domain(dom, "User Exemption")
                self.filter_engine.add_allowed_domain(dom)
            return {"status": "OK", "allowlist_count": len(self.filter_engine._allowlist)}

        elif action == "REMOVE_ALLOWLIST":
            dom = str(req.get("domain", "")).strip()
            if dom:
                self.db.remove_allowlist_domain(dom)
                self.filter_engine.remove_allowed_domain(dom)
            return {"status": "OK", "allowlist_count": len(self.filter_engine._allowlist)}

        elif action == "SET_SAFESEARCH":
            enabled = bool(req.get("enabled", True))
            self.filter_engine.enforce_safesearch = enabled
            return {"status": "OK", "safesearch_enforced": enabled}

        elif action == "SET_UPSTREAM_DNS":
            idx = int(req.get("provider_idx", 0))
            provider_key = ("CLOUDFLARE_FAMILY", "QUAD9_SECURITY", "CLEANBROWSING_FAMILY")[idx if 0 <= idx < 3 else 0]
            if hasattr(self.dns_proxy, "upstream_resolver"):
                self.dns_proxy.upstream_resolver.current_provider = UpstreamProvider[provider_key]
            return {"status": "OK", "provider": provider_key}

        elif action == "TEST_BLOCKER":
            res_adult = self.filter_engine.evaluate("pornhub.com")
            res_safe = self.filter_engine.evaluate("www.google.com")
            proxy_ok = self.dns_proxy.self_test(timeout=1.5)
            return {
                "status": "OK",
                "proxy_healthy": proxy_ok,
                "adult_action": res_adult.action.value,
                "safesearch_action": res_safe.action.value,
                "dns_active_on_adapter": self.dns_configurator.is_safenet_dns_active(),
            }

        return {"status": "ERROR", "message": f"Unknown action: {action}"}

    def start(self) -> None:
        self.logger.info("Starting SafeNet Protection Service...")
        self.health_tracker.set_state(ServiceHealthState.PROTECTED)

        # 1. Start IPC Server FIRST so status is responsive immediately
        self.ipc_server.start()
        self.logger.info("Named Pipe IPC Server active on \\\\.\\pipe\\SafeNetSecurityPipe")

        # 2. Start DNS Proxy
        try:
            self.dns_proxy.start()
        except Exception as e:
            self.logger.warning(f"Could not bind DNS proxy: {e}")
            self.health_tracker.set_state(ServiceHealthState.DEGRADED, error_msg=str(e))

        # 3. Record protection enabled event & start Adapter Monitor & Network Enforcement
        try:
            self.db.record_security_event(
                SecurityEvent(
                    timestamp=int(time.time() * 1000),
                    severity="INFO",
                    event_type=SecurityEventTypes.PROTECTION_ENABLED,
                    description="SafeNet Windows protection service started"
                )
            )
        except Exception:
            pass

        if self.manage_network_adapters:
            threading.Thread(target=self._init_network_enforcement, daemon=True, name="SafeNet-NetInit").start()

    def _init_network_enforcement(self) -> None:
        try:
            # Wait briefly for LocalDnsProxy daemon threads to finish binding port 53,
            # then run strict pre-flight health-check gate before touching adapters.
            healthy = False
            for _ in range(5):
                if self.dns_proxy.self_test(timeout=1.5):
                    healthy = True
                    break
                time.sleep(0.25)

            if not healthy:
                self.logger.warning(
                    "Local DNS proxy failed pre-flight health check; skipping Windows DNS/firewall changes to protect connectivity."
                )
                self.health_tracker.set_state(
                    ServiceHealthState.DEGRADED,
                    error_msg="Local DNS proxy health check failed; network adapters preserved."
                )
                return

            # 2. Backup existing DNS configuration BEFORE any adapter modification.
            backup_data = self.dns_configurator.backup_adapter_dns()
            if not backup_data:
                self.logger.warning(
                    "Could not capture DNS backup; skipping adapter DNS changes for safety."
                )
                return

            # 3. Apply SafeNet DNS (127.0.0.1 + Family secondary) with automatic rollback on error.
            applied = self.dns_configurator.apply_safenet_dns()
            if not applied or not self.dns_proxy.self_test(timeout=2.0):
                self.logger.warning(
                    "Post-apply DNS verification failed; rolling back to backed-up DNS settings."
                )
                self.dns_configurator.restore_original_dns()
                return

            self.adapter_monitor.start()
            self.firewall_mgr.apply_firewall_rules()
            self.browser_policy_mgr.enforce_doh_disabled()
        except Exception as e:
            self.logger.warning(f"Network initialization aborted cleanly: {e}")
            try:
                self.dns_configurator.restore_original_dns()
            except Exception:
                pass

    def stop(self) -> None:
        self.logger.info("Stopping SafeNet Protection Service...")
        self.health_tracker.set_state(ServiceHealthState.STARTING)

        if self.manage_network_adapters:
            self.adapter_monitor.stop()
            self.dns_configurator.restore_original_dns()
            self.firewall_mgr.remove_firewall_rules()

        self.dns_proxy.stop()
        self.ipc_server.stop()
        self._stop_event.set()

    def run_forever(self) -> None:
        self.start()
        try:
            while not self._stop_event.is_set():
                self.health_tracker.heartbeat()
                self.db.update_service_health(
                    status=self.health_tracker.state.value,
                    queries_processed=self.filter_engine.total_queries_processed,
                    queries_blocked=self.filter_engine.total_queries_blocked,
                    active_adapter=self.health_tracker.active_adapter,
                    wfp_rules_active=1
                )
                time.sleep(2.0)
        except KeyboardInterrupt:
            self.stop()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="SafeNet Windows Background Protection Service")
    parser.add_argument(
        "--no-network",
        action="store_true",
        help="Run DNS proxy and IPC without modifying Windows adapter DNS or firewall rules"
    )
    args = parser.parse_args()
    service = SafeNetProtectionService(manage_network_adapters=not args.no_network)
    service.run_forever()
