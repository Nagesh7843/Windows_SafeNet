import logging
import threading
import time
from typing import Callable, Optional, List

from .dns_configurator import DnsConfigurator


class NetworkAdapterMonitor:
    """
    Monitors Windows network interfaces for connection changes, switching between
    Wi-Fi, Ethernet, and Mobile Hotspots, and ensures uninterrupted DNS protection.
    """

    def __init__(
        self,
        configurator: Optional[DnsConfigurator] = None,
        on_network_change_callback: Optional[Callable[[List[str]], None]] = None,
        poll_interval: float = 3.0
    ):
        self.configurator = configurator or DnsConfigurator()
        self.on_network_change_callback = on_network_change_callback
        self.poll_interval = poll_interval

        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._last_active_adapters: List[str] = []
        self._logger = logging.getLogger("SafeNet.NetworkMonitor")

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._monitor_loop,
            daemon=True,
            name="SafeNet-AdapterMonitor"
        )
        self._thread.start()
        self._logger.info("Network Adapter Monitor started")

    def stop(self) -> None:
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)
        self._logger.info("Network Adapter Monitor stopped")

    def get_current_adapter_names(self) -> List[str]:
        adapters = self.configurator.get_active_adapters()
        return [a["Name"] for a in adapters if "Name" in a]

    def _monitor_loop(self) -> None:
        # Initial check
        self._last_active_adapters = self.get_current_adapter_names()
        if self._last_active_adapters and not self.configurator.is_safenet_dns_active():
            self._logger.info("Enforcing SafeNet DNS on startup active adapters")
            self.configurator.apply_safenet_dns()

        loop_count = 0
        while self._running:
            try:
                current_adapters = self.get_current_adapter_names()

                # 1. Detect if adapters changed (e.g., switched from Wi-Fi to Ethernet or Hotspot)
                if set(current_adapters) != set(self._last_active_adapters):
                    self._logger.info(
                        f"Network change detected: {self._last_active_adapters} -> {current_adapters}"
                    )
                    self._last_active_adapters = current_adapters

                    # Immediately reapply DNS enforcement to avoid unfiltered window
                    self.configurator.apply_safenet_dns()

                    if self.on_network_change_callback:
                        try:
                            self.on_network_change_callback(current_adapters)
                        except Exception as e:
                            self._logger.debug(f"Network change callback error: {e}")

                # 2. Tamper-Resistance & Connectivity Watchdog:
                # Re-apply DNS if stripped OR recover immediately if 127.0.0.1 is configured without proxy health
                loop_count += 1
                if loop_count % 3 == 0 and current_adapters:
                    has_local_dns = self.configurator.is_safenet_dns_active()
                    if not has_local_dns or not self.configurator.verify_local_dns_ready():
                        self._logger.info("Adapter watchdog verifying/refreshing SafeNet DNS on active adapters.")
                        self.configurator.apply_safenet_dns()

            except Exception as e:
                self._logger.debug(f"Adapter monitor loop error: {e}")

            time.sleep(self.poll_interval)
