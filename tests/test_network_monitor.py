import os
import tempfile
import pytest

from windows.security.network_monitor import (
    DnsConfigurator,
    WfpFirewallManager,
    NetworkAdapterMonitor
)
from windows.security.browser_control import WindowsBrowserPolicyManager


@pytest.fixture
def temp_dir():
    with tempfile.TemporaryDirectory() as td:
        yield td


def test_dns_configurator_get_active_adapters(temp_dir):
    configurator = DnsConfigurator(backup_dir=temp_dir)
    adapters = configurator.get_active_adapters()
    assert isinstance(adapters, list)
    # The machine has Wi-Fi active
    assert len(adapters) >= 1
    adapter_names = [a.get("Name") for a in adapters]
    assert "Wi-Fi" in adapter_names or "Ethernet" in adapter_names


def test_dns_configurator_backup(temp_dir):
    configurator = DnsConfigurator(backup_dir=temp_dir)
    backup_data = configurator.backup_adapter_dns()
    assert isinstance(backup_data, dict)
    assert configurator.backup_path.exists()
    assert "Wi-Fi" in backup_data


def test_wfp_firewall_manager():
    mgr = WfpFirewallManager()
    assert len(mgr.RULES) == 5
    assert mgr.RULES[0]["remoteport"] == "53"
    assert "SafeNet-Block-Outbound-DNS-UDP" in mgr.LEGACY_RULE_NAMES
    # Ensure LAN, loopback, and Family DNS are NEVER in blocked IPs
    blocked_ips = mgr.UNFILTERED_PUBLIC_DNS_IPS
    assert "8.8.8.8" in blocked_ips
    assert "1.1.1.1" in blocked_ips
    assert "127.0.0.1" not in blocked_ips
    assert "1.1.1.3" not in blocked_ips
    assert "192.168." not in blocked_ips

    status = mgr.verify_firewall_rules()
    assert isinstance(status, dict)
    assert "SafeNet-Block-Unfiltered-DNS-UDP" in status
    assert "SafeNet-Block-Unfiltered-DoH-TCP" in status


def test_dns_configurator_falls_back_when_proxy_offline(temp_dir, monkeypatch):
    configurator = DnsConfigurator(backup_dir=temp_dir)
    monkeypatch.setattr(configurator, "get_active_adapters", lambda: [{"Name": "Ethernet", "InterfaceIndex": 12}])
    monkeypatch.setattr(configurator, "verify_local_dns_ready", lambda timeout=1.5: False)

    recorded_cmds = []

    class DummyRes:
        returncode = 0
        stderr = ""
        stdout = ""

    def fake_run(cmd, **kwargs):
        recorded_cmds.append(cmd)
        return DummyRes()

    monkeypatch.setattr("windows.security.network_monitor.dns_configurator.subprocess.run", fake_run)
    applied = configurator.apply_safenet_dns()
    assert applied is True
    joined = "\n".join(" ".join(c) if isinstance(c, (list, tuple)) else str(c) for c in recorded_cmds)
    assert "1.1.1.3" in joined
    assert "1.0.0.3" in joined
    assert "127.0.0.1" not in joined
    assert "-AddressFamily" not in joined


def test_dns_configurator_filters_virtual_adapters():
    assert DnsConfigurator._is_physical_adapter({"Name": "Ethernet", "InterfaceDescription": "Realtek PCIe GbE"})
    assert DnsConfigurator._is_physical_adapter({"Name": "Wi-Fi", "InterfaceDescription": "Intel Wi-Fi 6"})
    assert not DnsConfigurator._is_physical_adapter({"Name": "vEthernet (Default Switch)", "InterfaceDescription": "Hyper-V Virtual Ethernet"})
    assert not DnsConfigurator._is_physical_adapter({"Name": "VMware Network Adapter VMnet8", "InterfaceDescription": "VMware Virtual"})


def test_adapter_monitor_lifecycle(temp_dir):
    configurator = DnsConfigurator(backup_dir=temp_dir)
    monitor = NetworkAdapterMonitor(configurator=configurator, poll_interval=1.0)
    monitor.start()
    assert monitor._running is True
    names = monitor.get_current_adapter_names()
    assert isinstance(names, list)
    monitor.stop()
    assert monitor._running is False


def test_browser_policy_manager():
    bpm = WindowsBrowserPolicyManager()
    status = bpm.get_browser_policy_status()
    assert isinstance(status, dict)
    assert "Google Chrome" in status
    assert "Microsoft Edge" in status
    assert "Opera" in status
    assert "Cent Browser" in status
    assert "UC Browser" in status
    assert "Mozilla Firefox" in status


def test_is_safenet_dns_active_checks_only_active_adapters(temp_dir, monkeypatch):
    cfg = DnsConfigurator(backup_dir=temp_dir)
    monkeypatch.setattr(cfg, "get_active_adapters", lambda: [{"Name": "Wi-Fi", "AdapterGuid": "{ACTIVE-GUID}"}])

    class FakeKey:
        def __init__(self, path):
            self.path = path
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass

    def fake_open_key(hive, subkey):
        if subkey.endswith("{ACTIVE-GUID}"):
            return FakeKey("{ACTIVE-GUID}")
        if subkey.endswith("Interfaces"):
            return FakeKey("Interfaces")
        raise FileNotFoundError(subkey)

    def fake_query_value(key, name):
        # Active adapter has 1.1.1.3 only -> must NOT falsely report 127.0.0.1 active
        return ("1.1.1.3,1.0.0.3", 1)

    import winreg
    monkeypatch.setattr(winreg, "OpenKey", fake_open_key)
    monkeypatch.setattr(winreg, "QueryValueEx", fake_query_value)
    assert cfg.is_safenet_dns_active() is False


def test_service_blocks_dns_changes_when_proxy_unhealthy(tmp_path, monkeypatch):
    from windows.services.protection_service import SafeNetProtectionService

    svc = SafeNetProtectionService(
        db_path=str(tmp_path / "svc_test.db"),
        dns_port=15454,
        manage_network_adapters=False,
        pipe_name=r"\\.\pipe\SafeNetTestGatePipe",
    )
    called = {"apply_dns": False, "firewall": False, "rollback": False}

    monkeypatch.setattr("windows.services.protection_service.time.sleep", lambda _: None)
    monkeypatch.setattr(svc.dns_proxy, "self_test", lambda timeout=2.0: False)
    monkeypatch.setattr(svc.dns_configurator, "apply_safenet_dns", lambda *a, **kw: called.__setitem__("apply_dns", True) or True)
    monkeypatch.setattr(svc.firewall_mgr, "apply_firewall_rules", lambda: called.__setitem__("firewall", True) or True)
    monkeypatch.setattr(svc.dns_configurator, "restore_original_dns", lambda: called.__setitem__("rollback", True) or True)

    svc._init_network_enforcement()
    assert called["apply_dns"] is False
    assert called["firewall"] is False


def test_service_rolls_back_dns_if_post_check_fails(tmp_path, monkeypatch):
    from windows.services.protection_service import SafeNetProtectionService

    svc = SafeNetProtectionService(
        db_path=str(tmp_path / "svc_rollback.db"),
        dns_port=15455,
        manage_network_adapters=False,
        pipe_name=r"\\.\pipe\SafeNetTestRollbackPipe",
    )
    probes = iter([True, False])  # Pre-flight healthy, post-apply unhealthy -> trigger rollback
    events = {"backup": False, "rollback": False, "firewall": False}

    monkeypatch.setattr(svc.dns_proxy, "self_test", lambda timeout=2.0: next(probes, False))
    monkeypatch.setattr(svc.dns_configurator, "backup_adapter_dns", lambda: events.__setitem__("backup", True) or {"Wi-Fi": ["192.168.1.1"]})
    monkeypatch.setattr(svc.dns_configurator, "apply_safenet_dns", lambda *a, **kw: True)
    monkeypatch.setattr(svc.dns_configurator, "restore_original_dns", lambda: events.__setitem__("rollback", True) or True)
    monkeypatch.setattr(svc.firewall_mgr, "apply_firewall_rules", lambda: events.__setitem__("firewall", True) or True)

    svc._init_network_enforcement()
    assert events["backup"] is True
    assert events["rollback"] is True
    assert events["firewall"] is False


def test_autostart_remove_ui_preserves_service():
    from windows.services.autostart_manager import AutostartManager
    mgr = AutostartManager()
    assert callable(mgr.remove_desktop_ui_autostart)
    assert mgr.remove_desktop_ui_autostart() is True
