import logging
import subprocess
import sys
from typing import Dict, Optional

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


class WfpFirewallManager:
    """
    Manages Windows Defender Firewall anti-bypass rules safely.

    IMPORTANT WINDOWS RULE:
    In Windows Defender Firewall, an explicit `action=block` rule ALWAYS overrides
    `action=allow` rules. Blanket-blocking UDP/TCP port 53 breaks SafeNet's own
    upstream lookups and local LAN/DHCP/Ethernet resolution.

    Therefore, SafeNet blocks ONLY:
    - DNS-over-TLS bypass port (TCP 853) to public servers
    - Known unfiltered public bypass DNS IPs (8.8.8.8, 8.8.4.4, 1.1.1.1, 1.0.0.1,
      9.9.9.10, 208.67.222.222, 208.67.220.220) on port 53
    while leaving loopback (127.0.0.1), LAN/DHCP gateways, HTTPS (443), and
    SafeNet's Family DNS resolvers (1.1.1.3 / 1.0.0.3 / 9.9.9.9 / 185.228.168.168)
    completely unobstructed so Ethernet & Wi-Fi connectivity never drops.
    """

    UNFILTERED_PUBLIC_DNS_IPS = (
        "8.8.8.8,8.8.4.4,"
        "1.1.1.1,1.0.0.1,"
        "104.16.248.249,104.16.249.249,"
        "9.9.9.10,149.112.112.10,"
        "208.67.222.222,208.67.220.220,"
        "94.140.14.14,94.140.15.15"
    )

    RULES = [
        {
            "name": "SafeNet-Block-Unfiltered-DNS-UDP",
            "protocol": "UDP",
            "remoteport": "53",
            "remoteip": UNFILTERED_PUBLIC_DNS_IPS,
            "action": "block",
            "direction": "out",
            "description": "SafeNet Anti-Bypass: Blocks unfiltered public UDP 53 while preserving LAN & Family DNS"
        },
        {
            "name": "SafeNet-Block-Unfiltered-DNS-TCP",
            "protocol": "TCP",
            "remoteport": "53",
            "remoteip": UNFILTERED_PUBLIC_DNS_IPS,
            "action": "block",
            "direction": "out",
            "description": "SafeNet Anti-Bypass: Blocks unfiltered public TCP 53 while preserving LAN & Family DNS"
        },
        {
            "name": "SafeNet-Block-Outbound-DoT",
            "protocol": "TCP",
            "remoteport": "853",
            "remoteip": UNFILTERED_PUBLIC_DNS_IPS,
            "action": "block",
            "direction": "out",
            "description": "SafeNet Anti-Bypass: Blocks unfiltered DNS-over-TLS (port 853)"
        },
        {
            "name": "SafeNet-Block-Unfiltered-DoH-TCP",
            "protocol": "TCP",
            "remoteport": "443",
            "remoteip": UNFILTERED_PUBLIC_DNS_IPS,
            "action": "block",
            "direction": "out",
            "description": "SafeNet Anti-Bypass: Blocks browser DoH bypass to unfiltered public DNS IPs (TCP 443)"
        },
        {
            "name": "SafeNet-Block-Unfiltered-DoH-UDP",
            "protocol": "UDP",
            "remoteport": "443",
            "remoteip": UNFILTERED_PUBLIC_DNS_IPS,
            "action": "block",
            "direction": "out",
            "description": "SafeNet Anti-Bypass: Blocks browser QUIC DoH bypass to unfiltered public DNS IPs (UDP 443)"
        }
    ]

    LEGACY_RULE_NAMES = [
        "SafeNet-Block-Outbound-DNS-UDP",
        "SafeNet-Block-Outbound-DNS-TCP",
        "SafeNet-Allow-Service-DNS"
    ]

    def __init__(self, service_exe: Optional[str] = None):
        self.service_exe = service_exe or sys.executable
        self._logger = logging.getLogger("SafeNet.FirewallManager")

    def apply_firewall_rules(self) -> bool:
        """
        Cleans up any legacy blanket port-53 block rules that could break Ethernet,
        then applies targeted anti-bypass rules for unfiltered public DNS servers.
        """
        for legacy in self.LEGACY_RULE_NAMES:
            self._delete_rule(legacy)

        all_ok = True
        for r in self.RULES:
            self._delete_rule(r["name"])
            cmd = (
                f'netsh advfirewall firewall add rule name="{r["name"]}" '
                f'dir={r["direction"]} action={r["action"]} protocol={r["protocol"]} '
                f'remoteip="{r["remoteip"]}" remoteport={r["remoteport"]} description="{r["description"]}"'
            )
            try:
                res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5, creationflags=CREATE_NO_WINDOW)
                if res.returncode == 0:
                    self._logger.info(f"Applied firewall rule: {r['name']}")
                else:
                    self._logger.debug(f"Rule {r['name']} apply info: {res.stdout.strip()}")
            except Exception as e:
                self._logger.debug(f"Error applying {r['name']}: {e}")
                all_ok = False

        return all_ok

    def remove_firewall_rules(self) -> bool:
        """
        Cleanly removes all SafeNet firewall rules (including any legacy rules).
        """
        rule_names = [r["name"] for r in self.RULES] + self.LEGACY_RULE_NAMES
        for name in rule_names:
            self._delete_rule(name)
        return True

    def verify_firewall_rules(self) -> Dict[str, bool]:
        """
        Verifies which SafeNet anti-bypass rules are currently active.
        """
        status = {}
        for r in self.RULES:
            name = r["name"]
            cmd = f'netsh advfirewall firewall show rule name="{name}"'
            try:
                res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5, creationflags=CREATE_NO_WINDOW)
                status[name] = (res.returncode == 0 and "Rule Name:" in res.stdout)
            except Exception:
                status[name] = False
        return status

    def _delete_rule(self, name: str) -> None:
        cmd = f'netsh advfirewall firewall delete rule name="{name}"'
        try:
            subprocess.run(cmd, shell=True, capture_output=True, timeout=5, creationflags=CREATE_NO_WINDOW)
        except Exception:
            pass
