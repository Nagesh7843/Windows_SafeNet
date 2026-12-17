import ctypes
from ctypes import wintypes
import json
import logging
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Any

import dns.message
import dns.rdatatype

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

VIRTUAL_ADAPTER_KEYWORDS = (
    "vethernet",
    "vmware",
    "virtualbox",
    "vbox",
    "wsl",
    "hyper-v",
    "loopback",
    "teredo",
    "isatap",
    "bluetooth",
    "npcap"
)


class _IP_ADAPTER_ADDRESSES(ctypes.Structure):
    pass


_LP_IP_ADAPTER_ADDRESSES = ctypes.POINTER(_IP_ADAPTER_ADDRESSES)
_IP_ADAPTER_ADDRESSES._fields_ = [
    ('Length', wintypes.ULONG),
    ('IfIndex', wintypes.DWORD),
    ('Next', _LP_IP_ADAPTER_ADDRESSES),
    ('AdapterName', ctypes.c_char_p),
    ('FirstUnicastAddress', ctypes.c_void_p),
    ('FirstAnycastAddress', ctypes.c_void_p),
    ('FirstMulticastAddress', ctypes.c_void_p),
    ('FirstDnsServerAddress', ctypes.c_void_p),
    ('DnsSuffix', wintypes.LPWSTR),
    ('Description', wintypes.LPWSTR),
    ('FriendlyName', wintypes.LPWSTR),
    ('PhysicalAddress', ctypes.c_ubyte * 8),
    ('PhysicalAddressLength', wintypes.DWORD),
    ('Flags', wintypes.DWORD),
    ('Mtu', wintypes.DWORD),
    ('IfType', wintypes.DWORD),
    ('OperStatus', wintypes.DWORD),
]


def _get_active_adapters_ctypes() -> List[Dict[str, Any]]:
    """
    Directly query Windows IP Helper API (iphlpapi.dll) to enumerate active adapters.
    This executes in sub-millisecond time and avoids spawning cmd/powershell processes.
    """
    adapters = []
    if sys.platform != "win32":
        return adapters
    try:
        iphlpapi = ctypes.windll.iphlpapi
        size = wintypes.ULONG(0)
        # AF_INET = 2 (IPv4)
        iphlpapi.GetAdaptersAddresses(2, 0, None, None, ctypes.byref(size))
        if size.value == 0:
            return adapters
        buf = ctypes.create_string_buffer(size.value)
        res = iphlpapi.GetAdaptersAddresses(2, 0, None, ctypes.cast(buf, _LP_IP_ADAPTER_ADDRESSES), ctypes.byref(size))
        if res != 0:
            return adapters

        curr = ctypes.cast(buf, _LP_IP_ADAPTER_ADDRESSES)
        while curr:
            addr = curr.contents
            # OperStatus == 1 is IfOperStatusUp; exclude Loopback (IfType == 24) and virtual switches
            if addr.OperStatus == 1 and addr.IfType != 24:
                name = addr.FriendlyName or ""
                desc = addr.Description or ""
                guid = addr.AdapterName.decode("ascii", errors="ignore") if addr.AdapterName else ""
                combined = f"{name} {desc}".lower()
                if name and not any(k in combined for k in VIRTUAL_ADAPTER_KEYWORDS):
                    adapters.append({
                        "Name": name,
                        "InterfaceDescription": desc,
                        "AdapterGuid": guid,
                        "Status": "Up",
                        "LinkSpeed": ""
                    })
            curr = addr.Next
    except Exception:
        pass
    return adapters


class DnsConfigurator:
    """
    Manages Windows Network Adapter DNS configurations.
    Sets primary DNS to 127.0.0.1 (Local SafeNet Proxy) and handles clean restoration.
    """

    @staticmethod
    def _is_physical_adapter(adapter: Dict[str, Any]) -> bool:
        name = adapter.get("Name") or ""
        desc = adapter.get("InterfaceDescription") or ""
        combined = f"{name} {desc}".lower()
        return bool(name) and not any(k in combined for k in VIRTUAL_ADAPTER_KEYWORDS)

    def __init__(self, backup_dir: Optional[str] = None):
        self._logger = logging.getLogger("SafeNet.DnsConfigurator")
        if backup_dir is None:
            prog_data = os.environ.get("PROGRAMDATA")
            data_dir = None
            if prog_data:
                try:
                    p = Path(prog_data) / "SafeNet" / "data"
                    p.mkdir(parents=True, exist_ok=True)
                    data_dir = p
                except Exception:
                    pass
            if data_dir is None:
                try:
                    p = Path(os.environ.get("LOCALAPPDATA", ".")) / "SafeNet" / "data"
                    p.mkdir(parents=True, exist_ok=True)
                    data_dir = p
                except Exception:
                    data_dir = Path(tempfile.gettempdir()) / "SafeNet" / "data"
                    data_dir.mkdir(parents=True, exist_ok=True)
            self.backup_path = data_dir / "dns_backup.json"
        else:
            self.backup_path = Path(backup_dir) / "dns_backup.json"

    def is_safenet_dns_active(self, adapter_alias: Optional[str] = None, dns_ip: str = "127.0.0.1") -> bool:
        """
        Verifies if SafeNet local DNS (127.0.0.1) is configured on EVERY active
        physical network adapter (ignoring stale/disconnected registry interfaces).
        """
        try:
            import winreg
            active = self.get_active_adapters()
            if adapter_alias:
                active = [a for a in active if a.get("Name") == adapter_alias]
            guids = [a.get("AdapterGuid") for a in active if a.get("AdapterGuid")]
            if not guids:
                return False

            interfaces_key = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, interfaces_key) as key:
                for guid in guids:
                    matched_on_iface = False
                    for candidate in (guid, guid.lower(), guid.upper()):
                        try:
                            with winreg.OpenKey(key, candidate) as sub:
                                ns, _ = winreg.QueryValueEx(sub, "NameServer")
                                servers = [s.strip() for s in str(ns).replace(",", " ").split() if s.strip()]
                                if dns_ip in servers:
                                    matched_on_iface = True
                                    break
                        except Exception:
                            pass
                    if not matched_on_iface:
                        return False
            return True
        except Exception:
            pass
        return False

    def get_active_adapters(self) -> List[Dict[str, Any]]:
        """
        Enumerates all active physical/Wi-Fi network adapters.
        Prefers native ctypes API to avoid spawning cmd/powershell processes.
        """
        adapters = _get_active_adapters_ctypes()
        if adapters:
            return adapters

        # Fallback to powershell with CREATE_NO_WINDOW to prevent console flashing
        ps_cmd = (
            "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | "
            "Select-Object Name, InterfaceDescription, Status, LinkSpeed | "
            "ConvertTo-Json -Compress"
        )
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=5,
                creationflags=CREATE_NO_WINDOW
            )
            if res.returncode == 0 and res.stdout.strip():
                data = json.loads(res.stdout.strip())
                raw = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
                adapters = [a for a in raw if self._is_physical_adapter(a)]
        except Exception as e:
            self._logger.debug(f"Failed to query active adapters: {e}")
        return adapters

    def backup_adapter_dns(self) -> Dict[str, List[str]]:
        """
        Backs up current DNS configurations for all adapters.
        """
        backup_data: Dict[str, List[str]] = {}
        ps_cmd = (
            "Get-DnsClientServerAddress | "
            "Select-Object InterfaceAlias, ServerAddresses | "
            "ConvertTo-Json -Compress"
        )
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=12,
                creationflags=CREATE_NO_WINDOW
            )
            if res.returncode == 0 and res.stdout.strip():
                data = json.loads(res.stdout.strip())
                items = data if isinstance(data, list) else [data]
                for item in items:
                    alias = item.get("InterfaceAlias")
                    servers = item.get("ServerAddresses") or []
                    if alias:
                        existing = backup_data.setdefault(alias, [])
                        for s in servers:
                            if s not in existing:
                                existing.append(s)
        except Exception as e:
            self._logger.debug(f"DNS backup error: {e}")

        # Fallback: if powershell returned empty or CIM failed, include active adapters
        if not backup_data:
            for a in self.get_active_adapters():
                name = a.get("Name")
                if name:
                    backup_data[name] = []

        try:
            self.backup_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.backup_path, "w", encoding="utf-8") as f:
                json.dump(backup_data, f, indent=2)
            self._logger.info(f"Backed up DNS settings for {len(backup_data)} adapters")
        except Exception as e:
            self._logger.debug(f"Failed to write DNS backup file: {e}")

        return backup_data

    def verify_local_dns_ready(self, dns_ip: str = "127.0.0.1", port: int = 53, timeout: float = 1.5) -> bool:
        """
        Pre-flight probe before pointing Windows adapters to 127.0.0.1.
        Uses the local SafeNet healthcheck name so probes never log fake block events.
        """
        sock = None
        try:
            q = dns.message.make_query("healthcheck.safenet.internal", dns.rdatatype.A)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            sock.sendto(q.to_wire(), (dns_ip, port))
            data, _ = sock.recvfrom(4096)
            return len(data) >= 12
        except Exception:
            return False
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass

    def apply_safenet_dns(
        self,
        adapter_alias: Optional[str] = None,
        dns_ip: str = "127.0.0.1",
        fallback_family_ips: tuple = ("1.1.1.3", "1.0.0.3"),
        require_proxy_probe: bool = True
    ) -> bool:
        """
        Applies SafeNet local DNS (127.0.0.1 with resilient Family DNS secondary) to active adapters.
        If local 127.0.0.1:53 fails pre-flight health check, falls back directly to Family DNS
        (1.1.1.3, 1.0.0.3) instead of stranding Ethernet/Wi-Fi without internet.
        """
        if dns_ip == "127.0.0.1" and require_proxy_probe and not self.verify_local_dns_ready():
            self._logger.warning(
                "Local DNS proxy 127.0.0.1:53 unreachable; applying filtered Family DNS fallback (1.1.1.3) to keep internet active."
            )
            server_list = list(fallback_family_ips) + ["2606:4700:4700::1113", "2606:4700:4700::1003"]
        elif dns_ip == "127.0.0.1":
            # Include ::1 + Family secondary so both IPv4 & IPv6 queries hit SafeNet without dropping internet
            server_list = ["127.0.0.1", fallback_family_ips[0], "::1", "2606:4700:4700::1113"]
        else:
            server_list = [dns_ip]

        if not self.backup_path.exists():
            self.backup_adapter_dns()

        target_adapters = []
        if adapter_alias:
            target_adapters = [adapter_alias]
        else:
            active = self.get_active_adapters()
            target_adapters = [a["Name"] for a in active if "Name" in a]

        success = True
        servers_ps = ", ".join(f"'{s}'" for s in server_list)
        for alias in target_adapters:
            ps_cmd = (
                f"Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ServerAddresses ({servers_ps}); "
                "ipconfig /flushdns | Out-Null"
            )
            try:
                res = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                    capture_output=True,
                    text=True,
                    timeout=12,
                    creationflags=CREATE_NO_WINDOW
                )
                if res.returncode == 0:
                    self._logger.info(f"Assigned SafeNet DNS {server_list} to '{alias}'")
                else:
                    self._logger.warning(f"Failed to set DNS on '{alias}': {res.stderr.strip()}")
                    success = False
            except Exception as e:
                self._logger.debug(f"Error setting DNS on '{alias}': {e}")
                success = False

        return success

    def restore_original_dns(self) -> bool:
        """
        Restores original DNS server addresses from backup, or resets to DHCP.
        """
        if not self.backup_path.exists():
            self._logger.info("No DNS backup file found; resetting active adapters to DHCP")
            active = self.get_active_adapters()
            for a in active:
                alias = a.get("Name")
                if alias:
                    subprocess.run(
                        ["powershell", "-NoProfile", "-NonInteractive", "-Command", f"Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ResetServerAddresses; ipconfig /flushdns | Out-Null"],
                        capture_output=True,
                        timeout=12,
                        creationflags=CREATE_NO_WINDOW
                    )
            return True

        success = True
        try:
            with open(self.backup_path, "r", encoding="utf-8") as f:
                backup_data = json.load(f)

            for alias, servers in backup_data.items():
                if servers:
                    servers_str = ", ".join(f"'{s}'" for s in servers)
                    ps_cmd = f"Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ServerAddresses ({servers_str}); ipconfig /flushdns | Out-Null"
                else:
                    ps_cmd = f"Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ResetServerAddresses; ipconfig /flushdns | Out-Null"

                res = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                    capture_output=True,
                    text=True,
                    timeout=12,
                    creationflags=CREATE_NO_WINDOW
                )
                if res.returncode == 0:
                    self._logger.info(f"Restored DNS on '{alias}' -> {servers or 'DHCP'}")
                else:
                    success = False

            # Remove backup once restored
            try:
                os.remove(self.backup_path)
            except Exception:
                pass

        except Exception as e:
            self._logger.error(f"Failed to restore original DNS: {e}")
            success = False

        return success
