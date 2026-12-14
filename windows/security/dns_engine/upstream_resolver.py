import socket
from enum import Enum
from typing import Optional

import requests


class UpstreamProvider(str, Enum):
    CLOUDFLARE_FAMILY = "CLOUDFLARE_FAMILY"
    QUAD9_SECURITY = "QUAD9_SECURITY"
    CLEANBROWSING_FAMILY = "CLEANBROWSING_FAMILY"
    CUSTOM = "CUSTOM"

    @property
    def display_name(self) -> str:
        names = {
            self.CLOUDFLARE_FAMILY: "Cloudflare 1.1.1.3 (Malware + Adult Block)",
            self.QUAD9_SECURITY: "Quad9 9.9.9.9 (Malware + Phishing Block)",
            self.CLEANBROWSING_FAMILY: "CleanBrowsing Family (Strict Filter)",
            self.CUSTOM: "Custom DNS"
        }
        return names.get(self, self.value)

    @property
    def primary_ipv4(self) -> str:
        ips = {
            self.CLOUDFLARE_FAMILY: "1.1.1.3",
            self.QUAD9_SECURITY: "9.9.9.9",
            self.CLEANBROWSING_FAMILY: "185.228.168.168",
            self.CUSTOM: "1.1.1.1"
        }
        return ips.get(self, "1.1.1.3")

    @property
    def secondary_ipv4(self) -> str:
        ips = {
            self.CLOUDFLARE_FAMILY: "1.0.0.3",
            self.QUAD9_SECURITY: "149.112.112.112",
            self.CLEANBROWSING_FAMILY: "185.228.169.168",
            self.CUSTOM: "8.8.8.8"
        }
        return ips.get(self, "1.0.0.3")

    @property
    def doh_url(self) -> Optional[str]:
        urls = {
            self.CLOUDFLARE_FAMILY: "https://family.cloudflare-dns.com/dns-query",
            self.QUAD9_SECURITY: "https://dns.quad9.net:5053/dns-query",
            self.CLEANBROWSING_FAMILY: "https://doh.cleanbrowsing.org/doh/adult-filter/",
            self.CUSTOM: None
        }
        return urls.get(self)


class DnsResolver:
    """
    Upstream DNS forwarder preferring encrypted DNS-over-HTTPS (port 443)
    with safe UDP fallback to filtered family resolvers so firewall port-53
    guards never starve Windows Ethernet or Wi-Fi internet connectivity.
    """

    def __init__(self, provider: UpstreamProvider = UpstreamProvider.CLOUDFLARE_FAMILY, prefer_doh: bool = True):
        self.current_provider = provider
        self.custom_primary_ip: str = "1.1.1.3"
        self.prefer_doh = prefer_doh
        self._http = requests.Session()

    def forward_query(self, query_bytes: bytes, timeout_seconds: float = 2.5) -> Optional[bytes]:
        # 1. Try DNS-over-HTTPS (TCP 443) first if enabled for this provider
        if self.prefer_doh:
            doh_url = self.current_provider.doh_url
            if doh_url:
                doh_res = self._query_doh(doh_url, query_bytes, timeout_seconds)
                if doh_res is not None:
                    return doh_res

        # 2. Primary UDP resolver (never falls back to unfiltered DNS for Family providers)
        target_ip = (
            self.custom_primary_ip
            if self.current_provider == UpstreamProvider.CUSTOM
            else self.current_provider.primary_ipv4
        )
        result = self._query_ip(target_ip, query_bytes, timeout_seconds)
        if result is not None:
            return result

        # 3. Secondary filtered IP for the same provider
        secondary_ip = self.current_provider.secondary_ipv4
        result = self._query_ip(secondary_ip, query_bytes, timeout_seconds)
        if result is not None:
            return result

        # 4. Cross-provider filtered fallback (keeps Adult/Family protection intact)
        if self.current_provider != UpstreamProvider.CLEANBROWSING_FAMILY:
            return self._query_ip(UpstreamProvider.CLEANBROWSING_FAMILY.primary_ipv4, query_bytes, 2.0)
        return self._query_ip(UpstreamProvider.CLOUDFLARE_FAMILY.primary_ipv4, query_bytes, 2.0)

    def _query_doh(self, url: str, query_bytes: bytes, timeout: float) -> Optional[bytes]:
        try:
            resp = self._http.post(
                url,
                data=query_bytes,
                headers={
                    "Content-Type": "application/dns-message",
                    "Accept": "application/dns-message"
                },
                timeout=timeout
            )
            if resp.status_code == 200 and resp.content:
                return resp.content
        except Exception:
            pass
        return None

    def _query_ip(self, ip: str, query_bytes: bytes, timeout: float) -> Optional[bytes]:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            sock.sendto(query_bytes, (ip, 53))
            data, _ = sock.recvfrom(4096)
            return data
        except Exception:
            return None
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
