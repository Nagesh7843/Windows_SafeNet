from concurrent.futures import ThreadPoolExecutor
import logging
import socket
import struct
import threading
import time
from typing import Optional, Tuple

import dns.message
import dns.rdatatype
from .models import FilterAction
from .dns_packet import DnsPacket
from .filter_engine import DnsFilterEngine
from .upstream_resolver import DnsResolver, UpstreamProvider


class LocalDnsProxy:
    """
    High-performance Local DNS Proxy listening on 127.0.0.1:53 (UDP & TCP).
    Intercepts DNS requests, applies DnsFilterEngine policy, synthesizes
    sinkhole/SafeSearch responses, and forwards allowed queries to upstream resolvers.
    """

    def __init__(
        self,
        filter_engine: DnsFilterEngine,
        upstream_resolver: Optional[DnsResolver] = None,
        host: str = "127.0.0.1",
        port: int = 53
    ):
        self.filter_engine = filter_engine
        self.resolver = upstream_resolver or DnsResolver(UpstreamProvider.CLOUDFLARE_FAMILY)
        self.host = host
        self.port = port

        self._running = False
        self._udp_sock: Optional[socket.socket] = None
        self._udp6_sock: Optional[socket.socket] = None
        self._tcp_sock: Optional[socket.socket] = None
        self._tcp6_sock: Optional[socket.socket] = None
        self._udp_thread: Optional[threading.Thread] = None
        self._udp6_thread: Optional[threading.Thread] = None
        self._tcp_thread: Optional[threading.Thread] = None
        self._tcp6_thread: Optional[threading.Thread] = None
        self._executor: Optional[ThreadPoolExecutor] = None
        self._logger = logging.getLogger("SafeNet.DnsProxy")

    def start(self) -> None:
        if self._running:
            return

        self._running = True
        self._executor = ThreadPoolExecutor(max_workers=24, thread_name_prefix="SafeNet-DnsWorker")

        # 1. Bind UDP Socket
        self._udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._udp_sock.bind((self.host, self.port))
        self._udp_sock.settimeout(1.0)

        # 2. Bind TCP Socket
        self._tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._tcp_sock.bind((self.host, self.port))
        self._tcp_sock.listen(20)
        self._tcp_sock.settimeout(1.0)

        # 3. Start Listener Threads
        self._udp_thread = threading.Thread(
            target=self._udp_worker,
            daemon=True,
            name="SafeNet-DnsUdp"
        )
        self._tcp_thread = threading.Thread(
            target=self._tcp_worker,
            daemon=True,
            name="SafeNet-DnsTcp"
        )
        self._udp_thread.start()
        self._tcp_thread.start()

        # Optional dual-stack IPv6 loopback listeners so IPv6-capable ISPs & all browsers use SafeNet too
        if self.host == "127.0.0.1":
            try:
                self._udp6_sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                self._udp6_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self._udp6_sock.bind(("::1", self.port))
                self._udp6_sock.settimeout(1.0)
                self._udp6_thread = threading.Thread(
                    target=self._udp6_worker,
                    daemon=True,
                    name="SafeNet-DnsUdp6"
                )
                self._udp6_thread.start()
            except Exception as e:
                self._logger.debug(f"Optional IPv6 UDP loopback listener skipped: {e}")
                if self._udp6_sock:
                    try:
                        self._udp6_sock.close()
                    except Exception:
                        pass
                    self._udp6_sock = None

            try:
                self._tcp6_sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                self._tcp6_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self._tcp6_sock.bind(("::1", self.port))
                self._tcp6_sock.listen(20)
                self._tcp6_sock.settimeout(1.0)
                self._tcp6_thread = threading.Thread(
                    target=self._tcp6_worker,
                    daemon=True,
                    name="SafeNet-DnsTcp6"
                )
                self._tcp6_thread.start()
            except Exception as e:
                self._logger.debug(f"Optional IPv6 TCP loopback listener skipped: {e}")
                if self._tcp6_sock:
                    try:
                        self._tcp6_sock.close()
                    except Exception:
                        pass
                    self._tcp6_sock = None

        self._logger.info(f"Local DNS Proxy active on {self.host}:{self.port} (UDP/TCP)")

    def stop(self) -> None:
        self._running = False

        if self._udp_sock:
            try:
                self._udp_sock.close()
            except Exception:
                pass
            self._udp_sock = None

        if self._udp6_sock:
            try:
                self._udp6_sock.close()
            except Exception:
                pass
            self._udp6_sock = None

        if self._tcp_sock:
            try:
                self._tcp_sock.close()
            except Exception:
                pass
            self._tcp_sock = None

        if self._tcp6_sock:
            try:
                self._tcp6_sock.close()
            except Exception:
                pass
            self._tcp6_sock = None

        if self._udp_thread and self._udp_thread.is_alive():
            self._udp_thread.join(timeout=1.0)
        if self._tcp_thread and self._tcp_thread.is_alive():
            self._tcp_thread.join(timeout=1.0)
        if self._executor:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None

        self._logger.info("Local DNS Proxy stopped")

    def self_test(self, timeout: float = 2.0) -> bool:
        """
        Verifies this local proxy socket is actively accepting queries without stalling.
        Uses a local sinkhole lookup so pre-Wi-Fi boot checks succeed offline.
        """
        if not self._running:
            return False
        sock = None
        try:
            q = dns.message.make_query("healthcheck.safenet.internal", dns.rdatatype.A)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            sock.sendto(q.to_wire(), (self.host, self.port))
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

    def process_dns_query(self, query_bytes: bytes, client_addr: Optional[Tuple[str, int]] = None) -> Optional[bytes]:
        """
        Core query processing pipeline:
        Parse -> Evaluate Policy -> Synthesize (Sinkhole/SafeSearch) or Upstream Forward.
        """
        dns_packet = DnsPacket.parse(query_bytes)
        if dns_packet is None or dns_packet.is_response:
            return None

        qname = dns_packet.qname
        is_ipv6 = (dns_packet.qtype == dns.rdatatype.AAAA)

        # Internal offline readiness probe (does not pollute user block logs or require internet)
        if qname.rstrip(".").lower() == "healthcheck.safenet.internal":
            return DnsPacket.build_synthetic_response(dns_packet, "::1" if is_ipv6 else "127.0.0.1")

        # Evaluate domain policy
        evaluation = self.filter_engine.evaluate(qname, is_ipv6=is_ipv6)

        if evaluation.action == FilterAction.BLOCK_SINKHOLE:
            sinkhole_ip = "::" if is_ipv6 else "0.0.0.0"
            return DnsPacket.build_synthetic_response(dns_packet, sinkhole_ip)

        elif evaluation.action == FilterAction.BLOCK_NXDOMAIN:
            return DnsPacket.build_nxdomain_response(dns_packet)

        elif evaluation.action == FilterAction.REWRITE_SAFESEARCH:
            rewrite_ip = evaluation.rewritten_ip or ("2001:4860:4806::78" if is_ipv6 else "216.239.38.120")
            return DnsPacket.build_synthetic_response(dns_packet, rewrite_ip)

        elif evaluation.action == FilterAction.ALLOW:
            # Forward allowed query to upstream resolver
            return self.resolver.forward_query(query_bytes)

        return None

    def _handle_udp_packet(self, data: bytes, addr: Tuple[str, int], reply_sock: Optional[socket.socket] = None) -> None:
        try:
            response = self.process_dns_query(data, addr)
            sock = reply_sock or self._udp_sock
            if response and sock and self._running:
                sock.sendto(response, addr)
        except Exception as e:
            if self._running:
                self._logger.debug(f"UDP worker task exception: {e}")

    def _udp6_worker(self) -> None:
        while self._running:
            try:
                if not self._udp6_sock:
                    break
                data, addr = self._udp6_sock.recvfrom(4096)
                if not data:
                    continue
                if self._executor:
                    self._executor.submit(self._handle_udp_packet, data, addr, self._udp6_sock)
                else:
                    self._handle_udp_packet(data, addr, self._udp6_sock)
            except socket.timeout:
                continue
            except Exception as e:
                if self._running:
                    self._logger.debug(f"UDP6 proxy exception: {e}")

    def _udp_worker(self) -> None:
        while self._running:
            try:
                if not self._udp_sock:
                    break
                data, addr = self._udp_sock.recvfrom(4096)
                if not data:
                    continue

                if self._executor:
                    self._executor.submit(self._handle_udp_packet, data, addr)
                else:
                    self._handle_udp_packet(data, addr)

            except socket.timeout:
                continue
            except Exception as e:
                if self._running:
                    self._logger.debug(f"UDP proxy exception: {e}")

    def _tcp6_worker(self) -> None:
        while self._running:
            try:
                if not self._tcp6_sock:
                    break
                client_sock, addr = self._tcp6_sock.accept()
                threading.Thread(
                    target=self._handle_tcp_client,
                    args=(client_sock, addr),
                    daemon=True
                ).start()
            except socket.timeout:
                continue
            except Exception as e:
                if self._running:
                    self._logger.debug(f"TCP6 accept exception: {e}")

    def _tcp_worker(self) -> None:
        while self._running:
            try:
                if not self._tcp_sock:
                    break
                client_sock, addr = self._tcp_sock.accept()
                threading.Thread(
                    target=self._handle_tcp_client,
                    args=(client_sock, addr),
                    daemon=True
                ).start()
            except socket.timeout:
                continue
            except Exception as e:
                if self._running:
                    self._logger.debug(f"TCP accept exception: {e}")

    def _handle_tcp_client(self, client_sock: socket.socket, addr: Tuple[str, int]) -> None:
        try:
            client_sock.settimeout(3.0)
            # Read 2-byte length prefix (RFC 7766)
            len_bytes = client_sock.recv(2)
            if len(len_bytes) < 2:
                return
            msg_len = struct.unpack("!H", len_bytes)[0]
            query_bytes = b""
            while len(query_bytes) < msg_len:
                chunk = client_sock.recv(msg_len - len(query_bytes))
                if not chunk:
                    break
                query_bytes += chunk

            if len(query_bytes) == msg_len:
                response = self.process_dns_query(query_bytes, addr)
                if response:
                    resp_prefix = struct.pack("!H", len(response))
                    client_sock.sendall(resp_prefix + response)

        except Exception as e:
            self._logger.debug(f"TCP client handler error: {e}")
        finally:
            try:
                client_sock.close()
            except Exception:
                pass
