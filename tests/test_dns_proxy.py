import socket
import struct
import time
import pytest
import dns.message
import dns.rdatatype

from windows.security.dns_engine import (
    LocalDnsProxy,
    DnsFilterEngine,
    DomainCategory
)

TEST_PORT = 5354


@pytest.fixture(scope="module")
def running_proxy():
    engine = DnsFilterEngine()
    engine.trie.insert("explicit-dating.biz", DomainCategory.EXPLICIT_SEXUAL)

    proxy = LocalDnsProxy(engine, host="127.0.0.1", port=TEST_PORT)
    proxy.start()

    time.sleep(0.3)
    yield proxy
    proxy.stop()


def send_udp_dns_query(qname: str, qtype=dns.rdatatype.A, port=TEST_PORT) -> dns.message.Message:
    q = dns.message.make_query(qname, qtype)
    wire = q.to_wire()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    try:
        sock.sendto(wire, ("127.0.0.1", port))
        data, _ = sock.recvfrom(4096)
        return dns.message.from_wire(data)
    finally:
        sock.close()


def send_tcp_dns_query(qname: str, qtype=dns.rdatatype.A, port=TEST_PORT) -> dns.message.Message:
    q = dns.message.make_query(qname, qtype)
    wire = q.to_wire()
    length_prefix = struct.pack("!H", len(wire))

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2.0)
    sock.connect(("127.0.0.1", port))
    try:
        sock.sendall(length_prefix + wire)
        len_bytes = sock.recv(2)
        resp_len = struct.unpack("!H", len_bytes)[0]
        resp_data = sock.recv(resp_len)
        return dns.message.from_wire(resp_data)
    finally:
        sock.close()


def test_proxy_sinkhole_adult_domain(running_proxy):
    resp = send_udp_dns_query("pornhub.com")
    assert resp is not None
    assert len(resp.answer) == 1
    assert str(resp.answer[0][0]) == "0.0.0.0"


def test_proxy_sinkhole_explicit_domain(running_proxy):
    resp = send_udp_dns_query("explicit-dating.biz")
    assert resp is not None
    assert len(resp.answer) == 1
    assert str(resp.answer[0][0]) == "0.0.0.0"


def test_proxy_sinkhole_doh_bootstrap(running_proxy):
    resp = send_udp_dns_query("cloudflare-dns.com")
    assert resp is not None
    assert len(resp.answer) == 1
    assert str(resp.answer[0][0]) == "0.0.0.0"


def test_proxy_safesearch_google(running_proxy):
    resp = send_udp_dns_query("www.google.com")
    assert resp is not None
    assert len(resp.answer) == 1
    assert str(resp.answer[0][0]) == "216.239.38.120"


def test_proxy_safesearch_youtube(running_proxy):
    resp = send_udp_dns_query("youtube.com")
    assert resp is not None
    assert len(resp.answer) == 1
    assert str(resp.answer[0][0]) == "216.239.38.119"


def test_proxy_tcp_dns_query(running_proxy):
    resp = send_tcp_dns_query("www.google.com")
    assert resp is not None
    assert len(resp.answer) == 1
    assert str(resp.answer[0][0]) == "216.239.38.120"
