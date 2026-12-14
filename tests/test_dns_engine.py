import json
from pathlib import Path
import pytest

from windows.security.dns_engine import (
    DnsFilterEngine,
    DomainCategory,
    FilterAction,
    SafeSearchRewriter,
    DnsPacket
)
import dns.message


@pytest.fixture
def engine():
    return DnsFilterEngine()


def test_educational_allowlist_overrides_block_rules(engine):
    # Educational domain should be allowed even if inserted into blocklist
    engine.trie.insert("wikipedia.org", DomainCategory.ADULT)
    result = engine.evaluate("en.wikipedia.org")
    assert result.action == FilterAction.ALLOW
    assert result.matched_category is None


def test_blocked_category_evaluation(engine):
    engine.trie.insert("explicit-dating.biz", DomainCategory.EXPLICIT_SEXUAL)
    result = engine.evaluate("explicit-dating.biz")
    assert result.action == FilterAction.BLOCK_SINKHOLE
    assert result.matched_category == DomainCategory.EXPLICIT_SEXUAL


def test_disabled_category_allows_traffic(engine):
    engine.trie.insert("gambling-site.com", DomainCategory.GAMBLING)
    # Disable gambling category
    engine.set_category_enabled(DomainCategory.GAMBLING, False)
    result = engine.evaluate("gambling-site.com")
    assert result.action == FilterAction.ALLOW


def test_doh_bootstrap_blocked(engine):
    result = engine.evaluate("cloudflare-dns.com")
    assert result.action == FilterAction.BLOCK_SINKHOLE


def test_safesearch_rewrite(engine):
    engine.enforce_safesearch = True
    result = engine.evaluate("www.google.com")
    assert result.action == FilterAction.REWRITE_SAFESEARCH
    assert result.is_safesearch_rewrite is True
    assert result.rewritten_ip == "216.239.38.120"


def test_shared_test_vectors(engine):
    fixtures_path = Path(__file__).resolve().parent.parent / "shared" / "test-fixtures" / "test_vectors.json"
    assert fixtures_path.exists(), "test_vectors.json should exist"

    with open(fixtures_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    # 1. Allowlist tests
    for item in data.get("allowlist_tests", []):
        res = engine.evaluate(item["domain"])
        assert res.action == FilterAction(item["expected_action"]), f"Failed on {item['domain']}: {item['description']}"

    # 2. Block tests
    for item in data.get("block_tests", []):
        if "category" in item:
            engine.trie.insert(item["domain"], DomainCategory(item["category"]))
        res = engine.evaluate(item["domain"])
        assert res.action == FilterAction(item["expected_action"]), f"Failed on {item['domain']}: {item['description']}"

    # 3. SafeSearch tests
    for item in data.get("safesearch_tests", []):
        res_v4 = engine.evaluate(item["domain"], is_ipv6=False)
        assert res_v4.action == FilterAction(item["expected_action"])
        assert res_v4.rewritten_ip == item["expected_ip_v4"]
        if "expected_ip_v6" in item:
            res_v6 = engine.evaluate(item["domain"], is_ipv6=True)
            assert res_v6.rewritten_ip == item["expected_ip_v6"]


def test_dns_packet_parse_and_synthetic_response():
    # Construct a real DNS query wire message for www.google.com
    q_msg = dns.message.make_query("www.google.com", dns.rdatatype.A)
    q_wire = q_msg.to_wire()

    parsed = DnsPacket.parse(q_wire)
    assert parsed is not None
    assert parsed.qname == "www.google.com"
    assert parsed.qtype == dns.rdatatype.A

    # Build synthetic 0.0.0.0 sinkhole response
    resp_wire = DnsPacket.build_synthetic_response(parsed, "0.0.0.0")
    resp_msg = dns.message.from_wire(resp_wire)
    assert len(resp_msg.answer) == 1
    assert str(resp_msg.answer[0][0]) == "0.0.0.0"

    # Build NXDOMAIN response
    nx_wire = DnsPacket.build_nxdomain_response(parsed)
    nx_msg = dns.message.from_wire(nx_wire)
    assert nx_msg.rcode() == dns.rcode.NXDOMAIN
