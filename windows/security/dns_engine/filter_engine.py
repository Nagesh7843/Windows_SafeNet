import json
import os
import threading
from typing import Optional, Callable, Set, Dict
from pathlib import Path

from ...core.app_paths import get_resource_path
from .models import (
    DomainCategory,
    FilterAction,
    DomainEvaluationResult,
    BlockEvent
)
from .dns_trie import DnsTrie
from .safesearch import SafeSearchRewriter


class DnsFilterEngine:
    """
    Core DNS evaluation engine ported from Android SafeNet.
    Orchestrates Whitelist Precedence -> SafeSearch Rewrites -> Radix Trie Matching -> Default Allow.
    """

    def __init__(self, shared_rules_dir: Optional[str] = None):
        self.trie = DnsTrie()
        self._allowlist: Set[str] = set()
        self._category_toggles: Dict[DomainCategory, bool] = {}
        self._lock = threading.RLock()

        self.enforce_safesearch: bool = True

        # Metrics
        self.total_queries_processed: int = 0
        self.total_queries_blocked: int = 0
        self.adult_queries_blocked: int = 0
        self.malware_queries_blocked: int = 0
        self.phishing_queries_blocked: int = 0

        # Event listener callback
        self.on_block_event_listener: Optional[Callable[[BlockEvent], None]] = None

        # Resolve shared rules directory (supports PyInstaller _MEIPASS and source runs)
        if shared_rules_dir is None:
            self.shared_rules_dir = get_resource_path("shared/domain-rules")
        else:
            self.shared_rules_dir = Path(shared_rules_dir)

        # Initialize defaults
        for cat in DomainCategory:
            self._category_toggles[cat] = cat.default_enabled

        self.seed_default_allowlist()
        self.seed_initial_block_rules()

    def is_category_enabled(self, category: DomainCategory) -> bool:
        with self._lock:
            return self._category_toggles.get(category, True)

    def set_category_enabled(self, category: DomainCategory, enabled: bool) -> None:
        with self._lock:
            self._category_toggles[category] = enabled

    def add_allowed_domain(self, domain: str) -> None:
        normalized = DnsTrie.normalize_domain(domain)
        if normalized:
            with self._lock:
                self._allowlist.add(normalized)

    def remove_allowed_domain(self, domain: str) -> None:
        normalized = DnsTrie.normalize_domain(domain)
        with self._lock:
            self._allowlist.discard(normalized)

    def is_allowlisted(self, domain: str) -> bool:
        normalized = DnsTrie.normalize_domain(domain)
        with self._lock:
            if normalized in self._allowlist:
                return True

            # Check parent domains (e.g. en.wikipedia.org -> wikipedia.org)
            parts = normalized.split(".")
            for i in range(1, len(parts)):
                parent = ".".join(parts[i:])
                if parent in self._allowlist:
                    return True

        return False

    def evaluate(self, domain: str, is_ipv6: bool = False) -> DomainEvaluationResult:
        self.total_queries_processed += 1
        normalized = DnsTrie.normalize_domain(domain)
        if not normalized:
            return DomainEvaluationResult(domain="", action=FilterAction.ALLOW)

        # 1. Whitelist Precedence (Overrides everything)
        if self.is_allowlisted(normalized):
            return DomainEvaluationResult(
                domain=normalized,
                action=FilterAction.ALLOW,
                matched_category=None
            )

        # 2. SafeSearch Rewrites
        if self.enforce_safesearch:
            rewrite_ip = SafeSearchRewriter.get_safesearch_rewrite(normalized, is_ipv6)
            if rewrite_ip:
                return DomainEvaluationResult(
                    domain=normalized,
                    action=FilterAction.REWRITE_SAFESEARCH,
                    matched_category=None,
                    is_safesearch_rewrite=True,
                    rewritten_ip=rewrite_ip
                )

        # 3. Radix Trie Category Match
        matched_cat = self.trie.match(normalized)
        if matched_cat and self.is_category_enabled(matched_cat):
            self.total_queries_blocked += 1
            if matched_cat in (DomainCategory.ADULT, DomainCategory.PORNOGRAPHY, DomainCategory.EXPLICIT_SEXUAL):
                self.adult_queries_blocked += 1
            elif matched_cat == DomainCategory.MALWARE:
                self.malware_queries_blocked += 1
            elif matched_cat == DomainCategory.PHISHING:
                self.phishing_queries_blocked += 1

            event = BlockEvent(
                domain=normalized,
                category=matched_cat,
                action_taken="SINKHOLE_0.0.0.0"
            )
            if self.on_block_event_listener:
                try:
                    self.on_block_event_listener(event)
                except Exception:
                    pass

            return DomainEvaluationResult(
                domain=normalized,
                action=FilterAction.BLOCK_SINKHOLE,
                matched_category=matched_cat
            )

        # 4. Default Allow
        return DomainEvaluationResult(
            domain=normalized,
            action=FilterAction.ALLOW,
            matched_category=None
        )

    def seed_default_allowlist(self) -> None:
        allowlist_path = self.shared_rules_dir / "default_allowlist.json"
        if allowlist_path.exists():
            try:
                with open(allowlist_path, "r", encoding="utf-8") as f:
                    domains = json.load(f)
                    for d in domains:
                        self.add_allowed_domain(d)
                return
            except Exception:
                pass

        # Built-in fallback
        default_allowed = [
            "khanacademy.org", "wikipedia.org", "wikimedia.org", "mit.edu", "stanford.edu",
            "harvard.edu", "coursera.org", "edx.org", "duolingo.com", "quizlet.com",
            "nih.gov", "cdc.gov", "who.int", "mayoclinic.org", "webmd.com", "healthline.com",
            "pubmed.ncbi.nlm.nih.gov", "medlineplus.gov"
        ]
        for d in default_allowed:
            self.add_allowed_domain(d)

    def seed_initial_block_rules(self) -> None:
        def load_category_seeds(filename: str, category: DomainCategory):
            path = self.shared_rules_dir / filename
            if path.exists():
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        domains = json.load(f)
                        for d in domains:
                            self.trie.insert(d, category)
                except Exception:
                    pass

        # DoH Bootstraps
        load_category_seeds("doh_bootstraps.json", DomainCategory.MALICIOUS_REDIRECTS)
        # Adult Seeds
        load_category_seeds("adult_seed.json", DomainCategory.PORNOGRAPHY)
        # Gambling Seeds
        load_category_seeds("gambling_seed.json", DomainCategory.GAMBLING)
        # Malware Seeds
        load_category_seeds("malware_seed.json", DomainCategory.MALWARE)
