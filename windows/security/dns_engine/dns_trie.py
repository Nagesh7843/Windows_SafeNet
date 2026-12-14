from typing import Optional, Dict
import threading
from .models import DomainCategory


class _TrieNode:
    __slots__ = ('children', 'is_terminal', 'category', 'match_subdomains')

    def __init__(self):
        self.children: Dict[str, _TrieNode] = {}
        self.is_terminal: bool = False
        self.category: Optional[DomainCategory] = None
        self.match_subdomains: bool = True


class DnsTrie:
    """
    High-performance Reverse Domain Radix Trie for sub-millisecond DNS policy lookups.
    Labels are stored in reverse order (e.g. "com" -> "example" -> "ads") so that
    subdomain matching (e.g. *.example.com) is evaluated in O(L) time where L is label depth.
    """

    def __init__(self):
        self._root = _TrieNode()
        self._rule_count = 0
        self._lock = threading.RLock()

    @property
    def rule_count(self) -> int:
        return self._rule_count

    def clear(self) -> None:
        with self._lock:
            self._root = _TrieNode()
            self._rule_count = 0

    @staticmethod
    def normalize_domain(domain: str) -> str:
        if not domain:
            return ""
        return domain.strip().lower().rstrip(".")

    def insert(self, raw_domain: str, category: DomainCategory, match_subdomains: bool = True) -> None:
        normalized = self.normalize_domain(raw_domain)
        if not normalized:
            return

        labels = normalized.split(".")[::-1]  # Reverse labels: ["com", "domain"]
        with self._lock:
            current = self._root
            for label in labels:
                if label not in current.children:
                    current.children[label] = _TrieNode()
                current = current.children[label]

            if not current.is_terminal:
                self._rule_count += 1

            current.is_terminal = True
            current.category = category
            current.match_subdomains = match_subdomains

    def match(self, raw_domain: str) -> Optional[DomainCategory]:
        normalized = self.normalize_domain(raw_domain)
        if not normalized:
            return None

        labels = normalized.split(".")[::-1]
        current = self._root

        for i, label in enumerate(labels):
            next_node = current.children.get(label)
            if next_node is None:
                return None
            current = next_node

            # If node is terminal and allows wildcard subdomains, or is exact match at end
            if current.is_terminal:
                if current.match_subdomains or i == len(labels) - 1:
                    return current.category

        return current.category if current.is_terminal else None

    def clear(self) -> None:
        with self._lock:
            self._root = _TrieNode()
            self._rule_count = 0
