from typing import Optional
from .dns_trie import DnsTrie


class SafeSearchRewriter:
    """
    Handles DNS-level Safe Search enforcement by intercepting search engine queries
    and rewriting them to their respective strict VIP IP addresses.
    """

    GOOGLE_SAFE_SEARCH_IPV4 = "216.239.38.120"
    GOOGLE_SAFE_SEARCH_IPV6 = "2001:4860:4806::78"

    YOUTUBE_RESTRICTED_IPV4 = "216.239.38.119"
    YOUTUBE_RESTRICTED_IPV6 = "2001:4860:4806::77"

    BING_STRICT_IPV4 = "204.79.197.220"
    DUCKDUCKGO_SAFE_IPV4 = "52.142.124.215"

    @classmethod
    def get_safesearch_rewrite(cls, domain: str, is_ipv6: bool = False) -> Optional[str]:
        normalized = DnsTrie.normalize_domain(domain)

        # Google Search
        if cls.is_google_search(normalized):
            return cls.GOOGLE_SAFE_SEARCH_IPV6 if is_ipv6 else cls.GOOGLE_SAFE_SEARCH_IPV4

        # YouTube
        if cls.is_youtube(normalized):
            return cls.YOUTUBE_RESTRICTED_IPV6 if is_ipv6 else cls.YOUTUBE_RESTRICTED_IPV4

        # Bing
        if cls.is_bing(normalized):
            return cls.BING_STRICT_IPV4

        # DuckDuckGo
        if cls.is_duckduckgo(normalized):
            return cls.DUCKDUCKGO_SAFE_IPV4

        return None

    @classmethod
    def is_google_search(cls, domain: str) -> bool:
        if domain in ("google.com", "www.google.com"):
            return True
        if domain.startswith("www.google.") or domain.startswith("google."):
            parts = domain.split(".")
            if 2 <= len(parts) <= 4 and (parts[0] == "google" or parts[1] == "google"):
                return True
        return False

    @classmethod
    def is_youtube(cls, domain: str) -> bool:
        return domain in (
            "youtube.com",
            "www.youtube.com",
            "m.youtube.com",
            "youtubei.googleapis.com",
            "youtube.googleapis.com",
            "www.youtube-nocookie.com"
        )

    @classmethod
    def is_bing(cls, domain: str) -> bool:
        return domain in ("bing.com", "www.bing.com")

    @classmethod
    def is_duckduckgo(cls, domain: str) -> bool:
        return domain in ("duckduckgo.com", "www.duckduckgo.com")
