from enum import Enum
from dataclasses import dataclass, field
import time
from typing import Optional


class DomainCategory(str, Enum):
    ADULT = "adult"
    PORNOGRAPHY = "pornography"
    EXPLICIT_SEXUAL = "explicit_sexual"
    GAMBLING = "gambling"
    MALWARE = "malware"
    PHISHING = "phishing"
    MALICIOUS_REDIRECTS = "redirects"
    CUSTOM_BLOCKED = "custom_blocked"
    CUSTOM_ALLOWED = "custom_allowed"

    @property
    def title(self) -> str:
        titles = {
            self.ADULT: "Adult Websites",
            self.PORNOGRAPHY: "Pornography",
            self.EXPLICIT_SEXUAL: "Explicit Content",
            self.GAMBLING: "Gambling & Betting",
            self.MALWARE: "Malware & Trojans",
            self.PHISHING: "Phishing & Fraud",
            self.MALICIOUS_REDIRECTS: "Malicious Redirects",
            self.CUSTOM_BLOCKED: "Custom Blocked",
            self.CUSTOM_ALLOWED: "Custom Allowed"
        }
        return titles.get(self, self.value)

    @property
    def default_enabled(self) -> bool:
        return self != self.CUSTOM_ALLOWED


class FilterAction(str, Enum):
    BLOCK_SINKHOLE = "BLOCK_SINKHOLE"  # 0.0.0.0 or ::
    BLOCK_NXDOMAIN = "BLOCK_NXDOMAIN"  # RCODE 3
    ALLOW = "ALLOW"
    REWRITE_SAFESEARCH = "REWRITE_SAFESEARCH"


@dataclass
class DomainRule:
    domain: str
    category: DomainCategory
    source: str = "BUILTIN"


@dataclass
class DomainEvaluationResult:
    domain: str
    action: FilterAction
    matched_category: Optional[DomainCategory] = None
    is_safesearch_rewrite: bool = False
    rewritten_ip: Optional[str] = None


@dataclass
class BlockEvent:
    domain: str
    category: DomainCategory
    action_taken: str
    timestamp: int = field(default_factory=lambda: int(time.time() * 1000))
    id: int = 0
    process_name: Optional[str] = None
    process_id: Optional[int] = None


@dataclass
class SecurityEvent:
    severity: str  # INFO, WARNING, CRITICAL
    event_type: str
    description: str
    timestamp: int = field(default_factory=lambda: int(time.time() * 1000))
    id: int = 0
