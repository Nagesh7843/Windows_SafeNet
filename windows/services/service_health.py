from enum import Enum
import time
from typing import Dict, Any, Optional


class ServiceHealthState(str, Enum):
    STARTING = "STARTING"
    PROTECTED = "PROTECTED"
    DEGRADED = "DEGRADED"
    RECOVERING = "RECOVERING"
    FAILED = "FAILED"


class ServiceHealthTracker:
    """
    Tracks SafeNet background service health, uptime, and diagnostics.
    """

    def __init__(self, service_name: str = "SafeNetWindowsService"):
        self.service_name = service_name
        self.state = ServiceHealthState.STARTING
        self.start_time = int(time.time() * 1000)
        self.last_heartbeat = self.start_time
        self.queries_processed = 0
        self.queries_blocked = 0
        self.active_adapter = "Auto"
        self.wfp_rules_active = True
        self.last_error: Optional[str] = None

    def set_state(self, state: ServiceHealthState, error_msg: Optional[str] = None) -> None:
        self.state = state
        self.last_heartbeat = int(time.time() * 1000)
        if error_msg:
            self.last_error = error_msg

    def heartbeat(self) -> None:
        self.last_heartbeat = int(time.time() * 1000)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "service_name": self.service_name,
            "status": self.state.value,
            "uptime_seconds": int((time.time() * 1000 - self.start_time) / 1000),
            "last_heartbeat": self.last_heartbeat,
            "queries_processed": self.queries_processed,
            "queries_blocked": self.queries_blocked,
            "active_adapter": self.active_adapter,
            "wfp_rules_active": self.wfp_rules_active,
            "last_error": self.last_error
        }
