from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from typing import Dict, Any, List, Optional


class SecurityEventTypes:
    PROTECTION_ENABLED = "PROTECTION_ENABLED"
    PROTECTION_DISABLED = "PROTECTION_DISABLED"
    DISABLE_ATTEMPT = "DISABLE_ATTEMPT"
    ANTI_UNINSTALL_TAMPER_BLOCKED = "ANTI_UNINSTALL_TAMPER_BLOCKED"
    MIND_RESET_COMPLETED = "MIND_RESET_COMPLETED"


class HeatmapDayStatus(str, Enum):
    MAINTAINED = "MAINTAINED"
    AT_RISK = "AT_RISK"
    UNTRACKED = "UNTRACKED"


@dataclass(frozen=True)
class HeatmapDayCell:
    day_index: int
    date_label: str
    status: HeatmapDayStatus
    reason: str


@dataclass(frozen=True)
class ProtectionStreakSummary:
    cells: List[HeatmapDayCell]
    current_streak_days: int
    longest_streak_days: int
    protected_days_count: int


def build_protection_heatmap(
    events: List[Dict[str, Any]],
    is_protection_currently_enabled: bool,
    window_days: int = 60,
    now_ms: Optional[int] = None
) -> ProtectionStreakSummary:
    total_days = max(1, window_days)
    now_dt = datetime.fromtimestamp((now_ms / 1000.0) if now_ms is not None else datetime.now().timestamp())
    today_start = now_dt.replace(hour=0, minute=0, second=0, microsecond=0)
    window_start = today_start - timedelta(days=total_days - 1)
    window_start_ms = int(window_start.timestamp() * 1000)

    sorted_events = sorted(events, key=lambda e: int(e.get("timestamp", 0)))

    state_prior = False
    cursor = 0
    while cursor < len(sorted_events) and int(sorted_events[cursor].get("timestamp", 0)) < window_start_ms:
        etype = sorted_events[cursor].get("event_type", "")
        if etype == SecurityEventTypes.PROTECTION_ENABLED:
            state_prior = True
        elif etype == SecurityEventTypes.PROTECTION_DISABLED:
            state_prior = False
        cursor += 1

    cells: List[HeatmapDayCell] = []
    enabled_at_day_start = state_prior

    for i in range(total_days):
        day_start = window_start + timedelta(days=i)
        day_end = day_start + timedelta(days=1)
        day_end_ms = int(day_end.timestamp() * 1000)
        is_today = (day_start == today_start)

        had_disable = False
        had_attempt = False
        had_enable_today = False
        enabled_at_day_end = enabled_at_day_start

        while cursor < len(sorted_events) and int(sorted_events[cursor].get("timestamp", 0)) < day_end_ms:
            etype = sorted_events[cursor].get("event_type", "")
            if etype == SecurityEventTypes.PROTECTION_ENABLED:
                had_enable_today = True
                enabled_at_day_end = True
            elif etype == SecurityEventTypes.PROTECTION_DISABLED:
                had_disable = True
                enabled_at_day_end = False
            elif etype in (SecurityEventTypes.DISABLE_ATTEMPT, SecurityEventTypes.ANTI_UNINSTALL_TAMPER_BLOCKED):
                had_attempt = True
            cursor += 1

        if is_today and not had_disable and is_protection_currently_enabled and not enabled_at_day_start and not had_enable_today:
            enabled_at_day_end = True

        if had_disable and had_attempt:
            status, reason = HeatmapDayStatus.AT_RISK, "Protection disabled & disable attempt recorded"
        elif had_disable:
            status, reason = HeatmapDayStatus.AT_RISK, "Protection was disabled"
        elif had_attempt:
            status, reason = HeatmapDayStatus.AT_RISK, "Attempt to disable protection recorded"
        elif enabled_at_day_start or (had_enable_today and enabled_at_day_end) or (is_today and is_protection_currently_enabled):
            status, reason = HeatmapDayStatus.MAINTAINED, "Protection maintained"
        else:
            status, reason = HeatmapDayStatus.UNTRACKED, "No protection data recorded"

        cells.append(
            HeatmapDayCell(
                day_index=i,
                date_label=day_start.strftime("%b %d, %Y"),
                status=status,
                reason=reason
            )
        )
        enabled_at_day_start = enabled_at_day_end

    protected_days = 0
    longest = 0
    running = 0
    for c in cells:
        if c.status == HeatmapDayStatus.MAINTAINED:
            protected_days += 1
            running += 1
            if running > longest:
                longest = running
        else:
            running = 0

    current_streak = 0
    idx = len(cells) - 1
    if idx >= 0 and cells[idx].status == HeatmapDayStatus.UNTRACKED:
        idx -= 1
    while idx >= 0 and cells[idx].status == HeatmapDayStatus.MAINTAINED:
        current_streak += 1
        idx -= 1

    return ProtectionStreakSummary(
        cells=cells,
        current_streak_days=current_streak,
        longest_streak_days=longest,
        protected_days_count=protected_days
    )
