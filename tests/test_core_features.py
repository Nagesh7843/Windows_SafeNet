from datetime import datetime, timezone

from windows.core.daily_quotes import (
    ALL_QUOTES,
    get_quote_for_epoch_day,
    get_quote_by_number,
)
from windows.core.protection_heatmap import (
    SecurityEventTypes,
    HeatmapDayStatus,
    build_protection_heatmap,
)
from windows.core.mind_reset import (
    MindResetPhase,
    MindResetPolicy,
)


def test_daily_quotes_catalog_and_rotation():
    assert len(ALL_QUOTES) == 100
    q1 = get_quote_by_number(1)
    q100 = get_quote_by_number(100)
    assert q1.number == 1
    assert q100.number == 100
    assert q1.quote
    assert q1.lesson
    assert get_quote_for_epoch_day(0).number == 1
    assert get_quote_for_epoch_day(100).number == 1
    assert get_quote_for_epoch_day(99).number == 100


def test_protection_heatmap_distinguishes_events_and_no_fake_greens():
    # Empty event history must produce 0 protected days (no fake greens)
    now_dt = datetime(2026, 5, 10, 14, 0, tzinfo=timezone.utc)
    now_ms = int(now_dt.timestamp() * 1000)

    empty_summary = build_protection_heatmap([], is_protection_currently_enabled=False, window_days=10, now_ms=now_ms)
    assert empty_summary.protected_days_count == 0
    assert empty_summary.current_streak_days == 0
    assert all(c.status == HeatmapDayStatus.UNTRACKED for c in empty_summary.cells)

    day_ms = 86_400_000
    events = [
        {"timestamp": now_ms - 4 * day_ms, "event_type": SecurityEventTypes.PROTECTION_ENABLED},
        {"timestamp": now_ms - 1 * day_ms, "event_type": SecurityEventTypes.DISABLE_ATTEMPT},
    ]
    summary = build_protection_heatmap(events, is_protection_currently_enabled=True, window_days=10, now_ms=now_ms)
    statuses = [c.status for c in summary.cells]
    # Days -4, -3, -2 -> MAINTAINED, Day -1 -> AT_RISK (attempt), Day 0 -> MAINTAINED
    assert statuses[-5:] == [
        HeatmapDayStatus.MAINTAINED,
        HeatmapDayStatus.MAINTAINED,
        HeatmapDayStatus.MAINTAINED,
        HeatmapDayStatus.AT_RISK,
        HeatmapDayStatus.MAINTAINED,
    ]
    assert summary.current_streak_days == 1
    assert summary.longest_streak_days == 3
    assert summary.protected_days_count == 4


def test_mind_reset_phases_and_reboot_persistence():
    assert MindResetPolicy.phase_for_elapsed(0)[0] == MindResetPhase.QUOTE_NARRATION
    assert MindResetPolicy.phase_for_elapsed(60)[0] == MindResetPhase.MEDITATION_INTRO
    assert MindResetPolicy.phase_for_elapsed(180)[0] == MindResetPhase.GUIDED_BREATHING
    assert MindResetPolicy.phase_for_elapsed(480)[0] == MindResetPhase.SILENT_MEDITATION
    assert MindResetPolicy.phase_for_elapsed(660)[0] == MindResetPhase.GOALS_NARRATION
    assert MindResetPolicy.phase_for_elapsed(840)[0] == MindResetPhase.FINAL_REFLECTION

    # Simulate persisted timer after reboot (same_process_boot=False -> uses persisted wall deadline)
    start_wall = 1_700_000_000_000
    end_wall = start_wall + 900_000
    snap_mid = MindResetPolicy.evaluate(
        is_active=True,
        wall_start_ms=start_wall,
        wall_deadline_ms=end_wall,
        mono_start_s=500.0,
        mono_deadline_s=1400.0,
        wall_now_ms=start_wall + 300_000,
        mono_now_s=10.0,
        same_process_boot=False,
    )
    assert snap_mid.is_active is True
    assert snap_mid.is_completed is False
    assert snap_mid.remaining_seconds == 600
    assert snap_mid.phase == MindResetPhase.GUIDED_BREATHING

    # Completion after 15 minutes
    snap_done = MindResetPolicy.evaluate(
        is_active=True,
        wall_start_ms=start_wall,
        wall_deadline_ms=end_wall,
        mono_start_s=500.0,
        mono_deadline_s=1400.0,
        wall_now_ms=end_wall + 5_000,
        mono_now_s=20.0,
        same_process_boot=False,
    )
    assert snap_done.is_completed is True
    assert snap_done.remaining_seconds == 0
    assert MindResetPolicy.normalize_goals(["Read", "", "Exercise"]) == ["Read", "", "Exercise", "", ""]
