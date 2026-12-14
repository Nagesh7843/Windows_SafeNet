from dataclasses import dataclass
from enum import Enum
import subprocess
import threading
import time
from typing import Callable, List, Optional


class MindResetPhase(str, Enum):
    QUOTE_NARRATION = "Today's Quote Narration"
    MEDITATION_INTRO = "Meditation Introduction"
    GUIDED_BREATHING = "Guided Breathing"
    SILENT_MEDITATION = "Silent Meditation"
    GOALS_NARRATION = "Five Personal Goals"
    FINAL_REFLECTION = "Final Reflection"


@dataclass(frozen=True)
class MindResetSnapshot:
    is_active: bool
    is_completed: bool
    remaining_seconds: int
    elapsed_seconds: int
    phase: MindResetPhase
    time_range_label: str
    progress_fraction: float


class MindResetPolicy:
    DURATION_SECONDS = 900  # 15 minutes exact
    DURATION_MS = 900_000

    QUOTE_SIGNATURE = "Take care, Nagesh Gaikwad"
    POST_QUOTE_SCRIPT = (
        "Take a deep breath. Remember your goals. You are in control of your next decision."
    )
    FINAL_REFLECTION_SCRIPT = (
        "You have remembered what matters to you. Your goals deserve your attention. Make your next decision consciously."
    )
    BREATHING_CUES = [
        "Sit comfortably and relax.",
        "Slowly breathe in.",
        "Gently breathe out.",
        "Relax your shoulders.",
        "Let your thoughts pass without judging them.",
        "Bring your attention back to the present moment.",
    ]

    @staticmethod
    def phase_for_elapsed(elapsed_seconds: int) -> tuple[MindResetPhase, str]:
        s = max(0, min(MindResetPolicy.DURATION_SECONDS, elapsed_seconds))
        if s < 60:
            return MindResetPhase.QUOTE_NARRATION, "00:00 – 01:00"
        if s < 180:
            return MindResetPhase.MEDITATION_INTRO, "01:00 – 03:00"
        if s < 480:
            return MindResetPhase.GUIDED_BREATHING, "03:00 – 08:00"
        if s < 660:
            return MindResetPhase.SILENT_MEDITATION, "08:00 – 11:00"
        if s < 840:
            return MindResetPhase.GOALS_NARRATION, "11:00 – 14:00"
        return MindResetPhase.FINAL_REFLECTION, "14:00 – 15:00"

    @staticmethod
    def evaluate(
        is_active: bool,
        wall_start_ms: int,
        wall_deadline_ms: int,
        mono_start_s: float,
        mono_deadline_s: float,
        wall_now_ms: Optional[int] = None,
        mono_now_s: Optional[float] = None,
        same_process_boot: bool = True
    ) -> MindResetSnapshot:
        if not is_active:
            return MindResetSnapshot(False, False, 0, 0, MindResetPhase.QUOTE_NARRATION, "00:00 – 01:00", 0.0)

        w_now = int(time.time() * 1000) if wall_now_ms is None else wall_now_ms
        m_now = time.monotonic() if mono_now_s is None else mono_now_s

        if same_process_boot and mono_deadline_s > mono_start_s and m_now >= mono_start_s:
            rem_ms = max(0, min(MindResetPolicy.DURATION_MS, int((mono_deadline_s - m_now) * 1000)))
        else:
            rem_ms = max(0, min(MindResetPolicy.DURATION_MS, wall_deadline_ms - w_now))

        rem_sec = max(0, min(MindResetPolicy.DURATION_SECONDS, (rem_ms + 999) // 1000))
        elapsed = MindResetPolicy.DURATION_SECONDS - rem_sec
        phase, label = MindResetPolicy.phase_for_elapsed(elapsed)
        return MindResetSnapshot(
            is_active=True,
            is_completed=(rem_ms <= 0),
            remaining_seconds=rem_sec,
            elapsed_seconds=elapsed,
            phase=phase,
            time_range_label=label,
            progress_fraction=elapsed / float(MindResetPolicy.DURATION_SECONDS)
        )

    @staticmethod
    def normalize_goals(raw: List[str]) -> List[str]:
        return [(raw[i].strip() if i < len(raw) and raw[i] else "") for i in range(5)]


class WindowsTtsNarrator:
    """
    Lightweight Windows System.Speech narrator running asynchronously on a background thread
    without external dependencies; respects pause, mute, and replay.
    """

    def __init__(self):
        self._proc: Optional[subprocess.Popen] = None
        self._lock = threading.Lock()
        self.muted = False
        self.paused = False

    def speak_async(self, text: str, on_done: Optional[Callable[[], None]] = None) -> None:
        if self.muted or self.paused or not text.strip():
            return

        self.stop()
        safe = text.replace("'", "''")
        ps = (
            "Add-Type -AssemblyName System.Speech; "
            "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
            "$s.Rate = -1; "
            f"$s.Speak('{safe}');"
        )

        def _worker():
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            try:
                with self._lock:
                    self._proc = subprocess.Popen(
                        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        creationflags=flags
                    )
                self._proc.wait()
            except Exception:
                pass
            finally:
                if on_done:
                    try:
                        on_done()
                    except Exception:
                        pass

        threading.Thread(target=_worker, daemon=True, name="SafeNet-WinTTS").start()

    def stop(self) -> None:
        with self._lock:
            if self._proc and self._proc.poll() is None:
                try:
                    self._proc.terminate()
                except Exception:
                    pass
            self._proc = None
