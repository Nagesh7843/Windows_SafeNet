import time
from datetime import date
from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QProgressBar, QLineEdit, QMessageBox
)

from ...core.daily_quotes import get_quote_for_epoch_day
from ...core.mind_reset import MindResetPhase, MindResetPolicy, WindowsTtsNarrator
from ...core.protection_heatmap import SecurityEventTypes
from ...security.dns_engine.models import SecurityEvent


class MindResetDialog(QDialog):
    """
    Full 15-Minute Mind Reset & Guided Meditation modal for SafeNet Windows.
    Permanent Protection Mode: never disables DNS, firewall, or SafeNet protection.
    """

    def __init__(self, db, parent=None):
        super().__init__(parent)
        self.db = db
        self.setWindowTitle("SafeNet — 15-Minute Mind Reset")
        self.setMinimumSize(680, 620)
        self.setModal(True)

        self.mono_start = time.monotonic()
        self.mono_deadline = self.mono_start + MindResetPolicy.DURATION_SECONDS
        state = self.db.get_mind_reset_state()
        if not state.get("is_active"):
            state = self.db.start_mind_reset()
        else:
            rem_wall = max(0, (state["wall_deadline_ms"] - int(time.time() * 1000)) / 1000.0)
            self.mono_deadline = self.mono_start + rem_wall
            self.mono_start = self.mono_deadline - MindResetPolicy.DURATION_SECONDS

        self.wall_start_ms = state["wall_start_ms"]
        self.wall_deadline_ms = state["wall_deadline_ms"]

        epoch_day = date.today().toordinal() - date(1970, 1, 1).toordinal()
        self.today_quote = get_quote_for_epoch_day(epoch_day)
        self.narrator = WindowsTtsNarrator()
        self._last_phase = None
        self._is_completed = False

        self._init_ui()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self._on_tick)
        self.timer.start(500)
        self._on_tick()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 22)
        layout.setSpacing(14)

        header = QFrame()
        header.setObjectName("Card")
        h_layout = QHBoxLayout(header)
        lbl_prot = QLabel("Protection Active · Your device stays protected")
        lbl_prot.setStyleSheet("color: #16A34A; font-weight: 700;")
        self.lbl_phase_range = QLabel("00:00 – 01:00")
        self.lbl_phase_range.setStyleSheet("color: #007AFF; font-weight: 600;")
        h_layout.addWidget(lbl_prot)
        h_layout.addStretch()
        h_layout.addWidget(self.lbl_phase_range)
        layout.addWidget(header)

        timer_card = QFrame()
        timer_card.setObjectName("CardElevated")
        t_layout = QVBoxLayout(timer_card)
        t_layout.setAlignment(Qt.AlignCenter)

        self.lbl_countdown = QLabel("15:00")
        self.lbl_countdown.setStyleSheet("font-size: 38px; font-weight: 700; color: #0A1220;")
        self.lbl_countdown.setAlignment(Qt.AlignCenter)
        self.lbl_phase_title = QLabel("Today's Quote Narration")
        self.lbl_phase_title.setStyleSheet("font-size: 16px; font-weight: 600; color: #007AFF;")
        self.lbl_phase_title.setAlignment(Qt.AlignCenter)

        self.progress = QProgressBar()
        self.progress.setRange(0, MindResetPolicy.DURATION_SECONDS)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(8)

        ctrl_row = QHBoxLayout()
        self.btn_pause = QPushButton("Pause Voice")
        self.btn_pause.setObjectName("SecondaryButton")
        self.btn_pause.clicked.connect(self._toggle_pause)
        self.btn_replay = QPushButton("Replay")
        self.btn_replay.setObjectName("SecondaryButton")
        self.btn_replay.clicked.connect(self._replay_phase)
        self.btn_mute = QPushButton("Mute")
        self.btn_mute.setObjectName("SecondaryButton")
        self.btn_mute.clicked.connect(self._toggle_mute)
        ctrl_row.addWidget(self.btn_pause)
        ctrl_row.addWidget(self.btn_replay)
        ctrl_row.addWidget(self.btn_mute)

        t_layout.addWidget(self.lbl_countdown)
        t_layout.addWidget(self.lbl_phase_title)
        t_layout.addWidget(self.progress)
        t_layout.addLayout(ctrl_row)
        layout.addWidget(timer_card)

        self.content_card = QFrame()
        self.content_card.setObjectName("Card")
        c_layout = QVBoxLayout(self.content_card)
        self.lbl_body_title = QLabel("ESCAPE THE PORN TRAP")
        self.lbl_body_title.setAlignment(Qt.AlignCenter)
        self.lbl_body_title.setStyleSheet("font-weight: 700; letter-spacing: 1px; color: #007AFF;")
        self.lbl_body_main = QLabel(f'"{self.today_quote.quote}"')
        self.lbl_body_main.setWordWrap(True)
        self.lbl_body_main.setAlignment(Qt.AlignCenter)
        self.lbl_body_main.setStyleSheet("font-size: 16px; font-weight: 700; color: #0A1220;")
        self.lbl_body_sub = QLabel(self.today_quote.lesson)
        self.lbl_body_sub.setWordWrap(True)
        self.lbl_body_sub.setAlignment(Qt.AlignCenter)
        self.lbl_body_sub.setStyleSheet("font-size: 13px; color: #3E4B5E;")
        self.lbl_signature = QLabel(f"— {MindResetPolicy.QUOTE_SIGNATURE}")
        self.lbl_signature.setAlignment(Qt.AlignRight)
        self.lbl_signature.setStyleSheet("font-style: italic; color: #52627A;")

        c_layout.addWidget(self.lbl_body_title)
        c_layout.addWidget(self.lbl_body_main)
        c_layout.addWidget(self.lbl_body_sub)
        c_layout.addWidget(self.lbl_signature)
        layout.addWidget(self.content_card)

        # Five Personal Goals Quick View / Editor
        goals_card = QFrame()
        goals_card.setObjectName("Card")
        g_layout = QVBoxLayout(goals_card)
        g_title = QLabel("My 5 Personal Goals")
        g_title.setObjectName("CardTitle")
        g_layout.addWidget(g_title)

        goals = self.db.get_personal_goals()
        self.goal_inputs = []
        for idx in range(5):
            inp = QLineEdit(goals[idx])
            inp.setPlaceholderText(f"Personal Goal {idx + 1}")
            self.goal_inputs.append(inp)
            g_layout.addWidget(inp)

        btn_save_goals = QPushButton("Save 5 Goals")
        btn_save_goals.setObjectName("SecondaryButton")
        btn_save_goals.clicked.connect(self._save_goals)
        g_layout.addWidget(btn_save_goals)
        layout.addWidget(goals_card)

        self.btn_return = QPushButton("Return to Protected Dashboard")
        self.btn_return.setObjectName("PrimaryButton")
        self.btn_return.setVisible(False)
        self.btn_return.clicked.connect(self._finish_session)
        layout.addWidget(self.btn_return)

    def _save_goals(self):
        vals = [inp.text() for inp in self.goal_inputs]
        self.db.save_personal_goals(vals)
        QMessageBox.information(self, "Saved", "Your personal goals have been saved.")

    def _on_tick(self):
        snap = MindResetPolicy.evaluate(
            is_active=True,
            wall_start_ms=self.wall_start_ms,
            wall_deadline_ms=self.wall_deadline_ms,
            mono_start_s=self.mono_start,
            mono_deadline_s=self.mono_deadline,
        )
        mins, secs = divmod(snap.remaining_seconds, 60)
        self.lbl_countdown.setText(f"{mins:02d}:{secs:02d}")
        self.lbl_phase_title.setText(snap.phase.value)
        self.lbl_phase_range.setText(snap.time_range_label)
        self.progress.setValue(snap.elapsed_seconds)
        self._is_completed = snap.is_completed

        if snap.phase != self._last_phase:
            self._last_phase = snap.phase
            self._update_phase_content(snap.phase)
            self._speak_for_phase(snap.phase)

        if snap.is_completed:
            self.btn_return.setVisible(True)

    def _update_phase_content(self, phase: MindResetPhase):
        if phase == MindResetPhase.QUOTE_NARRATION:
            self.lbl_body_title.setText("TODAY'S REMINDER")
            self.lbl_body_main.setText(f'"{self.today_quote.quote}"')
            self.lbl_body_sub.setText(self.today_quote.lesson)
            self.lbl_signature.setVisible(True)
        elif phase in (MindResetPhase.MEDITATION_INTRO, MindResetPhase.GUIDED_BREATHING):
            self.lbl_body_title.setText("GUIDED BREATHING")
            self.lbl_body_main.setText("Slowly breathe in... Gently breathe out.")
            self.lbl_body_sub.setText("Sit comfortably, relax your shoulders, and bring your attention back to the present moment.")
            self.lbl_signature.setVisible(False)
        elif phase == MindResetPhase.SILENT_MEDITATION:
            self.lbl_body_title.setText("SILENT MEDITATION")
            self.lbl_body_main.setText("Quiet Awareness")
            self.lbl_body_sub.setText("Let urges come and go without acting on them.")
            self.lbl_signature.setVisible(False)
        elif phase == MindResetPhase.GOALS_NARRATION:
            self.lbl_body_title.setText("FIVE PERSONAL GOALS")
            self.lbl_body_main.setText("Remember what matters to you.")
            goals = [g for g in self.db.get_personal_goals() if g.strip()]
            self.lbl_body_sub.setText("\n".join(f"{i + 1}. {g}" for i, g in enumerate(goals)) or "Add your 5 personal goals below.")
            self.lbl_signature.setVisible(False)
        else:
            self.lbl_body_title.setText("FINAL REFLECTION")
            self.lbl_body_main.setText(MindResetPolicy.FINAL_REFLECTION_SCRIPT)
            self.lbl_body_sub.setText(f'Protection Status: ACTIVE · "{self.today_quote.quote}"')
            self.lbl_signature.setVisible(True)

    def _speak_for_phase(self, phase: MindResetPhase):
        if phase == MindResetPhase.QUOTE_NARRATION:
            self.narrator.speak_async(f"{self.today_quote.quote} {self.today_quote.lesson} {MindResetPolicy.POST_QUOTE_SCRIPT}")
        elif phase == MindResetPhase.MEDITATION_INTRO:
            self.narrator.speak_async("Sit comfortably and relax. Relax your shoulders. Bring your attention back to the present moment.")
        elif phase == MindResetPhase.GUIDED_BREATHING:
            self.narrator.speak_async(" ".join(MindResetPolicy.BREATHING_CUES))
        elif phase == MindResetPhase.SILENT_MEDITATION:
            self.narrator.stop()
        elif phase == MindResetPhase.GOALS_NARRATION:
            goals = [g.strip() for g in self.db.get_personal_goals() if g.strip()]
            if goals:
                spoken = " ".join(f"Goal {i + 1}. {g}." for i, g in enumerate(goals))
                self.narrator.speak_async(f"Remember your five personal goals. {spoken}")
        elif phase == MindResetPhase.FINAL_REFLECTION:
            self.narrator.speak_async(MindResetPolicy.FINAL_REFLECTION_SCRIPT)

    def _toggle_pause(self):
        self.narrator.paused = not self.narrator.paused
        if self.narrator.paused:
            self.narrator.stop()
            self.btn_pause.setText("Resume Voice")
        else:
            self.btn_pause.setText("Pause Voice")
            if self._last_phase:
                self._speak_for_phase(self._last_phase)

    def _replay_phase(self):
        self.narrator.paused = False
        self.btn_pause.setText("Pause Voice")
        if self._last_phase:
            self._speak_for_phase(self._last_phase)

    def _toggle_mute(self):
        self.narrator.muted = not self.narrator.muted
        if self.narrator.muted:
            self.narrator.stop()
            self.btn_mute.setText("Unmute")
        else:
            self.btn_mute.setText("Mute")

    def _finish_session(self):
        if not self._is_completed:
            return
        self.narrator.stop()
        self.timer.stop()
        self.db.clear_mind_reset_state()
        self.db.record_security_event(
            SecurityEvent(
                timestamp=int(time.time() * 1000),
                severity="INFO",
                event_type=SecurityEventTypes.MIND_RESET_COMPLETED,
                description="15-minute Windows Mind Reset completed; protection kept active"
            )
        )
        self.accept()

    def reject(self):
        # Cannot bypass the 15-minute cooldown by pressing Escape or closing the dialog
        if self._is_completed:
            self._finish_session()

    def closeEvent(self, event):
        if self._is_completed:
            super().closeEvent(event)
        else:
            event.ignore()
