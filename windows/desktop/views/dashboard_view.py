from datetime import date
import ctypes
import datetime
from pathlib import Path
import sys
import time
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QFrame,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QScrollArea, QInputDialog, QLineEdit, QMessageBox
)
from PySide6.QtCore import Qt, QTimer

from ...__version__ import __version__
from ...core.daily_quotes import get_quote_for_epoch_day
from ...core.protection_heatmap import (
    HeatmapDayStatus, SecurityEventTypes, build_protection_heatmap
)
from ...security.browser_control.browser_policy_manager import WindowsBrowserPolicyManager
from ...security.dns_engine.models import SecurityEvent
from ...security.network_monitor.dns_configurator import DnsConfigurator
from ...storage.database.db_manager import DatabaseManager
from ...storage.encryption.dpapi_helper import DpapiHelper
from .mind_reset_dialog import MindResetDialog


class DashboardView(QWidget):
    """
    Home View (SafeNet Windows Liquid Glass):
    - Hero SafeNet / DNS / NSFW Guard / Browser Guard status grid
    - Daily Motivational Quote ('ESCAPE THE PORN TRAP') above Protection Streak
    - Horizontally scrollable single-line Protection Streak heatmap
    - 15-Minute Mind Reset trigger under Permanent Protection Mode
    - Live Windows DNS & security interception feed
    """

    def __init__(self, ipc_client, db: DatabaseManager = None):
        super().__init__()
        self.ipc = ipc_client
        self.db = db or DatabaseManager()
        self.dns_cfg = DnsConfigurator()
        self.browser_mgr = WindowsBrowserPolicyManager()
        self._init_ui()

    def _init_ui(self):
        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(24, 20, 24, 24)
        layout.setSpacing(14)

        # Header Row 1: Title & Live Status Pill
        header_layout = QHBoxLayout()
        title_box = QVBoxLayout()
        self.title_label = QLabel("Security Overview")
        self.title_label.setObjectName("PageTitle")
        self.subtitle_label = QLabel("Real-time web filtering and network protection")
        self.subtitle_label.setObjectName("PageSubtitle")
        self.subtitle_label.setWordWrap(True)
        title_box.addWidget(self.title_label)
        title_box.addWidget(self.subtitle_label)
        header_layout.addLayout(title_box, 1)

        self.status_badge = QLabel("PAUSED")
        self.status_badge.setObjectName("BadgeWarning")
        header_layout.addWidget(self.status_badge)
        layout.addLayout(header_layout)

        # Header Row 2: Action Controls (fits cleanly at all window widths)
        actions_layout = QHBoxLayout()
        actions_layout.setSpacing(10)

        self.btn_enable_protection = QPushButton("Enable Protection")
        self.btn_enable_protection.setObjectName("PrimaryButton")
        self.btn_enable_protection.clicked.connect(self._on_enable_protection)
        actions_layout.addWidget(self.btn_enable_protection)

        self.btn_test_blocker = QPushButton("Verify Protection")
        self.btn_test_blocker.setObjectName("SecondaryButton")
        self.btn_test_blocker.clicked.connect(self._on_test_blocker)
        actions_layout.addWidget(self.btn_test_blocker)

        self.btn_verify_net = QPushButton("Check Network")
        self.btn_verify_net.setObjectName("SecondaryButton")
        self.btn_verify_net.clicked.connect(self._on_verify_adapter_safety)
        actions_layout.addWidget(self.btn_verify_net)

        actions_layout.addStretch()

        self.btn_deactivate = QPushButton("Deactivate Protection")
        self.btn_deactivate.setObjectName("DangerButton")
        self.btn_deactivate.clicked.connect(self._on_mind_reset_trigger)
        actions_layout.addWidget(self.btn_deactivate)
        layout.addLayout(actions_layout)

        # Hero 2x2 SafeNet Status Grid
        hero_grid = QGridLayout()
        hero_grid.setSpacing(14)
        self.tile_safenet, self.val_safenet, self.dot_safenet = self._create_hero_tile("Security", "Protection Paused", False)
        self.tile_dns, self.val_dns, self.dot_dns = self._create_hero_tile("Network Status", "Standard Network", False)
        self.tile_nsfw, self.val_nsfw, self.dot_nsfw = self._create_hero_tile("Blocked Content", "Adult Filter Ready", True)
        self.tile_browser, self.val_browser, self.dot_browser = self._create_hero_tile("Browsers", "Checking Protection", True)
        hero_grid.addWidget(self.tile_safenet, 0, 0)
        hero_grid.addWidget(self.tile_dns, 0, 1)
        hero_grid.addWidget(self.tile_nsfw, 1, 0)
        hero_grid.addWidget(self.tile_browser, 1, 1)
        layout.addLayout(hero_grid)

        # Compact Metric Pills Row
        stats_layout = QHBoxLayout()
        stats_layout.setSpacing(14)
        self.card_queries, self.val_queries = self._create_stat_card("REQUESTS CHECKED", "0")
        self.card_blocked, self.val_blocked = self._create_stat_card("BLOCKED CONTENT", "0")
        self.card_adult, self.val_adult = self._create_stat_card("ADULT BLOCKED", "0")
        self.card_uptime, self.val_uptime = self._create_stat_card("ACTIVE TIME", "0m")
        stats_layout.addWidget(self.card_queries)
        stats_layout.addWidget(self.card_blocked)
        stats_layout.addWidget(self.card_adult)
        stats_layout.addWidget(self.card_uptime)
        layout.addLayout(stats_layout)

        # Daily Quote Card (directly above Protection Streak, clean readable format)
        epoch_day = date.today().toordinal() - date(1970, 1, 1).toordinal()
        today_quote = get_quote_for_epoch_day(epoch_day)

        quote_eyebrow = QLabel("DAILY QUOTE")
        quote_eyebrow.setObjectName("SectionEyebrow")
        layout.addWidget(quote_eyebrow)

        quote_card = QFrame()
        quote_card.setObjectName("Card")
        q_layout = QVBoxLayout(quote_card)
        q_layout.setSpacing(8)

        lbl_q_hdr = QLabel("ESCAPE THE PORN TRAP")
        lbl_q_hdr.setAlignment(Qt.AlignCenter)
        lbl_q_hdr.setStyleSheet("color: #0A1220; font-size: 12px; font-weight: 700; letter-spacing: 1px;")
        lbl_q_text = QLabel(f'"{today_quote.quote}"')
        lbl_q_text.setWordWrap(True)
        lbl_q_text.setAlignment(Qt.AlignCenter)
        lbl_q_text.setStyleSheet("color: #0A1220; font-size: 17px; font-weight: 700;")
        lbl_q_lesson = QLabel(today_quote.lesson)
        lbl_q_lesson.setWordWrap(True)
        lbl_q_lesson.setAlignment(Qt.AlignCenter)
        lbl_q_lesson.setStyleSheet("color: #3E4B5E; font-size: 13px; line-height: 1.4;")
        div = QFrame()
        div.setFrameShape(QFrame.HLine)
        div.setStyleSheet("color: rgba(30, 41, 59, 0.14);")
        lbl_sig = QLabel("— Regards, Nagesh Gaikwad")
        lbl_sig.setAlignment(Qt.AlignRight)
        lbl_sig.setStyleSheet("color: #52627A; font-style: italic; font-size: 12px;")

        q_layout.addWidget(lbl_q_hdr)
        q_layout.addWidget(lbl_q_text)
        q_layout.addWidget(lbl_q_lesson)
        q_layout.addWidget(div)
        q_layout.addWidget(lbl_sig)
        layout.addWidget(quote_card)

        # Single-line Horizontally Scrollable Protection Streak Heatmap Card
        streak_eyebrow = QLabel("PROTECTION STREAK")
        streak_eyebrow.setObjectName("SectionEyebrow")
        layout.addWidget(streak_eyebrow)

        streak_card = QFrame()
        streak_card.setObjectName("Card")
        s_layout = QVBoxLayout(streak_card)
        s_layout.setSpacing(10)

        s_hdr = QHBoxLayout()
        s_title = QLabel("Protection Streak")
        s_title.setObjectName("CardTitle")
        self.lbl_streak_badge = QLabel("0 days")
        self.lbl_streak_badge.setStyleSheet("color: #16A34A; font-weight: 700; font-size: 13px;")
        s_hdr.addWidget(s_title)
        s_hdr.addStretch()
        s_hdr.addWidget(self.lbl_streak_badge)
        s_layout.addLayout(s_hdr)

        self.heatmap_scroll = QScrollArea()
        self.heatmap_scroll.setWidgetResizable(True)
        self.heatmap_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.heatmap_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.heatmap_scroll.setFixedHeight(34)

        self.heatmap_container = QWidget()
        self.heatmap_row = QHBoxLayout(self.heatmap_container)
        self.heatmap_row.setContentsMargins(0, 2, 0, 2)
        self.heatmap_row.setSpacing(4)
        self.heatmap_scroll.setWidget(self.heatmap_container)
        s_layout.addWidget(self.heatmap_scroll)

        self.lbl_heatmap_selected = QLabel("Click any day square to inspect date and protection status")
        self.lbl_heatmap_selected.setStyleSheet("color: #52627A; font-size: 12px;")
        s_layout.addWidget(self.lbl_heatmap_selected)

        legend_row = QHBoxLayout()
        legend_row.setSpacing(14)
        lbl_g = QLabel("● Protection maintained")
        lbl_g.setStyleSheet("color: #16A34A; font-size: 11px; font-weight: 600;")
        lbl_r = QLabel("● Protection at risk")
        lbl_r.setStyleSheet("color: #EF4444; font-size: 11px; font-weight: 600;")
        self.lbl_streak_stats = QLabel("Current: 0d   Longest: 0d   Protected: 0d")
        self.lbl_streak_stats.setStyleSheet("color: #3E4B5E; font-size: 12px; font-weight: 600;")
        legend_row.addWidget(lbl_g)
        legend_row.addWidget(lbl_r)
        legend_row.addStretch()
        legend_row.addWidget(self.lbl_streak_stats)
        s_layout.addLayout(legend_row)
        layout.addWidget(streak_card)

        # Recent Blocked Events Table
        events_card = QFrame()
        events_card.setObjectName("Card")
        events_layout = QVBoxLayout(events_card)
        events_layout.setSpacing(12)

        events_header = QHBoxLayout()
        events_title = QLabel("Protection History")
        events_title.setObjectName("CardTitle")
        events_header.addWidget(events_title)
        events_header.addStretch()

        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.setObjectName("SecondaryButton")
        self.btn_refresh.clicked.connect(self.refresh_data)
        events_header.addWidget(self.btn_refresh)
        events_layout.addLayout(events_header)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["WEBSITE", "CATEGORY", "STATUS", "TIME"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table.verticalHeader().setVisible(False)
        self.table.setMinimumHeight(180)
        events_layout.addWidget(self.table)

        layout.addWidget(events_card)
        layout.addStretch()

        scroll.setWidget(container)
        outer_layout.addWidget(scroll)
        self._refresh_heatmap()

    def _create_hero_tile(self, title: str, subtitle: str, active: bool):
        card = QFrame()
        card.setObjectName("Card")
        v = QVBoxLayout(card)
        v.setSpacing(6)
        top = QHBoxLayout()
        lbl_t = QLabel(title)
        lbl_t.setStyleSheet("color: #3B4960; font-size: 13px; font-weight: 600;")
        dot = QLabel("●")
        dot.setStyleSheet("color: #16A34A; font-size: 14px;" if active else "color: #F59E0B; font-size: 14px;")
        top.addWidget(lbl_t)
        top.addStretch()
        top.addWidget(dot)
        lbl_v = QLabel(subtitle)
        lbl_v.setStyleSheet("color: #0A1220; font-size: 15px; font-weight: 700;")
        v.addLayout(top)
        v.addWidget(lbl_v)
        return card, lbl_v, dot

    def _on_enable_protection(self):
        if self.ipc.is_service_online():
            self._on_test_blocker()
            return

        try:
            if getattr(sys, "frozen", False):
                exe_path = sys.executable
                params = "--service --install-boot"
                work_dir = str(Path(sys.executable).resolve().parent)
            else:
                exe_path = sys.executable.replace("python.exe", "pythonw.exe")
                if not Path(exe_path).exists():
                    exe_path = sys.executable
                work_dir = str(Path(__file__).resolve().parent.parent.parent.parent)
                params = f'"{Path(work_dir) / "run.py"}" --service --install-boot'

            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe_path, params, work_dir, 0)
            if rc <= 32:
                QMessageBox.warning(
                    self,
                    "Administrator Permission Needed",
                    "SafeNet needs administrator permission to enable system-wide filtering.\n"
                    "Your current network settings were not changed."
                )
                return

            self.btn_enable_protection.setEnabled(False)
            self.btn_enable_protection.setText("Starting...")
            self._poll_service_attempts = 0
            QTimer.singleShot(500, self._poll_service_startup)
        except Exception:
            QMessageBox.warning(
                self,
                "Could Not Start Protection",
                "SafeNet could not start protection automatically. Please open SafeNet as administrator or repair network settings in Settings."
            )

    def _poll_service_startup(self):
        self._poll_service_attempts = getattr(self, "_poll_service_attempts", 0) + 1
        if self.ipc.is_service_online():
            self.btn_enable_protection.setEnabled(True)
            self.btn_enable_protection.setText("Protection Active")
            self.refresh_data()
            QMessageBox.information(
                self,
                "Protection Active",
                "SafeNet protection is now active and set to start silently whenever Windows boots.\n"
                "You will not need to reopen this window after restarting."
            )
            return

        if self._poll_service_attempts < 24:
            QTimer.singleShot(500, self._poll_service_startup)
        else:
            self.btn_enable_protection.setEnabled(True)
            self.btn_enable_protection.setText("Enable Protection")
            self.refresh_data()
            QMessageBox.information(
                self,
                "Protection Paused",
                "Protection was not started. Approve the Windows permission prompt and try again."
            )

    def _on_test_blocker(self):
        if not self.ipc.is_service_online():
            QMessageBox.information(
                self,
                "Protection Paused",
                "Click 'Enable Protection' first to start web filtering."
            )
            return
        res = self.ipc.test_blocker()
        if not res or res.get("status") != "OK":
            QMessageBox.warning(self, "Verification Unavailable", "Unable to check protection status right now. Try clicking Enable Protection again.")
            return
        adult_ok = "Blocked" if res.get("adult_action") == "BLOCK_SINKHOLE" else "Checked"
        safe_ok = "Active" if res.get("safesearch_action") == "REWRITE_SAFESEARCH" else "Standard"
        QMessageBox.information(
            self,
            "Protection Verification",
            f"Protection Service: {'Healthy' if res.get('proxy_healthy') else 'Needs Attention'}\n"
            f"Network Filtering: {'Active' if res.get('dns_active_on_adapter') else 'Paused'}\n"
            f"Adult Content Filter: {adult_ok}\n"
            f"SafeSearch Enforcement: {safe_ok}"
        )

    def _on_verify_adapter_safety(self):
        adapters = self.dns_cfg.get_active_adapters()
        names = ", ".join(a.get("Name", "") for a in adapters if a.get("Name")) or "None detected"
        dns_locked = self.dns_cfg.is_safenet_dns_active()
        QMessageBox.information(
            self,
            "Network Status",
            f"Active Connections: {names}\n"
            f"SafeNet Network Filtering: {'Network Protected' if dns_locked else 'Standard Network (Unchanged)'}\n\n"
            "Your internet connection settings remain safe."
        )

    def _on_mind_reset_trigger(self):
        stored_hash = self.db.get_passcode_hash()
        if not stored_hash:
            QMessageBox.information(
                self,
                "Security Passcode Required",
                "Please set a Security Passcode in Settings before triggering Lock Mode Mind Reset."
            )
            return

        pin, ok = QInputDialog.getText(
            self,
            "Enter Security PIN",
            "Verify your Security Passcode to start the 15-minute Mind Reset (Permanent Protection remains active):",
            QLineEdit.Password
        )
        if not ok:
            return

        if DpapiHelper.verify_passcode(pin.strip(), stored_hash):
            self.db.record_security_event(
                SecurityEvent(
                    timestamp=int(time.time() * 1000),
                    severity="WARNING",
                    event_type=SecurityEventTypes.DISABLE_ATTEMPT,
                    description="Verified PIN entered for 15-minute Mind Reset (Permanent Protection active)"
                )
            )
            self._refresh_heatmap()
            dlg = MindResetDialog(self.db, self)
            dlg.exec()
            self._refresh_heatmap()
        else:
            self.db.record_security_event(
                SecurityEvent(
                    timestamp=int(time.time() * 1000),
                    severity="WARNING",
                    event_type=SecurityEventTypes.DISABLE_ATTEMPT,
                    description="Incorrect PIN entered on Windows dashboard"
                )
            )
            self._refresh_heatmap()
            QMessageBox.warning(self, "Incorrect Passcode", "The entered Security Passcode is incorrect.")

    def _refresh_heatmap(self):
        while self.heatmap_row.count():
            item = self.heatmap_row.takeAt(0)
            w = item.widget()
            if w:
                w.deleteLater()

        since_ms = int(time.time() * 1000) - (60 * 86400 * 1000)
        events = self.db.get_security_events_since(since_ms)
        summary = build_protection_heatmap(events, is_protection_currently_enabled=True)

        self.lbl_streak_badge.setText(f"{summary.current_streak_days} {'day' if summary.current_streak_days == 1 else 'days'}")
        self.lbl_streak_stats.setText(
            f"Current: {summary.current_streak_days}d   Longest: {summary.longest_streak_days}d   Protected: {summary.protected_days_count}d"
        )

        for cell in summary.cells:
            btn = QPushButton()
            btn.setFixedSize(16, 16)
            btn.setToolTip(f"{cell.date_label} · {cell.reason}")
            if cell.status == HeatmapDayStatus.MAINTAINED:
                color = "#16A34A"
            elif cell.status == HeatmapDayStatus.AT_RISK:
                color = "#EF4444"
            else:
                color = "#DCE1E7"
            btn.setStyleSheet(f"background-color: {color}; border: none; border-radius: 4px; padding: 0;")
            btn.clicked.connect(
                lambda _, c=cell: self.lbl_heatmap_selected.setText(f"{c.date_label} · {c.reason}")
            )
            self.heatmap_row.addWidget(btn)

        self.heatmap_row.addStretch()

    def _create_stat_card(self, label: str, init_val: str):
        card = QFrame()
        card.setObjectName("Card")
        l = QVBoxLayout(card)
        l.setSpacing(4)
        v = QLabel(init_val)
        v.setObjectName("StatValue")
        lbl = QLabel(label)
        lbl.setObjectName("StatLabel")
        l.addWidget(lbl)
        l.addWidget(v)
        return card, v

    def refresh_data(self):
        self._refresh_heatmap()
        status = self.ipc.get_status()
        if status and status.get("status") == "OK":
            health = status.get("health", {})
            self.val_queries.setText(f"{health.get('queries_processed', 0):,}")
            self.val_blocked.setText(f"{health.get('queries_blocked', 0):,}")
            self.val_adult.setText(f"{status.get('adult_queries_blocked', 0):,}")
            svc_ver = status.get("version")
            if svc_ver == __version__:
                self.val_safenet.setText("Protection Active")
                self.dot_safenet.setStyleSheet("color: #16A34A; font-size: 14px;")
            else:
                self.val_safenet.setText("Protection Update Needed")
                self.dot_safenet.setStyleSheet("color: #F59E0B; font-size: 14px;")
            self.val_nsfw.setText("Adult Filter Active")
            self.dot_nsfw.setStyleSheet("color: #16A34A; font-size: 14px;")
            self.btn_enable_protection.setText("Protection Active")

            uptime_sec = health.get("uptime_seconds", 0)
            mins = uptime_sec // 60
            hours = mins // 60
            self.val_uptime.setText(f"{hours}h {mins % 60}m" if hours > 0 else f"{mins}m")

            st = health.get("status", "PROTECTED")
            if st == "PROTECTED":
                self.status_badge.setText("PROTECTED")
                self.status_badge.setObjectName("BadgeProtected")
            elif st == "DEGRADED":
                self.status_badge.setText("ATTENTION")
                self.status_badge.setObjectName("BadgeWarning")
            else:
                self.status_badge.setText("PAUSED")
                self.status_badge.setObjectName("BadgeDanger")
        else:
            self.val_safenet.setText("Protection Paused")
            self.dot_safenet.setStyleSheet("color: #F59E0B; font-size: 14px;")
            self.val_nsfw.setText("Adult Filter Ready")
            self.btn_enable_protection.setText("Enable Protection")
            self.status_badge.setText("PAUSED")
            self.status_badge.setObjectName("BadgeWarning")

        dns_active = self.dns_cfg.is_safenet_dns_active()
        if dns_active:
            self.val_dns.setText("Network Protected")
            self.dot_dns.setStyleSheet("color: #16A34A; font-size: 14px;")
        else:
            self.val_dns.setText("Standard Network")
            self.dot_dns.setStyleSheet("color: #007AFF; font-size: 14px;")

        b_status = self.browser_mgr.get_browser_policy_status()
        locked_browsers = sum(1 for v in b_status.values() if v.get("doh_mode") == "off")
        if locked_browsers > 0:
            self.val_browser.setText("Browsers Protected")
            self.dot_browser.setStyleSheet("color: #16A34A; font-size: 14px;")
        else:
            self.val_browser.setText("Standard Browsers")
            self.dot_browser.setStyleSheet("color: #007AFF; font-size: 14px;")

        self.status_badge.style().unpolish(self.status_badge)
        self.status_badge.style().polish(self.status_badge)

        events_resp = self.ipc.get_block_events(limit=15)
        if events_resp and events_resp.get("status") == "OK":
            events = events_resp.get("events", [])
        else:
            events = self.db.get_recent_block_events(limit=15)
        self.table.setRowCount(len(events))
        for row_idx, ev in enumerate(events):
            ts = ev.get("timestamp", 0)
            dt_str = datetime.datetime.fromtimestamp(ts / 1000).strftime("%H:%M:%S")
            cat_label = str(ev.get("category", "filtered")).replace("_", " ").title()
            self.table.setItem(row_idx, 0, QTableWidgetItem(ev.get("domain", "")))
            self.table.setItem(row_idx, 1, QTableWidgetItem(cat_label))
            self.table.setItem(row_idx, 2, QTableWidgetItem("Blocked"))
            self.table.setItem(row_idx, 3, QTableWidgetItem(dt_str))
