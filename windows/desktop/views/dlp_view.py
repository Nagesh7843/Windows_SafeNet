import datetime
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QTableWidget, QTableWidgetItem, QHeaderView
)
from PySide6.QtGui import QColor
from ...storage.database.db_manager import DatabaseManager


class DlpView(QWidget):
    """
    Protection History View: Consumer-friendly log of blocked content
    and security events recorded on this device.
    """

    EVENT_LABELS = {
        "PROTECTION_ENABLED": ("Protection Started", "Security", "Active"),
        "PROTECTION_DISABLED": ("Protection Paused", "Security", "Paused"),
        "DISABLE_ATTEMPT": ("Mind Reset / PIN Check", "Lock Mode", "Recorded"),
        "ANTI_UNINSTALL_TAMPER_BLOCKED": ("Settings Protected", "Security", "Blocked"),
        "MIND_RESET_COMPLETED": ("Mind Reset Completed", "Wellness", "Completed"),
    }

    def __init__(self, ipc_client, db: DatabaseManager = None):
        super().__init__()
        self.ipc = ipc_client
        self.db = db or DatabaseManager()
        self._init_ui()
        self.refresh_data()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(18)

        title_box = QVBoxLayout()
        title_label = QLabel("Protection History")
        title_label.setObjectName("PageTitle")
        subtitle_label = QLabel("Recent blocked websites and security activity on this PC")
        subtitle_label.setObjectName("PageSubtitle")
        title_box.addWidget(title_label)
        title_box.addWidget(subtitle_label)
        layout.addLayout(title_box)

        overview_card = QFrame()
        overview_card.setObjectName("Card")
        o_layout = QHBoxLayout(overview_card)

        v_box = QVBoxLayout()
        self.lbl_mode = QLabel("Activity Log: Active")
        self.lbl_mode.setStyleSheet("color: #16A34A; font-weight: 700; font-size: 14px;")
        self.lbl_counts = QLabel("No blocked requests recorded yet")
        self.lbl_counts.setStyleSheet("color: #52627A; font-size: 12px;")
        v_box.addWidget(self.lbl_mode)
        v_box.addWidget(self.lbl_counts)
        o_layout.addLayout(v_box)
        o_layout.addStretch()

        btn_refresh = QPushButton("Refresh")
        btn_refresh.setObjectName("SecondaryButton")
        btn_refresh.clicked.connect(self.refresh_data)
        o_layout.addWidget(btn_refresh)
        layout.addWidget(overview_card)

        table_card = QFrame()
        table_card.setObjectName("Card")
        t_layout = QVBoxLayout(table_card)
        t_title = QLabel("Recent Activity")
        t_title.setObjectName("CardTitle")
        t_layout.addWidget(t_title)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["WEBSITE / EVENT", "CATEGORY", "STATUS", "TIME"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table.verticalHeader().setVisible(False)
        self.table.setMinimumHeight(260)
        t_layout.addWidget(self.table)

        layout.addWidget(table_card)
        layout.addStretch()

    def refresh_data(self):
        blocks = self.db.get_recent_block_events(limit=20)
        sec_events = self.db.get_recent_security_events(limit=20)
        self.lbl_counts.setText(
            f"{len(blocks)} blocked requests · {len(sec_events)} protection events recorded"
        )

        combined = []
        for b in blocks:
            cat = str(b.get("category", "filtered")).replace("_", " ").title()
            combined.append((
                int(b.get("timestamp", 0)),
                b.get("domain", ""),
                cat,
                "Blocked",
                True,
            ))
        for s in sec_events:
            etype = str(s.get("event_type", ""))
            title, cat, status_lbl = self.EVENT_LABELS.get(etype, ("Security Check", "Security", "Recorded"))
            combined.append((
                int(s.get("timestamp", 0)),
                title,
                cat,
                status_lbl,
                False,
            ))

        combined.sort(key=lambda r: r[0], reverse=True)
        combined = combined[:30]
        self.table.setRowCount(len(combined))
        for idx, (ts, title, cat, status_lbl, is_block) in enumerate(combined):
            dt_str = datetime.datetime.fromtimestamp(ts / 1000).strftime("%Y-%m-%d %H:%M") if ts else "-"
            self.table.setItem(idx, 0, QTableWidgetItem(title))
            self.table.setItem(idx, 1, QTableWidgetItem(cat))
            sev_item = QTableWidgetItem(status_lbl)
            sev_item.setForeground(QColor("#DC2626") if is_block else QColor("#16A34A"))
            self.table.setItem(idx, 2, sev_item)
            self.table.setItem(idx, 3, QTableWidgetItem(dt_str))
