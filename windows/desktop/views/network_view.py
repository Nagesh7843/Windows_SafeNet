from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QTableWidget, QTableWidgetItem, QHeaderView
)
from PySide6.QtGui import QColor


class NetworkView(QWidget):
    """
    Consumer-friendly Network Status screen.
    """

    def __init__(self, ipc_client):
        super().__init__()
        self.ipc = ipc_client
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(20)

        title_box = QVBoxLayout()
        title_label = QLabel("Network Status")
        title_label.setObjectName("PageTitle")
        subtitle_label = QLabel("Monitors Wi-Fi and Ethernet connections to keep your filtering safe and reliable")
        subtitle_label.setObjectName("PageSubtitle")
        title_box.addWidget(title_label)
        title_box.addWidget(subtitle_label)
        layout.addLayout(title_box)

        grid = QHBoxLayout()
        grid.setSpacing(16)

        adapter_card = QFrame()
        adapter_card.setObjectName("Card")
        a_layout = QVBoxLayout(adapter_card)
        a_title = QLabel("Connection Status")
        a_title.setObjectName("CardTitle")
        self.lbl_adapter_name = QLabel("Active: Wi-Fi & Ethernet")
        self.lbl_adapter_name.setStyleSheet("color: #059669; font-weight: 700; font-size: 14px;")
        self.lbl_dns_binding = QLabel("Network Filtering: Safe & Fail-Safe")
        self.lbl_dns_binding.setStyleSheet("color: #52627A; font-size: 12px;")
        a_layout.addWidget(a_title)
        a_layout.addWidget(self.lbl_adapter_name)
        a_layout.addWidget(self.lbl_dns_binding)
        grid.addWidget(adapter_card)

        fw_card = QFrame()
        fw_card.setObjectName("Card")
        f_layout = QVBoxLayout(fw_card)
        f_title = QLabel("Bypass Protection")
        f_title.setObjectName("CardTitle")
        self.lbl_fw_status = QLabel("Unfiltered External DNS: Blocked when active")
        self.lbl_fw_status.setStyleSheet("color: #059669; font-weight: 700; font-size: 14px;")
        self.lbl_fw_bypass = QLabel("Local Network & Internet Access: Preserved")
        self.lbl_fw_bypass.setStyleSheet("color: #52627A; font-size: 12px;")
        f_layout.addWidget(f_title)
        f_layout.addWidget(self.lbl_fw_status)
        f_layout.addWidget(self.lbl_fw_bypass)
        grid.addWidget(fw_card)

        layout.addLayout(grid)

        rules_card = QFrame()
        rules_card.setObjectName("Card")
        r_layout = QVBoxLayout(rules_card)
        r_title = QLabel("Active Network Safeguards")
        r_title.setObjectName("CardTitle")
        r_layout.addWidget(r_title)

        self.table = QTableWidget(4, 3)
        self.table.setHorizontalHeaderLabels(["PROTECTION AREA", "METHOD", "STATUS"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table.verticalHeader().setVisible(False)
        self.table.setMinimumHeight(180)

        rules = [
            ("External Unfiltered DNS", "Windows Firewall", "Blocked"),
            ("Encrypted Bypass Channels", "Firewall Policy", "Blocked"),
            ("Browser Private DNS", "Browser Policy", "Locked"),
            ("SafeNet Family Filtering", "Network Guard", "Protected")
        ]

        for i, (v, l, s) in enumerate(rules):
            self.table.setItem(i, 0, QTableWidgetItem(v))
            self.table.setItem(i, 1, QTableWidgetItem(l))
            item = QTableWidgetItem(s)
            item.setForeground(QColor("#059669"))
            self.table.setItem(i, 2, item)

        r_layout.addWidget(self.table)
        layout.addWidget(rules_card)
        layout.addStretch()

    def refresh_data(self):
        status = self.ipc.get_status()
        if status and status.get("status") == "OK":
            health = status.get("health", {})
            adapter = health.get("active_adapter", "Wi-Fi & Ethernet")
            self.lbl_adapter_name.setText(f"Network Protected ({adapter})")
            self.lbl_dns_binding.setText("Encrypted web filtering active")
        else:
            self.lbl_adapter_name.setText("Active: Wi-Fi & Ethernet")
            self.lbl_dns_binding.setText("Standard connection preserved until protection is enabled")
