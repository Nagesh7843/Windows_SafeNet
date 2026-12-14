from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QLineEdit, QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QMessageBox
)
from PySide6.QtCore import Qt
from ...storage.database.db_manager import DatabaseManager


class BlocklistsView(QWidget):
    """
    Blocklists View: Real SQLite-backed custom domain blocklist and allowlist management,
    plus rule integrity overview.
    """

    DEFAULT_ALLOWLIST = [
        ("khanacademy.org", "Educational Exemption"),
        ("wikipedia.org", "Educational Exemption"),
        ("wikimedia.org", "Educational Exemption"),
        ("mit.edu", "Educational Exemption"),
        ("stanford.edu", "Educational Exemption"),
        ("harvard.edu", "Educational Exemption"),
        ("nih.gov", "Medical & Public Health"),
        ("cdc.gov", "Medical & Public Health"),
        ("who.int", "Medical & Public Health"),
        ("mayoclinic.org", "Medical & Public Health"),
    ]

    def __init__(self, ipc_client, db: DatabaseManager = None):
        super().__init__()
        self.ipc = ipc_client
        self.db = db or DatabaseManager()
        self.mode = "allow"  # "allow" or "block"
        self._init_ui()
        self._ensure_default_allowlist()
        self._reload_table()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(18)

        # Title
        title_box = QVBoxLayout()
        title_label = QLabel("Blocklists & Whitelist Exceptions")
        title_label.setObjectName("PageTitle")
        subtitle_label = QLabel("Allow trusted websites or block specific addresses")
        subtitle_label.setObjectName("PageSubtitle")
        title_box.addWidget(title_label)
        title_box.addWidget(subtitle_label)
        layout.addLayout(title_box)

        # Package Version Card
        pkg_card = QFrame()
        pkg_card.setObjectName("Card")
        pkg_layout = QHBoxLayout(pkg_card)
        pkg_layout.setSpacing(20)

        v_box = QVBoxLayout()
        lbl_v_title = QLabel("Protection Lists")
        lbl_v_title.setObjectName("CardTitle")
        self.lbl_version = QLabel("Adult & Threat Filter: Active & Ready")
        self.lbl_version.setStyleSheet("color: #16A34A; font-size: 13px; font-weight: 600;")
        self.lbl_rule_count = QLabel("Built-in safety filters and your custom lists")
        self.lbl_rule_count.setStyleSheet("color: #52627A; font-size: 12px;")
        v_box.addWidget(lbl_v_title)
        v_box.addWidget(self.lbl_version)
        v_box.addWidget(self.lbl_rule_count)
        pkg_layout.addLayout(v_box)
        pkg_layout.addStretch()

        self.btn_tab_allow = QPushButton("Allowed Domains")
        self.btn_tab_allow.setObjectName("SegmentChip")
        self.btn_tab_allow.setCheckable(True)
        self.btn_tab_allow.setChecked(True)
        self.btn_tab_allow.clicked.connect(lambda: self._switch_mode("allow"))

        self.btn_tab_block = QPushButton("Custom Blocked")
        self.btn_tab_block.setObjectName("SegmentChip")
        self.btn_tab_block.setCheckable(True)
        self.btn_tab_block.clicked.connect(lambda: self._switch_mode("block"))

        pkg_layout.addWidget(self.btn_tab_allow)
        pkg_layout.addWidget(self.btn_tab_block)
        layout.addWidget(pkg_card)

        # Management Card
        list_card = QFrame()
        list_card.setObjectName("Card")
        list_layout = QVBoxLayout(list_card)
        list_layout.setSpacing(14)

        self.lbl_section_title = QLabel("Whitelisted Domains (Override All Filters)")
        self.lbl_section_title.setObjectName("CardTitle")
        list_layout.addWidget(self.lbl_section_title)

        # Add / Remove input bar
        add_bar = QHBoxLayout()
        self.input_domain = QLineEdit()
        self.input_domain.setPlaceholderText("Enter domain (e.g. coursera.org or example-site.com)")
        add_bar.addWidget(self.input_domain)

        self.btn_add = QPushButton("Add Domain")
        self.btn_add.setObjectName("PrimaryButton")
        self.btn_add.clicked.connect(self._on_add_domain)
        add_bar.addWidget(self.btn_add)

        self.btn_remove = QPushButton("Remove Selected")
        self.btn_remove.setObjectName("DangerButton")
        self.btn_remove.clicked.connect(self._on_remove_selected)
        add_bar.addWidget(self.btn_remove)
        list_layout.addLayout(add_bar)

        # Table
        self.table = QTableWidget(0, 2)
        self.table.setHorizontalHeaderLabels(["DOMAIN", "CATEGORY / REASON"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setMinimumHeight(240)
        list_layout.addWidget(self.table)

        layout.addWidget(list_card)
        layout.addStretch()

    def _ensure_default_allowlist(self):
        if not self.db.get_allowlist_entries():
            for dom, reason in self.DEFAULT_ALLOWLIST:
                self.db.add_allowlist_domain(dom, reason)

    def _switch_mode(self, mode: str):
        self.mode = mode
        self.btn_tab_allow.setChecked(mode == "allow")
        self.btn_tab_block.setChecked(mode == "block")
        if mode == "allow":
            self.lbl_section_title.setText("Whitelisted Domains (Override All Filters)")
        else:
            self.lbl_section_title.setText("Custom Blocked Domains (User Blacklist)")
        self._reload_table()

    def _reload_table(self):
        if self.mode == "allow":
            rows = [(e["domain"], e.get("notes") or "Allowed Exemption") for e in self.db.get_allowlist_entries()]
        else:
            rows = [(e["domain"], "Custom Blocked (User)") for e in self.db.get_custom_block_rules()]

        self.table.setRowCount(len(rows))
        for i, (dom, reason) in enumerate(rows):
            self.table.setItem(i, 0, QTableWidgetItem(dom))
            self.table.setItem(i, 1, QTableWidgetItem(reason))

    def _on_add_domain(self):
        raw = self.input_domain.text().strip().lower()
        if not raw or "." not in raw:
            QMessageBox.warning(self, "Invalid Domain", "Please enter a valid domain name (e.g. example.com).")
            return
        if self.mode == "allow":
            self.db.add_allowlist_domain(raw, "User Exemption")
            self.ipc.add_allowlist(raw)
        else:
            self.db.add_custom_block_rule(raw, "custom_blocked")
            self.ipc.add_custom_block(raw)
        self.input_domain.clear()
        self._reload_table()

    def _on_remove_selected(self):
        row = self.table.currentRow()
        if row < 0:
            return
        item = self.table.item(row, 0)
        if not item:
            return
        dom = item.text()
        if self.mode == "allow":
            self.db.remove_allowlist_domain(dom)
            self.ipc.remove_allowlist(dom)
        else:
            self.db.remove_custom_block_rule(dom)
            self.ipc.remove_custom_block(dom)
        self._reload_table()

    def refresh_data(self):
        status = self.ipc.get_status()
        if status and status.get("status") == "OK":
            rule_count = status.get("rule_count", 0)
            self.lbl_rule_count.setText(f"{rule_count:,} blocked website rules active")
