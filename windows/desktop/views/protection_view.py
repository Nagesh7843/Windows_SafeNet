from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QCheckBox, QComboBox, QScrollArea, QLineEdit, QPushButton,
    QMessageBox, QInputDialog
)
from PySide6.QtCore import Qt

from ...security.browser_control.browser_policy_manager import WindowsBrowserPolicyManager
from ...storage.database.db_manager import DatabaseManager
from ...storage.encryption.dpapi_helper import DpapiHelper


class ProtectionView(QWidget):
    """
    Protection View: Lock Modes (Strict Lock Mode & Storm Mode risk hours),
    Windows Browser Guard, category filtering toggles, SafeSearch, and 5 Personal Goals.
    """

    CATEGORIES = [
        ("adult", "Adult Websites", "General adult and age-restricted web portals"),
        ("pornography", "Pornography", "Sexually explicit videos, images, and streaming nodes"),
        ("explicit_sexual", "Explicit Content", "Adult dating, erotica, and uncensored content"),
        ("gambling", "Gambling & Betting", "Online casinos, sports betting, and lottery portals"),
        ("malware", "Malware & Trojans", "Command and control servers, malicious droppers"),
        ("phishing", "Phishing & Fraud", "Credential harvesting and deceptive financial domains"),
        ("redirects", "Malicious Redirects", "Adware networks, spam redirectors, and filter bypasses"),
        ("custom_blocked", "Custom Blocked", "User-specified blacklist rules"),
        ("custom_allowed", "Custom Allowed", "User-specified whitelist exemptions (education/medical)")
    ]

    STORM_WINDOWS = ["22–07", "21–08", "24h"]

    def __init__(self, ipc_client, db: DatabaseManager = None):
        super().__init__()
        self.ipc = ipc_client
        self.db = db or DatabaseManager()
        self.browser_mgr = WindowsBrowserPolicyManager()
        self.checkboxes = {}
        self.storm_chips = {}
        self.goal_inputs = []
        self._init_ui()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(28, 22, 28, 22)
        main_layout.setSpacing(18)

        title_box = QVBoxLayout()
        title_label = QLabel("Web & Content Protection")
        title_label.setObjectName("PageTitle")
        subtitle_label = QLabel("Manage lock modes, browser protection, and content categories")
        subtitle_label.setObjectName("PageSubtitle")
        title_box.addWidget(title_label)
        title_box.addWidget(subtitle_label)
        main_layout.addLayout(title_box)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(0, 0, 8, 0)
        layout.setSpacing(16)

        # 1. LOCK MODES CARD
        lock_eyebrow = QLabel("LOCK MODES")
        lock_eyebrow.setObjectName("SectionEyebrow")
        layout.addWidget(lock_eyebrow)

        lock_card = QFrame()
        lock_card.setObjectName("Card")
        l_layout = QVBoxLayout(lock_card)
        l_layout.setSpacing(12)

        # Strict Lock Mode row
        strict_row = QHBoxLayout()
        strict_text = QVBoxLayout()
        s_t = QLabel("Strict Lock Mode")
        s_t.setStyleSheet("color: #0A1220; font-weight: 700; font-size: 14px;")
        s_d = QLabel("Prevents disabling protection without your Security PIN")
        s_d.setStyleSheet("color: #52627A; font-size: 12px;")
        strict_text.addWidget(s_t)
        strict_text.addWidget(s_d)
        strict_row.addLayout(strict_text)
        strict_row.addStretch()
        self.cb_strict_lock = QCheckBox()
        self.cb_strict_lock.setChecked(self.db.get_pref("strict_lock_enabled", "1") == "1")
        self.cb_strict_lock.stateChanged.connect(self._on_strict_lock_changed)
        strict_row.addWidget(self.cb_strict_lock)
        l_layout.addLayout(strict_row)

        # Storm Mode row + Risk Hours segmented buttons
        storm_row = QHBoxLayout()
        storm_text = QVBoxLayout()
        st_t = QLabel("Storm Mode (Risk Hours)")
        st_t.setStyleSheet("color: #0A1220; font-weight: 700; font-size: 14px;")
        active_window = self.db.get_pref("storm_mode_window", "22–07")
        self.lbl_storm_desc = QLabel(f"Active {active_window} high-discipline window")
        self.lbl_storm_desc.setStyleSheet("color: #52627A; font-size: 12px;")
        storm_text.addWidget(st_t)
        storm_text.addWidget(self.lbl_storm_desc)
        storm_row.addLayout(storm_text)
        storm_row.addStretch()
        self.cb_storm_mode = QCheckBox()
        self.cb_storm_mode.setChecked(self.db.get_pref("storm_mode_enabled", "1") == "1")
        self.cb_storm_mode.stateChanged.connect(self._on_storm_mode_changed)
        storm_row.addWidget(self.cb_storm_mode)
        l_layout.addLayout(storm_row)

        chips_row = QHBoxLayout()
        chips_row.setSpacing(10)
        for win in self.STORM_WINDOWS:
            chip = QPushButton(win)
            chip.setObjectName("SegmentChip")
            chip.setCheckable(True)
            chip.setChecked(win == active_window)
            chip.clicked.connect(lambda _, w=win: self._on_storm_window_selected(w))
            self.storm_chips[win] = chip
            chips_row.addWidget(chip)
        l_layout.addLayout(chips_row)
        layout.addWidget(lock_card)

        # 2. SYSTEM & BROWSERS CARD
        sys_eyebrow = QLabel("BROWSERS & SEARCH")
        sys_eyebrow.setObjectName("SectionEyebrow")
        layout.addWidget(sys_eyebrow)

        safesearch_card = QFrame()
        safesearch_card.setObjectName("Card")
        ss_outer = QVBoxLayout(safesearch_card)
        ss_outer.setSpacing(12)

        ss_layout = QHBoxLayout()
        ss_text = QVBoxLayout()
        ss_title = QLabel("SafeSearch Enforcement")
        ss_title.setObjectName("CardTitle")
        ss_desc = QLabel("Filters explicit results across Google, Bing, YouTube, and DuckDuckGo")
        ss_desc.setObjectName("PageSubtitle")
        ss_text.addWidget(ss_title)
        ss_text.addWidget(ss_desc)
        ss_layout.addLayout(ss_text)
        self.cb_safesearch = QCheckBox()
        self.cb_safesearch.setChecked(self.db.get_pref("enforce_safesearch", "1") == "1")
        self.cb_safesearch.stateChanged.connect(self._on_safesearch_changed)
        ss_layout.addWidget(self.cb_safesearch)
        ss_outer.addLayout(ss_layout)

        # Browser policy status + button
        br_row = QHBoxLayout()
        br_text = QVBoxLayout()
        br_title = QLabel("Browser Protection (Chrome · Edge · Opera · Brave · Firefox)")
        br_title.setObjectName("CardTitle")
        self.lbl_browser_guard = QLabel("Prevents private browser bypasses when enabled as Administrator")
        self.lbl_browser_guard.setObjectName("PageSubtitle")
        br_text.addWidget(br_title)
        br_text.addWidget(self.lbl_browser_guard)
        br_row.addLayout(br_text)
        br_row.addStretch()
        self.btn_apply_browsers = QPushButton("Apply Browser Guard")
        self.btn_apply_browsers.setObjectName("SecondaryButton")
        self.btn_apply_browsers.clicked.connect(self._on_apply_browser_policies)
        br_row.addWidget(self.btn_apply_browsers)
        ss_outer.addLayout(br_row)

        # Upstream DNS selector
        dns_layout = QHBoxLayout()
        dns_text = QVBoxLayout()
        dns_title = QLabel("Filter Profile")
        dns_title.setObjectName("CardTitle")
        dns_desc = QLabel("Choose your default web protection level")
        dns_desc.setObjectName("PageSubtitle")
        dns_text.addWidget(dns_title)
        dns_text.addWidget(dns_desc)
        dns_layout.addLayout(dns_text)
        self.combo_dns = QComboBox()
        self.combo_dns.addItems([
            "Family Filter (Adult & Malware)",
            "Security Filter (Malware & Phishing)",
            "Strict Family Filter"
        ])
        self.combo_dns.currentIndexChanged.connect(self._on_upstream_dns_changed)
        saved_idx = int(self.db.get_pref("upstream_dns_idx", "0") or 0)
        if 0 <= saved_idx < self.combo_dns.count():
            self.combo_dns.setCurrentIndex(saved_idx)
        dns_layout.addWidget(self.combo_dns)
        ss_outer.addLayout(dns_layout)

        layout.addWidget(safesearch_card)

        # 3. CATEGORIES CARD
        cat_eyebrow = QLabel("CATEGORIES")
        cat_eyebrow.setObjectName("SectionEyebrow")
        layout.addWidget(cat_eyebrow)

        cat_card = QFrame()
        cat_card.setObjectName("Card")
        cat_layout = QVBoxLayout(cat_card)
        cat_layout.setSpacing(12)

        for cat_id, title, desc in self.CATEGORIES:
            row = QHBoxLayout()
            row_text = QVBoxLayout()
            lbl_title = QLabel(title)
            lbl_title.setStyleSheet("color: #0A1220; font-weight: 600; font-size: 14px;")
            lbl_desc = QLabel(desc)
            lbl_desc.setStyleSheet("color: #52627A; font-size: 12px;")
            row_text.addWidget(lbl_title)
            row_text.addWidget(lbl_desc)
            row.addLayout(row_text)

            cb = QCheckBox()
            cb.setChecked(cat_id != "custom_allowed")
            cb.stateChanged.connect(lambda state, c=cat_id: self._on_toggle(c, state))
            self.checkboxes[cat_id] = cb
            row.addWidget(cb)

            cat_layout.addLayout(row)
            if cat_id != self.CATEGORIES[-1][0]:
                sep = QFrame()
                sep.setFrameShape(QFrame.HLine)
                sep.setStyleSheet("color: rgba(148, 163, 184, 0.25);")
                cat_layout.addWidget(sep)

        layout.addWidget(cat_card)

        # 4. FIVE PERSONAL GOALS CARD
        goals_card = QFrame()
        goals_card.setObjectName("Card")
        g_layout = QVBoxLayout(goals_card)
        g_layout.setSpacing(8)
        g_title = QLabel("My 5 Personal Goals (Narrated in Mind Reset)")
        g_title.setObjectName("CardTitle")
        g_layout.addWidget(g_title)

        existing_goals = self.db.get_personal_goals()
        for idx in range(5):
            inp = QLineEdit(existing_goals[idx])
            inp.setPlaceholderText(f"Goal {idx + 1}")
            self.goal_inputs.append(inp)
            g_layout.addWidget(inp)

        btn_save_goals = QPushButton("Save Personal Goals")
        btn_save_goals.setObjectName("PrimaryButton")
        btn_save_goals.clicked.connect(self._save_personal_goals)
        g_layout.addWidget(btn_save_goals)
        layout.addWidget(goals_card)

        layout.addStretch()
        scroll.setWidget(container)
        main_layout.addWidget(scroll)

    def _verify_strict_pin_if_locked(self) -> bool:
        if not self.cb_strict_lock.isChecked():
            return True
        stored_hash = self.db.get_passcode_hash()
        if not stored_hash:
            return True
        pin, ok = QInputDialog.getText(
            self,
            "Strict Lock Mode",
            "Enter your Security Passcode to modify protection:",
            QLineEdit.Password
        )
        if not ok:
            return False
        if not DpapiHelper.verify_passcode(pin.strip(), stored_hash):
            QMessageBox.warning(self, "Access Denied", "Incorrect Security Passcode.")
            return False
        return True

    def _on_strict_lock_changed(self, state: int):
        new_val = (state == 2)
        if not new_val:
            stored_hash = self.db.get_passcode_hash()
            if stored_hash:
                pin, ok = QInputDialog.getText(
                    self, "Unlock Strict Lock Mode", "Enter Security Passcode:", QLineEdit.Password
                )
                if not ok or not DpapiHelper.verify_passcode(pin.strip(), stored_hash):
                    self.cb_strict_lock.blockSignals(True)
                    self.cb_strict_lock.setChecked(True)
                    self.cb_strict_lock.blockSignals(False)
                    QMessageBox.warning(self, "Access Denied", "Passcode required to disable Strict Lock Mode.")
                    return
        self.db.set_pref("strict_lock_enabled", "1" if new_val else "0")

    def _on_storm_mode_changed(self, state: int):
        self.db.set_pref("storm_mode_enabled", "1" if state == 2 else "0")

    def _on_storm_window_selected(self, win: str):
        for k, chip in self.storm_chips.items():
            chip.setChecked(k == win)
        self.db.set_pref("storm_mode_window", win)
        self.lbl_storm_desc.setText(f"Active {win} high-discipline window")

    def _on_apply_browser_policies(self):
        doh_res = self.browser_mgr.enforce_doh_disabled()
        inc_res = self.browser_mgr.enforce_incognito_restricted(True)
        succeeded = [name for name, ok in doh_res.items() if ok and inc_res.get(name)]
        if succeeded:
            QMessageBox.information(
                self,
                "Browser Protection Applied",
                f"Browser protection is now active for: {', '.join(succeeded)}"
            )
        else:
            QMessageBox.information(
                self,
                "Administrator Permission Needed",
                "Locking browser bypass settings requires running SafeNet as Administrator.\n"
                "Your current settings were not changed."
            )
        self.refresh_data()

    def _on_safesearch_changed(self, state: int):
        enabled = (state == 2)
        self.db.set_pref("enforce_safesearch", "1" if enabled else "0")
        self.ipc.set_safesearch(enabled)

    def _on_upstream_dns_changed(self, idx: int):
        self.db.set_pref("upstream_dns_idx", str(idx))
        self.ipc.set_upstream_dns(idx)

    def _save_personal_goals(self):
        self.db.save_personal_goals([inp.text() for inp in self.goal_inputs])
        QMessageBox.information(self, "Goals Saved", "Your five personal goals were saved locally.")

    def _on_toggle(self, category_id: str, state: int):
        is_checked = (state == 2)
        if not is_checked and category_id != "custom_allowed":
            if not self._verify_strict_pin_if_locked():
                cb = self.checkboxes.get(category_id)
                if cb:
                    cb.blockSignals(True)
                    cb.setChecked(True)
                    cb.blockSignals(False)
                return
        self.db.set_policy_toggle(category_id, is_checked)
        self.ipc.toggle_category(category_id, is_checked)

    def refresh_data(self):
        status = self.ipc.get_status()
        if status and status.get("status") == "OK":
            policies = status.get("policies", {})
            for cat_id, cb in self.checkboxes.items():
                if cat_id in policies:
                    cb.blockSignals(True)
                    cb.setChecked(policies[cat_id])
                    cb.blockSignals(False)

            self.cb_safesearch.blockSignals(True)
            self.cb_safesearch.setChecked(status.get("safesearch_enforced", True))
            self.cb_safesearch.blockSignals(False)

        b_status = self.browser_mgr.get_browser_policy_status()
        locked = [name for name, v in b_status.items() if v.get("doh_mode") == "off"]
        if locked:
            self.lbl_browser_guard.setText(f"Browser Protection Active: {', '.join(locked)}")
        else:
            self.lbl_browser_guard.setText("Requires Administrator permission to lock browser settings")
