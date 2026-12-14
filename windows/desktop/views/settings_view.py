import ctypes
from pathlib import Path
import sys
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QLineEdit, QMessageBox, QCheckBox
)
from PySide6.QtCore import Qt, QTimer

from ...security.network_monitor.dns_configurator import DnsConfigurator
from ...security.network_monitor.wfp_manager import WfpFirewallManager
from ...services.autostart_manager import AutostartManager
from ...storage.database.db_manager import DatabaseManager
from ...storage.encryption.dpapi_helper import DpapiHelper


class SettingsView(QWidget):
    """
    Settings View: Windows startup persistence, DPAPI security passcode,
    safe network DNS/DHCP repair, and local privacy controls.
    """

    def __init__(self, ipc_client, db: DatabaseManager = None):
        super().__init__()
        self.ipc = ipc_client
        self.db = db or DatabaseManager()
        self.autostart = AutostartManager()
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(18)

        title_box = QVBoxLayout()
        title_label = QLabel("Settings")
        title_label.setObjectName("PageTitle")
        subtitle_label = QLabel("Manage startup, Security PIN, and network repair")
        subtitle_label.setObjectName("PageSubtitle")
        title_box.addWidget(title_label)
        title_box.addWidget(subtitle_label)
        layout.addLayout(title_box)

        # Service & Startup Card
        service_card = QFrame()
        service_card.setObjectName("Card")
        s_layout = QHBoxLayout(service_card)

        s_text = QVBoxLayout()
        s_title = QLabel("SafeNet Background Protection")
        s_title.setObjectName("CardTitle")
        self.lbl_svc_status = QLabel("Checking protection status...")
        self.lbl_svc_status.setStyleSheet("color: #007AFF; font-weight: 600; font-size: 13px;")
        s_text.addWidget(s_title)
        s_text.addWidget(self.lbl_svc_status)
        s_layout.addLayout(s_text)
        s_layout.addStretch()

        self.cb_autostart = QCheckBox("Open SafeNet window on login")
        self.cb_autostart.setChecked(self.db.get_pref("desktop_autostart", "0") == "1")
        self.cb_autostart.stateChanged.connect(self._on_toggle_autostart)
        s_layout.addWidget(self.cb_autostart)

        self.btn_install_svc = QPushButton("Enable Silent Boot Protection")
        self.btn_install_svc.setObjectName("SecondaryButton")
        self.btn_install_svc.clicked.connect(self._on_install_service_boot)
        s_layout.addWidget(self.btn_install_svc)
        layout.addWidget(service_card)

        # Security Passcode Card (DPAPI)
        auth_card = QFrame()
        auth_card.setObjectName("Card")
        a_layout = QVBoxLayout(auth_card)
        a_layout.setSpacing(12)

        a_title = QLabel("Security PIN")
        a_title.setObjectName("CardTitle")
        a_desc = QLabel("Required before opening Mind Reset or changing Strict Lock Mode.")
        a_desc.setObjectName("PageSubtitle")
        a_layout.addWidget(a_title)
        a_layout.addWidget(a_desc)

        passcode_row = QHBoxLayout()
        self.input_passcode = QLineEdit()
        self.input_passcode.setEchoMode(QLineEdit.Password)
        self.input_passcode.setPlaceholderText("Enter new Security PIN (min 4 characters)")
        passcode_row.addWidget(self.input_passcode)

        self.btn_set_passcode = QPushButton("Save PIN")
        self.btn_set_passcode.setObjectName("PrimaryButton")
        self.btn_set_passcode.clicked.connect(self._on_save_passcode)
        passcode_row.addWidget(self.btn_set_passcode)
        a_layout.addLayout(passcode_row)
        layout.addWidget(auth_card)

        # Privacy & History Card
        priv_card = QFrame()
        priv_card.setObjectName("Card")
        p_layout = QHBoxLayout(priv_card)

        p_text = QVBoxLayout()
        p_title = QLabel("Privacy & Protection History")
        p_title.setObjectName("CardTitle")
        p_desc = QLabel("SafeNet keeps your protection history private on this PC.")
        p_desc.setObjectName("PageSubtitle")
        p_text.addWidget(p_title)
        p_text.addWidget(p_desc)
        p_layout.addLayout(p_text)
        p_layout.addStretch()

        self.btn_purge = QPushButton("Clear Protection History")
        self.btn_purge.setObjectName("DangerButton")
        self.btn_purge.clicked.connect(self._on_purge)
        p_layout.addWidget(self.btn_purge)
        layout.addWidget(priv_card)

        # Safe Ethernet / Wi-Fi Repair Card
        net_fix_card = QFrame()
        net_fix_card.setObjectName("Card")
        nf_layout = QHBoxLayout(net_fix_card)
        nf_text = QVBoxLayout()
        nf_title = QLabel("Network Repair")
        nf_title.setObjectName("CardTitle")
        nf_desc = QLabel("Reset Wi-Fi and Ethernet settings to automatic if you have connection trouble.")
        nf_desc.setObjectName("PageSubtitle")
        nf_text.addWidget(nf_title)
        nf_text.addWidget(nf_desc)
        nf_layout.addLayout(nf_text)
        nf_layout.addStretch()

        self.btn_repair_dns = QPushButton("Repair Network Settings")
        self.btn_repair_dns.setObjectName("SecondaryButton")
        self.btn_repair_dns.clicked.connect(self._on_repair_dns)
        nf_layout.addWidget(self.btn_repair_dns)
        layout.addWidget(net_fix_card)

        layout.addStretch()

    def _on_toggle_autostart(self, state: int):
        enabled = (state == 2)
        self.db.set_pref("desktop_autostart", "1" if enabled else "0")
        if enabled:
            self.autostart.install_desktop_ui_autostart()
        else:
            self.autostart.remove_desktop_ui_autostart()

    def _on_install_service_boot(self):
        if self.autostart.check_autostart_status().get("service_boot_task"):
            QMessageBox.information(
                self,
                "Silent Boot Protection Active",
                "SafeNet already starts silently in the background when Windows boots—no window will pop up."
            )
            return

        if self.autostart.install_service_autostart():
            self.autostart.remove_desktop_ui_autostart()
            QMessageBox.information(
                self,
                "Silent Boot Protection Enabled",
                "SafeNet will now start silently in the background every time your laptop boots."
            )
            return

        try:
            if getattr(sys, "frozen", False):
                exe_path = sys.executable
                params = "--install-boot"
                work_dir = str(Path(sys.executable).resolve().parent)
            else:
                exe_path = sys.executable.replace("python.exe", "pythonw.exe")
                if not Path(exe_path).exists():
                    exe_path = sys.executable
                work_dir = str(Path(__file__).resolve().parent.parent.parent.parent)
                params = f'"{Path(work_dir) / "run.py"}" --install-boot'

            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe_path, params, work_dir, 0)
            if rc <= 32:
                QMessageBox.information(
                    self,
                    "Administrator Permission Needed",
                    "Windows permission was cancelled. Approve the prompt to enable silent boot protection."
                )
                return
            self._boot_poll_count = 0
            QTimer.singleShot(500, self._poll_boot_task_installed)
        except Exception:
            QMessageBox.information(
                self,
                "Administrator Permission Needed",
                "Could not request permission automatically. Try opening SafeNet as Administrator and clicking again."
            )

    def _poll_boot_task_installed(self):
        self._boot_poll_count = getattr(self, "_boot_poll_count", 0) + 1
        if self.autostart.check_autostart_status().get("service_boot_task"):
            QMessageBox.information(
                self,
                "Silent Boot Protection Enabled",
                "SafeNet will now start silently in the background every time Windows boots—no window will open automatically."
            )
            return
        if self._boot_poll_count < 12:
            QTimer.singleShot(500, self._poll_boot_task_installed)
        else:
            QMessageBox.information(
                self,
                "Boot Setup Pending",
                "Silent boot protection could not be verified. Approve the Windows permission prompt and try again."
            )

    def _on_save_passcode(self):
        pc = self.input_passcode.text().strip()
        if len(pc) < 4:
            QMessageBox.warning(self, "Invalid PIN", "Security PIN must be at least 4 characters.")
            return
        self.db.set_passcode_hash(DpapiHelper.hash_passcode(pc))
        QMessageBox.information(self, "PIN Saved", "Your Security PIN has been saved.")
        self.input_passcode.clear()

    def _on_repair_dns(self):
        DnsConfigurator().restore_original_dns()
        WfpFirewallManager().remove_firewall_rules()
        QMessageBox.information(self, "Network Repaired", "Wi-Fi and Ethernet network settings were restored to automatic.")

    def _on_purge(self):
        reply = QMessageBox.question(
            self,
            "Clear History",
            "Are you sure you want to clear your local protection history?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        if reply == QMessageBox.Yes:
            self.ipc.purge_event_history()
            QMessageBox.information(self, "Cleared", "Protection history has been cleared.")

    def refresh_data(self):
        online = self.ipc.is_service_online()
        if online:
            self.lbl_svc_status.setText("Protection Active")
            self.lbl_svc_status.setStyleSheet("color: #16A34A; font-weight: 700; font-size: 13px;")
        else:
            self.lbl_svc_status.setText("Protection Paused (Click Enable Protection on Home)")
            self.lbl_svc_status.setStyleSheet("color: #B45309; font-weight: 600; font-size: 13px;")
