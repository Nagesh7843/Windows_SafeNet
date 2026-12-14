import sys
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QHBoxLayout, QVBoxLayout,
    QStackedWidget, QToolButton, QLabel, QFrame, QButtonGroup,
    QSystemTrayIcon, QMenu
)
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QIcon, QAction

from .theme.liquid_theme import LIQUID_GLASS_LIGHT_STYLESHEET
from .ipc_client import SafeNetIpcClient
from .views.dashboard_view import DashboardView
from .views.protection_view import ProtectionView
from .views.blocklists_view import BlocklistsView
from .views.network_view import NetworkView
from .views.dlp_view import DlpView
from .views.settings_view import SettingsView
from .views.mind_reset_dialog import MindResetDialog
from ..__version__ import __version__
from ..core.app_paths import get_resource_path
from ..core.mind_reset import MindResetPolicy
from ..storage.database import DatabaseManager


class SafeNetMainWindow(QMainWindow):
    """
    SafeNet Windows Desktop Control Center.
    Apple Liquid Glass PySide6 interface aligned with SafeNet's core workflows
    and Windows-native fail-safe DNS, browser guard, and service integration.
    """

    def __init__(self, ipc_client: SafeNetIpcClient = None, db_manager: DatabaseManager = None):
        super().__init__()
        self.ipc = ipc_client or SafeNetIpcClient()
        self.db = db_manager or DatabaseManager()
        self.setWindowTitle("SafeNet Multi-Platform Security")
        self.resize(1180, 780)
        self.setMinimumSize(1020, 700)

        icon_path = get_resource_path("assets/safenet.ico")
        if icon_path.exists():
            self.setWindowIcon(QIcon(str(icon_path)))

        self._init_ui()
        self._init_tray(icon_path)
        self._init_timer()
        QTimer.singleShot(250, self._resume_mind_reset_if_active)

    def _init_ui(self):
        central_widget = QWidget()
        central_widget.setObjectName("CentralWidget")
        self.setCentralWidget(central_widget)

        main_layout = QHBoxLayout(central_widget)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # 1. Translucent Frosted Sidebar
        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(204)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(16, 24, 16, 20)
        sidebar_layout.setSpacing(8)

        # App Branding pill header
        brand_card = QFrame()
        brand_card.setObjectName("CardElevated")
        brand_layout = QVBoxLayout(brand_card)
        brand_layout.setContentsMargins(12, 12, 12, 12)
        brand_layout.setSpacing(2)
        logo = QLabel("SafeNet")
        logo.setObjectName("AppLogo")
        platform_lbl = QLabel("Windows Security")
        platform_lbl.setStyleSheet("color: #52627A; font-size: 11px; font-weight: 600;")
        ver_lbl = QLabel("● Web & Habit Protection")
        ver_lbl.setStyleSheet("color: #16A34A; font-size: 10px; font-weight: 700;")
        brand_layout.addWidget(logo)
        brand_layout.addWidget(platform_lbl)
        brand_layout.addWidget(ver_lbl)
        sidebar_layout.addWidget(brand_card)
        sidebar_layout.addSpacing(14)

        # Navigation Buttons Group (6 indices preserved for compatibility)
        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)

        nav_items = [
            (0, "Home", "dashboard"),
            (1, "Protection", "protection"),
            (2, "Blocklists", "blocklists"),
            (3, "Network", "network"),
            (4, "Activity", "dlp"),
            (5, "Settings", "settings")
        ]

        for idx, title, _ in nav_items:
            btn = QToolButton()
            btn.setObjectName("NavButton")
            btn.setText(title)
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(42)
            btn.setSizePolicy(btn.sizePolicy().horizontalPolicy(), btn.sizePolicy().verticalPolicy())
            btn.clicked.connect(lambda _, i=idx: self._switch_view(i))
            self.nav_group.addButton(btn, idx)
            sidebar_layout.addWidget(btn)

        self.nav_group.button(0).setChecked(True)
        sidebar_layout.addStretch()

        # Honest Live Core Status Footer
        footer_frame = QFrame()
        footer_frame.setObjectName("CardElevated")
        f_layout = QVBoxLayout(footer_frame)
        f_layout.setContentsMargins(12, 10, 12, 10)
        f_lbl = QLabel("PROTECTION STATUS")
        f_lbl.setStyleSheet("color: #52627A; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        self.side_status = QLabel("● Protection Paused")
        self.side_status.setStyleSheet("color: #B45309; font-size: 11px; font-weight: 700;")
        f_layout.addWidget(f_lbl)
        f_layout.addWidget(self.side_status)
        sidebar_layout.addWidget(footer_frame)

        main_layout.addWidget(sidebar)

        # 2. Content Stack
        self.stack = QStackedWidget()

        self.view_dashboard = DashboardView(self.ipc, db=self.db)
        self.view_protection = ProtectionView(self.ipc, db=self.db)
        self.view_blocklists = BlocklistsView(self.ipc, db=self.db)
        self.view_network = NetworkView(self.ipc)
        self.view_dlp = DlpView(self.ipc, db=self.db)
        self.view_settings = SettingsView(self.ipc, db=self.db)

        self.stack.addWidget(self.view_dashboard)
        self.stack.addWidget(self.view_protection)
        self.stack.addWidget(self.view_blocklists)
        self.stack.addWidget(self.view_network)
        self.stack.addWidget(self.view_dlp)
        self.stack.addWidget(self.view_settings)

        main_layout.addWidget(self.stack)

    def _init_tray(self, icon_path):
        self.tray_icon = None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        try:
            tray = QSystemTrayIcon(self)
            if icon_path.exists():
                tray.setIcon(QIcon(str(icon_path)))
            tray.setToolTip("SafeNet Windows Protection")
            menu = QMenu(self)
            act_show = QAction("Open SafeNet", self)
            act_show.triggered.connect(self._restore_window)
            act_quit = QAction("Exit SafeNet", self)
            act_quit.triggered.connect(QApplication.instance().quit)
            menu.addAction(act_show)
            menu.addSeparator()
            menu.addAction(act_quit)
            tray.setContextMenu(menu)
            tray.activated.connect(lambda reason: self._restore_window() if reason == QSystemTrayIcon.DoubleClick else None)
            tray.show()
            self.tray_icon = tray
        except Exception:
            self.tray_icon = None

    def _restore_window(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _switch_view(self, index: int):
        self.stack.setCurrentIndex(index)
        btn = self.nav_group.button(index)
        if btn:
            btn.setChecked(True)
        current_widget = self.stack.currentWidget()
        if hasattr(current_widget, "refresh_data"):
            current_widget.refresh_data()

    def _init_timer(self):
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._on_tick)
        self.timer.start(2500)
        self._on_tick()

    def _on_tick(self):
        online = self.ipc.is_service_online()
        if online:
            self.side_status.setText("● Protection Active")
            self.side_status.setStyleSheet("color: #16A34A; font-size: 11px; font-weight: 700;")
        else:
            self.side_status.setText("● Protection Paused")
            self.side_status.setStyleSheet("color: #B45309; font-size: 11px; font-weight: 700;")

        current_widget = self.stack.currentWidget()
        if hasattr(current_widget, "refresh_data"):
            current_widget.refresh_data()

    def _open_mind_reset_dialog(self):
        dlg = MindResetDialog(self.db, self)
        dlg.exec()
        if hasattr(self.view_dashboard, "refresh_data"):
            self.view_dashboard.refresh_data()

    def _resume_mind_reset_if_active(self):
        state = self.db.get_mind_reset_state()
        if not state.get("is_active"):
            return
        snap = MindResetPolicy.evaluate(
            is_active=True,
            wall_start_ms=state.get("wall_start_ms", 0),
            wall_deadline_ms=state.get("wall_deadline_ms", 0),
            mono_start_s=0.0,
            mono_deadline_s=0.0,
            same_process_boot=False,
        )
        if snap.is_active and not snap.is_completed:
            self._open_mind_reset_dialog()
        else:
            self.db.clear_mind_reset_state()


def run_app():
    app = QApplication(sys.argv)
    app.setApplicationName("SafeNet")
    app.setStyleSheet(LIQUID_GLASS_LIGHT_STYLESHEET)
    window = SafeNetMainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(run_app())
