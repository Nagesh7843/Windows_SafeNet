import os
os.environ["QT_QPA_PLATFORM"] = "offscreen"

import pytest
from PySide6.QtWidgets import QApplication

from windows.desktop.main_window import SafeNetMainWindow
from windows.desktop.theme.cyber_theme import CYBER_DARK_STYLESHEET


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
        app.setStyleSheet(CYBER_DARK_STYLESHEET)
    return app


def test_main_window_construction(qapp):
    window = SafeNetMainWindow()
    assert window is not None
    assert window.windowTitle() == "SafeNet Multi-Platform Security"
    assert window.stack.count() == 6


def test_view_switching(qapp):
    window = SafeNetMainWindow()

    # Switch to Protection view (index 1)
    window._switch_view(1)
    assert window.stack.currentIndex() == 1

    # Switch to Blocklists view (index 2)
    window._switch_view(2)
    assert window.stack.currentIndex() == 2

    # Switch to Network view (index 3)
    window._switch_view(3)
    assert window.stack.currentIndex() == 3

    # Switch to DLP view (index 4)
    window._switch_view(4)
    assert window.stack.currentIndex() == 4

    # Switch to Settings view (index 5)
    window._switch_view(5)
    assert window.stack.currentIndex() == 5

    # Switch back to Dashboard (index 0)
    window._switch_view(0)
    assert window.stack.currentIndex() == 0


def test_dashboard_ui_elements(qapp):
    window = SafeNetMainWindow()
    dash = window.view_dashboard
    assert dash.title_label.text() == "Security Overview"
    assert dash.status_badge.text() in ("PROTECTED", "PAUSED", "STANDBY")
    assert dash.btn_enable_protection is not None
    assert dash.btn_test_blocker is not None
    assert dash.table.columnCount() == 4


def test_protection_toggles_structure(qapp):
    window = SafeNetMainWindow()
    prot = window.view_protection
    assert len(prot.checkboxes) == 9
    assert "adult" in prot.checkboxes
    assert "malware" in prot.checkboxes
    assert prot.cb_safesearch.isChecked() is True
