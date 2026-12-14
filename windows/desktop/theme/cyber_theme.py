"""
SafeNet Cyber Dark Theme Stylesheet for PySide6.
Palette:
- Background: #070B14 (Deepest Navy)
- Surface / Card: #0D1527 (Card Navy)
- Card Elevated: #121C33
- Border: #1E2C4A
- Primary / Active Accent: #00E676 (Emerald Green)
- Hover Accent: #00C853
- Warning: #FFB300 (Amber)
- Alert / Critical: #FF3D00 (Crimson)
- Text Primary: #F8FAFC
- Text Secondary: #94A3B8
- Text Muted: #64748B
"""

CYBER_DARK_STYLESHEET = """
QMainWindow, QWidget#CentralWidget {
    background-color: #070B14;
    color: #F8FAFC;
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
    font-size: 13px;
}

/* Sidebar */
QWidget#Sidebar {
    background-color: #0A0F1D;
    border-right: 1px solid #1E2C4A;
}

QToolButton#NavButton {
    background-color: transparent;
    color: #94A3B8;
    border: none;
    border-radius: 8px;
    padding: 12px 16px;
    text-align: left;
    font-size: 13px;
    font-weight: 500;
}

QToolButton#NavButton:hover {
    background-color: #121C33;
    color: #F8FAFC;
}

QToolButton#NavButton:checked {
    background-color: rgba(0, 230, 118, 0.12);
    color: #00E676;
    border-left: 3px solid #00E676;
    font-weight: 600;
}

/* Header & Title */
QLabel#AppLogo {
    color: #00E676;
    font-size: 18px;
    font-weight: 700;
    letter-spacing: 1px;
}

QLabel#PageTitle {
    color: #F8FAFC;
    font-size: 20px;
    font-weight: 700;
}

QLabel#PageSubtitle {
    color: #94A3B8;
    font-size: 13px;
}

/* Cards */
QFrame#Card {
    background-color: #0D1527;
    border: 1px solid #1E2C4A;
    border-radius: 12px;
    padding: 16px;
}

QFrame#CardElevated {
    background-color: #121C33;
    border: 1px solid #2A3C63;
    border-radius: 12px;
    padding: 16px;
}

QLabel#CardTitle {
    color: #F8FAFC;
    font-size: 15px;
    font-weight: 600;
}

QLabel#StatValue {
    color: #00E676;
    font-size: 28px;
    font-weight: 700;
}

QLabel#StatLabel {
    color: #94A3B8;
    font-size: 12px;
    font-weight: 500;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}

/* Badges / Status Pills */
QLabel#BadgeProtected {
    background-color: rgba(0, 230, 118, 0.15);
    color: #00E676;
    border: 1px solid rgba(0, 230, 118, 0.3);
    border-radius: 12px;
    padding: 4px 12px;
    font-weight: 600;
    font-size: 12px;
}

QLabel#BadgeWarning {
    background-color: rgba(255, 179, 0, 0.15);
    color: #FFB300;
    border: 1px solid rgba(255, 179, 0, 0.3);
    border-radius: 12px;
    padding: 4px 12px;
    font-weight: 600;
    font-size: 12px;
}

QLabel#BadgeDanger {
    background-color: rgba(255, 61, 0, 0.15);
    color: #FF3D00;
    border: 1px solid rgba(255, 61, 0, 0.3);
    border-radius: 12px;
    padding: 4px 12px;
    font-weight: 600;
    font-size: 12px;
}

/* Buttons */
QPushButton#PrimaryButton {
    background-color: #00E676;
    color: #070B14;
    border: none;
    border-radius: 8px;
    padding: 8px 18px;
    font-size: 13px;
    font-weight: 600;
}

QPushButton#PrimaryButton:hover {
    background-color: #00C853;
}

QPushButton#SecondaryButton {
    background-color: #121C33;
    color: #F8FAFC;
    border: 1px solid #1E2C4A;
    border-radius: 8px;
    padding: 8px 16px;
    font-size: 13px;
    font-weight: 500;
}

QPushButton#SecondaryButton:hover {
    background-color: #1A2645;
    border-color: #2A3C63;
}

QPushButton#DangerButton {
    background-color: rgba(255, 61, 0, 0.15);
    color: #FF3D00;
    border: 1px solid rgba(255, 61, 0, 0.3);
    border-radius: 8px;
    padding: 8px 16px;
    font-size: 13px;
    font-weight: 600;
}

QPushButton#DangerButton:hover {
    background-color: rgba(255, 61, 0, 0.25);
}

/* Toggle Checkboxes */
QCheckBox {
    spacing: 10px;
    color: #F8FAFC;
    font-size: 13px;
}

QCheckBox::indicator {
    width: 20px;
    height: 20px;
    border-radius: 4px;
    border: 1px solid #2A3C63;
    background-color: #070B14;
}

QCheckBox::indicator:hover {
    border-color: #00E676;
}

QCheckBox::indicator:checked {
    background-color: #00E676;
    border-color: #00E676;
    image: none;
}

/* Tables */
QTableWidget {
    background-color: #0D1527;
    border: 1px solid #1E2C4A;
    border-radius: 8px;
    gridline-color: #16223B;
    color: #F8FAFC;
    selection-background-color: #1A2645;
    selection-color: #00E676;
}

QHeaderView::section {
    background-color: #0A0F1D;
    color: #94A3B8;
    border: none;
    border-bottom: 1px solid #1E2C4A;
    padding: 8px 12px;
    font-weight: 600;
    text-align: left;
}

/* Inputs & Comboboxes */
QLineEdit, QComboBox {
    background-color: #0A0F1D;
    color: #F8FAFC;
    border: 1px solid #1E2C4A;
    border-radius: 6px;
    padding: 8px 12px;
    font-size: 13px;
}

QLineEdit:focus, QComboBox:focus {
    border-color: #00E676;
}

QComboBox::drop-down {
    border: none;
    padding-right: 8px;
}

/* Scrollbars */
QScrollBar:vertical {
    border: none;
    background: #070B14;
    width: 8px;
    margin: 0px;
}

QScrollBar::handle:vertical {
    background: #1E2C4A;
    min-height: 20px;
    border-radius: 4px;
}

QScrollBar::handle:vertical:hover {
    background: #2A3C63;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
"""
