"""
SafeNet Apple Liquid Glass Light Stylesheet & Glass Shadow Helper for PySide6.
Translucent frosted white surfaces over a soft icy-blue canvas, crisp specular borders,
capsule pill navigation, and high-contrast charcoal typography.
"""

from PySide6.QtGui import QColor
from PySide6.QtWidgets import QGraphicsDropShadowEffect, QWidget


def apply_glass_shadow(widget: QWidget, blur: int = 24, y_offset: int = 6, alpha: int = 26) -> None:
    """Apply subtle frosted-glass ambient elevation shadow cleanly."""
    effect = QGraphicsDropShadowEffect(widget)
    effect.setBlurRadius(blur)
    effect.setOffset(0, y_offset)
    effect.setColor(QColor(15, 45, 95, alpha))
    widget.setGraphicsEffect(effect)


LIQUID_GLASS_LIGHT_STYLESHEET = """
QMainWindow, QWidget#CentralWidget {
    background: qlineargradient(
        x1:0, y1:0, x2:0.9, y2:1,
        stop:0 #CBE3FF,
        stop:0.42 #E5F1FF,
        stop:1 #F6FAFF
    );
    color: #0A1220;
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
    font-size: 13px;
}

QDialog, QMessageBox, QInputDialog {
    background-color: #F4F8FF;
    color: #0A1220;
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
}

QDialog QLabel, QMessageBox QLabel, QInputDialog QLabel {
    color: #0A1220;
    font-size: 13px;
}

QDialog QPushButton, QMessageBox QPushButton, QInputDialog QPushButton {
    background-color: #007AFF;
    color: #FFFFFF;
    border: none;
    border-radius: 10px;
    padding: 7px 16px;
    font-weight: 600;
    min-width: 74px;
}

QDialog QPushButton:hover, QMessageBox QPushButton:hover {
    background-color: #0066D6;
}

/* Frosted Translucent Sidebar */
QWidget#Sidebar {
    background-color: rgba(255, 255, 255, 0.56);
    border-right: 1px solid rgba(255, 255, 255, 0.85);
}

QToolButton#NavButton {
    background-color: transparent;
    color: #3B4960;
    border: 1px solid transparent;
    border-radius: 16px;
    padding: 11px 16px;
    text-align: left;
    font-size: 13px;
    font-weight: 600;
}

QToolButton#NavButton:hover {
    background-color: rgba(255, 255, 255, 0.58);
    border: 1px solid rgba(255, 255, 255, 0.85);
    color: #0A1220;
}

QToolButton#NavButton:checked {
    background-color: rgba(255, 255, 255, 0.88);
    color: #007AFF;
    border: 1.5px solid rgba(0, 122, 255, 0.30);
    font-weight: 700;
}

/* Header & Title */
QLabel#AppLogo {
    color: #0A1220;
    font-size: 20px;
    font-weight: 800;
    letter-spacing: 0.5px;
}

QLabel#PageTitle {
    color: #0A1220;
    font-size: 22px;
    font-weight: 700;
}

QLabel#PageSubtitle {
    color: #52627A;
    font-size: 13px;
}

QLabel#CardTitle {
    color: #0A1220;
    font-size: 15px;
    font-weight: 700;
}

QLabel#SectionEyebrow {
    color: #5D6F88;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.9px;
}

/* Translucent Liquid Glass Cards */
QFrame#Card {
    background-color: rgba(255, 255, 255, 0.62);
    border: 1.5px solid rgba(255, 255, 255, 0.95);
    border-radius: 20px;
    padding: 15px;
}

QFrame#CardElevated {
    background-color: rgba(255, 255, 255, 0.78);
    border: 1px solid rgba(255, 255, 255, 0.96);
    border-radius: 16px;
    padding: 12px;
}

QLabel#StatValue {
    color: #0A1220;
    font-size: 24px;
    font-weight: 700;
}

QLabel#StatLabel {
    color: #52627A;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.6px;
}

QLabel#BadgeProtected {
    background-color: rgba(22, 163, 74, 0.14);
    color: #15803D;
    border: 1px solid rgba(22, 163, 74, 0.34);
    border-radius: 15px;
    padding: 6px 14px;
    font-weight: 700;
    font-size: 12px;
}

QLabel#BadgeWarning {
    background-color: rgba(245, 158, 11, 0.16);
    color: #B45309;
    border: 1px solid rgba(245, 158, 11, 0.38);
    border-radius: 15px;
    padding: 6px 14px;
    font-weight: 700;
    font-size: 12px;
}

QLabel#BadgeDanger {
    background-color: rgba(239, 68, 68, 0.14);
    color: #DC2626;
    border: 1px solid rgba(239, 68, 68, 0.34);
    border-radius: 15px;
    padding: 6px 14px;
    font-weight: 700;
    font-size: 12px;
}

QPushButton#PrimaryButton {
    background-color: #007AFF;
    color: #FFFFFF;
    border: none;
    border-radius: 14px;
    padding: 10px 18px;
    font-weight: 600;
}

QPushButton#PrimaryButton:hover {
    background-color: #0066D6;
}

QPushButton#SecondaryButton {
    background-color: rgba(255, 255, 255, 0.85);
    color: #007AFF;
    border: 1px solid rgba(203, 213, 225, 0.85);
    border-radius: 14px;
    padding: 9px 16px;
    font-weight: 600;
}

QPushButton#SecondaryButton:hover {
    background-color: rgba(0, 122, 255, 0.10);
}

QPushButton#DangerButton {
    background-color: rgba(239, 68, 68, 0.14);
    color: #DC2626;
    border: 1px solid rgba(239, 68, 68, 0.34);
    border-radius: 14px;
    padding: 9px 16px;
    font-weight: 600;
}

QPushButton#DangerButton:hover {
    background-color: rgba(239, 68, 68, 0.22);
}

QPushButton#SegmentChip {
    background-color: rgba(255, 255, 255, 0.72);
    color: #3B4960;
    border: 1px solid rgba(203, 213, 225, 0.85);
    border-radius: 12px;
    padding: 8px 14px;
    font-weight: 600;
}

QPushButton#SegmentChip:checked {
    background-color: rgba(0, 122, 255, 0.14);
    color: #007AFF;
    border: 1.5px solid #007AFF;
}

/* iOS-inspired Switch styling on QCheckBox */
QCheckBox {
    spacing: 8px;
    color: #0A1220;
    font-weight: 600;
}

QCheckBox::indicator {
    width: 42px;
    height: 24px;
    border-radius: 12px;
    background-color: rgba(148, 163, 184, 0.35);
    border: 1px solid rgba(148, 163, 184, 0.45);
}

QCheckBox::indicator:checked {
    background-color: #22C55E;
    border: 1px solid #16A34A;
}

QLineEdit, QComboBox, QTextEdit {
    background-color: rgba(255, 255, 255, 0.88);
    color: #0A1220;
    border: 1px solid rgba(203, 213, 225, 0.90);
    border-radius: 12px;
    padding: 8px 12px;
}

QTableWidget {
    background-color: rgba(255, 255, 255, 0.65);
    color: #0A1220;
    border: 1px solid rgba(255, 255, 255, 0.92);
    border-radius: 14px;
    gridline-color: rgba(203, 213, 225, 0.55);
}

QHeaderView::section {
    background-color: rgba(241, 247, 255, 0.90);
    color: #475569;
    font-weight: 700;
    font-size: 11px;
    border: none;
    padding: 8px;
}

QScrollArea {
    background: transparent;
    border: none;
}

QScrollArea > QWidget > QWidget {
    background: transparent;
}
"""
