"""Windows 11-inspired design system: Spotify-style pitch-black dark mode, light mode, and sizing."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from typing import Any

from PySide6.QtCore import QCoreApplication, QPointF, Qt
from PySide6.QtGui import QColor, QPainter, QPen, QPixmap, QPolygonF
from PySide6.QtGui import QPalette

DARK_PALETTE = {
    "bg_window": "#000000",
    "bg_sidebar": "#0A0A0A",
    "bg_surface": "#060606",
    "bg_card": "#121212",
    "bg_card_alt": "#1E1E1E",
    "bg_hover": "#282828",
    "bg_input": "#121212",
    "border": "#242424",
    "border_strong": "#383838",
    "text_primary": "#FFFFFF",
    "text_secondary": "#B3B3B3",
    "text_muted": "#8C8C8C",
    "accent": "#00A8FF",
    "accent_hover": "#33BAFF",
    "cyan": "#22D3EE",
    "accent_soft": "rgba(0, 168, 255, 0.16)",
    "success": "#1DB954",
    "success_soft": "rgba(29, 185, 84, 0.18)",
    "warning": "#F59E0B",
    "warning_soft": "rgba(245, 158, 11, 0.18)",
    "critical": "#F15E6C",
    "critical_soft": "rgba(241, 94, 108, 0.18)",
    "chart_bg": "#0A0A0A",
    "chart_grid": "#1F1F1F",
    "table_alt": "#161616",
}

LIGHT_PALETTE = {
    "bg_window": "#F3F3F3",
    "bg_sidebar": "#EAECEF",
    "bg_surface": "#EFEFEF",
    "bg_card": "#FFFFFF",
    "bg_card_alt": "#F6F7F9",
    "bg_hover": "#EBEEF2",
    "bg_input": "#FFFFFF",
    "border": "#E3E6EC",
    "border_strong": "#C7CDD6",
    "text_primary": "#1A1D21",
    "text_secondary": "#4B5563",
    "text_muted": "#6B7280",
    "accent": "#0067C0",
    "accent_hover": "#005A9E",
    "cyan": "#0891B2",
    "accent_soft": "rgba(0, 103, 192, 0.12)",
    "success": "#059669",
    "success_soft": "rgba(5, 150, 105, 0.14)",
    "warning": "#F59E0B",
    "warning_soft": "rgba(245, 158, 11, 0.16)",
    "critical": "#C42B1C",
    "critical_soft": "rgba(196, 43, 28, 0.12)",
    "chart_bg": "#FFFFFF",
    "chart_grid": "#E5E7EB",
    "table_alt": "#F9FAFB",
}


def resolve_effective_theme(theme_setting: str) -> str:
    """Resolve 'system' theme using Windows Personalize registry setting when available."""
    mode = str(theme_setting or "dark").lower()
    if mode in ("dark", "light"):
        return mode
    if sys.platform == "win32":
        try:
            import winreg

            key_path = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ) as key:
                val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
                return "light" if int(val) == 1 else "dark"
        except OSError:
            pass
    return "dark"


def get_palette(theme: str, accent_override: str | None = None) -> dict[str, str]:
    effective = resolve_effective_theme(theme)
    pal = dict(LIGHT_PALETTE if effective == "light" else DARK_PALETTE)
    if accent_override and accent_override.startswith("#") and len(accent_override) in (4, 7):
        col = QColor(accent_override)
        if col.isValid():
            pal["accent"] = accent_override
            pal["accent_hover"] = (col.darker(115) if effective == "light" else col.lighter(118)).name()
            pal["accent_soft"] = f"rgba({col.red()}, {col.green()}, {col.blue()}, 0.16)"
    return pal


def build_qt_palette(theme: str, accent_override: str | None = None) -> QPalette:
    """Build a native QPalette matching the theme so Fusion widgets & arrows stay high-contrast."""
    p = get_palette(theme, accent_override=accent_override)
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(p["bg_window"]))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(p["text_primary"]))
    pal.setColor(QPalette.ColorRole.Base, QColor(p["bg_input"]))
    pal.setColor(QPalette.ColorRole.AlternateBase, QColor(p["table_alt"]))
    pal.setColor(QPalette.ColorRole.ToolTipBase, QColor(p["bg_card_alt"]))
    pal.setColor(QPalette.ColorRole.ToolTipText, QColor(p["text_primary"]))
    pal.setColor(QPalette.ColorRole.Text, QColor(p["text_primary"]))
    pal.setColor(QPalette.ColorRole.Button, QColor(p["bg_card_alt"]))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(p["text_primary"]))
    pal.setColor(QPalette.ColorRole.BrightText, QColor("#FFFFFF"))
    pal.setColor(QPalette.ColorRole.Highlight, QColor(p["accent"]))
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor("#FFFFFF"))
    pal.setColor(QPalette.ColorRole.Mid, QColor("#383838" if resolve_effective_theme(theme) == "dark" else "#94A3B8"))
    pal.setColor(QPalette.ColorRole.Dark, QColor("#535353" if resolve_effective_theme(theme) == "dark" else "#64748B"))
    pal.setColor(QPalette.ColorRole.Light, QColor(p["border_strong"]))
    pal.setColor(QPalette.ColorRole.PlaceholderText, QColor(p["text_muted"]))
    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, QColor(p["text_muted"]))
    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, QColor(p["text_muted"]))
    return pal


def _ensure_control_icons(p: dict[str, str], theme_key: str) -> dict[str, str]:
    """Generate crisp checkbox checkmark and spin/combo arrow PNGs in temp dir for QSS."""
    if QCoreApplication.instance() is None:
        return {}
    out_dir = Path(tempfile.gettempdir()) / "ramrevive_icons" / theme_key
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return {}

    paths: dict[str, str] = {}
    fg = QColor(p["text_secondary"])

    def _save_pix(name: str, draw_fn: Any) -> None:
        fpath = out_dir / f"{name}.png"
        pix = QPixmap(14, 14)
        pix.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pix)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        draw_fn(painter)
        painter.end()
        if pix.save(str(fpath), "PNG"):
            paths[name] = fpath.as_posix()

    def _draw_check(painter: QPainter) -> None:
        pen = QPen(QColor("#FFFFFF"), 2.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        painter.drawLine(QPointF(3.0, 7.2), QPointF(6.0, 10.2))
        painter.drawLine(QPointF(6.0, 10.2), QPointF(11.2, 4.0))

    def _draw_up(painter: QPainter) -> None:
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(fg)
        painter.drawPolygon(QPolygonF([QPointF(7.0, 4.0), QPointF(11.0, 9.5), QPointF(3.0, 9.5)]))

    def _draw_down(painter: QPainter) -> None:
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(fg)
        painter.drawPolygon(QPolygonF([QPointF(3.0, 4.5), QPointF(11.0, 4.5), QPointF(7.0, 10.0)]))

    _save_pix("check", _draw_check)
    _save_pix("up", _draw_up)
    _save_pix("down", _draw_down)
    return paths


def get_stylesheet(theme: str, accent_override: str | None = None, ui_scale: int = 100) -> str:
    p = get_palette(theme, accent_override=accent_override)
    effective = resolve_effective_theme(theme)
    icons = _ensure_control_icons(p, effective)
    check_css = f'image: url("{icons["check"]}");' if "check" in icons else ""
    up_css = f'image: url("{icons["up"]}"); width: 10px; height: 10px;' if "up" in icons else ""
    down_css = f'image: url("{icons["down"]}"); width: 10px; height: 10px;' if "down" in icons else ""
    scale = ui_scale / 100.0
    base_pt = max(12, round(13 * scale))
    title_pt = max(18, round(22 * scale))
    card_val_pt = max(19, round(21 * scale))
    return f"""
    QMainWindow, QDialog {{
        background-color: {p["bg_window"]};
        color: {p["text_primary"]};
        font-family: "Segoe UI Variable", "Segoe UI", "Arial", sans-serif;
        font-size: {base_pt}px;
    }}
    QWidget {{
        color: {p["text_primary"]};
        font-family: "Segoe UI Variable", "Segoe UI", "Arial", sans-serif;
        font-size: {base_pt}px;
        outline: none;
    }}
    QWidget#ScrollContent {{
        background-color: transparent;
    }}
    QToolTip {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_primary"]};
        border: 1px solid {p["border_strong"]};
        border-radius: 6px;
        padding: 6px 10px;
    }}
    QFrame#Sidebar {{
        background-color: {p["bg_sidebar"]};
        border-right: 1px solid {p["border"]};
    }}
    QFrame#TopBar {{
        background-color: {p["bg_surface"]};
        border-bottom: 1px solid {p["border"]};
    }}
    QFrame#Card {{
        background-color: {p["bg_card"]};
        border: 1px solid {p["border"]};
        border-radius: 10px;
    }}
    QFrame#AppCard {{
        background-color: {p["bg_card"]};
        border: 1px solid {p["border"]};
        border-radius: 10px;
    }}
    QFrame#AppCard:hover {{
        background-color: {p["bg_hover"]};
        border: 1px solid {p["border_strong"]};
    }}
    QFrame#SettingRow {{
        background-color: transparent;
        border: none;
        border-bottom: 1px solid {p["border"]};
    }}
    QFrame#SettingRow[last="true"] {{
        border-bottom: none;
    }}
    QFrame#AlertBanner {{
        background-color: {p["warning_soft"]};
        border: 1px solid {p["warning"]};
        border-radius: 8px;
    }}
    QFrame#AlertBanner[severity="critical"] {{
        background-color: {p["critical_soft"]};
        border: 1px solid {p["critical"]};
    }}
    QFrame#AlertBanner[severity="info"] {{
        background-color: {p["accent_soft"]};
        border: 1px solid {p["accent"]};
    }}
    QLabel#PageTitle {{
        font-size: {title_pt}px;
        font-weight: 600;
        color: {p["text_primary"]};
    }}
    QLabel#PageSubtitle {{
        font-size: 12px;
        color: {p["text_muted"]};
    }}
    QLabel#SectionTitle {{
        font-size: 14px;
        font-weight: 600;
        color: {p["text_primary"]};
    }}
    QLabel#CardTitle {{
        font-size: 12px;
        font-weight: 600;
        color: {p["text_secondary"]};
    }}
    QLabel#CardValue {{
        font-size: {card_val_pt}px;
        font-weight: 600;
        color: {p["text_primary"]};
    }}
    QLabel#MutedText {{
        color: {p["text_muted"]};
        font-size: 12px;
    }}
    QLabel#BadgeProtected {{
        background-color: {p["success_soft"]};
        color: {p["success"]};
        border: 1px solid {p["success"]};
        border-radius: 6px;
        padding: 4px 10px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#StatusPill {{
        background-color: {p["bg_card"]};
        color: {p["text_secondary"]};
        border: 1px solid {p["border"]};
        border-radius: 6px;
        padding: 4px 12px;
        font-size: 12px;
        font-weight: 600;
    }}
    QLabel#StatusPill[active="true"] {{
        background-color: {p["success_soft"]};
        color: {p["success"]};
        border: 1px solid {p["success"]};
    }}
    QLabel#InlineToast {{
        background-color: {p["accent_soft"]};
        color: {p["text_primary"]};
        border: 1px solid {p["accent"]};
        border-radius: 6px;
        padding: 4px 10px;
        font-size: 12px;
        font-weight: 600;
    }}
    QLabel#InlineToast[kind="success"] {{
        background-color: {p["success_soft"]};
        color: {p["success"]};
        border: 1px solid {p["success"]};
    }}
    QLabel#InlineToast[kind="warning"] {{
        background-color: {p["warning_soft"]};
        color: {p["warning"]};
        border: 1px solid {p["warning"]};
    }}
    QPushButton#NavButton {{
        background-color: transparent;
        color: {p["text_secondary"]};
        border: none;
        border-radius: 6px;
        padding: 8px 12px;
        min-height: 22px;
        text-align: left;
        font-size: {base_pt}px;
        font-weight: 500;
    }}
    QPushButton#NavButton[collapsed="true"] {{
        padding: 8px 0px;
        padding-left: 15px;
        padding-right: 15px;
        text-align: center;
    }}
    QPushButton#NavButton:hover {{
        background-color: {p["bg_card"]};
        color: {p["text_primary"]};
    }}
    QPushButton#NavButton:checked {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_primary"]};
        font-weight: 600;
        border-left: 3px solid {p["accent"]};
    }}
    QPushButton {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_primary"]};
        border: 1px solid {p["border"]};
        border-radius: 6px;
        padding: 6px 14px;
        min-height: 20px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        border-color: {p["border_strong"]};
        background-color: {p["bg_hover"]};
    }}
    QPushButton:focus {{
        border-color: {p["accent"]};
    }}
    QPushButton#IconBtn,
    QPushButton#IconPrimaryBtn,
    QPushButton#IconWarnBtn,
    QPushButton#IconDangerBtn {{
        min-width: 32px;
        max-width: 32px;
        min-height: 32px;
        max-height: 32px;
        padding: 0px;
        border-radius: 6px;
    }}
    QPushButton#IconBtn {{
        background-color: {p["bg_card_alt"]};
        border: 1px solid {p["border_strong"]};
    }}
    QPushButton#IconBtn:hover {{
        border-color: {p["accent"]};
        background-color: {p["bg_hover"]};
    }}
    QPushButton#IconPrimaryBtn {{
        background-color: {p["accent_soft"]};
        border: 1px solid {p["accent"]};
    }}
    QPushButton#IconPrimaryBtn:hover {{
        background-color: {p["accent"]};
    }}
    QPushButton#IconWarnBtn {{
        background-color: {p["warning_soft"]};
        border: 1px solid {p["warning"]};
    }}
    QPushButton#IconWarnBtn:hover {{
        background-color: {p["warning"]};
    }}
    QPushButton#IconDangerBtn {{
        background-color: {p["critical_soft"]};
        border: 1px solid {p["critical"]};
    }}
    QPushButton#IconDangerBtn:hover {{
        background-color: {p["critical"]};
    }}
    QPushButton:disabled,
    QPushButton#PrimaryButton:disabled,
    QPushButton#SuccessButton:disabled,
    QPushButton#WarningButton:disabled,
    QPushButton#DangerButton:disabled,
    QPushButton#IconBtn:disabled,
    QPushButton#IconPrimaryBtn:disabled,
    QPushButton#IconWarnBtn:disabled,
    QPushButton#IconDangerBtn:disabled {{
        color: {p["text_muted"]};
        background-color: {p["bg_window"]};
        border: 1px solid {p["border"]};
    }}
    QPushButton#PrimaryButton {{
        background-color: {p["accent"]};
        color: #FFFFFF;
        border: none;
    }}
    QPushButton#PrimaryButton:hover {{
        background-color: {p["accent_hover"]};
    }}
    QPushButton#SuccessButton {{
        background-color: {p["success"]};
        color: #031A10;
        border: none;
    }}
    QPushButton#WarningButton {{
        background-color: {p["warning"]};
        color: #1A1002;
        border: none;
    }}
    QPushButton#DangerButton {{
        background-color: {p["critical"]};
        color: #FFFFFF;
        border: none;
    }}
    QLineEdit, QSpinBox, QComboBox {{
        background-color: {p["bg_input"]};
        color: {p["text_primary"]};
        border: 1px solid {p["border"]};
        border-bottom: 1.5px solid {p["border_strong"]};
        border-radius: 6px;
        padding: 5px 10px;
        min-height: 22px;
    }}
    QSpinBox::up-button, QSpinBox::down-button {{
        subcontrol-origin: border;
        width: 22px;
        background-color: {p["bg_card_alt"]};
        border-left: 1px solid {p["border"]};
    }}
    QSpinBox::up-button {{
        subcontrol-position: top right;
        border-top-right-radius: 5px;
    }}
    QSpinBox::down-button {{
        subcontrol-position: bottom right;
        border-bottom-right-radius: 5px;
    }}
    QSpinBox::up-button:hover, QSpinBox::down-button:hover {{
        background-color: {p["accent_soft"]};
    }}
    QSpinBox::up-arrow {{
        {up_css}
    }}
    QSpinBox::down-arrow {{
        {down_css}
    }}
    QComboBox::drop-down {{
        subcontrol-origin: padding;
        subcontrol-position: top right;
        width: 24px;
        border-left: none;
    }}
    QComboBox::down-arrow {{
        {down_css}
    }}
    QComboBox QAbstractItemView {{
        background-color: {p["bg_card"]};
        color: {p["text_primary"]};
        border: 1px solid {p["border_strong"]};
        selection-background-color: {p["accent_soft"]};
        selection-color: {p["text_primary"]};
    }}
    QPlainTextEdit {{
        background-color: {p["bg_input"]};
        color: {p["text_primary"]};
        border: 1px solid {p["border"]};
        border-radius: 6px;
        padding: 8px 10px;
        min-height: 92px;
    }}
    QLineEdit:focus, QSpinBox:focus, QComboBox:focus, QPlainTextEdit:focus {{
        border: 1px solid {p["border"]};
        border-bottom: 2px solid {p["accent"]};
    }}
    QTableWidget {{
        background-color: {p["bg_card"]};
        alternate-background-color: {p["table_alt"]};
        border: 1px solid {p["border"]};
        border-radius: 8px;
        gridline-color: {p["border"]};
        selection-background-color: {p["accent_soft"]};
        selection-color: {p["text_primary"]};
    }}
    QTableWidget::item {{
        padding: 6px 12px;
        border-bottom: 1px solid {p["border"]};
    }}
    QTableWidget::item:hover {{
        background-color: {p["bg_hover"]};
    }}
    QTableCornerButton::section {{
        background-color: {p["bg_card_alt"]};
        border: none;
        border-bottom: 1px solid {p["border"]};
    }}
    QHeaderView::section {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_muted"]};
        border: none;
        border-bottom: 1px solid {p["border"]};
        padding: 8px 12px;
        font-weight: 600;
        font-size: 12px;
    }}
    QTabWidget::pane {{
        border: none;
        background-color: transparent;
        padding-top: 8px;
    }}
    QTabBar::tab {{
        background-color: transparent;
        color: {p["text_muted"]};
        border: none;
        border-bottom: 2px solid transparent;
        border-radius: 6px;
        min-width: 72px;
        padding: 7px 14px;
        margin-right: 4px;
        font-weight: 600;
    }}
    QTabBar::tab:hover {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_primary"]};
    }}
    QTabBar::tab:selected {{
        background-color: transparent;
        color: {p["text_primary"]};
        border-bottom: 2.5px solid {p["accent"]};
        font-weight: 600;
    }}
    QProgressBar {{
        background-color: {p["bg_card_alt"]};
        border: none;
        border-radius: 2px;
        min-height: 4px;
        max-height: 4px;
        text-align: center;
    }}
    QProgressBar::chunk {{
        background-color: {p["accent"]};
        border-radius: 2px;
    }}
    QScrollArea {{
        border: none;
        background-color: transparent;
    }}
    QScrollArea > QWidget > QWidget {{
        background-color: transparent;
    }}
    QScrollBar:vertical {{
        background: transparent;
        width: 8px;
        margin: 2px;
    }}
    QScrollBar::handle:vertical {{
        background: {p["border_strong"]};
        border-radius: 4px;
        min-height: 24px;
    }}
    QScrollBar::handle:vertical:hover {{
        background: {p["text_muted"]};
    }}
    QScrollBar:horizontal {{
        background: transparent;
        height: 8px;
        margin: 2px;
    }}
    QScrollBar::handle:horizontal {{
        background: {p["border_strong"]};
        border-radius: 4px;
        min-width: 24px;
    }}
    QScrollBar::handle:horizontal:hover {{
        background: {p["text_muted"]};
    }}
    QCheckBox {{
        spacing: 8px;
        color: {p["text_primary"]};
    }}
    QCheckBox::indicator {{
        width: 17px;
        height: 17px;
        border-radius: 4px;
        border: 1.5px solid {p["border_strong"]};
        background-color: {p["bg_input"]};
    }}
    QCheckBox::indicator:hover {{
        border-color: {p["accent"]};
    }}
    QCheckBox::indicator:checked {{
        background-color: {p["accent"]};
        border-color: {p["accent"]};
        {check_css}
    }}
    QCheckBox::indicator:disabled {{
        background-color: {p["bg_window"]};
        border-color: {p["border"]};
    }}
    """
