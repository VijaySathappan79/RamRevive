"""Windows 11-inspired design system, near-black dark palette, light palette, and sizing."""

from __future__ import annotations

import sys

DARK_PALETTE = {
    "bg_window": "#050608",
    "bg_sidebar": "#0A0B0F",
    "bg_card": "#101217",
    "bg_card_alt": "#161920",
    "bg_input": "#08090C",
    "border": "#1E222B",
    "border_strong": "#2C3240",
    "text_primary": "#F3F4F6",
    "text_secondary": "#9CA3AF",
    "text_muted": "#6B7280",
    "accent": "#00A8FF",
    "accent_hover": "#0090DB",
    "cyan": "#22D3EE",
    "accent_soft": "rgba(0, 168, 255, 0.14)",
    "success": "#10B981",
    "success_soft": "rgba(16, 185, 129, 0.14)",
    "warning": "#F59E0B",
    "warning_soft": "rgba(245, 158, 11, 0.14)",
    "critical": "#EF4444",
    "critical_soft": "rgba(239, 68, 68, 0.15)",
    "chart_bg": "#0A0B0F",
    "chart_grid": "#1E222B",
    "table_alt": "#0D0F14",
}

LIGHT_PALETTE = {
    "bg_window": "#F4F6F9",
    "bg_sidebar": "#ECEFF4",
    "bg_card": "#FFFFFF",
    "bg_card_alt": "#F1F4F8",
    "bg_input": "#FFFFFF",
    "border": "#D8DEE9",
    "border_strong": "#BCC6D6",
    "text_primary": "#0F172A",
    "text_secondary": "#475569",
    "text_muted": "#64748B",
    "accent": "#0078D4",
    "accent_hover": "#0063B1",
    "cyan": "#0891B2",
    "accent_soft": "rgba(0, 120, 212, 0.12)",
    "success": "#059669",
    "success_soft": "rgba(5, 150, 105, 0.12)",
    "warning": "#D97706",
    "warning_soft": "rgba(217, 119, 6, 0.12)",
    "critical": "#DC2626",
    "critical_soft": "rgba(220, 38, 38, 0.12)",
    "chart_bg": "#FFFFFF",
    "chart_grid": "#E2E8F0",
    "table_alt": "#F8FAFC",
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
        pal["accent"] = accent_override
    return pal


def get_stylesheet(theme: str, accent_override: str | None = None, ui_scale: int = 100) -> str:
    p = get_palette(theme, accent_override=accent_override)
    base_pt = max(11, round(13 * (ui_scale / 100.0)))
    title_pt = max(16, round(19 * (ui_scale / 100.0)))
    card_val_pt = max(18, round(22 * (ui_scale / 100.0)))
    return f"""
    QMainWindow, QDialog {{
        background-color: {p["bg_window"]};
        color: {p["text_primary"]};
        font-family: "Segoe UI", "Arial", sans-serif;
        font-size: {base_pt}px;
    }}
    QWidget {{
        color: {p["text_primary"]};
        font-family: "Segoe UI", "Arial", sans-serif;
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
        background-color: {p["bg_sidebar"]};
        border-bottom: 1px solid {p["border"]};
    }}
    QFrame#Card {{
        background-color: {p["bg_card"]};
        border: 1px solid {p["border"]};
        border-radius: 12px;
    }}
    QFrame#AlertBanner {{
        background-color: {p["warning_soft"]};
        border: 1px solid {p["warning"]};
        border-radius: 10px;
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
        font-weight: 700;
        color: {p["text_primary"]};
    }}
    QLabel#PageSubtitle {{
        font-size: 12px;
        color: {p["text_secondary"]};
    }}
    QLabel#SectionTitle {{
        font-size: 14px;
        font-weight: 600;
        color: {p["text_primary"]};
    }}
    QLabel#CardTitle {{
        font-size: 11px;
        font-weight: 600;
        letter-spacing: 0.6px;
        color: {p["text_secondary"]};
    }}
    QLabel#CardValue {{
        font-size: {card_val_pt}px;
        font-weight: 700;
        color: {p["text_primary"]};
    }}
    QLabel#MutedText {{
        color: {p["text_secondary"]};
        font-size: 12px;
    }}
    QLabel#BadgeProtected {{
        background-color: {p["success_soft"]};
        color: {p["success"]};
        border: 1px solid {p["success"]};
        border-radius: 9px;
        padding: 4px 10px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#StatusPill {{
        background-color: {p["bg_card"]};
        color: {p["text_secondary"]};
        border: 1px solid {p["border"]};
        border-radius: 10px;
        padding: 4px 10px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#StatusPill[active="true"] {{
        background-color: {p["success_soft"]};
        color: {p["success"]};
        border: 1px solid {p["success"]};
    }}
    QPushButton#NavButton {{
        background-color: transparent;
        color: {p["text_secondary"]};
        border: none;
        border-radius: 8px;
        padding: 8px 12px;
        min-height: 22px;
        text-align: left;
        font-size: {base_pt}px;
        font-weight: 500;
    }}
    QPushButton#NavButton:hover {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_primary"]};
    }}
    QPushButton#NavButton:checked {{
        background-color: {p["accent_soft"]};
        color: {p["accent"]};
        font-weight: 700;
        border-left: 3px solid {p["accent"]};
    }}
    QPushButton {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_primary"]};
        border: 1px solid {p["border_strong"]};
        border-radius: 8px;
        padding: 5px 12px;
        min-height: 22px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        border-color: {p["accent"]};
        background-color: {p["bg_card"]};
    }}
    QPushButton:focus {{
        border-color: {p["cyan"]};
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
        border-radius: 8px;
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
        color: #041B12;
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
        border: 1px solid {p["border_strong"]};
        border-radius: 8px;
        padding: 5px 10px;
        min-height: 22px;
    }}
    QPlainTextEdit {{
        background-color: {p["bg_input"]};
        color: {p["text_primary"]};
        border: 1px solid {p["border_strong"]};
        border-radius: 8px;
        padding: 8px 10px;
        min-height: 96px;
    }}
    QLineEdit:focus, QSpinBox:focus, QComboBox:focus, QPlainTextEdit:focus {{
        border-color: {p["accent"]};
    }}
    QTableWidget {{
        background-color: {p["bg_card"]};
        alternate-background-color: {p["table_alt"]};
        border: 1px solid {p["border"]};
        border-radius: 10px;
        gridline-color: {p["border"]};
        selection-background-color: {p["accent_soft"]};
        selection-color: {p["text_primary"]};
    }}
    QTableWidget::item {{
        padding: 4px 8px;
    }}
    QTableCornerButton::section {{
        background-color: {p["bg_card_alt"]};
        border: none;
        border-bottom: 1px solid {p["border"]};
    }}
    QHeaderView::section {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_secondary"]};
        border: none;
        border-bottom: 1px solid {p["border"]};
        padding: 7px 10px;
        font-weight: 600;
        font-size: 12px;
    }}
    QTabWidget::pane {{
        border: 1px solid {p["border"]};
        border-radius: 10px;
        background-color: {p["bg_card"]};
        padding: 6px;
    }}
    QTabBar::tab {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_secondary"]};
        border: 1px solid {p["border"]};
        border-top-left-radius: 8px;
        border-top-right-radius: 8px;
        padding: 6px 14px;
        margin-right: 4px;
    }}
    QTabBar::tab:selected {{
        background-color: {p["bg_card"]};
        color: {p["accent"]};
        font-weight: 600;
    }}
    QProgressBar {{
        background-color: {p["bg_card_alt"]};
        border: none;
        border-radius: 3px;
        height: 6px;
        text-align: center;
    }}
    QProgressBar::chunk {{
        background-color: {p["accent"]};
        border-radius: 3px;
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
    QCheckBox {{
        spacing: 8px;
    }}
    QCheckBox::indicator {{
        width: 16px;
        height: 16px;
        border-radius: 4px;
        border: 1px solid {p["border_strong"]};
        background-color: {p["bg_input"]};
    }}
    QCheckBox::indicator:hover {{
        border-color: {p["accent"]};
    }}
    QCheckBox::indicator:checked {{
        background-color: {p["accent"]};
        border-color: {p["accent"]};
    }}
    QCheckBox::indicator:disabled {{
        background-color: {p["bg_window"]};
        border-color: {p["border"]};
    }}
    """
