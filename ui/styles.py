"""Windows 11-inspired design system, color tokens, and dark/light/system themes."""

from __future__ import annotations

import sys

DARK_PALETTE = {
    "bg_window": "#0B1220",
    "bg_sidebar": "#111B2E",
    "bg_card": "#162338",
    "bg_card_alt": "#1C2C46",
    "bg_input": "#0E1729",
    "border": "#26364D",
    "border_strong": "#334866",
    "text_primary": "#F5F7FA",
    "text_secondary": "#9AA8BA",
    "text_muted": "#72839A",
    "accent": "#00A8FF",
    "accent_hover": "#0090DB",
    "cyan": "#00E5FF",
    "accent_soft": "rgba(0, 168, 255, 0.16)",
    "success": "#00E676",
    "success_soft": "rgba(0, 230, 118, 0.14)",
    "warning": "#FFB020",
    "warning_soft": "rgba(255, 176, 32, 0.15)",
    "critical": "#FF5252",
    "critical_soft": "rgba(255, 82, 82, 0.16)",
    "chart_bg": "#111B2E",
    "chart_grid": "#26364D",
    "table_alt": "#131E31",
}

LIGHT_PALETTE = {
    "bg_window": "#F4F7FB",
    "bg_sidebar": "#E9EFF7",
    "bg_card": "#FFFFFF",
    "bg_card_alt": "#F1F5FA",
    "bg_input": "#FFFFFF",
    "border": "#D5DFEC",
    "border_strong": "#BCCAD9",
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
        font-size: 15px;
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
        border-radius: 10px;
        padding: 4px 10px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#StatusPill {{
        background-color: {p["bg_card"]};
        color: {p["text_secondary"]};
        border: 1px solid {p["border"]};
        border-radius: 10px;
        padding: 5px 12px;
        font-size: 12px;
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
        padding: 9px 12px;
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
        padding: 5px 11px;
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
    QPushButton:disabled,
    QPushButton#PrimaryButton:disabled,
    QPushButton#SuccessButton:disabled,
    QPushButton#WarningButton:disabled,
    QPushButton#DangerButton:disabled {{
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
        color: #062214;
        border: none;
    }}
    QPushButton#WarningButton {{
        background-color: {p["warning"]};
        color: #1F1503;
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
        padding: 6px 10px;
        min-height: 22px;
    }}
    QPlainTextEdit {{
        background-color: {p["bg_input"]};
        color: {p["text_primary"]};
        border: 1px solid {p["border_strong"]};
        border-radius: 8px;
        padding: 8px 10px;
        min-height: 100px;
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
        padding: 6px 8px;
    }}
    QHeaderView::section {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_secondary"]};
        border: none;
        border-bottom: 1px solid {p["border"]};
        padding: 8px 10px;
        font-weight: 600;
        font-size: 12px;
    }}
    QTabWidget::pane {{
        border: 1px solid {p["border"]};
        border-radius: 10px;
        background-color: {p["bg_card"]};
        padding: 8px;
    }}
    QTabBar::tab {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_secondary"]};
        border: 1px solid {p["border"]};
        border-top-left-radius: 8px;
        border-top-right-radius: 8px;
        padding: 7px 14px;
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
        border-radius: 4px;
        height: 7px;
        text-align: center;
    }}
    QProgressBar::chunk {{
        background-color: {p["accent"]};
        border-radius: 4px;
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
    """
