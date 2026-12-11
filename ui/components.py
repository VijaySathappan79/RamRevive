"""Reusable UI components: vector icons, minimal cards, gauges, graphs, and dialogs."""

from __future__ import annotations

import os
import sys
from collections import OrderedDict, deque
from datetime import datetime
from pathlib import Path
from typing import Any

from PySide6.QtCore import Property, QEasingCurve, QFileInfo, QPointF, QPropertyAnimation, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPixmap, QPolygonF
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileIconProvider,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QStyle,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.optimizer import OptimizationCandidate, OptimizationReport
from core.windows_api import apply_windows_titlebar_theme
from ui.styles import get_palette, resolve_effective_theme


def _get_dpr() -> float:
    """Return active display device pixel ratio (>= 1.0) for crisp HiDPI rendering."""
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance()
    if app is not None:
        try:
            screen = app.primaryScreen()
            if screen is not None:
                return max(1.0, float(screen.devicePixelRatio()))
            return max(1.0, float(app.devicePixelRatio()))
        except Exception:
            pass
    return 1.0


def load_crisp_pixmap(image_path: Path, logical_size: int) -> QPixmap:
    """Load an image or multi-size .ico at exact HiDPI physical resolution."""
    if not image_path.exists():
        return QPixmap()
    dpr = _get_dpr()
    ic = QIcon(str(image_path))
    if not ic.isNull():
        pix = ic.pixmap(QSize(logical_size, logical_size), dpr)
        if not pix.isNull():
            return pix
    raw = QPixmap(str(image_path))
    if raw.isNull():
        return raw
    phys = max(1, int(round(logical_size * dpr)))
    scaled = raw.scaled(
        phys,
        phys,
        Qt.AspectRatioMode.KeepAspectRatio,
        Qt.TransformationMode.SmoothTransformation,
    )
    scaled.setDevicePixelRatio(dpr)
    return scaled


def _render_vector_pixmap(name: str, color: str, size: int, factor: float) -> QPixmap:
    phys = max(1, int(round(size * factor)))
    pix = QPixmap(phys, phys)
    pix.fill(Qt.GlobalColor.transparent)
    pix.setDevicePixelRatio(factor)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)

    scale = size / 24.0
    painter.scale(scale, scale)

    c = QColor(color)
    pen = QPen(c, 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)

    if name == "dashboard":
        painter.drawRoundedRect(QRectF(3, 3, 8, 8), 1.5, 1.5)
        painter.drawRoundedRect(QRectF(13, 3, 8, 5), 1.5, 1.5)
        painter.drawRoundedRect(QRectF(13, 10, 8, 11), 1.5, 1.5)
        painter.drawRoundedRect(QRectF(3, 13, 8, 8), 1.5, 1.5)
    elif name == "apps":
        painter.drawRoundedRect(QRectF(3, 4, 18, 14), 2, 2)
        painter.drawLine(3, 8, 21, 8)
        painter.drawLine(8, 21, 16, 21)
    elif name == "background":
        painter.drawRoundedRect(QRectF(4, 5, 16, 5), 1.5, 1.5)
        painter.drawRoundedRect(QRectF(4, 14, 16, 5), 1.5, 1.5)
        painter.drawPoint(8, 7.5)
        painter.drawPoint(8, 16.5)
    elif name == "processes":
        painter.drawLine(4, 7, 20, 7)
        painter.drawLine(4, 12, 20, 12)
        painter.drawLine(4, 17, 14, 17)
    elif name == "analysis":
        path = QPainterPath()
        path.moveTo(3, 13)
        path.lineTo(7, 13)
        path.lineTo(10, 5)
        path.lineTo(14, 19)
        path.lineTo(17, 13)
        path.lineTo(21, 13)
        painter.drawPath(path)
    elif name == "startup":
        painter.drawPolygon(QPolygonF([QPointF(13, 2), QPointF(4, 14), QPointF(12, 14), QPointF(11, 22), QPointF(20, 10), QPointF(12, 10)]))
    elif name == "virtual":
        painter.drawRect(QRectF(5, 5, 14, 14))
        painter.drawRect(QRectF(9, 9, 6, 6))
        for p in (9, 15):
            painter.drawLine(p, 2, p, 5)
            painter.drawLine(p, 19, p, 22)
            painter.drawLine(2, p, 5, p)
            painter.drawLine(19, p, 22, p)
    elif name == "history":
        painter.drawEllipse(QRectF(4, 4, 16, 16))
        painter.drawLine(12, 7, 12, 12)
        painter.drawLine(12, 12, 16, 14)
    elif name == "settings":
        painter.drawEllipse(QRectF(9, 9, 6, 6))
        painter.drawEllipse(QRectF(4, 4, 16, 16))
        painter.drawLine(12, 2, 12, 4)
        painter.drawLine(12, 20, 12, 22)
        painter.drawLine(2, 12, 4, 12)
        painter.drawLine(20, 12, 22, 12)
    elif name == "play":
        painter.setBrush(c)
        painter.drawPolygon(QPolygonF([QPointF(7, 5), QPointF(19, 12), QPointF(7, 19)]))
    elif name == "stop":
        painter.setBrush(c)
        painter.drawRoundedRect(QRectF(6, 6, 12, 12), 2, 2)
    elif name == "analyse":
        painter.drawEllipse(QRectF(4, 4, 12, 12))
        painter.drawLine(14.5, 14.5, 20, 20)
    elif name == "trim":
        # Clean sweep / broom-sparkle icon
        painter.drawLine(15, 4, 9, 12)
        painter.drawPolygon(QPolygonF([QPointF(6, 12), QPointF(13, 12), QPointF(16, 20), QPointF(4, 20)]))
    elif name == "close":
        painter.drawLine(6, 6, 18, 18)
        painter.drawLine(18, 6, 6, 18)
    elif name == "trash":
        painter.drawLine(4, 7, 20, 7)
        painter.drawLine(9, 4, 15, 4)
        painter.drawRoundedRect(QRectF(6, 7, 12, 13), 1.5, 1.5)
        painter.drawLine(10, 11, 10, 16)
        painter.drawLine(14, 11, 14, 16)
    elif name == "refresh":
        painter.drawArc(QRectF(4, 4, 16, 16), 35 * 16, 290 * 16)
        painter.drawLine(18, 4, 20, 8)
        painter.drawLine(20, 8, 16, 9)
    elif name == "info":
        painter.drawEllipse(QRectF(3, 3, 18, 18))
        painter.drawLine(12, 11, 12, 16)
        painter.drawPoint(12, 7.5)
    elif name == "folder":
        path = QPainterPath()
        path.moveTo(3, 6)
        path.lineTo(9, 6)
        path.lineTo(11, 8.5)
        path.lineTo(21, 8.5)
        path.lineTo(21, 19)
        path.lineTo(3, 19)
        path.closeSubpath()
        painter.drawPath(path)
    elif name == "theme":
        path = QPainterPath()
        path.addEllipse(QRectF(4, 4, 16, 16))
        painter.drawPath(path)
        painter.drawArc(QRectF(8, 7, 8, 10), 90 * 16, 180 * 16)
    elif name == "bell":
        path = QPainterPath()
        path.moveTo(6, 16)
        path.lineTo(6, 11)
        path.quadTo(6, 5, 12, 5)
        path.quadTo(18, 5, 18, 11)
        path.lineTo(18, 16)
        path.lineTo(20, 18)
        path.lineTo(4, 18)
        path.closeSubpath()
        painter.drawPath(path)
        painter.drawLine(10, 20, 14, 20)
    elif name == "export":
        painter.drawLine(12, 3, 12, 14)
        painter.drawLine(8, 10, 12, 14)
        painter.drawLine(16, 10, 12, 14)
        painter.drawLine(4, 17, 4, 20)
        painter.drawLine(4, 20, 20, 20)
        painter.drawLine(20, 20, 20, 17)
    elif name == "check_all":
        painter.drawRoundedRect(QRectF(4, 4, 16, 16), 2, 2)
        painter.drawLine(8, 12, 11, 15)
        painter.drawLine(11, 15, 16, 9)
    elif name == "uncheck_all":
        painter.drawRoundedRect(QRectF(4, 4, 16, 16), 2, 2)
        painter.drawLine(8, 12, 16, 12)
    elif name == "external":
        painter.drawLine(14, 4, 20, 4)
        painter.drawLine(20, 4, 20, 10)
        painter.drawLine(11, 13, 20, 4)
        painter.drawLine(10, 6, 5, 6)
        painter.drawLine(5, 6, 5, 19)
        painter.drawLine(5, 19, 18, 19)
        painter.drawLine(18, 19, 18, 14)
    elif name == "shield":
        path = QPainterPath()
        path.moveTo(12, 3)
        path.lineTo(19, 6)
        path.lineTo(19, 12)
        path.quadTo(19, 18, 12, 21)
        path.quadTo(5, 18, 5, 12)
        path.lineTo(5, 6)
        path.closeSubpath()
        painter.drawPath(path)
    elif name == "disable":
        painter.drawEllipse(QRectF(4, 4, 16, 16))
        painter.drawLine(7, 7, 17, 17)
    elif name == "enable":
        painter.drawEllipse(QRectF(4, 4, 16, 16))
        painter.drawLine(8, 12, 11, 15)
        painter.drawLine(11, 15, 16, 9)
    elif name == "reset":
        painter.drawArc(QRectF(4, 4, 16, 16), 145 * 16, -290 * 16)
        painter.drawLine(4, 5, 4, 9)
        painter.drawLine(4, 9, 8, 9)
    elif name == "save":
        painter.drawRoundedRect(QRectF(4, 4, 16, 16), 2, 2)
        painter.drawRect(QRectF(8, 4, 8, 5))
        painter.drawRect(QRectF(8, 13, 8, 7))
    elif name == "chevron_left":
        painter.drawLine(14, 6, 8, 12)
        painter.drawLine(8, 12, 14, 18)
    elif name == "chevron_right":
        painter.drawLine(10, 6, 16, 12)
        painter.drawLine(16, 12, 10, 18)

    painter.end()
    return pix


_VECTOR_ICON_CACHE: OrderedDict[tuple[str, str, int, float], QIcon] = OrderedDict()


def clear_vector_icon_cache() -> None:
    """Release cached vector QIcons to keep memory minimal after theme changes."""
    _VECTOR_ICON_CACHE.clear()


def make_vector_icon(name: str, color: str = "#F3F4F6", size: int = 20) -> QIcon:
    """Render and cache a crisp HiDPI anti-aliased vector line icon in the requested color."""
    dpr = round(_get_dpr(), 2)
    cache_key = (name, color, size, dpr)
    cached = _VECTOR_ICON_CACHE.get(cache_key)
    if cached is not None:
        _VECTOR_ICON_CACHE.move_to_end(cache_key)
        return cached
    icon = QIcon()
    for factor in sorted({1.0, 2.0, dpr}):
        icon.addPixmap(_render_vector_pixmap(name, color, size, factor))
    _VECTOR_ICON_CACHE[cache_key] = icon
    _VECTOR_ICON_CACHE.move_to_end(cache_key)
    while len(_VECTOR_ICON_CACHE) > 160:
        _VECTOR_ICON_CACHE.popitem(last=False)
    return icon


def create_icon_button(
    icon_name: str,
    tooltip: str,
    color: str = "#F3F4F6",
    object_name: str = "IconBtn",
    icon_size: int = 16,
) -> QPushButton:
    """Create a square icon-only action button with vector icon and tooltip."""
    btn = QPushButton()
    btn.setObjectName(object_name)
    btn.setIcon(make_vector_icon(icon_name, color=color, size=icon_size))
    btn.setIconSize(QSize(icon_size, icon_size))
    btn.setToolTip(tooltip)
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    btn.setProperty("icon_name", icon_name)
    btn.setProperty("icon_px", icon_size)
    return btn


class MetricCard(QFrame):
    """Windows 11 Fluent KPI card with clean hierarchy and non-clipping sizing."""

    def __init__(
        self,
        title: str,
        initial_value: str = "--",
        subtitle: str = "",
        tooltip: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.setMinimumWidth(0)
        self.setMinimumHeight(102)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        if tooltip:
            self.setToolTip(tooltip)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(4)

        self.title_label = QLabel(title)
        self.title_label.setObjectName("CardTitle")
        self.title_label.setMinimumHeight(16)

        self.value_label = QLabel(initial_value)
        self.value_label.setObjectName("CardValue")
        self.value_label.setMinimumHeight(28)

        self.subtitle_label = QLabel(subtitle)
        self.subtitle_label.setObjectName("MutedText")
        self.subtitle_label.setMinimumHeight(18)
        self.subtitle_label.setWordWrap(False)

        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setRange(0, 100)
        self.progress.setVisible(False)

        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)
        layout.addWidget(self.subtitle_label)
        layout.addWidget(self.progress)
        layout.addStretch(1)

    def set_value(self, value: str, subtitle: str | None = None, progress_pct: float | None = None) -> None:
        self.value_label.setText(value)
        if subtitle is not None:
            self.subtitle_label.setText(subtitle)
        if progress_pct is not None:
            self.progress.setVisible(True)
            self.progress.setValue(int(max(0, min(100, round(progress_pct)))))
        else:
            self.progress.setVisible(False)


class FluentToggle(QCheckBox):
    """Windows 11 Settings style animated pill toggle switch compatible with QCheckBox API."""

    def __init__(self, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._theme = theme
        self._accent: str | None = None
        self._knob_pos = 0.0
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedSize(42, 22)
        self._anim = QPropertyAnimation(self, b"knobPos", self)
        self._anim.setDuration(120)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.toggled.connect(self._on_toggled)

    def _get_knob_pos(self) -> float:
        return self._knob_pos

    def _set_knob_pos(self, val: float) -> None:
        self._knob_pos = float(val)
        self.update()

    knobPos = Property(float, _get_knob_pos, _set_knob_pos)

    def set_theme(self, theme: str, accent_override: str | None = None) -> None:
        self._theme = theme
        if accent_override is not None:
            self._accent = accent_override
        self.update()

    def setChecked(self, checked: bool) -> None:
        super().setChecked(checked)
        self._anim.stop()
        self._knob_pos = 1.0 if checked else 0.0
        self.update()

    def _on_toggled(self, checked: bool) -> None:
        target = 1.0 if checked else 0.0
        if self.isVisible():
            self._anim.stop()
            self._anim.setStartValue(self._knob_pos)
            self._anim.setEndValue(target)
            self._anim.start()
        else:
            self._knob_pos = target
            self.update()

    def sizeHint(self) -> QSize:
        return QSize(42, 22)

    def hitButton(self, pos: Any) -> bool:
        return self.rect().contains(pos)

    def paintEvent(self, event: Any) -> None:
        p = get_palette(self._theme, accent_override=self._accent)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        rect = QRectF(1.0, 1.0, float(self.width() - 2), float(self.height() - 2))
        radius = rect.height() / 2.0
        if self.isChecked():
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(p["accent"]))
        else:
            painter.setPen(QPen(QColor(p["border_strong"]), 1.3))
            painter.setBrush(QColor(p["bg_input"]))
        painter.drawRoundedRect(rect, radius, radius)

        knob_d = 14.0
        x_off = rect.x() + 3.0 + (rect.width() - knob_d - 6.0) * self._knob_pos
        y_off = rect.y() + (rect.height() - knob_d) / 2.0
        knob_color = QColor("#FFFFFF") if self.isChecked() else QColor(p["text_secondary"])
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(knob_color)
        painter.drawEllipse(QRectF(x_off, y_off, knob_d, knob_d))


class FluentDialog(QDialog):
    """Base dialog applying native Windows 11 DWM dark/light title bar automatically."""

    def __init__(self, parent: QWidget | None = None, theme: str = "dark") -> None:
        super().__init__(parent)
        self._dialog_theme = theme

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        if sys.platform == "win32" and os.environ.get("QT_QPA_PLATFORM") != "offscreen":
            apply_windows_titlebar_theme(
                int(self.winId()), resolve_effective_theme(self._dialog_theme) == "dark"
            )


class SettingRow(QFrame):
    """Windows 11 Settings style horizontal row: label/description on left, control on right."""

    def __init__(
        self,
        title: str,
        description: str = "",
        control: QWidget | None = None,
        is_last: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("SettingRow")
        self.setProperty("last", "true" if is_last else "false")

        layout = QHBoxLayout(self)
        layout.setContentsMargins(18, 12, 18, 12)
        layout.setSpacing(16)

        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(2)

        t_lbl = QLabel(title)
        t_lbl.setStyleSheet("font-weight: 600;")
        text_col.addWidget(t_lbl)
        if description:
            d_lbl = QLabel(description)
            d_lbl.setObjectName("MutedText")
            d_lbl.setWordWrap(True)
            text_col.addWidget(d_lbl)

        layout.addLayout(text_col, 1)
        if control is not None:
            layout.addWidget(control, 0, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)


class UtilizationRing(QWidget):
    """Smooth Fluent-animated circular RAM utilization gauge with crisp pixel-scaled text."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._percent = 0.0
        self._display_percent = 0.0
        self._theme = "dark"
        self._accent: str | None = None
        self._status_text = "Healthy"
        self.setMinimumSize(172, 172)
        self._anim = QPropertyAnimation(self, b"displayPercent", self)
        self._anim.setDuration(180)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    def _get_display_percent(self) -> float:
        return self._display_percent

    def _set_display_percent(self, val: float) -> None:
        self._display_percent = float(val)
        self.update()

    displayPercent = Property(float, _get_display_percent, _set_display_percent)

    def set_theme(self, theme: str, accent_override: str | None = None) -> None:
        self._theme = theme
        if accent_override is not None:
            self._accent = accent_override
        self.update()

    def set_value(self, percent: float, status_text: str = "") -> None:
        target = max(0.0, min(100.0, float(percent)))
        self._percent = target
        self._status_text = status_text or (
            "High" if target >= 90 else "Elevated" if target >= 80 else "Healthy"
        )
        if self.isVisible() and abs(target - self._display_percent) >= 0.4:
            self._anim.stop()
            self._anim.setStartValue(self._display_percent)
            self._anim.setEndValue(target)
            self._anim.start()
        else:
            self._anim.stop()
            self._display_percent = target
            self.update()

    def paintEvent(self, event: Any) -> None:
        p = get_palette(self._theme, accent_override=self._accent)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        size = max(80.0, float(min(self.width(), self.height()) - 20))
        rect = QRectF(
            (self.width() - size) / 2.0,
            (self.height() - size) / 2.0,
            size,
            size,
        )

        track_pen = QPen(QColor(p["border_strong"]), 10, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(track_pen)
        painter.drawArc(rect, 0, 360 * 16)

        val = self._display_percent
        if val >= 90:
            arc_color = QColor(p["critical"])
        elif val >= 80:
            arc_color = QColor(p["warning"])
        else:
            arc_color = QColor(p["accent"])

        arc_pen = QPen(arc_color, 10, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(arc_pen)
        span_angle = -int((val / 100.0) * 360 * 16)
        painter.drawArc(rect, 90 * 16, span_angle)

        painter.setPen(QColor(p["text_primary"]))
        val_font = QFont("Segoe UI Variable")
        val_font.setWeight(QFont.Weight.DemiBold)
        val_font.setPixelSize(max(18, int(size * 0.175)))
        painter.setFont(val_font)
        val_rect = QRectF(rect.x() + 14, rect.y() + size * 0.25, size - 28, size * 0.34)
        painter.drawText(val_rect, Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignBottom, f"{self._percent:.1f}%")

        painter.setPen(QColor(p["text_muted"]))
        sub_font = QFont("Segoe UI Variable")
        sub_font.setWeight(QFont.Weight.DemiBold)
        sub_font.setPixelSize(max(11, int(size * 0.085)))
        painter.setFont(sub_font)
        sub_rect = QRectF(rect.x() + 14, rect.y() + size * 0.60, size - 28, size * 0.22)
        painter.drawText(sub_rect, Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop, self._status_text)


class LightweightLineChart(QWidget):
    """Zero-dependency pure-PySide6 QPainter real-time line chart with fixed circular buffers."""

    def __init__(
        self,
        max_points: int = 90,
        theme: str = "dark",
        series_specs: list[tuple[str, str, bool]] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.max_points = max_points
        self._theme = theme
        self._accent: str | None = None
        specs = series_specs or [
            ("ram", "#00A8FF", False),
            ("commit", "#22D3EE", True),
            ("cpu", "#10B981", False),
        ]
        self._series_specs = specs
        self._buffers: dict[str, deque[float]] = {
            name: deque(maxlen=max_points) for name, _, _ in specs
        }
        self.setMinimumHeight(175)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def wheelEvent(self, event: Any) -> None:
        event.ignore()

    def set_theme(self, theme: str, accent_override: str | None = None) -> None:
        self._theme = theme
        if accent_override is not None:
            self._accent = accent_override
        self.update()

    def append_values(self, **values: float) -> None:
        for name, _, _ in self._series_specs:
            if name in values:
                self._buffers[name].append(max(0.0, min(100.0, float(values[name]))))
        self.update()

    def set_series_data(self, **series_lists: list[float]) -> None:
        for name, _, _ in self._series_specs:
            if name in series_lists:
                buf = self._buffers[name]
                buf.clear()
                for val in series_lists[name][-self.max_points :]:
                    buf.append(max(0.0, min(100.0, float(val))))
        self.update()

    def paintEvent(self, event: Any) -> None:
        p = get_palette(self._theme, accent_override=self._accent)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        outer = QRectF(self.rect())
        painter.fillRect(outer, QColor(p["chart_bg"]))

        left_pad = 36.0
        right_pad = 10.0
        top_pad = 10.0
        bottom_pad = 10.0
        plot_w = max(20.0, outer.width() - left_pad - right_pad)
        plot_h = max(20.0, outer.height() - top_pad - bottom_pad)
        plot_rect = QRectF(left_pad, top_pad, plot_w, plot_h)

        # Horizontal grid lines & percentage axis labels
        grid_pen = QPen(QColor(p["chart_grid"]), 1.0, Qt.PenStyle.SolidLine)
        label_pen = QPen(QColor(p["text_muted"]))
        font = QFont("Segoe UI")
        font.setPixelSize(11)
        painter.setFont(font)

        for pct_val in (0, 25, 50, 75, 100):
            y = plot_rect.bottom() - (pct_val / 100.0) * plot_rect.height()
            painter.setPen(grid_pen)
            painter.drawLine(QPointF(plot_rect.left(), y), QPointF(plot_rect.right(), y))
            painter.setPen(label_pen)
            lbl_rect = QRectF(0.0, y - 8.0, left_pad - 6.0, 16.0)
            painter.drawText(lbl_rect, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{pct_val}")

        # Draw series polylines cleanly inside plot_rect
        for idx, (name, color_hex, dashed) in enumerate(self._series_specs):
            pts_raw = self._buffers.get(name)
            if not pts_raw:
                continue
            n = len(pts_raw)
            path = QPainterPath()
            for i, val in enumerate(pts_raw):
                x = plot_rect.left() if n == 1 else plot_rect.left() + (i / (n - 1)) * plot_rect.width()
                y = plot_rect.bottom() - (val / 100.0) * plot_rect.height()
                if i == 0:
                    path.moveTo(x, y)
                else:
                    path.lineTo(x, y)

            if idx == 0 and n >= 2:
                fill_path = QPainterPath(path)
                last_x = plot_rect.right()
                fill_path.lineTo(last_x, plot_rect.bottom())
                fill_path.lineTo(plot_rect.left(), plot_rect.bottom())
                fill_path.closeSubpath()
                fill_color = QColor(color_hex)
                fill_color.setAlpha(28)
                painter.fillPath(fill_path, fill_color)

            pen_style = Qt.PenStyle.DashLine if dashed else Qt.PenStyle.SolidLine
            pen = QPen(QColor(color_hex), 2.0 if not dashed else 1.7, pen_style, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
            painter.setPen(pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(path)


class LivePerformanceChart(QFrame):
    """Real-time zero-overhead chart tracking RAM %, Commit %, and CPU %."""

    def __init__(self, max_points: int = 90, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.max_points = max_points

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(6)

        header = QHBoxLayout()
        title = QLabel("Live Activity")
        title.setObjectName("SectionTitle")
        self.legend_label = QLabel(
            "<span style='color:#00A8FF'>●</span> RAM &nbsp;&nbsp; "
            "<span style='color:#22D3EE'>●</span> Commit &nbsp;&nbsp; "
            "<span style='color:#10B981'>●</span> CPU"
        )
        self.legend_label.setObjectName("MutedText")
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self.legend_label)
        layout.addLayout(header)

        self.plot = LightweightLineChart(max_points=max_points, theme=theme)
        layout.addWidget(self.plot, 1)
        self.apply_theme(theme)

    @property
    def _ram_pts(self) -> deque[float]:
        return self.plot._buffers["ram"]

    @property
    def _commit_pts(self) -> deque[float]:
        return self.plot._buffers["commit"]

    @property
    def _cpu_pts(self) -> deque[float]:
        return self.plot._buffers["cpu"]

    def apply_theme(self, theme: str) -> None:
        self.plot.set_theme(theme)

    def add_sample(self, ram_pct: float, commit_pct: float, cpu_pct: float) -> None:
        self.plot.append_values(ram=ram_pct, commit=commit_pct, cpu=cpu_pct)


class SafeOptimizationDialog(FluentDialog):
    """User confirmation dialog for the safe optimization pipeline."""

    def __init__(self, plan: dict[str, Any], parent: QWidget | None = None, theme: str = "dark") -> None:
        super().__init__(parent, theme=theme)
        self.setWindowTitle("RamRevive — Clean Memory")
        self.resize(780, 500)
        self.plan = plan
        self.candidates: list[OptimizationCandidate] = plan.get("candidates", [])
        self._action_combos: list[QComboBox] = []
        p = get_palette(theme)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        stats = plan.get("initial_stats", {})
        avail_gb = stats.get("available", 0) / (1024 ** 3)
        total_gb = max(1, stats.get("total", 1)) / (1024 ** 3)
        pct = stats.get("percent", 0.0)

        header = QLabel("Clean Memory")
        header.setObjectName("PageTitle")
        layout.addWidget(header)

        summary = QLabel(
            f"{pct:.1f}% RAM used  •  {avail_gb:.2f} GB free of {total_gb:.2f} GB  •  Protected system apps excluded"
        )
        summary.setObjectName("MutedText")
        layout.addWidget(summary)

        self.self_gc_checkbox = QCheckBox("Free RamRevive temporary cache")
        self.self_gc_checkbox.setChecked(True)
        layout.addWidget(self.self_gc_checkbox)

        self.table = QTableWidget(len(self.candidates), 4, self)
        self.table.setHorizontalHeaderLabels(["Application", "RAM", "Type", "Action"])
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(False)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.table.setShowGrid(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(42)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        hv = self.table.horizontalHeader()
        hv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hv.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hv.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)

        for row, cand in enumerate(self.candidates):
            self.table.setItem(row, 0, QTableWidgetItem(cand.name))
            ram_item = QTableWidgetItem(f"{cand.ram_mb:,.1f} MB")
            ram_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.table.setItem(row, 1, ram_item)
            self.table.setItem(row, 2, QTableWidgetItem(cand.category))

            combo = QComboBox()
            combo.setMinimumWidth(132)
            combo.addItems(["Skip", "Free Memory", "Close App"])
            combo.setCurrentIndex(1 if row < 3 else 0)
            self.table.setCellWidget(row, 3, combo)
            self._action_combos.append(combo)

        if self.candidates:
            layout.addWidget(self.table, 1)
        else:
            self.table.setVisible(False)
            os_card = QFrame()
            os_card.setObjectName("Card")
            os_l = QVBoxLayout(os_card)
            os_l.setContentsMargins(16, 16, 16, 16)
            os_l.setSpacing(6)
            prot_os_mb = float(plan.get("protected_os_mb", 0.0))
            title_lbl = QLabel("No Non-OS Optimization Targets Available")
            title_lbl.setStyleSheet("font-size: 14px; font-weight: 700;")
            body_lbl = QLabel(
                f"Protected Windows OS, security, and system services currently hold {prot_os_mb:,.0f} MB of RAM, "
                "and RamRevive excludes those components for system stability. No eligible user apps exceed the cleanup threshold."
                if prot_os_mb > 0
                else "No eligible user or background apps currently exceed the cleanup threshold."
            )
            body_lbl.setObjectName("MutedText")
            body_lbl.setWordWrap(True)
            os_l.addWidget(title_lbl)
            os_l.addWidget(body_lbl)
            layout.addWidget(os_card, 1)

        btn_row = QHBoxLayout()
        skip_btn = QPushButton("Skip All", self)
        skip_btn.clicked.connect(lambda: self._set_all_actions(0))
        trim_all_btn = QPushButton("Free All", self)
        trim_all_btn.clicked.connect(lambda: self._set_all_actions(1))

        cancel_btn = create_icon_button("close", "Cancel", color=p["text_primary"])
        cancel_btn.clicked.connect(self.reject)

        confirm_btn = QPushButton("Run", self)
        confirm_btn.setObjectName("PrimaryButton")
        confirm_btn.setIcon(make_vector_icon("trim", color="#FFFFFF", size=15))
        confirm_btn.clicked.connect(self.accept)

        btn_row.addWidget(skip_btn)
        btn_row.addWidget(trim_all_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(confirm_btn)
        layout.addLayout(btn_row)
        skip_btn.setVisible(bool(self.candidates))
        trim_all_btn.setVisible(bool(self.candidates))

    def _set_all_actions(self, idx: int) -> None:
        for c in self._action_combos:
            c.setCurrentIndex(idx)

    def get_selected_operations(self) -> dict[str, Any]:
        trim_list: list[OptimizationCandidate] = []
        close_list: list[OptimizationCandidate] = []
        for cand, combo in zip(self.candidates, self._action_combos):
            choice = combo.currentText()
            if choice == "Free Memory":
                trim_list.append(cand)
            elif choice == "Close App":
                close_list.append(cand)
        return {
            "release_self_gc": self.self_gc_checkbox.isChecked(),
            "trim_candidates": trim_list,
            "close_candidates": close_list,
        }


class OptimizationResultDialog(FluentDialog):
    """Displays verified before/after memory metrics after optimization completes."""

    def __init__(
        self, report: OptimizationReport, parent: QWidget | None = None, theme: str = "dark"
    ) -> None:
        super().__init__(parent, theme=theme)
        self.setWindowTitle("RamRevive — Results")
        self.resize(740, 440)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        title = QLabel("Optimization Results")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        b = report.before_stats
        a = report.after_stats
        mb = 1024 * 1024
        summary = QLabel(
            f"Available RAM: {b['available'] / mb:,.0f} MB → {a['available'] / mb:,.0f} MB "
            f"({report.available_delta_mb:+.1f} MB)   •   Used: {b['percent']:.1f}% → {a['percent']:.1f}%"
        )
        summary.setWordWrap(True)
        layout.addWidget(summary)

        table = QTableWidget(len(report.results), 5)
        table.setHorizontalHeaderLabels(["Action", "Target", "Status", "Before (MB)", "After (MB)"])
        table.setAlternatingRowColors(True)
        table.setWordWrap(False)
        table.setTextElideMode(Qt.TextElideMode.ElideRight)
        table.setShowGrid(False)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(38)
        hv = table.horizontalHeader()
        hv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hv.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hv.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)

        action_labels = {
            "release_self_gc": "App Cache Cleanup",
            "trim_working_set": "Free Memory",
            "graceful_close": "Close App",
            "bulk_graceful_close": "Close Apps",
            "force_close": "Force Close",
        }
        for row, r in enumerate(report.results):
            table.setItem(row, 0, QTableWidgetItem(action_labels.get(r.action, r.action)))
            table.setItem(row, 1, QTableWidgetItem(r.process_name))
            table.setItem(row, 2, QTableWidgetItem("Done" if r.success else "Skipped"))
            b_item = QTableWidgetItem(f"{r.before_mb:.1f}")
            b_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            a_item = QTableWidgetItem(f"{r.after_mb:.1f}")
            a_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            table.setItem(row, 3, b_item)
            table.setItem(row, 4, a_item)

        layout.addWidget(table, 1)

        close_btn = QPushButton("Done")
        close_btn.setObjectName("PrimaryButton")
        close_btn.clicked.connect(self.accept)
        btn_box = QHBoxLayout()
        btn_box.addStretch(1)
        btn_box.addWidget(close_btn)
        layout.addLayout(btn_box)


class IconCache:
    """Bounded LRU cache extracting real Windows executable icons on demand via QFileIconProvider."""

    def __init__(self, max_icons: int = 64) -> None:
        self._max_icons = max(16, int(max_icons))
        self._provider: QFileIconProvider | None = None
        self._cache: OrderedDict[str, QIcon] = OrderedDict()
        self._pixmap_cache: OrderedDict[tuple[str, int], QPixmap] = OrderedDict()
        self._missing_paths: set[str] = set()
        self._fallback_icon: QIcon | None = None

    def size(self) -> int:
        return len(self._cache)

    def clear_cache(self) -> None:
        self._cache.clear()
        self._pixmap_cache.clear()
        self._missing_paths.clear()

    def get_icon(self, exe_path: str | None) -> QIcon:
        path = (exe_path or "").strip()
        key = path.lower()
        if key and key in self._cache:
            self._cache.move_to_end(key)
            return self._cache[key]

        if path and key not in self._missing_paths:
            if Path(path).exists():
                if self._provider is None:
                    self._provider = QFileIconProvider()
                icon = self._provider.icon(QFileInfo(path))
                if not icon.isNull():
                    self._cache[key] = icon
                    self._cache.move_to_end(key)
                    while len(self._cache) > self._max_icons:
                        evicted_key, _ = self._cache.popitem(last=False)
                        for pk in [k for k in self._pixmap_cache if k[0].startswith(f"{evicted_key}@")]:
                            self._pixmap_cache.pop(pk, None)
                    return icon
            if len(self._missing_paths) < 256:
                self._missing_paths.add(key)

        if self._fallback_icon is None:
            from PySide6.QtWidgets import QApplication

            app = QApplication.instance()
            if app is not None:
                self._fallback_icon = app.style().standardIcon(QStyle.StandardPixmap.SP_FileIcon)
            else:
                self._fallback_icon = QIcon()
        return self._fallback_icon

    def get_pixmap(self, exe_path: str | None, size: int = 32) -> QPixmap:
        dpr = round(_get_dpr(), 2)
        key = (f"{(exe_path or '').strip().lower()}@{dpr}", size)
        if key in self._pixmap_cache:
            self._pixmap_cache.move_to_end(key)
            return self._pixmap_cache[key]
        icon = self.get_icon(exe_path)
        pix = icon.pixmap(QSize(size, size), dpr)
        if pix.isNull():
            pix = icon.pixmap(size, size)
        self._pixmap_cache[key] = pix
        self._pixmap_cache.move_to_end(key)
        while len(self._pixmap_cache) > self._max_icons:
            self._pixmap_cache.popitem(last=False)
        return pix


class AppCardWidget(QFrame):
    """Clean, minimal application card with real icon, RAM/CPU, and icon action buttons."""

    selection_changed = Signal(str, bool)
    analyse_requested = Signal(dict)
    clear_memory_requested = Signal(dict)
    close_requested = Signal(dict)
    details_requested = Signal(dict)

    def __init__(
        self,
        app_group: dict[str, Any],
        icon_cache: IconCache,
        show_details_btn: bool = False,
        checked: bool = False,
        theme: str = "dark",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("AppCard")
        self.app_group = app_group
        self.setMinimumHeight(78)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        p = get_palette(theme)

        outer = QHBoxLayout(self)
        outer.setContentsMargins(14, 11, 14, 11)
        outer.setSpacing(12)

        is_protected = bool(app_group.get("protected", False))
        self.checkbox = QCheckBox(self)
        is_bulk_safe = bool(app_group.get("safe_for_bulk_close", False)) and not is_protected
        self.checkbox.setEnabled(is_bulk_safe)
        self.checkbox.setChecked(checked and is_bulk_safe)
        if not is_bulk_safe:
            self.checkbox.setToolTip(str(app_group.get("safety_reason", "Protected")))
        self.checkbox.toggled.connect(
            lambda state: self.selection_changed.emit(str(app_group["group_key"]), state)
        )
        outer.addWidget(self.checkbox)
        self.checkbox.setVisible(is_bulk_safe)

        icon_lbl = QLabel(self)
        icon_lbl.setFixedSize(34, 34)
        icon_lbl.setPixmap(icon_cache.get_pixmap(app_group.get("exe"), 32))
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        outer.addWidget(icon_lbl)

        info_col = QVBoxLayout()
        info_col.setSpacing(2)

        title_row = QHBoxLayout()
        title_row.setSpacing(6)
        app_display = str(app_group.get("app_name", app_group.get("process_name", "App")))
        name_lbl = QLabel(app_display, self)
        name_lbl.setStyleSheet("font-size: 14px; font-weight: 700;")
        name_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        name_lbl.setToolTip(app_display)
        title_row.addWidget(name_lbl, 1)

        if app_group.get("protected"):
            shield_lbl = QLabel(self)
            shield_lbl.setPixmap(make_vector_icon("shield", p["success"], 15).pixmap(15, 15))
            shield_lbl.setToolTip("Protected by Safety Engine")
            title_row.addWidget(shield_lbl)

        proc_count = int(app_group.get("process_count", 1))
        proc_word = "process" if proc_count == 1 else "processes"
        publisher = str(app_group.get("publisher", "")).strip()
        if publisher and publisher.lower() != "unknown publisher":
            sub_text = f"{proc_count} {proc_word}  •  {publisher}"
        else:
            sub_text = f"{proc_count} {proc_word}"
        sub_lbl = QLabel(sub_text, self)
        sub_lbl.setObjectName("MutedText")
        sub_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

        info_col.addLayout(title_row)
        info_col.addWidget(sub_lbl)
        outer.addLayout(info_col, 1)

        metrics_wrap = QWidget(self)
        metrics_wrap.setMinimumWidth(96)
        metrics_col = QVBoxLayout(metrics_wrap)
        metrics_col.setContentsMargins(0, 0, 0, 0)
        metrics_col.setSpacing(2)
        metrics_col.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        ram_lbl = QLabel(f"{app_group.get('ram_mb', 0.0):,.0f} MB", metrics_wrap)
        ram_lbl.setStyleSheet("font-size: 14px; font-weight: 700;")
        ram_lbl.setMinimumHeight(20)
        cpu_lbl = QLabel(f"CPU {app_group.get('cpu', 0.0):.1f}%", metrics_wrap)
        cpu_lbl.setObjectName("MutedText")
        cpu_lbl.setMinimumHeight(18)
        metrics_col.addWidget(ram_lbl, 0, Qt.AlignmentFlag.AlignRight)
        metrics_col.addWidget(cpu_lbl, 0, Qt.AlignmentFlag.AlignRight)
        outer.addWidget(metrics_wrap)

        btn_col = QHBoxLayout()
        btn_col.setSpacing(6)

        if is_protected:
            prot_pill = QLabel("OS Protected")
            prot_pill.setStyleSheet(
                f"color: {p['success']}; background-color: transparent; "
                f"border: 1px solid {p['border']}; border-radius: 6px; "
                f"padding: 3px 8px; font-size: 11px; font-weight: 600;"
            )
            prot_pill.setToolTip(str(app_group.get("safety_reason", "Protected Windows component")))
            btn_col.addWidget(prot_pill)

        self.analyse_btn = create_icon_button("analyse", "Analyse memory", color=p["text_primary"])
        self.analyse_btn.clicked.connect(lambda: self.analyse_requested.emit(self.app_group))
        btn_col.addWidget(self.analyse_btn)

        self.trim_btn: QPushButton | None = None
        if bool(app_group.get("safe_for_trim", False)) and not is_protected:
            self.trim_btn = create_icon_button(
                "trim",
                "Free unused memory",
                color=p["accent"],
                object_name="IconPrimaryBtn",
            )
            self.trim_btn.clicked.connect(lambda: self.clear_memory_requested.emit(self.app_group))
            btn_col.addWidget(self.trim_btn)

        self.close_btn: QPushButton | None = None
        if bool(app_group.get("safe_for_close", False)) and not is_protected:
            self.close_btn = create_icon_button(
                "close",
                "Close app",
                color=p["warning"],
                object_name="IconWarnBtn",
            )
            self.close_btn.clicked.connect(lambda: self.close_requested.emit(self.app_group))
            btn_col.addWidget(self.close_btn)

        if show_details_btn:
            det_btn = create_icon_button("info", "View details", color=p["text_secondary"])
            det_btn.clicked.connect(lambda: self.details_requested.emit(self.app_group))
            btn_col.addWidget(det_btn)

        outer.addLayout(btn_col)


class BulkCloseConfirmationDialog(FluentDialog):
    """Confirmation window listing exact eligible applications to close gracefully."""

    def __init__(
        self,
        title_text: str,
        app_groups: list[dict[str, Any]],
        excluded_note: str,
        parent: QWidget | None = None,
        theme: str = "dark",
    ) -> None:
        super().__init__(parent, theme=theme)
        self.setWindowTitle(f"RamRevive — {title_text}")
        self.resize(680, 460)
        p = get_palette(theme)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        title = QLabel(title_text)
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        total_mb = sum(float(g.get("ram_mb", 0.0)) for g in app_groups)
        summary = QLabel(
            f"{len(app_groups)} app(s) selected  •  {total_mb / 1024.0:.2f} GB ({total_mb:,.0f} MB)"
        )
        summary.setStyleSheet("font-weight: 600;")
        layout.addWidget(summary)

        table = QTableWidget(len(app_groups), 3)
        table.setHorizontalHeaderLabels(["Application", "Processes", "RAM"])
        table.setAlternatingRowColors(True)
        table.setWordWrap(False)
        table.setTextElideMode(Qt.TextElideMode.ElideRight)
        table.setShowGrid(False)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(38)
        bhv = table.horizontalHeader()
        bhv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        bhv.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        bhv.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        bhv.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        for row, g in enumerate(app_groups):
            table.setItem(row, 0, QTableWidgetItem(str(g.get("app_name", g.get("process_name")))))
            cnt_item = QTableWidgetItem(str(g.get("process_count", 1)))
            cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            ram_item = QTableWidgetItem(f"{g.get('ram_mb', 0.0):,.0f} MB")
            ram_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            table.setItem(row, 1, cnt_item)
            table.setItem(row, 2, ram_item)
        layout.addWidget(table, 1)

        note_lbl = QLabel(excluded_note)
        note_lbl.setObjectName("MutedText")
        note_lbl.setWordWrap(True)
        layout.addWidget(note_lbl)

        btn_row = QHBoxLayout()
        cancel_btn = create_icon_button("close", "Cancel", color=p["text_primary"])
        cancel_btn.clicked.connect(self.reject)
        confirm_btn = QPushButton("Close Apps")
        confirm_btn.setObjectName("WarningButton")
        confirm_btn.clicked.connect(self.accept)
        btn_row.addStretch(1)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(confirm_btn)
        layout.addLayout(btn_row)


class ApplicationAnalysisDialog(FluentDialog):
    """Displays per-application memory analysis findings and recommendations."""

    def __init__(
        self, analysis: dict[str, Any], parent: QWidget | None = None, theme: str = "dark"
    ) -> None:
        super().__init__(parent, theme=theme)
        self.setWindowTitle(f"{analysis.get('app_name', 'App')} — Analysis")
        self.resize(520, 310)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        title = QLabel(str(analysis.get("app_name", "Application")))
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        obs_text = "\n".join(f"• {line}" for line in analysis.get("observations", []))
        obs_lbl = QLabel(obs_text)
        obs_lbl.setWordWrap(True)
        layout.addWidget(obs_lbl)

        rec_frame = QFrame()
        rec_frame.setObjectName("AlertBanner")
        rec_frame.setProperty("severity", "info")
        rf_l = QVBoxLayout(rec_frame)
        rf_l.setContentsMargins(12, 10, 12, 10)
        rec_lbl = QLabel(str(analysis.get("recommendation", "")))
        rec_lbl.setWordWrap(True)
        rf_l.addWidget(rec_lbl)
        layout.addWidget(rec_frame)
        layout.addStretch(1)

        close_btn = QPushButton("Done")
        close_btn.setObjectName("PrimaryButton")
        close_btn.clicked.connect(self.accept)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(close_btn)
        layout.addLayout(row)


class ProcessDetailsDialog(FluentDialog):
    """Advanced process & grouped application details dialog (full technical info lives here)."""

    def __init__(
        self,
        proc_info: dict[str, Any],
        trend_rows: list[dict[str, Any]],
        icon_cache: IconCache | None = None,
        subprocesses: list[dict[str, Any]] | None = None,
        parent: QWidget | None = None,
        theme: str = "dark",
    ) -> None:
        super().__init__(parent, theme=theme)
        display_name = proc_info.get("app_name") or proc_info.get("name") or proc_info.get("process_name", "")
        self.setWindowTitle(f"Details — {display_name}")
        self.resize(720, 510)
        self.selected_action: str | None = None
        p = get_palette(theme)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        hdr = QHBoxLayout()
        if icon_cache is not None:
            icon_lbl = QLabel()
            icon_lbl.setFixedSize(36, 36)
            icon_lbl.setPixmap(icon_cache.get_pixmap(proc_info.get("exe"), 32))
            hdr.addWidget(icon_lbl)
        pid_val = proc_info.get("pid") or proc_info.get("primary_pid", "")
        title = QLabel(f"{display_name}  (PID {pid_val})")
        title.setObjectName("PageTitle")
        hdr.addWidget(title, 1)
        layout.addLayout(hdr)

        ct_raw = float(proc_info.get("create_time", 0.0) or 0.0)
        if not ct_raw and subprocesses:
            ct_raw = float(subprocesses[0].get("create_time", 0.0) or 0.0)
        ct_str = (
            datetime.fromtimestamp(ct_raw).strftime("%Y-%m-%d %H:%M:%S")
            if ct_raw > 0
            else "Unavailable"
        )
        threads_val = proc_info.get("threads", "-")
        handles_val = proc_info.get("handles", "-")
        if subprocesses and threads_val == "-":
            threads_val = sum(int(s.get("threads", 0)) for s in subprocesses)
            handles_val = sum(int(s.get("handles", 0)) for s in subprocesses)

        details_text = (
            f"Type: {proc_info.get('classification') or proc_info.get('category', 'Unknown')}   •   "
            f"Publisher: {proc_info.get('publisher', 'Unknown')}   •   Started: {ct_str}\n"
            f"Active RAM: {proc_info.get('ram_mb', 0.0):,.1f} MB   •   "
            f"Private RAM: {proc_info.get('private_mb', 0.0):,.1f} MB   •   "
            f"CPU: {proc_info.get('cpu', 0.0):.1f}%   •   Threads: {threads_val}   •   Handles: {handles_val}\n"
            f"Location: {proc_info.get('exe') or 'System / Restricted'}"
        )
        info_lbl = QLabel(details_text)
        info_lbl.setWordWrap(True)
        info_lbl.setObjectName("MutedText")
        info_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(info_lbl)

        tabs = QTabWidget()

        hist_table = QTableWidget(len(trend_rows), 4)
        hist_table.setHorizontalHeaderLabels(["Time", "RAM (MB)", "Private (MB)", "CPU %"])
        hist_table.setAlternatingRowColors(True)
        hist_table.setWordWrap(False)
        hist_table.setShowGrid(False)
        hist_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        hist_table.verticalHeader().setVisible(False)
        hist_table.verticalHeader().setDefaultSectionSize(34)
        hhv = hist_table.horizontalHeader()
        hhv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hhv.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for c in (1, 2, 3):
            hhv.setSectionResizeMode(c, QHeaderView.ResizeMode.ResizeToContents)
        for row, item in enumerate(trend_rows):
            hist_table.setItem(row, 0, QTableWidgetItem(str(item.get("timestamp", ""))))
            for c, val_txt in (
                (1, f"{item.get('working_set', 0):.1f}"),
                (2, f"{item.get('private_bytes', 0):.1f}"),
                (3, f"{item.get('cpu_percent', 0):.1f}%"),
            ):
                it = QTableWidgetItem(val_txt)
                it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                hist_table.setItem(row, c, it)
        tabs.addTab(hist_table, "Memory History")

        subs = subprocesses or proc_info.get("subprocesses") or []
        sub_table = QTableWidget(len(subs), 5)
        sub_table.setHorizontalHeaderLabels(["Process", "PID", "RAM (MB)", "Threads", "Handles"])
        sub_table.setAlternatingRowColors(True)
        sub_table.setWordWrap(False)
        sub_table.setShowGrid(False)
        sub_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        sub_table.verticalHeader().setVisible(False)
        sub_table.verticalHeader().setDefaultSectionSize(34)
        shv = sub_table.horizontalHeader()
        shv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        shv.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for c in (1, 2, 3, 4):
            shv.setSectionResizeMode(c, QHeaderView.ResizeMode.ResizeToContents)
        for row, sub in enumerate(subs):
            sub_table.setItem(row, 0, QTableWidgetItem(str(sub.get("name", ""))))
            for c, val_txt in (
                (1, str(sub.get("pid", ""))),
                (2, f"{sub.get('ram_mb', 0.0):.1f}"),
                (3, str(sub.get("threads", 0))),
                (4, str(sub.get("handles", 0))),
            ):
                it = QTableWidgetItem(val_txt)
                it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                sub_table.setItem(row, c, it)
        tabs.addTab(sub_table, f"Processes ({len(subs)})")

        layout.addWidget(tabs, 1)

        btn_row = QHBoxLayout()
        is_prot = bool(proc_info.get("protected"))
        can_trim = bool(proc_info.get("safe_for_trim", not is_prot)) and not is_prot
        can_close = bool(proc_info.get("safe_for_close", not is_prot)) and not is_prot

        self.trim_btn: QPushButton | None = None
        if can_trim:
            self.trim_btn = create_icon_button(
                "trim",
                "Free unused memory",
                color=p["accent"],
                object_name="IconPrimaryBtn",
            )
            self.trim_btn.clicked.connect(lambda: self._choose("trim"))
            btn_row.addWidget(self.trim_btn)

        self.close_proc_btn: QPushButton | None = None
        if can_close:
            self.close_proc_btn = create_icon_button(
                "close",
                "Close app normally",
                color=p["warning"],
                object_name="IconWarnBtn",
            )
            self.close_proc_btn.clicked.connect(lambda: self._choose("close"))
            btn_row.addWidget(self.close_proc_btn)

        self.force_btn: QPushButton | None = None
        if can_close and not is_prot:
            self.force_btn = create_icon_button(
                "trash",
                "Force terminate (unsaved work may be lost)",
                color=p["critical"],
                object_name="IconDangerBtn",
            )
            self.force_btn.clicked.connect(self._confirm_force_close)
            btn_row.addWidget(self.force_btn)

        if is_prot or (not can_trim and not can_close):
            shield_icon = QLabel()
            shield_icon.setPixmap(make_vector_icon("shield", p["success"], 16).pixmap(16, 16))
            prot_note = QLabel("OS Protected — Windows system or security processes cannot be closed.")
            prot_note.setObjectName("MutedText")
            btn_row.addWidget(shield_icon)
            btn_row.addWidget(prot_note)

        done_btn = QPushButton("Done")
        done_btn.setObjectName("PrimaryButton")
        done_btn.clicked.connect(self.reject)

        btn_row.addStretch(1)
        btn_row.addWidget(done_btn)
        layout.addLayout(btn_row)

    def _confirm_force_close(self) -> None:
        first = QMessageBox.warning(
            self,
            "Force Close Warning",
            "Force closing terminates immediately without saving open files.\nContinue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if first != QMessageBox.StandardButton.Yes:
            return
        second = QMessageBox.critical(
            self,
            "Final Confirmation",
            "Force-terminate this process now?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if second == QMessageBox.StandardButton.Yes:
            self._choose("force_close")

    def _choose(self, action: str) -> None:
        self.selected_action = action
        self.accept()


class SelfDiagnosticsDialog(FluentDialog):
    """Displays RamRevive's own live OS resource footprint and allows exporting a diagnostic snapshot."""

    def __init__(
        self, snapshot: dict[str, Any], parent: QWidget | None = None, theme: str = "dark"
    ) -> None:
        super().__init__(parent, theme=theme)
        self.setWindowTitle("RamRevive — Self-Performance Diagnostics")
        self.resize(540, 440)
        self._snapshot = dict(snapshot)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        title = QLabel("App Resource Usage")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        table = QTableWidget(0, 2)
        table.setHorizontalHeaderLabels(["Metric", "Measured Value"])
        table.setAlternatingRowColors(True)
        table.setWordWrap(False)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(34)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.setShowGrid(False)
        hv = table.horizontalHeader()
        hv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hv.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hv.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)

        rows = [
            ("Active RAM", f"{snapshot.get('ws_mb', 0.0):.1f} MB"),
            ("Dedicated RAM", f"{snapshot.get('private_ws_mb', 0.0):.1f} MB"),
            ("Reserved RAM", f"{snapshot.get('private_bytes_mb', 0.0):.1f} MB"),
            ("CPU Usage", f"{snapshot.get('cpu_pct', 0.0):.2f}%"),
            ("Threads", str(snapshot.get("threads", 0))),
            ("System Handles", str(snapshot.get("handles", 0))),
            ("Background Monitor", str(snapshot.get("monitor_status", "Paused"))),
            ("History Database Size", f"{snapshot.get('db_size_kb', 0.0):.1f} KB"),
            ("Cached App Icons", f"{snapshot.get('icon_cache_count', 0)} / {snapshot.get('icon_cache_max', 96)}"),
            ("RAM Trend", str(snapshot.get('growth_trend', 'Stable'))),
            ("App Uptime", str(snapshot.get('uptime_str', '0s'))),
        ]
        table.setRowCount(len(rows))
        for idx, (k, v) in enumerate(rows):
            table.setItem(idx, 0, QTableWidgetItem(k))
            val_item = QTableWidgetItem(v)
            val_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            table.setItem(idx, 1, val_item)
        layout.addWidget(table, 1)

        btn_row = QHBoxLayout()
        export_btn = QPushButton("Export Report")
        export_btn.clicked.connect(self._export_report)
        done_btn = QPushButton("Done")
        done_btn.setObjectName("PrimaryButton")
        done_btn.clicked.connect(self.accept)
        btn_row.addWidget(export_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(done_btn)
        layout.addLayout(btn_row)

    def _export_report(self) -> None:
        import json
        from PySide6.QtWidgets import QFileDialog

        path, _ = QFileDialog.getSaveFileName(
            self, "Export Self-Diagnostic Report", "ramrevive_diagnostics.json", "JSON Files (*.json)"
        )
        if not path:
            return
        Path(path).write_text(json.dumps(self._snapshot, indent=2), encoding="utf-8")
        QMessageBox.information(self, "Export Complete", f"Diagnostic snapshot saved to:\n{path}")


class NotificationCenterDialog(FluentDialog):
    """Displays live alert status and recent background memory alerts with quick actions."""

    def __init__(
        self,
        active_status: str,
        alerts: list[dict[str, Any]],
        bg_enabled: bool = True,
        parent: QWidget | None = None,
        theme: str = "dark",
    ) -> None:
        super().__init__(parent, theme=theme)
        self.setWindowTitle("RamRevive — Alerts & Notifications")
        self.resize(640, 430)
        self.requested_action: str | None = None
        p = get_palette(theme)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        hdr = QHBoxLayout()
        title = QLabel("Background Alerts & Notifications", self)
        title.setObjectName("PageTitle")
        hdr.addWidget(title, 1)

        pill = QLabel("Background Alerts On" if bg_enabled else "Background Alerts Off", self)
        pill.setObjectName("StatusPill")
        pill.setProperty("active", "true" if bg_enabled else "false")
        hdr.addWidget(pill)
        layout.addLayout(hdr)

        status_card = QFrame(self)
        status_card.setObjectName("Card")
        sc_l = QVBoxLayout(status_card)
        sc_l.setContentsMargins(14, 10, 14, 10)
        status_lbl = QLabel(active_status or "No active memory alerts.", status_card)
        status_lbl.setWordWrap(True)
        sc_l.addWidget(status_lbl)
        layout.addWidget(status_card)

        if alerts:
            table = QTableWidget(len(alerts), 4, self)
            table.setHorizontalHeaderLabels(["Time", "Severity", "Alert", "Details"])
            table.setAlternatingRowColors(True)
            table.setWordWrap(True)
            table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            table.verticalHeader().setVisible(False)
            table.setShowGrid(False)
            hv = table.horizontalHeader()
            hv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            hv.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            hv.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            hv.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            hv.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)

            for r, alert in enumerate(alerts):
                table.setItem(r, 0, QTableWidgetItem(str(alert.get("time", ""))))
                sev = str(alert.get("severity", "info")).upper()
                sev_item = QTableWidgetItem(sev)
                if sev == "CRITICAL":
                    sev_item.setForeground(QColor(p["critical"]))
                elif sev == "WARNING":
                    sev_item.setForeground(QColor(p["warning"]))
                else:
                    sev_item.setForeground(QColor(p["success"]))
                table.setItem(r, 1, sev_item)
                table.setItem(r, 2, QTableWidgetItem(str(alert.get("title", ""))))
                table.setItem(r, 3, QTableWidgetItem(str(alert.get("message", ""))))
            table.resizeRowsToContents()
            layout.addWidget(table, 1)
        else:
            empty_card = QFrame(self)
            empty_card.setObjectName("Card")
            el = QVBoxLayout(empty_card)
            el.setContentsMargins(18, 22, 18, 22)
            el.setAlignment(Qt.AlignmentFlag.AlignCenter)
            empty_lbl = QLabel(
                "No background alerts triggered yet. High RAM, commit pressure, pagefile spikes, "
                "and runaway app leaks appear here automatically while running.",
                empty_card,
            )
            empty_lbl.setObjectName("MutedText")
            empty_lbl.setWordWrap(True)
            empty_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            el.addWidget(empty_lbl)
            layout.addWidget(empty_card, 1)

        btn_row = QHBoxLayout()
        if alerts:
            clear_btn = QPushButton("Clear History", self)
            clear_btn.clicked.connect(lambda: self._finish("clear"))
            btn_row.addWidget(clear_btn)
        btn_row.addStretch(1)

        ana_btn = QPushButton("Analyse", self)
        ana_btn.setObjectName("PrimaryButton")
        ana_btn.clicked.connect(lambda: self._finish("analyse"))
        btn_row.addWidget(ana_btn)

        clean_btn = QPushButton("Clean RAM", self)
        clean_btn.setObjectName("WarningButton")
        clean_btn.clicked.connect(lambda: self._finish("clean"))
        btn_row.addWidget(clean_btn)

        close_btn = QPushButton("Close", self)
        close_btn.clicked.connect(self.reject)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

    def _finish(self, action: str) -> None:
        self.requested_action = action
        self.accept()
