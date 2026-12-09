"""Reusable UI components: cards, gauges, real-time graphs, and confirmation dialogs."""

from __future__ import annotations

from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

import pyqtgraph as pg
from PySide6.QtCore import QFileInfo, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPen, QPixmap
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
from ui.styles import get_palette


class MetricCard(QFrame):
    """Windows 11-inspired rounded KPI card with tooltip and optional progress bar."""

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
        self.setMinimumHeight(100)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        if tooltip:
            self.setToolTip(tooltip)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(5)

        self.title_label = QLabel(title.upper())
        self.title_label.setObjectName("CardTitle")

        self.value_label = QLabel(initial_value)
        self.value_label.setObjectName("CardValue")

        self.subtitle_label = QLabel(subtitle)
        self.subtitle_label.setObjectName("MutedText")
        self.subtitle_label.setWordWrap(True)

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


class UtilizationRing(QWidget):
    """Smooth custom-painted circular RAM utilization gauge."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._percent = 0.0
        self._theme = "dark"
        self._status_text = "Normal"
        self.setMinimumSize(170, 170)

    def set_theme(self, theme: str) -> None:
        self._theme = theme
        self.update()

    def set_value(self, percent: float, status_text: str = "") -> None:
        self._percent = max(0.0, min(100.0, float(percent)))
        self._status_text = status_text or (
            "Critical" if self._percent >= 90 else "Elevated" if self._percent >= 80 else "Healthy"
        )
        self.update()

    def paintEvent(self, event: Any) -> None:
        p = get_palette(self._theme)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        size = min(self.width(), self.height()) - 20
        rect = QRectF(
            (self.width() - size) / 2.0,
            (self.height() - size) / 2.0,
            size,
            size,
        )

        # Background track
        track_pen = QPen(QColor(p["border_strong"]), 12, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(track_pen)
        painter.drawArc(rect, 0, 360 * 16)

        # Progress arc
        if self._percent >= 90:
            arc_color = QColor(p["critical"])
        elif self._percent >= 80:
            arc_color = QColor(p["warning"])
        else:
            arc_color = QColor(p["accent"])

        arc_pen = QPen(arc_color, 12, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(arc_pen)
        span_angle = -int((self._percent / 100.0) * 360 * 16)
        painter.drawArc(rect, 90 * 16, span_angle)

        # Center percentage text
        painter.setPen(QColor(p["text_primary"]))
        val_font = QFont("Segoe UI", 22, QFont.Weight.Bold)
        painter.setFont(val_font)
        painter.drawText(rect.adjusted(0, -10, 0, -10), Qt.AlignmentFlag.AlignCenter, f"{self._percent:.1f}%")

        painter.setPen(QColor(p["text_secondary"]))
        sub_font = QFont("Segoe UI", 10, QFont.Weight.DemiBold)
        painter.setFont(sub_font)
        painter.drawText(rect.adjusted(0, 24, 0, 24), Qt.AlignmentFlag.AlignCenter, self._status_text)


class LivePerformanceChart(QFrame):
    """Real-time PyQtGraph chart tracking RAM %, Commit %, and CPU %."""

    def __init__(self, max_points: int = 90, theme: str = "dark", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.max_points = max_points
        self._ram_pts: deque[float] = deque(maxlen=max_points)
        self._commit_pts: deque[float] = deque(maxlen=max_points)
        self._cpu_pts: deque[float] = deque(maxlen=max_points)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(6)

        header = QHBoxLayout()
        title = QLabel("REAL-TIME MEMORY, PRESSURE & CPU TELEMETRY")
        title.setObjectName("CardTitle")
        self.legend_label = QLabel("Blue: RAM %   |   Cyan: Commit Pressure %   |   Green: CPU %")
        self.legend_label.setObjectName("MutedText")
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self.legend_label)
        layout.addLayout(header)

        self.plot = pg.PlotWidget()
        self.plot.setMinimumHeight(210)
        self.plot.setYRange(0, 100, padding=0.04)
        self.plot.setMouseEnabled(x=False, y=False)
        self.plot.hideButtons()
        self.plot.showGrid(x=True, y=True, alpha=0.25)
        self.plot.setLabel("left", "Utilization (%)")
        self.plot.setLabel("bottom", "Recent Samples")

        self.ram_curve = self.plot.plot(pen=pg.mkPen("#00A8FF", width=2.5))
        self.commit_curve = self.plot.plot(pen=pg.mkPen("#00E5FF", width=2.0, style=Qt.PenStyle.DashLine))
        self.cpu_curve = self.plot.plot(pen=pg.mkPen("#00E676", width=2.0))

        layout.addWidget(self.plot)
        self.apply_theme(theme)

    def apply_theme(self, theme: str) -> None:
        p = get_palette(theme)
        self.plot.setBackground(p["chart_bg"])
        axis_pen = pg.mkPen(p["text_secondary"])
        for axis_name in ("left", "bottom"):
            axis = self.plot.getAxis(axis_name)
            axis.setPen(axis_pen)
            axis.setTextPen(axis_pen)

    def add_sample(self, ram_pct: float, commit_pct: float, cpu_pct: float) -> None:
        self._ram_pts.append(ram_pct)
        self._commit_pts.append(commit_pct)
        self._cpu_pts.append(cpu_pct)
        xs = list(range(len(self._ram_pts)))
        self.ram_curve.setData(xs, list(self._ram_pts))
        self.commit_curve.setData(xs, list(self._commit_pts))
        self.cpu_curve.setData(xs, list(self._cpu_pts))


class SafeOptimizationDialog(QDialog):
    """
    User confirmation dialog for the Clear button optimization pipeline.
    Never automatically closes or trims anything without explicit confirmation.
    """

    def __init__(self, plan: dict[str, Any], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("RamRevive — Safe Memory Optimization Review")
        self.resize(860, 560)
        self.plan = plan
        self.candidates: list[OptimizationCandidate] = plan.get("candidates", [])
        self._action_combos: list[QComboBox] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        stats = plan.get("initial_stats", {})
        avail_gb = stats.get("available", 0) / (1024 ** 3)
        total_gb = max(1, stats.get("total", 1)) / (1024 ** 3)
        pct = stats.get("percent", 0.0)

        header = QLabel("Review Safe Optimization Actions")
        header.setObjectName("PageTitle")
        layout.addWidget(header)

        summary = QLabel(
            f"Current Physical RAM: {pct:.1f}% used ({avail_gb:.2f} GB available of {total_gb:.2f} GB). "
            f"{plan.get('excluded_protected_count', 0)} protected Windows system processes were automatically excluded."
        )
        summary.setObjectName("MutedText")
        summary.setWordWrap(True)
        layout.addWidget(summary)

        disclaimer = QFrame()
        disclaimer.setObjectName("AlertBanner")
        disclaimer.setProperty("severity", "info")
        d_layout = QVBoxLayout(disclaimer)
        d_layout.setContentsMargins(12, 8, 12, 8)
        d_lbl = QLabel(
            "Note: Working-set trimming asks Windows to remove resident pages from a process's physical working set. "
            "It does not guarantee permanent RAM reduction; active apps reload pages as needed. "
            "Graceful Close sends a normal window close request and will only run on apps you explicitly select."
        )
        d_lbl.setWordWrap(True)
        d_layout.addWidget(d_lbl)
        layout.addWidget(disclaimer)

        self.self_gc_checkbox = QCheckBox(
            "Release RamRevive internal temporary objects (Python garbage collection)"
        )
        self.self_gc_checkbox.setChecked(True)
        layout.addWidget(self.self_gc_checkbox)

        self.table = QTableWidget(len(self.candidates), 6)
        self.table.setHorizontalHeaderLabels(
            ["Process", "PID", "Working Set", "Score", "Category & Reason", "Action"]
        )
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        header_view = self.table.horizontalHeader()
        header_view.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header_view.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header_view.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header_view.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header_view.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        header_view.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)

        for row, cand in enumerate(self.candidates):
            self.table.setItem(row, 0, QTableWidgetItem(cand.name))
            self.table.setItem(row, 1, QTableWidgetItem(str(cand.pid)))
            self.table.setItem(row, 2, QTableWidgetItem(f"{cand.ram_mb:.1f} MB"))
            self.table.setItem(row, 3, QTableWidgetItem(f"{cand.score:.1f}"))
            self.table.setItem(row, 4, QTableWidgetItem(f"[{cand.category}] {cand.reason}"))

            combo = QComboBox()
            combo.addItems(["Skip", "Trim Working Set", "Graceful Close"])
            # Pre-select Trim Working Set only for top 3 high-RAM non-browser/background or high-score candidates?
            # Wait: conservative workflow requires user confirmation -> default Trim for top candidates or Skip so user approves!
            combo.setCurrentIndex(1 if row < 3 else 0)
            self.table.setCellWidget(row, 5, combo)
            self._action_combos.append(combo)

        layout.addWidget(self.table, 1)

        btn_row = QHBoxLayout()
        select_none_btn = QPushButton("Set All to Skip")
        select_none_btn.clicked.connect(lambda: self._set_all_actions(0))
        trim_all_btn = QPushButton("Select All for Trim")
        trim_all_btn.clicked.connect(lambda: self._set_all_actions(1))

        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)

        confirm_btn = QPushButton("Execute Approved Actions")
        confirm_btn.setObjectName("PrimaryButton")
        confirm_btn.clicked.connect(self.accept)

        btn_row.addWidget(select_none_btn)
        btn_row.addWidget(trim_all_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(confirm_btn)
        layout.addLayout(btn_row)

    def _set_all_actions(self, idx: int) -> None:
        for c in self._action_combos:
            c.setCurrentIndex(idx)

    def get_selected_operations(self) -> dict[str, Any]:
        trim_list: list[OptimizationCandidate] = []
        close_list: list[OptimizationCandidate] = []
        for cand, combo in zip(self.candidates, self._action_combos):
            choice = combo.currentText()
            if choice == "Trim Working Set":
                trim_list.append(cand)
            elif choice == "Graceful Close":
                close_list.append(cand)
        return {
            "release_self_gc": self.self_gc_checkbox.isChecked(),
            "trim_candidates": trim_list,
            "close_candidates": close_list,
        }


class OptimizationResultDialog(QDialog):
    """Displays verified before/after memory metrics after optimization completes."""

    def __init__(self, report: OptimizationReport, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("RamRevive — Verified Optimization Report")
        self.resize(800, 480)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        title = QLabel("Optimization Complete — Verified Measurements")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        b = report.before_stats
        a = report.after_stats
        mb = 1024 * 1024
        summary = QLabel(
            f"System Available RAM: {b['available'] / mb:.1f} MB -> {a['available'] / mb:.1f} MB "
            f"(Delta: {report.available_delta_mb:+.1f} MB)  |  "
            f"Physical RAM Used: {b['percent']:.1f}% -> {a['percent']:.1f}%"
        )
        summary.setWordWrap(True)
        layout.addWidget(summary)

        table = QTableWidget(len(report.results), 6)
        table.setHorizontalHeaderLabels(
            ["Action", "Target", "Status", "Before (MB)", "After (MB)", "Details"]
        )
        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)
        hv = table.horizontalHeader()
        hv.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)

        for row, r in enumerate(report.results):
            table.setItem(row, 0, QTableWidgetItem(r.action))
            target = f"{r.process_name} ({r.pid})" if r.pid else r.process_name
            table.setItem(row, 1, QTableWidgetItem(target))
            table.setItem(row, 2, QTableWidgetItem("OK" if r.success else "Failed/Skipped"))
            table.setItem(row, 3, QTableWidgetItem(f"{r.before_mb:.1f}"))
            table.setItem(row, 4, QTableWidgetItem(f"{r.after_mb:.1f}"))
            table.setItem(row, 5, QTableWidgetItem(r.details))

        layout.addWidget(table, 1)

        note_lbl = QLabel(report.note)
        note_lbl.setObjectName("MutedText")
        note_lbl.setWordWrap(True)
        layout.addWidget(note_lbl)

        close_btn = QPushButton("Close")
        close_btn.setObjectName("PrimaryButton")
        close_btn.clicked.connect(self.accept)
        btn_box = QHBoxLayout()
        btn_box.addStretch(1)
        btn_box.addWidget(close_btn)
        layout.addLayout(btn_box)


class IconCache:
    """Extracts and caches real Windows executable icons via QFileIconProvider."""

    def __init__(self) -> None:
        self._provider = QFileIconProvider()
        self._cache: dict[str, QIcon] = {}
        self._pixmap_cache: dict[tuple[str, int], QPixmap] = {}
        self._fallback_icon: QIcon | None = None

    def get_icon(self, exe_path: str | None) -> QIcon:
        path = (exe_path or "").strip()
        key = path.lower()
        if key and key in self._cache:
            return self._cache[key]

        if path and Path(path).exists():
            icon = self._provider.icon(QFileInfo(path))
            if not icon.isNull():
                if len(self._cache) > 800:
                    self._cache.clear()
                    self._pixmap_cache.clear()
                self._cache[key] = icon
                return icon

        if self._fallback_icon is None:
            from PySide6.QtWidgets import QApplication

            app = QApplication.instance()
            if app is not None:
                self._fallback_icon = app.style().standardIcon(
                    QStyle.StandardPixmap.SP_FileIcon
                )
            else:
                self._fallback_icon = QIcon()
        return self._fallback_icon

    def get_pixmap(self, exe_path: str | None, size: int = 32) -> QPixmap:
        key = ((exe_path or "").strip().lower(), size)
        if key in self._pixmap_cache:
            return self._pixmap_cache[key]
        icon = self.get_icon(exe_path)
        pix = icon.pixmap(size, size)
        self._pixmap_cache[key] = pix
        return pix


class AppCardWidget(QFrame):
    """
    Application / Background App card displaying real Windows icon, RAM, CPU,
    process count, safety badge, selection checkbox, and working action buttons.
    """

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
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.app_group = app_group
        self.setMinimumHeight(84)
        self.setMaximumHeight(100)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        outer = QHBoxLayout(self)
        outer.setContentsMargins(14, 12, 14, 12)
        outer.setSpacing(12)

        self.checkbox = QCheckBox()
        is_bulk_safe = bool(app_group.get("safe_for_bulk_close", False))
        self.checkbox.setEnabled(is_bulk_safe)
        self.checkbox.setChecked(checked and is_bulk_safe)
        if not is_bulk_safe:
            self.checkbox.setToolTip(str(app_group.get("safety_reason", "Protected or unverified")))
        self.checkbox.toggled.connect(
            lambda state: self.selection_changed.emit(str(app_group["group_key"]), state)
        )
        outer.addWidget(self.checkbox)

        icon_lbl = QLabel()
        icon_lbl.setFixedSize(36, 36)
        icon_lbl.setPixmap(icon_cache.get_pixmap(app_group.get("exe"), 32))
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        outer.addWidget(icon_lbl)

        info_col = QVBoxLayout()
        info_col.setSpacing(3)

        title_row = QHBoxLayout()
        app_display = str(app_group.get("app_name", app_group.get("process_name", "App")))
        name_lbl = QLabel(app_display)
        name_lbl.setStyleSheet("font-size: 14px; font-weight: 700;")
        name_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        name_lbl.setToolTip(app_display)
        safety_lbl = QLabel(str(app_group.get("safety_label", "")))
        safety_lbl.setObjectName("MutedText")
        title_row.addWidget(name_lbl, 1)
        title_row.addWidget(safety_lbl)

        proc_count = int(app_group.get("process_count", 1))
        meta_lbl = QLabel(
            f"{app_group.get('process_name', '')}  |  PID {app_group.get('primary_pid', '')}  |  "
            f"Processes: {proc_count}  |  {app_group.get('classification', '')}"
        )
        meta_lbl.setObjectName("MutedText")
        meta_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

        pub_exe = str(app_group.get("publisher", "Unknown Publisher"))
        exe_short = str(app_group.get("exe") or "Path unavailable")
        path_text = f"{pub_exe}  —  {exe_short}"
        path_lbl = QLabel(path_text)
        path_lbl.setObjectName("MutedText")
        path_lbl.setWordWrap(False)
        path_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        path_lbl.setToolTip(path_text)

        info_col.addLayout(title_row)
        info_col.addWidget(meta_lbl)
        info_col.addWidget(path_lbl)
        outer.addLayout(info_col, 1)

        metrics_col = QVBoxLayout()
        metrics_col.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        ram_lbl = QLabel(f"{app_group.get('ram_mb', 0.0):,.1f} MB")
        ram_lbl.setStyleSheet("font-size: 15px; font-weight: 700;")
        priv_mb = float(app_group.get("private_mb", 0.0))
        cpu_lbl = QLabel(f"Private: {priv_mb:,.1f} MB  |  CPU: {app_group.get('cpu', 0.0):.1f}%")
        cpu_lbl.setObjectName("MutedText")
        metrics_col.addWidget(ram_lbl, 0, Qt.AlignmentFlag.AlignRight)
        metrics_col.addWidget(cpu_lbl, 0, Qt.AlignmentFlag.AlignRight)
        outer.addLayout(metrics_col)

        btn_col = QHBoxLayout()
        btn_col.setSpacing(6)

        analyse_btn = QPushButton("ANALYSE")
        analyse_btn.clicked.connect(lambda: self.analyse_requested.emit(self.app_group))
        btn_col.addWidget(analyse_btn)

        trim_btn = QPushButton("CLEAR MEMORY")
        trim_btn.setEnabled(bool(app_group.get("safe_for_trim", False)))
        trim_btn.setToolTip(
            "Request working-set trimming without closing the application."
            if app_group.get("safe_for_trim")
            else str(app_group.get("safety_reason", "Protected"))
        )
        trim_btn.clicked.connect(lambda: self.clear_memory_requested.emit(self.app_group))
        btn_col.addWidget(trim_btn)

        close_btn = QPushButton("CLOSE APP")
        close_btn.setObjectName("WarningButton")
        close_btn.setEnabled(bool(app_group.get("safe_for_close", False)))
        close_btn.setToolTip(
            "Gracefully close this application."
            if app_group.get("safe_for_close")
            else str(app_group.get("safety_reason", "Protected"))
        )
        close_btn.clicked.connect(lambda: self.close_requested.emit(self.app_group))
        btn_col.addWidget(close_btn)

        if show_details_btn:
            det_btn = QPushButton("DETAILS")
            det_btn.clicked.connect(lambda: self.details_requested.emit(self.app_group))
            btn_col.addWidget(det_btn)

        outer.addLayout(btn_col)


class BulkCloseConfirmationDialog(QDialog):
    """Confirmation window listing exact eligible applications to close gracefully."""

    def __init__(
        self,
        title_text: str,
        app_groups: list[dict[str, Any]],
        excluded_note: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"RamRevive — {title_text}")
        self.resize(780, 500)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)

        title = QLabel(title_text)
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        total_mb = sum(float(g.get("ram_mb", 0.0)) for g in app_groups)
        summary = QLabel(
            f"Selected eligible applications: {len(app_groups)}  |  "
            f"Combined working set: {total_mb / 1024.0:.2f} GB ({total_mb:,.1f} MB)"
        )
        summary.setStyleSheet("font-weight: 600;")
        layout.addWidget(summary)

        banner = QFrame()
        banner.setObjectName("AlertBanner")
        banner.setProperty("severity", "info")
        b_l = QVBoxLayout(banner)
        b_l.setContentsMargins(12, 8, 12, 8)
        note_lbl = QLabel(
            f"{excluded_note} Graceful shutdown (WM_CLOSE) will be attempted first so apps can prompt for unsaved work. "
            "Note: Combined working set is not guaranteed reclaimable physical RAM due to shared pages."
        )
        note_lbl.setWordWrap(True)
        b_l.addWidget(note_lbl)
        layout.addWidget(banner)

        table = QTableWidget(len(app_groups), 5)
        table.setHorizontalHeaderLabels(
            ["Application", "Primary PID", "Processes", "Working Set (MB)", "Classification"]
        )
        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for row, g in enumerate(app_groups):
            table.setItem(row, 0, QTableWidgetItem(str(g.get("app_name", g.get("process_name")))))
            table.setItem(row, 1, QTableWidgetItem(str(g.get("primary_pid", ""))))
            table.setItem(row, 2, QTableWidgetItem(str(g.get("process_count", 1))))
            table.setItem(row, 3, QTableWidgetItem(f"{g.get('ram_mb', 0.0):,.1f}"))
            table.setItem(row, 4, QTableWidgetItem(str(g.get("classification", ""))))
        layout.addWidget(table, 1)

        btn_row = QHBoxLayout()
        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)
        confirm_btn = QPushButton("Confirm Graceful Close")
        confirm_btn.setObjectName("WarningButton")
        confirm_btn.clicked.connect(self.accept)
        btn_row.addStretch(1)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(confirm_btn)
        layout.addLayout(btn_row)


class ApplicationAnalysisDialog(QDialog):
    """Displays per-application memory analysis findings and recommendations."""

    def __init__(self, analysis: dict[str, Any], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"Memory Analysis — {analysis.get('app_name', '')}")
        self.resize(560, 340)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)

        title = QLabel(f"{analysis.get('app_name', 'Application')} — Memory Analysis")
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
        rec_lbl = QLabel(f"Recommendation:\n{analysis.get('recommendation', '')}")
        rec_lbl.setWordWrap(True)
        rf_l.addWidget(rec_lbl)
        layout.addWidget(rec_frame)
        layout.addStretch(1)

        close_btn = QPushButton("Close")
        close_btn.setObjectName("PrimaryButton")
        close_btn.clicked.connect(self.accept)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(close_btn)
        layout.addLayout(row)


class ProcessDetailsDialog(QDialog):
    """Advanced process & grouped application diagnostics with history and safe actions."""

    def __init__(
        self,
        proc_info: dict[str, Any],
        trend_rows: list[dict[str, Any]],
        icon_cache: IconCache | None = None,
        subprocesses: list[dict[str, Any]] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        display_name = proc_info.get("app_name") or proc_info.get("name") or proc_info.get("process_name", "")
        self.setWindowTitle(f"Process Details — {display_name}")
        self.resize(760, 540)
        self.selected_action: str | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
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
        ppid_val = proc_info.get("ppid", "-")
        threads_val = proc_info.get("threads", "-")
        handles_val = proc_info.get("handles", "-")
        if subprocesses and ppid_val == "-":
            threads_val = sum(int(s.get("threads", 0)) for s in subprocesses)
            handles_val = sum(int(s.get("handles", 0)) for s in subprocesses)
            ppid_val = subprocesses[0].get("ppid", "-")

        details_text = (
            f"Classification: {proc_info.get('classification') or proc_info.get('category', 'Unknown')}   |   "
            f"Safety: {proc_info.get('safety_label', 'Protected' if proc_info.get('protected') else 'Eligible')}\n"
            f"Publisher: {proc_info.get('publisher', 'Unknown Publisher')}   |   "
            f"Status: {proc_info.get('status', 'running')}   |   Created: {ct_str}\n"
            f"Parent PID: {ppid_val}   |   Threads: {threads_val}   |   Handles: {handles_val}   |   "
            f"CPU: {proc_info.get('cpu', 0.0):.1f}%\n"
            f"Working Set: {proc_info.get('ram_mb', 0.0):,.2f} MB   |   "
            f"Private/USS: {proc_info.get('private_mb', 0.0):,.2f} MB\n"
            f"Executable: {proc_info.get('exe') or 'Unavailable (Access Denied or Kernel Process)'}"
        )
        info_lbl = QLabel(details_text)
        info_lbl.setWordWrap(True)
        info_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(info_lbl)

        tabs = QTabWidget()

        hist_table = QTableWidget(len(trend_rows), 4)
        hist_table.setHorizontalHeaderLabels(["Timestamp", "Working Set (MB)", "Private (MB)", "CPU %"])
        hist_table.verticalHeader().setVisible(False)
        hist_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for row, item in enumerate(trend_rows):
            hist_table.setItem(row, 0, QTableWidgetItem(str(item.get("timestamp", ""))))
            hist_table.setItem(row, 1, QTableWidgetItem(f"{item.get('working_set', 0):.1f}"))
            hist_table.setItem(row, 2, QTableWidgetItem(f"{item.get('private_bytes', 0):.1f}"))
            hist_table.setItem(row, 3, QTableWidgetItem(f"{item.get('cpu_percent', 0):.1f}"))
        tabs.addTab(hist_table, "Memory Usage History")

        subs = subprocesses or proc_info.get("subprocesses") or []
        sub_table = QTableWidget(len(subs), 6)
        sub_table.setHorizontalHeaderLabels(
            ["Process", "PID", "PPID", "Working Set (MB)", "Threads", "Handles"]
        )
        sub_table.verticalHeader().setVisible(False)
        sub_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for row, sub in enumerate(subs):
            sub_table.setItem(row, 0, QTableWidgetItem(str(sub.get("name", ""))))
            sub_table.setItem(row, 1, QTableWidgetItem(str(sub.get("pid", ""))))
            sub_table.setItem(row, 2, QTableWidgetItem(str(sub.get("ppid", ""))))
            sub_table.setItem(row, 3, QTableWidgetItem(f"{sub.get('ram_mb', 0.0):.1f}"))
            sub_table.setItem(row, 4, QTableWidgetItem(str(sub.get("threads", 0))))
            sub_table.setItem(row, 5, QTableWidgetItem(str(sub.get("handles", 0))))
        tabs.addTab(sub_table, f"Related Subprocesses ({len(subs)})")

        layout.addWidget(tabs, 1)

        btn_row = QHBoxLayout()
        is_prot = bool(proc_info.get("protected"))
        can_trim = bool(proc_info.get("safe_for_trim", not is_prot))
        can_close = bool(proc_info.get("safe_for_close", not is_prot))

        trim_btn = QPushButton("Clear Memory (Trim Working Set)")
        trim_btn.setEnabled(can_trim)
        trim_btn.clicked.connect(lambda: self._choose("trim"))

        close_proc_btn = QPushButton("Graceful Close App")
        close_proc_btn.setObjectName("WarningButton")
        close_proc_btn.setEnabled(can_close)
        close_proc_btn.clicked.connect(lambda: self._choose("close"))

        force_btn = QPushButton("Force Close (Unsafe)")
        force_btn.setObjectName("DangerButton")
        force_btn.setEnabled(can_close and not is_prot)
        force_btn.clicked.connect(self._confirm_force_close)

        done_btn = QPushButton("Close")
        done_btn.setObjectName("PrimaryButton")
        done_btn.clicked.connect(self.reject)

        btn_row.addWidget(trim_btn)
        btn_row.addWidget(close_proc_btn)
        btn_row.addWidget(force_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(done_btn)
        layout.addLayout(btn_row)

    def _confirm_force_close(self) -> None:
        first = QMessageBox.warning(
            self,
            "Force Close Warning",
            "Force closing terminates the process immediately without saving open files or state.\n"
            "Unsaved work may be permanently lost. Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if first != QMessageBox.StandardButton.Yes:
            return
        second = QMessageBox.critical(
            self,
            "Final Confirmation Required",
            "Are you completely sure you want to force-terminate this eligible application?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if second == QMessageBox.StandardButton.Yes:
            self._choose("force_close")

    def _choose(self, action: str) -> None:
        self.selected_action = action
        self.accept()
