"""Main Windows 11-style RamRevive application window, 9 redesigned pages, and background workers."""

from __future__ import annotations

import gc
import logging
import os
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from PySide6.QtCore import QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QStackedWidget,
    QStyle,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.analyzer import MemoryAnalyzer
from core.monitor import ConfigManager, DatabaseManager, get_memory_stats, get_self_resource_usage
from core.optimizer import OptimizationCandidate, OptimizationReport, SafeOptimizer
from core.process_manager import CLASSIFICATIONS, ProcessManager
from core.system_info import SystemInfoProvider
from core.windows_api import (
    apply_windows_titlebar_theme,
    disable_startup_entry,
    enable_startup_entry,
    get_startup_entries,
    is_admin,
    open_file_location,
    open_windows_tool,
    run_dism_check_health,
    set_startup_launch,
)
from ui.components import (
    AppCardWidget,
    ApplicationAnalysisDialog,
    BulkCloseConfirmationDialog,
    FluentToggle,
    IconCache,
    LightweightLineChart,
    LivePerformanceChart,
    MetricCard,
    NotificationCenterDialog,
    OptimizationResultDialog,
    ProcessDetailsDialog,
    SafeOptimizationDialog,
    SelfDiagnosticsDialog,
    SettingRow,
    UtilizationRing,
    clear_vector_icon_cache,
    create_icon_button,
    load_crisp_pixmap,
    make_vector_icon,
)
from ui.styles import build_qt_palette, get_palette, get_stylesheet, resolve_effective_theme

logger = logging.getLogger("ramrevive.dashboard")
_DETACHED_WORKERS: list[QThread] = []


class MonitorWorker(QThread):
    """Non-blocking background monitoring thread collecting live RAM & CPU telemetry."""

    stats_ready = Signal(dict)
    leak_detected = Signal(str, float)
    error_occurred = Signal(str)

    def __init__(
        self,
        db: DatabaseManager,
        config_manager: ConfigManager,
        process_manager: ProcessManager,
        analyzer: MemoryAnalyzer,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.db = db
        self.config_manager = config_manager
        self.process_manager = process_manager
        self.analyzer = analyzer
        self._running = True
        self._stop_event = threading.Event()
        self._history_counter = 0

    def stop(self) -> None:
        self._running = False
        self._stop_event.set()

    def wake(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        logger.info("MonitorWorker started.")
        last_retention_check = 0.0
        pending_batch: list[dict[str, Any]] = []
        pending_proc_batch: list[tuple[str, list[dict[str, Any]]]] = []
        tick_idx = 0
        try:
            while self._running:
                try:
                    tick_idx += 1
                    cfg = self.config_manager.config
                    stats = get_memory_stats()
                    stats["_self"] = get_self_resource_usage()
                    self.stats_ready.emit(stats)

                    # Periodically feed lightweight top-20 process telemetry to Analyzer & history DB
                    top_procs: list[dict[str, Any]] = []
                    if tick_idx % 8 == 1:
                        try:
                            proc_res = self.process_manager.get_process_list(
                                include_full_details=False,
                                min_cache_ttl=4.0,
                            )
                            top_procs = proc_res.get("processes", [])[:20]
                        except Exception:
                            top_procs = []
                    self.analyzer.record_observation(stats, top_procs)
                    if top_procs:
                        for proc_item in top_procs[:10]:
                            if proc_item.get("protected"):
                                continue
                            pkey = (int(proc_item["pid"]), float(proc_item.get("create_time", 0.0)))
                            hist = self.analyzer._proc_history.get(pkey)
                            if hist and len(hist) >= 6:
                                delta = float(hist[-1]) - float(hist[0])
                                if delta >= 150.0:
                                    self.leak_detected.emit(str(proc_item["name"]), round(delta, 1))
                                    break

                    if cfg.get("enable_history", True):
                        pending_batch.append(stats)
                        if top_procs:
                            pending_proc_batch.append(
                                (str(stats.get("timestamp", "")), top_procs)
                            )
                        if len(pending_batch) >= 5:
                            self.db.record_memory_batch(pending_batch)
                            pending_batch.clear()
                            for ts, procs_slice in pending_proc_batch:
                                self.db.record_process_samples(procs_slice, timestamp=ts)
                            pending_proc_batch.clear()

                    now = time.monotonic()
                    if now - last_retention_check > 3600:
                        self.db.enforce_retention(
                            memory_days=int(cfg.get("history_retention_days", 90)),
                            process_days=int(cfg.get("process_history_retention_days", 30)),
                        )
                        last_retention_check = now

                    interval = max(1, int(cfg.get("refresh_interval", 2)))
                    self._stop_event.wait(timeout=interval)
                    self._stop_event.clear()
                except Exception as exc:
                    logger.exception("MonitorWorker error: %s", exc)
                    self.error_occurred.emit(str(exc))
                    self._stop_event.wait(timeout=1.0)
                    self._stop_event.clear()
        finally:
            if self.config_manager.config.get("enable_history", True):
                if pending_batch:
                    self.db.record_memory_batch(pending_batch)
                    pending_batch.clear()
                if pending_proc_batch:
                    for ts, procs_slice in pending_proc_batch:
                        self.db.record_process_samples(procs_slice, timestamp=ts)
                    pending_proc_batch.clear()
        logger.info("MonitorWorker stopped.")


class TaskWorker(QThread):
    """Generic background task thread for inspection, analysis, startup, and optimization."""

    finished_with_result = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Any, *args: Any, **kwargs: Any) -> None:
        super().__init__()
        self._fn = fn
        self._args = args
        self._kwargs = kwargs

    def run(self) -> None:
        try:
            result = self._fn(*self._args, **self._kwargs)
            self.finished_with_result.emit(result)
        except Exception as exc:
            logger.exception("Background task failed: %s", exc)
            self.failed.emit(str(exc))


class RamReviveMainWindow(QMainWindow):
    """Main RamRevive Windows 11-style application window."""

    PAGE_META = [
        ("Dashboard", "Live memory and CPU"),
        ("Applications", "Running user apps"),
        ("Background Apps", "Background and system services"),
        ("Process Manager", "All active processes"),
        ("Memory Analysis", "Usage insights and trends"),
        ("Startup Manager", "Apps launched at sign-in"),
        ("Virtual Memory", "Commit and pagefile status"),
        ("Performance History", "Usage trends and activity logs"),
        ("Settings", "Theme, alerts, and safety"),
    ]

    def __init__(self, base_dir: Path, resource_dir: Path | None = None) -> None:
        super().__init__()
        self.base_dir = base_dir
        self.resource_dir = resource_dir or base_dir
        cfg_dest = base_dir / "config.json"
        cfg_src = self.resource_dir / "config.json"
        if not cfg_dest.exists() and cfg_src.exists() and cfg_src != cfg_dest:
            try:
                cfg_dest.parent.mkdir(parents=True, exist_ok=True)
                cfg_dest.write_bytes(cfg_src.read_bytes())
            except OSError:
                pass
        self.config_manager = ConfigManager(cfg_dest)
        self.db = DatabaseManager(base_dir / "data" / "ramrevive.db")
        self.sys_info = SystemInfoProvider()
        self.icon_cache = IconCache(max_icons=64)

        cfg = self.config_manager.config
        self.process_manager = ProcessManager(cfg.get("protected_processes", []))
        self.analyzer = MemoryAnalyzer(
            warning_threshold=cfg.get("memory_warning_threshold", 80),
            critical_threshold=cfg.get("memory_critical_threshold", 90),
        )
        self.optimizer = SafeOptimizer(self.process_manager, self.analyzer, self.db)

        self.monitor_worker: MonitorWorker | None = None
        self._active_tasks: list[TaskWorker] = []
        self._cleanup_in_progress = False
        self._process_refresh_running = False
        self._pending_process_refresh = False
        self._sidebar_collapsed = False
        self._latest_stats: dict[str, Any] | None = None
        self._latest_self_stats: dict[str, Any] | None = None
        self._self_ws_history: deque[float] = deque(maxlen=30)
        self._latest_processes: list[dict[str, Any]] = []
        self._grouped_apps: list[dict[str, Any]] = []
        self._startup_entries: list[dict[str, Any]] = []
        self._latest_vm_info: dict[str, Any] | None = None
        self._latest_analysis: dict[str, Any] | None = None
        self._selected_app_keys: set[str] = set()
        self._selected_bg_keys: set[str] = set()
        self._last_alert_time: float = 0.0
        self._active_alert_text: str = "No active memory alerts."
        self._alert_history: deque[dict[str, str]] = deque(maxlen=50)
        self._alert_cooldowns: dict[str, float] = {}
        self._active_pressure_state: str = "normal"
        self._really_quit = False
        self._is_closing = False
        self._active_theme: str = str(self.config_manager.config.get("theme", "dark"))
        self._last_proc_refresh_mono: float = 0.0
        self._last_startup_refresh_mono: float = 0.0
        self._last_vm_refresh_mono: float = 0.0
        self._themed_buttons: list[tuple[QPushButton, str, str]] = []
        self._nav_icon_names: list[str] = []
        self._page_built: list[bool] = [True] + [False] * 8
        self._page_dirty: list[bool] = [False] * 9
        self._toast_timer = QTimer(self)
        self._toast_timer.setSingleShot(True)

        self.setWindowTitle("RamRevive — Smarter Memory. Faster Performance.")
        self.resize(1366, 820)
        self.setMinimumSize(1024, 660)

        self.icon_path = self.resource_dir / "assets" / "icon.ico"
        taskbar_candidate = self.resource_dir / "assets" / "taskbar.ico"
        self.taskbar_icon_path = taskbar_candidate if taskbar_candidate.exists() else self.icon_path
        if self.taskbar_icon_path.exists():
            self.setWindowIcon(QIcon(str(self.taskbar_icon_path)))

        self._build_ui()
        self._setup_tray(self.taskbar_icon_path)
        self._apply_theme(
            cfg.get("theme", "dark"),
            accent_override=cfg.get("accent_color", "#00A8FF"),
            ui_scale=int(cfg.get("ui_scale", 100)),
        )

        self._run_async(get_memory_stats, self._on_stats_received, silent_errors=True)
        self._refresh_processes_async()

        if cfg.get("auto_monitoring", True):
            self.start_monitoring()

    # ------------------------------------------------------------------
    # Shell Construction (Sidebar + Top Navigation + 9 Pages)
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        main_layout = QHBoxLayout(root)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # Sidebar
        self.sidebar = QFrame()
        self.sidebar.setObjectName("Sidebar")
        self.sidebar.setFixedWidth(232)
        self.sb_layout = QVBoxLayout(self.sidebar)
        self.sb_layout.setContentsMargins(12, 16, 12, 14)
        self.sb_layout.setSpacing(5)

        self.brand_grid = QGridLayout()
        self.brand_grid.setContentsMargins(0, 0, 0, 0)
        self.brand_grid.setHorizontalSpacing(10)
        self.brand_grid.setVerticalSpacing(8)

        self.logo_lbl = QLabel()
        self.logo_lbl.setFixedSize(34, 34)
        self.logo_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        if self.icon_path.exists():
            self.logo_lbl.setPixmap(load_crisp_pixmap(self.icon_path, 32))
        self.brand_text_widget = QWidget()
        brand_col = QVBoxLayout(self.brand_text_widget)
        brand_col.setContentsMargins(0, 0, 0, 0)
        brand_col.setSpacing(1)
        self.brand_lbl = QLabel("RamRevive")
        self.brand_lbl.setStyleSheet("font-size: 17px; font-weight: 700;")
        self.tagline_lbl = QLabel("Memory Suite")
        self.tagline_lbl.setObjectName("MutedText")
        self.tagline_lbl.setStyleSheet("font-size: 10px;")
        brand_col.addWidget(self.brand_lbl)
        brand_col.addWidget(self.tagline_lbl)

        p_init = get_palette(self.config_manager.config.get("theme", "dark"))
        self.collapse_btn = create_icon_button(
            "chevron_left", "Collapse sidebar", color=p_init["text_secondary"], icon_size=16
        )
        self._themed_buttons.append((self.collapse_btn, "chevron_left", "text_secondary"))
        self.collapse_btn.clicked.connect(self._toggle_sidebar)

        self.brand_grid.addWidget(self.logo_lbl, 0, 0, Qt.AlignmentFlag.AlignVCenter)
        self.brand_grid.addWidget(self.brand_text_widget, 0, 1, Qt.AlignmentFlag.AlignVCenter)
        self.brand_grid.addWidget(self.collapse_btn, 0, 2, Qt.AlignmentFlag.AlignVCenter)
        self.brand_grid.setColumnStretch(1, 1)
        self.sb_layout.addLayout(self.brand_grid)
        self.sb_layout.addSpacing(10)

        nav_specs = [
            ("Dashboard", "dashboard"),
            ("Applications", "apps"),
            ("Background Apps", "background"),
            ("Process Manager", "processes"),
            ("Memory Analysis", "analysis"),
            ("Startup Manager", "startup"),
            ("Virtual Memory", "virtual"),
            ("Performance History", "history"),
            ("Settings", "settings"),
        ]
        self.nav_buttons: list[QPushButton] = []
        self._nav_labels = [lbl for lbl, _ in nav_specs]
        self._nav_icon_names = [icon_name for _, icon_name in nav_specs]
        for idx, (label, icon_name) in enumerate(nav_specs):
            btn = QPushButton(f"  {label}")
            btn.setIcon(make_vector_icon(icon_name, p_init["text_secondary"], 18))
            btn.setIconSize(QSize(18, 18))
            btn.setObjectName("NavButton")
            btn.setProperty("collapsed", "false")
            btn.setCheckable(True)
            btn.setToolTip(label)
            btn.clicked.connect(lambda checked=False, i=idx: self._switch_page(i))
            self.sb_layout.addWidget(btn)
            self.nav_buttons.append(btn)

        self.sb_layout.addStretch(1)

        admin_status = "Administrator" if is_admin() else "Standard"
        self.priv_label = QLabel(admin_status)
        self.priv_label.setObjectName("MutedText")
        self.priv_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.sb_layout.addWidget(self.priv_label)

        self.protected_badge = QLabel("OS Safety Active")
        self.protected_badge.setObjectName("BadgeProtected")
        self.protected_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.sb_layout.addWidget(self.protected_badge)

        main_layout.addWidget(self.sidebar)

        # Right content area
        right_container = QWidget()
        right_layout = QVBoxLayout(right_container)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)

        # Top navigation bar
        topbar = QFrame()
        topbar.setObjectName("TopBar")
        topbar.setMinimumHeight(64)
        tb_layout = QHBoxLayout(topbar)
        tb_layout.setContentsMargins(24, 12, 24, 12)
        tb_layout.setSpacing(8)

        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        self.page_heading = QLabel("Dashboard")
        self.page_heading.setObjectName("PageTitle")
        self.page_subtitle = QLabel(self.PAGE_META[0][1])
        self.page_subtitle.setObjectName("PageSubtitle")
        title_col.addWidget(self.page_heading)
        title_col.addWidget(self.page_subtitle)
        tb_layout.addLayout(title_col, 1)

        self.inline_toast = QLabel("")
        self.inline_toast.setObjectName("InlineToast")
        self.inline_toast.setProperty("kind", "info")
        self.inline_toast.setVisible(False)
        self._toast_timer.timeout.connect(self.inline_toast.hide)
        tb_layout.addWidget(self.inline_toast)

        self.notif_btn = create_icon_button("bell", "No active alerts", color=p_init["text_secondary"], icon_size=16)
        self._themed_buttons.append((self.notif_btn, "bell", "text_secondary"))
        self.notif_btn.clicked.connect(self._show_notifications_popup)
        tb_layout.addWidget(self.notif_btn)

        self.monitor_pill = QLabel("Paused")
        self.monitor_pill.setObjectName("StatusPill")
        self.monitor_pill.setProperty("active", "false")
        tb_layout.addWidget(self.monitor_pill)

        self.theme_quick_btn = create_icon_button(
            "theme", "Switch theme (Dark / Light / System)", color=p_init["text_primary"], icon_size=16
        )
        self._themed_buttons.append((self.theme_quick_btn, "theme", "text_primary"))
        self.theme_quick_btn.clicked.connect(self._cycle_theme_quick)
        tb_layout.addWidget(self.theme_quick_btn)

        self.refresh_top_btn = create_icon_button("refresh", "Refresh", color=p_init["text_primary"], icon_size=16)
        self._themed_buttons.append((self.refresh_top_btn, "refresh", "text_primary"))
        self.refresh_top_btn.clicked.connect(self.refresh_all_live)
        tb_layout.addWidget(self.refresh_top_btn)

        self.settings_shortcut_btn = create_icon_button("settings", "Settings", color=p_init["text_primary"], icon_size=16)
        self._themed_buttons.append((self.settings_shortcut_btn, "settings", "text_primary"))
        self.settings_shortcut_btn.clicked.connect(lambda: self._switch_page(8))
        tb_layout.addWidget(self.settings_shortcut_btn)

        right_layout.addWidget(topbar)

        # Pages: Page 0 built immediately; Pages 1..8 lazy-loaded on first visit
        self.pages = QStackedWidget()
        self._page_builders = [
            self._build_dashboard_page,        # 0
            self._build_applications_page,     # 1
            self._build_background_apps_page,  # 2
            self._build_processes_page,        # 3
            self._build_analysis_page,         # 4
            self._build_startup_page,          # 5
            self._build_virtual_ram_page,      # 6
            self._build_history_page,          # 7
            self._build_settings_page,         # 8
        ]
        self.pages.addWidget(self._build_dashboard_page())
        for _ in range(1, 9):
            self.pages.addWidget(QWidget())
        right_layout.addWidget(self.pages, 1)

        main_layout.addWidget(right_container, 1)
        self._switch_page(0)

    def _toggle_sidebar(self) -> None:
        self._sidebar_collapsed = not self._sidebar_collapsed
        p = get_palette(self.config_manager.config.get("theme", "dark"))

        self.brand_grid.removeWidget(self.logo_lbl)
        self.brand_grid.removeWidget(self.brand_text_widget)
        self.brand_grid.removeWidget(self.collapse_btn)

        if self._sidebar_collapsed:
            self.sidebar.setFixedWidth(68)
            self.sb_layout.setContentsMargins(8, 14, 8, 14)
            self.brand_text_widget.setVisible(False)
            self.priv_label.setVisible(False)
            self.protected_badge.setVisible(False)

            self.brand_grid.setColumnStretch(0, 1)
            self.brand_grid.setColumnStretch(1, 0)
            self.brand_grid.addWidget(self.logo_lbl, 0, 0, Qt.AlignmentFlag.AlignHCenter)
            self.brand_grid.addWidget(self.collapse_btn, 1, 0, Qt.AlignmentFlag.AlignHCenter)

            self.collapse_btn.setToolTip("Expand sidebar")
            self.collapse_btn.setIcon(make_vector_icon("chevron_right", p["text_secondary"], 16))
            self._themed_buttons = [
                (b, "chevron_right" if b is self.collapse_btn else n, r)
                for b, n, r in self._themed_buttons
            ]
            for btn in self.nav_buttons:
                btn.setText("")
                btn.setProperty("collapsed", "true")
                btn.style().unpolish(btn)
                btn.style().polish(btn)
        else:
            self.sidebar.setFixedWidth(232)
            self.sb_layout.setContentsMargins(12, 16, 12, 14)
            self.brand_text_widget.setVisible(True)
            self.priv_label.setVisible(True)
            self.protected_badge.setVisible(True)

            self.brand_grid.setColumnStretch(0, 0)
            self.brand_grid.setColumnStretch(1, 1)
            self.brand_grid.addWidget(self.logo_lbl, 0, 0, Qt.AlignmentFlag.AlignVCenter)
            self.brand_grid.addWidget(self.brand_text_widget, 0, 1, Qt.AlignmentFlag.AlignVCenter)
            self.brand_grid.addWidget(self.collapse_btn, 0, 2, Qt.AlignmentFlag.AlignVCenter)

            self.collapse_btn.setToolTip("Collapse sidebar")
            self.collapse_btn.setIcon(make_vector_icon("chevron_left", p["text_secondary"], 16))
            self._themed_buttons = [
                (b, "chevron_left" if b is self.collapse_btn else n, r)
                for b, n, r in self._themed_buttons
            ]
            for btn, label in zip(self.nav_buttons, self._nav_labels):
                btn.setText(f"  {label}")
                btn.setProperty("collapsed", "false")
                btn.style().unpolish(btn)
                btn.style().polish(btn)

    def _wrap_scroll(self, widget: QWidget) -> QScrollArea:
        widget.setObjectName("ScrollContent")
        scroll = QScrollArea()
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.viewport().setAutoFillBackground(False)
        scroll.setWidgetResizable(True)
        scroll.setWidget(widget)
        return scroll

    # ------------------------------------------------------------------
    # Page 0: Dashboard
    # ------------------------------------------------------------------
    def _build_dashboard_page(self) -> QWidget:
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(24, 16, 24, 18)
        layout.setSpacing(12)

        self.dash_alert_banner = QFrame()
        self.dash_alert_banner.setObjectName("AlertBanner")
        self.dash_alert_banner.setVisible(False)
        ab_layout = QHBoxLayout(self.dash_alert_banner)
        ab_layout.setContentsMargins(14, 10, 14, 10)
        self.dash_alert_label = QLabel("")
        self.dash_alert_label.setWordWrap(True)
        ab_btn = QPushButton("View Analysis")
        ab_btn.clicked.connect(lambda: self._switch_page(4))
        ab_layout.addWidget(self.dash_alert_label, 1)
        ab_layout.addWidget(ab_btn)
        layout.addWidget(self.dash_alert_banner)

        # Primary Action Bar
        action_bar = QFrame()
        action_bar.setObjectName("Card")
        act_layout = QHBoxLayout(action_bar)
        act_layout.setContentsMargins(14, 10, 14, 10)
        act_layout.setSpacing(8)

        p_init = get_palette(self.config_manager.config.get("theme", "dark"))

        self.start_btn = QPushButton(" Start")
        self.start_btn.setObjectName("SuccessButton")
        self.start_btn.setIcon(make_vector_icon("play", "#041B12", 14))
        self.start_btn.setToolTip("Start live monitoring")
        self.start_btn.clicked.connect(self.start_monitoring)

        self.stop_btn = QPushButton(" Stop")
        self.stop_btn.setObjectName("DangerButton")
        self.stop_btn.setIcon(make_vector_icon("stop", "#FFFFFF", 14))
        self.stop_btn.setToolTip("Stop monitoring")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_monitoring)

        self.analyse_btn = QPushButton(" Analyse")
        self.analyse_btn.setObjectName("PrimaryButton")
        self.analyse_btn.setIcon(make_vector_icon("analyse", "#FFFFFF", 15))
        self.analyse_btn.setToolTip("Analyse memory usage")
        self.analyse_btn.clicked.connect(self.run_analysis_action)

        self.clear_btn = QPushButton(" Clean RAM")
        self.clear_btn.setObjectName("WarningButton")
        self.clear_btn.setIcon(make_vector_icon("trim", "#1A1002", 15))
        self.clear_btn.setToolTip("Safely clean unused memory")
        self.clear_btn.clicked.connect(self.run_clear_workflow)

        dash_refresh_btn = create_icon_button("refresh", "Refresh", color=p_init["text_primary"], icon_size=16)
        self._themed_buttons.append((dash_refresh_btn, "refresh", "text_primary"))
        dash_refresh_btn.clicked.connect(self.refresh_all_live)

        tm_dash_btn = create_icon_button("external", "Open Task Manager", color=p_init["text_primary"], icon_size=16)
        self._themed_buttons.append((tm_dash_btn, "external", "text_primary"))
        tm_dash_btn.clicked.connect(lambda: self._launch_win_tool("taskmgr"))

        act_layout.addWidget(self.start_btn)
        act_layout.addWidget(self.stop_btn)
        act_layout.addWidget(self.analyse_btn)
        act_layout.addWidget(self.clear_btn)
        act_layout.addWidget(dash_refresh_btn)
        act_layout.addStretch(1)
        act_layout.addWidget(tm_dash_btn)
        layout.addWidget(action_bar)

        # 8 Core Metric Cards (4x2 grid)
        grid = QGridLayout()
        grid.setSpacing(10)
        self.card_total = MetricCard(
            "Total RAM", "-- GB", "Installed",
            "Total usable physical memory.",
        )
        self.card_used = MetricCard(
            "Used RAM", "-- GB", "--% used",
            "Physical RAM currently in use.",
        )
        self.card_avail = MetricCard(
            "Available", "-- GB", "Ready to use",
            "Memory immediately available for apps.",
        )
        self.card_cpu = MetricCard(
            "CPU", "-- %", "Processor load",
            "Overall processor utilization.",
        )
        self.card_commit = MetricCard(
            "Commit", "-- GB", "Allocated",
            "Virtual memory committed across apps and system.",
        )
        self.card_pagefile = MetricCard(
            "Pagefile", "-- %", "Virtual backing",
            "Windows pagefile utilization.",
        )
        self.card_procs = MetricCard(
            "Processes", "--", "Running",
            "Active Windows processes.",
        )
        self.card_uptime = MetricCard(
            "Uptime", "--", "Since last boot",
            "Time since Windows started.",
        )

        cards = [
            self.card_total,
            self.card_used,
            self.card_avail,
            self.card_cpu,
            self.card_commit,
            self.card_pagefile,
            self.card_procs,
            self.card_uptime,
        ]
        for idx, card in enumerate(cards):
            grid.addWidget(card, idx // 4, idx % 4)
        layout.addLayout(grid)

        # Middle row: Utilization Gauge + Breakdown + Real-time Charts
        mid_row = QHBoxLayout()
        mid_row.setSpacing(12)

        gauge_card = QFrame()
        gauge_card.setObjectName("Card")
        gauge_card.setMinimumWidth(248)
        gauge_card.setMaximumWidth(285)
        g_layout = QVBoxLayout(gauge_card)
        g_layout.setContentsMargins(16, 14, 16, 14)
        g_layout.setSpacing(6)
        g_title = QLabel("RAM Usage")
        g_title.setObjectName("SectionTitle")
        self.util_ring = UtilizationRing()
        self.cache_summary_label = QLabel("Cached: -- GB")
        self.cache_summary_label.setObjectName("MutedText")
        self.cache_summary_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.app_counts_label = QLabel("Apps: --  •  Background: --")
        self.app_counts_label.setObjectName("MutedText")
        self.app_counts_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        g_layout.addWidget(g_title)
        g_layout.addWidget(self.util_ring, 1, Qt.AlignmentFlag.AlignCenter)
        g_layout.addWidget(self.cache_summary_label)
        g_layout.addWidget(self.app_counts_label)

        self.live_chart = LivePerformanceChart(
            max_points=90, theme=self.config_manager.config.get("theme", "dark")
        )
        mid_row.addWidget(gauge_card)
        mid_row.addWidget(self.live_chart, 1)
        layout.addLayout(mid_row)

        # Bottom row: Top Memory Applications + Hardware Overview
        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(12)

        top_card = QFrame()
        top_card.setObjectName("Card")
        t_layout = QVBoxLayout(top_card)
        t_layout.setContentsMargins(16, 14, 16, 14)
        t_hdr = QHBoxLayout()
        t_title = QLabel("Top Apps")
        t_title.setObjectName("SectionTitle")
        view_apps_btn = create_icon_button("apps", "Open Applications", color=p_init["text_secondary"], icon_size=15)
        self._themed_buttons.append((view_apps_btn, "apps", "text_secondary"))
        view_apps_btn.clicked.connect(lambda: self._switch_page(1))
        view_pm_btn = create_icon_button("processes", "Open Process Manager", color=p_init["text_secondary"], icon_size=15)
        self._themed_buttons.append((view_pm_btn, "processes", "text_secondary"))
        view_pm_btn.clicked.connect(lambda: self._switch_page(3))
        t_hdr.addWidget(t_title)
        t_hdr.addStretch(1)
        t_hdr.addWidget(view_apps_btn)
        t_hdr.addWidget(view_pm_btn)
        t_layout.addLayout(t_hdr)

        self.dash_top_table = QTableWidget(0, 4)
        self.dash_top_table.setIconSize(QSize(22, 22))
        self.dash_top_table.setHorizontalHeaderLabels(["Application", "Count", "RAM", "Type"])
        self.dash_top_table.verticalHeader().setVisible(False)
        self.dash_top_table.verticalHeader().setDefaultSectionSize(38)
        self.dash_top_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.dash_top_table.setWordWrap(False)
        self.dash_top_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.dash_top_table.setShowGrid(False)
        dhv = self.dash_top_table.horizontalHeader()
        dhv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        dhv.setMinimumSectionSize(56)
        dhv.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        dhv.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        dhv.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        dhv.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.dash_top_table.setMinimumHeight(176)
        t_layout.addWidget(self.dash_top_table)

        hw_card = QFrame()
        hw_card.setObjectName("Card")
        hw_card.setMinimumWidth(265)
        hw_card.setMaximumWidth(320)
        hw_layout = QVBoxLayout(hw_card)
        hw_layout.setContentsMargins(16, 14, 16, 14)
        hw_hdr = QHBoxLayout()
        hw_title = QLabel("System")
        hw_title.setObjectName("SectionTitle")
        self.self_diag_btn = create_icon_button(
            "analysis", "RamRevive Self-Diagnostics", color=p_init["text_secondary"], icon_size=15
        )
        self._themed_buttons.append((self.self_diag_btn, "analysis", "text_secondary"))
        self.self_diag_btn.clicked.connect(self._show_self_diagnostics)
        hw_hdr.addWidget(hw_title)
        hw_hdr.addStretch(1)
        hw_hdr.addWidget(self.self_diag_btn)

        self.hw_label = QLabel("Loading...")
        self.hw_label.setObjectName("MutedText")
        self.hw_label.setWordWrap(True)

        self_title = QLabel("App Resource Usage")
        self_title.setObjectName("SectionTitle")
        self.self_usage_label = QLabel("RAM: -- MB  •  CPU: --%")
        self.self_usage_label.setObjectName("MutedText")
        self.self_usage_label.setWordWrap(True)

        hw_layout.addLayout(hw_hdr)
        hw_layout.addWidget(self.hw_label)
        hw_layout.addSpacing(8)
        hw_layout.addWidget(self_title)
        hw_layout.addWidget(self.self_usage_label)
        hw_layout.addStretch(1)

        bottom_row.addWidget(top_card, 1)
        bottom_row.addWidget(hw_card)
        layout.addLayout(bottom_row)

        self._run_async(self.sys_info.get_static_hardware_info, self._on_hw_info_loaded, silent_errors=True)
        return self._wrap_scroll(container)

    # ------------------------------------------------------------------
    # Page 1: Application Manager (Card + Table View with all 4 Actions)
    # ------------------------------------------------------------------
    def _build_applications_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 16, 24, 18)
        layout.setSpacing(12)
        p_init = get_palette(self.config_manager.config.get("theme", "dark"))

        filter_row = QHBoxLayout()
        self.app_search = QLineEdit()
        self.app_search.setPlaceholderText("Search apps...")
        self.app_search.textChanged.connect(self._render_applications_list)

        self.app_sort = QComboBox()
        self.app_sort.addItems(["RAM", "Private RAM", "CPU", "Name"])
        self.app_sort.currentIndexChanged.connect(self._render_applications_list)

        refresh_btn = create_icon_button("refresh", "Refresh apps", color=p_init["text_primary"])
        self._themed_buttons.append((refresh_btn, "refresh", "text_primary"))
        refresh_btn.clicked.connect(lambda: self._refresh_processes_async(force=True))

        filter_row.addWidget(self.app_search, 1)
        filter_row.addWidget(self.app_sort)
        filter_row.addWidget(refresh_btn)
        layout.addLayout(filter_row)

        bulk_card = QFrame()
        bulk_card.setObjectName("Card")
        self.app_bulk_card = bulk_card
        b_layout = QHBoxLayout(bulk_card)
        b_layout.setContentsMargins(14, 9, 14, 9)
        b_layout.setSpacing(8)

        self.app_sel_summary = QLabel("0 selected  •  0.00 GB")
        self.app_sel_summary.setStyleSheet("font-weight: 600;")

        sel_all_btn = create_icon_button("check_all", "Select all eligible", color=p_init["text_primary"])
        self._themed_buttons.append((sel_all_btn, "check_all", "text_primary"))
        sel_all_btn.clicked.connect(lambda: self._bulk_select_apps(True))

        desel_btn = create_icon_button("uncheck_all", "Deselect all", color=p_init["text_secondary"])
        self._themed_buttons.append((desel_btn, "uncheck_all", "text_secondary"))
        desel_btn.clicked.connect(lambda: self._bulk_select_apps(False))

        trim_sel_apps_btn = QPushButton(" Clean")
        trim_sel_apps_btn.setObjectName("PrimaryButton")
        trim_sel_apps_btn.setIcon(make_vector_icon("trim", "#FFFFFF", 14))
        trim_sel_apps_btn.setToolTip("Trim memory on selected apps")
        trim_sel_apps_btn.clicked.connect(self._trim_selected_user_apps)

        clear_sel_btn = QPushButton(" Close")
        clear_sel_btn.setObjectName("WarningButton")
        clear_sel_btn.setIcon(make_vector_icon("close", "#1A1002", 14))
        clear_sel_btn.setToolTip("Close selected apps")
        clear_sel_btn.clicked.connect(self._close_selected_user_apps)

        term_all_btn = QPushButton(" Close All")
        term_all_btn.setObjectName("DangerButton")
        term_all_btn.setIcon(make_vector_icon("trash", "#FFFFFF", 14))
        term_all_btn.setToolTip("Close all eligible user apps")
        term_all_btn.clicked.connect(self._terminate_all_user_apps)

        b_layout.addWidget(self.app_sel_summary, 1)
        b_layout.addWidget(sel_all_btn)
        b_layout.addWidget(desel_btn)
        b_layout.addWidget(trim_sel_apps_btn)
        b_layout.addWidget(clear_sel_btn)
        b_layout.addWidget(term_all_btn)
        layout.addWidget(bulk_card)

        self.app_tabs = QTabWidget()
        self.app_tabs.setUsesScrollButtons(False)
        self.app_tabs.currentChanged.connect(lambda _i: self._render_applications_list())

        self.app_cards_container = QWidget()
        self.app_cards_container.setObjectName("ScrollContent")
        self.app_cards_layout = QVBoxLayout(self.app_cards_container)
        self.app_cards_layout.setContentsMargins(4, 4, 4, 4)
        self.app_cards_layout.setSpacing(8)
        app_loading = QLabel("Loading apps...")
        app_loading.setObjectName("MutedText")
        self.app_cards_layout.addWidget(app_loading)
        self.app_cards_layout.addStretch(1)

        scroll = QScrollArea()
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.viewport().setAutoFillBackground(False)
        scroll.setWidgetResizable(True)
        scroll.setWidget(self.app_cards_container)
        self.app_tabs.addTab(scroll, "Cards")

        self.app_table = QTableWidget(0, 5)
        self.app_table.setIconSize(QSize(24, 24))
        self.app_table.setHorizontalHeaderLabels(["Application", "RAM", "CPU", "Processes", "Actions"])
        self.app_table.setAlternatingRowColors(True)
        self.app_table.verticalHeader().setVisible(False)
        self.app_table.verticalHeader().setDefaultSectionSize(48)
        self.app_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.app_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.app_table.setWordWrap(False)
        self.app_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.app_table.setShowGrid(False)
        hv = self.app_table.horizontalHeader()
        hv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hv.setMinimumSectionSize(64)
        hv.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for c in (1, 2, 3):
            hv.setSectionResizeMode(c, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.app_table.setColumnWidth(4, 188)
        self.app_tabs.addTab(self.app_table, "Table")

        layout.addWidget(self.app_tabs, 1)
        return page

    # ------------------------------------------------------------------
    # Page 2: Background Applications
    # ------------------------------------------------------------------
    def _build_background_apps_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 16, 24, 18)
        layout.setSpacing(12)
        p_init = get_palette(self.config_manager.config.get("theme", "dark"))

        filter_row = QHBoxLayout()
        self.bg_search = QLineEdit()
        self.bg_search.setPlaceholderText("Search background apps...")
        self.bg_search.textChanged.connect(self._render_background_views)

        self.bg_class_filter = QComboBox()
        self.bg_class_filter.addItems(
            [
                "All Background",
                "User Application",
                "Background User Application",
                "Startup Application",
                "Windows Service",
                "Windows System",
                "Security Application",
                "Unknown",
            ]
        )
        self.bg_class_filter.currentIndexChanged.connect(self._render_background_views)

        self.bg_sort = QComboBox()
        self.bg_sort.addItems(["RAM", "CPU", "Name"])
        self.bg_sort.currentIndexChanged.connect(self._render_background_views)

        self.bg_group_chk = QCheckBox("Group")
        self.bg_group_chk.setChecked(True)
        self.bg_group_chk.toggled.connect(self._render_background_views)

        refresh_btn = create_icon_button("refresh", "Refresh apps", color=p_init["text_primary"])
        self._themed_buttons.append((refresh_btn, "refresh", "text_primary"))
        refresh_btn.clicked.connect(lambda: self._refresh_processes_async(force=True))

        filter_row.addWidget(self.bg_search, 1)
        filter_row.addWidget(self.bg_class_filter)
        filter_row.addWidget(self.bg_sort)
        filter_row.addWidget(self.bg_group_chk)
        filter_row.addWidget(refresh_btn)
        layout.addLayout(filter_row)

        bulk_card = QFrame()
        bulk_card.setObjectName("Card")
        self.bg_bulk_card = bulk_card
        b_layout = QHBoxLayout(bulk_card)
        b_layout.setContentsMargins(14, 9, 14, 9)
        b_layout.setSpacing(8)

        self.bg_sel_summary = QLabel("0 selected  •  0.00 GB")
        self.bg_sel_summary.setStyleSheet("font-weight: 600;")

        sel_all_btn = create_icon_button("check_all", "Select all eligible", color=p_init["text_primary"])
        self._themed_buttons.append((sel_all_btn, "check_all", "text_primary"))
        sel_all_btn.clicked.connect(lambda: self._bulk_select_bg(True))

        desel_btn = create_icon_button("uncheck_all", "Deselect all", color=p_init["text_secondary"])
        self._themed_buttons.append((desel_btn, "uncheck_all", "text_secondary"))
        desel_btn.clicked.connect(lambda: self._bulk_select_bg(False))

        trim_bg_btn = QPushButton(" Clean")
        trim_bg_btn.setObjectName("PrimaryButton")
        trim_bg_btn.setIcon(make_vector_icon("trim", "#FFFFFF", 14))
        trim_bg_btn.setToolTip("Trim selected background apps")
        trim_bg_btn.clicked.connect(self._trim_selected_background_apps)

        clear_bg_btn = QPushButton(" Close")
        clear_bg_btn.setObjectName("WarningButton")
        clear_bg_btn.setIcon(make_vector_icon("close", "#1A1002", 14))
        clear_bg_btn.setToolTip("Close selected background apps")
        clear_bg_btn.clicked.connect(self._close_selected_background_apps)

        close_all_user_btn = QPushButton(" Close All")
        close_all_user_btn.setObjectName("DangerButton")
        close_all_user_btn.setIcon(make_vector_icon("trash", "#FFFFFF", 14))
        close_all_user_btn.setToolTip("Close all eligible user apps")
        close_all_user_btn.clicked.connect(self._terminate_all_user_apps)

        b_layout.addWidget(self.bg_sel_summary, 1)
        b_layout.addWidget(sel_all_btn)
        b_layout.addWidget(desel_btn)
        b_layout.addWidget(trim_bg_btn)
        b_layout.addWidget(clear_bg_btn)
        b_layout.addWidget(close_all_user_btn)
        layout.addWidget(bulk_card)

        self.bg_tabs = QTabWidget()
        self.bg_tabs.setUsesScrollButtons(False)
        self.bg_tabs.currentChanged.connect(lambda _i: self._render_background_views())

        self.bg_cards_container = QWidget()
        self.bg_cards_container.setObjectName("ScrollContent")
        self.bg_cards_layout = QVBoxLayout(self.bg_cards_container)
        self.bg_cards_layout.setContentsMargins(4, 4, 4, 4)
        self.bg_cards_layout.setSpacing(8)
        bg_loading = QLabel("Loading background apps...")
        bg_loading.setObjectName("MutedText")
        self.bg_cards_layout.addWidget(bg_loading)
        self.bg_cards_layout.addStretch(1)

        cards_scroll = QScrollArea()
        cards_scroll.setFrameShape(QFrame.Shape.NoFrame)
        cards_scroll.viewport().setAutoFillBackground(False)
        cards_scroll.setWidgetResizable(True)
        cards_scroll.setWidget(self.bg_cards_container)
        self.bg_tabs.addTab(cards_scroll, "Cards")

        self.bg_table = QTableWidget(0, 5)
        self.bg_table.setIconSize(QSize(22, 22))
        self.bg_table.setHorizontalHeaderLabels(["Application", "RAM", "CPU", "Processes", "Type"])
        self.bg_table.setAlternatingRowColors(True)
        self.bg_table.verticalHeader().setVisible(False)
        self.bg_table.verticalHeader().setDefaultSectionSize(38)
        self.bg_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.bg_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.bg_table.setWordWrap(False)
        self.bg_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.bg_table.setShowGrid(False)
        self.bg_table.doubleClicked.connect(self._inspect_bg_table_row)
        bhv = self.bg_table.horizontalHeader()
        bhv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        bhv.setMinimumSectionSize(64)
        bhv.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for c in (1, 2, 3, 4):
            bhv.setSectionResizeMode(c, QHeaderView.ResizeMode.ResizeToContents)
        self.bg_tabs.addTab(self.bg_table, "Table")

        layout.addWidget(self.bg_tabs, 1)
        return page

    # ------------------------------------------------------------------
    # Page 3: Process Manager
    # ------------------------------------------------------------------
    def _build_processes_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 16, 24, 18)
        layout.setSpacing(12)
        p_init = get_palette(self.config_manager.config.get("theme", "dark"))

        controls = QHBoxLayout()
        self.proc_search = QLineEdit()
        self.proc_search.setPlaceholderText("Search processes...")
        self.proc_search.textChanged.connect(self._filter_process_table)

        self.proc_class_filter = QComboBox()
        self.proc_class_filter.addItems(["All Types", *CLASSIFICATIONS])
        self.proc_class_filter.currentIndexChanged.connect(self._filter_process_table)

        self.proc_sort_combo = QComboBox()
        self.proc_sort_combo.addItems(["RAM", "Private RAM", "CPU", "Name"])
        self.proc_sort_combo.currentIndexChanged.connect(self._filter_process_table)

        refresh_btn = create_icon_button("refresh", "Refresh apps", color=p_init["text_primary"])
        self._themed_buttons.append((refresh_btn, "refresh", "text_primary"))
        refresh_btn.clicked.connect(lambda: self._refresh_processes_async(force=True))

        inspect_btn = create_icon_button(
            "info", "Process details", color=p_init["accent"], object_name="IconPrimaryBtn"
        )
        self._themed_buttons.append((inspect_btn, "info", "accent"))
        inspect_btn.clicked.connect(self._inspect_selected_process)

        term_btn = create_icon_button(
            "close", "Close selected", color=p_init["warning"], object_name="IconWarnBtn"
        )
        self._themed_buttons.append((term_btn, "close", "warning"))
        term_btn.clicked.connect(self._terminate_selected_processes)
        term_btn.setVisible(False)
        self.proc_term_btn = term_btn

        controls.addWidget(self.proc_search, 1)
        controls.addWidget(self.proc_class_filter)
        controls.addWidget(self.proc_sort_combo)
        controls.addWidget(refresh_btn)
        controls.addWidget(inspect_btn)
        controls.addWidget(term_btn)
        layout.addLayout(controls)

        self.proc_diag_label = QLabel("Loading...")
        self.proc_diag_label.setObjectName("MutedText")
        layout.addWidget(self.proc_diag_label)

        self.proc_table = QTableWidget(0, 6)
        self.proc_table.setIconSize(QSize(20, 20))
        self.proc_table.setHorizontalHeaderLabels(["Process", "PID", "RAM", "CPU", "Type", "Safety"])
        self.proc_table.setAlternatingRowColors(True)
        self.proc_table.verticalHeader().setVisible(False)
        self.proc_table.verticalHeader().setDefaultSectionSize(38)
        self.proc_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.proc_table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        self.proc_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.proc_table.setWordWrap(False)
        self.proc_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.proc_table.setShowGrid(False)
        self.proc_table.doubleClicked.connect(self._inspect_selected_process)
        self.proc_table.itemSelectionChanged.connect(self._on_proc_selection_changed)
        hv = self.proc_table.horizontalHeader()
        hv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hv.setMinimumSectionSize(56)
        hv.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in (1, 2, 3, 4, 5):
            hv.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.proc_table, 1)
        return page

    # ------------------------------------------------------------------
    # Page 4: Memory Analysis
    # ------------------------------------------------------------------
    def _build_analysis_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 16, 24, 18)
        layout.setSpacing(12)

        hdr = QHBoxLayout()
        self.analysis_status_lbl = QLabel("Run an analysis to inspect memory pressure and trends.")
        self.analysis_status_lbl.setObjectName("SectionTitle")
        run_btn = QPushButton(" Analyse")
        run_btn.setObjectName("PrimaryButton")
        run_btn.setIcon(make_vector_icon("analyse", "#FFFFFF", 15))
        run_btn.clicked.connect(self.run_analysis_action)
        hdr.addWidget(self.analysis_status_lbl, 1)
        hdr.addWidget(run_btn)
        layout.addLayout(hdr)

        findings_lbl = QLabel("Findings")
        findings_lbl.setObjectName("SectionTitle")
        layout.addWidget(findings_lbl)

        self.findings_table = QTableWidget(0, 5)
        self.findings_table.setHorizontalHeaderLabels(
            ["Severity", "Issue", "App", "Details", "Recommendation"]
        )
        self.findings_table.setAlternatingRowColors(True)
        self.findings_table.verticalHeader().setVisible(False)
        self.findings_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.findings_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.findings_table.setWordWrap(True)
        self.findings_table.setShowGrid(False)
        hv = self.findings_table.horizontalHeader()
        hv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hv.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hv.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        hv.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.findings_table, 1)

        cand_lbl = QLabel("High-Impact Processes")
        cand_lbl.setObjectName("SectionTitle")
        layout.addWidget(cand_lbl)

        self.scored_table = QTableWidget(0, 5)
        self.scored_table.setHorizontalHeaderLabels(["Score", "Process", "RAM", "Growth", "Type"])
        self.scored_table.setAlternatingRowColors(True)
        self.scored_table.verticalHeader().setVisible(False)
        self.scored_table.verticalHeader().setDefaultSectionSize(38)
        self.scored_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.scored_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.scored_table.setWordWrap(False)
        self.scored_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.scored_table.setShowGrid(False)
        shv = self.scored_table.horizontalHeader()
        shv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        shv.setMinimumSectionSize(64)
        shv.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        shv.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        shv.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        shv.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        shv.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.scored_table, 1)
        return page

    # ------------------------------------------------------------------
    # Page 5: Startup Manager
    # ------------------------------------------------------------------
    def _build_startup_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 16, 24, 18)
        layout.setSpacing(12)
        p_init = get_palette(self.config_manager.config.get("theme", "dark"))

        filter_row = QHBoxLayout()
        self.startup_search = QLineEdit()
        self.startup_search.setPlaceholderText("Search startup apps...")
        self.startup_search.textChanged.connect(self._render_startup_table)

        self.startup_filter = QComboBox()
        self.startup_filter.addItems(["All", "Enabled", "Disabled"])
        self.startup_filter.currentIndexChanged.connect(self._render_startup_table)

        self.startup_sort = QComboBox()
        self.startup_sort.addItems(["Name", "Status", "Publisher", "Source"])
        self.startup_sort.currentIndexChanged.connect(self._render_startup_table)

        filter_row.addWidget(self.startup_search, 1)
        filter_row.addWidget(self.startup_filter)
        filter_row.addWidget(self.startup_sort)
        layout.addLayout(filter_row)

        top_row = QHBoxLayout()
        self.startup_summary_lbl = QLabel("Loading...")
        self.startup_summary_lbl.setObjectName("SectionTitle")

        analyse_btn = create_icon_button("analyse", "Analyse startup impact", color=p_init["text_primary"])
        self._themed_buttons.append((analyse_btn, "analyse", "text_primary"))
        analyse_btn.clicked.connect(self._analyse_startup_impact)

        open_loc_btn = create_icon_button("folder", "Open file location", color=p_init["text_primary"])
        self._themed_buttons.append((open_loc_btn, "folder", "text_primary"))
        open_loc_btn.clicked.connect(self._open_selected_startup_location)

        win_startup_btn = create_icon_button("external", "Windows startup settings", color=p_init["text_primary"])
        self._themed_buttons.append((win_startup_btn, "external", "text_primary"))
        win_startup_btn.clicked.connect(lambda: self._launch_win_tool("startup_apps"))

        disable_btn = create_icon_button(
            "disable", "Disable selected", color=p_init["warning"], object_name="IconWarnBtn"
        )
        self._themed_buttons.append((disable_btn, "disable", "warning"))
        disable_btn.clicked.connect(self._disable_selected_startup)

        enable_btn = create_icon_button(
            "enable", "Enable selected", color=p_init["accent"], object_name="IconPrimaryBtn"
        )
        self._themed_buttons.append((enable_btn, "enable", "accent"))
        enable_btn.clicked.connect(self._enable_selected_startup)

        refresh_btn = create_icon_button("refresh", "Refresh startup entries", color=p_init["text_primary"])
        self._themed_buttons.append((refresh_btn, "refresh", "text_primary"))
        refresh_btn.clicked.connect(lambda: self._refresh_startup_async(force=True))

        top_row.addWidget(self.startup_summary_lbl, 1)
        top_row.addWidget(analyse_btn)
        top_row.addWidget(open_loc_btn)
        top_row.addWidget(win_startup_btn)
        top_row.addWidget(disable_btn)
        top_row.addWidget(enable_btn)
        top_row.addWidget(refresh_btn)
        layout.addLayout(top_row)

        self.startup_table = QTableWidget(0, 4)
        self.startup_table.setIconSize(QSize(22, 22))
        self.startup_table.setHorizontalHeaderLabels(["Application", "Publisher", "Status", "Source"])
        self.startup_table.setAlternatingRowColors(True)
        self.startup_table.verticalHeader().setVisible(False)
        self.startup_table.verticalHeader().setDefaultSectionSize(38)
        self.startup_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.startup_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.startup_table.setWordWrap(False)
        self.startup_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.startup_table.setShowGrid(False)
        st_hv = self.startup_table.horizontalHeader()
        st_hv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        st_hv.setMinimumSectionSize(64)
        st_hv.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        st_hv.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        st_hv.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        st_hv.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.startup_table, 1)
        return page

    # ------------------------------------------------------------------
    # Page 6: Virtual Memory
    # ------------------------------------------------------------------
    def _build_virtual_ram_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 16, 24, 18)
        layout.setSpacing(12)
        p_init = get_palette(self.config_manager.config.get("theme", "dark"))

        top_cards = QGridLayout()
        top_cards.setSpacing(10)
        self.vm_commit_card = MetricCard("Commit", "-- / -- GB", "Allocated")
        self.vm_peak_card = MetricCard("Peak", "-- GB", "Kernel memory")
        self.vm_pf_card = MetricCard("Pagefile", "-- MB", "In use")
        self.vm_pf_mode_card = MetricCard("Mode", "--", "Pressure")
        top_cards.addWidget(self.vm_commit_card, 0, 0)
        top_cards.addWidget(self.vm_peak_card, 0, 1)
        top_cards.addWidget(self.vm_pf_card, 0, 2)
        top_cards.addWidget(self.vm_pf_mode_card, 0, 3)
        layout.addLayout(top_cards)

        self.vm_empty_lbl = QLabel("")
        self.vm_empty_lbl.setObjectName("MutedText")
        self.vm_empty_lbl.setVisible(False)
        self.vm_empty_lbl.setWordWrap(True)
        layout.addWidget(self.vm_empty_lbl)

        self.vm_table = QTableWidget(0, 6)
        self.vm_table.setHorizontalHeaderLabels(
            ["Location", "Allocated", "In Use", "Peak", "Usage", "Configured"]
        )
        self.vm_table.setAlternatingRowColors(True)
        self.vm_table.verticalHeader().setVisible(False)
        self.vm_table.verticalHeader().setDefaultSectionSize(38)
        self.vm_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.vm_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.vm_table.setWordWrap(False)
        self.vm_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.vm_table.setShowGrid(False)
        vm_hv = self.vm_table.horizontalHeader()
        vm_hv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        vm_hv.setMinimumSectionSize(64)
        vm_hv.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in (1, 2, 3, 4, 5):
            vm_hv.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.vm_table, 1)

        tools_card = QFrame()
        tools_card.setObjectName("Card")
        tc_layout = QHBoxLayout(tools_card)
        tc_layout.setContentsMargins(14, 10, 14, 10)
        tc_layout.setSpacing(8)

        vm_refresh_btn = create_icon_button("refresh", "Refresh virtual memory", color=p_init["text_primary"])
        self._themed_buttons.append((vm_refresh_btn, "refresh", "text_primary"))
        vm_refresh_btn.clicked.connect(lambda: self._refresh_virtual_memory_async(force=True))

        vm_sys_btn = QPushButton(" Windows Settings")
        vm_sys_btn.setObjectName("PrimaryButton")
        vm_sys_btn.setIcon(make_vector_icon("settings", "#FFFFFF", 14))
        vm_sys_btn.clicked.connect(lambda: self._launch_win_tool("virtual_memory"))

        tm_btn = QPushButton(" Task Manager")
        tm_btn.setIcon(make_vector_icon("external", p_init["text_primary"], 14))
        self._themed_buttons.append((tm_btn, "external", "text_primary"))
        tm_btn.clicked.connect(lambda: self._launch_win_tool("taskmgr"))

        rm_btn = QPushButton(" Resource Monitor")
        rm_btn.setIcon(make_vector_icon("analysis", p_init["text_primary"], 14))
        self._themed_buttons.append((rm_btn, "analysis", "text_primary"))
        rm_btn.clicked.connect(lambda: self._launch_win_tool("resmon"))

        dism_btn = QPushButton(" Health Check")
        dism_btn.setIcon(make_vector_icon("shield", p_init["text_primary"], 14))
        self._themed_buttons.append((dism_btn, "shield", "text_primary"))
        dism_btn.clicked.connect(self._run_dism_check_action)

        tc_layout.addWidget(vm_refresh_btn)
        tc_layout.addWidget(vm_sys_btn)
        tc_layout.addWidget(tm_btn)
        tc_layout.addWidget(rm_btn)
        tc_layout.addWidget(dism_btn)
        tc_layout.addStretch(1)
        layout.addWidget(tools_card)
        return page

    # ------------------------------------------------------------------
    # Page 7: Performance History
    # ------------------------------------------------------------------
    def _build_history_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 16, 24, 18)
        layout.setSpacing(12)
        p_init = get_palette(self.config_manager.config.get("theme", "dark"))

        top_bar = QHBoxLayout()
        self.hist_range_combo = QComboBox()
        self.hist_range_combo.addItems(["Last 1 Hour", "Last 6 Hours", "Last 24 Hours", "Last 7 Days"])
        self.hist_range_combo.setCurrentIndex(2)
        self.hist_range_combo.currentIndexChanged.connect(self._refresh_history_views)

        refresh_btn = create_icon_button("refresh", "Refresh", color=p_init["text_primary"])
        self._themed_buttons.append((refresh_btn, "refresh", "text_primary"))
        refresh_btn.clicked.connect(self._refresh_history_views)

        export_mem_btn = QPushButton(" Memory CSV")
        export_mem_btn.setObjectName("PrimaryButton")
        export_mem_btn.setIcon(make_vector_icon("export", "#FFFFFF", 14))
        export_mem_btn.setToolTip("Export memory telemetry CSV")
        export_mem_btn.clicked.connect(lambda: self._export_csv("memory_history"))

        export_opt_btn = QPushButton(" Logs CSV")
        export_opt_btn.setIcon(make_vector_icon("export", p_init["text_primary"], 14))
        self._themed_buttons.append((export_opt_btn, "export", "text_primary"))
        export_opt_btn.setToolTip("Export optimization logs CSV")
        export_opt_btn.clicked.connect(lambda: self._export_csv("optimization_history"))

        clear_hist_btn = create_icon_button(
            "trash", "Clear history", color=p_init["critical"], object_name="IconDangerBtn"
        )
        self._themed_buttons.append((clear_hist_btn, "trash", "critical"))
        clear_hist_btn.clicked.connect(self._confirm_clear_history)

        top_bar.addWidget(self.hist_range_combo)
        top_bar.addWidget(refresh_btn)
        top_bar.addStretch(1)
        top_bar.addWidget(export_mem_btn)
        top_bar.addWidget(export_opt_btn)
        top_bar.addWidget(clear_hist_btn)
        layout.addLayout(top_bar)

        self.hist_empty_lbl = QLabel("No history recorded yet.")
        self.hist_empty_lbl.setObjectName("MutedText")
        self.hist_empty_lbl.setVisible(False)
        layout.addWidget(self.hist_empty_lbl)

        self.hist_plot = LightweightLineChart(
            max_points=500,
            theme=self._active_theme,
            series_specs=[("ram", "#00A8FF", False), ("cpu", "#10B981", False)],
        )
        self.hist_plot.setMinimumHeight(175)
        layout.addWidget(self.hist_plot)

        tabs = QTabWidget()
        self.opt_log_table = QTableWidget(0, 6)
        self.opt_log_table.setHorizontalHeaderLabels(
            ["Time", "Action", "App", "Status", "Before (MB)", "After (MB)"]
        )
        self.opt_log_table.setAlternatingRowColors(True)
        self.opt_log_table.verticalHeader().setVisible(False)
        self.opt_log_table.verticalHeader().setDefaultSectionSize(38)
        self.opt_log_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.opt_log_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.opt_log_table.setWordWrap(False)
        self.opt_log_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.opt_log_table.setShowGrid(False)
        ohv = self.opt_log_table.horizontalHeader()
        ohv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        ohv.setMinimumSectionSize(64)
        for col in (0, 1, 3, 4, 5):
            ohv.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        ohv.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)

        self.analysis_hist_table = QTableWidget(0, 5)
        self.analysis_hist_table.setHorizontalHeaderLabels(
            ["Time", "Status", "Findings", "Top App", "Summary"]
        )
        self.analysis_hist_table.setAlternatingRowColors(True)
        self.analysis_hist_table.verticalHeader().setVisible(False)
        self.analysis_hist_table.verticalHeader().setDefaultSectionSize(38)
        self.analysis_hist_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.analysis_hist_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.analysis_hist_table.setWordWrap(False)
        self.analysis_hist_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.analysis_hist_table.setShowGrid(False)
        ahv = self.analysis_hist_table.horizontalHeader()
        ahv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        ahv.setMinimumSectionSize(64)
        for col in (0, 1, 2, 3):
            ahv.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        ahv.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)

        self.startup_log_table = QTableWidget(0, 5)
        self.startup_log_table.setHorizontalHeaderLabels(["Time", "App", "Source", "Action", "Status"])
        self.startup_log_table.setAlternatingRowColors(True)
        self.startup_log_table.verticalHeader().setVisible(False)
        self.startup_log_table.verticalHeader().setDefaultSectionSize(38)
        self.startup_log_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.startup_log_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.startup_log_table.setWordWrap(False)
        self.startup_log_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.startup_log_table.setShowGrid(False)
        slhv = self.startup_log_table.horizontalHeader()
        slhv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        slhv.setMinimumSectionSize(64)
        for col in (0, 2, 3, 4):
            slhv.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        slhv.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)

        self.daily_summary_table = QTableWidget(0, 6)
        self.daily_summary_table.setHorizontalHeaderLabels(
            ["Date", "Samples", "Avg RAM %", "Peak RAM %", "Avg Free (GB)", "Avg CPU %"]
        )
        self.daily_summary_table.setAlternatingRowColors(True)
        self.daily_summary_table.verticalHeader().setVisible(False)
        self.daily_summary_table.verticalHeader().setDefaultSectionSize(38)
        self.daily_summary_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.daily_summary_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.daily_summary_table.setWordWrap(False)
        self.daily_summary_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.daily_summary_table.setShowGrid(False)
        dhv2 = self.daily_summary_table.horizontalHeader()
        dhv2.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        dhv2.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)

        self.mem_samples_table = QTableWidget(0, 7)
        self.mem_samples_table.setHorizontalHeaderLabels(
            ["Time", "Used (GB)", "Free (GB)", "RAM %", "Commit (GB)", "Pagefile (GB)", "CPU %"]
        )
        self.mem_samples_table.setAlternatingRowColors(True)
        self.mem_samples_table.verticalHeader().setVisible(False)
        self.mem_samples_table.verticalHeader().setDefaultSectionSize(38)
        self.mem_samples_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.mem_samples_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.mem_samples_table.setWordWrap(False)
        self.mem_samples_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.mem_samples_table.setShowGrid(False)
        mhv = self.mem_samples_table.horizontalHeader()
        mhv.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        mhv.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        for col in (1, 2, 3, 4, 5, 6):
            mhv.setSectionResizeMode(col, QHeaderView.ResizeMode.Stretch)

        tabs.addTab(self.opt_log_table, "Optimizations")
        tabs.addTab(self.analysis_hist_table, "Analysis")
        tabs.addTab(self.startup_log_table, "Startup")
        tabs.addTab(self.daily_summary_table, "Daily")
        tabs.addTab(self.mem_samples_table, "Samples")
        layout.addWidget(tabs, 1)
        return page

    # ------------------------------------------------------------------
    # Page 8: Settings (Windows 11 Settings Card Hierarchy)
    # ------------------------------------------------------------------
    def _build_settings_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 18, 24, 18)
        layout.setSpacing(14)

        cfg = self.config_manager.config
        p_init = get_palette(cfg.get("theme", "dark"))

        def _make_section_header(text: str) -> QLabel:
            lbl = QLabel(text)
            lbl.setObjectName("SectionTitle")
            return lbl

        # 1. Appearance Section
        layout.addWidget(_make_section_header("Appearance"))
        app_card = QFrame()
        app_card.setObjectName("Card")
        app_l = QVBoxLayout(app_card)
        app_l.setContentsMargins(0, 0, 0, 0)
        app_l.setSpacing(0)

        self.set_theme_combo = QComboBox()
        self.set_theme_combo.setMinimumWidth(180)
        self.set_theme_combo.addItems(["dark", "light", "system"])
        self.set_theme_combo.setCurrentText(cfg.get("theme", "dark"))

        self.set_accent_combo = QComboBox()
        self.set_accent_combo.setMinimumWidth(210)
        self.set_accent_combo.addItems(
            [
                "#00A8FF (Electric Blue)",
                "#1DB954 (Spotify Green)",
                "#00E5FF (Cyan)",
                "#3B82F6 (Fluent Blue)",
                "#10B981 (Emerald)",
            ]
        )
        cur_acc = str(cfg.get("accent_color", "#00A8FF")).upper()
        for i in range(self.set_accent_combo.count()):
            if self.set_accent_combo.itemText(i).upper().startswith(cur_acc):
                self.set_accent_combo.setCurrentIndex(i)
                break

        self.set_scale_spin = QSpinBox()
        self.set_scale_spin.setMinimumWidth(110)
        self.set_scale_spin.setRange(90, 125)
        self.set_scale_spin.setValue(int(cfg.get("ui_scale", 100)))
        self.set_scale_spin.setSuffix(" %")

        app_l.addWidget(SettingRow("App theme", "Choose dark, light, or follow Windows mode", self.set_theme_combo))
        app_l.addWidget(SettingRow("Accent color", "Primary highlight across gauges, tabs, and actions", self.set_accent_combo))
        app_l.addWidget(SettingRow("Text & interface scale", "Adjust font and control sizing (90% – 125%)", self.set_scale_spin, is_last=True))
        layout.addWidget(app_card)

        # 2. Monitoring Section
        layout.addWidget(_make_section_header("Monitoring"))
        mon_card = QFrame()
        mon_card.setObjectName("Card")
        mon_l = QVBoxLayout(mon_card)
        mon_l.setContentsMargins(0, 0, 0, 0)
        mon_l.setSpacing(0)

        self.set_interval_spin = QSpinBox()
        self.set_interval_spin.setMinimumWidth(110)
        self.set_interval_spin.setRange(1, 30)
        self.set_interval_spin.setValue(int(cfg.get("refresh_interval", 2)))
        self.set_interval_spin.setSuffix(" sec")

        self.set_warn_spin = QSpinBox()
        self.set_warn_spin.setMinimumWidth(110)
        self.set_warn_spin.setRange(50, 95)
        self.set_warn_spin.setValue(int(cfg.get("memory_warning_threshold", 80)))
        self.set_warn_spin.setSuffix(" %")

        self.set_crit_spin = QSpinBox()
        self.set_crit_spin.setMinimumWidth(110)
        self.set_crit_spin.setRange(60, 99)
        self.set_crit_spin.setValue(int(cfg.get("memory_critical_threshold", 90)))
        self.set_crit_spin.setSuffix(" %")

        self.set_auto_mon_chk = FluentToggle(theme=cfg.get("theme", "dark"))
        self.set_auto_mon_chk.setChecked(bool(cfg.get("auto_monitoring", True)))

        self.set_notif_chk = FluentToggle(theme=cfg.get("theme", "dark"))
        self.set_notif_chk.setChecked(bool(cfg.get("enable_notifications", False)))

        self.set_tray_chk = FluentToggle(theme=cfg.get("theme", "dark"))
        self.set_tray_chk.setChecked(bool(cfg.get("minimize_to_tray", False)))

        self.set_startup_chk = FluentToggle(theme=cfg.get("theme", "dark"))
        self.set_startup_chk.setChecked(bool(cfg.get("launch_on_startup", False)))

        mon_l.addWidget(SettingRow("Refresh interval", "How often live RAM and CPU stats update", self.set_interval_spin))
        mon_l.addWidget(SettingRow("Warning threshold", "Highlight elevated memory usage in dashboard", self.set_warn_spin))
        mon_l.addWidget(SettingRow("Critical threshold", "Flag sustained high memory pressure alerts", self.set_crit_spin))
        mon_l.addWidget(SettingRow("Start monitoring on launch", "Begin live telemetry immediately when opened", self.set_auto_mon_chk))
        mon_l.addWidget(SettingRow("Background alerts & notifications", "Alert in Windows tray for high RAM, commit, pagefile, and memory leaks while minimized", self.set_notif_chk))
        mon_l.addWidget(SettingRow("Minimize to system tray", "Keep RamRevive running silently in the tray on window close", self.set_tray_chk))
        mon_l.addWidget(SettingRow("Launch on Windows sign-in", "Start RamRevive automatically when signing into Windows", self.set_startup_chk, is_last=True))
        layout.addWidget(mon_card)

        # 3. Optimization & Safety Section
        layout.addWidget(_make_section_header("Safety"))
        opt_card = QFrame()
        opt_card.setObjectName("Card")
        opt_l = QVBoxLayout(opt_card)
        opt_l.setContentsMargins(0, 0, 0, 0)
        opt_l.setSpacing(0)

        self.set_confirm_chk = FluentToggle(theme=cfg.get("theme", "dark"))
        self.set_confirm_chk.setChecked(bool(cfg.get("confirm_before_cleanup", True)))
        opt_l.addWidget(SettingRow("Confirm before optimization", "Prompt before trimming memory or closing apps", self.set_confirm_chk))

        prot_wrap = QWidget()
        prot_box = QVBoxLayout(prot_wrap)
        prot_box.setContentsMargins(18, 12, 18, 14)
        prot_box.setSpacing(6)
        prot_title = QLabel("Protected processes & apps")
        prot_title.setStyleSheet("font-weight: 600;")
        prot_desc = QLabel("Executable names excluded from optimization and close actions (one per line).")
        prot_desc.setObjectName("MutedText")
        self.set_protected_edit = QPlainTextEdit()
        self.set_protected_edit.setFixedHeight(104)
        self.set_protected_edit.setPlainText("\n".join(cfg.get("protected_processes", [])))
        prot_box.addWidget(prot_title)
        prot_box.addWidget(prot_desc)
        prot_box.addWidget(self.set_protected_edit)
        opt_l.addWidget(prot_wrap)
        layout.addWidget(opt_card)

        # 4. History Section
        layout.addWidget(_make_section_header("History & Diagnostics"))
        hist_card = QFrame()
        hist_card.setObjectName("Card")
        hist_l = QVBoxLayout(hist_card)
        hist_l.setContentsMargins(0, 0, 0, 0)
        hist_l.setSpacing(0)

        self.set_history_chk = FluentToggle(theme=cfg.get("theme", "dark"))
        self.set_history_chk.setChecked(bool(cfg.get("enable_history", True)))

        self.set_retention_spin = QSpinBox()
        self.set_retention_spin.setMinimumWidth(110)
        self.set_retention_spin.setRange(7, 365)
        self.set_retention_spin.setValue(int(cfg.get("history_retention_days", 90)))
        self.set_retention_spin.setSuffix(" days")

        hist_btns_wrap = QWidget()
        hist_btn_row = QHBoxLayout(hist_btns_wrap)
        hist_btn_row.setContentsMargins(0, 0, 0, 0)
        hist_btn_row.setSpacing(8)
        export_btn = create_icon_button("export", "Export history CSV", color=p_init["text_primary"])
        self._themed_buttons.append((export_btn, "export", "text_primary"))
        export_btn.clicked.connect(lambda: self._export_csv("memory_history"))

        clear_btn = create_icon_button(
            "trash", "Delete all history", color=p_init["critical"], object_name="IconDangerBtn"
        )
        self._themed_buttons.append((clear_btn, "trash", "critical"))
        clear_btn.clicked.connect(self._confirm_clear_history)
        hist_btn_row.addWidget(export_btn)
        hist_btn_row.addWidget(clear_btn)

        hist_l.addWidget(SettingRow("Save performance history", "Store memory trends, analysis summaries, and optimization logs locally", self.set_history_chk))
        hist_l.addWidget(SettingRow("Retention period", "Automatically prune samples older than this window", self.set_retention_spin))
        hist_l.addWidget(SettingRow("Export or clear logs", "Save a CSV report or delete local history", hist_btns_wrap, is_last=True))
        layout.addWidget(hist_card)

        # 5. Actions Bar
        about_card = QFrame()
        about_card.setObjectName("Card")
        about_layout = QHBoxLayout(about_card)
        about_layout.setContentsMargins(18, 12, 18, 12)
        about_layout.setSpacing(8)

        ver = cfg.get("app_version", "1.2.0")
        about_lbl = QLabel(f"RamRevive v{ver}")
        about_lbl.setObjectName("MutedText")

        about_btn = create_icon_button("info", "About RamRevive", color=p_init["text_secondary"])
        self._themed_buttons.append((about_btn, "info", "text_secondary"))
        about_btn.clicked.connect(self._show_about_dialog)

        open_logs_btn = create_icon_button("folder", "Open logs folder", color=p_init["text_secondary"])
        self._themed_buttons.append((open_logs_btn, "folder", "text_secondary"))
        open_logs_btn.clicked.connect(self._open_log_folder)

        reset_btn = create_icon_button("reset", "Reset defaults", color=p_init["text_secondary"])
        self._themed_buttons.append((reset_btn, "reset", "text_secondary"))
        reset_btn.clicked.connect(self._reset_preferences)

        save_btn = QPushButton(" Save Changes")
        save_btn.setObjectName("PrimaryButton")
        save_btn.setIcon(make_vector_icon("save", "#FFFFFF", 15))
        save_btn.clicked.connect(self._save_settings)

        about_layout.addWidget(about_lbl, 1)
        about_layout.addWidget(about_btn)
        about_layout.addWidget(open_logs_btn)
        about_layout.addWidget(reset_btn)
        about_layout.addWidget(save_btn)
        layout.addWidget(about_card)

        return self._wrap_scroll(page)

    def _setup_tray(self, icon_path: Path) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            self.tray_icon = None
            return
        icon = QIcon(str(icon_path)) if icon_path.exists() else self.windowIcon()
        self.tray_icon = QSystemTrayIcon(icon, self)
        menu = QMenu(self)

        show_act = QAction("Open RamRevive", self)
        show_act.triggered.connect(self._restore_from_tray)
        start_act = QAction("Start Monitoring", self)
        start_act.triggered.connect(self.start_monitoring)
        stop_act = QAction("Stop Monitoring", self)
        stop_act.triggered.connect(self.stop_monitoring)
        analyse_act = QAction("Analyse Memory", self)
        analyse_act.triggered.connect(self.run_analysis_action)
        clean_act = QAction("Clean RAM", self)
        clean_act.triggered.connect(self.run_clear_workflow)
        exit_act = QAction("Exit RamRevive", self)
        exit_act.triggered.connect(self._quit_application)

        menu.addAction(show_act)
        menu.addAction(start_act)
        menu.addAction(stop_act)
        menu.addAction(analyse_act)
        menu.addAction(clean_act)
        menu.addSeparator()
        menu.addAction(exit_act)

        self.tray_icon.setContextMenu(menu)
        self.tray_icon.activated.connect(self._on_tray_activated)
        self.tray_icon.messageClicked.connect(self._on_tray_message_clicked)
        self.tray_icon.setToolTip("RamRevive — Smarter Memory. Faster Performance.")
        self.tray_icon.show()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self._restore_from_tray()

    def _on_tray_message_clicked(self) -> None:
        self._restore_from_tray()
        self._switch_page(4)

    def _restore_from_tray(self) -> None:
        self.setWindowState(
            (self.windowState() & ~Qt.WindowState.WindowMinimized) | Qt.WindowState.WindowActive
        )
        self.show()
        self.activateWindow()
        self.raise_()

    # ------------------------------------------------------------------
    # Navigation, Theme & Topbar Actions
    # ------------------------------------------------------------------
    def _ensure_page_built(self, index: int) -> None:
        if 0 <= index < len(self._page_built) and not self._page_built[index]:
            self.pages.setUpdatesEnabled(False)
            try:
                old_placeholder = self.pages.widget(index)
                built_widget = self._page_builders[index]()
                if old_placeholder is not None:
                    old_placeholder.hide()
                self.pages.removeWidget(old_placeholder)
                self.pages.insertWidget(index, built_widget)
                if old_placeholder is not None:
                    old_placeholder.deleteLater()
                self._page_built[index] = True

                # Hydrate lazily created page from cached data if already fetched
                if index == 1 and self._latest_processes:
                    self._render_applications_list()
                elif index == 2 and self._latest_processes:
                    self._render_background_views()
                elif index == 3 and self._latest_processes:
                    self._filter_process_table()
                elif index == 4 and self._latest_analysis is not None:
                    self._render_analysis_tables(self._latest_analysis)
                elif index == 5 and self._startup_entries:
                    self._render_startup_table()
                elif index == 6 and self._latest_vm_info is not None:
                    self._on_virtual_memory_loaded(self._latest_vm_info)
                elif index == 7:
                    self._refresh_history_views()
            finally:
                self.pages.setUpdatesEnabled(True)

    def _switch_page(self, index: int) -> None:
        self._ensure_page_built(index)
        title, desc = self.PAGE_META[index]
        self.pages.setCurrentIndex(index)
        self.page_heading.setText(title)
        self.page_subtitle.setText(desc)
        for i, btn in enumerate(self.nav_buttons):
            btn.setChecked(i == index)
            if i != index:
                btn.clearFocus()

        if self._page_dirty[index]:
            self._page_dirty[index] = False
            if index == 0:
                self._render_dash_top_table()
            elif index == 1 and self._latest_processes:
                self._render_applications_list()
            elif index == 2 and self._latest_processes:
                self._render_background_views()
            elif index == 3 and self._latest_processes:
                self._filter_process_table()

        now = time.monotonic()
        if index in (1, 2, 3):
            if not self._latest_processes or (now - self._last_proc_refresh_mono) > 4.0:
                self._refresh_processes_async()
        elif index == 5:
            if not self._startup_entries or (now - self._last_startup_refresh_mono) > 10.0:
                self._refresh_startup_async()
        elif index == 6:
            if self._latest_vm_info is None or (now - self._last_vm_refresh_mono) > 10.0:
                self._refresh_virtual_memory_async()
        elif index == 7:
            self._refresh_history_views()

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        if sys.platform == "win32" and os.environ.get("QT_QPA_PLATFORM") != "offscreen":
            theme = self.config_manager.config.get("theme", "dark")
            apply_windows_titlebar_theme(
                int(self.winId()), resolve_effective_theme(theme) == "dark"
            )

    def _apply_theme(
        self, theme: str, accent_override: str | None = None, ui_scale: int = 100
    ) -> None:
        self._active_theme = theme
        clear_vector_icon_cache()
        accent = accent_override or self.config_manager.config.get("accent_color", "#00A8FF")
        qapp = QApplication.instance()
        if qapp is not None:
            qapp.setPalette(build_qt_palette(theme, accent_override=accent))
        self.setStyleSheet(get_stylesheet(theme, accent_override=accent, ui_scale=ui_scale))
        if sys.platform == "win32" and self.isVisible() and os.environ.get("QT_QPA_PLATFORM") != "offscreen":
            apply_windows_titlebar_theme(
                int(self.winId()), resolve_effective_theme(theme) == "dark"
            )
        self.live_chart.apply_theme(theme)
        self.util_ring.set_theme(theme, accent_override=accent)
        p = get_palette(theme, accent_override=accent)
        if self._page_built[7]:
            self.hist_plot.set_theme(theme)
        if self._page_built[8]:
            for chk in (
                self.set_auto_mon_chk,
                self.set_notif_chk,
                self.set_tray_chk,
                self.set_startup_chk,
                self.set_confirm_chk,
                self.set_history_chk,
            ):
                chk.set_theme(theme, accent_override=accent)

        for btn, icon_name, role in self._themed_buttons:
            px = int(btn.property("icon_px") or 16)
            btn.setIcon(make_vector_icon(icon_name, p.get(role, p["text_primary"]), px))
        for btn, icon_name in zip(self.nav_buttons, self._nav_icon_names):
            btn.setIcon(make_vector_icon(icon_name, p["text_secondary"], 18))
        self.theme_quick_btn.setToolTip(f"Theme: {str(theme).capitalize()} (click to switch)")
        if self._latest_processes:
            self._render_applications_list()
            self._render_background_views()

    def _cycle_theme_quick(self) -> None:
        order = ["dark", "light", "system"]
        current = str(self.config_manager.config.get("theme", "dark")).lower()
        next_theme = order[(order.index(current) + 1) % len(order)] if current in order else "dark"
        cfg = dict(self.config_manager.config)
        cfg["theme"] = next_theme
        saved = self.config_manager.save(cfg)
        if self._page_built[8]:
            self.set_theme_combo.setCurrentText(saved["theme"])
        self._apply_theme(
            saved["theme"],
            accent_override=saved.get("accent_color"),
            ui_scale=int(saved.get("ui_scale", 100)),
        )

    def _show_inline_feedback(
        self, message: str, kind: str = "info", duration_ms: int = 3500
    ) -> None:
        if self._is_closing:
            return
        self.inline_toast.setText(message)
        self.inline_toast.setProperty("kind", kind)
        self.inline_toast.style().unpolish(self.inline_toast)
        self.inline_toast.style().polish(self.inline_toast)
        self.inline_toast.setVisible(True)
        self._toast_timer.start(max(1200, int(duration_ms)))

    def _show_notifications_popup(self) -> None:
        bg_on = bool(self.config_manager.config.get("enable_notifications", True))
        dlg = NotificationCenterDialog(
            self._active_alert_text,
            list(reversed(list(self._alert_history))),
            bg_enabled=bg_on,
            parent=self,
            theme=self._active_theme,
        )
        if dlg.exec() == NotificationCenterDialog.DialogCode.Accepted:
            if dlg.requested_action == "clean":
                self.run_clear_workflow()
            elif dlg.requested_action == "analyse":
                self.run_analysis_action()
            elif dlg.requested_action == "clear":
                self._alert_history.clear()
                if self._active_pressure_state == "normal":
                    self.notif_btn.setToolTip("No active alerts")
                self._show_inline_feedback("Alert history cleared.", "info")

    def refresh_all_live(self) -> None:
        self._run_async(get_memory_stats, self._on_stats_received, silent_errors=True)
        self._refresh_processes_async(force=True)
        if self.pages.currentIndex() == 5:
            self._refresh_startup_async(force=True)
        elif self.pages.currentIndex() == 6:
            self._refresh_virtual_memory_async(force=True)

    # ------------------------------------------------------------------
    # Monitoring Start / Stop
    # ------------------------------------------------------------------
    def start_monitoring(self) -> None:
        if self.monitor_worker and self.monitor_worker.isRunning():
            return
        self.monitor_worker = MonitorWorker(
            self.db,
            self.config_manager,
            self.process_manager,
            self.analyzer,
            self,
        )
        self.monitor_worker.stats_ready.connect(self._on_stats_received)
        self.monitor_worker.leak_detected.connect(self._on_background_leak_detected)
        self.monitor_worker.error_occurred.connect(
            lambda msg: logger.warning("Monitor tick warning: %s", msg)
        )
        self.monitor_worker.start()
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.monitor_pill.setText("Live")
        self.monitor_pill.setProperty("active", "true")
        self.monitor_pill.style().unpolish(self.monitor_pill)
        self.monitor_pill.style().polish(self.monitor_pill)

    def stop_monitoring(self) -> None:
        if self.monitor_worker:
            self.monitor_worker.stop()
            self.monitor_worker.wait(3000)
            self.monitor_worker = None
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.monitor_pill.setText("Paused")
        self.monitor_pill.setProperty("active", "false")
        self.monitor_pill.style().unpolish(self.monitor_pill)
        self.monitor_pill.style().polish(self.monitor_pill)

    # ------------------------------------------------------------------
    # Async Worker Helper
    # ------------------------------------------------------------------
    def _run_async(
        self,
        fn: Any,
        on_success: Any,
        *args: Any,
        silent_errors: bool = False,
        on_error: Any = None,
        **kwargs: Any,
    ) -> None:
        if self._is_closing:
            return
        worker = TaskWorker(fn, *args, **kwargs)
        worker.finished_with_result.connect(
            lambda res, cb=on_success: None if self._is_closing else cb(res)
        )
        if on_error is not None:
            worker.failed.connect(lambda err, cb=on_error: None if self._is_closing else cb(err))
        elif silent_errors:
            worker.failed.connect(lambda err: logger.warning("Background task error: %s", err))
        else:
            worker.failed.connect(
                lambda err: None if self._is_closing else self._show_inline_feedback(err, "warning", 5000)
            )
        worker.finished.connect(lambda w=worker: self._cleanup_task(w))
        self._active_tasks.append(worker)
        worker.start()

    def _cleanup_task(self, worker: TaskWorker) -> None:
        if worker in self._active_tasks:
            self._active_tasks.remove(worker)
        worker.deleteLater()

    # ------------------------------------------------------------------
    # Dashboard Updates
    # ------------------------------------------------------------------
    def _on_stats_received(self, stats: dict[str, Any]) -> None:
        if self._is_closing:
            return
        self._latest_stats = stats
        self_info = stats.get("_self") or get_self_resource_usage()
        self._latest_self_stats = self_info
        self._self_ws_history.append(float(self_info.get("ws_mb", 0.0)))

        gb = 1024 ** 3
        total_gb = stats["total"] / gb
        used_gb = stats["used"] / gb
        avail_gb = stats["available"] / gb
        cached_gb = stats["cached"] / gb
        commit_used_gb = stats["commit_used"] / gb
        commit_limit_gb = stats["commit_limit"] / gb

        # Always keep fixed 90-point ring buffer updated; repaint chart only when Dashboard visible
        self.live_chart.plot._buffers["ram"].append(max(0.0, min(100.0, float(stats["percent"]))))
        self.live_chart.plot._buffers["commit"].append(max(0.0, min(100.0, float(stats["commit_percent"]))))
        self.live_chart.plot._buffers["cpu"].append(max(0.0, min(100.0, float(stats["cpu"]))))
        if self.pages.currentIndex() == 0:
            self.live_chart.plot.update()

        self.card_total.set_value(f"{total_gb:.1f} GB", "Installed")
        self.card_used.set_value(
            f"{used_gb:.2f} GB", f"{stats['percent']:.1f}% used", stats["percent"]
        )
        self.card_avail.set_value(f"{avail_gb:.2f} GB", "Ready to use")
        self.card_cpu.set_value(f"{stats['cpu']:.1f}%", "Processor load", stats["cpu"])
        self.card_commit.set_value(
            f"{commit_used_gb:.1f} GB",
            f"{stats['commit_percent']:.0f}% of {commit_limit_gb:.0f} GB",
            stats["commit_percent"],
        )
        if stats.get("swap_available", True):
            self.card_pagefile.set_value(
                f"{stats['swap_percent']:.1f}%",
                f"{stats['swap_used'] / gb:.1f} / {stats['swap_total'] / gb:.1f} GB",
                stats["swap_percent"],
            )
        else:
            self.card_pagefile.set_value("N/A", "Unavailable", None)
        self.card_procs.set_value(str(stats["process_count"]), "Running")

        up_sec = int(stats.get("uptime_seconds", 0))
        days, rem = divmod(up_sec, 86400)
        hours, rem = divmod(rem, 3600)
        mins, _ = divmod(rem, 60)
        self.card_uptime.set_value(f"{days}d {hours:02d}h", f"{mins:02d}m")

        self.util_ring.set_value(stats["percent"])
        self.cache_summary_label.setText(f"Cached: {cached_gb:.1f} GB")
        self.self_usage_label.setText(
            f"RAM: {self_info['ws_mb']:.1f} MB (Private {self_info['private_ws_mb']:.1f} MB)\n"
            f"CPU: {self_info['cpu_pct']:.2f}%  •  {self_info['threads']} thr  •  {self_info['handles']} hnd"
        )

        cfg = self.config_manager.config
        warn_t = float(cfg.get("memory_warning_threshold", 80))
        crit_t = float(cfg.get("memory_critical_threshold", 90))
        p_cur = get_palette(cfg.get("theme", "dark"), accent_override=cfg.get("accent_color"))

        if self.tray_icon is not None:
            self.tray_icon.setToolTip(
                f"RamRevive — RAM {stats['percent']:.0f}% ({avail_gb:.1f} GB free) • CPU {stats['cpu']:.0f}%"
            )

        top_non_os = next(
            (g["app_name"] for g in self._grouped_apps if not g.get("protected")),
            None,
        )

        if stats["percent"] >= crit_t:
            self.dash_alert_banner.setProperty("severity", "critical")
            msg = f"High memory usage ({stats['percent']:.1f}%) — only {avail_gb:.2f} GB free."
            if top_non_os:
                msg += f" Top app: {top_non_os}."
            self.dash_alert_label.setText(msg)
            self.dash_alert_banner.setVisible(True)
            self.notif_btn.setObjectName("IconDangerBtn")
            self.notif_btn.setIcon(make_vector_icon("bell", p_cur["critical"], 16))
            self.notif_btn.setToolTip(msg)
            self._active_alert_text = msg
            self._active_pressure_state = "critical"
            self._dispatch_alert(
                "critical_ram",
                "critical",
                "High Memory Usage",
                msg,
                cooldown_sec=300.0,
                tray_icon_kind=QSystemTrayIcon.MessageIcon.Critical,
            )
        elif stats["percent"] >= warn_t:
            self.dash_alert_banner.setProperty("severity", "warning")
            msg = f"Elevated memory usage ({stats['percent']:.1f}%) — {avail_gb:.2f} GB free."
            if top_non_os:
                msg += f" Top app: {top_non_os}."
            self.dash_alert_label.setText(msg)
            self.dash_alert_banner.setVisible(True)
            self.notif_btn.setObjectName("IconWarnBtn")
            self.notif_btn.setIcon(make_vector_icon("bell", p_cur["warning"], 16))
            self.notif_btn.setToolTip(msg)
            self._active_alert_text = msg
            if self._active_pressure_state == "normal":
                self._dispatch_alert(
                    "warning_ram",
                    "warning",
                    "Elevated Memory Usage",
                    msg,
                    cooldown_sec=600.0,
                    tray_icon_kind=QSystemTrayIcon.MessageIcon.Warning,
                )
            self._active_pressure_state = "warning"
        else:
            if (
                self._active_pressure_state in ("warning", "critical")
                and stats["percent"] <= max(40.0, warn_t - 10.0)
            ):
                self._dispatch_alert(
                    "memory_recovered",
                    "info",
                    "Memory Pressure Normal",
                    f"RAM usage dropped back to {stats['percent']:.1f}% ({avail_gb:.2f} GB free).",
                    cooldown_sec=600.0,
                    tray_icon_kind=QSystemTrayIcon.MessageIcon.Information,
                )
            self._active_pressure_state = "normal"
            self.dash_alert_banner.setVisible(False)
            self.notif_btn.setObjectName("IconBtn")
            self.notif_btn.setIcon(make_vector_icon("bell", p_cur["text_secondary"], 16))
            count_note = f" ({len(self._alert_history)} logged)" if self._alert_history else ""
            self.notif_btn.setToolTip(f"No active alerts{count_note}")
            self._active_alert_text = "No active memory alerts."

        # Additional virtual commit & pagefile saturation alerts when running background
        commit_pct = float(stats.get("commit_percent", 0.0))
        if commit_pct >= 90.0:
            self._dispatch_alert(
                "high_commit",
                "critical" if commit_pct >= 96.0 else "warning",
                "High Virtual Commit Charge",
                f"System commit reached {commit_pct:.0f}% ({commit_used_gb:.1f} / {commit_limit_gb:.1f} GB). Save open work or close idle apps.",
                cooldown_sec=600.0,
                tray_icon_kind=QSystemTrayIcon.MessageIcon.Warning,
            )
        if stats.get("swap_available", True) and float(stats.get("swap_percent", 0.0)) >= 85.0:
            self._dispatch_alert(
                "high_pagefile",
                "warning",
                "Pagefile Near Capacity",
                f"Windows pagefile is {stats['swap_percent']:.0f}% full; performance may slow down.",
                cooldown_sec=600.0,
                tray_icon_kind=QSystemTrayIcon.MessageIcon.Warning,
            )

        self.notif_btn.style().unpolish(self.notif_btn)
        self.notif_btn.style().polish(self.notif_btn)
        self.dash_alert_banner.style().unpolish(self.dash_alert_banner)
        self.dash_alert_banner.style().polish(self.dash_alert_banner)

    def _on_background_leak_detected(self, proc_name: str, growth_mb: float) -> None:
        if self._is_closing:
            return
        self._dispatch_alert(
            f"leak:{proc_name.lower()}",
            "warning",
            "Sustained Memory Growth",
            f"'{proc_name}' grew by +{growth_mb:.0f} MB across recent background checks.",
            cooldown_sec=900.0,
            tray_icon_kind=QSystemTrayIcon.MessageIcon.Warning,
        )

    def _dispatch_alert(
        self,
        kind: str,
        severity: str,
        title: str,
        message: str,
        cooldown_sec: float = 300.0,
        tray_icon_kind: QSystemTrayIcon.MessageIcon = QSystemTrayIcon.MessageIcon.Warning,
    ) -> None:
        now = time.monotonic()
        last_ts = self._alert_cooldowns.get(kind, 0.0)
        if last_ts > 0.0 and (now - last_ts) < cooldown_sec:
            return
        self._alert_cooldowns[kind] = now
        self._alert_history.append(
            {
                "time": time.strftime("%H:%M:%S"),
                "severity": severity,
                "kind": kind,
                "title": title,
                "message": message,
            }
        )
        self._maybe_notify_tray(title, message, icon_kind=tray_icon_kind, bypass_global_cooldown=True)

    def _maybe_notify_tray(
        self,
        title: str,
        message: str,
        icon_kind: QSystemTrayIcon.MessageIcon = QSystemTrayIcon.MessageIcon.Warning,
        bypass_global_cooldown: bool = False,
    ) -> None:
        is_running_in_background = (not self.isActiveWindow()) or self.isMinimized() or (not self.isVisible())
        if (
            not self.config_manager.config.get("enable_notifications", True)
            or not self.tray_icon
            or not is_running_in_background
        ):
            return
        now = time.monotonic()
        if not bypass_global_cooldown and (now - self._last_alert_time < 300):
            return
        self._last_alert_time = now
        self.tray_icon.showMessage(title, message, icon_kind, 5000)

    def _on_hw_info_loaded(self, info: dict[str, Any]) -> None:
        dimms = info.get("memory_modules", [])
        dimm_text = (
            "\n".join(
                f"• {d['capacity_gb']} GB ({d['speed_mhz']} MHz)"
                for d in dimms
            )
            if dimms
            else "• Standard memory layout"
        )
        self.hw_label.setText(
            f"OS: {info.get('os_name', 'Windows')}\n"
            f"CPU: {info.get('cpu_name', '')}\n"
            f"Cores: {info.get('physical_cores', 0)} Cores / {info.get('logical_cores', 0)} Threads\n\n"
            f"Memory Slots:\n{dimm_text}"
        )

    # ------------------------------------------------------------------
    # Process & Application Refresh
    # ------------------------------------------------------------------
    def _refresh_processes_async(self, force: bool = False) -> None:
        if self._process_refresh_running:
            if force:
                self._pending_process_refresh = True
            return
        self._process_refresh_running = True
        self._pending_process_refresh = False

        def _work() -> dict[str, Any]:
            proc_res = self.process_manager.get_process_list(
                include_full_details=True, fast_memory=True
            )
            grouped = self.process_manager.group_applications(proc_res["processes"])
            return {"proc_res": proc_res, "grouped": grouped}

        self._run_async(
            _work,
            self._on_processes_loaded,
            silent_errors=True,
            on_error=self._on_processes_error,
        )

    def _show_self_diagnostics(self) -> None:
        info = dict(self._latest_self_stats or get_self_resource_usage())
        ws_vals = list(self._self_ws_history)
        if len(ws_vals) >= 2:
            delta = ws_vals[-1] - ws_vals[0]
            trend = f"{delta:+.1f} MB over {len(ws_vals)} samples"
        else:
            trend = "Stable (collecting samples)"
        up_sec = int(info.get("uptime_seconds", 0))
        h, rem = divmod(up_sec, 3600)
        m, s = divmod(rem, 60)
        info["monitor_status"] = "Active" if (self.monitor_worker and self.monitor_worker.isRunning()) else "Paused"
        info["db_size_kb"] = self.db.get_database_size_kb()
        info["icon_cache_count"] = self.icon_cache.size()
        info["icon_cache_max"] = self.icon_cache._max_icons
        info["growth_trend"] = trend
        info["uptime_str"] = f"{h:02d}h {m:02d}m {s:02d}s" if h else f"{m}m {s}s"
        dlg = SelfDiagnosticsDialog(info, self, theme=self._active_theme)
        dlg.exec()

    def _on_processes_error(self, err: str) -> None:
        self._process_refresh_running = False
        if self._page_built[3]:
            self.proc_diag_label.setText(f"Process refresh warning: {err}")
        if self._pending_process_refresh:
            self._pending_process_refresh = False
            self._refresh_processes_async()

    def _on_processes_loaded(self, payload: dict[str, Any]) -> None:
        self._process_refresh_running = False
        self._update_process_caches(payload["proc_res"], payload["grouped"])
        if self._pending_process_refresh:
            self._pending_process_refresh = False
            self._refresh_processes_async()

    def _render_dash_top_table(self) -> None:
        top5 = self._grouped_apps[:5]
        self.dash_top_table.setUpdatesEnabled(False)
        self.dash_top_table.setRowCount(len(top5))
        for row, grp in enumerate(top5):
            name_item = QTableWidgetItem(self.icon_cache.get_icon(grp.get("exe")), grp["app_name"])
            cnt_item = QTableWidgetItem(str(grp["process_count"]))
            cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            ram_item = QTableWidgetItem(f"{grp['ram_mb']:,.0f} MB")
            ram_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.dash_top_table.setItem(row, 0, name_item)
            self.dash_top_table.setItem(row, 1, cnt_item)
            self.dash_top_table.setItem(row, 2, ram_item)
            self.dash_top_table.setItem(row, 3, QTableWidgetItem(grp["classification"]))
        self.dash_top_table.setUpdatesEnabled(True)

    def _update_process_caches(
        self, proc_res: dict[str, Any], grouped: list[dict[str, Any]] | None = None
    ) -> None:
        self._last_proc_refresh_mono = time.monotonic()
        self._latest_processes = proc_res.get("processes", [])
        self._grouped_apps = (
            grouped
            if grouped is not None
            else self.process_manager.group_applications(self._latest_processes)
        )
        total = proc_res.get("total_count", len(self._latest_processes))

        user_app_groups = [g for g in self._grouped_apps if g["classification"] == "User Application"]
        bg_groups = [
            g
            for g in self._grouped_apps
            if g["classification"] in ("Background User Application", "Startup Application")
        ]
        self.app_counts_label.setText(
            f"Apps: {len(user_app_groups)}  •  Background: {len(bg_groups)}"
        )

        if self._page_built[3]:
            self.proc_diag_label.setText(f"{total} processes  •  {len(self._grouped_apps)} apps")

        cur_page = self.pages.currentIndex()
        if cur_page == 0:
            self._render_dash_top_table()
        else:
            self._page_dirty[0] = True

        for page_idx, renderer in (
            (1, self._render_applications_list),
            (2, self._render_background_views),
            (3, self._filter_process_table),
        ):
            if self._page_built[page_idx]:
                if cur_page == page_idx:
                    renderer()
                    self._page_dirty[page_idx] = False
                else:
                    self._page_dirty[page_idx] = True

    # ------------------------------------------------------------------
    # Applications Page Logic (Cards + Table with 4 Actions)
    # ------------------------------------------------------------------
    def _get_filtered_user_apps(self) -> list[dict[str, Any]]:
        query = self.app_search.text().strip().lower()
        apps = [g for g in self._grouped_apps if g["classification"] == "User Application"]
        if query:
            apps = [
                g
                for g in apps
                if query in g["app_name"].lower()
                or query in g["process_name"].lower()
                or query in str(g["primary_pid"])
                or query in g.get("exe", "").lower()
            ]
        sort_idx = self.app_sort.currentIndex()
        if sort_idx == 0:
            apps.sort(key=lambda g: g["ram_mb"], reverse=True)
        elif sort_idx == 1:
            apps.sort(key=lambda g: g["private_mb"], reverse=True)
        elif sort_idx == 2:
            apps.sort(key=lambda g: g["cpu"], reverse=True)
        else:
            apps.sort(key=lambda g: g["app_name"].lower())
        return apps

    def _clear_layout_widgets(self, layout: QVBoxLayout) -> None:
        while layout.count() > 1:
            item = layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.deleteLater()

    def _render_applications_list(self) -> None:
        if not self._page_built[1]:
            return
        apps = self._get_filtered_user_apps()
        valid_keys = {g["group_key"] for g in apps}
        self._selected_app_keys &= valid_keys
        cur_theme = self._active_theme
        p = get_palette(cur_theme)

        active_tab = self.app_tabs.currentIndex()
        if active_tab == 0:
            for old_r in range(self.app_table.rowCount()):
                old_w = self.app_table.cellWidget(old_r, 4)
                if old_w is not None:
                    self.app_table.removeCellWidget(old_r, 4)
                    old_w.hide()
                    old_w.deleteLater()
            self.app_table.setRowCount(0)
            self.app_cards_container.setUpdatesEnabled(False)
            try:
                self._clear_layout_widgets(self.app_cards_layout)
                if not apps:
                    empty = QLabel("No running apps found.", self.app_cards_container)
                    empty.setObjectName("MutedText")
                    self.app_cards_layout.insertWidget(0, empty)
                else:
                    for idx, grp in enumerate(apps):
                        card = AppCardWidget(
                            grp,
                            self.icon_cache,
                            show_details_btn=True,
                            checked=(grp["group_key"] in self._selected_app_keys),
                            theme=cur_theme,
                            parent=self.app_cards_container,
                        )
                        card.selection_changed.connect(self._on_app_selection_changed)
                        card.analyse_requested.connect(self._analyse_single_app_group)
                        card.clear_memory_requested.connect(self._clear_memory_single_app)
                        card.close_requested.connect(self._close_single_app)
                        card.details_requested.connect(self._inspect_app_group_details)
                        self.app_cards_layout.insertWidget(idx, card)
            finally:
                self.app_cards_container.setUpdatesEnabled(True)
        else:
            self._clear_layout_widgets(self.app_cards_layout)
            self.app_table.setUpdatesEnabled(False)
            for old_r in range(self.app_table.rowCount()):
                old_w = self.app_table.cellWidget(old_r, 4)
                if old_w is not None:
                    self.app_table.removeCellWidget(old_r, 4)
                    old_w.hide()
                    old_w.deleteLater()
            self.app_table.clearContents()
            self.app_table.setRowCount(len(apps))
            for row, grp in enumerate(apps):
                item = QTableWidgetItem(self.icon_cache.get_icon(grp.get("exe")), grp["app_name"])
                item.setData(Qt.ItemDataRole.UserRole, grp)
                ram_item = QTableWidgetItem(f"{grp['ram_mb']:,.0f} MB")
                ram_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                cpu_item = QTableWidgetItem(f"{grp['cpu']:.1f}%")
                cpu_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                cnt_item = QTableWidgetItem(str(grp["process_count"]))
                cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self.app_table.setItem(row, 0, item)
                self.app_table.setItem(row, 1, ram_item)
                self.app_table.setItem(row, 2, cpu_item)
                self.app_table.setItem(row, 3, cnt_item)

                is_prot = bool(grp.get("protected", False))
                actions_w = QWidget(self.app_table)
                act_l = QHBoxLayout(actions_w)
                act_l.setContentsMargins(6, 2, 6, 2)
                act_l.setSpacing(6)
                if is_prot:
                    prot_lbl = QLabel("OS Protected")
                    prot_lbl.setStyleSheet(
                        f"color: {p['success']}; font-size: 11px; font-weight: 600;"
                    )
                    act_l.addWidget(prot_lbl)
                b_ana = create_icon_button("analyse", "Analyse memory", color=p["text_primary"], icon_size=15)
                b_ana.clicked.connect(lambda _=False, g=grp: self._analyse_single_app_group(g))
                act_l.addWidget(b_ana)
                if bool(grp.get("safe_for_trim", False)) and not is_prot:
                    b_trim = create_icon_button(
                        "trim",
                        "Free unused memory",
                        color=p["accent"],
                        object_name="IconPrimaryBtn",
                        icon_size=15,
                    )
                    b_trim.clicked.connect(lambda _=False, g=grp: self._clear_memory_single_app(g))
                    act_l.addWidget(b_trim)
                if bool(grp.get("safe_for_close", False)) and not is_prot:
                    b_cls = create_icon_button(
                        "close",
                        "Close app",
                        color=p["warning"],
                        object_name="IconWarnBtn",
                        icon_size=15,
                    )
                    b_cls.clicked.connect(lambda _=False, g=grp: self._close_single_app(g))
                    act_l.addWidget(b_cls)
                b_det = create_icon_button("info", "View details", color=p["text_secondary"], icon_size=15)
                b_det.clicked.connect(lambda _=False, g=grp: self._inspect_app_group_details(g))
                act_l.addWidget(b_det)
                act_l.addStretch(1)
                self.app_table.setCellWidget(row, 4, actions_w)
            self.app_table.setUpdatesEnabled(True)

        has_actionable = any(
            not g.get("protected") and (g.get("safe_for_bulk_close") or g.get("safe_for_trim"))
            for g in apps
        )
        self.app_bulk_card.setVisible(has_actionable)
        self._update_app_selection_summary(apps)

    def _on_app_selection_changed(self, group_key: str, checked: bool) -> None:
        if checked:
            self._selected_app_keys.add(group_key)
        else:
            self._selected_app_keys.discard(group_key)
        self._update_app_selection_summary(self._get_filtered_user_apps())

    def _update_app_selection_summary(self, apps: list[dict[str, Any]]) -> None:
        selected = [g for g in apps if g["group_key"] in self._selected_app_keys]
        total_mb = sum(float(g["ram_mb"]) for g in selected)
        self.app_sel_summary.setText(
            f"{len(selected)} selected  •  {total_mb / 1024.0:.2f} GB"
        )

    def _bulk_select_apps(self, select: bool) -> None:
        apps = self._get_filtered_user_apps()
        if select:
            self._selected_app_keys = {
                g["group_key"] for g in apps if g.get("safe_for_bulk_close")
            }
        else:
            self._selected_app_keys.clear()
        self._render_applications_list()

    def _trim_selected_user_apps(self) -> None:
        if self._cleanup_in_progress:
            self._show_inline_feedback("An optimization task is already running.", "warning")
            return
        selected = [
            g
            for g in self._get_filtered_user_apps()
            if g["group_key"] in self._selected_app_keys and g.get("safe_for_trim")
        ]
        if not selected:
            self._show_inline_feedback("Select at least one eligible application to clean.", "warning")
            return
        if self.config_manager.config.get("confirm_before_cleanup", True):
            total_mb = sum(float(g["ram_mb"]) for g in selected)
            confirm = QMessageBox.question(
                self,
                "Confirm Free Memory",
                f"Free unused memory for {len(selected)} selected app(s) "
                f"(using {total_mb:,.1f} MB)?\n\n"
                "Apps stay open and reload memory automatically if needed.",
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return
        self._cleanup_in_progress = True
        self._run_async(
            self.optimizer.trim_application_groups,
            self._on_optimization_executed,
            selected,
            on_error=self._on_optimization_error,
        )

    def _close_selected_user_apps(self) -> None:
        if self._cleanup_in_progress:
            self._show_inline_feedback("A cleanup task is already running.", "warning")
            return
        selected = [
            g
            for g in self._get_filtered_user_apps()
            if g["group_key"] in self._selected_app_keys and g.get("safe_for_bulk_close")
        ]
        if not selected:
            self._show_inline_feedback("Select at least one eligible user application.", "warning")
            return

        dlg = BulkCloseConfirmationDialog(
            "Close Selected Apps",
            selected,
            "Protected Windows, security, and system apps are automatically skipped.",
            self,
            theme=self._active_theme,
        )
        if dlg.exec() == BulkCloseConfirmationDialog.DialogCode.Accepted:
            self._execute_bulk_close(selected, bulk=True)

    def _terminate_all_user_apps(self) -> None:
        if self._cleanup_in_progress:
            self._show_inline_feedback("Cleanup is already running.", "warning")
            return
        eligible = [
            g
            for g in self._grouped_apps
            if g["classification"] == "User Application"
            and g.get("safe_for_bulk_close")
            and not g.get("protected")
        ]
        if not eligible:
            self._show_inline_feedback("No open user apps can be closed right now.", "info")
            return

        dlg = BulkCloseConfirmationDialog(
            "Close All User Apps",
            eligible,
            "Protected Windows, security, and unrecognized processes are automatically skipped.",
            self,
            theme=self._active_theme,
        )
        if dlg.exec() == BulkCloseConfirmationDialog.DialogCode.Accepted:
            self._execute_bulk_close(eligible, bulk=True)

    # ------------------------------------------------------------------
    # Background Apps Page Logic
    # ------------------------------------------------------------------
    def _get_filtered_background_items(self) -> list[dict[str, Any]]:
        query = self.bg_search.text().strip().lower()
        cls_idx = self.bg_class_filter.currentIndex()
        use_grouped = self.bg_group_chk.isChecked()

        source = (
            self._grouped_apps
            if use_grouped
            else [
                {
                    **p,
                    "group_key": f"pid:{p['pid']}",
                    "primary_pid": p["pid"],
                    "pids": [p["pid"]],
                    "create_times": {p["pid"]: p["create_time"]},
                    "process_count": 1,
                    "process_name": p["name"],
                    "subprocesses": [p],
                }
                for p in self._latest_processes
            ]
        )

        class_filters = {
            0: {
                "Background User Application",
                "Startup Application",
                "Windows Service",
                "Windows System",
                "Security Application",
                "Unknown",
            },
            1: {"User Application"},
            2: {"Background User Application"},
            3: {"Startup Application"},
            4: {"Windows Service"},
            5: {"Windows System"},
            6: {"Security Application"},
            7: {"Unknown"},
        }
        allowed_classes = class_filters.get(cls_idx, set())

        items = [
            g
            for g in source
            if g["classification"] in allowed_classes
            and (
                not query
                or query in g["app_name"].lower()
                or query in g["process_name"].lower()
                or query in str(g["primary_pid"])
                or query in g.get("publisher", "").lower()
                or query in g.get("exe", "").lower()
            )
        ]

        sort_idx = self.bg_sort.currentIndex()
        if sort_idx == 0:
            items.sort(key=lambda g: g["ram_mb"], reverse=True)
        elif sort_idx == 1:
            items.sort(key=lambda g: g["cpu"], reverse=True)
        else:
            items.sort(key=lambda g: g["app_name"].lower())
        return items

    def _render_background_views(self) -> None:
        if not self._page_built[2]:
            return
        items = self._get_filtered_background_items()
        valid_keys = {g["group_key"] for g in items}
        self._selected_bg_keys &= valid_keys
        cur_theme = self._active_theme

        if self.bg_tabs.currentIndex() == 0:
            self.bg_cards_container.setUpdatesEnabled(False)
            try:
                self._clear_layout_widgets(self.bg_cards_layout)
                card_items = items[:25]
                if not card_items:
                    empty = QLabel("No matching background apps.", self.bg_cards_container)
                    empty.setObjectName("MutedText")
                    self.bg_cards_layout.insertWidget(0, empty)
                else:
                    for idx, grp in enumerate(card_items):
                        card = AppCardWidget(
                            grp,
                            self.icon_cache,
                            show_details_btn=True,
                            checked=(grp["group_key"] in self._selected_bg_keys),
                            theme=cur_theme,
                            parent=self.bg_cards_container,
                        )
                        card.selection_changed.connect(self._on_bg_selection_changed)
                        card.analyse_requested.connect(self._analyse_single_app_group)
                        card.clear_memory_requested.connect(self._clear_memory_single_app)
                        card.close_requested.connect(self._close_single_app)
                        card.details_requested.connect(self._inspect_app_group_details)
                        self.bg_cards_layout.insertWidget(idx, card)
                    if len(items) > len(card_items):
                        more_btn = QPushButton(
                            f"View all {len(items)} items in Table", self.bg_cards_container
                        )
                        more_btn.clicked.connect(lambda: self.bg_tabs.setCurrentIndex(1))
                        self.bg_cards_layout.insertWidget(len(card_items), more_btn)
            finally:
                self.bg_cards_container.setUpdatesEnabled(True)
        else:
            self._clear_layout_widgets(self.bg_cards_layout)
            self.bg_table.setUpdatesEnabled(False)
            self.bg_table.setRowCount(len(items))
            for row, g in enumerate(items):
                use_exe = None if g["classification"] in ("Windows System", "Windows Service") else g.get("exe")
                app_item = QTableWidgetItem(self.icon_cache.get_icon(use_exe), g["app_name"])
                app_item.setData(Qt.ItemDataRole.UserRole, g)
                ram_item = QTableWidgetItem(f"{g['ram_mb']:,.0f} MB")
                ram_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                cpu_item = QTableWidgetItem(f"{g['cpu']:.1f}%")
                cpu_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                cnt_item = QTableWidgetItem(str(g.get("process_count", 1)))
                cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self.bg_table.setItem(row, 0, app_item)
                self.bg_table.setItem(row, 1, ram_item)
                self.bg_table.setItem(row, 2, cpu_item)
                self.bg_table.setItem(row, 3, cnt_item)
                self.bg_table.setItem(row, 4, QTableWidgetItem(g["classification"]))
            self.bg_table.setUpdatesEnabled(True)

        has_actionable = any(
            not g.get("protected") and (g.get("safe_for_bulk_close") or g.get("safe_for_trim"))
            for g in items
        )
        self.bg_bulk_card.setVisible(has_actionable)
        self._update_bg_selection_summary(items)

    def _on_bg_selection_changed(self, group_key: str, checked: bool) -> None:
        if checked:
            self._selected_bg_keys.add(group_key)
        else:
            self._selected_bg_keys.discard(group_key)
        self._update_bg_selection_summary(self._get_filtered_background_items())

    def _update_bg_selection_summary(self, items: list[dict[str, Any]]) -> None:
        selected = [g for g in items if g["group_key"] in self._selected_bg_keys]
        total_mb = sum(float(g["ram_mb"]) for g in selected)
        self.bg_sel_summary.setText(
            f"{len(selected)} selected  •  {total_mb / 1024.0:.2f} GB"
        )

    def _bulk_select_bg(self, select: bool) -> None:
        items = self._get_filtered_background_items()
        if select:
            self._selected_bg_keys = {
                g["group_key"] for g in items if g.get("safe_for_bulk_close")
            }
        else:
            self._selected_bg_keys.clear()
        self._render_background_views()

    def _trim_selected_background_apps(self) -> None:
        if self._cleanup_in_progress:
            self._show_inline_feedback("An optimization task is already running.", "warning")
            return
        selected = [
            g
            for g in self._get_filtered_background_items()
            if g["group_key"] in self._selected_bg_keys and g.get("safe_for_trim")
        ]
        if not selected:
            self._show_inline_feedback("Select at least one eligible background app to clean.", "warning")
            return
        if self.config_manager.config.get("confirm_before_cleanup", True):
            total_mb = sum(float(g["ram_mb"]) for g in selected)
            confirm = QMessageBox.question(
                self,
                "Confirm Free Background Memory",
                f"Free unused memory for {len(selected)} selected background app(s) "
                f"(using {total_mb:,.1f} MB)?\n\n"
                "Apps stay open and reload memory automatically if needed.",
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return
        self._cleanup_in_progress = True
        self._run_async(
            self.optimizer.trim_application_groups,
            self._on_optimization_executed,
            selected,
            on_error=self._on_optimization_error,
        )

    def _close_selected_background_apps(self) -> None:
        if self._cleanup_in_progress:
            self._show_inline_feedback("A cleanup task is already running.", "warning")
            return
        selected = [
            g
            for g in self._get_filtered_background_items()
            if g["group_key"] in self._selected_bg_keys and g.get("safe_for_bulk_close")
        ]
        if not selected:
            self._show_inline_feedback("Select at least one eligible background user app.", "warning")
            return

        dlg = BulkCloseConfirmationDialog(
            "Close Selected Background Apps",
            selected,
            "Protected Windows, security, and unrecognized processes are automatically skipped.",
            self,
            theme=self._active_theme,
        )
        if dlg.exec() == BulkCloseConfirmationDialog.DialogCode.Accepted:
            self._execute_bulk_close(selected, bulk=True)

    def _inspect_bg_table_row(self) -> None:
        row = self.bg_table.currentRow()
        if row < 0:
            return
        item = self.bg_table.item(row, 0)
        if item:
            grp = item.data(Qt.ItemDataRole.UserRole)
            if grp:
                self._inspect_app_group_details(grp)

    # ------------------------------------------------------------------
    # Shared Individual & Bulk App Operations
    # ------------------------------------------------------------------
    def _analyse_single_app_group(self, app_group: dict[str, Any]) -> None:
        stats = self._latest_stats or get_memory_stats()
        analysis = self.analyzer.analyze_application_group(app_group, stats)
        dlg = ApplicationAnalysisDialog(analysis, self, theme=self._active_theme)
        dlg.exec()

    def _clear_memory_single_app(self, app_group: dict[str, Any]) -> None:
        if self._cleanup_in_progress:
            self._show_inline_feedback("An optimization task is already in progress.", "warning")
            return
        if not app_group.get("safe_for_trim"):
            self._show_inline_feedback(str(app_group.get("safety_reason", "Protected process")), "warning")
            return
        if self.config_manager.config.get("confirm_before_cleanup", True):
            confirm = QMessageBox.question(
                self,
                "Confirm Free Memory",
                f"Free unused memory for '{app_group['app_name']}' ({app_group['ram_mb']:,.1f} MB)?\n\n"
                "The app stays open and loads memory back only if needed.",
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return
        self._cleanup_in_progress = True
        self._run_async(
            self.optimizer.trim_application_group,
            self._on_optimization_executed,
            app_group,
            on_error=self._on_optimization_error,
        )

    def _close_single_app(self, app_group: dict[str, Any]) -> None:
        if self._cleanup_in_progress:
            self._show_inline_feedback("A cleanup operation is already running.", "warning")
            return
        if not app_group.get("safe_for_close") or app_group.get("protected"):
            self._show_inline_feedback(str(app_group.get("safety_reason", "Protected process")), "warning")
            return
        confirm = QMessageBox.question(
            self,
            "Confirm Close App",
            f"Close '{app_group['app_name']}' ({app_group['process_count']} process(es), "
            f"{app_group['ram_mb']:,.1f} MB)?\n\n"
            "RamRevive asks the app to close normally first so you can save unsaved work.",
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        self._execute_bulk_close([app_group], bulk=False)

    def _execute_bulk_close(self, app_groups: list[dict[str, Any]], bulk: bool) -> None:
        self._cleanup_in_progress = True
        self._run_async(
            self.optimizer.close_application_groups,
            self._on_optimization_executed,
            app_groups,
            bulk=bulk,
            on_error=self._on_optimization_error,
        )

    def _inspect_app_group_details(self, app_group: dict[str, Any]) -> None:
        trend = self.db.get_process_trend(app_group["process_name"], limit=40, pid=None)
        dlg = ProcessDetailsDialog(
            app_group,
            trend,
            icon_cache=self.icon_cache,
            subprocesses=app_group.get("subprocesses"),
            parent=self,
            theme=self._active_theme,
        )
        if dlg.exec() == ProcessDetailsDialog.DialogCode.Accepted and dlg.selected_action:
            self._handle_details_action(app_group, dlg.selected_action)

    def _handle_details_action(self, target: dict[str, Any], action: str) -> None:
        if action == "trim":
            if "subprocesses" in target:
                self._clear_memory_single_app(target)
            else:
                cand = OptimizationCandidate(
                    pid=int(target["pid"]),
                    name=str(target["name"]),
                    ram_mb=float(target["ram_mb"]),
                    private_mb=float(target["private_mb"]),
                    category=str(target["classification"]),
                    score=0.0,
                    create_time=float(target.get("create_time", 0.0)),
                    exe=str(target.get("exe", "")),
                    suggested_action="trim",
                    reason="Manual trim from Details",
                )
                self._cleanup_in_progress = True
                self._run_async(
                    self.optimizer.execute_plan,
                    self._on_optimization_executed,
                    release_self_gc=False,
                    trim_candidates=[cand],
                    close_candidates=[],
                    on_error=self._on_optimization_error,
                )
        elif action == "close":
            if "subprocesses" in target:
                self._execute_bulk_close([target], bulk=False)
            else:
                cand = OptimizationCandidate(
                    pid=int(target["pid"]),
                    name=str(target["name"]),
                    ram_mb=float(target["ram_mb"]),
                    private_mb=float(target["private_mb"]),
                    category=str(target["classification"]),
                    score=0.0,
                    create_time=float(target.get("create_time", 0.0)),
                    exe=str(target.get("exe", "")),
                    suggested_action="close",
                    reason="Manual graceful close from Details",
                )
                self._cleanup_in_progress = True
                self._run_async(
                    self.optimizer.execute_plan,
                    self._on_optimization_executed,
                    release_self_gc=False,
                    trim_candidates=[],
                    close_candidates=[cand],
                    on_error=self._on_optimization_error,
                )
        elif action == "force_close":
            pids = list(target.get("pids") or [target["pid"]])
            cts = dict(target.get("create_times") or {target["pid"]: target.get("create_time", 0.0)})
            proc_label = str(target.get("app_name") or target.get("name"))
            prim_pid = int(target.get("primary_pid") or target.get("pid", 0))
            before_mb = float(target.get("ram_mb", 0.0))

            def _force_work() -> dict[str, Any]:
                res = self.process_manager.force_close_application(pids, cts)
                self.db.record_optimization(
                    action="force_close",
                    process_name=proc_label,
                    pid=prim_pid,
                    success=bool(res["success"]),
                    before_memory_mb=before_mb,
                    after_memory_mb=0.0 if res["success"] else before_mb,
                    details=str(res["details"]),
                )
                return res

            self._cleanup_in_progress = True
            self._run_async(
                _force_work,
                self._on_force_close_done,
                on_error=self._on_optimization_error,
            )

    def _on_force_close_done(self, res: dict[str, Any]) -> None:
        self._cleanup_in_progress = False
        self._run_async(get_memory_stats, self._on_stats_received, silent_errors=True)
        self._refresh_processes_async(force=True)
        self._refresh_history_views()
        QMessageBox.information(self, "Force Close Result", str(res["details"]))

    # ------------------------------------------------------------------
    # Process Manager Flat Table Actions
    # ------------------------------------------------------------------
    def _filter_process_table(self) -> None:
        if not self._page_built[3]:
            return
        query = self.proc_search.text().strip().lower()
        cls_filter = self.proc_class_filter.currentText()
        sort_idx = self.proc_sort_combo.currentIndex()

        filtered = [
            p
            for p in self._latest_processes
            if (cls_filter in ("All Types", "All Classifications") or p.get("classification") == cls_filter)
            and (
                not query
                or query in p["name"].lower()
                or query in p.get("app_name", "").lower()
                or query in str(p["pid"])
                or query in p.get("publisher", "").lower()
                or query in p.get("classification", "").lower()
            )
        ]

        if sort_idx == 0:
            filtered.sort(key=lambda x: x["ram_mb"], reverse=True)
        elif sort_idx == 1:
            filtered.sort(key=lambda x: x["private_mb"], reverse=True)
        elif sort_idx == 2:
            filtered.sort(key=lambda x: x["cpu"], reverse=True)
        else:
            filtered.sort(key=lambda x: x["name"].lower())

        self.proc_table.setUpdatesEnabled(False)
        self.proc_table.setRowCount(len(filtered))
        for row, p in enumerate(filtered):
            # Reuse cached fallback icon for Windows system/service entries to minimize Shell handle churn
            use_exe = None if p["classification"] in ("Windows System", "Windows Service") else p.get("exe")
            name_item = QTableWidgetItem(self.icon_cache.get_icon(use_exe), p["name"])
            name_item.setData(Qt.ItemDataRole.UserRole, p)
            pid_item = QTableWidgetItem(str(p["pid"]))
            pid_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            ram_item = QTableWidgetItem(f"{p['ram_mb']:,.1f} MB")
            ram_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            cpu_item = QTableWidgetItem(f"{p['cpu']:.1f}%")
            cpu_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.proc_table.setItem(row, 0, name_item)
            self.proc_table.setItem(row, 1, pid_item)
            self.proc_table.setItem(row, 2, ram_item)
            self.proc_table.setItem(row, 3, cpu_item)
            self.proc_table.setItem(row, 4, QTableWidgetItem(p["classification"]))
            safety_txt = "OS Protected" if p.get("protected") else ("Eligible" if p.get("safe_for_close") else "Review")
            self.proc_table.setItem(row, 5, QTableWidgetItem(safety_txt))
        self.proc_table.setUpdatesEnabled(True)
        self._on_proc_selection_changed()

    def _on_proc_selection_changed(self) -> None:
        if not self._page_built[3]:
            return
        rows = sorted({idx.row() for idx in self.proc_table.selectedIndexes()})
        has_closable = False
        for row in rows:
            item = self.proc_table.item(row, 0)
            p = item.data(Qt.ItemDataRole.UserRole) if item else None
            if p and not p.get("protected") and p.get("safe_for_close"):
                has_closable = True
                break
        self.proc_term_btn.setVisible(has_closable)

    def _inspect_selected_process(self) -> None:
        row = self.proc_table.currentRow()
        if row < 0:
            self._show_inline_feedback("Select a process row to inspect.", "info")
            return
        item = self.proc_table.item(row, 0)
        if not item:
            return
        proc_info = item.data(Qt.ItemDataRole.UserRole)
        if not proc_info:
            return
        trend = self.db.get_process_trend(proc_info["name"], limit=40, pid=proc_info["pid"])
        siblings = [
            p
            for p in self._latest_processes
            if (proc_info.get("exe") and p.get("exe", "").lower() == proc_info["exe"].lower())
            or p["name"].lower() == proc_info["name"].lower()
        ]
        dlg = ProcessDetailsDialog(
            proc_info,
            trend,
            icon_cache=self.icon_cache,
            subprocesses=siblings,
            parent=self,
            theme=self._active_theme,
        )
        if dlg.exec() == ProcessDetailsDialog.DialogCode.Accepted and dlg.selected_action:
            self._handle_details_action(proc_info, dlg.selected_action)

    def _terminate_selected_processes(self) -> None:
        if self._cleanup_in_progress:
            self._show_inline_feedback("A cleanup operation is already running.", "warning")
            return
        rows = sorted({idx.row() for idx in self.proc_table.selectedIndexes()})
        if not rows:
            self._show_inline_feedback("Select one or more processes first.", "info")
            return

        selected_groups: list[dict[str, Any]] = []
        skipped_names: list[str] = []
        for row in rows:
            item = self.proc_table.item(row, 0)
            p = item.data(Qt.ItemDataRole.UserRole) if item else None
            if not p:
                continue
            if p.get("protected") or not p.get("safe_for_close"):
                skipped_names.append(f"{p['name']} ({p['pid']})")
                continue
            selected_groups.append(
                {
                    "group_key": f"pid:{p['pid']}",
                    "app_name": p.get("app_name") or p["name"],
                    "process_name": p["name"],
                    "primary_pid": p["pid"],
                    "pids": [p["pid"]],
                    "create_times": {p["pid"]: p["create_time"]},
                    "process_count": 1,
                    "ram_mb": p["ram_mb"],
                    "classification": p["classification"],
                    "protected": p["protected"],
                    "safe_for_close": p["safe_for_close"],
                    "safe_for_bulk_close": p["safe_for_bulk_close"],
                    "safety_reason": p.get("safety_reason", ""),
                }
            )

        if not selected_groups:
            QMessageBox.warning(
                self,
                "Protected Selection",
                "All selected processes are protected by the Safety Engine and cannot be closed.",
            )
            return

        note = "Protected system, service, and security processes were excluded."
        if skipped_names:
            note += f" Skipped: {', '.join(skipped_names[:5])}."
        dlg = BulkCloseConfirmationDialog(
            "Close Selected Processes",
            selected_groups,
            note,
            self,
            theme=self._active_theme,
        )
        if dlg.exec() == BulkCloseConfirmationDialog.DialogCode.Accepted:
            self._execute_bulk_close(selected_groups, bulk=False)

    # ------------------------------------------------------------------
    # Startup Manager Logic (with Search, Filter, Sort, Disable & Enable)
    # ------------------------------------------------------------------
    def _refresh_startup_async(self, force: bool = False) -> None:
        if (
            not force
            and self._startup_entries
            and (time.monotonic() - self._last_startup_refresh_mono) <= 10.0
        ):
            return
        self._run_async(
            get_startup_entries,
            self._on_startup_loaded,
            silent_errors=True,
            on_error=lambda err: self.startup_summary_lbl.setText(
                f"Startup enumeration restricted: {err}"
            ),
        )

    def _on_startup_loaded(self, entries: list[dict[str, Any]]) -> None:
        self._last_startup_refresh_mono = time.monotonic()
        self._startup_entries = entries
        if self._page_built[5]:
            self._render_startup_table()

    def _render_startup_table(self) -> None:
        if not self._page_built[5]:
            return
        query = self.startup_search.text().strip().lower()
        filt_idx = self.startup_filter.currentIndex()
        sort_idx = self.startup_sort.currentIndex()

        filtered = []
        for entry in self._startup_entries:
            if filt_idx == 1 and not entry.get("enabled"):
                continue
            if filt_idx == 2 and entry.get("enabled"):
                continue
            name_s = str(entry.get("display_name") or entry.get("name", "")).lower()
            pub_s = str(entry.get("publisher", "")).lower()
            path_s = str(entry.get("exe_path", "")).lower()
            if query and query not in name_s and query not in pub_s and query not in path_s:
                continue
            filtered.append(entry)

        if sort_idx == 0:
            filtered.sort(key=lambda e: str(e.get("display_name") or e.get("name", "")).lower())
        elif sort_idx == 1:
            filtered.sort(key=lambda e: (0 if e.get("enabled") else 1, str(e.get("display_name", "")).lower()))
        elif sort_idx == 2:
            filtered.sort(key=lambda e: str(e.get("publisher", "")).lower())
        else:
            filtered.sort(key=lambda e: str(e.get("source", "")).lower())

        enabled_total = sum(1 for e in self._startup_entries if e.get("enabled"))
        self.startup_summary_lbl.setText(
            f"{len(filtered)} startup apps  •  {enabled_total} enabled"
        )
        self.startup_table.setUpdatesEnabled(False)
        self.startup_table.setRowCount(len(filtered))
        for row, entry in enumerate(filtered):
            item = QTableWidgetItem(
                self.icon_cache.get_icon(entry.get("exe_path")),
                str(entry.get("display_name") or entry.get("name")),
            )
            item.setData(Qt.ItemDataRole.UserRole, entry)
            self.startup_table.setItem(row, 0, item)
            self.startup_table.setItem(row, 1, QTableWidgetItem(str(entry.get("publisher", "Unknown"))))
            self.startup_table.setItem(row, 2, QTableWidgetItem("Enabled" if entry.get("enabled") else "Disabled"))
            self.startup_table.setItem(row, 3, QTableWidgetItem(str(entry.get("source", ""))))
        self.startup_table.setUpdatesEnabled(True)

    def _get_selected_startup_entry(self) -> dict[str, Any] | None:
        row = self.startup_table.currentRow()
        if row < 0:
            self._show_inline_feedback("Select a startup entry first.", "info")
            return None
        item = self.startup_table.item(row, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _open_selected_startup_location(self) -> None:
        entry = self._get_selected_startup_entry()
        if not entry:
            return
        ok, msg = open_file_location(str(entry.get("exe_path") or ""))
        if not ok:
            QMessageBox.warning(self, "Open File Location", msg)

    def _analyse_startup_impact(self) -> None:
        running_startup = [
            g for g in self._grouped_apps if g.get("is_startup") or g["classification"] == "Startup Application"
        ]
        total_mb = sum(float(g["ram_mb"]) for g in running_startup)
        enabled_entries = [e for e in self._startup_entries if e.get("enabled")]
        names = ", ".join(g["app_name"] for g in running_startup[:6]) or "None currently matched"
        QMessageBox.information(
            self,
            "Startup Impact Analysis",
            f"Enabled Startup Apps: {len(enabled_entries)}\n"
            f"Running Right Now: {len(running_startup)} ({total_mb:,.1f} MB total RAM)\n"
            f"Top Active Startup Apps: {names}\n\n"
            "Recommendation: Disable non-essential updaters or launchers you rarely use; keep security and driver utilities enabled.",
        )

    def _disable_selected_startup(self) -> None:
        entry = self._get_selected_startup_entry()
        if not entry:
            return
        if self.process_manager.safety.is_security_process(
            entry.get("name", ""), entry.get("exe_path", ""), entry.get("publisher", "")
        ):
            QMessageBox.warning(
                self,
                "Protected Startup Component",
                "Security and antivirus startup entries are protected and will not be disabled automatically.",
            )
            return
        confirm = QMessageBox.question(
            self,
            "Confirm Disable Startup Entry",
            f"Disable '{entry.get('display_name')}' ({entry.get('source')}) from launching at Windows sign-in?\n\n"
            f"Command: {entry.get('command', '')}",
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        ok, msg = disable_startup_entry(entry)
        self.db.record_startup_change(
            entry_name=str(entry.get("name", "")),
            source=str(entry.get("source", "")),
            action="disable",
            success=ok,
            details=msg,
        )
        if ok:
            self.process_manager._startup_cache_time = 0.0
            self._refresh_startup_async(force=True)
            self._refresh_processes_async(force=True)
            self._refresh_history_views()
            self._show_inline_feedback(msg, "success")
        else:
            QMessageBox.warning(self, "Startup Manager", msg)

    def _enable_selected_startup(self) -> None:
        entry = self._get_selected_startup_entry()
        if not entry:
            return
        confirm = QMessageBox.question(
            self,
            "Confirm Enable Startup Entry",
            f"Re-enable '{entry.get('display_name')}' ({entry.get('source')}) at Windows sign-in?",
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        ok, msg = enable_startup_entry(entry)
        self.db.record_startup_change(
            entry_name=str(entry.get("name", "")),
            source=str(entry.get("source", "")),
            action="enable",
            success=ok,
            details=msg,
        )
        if ok:
            self.process_manager._startup_cache_time = 0.0
            self._refresh_startup_async(force=True)
            self._refresh_processes_async(force=True)
            self._refresh_history_views()
            self._show_inline_feedback(msg, "success")
        else:
            QMessageBox.warning(self, "Startup Manager", msg)

    # ------------------------------------------------------------------
    # System-wide Analyse & Clear Memory
    # ------------------------------------------------------------------
    def run_analysis_action(self) -> None:
        self.analyse_btn.setEnabled(False)
        self.analyse_btn.setText(" Analysing...")

        def _work() -> dict[str, Any]:
            stats = get_memory_stats()
            proc_res = self.process_manager.get_process_list(
                include_full_details=True, fast_memory=True
            )
            grouped = self.process_manager.group_applications(proc_res["processes"])
            analysis = self.analyzer.analyze(stats, proc_res["processes"])
            return {"stats": stats, "proc_res": proc_res, "grouped": grouped, "analysis": analysis}

        self._run_async(_work, self._on_analysis_complete, on_error=self._on_analysis_error)

    def _on_analysis_error(self, err: str) -> None:
        self.analyse_btn.setEnabled(True)
        self.analyse_btn.setText(" Analyse")
        QMessageBox.warning(self, "RamRevive Error", err)

    def _on_analysis_complete(self, payload: dict[str, Any]) -> None:
        self.analyse_btn.setEnabled(True)
        self.analyse_btn.setText(" Analyse")
        self._on_stats_received(payload["stats"])
        self._update_process_caches(payload["proc_res"], payload["grouped"])

        analysis = payload["analysis"]
        self._latest_analysis = analysis
        findings = analysis["findings"]
        scored = analysis["scored_processes"][:30]

        if self.config_manager.config.get("enable_history", True):
            top_proc = scored[0]["name"] if scored else "None"
            summary_txt = "; ".join(f.title for f in findings[:3])
            self.db.record_analysis(
                health_status=str(analysis["health_status"]),
                findings_count=len(findings),
                top_process=str(top_proc),
                summary=summary_txt,
            )

        self._switch_page(4)
        self._render_analysis_tables(analysis)
        self._refresh_history_views()

    def _render_analysis_tables(self, analysis: dict[str, Any]) -> None:
        if not self._page_built[4]:
            return
        findings = analysis["findings"]
        scored = analysis["scored_processes"][:30]
        self.analysis_status_lbl.setText(f"Status: {analysis['health_status']}")

        self.findings_table.setUpdatesEnabled(False)
        self.findings_table.setRowCount(len(findings))
        p = get_palette(self.config_manager.config.get("theme", "dark"))
        for row, f in enumerate(findings):
            sev_item = QTableWidgetItem(f.severity.upper())
            if f.severity == "critical":
                sev_item.setForeground(QColor(p["critical"]))
            elif f.severity == "warning":
                sev_item.setForeground(QColor(p["warning"]))
            else:
                sev_item.setForeground(QColor(p["success"]))

            self.findings_table.setItem(row, 0, sev_item)
            self.findings_table.setItem(row, 1, QTableWidgetItem(f"{f.title}\n{f.explanation}"))
            self.findings_table.setItem(row, 2, QTableWidgetItem(f.affected_process))
            self.findings_table.setItem(row, 3, QTableWidgetItem(f.measured_evidence))
            self.findings_table.setItem(row, 4, QTableWidgetItem(f.recommended_action))
        self.findings_table.resizeRowsToContents()
        for r in range(self.findings_table.rowCount()):
            self.findings_table.setRowHeight(r, self.findings_table.rowHeight(r) + 12)
        self.findings_table.setUpdatesEnabled(True)

        self.scored_table.setUpdatesEnabled(False)
        self.scored_table.setRowCount(len(scored))
        for row, item in enumerate(scored):
            is_prot = bool(item.get("protected")) or not bool(item.get("actionable", True))
            score_txt = "OS Protected" if is_prot else f"{item.get('score', 0.0):.0f}"
            score_item = QTableWidgetItem(score_txt)
            if is_prot:
                score_item.setForeground(QColor(p["success"]))
            else:
                score_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            ram_item = QTableWidgetItem(f"{item['ram_mb']:,.1f} MB")
            ram_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            growth_item = QTableWidgetItem(f"{item.get('growth_mb', 0.0):+.1f} MB")
            growth_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.scored_table.setItem(row, 0, score_item)
            self.scored_table.setItem(row, 1, QTableWidgetItem(str(item["name"])))
            self.scored_table.setItem(row, 2, ram_item)
            self.scored_table.setItem(row, 3, growth_item)
            self.scored_table.setItem(row, 4, QTableWidgetItem(str(item["classification"])))
        self.scored_table.setUpdatesEnabled(True)

    def run_clear_workflow(self) -> None:
        if self._cleanup_in_progress:
            self._show_inline_feedback("Cleanup is already running.", "warning")
            return
        self._cleanup_in_progress = True
        self.clear_btn.setEnabled(False)
        self.clear_btn.setText(" Scanning...")
        self._run_async(
            self.optimizer.build_optimization_plan,
            self._on_optimization_plan_ready,
            on_error=self._on_optimization_error,
        )

    def _on_optimization_error(self, err: str) -> None:
        self._cleanup_in_progress = False
        self.clear_btn.setEnabled(True)
        self.clear_btn.setText(" Clean RAM")
        QMessageBox.warning(self, "RamRevive Error", err)

    def _on_optimization_plan_ready(self, plan: dict[str, Any]) -> None:
        self._cleanup_in_progress = False
        self.clear_btn.setEnabled(True)
        self.clear_btn.setText(" Clean RAM")

        dialog = SafeOptimizationDialog(
            plan, self, theme=self._active_theme
        )
        if dialog.exec() != SafeOptimizationDialog.DialogCode.Accepted:
            return

        ops = dialog.get_selected_operations()
        if not ops["release_self_gc"] and not ops["trim_candidates"] and not ops["close_candidates"]:
            self._show_inline_feedback("No cleanup actions selected.", "info")
            return

        self._cleanup_in_progress = True
        self.clear_btn.setEnabled(False)
        self.clear_btn.setText(" Cleaning...")
        self._run_async(
            self.optimizer.execute_plan,
            self._on_optimization_executed,
            release_self_gc=ops["release_self_gc"],
            trim_candidates=ops["trim_candidates"],
            close_candidates=ops["close_candidates"],
            on_error=self._on_optimization_error,
        )

    def _on_optimization_executed(self, report: OptimizationReport) -> None:
        self._cleanup_in_progress = False
        self.clear_btn.setEnabled(True)
        self.clear_btn.setText(" Clean RAM")
        self._on_stats_received(report.after_stats)
        self._refresh_processes_async(force=True)
        self._refresh_history_views()

        res_dialog = OptimizationResultDialog(report, self, theme=self._active_theme)
        res_dialog.exec()

    # ------------------------------------------------------------------
    # Virtual RAM & History
    # ------------------------------------------------------------------
    def _refresh_virtual_memory_async(self, force: bool = False) -> None:
        if (
            not force
            and self._latest_vm_info is not None
            and (time.monotonic() - self._last_vm_refresh_mono) <= 10.0
        ):
            return
        self._run_async(
            self.sys_info.get_virtual_memory_details,
            self._on_virtual_memory_loaded,
            silent_errors=True,
        )

    def _on_virtual_memory_loaded(self, vm_info: dict[str, Any]) -> None:
        self._last_vm_refresh_mono = time.monotonic()
        self._latest_vm_info = vm_info
        if not self._page_built[6]:
            return
        self.vm_commit_card.set_value(
            f"{vm_info['commit_total_gb']:.1f} / {vm_info['commit_limit_gb']:.1f} GB",
            f"{vm_info['commit_percent']:.0f}% used",
            vm_info["commit_percent"],
        )
        self.vm_peak_card.set_value(
            f"{vm_info['commit_peak_gb']:.1f} GB",
            f"Paged {vm_info['kernel_paged_mb']:.0f} MB",
        )
        if vm_info.get("pagefiles"):
            self.vm_pf_card.set_value(
                f"{vm_info['pagefile_allocated_mb']:.0f} MB",
                f"{vm_info['pagefile_used_mb']:.0f} MB in use",
                vm_info["pagefile_percent"],
            )
            self.vm_empty_lbl.setVisible(False)
        else:
            self.vm_pf_card.set_value("N/A", "Not active", None)
            self.vm_empty_lbl.setText("No active pagefile detected.")
            self.vm_empty_lbl.setVisible(True)

        auto_flag = vm_info.get("automatic_managed")
        mode_text = "Auto" if auto_flag is True else "Custom" if auto_flag is False else "Unknown"
        self.vm_pf_mode_card.set_value(mode_text, str(vm_info.get("pressure_level", "Normal")))

        pfs = vm_info.get("pagefiles", [])
        self.vm_table.setUpdatesEnabled(False)
        self.vm_table.setRowCount(len(pfs))
        for row, pf in enumerate(pfs):
            self.vm_table.setItem(row, 0, QTableWidgetItem(str(pf["name"])))
            for col_idx, val_txt in (
                (1, f"{pf['allocated_mb']:.0f} MB"),
                (2, f"{pf['current_usage_mb']:.0f} MB"),
                (3, f"{pf['peak_usage_mb']:.0f} MB"),
                (4, f"{pf['usage_percent']:.1f}%"),
            ):
                it = QTableWidgetItem(val_txt)
                it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self.vm_table.setItem(row, col_idx, it)
            init_s = pf.get("initial_size_mb")
            max_s = pf.get("maximum_size_mb")
            cfg_str = "Automatic" if init_s is None else f"{init_s} - {max_s} MB"
            self.vm_table.setItem(row, 5, QTableWidgetItem(cfg_str))
        self.vm_table.setUpdatesEnabled(True)

    def _launch_win_tool(self, key: str) -> None:
        ok, msg = open_windows_tool(key)
        if not ok:
            QMessageBox.warning(self, "Windows Integration", msg)

    def _run_dism_check_action(self) -> None:
        confirm = QMessageBox.question(
            self,
            "Run DISM /CheckHealth",
            "This runs the read-only Windows component health check (requires Administrator privileges). Continue?",
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        self._run_async(run_dism_check_health, self._on_dism_result)

    def _on_dism_result(self, res: dict[str, Any]) -> None:
        if res["success"]:
            QMessageBox.information(self, "DISM /CheckHealth", res["output"] or "Completed with no errors.")
        else:
            QMessageBox.warning(self, "DISM /CheckHealth", res["error"])

    def _refresh_history_views(self) -> None:
        if not self._page_built[7]:
            return
        idx_hours = {0: 1, 1: 6, 2: 24, 3: 24 * 7}
        hours = idx_hours.get(self.hist_range_combo.currentIndex(), 24)
        samples = self.db.get_memory_history(hours=hours, limit=500)

        self.hist_empty_lbl.setVisible(len(samples) == 0)
        self.hist_plot.set_series_data(
            ram=[s["ram_percent"] for s in samples],
            cpu=[s["cpu_percent"] for s in samples],
        )

        recent_samples = list(reversed(samples))[:150]
        self.mem_samples_table.setUpdatesEnabled(False)
        self.mem_samples_table.setRowCount(len(recent_samples))
        for row, s in enumerate(recent_samples):
            self.mem_samples_table.setItem(row, 0, QTableWidgetItem(str(s["timestamp"]).replace("T", " ")))
            for col_idx, val_txt in (
                (1, f"{s['ram_used']:.2f}"),
                (2, f"{s['ram_available']:.2f}"),
                (3, f"{s['ram_percent']:.1f}%"),
                (4, f"{s['commit_used']:.2f}"),
                (5, f"{s['pagefile_used']:.2f}"),
                (6, f"{s['cpu_percent']:.1f}%"),
            ):
                it = QTableWidgetItem(val_txt)
                it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self.mem_samples_table.setItem(row, col_idx, it)
        self.mem_samples_table.setUpdatesEnabled(True)

        action_labels = {
            "release_self_gc": "App Cache Cleanup",
            "trim_working_set": "Free Memory",
            "graceful_close": "Close App",
            "bulk_graceful_close": "Close Apps",
            "force_close": "Force Close",
        }
        opt_logs = self.db.get_optimization_history(limit=200)
        self.opt_log_table.setUpdatesEnabled(False)
        self.opt_log_table.setRowCount(len(opt_logs))
        for row, o in enumerate(opt_logs):
            raw_act = str(o["action"])
            self.opt_log_table.setItem(row, 0, QTableWidgetItem(str(o["timestamp"]).replace("T", " ")))
            self.opt_log_table.setItem(row, 1, QTableWidgetItem(action_labels.get(raw_act, raw_act)))
            self.opt_log_table.setItem(row, 2, QTableWidgetItem(str(o["process_name"])))
            self.opt_log_table.setItem(row, 3, QTableWidgetItem("Done" if o["success"] else "Failed"))
            b_it = QTableWidgetItem(f"{o['before_memory']:.1f}")
            b_it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            a_it = QTableWidgetItem(f"{o['after_memory']:.1f}")
            a_it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.opt_log_table.setItem(row, 4, b_it)
            self.opt_log_table.setItem(row, 5, a_it)
        self.opt_log_table.setUpdatesEnabled(True)

        ana_logs = self.db.get_analysis_history(limit=100)
        self.analysis_hist_table.setUpdatesEnabled(False)
        self.analysis_hist_table.setRowCount(len(ana_logs))
        for row, a in enumerate(ana_logs):
            self.analysis_hist_table.setItem(row, 0, QTableWidgetItem(str(a["timestamp"]).replace("T", " ")))
            self.analysis_hist_table.setItem(row, 1, QTableWidgetItem(str(a["health_status"])))
            cnt_it = QTableWidgetItem(str(a["findings_count"]))
            cnt_it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.analysis_hist_table.setItem(row, 2, cnt_it)
            self.analysis_hist_table.setItem(row, 3, QTableWidgetItem(str(a["top_process"] or "-")))
            self.analysis_hist_table.setItem(row, 4, QTableWidgetItem(str(a["summary"] or "")))
        self.analysis_hist_table.setUpdatesEnabled(True)

        st_logs = self.db.get_startup_history(limit=100)
        self.startup_log_table.setUpdatesEnabled(False)
        self.startup_log_table.setRowCount(len(st_logs))
        for row, st in enumerate(st_logs):
            self.startup_log_table.setItem(row, 0, QTableWidgetItem(str(st["timestamp"]).replace("T", " ")))
            self.startup_log_table.setItem(row, 1, QTableWidgetItem(str(st["entry_name"])))
            self.startup_log_table.setItem(row, 2, QTableWidgetItem(str(st["source"])))
            self.startup_log_table.setItem(row, 3, QTableWidgetItem(str(st["action"])))
            self.startup_log_table.setItem(row, 4, QTableWidgetItem("Done" if st["success"] else "Failed"))
        self.startup_log_table.setUpdatesEnabled(True)

        summaries = self.db.get_daily_summaries(days=30)
        self.daily_summary_table.setUpdatesEnabled(False)
        self.daily_summary_table.setRowCount(len(summaries))
        for row, d in enumerate(summaries):
            self.daily_summary_table.setItem(row, 0, QTableWidgetItem(str(d["day"])))
            for col_idx, val_txt in (
                (1, str(d["samples"])),
                (2, f"{d['avg_ram_pct']:.1f}%"),
                (3, f"{d['max_ram_pct']:.1f}%"),
                (4, f"{d['avg_avail_gb']:.2f}"),
                (5, f"{d['avg_cpu_pct']:.1f}%"),
            ):
                it = QTableWidgetItem(val_txt)
                it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self.daily_summary_table.setItem(row, col_idx, it)
        self.daily_summary_table.setUpdatesEnabled(True)

    def _confirm_clear_history(self) -> None:
        confirm = QMessageBox.question(
            self,
            "Confirm Clear History",
            "Delete all stored memory samples, analysis history, optimization logs, and startup history from ramrevive.db?",
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        self.db.clear_history()
        self._refresh_history_views()
        self._show_inline_feedback("All history cleared.", "info")

    def _export_csv(self, table_name: str) -> None:
        default_name = f"ramrevive_{table_name}.csv"
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Export CSV Report", str(self.base_dir / default_name), "CSV Files (*.csv)"
        )
        if not file_path:
            return
        try:
            count = self.db.export_history_csv(file_path, table=table_name)
            self._show_inline_feedback(f"Exported {count} record(s).", "success")
        except Exception as exc:
            QMessageBox.warning(self, "Export Failed", str(exc))

    # ------------------------------------------------------------------
    # Settings Actions
    # ------------------------------------------------------------------
    def _save_settings(self) -> None:
        protected_lines = [
            line.strip()
            for line in self.set_protected_edit.toPlainText().splitlines()
            if line.strip()
        ]
        accent_hex = self.set_accent_combo.currentText().split(" ")[0].strip()
        new_cfg = dict(self.config_manager.config)
        new_cfg.update(
            {
                "theme": self.set_theme_combo.currentText(),
                "accent_color": accent_hex,
                "ui_scale": self.set_scale_spin.value(),
                "refresh_interval": self.set_interval_spin.value(),
                "memory_warning_threshold": self.set_warn_spin.value(),
                "memory_critical_threshold": self.set_crit_spin.value(),
                "history_retention_days": self.set_retention_spin.value(),
                "auto_monitoring": self.set_auto_mon_chk.isChecked(),
                "confirm_before_cleanup": self.set_confirm_chk.isChecked(),
                "enable_notifications": self.set_notif_chk.isChecked(),
                "enable_history": self.set_history_chk.isChecked(),
                "minimize_to_tray": self.set_tray_chk.isChecked(),
                "launch_on_startup": self.set_startup_chk.isChecked(),
                "protected_processes": protected_lines,
            }
        )
        saved = self.config_manager.save(new_cfg)
        self.process_manager.update_protected_list(saved["protected_processes"])
        self.analyzer.update_thresholds(
            saved["memory_warning_threshold"], saved["memory_critical_threshold"]
        )
        self._apply_theme(
            saved["theme"],
            accent_override=saved["accent_color"],
            ui_scale=int(saved["ui_scale"]),
        )

        ok_startup, msg_startup = set_startup_launch(saved["launch_on_startup"])
        if not ok_startup:
            logger.warning("Startup setting warning: %s", msg_startup)

        if self.monitor_worker and self.monitor_worker.isRunning():
            self.monitor_worker.wake()

        self.set_crit_spin.setValue(int(saved["memory_critical_threshold"]))
        self.set_protected_edit.setPlainText("\n".join(saved["protected_processes"]))
        if not ok_startup and saved["launch_on_startup"]:
            self._show_inline_feedback(msg_startup, "info", 5000)
        else:
            self._show_inline_feedback("Settings saved and applied.", "success")

    def _reset_preferences(self) -> None:
        confirm = QMessageBox.question(
            self,
            "Reset Preferences",
            "Restore all RamRevive settings to their safe factory defaults?",
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        saved = self.config_manager.reset_defaults()
        self.set_theme_combo.setCurrentText(saved["theme"])
        cur_acc = str(saved.get("accent_color", "#00A8FF")).upper()
        for i in range(self.set_accent_combo.count()):
            if self.set_accent_combo.itemText(i).upper().startswith(cur_acc):
                self.set_accent_combo.setCurrentIndex(i)
                break
        self.set_scale_spin.setValue(int(saved["ui_scale"]))
        self.set_interval_spin.setValue(int(saved["refresh_interval"]))
        self.set_warn_spin.setValue(int(saved["memory_warning_threshold"]))
        self.set_crit_spin.setValue(int(saved["memory_critical_threshold"]))
        self.set_retention_spin.setValue(int(saved["history_retention_days"]))
        self.set_auto_mon_chk.setChecked(bool(saved["auto_monitoring"]))
        self.set_confirm_chk.setChecked(bool(saved["confirm_before_cleanup"]))
        self.set_notif_chk.setChecked(bool(saved["enable_notifications"]))
        self.set_history_chk.setChecked(bool(saved["enable_history"]))
        self.set_tray_chk.setChecked(bool(saved["minimize_to_tray"]))
        self.set_startup_chk.setChecked(bool(saved["launch_on_startup"]))
        self.set_protected_edit.setPlainText("\n".join(saved["protected_processes"]))
        self.process_manager.update_protected_list(saved["protected_processes"])
        self.analyzer.update_thresholds(
            saved["memory_warning_threshold"], saved["memory_critical_threshold"]
        )
        if self.monitor_worker and self.monitor_worker.isRunning():
            self.monitor_worker.wake()
        self._apply_theme(saved["theme"], accent_override=saved["accent_color"], ui_scale=int(saved["ui_scale"]))
        self._show_inline_feedback("Preferences restored to defaults.", "info")

    def _open_log_folder(self) -> None:
        log_dir = self.base_dir / "data"
        log_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            try:
                os.startfile(str(log_dir))
            except OSError as exc:
                QMessageBox.warning(self, "Log Folder", f"Could not open folder: {exc}")

    def _show_about_dialog(self) -> None:
        ver = self.config_manager.config.get("app_version", "1.2.0")
        QMessageBox.information(
            self,
            "About RamRevive",
            f"RamRevive v{ver}\n"
            "Smarter Memory. Faster Performance.\n\n"
            "Windows 10 / 11 Memory Intelligence, Process Diagnostics & Safe Optimization Suite.\n"
            "Built with Python, PySide6, psutil, Win32 APIs, and SQLite.",
        )

    # ------------------------------------------------------------------
    # Shutdown & Tray Lifecycle
    # ------------------------------------------------------------------
    def _quit_application(self) -> None:
        self._really_quit = True
        self.close()

    def closeEvent(self, event: Any) -> None:
        if (
            not self._really_quit
            and self.config_manager.config.get("minimize_to_tray", False)
            and self.tray_icon is not None
            and self.tray_icon.isVisible()
        ):
            self.hide()
            event.ignore()
            return

        self._is_closing = True
        self._toast_timer.stop()
        self.stop_monitoring()
        for worker in list(self._active_tasks):
            if worker.isRunning():
                worker.wait(2500)
                if worker.isRunning():
                    # Keep running QThread alive detached until it finishes to prevent Qt abort
                    worker.setParent(None)
                    _DETACHED_WORKERS.append(worker)
                    worker.finished.connect(
                        lambda w=worker: _DETACHED_WORKERS.remove(w)
                        if w in _DETACHED_WORKERS
                        else None
                    )
        if self.tray_icon:
            self.tray_icon.hide()
        self.icon_cache.clear_cache()
        clear_vector_icon_cache()
        gc.collect(0)
        event.accept()
        QApplication.quit()
