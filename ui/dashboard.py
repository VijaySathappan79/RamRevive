"""Main Windows 11-style RamRevive application window, 9 redesigned pages, and background workers."""

from __future__ import annotations

import logging
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pyqtgraph as pg
from PySide6.QtCore import Qt, QThread, Signal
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
from core.monitor import ConfigManager, DatabaseManager, get_memory_stats
from core.optimizer import OptimizationCandidate, OptimizationReport, SafeOptimizer
from core.process_manager import CLASSIFICATIONS, ProcessManager
from core.system_info import SystemInfoProvider
from core.windows_api import (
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
    IconCache,
    LivePerformanceChart,
    MetricCard,
    OptimizationResultDialog,
    ProcessDetailsDialog,
    SafeOptimizationDialog,
    UtilizationRing,
)
from ui.styles import get_palette, get_stylesheet

logger = logging.getLogger("ramrevive.dashboard")


class MonitorWorker(QThread):
    """Non-blocking background monitoring thread collecting live RAM & CPU telemetry."""

    stats_ready = Signal(dict)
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
        self._history_counter = 0

    def stop(self) -> None:
        self._running = False

    def run(self) -> None:
        logger.info("MonitorWorker started.")
        last_retention_check = 0.0
        while self._running:
            try:
                cfg = self.config_manager.config
                stats = get_memory_stats()
                self.stats_ready.emit(stats)

                self._history_counter += 1
                if cfg.get("enable_history", True) and self._history_counter % 5 == 0:
                    self.db.record_memory_sample(stats)
                    if self._history_counter % 15 == 0:
                        proc_res = self.process_manager.get_process_list(include_full_details=True)
                        top_procs = proc_res["processes"][:25]
                        self.analyzer.record_observation(stats, proc_res["processes"])
                        self.db.record_process_samples(top_procs, stats["timestamp"])

                now = time.monotonic()
                if now - last_retention_check > 3600:
                    self.db.enforce_retention(
                        memory_days=int(cfg.get("history_retention_days", 90)),
                        process_days=int(cfg.get("process_history_retention_days", 30)),
                    )
                    last_retention_check = now

                interval = max(1, int(cfg.get("refresh_interval", 2)))
                for _ in range(interval * 10):
                    if not self._running:
                        break
                    self.msleep(100)
            except Exception as exc:
                logger.exception("MonitorWorker error: %s", exc)
                self.error_occurred.emit(str(exc))
                self.msleep(1000)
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
        ("Dashboard", "Real-time physical RAM, commit, pagefile, and CPU telemetry"),
        ("Applications", "Grouped running user applications with icons and safe controls"),
        ("Background Apps", "Classification, bulk trimming, and safe background cleanup"),
        ("Process Manager", "Full Windows process inspection, sorting, and diagnostics"),
        ("Memory Analysis", "Multi-sample memory pressure, leak trend, and workload insights"),
        ("Startup Manager", "Windows sign-in registry and startup folder entry control"),
        ("Virtual Memory", "Commit charge, page-file status, and Windows virtual memory tools"),
        ("Performance History", "Recorded telemetry trends, optimization logs, and CSV export"),
        ("Settings", "Appearance, monitoring, safety exclusions, history, and diagnostics"),
    ]

    def __init__(self, base_dir: Path) -> None:
        super().__init__()
        self.base_dir = base_dir
        self.config_manager = ConfigManager(base_dir / "config.json")
        self.db = DatabaseManager(base_dir / "data" / "ramrevive.db")
        self.sys_info = SystemInfoProvider()
        self.icon_cache = IconCache()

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
        self._sidebar_collapsed = False
        self._latest_stats: dict[str, Any] | None = None
        self._latest_processes: list[dict[str, Any]] = []
        self._grouped_apps: list[dict[str, Any]] = []
        self._startup_entries: list[dict[str, Any]] = []
        self._selected_app_keys: set[str] = set()
        self._selected_bg_keys: set[str] = set()
        self._last_alert_time: float = 0.0
        self._active_alert_text: str = "No active memory pressure alerts."
        self._really_quit = False

        self.setWindowTitle("RamRevive — Smarter Memory. Faster Performance.")
        self.resize(1366, 820)
        self.setMinimumSize(1024, 660)

        self.icon_path = base_dir / "assets" / "icon.ico"
        if self.icon_path.exists():
            self.setWindowIcon(QIcon(str(self.icon_path)))

        self._build_ui()
        self._setup_tray(self.icon_path)
        self._apply_theme(
            cfg.get("theme", "dark"),
            accent_override=cfg.get("accent_color", "#00A8FF"),
            ui_scale=int(cfg.get("ui_scale", 100)),
        )

        self._run_async(get_memory_stats, self._on_stats_received, silent_errors=True)
        self._refresh_processes_async()
        self._refresh_virtual_memory_async()
        self._refresh_startup_async()
        self._refresh_history_views()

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
        sb_layout = QVBoxLayout(self.sidebar)
        sb_layout.setContentsMargins(12, 16, 12, 14)
        sb_layout.setSpacing(5)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        self.logo_lbl = QLabel()
        self.logo_lbl.setFixedSize(32, 32)
        if self.icon_path.exists():
            self.logo_lbl.setPixmap(QPixmap(str(self.icon_path)).scaled(30, 30, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        brand_col = QVBoxLayout()
        brand_col.setSpacing(1)
        self.brand_lbl = QLabel("RamRevive")
        self.brand_lbl.setStyleSheet("font-size: 17px; font-weight: 700;")
        self.tagline_lbl = QLabel("Smarter Memory & Speed")
        self.tagline_lbl.setObjectName("MutedText")
        self.tagline_lbl.setStyleSheet("font-size: 10px;")
        self.tagline_lbl.setToolTip("Smarter Memory. Faster Performance.")
        brand_col.addWidget(self.brand_lbl)
        brand_col.addWidget(self.tagline_lbl)

        self.collapse_btn = QPushButton("<<")
        self.collapse_btn.setFixedWidth(30)
        self.collapse_btn.setToolTip("Collapse or expand navigation sidebar")
        self.collapse_btn.clicked.connect(self._toggle_sidebar)

        brand_row.addWidget(self.logo_lbl)
        brand_row.addLayout(brand_col, 1)
        brand_row.addWidget(self.collapse_btn)
        sb_layout.addLayout(brand_row)
        sb_layout.addSpacing(10)

        style = self.style()
        nav_specs = [
            ("Dashboard", QStyle.StandardPixmap.SP_DesktopIcon),
            ("Applications", QStyle.StandardPixmap.SP_ComputerIcon),
            ("Background Apps", QStyle.StandardPixmap.SP_DriveHDIcon),
            ("Process Manager", QStyle.StandardPixmap.SP_FileDialogDetailedView),
            ("Memory Analysis", QStyle.StandardPixmap.SP_MessageBoxInformation),
            ("Startup Manager", QStyle.StandardPixmap.SP_MediaPlay),
            ("Virtual Memory", QStyle.StandardPixmap.SP_DriveNetIcon),
            ("Performance History", QStyle.StandardPixmap.SP_DialogSaveButton),
            ("Settings", QStyle.StandardPixmap.SP_FileDialogContentsView),
        ]
        self.nav_buttons: list[QPushButton] = []
        self._nav_labels = [lbl for lbl, _ in nav_specs]
        for idx, (label, sp) in enumerate(nav_specs):
            btn = QPushButton(f"  {label}")
            btn.setIcon(style.standardIcon(sp))
            btn.setObjectName("NavButton")
            btn.setCheckable(True)
            btn.setToolTip(f"{label}: {self.PAGE_META[idx][1]}")
            btn.clicked.connect(lambda checked=False, i=idx: self._switch_page(i))
            sb_layout.addWidget(btn)
            self.nav_buttons.append(btn)

        sb_layout.addStretch(1)

        admin_status = "Administrator" if is_admin() else "Standard User"
        self.priv_label = QLabel(f"Session: {admin_status}")
        self.priv_label.setObjectName("MutedText")
        sb_layout.addWidget(self.priv_label)

        self.protected_badge = QLabel("Safety Engine Active")
        self.protected_badge.setObjectName("BadgeProtected")
        self.protected_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sb_layout.addWidget(self.protected_badge)

        main_layout.addWidget(self.sidebar)

        # Right content area
        right_container = QWidget()
        right_layout = QVBoxLayout(right_container)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)

        # Top navigation bar
        topbar = QFrame()
        topbar.setObjectName("TopBar")
        topbar.setMinimumHeight(68)
        tb_layout = QHBoxLayout(topbar)
        tb_layout.setContentsMargins(20, 10, 20, 10)
        tb_layout.setSpacing(10)

        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        self.page_heading = QLabel("Dashboard")
        self.page_heading.setObjectName("PageTitle")
        self.page_subtitle = QLabel(self.PAGE_META[0][1])
        self.page_subtitle.setObjectName("PageSubtitle")
        title_col.addWidget(self.page_heading)
        title_col.addWidget(self.page_subtitle)
        tb_layout.addLayout(title_col, 1)

        self.notif_btn = QPushButton("Alerts: 0")
        self.notif_btn.setToolTip("View current memory pressure notifications")
        self.notif_btn.clicked.connect(self._show_notifications_popup)
        tb_layout.addWidget(self.notif_btn)

        self.monitor_pill = QLabel("Monitoring: Stopped")
        self.monitor_pill.setObjectName("StatusPill")
        self.monitor_pill.setProperty("active", "false")
        tb_layout.addWidget(self.monitor_pill)

        self.theme_quick_btn = QPushButton("Theme")
        self.theme_quick_btn.setToolTip("Cycle Dark / Light / System theme")
        self.theme_quick_btn.clicked.connect(self._cycle_theme_quick)
        tb_layout.addWidget(self.theme_quick_btn)

        self.refresh_top_btn = QPushButton("Refresh")
        self.refresh_top_btn.setToolTip("Refresh system metrics and process lists")
        self.refresh_top_btn.clicked.connect(self.refresh_all_live)
        tb_layout.addWidget(self.refresh_top_btn)

        self.settings_shortcut_btn = QPushButton("Settings")
        self.settings_shortcut_btn.setToolTip("Open RamRevive Settings")
        self.settings_shortcut_btn.clicked.connect(lambda: self._switch_page(8))
        tb_layout.addWidget(self.settings_shortcut_btn)

        right_layout.addWidget(topbar)

        # Pages (0..8 matching sidebar order)
        self.pages = QStackedWidget()
        self.pages.addWidget(self._build_dashboard_page())        # 0
        self.pages.addWidget(self._build_applications_page())     # 1
        self.pages.addWidget(self._build_background_apps_page())  # 2
        self.pages.addWidget(self._build_processes_page())        # 3
        self.pages.addWidget(self._build_analysis_page())         # 4
        self.pages.addWidget(self._build_startup_page())          # 5
        self.pages.addWidget(self._build_virtual_ram_page())      # 6
        self.pages.addWidget(self._build_history_page())          # 7
        self.pages.addWidget(self._build_settings_page())         # 8
        right_layout.addWidget(self.pages, 1)

        main_layout.addWidget(right_container, 1)
        self._switch_page(0)

    def _toggle_sidebar(self) -> None:
        self._sidebar_collapsed = not self._sidebar_collapsed
        if self._sidebar_collapsed:
            self.sidebar.setFixedWidth(68)
            self.brand_lbl.setVisible(False)
            self.tagline_lbl.setVisible(False)
            self.priv_label.setVisible(False)
            self.protected_badge.setVisible(False)
            self.collapse_btn.setText(">>")
            for btn in self.nav_buttons:
                btn.setText("")
        else:
            self.sidebar.setFixedWidth(232)
            self.brand_lbl.setVisible(True)
            self.tagline_lbl.setVisible(True)
            self.priv_label.setVisible(True)
            self.protected_badge.setVisible(True)
            self.collapse_btn.setText("<<")
            for btn, label in zip(self.nav_buttons, self._nav_labels):
                btn.setText(f"  {label}")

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
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        self.dash_alert_banner = QFrame()
        self.dash_alert_banner.setObjectName("AlertBanner")
        self.dash_alert_banner.setVisible(False)
        ab_layout = QHBoxLayout(self.dash_alert_banner)
        ab_layout.setContentsMargins(14, 10, 14, 10)
        self.dash_alert_label = QLabel("")
        self.dash_alert_label.setWordWrap(True)
        ab_btn = QPushButton("Open Memory Analysis")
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

        self.start_btn = QPushButton("Start Monitoring")
        self.start_btn.setObjectName("SuccessButton")
        self.start_btn.clicked.connect(self.start_monitoring)

        self.stop_btn = QPushButton("Stop Monitoring")
        self.stop_btn.setObjectName("DangerButton")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_monitoring)

        self.analyse_btn = QPushButton("Analyse Memory")
        self.analyse_btn.setObjectName("PrimaryButton")
        self.analyse_btn.clicked.connect(self.run_analysis_action)

        self.clear_btn = QPushButton("Clear Memory")
        self.clear_btn.setObjectName("WarningButton")
        self.clear_btn.clicked.connect(self.run_clear_workflow)

        dash_refresh_btn = QPushButton("Refresh")
        dash_refresh_btn.clicked.connect(self.refresh_all_live)

        tm_dash_btn = QPushButton("Open Task Manager")
        tm_dash_btn.clicked.connect(lambda: self._launch_win_tool("taskmgr"))

        act_layout.addWidget(self.start_btn)
        act_layout.addWidget(self.stop_btn)
        act_layout.addWidget(self.analyse_btn)
        act_layout.addWidget(self.clear_btn)
        act_layout.addWidget(dash_refresh_btn)
        act_layout.addStretch(1)
        act_layout.addWidget(tm_dash_btn)
        layout.addWidget(action_bar)

        # 8 Core Metric Cards (4x2 grid) with metric definition tooltips
        grid = QGridLayout()
        grid.setSpacing(10)
        self.card_total = MetricCard(
            "Total Physical RAM", "-- GB", "Installed hardware capacity",
            "Total usable physical memory reported by Win32 GlobalMemoryStatusEx.",
        )
        self.card_used = MetricCard(
            "Used RAM", "-- GB", "Physical Total - Available",
            "Physical RAM currently occupied (PhysicalTotal - PhysicalAvailable).",
        )
        self.card_avail = MetricCard(
            "Available RAM", "-- GB", "Free + reclaimable standby",
            "Memory immediately available for allocation without paging to disk.",
        )
        self.card_cpu = MetricCard(
            "CPU Utilization", "-- %", "System processor load",
            "Aggregate processor utilization across all logical CPU cores.",
        )
        self.card_commit = MetricCard(
            "Commit Usage", "-- GB", "Commit Total / Limit",
            "Virtual memory committed by processes relative to Physical RAM + Pagefile commit limit.",
        )
        self.card_pagefile = MetricCard(
            "Pagefile Usage", "-- %", "Paging file utilization",
            "Current pagefile backing usage. Shows N/A if counters are unavailable.",
        )
        self.card_procs = MetricCard(
            "Active Processes", "--", "Running OS processes",
            "Total active processes reported by Windows performance info.",
        )
        self.card_uptime = MetricCard(
            "System Uptime", "--", "Time since last Windows boot",
            "Elapsed time since the last system startup.",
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
        gauge_card.setFixedWidth(250)
        g_layout = QVBoxLayout(gauge_card)
        g_layout.setContentsMargins(14, 12, 14, 12)
        g_layout.setSpacing(6)
        g_title = QLabel("MEMORY UTILIZATION")
        g_title.setObjectName("CardTitle")
        self.util_ring = UtilizationRing()
        self.cache_summary_label = QLabel("System Cache: -- GB")
        self.cache_summary_label.setObjectName("MutedText")
        self.cache_summary_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.app_counts_label = QLabel("User Apps: --  |  Background: --")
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
        t_layout.setContentsMargins(14, 12, 14, 12)
        t_hdr = QHBoxLayout()
        t_title = QLabel("TOP MEMORY APPLICATIONS")
        t_title.setObjectName("CardTitle")
        view_apps_btn = QPushButton("Open Applications")
        view_apps_btn.clicked.connect(lambda: self._switch_page(1))
        view_pm_btn = QPushButton("Process Manager")
        view_pm_btn.clicked.connect(lambda: self._switch_page(3))
        t_hdr.addWidget(t_title)
        t_hdr.addStretch(1)
        t_hdr.addWidget(view_apps_btn)
        t_hdr.addWidget(view_pm_btn)
        t_layout.addLayout(t_hdr)

        self.dash_top_table = QTableWidget(0, 5)
        self.dash_top_table.setHorizontalHeaderLabels(
            ["Application", "Primary PID", "Processes", "Working Set", "Classification"]
        )
        self.dash_top_table.verticalHeader().setVisible(False)
        self.dash_top_table.verticalHeader().setDefaultSectionSize(34)
        self.dash_top_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.dash_top_table.setMinimumHeight(185)
        t_layout.addWidget(self.dash_top_table)

        hw_card = QFrame()
        hw_card.setObjectName("Card")
        hw_card.setFixedWidth(310)
        hw_layout = QVBoxLayout(hw_card)
        hw_layout.setContentsMargins(14, 12, 14, 12)
        hw_title = QLabel("SYSTEM OVERVIEW")
        hw_title.setObjectName("CardTitle")
        self.hw_label = QLabel("Loading system hardware details...")
        self.hw_label.setObjectName("MutedText")
        self.hw_label.setWordWrap(True)
        hw_layout.addWidget(hw_title)
        hw_layout.addWidget(self.hw_label)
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
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)

        filter_row = QHBoxLayout()
        self.app_search = QLineEdit()
        self.app_search.setPlaceholderText("Search running user applications by name, PID, or path...")
        self.app_search.textChanged.connect(self._render_applications_list)

        self.app_sort = QComboBox()
        self.app_sort.addItems(["Sort: RAM (High to Low)", "Sort: Private Memory", "Sort: CPU %", "Sort: Name"])
        self.app_sort.currentIndexChanged.connect(self._render_applications_list)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self._refresh_processes_async)

        filter_row.addWidget(self.app_search, 1)
        filter_row.addWidget(self.app_sort)
        filter_row.addWidget(refresh_btn)
        layout.addLayout(filter_row)

        bulk_card = QFrame()
        bulk_card.setObjectName("Card")
        b_layout = QHBoxLayout(bulk_card)
        b_layout.setContentsMargins(14, 10, 14, 10)
        b_layout.setSpacing(8)

        self.app_sel_summary = QLabel("Selected: 0  |  0.00 GB")
        self.app_sel_summary.setStyleSheet("font-weight: 600;")

        sel_all_btn = QPushButton("Select All Eligible")
        sel_all_btn.clicked.connect(lambda: self._bulk_select_apps(True))
        desel_btn = QPushButton("Deselect All")
        desel_btn.clicked.connect(lambda: self._bulk_select_apps(False))

        trim_sel_apps_btn = QPushButton("Trim Selected")
        trim_sel_apps_btn.clicked.connect(self._trim_selected_user_apps)

        clear_sel_btn = QPushButton("Close Selected Apps")
        clear_sel_btn.setObjectName("WarningButton")
        clear_sel_btn.clicked.connect(self._close_selected_user_apps)

        term_all_btn = QPushButton("Close All Eligible User Apps")
        term_all_btn.setObjectName("DangerButton")
        term_all_btn.clicked.connect(self._terminate_all_user_apps)

        b_layout.addWidget(self.app_sel_summary, 1)
        b_layout.addWidget(sel_all_btn)
        b_layout.addWidget(desel_btn)
        b_layout.addWidget(trim_sel_apps_btn)
        b_layout.addWidget(clear_sel_btn)
        b_layout.addWidget(term_all_btn)
        layout.addWidget(bulk_card)

        self.app_tabs = QTabWidget()

        self.app_cards_container = QWidget()
        self.app_cards_container.setObjectName("ScrollContent")
        self.app_cards_layout = QVBoxLayout(self.app_cards_container)
        self.app_cards_layout.setContentsMargins(4, 4, 4, 4)
        self.app_cards_layout.setSpacing(8)
        self.app_cards_layout.addStretch(1)

        scroll = QScrollArea()
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.viewport().setAutoFillBackground(False)
        scroll.setWidgetResizable(True)
        scroll.setWidget(self.app_cards_container)
        self.app_tabs.addTab(scroll, "Application Cards")

        self.app_table = QTableWidget(0, 8)
        self.app_table.setHorizontalHeaderLabels(
            ["Application", "PID", "RAM (MB)", "Private (MB)", "CPU %", "Status", "Processes", "Actions"]
        )
        self.app_table.setAlternatingRowColors(True)
        self.app_table.verticalHeader().setVisible(False)
        self.app_table.verticalHeader().setDefaultSectionSize(40)
        self.app_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.app_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        hv = self.app_table.horizontalHeader()
        for c in range(7):
            hv.setSectionResizeMode(c, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hv.setSectionResizeMode(7, QHeaderView.ResizeMode.ResizeToContents)
        self.app_tabs.addTab(self.app_table, "Table View")

        layout.addWidget(self.app_tabs, 1)
        return page

    # ------------------------------------------------------------------
    # Page 2: Background Applications
    # ------------------------------------------------------------------
    def _build_background_apps_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)

        filter_row = QHBoxLayout()
        self.bg_search = QLineEdit()
        self.bg_search.setPlaceholderText("Search background apps, services, publishers, paths...")
        self.bg_search.textChanged.connect(self._render_background_views)

        self.bg_class_filter = QComboBox()
        self.bg_class_filter.addItems(
            [
                "All Background & System",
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
        self.bg_sort.addItems(["Sort: RAM (High to Low)", "Sort: CPU %", "Sort: Application Name"])
        self.bg_sort.currentIndexChanged.connect(self._render_background_views)

        self.bg_group_chk = QCheckBox("Group by Application")
        self.bg_group_chk.setChecked(True)
        self.bg_group_chk.toggled.connect(self._render_background_views)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self._refresh_processes_async)

        filter_row.addWidget(self.bg_search, 1)
        filter_row.addWidget(self.bg_class_filter)
        filter_row.addWidget(self.bg_sort)
        filter_row.addWidget(self.bg_group_chk)
        filter_row.addWidget(refresh_btn)
        layout.addLayout(filter_row)

        bulk_card = QFrame()
        bulk_card.setObjectName("Card")
        b_layout = QHBoxLayout(bulk_card)
        b_layout.setContentsMargins(14, 10, 14, 10)
        b_layout.setSpacing(8)

        self.bg_sel_summary = QLabel("Selected: 0  |  Combined working set: 0.00 GB")
        self.bg_sel_summary.setStyleSheet("font-weight: 600;")

        sel_all_btn = QPushButton("Select All Eligible")
        sel_all_btn.clicked.connect(lambda: self._bulk_select_bg(True))
        desel_btn = QPushButton("Deselect All")
        desel_btn.clicked.connect(lambda: self._bulk_select_bg(False))

        trim_bg_btn = QPushButton("Trim Selected Memory")
        trim_bg_btn.setObjectName("PrimaryButton")
        trim_bg_btn.clicked.connect(self._trim_selected_background_apps)

        clear_bg_btn = QPushButton("Close Selected Apps")
        clear_bg_btn.setObjectName("WarningButton")
        clear_bg_btn.clicked.connect(self._close_selected_background_apps)

        close_all_user_btn = QPushButton("Close All Eligible User Apps")
        close_all_user_btn.setObjectName("DangerButton")
        close_all_user_btn.clicked.connect(self._terminate_all_user_apps)

        b_layout.addWidget(self.bg_sel_summary, 1)
        b_layout.addWidget(sel_all_btn)
        b_layout.addWidget(desel_btn)
        b_layout.addWidget(trim_bg_btn)
        b_layout.addWidget(clear_bg_btn)
        b_layout.addWidget(close_all_user_btn)
        layout.addWidget(bulk_card)

        self.bg_tabs = QTabWidget()

        self.bg_cards_container = QWidget()
        self.bg_cards_container.setObjectName("ScrollContent")
        self.bg_cards_layout = QVBoxLayout(self.bg_cards_container)
        self.bg_cards_layout.setContentsMargins(4, 4, 4, 4)
        self.bg_cards_layout.setSpacing(8)
        self.bg_cards_layout.addStretch(1)

        cards_scroll = QScrollArea()
        cards_scroll.setFrameShape(QFrame.Shape.NoFrame)
        cards_scroll.viewport().setAutoFillBackground(False)
        cards_scroll.setWidgetResizable(True)
        cards_scroll.setWidget(self.bg_cards_container)
        self.bg_tabs.addTab(cards_scroll, "Card View")

        self.bg_table = QTableWidget(0, 8)
        self.bg_table.setHorizontalHeaderLabels(
            ["Application", "Process", "PID", "Processes", "RAM (MB)", "CPU %", "Classification", "Safety Status"]
        )
        self.bg_table.setAlternatingRowColors(True)
        self.bg_table.verticalHeader().setVisible(False)
        self.bg_table.verticalHeader().setDefaultSectionSize(34)
        self.bg_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.bg_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.bg_table.doubleClicked.connect(self._inspect_bg_table_row)
        self.bg_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.bg_tabs.addTab(self.bg_table, "Table View")

        layout.addWidget(self.bg_tabs, 1)
        return page

    # ------------------------------------------------------------------
    # Page 3: Process Manager
    # ------------------------------------------------------------------
    def _build_processes_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)

        controls = QHBoxLayout()
        self.proc_search = QLineEdit()
        self.proc_search.setPlaceholderText("Search process name, PID, publisher, classification, or path...")
        self.proc_search.textChanged.connect(self._filter_process_table)

        self.proc_class_filter = QComboBox()
        self.proc_class_filter.addItems(["All Classifications", *CLASSIFICATIONS])
        self.proc_class_filter.currentIndexChanged.connect(self._filter_process_table)

        self.proc_sort_combo = QComboBox()
        self.proc_sort_combo.addItems(
            ["Sort: Working Set (RAM)", "Sort: Private Memory", "Sort: CPU %", "Sort: Name"]
        )
        self.proc_sort_combo.currentIndexChanged.connect(self._filter_process_table)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self._refresh_processes_async)

        inspect_btn = QPushButton("View Details")
        inspect_btn.setObjectName("PrimaryButton")
        inspect_btn.clicked.connect(self._inspect_selected_process)

        term_btn = QPushButton("Close Selected")
        term_btn.setObjectName("WarningButton")
        term_btn.clicked.connect(self._terminate_selected_processes)

        controls.addWidget(self.proc_search, 1)
        controls.addWidget(self.proc_class_filter)
        controls.addWidget(self.proc_sort_combo)
        controls.addWidget(refresh_btn)
        controls.addWidget(inspect_btn)
        controls.addWidget(term_btn)
        layout.addLayout(controls)

        self.proc_diag_label = QLabel("Loading processes...")
        self.proc_diag_label.setObjectName("MutedText")
        layout.addWidget(self.proc_diag_label)

        self.proc_table = QTableWidget(0, 12)
        self.proc_table.setHorizontalHeaderLabels(
            [
                "Process Name",
                "PID",
                "PPID",
                "CPU %",
                "Working Set (MB)",
                "Private (MB)",
                "Threads",
                "Publisher",
                "Status",
                "Classification",
                "Safety Status",
                "Executable Path",
            ]
        )
        self.proc_table.setAlternatingRowColors(True)
        self.proc_table.verticalHeader().setVisible(False)
        self.proc_table.verticalHeader().setDefaultSectionSize(34)
        self.proc_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.proc_table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        self.proc_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.proc_table.doubleClicked.connect(self._inspect_selected_process)
        hv = self.proc_table.horizontalHeader()
        for col in (0, 1, 2, 3, 4, 5, 6, 8, 9, 10):
            hv.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(7, QHeaderView.ResizeMode.Interactive)
        self.proc_table.setColumnWidth(7, 130)
        hv.setSectionResizeMode(11, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.proc_table, 1)
        return page

    # ------------------------------------------------------------------
    # Page 4: Memory Analysis
    # ------------------------------------------------------------------
    def _build_analysis_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        hdr = QHBoxLayout()
        self.analysis_status_lbl = QLabel("Click Analyse Memory to inspect live memory pressure and multi-sample trends.")
        self.analysis_status_lbl.setObjectName("SectionTitle")
        run_btn = QPushButton("Run Analysis Now")
        run_btn.setObjectName("PrimaryButton")
        run_btn.clicked.connect(self.run_analysis_action)
        hdr.addWidget(self.analysis_status_lbl, 1)
        hdr.addWidget(run_btn)
        layout.addLayout(hdr)

        findings_lbl = QLabel("DIAGNOSTIC FINDINGS & EVIDENCE-RANKED RECOMMENDATIONS")
        findings_lbl.setObjectName("CardTitle")
        layout.addWidget(findings_lbl)

        self.findings_table = QTableWidget(0, 6)
        self.findings_table.setHorizontalHeaderLabels(
            ["Severity", "Finding & Explanation", "Affected Process", "Supporting Evidence", "Suggested Action", "Confidence"]
        )
        self.findings_table.setAlternatingRowColors(True)
        self.findings_table.verticalHeader().setVisible(False)
        self.findings_table.setWordWrap(True)
        hv = self.findings_table.horizontalHeader()
        hv.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hv.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        hv.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        hv.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.findings_table, 1)

        cand_lbl = QLabel("INVESTIGATION PRIORITY RANKING (Score = 0.4M + 0.3G + 0.2P + 0.1B)")
        cand_lbl.setObjectName("CardTitle")
        layout.addWidget(cand_lbl)

        self.scored_table = QTableWidget(0, 7)
        self.scored_table.setHorizontalHeaderLabels(
            ["Score", "Process", "PID", "Working Set", "Private/USS", "Observed Growth", "Classification"]
        )
        self.scored_table.setAlternatingRowColors(True)
        self.scored_table.verticalHeader().setVisible(False)
        self.scored_table.verticalHeader().setDefaultSectionSize(34)
        self.scored_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.scored_table, 1)
        return page

    # ------------------------------------------------------------------
    # Page 5: Startup Manager
    # ------------------------------------------------------------------
    def _build_startup_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)

        filter_row = QHBoxLayout()
        self.startup_search = QLineEdit()
        self.startup_search.setPlaceholderText("Search startup entries by name, publisher, or path...")
        self.startup_search.textChanged.connect(self._render_startup_table)

        self.startup_filter = QComboBox()
        self.startup_filter.addItems(["All Entries", "Enabled Only", "Disabled Only"])
        self.startup_filter.currentIndexChanged.connect(self._render_startup_table)

        self.startup_sort = QComboBox()
        self.startup_sort.addItems(["Sort: Name", "Sort: Status", "Sort: Publisher", "Sort: Location"])
        self.startup_sort.currentIndexChanged.connect(self._render_startup_table)

        filter_row.addWidget(self.startup_search, 1)
        filter_row.addWidget(self.startup_filter)
        filter_row.addWidget(self.startup_sort)
        layout.addLayout(filter_row)

        top_row = QHBoxLayout()
        self.startup_summary_lbl = QLabel("Enumerating Windows startup entries...")
        self.startup_summary_lbl.setObjectName("SectionTitle")

        analyse_btn = QPushButton("Analyse Impact")
        analyse_btn.clicked.connect(self._analyse_startup_impact)

        open_loc_btn = QPushButton("Open File Location")
        open_loc_btn.clicked.connect(self._open_selected_startup_location)

        win_startup_btn = QPushButton("Open Startup Settings")
        win_startup_btn.clicked.connect(lambda: self._launch_win_tool("startup_apps"))

        disable_btn = QPushButton("Disable Entry")
        disable_btn.setObjectName("WarningButton")
        disable_btn.clicked.connect(self._disable_selected_startup)

        enable_btn = QPushButton("Enable Entry")
        enable_btn.clicked.connect(self._enable_selected_startup)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.setObjectName("PrimaryButton")
        refresh_btn.clicked.connect(self._refresh_startup_async)

        top_row.addWidget(self.startup_summary_lbl, 1)
        top_row.addWidget(analyse_btn)
        top_row.addWidget(open_loc_btn)
        top_row.addWidget(win_startup_btn)
        top_row.addWidget(disable_btn)
        top_row.addWidget(enable_btn)
        top_row.addWidget(refresh_btn)
        layout.addLayout(top_row)

        self.startup_table = QTableWidget(0, 6)
        self.startup_table.setHorizontalHeaderLabels(
            ["Application", "Publisher", "Status", "Startup Location", "Executable Path", "Startup Command"]
        )
        self.startup_table.setAlternatingRowColors(True)
        self.startup_table.verticalHeader().setVisible(False)
        self.startup_table.verticalHeader().setDefaultSectionSize(34)
        self.startup_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.startup_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        st_hv = self.startup_table.horizontalHeader()
        st_hv.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        st_hv.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        st_hv.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        st_hv.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        st_hv.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        st_hv.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.startup_table, 1)
        return page

    # ------------------------------------------------------------------
    # Page 6: Virtual Memory
    # ------------------------------------------------------------------
    def _build_virtual_ram_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        top_cards = QGridLayout()
        top_cards.setSpacing(10)
        self.vm_commit_card = MetricCard("Commit Charge / Limit", "-- / -- GB", "Commit percentage")
        self.vm_peak_card = MetricCard("Commit Peak", "-- GB", "Kernel memory pools")
        self.vm_pf_card = MetricCard("Pagefile Allocated", "-- MB", "Current & peak usage")
        self.vm_pf_mode_card = MetricCard("Pagefile Mode", "--", "Memory pressure level")
        top_cards.addWidget(self.vm_commit_card, 0, 0)
        top_cards.addWidget(self.vm_peak_card, 0, 1)
        top_cards.addWidget(self.vm_pf_card, 0, 2)
        top_cards.addWidget(self.vm_pf_mode_card, 0, 3)
        layout.addLayout(top_cards)

        info_banner = QFrame()
        info_banner.setObjectName("AlertBanner")
        info_banner.setProperty("severity", "info")
        ib_l = QVBoxLayout(info_banner)
        ib_l.setContentsMargins(14, 10, 14, 10)
        ib_txt = QLabel(
            "Physical RAM vs. Virtual Memory: Physical RAM holds active resident pages, while Windows Virtual Memory "
            "provides each process with private virtual address space backed by RAM and the disk pagefile. "
            "RamRevive never silently modifies or disables the pagefile."
        )
        ib_txt.setWordWrap(True)
        ib_l.addWidget(ib_txt)
        layout.addWidget(info_banner)

        self.vm_empty_lbl = QLabel("")
        self.vm_empty_lbl.setObjectName("MutedText")
        self.vm_empty_lbl.setVisible(False)
        self.vm_empty_lbl.setWordWrap(True)
        layout.addWidget(self.vm_empty_lbl)

        self.vm_table = QTableWidget(0, 6)
        self.vm_table.setHorizontalHeaderLabels(
            ["Pagefile Location", "Allocated (MB)", "Current Usage (MB)", "Peak Usage (MB)", "Usage %", "Configured Min/Max (MB)"]
        )
        self.vm_table.setAlternatingRowColors(True)
        self.vm_table.verticalHeader().setVisible(False)
        self.vm_table.verticalHeader().setDefaultSectionSize(34)
        self.vm_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.vm_table, 1)

        tools_card = QFrame()
        tools_card.setObjectName("Card")
        tc_layout = QVBoxLayout(tools_card)
        tc_layout.setContentsMargins(14, 12, 14, 12)
        tc_title = QLabel("WINDOWS VIRTUAL MEMORY & DIAGNOSTIC TOOLS")
        tc_title.setObjectName("CardTitle")
        tc_layout.addWidget(tc_title)

        btn_row = QHBoxLayout()
        vm_refresh_btn = QPushButton("Refresh Virtual Memory")
        vm_refresh_btn.clicked.connect(self._refresh_virtual_memory_async)

        vm_sys_btn = QPushButton("Open Windows Virtual Memory Settings")
        vm_sys_btn.setObjectName("PrimaryButton")
        vm_sys_btn.clicked.connect(lambda: self._launch_win_tool("virtual_memory"))

        tm_btn = QPushButton("Task Manager")
        tm_btn.clicked.connect(lambda: self._launch_win_tool("taskmgr"))

        rm_btn = QPushButton("Resource Monitor")
        rm_btn.clicked.connect(lambda: self._launch_win_tool("resmon"))

        dism_btn = QPushButton("DISM /CheckHealth (Admin)")
        dism_btn.clicked.connect(self._run_dism_check_action)

        btn_row.addWidget(vm_refresh_btn)
        btn_row.addWidget(vm_sys_btn)
        btn_row.addWidget(tm_btn)
        btn_row.addWidget(rm_btn)
        btn_row.addWidget(dism_btn)
        tc_layout.addLayout(btn_row)
        layout.addWidget(tools_card)
        return page

    # ------------------------------------------------------------------
    # Page 7: Performance History
    # ------------------------------------------------------------------
    def _build_history_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)

        top_bar = QHBoxLayout()
        self.hist_range_combo = QComboBox()
        self.hist_range_combo.addItems(["Last 1 Hour", "Last 6 Hours", "Last 24 Hours", "Last 7 Days"])
        self.hist_range_combo.setCurrentIndex(2)
        self.hist_range_combo.currentIndexChanged.connect(self._refresh_history_views)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self._refresh_history_views)

        export_mem_btn = QPushButton("Export Memory CSV")
        export_mem_btn.setObjectName("PrimaryButton")
        export_mem_btn.clicked.connect(lambda: self._export_csv("memory_history"))

        export_opt_btn = QPushButton("Export Optimization CSV")
        export_opt_btn.clicked.connect(lambda: self._export_csv("optimization_history"))

        clear_hist_btn = QPushButton("Clear History")
        clear_hist_btn.setObjectName("DangerButton")
        clear_hist_btn.clicked.connect(self._confirm_clear_history)

        top_bar.addWidget(self.hist_range_combo)
        top_bar.addWidget(refresh_btn)
        top_bar.addStretch(1)
        top_bar.addWidget(export_mem_btn)
        top_bar.addWidget(export_opt_btn)
        top_bar.addWidget(clear_hist_btn)
        layout.addLayout(top_bar)

        self.hist_empty_lbl = QLabel("No telemetry samples recorded yet. Keep monitoring active to record history.")
        self.hist_empty_lbl.setObjectName("MutedText")
        self.hist_empty_lbl.setVisible(False)
        layout.addWidget(self.hist_empty_lbl)

        self.hist_plot = pg.PlotWidget()
        self.hist_plot.setMinimumHeight(190)
        self.hist_plot.setYRange(0, 100, padding=0.05)
        self.hist_plot.showGrid(x=True, y=True, alpha=0.25)
        self.hist_plot.setLabel("left", "Percent (%)")
        self.hist_plot.setLabel("bottom", "Recorded Samples")
        self.hist_ram_curve = self.hist_plot.plot(pen=pg.mkPen("#00A8FF", width=2.2))
        self.hist_cpu_curve = self.hist_plot.plot(pen=pg.mkPen("#00E676", width=1.8))
        layout.addWidget(self.hist_plot)

        tabs = QTabWidget()
        self.opt_log_table = QTableWidget(0, 7)
        self.opt_log_table.setHorizontalHeaderLabels(
            ["Timestamp", "Operation", "Process / App", "Success", "Before (MB)", "After (MB)", "Details"]
        )
        self.opt_log_table.verticalHeader().setVisible(False)
        self.opt_log_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)

        self.analysis_hist_table = QTableWidget(0, 5)
        self.analysis_hist_table.setHorizontalHeaderLabels(
            ["Timestamp", "Health Status", "Findings", "Top Consumer", "Summary"]
        )
        self.analysis_hist_table.verticalHeader().setVisible(False)
        self.analysis_hist_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)

        self.startup_log_table = QTableWidget(0, 6)
        self.startup_log_table.setHorizontalHeaderLabels(
            ["Timestamp", "Entry Name", "Scope", "Action", "Success", "Details"]
        )
        self.startup_log_table.verticalHeader().setVisible(False)
        self.startup_log_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)

        self.daily_summary_table = QTableWidget(0, 6)
        self.daily_summary_table.setHorizontalHeaderLabels(
            ["Date", "Samples", "Avg RAM %", "Peak RAM %", "Avg Available (GB)", "Avg CPU %"]
        )
        self.daily_summary_table.verticalHeader().setVisible(False)
        self.daily_summary_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)

        self.mem_samples_table = QTableWidget(0, 7)
        self.mem_samples_table.setHorizontalHeaderLabels(
            ["Timestamp", "RAM Used (GB)", "Available (GB)", "RAM %", "Commit (GB)", "PageFile (GB)", "CPU %"]
        )
        self.mem_samples_table.verticalHeader().setVisible(False)
        self.mem_samples_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)

        tabs.addTab(self.opt_log_table, "Optimizer / Process Logs")
        tabs.addTab(self.analysis_hist_table, "Analysis History")
        tabs.addTab(self.startup_log_table, "Startup Changes")
        tabs.addTab(self.daily_summary_table, "Daily Summaries")
        tabs.addTab(self.mem_samples_table, "RAM / CPU Samples")
        layout.addWidget(tabs, 1)
        return page

    # ------------------------------------------------------------------
    # Page 8: Settings (5 Logical Sections)
    # ------------------------------------------------------------------
    def _build_settings_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        cfg = self.config_manager.config

        # 1. Appearance Section
        app_card = QFrame()
        app_card.setObjectName("Card")
        app_form = QFormLayout(app_card)
        app_form.setContentsMargins(18, 14, 18, 14)
        app_form.setSpacing(10)
        app_hdr = QLabel("APPEARANCE")
        app_hdr.setObjectName("CardTitle")
        app_form.addRow(app_hdr)

        self.set_theme_combo = QComboBox()
        self.set_theme_combo.addItems(["dark", "light", "system"])
        self.set_theme_combo.setCurrentText(cfg.get("theme", "dark"))

        self.set_accent_combo = QComboBox()
        self.set_accent_combo.addItems(["#00A8FF (Electric Blue)", "#00E5FF (Cyan)", "#3B82F6 (Fluent Blue)", "#10B981 (Emerald)"])
        cur_acc = str(cfg.get("accent_color", "#00A8FF")).upper()
        for i in range(self.set_accent_combo.count()):
            if self.set_accent_combo.itemText(i).upper().startswith(cur_acc):
                self.set_accent_combo.setCurrentIndex(i)
                break

        self.set_scale_spin = QSpinBox()
        self.set_scale_spin.setRange(90, 125)
        self.set_scale_spin.setValue(int(cfg.get("ui_scale", 100)))
        self.set_scale_spin.setSuffix(" %")

        app_form.addRow("Theme Mode:", self.set_theme_combo)
        app_form.addRow("Accent Color:", self.set_accent_combo)
        app_form.addRow("UI Font Scaling:", self.set_scale_spin)
        layout.addWidget(app_card)

        # 2. Monitoring Section
        mon_card = QFrame()
        mon_card.setObjectName("Card")
        mon_form = QFormLayout(mon_card)
        mon_form.setContentsMargins(18, 14, 18, 14)
        mon_form.setSpacing(10)
        mon_hdr = QLabel("MONITORING")
        mon_hdr.setObjectName("CardTitle")
        mon_form.addRow(mon_hdr)

        self.set_interval_spin = QSpinBox()
        self.set_interval_spin.setRange(1, 30)
        self.set_interval_spin.setValue(int(cfg.get("refresh_interval", 2)))
        self.set_interval_spin.setSuffix(" sec")

        self.set_warn_spin = QSpinBox()
        self.set_warn_spin.setRange(50, 95)
        self.set_warn_spin.setValue(int(cfg.get("memory_warning_threshold", 80)))
        self.set_warn_spin.setSuffix(" %")

        self.set_crit_spin = QSpinBox()
        self.set_crit_spin.setRange(60, 99)
        self.set_crit_spin.setValue(int(cfg.get("memory_critical_threshold", 90)))
        self.set_crit_spin.setSuffix(" %")

        self.set_auto_mon_chk = QCheckBox("Auto-start monitoring when RamRevive launches")
        self.set_auto_mon_chk.setChecked(bool(cfg.get("auto_monitoring", True)))

        self.set_notif_chk = QCheckBox("Enable system tray alerts for sustained memory pressure")
        self.set_notif_chk.setChecked(bool(cfg.get("enable_notifications", True)))

        self.set_tray_chk = QCheckBox("Minimize to system tray when closing window")
        self.set_tray_chk.setChecked(bool(cfg.get("minimize_to_tray", False)))

        self.set_startup_chk = QCheckBox("Launch RamRevive automatically on Windows sign-in")
        self.set_startup_chk.setChecked(bool(cfg.get("launch_on_startup", False)))

        mon_form.addRow("Sampling Interval:", self.set_interval_spin)
        mon_form.addRow("Warning Threshold:", self.set_warn_spin)
        mon_form.addRow("Critical Threshold:", self.set_crit_spin)
        mon_form.addRow("", self.set_auto_mon_chk)
        mon_form.addRow("", self.set_notif_chk)
        mon_form.addRow("", self.set_tray_chk)
        mon_form.addRow("", self.set_startup_chk)
        layout.addWidget(mon_card)

        # 3. Optimization & Safety Section
        opt_card = QFrame()
        opt_card.setObjectName("Card")
        opt_layout = QVBoxLayout(opt_card)
        opt_layout.setContentsMargins(18, 14, 18, 14)
        opt_layout.setSpacing(8)
        opt_hdr = QLabel("OPTIMIZATION & SAFETY")
        opt_hdr.setObjectName("CardTitle")
        opt_layout.addWidget(opt_hdr)

        self.set_confirm_chk = QCheckBox("Always require explicit confirmation before trimming or closing processes")
        self.set_confirm_chk.setChecked(bool(cfg.get("confirm_before_cleanup", True)))
        opt_layout.addWidget(self.set_confirm_chk)

        prot_lbl = QLabel("Protected Applications (one executable name per line):")
        prot_lbl.setObjectName("MutedText")
        opt_layout.addWidget(prot_lbl)

        self.set_protected_edit = QPlainTextEdit()
        self.set_protected_edit.setFixedHeight(110)
        self.set_protected_edit.setPlainText("\n".join(cfg.get("protected_processes", [])))
        opt_layout.addWidget(self.set_protected_edit)
        layout.addWidget(opt_card)

        # 4. History Section
        hist_card = QFrame()
        hist_card.setObjectName("Card")
        hist_form = QFormLayout(hist_card)
        hist_form.setContentsMargins(18, 14, 18, 14)
        hist_form.setSpacing(10)
        hist_hdr = QLabel("HISTORY & TELEMETRY RETENTION")
        hist_hdr.setObjectName("CardTitle")
        hist_form.addRow(hist_hdr)

        self.set_history_chk = QCheckBox("Persist periodic memory, process, and optimization history to SQLite")
        self.set_history_chk.setChecked(bool(cfg.get("enable_history", True)))

        self.set_retention_spin = QSpinBox()
        self.set_retention_spin.setRange(7, 365)
        self.set_retention_spin.setValue(int(cfg.get("history_retention_days", 90)))
        self.set_retention_spin.setSuffix(" days")

        hist_btn_row = QHBoxLayout()
        export_btn = QPushButton("Export History CSV")
        export_btn.clicked.connect(lambda: self._export_csv("memory_history"))
        clear_btn = QPushButton("Clear History")
        clear_btn.setObjectName("DangerButton")
        clear_btn.clicked.connect(self._confirm_clear_history)
        hist_btn_row.addWidget(export_btn)
        hist_btn_row.addWidget(clear_btn)
        hist_btn_row.addStretch(1)

        hist_form.addRow("", self.set_history_chk)
        hist_form.addRow("Retention Duration:", self.set_retention_spin)
        hist_form.addRow("History Data:", hist_btn_row)
        layout.addWidget(hist_card)

        # 5. Application & Actions Section
        about_card = QFrame()
        about_card.setObjectName("Card")
        about_layout = QHBoxLayout(about_card)
        about_layout.setContentsMargins(18, 14, 18, 14)
        about_layout.setSpacing(10)

        ver = cfg.get("app_version", "1.2.0")
        about_lbl = QLabel(f"RamRevive v{ver}  —  Smarter Memory. Faster Performance.")
        about_lbl.setObjectName("MutedText")

        about_btn = QPushButton("About")
        about_btn.clicked.connect(self._show_about_dialog)

        open_logs_btn = QPushButton("Open Log Folder")
        open_logs_btn.clicked.connect(self._open_log_folder)

        reset_btn = QPushButton("Reset Preferences")
        reset_btn.clicked.connect(self._reset_preferences)

        save_btn = QPushButton("Save Settings")
        save_btn.setObjectName("PrimaryButton")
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
        exit_act = QAction("Exit RamRevive", self)
        exit_act.triggered.connect(self._quit_application)

        menu.addAction(show_act)
        menu.addAction(start_act)
        menu.addAction(stop_act)
        menu.addAction(analyse_act)
        menu.addSeparator()
        menu.addAction(exit_act)

        self.tray_icon.setContextMenu(menu)
        self.tray_icon.activated.connect(self._on_tray_activated)
        self.tray_icon.setToolTip("RamRevive — Smarter Memory. Faster Performance.")
        self.tray_icon.show()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason == QSystemTrayIcon.ActivationReason.DoubleClick:
            self._restore_from_tray()

    def _restore_from_tray(self) -> None:
        self.showNormal()
        self.activateWindow()
        self.raise_()

    # ------------------------------------------------------------------
    # Navigation, Theme & Topbar Actions
    # ------------------------------------------------------------------
    def _switch_page(self, index: int) -> None:
        title, desc = self.PAGE_META[index]
        self.pages.setCurrentIndex(index)
        self.page_heading.setText(title)
        self.page_subtitle.setText(desc)
        for i, btn in enumerate(self.nav_buttons):
            btn.setChecked(i == index)
        if index in (1, 2, 3):
            self._refresh_processes_async()
        elif index == 5:
            self._refresh_startup_async()
        elif index == 6:
            self._refresh_virtual_memory_async()
        elif index == 7:
            self._refresh_history_views()

    def _apply_theme(
        self, theme: str, accent_override: str | None = None, ui_scale: int = 100
    ) -> None:
        accent = accent_override or self.config_manager.config.get("accent_color", "#00A8FF")
        self.setStyleSheet(get_stylesheet(theme, accent_override=accent, ui_scale=ui_scale))
        self.live_chart.apply_theme(theme)
        self.util_ring.set_theme(theme)
        p = get_palette(theme, accent_override=accent)
        self.hist_plot.setBackground(p["chart_bg"])
        axis_pen = pg.mkPen(p["text_secondary"])
        for ax in ("left", "bottom"):
            self.hist_plot.getAxis(ax).setPen(axis_pen)
            self.hist_plot.getAxis(ax).setTextPen(axis_pen)
        self.theme_quick_btn.setText(f"Theme: {str(theme).capitalize()}")

    def _cycle_theme_quick(self) -> None:
        order = ["dark", "light", "system"]
        current = str(self.config_manager.config.get("theme", "dark")).lower()
        next_theme = order[(order.index(current) + 1) % len(order)] if current in order else "dark"
        cfg = dict(self.config_manager.config)
        cfg["theme"] = next_theme
        saved = self.config_manager.save(cfg)
        self.set_theme_combo.setCurrentText(saved["theme"])
        self._apply_theme(
            saved["theme"],
            accent_override=saved.get("accent_color"),
            ui_scale=int(saved.get("ui_scale", 100)),
        )

    def _show_notifications_popup(self) -> None:
        QMessageBox.information(self, "RamRevive Notifications", self._active_alert_text)

    def refresh_all_live(self) -> None:
        self._run_async(get_memory_stats, self._on_stats_received, silent_errors=True)
        self._refresh_processes_async()
        if self.pages.currentIndex() == 5:
            self._refresh_startup_async()
        elif self.pages.currentIndex() == 6:
            self._refresh_virtual_memory_async()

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
        self.monitor_worker.error_occurred.connect(
            lambda msg: logger.warning("Monitor tick warning: %s", msg)
        )
        self.monitor_worker.start()
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.monitor_pill.setText("Monitoring: Active")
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
        self.monitor_pill.setText("Monitoring: Stopped")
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
        worker = TaskWorker(fn, *args, **kwargs)
        worker.finished_with_result.connect(on_success)
        if on_error is not None:
            worker.failed.connect(on_error)
        elif silent_errors:
            worker.failed.connect(lambda err: logger.warning("Background task error: %s", err))
        else:
            worker.failed.connect(lambda err: QMessageBox.warning(self, "RamRevive Error", err))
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
        self._latest_stats = stats
        gb = 1024 ** 3
        total_gb = stats["total"] / gb
        used_gb = stats["used"] / gb
        avail_gb = stats["available"] / gb
        cached_gb = stats["cached"] / gb
        commit_used_gb = stats["commit_used"] / gb
        commit_limit_gb = stats["commit_limit"] / gb

        self.card_total.set_value(f"{total_gb:.1f} GB", "Installed hardware capacity")
        self.card_used.set_value(
            f"{used_gb:.2f} GB", f"{stats['percent']:.1f}% utilization", stats["percent"]
        )
        self.card_avail.set_value(f"{avail_gb:.2f} GB", "Free + reclaimable standby")
        self.card_cpu.set_value(f"{stats['cpu']:.1f}%", "Logical CPU utilization", stats["cpu"])
        self.card_commit.set_value(
            f"{commit_used_gb:.1f} GB",
            f"Limit: {commit_limit_gb:.1f} GB ({stats['commit_percent']:.1f}%)",
            stats["commit_percent"],
        )
        if stats.get("swap_available", True):
            self.card_pagefile.set_value(
                f"{stats['swap_percent']:.1f}%",
                f"{stats['swap_used'] / gb:.2f} / {stats['swap_total'] / gb:.2f} GB",
                stats["swap_percent"],
            )
        else:
            self.card_pagefile.set_value("N/A", "Pagefile counter unavailable", None)
        self.card_procs.set_value(str(stats["process_count"]), "Active OS processes")

        up_sec = int(stats.get("uptime_seconds", 0))
        days, rem = divmod(up_sec, 86400)
        hours, rem = divmod(rem, 3600)
        mins, _ = divmod(rem, 60)
        self.card_uptime.set_value(f"{days}d {hours:02d}h", f"{mins:02d}m since last boot")

        self.util_ring.set_value(stats["percent"])
        self.cache_summary_label.setText(f"System Cache: {cached_gb:.2f} GB")
        self.live_chart.add_sample(stats["percent"], stats["commit_percent"], stats["cpu"])

        cfg = self.config_manager.config
        warn_t = float(cfg.get("memory_warning_threshold", 80))
        crit_t = float(cfg.get("memory_critical_threshold", 90))

        if stats["percent"] >= crit_t:
            self.dash_alert_banner.setProperty("severity", "critical")
            msg = f"Critical RAM utilization ({stats['percent']:.1f}%). Only {avail_gb:.2f} GB physical RAM remains available."
            self.dash_alert_label.setText(msg)
            self.dash_alert_banner.setVisible(True)
            self.notif_btn.setText("Alerts: 1 (Critical)")
            self._active_alert_text = msg
            self._maybe_notify_tray("Critical Memory Pressure", msg)
        elif stats["percent"] >= warn_t:
            self.dash_alert_banner.setProperty("severity", "warning")
            msg = f"Elevated RAM utilization ({stats['percent']:.1f}%). Click Open Memory Analysis for details."
            self.dash_alert_label.setText(msg)
            self.dash_alert_banner.setVisible(True)
            self.notif_btn.setText("Alerts: 1 (Warning)")
            self._active_alert_text = msg
        else:
            self.dash_alert_banner.setVisible(False)
            self.notif_btn.setText("Alerts: 0")
            self._active_alert_text = "No active memory pressure alerts."
        self.dash_alert_banner.style().unpolish(self.dash_alert_banner)
        self.dash_alert_banner.style().polish(self.dash_alert_banner)

    def _maybe_notify_tray(self, title: str, message: str) -> None:
        if not self.config_manager.config.get("enable_notifications", True) or not self.tray_icon:
            return
        now = time.monotonic()
        if now - self._last_alert_time < 120:
            return
        self._last_alert_time = now
        self.tray_icon.showMessage(title, message, QSystemTrayIcon.MessageIcon.Warning, 5000)

    def _on_hw_info_loaded(self, info: dict[str, Any]) -> None:
        dimms = info.get("memory_modules", [])
        dimm_text = (
            "\n".join(
                f"  • {d['slot']}: {d['capacity_gb']} GB @ {d['speed_mhz']} MHz ({d['manufacturer']})"
                for d in dimms
            )
            if dimms
            else "  • Hardware DIMM details unavailable"
        )
        self.hw_label.setText(
            f"OS: {info.get('os_name', 'Windows')} (Build {info.get('os_build', 'N/A')})\n"
            f"Architecture: {info.get('architecture', '')}\n"
            f"CPU: {info.get('cpu_name', '')}\n"
            f"Cores: {info.get('physical_cores', 0)} Physical / {info.get('logical_cores', 0)} Logical\n"
            f"Physical Memory Modules:\n{dimm_text}"
        )

    # ------------------------------------------------------------------
    # Process & Application Refresh
    # ------------------------------------------------------------------
    def _refresh_processes_async(self) -> None:
        if self._process_refresh_running:
            return
        self._process_refresh_running = True

        def _work() -> dict[str, Any]:
            proc_res = self.process_manager.get_process_list(include_full_details=True)
            grouped = self.process_manager.group_applications(proc_res["processes"])
            return {"proc_res": proc_res, "grouped": grouped}

        self._run_async(
            _work,
            self._on_processes_loaded,
            silent_errors=True,
            on_error=self._on_processes_error,
        )

    def _on_processes_error(self, err: str) -> None:
        self._process_refresh_running = False
        self.proc_diag_label.setText(f"Process refresh warning: {err}")

    def _on_processes_loaded(self, payload: dict[str, Any]) -> None:
        self._process_refresh_running = False
        self._update_process_caches(payload["proc_res"], payload["grouped"])

    def _update_process_caches(
        self, proc_res: dict[str, Any], grouped: list[dict[str, Any]] | None = None
    ) -> None:
        self._latest_processes = proc_res.get("processes", [])
        self._grouped_apps = (
            grouped
            if grouped is not None
            else self.process_manager.group_applications(self._latest_processes)
        )
        denied = proc_res.get("access_denied_count", 0)
        total = proc_res.get("total_count", len(self._latest_processes))

        user_app_groups = [g for g in self._grouped_apps if g["classification"] == "User Application"]
        bg_groups = [
            g
            for g in self._grouped_apps
            if g["classification"] in ("Background User Application", "Startup Application")
        ]
        self.app_counts_label.setText(
            f"User Apps: {len(user_app_groups)}  |  Background: {len(bg_groups)}"
        )

        self.proc_diag_label.setText(
            f"Showing {total} accessible processes ({len(self._grouped_apps)} grouped apps)  |  "
            f"{denied} restricted processes skipped (AccessDenied handled safely)"
        )

        top5 = self._grouped_apps[:5]
        self.dash_top_table.setRowCount(len(top5))
        for row, grp in enumerate(top5):
            name_item = QTableWidgetItem(self.icon_cache.get_icon(grp.get("exe")), grp["app_name"])
            self.dash_top_table.setItem(row, 0, name_item)
            self.dash_top_table.setItem(row, 1, QTableWidgetItem(str(grp["primary_pid"])))
            self.dash_top_table.setItem(row, 2, QTableWidgetItem(str(grp["process_count"])))
            self.dash_top_table.setItem(row, 3, QTableWidgetItem(f"{grp['ram_mb']:,.1f} MB"))
            self.dash_top_table.setItem(row, 4, QTableWidgetItem(grp["classification"]))

        self._render_applications_list()
        self._render_background_views()
        self._filter_process_table()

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
                w.setParent(None)
                w.deleteLater()

    def _render_applications_list(self) -> None:
        apps = self._get_filtered_user_apps()
        valid_keys = {g["group_key"] for g in apps}
        self._selected_app_keys &= valid_keys

        # 1. Card View
        self._clear_layout_widgets(self.app_cards_layout)
        if not apps:
            empty = QLabel("No matching running user applications detected.")
            empty.setObjectName("MutedText")
            self.app_cards_layout.insertWidget(0, empty)
        else:
            for idx, grp in enumerate(apps):
                card = AppCardWidget(
                    grp,
                    self.icon_cache,
                    show_details_btn=True,
                    checked=(grp["group_key"] in self._selected_app_keys),
                )
                card.selection_changed.connect(self._on_app_selection_changed)
                card.analyse_requested.connect(self._analyse_single_app_group)
                card.clear_memory_requested.connect(self._clear_memory_single_app)
                card.close_requested.connect(self._close_single_app)
                card.details_requested.connect(self._inspect_app_group_details)
                self.app_cards_layout.insertWidget(idx, card)

        # 2. Table View
        self.app_table.setRowCount(len(apps))
        for row, grp in enumerate(apps):
            item = QTableWidgetItem(self.icon_cache.get_icon(grp.get("exe")), grp["app_name"])
            item.setData(Qt.ItemDataRole.UserRole, grp)
            self.app_table.setItem(row, 0, item)
            self.app_table.setItem(row, 1, QTableWidgetItem(str(grp["primary_pid"])))
            self.app_table.setItem(row, 2, QTableWidgetItem(f"{grp['ram_mb']:,.1f}"))
            self.app_table.setItem(row, 3, QTableWidgetItem(f"{grp['private_mb']:,.1f}"))
            self.app_table.setItem(row, 4, QTableWidgetItem(f"{grp['cpu']:.1f}%"))
            self.app_table.setItem(row, 5, QTableWidgetItem(grp.get("status", "running")))
            self.app_table.setItem(row, 6, QTableWidgetItem(str(grp["process_count"])))

            actions_w = QWidget()
            act_l = QHBoxLayout(actions_w)
            act_l.setContentsMargins(4, 2, 4, 2)
            act_l.setSpacing(4)
            b_ana = QPushButton("Analyse")
            b_ana.clicked.connect(lambda _=False, g=grp: self._analyse_single_app_group(g))
            b_trim = QPushButton("Clear")
            b_trim.setEnabled(bool(grp.get("safe_for_trim", False)))
            b_trim.clicked.connect(lambda _=False, g=grp: self._clear_memory_single_app(g))
            b_cls = QPushButton("Close")
            b_cls.setObjectName("WarningButton")
            b_cls.setEnabled(bool(grp.get("safe_for_close", False)))
            b_cls.clicked.connect(lambda _=False, g=grp: self._close_single_app(g))
            b_det = QPushButton("Details")
            b_det.clicked.connect(lambda _=False, g=grp: self._inspect_app_group_details(g))
            act_l.addWidget(b_ana)
            act_l.addWidget(b_trim)
            act_l.addWidget(b_cls)
            act_l.addWidget(b_det)
            self.app_table.setCellWidget(row, 7, actions_w)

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
            f"Selected: {len(selected)}  |  {total_mb / 1024.0:.2f} GB ({total_mb:,.1f} MB)"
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
            QMessageBox.information(self, "RamRevive", "An optimization task is already running.")
            return
        selected = [
            g
            for g in self._get_filtered_user_apps()
            if g["group_key"] in self._selected_app_keys and g.get("safe_for_trim")
        ]
        if not selected:
            QMessageBox.information(self, "RamRevive", "Select at least one eligible application to trim.")
            return
        if self.config_manager.config.get("confirm_before_cleanup", True):
            total_mb = sum(float(g["ram_mb"]) for g in selected)
            confirm = QMessageBox.question(
                self,
                "Confirm Working-Set Trim",
                f"Request working-set trimming on {len(selected)} selected application(s) "
                f"(combined working set: {total_mb:,.1f} MB)?\n\n"
                "Applications will remain running; Windows may reload trimmed pages as needed.",
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return
        self._cleanup_in_progress = True
        self._run_async(self.optimizer.trim_application_groups, self._on_optimization_executed, selected)

    def _close_selected_user_apps(self) -> None:
        if self._cleanup_in_progress:
            QMessageBox.information(self, "RamRevive", "An optimization/cleanup task is already running.")
            return
        selected = [
            g
            for g in self._get_filtered_user_apps()
            if g["group_key"] in self._selected_app_keys and g.get("safe_for_bulk_close")
        ]
        if not selected:
            QMessageBox.information(self, "RamRevive", "Select at least one eligible user application.")
            return

        dlg = BulkCloseConfirmationDialog(
            "Confirm Close Selected User Applications",
            selected,
            "Protected Windows processes, services, security apps, unknown processes, and RamRevive are excluded.",
            self,
        )
        if dlg.exec() == BulkCloseConfirmationDialog.DialogCode.Accepted:
            self._execute_bulk_close(selected, bulk=True)

    def _terminate_all_user_apps(self) -> None:
        if self._cleanup_in_progress:
            QMessageBox.information(self, "RamRevive", "An optimization/cleanup task is already running.")
            return
        eligible = [
            g
            for g in self._grouped_apps
            if g["classification"] == "User Application"
            and g.get("safe_for_bulk_close")
            and not g.get("protected")
        ]
        if not eligible:
            QMessageBox.information(self, "RamRevive", "No eligible user applications are currently running.")
            return

        dlg = BulkCloseConfirmationDialog(
            "Close All Eligible User Applications",
            eligible,
            "Excluded: Protected processes, Windows services, critical system processes, security software, unknown processes, and RamRevive itself.",
            self,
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
        items = self._get_filtered_background_items()
        valid_keys = {g["group_key"] for g in items}
        self._selected_bg_keys &= valid_keys

        self._clear_layout_widgets(self.bg_cards_layout)
        card_items = items[:80]
        if not card_items:
            empty = QLabel("No matching background applications or system processes.")
            empty.setObjectName("MutedText")
            self.bg_cards_layout.insertWidget(0, empty)
        else:
            for idx, grp in enumerate(card_items):
                card = AppCardWidget(
                    grp,
                    self.icon_cache,
                    show_details_btn=True,
                    checked=(grp["group_key"] in self._selected_bg_keys),
                )
                card.selection_changed.connect(self._on_bg_selection_changed)
                card.analyse_requested.connect(self._analyse_single_app_group)
                card.clear_memory_requested.connect(self._clear_memory_single_app)
                card.close_requested.connect(self._close_single_app)
                card.details_requested.connect(self._inspect_app_group_details)
                self.bg_cards_layout.insertWidget(idx, card)

        self.bg_table.setRowCount(len(items))
        for row, g in enumerate(items):
            app_item = QTableWidgetItem(self.icon_cache.get_icon(g.get("exe")), g["app_name"])
            app_item.setData(Qt.ItemDataRole.UserRole, g)
            self.bg_table.setItem(row, 0, app_item)
            self.bg_table.setItem(row, 1, QTableWidgetItem(g["process_name"]))
            self.bg_table.setItem(row, 2, QTableWidgetItem(str(g["primary_pid"])))
            self.bg_table.setItem(row, 3, QTableWidgetItem(str(g.get("process_count", 1))))
            self.bg_table.setItem(row, 4, QTableWidgetItem(f"{g['ram_mb']:,.1f}"))
            self.bg_table.setItem(row, 5, QTableWidgetItem(f"{g['cpu']:.1f}%"))
            self.bg_table.setItem(row, 6, QTableWidgetItem(g["classification"]))
            self.bg_table.setItem(row, 7, QTableWidgetItem(g.get("safety_label", "")))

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
            f"Selected: {len(selected)}  |  Combined working set: {total_mb / 1024.0:.2f} GB ({total_mb:,.1f} MB)"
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
            QMessageBox.information(self, "RamRevive", "An optimization task is already running.")
            return
        selected = [
            g
            for g in self._get_filtered_background_items()
            if g["group_key"] in self._selected_bg_keys and g.get("safe_for_trim")
        ]
        if not selected:
            QMessageBox.information(self, "RamRevive", "Select at least one eligible background application to trim.")
            return
        if self.config_manager.config.get("confirm_before_cleanup", True):
            total_mb = sum(float(g["ram_mb"]) for g in selected)
            confirm = QMessageBox.question(
                self,
                "Confirm Trim Selected Background Memory",
                f"Trim working sets for {len(selected)} selected background app(s) "
                f"(combined working set: {total_mb:,.1f} MB)?\n\n"
                "Applications remain running; Windows may reload pages if active.",
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return
        self._cleanup_in_progress = True
        self._run_async(self.optimizer.trim_application_groups, self._on_optimization_executed, selected)

    def _close_selected_background_apps(self) -> None:
        if self._cleanup_in_progress:
            QMessageBox.information(self, "RamRevive", "An optimization/cleanup task is already running.")
            return
        selected = [
            g
            for g in self._get_filtered_background_items()
            if g["group_key"] in self._selected_bg_keys and g.get("safe_for_bulk_close")
        ]
        if not selected:
            QMessageBox.information(
                self, "RamRevive", "Select at least one eligible background user application."
            )
            return

        dlg = BulkCloseConfirmationDialog(
            "Close Selected Background Applications",
            selected,
            "Critical Windows processes, Windows services, security software, unknown processes, and RamRevive are strictly excluded.",
            self,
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
        dlg = ApplicationAnalysisDialog(analysis, self)
        dlg.exec()

    def _clear_memory_single_app(self, app_group: dict[str, Any]) -> None:
        if self._cleanup_in_progress:
            QMessageBox.information(self, "RamRevive", "An optimization task is already in progress.")
            return
        if not app_group.get("safe_for_trim"):
            QMessageBox.warning(
                self, "Protected Process", str(app_group.get("safety_reason", "Protected"))
            )
            return
        if self.config_manager.config.get("confirm_before_cleanup", True):
            confirm = QMessageBox.question(
                self,
                "Confirm Clear Memory",
                f"Request working-set trimming for '{app_group['app_name']}' ({app_group['ram_mb']:,.1f} MB)?\n\n"
                "This does not close the application. Windows may page data back in if actively used.",
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return
        self._cleanup_in_progress = True
        self._run_async(
            self.optimizer.trim_application_group,
            self._on_optimization_executed,
            app_group,
        )

    def _close_single_app(self, app_group: dict[str, Any]) -> None:
        if self._cleanup_in_progress:
            QMessageBox.information(self, "RamRevive", "A cleanup operation is already running.")
            return
        if not app_group.get("safe_for_close") or app_group.get("protected"):
            QMessageBox.warning(
                self, "Protected Process", str(app_group.get("safety_reason", "Protected"))
            )
            return
        confirm = QMessageBox.question(
            self,
            "Confirm Graceful Close",
            f"Gracefully close '{app_group['app_name']}' ({app_group['process_count']} process(es), "
            f"{app_group['ram_mb']:,.1f} MB working set)?\n\n"
            "RamRevive will send a normal close request first so unsaved work can be saved.",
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
        )

    def _inspect_app_group_details(self, app_group: dict[str, Any]) -> None:
        trend = self.db.get_process_trend(app_group["process_name"], limit=40)
        dlg = ProcessDetailsDialog(
            app_group,
            trend,
            icon_cache=self.icon_cache,
            subprocesses=app_group.get("subprocesses"),
            parent=self,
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
                )
        elif action == "force_close":
            pids = list(target.get("pids") or [target["pid"]])
            cts = dict(target.get("create_times") or {target["pid"]: target.get("create_time", 0.0)})
            res = self.process_manager.force_close_application(pids, cts)
            self.db.record_optimization(
                action="force_close",
                process_name=str(target.get("app_name") or target.get("name")),
                pid=int(target.get("primary_pid") or target.get("pid", 0)),
                success=bool(res["success"]),
                before_memory_mb=float(target.get("ram_mb", 0.0)),
                after_memory_mb=0.0 if res["success"] else float(target.get("ram_mb", 0.0)),
                details=str(res["details"]),
            )
            self._refresh_processes_async()
            self._refresh_history_views()
            QMessageBox.information(self, "Force Close Result", str(res["details"]))

    # ------------------------------------------------------------------
    # Process Manager Flat Table Actions
    # ------------------------------------------------------------------
    def _filter_process_table(self) -> None:
        query = self.proc_search.text().strip().lower()
        cls_filter = self.proc_class_filter.currentText()
        sort_idx = self.proc_sort_combo.currentIndex()

        filtered = [
            p
            for p in self._latest_processes
            if (cls_filter == "All Classifications" or p.get("classification") == cls_filter)
            and (
                not query
                or query in p["name"].lower()
                or query in p.get("app_name", "").lower()
                or query in str(p["pid"])
                or query in p.get("publisher", "").lower()
                or query in p.get("exe", "").lower()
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

        self.proc_table.setRowCount(len(filtered))
        for row, p in enumerate(filtered):
            name_item = QTableWidgetItem(self.icon_cache.get_icon(p.get("exe")), p["name"])
            name_item.setData(Qt.ItemDataRole.UserRole, p)
            self.proc_table.setItem(row, 0, name_item)
            self.proc_table.setItem(row, 1, QTableWidgetItem(str(p["pid"])))
            self.proc_table.setItem(row, 2, QTableWidgetItem(str(p.get("ppid", 0))))
            self.proc_table.setItem(row, 3, QTableWidgetItem(f"{p['cpu']:.1f}%"))
            self.proc_table.setItem(row, 4, QTableWidgetItem(f"{p['ram_mb']:.1f}"))
            self.proc_table.setItem(row, 5, QTableWidgetItem(f"{p['private_mb']:.1f}"))
            self.proc_table.setItem(row, 6, QTableWidgetItem(str(p.get("threads", 0))))
            self.proc_table.setItem(row, 7, QTableWidgetItem(p.get("publisher", "Unknown")))
            self.proc_table.setItem(row, 8, QTableWidgetItem(p["status"]))
            self.proc_table.setItem(row, 9, QTableWidgetItem(p["classification"]))
            self.proc_table.setItem(row, 10, QTableWidgetItem(p.get("safety_label", "")))
            exe_display = p["exe"] or ("Access Denied" if p["access_denied"] else "-")
            self.proc_table.setItem(row, 11, QTableWidgetItem(exe_display))

    def _inspect_selected_process(self) -> None:
        row = self.proc_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "RamRevive", "Select a process row to inspect.")
            return
        item = self.proc_table.item(row, 0)
        if not item:
            return
        proc_info = item.data(Qt.ItemDataRole.UserRole)
        if not proc_info:
            return
        trend = self.db.get_process_trend(proc_info["name"], limit=40)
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
        )
        if dlg.exec() == ProcessDetailsDialog.DialogCode.Accepted and dlg.selected_action:
            self._handle_details_action(proc_info, dlg.selected_action)

    def _terminate_selected_processes(self) -> None:
        if self._cleanup_in_progress:
            QMessageBox.information(self, "RamRevive", "A cleanup operation is already running.")
            return
        rows = sorted({idx.row() for idx in self.proc_table.selectedIndexes()})
        if not rows:
            QMessageBox.information(self, "RamRevive", "Select one or more processes in the table first.")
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
        dlg = BulkCloseConfirmationDialog("Close Selected Processes (Graceful)", selected_groups, note, self)
        if dlg.exec() == BulkCloseConfirmationDialog.DialogCode.Accepted:
            self._execute_bulk_close(selected_groups, bulk=False)

    # ------------------------------------------------------------------
    # Startup Manager Logic (with Search, Filter, Sort, Disable & Enable)
    # ------------------------------------------------------------------
    def _refresh_startup_async(self) -> None:
        self._run_async(
            get_startup_entries,
            self._on_startup_loaded,
            silent_errors=True,
            on_error=lambda err: self.startup_summary_lbl.setText(
                f"Startup enumeration restricted: {err}"
            ),
        )

    def _on_startup_loaded(self, entries: list[dict[str, Any]]) -> None:
        self._startup_entries = entries
        self._render_startup_table()

    def _render_startup_table(self) -> None:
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
            f"Startup Applications: {len(filtered)} shown of {len(self._startup_entries)} ({enabled_total} enabled)"
        )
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
            self.startup_table.setItem(row, 4, QTableWidgetItem(str(entry.get("exe_path") or "-")))
            self.startup_table.setItem(row, 5, QTableWidgetItem(str(entry.get("command", ""))))

    def _get_selected_startup_entry(self) -> dict[str, Any] | None:
        row = self.startup_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Startup Manager", "Select a startup entry first.")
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
            f"Enabled Startup Entries: {len(enabled_entries)}\n"
            f"Currently Running Startup Apps: {len(running_startup)} ({total_mb:,.1f} MB combined working set)\n"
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
            QMessageBox.information(self, "Startup Manager", msg)
            self._refresh_startup_async()
            self._refresh_history_views()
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
            QMessageBox.information(self, "Startup Manager", msg)
            self._refresh_startup_async()
            self._refresh_history_views()
        else:
            QMessageBox.warning(self, "Startup Manager", msg)

    # ------------------------------------------------------------------
    # System-wide Analyse & Clear Memory
    # ------------------------------------------------------------------
    def run_analysis_action(self) -> None:
        self.analyse_btn.setEnabled(False)
        self.analyse_btn.setText("Analysing...")

        def _work() -> dict[str, Any]:
            stats = get_memory_stats()
            proc_res = self.process_manager.get_process_list(include_full_details=True)
            grouped = self.process_manager.group_applications(proc_res["processes"])
            analysis = self.analyzer.analyze(stats, proc_res["processes"])
            return {"stats": stats, "proc_res": proc_res, "grouped": grouped, "analysis": analysis}

        self._run_async(_work, self._on_analysis_complete)

    def _on_analysis_complete(self, payload: dict[str, Any]) -> None:
        self.analyse_btn.setEnabled(True)
        self.analyse_btn.setText("Analyse Memory")
        self._on_stats_received(payload["stats"])
        self._update_process_caches(payload["proc_res"], payload["grouped"])

        analysis = payload["analysis"]
        findings = analysis["findings"]
        scored = analysis["scored_processes"][:30]

        self.analysis_status_lbl.setText(
            f"Health Status: {analysis['health_status']}  (correlated over {analysis['sample_depth']} system sample(s))"
        )

        if self.config_manager.config.get("enable_history", True):
            top_proc = scored[0]["name"] if scored else "None"
            summary_txt = "; ".join(f.title for f in findings[:3])
            self.db.record_analysis(
                health_status=str(analysis["health_status"]),
                findings_count=len(findings),
                top_process=str(top_proc),
                summary=summary_txt,
            )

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
            self.findings_table.setItem(row, 5, QTableWidgetItem(f.confidence))
        self.findings_table.resizeRowsToContents()

        self.scored_table.setRowCount(len(scored))
        for row, item in enumerate(scored):
            self.scored_table.setItem(row, 0, QTableWidgetItem(f"{item.get('score', 0.0):.1f}"))
            self.scored_table.setItem(row, 1, QTableWidgetItem(str(item["name"])))
            self.scored_table.setItem(row, 2, QTableWidgetItem(str(item["pid"])))
            self.scored_table.setItem(row, 3, QTableWidgetItem(f"{item['ram_mb']:.1f} MB"))
            self.scored_table.setItem(row, 4, QTableWidgetItem(f"{item['private_mb']:.1f} MB"))
            self.scored_table.setItem(row, 5, QTableWidgetItem(f"{item.get('growth_mb', 0.0):+.1f} MB"))
            self.scored_table.setItem(row, 6, QTableWidgetItem(str(item["classification"])))

        self._refresh_history_views()
        self._switch_page(4)

    def run_clear_workflow(self) -> None:
        if self._cleanup_in_progress:
            QMessageBox.information(self, "RamRevive", "An optimization task is already running.")
            return
        self.clear_btn.setEnabled(False)
        self.clear_btn.setText("Scanning...")
        self._run_async(self.optimizer.build_optimization_plan, self._on_optimization_plan_ready)

    def _on_optimization_plan_ready(self, plan: dict[str, Any]) -> None:
        self.clear_btn.setEnabled(True)
        self.clear_btn.setText("Clear Memory")

        dialog = SafeOptimizationDialog(plan, self)
        if dialog.exec() != SafeOptimizationDialog.DialogCode.Accepted:
            return

        ops = dialog.get_selected_operations()
        if not ops["release_self_gc"] and not ops["trim_candidates"] and not ops["close_candidates"]:
            QMessageBox.information(self, "RamRevive", "No optimization operations were selected.")
            return

        self._cleanup_in_progress = True
        self.clear_btn.setEnabled(False)
        self.clear_btn.setText("Optimizing...")
        self._run_async(
            self.optimizer.execute_plan,
            self._on_optimization_executed,
            release_self_gc=ops["release_self_gc"],
            trim_candidates=ops["trim_candidates"],
            close_candidates=ops["close_candidates"],
        )

    def _on_optimization_executed(self, report: OptimizationReport) -> None:
        self._cleanup_in_progress = False
        self.clear_btn.setEnabled(True)
        self.clear_btn.setText("Clear Memory")
        self._on_stats_received(report.after_stats)
        self._refresh_processes_async()
        self._refresh_history_views()

        res_dialog = OptimizationResultDialog(report, self)
        res_dialog.exec()

    # ------------------------------------------------------------------
    # Virtual RAM & History
    # ------------------------------------------------------------------
    def _refresh_virtual_memory_async(self) -> None:
        self._run_async(
            self.sys_info.get_virtual_memory_details,
            self._on_virtual_memory_loaded,
            silent_errors=True,
        )

    def _on_virtual_memory_loaded(self, vm_info: dict[str, Any]) -> None:
        self.vm_commit_card.set_value(
            f"{vm_info['commit_total_gb']:.1f} / {vm_info['commit_limit_gb']:.1f} GB",
            f"Commit Utilization: {vm_info['commit_percent']:.1f}%",
            vm_info["commit_percent"],
        )
        self.vm_peak_card.set_value(
            f"{vm_info['commit_peak_gb']:.1f} GB",
            f"Kernel Paged: {vm_info['kernel_paged_mb']:.0f} MB | Non-Paged: {vm_info['kernel_nonpaged_mb']:.0f} MB",
        )
        if vm_info.get("pagefiles"):
            self.vm_pf_card.set_value(
                f"{vm_info['pagefile_allocated_mb']:.0f} MB",
                f"In use: {vm_info['pagefile_used_mb']:.0f} MB (Peak: {vm_info['pagefile_peak_mb']:.0f} MB)",
                vm_info["pagefile_percent"],
            )
            self.vm_empty_lbl.setVisible(False)
        else:
            self.vm_pf_card.set_value("N/A", "No active page file detected", None)
            err = vm_info.get("cim_error") or "Page file may be disabled or CIM is restricted."
            self.vm_empty_lbl.setText(f"Pagefile diagnostic note: {err}")
            self.vm_empty_lbl.setVisible(True)

        auto_flag = vm_info.get("automatic_managed")
        mode_text = "System Managed" if auto_flag is True else "Manual / Custom" if auto_flag is False else "Unknown"
        self.vm_pf_mode_card.set_value(mode_text, f"Memory Pressure: {vm_info.get('pressure_level', 'Normal')}")

        pfs = vm_info.get("pagefiles", [])
        self.vm_table.setRowCount(len(pfs))
        for row, pf in enumerate(pfs):
            self.vm_table.setItem(row, 0, QTableWidgetItem(str(pf["name"])))
            self.vm_table.setItem(row, 1, QTableWidgetItem(f"{pf['allocated_mb']:.0f}"))
            self.vm_table.setItem(row, 2, QTableWidgetItem(f"{pf['current_usage_mb']:.0f}"))
            self.vm_table.setItem(row, 3, QTableWidgetItem(f"{pf['peak_usage_mb']:.0f}"))
            self.vm_table.setItem(row, 4, QTableWidgetItem(f"{pf['usage_percent']:.1f}%"))
            init_s = pf.get("initial_size_mb")
            max_s = pf.get("maximum_size_mb")
            cfg_str = "Automatic" if init_s is None else f"{init_s} - {max_s} MB"
            self.vm_table.setItem(row, 5, QTableWidgetItem(cfg_str))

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
        idx_hours = {0: 1, 1: 6, 2: 24, 3: 24 * 7}
        hours = idx_hours.get(self.hist_range_combo.currentIndex(), 24)
        samples = self.db.get_memory_history(hours=hours, limit=500)

        self.hist_empty_lbl.setVisible(len(samples) == 0)
        xs = list(range(len(samples)))
        self.hist_ram_curve.setData(xs, [s["ram_percent"] for s in samples])
        self.hist_cpu_curve.setData(xs, [s["cpu_percent"] for s in samples])

        recent_samples = list(reversed(samples))[:150]
        self.mem_samples_table.setRowCount(len(recent_samples))
        for row, s in enumerate(recent_samples):
            self.mem_samples_table.setItem(row, 0, QTableWidgetItem(str(s["timestamp"])))
            self.mem_samples_table.setItem(row, 1, QTableWidgetItem(f"{s['ram_used']:.2f}"))
            self.mem_samples_table.setItem(row, 2, QTableWidgetItem(f"{s['ram_available']:.2f}"))
            self.mem_samples_table.setItem(row, 3, QTableWidgetItem(f"{s['ram_percent']:.1f}%"))
            self.mem_samples_table.setItem(row, 4, QTableWidgetItem(f"{s['commit_used']:.2f}"))
            self.mem_samples_table.setItem(row, 5, QTableWidgetItem(f"{s['pagefile_used']:.2f}"))
            self.mem_samples_table.setItem(row, 6, QTableWidgetItem(f"{s['cpu_percent']:.1f}%"))

        opt_logs = self.db.get_optimization_history(limit=200)
        self.opt_log_table.setRowCount(len(opt_logs))
        for row, o in enumerate(opt_logs):
            self.opt_log_table.setItem(row, 0, QTableWidgetItem(str(o["timestamp"])))
            self.opt_log_table.setItem(row, 1, QTableWidgetItem(str(o["action"])))
            proc_txt = f"{o['process_name']} ({o['pid']})" if o["pid"] else str(o["process_name"])
            self.opt_log_table.setItem(row, 2, QTableWidgetItem(proc_txt))
            self.opt_log_table.setItem(row, 3, QTableWidgetItem("Yes" if o["success"] else "No"))
            self.opt_log_table.setItem(row, 4, QTableWidgetItem(f"{o['before_memory']:.1f}"))
            self.opt_log_table.setItem(row, 5, QTableWidgetItem(f"{o['after_memory']:.1f}"))
            self.opt_log_table.setItem(row, 6, QTableWidgetItem(str(o["details"])))

        ana_logs = self.db.get_analysis_history(limit=100)
        self.analysis_hist_table.setRowCount(len(ana_logs))
        for row, a in enumerate(ana_logs):
            self.analysis_hist_table.setItem(row, 0, QTableWidgetItem(str(a["timestamp"])))
            self.analysis_hist_table.setItem(row, 1, QTableWidgetItem(str(a["health_status"])))
            self.analysis_hist_table.setItem(row, 2, QTableWidgetItem(str(a["findings_count"])))
            self.analysis_hist_table.setItem(row, 3, QTableWidgetItem(str(a["top_process"] or "-")))
            self.analysis_hist_table.setItem(row, 4, QTableWidgetItem(str(a["summary"] or "")))

        st_logs = self.db.get_startup_history(limit=100)
        self.startup_log_table.setRowCount(len(st_logs))
        for row, st in enumerate(st_logs):
            self.startup_log_table.setItem(row, 0, QTableWidgetItem(str(st["timestamp"])))
            self.startup_log_table.setItem(row, 1, QTableWidgetItem(str(st["entry_name"])))
            self.startup_log_table.setItem(row, 2, QTableWidgetItem(str(st["source"])))
            self.startup_log_table.setItem(row, 3, QTableWidgetItem(str(st["action"])))
            self.startup_log_table.setItem(row, 4, QTableWidgetItem("Yes" if st["success"] else "No"))
            self.startup_log_table.setItem(row, 5, QTableWidgetItem(str(st["details"])))

        summaries = self.db.get_daily_summaries(days=30)
        self.daily_summary_table.setRowCount(len(summaries))
        for row, d in enumerate(summaries):
            self.daily_summary_table.setItem(row, 0, QTableWidgetItem(str(d["day"])))
            self.daily_summary_table.setItem(row, 1, QTableWidgetItem(str(d["samples"])))
            self.daily_summary_table.setItem(row, 2, QTableWidgetItem(f"{d['avg_ram_pct']:.1f}%"))
            self.daily_summary_table.setItem(row, 3, QTableWidgetItem(f"{d['max_ram_pct']:.1f}%"))
            self.daily_summary_table.setItem(row, 4, QTableWidgetItem(f"{d['avg_avail_gb']:.2f}"))
            self.daily_summary_table.setItem(row, 5, QTableWidgetItem(f"{d['avg_cpu_pct']:.1f}%"))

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
        QMessageBox.information(self, "History Cleared", "All stored history logs have been cleared.")

    def _export_csv(self, table_name: str) -> None:
        default_name = f"ramrevive_{table_name}.csv"
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Export CSV Report", str(self.base_dir / default_name), "CSV Files (*.csv)"
        )
        if not file_path:
            return
        try:
            count = self.db.export_history_csv(file_path, table=table_name)
            QMessageBox.information(self, "CSV Export Complete", f"Exported {count} record(s) to:\n{file_path}")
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

        self.set_crit_spin.setValue(int(saved["memory_critical_threshold"]))
        self.set_protected_edit.setPlainText("\n".join(saved["protected_processes"]))
        QMessageBox.information(self, "Settings Saved", "Configuration saved and applied successfully.")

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
        self._apply_theme(saved["theme"], accent_override=saved["accent_color"], ui_scale=int(saved["ui_scale"]))
        QMessageBox.information(self, "Preferences Reset", "Settings restored to default values.")

    def _open_log_folder(self) -> None:
        log_dir = self.base_dir / "data"
        log_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            try:
                subprocess.Popen(["explorer.exe", str(log_dir)])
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
            "Built with Python, PySide6, psutil, Win32 APIs, PyQtGraph, and SQLite.",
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
            self.tray_icon.showMessage(
                "RamRevive",
                "RamRevive is running in the system tray.",
                QSystemTrayIcon.MessageIcon.Information,
                3000,
            )
            event.ignore()
            return

        self.stop_monitoring()
        for worker in list(self._active_tasks):
            if worker.isRunning():
                worker.wait(2000)
        if self.tray_icon:
            self.tray_icon.hide()
        event.accept()
        QApplication.quit()
