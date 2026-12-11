"""Offscreen Qt UI tests covering all 9 pages, dialogs, icon caching, filtering, and workers."""

from __future__ import annotations

import os
import shutil
import sys
import time
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from core.analyzer import AnalysisFinding
from core.optimizer import OptimizationActionResult, OptimizationCandidate, OptimizationReport
from ui.components import (
    AppCardWidget,
    ApplicationAnalysisDialog,
    BulkCloseConfirmationDialog,
    IconCache,
    OptimizationResultDialog,
    ProcessDetailsDialog,
    SafeOptimizationDialog,
)
from ui.dashboard import RamReviveMainWindow


def test_dialogs_and_icon_cache(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])

    icon_cache = IconCache()
    py_icon = icon_cache.get_icon(sys.executable)
    assert not py_icon.isNull()
    assert icon_cache.get_icon(sys.executable) is py_icon
    assert icon_cache.get_icon(r"C:\nonexistent\missing_app.exe") is not None

    cand = OptimizationCandidate(
        pid=1234,
        name="demo.exe",
        ram_mb=256.0,
        private_mb=180.0,
        category="User Application",
        score=65.0,
        create_time=100.0,
        exe=sys.executable,
        suggested_action="trim",
        reason="Working set 256.0 MB",
    )
    plan = {
        "initial_stats": {"available": 4 * 1024 ** 3, "total": 16 * 1024 ** 3, "percent": 75.0},
        "candidates": [cand],
        "excluded_protected_count": 5,
    }
    opt_dlg = SafeOptimizationDialog(plan)
    ops = opt_dlg.get_selected_operations()
    assert ops["release_self_gc"] is True
    assert len(ops["trim_candidates"]) == 1
    opt_dlg._set_all_actions(0)
    assert len(opt_dlg.get_selected_operations()["trim_candidates"]) == 0

    report = OptimizationReport(
        before_stats={"available": 4 * 1024 ** 3, "percent": 75.0},
        after_stats={"available": 4.2 * 1024 ** 3, "percent": 73.7},
        results=[
            OptimizationActionResult(
                action="trim_working_set",
                process_name="demo.exe",
                pid=1234,
                success=True,
                before_mb=256.0,
                after_mb=160.0,
                delta_mb=96.0,
                details="Trimmed",
            )
        ],
        available_delta_mb=204.8,
        used_delta_mb=204.8,
    )
    res_dlg = OptimizationResultDialog(report)
    assert res_dlg.windowTitle().startswith("RamRevive")

    grp = {
        "group_key": "test:app",
        "app_name": "Python Test",
        "process_name": "python.exe",
        "primary_pid": os.getpid(),
        "pids": [os.getpid()],
        "create_times": {os.getpid(): 1000.0},
        "process_count": 1,
        "ram_mb": 64.0,
        "private_mb": 40.0,
        "cpu": 0.5,
        "status": "running",
        "exe": sys.executable,
        "publisher": "Python Software Foundation",
        "classification": "User Application",
        "protected": False,
        "safe_for_trim": True,
        "safe_for_close": True,
        "safe_for_bulk_close": True,
        "safety_label": "Eligible (User App)",
        "safety_reason": "Eligible",
        "subprocesses": [
            {
                "name": "python.exe",
                "pid": os.getpid(),
                "ppid": 1,
                "ram_mb": 64.0,
                "threads": 4,
                "handles": 100,
                "create_time": 1000.0,
            }
        ],
    }
    bulk_dlg = BulkCloseConfirmationDialog("Test Bulk", [grp], "Protected excluded.")
    assert bulk_dlg.windowTitle().startswith("RamRevive")

    ana_dlg = ApplicationAnalysisDialog(
        {"app_name": "Python Test", "observations": ["Obs 1"], "recommendation": "No issue"}
    )
    assert "Python Test" in ana_dlg.windowTitle()

    det_dlg = ProcessDetailsDialog(
        grp,
        [{"timestamp": "2026-12-09T19:00:00", "working_set": 64.0, "private_bytes": 40.0, "cpu_percent": 0.5}],
        icon_cache=icon_cache,
        subprocesses=grp["subprocesses"],
    )
    assert "Python Test" in det_dlg.windowTitle()
    card = AppCardWidget(grp, icon_cache, show_details_btn=True)
    assert card.checkbox.isEnabled()


def test_main_window_lifecycle_all_9_pages_and_actions(tmp_path: Path) -> None:
    shutil.copy(Path("d:/RamRevive/config.json"), tmp_path / "config.json")
    (tmp_path / "assets").mkdir(exist_ok=True)
    shutil.copy(Path("d:/RamRevive/assets/icon.ico"), tmp_path / "assets" / "icon.ico")

    app = QApplication.instance() or QApplication([])
    win = RamReviveMainWindow(base_dir=tmp_path)
    win.show()

    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.05)

    assert win.pages.count() == 9
    for idx in range(9):
        win._switch_page(idx)
        app.processEvents()
        assert win.pages.currentIndex() == idx

    # Populate synthetic process & group caches to test filtering, sorting & table rendering
    sample_procs = [
        {
            "pid": 2001,
            "ppid": 1,
            "name": "chrome.exe",
            "app_name": "Google Chrome",
            "publisher": "Google LLC",
            "ram_mb": 650.0,
            "private_mb": 520.0,
            "cpu": 4.5,
            "status": "running",
            "exe": sys.executable,
            "create_time": 100.0,
            "threads": 12,
            "handles": 300,
            "has_window": True,
            "is_startup": False,
            "classification": "User Application",
            "category": "User Application",
            "protected": False,
            "safe_for_trim": True,
            "safe_for_close": True,
            "safe_for_bulk_close": True,
            "safety_label": "Eligible (User App)",
            "safety_reason": "Eligible",
            "access_denied": False,
        },
        {
            "pid": 2002,
            "ppid": 1,
            "name": "helper.exe",
            "app_name": "Cloud Helper",
            "publisher": "Demo Corp",
            "ram_mb": 120.0,
            "private_mb": 90.0,
            "cpu": 0.5,
            "status": "running",
            "exe": r"C:\Apps\CloudHelper\helper.exe",
            "create_time": 102.0,
            "threads": 4,
            "handles": 80,
            "has_window": False,
            "is_startup": True,
            "classification": "Startup Application",
            "category": "Startup Application",
            "protected": False,
            "safe_for_trim": True,
            "safe_for_close": True,
            "safe_for_bulk_close": True,
            "safety_label": "Eligible (Background)",
            "safety_reason": "Eligible",
            "access_denied": False,
        },
    ]
    win._update_process_caches({"processes": sample_procs, "total_count": 2, "access_denied_count": 0})
    win.app_search.setText("Chrome")
    assert len(win._get_filtered_user_apps()) == 1
    win.app_search.clear()
    win._bulk_select_apps(True)
    assert len(win._selected_app_keys) == 1
    win._bulk_select_apps(False)
    assert len(win._selected_app_keys) == 0

    win._bulk_select_bg(True)
    assert len(win._selected_bg_keys) == 1
    win._bulk_select_bg(False)

    # Test analysis completion view
    win._on_analysis_complete(
        {
            "stats": win._latest_stats or {"total": 16 * 1024 ** 3, "available": 8 * 1024 ** 3, "used": 8 * 1024 ** 3, "percent": 50.0, "cached": 1024 ** 3, "commit_used": 8 * 1024 ** 3, "commit_limit": 24 * 1024 ** 3, "commit_percent": 33.3, "swap_total": 8 * 1024 ** 3, "swap_used": 1024 ** 3, "swap_percent": 12.5, "swap_available": True, "cpu": 10.0, "process_count": 2, "uptime_seconds": 3600},
            "proc_res": {"processes": sample_procs, "total_count": 2, "access_denied_count": 0},
            "grouped": win._grouped_apps,
            "analysis": {
                "health_status": "Healthy",
                "sample_depth": 3,
                "findings": [
                    AnalysisFinding("info", "Memory State Healthy", "System Health", "OK", "None", "50%", "None", "High")
                ],
                "scored_processes": [{"score": 25.0, "growth_mb": 0.0, **sample_procs[0]}],
            },
        }
    )
    assert win.findings_table.rowCount() == 1

    # Test empty & populated virtual memory views
    win._switch_page(6)
    win._on_virtual_memory_loaded(
        {
            "commit_total_gb": 8.0,
            "commit_limit_gb": 24.0,
            "commit_percent": 33.3,
            "commit_peak_gb": 12.0,
            "kernel_paged_mb": 400.0,
            "kernel_nonpaged_mb": 200.0,
            "pagefile_allocated_mb": 0.0,
            "pagefile_used_mb": 0.0,
            "pagefile_peak_mb": 0.0,
            "pagefile_percent": 0.0,
            "automatic_managed": None,
            "cim_error": "No pagefile active",
            "pagefiles": [],
            "pressure_level": "Normal",
        }
    )
    app.processEvents()
    assert win.vm_empty_lbl.isVisible()

    # Test startup search, filter, sort & history population
    win._on_startup_loaded(
        [
            {"name": "Demo", "display_name": "Demo App", "publisher": "Demo", "enabled": True, "source": "HKCU", "exe_path": sys.executable, "command": sys.executable, "entry_type": "registry"},
            {"name": "DisabledApp", "display_name": "Disabled Helper", "publisher": "Other", "enabled": False, "source": "HKCU", "exe_path": r"C:\Apps\disabled.exe", "command": "disabled.exe", "entry_type": "registry"},
        ]
    )
    assert win.startup_table.rowCount() == 2
    win.startup_filter.setCurrentIndex(1)
    assert win.startup_table.rowCount() == 1
    win.startup_filter.setCurrentIndex(0)
    win.startup_search.setText("Disabled")
    assert win.startup_table.rowCount() == 1
    win.startup_search.clear()
    win._refresh_history_views()

    # Test sidebar collapse/expand & quick theme cycle
    win._toggle_sidebar()
    assert win.sidebar.width() == 68
    win._toggle_sidebar()
    assert win.sidebar.width() == 232

    win._cycle_theme_quick()
    assert win.config_manager.config["theme"] == "light"
    win._cycle_theme_quick()
    assert win.config_manager.config["theme"] == "system"
    win._cycle_theme_quick()
    assert win.config_manager.config["theme"] == "dark"

    # Test settings save & reset without showing blocking modal dialogs
    with (
        patch("ui.dashboard.set_startup_launch", return_value=(True, "OK")),
        patch("ui.dashboard.QMessageBox.information"),
        patch("ui.dashboard.QMessageBox.question", return_value=16384),  # QMessageBox.Yes
    ):
        win.set_theme_combo.setCurrentText("light")
        win._save_settings()
        assert win.config_manager.config["theme"] == "light"
        win._reset_preferences()
        assert win.config_manager.config["theme"] == "dark"

    # Verify start/stop monitoring toggle
    if win.monitor_worker and win.monitor_worker.isRunning():
        win.stop_monitoring()
        assert win.monitor_worker is None
    win.start_monitoring()
    assert win.monitor_worker is not None and win.monitor_worker.isRunning()
    win.stop_monitoring()
    assert win.monitor_worker is None

    win._quit_application()
    app.processEvents()


def test_splash_screen_and_dual_icons(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    import main as main_mod

    assets_dir = tmp_path / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(Path("d:/RamRevive/assets/icon.ico"), assets_dir / "icon.ico")
    shutil.copy(Path("d:/RamRevive/assets/taskbar.ico"), assets_dir / "taskbar.ico")

    splash = main_mod.build_splash_screen(assets_dir / "icon.ico")
    assert not splash.pixmap().isNull()
    assert int(round(splash.pixmap().deviceIndependentSize().width())) == 440
    assert int(round(splash.pixmap().deviceIndependentSize().height())) == 260
    splash.close()

    assert main_mod.resolve_icon_file(tmp_path, "taskbar.ico") == assets_dir / "taskbar.ico"
    assert main_mod.resolve_icon_file(tmp_path, "missing.ico") == assets_dir / "icon.ico"

    with (
        patch("ui.dashboard.get_memory_stats", return_value={
            "total": 16 * 1024 ** 3, "available": 8 * 1024 ** 3, "used": 8 * 1024 ** 3,
            "free": 8 * 1024 ** 3, "percent": 50.0, "cached": 1024 ** 3,
            "commit_used": 9 * 1024 ** 3, "commit_limit": 20 * 1024 ** 3, "commit_percent": 45.0,
            "swap_total": 4 * 1024 ** 3, "swap_used": 1024 ** 3, "swap_percent": 25.0,
            "cpu": 10.0, "process_count": 50, "uptime_seconds": 3600, "timestamp": 1.0,
        }),
        patch("ui.dashboard.RamReviveMainWindow._refresh_processes_async"),
    ):
        win = RamReviveMainWindow(base_dir=tmp_path)
        assert win.taskbar_icon_path == assets_dir / "taskbar.ico"
        assert win.icon_path == assets_dir / "icon.ico"
        assert not win.windowIcon().isNull()
        win._quit_application()
        app.processEvents()


def test_os_protected_items_omit_kill_and_clean_controls(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    icon_cache = IconCache()
    os_grp = {
        "group_key": "os:svchost",
        "app_name": "Windows Service Host",
        "process_name": "svchost.exe",
        "primary_pid": 880,
        "pids": [880],
        "create_times": {880: 100.0},
        "process_count": 1,
        "ram_mb": 950.0,
        "private_mb": 720.0,
        "cpu": 1.2,
        "status": "running",
        "exe": r"C:\Windows\System32\svchost.exe",
        "publisher": "Microsoft Windows",
        "classification": "Windows Service",
        "protected": True,
        "safe_for_trim": False,
        "safe_for_close": False,
        "safe_for_bulk_close": False,
        "safety_label": "Protected (OS Service)",
        "safety_reason": "Protected Windows service",
        "subprocesses": [
            {
                "name": "svchost.exe",
                "pid": 880,
                "ppid": 4,
                "ram_mb": 950.0,
                "threads": 22,
                "handles": 510,
                "create_time": 100.0,
            }
        ],
    }

    card = AppCardWidget(os_grp, icon_cache, show_details_btn=True)
    assert card.checkbox.isHidden()
    assert card.trim_btn is None
    assert card.close_btn is None

    det_dlg = ProcessDetailsDialog(
        os_grp,
        [],
        icon_cache=icon_cache,
        subprocesses=os_grp["subprocesses"],
    )
    assert det_dlg.trim_btn is None
    assert det_dlg.close_proc_btn is None
    assert det_dlg.force_btn is None

    empty_plan = {
        "initial_stats": {
            "total": 16 * 1024 ** 3,
            "available": 2 * 1024 ** 3,
            "percent": 87.5,
        },
        "candidates": [],
        "excluded_protected_count": 42,
        "protected_os_mb": 8400.0,
        "actionable_mb": 0.0,
    }
    opt_dlg = SafeOptimizationDialog(empty_plan)
    assert opt_dlg.table.isHidden()

    shutil.copy(Path("d:/RamRevive/config.json"), tmp_path / "config.json")
    (tmp_path / "assets").mkdir(exist_ok=True)
    shutil.copy(Path("d:/RamRevive/assets/icon.ico"), tmp_path / "assets" / "icon.ico")
    os_proc = {
        "pid": 880,
        "ppid": 4,
        "name": "svchost.exe",
        "app_name": "Windows Service Host",
        "publisher": "Microsoft Windows",
        "ram_mb": 950.0,
        "private_mb": 720.0,
        "cpu": 1.2,
        "status": "running",
        "exe": r"C:\Windows\System32\svchost.exe",
        "create_time": 100.0,
        "threads": 22,
        "handles": 510,
        "has_window": False,
        "is_startup": False,
        "classification": "Windows Service",
        "category": "Windows Service",
        "protected": True,
        "safe_for_trim": False,
        "safe_for_close": False,
        "safe_for_bulk_close": False,
        "safety_label": "Protected (OS Service)",
        "safety_reason": "Protected Windows service",
        "access_denied": False,
    }
    user_proc = {
        **os_proc,
        "pid": 3005,
        "name": "notepad.exe",
        "app_name": "Notepad",
        "publisher": "Microsoft Corporation",
        "ram_mb": 90.0,
        "private_mb": 65.0,
        "classification": "User Application",
        "category": "User Application",
        "protected": False,
        "safe_for_trim": True,
        "safe_for_close": True,
        "safe_for_bulk_close": True,
        "safety_label": "Eligible (User App)",
        "safety_reason": "Eligible",
    }
    with (
        patch("ui.dashboard.get_memory_stats", return_value={
            "total": 16 * 1024 ** 3, "available": 8 * 1024 ** 3, "used": 8 * 1024 ** 3,
            "free": 8 * 1024 ** 3, "percent": 50.0, "cached": 1024 ** 3,
            "commit_used": 9 * 1024 ** 3, "commit_limit": 20 * 1024 ** 3, "commit_percent": 45.0,
            "swap_total": 4 * 1024 ** 3, "swap_used": 1024 ** 3, "swap_percent": 25.0,
            "cpu": 10.0, "process_count": 2, "uptime_seconds": 3600, "timestamp": 1.0,
        }),
        patch("ui.dashboard.RamReviveMainWindow._refresh_processes_async"),
    ):
        win = RamReviveMainWindow(base_dir=tmp_path)
        win._switch_page(3)
        win._update_process_caches({"processes": [os_proc, user_proc], "total_count": 2, "access_denied_count": 0})
        win.proc_table.selectRow(0)
        app.processEvents()
        assert win.proc_term_btn.isHidden()
        win.proc_table.selectRow(1)
        app.processEvents()
        assert not win.proc_term_btn.isHidden()

        win._quit_application()
        app.processEvents()


def test_silent_notifications_and_non_intrusive_tray(tmp_path: Path) -> None:
    from core.monitor import DEFAULT_CONFIG
    from PySide6.QtGui import QCloseEvent
    from ui.components import NotificationCenterDialog

    assert DEFAULT_CONFIG["enable_notifications"] is True

    shutil.copy(Path("d:/RamRevive/config.json"), tmp_path / "config.json")
    (tmp_path / "assets").mkdir(exist_ok=True)
    shutil.copy(Path("d:/RamRevive/assets/icon.ico"), tmp_path / "assets" / "icon.ico")

    app = QApplication.instance() or QApplication([])
    high_stats = {
        "total": 16 * 1024 ** 3, "available": 1 * 1024 ** 3, "used": 15 * 1024 ** 3,
        "free": 1 * 1024 ** 3, "percent": 94.0, "cached": 1024 ** 3,
        "commit_used": 18.5 * 1024 ** 3, "commit_limit": 20 * 1024 ** 3, "commit_percent": 92.5,
        "swap_total": 4 * 1024 ** 3, "swap_used": 3.6 * 1024 ** 3, "swap_percent": 90.0,
        "cpu": 10.0, "process_count": 2, "uptime_seconds": 3600, "timestamp": "2026-12-11T12:00:00",
    }
    with (
        patch("ui.dashboard.get_memory_stats", return_value=high_stats),
        patch("ui.dashboard.RamReviveMainWindow._refresh_processes_async"),
    ):
        win = RamReviveMainWindow(base_dir=tmp_path)
        win.show()
        win.config_manager.config["minimize_to_tray"] = True
        if win.tray_icon is not None:
            with patch.object(win.tray_icon, "showMessage") as mock_tray_msg, \
                 patch.object(win.tray_icon, "isVisible", return_value=True):
                # 1. Strictly silent while the user is actively using RamRevive
                with patch.object(win, "isActiveWindow", return_value=True):
                    win._maybe_notify_tray("High Memory Usage", "94%")
                    mock_tray_msg.assert_not_called()

                # 2. Fires smart alerts when running in background (minimized / inactive)
                with patch.object(win, "isActiveWindow", return_value=False):
                    win._on_stats_received(high_stats)
                    win._on_background_leak_detected("Chrome", 240.0)
                    assert mock_tray_msg.call_count >= 3
                    assert any(a["kind"] == "critical_ram" for a in win._alert_history)
                    assert any(a["kind"] == "high_commit" for a in win._alert_history)
                    assert any(a["kind"] == "high_pagefile" for a in win._alert_history)
                    assert any(a["kind"] == "leak:chrome" for a in win._alert_history)

                # 3. Respects opt-out when enable_notifications is disabled
                mock_tray_msg.reset_mock()
                win.config_manager.config["enable_notifications"] = False
                ev = QCloseEvent()
                win.closeEvent(ev)
                with patch.object(win, "isActiveWindow", return_value=False):
                    win._maybe_notify_tray("Test", "msg")
                    mock_tray_msg.assert_not_called()

        dlg = NotificationCenterDialog(
            win._active_alert_text,
            list(win._alert_history),
            bg_enabled=True,
            parent=win,
        )
        assert dlg.windowTitle().startswith("RamRevive")
        win._show_inline_feedback("Settings saved", "success")
        assert win.inline_toast.text() == "Settings saved"
        win._quit_application()
        app.processEvents()


def test_spotify_pitch_black_theme_and_zero_stray_popup_windows(tmp_path: Path) -> None:
    from PySide6.QtCore import QEvent, QObject
    from PySide6.QtWidgets import QWidget
    from ui.styles import DARK_PALETTE, get_palette

    assert DARK_PALETTE["bg_window"] == "#000000"
    assert DARK_PALETTE["bg_card"] == "#121212"
    assert DARK_PALETTE["bg_sidebar"] != DARK_PALETTE["bg_window"]
    assert DARK_PALETTE["bg_card"] != DARK_PALETTE["bg_window"]
    assert DARK_PALETTE["bg_card_alt"] != DARK_PALETTE["bg_card"]
    custom_pal = get_palette("dark", accent_override="#1DB954")
    assert custom_pal["accent"] == "#1DB954"

    shutil.copy(Path("d:/RamRevive/config.json"), tmp_path / "config.json")
    (tmp_path / "assets").mkdir(exist_ok=True)
    shutil.copy(Path("d:/RamRevive/assets/icon.ico"), tmp_path / "assets" / "icon.ico")

    stray_shows: list[str] = []

    class StrayWatcher(QObject):
        def eventFilter(self, obj: QObject, ev: QEvent) -> bool:
            if ev.type() == QEvent.Type.Show and isinstance(obj, QWidget):
                if obj.isWindow() and type(obj).__name__ != "RamReviveMainWindow":
                    stray_shows.append(type(obj).__name__)
            return False

    app = QApplication.instance() or QApplication([])
    watcher = StrayWatcher()
    app.installEventFilter(watcher)
    sample_proc = {
        "pid": 4010,
        "ppid": 1000,
        "name": "spotify.exe",
        "app_name": "Spotify",
        "publisher": "Spotify AB",
        "ram_mb": 320.0,
        "private_mb": 260.0,
        "cpu": 1.0,
        "status": "running",
        "exe": r"C:\Windows\System32\notepad.exe",
        "create_time": 100.0,
        "threads": 8,
        "handles": 120,
        "has_window": True,
        "is_startup": False,
        "classification": "User Application",
        "category": "User Application",
        "protected": False,
        "safe_for_trim": True,
        "safe_for_close": True,
        "safe_for_bulk_close": True,
        "safety_label": "Eligible (User App)",
        "safety_reason": "Eligible",
        "access_denied": False,
    }
    bg_proc = {
        **sample_proc,
        "pid": 4011,
        "name": "helper.exe",
        "app_name": "Background Helper",
        "has_window": False,
        "classification": "Background User Application",
        "category": "Background User Application",
    }
    try:
        with (
            patch("ui.dashboard.get_memory_stats", return_value={
                "total": 16 * 1024 ** 3, "available": 8 * 1024 ** 3, "used": 8 * 1024 ** 3,
                "free": 8 * 1024 ** 3, "percent": 50.0, "cached": 1024 ** 3,
                "commit_used": 9 * 1024 ** 3, "commit_limit": 20 * 1024 ** 3, "commit_percent": 45.0,
                "swap_total": 4 * 1024 ** 3, "swap_used": 1024 ** 3, "swap_percent": 25.0,
                "cpu": 5.0, "process_count": 2, "uptime_seconds": 3600, "timestamp": 1.0,
            }),
            patch("ui.dashboard.RamReviveMainWindow._refresh_processes_async"),
        ):
            win = RamReviveMainWindow(base_dir=tmp_path)
            win.show()
            win._update_process_caches({"processes": [sample_proc, bg_proc], "total_count": 2, "access_denied_count": 0})
            win._switch_page(1)
            app.processEvents()
            win._switch_page(2)
            app.processEvents()
            win._render_background_views()
            app.processEvents()
            win._switch_page(1)
            win._render_applications_list()
            app.processEvents()
            assert stray_shows == []
            win._quit_application()
            app.processEvents()
    finally:
        app.removeEventFilter(watcher)
