"""Automated tests for memory bounds, LRU icon cache, lazy pages, self-monitoring, and leaks."""

from __future__ import annotations

import gc
import os
import shutil
import sys
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import QApplication

from core.monitor import DatabaseManager, get_self_resource_usage
from ui.components import IconCache, LightweightLineChart, LivePerformanceChart, SelfDiagnosticsDialog
from ui.dashboard import RamReviveMainWindow


def test_icon_cache_lru_eviction_and_clear(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    cache = IconCache(max_icons=16)

    dummy_pix = QPixmap(16, 16)
    dummy_icon = QIcon(dummy_pix)
    files = []
    for i in range(24):
        p = tmp_path / f"app_{i}.exe"
        p.write_bytes(b"MZ")
        files.append(str(p))

    with patch.object(cache, "_provider") as mock_prov:
        mock_prov.icon.return_value = dummy_icon
        for f in files:
            cache.get_icon(f)
            cache.get_pixmap(f, 16)
        assert cache.size() <= 16
        assert len(cache._pixmap_cache) <= 16

    cache.clear_cache()
    assert cache.size() == 0
    assert len(cache._pixmap_cache) == 0


def test_lightweight_charts_use_fixed_circular_buffers() -> None:
    app = QApplication.instance() or QApplication([])
    chart = LivePerformanceChart(max_points=90, theme="dark")
    for i in range(500):
        chart.add_sample(float(i % 100), float((i * 2) % 100), float((i * 3) % 100))

    assert len(chart._ram_pts) == 90
    assert len(chart._commit_pts) == 90
    assert len(chart._cpu_pts) == 90

    hist = LightweightLineChart(
        max_points=50,
        theme="dark",
        series_specs=[("ram", "#00A8FF", False), ("cpu", "#10B981", False)],
    )
    hist.set_series_data(ram=[float(i % 100) for i in range(300)], cpu=[10.0] * 300)
    assert len(hist._buffers["ram"]) == 50
    assert len(hist._buffers["cpu"]) == 50


def test_self_resource_usage_and_batched_db_writes(tmp_path: Path) -> None:
    self_stats = get_self_resource_usage()
    assert self_stats["ws_mb"] > 0.0
    assert self_stats["private_ws_mb"] >= 0.0
    assert self_stats["private_bytes_mb"] > 0.0
    assert self_stats["threads"] >= 1

    db = DatabaseManager(tmp_path / "batch.db")
    base_ts = datetime.now() - timedelta(minutes=1)
    samples = [
        {
            "timestamp": (base_ts + timedelta(seconds=i)).isoformat(timespec="seconds"),
            "used": 8 * 1024 ** 3,
            "available": 8 * 1024 ** 3,
            "percent": 50.0 + i,
            "commit_used": 10 * 1024 ** 3,
            "swap_used": 1024 ** 3,
            "cpu": 5.0 + i,
        }
        for i in range(5)
    ]
    db.record_memory_batch(samples)
    rows = db.get_memory_history(hours=24, limit=20)
    assert len(rows) == 5
    assert db.get_database_size_kb() > 0.0

    app = QApplication.instance() or QApplication([])
    dlg = SelfDiagnosticsDialog(
        {
            **self_stats,
            "monitor_status": "Active",
            "db_size_kb": db.get_database_size_kb(),
            "icon_cache_count": 3,
            "icon_cache_max": 96,
            "growth_trend": "+0.0 MB",
            "uptime_str": "1m 10s",
        }
    )
    assert "Self-Performance Diagnostics" in dlg.windowTitle()


def test_lazy_pages_navigation_worker_lifecycle_and_memory_stability(tmp_path: Path) -> None:
    shutil.copy(Path("d:/RamRevive/config.json"), tmp_path / "config.json")
    (tmp_path / "assets").mkdir(exist_ok=True)
    shutil.copy(Path("d:/RamRevive/assets/icon.ico"), tmp_path / "assets" / "icon.ico")

    app = QApplication.instance() or QApplication([])
    # Disable auto-monitoring initially to verify clean idle + toggle cycles
    cfg_text = (tmp_path / "config.json").read_text(encoding="utf-8").replace('"auto_monitoring": true', '"auto_monitoring": false')
    (tmp_path / "config.json").write_text(cfg_text, encoding="utf-8")

    with patch.object(RamReviveMainWindow, "_refresh_processes_async"):
        win = RamReviveMainWindow(base_dir=tmp_path)
        win.show()
        app.processEvents()

        # Verify lazy initialization: only Dashboard (page 0) is constructed at startup
        assert win._page_built == [True] + [False] * 8

        # Repeated start/stop monitoring cycles leave zero duplicate/orphan workers
        for _ in range(10):
            win.start_monitoring()
            assert win.monitor_worker is not None and win.monitor_worker.isRunning()
            # Calling start_monitoring again must never spawn a duplicate worker
            first_worker = win.monitor_worker
            win.start_monitoring()
            assert win.monitor_worker is first_worker
            win.stop_monitoring()
            assert win.monitor_worker is None

        # Repeated page navigation & theme switches remain stable without accumulating buffers
        for cycle in range(5):
            for idx in range(9):
                win._switch_page(idx)
            if cycle % 2 == 0:
                win._cycle_theme_quick()
            app.processEvents()

        assert all(win._page_built)
        assert win.icon_cache.size() <= 96
        assert len(win._self_ws_history) <= 30

        win._quit_application()
        app.processEvents()
        gc.collect()
