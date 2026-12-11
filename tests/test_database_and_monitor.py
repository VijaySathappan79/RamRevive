"""Tests for ConfigManager error handling, DatabaseManager recovery, MonitorWorker, and metric fallbacks."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from core.analyzer import MemoryAnalyzer
from core.monitor import ConfigManager, DatabaseManager, get_memory_stats
from core.process_manager import ProcessManager
from ui.dashboard import MonitorWorker


def test_config_missing_and_corrupted_file(tmp_path: Path) -> None:
    # Missing config loads safe defaults
    missing = ConfigManager(tmp_path / "missing.json")
    assert missing.config["refresh_interval"] == 2
    assert missing.config["auto_optimization"] is False

    # Corrupted config falls back cleanly
    corrupt_path = tmp_path / "corrupt.json"
    corrupt_path.write_text("{not valid json", encoding="utf-8")
    corrupt = ConfigManager(corrupt_path)
    assert corrupt.config["theme"] == "dark"
    assert corrupt.config["memory_critical_threshold"] == 90


def test_database_migration_recovery_retention_and_empty_csv(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    # Create legacy schema missing classification column
    with sqlite3.connect(str(db_path)) as conn:
        conn.executescript(
            """
            CREATE TABLE memory_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME NOT NULL,
                ram_used REAL NOT NULL,
                ram_available REAL NOT NULL,
                ram_percent REAL NOT NULL,
                commit_used REAL NOT NULL,
                pagefile_used REAL NOT NULL,
                cpu_percent REAL NOT NULL
            );
            CREATE TABLE optimization_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME NOT NULL,
                action TEXT NOT NULL,
                process_name TEXT,
                pid INTEGER,
                success BOOLEAN NOT NULL,
                before_memory REAL NOT NULL,
                after_memory REAL NOT NULL,
                details TEXT
            );
            CREATE TABLE process_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME NOT NULL,
                process_name TEXT NOT NULL,
                pid INTEGER NOT NULL,
                working_set REAL NOT NULL,
                private_bytes REAL NOT NULL,
                cpu_percent REAL NOT NULL
            );
            """
        )

    db = DatabaseManager(db_path)
    with sqlite3.connect(str(db_path)) as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(process_history)").fetchall()}
        assert "classification" in cols

    # Empty CSV export & invalid table rejection
    empty_csv = tmp_path / "empty.csv"
    assert db.export_history_csv(empty_csv, table="startup_history") == 0
    assert "No records available" in empty_csv.read_text(encoding="utf-8")
    with pytest.raises(ValueError):
        db.export_history_csv(empty_csv, table="bad_table")

    # Retention deletes old samples while preserving recent ones
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "INSERT INTO memory_history (timestamp, ram_used, ram_available, ram_percent, commit_used, pagefile_used, cpu_percent) "
            "VALUES ('2020-01-01T00:00:00', 4.0, 12.0, 25.0, 5.0, 0.5, 5.0)"
        )
        conn.execute(
            "INSERT INTO process_history (timestamp, process_name, pid, working_set, private_bytes, cpu_percent, classification) "
            "VALUES ('2020-01-01T00:00:00', 'old.exe', 10, 50.0, 40.0, 1.0, 'Unknown')"
        )
    db.enforce_retention(memory_days=90, process_days=30)
    assert db.get_memory_history(hours=24 * 365 * 10) == []

    # Corrupt DB recovery
    corrupt_db = tmp_path / "corrupt.db"
    corrupt_db.write_bytes(b"NOT A SQLITE DATABASE FILE")
    recovered = DatabaseManager(corrupt_db)
    assert recovered.get_optimization_history() == []

    # Analysis history & clear_history
    recovered.record_analysis("Healthy", 1, "None", "No pressure")
    assert len(recovered.get_analysis_history()) == 1
    recovered.clear_history()
    assert recovered.get_analysis_history() == []

    # Config reset_defaults & system theme validation
    cfg = ConfigManager(tmp_path / "reset_cfg.json")
    cfg.save({"theme": "system", "ui_scale": 115, "refresh_interval": 5})
    assert cfg.config["theme"] == "system"
    assert cfg.config["ui_scale"] == 115
    defaults = cfg.reset_defaults()
    assert defaults["theme"] == "dark"
    assert defaults["ui_scale"] == 100

    # Store upgrade preserves user preferences while syncing running app_version
    from core.monitor import DEFAULT_CONFIG
    legacy_path = tmp_path / "legacy_cfg.json"
    legacy_path.write_text('{"app_version": "1.2.3", "theme": "light"}', encoding="utf-8")
    upgraded = ConfigManager(legacy_path)
    assert upgraded.config["theme"] == "light"
    assert upgraded.config["app_version"] == DEFAULT_CONFIG["app_version"]


def test_get_memory_stats_fallback_when_win32_and_swap_unavailable() -> None:
    with (
        patch("core.monitor.get_windows_memory_metrics", return_value=None),
        patch("core.monitor.psutil.swap_memory", side_effect=RuntimeError("PDH disabled")),
    ):
        stats = get_memory_stats()
        assert stats["total"] > 0
        assert stats["swap_available"] is False
        assert stats["swap_total"] == 0


def test_monitor_worker_start_emit_and_clean_stop(tmp_path: Path) -> None:
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    db = DatabaseManager(tmp_path / "worker.db")
    cfg = ConfigManager(tmp_path / "cfg.json")
    cfg.save({"refresh_interval": 1, "enable_history": True})
    pm = ProcessManager()
    analyzer = MemoryAnalyzer()

    worker = MonitorWorker(db, cfg, pm, analyzer)
    received: list[dict] = []
    worker.stats_ready.connect(received.append)
    worker.start()

    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and not received:
        app.processEvents()
        time.sleep(0.05)

    worker.stop()
    assert worker.wait(3000) is True
    assert len(received) >= 1
    assert received[0]["total"] > 0


def test_process_trend_per_pid_and_grouped_aggregation(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "trend.db")
    db.record_process_samples(
        [
            {"name": "chrome.exe", "pid": 101, "ram_mb": 200.0, "private_mb": 150.0, "cpu": 2.0, "classification": "User Application"},
            {"name": "chrome.exe", "pid": 102, "ram_mb": 300.0, "private_mb": 220.0, "cpu": 3.0, "classification": "User Application"},
        ],
        timestamp="2026-12-10T00:00:01",
    )
    db.record_process_samples(
        [
            {"name": "chrome.exe", "pid": 101, "ram_mb": 210.0, "private_mb": 155.0, "cpu": 1.5, "classification": "User Application"},
            {"name": "chrome.exe", "pid": 102, "ram_mb": 340.0, "private_mb": 250.0, "cpu": 4.0, "classification": "User Application"},
        ],
        timestamp="2026-12-10T00:00:15",
    )

    grouped_trend = db.get_process_trend("chrome.exe", limit=20, pid=None)
    assert len(grouped_trend) == 2
    assert grouped_trend[0]["working_set"] == 500.0
    assert grouped_trend[1]["working_set"] == 550.0

    pid_trend = db.get_process_trend("chrome.exe", limit=20, pid=101)
    assert len(pid_trend) == 2
    assert pid_trend[0]["working_set"] == 200.0
    assert pid_trend[1]["working_set"] == 210.0


def test_database_self_heals_if_deleted_externally(tmp_path: Path) -> None:
    db_file = tmp_path / "self_heal.db"
    db = DatabaseManager(db_file)
    db_file.unlink()
    db.record_memory_sample(
        {
            "timestamp": "2026-12-10T01:00:00",
            "used": 8 * 1024 ** 3,
            "available": 8 * 1024 ** 3,
            "percent": 50.0,
            "commit_used": 9 * 1024 ** 3,
            "swap_used": 1024 ** 3,
            "cpu": 5.0,
        }
    )
    rows = db.get_memory_history(hours=24 * 365)
    assert len(rows) == 1
