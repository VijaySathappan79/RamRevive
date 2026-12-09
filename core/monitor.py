"""Live RAM monitoring engine, configuration manager, and SQLite history storage."""

from __future__ import annotations

import csv
import json
import logging
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterator

import psutil

from core.windows_api import get_windows_memory_metrics

logger = logging.getLogger("ramrevive.monitor")

DEFAULT_CONFIG: dict[str, Any] = {
    "app_name": "RamRevive",
    "app_version": "1.2.0",
    "theme": "dark",
    "accent_color": "#00A8FF",
    "ui_scale": 100,
    "refresh_interval": 2,
    "auto_monitoring": True,
    "auto_optimization": False,
    "confirm_before_cleanup": True,
    "memory_warning_threshold": 80,
    "memory_critical_threshold": 90,
    "enable_notifications": True,
    "enable_history": True,
    "history_retention_days": 90,
    "process_history_retention_days": 30,
    "minimize_to_tray": False,
    "launch_on_startup": False,
    "log_level": "INFO",
    "protected_processes": [
        "System",
        "Registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "winlogon.exe",
        "dwm.exe",
        "Memory Compression",
        "svchost.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "explorer.exe",
    ],
}


_SELF_PROC: psutil.Process | None = None
_LOGICAL_CPUS: int = max(1, psutil.cpu_count(logical=True) or 1)
_APP_START_MONO: float = time.monotonic()


def get_self_resource_usage() -> dict[str, Any]:
    """Measure RamRevive's own genuine Windows memory, CPU, thread, and handle usage."""
    global _SELF_PROC
    if _SELF_PROC is None:
        _SELF_PROC = psutil.Process(os.getpid())
        _SELF_PROC.cpu_percent(interval=None)
    p = _SELF_PROC
    mb = 1048576.0
    mi = p.memory_info()
    try:
        mfi = p.memory_full_info()
        uss_bytes = int(getattr(mfi, "uss", 0) or 0)
    except (psutil.AccessDenied, AttributeError):
        uss_bytes = int(getattr(mi, "private", mi.rss) or mi.rss)
    cpu_pct = round(min(100.0, max(0.0, p.cpu_percent(interval=None) / _LOGICAL_CPUS)), 2)
    return {
        "pid": p.pid,
        "ws_mb": round(mi.rss / mb, 1),
        "private_ws_mb": round(uss_bytes / mb, 1),
        "private_bytes_mb": round(getattr(mi, "private", mi.rss) / mb, 1),
        "cpu_pct": cpu_pct,
        "threads": int(p.num_threads()),
        "handles": int(p.num_handles()) if hasattr(p, "num_handles") else 0,
        "uptime_seconds": max(0.0, time.monotonic() - _APP_START_MONO),
    }


def _safe_swap_metrics(win_mem: Any | None) -> tuple[int, int, float, bool]:
    """Read swap/page-file metrics safely even when Windows PDH counters are disabled."""
    try:
        swap = psutil.swap_memory()
        return int(swap.total), int(swap.used), round(float(swap.percent), 1), True
    except (RuntimeError, OSError) as exc:
        logger.debug("psutil.swap_memory unavailable (%s); using Win32 commit fallback.", exc)
        if win_mem is not None:
            swap_total = max(0, int(win_mem.commit_limit) - int(win_mem.physical_total))
            swap_used = max(0, int(win_mem.commit_total) - int(win_mem.physical_used))
            swap_used = min(swap_used, swap_total) if swap_total > 0 else 0
            swap_pct = round((swap_used / swap_total * 100.0) if swap_total > 0 else 0.0, 1)
            return swap_total, swap_used, swap_pct, True
        return 0, 0, 0.0, False


def get_memory_stats() -> dict[str, Any]:
    """
    Collect live system memory, commit, swap/page-file, and CPU statistics.

    Uses Windows native performance counters (GetPerformanceInfo + GlobalMemoryStatusEx)
    when available so physical RAM, cache, and commit figures match Windows Task Manager.
    """
    vm = psutil.virtual_memory()
    cpu = psutil.cpu_percent(interval=None)
    win_mem = get_windows_memory_metrics()
    swap_total, swap_used, swap_percent, swap_available = _safe_swap_metrics(win_mem)
    uptime_seconds = max(0.0, time.time() - psutil.boot_time())

    if win_mem is not None:
        total = win_mem.physical_total
        available = win_mem.physical_available
        used = win_mem.physical_used
        percent = round(win_mem.memory_load_percent, 1)
        cached = win_mem.system_cache
        commit_used = win_mem.commit_total
        commit_limit = win_mem.commit_limit
        commit_percent = win_mem.commit_percent
        process_count = win_mem.process_count
    else:
        total = vm.total
        available = vm.available
        used = vm.used
        percent = round(vm.percent, 1)
        cached = getattr(vm, "cached", 0)
        commit_used = used + swap_used
        commit_limit = total + swap_total
        commit_percent = round(
            (commit_used / commit_limit * 100.0) if commit_limit > 0 else 0.0, 1
        )
        process_count = len(psutil.pids())

    return {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "total": total,
        "available": available,
        "used": used,
        "percent": percent,
        "cached": cached,
        "commit_used": commit_used,
        "commit_limit": commit_limit,
        "commit_percent": commit_percent,
        "swap_total": swap_total,
        "swap_used": swap_used,
        "swap_percent": swap_percent,
        "swap_available": swap_available,
        "cpu": round(float(cpu), 1),
        "process_count": process_count,
        "uptime_seconds": uptime_seconds,
    }


class ConfigManager:
    """Load, validate, and persist application configuration in config.json."""

    def __init__(self, config_path: str | Path) -> None:
        self.path = Path(config_path)
        self._lock = threading.Lock()
        self.config: dict[str, Any] = self.load()

    def load(self) -> dict[str, Any]:
        with self._lock:
            merged = dict(DEFAULT_CONFIG)
            if self.path.exists():
                try:
                    raw = json.loads(self.path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        merged.update(raw)
                except (OSError, json.JSONDecodeError) as exc:
                    logger.warning("Invalid config.json (%s); using defaults.", exc)
            return self.validate(merged)

    @staticmethod
    def validate(cfg: dict[str, Any]) -> dict[str, Any]:
        validated = dict(DEFAULT_CONFIG)
        validated.update(cfg)

        theme_val = str(validated.get("theme", "dark")).lower()
        validated["theme"] = theme_val if theme_val in ("dark", "light", "system") else "dark"

        accent = str(validated.get("accent_color", "#00A8FF")).strip()
        if not accent.startswith("#") or len(accent) not in (4, 7):
            accent = "#00A8FF"
        validated["accent_color"] = accent

        try:
            scale = int(validated.get("ui_scale", 100))
        except (TypeError, ValueError):
            scale = 100
        validated["ui_scale"] = max(90, min(130, scale))

        try:
            interval = int(validated.get("refresh_interval", 2))
        except (TypeError, ValueError):
            interval = 2
        validated["refresh_interval"] = max(1, min(30, interval))

        try:
            warn = int(validated.get("memory_warning_threshold", 80))
        except (TypeError, ValueError):
            warn = 80
        warn = max(50, min(95, warn))

        try:
            crit = int(validated.get("memory_critical_threshold", 90))
        except (TypeError, ValueError):
            crit = 90
        crit = max(warn + 5, min(99, crit))

        validated["memory_warning_threshold"] = warn
        validated["memory_critical_threshold"] = crit

        for bool_key in (
            "auto_monitoring",
            "auto_optimization",
            "confirm_before_cleanup",
            "enable_notifications",
            "enable_history",
            "minimize_to_tray",
            "launch_on_startup",
        ):
            validated[bool_key] = bool(validated.get(bool_key, DEFAULT_CONFIG[bool_key]))

        # Safe default: never enable auto_optimization unless explicitly boolean True
        try:
            ret_days = int(validated.get("history_retention_days", 90))
        except (TypeError, ValueError):
            ret_days = 90
        validated["history_retention_days"] = max(7, min(365, ret_days))

        try:
            proc_ret = int(validated.get("process_history_retention_days", 30))
        except (TypeError, ValueError):
            proc_ret = 30
        validated["process_history_retention_days"] = max(1, min(90, proc_ret))

        log_level = str(validated.get("log_level", "INFO")).upper()
        if log_level not in ("DEBUG", "INFO", "WARNING", "ERROR"):
            log_level = "INFO"
        validated["log_level"] = log_level

        protected = validated.get("protected_processes")
        if not isinstance(protected, list) or not protected:
            validated["protected_processes"] = list(DEFAULT_CONFIG["protected_processes"])
        else:
            cleaned = [str(p).strip() for p in protected if str(p).strip()]
            # Always ensure core Windows processes stay protected
            core_required = {"System", "Registry", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "dwm.exe"}
            existing_lower = {p.lower() for p in cleaned}
            for req in core_required:
                if req.lower() not in existing_lower:
                    cleaned.append(req)
            validated["protected_processes"] = cleaned

        return validated

    def save(self, new_config: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            if new_config is not None:
                self.config = self.validate(new_config)
            else:
                self.config = self.validate(self.config)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.config, indent=2), encoding="utf-8")
            return dict(self.config)

    def reset_defaults(self) -> dict[str, Any]:
        return self.save(dict(DEFAULT_CONFIG))


class DatabaseManager:
    """Thread-safe SQLite persistence for memory, optimization, and process history."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA cache_size=-1024;")
            conn.execute("PRAGMA temp_store=FILE;")
            return conn
        except Exception:
            conn.close()
            raise

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            conn: sqlite3.Connection | None = None
            try:
                conn = self._connect()
                with conn:
                    conn.executescript(
                        """
                        CREATE TABLE IF NOT EXISTS memory_history (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp DATETIME NOT NULL,
                            ram_used REAL NOT NULL,
                            ram_available REAL NOT NULL,
                            ram_percent REAL NOT NULL,
                            commit_used REAL NOT NULL,
                            pagefile_used REAL NOT NULL,
                            cpu_percent REAL NOT NULL
                        );
                        CREATE INDEX IF NOT EXISTS idx_memory_history_ts
                            ON memory_history(timestamp);

                        CREATE TABLE IF NOT EXISTS optimization_history (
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
                        CREATE INDEX IF NOT EXISTS idx_optimization_history_ts
                            ON optimization_history(timestamp);

                        CREATE TABLE IF NOT EXISTS process_history (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp DATETIME NOT NULL,
                            process_name TEXT NOT NULL,
                            pid INTEGER NOT NULL,
                            working_set REAL NOT NULL,
                            private_bytes REAL NOT NULL,
                            cpu_percent REAL NOT NULL,
                            classification TEXT DEFAULT 'Unknown'
                        );
                        CREATE INDEX IF NOT EXISTS idx_process_history_ts
                            ON process_history(timestamp);
                        CREATE INDEX IF NOT EXISTS idx_process_history_name
                            ON process_history(process_name, pid);

                        CREATE TABLE IF NOT EXISTS startup_history (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp DATETIME NOT NULL,
                            entry_name TEXT NOT NULL,
                            source TEXT NOT NULL,
                            action TEXT NOT NULL,
                            success BOOLEAN NOT NULL,
                            details TEXT
                        );
                        CREATE INDEX IF NOT EXISTS idx_startup_history_ts
                            ON startup_history(timestamp);

                        CREATE TABLE IF NOT EXISTS analysis_history (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp DATETIME NOT NULL,
                            health_status TEXT NOT NULL,
                            findings_count INTEGER NOT NULL,
                            top_process TEXT,
                            summary TEXT
                        );
                        CREATE INDEX IF NOT EXISTS idx_analysis_history_ts
                            ON analysis_history(timestamp);
                        """
                    )
                    cols = {
                        row["name"]
                        for row in conn.execute("PRAGMA table_info(process_history)").fetchall()
                    }
                    if "classification" not in cols:
                        conn.execute(
                            "ALTER TABLE process_history ADD COLUMN classification TEXT DEFAULT 'Unknown'"
                        )
            except sqlite3.DatabaseError as exc:
                logger.error("SQLite initialization error (%s); attempting recovery.", exc)
                if conn is not None:
                    conn.close()
                    conn = None
                self._recover_corrupt_db()
            finally:
                if conn is not None:
                    conn.close()

    def _recover_corrupt_db(self) -> None:
        if self.db_path.exists():
            backup = self.db_path.with_suffix(f".corrupt_{int(time.time())}.db")
            try:
                os.replace(self.db_path, backup)
                logger.warning("Moved corrupt database to %s", backup)
            except OSError as exc:
                logger.error("Could not move corrupt database: %s", exc)
        conn = self._connect()
        try:
            with conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS memory_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp DATETIME NOT NULL,
                        ram_used REAL NOT NULL,
                        ram_available REAL NOT NULL,
                        ram_percent REAL NOT NULL,
                        commit_used REAL NOT NULL,
                        pagefile_used REAL NOT NULL,
                        cpu_percent REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS optimization_history (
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
                    CREATE TABLE IF NOT EXISTS process_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp DATETIME NOT NULL,
                        process_name TEXT NOT NULL,
                        pid INTEGER NOT NULL,
                        working_set REAL NOT NULL,
                        private_bytes REAL NOT NULL,
                        cpu_percent REAL NOT NULL,
                        classification TEXT DEFAULT 'Unknown'
                    );
                    CREATE TABLE IF NOT EXISTS startup_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp DATETIME NOT NULL,
                        entry_name TEXT NOT NULL,
                        source TEXT NOT NULL,
                        action TEXT NOT NULL,
                        success BOOLEAN NOT NULL,
                        details TEXT
                    );
                    CREATE TABLE IF NOT EXISTS analysis_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp DATETIME NOT NULL,
                        health_status TEXT NOT NULL,
                        findings_count INTEGER NOT NULL,
                        top_process TEXT,
                        summary TEXT
                    );
                    """
                )
        finally:
            conn.close()

    def record_memory_sample(self, stats: dict[str, Any]) -> None:
        self.record_memory_batch([stats])

    def record_memory_batch(self, samples: list[dict[str, Any]]) -> None:
        if not samples:
            return
        gb = 1024 ** 3
        rows = [
            (
                s.get("timestamp") or datetime.now().isoformat(timespec="seconds"),
                round(s["used"] / gb, 4),
                round(s["available"] / gb, 4),
                float(s["percent"]),
                round(s["commit_used"] / gb, 4),
                round(s["swap_used"] / gb, 4),
                float(s["cpu"]),
            )
            for s in samples
        ]
        with self._lock:
            try:
                with self._session() as conn:
                    conn.executemany(
                        """
                        INSERT INTO memory_history (
                            timestamp, ram_used, ram_available, ram_percent,
                            commit_used, pagefile_used, cpu_percent
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        rows,
                    )
            except sqlite3.Error as exc:
                logger.error("Failed to record memory sample(s): %s", exc)

    def get_database_size_kb(self) -> float:
        try:
            return round(self.db_path.stat().st_size / 1024.0, 1) if self.db_path.exists() else 0.0
        except OSError:
            return 0.0

    def record_process_samples(self, processes: list[dict[str, Any]], timestamp: str | None = None) -> None:
        if not processes:
            return
        ts = timestamp or datetime.now().isoformat(timespec="seconds")
        rows = [
            (
                ts,
                str(p.get("name", "unknown")),
                int(p.get("pid", 0)),
                float(p.get("ram_mb", 0.0)),
                float(p.get("private_mb", 0.0)),
                float(p.get("cpu", 0.0)),
                str(p.get("classification") or p.get("category") or "Unknown"),
            )
            for p in processes
        ]
        with self._lock:
            try:
                with self._session() as conn:
                    conn.executemany(
                        """
                        INSERT INTO process_history (
                            timestamp, process_name, pid, working_set, private_bytes, cpu_percent, classification
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        rows,
                    )
            except sqlite3.Error as exc:
                logger.error("Failed to record process samples: %s", exc)

    def record_startup_change(
        self, entry_name: str, source: str, action: str, success: bool, details: str
    ) -> None:
        ts = datetime.now().isoformat(timespec="seconds")
        with self._lock:
            try:
                with self._session() as conn:
                    conn.execute(
                        """
                        INSERT INTO startup_history (
                            timestamp, entry_name, source, action, success, details
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (ts, entry_name, source, action, 1 if success else 0, details),
                    )
            except sqlite3.Error as exc:
                logger.error("Failed to record startup change: %s", exc)

    def get_startup_history(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            try:
                with self._session() as conn:
                    rows = conn.execute(
                        """
                        SELECT id, timestamp, entry_name, source, action, success, details
                        FROM startup_history
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (limit,),
                    ).fetchall()
                    return [dict(r) for r in rows]
            except sqlite3.Error as exc:
                logger.error("Failed to read startup history: %s", exc)
                return []

    def record_optimization(
        self,
        action: str,
        process_name: str,
        pid: int,
        success: bool,
        before_memory_mb: float,
        after_memory_mb: float,
        details: str,
    ) -> None:
        ts = datetime.now().isoformat(timespec="seconds")
        with self._lock:
            try:
                with self._session() as conn:
                    conn.execute(
                        """
                        INSERT INTO optimization_history (
                            timestamp, action, process_name, pid, success,
                            before_memory, after_memory, details
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ts,
                            action,
                            process_name,
                            int(pid),
                            1 if success else 0,
                            round(float(before_memory_mb), 2),
                            round(float(after_memory_mb), 2),
                            details,
                        ),
                    )
            except sqlite3.Error as exc:
                logger.error("Failed to record optimization event: %s", exc)

    def get_memory_history(self, hours: int = 24, limit: int = 1000) -> list[dict[str, Any]]:
        cutoff = (datetime.now() - timedelta(hours=hours)).isoformat(timespec="seconds")
        with self._lock:
            try:
                with self._session() as conn:
                    rows = conn.execute(
                        """
                        SELECT timestamp, ram_used, ram_available, ram_percent,
                               commit_used, pagefile_used, cpu_percent
                        FROM memory_history
                        WHERE timestamp >= ?
                        ORDER BY timestamp ASC
                        LIMIT ?
                        """,
                        (cutoff, limit),
                    ).fetchall()
                    return [dict(r) for r in rows]
            except sqlite3.Error as exc:
                logger.error("Failed to read memory history: %s", exc)
                return []

    def get_daily_summaries(self, days: int = 30) -> list[dict[str, Any]]:
        cutoff = (datetime.now() - timedelta(days=days)).isoformat(timespec="seconds")
        with self._lock:
            try:
                with self._session() as conn:
                    rows = conn.execute(
                        """
                        SELECT substr(timestamp, 1, 10) AS day,
                               COUNT(*) AS samples,
                               ROUND(AVG(ram_percent), 1) AS avg_ram_pct,
                               ROUND(MAX(ram_percent), 1) AS max_ram_pct,
                               ROUND(AVG(ram_available), 2) AS avg_avail_gb,
                               ROUND(AVG(cpu_percent), 1) AS avg_cpu_pct
                        FROM memory_history
                        WHERE timestamp >= ?
                        GROUP BY substr(timestamp, 1, 10)
                        ORDER BY day DESC
                        """,
                        (cutoff,),
                    ).fetchall()
                    return [dict(r) for r in rows]
            except sqlite3.Error as exc:
                logger.error("Failed to query daily summaries: %s", exc)
                return []

    def get_optimization_history(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            try:
                with self._session() as conn:
                    rows = conn.execute(
                        """
                        SELECT id, timestamp, action, process_name, pid, success,
                               before_memory, after_memory, details
                        FROM optimization_history
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (limit,),
                    ).fetchall()
                    return [dict(r) for r in rows]
            except sqlite3.Error as exc:
                logger.error("Failed to read optimization history: %s", exc)
                return []

    def get_process_trend(
        self, process_name: str, limit: int = 60, pid: int | None = None
    ) -> list[dict[str, Any]]:
        with self._lock:
            try:
                with self._session() as conn:
                    if pid is not None:
                        rows = conn.execute(
                            """
                            SELECT timestamp, pid, working_set, private_bytes, cpu_percent
                            FROM process_history
                            WHERE LOWER(process_name) = LOWER(?) AND pid = ?
                            ORDER BY id DESC
                            LIMIT ?
                            """,
                            (process_name, int(pid), limit),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            """
                            SELECT timestamp,
                                   MAX(pid) AS pid,
                                   ROUND(SUM(working_set), 2) AS working_set,
                                   ROUND(SUM(private_bytes), 2) AS private_bytes,
                                   ROUND(MIN(100.0, SUM(cpu_percent)), 1) AS cpu_percent
                            FROM process_history
                            WHERE LOWER(process_name) = LOWER(?)
                            GROUP BY timestamp
                            ORDER BY MAX(id) DESC
                            LIMIT ?
                            """,
                            (process_name, limit),
                        ).fetchall()
                    return list(reversed([dict(r) for r in rows]))
            except sqlite3.Error as exc:
                logger.error("Failed to read process trend: %s", exc)
                return []

    def enforce_retention(
        self, memory_days: int = 90, process_days: int = 30
    ) -> None:
        mem_cutoff = (datetime.now() - timedelta(days=memory_days)).isoformat(timespec="seconds")
        proc_cutoff = (datetime.now() - timedelta(days=process_days)).isoformat(timespec="seconds")
        with self._lock:
            try:
                with self._session() as conn:
                    conn.execute("DELETE FROM memory_history WHERE timestamp < ?", (mem_cutoff,))
                    conn.execute("DELETE FROM process_history WHERE timestamp < ?", (proc_cutoff,))
            except sqlite3.Error as exc:
                logger.error("Failed to enforce history retention: %s", exc)

    def record_analysis(
        self, health_status: str, findings_count: int, top_process: str, summary: str
    ) -> None:
        ts = datetime.now().isoformat(timespec="seconds")
        with self._lock:
            try:
                with self._session() as conn:
                    conn.execute(
                        """
                        INSERT INTO analysis_history (
                            timestamp, health_status, findings_count, top_process, summary
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (ts, health_status, int(findings_count), top_process, summary),
                    )
            except sqlite3.Error as exc:
                logger.error("Failed to record analysis event: %s", exc)

    def get_analysis_history(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            try:
                with self._session() as conn:
                    rows = conn.execute(
                        """
                        SELECT id, timestamp, health_status, findings_count, top_process, summary
                        FROM analysis_history
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (limit,),
                    ).fetchall()
                    return [dict(r) for r in rows]
            except sqlite3.Error as exc:
                logger.error("Failed to read analysis history: %s", exc)
                return []

    def clear_history(self) -> None:
        """Delete all stored historical records across all SQLite tables."""
        with self._lock:
            try:
                with self._session() as conn:
                    for tbl in (
                        "memory_history",
                        "optimization_history",
                        "process_history",
                        "startup_history",
                        "analysis_history",
                    ):
                        conn.execute(f"DELETE FROM {tbl}")
            except sqlite3.Error as exc:
                logger.error("Failed to clear history: %s", exc)

    def export_history_csv(self, output_path: str | Path, table: str = "memory_history") -> int:
        allowed_tables = {
            "memory_history",
            "optimization_history",
            "process_history",
            "startup_history",
            "analysis_history",
        }
        if table not in allowed_tables:
            raise ValueError(f"Unsupported table export: {table}")
        with self._lock:
            with self._session() as conn:
                rows = conn.execute(f"SELECT * FROM {table} ORDER BY id DESC").fetchall()
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", newline="", encoding="utf-8") as fh:
            if not rows:
                fh.write("No records available\n")
                return 0
            writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            for r in rows:
                writer.writerow(dict(r))
        return len(rows)
