"""Unit tests for RamRevive safe optimization safeguards and verification."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

from core.analyzer import MemoryAnalyzer
from core.monitor import DatabaseManager
from core.optimizer import OptimizationCandidate, SafeOptimizer
from core.process_manager import ProcessManager
from core.windows_api import empty_working_set, run_powershell


def test_optimizer_never_trims_protected_process(tmp_path: Path) -> None:
    pm = ProcessManager(["lsass.exe", "csrss.exe", "services.exe"])
    analyzer = MemoryAnalyzer()
    db = DatabaseManager(tmp_path / "opt.db")
    optimizer = SafeOptimizer(pm, analyzer, db)

    protected_cand = OptimizationCandidate(
        pid=4,
        name="System",
        ram_mb=512.0,
        private_mb=200.0,
        category="Protected System",
        score=50.0,
        create_time=0.0,
        exe="",
        suggested_action="trim",
        reason="Test protected guard",
    )

    report = optimizer.execute_plan(
        release_self_gc=True,
        trim_candidates=[protected_cand],
        close_candidates=[],
    )

    assert len(report.results) == 2
    assert report.results[0].action == "release_self_gc"
    assert report.results[0].success is True
    assert report.results[1].action == "trim_working_set"
    assert report.results[1].success is False
    assert "protected" in report.results[1].details.lower()

    logged = db.get_optimization_history()
    assert len(logged) == 2


def test_pid_reuse_guard_rejects_mismatched_create_time() -> None:
    # Spawn a harmless sleeping Python child process, verify wrong create_time fails safely
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
    try:
        time.sleep(0.2)
        ok, msg = empty_working_set(proc.pid, expected_create_time=10.0)
        assert ok is False
        assert "mismatch" in msg.lower() or "reused" in msg.lower()

        # Matching creation time should succeed on Windows
        import psutil

        real_ct = psutil.Process(proc.pid).create_time()
        ok2, msg2 = empty_working_set(proc.pid, expected_create_time=real_ct)
        if sys.platform == "win32":
            assert ok2 is True, msg2
    finally:
        proc.terminate()
        proc.wait(timeout=3)


def test_graceful_close_refuses_own_and_protected_processes(tmp_path: Path) -> None:
    pm = ProcessManager(["explorer.exe"])
    ok_self, msg_self = pm.graceful_close_process(os.getpid())
    assert ok_self is False
    assert "protected" in msg_self.lower()

    ok_sys, msg_sys = pm.graceful_close_process(4)
    assert ok_sys is False
    assert "protected" in msg_sys.lower()


def test_graceful_close_terminates_non_protected_child(tmp_path: Path) -> None:
    pm = ProcessManager([])
    analyzer = MemoryAnalyzer()
    db = DatabaseManager(tmp_path / "close.db")
    optimizer = SafeOptimizer(pm, analyzer, db)

    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
    try:
        time.sleep(0.25)
        snap = pm.get_process_snapshot_by_pid(child.pid)
        assert snap is not None
        cand = OptimizationCandidate(
            pid=child.pid,
            name=snap["name"],
            ram_mb=snap["ram_mb"],
            private_mb=snap["private_mb"],
            category="User Application",
            score=40.0,
            create_time=snap["create_time"],
            exe=snap["exe"],
            suggested_action="close",
            reason="Test graceful close",
        )
        report = optimizer.execute_plan(
            release_self_gc=False,
            trim_candidates=[],
            close_candidates=[cand],
        )
        assert len(report.results) == 1
        assert report.results[0].success is True
        assert child.poll() is not None
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=3)


def test_build_optimization_plan_excludes_protected(tmp_path: Path) -> None:
    pm = ProcessManager()
    analyzer = MemoryAnalyzer()
    optimizer = SafeOptimizer(pm, analyzer, DatabaseManager(tmp_path / "plan.db"))

    plan = optimizer.build_optimization_plan(min_working_set_mb=10.0, max_candidates=10)
    assert "initial_stats" in plan
    assert plan["excluded_protected_count"] >= 1
    for cand in plan["candidates"]:
        assert not pm.is_protected(cand.pid, cand.name, cand.exe)


def test_run_powershell_timeout_handled_cleanly() -> None:
    if sys.platform != "win32":
        return
    res = run_powershell("Start-Sleep -Seconds 3", timeout=1)
    assert res["success"] is False
    assert "timed out" in res["error"].lower()


def test_trim_and_bulk_close_application_groups(tmp_path: Path) -> None:
    pm = ProcessManager([])
    analyzer = MemoryAnalyzer()
    db = DatabaseManager(tmp_path / "bulk.db")
    optimizer = SafeOptimizer(pm, analyzer, db)

    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
    try:
        time.sleep(0.25)
        snap = pm.get_process_snapshot_by_pid(child.pid)
        assert snap is not None

        eligible_group = {
            "group_key": f"pid:{child.pid}",
            "app_name": "Test Worker App",
            "process_name": snap["name"],
            "primary_pid": child.pid,
            "pids": [child.pid],
            "create_times": {child.pid: snap["create_time"]},
            "process_count": 1,
            "ram_mb": snap["ram_mb"],
            "private_mb": snap["private_mb"],
            "classification": "User Application",
            "protected": False,
            "safe_for_trim": True,
            "safe_for_close": True,
            "safe_for_bulk_close": True,
            "safety_reason": "Eligible",
            "subprocesses": [
                {
                    "pid": child.pid,
                    "name": snap["name"],
                    "ram_mb": snap["ram_mb"],
                    "private_mb": snap["private_mb"],
                    "create_time": snap["create_time"],
                    "exe": snap["exe"],
                    "classification": "User Application",
                }
            ],
        }
        protected_group = {
            "group_key": "name:lsass.exe",
            "app_name": "Local Security Authority",
            "process_name": "lsass.exe",
            "primary_pid": 4,
            "pids": [4],
            "create_times": {4: 0.0},
            "process_count": 1,
            "ram_mb": 40.0,
            "classification": "Security Application",
            "protected": True,
            "safe_for_trim": False,
            "safe_for_close": False,
            "safe_for_bulk_close": False,
            "safety_reason": "Active security/system process",
            "subprocesses": [],
        }

        # 1. Trim memory without closing
        trim_report = optimizer.trim_application_group(eligible_group)
        assert len(trim_report.results) == 1
        assert trim_report.results[0].action == "trim_working_set"
        assert child.poll() is None

        # 2. Bulk close closes eligible child and excludes protected group
        bulk_report = optimizer.close_application_groups(
            [eligible_group, protected_group], bulk=True
        )
        assert len(bulk_report.results) == 2
        assert bulk_report.results[0].success is True
        assert bulk_report.results[1].success is False
        assert "excluded" in bulk_report.results[1].details.lower()
        assert child.poll() is not None
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=3)


def test_force_close_refuses_protected_pid() -> None:
    pm = ProcessManager(["csrss.exe"])
    res = pm.force_close_application([4, os.getpid()])
    assert res["success"] is False
    assert len(res["remaining_pids"]) == 2
