"""Unit tests for RamRevive memory monitoring, analyzer, config, and SQLite storage."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from core.analyzer import MemoryAnalyzer
from core.monitor import ConfigManager, DatabaseManager, get_memory_stats
from core.process_manager import ProcessManager
from core.windows_api import get_windows_memory_metrics


def _make_stats(
    total_gb: float = 16.0,
    used_pct: float = 50.0,
    commit_pct: float = 50.0,
    swap_pct: float = 10.0,
) -> dict:
    gb = 1024 ** 3
    total = int(total_gb * gb)
    used = int(total * (used_pct / 100.0))
    available = total - used
    return {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "total": total,
        "available": available,
        "used": used,
        "percent": used_pct,
        "cached": int(2.0 * gb),
        "commit_used": int(total * (commit_pct / 100.0)),
        "commit_limit": total,
        "commit_percent": commit_pct,
        "swap_total": int(4.0 * gb),
        "swap_used": int(4.0 * gb * (swap_pct / 100.0)),
        "swap_percent": swap_pct,
        "cpu": 18.5,
        "process_count": 120,
    }


def _make_proc(
    pid: int,
    name: str,
    ram_mb: float,
    category: str = "User Application",
    protected: bool = False,
    create_time: float = 1000.0,
) -> dict:
    return {
        "pid": pid,
        "name": name,
        "ram_mb": ram_mb,
        "private_mb": ram_mb * 0.8,
        "cpu": 2.0,
        "status": "running",
        "exe": f"C:\\Apps\\{name}",
        "create_time": create_time,
        "category": category,
        "protected": protected,
        "access_denied": False,
    }


def test_live_memory_stats_match_windows_counters() -> None:
    stats = get_memory_stats()
    assert stats["total"] > 0
    assert 0 <= stats["available"] <= stats["total"]
    assert 0.0 <= stats["percent"] <= 100.0
    assert stats["commit_limit"] >= stats["total"]

    win = get_windows_memory_metrics()
    if win is not None:
        assert stats["total"] == win.physical_total
        assert abs(stats["used"] - win.physical_used) < 64 * 1024 * 1024


def test_analyzer_healthy_state_does_not_flag_cache() -> None:
    analyzer = MemoryAnalyzer(warning_threshold=80, critical_threshold=90)
    stats = _make_stats(used_pct=45.0, commit_pct=40.0, swap_pct=5.0)
    procs = [_make_proc(1234, "notepad.exe", 40.0)]
    result = analyzer.analyze(stats, procs)

    assert result["health_status"] == "Healthy"
    assert any(f.title == "Memory State Healthy" for f in result["findings"])


def test_analyzer_detects_sustained_critical_and_pressure() -> None:
    analyzer = MemoryAnalyzer(warning_threshold=80, critical_threshold=90)
    procs = [_make_proc(5001, "chrome.exe", 3500.0, category="Browser")]

    # Feed 3 consecutive high-pressure observations
    res = {}
    for _ in range(3):
        stats = _make_stats(used_pct=92.5, commit_pct=88.0, swap_pct=82.0)
        res = analyzer.analyze(stats, procs)

    titles = [f.title for f in res["findings"]]
    assert res["health_status"] == "Critical Pressure"
    assert "Critical Physical RAM Utilization" in titles
    assert "Low Available Physical Memory" in titles
    assert "System Memory Pressure Detected" in titles
    assert "High Page-File Utilization" in titles


def test_analyzer_leak_detection_requires_multiple_observations() -> None:
    analyzer = MemoryAnalyzer()
    stats = _make_stats(used_pct=65.0)

    # Single spike should NOT diagnose a leak
    res1 = analyzer.analyze(stats, [_make_proc(9001, "leaky_app.exe", 900.0)])
    assert not any(f.category == "Potential Memory Leak" for f in res1["findings"])

    # Sustained monotonic growth across 4 samples SHOULD trigger warning
    for size in (980.0, 1080.0, 1200.0):
        res_n = analyzer.analyze(stats, [_make_proc(9001, "leaky_app.exe", size)])

    assert any(f.category == "Potential Memory Leak" for f in res_n["findings"])


def test_candidate_scoring_weights_and_ordering() -> None:
    analyzer = MemoryAnalyzer()
    stats = _make_stats(total_gb=16.0, used_pct=82.0)
    heavy = _make_proc(2001, "heavy.exe", 2600.0, category="User Application")
    light = _make_proc(2002, "light.exe", 120.0, category="User Application")
    scored = analyzer.score_candidates(stats, [light, heavy])

    assert scored[0]["pid"] == 2001
    assert scored[0]["score"] > scored[1]["score"]
    assert 0.0 <= scored[0]["score"] <= 100.0


def test_config_validation_enforces_safe_bounds(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    mgr = ConfigManager(cfg_path)
    saved = mgr.save(
        {
            "theme": "invalid_theme",
            "refresh_interval": 0,
            "memory_warning_threshold": 85,
            "memory_critical_threshold": 70,  # invalid < warn
            "protected_processes": ["custom.exe"],
        }
    )
    assert saved["theme"] == "dark"
    assert saved["refresh_interval"] == 1
    assert saved["memory_critical_threshold"] >= saved["memory_warning_threshold"] + 5
    # Core Windows processes remain protected even when customized
    lowered = {p.lower() for p in saved["protected_processes"]}
    assert "csrss.exe" in lowered
    assert "lsass.exe" in lowered
    assert "custom.exe" in lowered


def test_database_roundtrip_and_csv_export(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "test.db")
    stats = _make_stats(used_pct=55.0)
    db.record_memory_sample(stats)
    db.record_process_samples([_make_proc(1111, "demo.exe", 250.0)], stats["timestamp"])
    db.record_optimization(
        action="trim_working_set",
        process_name="demo.exe",
        pid=1111,
        success=True,
        before_memory_mb=250.0,
        after_memory_mb=180.0,
        details="Test trim",
    )

    mem_rows = db.get_memory_history(hours=24)
    opt_rows = db.get_optimization_history()
    proc_rows = db.get_process_trend("demo.exe")
    summaries = db.get_daily_summaries(days=7)

    assert len(mem_rows) == 1
    assert len(opt_rows) == 1
    assert opt_rows[0]["after_memory"] == 180.0
    assert len(proc_rows) == 1
    assert len(summaries) == 1

    csv_file = tmp_path / "export.csv"
    exported = db.export_history_csv(csv_file, table="memory_history")
    assert exported == 1
    assert "ram_percent" in csv_file.read_text(encoding="utf-8")


def test_process_manager_lists_and_protects() -> None:
    pm = ProcessManager(["lsass.exe", "csrss.exe"])
    assert pm.is_protected(4, "System")
    assert pm.is_protected(500, "lsass.exe")
    assert not pm.is_protected(99999, "notepad.exe", r"C:\Windows\notepad.exe")

    res = pm.get_process_list(include_full_details=False)
    assert res["total_count"] >= 1
    assert res["processes"][0]["ram_mb"] >= res["processes"][-1]["ram_mb"]


def test_classification_engine_and_safety_assessments() -> None:
    pm = ProcessManager()
    assert pm.classify_process(1200, "chrome.exe", r"C:\Program Files\Google\Chrome\chrome.exe", "Google LLC", False, True, False, False) == "User Application"
    assert pm.classify_process(1201, "Discord.exe", r"C:\Users\u\AppData\Local\Discord\Discord.exe", "Discord Inc.", False, False, False, False) == "Background User Application"
    assert pm.classify_process(1202, "svchost.exe", r"C:\Windows\System32\svchost.exe", "Microsoft", True, False, False, False) == "Windows Service"
    assert pm.classify_process(1203, "csrss.exe", r"C:\Windows\System32\csrss.exe", "Microsoft", False, False, False, False) == "Windows System"
    assert pm.classify_process(1204, "MsMpEng.exe", r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe", "Microsoft", True, False, False, False) == "Security Application"
    assert pm.classify_process(1205, "OneDrive.exe", r"C:\Users\u\AppData\Local\OneDrive.exe", "Microsoft", False, False, True, False) == "Startup Application"
    assert pm.classify_process(1206, "mystery.exe", "", "", False, False, False, True) == "Unknown"

    # Safety rules: Unknown cannot be bulk closed; Security/Service cannot be trimmed or closed
    sec_a = pm.safety.assess(1204, "MsMpEng.exe", "Security Application")
    assert sec_a.is_protected and not sec_a.safe_for_close and not sec_a.safe_for_bulk_close

    unk_a = pm.safety.assess(1206, "mystery.exe", "Unknown")
    assert not unk_a.safe_for_bulk_close and not unk_a.safe_for_trim

    usr_a = pm.safety.assess(1200, "chrome.exe", "User Application")
    assert usr_a.safe_for_trim and usr_a.safe_for_close and usr_a.safe_for_bulk_close


def test_application_grouping_and_single_app_analysis() -> None:
    pm = ProcessManager()
    procs = [
        {
            "pid": 1001,
            "ppid": 500,
            "name": "chrome.exe",
            "app_name": "Google Chrome",
            "publisher": "Google LLC",
            "ram_mb": 400.0,
            "private_mb": 300.0,
            "cpu": 3.0,
            "status": "running",
            "exe": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "create_time": 100.0,
            "threads": 20,
            "handles": 400,
            "has_window": True,
            "is_startup": False,
            "classification": "User Application",
            "protected": False,
            "safe_for_trim": True,
            "safe_for_close": True,
            "safe_for_bulk_close": True,
            "safety_label": "Eligible (User App)",
            "safety_reason": "Eligible",
        },
        {
            "pid": 1002,
            "ppid": 1001,
            "name": "chrome.exe",
            "app_name": "Google Chrome",
            "publisher": "Google LLC",
            "ram_mb": 840.0,
            "private_mb": 700.0,
            "cpu": 5.0,
            "status": "running",
            "exe": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "create_time": 101.0,
            "threads": 15,
            "handles": 200,
            "has_window": False,
            "is_startup": False,
            "classification": "User Application",
            "protected": False,
            "safe_for_trim": True,
            "safe_for_close": True,
            "safe_for_bulk_close": True,
            "safety_label": "Eligible (User App)",
            "safety_reason": "Eligible",
        },
    ]
    grouped = pm.group_applications(procs)
    assert len(grouped) == 1
    assert grouped[0]["process_count"] == 2
    assert grouped[0]["ram_mb"] == 1240.0
    assert grouped[0]["primary_pid"] == 1001

    analyzer = MemoryAnalyzer()
    report = analyzer.analyze_application_group(grouped[0], _make_stats(total_gb=16.0))
    assert report["app_name"] == "Google Chrome"
    assert len(report["observations"]) >= 3


def test_startup_enumeration_and_history_logging(tmp_path: Path) -> None:
    from core.windows_api import get_startup_entries

    entries = get_startup_entries()
    assert isinstance(entries, list)

    db = DatabaseManager(tmp_path / "startup.db")
    db.record_startup_change("DemoUpdater", "HKCU", "disable", True, "Disabled in test")
    rows = db.get_startup_history()
    assert len(rows) == 1
    assert rows[0]["entry_name"] == "DemoUpdater"


def test_analyzer_handles_os_dominant_memory_without_targeting_os() -> None:
    analyzer = MemoryAnalyzer(warning_threshold=80, critical_threshold=90)
    stats = _make_stats(total_gb=16.0, used_pct=86.0)
    procs = [
        _make_proc(4, "System", 4200.0, category="Windows System", protected=True),
        _make_proc(500, "dwm.exe", 900.0, category="Windows System", protected=True),
        _make_proc(3001, "notepad.exe", 60.0, category="User Application", protected=False),
    ]

    result = {}
    for growth in (4200.0, 4280.0, 4360.0, 4440.0):
        procs[0]["ram_mb"] = growth
        result = analyzer.analyze(stats, procs)

    scored = result["scored_processes"]
    sys_item = next(p for p in scored if p["name"] == "System")
    user_item = next(p for p in scored if p["name"] == "notepad.exe")
    assert sys_item["score"] == 0.0
    assert sys_item["actionable"] is False
    assert user_item["actionable"] is True
    assert scored[0]["name"] == "notepad.exe"

    titles = [f.title for f in result["findings"]]
    assert "Memory Primarily Used by Windows OS" in titles
    assert not any(f.category == "Potential Memory Leak" and "System" in f.title for f in result["findings"])
