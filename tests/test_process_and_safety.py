"""Tests for SafetyEngine edge cases and ProcessManager error/edge handling."""

from __future__ import annotations

import os
from unittest.mock import MagicMock, patch

import psutil

from core.process_manager import ProcessManager
from core.safety import SafetyEngine


def test_safety_engine_protects_all_critical_and_security_categories() -> None:
    se = SafetyEngine(["custom_protected.exe"])

    assert se.is_core_protected(0, "System Idle Process")
    assert se.is_core_protected(4, "System")
    assert se.is_core_protected(os.getpid(), "python.exe")
    assert se.is_core_protected(100, "custom_protected.exe")
    assert se.is_core_protected(200, "any.exe", exe_path=r"C:\Windows\System32\lsass.exe")
    assert se.is_security_process("unknown.exe", publisher="CrowdStrike, Inc.")
    assert se.is_security_process("agent.exe", exe_path=r"C:\ProgramData\Microsoft\Windows Defender\agent.exe")

    self_a = se.assess(os.getpid(), "python.exe", "User Application")
    assert self_a.is_protected and not self_a.safe_for_close

    sys_a = se.assess(4, "System", "Windows System")
    assert sys_a.is_protected and not sys_a.safe_for_trim

    svc_a = se.assess(900, "svchost.exe", "Windows Service", is_service=True)
    assert svc_a.is_protected and not svc_a.safe_for_bulk_close

    os_a = se.assess(901, "dwm.exe", "Windows System")
    assert os_a.is_protected and not os_a.safe_for_close

    bg_a = se.assess(902, "trayhelper.exe", "Background User Application")
    assert not bg_a.is_protected and bg_a.safe_for_trim and bg_a.safe_for_bulk_close


def test_process_manager_handles_access_denied_and_no_such_process() -> None:
    pm = ProcessManager()

    # Fake process raising AccessDenied on memory_full_info & exe, falling back to memory_info
    p_denied = MagicMock()
    p_denied.info = {"pid": 8888, "ppid": 100, "name": "restricted.exe", "status": "running", "create_time": 123.0}
    p_denied.cpu_percent.return_value = 4.0
    p_denied.memory_full_info.side_effect = psutil.AccessDenied(8888)
    p_denied.memory_info.return_value = MagicMock(rss=100 * 1024 * 1024, private=50 * 1024 * 1024)
    p_denied.exe.side_effect = psutil.AccessDenied(8888)
    p_denied.num_threads.side_effect = psutil.AccessDenied(8888)
    p_denied.num_handles.side_effect = psutil.AccessDenied(8888)

    p_gone = MagicMock()
    p_gone.info = {"pid": 8889, "ppid": 100, "name": "gone.exe", "status": "running", "create_time": 124.0}
    p_gone.memory_full_info.side_effect = psutil.NoSuchProcess(8889)

    with (
        patch("core.process_manager.psutil.process_iter", return_value=[p_denied, p_gone]),
        patch("core.process_manager.get_service_pid_map", return_value={}),
        patch("core.process_manager.get_windowed_pids", return_value=set()),
    ):
        res = pm.get_process_list(include_full_details=True)
        assert res["total_count"] == 1
        item = res["processes"][0]
        assert item["pid"] == 8888
        assert item["access_denied"] is True
        assert item["classification"] == "Unknown"
        assert item["safe_for_bulk_close"] is False


def test_graceful_close_application_handles_remaining_pid_and_pid_reuse() -> None:
    pm = ProcessManager()
    # Non-existent PID should report already exited cleanly
    res_gone = pm.graceful_close_application([999998], create_times={999998: 1.0})
    assert res_gone["success"] is True

    # Force close with mocked AccessDenied and PID reuse
    mock_proc = MagicMock()
    mock_proc.name.return_value = "app.exe"
    mock_proc.exe.return_value = r"C:\Apps\app.exe"
    mock_proc.create_time.return_value = 9999.0
    with patch("core.process_manager.psutil.Process", return_value=mock_proc):
        res_reuse = pm.force_close_application([7777], create_times={7777: 100.0})
        assert res_reuse["success"] is False
        assert "mismatch" in res_reuse["details"].lower()

        mock_proc.kill.side_effect = psutil.AccessDenied(7777)
        res_denied = pm.force_close_application([7777], create_times={7777: 9999.0})
        assert res_denied["success"] is False
        assert "access denied" in res_denied["details"].lower()


def test_shell_host_protection_and_group_window_promotion() -> None:
    pm = ProcessManager()
    # SystemApps shell host stays Windows System even if holding a window
    cls_shell = pm.classify_process(
        pid=5001,
        name="TextInputHost.exe",
        exe_path=r"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS\TextInputHost.exe",
        publisher="Microsoft Corporation",
        is_service=False,
        has_window=True,
        is_startup=False,
        access_denied=False,
    )
    assert cls_shell == "Windows System"

    # Own process classifies cleanly as User Application (with Protected Self in SafetyEngine)
    cls_self = pm.classify_process(
        pid=os.getpid(),
        name="python.exe",
        exe_path="",
        publisher="",
        is_service=False,
        has_window=False,
        is_startup=False,
        access_denied=False,
    )
    assert cls_self == "User Application"

    # When higher-RAM renderer is non-windowed Startup/Background and sibling holds window,
    # group_applications promotes the whole app cleanly to User Application.
    procs = [
        {
            "pid": 1001, "name": "discord.exe", "app_name": "Discord", "exe": r"C:\Apps\Discord\Discord.exe",
            "ram_mb": 400.0, "private_mb": 300.0, "cpu": 1.0, "status": "running", "create_time": 10.0,
            "has_window": False, "is_startup": True, "protected": False, "classification": "Startup Application",
            "safe_for_trim": True, "safe_for_close": True, "safe_for_bulk_close": True,
            "safety_label": "Eligible (Background)", "safety_reason": "BG", "publisher": "Discord Inc.",
        },
        {
            "pid": 1002, "name": "discord.exe", "app_name": "Discord", "exe": r"C:\Apps\Discord\Discord.exe",
            "ram_mb": 120.0, "private_mb": 90.0, "cpu": 0.5, "status": "running", "create_time": 11.0,
            "has_window": True, "is_startup": True, "protected": False, "classification": "User Application",
            "safe_for_trim": True, "safe_for_close": True, "safe_for_bulk_close": True,
            "safety_label": "Eligible (User App)", "safety_reason": "User", "publisher": "Discord Inc.",
        },
    ]
    groups = pm.group_applications(procs)
    assert len(groups) == 1
    assert groups[0]["classification"] == "User Application"
    assert groups[0]["has_window"] is True
    assert groups[0]["primary_pid"] == 1002
    assert groups[0]["ram_mb"] == 520.0


def test_media_players_and_external_apps_are_not_protected() -> None:
    from core.process_manager import _resolve_app_title

    pm = ProcessManager()
    samples = [
        ("MediaPlayer.exe", r"C:\Program Files\WindowsApps\Microsoft.Media.Player\MediaPlayer.exe", False),
        ("Video.UI.exe", r"C:\Program Files\WindowsApps\Microsoft.ZuneVideo\Video.UI.exe", False),
        ("wmplayer.exe", r"C:\Program Files (x86)\Windows Media Player\wmplayer.exe", False),
        ("Photos.exe", r"C:\Program Files\WindowsApps\Microsoft.Windows.Photos\Photos.exe", False),
        ("vlc.exe", r"C:\Program Files\VideoLAN\VLC\vlc.exe", True),
        ("notepad.exe", r"C:\Windows\System32\notepad.exe", False),
    ]
    for exe_name, exe_path, has_win in samples:
        cls = pm.classify_process(
            pid=99999,
            name=exe_name,
            exe_path=exe_path,
            publisher="Microsoft Corporation",
            is_service=False,
            has_window=has_win,
            is_startup=False,
            access_denied=False,
        )
        assert cls in ("User Application", "Background User Application")
        assessment = pm.safety.assess(
            pid=99999,
            name=exe_name,
            classification=cls,
            exe_path=exe_path,
            publisher="Microsoft Corporation",
            is_service=False,
        )
        assert not assessment.is_protected
        assert assessment.safe_for_trim
        assert assessment.safe_for_close
        assert assessment.safe_for_bulk_close

    # RamRevive itself remains protected even by executable name
    self_cls = pm.classify_process(
        pid=88888,
        name="RamRevive.exe",
        exe_path=r"C:\Program Files\WindowsApps\VijaySathappan.RamRevive\RamRevive.exe",
        publisher="Vijay Sathappan",
        is_service=False,
        has_window=True,
        is_startup=False,
        access_denied=False,
    )
    self_assess = pm.safety.assess(88888, "RamRevive.exe", self_cls)
    assert self_assess.is_protected and not self_assess.safe_for_close

    # Generic Microsoft® Windows® Operating System metadata falls back to FileDescription
    assert _resolve_app_title(
        "explorer.exe",
        {"product_name": "Microsoft® Windows® Operating System", "file_description": "Windows Explorer"},
    ) == "Windows Explorer"


def test_graceful_close_spares_helpers_when_window_stays_open_and_plan_skips_active_apps() -> None:
    import time
    from types import SimpleNamespace
    from core.analyzer import MemoryAnalyzer
    from core.optimizer import SafeOptimizer

    pm = ProcessManager([])
    win_proc = SimpleNamespace(pid=2001)
    helper_proc = SimpleNamespace(pid=2002)
    win_proc.create_time = lambda: 100.0
    helper_proc.create_time = lambda: 100.0
    win_proc.name = lambda: "Antigravity.exe"
    helper_proc.name = lambda: "language_server.exe"
    win_proc.exe = lambda: r"C:\Apps\Antigravity.exe"
    helper_proc.exe = lambda: r"C:\Apps\language_server.exe"
    win_proc.is_running = lambda: True
    helper_proc.is_running = lambda: True
    terminated_helpers: list[int] = []
    helper_proc.terminate = lambda: terminated_helpers.append(helper_proc.pid)

    proc_map = {2001: win_proc, 2002: helper_proc}
    with (
        patch("core.process_manager.get_windowed_pids", return_value={2001}),
        patch("core.process_manager._post_wm_close_to_pid", return_value=1),
        patch("core.process_manager.psutil.Process", side_effect=lambda pid: proc_map[pid]),
        patch("core.process_manager.psutil.wait_procs", return_value=([], [win_proc])),
    ):
        outcome = pm.graceful_close_application([2001, 2002], {2001: 100.0, 2002: 100.0}, wait_seconds=0.5)
        assert not outcome["success"]
        assert terminated_helpers == []  # Helper must NOT be killed if windowed app remained open

    # Optimizer plan excludes foreground window app, newly launched (<25s), and busy CPU (>15%)
    now_t = time.time()
    fake_pm = MagicMock(spec=ProcessManager)
    fake_pm.get_process_list.return_value = {
        "processes": [
            {"pid": 10, "name": "Antigravity.exe", "exe": r"C:\Apps\Antigravity.exe", "ram_mb": 900.0, "private_mb": 700.0, "cpu": 2.0, "create_time": now_t - 600, "protected": False, "classification": "User Application"},
            {"pid": 11, "name": "Antigravity.exe", "exe": r"C:\Apps\Antigravity.exe", "ram_mb": 500.0, "private_mb": 400.0, "cpu": 1.0, "create_time": now_t - 600, "protected": False, "classification": "Background User Application"},
            {"pid": 12, "name": "FreshApp.exe", "exe": r"C:\Apps\FreshApp.exe", "ram_mb": 400.0, "private_mb": 300.0, "cpu": 1.0, "create_time": now_t - 5, "protected": False, "classification": "User Application"},
            {"pid": 13, "name": "IdleHeavy.exe", "exe": r"C:\Apps\IdleHeavy.exe", "ram_mb": 450.0, "private_mb": 350.0, "cpu": 0.5, "create_time": now_t - 500, "protected": False, "classification": "Background User Application"},
        ],
        "access_denied_count": 0,
    }
    opt = SafeOptimizer(fake_pm, MemoryAnalyzer(), None)
    with patch("core.optimizer.get_foreground_window_pids", return_value={10}):
        plan = opt.build_optimization_plan(min_working_set_mb=150.0)
        cand_names = [c.name for c in plan["candidates"]]
        assert "Antigravity.exe" not in cand_names
        assert "FreshApp.exe" not in cand_names
        assert "IdleHeavy.exe" in cand_names
