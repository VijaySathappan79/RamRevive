"""Tests for Windows API helpers, startup manager, and SystemInfoProvider."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import psutil

from core.system_info import SystemInfoProvider
from core.windows_api import (
    disable_startup_entry,
    enable_startup_entry,
    extract_exe_from_command,
    get_exe_metadata,
    get_pagefile_cim_status,
    get_service_pid_map,
    get_windowed_pids,
    get_windows_memory_metrics,
    open_file_location,
    open_windows_tool,
    run_dism_check_health,
    run_powershell_json,
    set_startup_entry_enabled,
)


def test_extract_exe_from_command_variants() -> None:
    assert extract_exe_from_command('"C:\\Program Files\\App\\app.exe" --minimized') == r"C:\Program Files\App\app.exe"
    assert extract_exe_from_command(r"C:\Program Files\Docker\Docker\Docker Desktop.exe --autostart") == r"C:\Program Files\Docker\Docker\Docker Desktop.exe"
    assert extract_exe_from_command(r"C:\Program Files\Cloudflare\Cloudflare WARP\Cloudflare WARP.exe") == r"C:\Program Files\Cloudflare\Cloudflare WARP\Cloudflare WARP.exe"
    assert extract_exe_from_command(r"C:\Tools\helper.exe /tray") == r"C:\Tools\helper.exe"
    assert extract_exe_from_command(r"C:\Apps\demo.exe -flag") == r"C:\Apps\demo.exe"
    assert extract_exe_from_command("") == ""


def test_exe_metadata_and_caching() -> None:
    meta1 = get_exe_metadata(sys.executable)
    meta2 = get_exe_metadata(sys.executable)
    assert meta1 == meta2
    assert isinstance(meta1["publisher"], str)
    empty = get_exe_metadata("")
    assert empty == {"product_name": "", "file_description": "", "publisher": ""}


def test_native_windows_apis_safe_under_standard_user() -> None:
    win_mem = get_windows_memory_metrics()
    assert win_mem is not None
    assert win_mem.physical_total > 0
    assert win_mem.commit_limit >= win_mem.physical_total

    svc_map = get_service_pid_map()
    assert isinstance(svc_map, dict)

    win_pids = get_windowed_pids()
    assert isinstance(win_pids, set)


def test_open_windows_tool_rejects_arbitrary_commands() -> None:
    ok, msg = open_windows_tool("evil_cmd; calc.exe")
    assert ok is False
    assert "unsupported" in msg.lower()

    with patch("core.windows_api.subprocess.Popen") as mock_popen:
        ok2, _ = open_windows_tool("taskmgr")
        assert ok2 is True
        mock_popen.assert_called_once()

    with patch("core.windows_api.os.startfile", create=True) as mock_startfile:
        ok3, _ = open_windows_tool("startup_apps")
        assert ok3 is True
        mock_startfile.assert_called_once_with("ms-settings:startupapps")


def test_open_file_location_validation(tmp_path: Path) -> None:
    ok_missing, msg_missing = open_file_location(str(tmp_path / "missing.exe"))
    assert ok_missing is False
    assert "does not exist" in msg_missing.lower()

    ok_empty, _ = open_file_location("")
    assert ok_empty is False

    real_file = tmp_path / "dummy.exe"
    real_file.write_text("x", encoding="utf-8")
    with patch("core.windows_api.subprocess.Popen") as mock_popen:
        ok_real, _ = open_file_location(str(real_file))
        assert ok_real is True
        mock_popen.assert_called_once_with(["explorer.exe", f"/select,{str(real_file)}"])


def test_run_dism_requires_admin() -> None:
    with patch("core.windows_api.is_admin", return_value=False):
        res = run_dism_check_health()
        assert res["success"] is False
        assert "administrator" in res["error"].lower()


def test_run_powershell_json_handles_errors_and_invalid_json() -> None:
    bad_key = run_powershell_json("nonexistent_key")
    assert bad_key["success"] is False

    with patch("core.windows_api.run_powershell", return_value={"success": True, "output": "{bad json", "error": ""}):
        bad_json = run_powershell_json("pagefile_status")
        assert bad_json["success"] is False
        assert "json" in bad_json["error"].lower()


def test_startup_entry_disable_and_reenable_mocked_winreg() -> None:
    folder_entry = {"entry_type": "folder", "name": "shortcut", "source": "User Startup Folder"}
    ok_folder, msg_folder = disable_startup_entry(folder_entry)
    assert ok_folder is False
    assert "folder" in msg_folder.lower()

    hklm_entry = {"entry_type": "registry", "name": "SecAgent", "source": "HKLM"}
    with patch("core.windows_api.is_admin", return_value=False):
        ok_hklm, msg_hklm = disable_startup_entry(hklm_entry)
        assert ok_hklm is False
        assert "administrator" in msg_hklm.lower()

    hkcu_entry = {
        "entry_type": "registry",
        "name": "DemoApp",
        "source": "HKCU",
        "approved_key": r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
    }
    mock_key = MagicMock()
    mock_key.__enter__.return_value = mock_key
    with patch("winreg.CreateKeyEx", return_value=mock_key), patch("winreg.SetValueEx") as mock_set:
        ok_dis, msg_dis = disable_startup_entry(hkcu_entry)
        assert ok_dis is True
        assert "disabled" in msg_dis.lower()
        assert mock_set.call_args[0][4][0] == 0x03

        ok_en, msg_en = enable_startup_entry(hkcu_entry)
        assert ok_en is True
        assert "enabled" in msg_en.lower()
        assert mock_set.call_args[0][4][0] == 0x02

    ok_bad_scope, _ = set_startup_entry_enabled({"entry_type": "registry", "name": "X", "source": "BAD"}, False)
    assert ok_bad_scope is False


def test_system_info_hardware_and_virtual_memory_cim_and_fallback() -> None:
    provider = SystemInfoProvider()
    hw1 = provider.get_static_hardware_info()
    hw2 = provider.get_static_hardware_info()
    assert hw1 is hw2  # cached
    assert hw1["total_ram_bytes"] > 0

    # Mocked CIM response path for hardware & pagefile
    os_cpu_payload = {
        "success": True,
        "error": "",
        "data": {
            "OS": {"Caption": "Microsoft Windows 11 Pro", "BuildNumber": "26300"},
            "CPU": [{"Name": "Intel Core Ultra"}],
        },
    }
    dimm_payload = {
        "success": True,
        "error": "",
        "data": {"DeviceLocator": "DIMM A1", "Manufacturer": "Micron", "Capacity": 16 * (1024 ** 3), "Speed": 5600},
    }
    with patch("core.system_info.query_cim_inprocess", side_effect=[os_cpu_payload, dimm_payload]):
        hw_cim = provider.get_static_hardware_info(force_refresh=True)
        assert hw_cim["os_name"] == "Microsoft Windows 11 Pro"
        assert hw_cim["cpu_name"] == "Intel Core Ultra"
        assert len(hw_cim["memory_modules"]) == 1

    # Mocked CIM pagefile usage + settings
    cim_pf = {
        "success": True,
        "error": "",
        "automatic_managed": True,
        "usage": [{"Name": r"C:\pagefile.sys", "AllocatedBaseSize": 8192, "CurrentUsage": 1024, "PeakUsage": 2048}],
        "settings": [{"Name": r"C:\pagefile.sys", "InitialSize": 4096, "MaximumSize": 8192}],
    }
    with patch("core.system_info.get_pagefile_cim_status", return_value=cim_pf):
        vm = provider.get_virtual_memory_details()
        assert vm["automatic_managed"] is True
        assert vm["pagefile_allocated_mb"] == 8192.0
        assert vm["pagefile_peak_mb"] == 2048.0
        assert vm["pagefiles"][0]["initial_size_mb"] == 4096

    # Fallback when swap_memory raises RuntimeError (PDH disabled) and Win32 metrics unavailable
    with (
        patch("core.system_info.get_windows_memory_metrics", return_value=None),
        patch("core.system_info.psutil.swap_memory", side_effect=RuntimeError("PDH disabled")),
        patch("core.system_info.get_pagefile_cim_status", return_value={"success": False, "error": "CIM blocked", "automatic_managed": None, "usage": [], "settings": []}),
    ):
        vm_fb = provider.get_virtual_memory_details()
        assert vm_fb["pagefiles"] == []
        assert vm_fb["cim_error"] == "CIM blocked"
