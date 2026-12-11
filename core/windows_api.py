"""Windows-specific APIs, performance counters, and safe shell wrappers."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
import logging
import os
import shlex
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger("ramrevive.windows_api")

IS_WINDOWS = sys.platform == "win32"

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_SET_QUOTA = 0x0100
PROCESS_TERMINATE = 0x0001


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("sullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class PERFORMANCE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("CommitTotal", ctypes.c_size_t),
        ("CommitLimit", ctypes.c_size_t),
        ("CommitPeak", ctypes.c_size_t),
        ("PhysicalTotal", ctypes.c_size_t),
        ("PhysicalAvailable", ctypes.c_size_t),
        ("SystemCache", ctypes.c_size_t),
        ("KernelTotal", ctypes.c_size_t),
        ("KernelPaged", ctypes.c_size_t),
        ("KernelNonpaged", ctypes.c_size_t),
        ("PageSize", ctypes.c_size_t),
        ("HandleCount", wintypes.DWORD),
        ("ProcessCount", wintypes.DWORD),
        ("ThreadCount", wintypes.DWORD),
    ]


class FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    ]


@dataclass(frozen=True, slots=True)
class WindowsMemoryMetrics:
    """Native Windows memory and commit metrics in bytes."""

    physical_total: int
    physical_available: int
    physical_used: int
    memory_load_percent: float
    system_cache: int
    commit_total: int
    commit_limit: int
    commit_peak: int
    commit_percent: float
    kernel_total: int
    kernel_paged: int
    kernel_nonpaged: int
    page_size: int
    handle_count: int
    process_count: int
    thread_count: int


# Fixed, application-authored PowerShell queries (never constructed from user input).
_PS_QUERIES = {
    "pagefile_status": (
        "$ErrorActionPreference = 'Stop'; "
        "$cs = Get-CimInstance -ClassName Win32_ComputerSystem | "
        "Select-Object AutomaticManagedPagefile; "
        "$usage = @(Get-CimInstance -ClassName Win32_PageFileUsage | "
        "Select-Object Name,AllocatedBaseSize,CurrentUsage,PeakUsage,TempPageFile); "
        "$settings = @(Get-CimInstance -ClassName Win32_PageFileSetting | "
        "Select-Object Name,InitialSize,MaximumSize); "
        "@{AutomaticManagedPagefile=$cs.AutomaticManagedPagefile;Usage=$usage;Settings=$settings} | "
        "ConvertTo-Json -Depth 4 -Compress"
    ),
    "physical_memory": (
        "$ErrorActionPreference = 'Stop'; "
        "@(Get-CimInstance -ClassName Win32_PhysicalMemory | "
        "Select-Object Manufacturer,Capacity,Speed,ConfiguredClockSpeed,DeviceLocator,PartNumber) | "
        "ConvertTo-Json -Depth 3 -Compress"
    ),
    "os_cpu_info": (
        "$ErrorActionPreference = 'Stop'; "
        "$os = Get-CimInstance -ClassName Win32_OperatingSystem | "
        "Select-Object Caption,Version,BuildNumber,OSArchitecture,TotalVisibleMemorySize,FreePhysicalMemory,LastBootUpTime; "
        "$cpu = @(Get-CimInstance -ClassName Win32_Processor | "
        "Select-Object Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed); "
        "@{OS=$os;CPU=$cpu} | ConvertTo-Json -Depth 4 -Compress"
    ),
    "check_health": "DISM /Online /Cleanup-Image /CheckHealth",
}


def is_admin() -> bool:
    """Return True if the current process has Administrator privileges."""
    if not IS_WINDOWS:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_msix_packaged() -> bool:
    """Return True if RamRevive is currently running inside an MSIX / Microsoft Store package."""
    if not IS_WINDOWS:
        return False
    try:
        length = wintypes.UINT(0)
        rc = ctypes.windll.kernel32.GetCurrentPackageFullName(ctypes.byref(length), None)
        return rc != 15700  # APPMODEL_ERROR_NO_PACKAGE
    except Exception:
        return False


def get_windows_memory_metrics() -> WindowsMemoryMetrics | None:
    """Collect physical, cached, kernel, and commit metrics from Win32 APIs."""
    if not IS_WINDOWS:
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)

        mem_status = MEMORYSTATUSEX()
        mem_status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if not kernel32.GlobalMemoryStatusEx(ctypes.byref(mem_status)):
            err = ctypes.get_last_error()
            logger.warning("GlobalMemoryStatusEx failed with error %s", err)
            return None

        perf = PERFORMANCE_INFORMATION()
        perf.cb = ctypes.sizeof(PERFORMANCE_INFORMATION)
        if not psapi.GetPerformanceInfo(ctypes.byref(perf), perf.cb):
            err = ctypes.get_last_error()
            logger.warning("GetPerformanceInfo failed with error %s", err)
            return None

        page_size = int(perf.PageSize) or 4096
        phys_total = int(mem_status.ullTotalPhys)
        phys_avail = int(mem_status.ullAvailPhys)
        phys_used = max(0, phys_total - phys_avail)
        commit_total = int(perf.CommitTotal) * page_size
        commit_limit = int(perf.CommitLimit) * page_size
        commit_peak = int(perf.CommitPeak) * page_size
        commit_pct = (commit_total / commit_limit * 100.0) if commit_limit > 0 else 0.0

        return WindowsMemoryMetrics(
            physical_total=phys_total,
            physical_available=phys_avail,
            physical_used=phys_used,
            memory_load_percent=(phys_used / phys_total * 100.0) if phys_total > 0 else 0.0,
            system_cache=int(perf.SystemCache) * page_size,
            commit_total=commit_total,
            commit_limit=commit_limit,
            commit_peak=commit_peak,
            commit_percent=round(commit_pct, 2),
            kernel_total=int(perf.KernelTotal) * page_size,
            kernel_paged=int(perf.KernelPaged) * page_size,
            kernel_nonpaged=int(perf.KernelNonpaged) * page_size,
            page_size=page_size,
            handle_count=int(perf.HandleCount),
            process_count=int(perf.ProcessCount),
            thread_count=int(perf.ThreadCount),
        )
    except Exception as exc:
        logger.exception("Failed reading native Windows memory metrics: %s", exc)
        return None


def _filetime_to_int(ft: FILETIME) -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


def empty_working_set(pid: int, expected_create_time: float | None = None) -> tuple[bool, str]:
    """
    Request working-set trimming for a specific PID via Win32 EmptyWorkingSet.

    If expected_create_time is provided, verifies the process creation timestamp
    matches (within tolerance) before trimming to guard against PID reuse.
    """
    if not IS_WINDOWS:
        return False, "EmptyWorkingSet is only supported on Windows"
    if pid <= 4:
        return False, "Refusing to trim protected system PID"

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)

    handle = kernel32.OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA, False, int(pid)
    )
    if not handle:
        err = ctypes.get_last_error()
        if err == 5:
            return False, "Needs Administrator permission for this system app"
        if err == 87:
            return False, "App already closed"
        return False, f"Could not access app (error {err})"

    try:
        if expected_create_time is not None:
            import psutil

            try:
                proc = psutil.Process(pid)
                actual_create = proc.create_time()
                if abs(actual_create - expected_create_time) > 1.0:
                    return False, "App restarted before cleanup (creation time mismatch)"
            except psutil.NoSuchProcess:
                return False, "App closed before cleanup"
            except psutil.AccessDenied:
                pass

        result = psapi.EmptyWorkingSet(handle)
        if not result:
            err = ctypes.get_last_error()
            return False, f"Cleanup skipped by Windows (error {err})"
        return True, "Unused RAM freed"
    finally:
        kernel32.CloseHandle(handle)


def run_powershell(command: str, timeout: int = 15) -> dict[str, Any]:
    """Execute a fixed, application-authored PowerShell command safely."""
    if not IS_WINDOWS:
        return {"success": False, "error": "PowerShell is only supported on Windows", "output": ""}
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                command,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            creationflags=creation_flags,
        )
        if result.returncode != 0:
            err = result.stderr.strip() or f"Exited with code {result.returncode}"
            return {"success": False, "error": err, "output": result.stdout.strip()}
        return {"success": True, "output": result.stdout.strip(), "error": ""}
    except subprocess.TimeoutExpired:
        return {"success": False, "error": "Command timed out", "output": ""}
    except OSError as exc:
        return {"success": False, "error": str(exc), "output": ""}


def run_powershell_json(query_key: str, timeout: int = 15) -> dict[str, Any]:
    """Run one of the predefined JSON PowerShell queries by key."""
    cmd = _PS_QUERIES.get(query_key)
    if not cmd:
        return {"success": False, "error": f"Unknown query key: {query_key}", "data": None}
    res = run_powershell(cmd, timeout=timeout)
    if not res["success"]:
        return {"success": False, "error": res["error"], "data": None}
    output = res["output"]
    if not output:
        return {"success": True, "error": "", "data": {}}
    try:
        return {"success": True, "error": "", "data": json.loads(output)}
    except json.JSONDecodeError as exc:
        logger.warning("Failed to parse PowerShell JSON for %s: %s", query_key, exc)
        return {"success": False, "error": f"JSON parse error: {exc}", "data": None}


def _query_registry_fallback(query_key: str) -> dict[str, Any]:
    """Read-only Windows Registry fallback when WMI COM is restricted."""
    if not IS_WINDOWS:
        return {"success": False, "error": "Windows only", "data": None}
    import winreg

    try:
        if query_key == "os_cpu_info":
            os_info: dict[str, Any] = {}
            cpu_info: dict[str, Any] = {}
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
            ) as k:
                build = str(winreg.QueryValueEx(k, "CurrentBuildNumber")[0] or "")
                prod = str(winreg.QueryValueEx(k, "ProductName")[0] or "")
                try:
                    if build and int(build) >= 22000 and "Windows 10" in prod:
                        prod = prod.replace("Windows 10", "Windows 11", 1)
                except ValueError:
                    pass
                os_info = {"Caption": f"Microsoft {prod}".strip(), "BuildNumber": build}
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
                ) as ck:
                    cpu_name = str(winreg.QueryValueEx(ck, "ProcessorNameString")[0] or "").strip()
                    mhz = int(winreg.QueryValueEx(ck, "~MHz")[0] or 0)
                    cpu_info = {"Name": cpu_name, "MaxClockSpeed": mhz}
            except OSError:
                pass
            return {"success": True, "error": "", "data": {"OS": os_info, "CPU": [cpu_info] if cpu_info else []}}

        if query_key == "pagefile_status":
            auto_managed: bool | None = None
            settings_list: list[dict[str, Any]] = []
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
            ) as mk:
                try:
                    raw_pf, _ = winreg.QueryValueEx(mk, "PagingFiles")
                    pf_entries = raw_pf if isinstance(raw_pf, list) else [raw_pf]
                    for entry in pf_entries:
                        parts = str(entry).strip().split()
                        if not parts:
                            continue
                        init_mb = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
                        max_mb = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
                        auto_managed = init_mb == 0 and max_mb == 0
                        settings_list.append(
                            {"Name": parts[0], "InitialSize": init_mb, "MaximumSize": max_mb}
                        )
                except OSError:
                    pass
            return {
                "success": True,
                "error": "",
                "data": {"AutomaticManagedPagefile": auto_managed, "Usage": [], "Settings": settings_list},
            }
    except OSError as exc:
        return {"success": False, "error": str(exc), "data": None}
    return {"success": False, "error": f"No registry fallback for {query_key}", "data": None}


def query_cim_inprocess(query_key: str) -> dict[str, Any]:
    """
    Query WMI/CIM in-process via COM (WbemScripting / Win32_*) without spawning powershell.exe.
    Falls back to read-only Windows Registry inspection when WMI RPC is unavailable.
    """
    if not IS_WINDOWS:
        return {"success": False, "error": "CIM queries are only supported on Windows", "data": None}
    if query_key not in ("pagefile_status", "physical_memory", "os_cpu_info"):
        return {"success": False, "error": f"Unknown query key: {query_key}", "data": None}

    try:
        import pythoncom  # type: ignore
        import win32com.client  # type: ignore
    except ImportError:
        return _query_registry_fallback(query_key)

    def _exec_wmi() -> dict[str, Any]:
        # Keep COM wrapper instances scoped inside this helper so all __del__/Release
        # calls finish before pythoncom.CoUninitialize() runs in the outer finally block.
        wmi = win32com.client.GetObject(r"winmgmts:\\.\root\cimv2")
        if query_key == "pagefile_status":
            cs_rows = list(wmi.ExecQuery("SELECT AutomaticManagedPagefile FROM Win32_ComputerSystem"))
            auto_pf = bool(cs_rows[0].AutomaticManagedPagefile) if cs_rows else None
            usage = [
                {
                    "Name": str(getattr(u, "Name", "") or ""),
                    "AllocatedBaseSize": int(getattr(u, "AllocatedBaseSize", 0) or 0),
                    "CurrentUsage": int(getattr(u, "CurrentUsage", 0) or 0),
                    "PeakUsage": int(getattr(u, "PeakUsage", 0) or 0),
                    "TempPageFile": bool(getattr(u, "TempPageFile", False)),
                }
                for u in wmi.ExecQuery(
                    "SELECT Name,AllocatedBaseSize,CurrentUsage,PeakUsage,TempPageFile FROM Win32_PageFileUsage"
                )
            ]
            settings = [
                {
                    "Name": str(getattr(s, "Name", "") or ""),
                    "InitialSize": int(getattr(s, "InitialSize", 0) or 0),
                    "MaximumSize": int(getattr(s, "MaximumSize", 0) or 0),
                }
                for s in wmi.ExecQuery("SELECT Name,InitialSize,MaximumSize FROM Win32_PageFileSetting")
            ]
            return {
                "success": True,
                "error": "",
                "data": {"AutomaticManagedPagefile": auto_pf, "Usage": usage, "Settings": settings},
            }

        if query_key == "physical_memory":
            dimms = [
                {
                    "Manufacturer": str(getattr(d, "Manufacturer", "") or ""),
                    "Capacity": int(getattr(d, "Capacity", 0) or 0),
                    "Speed": int(getattr(d, "Speed", 0) or 0),
                    "ConfiguredClockSpeed": int(getattr(d, "ConfiguredClockSpeed", 0) or 0),
                    "DeviceLocator": str(getattr(d, "DeviceLocator", "") or ""),
                    "PartNumber": str(getattr(d, "PartNumber", "") or ""),
                }
                for d in wmi.ExecQuery(
                    "SELECT Manufacturer,Capacity,Speed,ConfiguredClockSpeed,DeviceLocator,PartNumber FROM Win32_PhysicalMemory"
                )
            ]
            return {"success": True, "error": "", "data": dimms}

        os_rows = list(
            wmi.ExecQuery(
                "SELECT Caption,Version,BuildNumber,OSArchitecture,TotalVisibleMemorySize,FreePhysicalMemory FROM Win32_OperatingSystem"
            )
        )
        os_dict = (
            {
                "Caption": str(getattr(os_rows[0], "Caption", "") or ""),
                "Version": str(getattr(os_rows[0], "Version", "") or ""),
                "BuildNumber": str(getattr(os_rows[0], "BuildNumber", "") or ""),
                "OSArchitecture": str(getattr(os_rows[0], "OSArchitecture", "") or ""),
                "TotalVisibleMemorySize": int(getattr(os_rows[0], "TotalVisibleMemorySize", 0) or 0),
                "FreePhysicalMemory": int(getattr(os_rows[0], "FreePhysicalMemory", 0) or 0),
            }
            if os_rows
            else {}
        )
        cpu_list = [
            {
                "Name": str(getattr(c, "Name", "") or ""),
                "NumberOfCores": int(getattr(c, "NumberOfCores", 0) or 0),
                "NumberOfLogicalProcessors": int(getattr(c, "NumberOfLogicalProcessors", 0) or 0),
                "MaxClockSpeed": int(getattr(c, "MaxClockSpeed", 0) or 0),
            }
            for c in wmi.ExecQuery(
                "SELECT Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed FROM Win32_Processor"
            )
        ]
        return {"success": True, "error": "", "data": {"OS": os_dict, "CPU": cpu_list}}

    pythoncom.CoInitialize()
    try:
        return _exec_wmi()
    except Exception as exc:
        logger.debug("In-process WMI query failed for %s (%s); using registry fallback.", query_key, exc)
        fb = _query_registry_fallback(query_key)
        if fb["success"]:
            return fb
        return {"success": False, "error": str(exc), "data": None}
    finally:
        pythoncom.CoUninitialize()


def get_pagefile_cim_status() -> dict[str, Any]:
    """Query Windows page-file usage, settings, and automatic management flag."""
    res = query_cim_inprocess("pagefile_status")
    if not res["success"] or not isinstance(res["data"], dict):
        return {
            "success": False,
            "error": res.get("error", "Unable to query page-file status"),
            "automatic_managed": None,
            "usage": [],
            "settings": [],
        }
    data = res["data"]
    usage = data.get("Usage") or []
    settings = data.get("Settings") or []
    if isinstance(usage, dict):
        usage = [usage]
    if isinstance(settings, dict):
        settings = [settings]
    return {
        "success": True,
        "error": "",
        "automatic_managed": data.get("AutomaticManagedPagefile"),
        "usage": usage,
        "settings": settings,
    }


def open_windows_tool(tool_key: str) -> tuple[bool, str]:
    """
    Launch a specific built-in Windows diagnostic or settings tool.
    Only whitelisted tools are permitted; settings URIs activate directly via ShellExecute
    without spawning cmd.exe.
    """
    if not IS_WINDOWS:
        return False, "Windows tools are only available on Windows"

    uri_tools: dict[str, str] = {
        "startup_apps": "ms-settings:startupapps",
        "storage_sense": "ms-settings:storagesense",
    }
    if tool_key in uri_tools:
        try:
            os.startfile(uri_tools[tool_key])
            return True, f"Launched {tool_key}"
        except OSError as exc:
            return False, f"Failed to launch {tool_key}: {exc}"

    allowed_tools: dict[str, list[str]] = {
        "taskmgr": ["taskmgr.exe"],
        "resmon": ["resmon.exe"],
        "virtual_memory": ["SystemPropertiesPerformance.exe"],
    }
    cmd = allowed_tools.get(tool_key)
    if not cmd:
        return False, f"Unsupported tool key: {tool_key}"
    try:
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen(cmd, creationflags=creation_flags)
        return True, f"Launched {tool_key}"
    except OSError as exc:
        return False, f"Failed to launch {tool_key}: {exc}"


def run_dism_check_health() -> dict[str, Any]:
    """Run read-only DISM component health check directly (requires Administrator rights)."""
    if not IS_WINDOWS:
        return {"success": False, "error": "Windows only", "output": ""}
    if not is_admin():
        return {
            "success": False,
            "error": "Administrator privileges are required to run DISM /CheckHealth.",
            "output": "",
        }
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        result = subprocess.run(
            ["dism.exe", "/Online", "/Cleanup-Image", "/CheckHealth"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            creationflags=creation_flags,
        )
        if result.returncode != 0:
            err = result.stderr.strip() or f"Exited with code {result.returncode}"
            return {"success": False, "error": err, "output": result.stdout.strip()}
        return {"success": True, "output": result.stdout.strip(), "error": ""}
    except subprocess.TimeoutExpired:
        return {"success": False, "error": "Command timed out", "output": ""}
    except OSError as exc:
        return {"success": False, "error": str(exc), "output": ""}


def set_startup_launch(enabled: bool, app_name: str = "RamRevive") -> tuple[bool, str]:
    """Configure per-user Windows Run registry entry for startup launch."""
    if not IS_WINDOWS:
        return False, "Startup registration is only supported on Windows"
    if is_msix_packaged():
        return (
            False,
            "When installed from Microsoft Store, manage startup launch in Windows Settings -> Apps -> Startup.",
        )
    try:
        import winreg

        run_key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, run_key_path, 0, winreg.KEY_SET_VALUE
        ) as key:
            if enabled:
                exe_path = sys.executable
                script_path = os.path.abspath(sys.argv[0])
                if getattr(sys, "frozen", False):
                    cmd = f'"{exe_path}"'
                else:
                    exe_p = Path(exe_path)
                    pythonw = exe_p.with_name("pythonw.exe")
                    runner = str(pythonw) if (exe_p.name.lower() == "python.exe" and pythonw.exists()) else exe_path
                    cmd = f'"{runner}" "{script_path}"'
                winreg.SetValueEx(key, app_name, 0, winreg.REG_SZ, cmd)
                return True, "Startup launch enabled"
            else:
                try:
                    winreg.DeleteValue(key, app_name)
                except FileNotFoundError:
                    pass
                return True, "Startup launch disabled"
    except OSError as exc:
        return False, f"Could not update startup registry entry: {exc}"


_EXE_METADATA_CACHE: OrderedDict[str, dict[str, str]] = OrderedDict()
_EXE_METADATA_LOCK = threading.Lock()
_SERVICE_MAP_CACHE: dict[int, list[str]] = {}
_SERVICE_MAP_TS: float = 0.0


def get_exe_metadata(exe_path: str) -> dict[str, str]:
    """
    Extract ProductName, FileDescription, and CompanyName (Publisher) from a Windows PE binary.
    Cached by lowercased executable path.
    """
    empty = {"product_name": "", "file_description": "", "publisher": ""}
    if not IS_WINDOWS or not exe_path:
        return empty
    key = exe_path.strip().lower()
    if key.startswith("\\\\"):
        return empty
    with _EXE_METADATA_LOCK:
        cached = _EXE_METADATA_CACHE.get(key)
        if cached is not None:
            _EXE_METADATA_CACHE.move_to_end(key)
            return cached

    result = dict(empty)
    if os.path.exists(exe_path):
        try:
            import win32api

            langs = win32api.GetFileVersionInfo(exe_path, r"\VarFileInfo\Translation")
            if langs:
                lang, codepage = langs[0]
                prefix = f"\\StringFileInfo\\{lang:04X}{codepage:04X}\\"
                for src_field, dst_field in (
                    ("ProductName", "product_name"),
                    ("FileDescription", "file_description"),
                    ("CompanyName", "publisher"),
                ):
                    try:
                        val = win32api.GetFileVersionInfo(exe_path, prefix + src_field)
                        if val:
                            result[dst_field] = str(val).strip()
                    except Exception:
                        pass
        except Exception:
            pass

    with _EXE_METADATA_LOCK:
        _EXE_METADATA_CACHE[key] = result
        _EXE_METADATA_CACHE.move_to_end(key)
        while len(_EXE_METADATA_CACHE) > 256:
            _EXE_METADATA_CACHE.popitem(last=False)
    return result


def get_service_pid_map(ttl_seconds: float = 15.0) -> dict[int, list[str]]:
    """Return mapping of PID -> list of running Windows service names with short TTL caching."""
    global _SERVICE_MAP_CACHE, _SERVICE_MAP_TS
    now = time.monotonic()
    if _SERVICE_MAP_CACHE and (now - _SERVICE_MAP_TS) < ttl_seconds:
        return _SERVICE_MAP_CACHE
    mapping: dict[int, list[str]] = {}
    if not IS_WINDOWS:
        return mapping
    try:
        import psutil

        for svc in psutil.win_service_iter():
            try:
                info = svc.as_dict()
                pid = info.get("pid")
                if pid and int(pid) > 0:
                    mapping.setdefault(int(pid), []).append(str(info.get("name") or ""))
            except Exception:
                continue
    except Exception as exc:
        logger.debug("Service enumeration failed: %s", exc)
    _SERVICE_MAP_CACHE = mapping
    _SERVICE_MAP_TS = now
    return mapping


def query_process_image_path(pid: int) -> str:
    """
    Resolve executable path via QueryFullProcessImageNameW using PROCESS_QUERY_LIMITED_INFORMATION.
    Often succeeds for UWP / WindowsApps binaries even when psutil.Process.exe() hits AccessDenied.
    """
    if not IS_WINDOWS or pid <= 4:
        return ""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return ""
        try:
            buf_len = wintypes.DWORD(1024)
            buf = ctypes.create_unicode_buffer(1024)
            if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
                return str(buf.value or "")
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        pass
    return ""


def get_windowed_pids() -> set[int]:
    """Return PIDs that own a visible top-level window OR a hosted UWP child CoreWindow."""
    pids: set[int] = set()
    if not IS_WINDOWS:
        return pids
    try:
        user32 = ctypes.windll.user32
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        uwp_host_hwnds: list[int] = []

        def _child_cb(hwnd: int, _lparam: int) -> bool:
            cpid = ctypes.c_ulong()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(cpid))
            if cpid.value > 0:
                pids.add(int(cpid.value))
            return True

        child_proc = WNDENUMPROC(_child_cb)

        def _cb(hwnd: int, _lparam: int) -> bool:
            if user32.IsWindowVisible(hwnd) and user32.GetWindowTextLengthW(hwnd) > 0:
                pid = ctypes.c_ulong()
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                if pid.value > 0:
                    pids.add(int(pid.value))
                    uwp_host_hwnds.append(int(hwnd))
            return True

        user32.EnumWindows(WNDENUMPROC(_cb), 0)
        # UWP/Store apps (Media Player, Movies & TV, Photos, etc.) run their UI CoreWindow
        # as a child HWND inside ApplicationFrameHost top-level windows.
        for parent_hwnd in uwp_host_hwnds:
            try:
                user32.EnumChildWindows(parent_hwnd, child_proc, 0)
            except Exception:
                pass
    except Exception as exc:
        logger.debug("EnumWindows failed: %s", exc)
    return pids


def get_foreground_window_pids() -> set[int]:
    """Return the PID(s) owning the currently active foreground window and hosted child windows."""
    pids: set[int] = set()
    if not IS_WINDOWS:
        return pids
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return pids
        pid = ctypes.c_ulong()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value > 0:
            pids.add(int(pid.value))
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

        def _child_cb(chwnd: int, _lparam: int) -> bool:
            cpid = ctypes.c_ulong()
            user32.GetWindowThreadProcessId(chwnd, ctypes.byref(cpid))
            if cpid.value > 0:
                pids.add(int(cpid.value))
            return True

        user32.EnumChildWindows(hwnd, WNDENUMPROC(_child_cb), 0)
    except Exception:
        pass
    return pids


def extract_exe_from_command(command: str) -> str:
    """Parse an executable path out of a Windows startup command string (handles unquoted spaces)."""
    cmd = (command or "").strip()
    if not cmd:
        return ""
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        if end > 1:
            return os.path.expandvars(cmd[1:end])

    # Handle unquoted paths with spaces (e.g. C:\Program Files\Docker\Docker Desktop.exe --arg)
    lower = cmd.lower()
    for ext in (".exe", ".bat", ".cmd", ".com", ".msi", ".lnk"):
        pos = 0
        while True:
            idx = lower.find(ext, pos)
            if idx == -1:
                break
            end_pos = idx + len(ext)
            if end_pos == len(cmd) or cmd[end_pos].isspace() or cmd[end_pos] in ('"', ","):
                return os.path.expandvars(cmd[:end_pos].strip('"'))
            pos = end_pos

    try:
        parts = shlex.split(cmd, posix=False)
        if parts:
            return os.path.expandvars(parts[0].strip('"'))
    except ValueError:
        pass
    return ""


def _read_startup_approved(root: Any, approved_subkey: str) -> dict[str, bool]:
    """Return {entry_name_lower: is_enabled} from Windows StartupApproved registry key."""
    import winreg

    status: dict[str, bool] = {}
    try:
        with winreg.OpenKey(root, approved_subkey, 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    idx += 1
                    if isinstance(val, (bytes, bytearray)) and len(val) >= 1:
                        # Windows StartupApproved: even first byte (e.g. 0x02, 0x06) = enabled; odd (0x03, 0x01, 0x07) = disabled
                        status[name.lower()] = (val[0] % 2) == 0
                except OSError:
                    break
    except OSError:
        pass
    return status


def get_startup_entries() -> list[dict[str, Any]]:
    """
    Enumerate startup entries from HKCU/HKLM Run keys and Windows Startup folders.
    """
    if not IS_WINDOWS:
        return []
    import winreg

    entries: list[dict[str, Any]] = []
    reg_locations = [
        (
            winreg.HKEY_CURRENT_USER,
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
        (
            winreg.HKEY_LOCAL_MACHINE,
            "HKLM",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
        (
            winreg.HKEY_LOCAL_MACHINE,
            "HKLM (WOW64)",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        ),
    ]

    for root, scope_label, run_key, approved_key in reg_locations:
        approved_map = _read_startup_approved(root, approved_key)
        try:
            with winreg.OpenKey(root, run_key, 0, winreg.KEY_READ) as key:
                idx = 0
                while True:
                    try:
                        name, cmd_val, _ = winreg.EnumValue(key, idx)
                        idx += 1
                        cmd_str = str(cmd_val)
                        exe_path = extract_exe_from_command(cmd_str)
                        meta = get_exe_metadata(exe_path) if exe_path else {}
                        prod_raw = str(meta.get("product_name") or "").strip()
                        if prod_raw.lower() in {
                            "microsoft® windows® operating system",
                            "microsoft windows operating system",
                            "windows operating system",
                            "operating system",
                        }:
                            prod_raw = ""
                        disp_name = prod_raw or meta.get("file_description") or name
                        enabled = approved_map.get(name.lower(), True)
                        entries.append(
                            {
                                "name": name,
                                "display_name": disp_name,
                                "publisher": meta.get("publisher") or "Unknown Publisher",
                                "exe_path": exe_path,
                                "command": cmd_str,
                                "enabled": enabled,
                                "source": scope_label,
                                "registry_key": run_key,
                                "approved_key": approved_key,
                                "entry_type": "registry",
                            }
                        )
                    except OSError:
                        break
        except OSError:
            continue

    # Startup folders
    folder_locations = [
        (
            "User Startup Folder",
            Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
            _read_startup_approved(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
            ),
        ),
        (
            "All Users Startup Folder",
            Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
            _read_startup_approved(
                winreg.HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
            ),
        ),
    ]
    for source_label, folder, folder_approved in folder_locations:
        try:
            if not folder.exists():
                continue
            for item in folder.iterdir():
                if item.name.lower() == "desktop.ini" or not item.is_file():
                    continue
                target_exe = _resolve_shortcut_target(item) if item.suffix.lower() == ".lnk" else str(item)
                meta = get_exe_metadata(target_exe) if target_exe else {}
                enabled = folder_approved.get(item.name.lower(), True)
                entries.append(
                    {
                        "name": item.stem,
                        "display_name": meta.get("product_name") or item.stem,
                        "publisher": meta.get("publisher") or "Unknown Publisher",
                        "exe_path": target_exe or str(item),
                        "command": str(item),
                        "enabled": enabled,
                        "source": source_label,
                        "registry_key": "",
                        "approved_key": "",
                        "entry_type": "folder",
                    }
                )
        except OSError:
            continue

    return entries


def _resolve_shortcut_target(lnk_path: Path) -> str:
    """Resolve a .lnk file target using WScript.Shell COM if available."""
    try:
        import win32com.client  # type: ignore

        shell = win32com.client.Dispatch("WScript.Shell")
        shortcut = shell.CreateShortCut(str(lnk_path))
        return str(shortcut.Targetpath or "")
    except Exception:
        return ""


def set_startup_entry_enabled(entry: dict[str, Any], enabled: bool) -> tuple[bool, str]:
    """
    Safely enable or disable a Windows registry startup entry using StartupApproved\\Run.
    Refuses to modify invalid entries or HKLM entries without administrator privileges.
    """
    if not IS_WINDOWS:
        return False, "Supported on Windows only"
    if not isinstance(entry, dict) or entry.get("entry_type") != "registry":
        return (
            False,
            "Startup folder shortcuts should be managed directly in Windows Startup Settings or by moving the shortcut manually.",
        )

    import winreg

    source = str(entry.get("source", ""))
    if source == "HKCU":
        root = winreg.HKEY_CURRENT_USER
    elif source.startswith("HKLM"):
        root = winreg.HKEY_LOCAL_MACHINE
    else:
        return False, f"Unsupported startup scope: {source or 'unknown'}"

    if root == winreg.HKEY_LOCAL_MACHINE and not is_admin():
        return False, "Administrator privileges are required to modify machine-wide (HKLM) startup entries."

    approved_key = str(
        entry.get("approved_key")
        or r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
    )
    entry_name = str(entry.get("name", "")).strip()
    if not entry_name:
        return False, "Invalid startup entry name"

    # Windows 10/11 StartupApproved marker: 0x02 = enabled, 0x03 = disabled
    marker = 0x02 if enabled else 0x03
    state_blob = bytes([marker, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    verb = "Enabled" if enabled else "Disabled"
    try:
        with winreg.CreateKeyEx(root, approved_key, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, entry_name, 0, winreg.REG_BINARY, state_blob)
        return True, f"{verb} startup entry '{entry_name}' in {source}"
    except OSError as exc:
        return False, f"Failed to update startup entry '{entry_name}': {exc}"


def disable_startup_entry(entry: dict[str, Any]) -> tuple[bool, str]:
    """Safely disable a Windows registry startup entry using StartupApproved\\Run."""
    return set_startup_entry_enabled(entry, enabled=False)


def enable_startup_entry(entry: dict[str, Any]) -> tuple[bool, str]:
    """Safely re-enable a disabled Windows registry startup entry using StartupApproved\\Run."""
    return set_startup_entry_enabled(entry, enabled=True)


def open_file_location(file_path: str) -> tuple[bool, str]:
    """Open Windows Explorer highlighting the specified existing file."""
    if not IS_WINDOWS:
        return False, "Supported on Windows only"
    if not file_path:
        return False, "No executable path available for this item."
    p = Path(file_path)
    if not p.exists():
        return False, f"File does not exist on disk: {file_path}"
    try:
        subprocess.Popen(["explorer.exe", f"/select,{str(p)}"])
        return True, f"Opened Explorer at {p}"
    except OSError as exc:
        return False, f"Could not open Explorer: {exc}"


def apply_windows_titlebar_theme(hwnd: int, dark: bool) -> None:
    """Apply native Windows 11 DWM dark/light titlebar and rounded corners when supported."""
    if not IS_WINDOWS or not hwnd:
        return
    try:
        dwmapi = ctypes.windll.dwmapi
        val = ctypes.c_int(1 if dark else 0)
        # DWMWA_USE_IMMERSIVE_DARK_MODE (20 on Win 11 / Win 10 20H1+, fallback 19)
        hr = dwmapi.DwmSetWindowAttribute(
            wintypes.HWND(hwnd),
            20,
            ctypes.byref(val),
            ctypes.sizeof(val),
        )
        if hr != 0:
            dwmapi.DwmSetWindowAttribute(
                wintypes.HWND(hwnd),
                19,
                ctypes.byref(val),
                ctypes.sizeof(val),
            )
        # DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_ROUND = 2
        corner_pref = ctypes.c_int(2)
        dwmapi.DwmSetWindowAttribute(
            wintypes.HWND(hwnd),
            33,
            ctypes.byref(corner_pref),
            ctypes.sizeof(corner_pref),
        )
    except Exception:
        pass
