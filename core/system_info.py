"""Hardware, operating system, and virtual memory information."""

from __future__ import annotations

import logging
import platform
import sys
import time
from typing import Any

import psutil

from core.windows_api import (
    get_pagefile_cim_status,
    get_windows_memory_metrics,
    is_admin,
    run_powershell_json,
)

logger = logging.getLogger("ramrevive.system_info")


class SystemInfoProvider:
    """Provides static hardware/OS details and live virtual memory configuration."""

    def __init__(self) -> None:
        self._cached_static: dict[str, Any] | None = None
        self._cached_static_time: float = 0.0

    def get_static_hardware_info(self, force_refresh: bool = False) -> dict[str, Any]:
        """Return OS, CPU, and physical memory module specifications (cached)."""
        now = time.monotonic()
        if (
            not force_refresh
            and self._cached_static is not None
            and (now - self._cached_static_time) < 300
        ):
            return self._cached_static

        vm = psutil.virtual_memory()
        uname = platform.uname()
        cpu_freq = psutil.cpu_freq()

        os_label = f"{uname.system} {uname.release}"
        os_build = ""
        if sys.platform == "win32":
            try:
                win_ver = sys.getwindowsversion()
                os_build = str(win_ver.build)
                if win_ver.major == 10 and win_ver.build >= 22000:
                    os_label = "Windows 11"
                elif win_ver.major == 10:
                    os_label = "Windows 10"
            except Exception:
                pass

        info: dict[str, Any] = {
            "os_name": os_label,
            "os_version": uname.version,
            "os_build": os_build,
            "architecture": uname.machine,
            "hostname": uname.node,
            "cpu_name": uname.processor or "Unknown CPU",
            "physical_cores": psutil.cpu_count(logical=False) or 0,
            "logical_cores": psutil.cpu_count(logical=True) or 0,
            "cpu_max_mhz": round(cpu_freq.max, 0) if cpu_freq else 0,
            "total_ram_bytes": vm.total,
            "total_ram_gb": round(vm.total / (1024 ** 3), 2),
            "memory_modules": [],
            "is_admin": is_admin(),
            "boot_time": psutil.boot_time(),
        }

        os_cpu = run_powershell_json("os_cpu_info", timeout=12)
        if os_cpu["success"] and isinstance(os_cpu["data"], dict):
            os_data = os_cpu["data"].get("OS") or {}
            cpu_list = os_cpu["data"].get("CPU") or []
            if isinstance(cpu_list, dict):
                cpu_list = [cpu_list]
            if os_data.get("Caption"):
                info["os_name"] = str(os_data["Caption"]).strip()
            if os_data.get("BuildNumber"):
                info["os_build"] = str(os_data["BuildNumber"])
            if cpu_list and cpu_list[0].get("Name"):
                info["cpu_name"] = str(cpu_list[0]["Name"]).strip()
            if cpu_list and cpu_list[0].get("MaxClockSpeed"):
                try:
                    max_mhz = float(cpu_list[0]["MaxClockSpeed"])
                    if max_mhz > 0:
                        info["cpu_max_mhz"] = round(max_mhz, 0)
                except (TypeError, ValueError):
                    pass

        dimms = run_powershell_json("physical_memory", timeout=12)
        if dimms["success"] and dimms["data"]:
            raw_dimms = dimms["data"]
            if isinstance(raw_dimms, dict):
                raw_dimms = [raw_dimms]
            modules = []
            for d in raw_dimms:
                cap = int(d.get("Capacity") or 0)
                modules.append(
                    {
                        "slot": d.get("DeviceLocator") or "Unknown",
                        "manufacturer": (d.get("Manufacturer") or "Unknown").strip(),
                        "capacity_gb": round(cap / (1024 ** 3), 2),
                        "speed_mhz": d.get("ConfiguredClockSpeed") or d.get("Speed") or 0,
                        "part_number": (d.get("PartNumber") or "").strip(),
                    }
                )
            info["memory_modules"] = modules

        self._cached_static = info
        self._cached_static_time = now
        return info

    def get_virtual_memory_details(self) -> dict[str, Any]:
        """Return live commit limits, page-file status, and Windows virtual memory config."""
        win_mem = get_windows_memory_metrics()
        cim_pf = get_pagefile_cim_status()
        try:
            swap = psutil.swap_memory()
            swap_total = int(swap.total)
            swap_used = int(swap.used)
            swap_percent = float(swap.percent)
        except (RuntimeError, OSError):
            if win_mem is not None:
                swap_total = max(0, int(win_mem.commit_limit) - int(win_mem.physical_total))
                swap_used = max(0, int(win_mem.commit_total) - int(win_mem.physical_used))
                swap_used = min(swap_used, swap_total) if swap_total > 0 else 0
                swap_percent = round((swap_used / swap_total * 100.0) if swap_total > 0 else 0.0, 1)
            else:
                swap_total, swap_used, swap_percent = 0, 0, 0.0

        if win_mem is not None:
            commit_total = win_mem.commit_total
            commit_limit = win_mem.commit_limit
            commit_peak = win_mem.commit_peak
            commit_percent = win_mem.commit_percent
            system_cache = win_mem.system_cache
            kernel_paged = win_mem.kernel_paged
            kernel_nonpaged = win_mem.kernel_nonpaged
            phys_total = win_mem.physical_total
            phys_avail = win_mem.physical_available
        else:
            vm = psutil.virtual_memory()
            phys_total = vm.total
            phys_avail = vm.available
            commit_total = swap_used + (vm.total - vm.available)
            commit_limit = vm.total + swap_total
            commit_peak = commit_total
            commit_percent = round(
                (commit_total / commit_limit * 100.0) if commit_limit > 0 else 0.0, 2
            )
            system_cache = getattr(vm, "cached", 0)
            kernel_paged = 0
            kernel_nonpaged = 0

        pagefiles = []
        total_allocated_mb = 0.0
        total_current_mb = 0.0
        total_peak_mb = 0.0

        if cim_pf["success"] and cim_pf["usage"]:
            settings_by_name = {
                str(s.get("Name", "")).lower(): s for s in cim_pf.get("settings", [])
            }
            for item in cim_pf["usage"]:
                name = str(item.get("Name") or "pagefile.sys")
                alloc_mb = float(item.get("AllocatedBaseSize") or 0)
                curr_mb = float(item.get("CurrentUsage") or 0)
                peak_mb = float(item.get("PeakUsage") or 0)
                total_allocated_mb += alloc_mb
                total_current_mb += curr_mb
                total_peak_mb += peak_mb
                setting = settings_by_name.get(name.lower(), {})
                pagefiles.append(
                    {
                        "name": name,
                        "allocated_mb": alloc_mb,
                        "current_usage_mb": curr_mb,
                        "peak_usage_mb": peak_mb,
                        "usage_percent": round((curr_mb / alloc_mb * 100.0) if alloc_mb > 0 else 0.0, 1),
                        "initial_size_mb": setting.get("InitialSize"),
                        "maximum_size_mb": setting.get("MaximumSize"),
                        "temp_pagefile": bool(item.get("TempPageFile", False)),
                    }
                )

        if not pagefiles and swap_total > 0:
            alloc_mb = round(swap_total / (1024 ** 2), 1)
            curr_mb = round(swap_used / (1024 ** 2), 1)
            total_allocated_mb = alloc_mb
            total_current_mb = curr_mb
            total_peak_mb = curr_mb
            pagefiles.append(
                {
                    "name": "System Page File (fallback)",
                    "allocated_mb": alloc_mb,
                    "current_usage_mb": curr_mb,
                    "peak_usage_mb": curr_mb,
                    "usage_percent": swap_percent,
                    "initial_size_mb": None,
                    "maximum_size_mb": None,
                    "temp_pagefile": False,
                }
            )

        commit_ratio = commit_percent
        if commit_ratio >= 90 or (swap_percent >= 80 and phys_avail / max(phys_total, 1) < 0.12):
            pressure_level = "High"
        elif commit_ratio >= 75 or swap_percent >= 55:
            pressure_level = "Moderate"
        else:
            pressure_level = "Normal"

        return {
            "physical_total_gb": round(phys_total / (1024 ** 3), 2),
            "physical_available_gb": round(phys_avail / (1024 ** 3), 2),
            "commit_total_gb": round(commit_total / (1024 ** 3), 2),
            "commit_limit_gb": round(commit_limit / (1024 ** 3), 2),
            "commit_peak_gb": round(commit_peak / (1024 ** 3), 2),
            "commit_percent": round(commit_percent, 1),
            "system_cache_gb": round(system_cache / (1024 ** 3), 2),
            "kernel_paged_mb": round(kernel_paged / (1024 ** 2), 1),
            "kernel_nonpaged_mb": round(kernel_nonpaged / (1024 ** 2), 1),
            "pagefile_allocated_mb": round(total_allocated_mb, 1),
            "pagefile_used_mb": round(total_current_mb, 1),
            "pagefile_peak_mb": round(total_peak_mb, 1),
            "pagefile_percent": round(
                (total_current_mb / total_allocated_mb * 100.0)
                if total_allocated_mb > 0
                else swap_percent,
                1,
            ),
            "automatic_managed": cim_pf.get("automatic_managed"),
            "cim_error": cim_pf.get("error", ""),
            "pagefiles": pagefiles,
            "pressure_level": pressure_level,
        }
