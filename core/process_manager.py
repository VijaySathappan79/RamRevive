"""Process classification, application grouping, inspection, and safe termination."""

from __future__ import annotations

import ctypes
import logging
import os
import sys
import threading
import time
from typing import Any

import psutil

from core.safety import (
    CORE_SHELL_HOST_NAMES,
    CRITICAL_SYSTEM_NAMES,
    USER_MEDIA_AND_ACCESSORY_APPS,
    SafetyAssessment,
    SafetyEngine,
)
from core.windows_api import (
    get_exe_metadata,
    get_service_pid_map,
    get_startup_entries,
    get_windowed_pids,
    query_process_image_path,
)

logger = logging.getLogger("ramrevive.process_manager")

BROWSER_EXECUTABLES = {
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "opera_gx.exe",
    "vivaldi.exe",
    "arc.exe",
    "waterfox.exe",
    "tor.exe",
}

CLASSIFICATIONS = (
    "User Application",
    "Background User Application",
    "Windows Service",
    "Windows System",
    "Security Application",
    "Startup Application",
    "Unknown",
)


class ProcessManager:
    """Inspects, classifies, groups, and safely manages running Windows processes."""

    def __init__(self, protected_processes: list[str] | None = None) -> None:
        self.safety = SafetyEngine(protected_processes)
        self._lock = threading.RLock()
        self._proc_cache: dict[tuple[int, float], psutil.Process] = {}
        self._exe_cache: dict[tuple[int, float], str] = {}
        self._denied_exe_cache: set[tuple[int, float]] = set()
        self._logical_cpus = max(1, psutil.cpu_count(logical=True) or 1)
        self._own_pid = os.getpid()
        self._startup_exe_cache: set[str] = set()
        self._startup_cache_time: float = 0.0
        self._last_snapshot: dict[str, Any] | None = None
        self._last_snapshot_time: float = 0.0
        self._last_snapshot_full: bool = False

    def update_protected_list(self, protected_processes: list[str]) -> None:
        self.safety.update_protected_list(protected_processes)

    def _get_enabled_startup_exes(self) -> set[str]:
        now = time.monotonic()
        if now - self._startup_cache_time > 60.0:
            try:
                entries = get_startup_entries()
                self._startup_exe_cache = {
                    e["exe_path"].strip().lower()
                    for e in entries
                    if e.get("enabled") and e.get("exe_path")
                }
            except Exception:
                self._startup_exe_cache = set()
            self._startup_cache_time = now
        return self._startup_exe_cache

    def is_protected(self, pid: int, name: str, exe_path: str = "") -> bool:
        return self.safety.is_core_protected(pid=pid, name=name, exe_path=exe_path)

    def classify_process(
        self,
        pid: int,
        name: str,
        exe_path: str,
        publisher: str,
        is_service: bool,
        has_window: bool,
        is_startup: bool,
        access_denied: bool,
    ) -> str:
        """
        Classify process into one of the 7 canonical RamRevive classifications.
        Uses Unknown whenever confidence is insufficient rather than assuming safe.
        """
        name_l = (name or "").strip().lower()
        exe_l = (exe_path or "").strip().lower()

        if self.safety.is_security_process(name, exe_path, publisher):
            return "Security Application"

        if pid <= 4:
            return "Windows System"

        if pid == self._own_pid or name_l == "ramrevive.exe":
            return "User Application"

        if is_service:
            return "Windows Service"

        if name_l in USER_MEDIA_AND_ACCESSORY_APPS:
            if has_window:
                return "User Application"
            if is_startup:
                return "Startup Application"
            return "Background User Application"

        if name_l in CRITICAL_SYSTEM_NAMES or name_l in CORE_SHELL_HOST_NAMES:
            return "Windows System"

        if exe_l and r"\program files\windowsapps" in exe_l:
            if has_window:
                return "User Application"
            if is_startup:
                return "Startup Application"
            return "Background User Application"

        if exe_l and r"\windows\systemapps" in exe_l:
            if name_l in CORE_SHELL_HOST_NAMES or (not has_window and "host" in name_l):
                return "Windows System"
            return "User Application" if has_window else "Background User Application"

        if exe_l and (
            r"\windows\system32" in exe_l
            or r"\windows\syswow64" in exe_l
            or r"\windows\winsxs" in exe_l
        ):
            if has_window and name_l not in CRITICAL_SYSTEM_NAMES and name_l != "svchost.exe":
                return "User Application"
            return "Windows System"

        if has_window:
            return "User Application"

        if is_startup:
            return "Startup Application"

        if exe_l and (
            r"\program files" in exe_l
            or r"\appdata\\" in exe_l
            or (publisher and publisher.lower() != "unknown publisher")
        ):
            return "Background User Application"

        if access_denied or not exe_l:
            return "Unknown"

        return "Unknown"

    def get_process_list(
        self,
        include_full_details: bool = True,
        fast_memory: bool = False,
        min_cache_ttl: float = 0.0,
    ) -> dict[str, Any]:
        """
        Return sorted process list (by working set descending), safety assessments,
        and summary counts.
        """
        with self._lock:
            now = time.monotonic()
            if (
                min_cache_ttl > 0.0
                and self._last_snapshot is not None
                and (now - self._last_snapshot_time) <= min_cache_ttl
                and (not include_full_details or self._last_snapshot_full)
            ):
                return self._last_snapshot
            result = self._get_process_list_locked(
                include_full_details=include_full_details,
                fast_memory=fast_memory,
            )
            self._last_snapshot = result
            self._last_snapshot_time = time.monotonic()
            self._last_snapshot_full = include_full_details
            return result

    def _get_process_list_locked(
        self, include_full_details: bool = True, fast_memory: bool = False
    ) -> dict[str, Any]:
        processes: list[dict[str, Any]] = []
        access_denied_count = 0
        seen_keys: set[tuple[int, float]] = set()
        mb = 1024.0 * 1024.0

        service_map = get_service_pid_map() if include_full_details else {}
        windowed_pids = get_windowed_pids() if include_full_details else set()
        startup_exes = self._get_enabled_startup_exes() if include_full_details else set()

        attrs = (
            ["pid", "name", "create_time", "memory_info"]
            if (fast_memory or not include_full_details)
            else ["pid", "ppid", "name", "status", "create_time"]
        )
        for proc in psutil.process_iter(attrs):
            try:
                pid = int(proc.info["pid"])
                if pid == 0:
                    continue
                ppid = int(proc.info.get("ppid") or 0)
                name = proc.info.get("name") or f"PID {pid}"
                create_time = float(proc.info.get("create_time") or 0.0)
                cache_key = (pid, create_time)
                seen_keys.add(cache_key)

                cached = self._proc_cache.get(cache_key)
                if cached is None:
                    cached = proc
                    try:
                        cached.cpu_percent(interval=None)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
                    self._proc_cache[cache_key] = cached
                    cpu_pct = 0.0
                else:
                    try:
                        raw_cpu = cached.cpu_percent(interval=None)
                        cpu_pct = round(min(100.0, max(0.0, raw_cpu / self._logical_cpus)), 1)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        cpu_pct = 0.0

                access_denied = False
                exe_path = ""
                private_bytes = 0
                rss_bytes = 0
                num_threads = 0
                num_handles = 0

                if include_full_details and not fast_memory:
                    try:
                        full_mem = cached.memory_full_info()
                        rss_bytes = int(full_mem.rss)
                        private_bytes = int(
                            getattr(full_mem, "uss", 0)
                            or getattr(full_mem, "private", 0)
                            or rss_bytes
                        )
                    except psutil.AccessDenied:
                        access_denied = True
                        try:
                            mem_info = cached.memory_info()
                            rss_bytes = int(mem_info.rss)
                            private_bytes = int(getattr(mem_info, "private", 0) or 0)
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            access_denied_count += 1
                            continue
                    except AttributeError:
                        mem_info = cached.memory_info()
                        rss_bytes = int(mem_info.rss)
                        private_bytes = int(getattr(mem_info, "private", 0) or rss_bytes)

                    try:
                        exe_path = cached.exe() or ""
                    except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                        exe_path = query_process_image_path(pid)
                        if not exe_path:
                            access_denied = True

                    try:
                        num_threads = int(cached.num_threads())
                    except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                        num_threads = 0
                    try:
                        num_handles = int(cached.num_handles()) if hasattr(cached, "num_handles") else 0
                    except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                        num_handles = 0
                elif include_full_details and fast_memory:
                    mem_info = proc.info.get("memory_info")
                    if mem_info is None:
                        try:
                            mem_info = cached.memory_info()
                        except psutil.AccessDenied:
                            access_denied_count += 1
                            continue
                    rss_bytes = int(mem_info.rss)
                    private_bytes = int(getattr(mem_info, "private", 0) or rss_bytes)

                    if cache_key in self._exe_cache:
                        exe_path = self._exe_cache[cache_key]
                    elif cache_key in self._denied_exe_cache:
                        access_denied = True
                        exe_path = ""
                    else:
                        try:
                            exe_path = cached.exe() or ""
                            self._exe_cache[cache_key] = exe_path
                        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                            exe_path = query_process_image_path(pid)
                            if exe_path:
                                self._exe_cache[cache_key] = exe_path
                            else:
                                access_denied = True
                                self._denied_exe_cache.add(cache_key)
                else:
                    mem_info = proc.info.get("memory_info")
                    if mem_info is None:
                        mem_info = cached.memory_info()
                    rss_bytes = int(mem_info.rss)
                    private_bytes = int(getattr(mem_info, "private", 0) or rss_bytes)

                if not include_full_details:
                    mem_info = proc.info.get("memory_info")
                    if mem_info is None:
                        mem_info = cached.memory_info()
                    rss_bytes = int(mem_info.rss)
                    private_bytes = int(getattr(mem_info, "private", 0) or rss_bytes)
                    quick_prot = self.safety.is_core_protected(pid=pid, name=name)
                    quick_cls = (
                        "Security Application"
                        if self.safety.is_security_process(name)
                        else ("Windows System" if quick_prot else "Background User Application")
                    )
                    processes.append(
                        {
                            "pid": pid,
                            "name": name,
                            "ram_mb": round(rss_bytes / mb, 2),
                            "private_mb": round(private_bytes / mb, 2),
                            "cpu": cpu_pct,
                            "create_time": create_time,
                            "exe": "",
                            "category": quick_cls,
                            "classification": quick_cls,
                            "protected": quick_prot,
                            "access_denied": False,
                        }
                    )
                    continue

                meta = get_exe_metadata(exe_path) if exe_path else {}
                publisher = meta.get("publisher") or ""
                app_title = _resolve_app_title(name, meta)
                service_names = service_map.get(pid, [])
                is_service = bool(service_names)
                has_window = pid in windowed_pids
                is_startup = bool(exe_path and exe_path.strip().lower() in startup_exes)

                classification = self.classify_process(
                    pid=pid,
                    name=name,
                    exe_path=exe_path,
                    publisher=publisher,
                    is_service=is_service,
                    has_window=has_window,
                    is_startup=is_startup,
                    access_denied=access_denied,
                )

                assessment: SafetyAssessment = self.safety.assess(
                    pid=pid,
                    name=name,
                    classification=classification,
                    exe_path=exe_path,
                    publisher=publisher,
                    is_service=is_service,
                )

                processes.append(
                    {
                        "pid": pid,
                        "ppid": ppid,
                        "name": name,
                        "app_name": app_title,
                        "publisher": publisher or "Unknown Publisher",
                        "ram_mb": round(rss_bytes / mb, 2),
                        "private_mb": round(private_bytes / mb, 2),
                        "cpu": cpu_pct,
                        "status": str(proc.info.get("status") or "running"),
                        "exe": exe_path,
                        "create_time": create_time,
                        "threads": num_threads,
                        "handles": num_handles,
                        "service_names": service_names,
                        "has_window": has_window,
                        "is_startup": is_startup,
                        "category": classification,
                        "classification": classification,
                        "protected": assessment.is_protected,
                        "safe_for_trim": assessment.safe_for_trim,
                        "safe_for_close": assessment.safe_for_close,
                        "safe_for_bulk_close": assessment.safe_for_bulk_close,
                        "safety_label": assessment.safety_label,
                        "safety_reason": assessment.reason,
                        "access_denied": access_denied,
                    }
                )
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied:
                access_denied_count += 1
                continue
            except Exception as exc:
                logger.debug("Unexpected error inspecting process: %s", exc)
                continue

        stale = [k for k in self._proc_cache if k not in seen_keys]
        for k in stale:
            self._proc_cache.pop(k, None)
            self._exe_cache.pop(k, None)
            self._denied_exe_cache.discard(k)

        if include_full_details:
            windowed_exes = {
                p["exe"].lower()
                for p in processes
                if p["has_window"] and p["exe"]
            }
            for p in processes:
                if not p["has_window"] and p["exe"] and p["exe"].lower() in windowed_exes:
                    if p["classification"] in ("Background User Application", "Startup Application"):
                        p["classification"] = "User Application"
                        p["category"] = "User Application"
                        a = self.safety.assess(
                            pid=p["pid"],
                            name=p["name"],
                            classification="User Application",
                            exe_path=p["exe"],
                            publisher=p["publisher"],
                            is_service=bool(p["service_names"]),
                        )
                        p["protected"] = a.is_protected
                        p["safe_for_trim"] = a.safe_for_trim
                        p["safe_for_close"] = a.safe_for_close
                        p["safe_for_bulk_close"] = a.safe_for_bulk_close
                        p["safety_label"] = a.safety_label
                        p["safety_reason"] = a.reason

        processes.sort(key=lambda p: p["ram_mb"], reverse=True)
        user_apps_count = sum(1 for p in processes if p["classification"] == "User Application")
        bg_count = sum(
            1
            for p in processes
            if p["classification"] in ("Background User Application", "Startup Application")
        )
        return {
            "processes": processes,
            "total_count": len(processes),
            "access_denied_count": access_denied_count,
            "user_app_count": user_apps_count,
            "background_count": bg_count,
        }

    def group_applications(self, processes: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """
        Group subprocesses belonging to the same application (e.g., browser tabs/renderers)
        by normalized executable path or process name.
        """
        groups: dict[str, dict[str, Any]] = {}
        for p in processes:
            exe_l = (p.get("exe") or "").strip().lower()
            key = exe_l if exe_l else f"name:{p['name'].lower()}"
            grp = groups.get(key)
            if grp is None:
                groups[key] = {
                    "group_key": key,
                    "app_name": p.get("app_name") or _clean_display_name(p["name"]),
                    "process_name": p["name"],
                    "primary_pid": p["pid"],
                    "pids": [p["pid"]],
                    "create_times": {p["pid"]: p["create_time"]},
                    "process_count": 1,
                    "ram_mb": float(p["ram_mb"]),
                    "private_mb": float(p["private_mb"]),
                    "cpu": float(p["cpu"]),
                    "status": p["status"],
                    "exe": p.get("exe", ""),
                    "publisher": p.get("publisher", "Unknown Publisher"),
                    "classification": p["classification"],
                    "has_window": bool(p.get("has_window")),
                    "is_startup": bool(p.get("is_startup")),
                    "protected": bool(p.get("protected")),
                    "safe_for_trim": bool(p.get("safe_for_trim", not p.get("protected"))),
                    "safe_for_close": bool(p.get("safe_for_close", not p.get("protected"))),
                    "safe_for_bulk_close": bool(p.get("safe_for_bulk_close", False)),
                    "safety_label": p.get("safety_label", ""),
                    "safety_reason": p.get("safety_reason", ""),
                    "subprocesses": [p],
                }
            else:
                grp["pids"].append(p["pid"])
                grp["create_times"][p["pid"]] = p["create_time"]
                grp["process_count"] += 1
                grp["ram_mb"] = round(grp["ram_mb"] + float(p["ram_mb"]), 2)
                grp["private_mb"] = round(grp["private_mb"] + float(p["private_mb"]), 2)
                grp["cpu"] = round(min(100.0, grp["cpu"] + float(p["cpu"])), 1)
                grp["subprocesses"].append(p)
                grp["is_startup"] = grp["is_startup"] or bool(p.get("is_startup"))
                if p.get("has_window") and not grp["has_window"]:
                    grp["has_window"] = True
                    grp["primary_pid"] = p["pid"]
                    if not grp["protected"] and not p.get("protected") and p["classification"] == "User Application":
                        grp["classification"] = "User Application"
                        grp["safe_for_trim"] = bool(p.get("safe_for_trim", True))
                        grp["safe_for_close"] = bool(p.get("safe_for_close", True))
                        grp["safe_for_bulk_close"] = bool(p.get("safe_for_bulk_close", True))
                        grp["safety_label"] = p.get("safety_label", grp["safety_label"])
                        grp["safety_reason"] = p.get("safety_reason", grp["safety_reason"])
                if p.get("protected"):
                    grp["protected"] = True
                    grp["safe_for_trim"] = False
                    grp["safe_for_close"] = False
                    grp["safe_for_bulk_close"] = False
                    if "Protected" in p.get("safety_label", ""):
                        grp["safety_label"] = p["safety_label"]
                        grp["safety_reason"] = p.get("safety_reason", grp["safety_reason"])

        grouped_list = list(groups.values())
        grouped_list.sort(key=lambda g: g["ram_mb"], reverse=True)
        return grouped_list

    def get_process_snapshot_by_pid(self, pid: int) -> dict[str, Any] | None:
        """Fetch fresh memory metrics for a single PID."""
        try:
            proc = psutil.Process(pid)
            create_time = float(proc.create_time())
            name = proc.name()
            mb = 1024.0 * 1024.0
            try:
                full_mem = proc.memory_full_info()
                rss = full_mem.rss / mb
                priv = getattr(full_mem, "uss", 0) or getattr(full_mem, "private", 0) or full_mem.rss
                priv_mb = priv / mb
            except psutil.AccessDenied:
                mem = proc.memory_info()
                rss = mem.rss / mb
                priv_mb = (getattr(mem, "private", 0) or 0) / mb
            try:
                exe_path = proc.exe() or ""
            except (psutil.AccessDenied, OSError):
                exe_path = ""
            return {
                "pid": pid,
                "name": name,
                "ram_mb": round(rss, 2),
                "private_mb": round(priv_mb, 2),
                "create_time": create_time,
                "exe": exe_path,
                "protected": self.is_protected(pid, name, exe_path),
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None

    def graceful_close_process(
        self, pid: int, expected_create_time: float | None = None, wait_seconds: float = 1.5
    ) -> tuple[bool, str]:
        """
        Safely close a user-selected, non-protected process.
        Sends WM_CLOSE to visible windows before falling back to terminate(). Never force-kills.
        """
        if self.is_protected(pid, ""):
            return False, f"Skipped protected process (PID {pid})"

        try:
            proc = psutil.Process(pid)
            name = proc.name()
            actual_create = float(proc.create_time())
            try:
                exe_path = proc.exe() or ""
            except (psutil.AccessDenied, OSError):
                exe_path = ""

            if self.is_protected(pid, name, exe_path):
                return False, f"Skipped protected app '{name}' (PID {pid})"

            if expected_create_time is not None and abs(actual_create - expected_create_time) > 1.0:
                return False, f"'{name}' (PID {pid}) restarted before close (creation time mismatch); skipped"

            sent_wm_close = _post_wm_close_to_pid(pid) if sys.platform == "win32" else 0
            if sent_wm_close > 0:
                try:
                    proc.wait(timeout=wait_seconds)
                    return True, f"Closed '{name}'"
                except psutil.TimeoutExpired:
                    return (
                        False,
                        f"'{name}' stayed open (may have unsaved work).",
                    )
            else:
                proc.terminate()
                try:
                    proc.wait(timeout=wait_seconds)
                    return True, f"Closed '{name}'"
                except psutil.TimeoutExpired:
                    return False, f"'{name}' did not close in time"
        except psutil.NoSuchProcess:
            return True, f"App (PID {pid}) already closed"
        except psutil.AccessDenied:
            return False, f"Permission needed to close PID {pid} (run as Administrator)"
        except Exception as exc:
            return False, f"Could not close PID {pid}: {exc}"

    def graceful_close_application(
        self,
        pids: list[int],
        create_times: dict[int, float] | None = None,
        wait_seconds: float = 1.5,
    ) -> dict[str, Any]:
        """
        Close an entire grouped application cleanly in parallel.
        Sends WM_CLOSE to windowed PIDs together first so child processes exit naturally,
        then terminates any remaining non-protected background helpers in one batch.
        """
        ct_map = create_times or {}
        windowed = get_windowed_pids() if sys.platform == "win32" else set()
        ordered_pids = sorted(pids, key=lambda p: (0 if p in windowed else 1, p))

        closed_pids: list[int] = []
        failed_details: list[str] = []
        remaining_pids: list[int] = []

        window_procs: list[tuple[int, psutil.Process, str]] = []
        helper_procs: list[tuple[int, psutil.Process, str]] = []

        for pid in ordered_pids:
            if self.is_protected(pid, ""):
                remaining_pids.append(pid)
                failed_details.append(f"Skipped protected PID {pid}")
                continue
            try:
                proc = psutil.Process(pid)
                name = proc.name()
                actual_ct = float(proc.create_time())
                try:
                    exe_path = proc.exe() or ""
                except (psutil.AccessDenied, OSError):
                    exe_path = ""

                if self.is_protected(pid, name, exe_path):
                    remaining_pids.append(pid)
                    failed_details.append(f"Skipped protected app '{name}'")
                    continue
                expected_ct = ct_map.get(pid)
                if expected_ct is not None and abs(actual_ct - expected_ct) > 1.0:
                    remaining_pids.append(pid)
                    failed_details.append(f"'{name}' (PID {pid}) creation time mismatch; skipped")
                    continue

                if pid in windowed and sys.platform == "win32":
                    sent = _post_wm_close_to_pid(pid)
                    if sent > 0:
                        window_procs.append((pid, proc, name))
                    else:
                        helper_procs.append((pid, proc, name))
                else:
                    helper_procs.append((pid, proc, name))
            except psutil.NoSuchProcess:
                closed_pids.append(pid)
            except psutil.AccessDenied:
                remaining_pids.append(pid)
                failed_details.append(f"Permission needed for PID {pid}")
            except Exception as exc:
                remaining_pids.append(pid)
                failed_details.append(f"Could not access PID {pid}: {exc}")

        # 1. Wait once in parallel for all windowed processes to close cleanly
        window_stayed_open = False
        if window_procs:
            _, alive_win = psutil.wait_procs(
                [p for _, p, _ in window_procs], timeout=min(max(wait_seconds, 1.5), 3.0)
            )
            alive_set = {p.pid for p in alive_win}
            for pid, _proc, name in window_procs:
                if pid in alive_set:
                    window_stayed_open = True
                    remaining_pids.append(pid)
                    failed_details.append(f"'{name}' stayed open (may have unsaved work).")
                else:
                    closed_pids.append(pid)

        # 2. Only terminate non-windowed child helpers when no windowed host stayed alive
        # (prevents half-closing multi-process Electron/IDE apps and leaving orphaned lock holders).
        terminating: list[psutil.Process] = []
        term_names: dict[int, str] = {}
        if window_stayed_open:
            for pid, proc, _name in helper_procs:
                try:
                    if proc.is_running():
                        remaining_pids.append(pid)
                    else:
                        closed_pids.append(pid)
                except psutil.NoSuchProcess:
                    closed_pids.append(pid)
        else:
            for pid, proc, name in helper_procs:
                try:
                    if not proc.is_running():
                        closed_pids.append(pid)
                        continue
                    proc.terminate()
                    terminating.append(proc)
                    term_names[pid] = name
                except psutil.NoSuchProcess:
                    closed_pids.append(pid)
                except psutil.AccessDenied:
                    remaining_pids.append(pid)
                    failed_details.append(f"Access denied closing '{name}' (PID {pid})")
                except Exception as exc:
                    remaining_pids.append(pid)
                    failed_details.append(f"Could not close '{name}': {exc}")

            if terminating:
                _, still_alive = psutil.wait_procs(terminating, timeout=min(wait_seconds, 1.5))
                alive_set = {p.pid for p in still_alive}
                for proc in terminating:
                    if proc.pid in alive_set:
                        remaining_pids.append(proc.pid)
                        failed_details.append(f"'{term_names.get(proc.pid, proc.pid)}' stayed open")
                    else:
                        closed_pids.append(proc.pid)

        all_closed = len(remaining_pids) == 0
        summary = (
            f"Closed {len(closed_pids)} of {len(pids)} process(es)."
            if all_closed
            else "; ".join(failed_details)
        )
        return {
            "success": all_closed,
            "closed_pids": closed_pids,
            "remaining_pids": remaining_pids,
            "details": summary,
        }

    def force_close_application(
        self, pids: list[int], create_times: dict[int, float] | None = None
    ) -> dict[str, Any]:
        """
        Explicitly user-confirmed force termination for eligible non-protected processes
        that failed to exit gracefully. Refuses protected/security/service processes.
        """
        ct_map = create_times or {}
        killed = 0
        remaining: list[int] = []
        errors: list[str] = []

        for pid in pids:
            if self.is_protected(pid, ""):
                errors.append(f"Refused force-close on protected PID {pid}")
                remaining.append(pid)
                continue
            try:
                proc = psutil.Process(pid)
                name = proc.name()
                exe_path = ""
                try:
                    exe_path = proc.exe() or ""
                except (psutil.AccessDenied, OSError):
                    pass
                if self.is_protected(pid, name, exe_path):
                    errors.append(f"Refused force-close on protected '{name}' (PID {pid})")
                    remaining.append(pid)
                    continue
                expected_ct = ct_map.get(pid)
                if expected_ct is not None and abs(float(proc.create_time()) - expected_ct) > 1.0:
                    errors.append(f"PID {pid} creation time mismatch; skipped")
                    remaining.append(pid)
                    continue
                proc.kill()
                proc.wait(timeout=2.0)
                killed += 1
            except psutil.NoSuchProcess:
                killed += 1
            except psutil.AccessDenied:
                errors.append(f"Access denied force-closing PID {pid}")
                remaining.append(pid)
            except Exception as exc:
                errors.append(f"Error force-closing PID {pid}: {exc}")
                remaining.append(pid)

        return {
            "success": len(remaining) == 0,
            "killed_count": killed,
            "remaining_pids": remaining,
            "details": "; ".join(errors) if errors else f"Force-closed {killed} process(es).",
        }


_GENERIC_PRODUCT_NAMES = {
    "microsoft® windows® operating system",
    "microsoft windows operating system",
    "windows operating system",
    "operating system",
}


def _clean_display_name(exe_name: str) -> str:
    base = exe_name[:-4] if exe_name.lower().endswith(".exe") else exe_name
    return base.replace("_", " ").strip().title() or exe_name


def _resolve_app_title(exe_name: str, meta: dict[str, str]) -> str:
    prod = str(meta.get("product_name") or "").strip()
    desc = str(meta.get("file_description") or "").strip()
    if prod.lower() in _GENERIC_PRODUCT_NAMES or "\\" in prod or "/" in prod:
        prod = ""
    candidate = prod or desc
    if candidate:
        return candidate
    return _clean_display_name(exe_name)


def _post_wm_close_to_pid(target_pid: int) -> int:
    """Send WM_CLOSE to visible top-level windows owned by target_pid."""
    if sys.platform != "win32":
        return 0
    WM_CLOSE = 0x0010
    user32 = ctypes.windll.user32
    closed_count = 0
    WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

    def _callback(hwnd: int, _lparam: int) -> bool:
        nonlocal closed_count
        pid = ctypes.c_ulong()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value == target_pid and user32.IsWindowVisible(hwnd):
            user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
            closed_count += 1
        return True

    user32.EnumWindows(WNDENUMPROC(_callback), 0)
    return closed_count
