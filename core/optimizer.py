"""Conservative, verifiable memory optimization engine with safety verification."""

from __future__ import annotations

import gc
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from core.analyzer import MemoryAnalyzer
from core.monitor import DatabaseManager, get_memory_stats
from core.process_manager import ProcessManager
from core.windows_api import empty_working_set, get_foreground_window_pids

logger = logging.getLogger("ramrevive.optimizer")


@dataclass(slots=True)
class OptimizationCandidate:
    """Eligible process candidate proposed to the user before taking any action."""

    pid: int
    name: str
    ram_mb: float
    private_mb: float
    category: str
    score: float
    create_time: float
    exe: str
    suggested_action: str  # "trim" | "close"
    reason: str


@dataclass(slots=True)
class OptimizationActionResult:
    """Measured outcome of a single optimization action."""

    action: str
    process_name: str
    pid: int
    success: bool
    before_mb: float
    after_mb: float
    delta_mb: float
    details: str


@dataclass(slots=True)
class OptimizationReport:
    """Complete before/after verified report of an optimization run."""

    before_stats: dict[str, Any]
    after_stats: dict[str, Any]
    results: list[OptimizationActionResult] = field(default_factory=list)
    available_delta_mb: float = 0.0
    used_delta_mb: float = 0.0
    note: str = (
        "Memory cleanup releases unused RAM immediately so Windows can reuse it for active tasks; "
        "apps remain open and load data back only if needed."
    )


class SafeOptimizer:
    """
    Executes conservative, user-confirmed optimization actions:
      1. Release RamRevive's own temporary Python objects (gc.collect)
      2. Request working-set trimming on explicitly approved, non-protected processes
      3. Gracefully close explicitly approved user applications
    """

    def __init__(
        self,
        process_manager: ProcessManager,
        analyzer: MemoryAnalyzer,
        db: DatabaseManager | None = None,
    ) -> None:
        self.process_manager = process_manager
        self.analyzer = analyzer
        self.db = db

    def build_optimization_plan(
        self, min_working_set_mb: float = 150.0, max_candidates: int = 12
    ) -> dict[str, Any]:
        """
        Step 1-3 of the pipeline:
        Collect initial snapshot, identify candidates, verify safety & exclude protected processes.
        """
        initial_stats = get_memory_stats()
        proc_result = self.process_manager.get_process_list(
            include_full_details=True, fast_memory=True
        )
        processes = proc_result["processes"]
        scored = self.analyzer.score_candidates(initial_stats, processes)
        now_epoch = time.time()
        fg_pids = get_foreground_window_pids()
        fg_exes = {
            (str(p.get("exe") or "").lower() or str(p.get("name") or "").lower())
            for p in processes
            if int(p.get("pid", 0)) in fg_pids
        }

        candidates: list[OptimizationCandidate] = []
        excluded_protected_count = 0
        protected_os_mb = 0.0
        actionable_mb = 0.0

        for proc in scored:
            if proc.get("protected"):
                excluded_protected_count += 1
                protected_os_mb += float(proc.get("ram_mb", 0.0))
                continue
            actionable_mb += float(proc.get("ram_mb", 0.0))
            if proc.get("ram_mb", 0.0) < min_working_set_mb:
                continue

            # Never interrupt actively focused apps, freshly launching apps (<25s), or busy CPU work
            pid_i = int(proc["pid"])
            proc_sig = str(proc.get("exe") or "").lower() or str(proc.get("name") or "").lower()
            create_t = float(proc.get("create_time", 0.0) or 0.0)
            if pid_i in fg_pids or (proc_sig and proc_sig in fg_exes):
                continue
            if create_t > 0.0 and 0.0 <= (now_epoch - create_t) < 25.0:
                continue
            if float(proc.get("cpu", 0.0)) > 15.0:
                continue

            reason_parts = [f"Using {proc['ram_mb']:.1f} MB RAM"]
            if proc.get("growth_mb", 0.0) >= 25.0:
                reason_parts.append(f"grew +{proc['growth_mb']:.1f} MB")
            reason_parts.append(f"priority {proc.get('score', 0.0):.0f}/100")

            candidates.append(
                OptimizationCandidate(
                    pid=int(proc["pid"]),
                    name=str(proc["name"]),
                    ram_mb=float(proc["ram_mb"]),
                    private_mb=float(proc.get("private_mb", 0.0)),
                    category=str(proc.get("category", "User Application")),
                    score=float(proc.get("score", 0.0)),
                    create_time=float(proc.get("create_time", 0.0)),
                    exe=str(proc.get("exe", "")),
                    suggested_action="trim",
                    reason=", ".join(reason_parts),
                )
            )
            if len(candidates) >= max_candidates:
                break

        return {
            "initial_stats": initial_stats,
            "candidates": candidates,
            "excluded_protected_count": excluded_protected_count,
            "protected_os_mb": round(protected_os_mb, 1),
            "actionable_mb": round(actionable_mb, 1),
            "access_denied_count": proc_result.get("access_denied_count", 0),
        }

    def execute_plan(
        self,
        release_self_gc: bool = True,
        trim_candidates: list[OptimizationCandidate] | None = None,
        close_candidates: list[OptimizationCandidate] | None = None,
    ) -> OptimizationReport:
        """
        Step 5-7 of the pipeline:
        Execute only explicitly approved operations, re-measure, and record to SQLite.
        """
        before_stats = get_memory_stats()
        results: list[OptimizationActionResult] = []

        # 1. Release RamRevive's own temporary Python objects
        if release_self_gc:
            collected = gc.collect()
            res = OptimizationActionResult(
                action="release_self_gc",
                process_name="RamRevive",
                pid=0,
                success=True,
                before_mb=0.0,
                after_mb=0.0,
                delta_mb=0.0,
                details=f"Python garbage collection released {collected} unreachable objects.",
            )
            results.append(res)
            self._log_to_db(res)

        # 2. Working-set trimming on approved non-protected processes
        for cand in trim_candidates or []:
            if self.process_manager.is_protected(cand.pid, cand.name, cand.exe):
                res = OptimizationActionResult(
                    action="trim_working_set",
                    process_name=cand.name,
                    pid=cand.pid,
                    success=False,
                    before_mb=cand.ram_mb,
                    after_mb=cand.ram_mb,
                    delta_mb=0.0,
                    details="Skipped: process is in protected list.",
                )
                results.append(res)
                self._log_to_db(res)
                continue

            pre_snap = self.process_manager.get_process_snapshot_by_pid(cand.pid)
            before_mb = pre_snap["ram_mb"] if pre_snap else cand.ram_mb

            ok, msg = empty_working_set(cand.pid, expected_create_time=cand.create_time)
            time.sleep(0.015)
            post_snap = self.process_manager.get_process_snapshot_by_pid(cand.pid)
            after_mb = post_snap["ram_mb"] if post_snap else before_mb
            delta_mb = round(before_mb - after_mb, 2) if ok and post_snap else 0.0

            res = OptimizationActionResult(
                action="trim_working_set",
                process_name=cand.name,
                pid=cand.pid,
                success=ok,
                before_mb=round(before_mb, 2),
                after_mb=round(after_mb, 2),
                delta_mb=delta_mb,
                details=msg,
            )
            results.append(res)
            self._log_to_db(res)

        # 3. Graceful close on explicitly approved user applications
        for cand in close_candidates or []:
            pre_snap = self.process_manager.get_process_snapshot_by_pid(cand.pid)
            before_mb = pre_snap["ram_mb"] if pre_snap else cand.ram_mb

            ok, msg = self.process_manager.graceful_close_process(
                cand.pid, expected_create_time=cand.create_time
            )
            post_snap = self.process_manager.get_process_snapshot_by_pid(cand.pid)
            after_mb = post_snap["ram_mb"] if post_snap else 0.0
            delta_mb = round(before_mb - after_mb, 2) if ok else 0.0

            res = OptimizationActionResult(
                action="graceful_close",
                process_name=cand.name,
                pid=cand.pid,
                success=ok,
                before_mb=round(before_mb, 2),
                after_mb=round(after_mb, 2),
                delta_mb=delta_mb,
                details=msg,
            )
            results.append(res)
            self._log_to_db(res)

        # Allow Windows memory counters to settle slightly before post-snapshot
        if (trim_candidates or close_candidates):
            time.sleep(0.10)
        after_stats = get_memory_stats()

        mb = 1024.0 * 1024.0
        avail_delta_mb = round((after_stats["available"] - before_stats["available"]) / mb, 2)
        used_delta_mb = round((before_stats["used"] - after_stats["used"]) / mb, 2)

        return OptimizationReport(
            before_stats=before_stats,
            after_stats=after_stats,
            results=results,
            available_delta_mb=avail_delta_mb,
            used_delta_mb=used_delta_mb,
        )

    def trim_application_group(self, app_group: dict[str, Any]) -> OptimizationReport:
        """
        Execute CLEAR MEMORY on a single grouped application without closing it.
        Verifies each member PID through SafetyEngine and measures before/after working sets.
        """
        return self.trim_application_groups([app_group])

    def trim_application_groups(self, app_groups: list[dict[str, Any]]) -> OptimizationReport:
        """
        Execute working-set trimming across multiple eligible grouped applications without closing them.
        """
        candidates: list[OptimizationCandidate] = []
        for grp in app_groups:
            if grp.get("protected") or not grp.get("safe_for_trim", False):
                continue
            subs = grp.get("subprocesses") or []
            if subs:
                for sub in subs:
                    candidates.append(
                        OptimizationCandidate(
                            pid=int(sub["pid"]),
                            name=str(sub["name"]),
                            ram_mb=float(sub["ram_mb"]),
                            private_mb=float(sub.get("private_mb", 0.0)),
                            category=str(sub.get("classification", "User Application")),
                            score=0.0,
                            create_time=float(sub.get("create_time", 0.0)),
                            exe=str(sub.get("exe", "")),
                            suggested_action="trim",
                            reason="User requested Clear Memory on application",
                        )
                    )
            else:
                for pid in grp.get("pids", []):
                    candidates.append(
                        OptimizationCandidate(
                            pid=int(pid),
                            name=str(grp.get("process_name", grp.get("app_name", "App"))),
                            ram_mb=float(grp.get("ram_mb", 0.0)),
                            private_mb=float(grp.get("private_mb", 0.0)),
                            category=str(grp.get("classification", "User Application")),
                            score=0.0,
                            create_time=float(grp.get("create_times", {}).get(pid, 0.0)),
                            exe=str(grp.get("exe", "")),
                            suggested_action="trim",
                            reason="User requested Clear Memory on application",
                        )
                    )
        return self.execute_plan(
            release_self_gc=False,
            trim_candidates=candidates,
            close_candidates=[],
        )

    def close_application_groups(
        self,
        app_groups: list[dict[str, Any]],
        bulk: bool = True,
        wait_seconds: float = 3.0,
    ) -> OptimizationReport:
        """
        Gracefully close one or multiple eligible application groups.
        Enforces SafetyEngine checks (excluding protected, Windows services,
        security apps, unknown/unverified processes when bulk=True, and RamRevive itself).
        """
        before_stats = get_memory_stats()
        results: list[OptimizationActionResult] = []
        action_name = "bulk_graceful_close" if bulk else "graceful_close"

        for grp in app_groups:
            app_name = str(grp.get("app_name") or grp.get("process_name") or "Application")
            primary_pid = int(grp.get("primary_pid", 0))
            before_mb = float(grp.get("ram_mb", 0.0))
            pids = [int(p) for p in grp.get("pids", [])]
            create_times = dict(grp.get("create_times", {}))

            is_allowed = (
                bool(grp.get("safe_for_bulk_close", False))
                if bulk
                else bool(grp.get("safe_for_close", False))
            )
            if grp.get("protected") or not is_allowed:
                res = OptimizationActionResult(
                    action=action_name,
                    process_name=app_name,
                    pid=primary_pid,
                    success=False,
                    before_mb=round(before_mb, 2),
                    after_mb=round(before_mb, 2),
                    delta_mb=0.0,
                    details=f"Excluded by safety engine: {grp.get('safety_reason', 'Protected or unverified')}",
                )
                results.append(res)
                self._log_to_db(res)
                continue

            outcome = self.process_manager.graceful_close_application(
                pids=pids,
                create_times=create_times,
                wait_seconds=wait_seconds,
            )

            # Re-measure any remaining member PIDs
            after_mb = 0.0
            for rem_pid in outcome.get("remaining_pids", []):
                snap = self.process_manager.get_process_snapshot_by_pid(rem_pid)
                if snap:
                    after_mb += float(snap["ram_mb"])

            res = OptimizationActionResult(
                action=action_name,
                process_name=app_name,
                pid=primary_pid,
                success=bool(outcome["success"]),
                before_mb=round(before_mb, 2),
                after_mb=round(after_mb, 2),
                delta_mb=round(max(0.0, before_mb - after_mb), 2),
                details=str(outcome["details"]),
            )
            results.append(res)
            self._log_to_db(res)

        if app_groups:
            time.sleep(0.10)
        after_stats = get_memory_stats()
        mb = 1024.0 * 1024.0
        return OptimizationReport(
            before_stats=before_stats,
            after_stats=after_stats,
            results=results,
            available_delta_mb=round((after_stats["available"] - before_stats["available"]) / mb, 2),
            used_delta_mb=round((before_stats["used"] - after_stats["used"]) / mb, 2),
            note=(
                "Asked selected apps to close normally. Any app still open may have unsaved work waiting."
            ),
        )

    def _log_to_db(self, res: OptimizationActionResult) -> None:
        if self.db is None:
            return
        self.db.record_optimization(
            action=res.action,
            process_name=res.process_name,
            pid=res.pid,
            success=res.success,
            before_memory_mb=res.before_mb,
            after_memory_mb=res.after_mb,
            details=res.details,
        )
