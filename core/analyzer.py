"""Intelligent memory analysis engine with sustained-pressure and growth detection."""

from __future__ import annotations

import logging
import threading
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any

from core.process_manager import BROWSER_EXECUTABLES

logger = logging.getLogger("ramrevive.analyzer")


@dataclass(slots=True)
class AnalysisFinding:
    """Structured memory intelligence finding with evidence and recommendation."""

    severity: str  # "info" | "warning" | "critical"
    title: str
    category: str
    explanation: str
    affected_process: str
    measured_evidence: str
    recommended_action: str
    confidence: str  # "Low" | "Medium" | "High"


class MemoryAnalyzer:
    """
    Correlates live stats with historical samples to separate healthy Windows
    caching from sustained memory pressure, heavy workloads, or growth trends.
    """

    def __init__(self, warning_threshold: float = 80.0, critical_threshold: float = 90.0) -> None:
        self._lock = threading.RLock()
        self.warning_threshold = float(warning_threshold)
        self.critical_threshold = float(critical_threshold)
        self._system_history: deque[dict[str, Any]] = deque(maxlen=120)
        # Keyed by (pid, create_time) -> deque of (timestamp_idx, ram_mb)
        self._proc_history: dict[tuple[int, float], deque[float]] = defaultdict(
            lambda: deque(maxlen=30)
        )
        self._sample_counter = 0

    def update_thresholds(self, warning_threshold: float, critical_threshold: float) -> None:
        with self._lock:
            self.warning_threshold = float(warning_threshold)
            self.critical_threshold = float(critical_threshold)

    def record_observation(self, stats: dict[str, Any], processes: list[dict[str, Any]]) -> None:
        """Record system and top-process samples for temporal correlation."""
        with self._lock:
            self._sample_counter += 1
            self._system_history.append(
                {
                    "percent": float(stats.get("percent", 0.0)),
                    "available": float(stats.get("available", 0.0)),
                    "total": float(stats.get("total", 1.0)),
                    "commit_percent": float(stats.get("commit_percent", 0.0)),
                    "swap_percent": float(stats.get("swap_percent", 0.0)),
                }
            )
            seen: set[tuple[int, float]] = set()
            for p in processes[:60]:
                key = (int(p["pid"]), float(p.get("create_time", 0.0)))
                seen.add(key)
                self._proc_history[key].append(float(p["ram_mb"]))

            # Clean up dead PID keys occasionally
            if len(self._proc_history) > 300:
                stale = [k for k in self._proc_history if k not in seen]
                for k in stale:
                    self._proc_history.pop(k, None)

    def score_candidates(
        self, stats: dict[str, Any], processes: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """
        Compute investigation priority scores using:
            Score = 0.4*M + 0.3*G + 0.2*P + 0.1*B
        All sub-scores normalized to 0..100. High score = investigate first, not auto-kill.
        """
        with self._lock:
            return self._score_candidates_locked(stats, processes)

    def _score_candidates_locked(
        self, stats: dict[str, Any], processes: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        total_ram_mb = max(1.0, float(stats.get("total", 1)) / (1024 * 1024))
        sys_pressure_factor = min(1.0, max(0.2, float(stats.get("percent", 0.0)) / 100.0))

        scored: list[dict[str, Any]] = []
        for proc in processes:
            ram_mb = float(proc.get("ram_mb", 0.0))
            priv_mb = float(proc.get("private_mb", 0.0))
            pid = int(proc["pid"])
            key = (pid, float(proc.get("create_time", 0.0)))

            # M: Normalized memory consumption (15% of total RAM -> 100)
            m_score = min(100.0, (ram_mb / (total_ram_mb * 0.15)) * 100.0)

            # G: Sustained growth across historical samples
            hist = list(self._proc_history.get(key, []))
            g_score = 0.0
            growth_mb = 0.0
            if len(hist) >= 3:
                growth_mb = hist[-1] - hist[0]
                if growth_mb > 20.0:
                    g_score = min(100.0, (growth_mb / max(50.0, hist[0] * 0.25)) * 100.0)

            # P: Pressure contribution (private commit footprint weighted by system pressure)
            p_raw = ((priv_mb if priv_mb > 0 else ram_mb) / (total_ram_mb * 0.12)) * 100.0
            p_score = min(100.0, p_raw * sys_pressure_factor)

            # B: Background / browser / non-protected weight
            category = proc.get("classification") or proc.get("category", "")
            name_l = str(proc.get("name", "")).lower()
            if proc.get("protected"):
                b_score = 0.0
            elif category in ("Background User Application", "Startup Application", "Background / Service"):
                b_score = 90.0
            elif name_l in BROWSER_EXECUTABLES:
                b_score = 75.0
            elif category == "User Application":
                b_score = 45.0
            else:
                b_score = 30.0

            total_score = round(0.4 * m_score + 0.3 * g_score + 0.2 * p_score + 0.1 * b_score, 1)
            enriched = dict(proc)
            enriched["score"] = total_score
            enriched["growth_mb"] = round(growth_mb, 1)
            scored.append(enriched)

        scored.sort(key=lambda item: item["score"], reverse=True)
        return scored

    def analyze(
        self, stats: dict[str, Any], processes: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Run full diagnostic analysis and return findings, candidate scores, and summary."""
        with self._lock:
            return self._analyze_locked(stats, processes)

    def _analyze_locked(
        self, stats: dict[str, Any], processes: list[dict[str, Any]]
    ) -> dict[str, Any]:
        self.record_observation(stats, processes)
        scored_processes = self.score_candidates(stats, processes)

        findings: list[AnalysisFinding] = []
        total_bytes = max(1, int(stats.get("total", 1)))
        avail_bytes = int(stats.get("available", 0))
        cached_bytes = int(stats.get("cached", 0))
        ram_pct = float(stats.get("percent", 0.0))
        commit_pct = float(stats.get("commit_percent", 0.0))
        swap_pct = float(stats.get("swap_percent", 0.0))
        avail_ratio = avail_bytes / total_bytes
        avail_gb = avail_bytes / (1024 ** 3)
        total_gb = total_bytes / (1024 ** 3)
        cached_gb = cached_bytes / (1024 ** 3)

        recent = list(self._system_history)[-5:]
        sustained_critical = len(recent) >= 3 and all(
            s["percent"] >= self.critical_threshold for s in recent[-3:]
        )
        sustained_warning = len(recent) >= 3 and all(
            s["percent"] >= self.warning_threshold for s in recent[-3:]
        )

        # 1. Critical / High RAM utilization
        if ram_pct >= self.critical_threshold:
            findings.append(
                AnalysisFinding(
                    severity="critical" if sustained_critical else "warning",
                    title="Critical Physical RAM Utilization" if sustained_critical else "Spike in RAM Utilization",
                    category="Physical Memory",
                    explanation=(
                        "Physical RAM utilization has remained above the critical threshold across multiple samples, "
                        "leaving very little headroom before Windows must page active memory to disk."
                        if sustained_critical
                        else "Physical RAM crossed the critical threshold in the latest sample. Continued monitoring will confirm whether this is sustained."
                    ),
                    affected_process=scored_processes[0]["name"] if scored_processes else "System-wide",
                    measured_evidence=f"RAM usage {ram_pct:.1f}% ({avail_gb:.2f} GB available of {total_gb:.2f} GB)",
                    recommended_action="Inspect the top memory-consuming applications and close unneeded user apps or tabs.",
                    confidence="High" if sustained_critical else "Medium",
                )
            )
        elif ram_pct >= self.warning_threshold:
            findings.append(
                AnalysisFinding(
                    severity="warning",
                    title="Elevated RAM Utilization" if sustained_warning else "Moderate RAM Spike",
                    category="Physical Memory",
                    explanation="Physical memory usage exceeds the configured warning threshold.",
                    affected_process=scored_processes[0]["name"] if scored_processes else "System-wide",
                    measured_evidence=f"RAM usage {ram_pct:.1f}% (threshold {self.warning_threshold:.0f}%)",
                    recommended_action="Review top consumer processes; Windows caching remains normal if available RAM stays healthy.",
                    confidence="High" if sustained_warning else "Medium",
                )
            )

        # 2. Low available RAM + Memory pressure (commit / paging correlation)
        if avail_ratio <= 0.10:
            findings.append(
                AnalysisFinding(
                    severity="critical" if (commit_pct >= 80 or swap_pct >= 60) else "warning",
                    title="Low Available Physical Memory",
                    category="Memory Pressure",
                    explanation=(
                        "Less than 10% of physical RAM is immediately available without reclaiming standby cache or paging."
                    ),
                    affected_process="System-wide",
                    measured_evidence=f"Available: {avail_gb:.2f} GB ({avail_ratio * 100:.1f}% of {total_gb:.2f} GB)",
                    recommended_action="Close heavy unused applications or consider trimming idle non-critical working sets.",
                    confidence="High",
                )
            )

        if (avail_ratio <= 0.15 and commit_pct >= 80) or (commit_pct >= 85 and swap_pct >= 50):
            findings.append(
                AnalysisFinding(
                    severity="critical" if commit_pct >= 90 else "warning",
                    title="System Memory Pressure Detected",
                    category="Commit & Paging Pressure",
                    explanation=(
                        "Low physical headroom combined with high virtual commit usage indicates genuine memory pressure, "
                        "not harmless filesystem caching."
                    ),
                    affected_process=scored_processes[0]["name"] if scored_processes else "System-wide",
                    measured_evidence=f"Commit utilization: {commit_pct:.1f}%, Page-file usage: {swap_pct:.1f}%",
                    recommended_action="Close memory-heavy applications; avoid disabling the Windows page file.",
                    confidence="High",
                )
            )

        # 3. High page-file utilization
        if swap_pct >= 80:
            findings.append(
                AnalysisFinding(
                    severity="warning",
                    title="High Page-File Utilization",
                    category="Virtual Memory",
                    explanation=(
                        "Page-file usage is elevated, meaning Windows has backed a large portion of committed memory on disk."
                    ),
                    affected_process="Page File",
                    measured_evidence=f"Page-file usage at {swap_pct:.1f}%",
                    recommended_action="Check commit-heavy apps and ensure System Managed page-file sizing has free disk space.",
                    confidence="High",
                )
            )

        # 4. Browser family aggregation
        browser_groups: dict[str, dict[str, Any]] = {}
        for p in processes:
            name_l = str(p.get("name", "")).lower()
            if name_l in BROWSER_EXECUTABLES:
                grp = browser_groups.setdefault(
                    p["name"], {"count": 0, "ram_mb": 0.0, "private_mb": 0.0}
                )
                grp["count"] += 1
                grp["ram_mb"] += float(p["ram_mb"])
                grp["private_mb"] += float(p.get("private_mb", 0.0))

        total_ram_mb = total_bytes / (1024 * 1024)
        for b_name, b_data in sorted(browser_groups.items(), key=lambda kv: kv[1]["ram_mb"], reverse=True):
            share_pct = (b_data["ram_mb"] / total_ram_mb) * 100.0
            if b_data["ram_mb"] >= 1536 or share_pct >= 20.0:
                findings.append(
                    AnalysisFinding(
                        severity="warning" if share_pct >= 30.0 else "info",
                        title=f"Heavy Browser Memory Usage ({b_name})",
                        category="Browser Workload",
                        explanation=(
                            f"{b_name} spans {b_data['count']} renderer/extension processes consuming a significant share of RAM."
                        ),
                        affected_process=b_name,
                        measured_evidence=f"{b_data['ram_mb']:.0f} MB working set ({share_pct:.1f}% of physical RAM) across {b_data['count']} processes",
                        recommended_action="Close idle browser tabs, use sleeping tabs, or audit heavy browser extensions.",
                        confidence="High",
                    )
                )

        # 5. Background & startup application usage
        bg_procs = [
            p
            for p in processes
            if (p.get("classification") or p.get("category"))
            in ("Background User Application", "Startup Application", "Background / Service")
        ]
        bg_total_mb = sum(float(p["ram_mb"]) for p in bg_procs)
        if bg_total_mb >= 1024 or (bg_total_mb / total_ram_mb * 100.0) >= 15.0:
            top_bg = ", ".join(p["name"] for p in bg_procs[:3])
            findings.append(
                AnalysisFinding(
                    severity="info",
                    title="Elevated Background Application Usage",
                    category="Background Processes",
                    explanation="Non-foreground user helpers and background applications account for substantial resident memory.",
                    affected_process=top_bg or "Background applications",
                    measured_evidence=f"{bg_total_mb:.0f} MB across {len(bg_procs)} background processes",
                    recommended_action="Review Background Apps or Startup Manager to trim or close unneeded background helpers.",
                    confidence="Medium",
                )
            )

        startup_procs = [
            p
            for p in processes
            if p.get("is_startup") or (p.get("classification") == "Startup Application")
        ]
        startup_total_mb = sum(float(p["ram_mb"]) for p in startup_procs)
        if startup_total_mb >= 768 or len(startup_procs) >= 6:
            top_st = ", ".join(p["name"] for p in startup_procs[:3])
            findings.append(
                AnalysisFinding(
                    severity="info",
                    title="Startup Applications Memory Impact",
                    category="Startup Impact",
                    explanation="Applications launched automatically at Windows sign-in remain resident in RAM.",
                    affected_process=top_st or "Startup apps",
                    measured_evidence=f"{startup_total_mb:.0f} MB across {len(startup_procs)} startup processes",
                    recommended_action="Open Startup Manager to review and disable unneeded auto-launch entries.",
                    confidence="Medium",
                )
            )

        # 6. Sustained growth / potential memory leak detection (requires >= 4 observations!)
        for proc in scored_processes[:25]:
            key = (int(proc["pid"]), float(proc.get("create_time", 0.0)))
            hist = list(self._proc_history.get(key, []))
            if len(hist) >= 4:
                net_growth = hist[-1] - hist[0]
                non_decreasing_steps = sum(
                    1 for idx in range(1, len(hist)) if hist[idx] >= hist[idx - 1] - 1.0
                )
                if net_growth >= 75.0 and non_decreasing_steps >= len(hist) - 1:
                    findings.append(
                        AnalysisFinding(
                            severity="warning",
                            title=f"Sustained Memory Growth in {proc['name']}",
                            category="Potential Memory Leak",
                            explanation=(
                                "This process has shown consistent memory growth across multiple consecutive snapshots. "
                                "Correlate further before concluding a leak, as active workloads also allocate memory."
                            ),
                            affected_process=f"{proc['name']} (PID {proc['pid']})",
                            measured_evidence=f"Grew by +{net_growth:.1f} MB across {len(hist)} observations (now {proc['ram_mb']:.1f} MB)",
                            recommended_action="Monitor over several minutes; restart the application if growth continues while idle.",
                            confidence="Medium" if len(hist) < 8 else "High",
                        )
                    )

        # 7. Healthy Windows caching reassurance if no critical/warning issues
        if not any(f.severity in ("warning", "critical") for f in findings):
            findings.append(
                AnalysisFinding(
                    severity="info",
                    title="Memory State Healthy",
                    category="System Health",
                    explanation=(
                        "No memory pressure or abnormal consumption was detected. "
                        "Any cached memory shown by Windows is standby cache that Windows instantly reclaims when needed."
                    ),
                    affected_process="None",
                    measured_evidence=f"RAM {ram_pct:.1f}% used, {avail_gb:.2f} GB available, {cached_gb:.2f} GB system cache",
                    recommended_action="No optimization needed.",
                    confidence="High",
                )
            )

        # Rank recommendations by severity & potential impact
        severity_rank = {"critical": 0, "warning": 1, "info": 2}
        findings.sort(key=lambda f: severity_rank.get(f.severity, 3))

        # Determine overall health label
        if any(f.severity == "critical" for f in findings):
            health_status = "Critical Pressure"
        elif any(f.severity == "warning" for f in findings):
            health_status = "Moderate Pressure"
        else:
            health_status = "Healthy"

        return {
            "health_status": health_status,
            "findings": findings,
            "scored_processes": scored_processes,
            "sample_depth": len(self._system_history),
        }

    def analyze_application_group(
        self, app_group: dict[str, Any], stats: dict[str, Any]
    ) -> dict[str, Any]:
        """Run targeted evidence-based analysis for a single grouped application."""
        total_ram_mb = max(1.0, float(stats.get("total", 1)) / (1024 * 1024))
        ram_mb = float(app_group.get("ram_mb", 0.0))
        priv_mb = float(app_group.get("private_mb", 0.0))
        cpu = float(app_group.get("cpu", 0.0))
        share_pct = (ram_mb / total_ram_mb) * 100.0
        proc_count = int(app_group.get("process_count", 1))
        name_l = str(app_group.get("process_name", "")).lower()

        with self._lock:
            growth_total = 0.0
            max_samples = 0
            for sub in app_group.get("subprocesses", []):
                key = (int(sub["pid"]), float(sub.get("create_time", 0.0)))
                hist = list(self._proc_history.get(key, []))
                max_samples = max(max_samples, len(hist))
                if len(hist) >= 2:
                    growth_total += hist[-1] - hist[0]

        observations: list[str] = [
            f"Combined Working Set: {ram_mb:.1f} MB ({share_pct:.1f}% of physical RAM) across {proc_count} process(es).",
            f"Estimated Private/USS Footprint: {priv_mb:.1f} MB | Combined CPU: {cpu:.1f}%.",
            f"Classification: {app_group.get('classification', 'Unknown')} | Safety: {app_group.get('safety_label', 'Unknown')}.",
        ]
        if max_samples >= 3:
            observations.append(
                f"Observed Trend ({max_samples} samples): {growth_total:+.1f} MB net change."
            )
        else:
            observations.append(
                "Observed Trend: Fewer than 3 historical samples yet; keep monitoring to detect sustained leaks."
            )

        if app_group.get("protected"):
            recommendation = (
                "Protected process: Do not terminate or trim. High RAM usage on system/security components is managed by Windows."
            )
        elif name_l in BROWSER_EXECUTABLES and share_pct >= 15.0:
            recommendation = (
                "High browser footprint: Close unused tabs or enable sleeping tabs before using Clear Memory or Close App."
            )
        elif share_pct >= 20.0:
            recommendation = (
                "Large memory consumer: Normal if actively performing heavy work; use Clear Memory to trim idle pages or Close App if unneeded."
            )
        elif app_group.get("classification") in ("Background User Application", "Startup Application"):
            recommendation = (
                "Background/startup app: If you do not need it active right now, you can safely Close App or trim its working set."
            )
        else:
            recommendation = (
                "Normal footprint: No immediate memory issue detected for this application."
            )

        return {
            "app_name": app_group.get("app_name", app_group.get("process_name", "Application")),
            "share_pct": round(share_pct, 1),
            "growth_mb": round(growth_total, 1),
            "observations": observations,
            "recommendation": recommendation,
        }
