<div align="center">

# RamRevive

**Smarter Memory. Faster Performance.**

*Intelligent RAM Monitoring, Process Diagnostics, Safe Working-Set Optimization, and Virtual Memory Management for Windows 10 & Windows 11.*

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078D4?style=for-the-badge&logo=windows)](https://github.com/VijaySathappan79/RamRevive)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![GUI](https://img.shields.io/badge/UI-PySide6%20%2B%20PyQtGraph-41CD52?style=for-the-badge&logo=qt&logoColor=white)](https://doc.qt.io/qtforpython-6/)
[![Tests](https://img.shields.io/badge/Pytest-39%20Passing-00E676?style=for-the-badge&logo=pytest&logoColor=black)](#-testing--verification)

</div>

---

## Why RamRevive?

Conventional "one-click RAM cleaners" try to inflate the "Available RAM" number by repeatedly flushing Windows' standby list or killing background processes indiscriminately—which often causes stutters and forces Windows to reload pages from disk.

**RamRevive takes an engineering-first approach:**
1. **Accurate Telemetry** — Reads native Win32 kernel structures (`GlobalMemoryStatusEx` and `GetPerformanceInfo`) alongside `psutil` so physical RAM, standby/system cache, commit charge, and pagefile usage match Windows definitions.
2. **Evidence-Based Analysis** — Correlates samples over time to separate harmless Windows filesystem caching from genuine memory pressure, high commit utilization, browser renderer bloat, startup overhead, and sustained multi-sample growth.
3. **Conservative, Verifiable Optimization** — Protects critical OS processes, Windows services, security/antivirus engines, and unknown processes. Never claims working-set trimming (`EmptyWorkingSet`) permanently frees RAM; measures and logs before-and-after metrics to SQLite.

---

## Key Features Across 9 Pages

| Page | Capabilities |
|---|---|
| **Dashboard** | 8 live KPI cards (Total, Used, Available, CPU %, Commit, Pagefile, Active Processes, System Uptime) with metric tooltips, circular utilization gauge, real-time RAM/Commit/CPU PyQtGraph telemetry, top apps table, system overview, and alert banner. |
| **Applications** | Groups multi-process apps (browsers, Electron apps, IDEs) by executable & PE metadata with cached Windows icons (`IconCache`). Supports **Card View** and **Table View** with distinct **Analyse**, **Clear Memory**, **Close App**, and **Details** actions plus bulk selection. |
| **Background Apps** | 7-class process filter (`User Application`, `Background User Application`, `Startup Application`, `Windows Service`, `Windows System`, `Security Application`, `Unknown`), combined working-set selection counter, **Trim Selected Memory**, and confirmed **Close Selected Apps**. |
| **Process Manager** | Searchable, sortable 12-column live process inspector (`PID`, `PPID`, `CPU %`, `Working Set`, `Private/USS`, `Threads`, `Publisher`, `Status`, `Classification`, `Safety Status`, `Executable Path`) with double-click **Advanced Details** (handles, creation time, SQLite history, subprocesses, and double-confirmed Force Close). |
| **Memory Analysis** | Multi-sample diagnostic findings ranked by severity & confidence, plus investigation priority scoring: $\text{Score} = 0.4M + 0.3G + 0.2P + 0.1B$. |
| **Startup Manager** | Reads `HKCU`/`HKLM` `Run`, `StartupApproved`, and Startup folders with app icons, publisher metadata, search/filter/sort, impact summary, **Open File Location**, and confirmed **Disable** / **Enable** actions. |
| **Virtual Memory** | Displays Commit Charge vs. Commit Limit, Peak Commit, Kernel Paged/Non-Paged pools, and per-pagefile allocation/usage via PowerShell CIM (`Win32_PageFileUsage`, `Win32_PageFileSetting`) with Win32 fallback and safe launchers for Windows Virtual Memory Settings, Task Manager, Resource Monitor, and admin-gated `DISM /CheckHealth`. |
| **Performance History** | Time-range filtered historical charts, **Optimizer / Process Logs**, **Analysis History**, **Startup Changes**, **Daily Summaries**, **RAM / CPU Samples**, CSV export, and confirmed history clearing. |
| **Settings** | 5 structured sections: **Appearance** (`dark` / `light` / `system` Windows registry theme, accent color, font scaling), **Monitoring** (interval, thresholds, tray/startup), **Optimization & Safety** (confirmation rules, protected process list), **History** (retention, export, clear), and **Application** (version, About, log folder, factory reset). |

---

## Architecture

```mermaid
flowchart LR
    UI["PySide6 UI (9 Pages, Styles, IconCache)"] -->|"Non-blocking QThreads"| CORE
    subgraph CORE["Core Engine (core/)"]
        MON["monitor.py\nTelemetry + SQLite + Config"]
        SYS["system_info.py\nHardware + Virtual Memory"]
        PM["process_manager.py\n7-Class Engine + Grouping"]
        SAFE["safety.py\nMulti-Signal SafetyEngine"]
        ANA["analyzer.py\nTemporal Analysis + Scoring"]
        OPT["optimizer.py\nVerified Trim & Graceful Close"]
        WIN["windows_api.py\nWin32 + CIM + Registry"]
    end
    CORE --> OS["Windows 10 / 11 APIs\nGlobalMemoryStatusEx, GetPerformanceInfo,\nEmptyWorkingSet, WM_CLOSE, CIM"]
    MON --> DB[("SQLite\ndata/ramrevive.db")]
```

### Repository Layout

```text
RamRevive/
├── main.py                              # Entry point & rotating file logger
├── config.json                          # Validated configuration defaults
├── requirements.txt                     # Python dependencies
├── README.md                            # Project documentation
├── .gitignore                           # Ignores .venv, build, dist, caches, runtime DB/logs
├── .gitattributes                       # Line-ending & binary rules
├── assets/
│   └── icon.ico                         # Application & tray icon
├── data/
│   └── .gitkeep                         # Runtime SQLite database & logs stored here
├── core/
│   ├── monitor.py                       # Telemetry, ConfigManager, SQLite DatabaseManager
│   ├── analyzer.py                      # Pressure, leak-trend, browser & per-app analyzer
│   ├── optimizer.py                     # Conservative trim & graceful shutdown pipeline
│   ├── process_manager.py               # Process classification, grouping & lifecycle actions
│   ├── safety.py                        # Central SafetyEngine (system, service, security, unknown)
│   ├── system_info.py                   # Hardware DIMMs, OS, CPU & pagefile summary
│   └── windows_api.py                   # Win32 APIs, PE metadata, CIM & StartupApproved registry
├── ui/
│   ├── dashboard.py                     # Main window, sidebar/topbar shell, 9 pages & workers
│   ├── components.py                    # IconCache, AppCardWidget, gauges, charts & dialogs
│   └── styles.py                        # Dark, Light & System Fluent-inspired QSS themes
└── tests/
    ├── test_analyzer.py                 # Analyzer, classification, grouping & config tests
    ├── test_database_and_monitor.py     # SQLite migration, corrupt recovery & MonitorWorker tests
    ├── test_optimizer.py                # Safety guards, PID-reuse, trim & bulk-close tests
    ├── test_process_and_safety.py       # SafetyEngine & AccessDenied edge-case tests
    ├── test_system_and_windows_api.py   # Win32, PowerShell timeout, startup & VM tests
    └── test_ui_smoke.py                 # Offscreen Qt UI tests across all 9 pages & dialogs
```

---

## Understanding Windows Memory Metrics

RamRevive never mixes incompatible memory counters into fake totals:

| Metric | Source & Definition |
|---|---|
| **Total / Available / Used RAM** | `GlobalMemoryStatusEx` / `GetPerformanceInfo`: `Used = PhysicalTotal - PhysicalAvailable`. Available includes Free + Reclaimable Standby pages. |
| **System Cache** | `GetPerformanceInfo.SystemCache * PageSize` — Windows standby/system cache (normal and healthy; reclaimed automatically when apps allocate memory). |
| **Working Set (RAM)** | Per-process resident physical pages (`memory_full_info().rss`), including shared DLL pages. |
| **Private Memory / USS** | Unique Set Size (`memory_full_info().uss`) when accessible — memory private to a process that cannot be shared. |
| **Commit Usage / Limit** | `CommitTotal` vs. `CommitLimit` (`Physical RAM + Pagefile`). Indicates total virtual memory promised by Windows. |
| **Pagefile Usage** | `Win32_PageFileUsage` via CIM or `psutil.swap_memory()`, with Win32 commit-difference fallback when PDH counters are disabled (`N/A` if unmeasurable). |

---

## Safety & Optimization Guarantees

- **Protected Processes (`core/safety.py`):** Always excludes `System`, `Registry`, `smss.exe`, `csrss.exe`, `wininit.exe`, `winlogon.exe`, `services.exe`, `lsass.exe`, `svchost.exe`, `dwm.exe`, critical `System32` paths, active Windows services (`psutil.win_service_iter()`), security/antivirus engines (Microsoft Defender, CrowdStrike, SentinelOne, Bitdefender, Kaspersky, ESET, Malwarebytes, McAfee, Norton, Sophos), and RamRevive itself.
- **Unknown Process Guard:** Inaccessible or unverified (`Unknown`) processes are excluded from bulk termination and working-set trimming.
- **PID Reuse Protection:** All `EmptyWorkingSet`, graceful close, and force-close operations verify `proc.create_time()` before acting so an exited PID is never mis-targeted.
- **Graceful First (`WM_CLOSE`):** Application closure sends `WM_CLOSE` to visible windows before `terminate()`, allowing apps to prompt for unsaved work. Force termination requires **two explicit confirmations** and refuses all protected processes.
- **No Arbitrary Shell Execution:** Zero `shell=True` calls; PowerShell CIM queries use fixed application-authored commands with timeouts, and Windows tools launch from a strict allowlist.

---

## Quick Start

### Prerequisites
- **OS:** Windows 10 or Windows 11 (64-bit)
- **Python:** 3.11+ (3.12+ recommended)

### Installation & Launch (Windows CMD)

```cmd
git clone https://github.com/VijaySathappan79/RamRevive.git
cd RamRevive
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Verify dependencies and launch:

```cmd
python -c "import PySide6, psutil, pyqtgraph, win32api; print('RamRevive dependencies OK')"
python -m pip check
python main.py
```

---

## Testing & Verification

Run bytecode compilation, dependency checks, the full **39-test** `pytest` suite, and coverage analysis:

```cmd
python -m compileall -q core ui main.py build_exe.py
python -m pip check
python -m pytest tests -v
python -m pytest tests --cov=core --cov=ui --cov-report=term-missing
```

**Latest Verified Run:**
- `compileall`: Exit `0`
- `pip check`: `No broken requirements found.`
- `pytest`: **39 passed** (`81%` total coverage across `core/` & `ui/`).
- Measured offscreen performance: `0.21s` startup, `0.02%` avg idle CPU during monitoring, `~85–92 MB` private USS memory.

---

## Packaging a Windows Executable (`.exe` Builder)

RamRevive includes a built-in `.exe` builder ([build_exe.bat](file:///d:/RamRevive/build_exe.bat) and [build_exe.py](file:///d:/RamRevive/build_exe.py)) that packages `main.py`, `config.json`, and `assets/icon.ico` using `python -m PyInstaller`.

### One-Click Build (CMD / Double-Click)

```cmd
build_exe.bat
```

- Default (`onefile`): outputs a standalone `dist\RamRevive.exe`.
- Folder distribution (`onedir`):

```cmd
build_exe.bat onedir
```

Or run the Python builder directly:

```cmd
python build_exe.py --mode onefile
python build_exe.py --mode onedir
```

> **Windows Smart App Control / WDAC Note:** On machines enforcing strict Application Control policies, unsigned locally built `.exe` binaries may be blocked until code-signed or allowlisted. Launching via `pythonw.exe main.py` or `python main.py` runs normally.

---

## Configuration & Database

### `config.json`
User settings are validated and persisted to [config.json](file:///d:/RamRevive/config.json) (`theme`, `accent_color`, `ui_scale`, `refresh_interval`, `auto_monitoring`, `auto_optimization`, `confirm_before_cleanup`, `memory_warning_threshold`, `memory_critical_threshold`, `history_retention_days`, `process_history_retention_days`, `protected_processes`).

### SQLite (`data/ramrevive.db`)
Created automatically at runtime in WAL mode with five tables (`memory_history`, `process_history`, `optimization_history`, `startup_history`, `analysis_history`) and automatic corruption recovery. Sensitive command-line arguments are never persisted.

---

## Troubleshooting & Limitations

- **`AccessDenied` on protected services:** Standard user accounts cannot inspect private memory or paths of protected services (`lsass.exe`, AV engines) or modify machine-wide (`HKLM`) startup entries. RamRevive skips inaccessible metrics safely without crashing; run as Administrator only when needed for `HKLM` startup changes or `DISM /CheckHealth`.
- **Working-set trimming (`Clear Memory`):** Moves resident pages out of a process's physical working set so Windows can reallocate them. Active apps reload pages as needed; this is not permanent memory reduction.
- **Disabled PDH / WMI counters:** If PDH counters or CIM queries are restricted by group policy, RamRevive falls back cleanly to Win32 `GlobalMemoryStatusEx` / `GetPerformanceInfo` commit metrics and labels unavailable counters `N/A`.
