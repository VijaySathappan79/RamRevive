<div align="center">

# RamRevive

**Smarter Memory. Faster Performance.**

*Intelligent RAM Monitoring, Process Diagnostics, Safe Working-Set Optimization, and Virtual Memory Management for Windows 10 & Windows 11.*

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078D4?style=for-the-badge&logo=windows)](https://github.com/VijaySathappan79/RamRevive)
[![Download EXE](https://img.shields.io/badge/Download-RamRevive.exe-00A8FF?style=for-the-badge&logo=windows-terminal&logoColor=white)](https://github.com/VijaySathappan79/RamRevive/raw/main/RamRevive.exe)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![GUI](https://img.shields.io/badge/UI-PySide6%20Native-41CD52?style=for-the-badge&logo=qt&logoColor=white)](https://doc.qt.io/qtforpython-6/)
[![Tests](https://img.shields.io/badge/Pytest-48%20Passing-00E676?style=for-the-badge&logo=pytest&logoColor=black)](#-testing--verification)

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
| **Dashboard** | 8 live KPI cards (Total, Used, Available, CPU, Commit, Pagefile, Processes, Uptime), circular utilization gauge, real-time activity graph, top apps list, and quick icon controls. |
| **Applications** | Groups multi-process apps with Windows icons. Minimal **Cards** and **Table** views with icon-driven **Analyse**, **Trim Memory**, **Close App**, and **Details** actions plus bulk selection. |
| **Background Apps** | 7-class filter, combined working-set selection counter, **Clean** (working-set trim), and confirmed **Close** / **Close All**. |
| **Process Manager** | Clean 6-column live inspector (`Process`, `PID`, `RAM`, `CPU`, `Type`, `Safety`) with double-click **Details** (threads, handles, private RAM, subprocesses, history). |
| **Memory Analysis** | Multi-sample diagnostic findings ranked by severity and high-impact process ranking. |
| **Startup Manager** | Reads `HKCU`/`HKLM` `Run`, `StartupApproved`, and Startup folders with search/filter/sort and icon toolbar (Impact, Open Folder, Windows Settings, Disable, Enable, Refresh). |
| **Virtual Memory** | Displays Commit, Peak, Pagefile allocation/usage, and quick launchers for Windows Settings, Task Manager, Resource Monitor, and Health Check. |
| **Performance History** | Time-range charts, activity logs, CSV exports, and delete-icon history clearing. |
| **Settings** | Appearance (near-black Dark, Light, System theme, Accent color, Scaling), Monitoring, Safety, History retention, and quick actions. |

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
├── RamRevive.exe                        # Portable standalone Windows 10/11 application
├── main.py                              # Entry point, splash screen, resource resolution & logger
├── config.json                          # Validated configuration defaults
├── requirements.txt                     # Python dependencies
├── build_exe.py                         # PyInstaller .exe builder script
├── build_exe.bat                        # One-click Windows .exe build launcher
├── README.md                            # Project documentation
├── .gitignore                           # Ignores .venv, build, dist, caches, runtime DB/logs
├── .gitattributes                       # Line-ending & binary rules (*.ico, *.exe)
├── assets/
│   ├── taskbar.ico                      # Windows taskbar, window, tray & EXE icon
│   └── icon.ico                         # Startup splash screen & sidebar logo icon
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
│   ├── components.py                    # Vector icons, minimal AppCardWidget, gauges, charts & dialogs
│   └── styles.py                        # Near-black Dark, Light & System QSS themes
└── tests/
    ├── test_analyzer.py                 # Analyzer, classification, grouping & config tests
    ├── test_builder.py                  # Standalone .exe PyInstaller builder tests
    ├── test_database_and_monitor.py     # SQLite migration, corrupt recovery & MonitorWorker tests
    ├── test_optimizer.py                # Safety guards, PID-reuse, trim & bulk-close tests
    ├── test_performance_and_leaks.py    # Memory footprint & resource-growth tests
    ├── test_process_and_safety.py       # SafetyEngine & AccessDenied edge-case tests
    ├── test_system_and_windows_api.py   # Win32, PowerShell timeout, startup & VM tests
    └── test_ui_smoke.py                 # Offscreen Qt UI, splash & icon tests across all 9 pages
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

### Option 1 — Download & Run Windows `.exe` (No Python Required)

1. Download [**RamRevive.exe**](https://github.com/VijaySathappan79/RamRevive/raw/main/RamRevive.exe) directly from this repository.
2. Double-click `RamRevive.exe` to launch:
   - Displays the **RamRevive** splash screen (`assets/icon.ico`).
   - Uses `assets/taskbar.ico` on the Windows taskbar, window title bar, and system tray.
   - Automatically stores `config.json` and `data/ramrevive.db` alongside the `.exe` (or in `%LOCALAPPDATA%\RamRevive` if launched from a read-only folder).

> **Windows Smart App Control / WDAC Note:** On PCs enforcing strict Application Control policies, unsigned `.exe` binaries may be blocked until code-signed or allowlisted. In that case, run directly from Python source using Option 2 below.

### Option 2 — Run from Python Source

#### Prerequisites
- **OS:** Windows 10 or Windows 11 (64-bit)
- **Python:** 3.11+ (3.12+ recommended)

#### Installation & Launch (Windows CMD)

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
python -c "import PySide6, psutil, win32api; print('RamRevive dependencies OK')"
python -m pip check
python main.py
```

---

## Testing & Verification

Run bytecode compilation, dependency checks, the full **48-test** `pytest` suite, and coverage analysis:

```cmd
python -m compileall -q core ui main.py build_exe.py
python -m pip check
python -m pytest tests -v
python -m pytest tests --cov=core --cov=ui --cov-report=term-missing
```

### Measured Self-Optimization Footprint (Windows 11, Live Active Monitoring)

| Metric | Before Optimization | After Optimization | Reduction |
|---|---:|---:|---:|
| Working Set | 239.44 MB | **137.14 MB** | **-42.7%** |
| Private Working Set (USS) | 168.07 MB | **87.03 MB** | **-48.2%** |
| Private Bytes | 722.41 MB | **92.52 MB** | **-87.2%** |
| Steady Monitoring CPU % | — | **0.06%** | — |
| Active OS Threads | 23 | **16** | **-30.4%** |

*(Key optimizations: replaced PyQtGraph/NumPy/OpenBLAS with zero-dependency `QPainter` ring-buffered charts, lazy page construction for Pages 1–8, LRU `IconCache(max_icons=96)`, batched SQLite writes with 1 MB `PRAGMA cache_size`, and removed background 300-process polling while idle on Dashboard.)*

---

## Packaging a Windows Executable (`.exe` Builder)

RamRevive includes a built-in `.exe` builder ([`build_exe.bat`](build_exe.bat) and [`build_exe.py`](build_exe.py)) that packages `main.py`, `config.json`, `assets/taskbar.ico` (taskbar/EXE icon), and `assets/icon.ico` (splash/brand icon) using `python -m PyInstaller` while excluding unused heavy packages.

### One-Click Build (CMD / Double-Click)

```cmd
build_exe.bat
```

- Default (`onefile`): outputs a standalone [`RamRevive.exe`](RamRevive.exe) in the project root directory and cleans temporary `build/`/`dist/` folders.
- Folder distribution (`onedir`):

```cmd
build_exe.bat onedir
```

Or run the Python builder directly:

```cmd
python build_exe.py --mode onefile
python build_exe.py --mode onedir
```

### Microsoft Store Packaging (`MSIX`)
RamRevive includes ready-to-use Store packaging templates and automation:
- [`build_msix.py`](build_msix.py) — builds `ONEDIR`, renders Store PNG logo assets, injects Partner Center identity values, and packs `dist\RamRevive_<version>_x64.msix` via Windows SDK `makeappx.exe`.
- [`AppxManifest.xml`](AppxManifest.xml) — Windows 10/11 Desktop Bridge manifest (`Windows.FullTrustApplication` + `runFullTrust`).
- [`PRIVACY.md`](PRIVACY.md) — Privacy policy URL required by Microsoft Partner Center.
- [`STORE_SUBMISSION.md`](STORE_SUBMISSION.md) — Complete Partner Center checklist & `runFullTrust` justification template.

---

## Configuration & Database

### `config.json`
User settings are validated and persisted to [`config.json`](config.json) (`theme`, `accent_color`, `ui_scale`, `refresh_interval`, `auto_monitoring`, `auto_optimization`, `confirm_before_cleanup`, `memory_warning_threshold`, `memory_critical_threshold`, `history_retention_days`, `process_history_retention_days`, `protected_processes`).

### SQLite (`data/ramrevive.db`)
Created automatically at runtime in WAL mode with five tables (`memory_history`, `process_history`, `optimization_history`, `startup_history`, `analysis_history`) and automatic corruption recovery. Sensitive command-line arguments are never persisted.

---

## Troubleshooting & Limitations

- **`AccessDenied` on protected services:** Standard user accounts cannot inspect private memory or paths of protected services (`lsass.exe`, AV engines) or modify machine-wide (`HKLM`) startup entries. RamRevive skips inaccessible metrics safely without crashing; run as Administrator only when needed for `HKLM` startup changes or `DISM /CheckHealth`.
- **Working-set trimming (`Clear Memory`):** Moves resident pages out of a process's physical working set so Windows can reallocate them. Active apps reload pages as needed; this is not permanent memory reduction.
- **Disabled PDH / WMI counters:** If PDH counters or CIM queries are restricted by group policy, RamRevive falls back cleanly to Win32 `GlobalMemoryStatusEx` / `GetPerformanceInfo` commit metrics and labels unavailable counters `N/A`.
