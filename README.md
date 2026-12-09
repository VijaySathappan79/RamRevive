# RamRevive

**Smarter Memory. Faster Performance.**

RamRevive is a lightweight, Windows 10 and Windows 11 desktop utility built with Python and PySide6 for real-time RAM telemetry, multi-sample memory analysis, process and application management, conservative working-set optimization, startup impact inspection, and virtual memory diagnostics.

> **Engineering Principle:** RamRevive explains *why* memory is being used and performs **safe, user-confirmed actions** rather than blindly flushing standby caches or force-killing critical processes. Windows intentionally uses free RAM for standby/filesystem caching and automatically reclaims it when applications need memory.

---

## Table of Contents

- [Key Capabilities](#key-capabilities)
- [Project Structure](#project-structure)
- [Safety & Optimization Architecture](#safety--optimization-architecture)
- [Quick Start (Windows)](#quick-start-windows)
- [Running Tests & Coverage](#running-tests--coverage)
- [Packaging a Windows Executable (PyInstaller)](#packaging-a-windows-executable-pyinstaller)
- [Configuration (`config.json`)](#configuration-configjson)
- [Database Storage (`ramrevive.db`)](#database-storage-ramrevivedb)
- [Troubleshooting & Windows Notes](#troubleshooting--windows-notes)

---

## Key Capabilities

1. **Dashboard (Real-Time Telemetry)**
   - Displays **Total Physical RAM**, **Used RAM**, **Available RAM**, **CPU Utilization**, **Commit Usage / Limit**, **Pagefile Usage**, **Active Processes**, **System Uptime**, **System Cache**, and **User vs. Background App counts**.
   - Reads native Win32 kernel counters (`GlobalMemoryStatusEx` and `GetPerformanceInfo`) in a non-blocking `QThread` (`MonitorWorker`), with automatic fallback if PDH performance counters are disabled.
   - Real-time PyQtGraph chart tracking **Physical RAM %**, **Commit Pressure %**, and **CPU %**.

2. **Application Manager**
   - Groups multi-process desktop applications (e.g., Chromium/Edge/Electron renderers) by executable path and Windows PE metadata (`ProductName`, `CompanyName`).
   - Extracts and caches real Windows application icons (`IconCache`).
   - Provides **Card View** and **Table View** with distinct per-app actions: **Analyse**, **Clear Memory** (working-set trim without closing), **Close App** (graceful `WM_CLOSE`), and **Details**, plus bulk selection (**Trim Selected**, **Close Selected Apps**, **Close All Eligible User Apps**).

3. **Background Applications**
   - Separates running workloads into 7 classifications: `User Application`, `Background User Application`, `Startup Application`, `Windows Service`, `Windows System`, `Security Application`, and `Unknown`.
   - Supports search, classification filtering, grouping toggle, combined working-set preview, **Trim Selected Memory**, and **Close Selected Apps** with strict safety exclusions.

4. **Process Manager & Advanced Inspection**
   - Searchable, sortable 12-column table (`Process Name`, `PID`, `PPID`, `CPU %`, `Working Set`, `Private/USS`, `Threads`, `Publisher`, `Status`, `Classification`, `Safety Status`, `Executable Path`).
   - Double-click any process or app for **Advanced Details** showing creation time, handles, threads, SQLite memory history, related subprocesses, and double-confirmed Force Close for eligible apps that resist graceful shutdown.

5. **Memory Analysis Engine**
   - Distinguishes harmless Windows standby caching from genuine memory pressure (`Available <= 10%` with elevated commit/paging), browser bloat, startup impact, and sustained multi-sample memory growth.
   - Ranks candidate processes using:
     $$\text{Score} = 0.4M + 0.3G + 0.2P + 0.1B$$
     where $M$ = normalized working set, $G$ = sustained growth across samples, $P$ = private commit pressure, and $B$ = background/application classification weight.

6. **Startup Manager**
   - Enumerates `HKCU`/`HKLM` `Run` keys, Windows `StartupApproved` states, and Startup folders with icons, publisher info, search, status filter, sort, impact analysis, **Open File Location**, **Open Startup Settings**, and confirmed **Disable** / **Enable** actions.

7. **Virtual Memory Manager**
   - Reports Commit Charge, Commit Limit, Peak Commit, Kernel Paged/Non-Paged pools, and per-pagefile allocation/usage/mode via PowerShell CIM (`Win32_PageFileUsage`, `Win32_PageFileSetting`) with Win32 fallbacks.
   - Provides controlled launchers for native Windows tools (`SystemPropertiesPerformance.exe`, Task Manager, Resource Monitor, and admin-gated `DISM /CheckHealth`).

8. **Performance History & Settings**
   - Persists periodic telemetry, optimization results, analysis runs, top process trends, and startup changes to SQLite (`data/ramrevive.db`) with configurable retention and CSV export.
   - Supports **Dark**, **Light**, and **System** (Windows registry-synced) themes, custom accent colors, UI font scaling, threshold tuning, tray minimization, and protected process lists.

---

## Project Structure

```text
RamRevive/
├── main.py                      # Application entry point & rotating log setup
├── config.json                  # User preferences & protected process defaults
├── requirements.txt             # Python dependencies
├── README.md                    # Documentation
├── .gitignore                   # Excludes venv, build, dist, caches, and runtime DB/logs
├── .gitattributes               # Cross-platform line endings & binary rules
│
├── core/
│   ├── __init__.py
│   ├── monitor.py               # Live Win32/psutil telemetry, ConfigManager, SQLite DatabaseManager
│   ├── analyzer.py              # Multi-sample pressure, growth, browser & per-app analyzer
│   ├── optimizer.py             # Verifiable working-set trim & graceful shutdown pipeline
│   ├── process_manager.py       # 7-class engine, app grouping, CPU/USS inspection & shutdown
│   ├── safety.py                # Central multi-signal SafetyEngine
│   ├── windows_api.py           # Win32 APIs, EmptyWorkingSet, PE metadata, CIM & startup registry
│   └── system_info.py           # Hardware specs, CPU/DIMM info & virtual memory details
│
├── ui/
│   ├── __init__.py
│   ├── dashboard.py             # Main Windows 11-style shell, 9 pages, tray & QThread workers
│   ├── components.py            # IconCache, AppCardWidget, gauges, charts & confirmation dialogs
│   └── styles.py                # Dark / Light / System Fluent-inspired QSS palettes
│
├── assets/
│   └── icon.ico                 # Application & system tray icon
│
├── data/
│   └── .gitkeep                 # Runtime SQLite database & logs are written here (git-ignored)
│
└── tests/
    ├── __init__.py
    ├── test_analyzer.py               # Monitor, analyzer, config, classification & grouping tests
    ├── test_database_and_monitor.py   # SQLite recovery, migration, retention & worker tests
    ├── test_optimizer.py              # Safeguards, PID-reuse guard, trim & bulk-close tests
    ├── test_process_and_safety.py     # SafetyEngine & AccessDenied edge-case tests
    ├── test_system_and_windows_api.py # Win32, PowerShell, startup & Virtual Memory tests
    └── test_ui_smoke.py               # Offscreen Qt tests for all 9 pages, dialogs & themes
```

---

## Safety & Optimization Architecture

- **Central Safety Engine (`core/safety.py`):** Protects `System`, `Registry`, `smss.exe`, `csrss.exe`, `wininit.exe`, `winlogon.exe`, `services.exe`, `lsass.exe`, `svchost.exe`, `dwm.exe`, critical `System32` binaries, running Windows services (`psutil.win_service_iter()`), active security/antivirus processes (`MsMpEng.exe`, `SecurityHealthService.exe`, CrowdStrike, SentinelOne, Bitdefender, Kaspersky, ESET, Malwarebytes, McAfee, Norton, Sophos), and RamRevive itself.
- **Unknown Process Guard:** Unrecognized/inaccessible processes (`Unknown`) are excluded from bulk termination and automatic working-set trimming.
- **PID Reuse Protection:** `empty_working_set()`, `graceful_close_process()`, and `force_close_application()` validate process creation timestamps (`create_time`) before acting.
- **Graceful Shutdown First:** Closing an application sends `WM_CLOSE` to visible top-level windows before attempting `terminate()`. Force termination requires two explicit user confirmations and is blocked for all protected/system/security/service processes.
- **Controlled Shell Integration:** No `shell=True`. PowerShell CIM queries use fixed application-authored strings (`_PS_QUERIES`) with timeouts, and native Windows tools are launched through an explicit allowlist.

---

## Quick Start (Windows)

### Prerequisites
- Windows 10 or Windows 11 (64-bit)
- Python 3.11+ (3.12+ recommended)

### 1. Clone and create a virtual environment

```cmd
git clone https://github.com/VijaySathappan79/RamRevive.git
cd RamRevive
python -m venv .venv
.venv\Scripts\activate
```

### 2. Install dependencies

```cmd
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Verify installation

```cmd
python -c "import PySide6, psutil, pyqtgraph, win32api; print('RamRevive dependencies OK')"
python -m pip check
```

### 4. Launch RamRevive

```cmd
python main.py
```

---

## Running Tests & Coverage

Run bytecode verification, dependency consistency, and the full 37-test suite:

```cmd
python -m compileall -q core ui main.py
python -m pip check
python -m pytest tests -v
python -m pytest tests --cov=core --cov=ui --cov-report=term-missing
```

> **Note:** On headless CI or non-interactive terminals, [tests/test_ui_smoke.py](tests/test_ui_smoke.py) sets `QT_QPA_PLATFORM=offscreen` automatically.

---

## Packaging a Windows Executable (PyInstaller)

### 1. Install PyInstaller

```cmd
pip install pyinstaller
```

### 2. Build `--onedir` distribution (recommended for testing)

```cmd
python -m PyInstaller --noconfirm --clean --windowed --onedir --icon assets\icon.ico --add-data "config.json;." --add-data "assets;assets" --name RamRevive main.py
```

Output executable: `dist\RamRevive\RamRevive.exe`.

### 3. Build single-file `--onefile` executable

```cmd
python -m PyInstaller --noconfirm --clean --windowed --onefile --icon assets\icon.ico --add-data "config.json;." --add-data "assets;assets" --name RamRevive main.py
```

Output executable: `dist\RamRevive.exe`.

> **Windows Smart App Control / WDAC Note:** On systems with strict Application Control policies, unsigned locally built `.exe` binaries may be blocked until code-signed or allowlisted. Running via `python main.py` works without signing.

---

## Configuration (`config.json`)

| Key | Default | Description |
|---|---:|---|
| `theme` | `"dark"` | `"dark"`, `"light"`, or `"system"` |
| `accent_color` | `"#00A8FF"` | Hex accent color |
| `ui_scale` | `100` | UI font scaling percentage (`90`–`125`) |
| `refresh_interval` | `2` | Monitoring interval in seconds (`1`–`30`) |
| `auto_monitoring` | `true` | Start background telemetry automatically on launch |
| `auto_optimization` | `false` | Never auto-kills or trims silently by default |
| `confirm_before_cleanup` | `true` | Require explicit confirmation before trimming/closing |
| `memory_warning_threshold` | `80` | Warning alert threshold (%) |
| `memory_critical_threshold` | `90` | Critical alert threshold (%) |
| `history_retention_days` | `90` | Days to retain `memory_history` (`7`–`365`) |
| `process_history_retention_days` | `30` | Days to retain `process_history` (`1`–`90`) |

---

## Database Storage (`ramrevive.db`)

SQLite (`data/ramrevive.db`, WAL mode) stores five tables and never persists sensitive command-line arguments:
- `memory_history`: Timestamped RAM used/available/%, commit used, pagefile used, CPU %.
- `process_history`: Periodic top-process working set, private bytes, CPU %, classification.
- `optimization_history`: Action type, target process/PID, success status, before/after MB, details.
- `startup_history`: Startup enable/disable actions and outcomes.
- `analysis_history`: Memory analysis runs, health status, findings count, and summary.

---

## Troubleshooting & Windows Notes

- **`AccessDenied` on protected services:** Standard user accounts cannot query `memory_full_info()` or executable paths of protected services (such as `lsass.exe` or antivirus engines). RamRevive skips restricted fields gracefully and logs the skipped count without crashing.
- **Working-set trimming (`Clear Memory`):** Calls Win32 `EmptyWorkingSet` to move resident pages out of physical RAM so Windows can reallocate them. Active apps will fault needed pages back into RAM; trimming is **not** permanent RAM reduction.
- **Restricted PDH / WMI environments:** If Windows PDH performance counters or WMI/CIM queries are restricted, RamRevive automatically falls back to Win32 `GlobalMemoryStatusEx` and `GetPerformanceInfo` commit metrics and labels unmeasurable counters cleanly.
- **HKLM Startup Entries & `DISM /CheckHealth`:** Modifying machine-wide (`HKLM`) startup entries or running `DISM /CheckHealth` requires launching RamRevive as Administrator.
