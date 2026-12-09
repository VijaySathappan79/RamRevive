# Privacy Policy for RamRevive

**Effective Date:** December 10, 2026  
**Application:** RamRevive (Windows Desktop Application)  
**Repository / Support:** https://github.com/VijaySathappan79/RamRevive

## 1. Overview

RamRevive is an offline-first Windows system monitoring, process diagnostics, and safe memory management utility. Your privacy is respected by design: **RamRevive does not collect, transmit, sell, or share any personal information or telemetry.**

## 2. Data Processed Locally on Your Device

To display system metrics and provide requested actions, RamRevive reads the following information strictly on your local Windows machine:
- Physical RAM, available memory, commit charge, pagefile status, CPU utilization, and hardware specifications via Windows APIs (`GlobalMemoryStatusEx`, `GetPerformanceInfo`, Windows CIM).
- Running process names, process IDs (PIDs), memory usage, executable paths, and startup application entries (`HKCU` / `HKLM` Run keys and Windows Startup folders).

### Local Storage Only
- **Configuration (`config.json`):** Stores user preferences (theme, refresh interval, warning thresholds, and protected process list).
- **History Database (`data/ramrevive.db`):** Stores optional historical RAM/CPU metrics, optimization summaries, and startup change records in a local SQLite database inside `%LOCALAPPDATA%\RamRevive` (or the portable app folder when writable).
- Sensitive process command-line arguments are **not** stored in the database.
- Users can clear all stored history at any time from **Performance History** or delete `%LOCALAPPDATA%\RamRevive`.

## 3. Network Access & Third-Party Sharing

- RamRevive makes **zero analytics, tracking, advertising, or crash-telemetry network requests**.
- No third-party SDKs, ad networks, or cloud accounts are used.

## 4. User Control & Safety

- Optimization actions (freeing unused working-set memory or closing user applications) are performed only when explicitly triggered and confirmed by the user.
- Critical Windows processes, active Windows services, and security/antivirus software are excluded from optimization or termination.

## 5. Contact

If you have questions about this Privacy Policy, please open an issue at:  
https://github.com/VijaySathappan79/RamRevive/issues
