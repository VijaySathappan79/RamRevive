# Microsoft Store Submission Guide — RamRevive

This guide walks through packaging and submitting **RamRevive** as an official Windows desktop application in **Microsoft Partner Center**.

---

## 1. Account & Name Reservation
1. Sign up as an **Individual Developer** at [storedeveloper.microsoft.com](https://storedeveloper.microsoft.com) and complete identity verification *(check current onboarding fee details shown in Partner Center)*.
2. In **Partner Center** -> **Apps and games** -> **New product** -> **Windows app**, reserve the name **RamRevive**.
3. Open **Product management** -> **Product Identity** and note your exact:
   - `Package/Identity/Name`: `VijaySathappan.RamRevive`
   - `Package/Identity/Publisher`: `CN=FE51C3DD-07C2-4887-A91B-773E60047E07`
   - `Package/Properties/PublisherDisplayName`: `Vijay Sathappan`
   - **Store ID / Link**: `9PDBT9QX5Q92` (`https://apps.microsoft.com/detail/9PDBT9QX5Q92`)

---

## 2. Build the MSIX Package (`ONEDIR` -> `MSIX`)
1. Ensure build dependencies and **Windows SDK** (`makeappx.exe`) are installed:
   ```cmd
   python -m pip install --upgrade pyinstaller
   ```
2. Package RamRevive directly with the configured Store identity (or double-click [`build_msix.bat`](build_msix.bat)):
   ```cmd
   .venv\Scripts\python.exe -B build_msix.py
   ```
   Or override values explicitly via CLI flags (`--identity-name`, `--publisher`, `--publisher-display-name`, `--version`).
   This builds the PyInstaller `ONEDIR` bundle (`dist\RamRevive\`), renders Store PNG tile assets (`StoreLogo.png`, `Square44x44Logo.png`, `Square150x150Logo.png`, `Wide310x150Logo.png`), customizes `AppxManifest.xml`, and outputs:
   ```text
   dist\RamRevive_1.2.0.0_x64.msix
   ```

### Pre-Generated Store Listing Assets (`store_assets/`)
Ready-to-upload Partner Center visual assets are already generated in the repository:
- **Logos (`store_assets\logos\`):** `StoreLogo_300x300.png` (main Partner Center Store Logo), `StoreLogo.png`, `Square44x44Logo.png`, `Square150x150Logo.png`, `Wide310x150Logo.png`
- **Screenshots (`store_assets\screenshots\`):** 5 real `1366x768` HiDPI screenshots (`01_dashboard.png` through `05_virtual_memory.png`)
3. *(Alternative GUI option)* Install Microsoft's **MSIX Packaging Tool** and point it at `dist\RamRevive\RamRevive.exe` using `AppxManifest.xml`.

---

## 3. Local Testing & WACK Certification Before Upload
1. Test the `ONEDIR` build on a clean Windows 11 VM/PC without Python installed (`dist\RamRevive\RamRevive.exe`).
2. Test installing your signed local dev `.msix` on Windows 11 and verify:
   - Live RAM/CPU monitoring, Applications, Background Apps, Process Manager, Memory Analysis, Startup Manager, Virtual Memory, History, and Settings.
   - Standard-user execution without admin elevation prompts on startup.
   - Settings and history persist in `%LOCALAPPDATA%\RamRevive` across restarts and updates.
3. Run the **Windows App Certification Kit (WACK)** *(included with Windows SDK -> "Windows App Cert Kit")* against your `.msix` before uploading.

---

## 4. Store Listing & `runFullTrust` Justification
When completing your submission in **Partner Center**:

- **Pricing:** Free
- **Category:** Utilities & tools -> System tools
- **Privacy Policy URL:**  
  `https://github.com/VijaySathappan79/RamRevive/blob/main/PRIVACY.md`

### Short Description
> Lightweight Windows RAM monitor, process analyzer, startup inspector, and safe memory cleaner built for clarity and real control.

### Detailed Description
> RamRevive is a modern Windows 10/11 memory intelligence utility designed to help you understand what is using your RAM and optimize it safely.
>
> Key features:
> - Real-time physical RAM, cache, commit memory, pagefile, and CPU monitoring
> - Application Manager grouping multi-process apps with native Windows icons
> - Background Apps & Process Manager with 7-category safety classification
> - Multi-sample Memory Analysis detecting sustained pressure, browser bloat, and unusual growth trends
> - Conservative Free Memory (working-set trimming) and confirmed normal app closing
> - Built-in protection excluding critical Windows OS processes, services, and antivirus software
> - Startup Manager & Virtual Memory overview
> - Offline local SQLite history with CSV export and zero telemetry

### `runFullTrust` Restricted Capability Justification *(Submission Options)*
Paste this into **Submission Options -> Restricted Capabilities**:
> RamRevive is a Windows desktop system monitoring and memory management utility. It requires `runFullTrust` desktop execution to access Windows system memory metrics (`GlobalMemoryStatusEx`, `GetPerformanceInfo`), enumerate running processes and startup entries, inspect executable icons/metadata, and perform user-confirmed working-set cleanup (`EmptyWorkingSet`) or normal application closing (`WM_CLOSE`).
>
> The application excludes protected Windows OS processes, Windows services, and active security software. It does not silently modify system files, bypass security controls, or transmit personal or system data to external servers. All configuration and optional history remain stored locally under `%LOCALAPPDATA%\RamRevive`.

### Notes for Certification
> Launch RamRevive normally as a standard user. Protected system and security processes are intentionally read-only and blocked from termination/cleanup. Administrator rights are never required at startup and are only needed if the user explicitly triggers machine-wide `HKLM` startup edits or `DISM /CheckHealth`.
