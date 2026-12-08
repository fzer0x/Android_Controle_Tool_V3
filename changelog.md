# 📦 Changelog

All notable changes to **Android Control Tool (ACT)** are documented here.

---

## [3.0.0] - 2026-12-08 — Modular Architecture & Security Research Suite

### 🏗️ Complete Modular Architecture Rewrite
- Replaced the 9,897-line monolithic `main.py` with a clean modular `act/` package (`act/core`, `act/ui`, `act/tabs`) spanning **19 modular tabs**.
- Full **Python 3.10 – 3.14+** & **Linux / Windows / macOS** cross-platform compatibility:
  - Explicit Qt6 plugin bundling (`platforms`, `styles`, `imageformats`, `iconengines`) in `AndroidControlTool.spec` plus frozen-build `QT_PLUGIN_PATH` initialization in `main.py`.
  - Full Windows support (`run.bat` launcher, `cmd.exe /c` batch wrapper for `.bat`/`.cmd` tools like `jadx-gui.bat`, Windows-safe CLI path splitting, drive-root navigation & locked-file resilience in File Explorer, `%LOCALAPPDATA%` fallback for read-only install folders, `console=False`-safe logging, and frozen-safe Python discovery for pip installers).
- Non-blocking `QThreadPool` async engine + PyQt6-clean streaming `QProcess` runner with incremental UTF-8 decoding, timeouts, cancellation, and clean shutdown lifecycle across all tabs and timers.

### 🛡️ Security Research, Malware Analysis & Forensics
- **Static APK Malware Analyzer & Online Threat Intelligence (`malware_analyzer.py`, `dex_inspector.py`, `threat_intel.py`)**:
  - Multi-layer static analysis: Manifest & signing schemes (v1/v2/v3, Janus CVE-2017-13156), Network Security Config AXML decoding, pure-Python DEX structural App-vs-SDK attribution, ELF binary security/UPX inspection, XOR/Base64/Hex/reversed IOC deobfuscation, and checksum-validated crypto wallet extraction.
  - Concurrent online Threat Intelligence enrichment for APK hashes, C2 URLs, domains, and public IPv4 addresses.
- **Full-Device Security & Batch Malware Scanner (`device_audit.py`, `full_device_scanner.py`)**:
  - Multi-phase cancellable device audit covering OS/system integrity (SELinux, verified boot, build tags, user CAs), installer provenance (Store vs Sideload), active high-risk runtime privileges (Accessibility, Device Admin), and batch static APK scanning with HTML report export.
- **Component Security Auditor & YARA Rule Lab (`component_auditor.py`, `yara_engine.py`, `component_audit_tab.py`)**:
  - Live `dumpsys package` OWASP MASVS auditing (exported Activities, Services, BroadcastReceivers, ContentProviders, deep links, quoted launch command builder).
  - Pure-Python YARA-compatible static rule engine with built-in Android defensive ruleset for scanning APKs, DEX, and ELF binaries.
- **Live Android Forensics & Incident Response (`forensics_engine.py`, `forensics_tab.py`)**:
  - Real-time `/proc/net/tcp`, `/proc/net/tcp6`, and `/proc/net/udp` socket attribution to Android packages, `/proc/<pid>/maps` RWX & deleted-executable anomaly detection, and HTML/JSON forensic snapshot export.
- **Security, Frida & Reverse Engineering Hub (`security_re_tab.py`, `frida_library.py`)**:
  - Curated Frida script library + dynamic tracer/hook generator, multi-script combiner (`+ Append`), JS Load/Save, and 1-click `frida-server` ABI detection & GitHub auto-deploy.
  - **App Data & SQLite/WAL Inspector (Root)** for `/data/data/<pkg>/shared_prefs` and SQLite databases (including `-wal`/`-shm` sidecars and read-only SQL queries).
  - **MitM / System CA Certificate Assistant** converting `.der`/`.pem`/`.crt` certs to Android `<hash>.0` format with live injection (supporting Android 14+ `/apex/com.android.conscrypt/cacerts` & Zygote `nsenter` propagation) and persistent Magisk/KSU CA module generation.
  - Xposed/LSPosed hook studio and JADX-GUI / `aapt2` / optional `androguard` integration.

### ⚡ Device Management, Workspace & Cross-Tab Workflows
- **Modern Sidebar Workspace + Command Palette (`Ctrl+K`)**: 4 built-in themes (*Obsidian Dark*, *Midnight Cyber*, *OLED Pitch Black*, *Clean Light*), keyboard shortcuts (`Ctrl+1..9`, `Ctrl+R`), persistent window geometry, and a toggleable **Global ADB / Fastboot Command Log Drawer (`Ctrl+J`)**.
- **Live Telemetry Dashboard (`dashboard_tab.py`)**: Real-time theme-synced `pyqtgraph` CPU/RAM/Battery Temperature graphs, thermal zone sensors, and **Android 11+ Wireless ADB Pairing & mDNS Discovery**.
- **UI Hierarchy & Layout Inspector (`layout_inspector_tab.py`)**: Live `uiautomator dump` + interactive screenshot bounding-box overlay, searchable XML view tree, 1-click Tap Node Center, and direct Macro append.
- **Cross-Tab Integration**: Send any app directly from `PackageManagerTab` to **Frida Studio**, **Component Auditor**, **App Data & SQLite**, **Live Logcat (PID filter)**, or **Static APK Audit**.
- **Upgraded scrcpy v2/v3 Controller (`screen_mirror_tab.py`)**: H264/H265/AV1, audio forwarding (`--audio-source`), Virtual Display (`--new-display`), Camera Mirroring, UHID/OTG input, `--start-app`, profiles, `QSettings` persistence, MP4/MKV recording, and **automatic GitHub download & Settings registration** on first launch (plus dedicated *Auto-Install Latest scrcpy* button in Settings).
- **Upgraded Package Manager (`package_manager_tab.py`)**: Split-APK (`.apks`/`.xapk`/`.apkm`) installer, batch APK extractor, interactive Permissions Grant/Revoke, live AppOps viewer, curated Debloat Profiles with persistent per-device restore history, and batched single-call package listing.
- **Dual-Pane File Explorer (`file_explorer_tab.py`)**: Local ↔ Device transfers, OS drag-and-drop push, Root (`su`) browsing & remote text editor, Rename, multi-select `chmod`, symlink probing, hidden files toggle, and transfer progress bar.
- **Persistent Interactive Shell (`shell_tab.py`)**: Stateful `adb shell` / `su` `QProcess` session with persistent history, `Ctrl+C` interrupt, ANSI stripping, One-Shot fallback, and categorized snippets.
- **Structured Live Logcat (`logcat_tab.py`)**: 60 ms batched rendering, ring buffer selector (`-b`), debounced regex/tag/package-to-PID filtering, Crash/ANR/SELinux presets, and export.
- **Network, Proxy, Port Forwarding & Intent Lab (`network_debug_tab.py`)**: Structured active `forward`/`reverse` tunnels table (Burp/mitmproxy/Frida presets), Global HTTP Proxy, Private DNS (DoT), Deep-Link/Intent launcher with extras/flags, and Root `tcpdump` → `.pcap` capture.
- **Performance Profiler & Process Manager (`performance_tab.py`)**: Numeric-sortable live process list, `dumpsys` profiler, full ADB Bugreport ZIP generator, and integrated Monkey Stress Tester.
- **Root (Magisk / KernelSU / APatch) & ROM Mods (`root_rom_tab.py`)**: Auto-detection, Module Manager, systemless `resetprop` & flashable module ZIP generator (with `0o755` script permissions), `build.prop` editor with backup, DPI/Resolution/Animation scales, and SELinux/AVB inspection.
- **Bootloader, Fastboot, Fastbootd & Recovery (`bootloader_tab.py`)**: Partition flasher (`vbmeta` verity flags), live `fastboot boot`, A/B slot switcher, `getvar all`, ADB Sideload, and TWRP CLI.
- **Properties & Live Android Settings Editor (`properties_tab.py`)**: Searchable `getprop` explorer + live editor for `system`, `secure`, and `global` settings.
- **Automation Macros & Multi-Device Parallel Runner (`macro_tab.py`)**: Live step streaming, stop/cancel, variables (`$DEVICE`, `$TIMESTAMP`, custom `set:`), file/APK directives (`push:`, `pull:`, `screenshot:`, `install:`), and parallel execution on ALL connected devices.
- **Smart Backup & Root Partition DD Dumper (`backup_tab.py`)**: One-click DCIM/Downloads/User APKs backup, legacy `.ab` backup/restore, and validated root `dd` partition dumping.

### 🔒 Security Hardening & Automated Testing
- **Zip-Slip & Tar-Slip Protection (`safe_extract_zip`, `safe_extract_tar`)** across Split-APK extraction and all auto-installers (`Platform-Tools`, `scrcpy`, `JADX`, `AAPT2`).
- **Centralized POSIX Shell Quoting & Input Validation** (`shell_quote`, `is_valid_package_name`, `is_valid_chmod_mode`, `is_valid_partition_name`, `is_valid_module_id`, `is_valid_resolution`), destructive reboot confirmations, and automatic temp file cleanup.
- **Automated Unit Test Suite (`tests/`)**: 40 unit tests covering core validators/parsers, cross-platform CLI/archive safety, scrcpy asset resolution, static malware & DEX/ELF/TI engines, component auditing, live forensics, YARA rules, and Frida library generation.

---

## [2.1.1] - 2025-11-04
- Bug and install fixes, moved `androguard_tab.py` to root.

## [2.1.0] - 2025-11-03
- Added APK Analysis Tab, Androguard + JADX integration.

## [2.0.0] - 2025-10-27
- Backend rewrite to QProcess, Screen Mirroring, Advanced Shell, Device Properties, Monkey Tester, ROM Mods, Bootloader & Recovery.
