![Version](https://img.shields.io/badge/Release-v3.0.0-blueviolet)
![Python](https://img.shields.io/badge/Python-3.10%20--%203.14+-blue)
![PyQt6](https://img.shields.io/badge/UI-PyQt6-41cd52)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

# Android Control Tool (ACT) v3.0.0

A modular, cross-platform desktop suite for controlling, debugging, profiling, rooting, auditing, and reverse-engineering Android devices (Android 5.0 – 17) — built with **PyQt6**, **ADB**, **Fastboot**, **scrcpy v2/v3**, and **Frida**.

## 🚀 Highlights (v3.0.0)

### 🧭 Workspace & Core
- **Modern Sidebar Workspace + Command Palette (`Ctrl+K`)** — 19 modular tabs, 4 built-in themes (*Obsidian Dark*, *Midnight Cyber*, *OLED Pitch Black*, *Clean Light*), keyboard shortcuts (`Ctrl+1..9`, `Ctrl+R`), persistent window geometry, and a toggleable **Global ADB / Fastboot Command Log Drawer (`Ctrl+J`)**.
- **Live Telemetry Dashboard** — Real-time `pyqtgraph` CPU, RAM, Battery Temperature & Thermal Zone graphs + **Android 11+ Wireless ADB Pairing & mDNS Discovery**.
- **Device Control & Input** — Hardware/Navigation keyevents, text injection, clipboard sync, screen recording (MP4), developer toggles, and full reboot matrix (System, Recovery, Bootloader, Fastbootd, Download, EDL, Soft Reboot) with confirmation guards.
- **Screen Mirroring (scrcpy v2/v3)** — H264/H265/AV1, audio forwarding (`--audio-source`), **Virtual Display (`--new-display`)**, **Camera Mirroring**, UHID/OTG input, `--start-app`, profiles, MP4/MKV recording, and live CLI preview.

### 🛡️ Security Research, Malware Analysis & Forensics
- **Security, Frida & Reverse Engineering Hub** — Curated **Frida Studio** with 1-click `frida-server` auto-deploy, built-in script library & dynamic hook generator (SSL Pinning Bypass, Root Bypass, SharedPrefs, Crypto, Intent tracer), Xposed/LSPosed hooks, **App Data & SQLite/WAL Inspector (Root)**, **MitM / System CA Certificate Assistant** (including Android 14+ Zygote `nsenter` live injection & persistent Magisk/KSU CA module), and **JADX-GUI** integration.
- **Static APK Malware Analyzer & Online Threat Intel** — Multi-layer APK inspection (Manifest, v1/v2/v3 signing & Janus check, pure-Python DEX structural App-vs-SDK attribution, ELF binary hardening/UPX checks, XOR/Base64/Hex/reversed IOC deobfuscation, crypto wallet checksum validation, and concurrent online Threat Intelligence enrichment) + **Full-Device Security & Batch Malware Scanner** with HTML report export.
- **Component Security Auditor & YARA Rule Lab** — Live `dumpsys package` OWASP MASVS auditing (exported Activities, Services, BroadcastReceivers, ContentProviders, deep links, launch command builder) paired with a pure-Python **YARA-compatible Rule Engine** for scanning APKs, DEX, and ELF binaries.
- **Live Android Forensics & Incident Response** — Real-time `/proc/net/*` TCP/TCP6/UDP socket attribution to Android packages, `/proc/<pid>/maps` RWX & deleted-executable anomaly detection, persistence/runtime telemetry snapshots, and HTML/JSON export.

### 🔧 Device Management, Root & Automation
- **Dual-Pane File Explorer** — Local ↔ Device transfers, OS drag-and-drop push, **Root (`su`) browsing & remote text editor**, bookmarks, batch `chmod`, symlink probing, and transfer progress.
- **Package Manager** — Split-APK (`.apks`/`.xapk`/`.apkm`) installer with Zip-Slip protection, batch APK extractor, interactive **Permissions Grant/Revoke**, **AppOps Inspector**, curated **Debloat Profiles with 1-click restore**, and cross-tab workflows (send app to Frida, Component Audit, App Data, or Logcat).
- **UI Hierarchy & Layout Inspector** — Live `uiautomator dump` + screenshot bounding-box overlay, searchable XML view tree, node inspector, 1-click Tap Node Center, and direct Macro append.
- **Structured Live Logcat** — 60 ms batched color-coded streaming, ring buffer selector (`-b`), regex/tag/package-to-PID filtering, Crash/ANR/SELinux presets, and export.
- **Persistent Interactive ADB & Root Shell** — Stateful `adb shell` / `su` `QProcess` session, persistent history, `Ctrl+C` interrupt, ANSI stripping, and categorized quick snippets.
- **Network, Proxy, Port Forwarding & Intent Lab** — Structured `adb forward`/`reverse` tunnels table (Burp/mitmproxy/Frida presets), global HTTP proxy, Private DNS (DoT), Deep-Link/Intent launcher with extras/flags, and Root `tcpdump` → `.pcap` capture.
- **Performance Profiler & Process Manager** — Numeric-sortable live process list (`ps`), `dumpsys` profiler, full ADB Bugreport ZIP generator, and integrated Monkey Stress Tester.
- **Root (Magisk / KernelSU / APatch) & ROM Mods** — Auto-detects Magisk/KernelSU/APatch, Module Manager, systemless `resetprop` & flashable module ZIP generator, `build.prop` editor with backup, DPI/Resolution/Animation scales, and SELinux/AVB inspection.
- **Bootloader, Fastboot, Fastbootd & Recovery** — Partition flasher (`vbmeta` verity flags), live `fastboot boot`, A/B slot switcher, `getvar all`, ADB Sideload, and TWRP CLI.
- **Properties & Live Android Settings Editor** — Searchable `getprop` explorer + live editor for `system`, `secure`, and `global` settings.
- **Automation Macros & Multi-Device Parallel Runner** — Scriptable workflows with live streaming, variables, file/APK directives, cancellation, and parallel execution across ALL connected devices.
- **Smart Backup & Root Partition DD Dumper** — One-click DCIM/Downloads/User APKs backup, legacy `.ab` backup/restore, and validated root `dd` partition dumping.

## 📦 Quick Start

```bash
pip install -r requirements.txt
python3 main.py
```

Or use the platform launcher:
```bash
# Linux / macOS
./run.sh

# Windows
run.bat
```

### Optional Reverse-Engineering Extras
```bash
pip install androguard frida-tools
```
> Platform-Tools (`adb`/`fastboot`), `scrcpy`, `aapt2`, `JADX`, `Androguard`, and `Frida` can also be auto-installed directly from the **Settings** tab (and `scrcpy` auto-downloads on first launch if missing).

## 🧪 Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## 🏗️ Building a Standalone Executable (PyInstaller)

```bash
pip install pyinstaller
pyinstaller AndroidControlTool.spec
```

## 🗂️ Architecture

```text
Android_Controle_Tool/
├── main.py                    # Entry point
├── run.sh                     # Linux/macOS launcher
├── run.bat                    # Windows launcher
├── requirements.txt           # Python 3.10–3.14+ dependencies
├── AndroidControlTool.spec    # PyInstaller build specification
├── tests/                     # Automated unittest suite (40 tests)
└── act/
    ├── core/                  # Async QThreadPool engine, DeviceManager, Malware/DEX/TI/YARA/Forensics/Audit engines
    ├── ui/                    # Theme engine, Command Palette, MetricCards, MainWindow
    └── tabs/                  # 19 modular device management & security tabs
```

## 📜 License

[MIT License](LICENSE) — Developed by **fzer0x**.
