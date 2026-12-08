"""Settings, Theme Switcher, Tool Health Dashboard & Cross-Platform Auto-Installer."""

from __future__ import annotations

import os
import shutil
import stat
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile

import requests
from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import StreamingProcess, run_async, safe_extract_zip
from act.core.device_manager import DeviceManager
from act.core.logging_setup import clear_log_file, get_log_file_path
from act.core.settings import (
    IS_LINUX,
    IS_MAC,
    IS_WINDOWS,
    app_settings,
    build_frida_pip_upgrade_cmd,
    get_pylibs_dir,
    get_tools_dir,
    install_latest_scrcpy,
)
from act.core.threat_intel import clear_ti_cache
from act.ui.theme import THEMES
from act.ui.widgets import OutputConsole


class SettingsTab(QWidget):
    """Theme Engine, External Tool Path Manager, Cross-Platform Installers & Log Viewer."""

    theme_changed = pyqtSignal(str)

    def __init__(self, device_manager: DeviceManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._path_edits: dict[str, QLineEdit] = {}
        self._ti_edits: dict[str, QLineEdit] = {}
        self._status_labels: dict[str, QLabel] = {}
        self._ag_proc: StreamingProcess | None = None
        self._frida_proc: StreamingProcess | None = None
        self._init_ui()
        self.refresh_tool_status()

    def _init_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)

        title = QLabel("Settings, Themes & External Toolchain")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        # 1. Appearance & Polling
        app_box = QGroupBox("Appearance & Behavior")
        ag = QGridLayout(app_box)
        self.theme_combo = QComboBox()
        self.theme_combo.addItems(list(THEMES.keys()))
        saved_theme = str(app_settings.get("theme", "Obsidian Dark"))
        if saved_theme in THEMES:
            self.theme_combo.setCurrentText(saved_theme)
        self.theme_combo.currentTextChanged.connect(self._on_theme_selected)

        self.refresh_spin = QSpinBox()
        self.refresh_spin.setRange(0, 30)
        self.refresh_spin.setValue(int(app_settings.get("refresh_interval_ms", 4000)) // 1000)
        self.refresh_spin.setSuffix(" s (0 = manual)")
        self.refresh_spin.valueChanged.connect(lambda v: self.dm.set_refresh_interval(v * 1000))

        ag.addWidget(QLabel("Color Theme:"), 0, 0)
        ag.addWidget(self.theme_combo, 0, 1)
        ag.addWidget(QLabel("Device Scan Interval:"), 0, 2)
        ag.addWidget(self.refresh_spin, 0, 3)
        layout.addWidget(app_box)

        # 2. Tool Health & Custom Path Overrides
        tools_box = QGroupBox("External Toolchain Status & Path Overrides")
        tg = QGridLayout(tools_box)
        tool_keys = [
            ("ADB", "adb_path"),
            ("Fastboot", "fastboot_path"),
            ("scrcpy", "scrcpy_path"),
            ("Java", "java_path"),
            ("JADX", "jadx_path"),
            ("Frida CLI", "frida_path"),
            ("AAPT / AAPT2", "aapt_path"),
            ("Androguard", "androguard_path"),
        ]
        for row, (label, key) in enumerate(tool_keys):
            lbl = QLabel(f"<b>{label}</b>")
            st = QLabel("Checking...")
            edit = QLineEdit(str(app_settings.get(key, "") or ""))
            if key == "androguard_path":
                edit.setPlaceholderText("Auto-detect Python package / tools/pylibs")
                browse = QPushButton("Browse")
                browse.clicked.connect(lambda _=False, e=edit: self._browse_dir(e))
            else:
                edit.setPlaceholderText("Auto-detect from PATH / SDK / tools/")
                browse = QPushButton("Browse")
                browse.clicked.connect(lambda _=False, e=edit: self._browse_file(e))
            self._path_edits[key] = edit
            self._status_labels[label] = st

            tg.addWidget(lbl, row, 0)
            tg.addWidget(st, row, 1)
            tg.addWidget(edit, row, 2)
            tg.addWidget(browse, row, 3)

        save_row = QHBoxLayout()
        save_btn = QPushButton("Save Paths & Re-Check")
        save_btn.setObjectName("PrimaryButton")
        save_btn.clicked.connect(self._save_paths)
        log_btn = QPushButton("Load App Log")
        log_btn.clicked.connect(self._load_app_log)
        clear_log_btn = QPushButton("Clear App Log")
        clear_log_btn.clicked.connect(self._clear_app_log)
        for b in (save_btn, log_btn, clear_log_btn):
            save_row.addWidget(b)
        save_row.addStretch()
        tg.addLayout(save_row, len(tool_keys), 0, 1, 4)

        install_grid = QGridLayout()
        install_grid.setSpacing(6)
        self.pt_btn = QPushButton("Auto-Install Platform-Tools (ADB/Fastboot)")
        self.pt_btn.clicked.connect(self._install_platform_tools)
        self.scrcpy_btn = QPushButton("Auto-Install Latest scrcpy")
        self.scrcpy_btn.clicked.connect(self._install_scrcpy)
        self.jadx_btn = QPushButton("Auto-Install Latest JADX")
        self.jadx_btn.clicked.connect(self._install_jadx)
        self.aapt_btn = QPushButton("Auto-Install AAPT2")
        self.aapt_btn.clicked.connect(self._install_aapt2)
        self.androguard_btn = QPushButton("Auto-Install Androguard")
        self.androguard_btn.clicked.connect(self._install_androguard)
        self.frida_btn = QPushButton("Auto-Install / Update Frida")
        self.frida_btn.clicked.connect(self._install_frida)
        install_btns = (
            self.pt_btn,
            self.scrcpy_btn,
            self.jadx_btn,
            self.aapt_btn,
            self.androguard_btn,
            self.frida_btn,
        )
        for idx, b in enumerate(install_btns):
            install_grid.addWidget(b, idx // 3, idx % 3)
        tg.addLayout(install_grid, len(tool_keys) + 1, 0, 1, 4)
        layout.addWidget(tools_box)

        # 3. Online Threat Intelligence API Keys (Optional)
        ti_box = QGroupBox("Online Threat Intelligence API Keys (Static Malware Analyzer)")
        tig = QGridLayout(ti_box)
        ti_keys = [
            ("VirusTotal v3 API Key", "ti_virustotal_key", "Multi-AV hash, domain & IP reputation"),
            ("abuse.ch Auth-Key", "ti_abusech_key", "MalwareBazaar, ThreatFox & URLhaus (free at auth.abuse.ch)"),
            ("AbuseIPDB v2 API Key", "ti_abuseipdb_key", "Public IP abuse confidence & ISP reports"),
            ("AlienVault OTX API Key", "ti_otx_key", "Open Threat Exchange pulses (optional)"),
            ("Koodous API Token", "ti_koodous_key", "Android APK community & YARA verdict"),
        ]
        for row, (label, key, placeholder) in enumerate(ti_keys):
            lbl = QLabel(f"<b>{label}</b>")
            edit = QLineEdit(str(app_settings.get(key, "") or ""))
            edit.setEchoMode(QLineEdit.EchoMode.Password)
            edit.setPlaceholderText(placeholder)
            self._ti_edits[key] = edit
            tig.addWidget(lbl, row, 0)
            tig.addWidget(edit, row, 1)

        ti_btn_row = QHBoxLayout()
        save_ti_btn = QPushButton("Save Threat Intel Keys")
        save_ti_btn.setObjectName("PrimaryButton")
        save_ti_btn.clicked.connect(self._save_ti_keys)
        clear_ti_btn = QPushButton("Clear TI Cache")
        clear_ti_btn.clicked.connect(self._clear_ti_cache)
        ti_btn_row.addWidget(save_ti_btn)
        ti_btn_row.addWidget(clear_ti_btn)
        ti_btn_row.addStretch()
        tig.addLayout(ti_btn_row, len(ti_keys), 0, 1, 2)
        layout.addWidget(ti_box)

        self.console = OutputConsole("Installer & Application Log")
        self.console.setMinimumHeight(200)
        layout.addWidget(self.console, 1)

        scroll.setWidget(container)
        outer.addWidget(scroll)

    def _on_theme_selected(self, name: str) -> None:
        app_settings.set("theme", name)
        self.theme_changed.emit(name)

    def _browse_file(self, edit: QLineEdit) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Executable")
        if path:
            edit.setText(path)

    def _browse_dir(self, edit: QLineEdit) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select Python Package Directory")
        if path:
            edit.setText(path)

    def _save_paths(self) -> None:
        for key, edit in self._path_edits.items():
            app_settings.set(key, edit.text().strip())
        self.refresh_tool_status()
        self.console.append_line("Tool paths saved and verified.")

    def _save_ti_keys(self) -> None:
        for key, edit in self._ti_edits.items():
            app_settings.set(key, edit.text().strip())
        self.console.append_line("Online Threat Intelligence API keys saved.")

    def _clear_ti_cache(self) -> None:
        clear_ti_cache()
        self.console.append_line("Local Threat Intelligence cache cleared.")

    def refresh_tool_status(self) -> None:
        report = app_settings.tool_status_report()
        for label, (ok, info) in report.items():
            st = self._status_labels.get(label)
            if st is None:
                continue
            if ok:
                if os.path.exists(info):
                    display = os.path.basename(info)
                elif " (" in info:
                    display = info.split(" (", 1)[0]
                else:
                    display = info
                st.setText(f"● OK ({display})")
                st.setStyleSheet("color: #22c55e; font-weight: 700;")
                st.setToolTip(info)
            else:
                st.setText("● Missing")
                st.setStyleSheet("color: #f59e0b; font-weight: 700;")
                st.setToolTip(info)

    def sync_tool_path(self, key: str, path: str) -> None:
        """Update a tool path field in Settings and refresh health status."""
        edit = self._path_edits.get(key)
        if edit is not None:
            edit.setText(path)
        self.refresh_tool_status()

    def _install_scrcpy(self) -> None:
        self.scrcpy_btn.setEnabled(False)
        self.scrcpy_btn.setText("Installing scrcpy...")
        self.console.append_line("Fetching latest scrcpy release from GitHub...")

        def _done(result: tuple[str, str]) -> None:
            bin_path, tag = result
            self.scrcpy_btn.setEnabled(True)
            self.scrcpy_btn.setText("Auto-Install Latest scrcpy")
            self.sync_tool_path("scrcpy_path", bin_path)
            self.console.append_line(f"Installed scrcpy {tag} to {bin_path} (saved to Settings).")

        def _err(e: str) -> None:
            self.scrcpy_btn.setEnabled(True)
            self.scrcpy_btn.setText("Auto-Install Latest scrcpy")
            self.console.append_line(f"scrcpy install failed: {e}")

        run_async(install_latest_scrcpy, on_finished=_done, on_error=_err)

    def _install_platform_tools(self) -> None:
        self.pt_btn.setEnabled(False)
        self.pt_btn.setText("Installing Platform-Tools...")
        if IS_WINDOWS:
            url = "https://dl.google.com/android/repository/platform-tools-latest-windows.zip"
        elif IS_MAC:
            url = "https://dl.google.com/android/repository/platform-tools-latest-darwin.zip"
        else:
            url = "https://dl.google.com/android/repository/platform-tools-latest-linux.zip"
        self.console.append_line(f"Downloading Platform-Tools from {url}...")

        def _worker():
            tmp = os.path.join(tempfile.gettempdir(), "platform-tools.zip")
            with requests.get(url, stream=True, timeout=180) as r:
                r.raise_for_status()
                with open(tmp, "wb") as f:
                    for chunk in r.iter_content(chunk_size=65536):
                        f.write(chunk)
            dest = get_tools_dir()
            target = dest / "platform-tools"
            if target.exists():
                shutil.rmtree(target)
            safe_extract_zip(tmp, dest)
            os.remove(tmp)
            if not IS_WINDOWS:
                for b in ("adb", "fastboot"):
                    p = target / b
                    if p.exists():
                        p.chmod(p.stat().st_mode | stat.S_IEXEC)
            return f"Installed Platform-Tools to {target}"

        def _done(msg: str) -> None:
            self.pt_btn.setEnabled(True)
            self.pt_btn.setText("Auto-Install Platform-Tools (ADB/Fastboot)")
            self.console.append_line(msg)
            self.refresh_tool_status()

        def _err(e: str) -> None:
            self.pt_btn.setEnabled(True)
            self.pt_btn.setText("Auto-Install Platform-Tools (ADB/Fastboot)")
            self.console.append_line(f"Install failed: {e}")

        run_async(_worker, on_finished=_done, on_error=_err)

    def _install_jadx(self) -> None:
        self.jadx_btn.setEnabled(False)
        self.jadx_btn.setText("Installing JADX...")
        self.console.append_line("Fetching latest JADX release from GitHub...")

        def _worker():
            r = requests.get("https://api.github.com/repos/skylot/jadx/releases/latest", timeout=20)
            r.raise_for_status()
            assets = r.json().get("assets", [])
            url = next((a["browser_download_url"] for a in assets if a["name"].endswith(".zip")), None)
            if not url:
                raise RuntimeError("No JADX .zip asset found.")
            tmp = os.path.join(tempfile.gettempdir(), "jadx_latest.zip")
            with requests.get(url, stream=True, timeout=300) as dl:
                dl.raise_for_status()
                with open(tmp, "wb") as f:
                    for chunk in dl.iter_content(chunk_size=65536):
                        f.write(chunk)
            target = get_tools_dir() / "jadx"
            if target.exists():
                shutil.rmtree(target)
            target.mkdir(parents=True, exist_ok=True)
            safe_extract_zip(tmp, target)
            os.remove(tmp)
            if not IS_WINDOWS:
                for b in ("jadx", "jadx-gui"):
                    p = target / "bin" / b
                    if p.exists():
                        p.chmod(p.stat().st_mode | stat.S_IEXEC)
            return f"Installed JADX to {target}"

        def _done(msg: str) -> None:
            self.jadx_btn.setEnabled(True)
            self.jadx_btn.setText("Auto-Install Latest JADX")
            self.console.append_line(msg)
            self.refresh_tool_status()

        def _err(e: str) -> None:
            self.jadx_btn.setEnabled(True)
            self.jadx_btn.setText("Auto-Install Latest JADX")
            self.console.append_line(f"JADX install failed: {e}")

        run_async(_worker, on_finished=_done, on_error=_err)

    def _install_aapt2(self) -> None:
        self.aapt_btn.setEnabled(False)
        self.aapt_btn.setText("Installing AAPT2...")
        self.console.append_line("Fetching latest AAPT2 metadata from Google Maven...")

        def _worker():
            meta_url = "https://dl.google.com/dl/android/maven2/com/android/tools/build/aapt2/maven-metadata.xml"
            r = requests.get(meta_url, timeout=20)
            r.raise_for_status()
            root = ET.fromstring(r.text)
            all_versions = [v.text.strip() for v in root.findall(".//version") if v.text and v.text.strip()]
            stable = [
                v for v in all_versions
                if not any(tag in v.lower() for tag in ("alpha", "beta", "rc"))
            ]
            version = stable[-1] if stable else (all_versions[-1] if all_versions else "")
            if not version:
                raise RuntimeError("No AAPT2 version found in Google Maven metadata.")

            if IS_WINDOWS:
                os_tag = "windows"
            elif IS_MAC:
                os_tag = "osx"
            else:
                os_tag = "linux"

            jar_url = (
                f"https://dl.google.com/dl/android/maven2/com/android/tools/build/aapt2/"
                f"{version}/aapt2-{version}-{os_tag}.jar"
            )
            tmp = os.path.join(tempfile.gettempdir(), f"aapt2_{version}_{os_tag}.jar")
            with requests.get(jar_url, stream=True, timeout=180) as dl:
                dl.raise_for_status()
                with open(tmp, "wb") as f:
                    for chunk in dl.iter_content(chunk_size=65536):
                        f.write(chunk)

            target = get_tools_dir() / "build-tools"
            if target.exists():
                shutil.rmtree(target)
            target.mkdir(parents=True, exist_ok=True)
            safe_extract_zip(tmp, target, skip_prefixes=("META-INF/",))
            os.remove(tmp)

            if not IS_WINDOWS:
                for b in ("aapt2", "aapt"):
                    p = target / b
                    if p.exists():
                        p.chmod(p.stat().st_mode | stat.S_IEXEC)

            return f"Installed AAPT2 {version} ({os_tag}) to {target}"

        def _done(msg: str) -> None:
            self.aapt_btn.setEnabled(True)
            self.aapt_btn.setText("Auto-Install AAPT2")
            self.console.append_line(msg)
            self.refresh_tool_status()

        def _err(e: str) -> None:
            self.aapt_btn.setEnabled(True)
            self.aapt_btn.setText("Auto-Install AAPT2")
            self.console.append_line(f"AAPT2 install failed: {e}")

        run_async(_worker, on_finished=_done, on_error=_err)

    def _install_androguard(self) -> None:
        if self._ag_proc is not None and self._ag_proc.is_running:
            return

        self.androguard_btn.setEnabled(False)
        self.androguard_btn.setText("Installing Androguard...")

        in_venv = sys.prefix != sys.base_prefix
        if in_venv:
            cmd = [sys.executable, "-m", "pip", "install", "--upgrade", "androguard"]
            self.console.append_line(
                f"Installing Androguard into active virtual environment ({sys.prefix})..."
            )
        else:
            target = get_pylibs_dir()
            cmd = [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--upgrade",
                "--target",
                str(target),
                "androguard",
            ]
            self.console.append_line(
                f"Installing Androguard into local toolchain directory ({target})..."
            )

        proc = StreamingProcess(self)
        self._ag_proc = proc
        proc.output_received.connect(self._on_androguard_output)
        proc.finished.connect(self._on_androguard_finished)
        proc.start(cmd, timeout_sec=600)

    def _on_androguard_output(self, chunk: str) -> None:
        for line in chunk.splitlines():
            if line.strip():
                self.console.append_line(line)

    def _on_androguard_finished(self, exit_code: int, err: str) -> None:
        self.androguard_btn.setEnabled(True)
        self.androguard_btn.setText("Auto-Install Androguard")
        if exit_code == 0:
            app_settings.ensure_local_pylibs_on_path()
            ok, info = app_settings.androguard_status()
            if ok:
                self.console.append_line(f"Installed Androguard: {info}")
            else:
                self.console.append_line("Androguard installation completed.")
            self.refresh_tool_status()
        else:
            detail = f": {err}" if err else ""
            self.console.append_line(f"Androguard install failed (exit code {exit_code}){detail}")

    def _install_frida(self) -> None:
        if self._frida_proc is not None and self._frida_proc.is_running:
            return
        try:
            cmd, desc = build_frida_pip_upgrade_cmd()
        except RuntimeError as exc:
            self.console.append_line(f"Frida update failed: {exc}")
            return
        self.frida_btn.setEnabled(False)
        self.frida_btn.setText("Updating Frida...")
        self.console.append_line(desc)
        proc = StreamingProcess(self)
        self._frida_proc = proc
        proc.output_received.connect(self._on_frida_output)
        proc.finished.connect(self._on_frida_finished)
        proc.start(cmd, timeout_sec=600)

    def _on_frida_output(self, chunk: str) -> None:
        for line in chunk.splitlines():
            if line.strip():
                self.console.append_line(line)

    def _on_frida_finished(self, exit_code: int, err: str) -> None:
        self.frida_btn.setEnabled(True)
        self.frida_btn.setText("Auto-Install / Update Frida")
        if exit_code == 0:
            self.console.append_line("Frida CLI install/update completed.")
            self.refresh_tool_status()
        else:
            detail = f": {err}" if err else ""
            self.console.append_line(f"Frida install/update failed (exit code {exit_code}){detail}")

    def _load_app_log(self) -> None:
        log_path = get_log_file_path()
        if log_path and os.path.isfile(log_path):
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()[-20000:]
            self.console.set_text(content if content.strip() else "(Log file is empty.)")
        else:
            self.console.append_line("No log file found yet.")

    def _clear_app_log(self) -> None:
        if clear_log_file():
            self.console.set_text("Application log cleared.")
        else:
            self.console.append_line("No log file found to clear.")

    def cleanup(self) -> None:
        """Stop any running background installer process on shutdown."""
        if self._ag_proc is not None:
            self._ag_proc.stop()
        if self._frida_proc is not None:
            self._frida_proc.stop()
