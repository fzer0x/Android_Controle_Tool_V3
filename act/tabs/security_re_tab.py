"""Security & Reverse Engineering Hub: Frida Studio, Xposed/LSPosed Hooks, APK Analysis & JADX."""

from __future__ import annotations

import html
import importlib
import json
import logging
import lzma
import os
import re
import shutil
import sqlite3
import tempfile
import time
import uuid
import zipfile

import requests

from PyQt6.QtCore import Qt, QTimer, QUrl
from PyQt6.QtGui import QColor, QDesktopServices
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import (
    StreamingProcess,
    is_valid_package_name,
    run_async,
    run_subprocess,
    shell_quote,
)
from act.core.device_audit import (
    DevicePackageContext,
    DeviceTriageEntry,
    collect_device_package_context,
    triage_all_device_apps,
)
from act.core.device_manager import DeviceManager
from act.core.full_device_scanner import (
    FullDeviceScanReport,
    FullPhoneScanWorker,
    OsIntegrityFinding,
)
from act.core.malware_analyzer import (
    HIGH_RISK_PERMISSIONS,
    MalwareReport,
    analyze_apk_malware,
    enrich_report_with_ti,
)
from act.core.frida_library import FRIDA_SCRIPTS, generate_method_trace_script
from act.core.settings import app_settings, build_frida_pip_upgrade_cmd
from act.core.threat_intel import clear_ti_cache, get_ti_api_keys
from act.ui.widgets import CopyableMessageBox, OutputConsole


class SecurityRETab(QWidget):
    """Frida Dynamic Instrumentation + Xposed/LSPosed Hooks + APK Static Analysis & JADX."""

    def __init__(self, device_manager: DeviceManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._frida_proc = StreamingProcess(self)
        self._frida_update_proc: StreamingProcess | None = None
        self._frida_tmp_js: str = ""
        self._local_db_path: str = ""
        self._mitm_cert_pem: bytes = b""
        self._mitm_cert_hash: str = ""
        self._cs_page: int = 1
        self._cs_max_page: int = 1
        self._cs_loaded: bool = False
        self._cs_items: list[tuple[str, str, str, str, str, str]] = []
        self._cs_selected_slug: str = ""
        self._cs_selected_source: str = ""
        self._cs_cache: dict[str, str] = {}
        self._last_malware_report: MalwareReport | None = None
        self._full_scan_worker: FullPhoneScanWorker | None = None
        self._last_full_scan_report: FullDeviceScanReport | None = None
        self._full_scan_app_reports: dict[str, MalwareReport] = {}
        self._full_scan_total: int = 0
        self._full_scan_start_ts: float = 0.0
        self._full_scan_timer = QTimer(self)
        self._full_scan_timer.setInterval(500)
        self._full_scan_timer.timeout.connect(self._tick_full_scan_timer)
        self._frida_proc.output_received.connect(lambda s: self.frida_console.append_line(s.rstrip()))
        self._frida_proc.finished.connect(self._on_frida_finished)
        self._init_ui()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        title = QLabel("Security, Frida & Reverse Engineering Hub")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        self.sub_tabs = QTabWidget()
        self.sub_tabs.addTab(self._build_frida_tab(), "Frida Studio")
        self.sub_tabs.addTab(self._build_apk_tab(), "APK Static Analysis & JADX")
        self.sub_tabs.addTab(self._build_full_phone_scan_tab(), "Full Phone Malware Scan")
        self.sub_tabs.addTab(self._build_xposed_tab(), "Xposed / LSPosed Hooks")
        self.sub_tabs.addTab(self._build_app_data_tab(), "App Data & SQLite (Root)")
        self.sub_tabs.addTab(self._build_mitm_ca_tab(), "MitM / System CA Certs")
        self._codeshare_tab = self._build_codeshare_tab()
        self.sub_tabs.addTab(self._codeshare_tab, "CodeShare Repo")
        self.sub_tabs.currentChanged.connect(self._on_sub_tab_changed)
        layout.addWidget(self.sub_tabs, 1)

    # --- Cross-Tab Entry Points ---

    def open_frida_target(self, package: str) -> None:
        self.sub_tabs.setCurrentIndex(0)
        self.frida_target.setCurrentText(package)

    def open_apk_audit(self, apk_path: str) -> None:
        self.sub_tabs.setCurrentIndex(1)
        self.apk_path_edit.setText(apk_path)
        self._analyze_apk()

    def open_app_data_target(self, package: str) -> None:
        self.sub_tabs.setCurrentIndex(4)
        self.ad_pkg_edit.setText(package)
        self._scan_app_data()

    # --- Sub-tab 1: Frida Studio ---

    def _build_frida_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)

        srv_row = QHBoxLayout()
        check_srv = QPushButton("Check frida-server")
        check_srv.clicked.connect(self._check_frida_server)
        self.deploy_frida_btn = QPushButton("Auto-Deploy frida-server")
        self.deploy_frida_btn.setObjectName("PrimaryButton")
        self.deploy_frida_btn.clicked.connect(self._auto_deploy_frida_server)
        self.update_frida_btn = QPushButton("Update Frida CLI")
        self.update_frida_btn.setToolTip("Upgrade local frida & frida-tools via pip")
        self.update_frida_btn.clicked.connect(self._update_frida_cli)
        start_srv = QPushButton("Start frida-server (Root)")
        start_srv.setObjectName("SuccessButton")
        start_srv.clicked.connect(self._start_frida_server)
        stop_srv = QPushButton("Stop frida-server")
        stop_srv.setObjectName("DangerButton")
        stop_srv.clicked.connect(self._stop_frida_server)
        ps_btn = QPushButton("List Frida Targets")
        ps_btn.clicked.connect(self._list_frida_ps)
        for b in (check_srv, self.deploy_frida_btn, self.update_frida_btn, start_srv, stop_srv, ps_btn):
            srv_row.addWidget(b)
        srv_row.addStretch()
        l.addLayout(srv_row)

        ctrl_row = QHBoxLayout()
        self.frida_target = QComboBox()
        self.frida_target.setEditable(True)
        self.frida_target.setMinimumWidth(220)
        self.frida_target.lineEdit().setPlaceholderText("Target package or PID (e.g. com.example.app)")
        load_apps_btn = QPushButton("Load Apps")
        load_apps_btn.setToolTip("Populate target dropdown from installed user packages")
        load_apps_btn.clicked.connect(self._load_frida_targets)
        self.frida_mode = QComboBox()
        self.frida_mode.addItems([
            "Spawn (-f)",
            "Attach Package (-N)",
            "Attach Frontmost (-F)",
            "Attach PID (-p)",
            "Attach Name (-n)",
        ])
        self.frida_preset = QComboBox()
        self.frida_preset.addItems(list(FRIDA_SCRIPTS.keys()))
        self.frida_preset.currentTextChanged.connect(
            lambda name: self.frida_editor.setPlainText(FRIDA_SCRIPTS.get(name, ""))
        )
        append_btn = QPushButton("+ Append")
        append_btn.setToolTip("Append selected preset script to combine multiple hooks (e.g. SSL + Root bypass)")
        append_btn.clicked.connect(self._append_frida_preset)
        gen_trace_btn = QPushButton("Trace Class")
        gen_trace_btn.setToolTip("Generate an overload-aware Frida tracer script for any Java class or method")
        gen_trace_btn.clicked.connect(self._open_frida_trace_generator)
        load_js_btn = QPushButton("Load JS")
        load_js_btn.clicked.connect(self._load_frida_js)
        save_js_btn = QPushButton("Save JS")
        save_js_btn.clicked.connect(self._save_frida_js)
        self.frida_run_btn = QPushButton("Inject Script")
        self.frida_run_btn.setObjectName("PrimaryButton")
        self.frida_run_btn.clicked.connect(self._run_frida)
        self.frida_stop_btn = QPushButton("Detach")
        self.frida_stop_btn.setObjectName("DangerButton")
        self.frida_stop_btn.setEnabled(False)
        self.frida_stop_btn.clicked.connect(self._frida_proc.stop)

        ctrl_row.addWidget(QLabel("Target:"))
        ctrl_row.addWidget(self.frida_target, 1)
        ctrl_row.addWidget(load_apps_btn)
        ctrl_row.addWidget(self.frida_mode)
        ctrl_row.addWidget(self.frida_preset)
        ctrl_row.addWidget(append_btn)
        ctrl_row.addWidget(gen_trace_btn)
        ctrl_row.addWidget(load_js_btn)
        ctrl_row.addWidget(save_js_btn)
        ctrl_row.addWidget(self.frida_run_btn)
        ctrl_row.addWidget(self.frida_stop_btn)
        l.addLayout(ctrl_row)

        self.frida_editor = QPlainTextEdit()
        self.frida_editor.setObjectName("Terminal")
        self.frida_editor.setPlainText(FRIDA_SCRIPTS["Universal SSL Pinning Bypass"])
        self.frida_editor.setMinimumHeight(180)
        l.addWidget(self.frida_editor, 1)

        self.frida_console = OutputConsole("Frida Console")
        self.frida_console.setMinimumHeight(170)
        l.addWidget(self.frida_console, 1)
        return w

    def _host_frida_version(self) -> str:
        frida_bin = app_settings.frida_path()
        if not shutil.which(frida_bin) and not os.path.isfile(frida_bin):
            return ""
        rc, out, _ = run_subprocess([frida_bin, "--version"], timeout=8)
        return out.strip() if rc == 0 else ""

    def _check_frida_server(self) -> None:
        if not self.dm.current_device:
            return

        def _worker() -> str:
            host_ver = self._host_frida_version()
            _, srv_ver_out = self.dm.execute_shell(
                "BIN=$(ls /data/local/tmp/frida-server* 2>/dev/null | head -n1); "
                "[ -n \"$BIN\" ] && \"$BIN\" --version 2>/dev/null || echo ''",
                True,
                timeout=8,
            )
            srv_ver = srv_ver_out.strip().splitlines()[-1].strip() if srv_ver_out.strip() else ""
            _, status_out = self.dm.execute_shell(
                "ls -la /data/local/tmp/frida* 2>/dev/null; ps -A | grep frida || echo 'frida-server not running'",
                True,
                timeout=8,
            )
            lines = [
                f"Host Frida CLI: {host_ver or 'not found'}",
                f"Device frida-server: {srv_ver or 'not found'}",
            ]
            if host_ver and srv_ver and host_ver != srv_ver:
                lines.append(
                    f"[WARN] Version mismatch! Host ({host_ver}) != Device ({srv_ver}). "
                    "Click 'Update Frida CLI' or 'Auto-Deploy frida-server' to match versions."
                )
            if status_out.strip():
                lines.append(status_out.strip())
            return "\n".join(lines)

        run_async(
            _worker,
            on_finished=lambda msg: self.frida_console.append_line(msg),
            on_error=lambda e: self.frida_console.append_line(f"[ERROR] Check failed: {e}"),
        )

    def _update_frida_cli(self) -> None:
        if self._frida_update_proc is not None and self._frida_update_proc.is_running:
            return
        try:
            cmd, desc = build_frida_pip_upgrade_cmd()
        except RuntimeError as exc:
            self.frida_console.append_line(f"[ERROR] {exc}")
            return
        self.update_frida_btn.setEnabled(False)
        self.update_frida_btn.setText("Updating Frida CLI...")
        self.frida_console.append_line(desc)
        self.frida_console.append_line(f"Running: {' '.join(cmd)}")
        proc = StreamingProcess(self)
        self._frida_update_proc = proc
        proc.output_received.connect(self._on_frida_update_output)
        proc.finished.connect(self._on_frida_update_finished)
        proc.start(cmd, timeout_sec=600)

    def _on_frida_update_output(self, chunk: str) -> None:
        for line in chunk.splitlines():
            if line.strip():
                self.frida_console.append_line(line)

    def _on_frida_update_finished(self, exit_code: int, err: str) -> None:
        self.update_frida_btn.setEnabled(True)
        self.update_frida_btn.setText("Update Frida CLI")
        if exit_code == 0:
            ver = self._host_frida_version()
            if ver:
                self.frida_console.append_line(f"[OK] Frida CLI updated to {ver}.")
            else:
                self.frida_console.append_line("[OK] Frida CLI update completed.")
        else:
            detail = f": {err}" if err else ""
            self.frida_console.append_line(f"[ERROR] Frida CLI update failed (rc={exit_code}){detail}")

    def _start_frida_server(self) -> None:
        if not self.dm.current_device:
            return
        cmd = "BIN=$(ls /data/local/tmp/frida-server* 2>/dev/null | head -n1); [ -n \"$BIN\" ] && (chmod +x \"$BIN\" && nohup \"$BIN\" -D >/dev/null 2>&1 & echo Started $BIN) || echo 'No frida-server found in /data/local/tmp/'"
        run_async(
            self.dm.execute_shell,
            cmd,
            True,
            on_finished=lambda r: self.frida_console.append_line(r[1]),
        )

    def _stop_frida_server(self) -> None:
        if not self.dm.current_device:
            return
        run_async(
            self.dm.execute_shell,
            "pkill -f frida-server && echo 'Stopped frida-server'",
            True,
            on_finished=lambda r: self.frida_console.append_line(r[1] or "Stopped."),
        )

    def _auto_deploy_frida_server(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device with Root first.")
            return
        self.deploy_frida_btn.setEnabled(False)
        self.deploy_frida_btn.setText("Deploying frida-server...")
        self.frida_console.append_line("Detecting device ABI and fetching latest Frida release...")

        def _worker() -> str:
            abi = str(self.dm.device_details.get("abi") or "").strip()
            if not abi or abi == "?":
                rc, out = self.dm.execute_shell("getprop ro.product.cpu.abi", timeout=8)
                if rc != 0 or not out.strip():
                    raise RuntimeError(f"Could not detect device ABI: {out}")
                abi = out.strip()

            abi_map = {
                "arm64-v8a": "arm64",
                "armeabi-v7a": "arm",
                "armeabi": "arm",
                "x86_64": "x86_64",
                "x86": "x86",
            }
            arch = abi_map.get(abi)
            if not arch:
                raise RuntimeError(f"Unsupported Android ABI for frida-server: {abi}")

            host_ver = self._host_frida_version()
            data = None
            if host_ver:
                rel = requests.get(
                    f"https://api.github.com/repos/frida/frida/releases/tags/{host_ver}",
                    timeout=20,
                )
                if rel.status_code == 200:
                    data = rel.json()
            if data is None:
                rel = requests.get(
                    "https://api.github.com/repos/frida/frida/releases/latest",
                    timeout=20,
                )
                rel.raise_for_status()
                data = rel.json()
            tag = data.get("tag_name", "latest")
            suffix = f"-android-{arch}.xz"
            asset = next(
                (a for a in data.get("assets", []) if a["name"].startswith("frida-server-") and a["name"].endswith(suffix)),
                None,
            )
            if not asset:
                raise RuntimeError(f"No frida-server asset found for {arch} in release {tag}.")

            tmp_xz = os.path.join(tempfile.gettempdir(), asset["name"])
            tmp_bin = tmp_xz[:-3]
            try:
                with requests.get(asset["browser_download_url"], stream=True, timeout=300) as dl:
                    dl.raise_for_status()
                    with open(tmp_xz, "wb") as f:
                        for chunk in dl.iter_content(chunk_size=65536):
                            f.write(chunk)
                with lzma.open(tmp_xz, "rb") as src, open(tmp_bin, "wb") as dst:
                    shutil.copyfileobj(src, dst)

                remote = "/data/local/tmp/frida-server"
                self.dm.execute_shell("pkill -f frida-server 2>/dev/null || true", True, timeout=10)
                rc_push, out_push = self.dm.execute_adb_command(["push", tmp_bin, remote], timeout=120)
                if rc_push != 0:
                    raise RuntimeError(f"adb push failed: {out_push}")
                rc_start, out_start = self.dm.execute_shell(
                    f"chmod 755 {remote} && nohup {remote} -D >/dev/null 2>&1 & sleep 1 && ps -A | grep frida-server",
                    True,
                    timeout=15,
                )
                return (
                    f"[OK] Deployed {asset['name']} (Frida {tag}, ABI={abi} -> {arch}) to {remote}\n"
                    f"Status (rc={rc_start}): {out_start or 'Started in background'}"
                )
            finally:
                for p in (tmp_xz, tmp_bin):
                    if os.path.exists(p):
                        try:
                            os.remove(p)
                        except OSError:
                            pass

        def _done(msg: str) -> None:
            self.deploy_frida_btn.setEnabled(True)
            self.deploy_frida_btn.setText("Auto-Deploy frida-server")
            self.frida_console.append_line(msg)

        def _err(err: str) -> None:
            self.deploy_frida_btn.setEnabled(True)
            self.deploy_frida_btn.setText("Auto-Deploy frida-server")
            self.frida_console.append_line(f"[ERROR] Auto-Deploy failed: {err}")

        run_async(_worker, on_finished=_done, on_error=_err)

    def _list_frida_ps(self) -> None:
        frida_ps = shutil.which("frida-ps")
        if not frida_ps:
            self.frida_console.append_line("[INFO] 'frida-ps' not installed on host (pip install frida-tools).")
            return
        dev_args = ["-D", self.dm.current_device] if self.dm.current_device else ["-U"]
        run_async(
            run_subprocess,
            [frida_ps, *dev_args, "-ai"],
            15,
            on_finished=lambda r: self.frida_console.append_line(r[1] or r[2]),
            on_error=lambda e: self.frida_console.append_line(f"frida-ps error: {e}"),
        )

    def _load_frida_targets(self) -> None:
        if not self.dm.current_device:
            return
        run_async(
            self.dm.execute_shell,
            "pm list packages -3",
            False,
            on_finished=self._on_frida_targets_loaded,
        )

    def _on_frida_targets_loaded(self, res: tuple[int, str]) -> None:
        rc, out = res
        if rc != 0:
            return
        pkgs = sorted(l[len("package:"):].strip() for l in out.splitlines() if l.startswith("package:"))
        cur = self.frida_target.currentText()
        self.frida_target.clear()
        self.frida_target.addItems(pkgs)
        if cur:
            self.frida_target.setCurrentText(cur)
        self.frida_console.append_line(f"Loaded {len(pkgs)} user package(s) into target selector.")

    def _append_frida_preset(self) -> None:
        name = self.frida_preset.currentText()
        snippet = FRIDA_SCRIPTS.get(name, "")
        if snippet:
            existing = self.frida_editor.toPlainText().rstrip()
            combined = f"{existing}\n\n// --- {name} ---\n{snippet}" if existing else snippet
            self.frida_editor.setPlainText(combined)

    def _open_frida_trace_generator(self) -> None:
        cls, ok = QInputDialog.getText(
            self,
            "Frida Class / Method Tracer",
            "Full Java class name (e.g. com.example.auth.TokenManager):",
        )
        if not ok or not cls.strip():
            return
        mth, ok2 = QInputDialog.getText(
            self,
            "Frida Class / Method Tracer",
            "Optional method name (leave blank to trace all declared methods):",
        )
        if not ok2:
            return
        script = generate_method_trace_script(cls.strip(), mth.strip())
        existing = self.frida_editor.toPlainText().rstrip()
        if existing:
            self.frida_editor.setPlainText(f"{existing}\n\n// --- Trace {cls.strip()} ---\n{script}")
        else:
            self.frida_editor.setPlainText(script)
        self.frida_console.append_line(f"[OK] Generated Frida tracer for {cls.strip()}{('.' + mth.strip()) if mth.strip() else '.*'}.")

    def _load_frida_js(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Load Frida Script", "", "JavaScript (*.js);;All Files (*)")
        if path:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                self.frida_editor.setPlainText(f.read())

    def _save_frida_js(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save Frida Script", "hook.js", "JavaScript (*.js)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.frida_editor.toPlainText())

    def _build_frida_base_cmd(self) -> list[str] | None:
        mode = self.frida_mode.currentText()
        target = self.frida_target.currentText().strip()
        if mode != "Attach Frontmost (-F)" and not target:
            CopyableMessageBox.warn(self, "Missing Target", "Enter a target package name, app name, or PID.")
            return None
        if mode == "Attach PID (-p)" and not target.isdigit():
            CopyableMessageBox.warn(self, "Invalid PID", "Enter a numeric PID for Attach PID (-p).")
            return None
        frida_bin = app_settings.frida_path()
        if not shutil.which(frida_bin) and not os.path.isfile(frida_bin):
            CopyableMessageBox.warn(
                self, "Frida CLI Not Found",
                "Install Frida CLI on your PC via: pip install frida-tools"
            )
            return None
        dev_args = ["-D", self.dm.current_device] if self.dm.current_device else ["-U"]
        mode_flags = {
            "Spawn (-f)": ["-f", target],
            "Attach Package (-N)": ["-N", target],
            "Attach Frontmost (-F)": ["-F"],
            "Attach PID (-p)": ["-p", target],
            "Attach Name (-n)": ["-n", target],
        }
        target_args = mode_flags.get(mode, ["-f", target])
        return [frida_bin, *dev_args, *target_args]

    def _run_frida(self) -> None:
        base_cmd = self._build_frida_base_cmd()
        if base_cmd is None:
            return
        self._cleanup_frida_tmp()
        fd, tmp_js = tempfile.mkstemp(prefix="act_frida_", suffix=".js")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(self.frida_editor.toPlainText())
        self._frida_tmp_js = tmp_js

        cmd = [*base_cmd, "-l", tmp_js]
        self.frida_console.append_line(f"Running: {' '.join(cmd)}")
        self.frida_run_btn.setEnabled(False)
        self.frida_stop_btn.setEnabled(True)
        self._frida_proc.start(cmd)

    def _run_frida_codeshare(self, slug: str) -> None:
        base_cmd = self._build_frida_base_cmd()
        if base_cmd is None:
            return
        cmd = [*base_cmd, "--codeshare", slug]
        self.frida_console.append_line(f"Running: {' '.join(cmd)}")
        self.frida_run_btn.setEnabled(False)
        self.frida_stop_btn.setEnabled(True)
        self._frida_proc.start(cmd)

    def _cleanup_frida_tmp(self) -> None:
        if self._frida_tmp_js and os.path.isfile(self._frida_tmp_js):
            try:
                os.remove(self._frida_tmp_js)
            except OSError:
                pass
            self._frida_tmp_js = ""

    def _on_frida_finished(self, code: int, _err: str) -> None:
        self.frida_run_btn.setEnabled(True)
        self.frida_stop_btn.setEnabled(False)
        self._cleanup_frida_tmp()
        self.frida_console.append_line(f"Frida session ended (rc={code}).")

    def cleanup(self) -> None:
        """Stop active Frida process, full-phone scan worker, and remove temp files on shutdown."""
        if self._full_scan_worker is not None and self._full_scan_worker.isRunning():
            self._full_scan_worker.cancel()
            self._full_scan_worker.wait(2500)
        self._full_scan_timer.stop()
        self._frida_proc.stop()
        if self._frida_update_proc is not None:
            self._frida_update_proc.stop()
        self._cleanup_frida_tmp()
        self._cleanup_local_db()

    def _cleanup_local_db(self) -> None:
        if self._local_db_path:
            for suffix in ("", "-wal", "-shm"):
                p = self._local_db_path + suffix
                if os.path.isfile(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass
            self._local_db_path = ""

    # --- Sub-tab 2: APK Static Analysis, Malware Intelligence & JADX ---

    def _build_apk_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setSpacing(8)

        # Row 1: File selection & Primary Actions
        row = QHBoxLayout()
        self.apk_path_edit = QLineEdit()
        self.apk_path_edit.setPlaceholderText("Select local APK file to analyze, scan for malware, or decompile...")
        browse_btn = QPushButton("Browse APK")
        browse_btn.clicked.connect(self._browse_apk)
        analyze_btn = QPushButton("Analyze APK")
        analyze_btn.setObjectName("PrimaryButton")
        analyze_btn.clicked.connect(self._analyze_apk)
        self.malware_scan_btn = QPushButton("Pro Malware Scan")
        self.malware_scan_btn.setObjectName("DangerButton")
        self.malware_scan_btn.setToolTip(
            "Multi-layer static malware analysis: Manifest/XML, DEX deobfuscation, Native ELF, "
            "MITRE ATT&CK chains, family signatures & optional live Online IOC matching"
        )
        self.malware_scan_btn.clicked.connect(self._run_malware_scan)
        self.pull_scan_btn = QPushButton("Pull & Scan Device App")
        self.pull_scan_btn.setToolTip("Pull an installed APK (+ ABI splits & live device provenance) and run Pro Malware Scan")
        self.pull_scan_btn.clicked.connect(self._pull_and_scan_device_app)
        self.audit_all_btn = QPushButton("Audit All Device Apps")
        self.audit_all_btn.setToolTip(
            "Open the Full Phone Malware Scanner and scan all installed apps with live progress & logs"
        )
        self.audit_all_btn.clicked.connect(self._audit_all_device_apps)
        jadx_btn = QPushButton("Open in JADX-GUI")
        jadx_btn.clicked.connect(self._open_in_jadx)

        row.addWidget(self.apk_path_edit, 1)
        row.addWidget(browse_btn)
        row.addWidget(analyze_btn)
        row.addWidget(self.malware_scan_btn)
        row.addWidget(self.pull_scan_btn)
        row.addWidget(self.audit_all_btn)
        row.addWidget(jadx_btn)
        l.addLayout(row)

        # Row 2: Online Threat Intel Controls, Frida Bridge & Export
        row2 = QHBoxLayout()
        self.online_ti_chk = QCheckBox("Online IOC Lookup (TI)")
        self.online_ti_chk.setChecked(bool(app_settings.get("ti_online_enabled", True, value_type=bool)))
        self.online_ti_chk.setToolTip(
            "Match APK SHA-256 & extracted C2 URLs/Domains/IPs against MalwareBazaar, ThreatFox, URLhaus, "
            "AlienVault OTX, VirusTotal, AbuseIPDB & Koodous.\nPrivacy: NEVER uploads the APK file."
        )
        self.online_ti_chk.toggled.connect(lambda v: app_settings.set("ti_online_enabled", bool(v)))

        self.recheck_ti_btn = QPushButton("Re-Check Online IOCs")
        self.recheck_ti_btn.setEnabled(False)
        self.recheck_ti_btn.setToolTip("Run live Threat Intelligence lookup on the latest scan without re-parsing APK")
        self.recheck_ti_btn.clicked.connect(self._recheck_online_ti)

        ti_keys_btn = QPushButton("TI API Keys")
        ti_keys_btn.setToolTip("Configure optional VirusTotal, abuse.ch, AbuseIPDB, OTX & Koodous API keys")
        ti_keys_btn.clicked.connect(self._open_ti_keys_dialog)

        self.gen_frida_btn = QPushButton("Send Targeted Frida Hooks")
        self.gen_frida_btn.setEnabled(False)
        self.gen_frida_btn.setToolTip(
            "Auto-generate a Frida hook script tailored to this APK's static findings and load it in Frida Studio"
        )
        self.gen_frida_btn.clicked.connect(self._send_targeted_frida_hooks)

        self.export_malware_btn = QPushButton("Export Report")
        self.export_malware_btn.setEnabled(False)
        self.export_malware_btn.setToolTip("Save report as HTML, JSON, STIX 2.1 IOC Bundle, or TXT")
        self.export_malware_btn.clicked.connect(self._export_malware_report)

        row2.addWidget(self.online_ti_chk)
        row2.addWidget(self.recheck_ti_btn)
        row2.addWidget(ti_keys_btn)
        row2.addStretch()
        row2.addWidget(self.gen_frida_btn)
        row2.addWidget(self.export_malware_btn)
        l.addLayout(row2)

        # Verdict Banner + Visual Risk Meter
        verdict_row = QHBoxLayout()
        self.malware_verdict_lbl = QLabel("")
        self.malware_verdict_lbl.setVisible(False)
        self.malware_risk_bar = QProgressBar()
        self.malware_risk_bar.setRange(0, 100)
        self.malware_risk_bar.setFixedWidth(180)
        self.malware_risk_bar.setFixedHeight(16)
        self.malware_risk_bar.setTextVisible(True)
        self.malware_risk_bar.setFormat("%v / 100")
        self.malware_risk_bar.setVisible(False)
        verdict_row.addWidget(self.malware_verdict_lbl, 1)
        verdict_row.addWidget(self.malware_risk_bar)
        l.addLayout(verdict_row)

        # Multi-view Results Tabs
        self.apk_result_tabs = QTabWidget()

        # Tab 0: Findings & Risk
        findings_tab = QWidget()
        fl = QVBoxLayout(findings_tab)
        fl.setContentsMargins(6, 6, 6, 6)
        self.findings_table = QTableWidget(0, 6)
        self.findings_table.setHorizontalHeaderLabels(
            ["Severity", "Category", "MITRE", "Finding", "Pts", "Evidence / Details"]
        )
        self.findings_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.findings_table.horizontalHeader().setStretchLastSection(True)
        self.findings_table.setColumnWidth(0, 86)
        self.findings_table.setColumnWidth(1, 130)
        self.findings_table.setColumnWidth(2, 95)
        self.findings_table.setColumnWidth(3, 280)
        self.findings_table.setColumnWidth(4, 48)
        self.findings_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.findings_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.findings_table.setAlternatingRowColors(True)
        fl.addWidget(self.findings_table, 2)
        self.hardening_console = OutputConsole("Hardening, Privacy & Malware Family Signatures")
        self.hardening_console.setMaximumHeight(180)
        fl.addWidget(self.hardening_console, 1)
        self.apk_result_tabs.addTab(findings_tab, "Findings & Risk")

        # Tab 1: Online Threat Intel & IOCs
        ti_tab = QWidget()
        tl = QVBoxLayout(ti_tab)
        tl.setContentsMargins(6, 6, 6, 6)
        ti_hint = QLabel("Online Threat Intelligence Verdicts (double-click any row to open external report in browser):")
        ti_hint.setStyleSheet("color: #94a3b8; font-size: 12px;")
        tl.addWidget(ti_hint)
        self.ti_table = QTableWidget(0, 7)
        self.ti_table.setHorizontalHeaderLabels(
            ["Provider", "Type", "Indicator", "Verdict", "Detections", "Family / Tags", "Summary"]
        )
        self.ti_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.ti_table.horizontalHeader().setStretchLastSection(True)
        self.ti_table.setColumnWidth(0, 115)
        self.ti_table.setColumnWidth(1, 65)
        self.ti_table.setColumnWidth(2, 180)
        self.ti_table.setColumnWidth(3, 95)
        self.ti_table.setColumnWidth(4, 120)
        self.ti_table.setColumnWidth(5, 140)
        self.ti_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.ti_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.ti_table.cellDoubleClicked.connect(self._on_ti_row_double_clicked)
        tl.addWidget(self.ti_table, 1)
        self.iocs_console = OutputConsole("Extracted IOCs, Deobfuscated Strings & IP ASN Enrichment")
        tl.addWidget(self.iocs_console, 1)
        self.apk_result_tabs.addTab(ti_tab, "Online TI & IOCs")

        # Tab 2: Manifest, Permissions & Certificates
        manifest_tab = QWidget()
        ml = QVBoxLayout(manifest_tab)
        ml.setContentsMargins(6, 6, 6, 6)
        self.manifest_console = OutputConsole("Manifest Metadata, Certificates, Sensitive Permissions & Exported Components")
        ml.addWidget(self.manifest_console, 1)
        self.apk_result_tabs.addTab(manifest_tab, "Manifest, Perms & Certs")

        # Tab 3: DEX, Native ELF & Signatures
        native_tab = QWidget()
        nl = QVBoxLayout(native_tab)
        nl.setContentsMargins(6, 6, 6, 6)
        self.elf_table = QTableWidget(0, 8)
        self.elf_table.setHorizontalHeaderLabels(
            ["Library", "ABI", "Arch", "NX", "RELRO", "JNI_OnLoad", "Entropy", "Suspicious Symbols"]
        )
        self.elf_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.elf_table.horizontalHeader().setStretchLastSection(True)
        self.elf_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.elf_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        nl.addWidget(self.elf_table, 1)
        self.dex_console = OutputConsole("DEX Metrics, Obfuscation, SDKs, Packers & Signature Matches")
        nl.addWidget(self.dex_console, 1)
        self.apk_result_tabs.addTab(native_tab, "DEX, Native ELF & Signatures")

        # Tab 4: Full Text Report
        self.apk_console = OutputConsole("APK Analysis Report")
        self.apk_result_tabs.addTab(self.apk_console, "Full Text Report")

        l.addWidget(self.apk_result_tabs, 1)
        return w

    def _browse_apk(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select APK", "", "Android Package (*.apk);;All Files (*)")
        if path:
            self.apk_path_edit.setText(path)

    def _open_ti_keys_dialog(self) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle("Online Threat Intelligence API Keys")
        dlg.setMinimumWidth(520)
        v = QVBoxLayout(dlg)
        info = QLabel(
            "Configure optional API keys for live IOC enrichment. Keys are stored locally in app settings.\n"
            "• MalwareBazaar / ThreatFox / URLhaus: free Auth-Key at auth.abuse.ch\n"
            "• VirusTotal v3: free key at virustotal.com (4 req/min)\n"
            "• AbuseIPDB / AlienVault OTX / Koodous: free community tiers available"
        )
        info.setWordWrap(True)
        info.setStyleSheet("color: #94a3b8; font-size: 12px;")
        v.addWidget(info)

        form = QFormLayout()
        cur = get_ti_api_keys()
        edits: dict[str, QLineEdit] = {}
        fields = [
            ("ti_virustotal_key", "VirusTotal v3 API Key:", cur.get("virustotal", "")),
            ("ti_abusech_key", "abuse.ch Auth-Key:", cur.get("abusech", "")),
            ("ti_abuseipdb_key", "AbuseIPDB v2 Key:", cur.get("abuseipdb", "")),
            ("ti_otx_key", "AlienVault OTX Key:", cur.get("otx", "")),
            ("ti_koodous_key", "Koodous API Token:", cur.get("koodous", "")),
        ]
        for key, label, val in fields:
            ed = QLineEdit(val)
            ed.setEchoMode(QLineEdit.EchoMode.Password)
            ed.setPlaceholderText("Optional")
            edits[key] = ed
            form.addRow(label, ed)
        v.addLayout(form)

        cache_btn = QPushButton("Clear Local TI Lookup Cache")
        cache_btn.clicked.connect(lambda: (clear_ti_cache(), cache_btn.setText("Cache Cleared")))
        v.addWidget(cache_btn)

        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        btns.accepted.connect(dlg.accept)
        btns.rejected.connect(dlg.reject)
        v.addWidget(btns)

        if dlg.exec() == QDialog.DialogCode.Accepted:
            for key, ed in edits.items():
                app_settings.set(key, ed.text().strip())

    def _on_ti_row_double_clicked(self, row: int, _col: int) -> None:
        item = self.ti_table.item(row, 0)
        if item is not None:
            url = item.data(Qt.ItemDataRole.UserRole)
            if url:
                QDesktopServices.openUrl(QUrl(str(url)))

    def _populate_malware_report_views(self, report: MalwareReport) -> None:
        self._last_malware_report = report
        self.export_malware_btn.setEnabled(True)
        self.recheck_ti_btn.setEnabled(True)
        self.gen_frida_btn.setEnabled(True)

        if report.risk_score >= 65:
            color = "#ef4444"
        elif report.risk_score >= 40:
            color = "#f97316"
        elif report.risk_score >= 20:
            color = "#eab308"
        else:
            color = "#22c55e"

        ti_badge = ""
        if report.threat_intel.enabled:
            ti_badge = f" | Online TI: {report.threat_intel.malicious_count} mal / {report.threat_intel.suspicious_count} susp"
        sig_badge = f" | Families: {len(report.signature_matches)}" if report.signature_matches else ""
        self.malware_verdict_lbl.setText(
            f"● Risk Score: {report.risk_score} / 100  —  {report.verdict}  "
            f"({len(report.findings)} findings{sig_badge}{ti_badge} | SHA-256: {report.hashes.get('sha256', '')[:16]}…)"
        )
        self.malware_verdict_lbl.setStyleSheet(
            f"color: {color}; font-weight: 700; font-size: 13px; padding: 4px 2px;"
        )
        self.malware_verdict_lbl.setVisible(True)
        self.malware_risk_bar.setValue(report.risk_score)
        self.malware_risk_bar.setStyleSheet(
            f"QProgressBar {{ border: 1px solid #334155; border-radius: 4px; text-align: center; background: #0f172a; color: #f8fafc; font-weight: 700; }}"
            f"QProgressBar::chunk {{ background-color: {color}; border-radius: 3px; }}"
        )
        self.malware_risk_bar.setVisible(True)

        # 1. Findings Table
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        sev_colors = {
            "CRITICAL": QColor("#ef4444"),
            "HIGH": QColor("#f97316"),
            "MEDIUM": QColor("#eab308"),
            "LOW": QColor("#38bdf8"),
            "INFO": QColor("#94a3b8"),
        }
        ordered = sorted(report.findings, key=lambda f: (sev_order.get(f.severity, 9), -f.weight))
        self.findings_table.setRowCount(len(ordered))
        for r, f in enumerate(ordered):
            sev_item = QTableWidgetItem(f.severity)
            sev_item.setForeground(sev_colors.get(f.severity, QColor("#e2e8f0")))
            self.findings_table.setItem(r, 0, sev_item)
            self.findings_table.setItem(r, 1, QTableWidgetItem(f.category))
            self.findings_table.setItem(r, 2, QTableWidgetItem(f.mitre or "-"))
            self.findings_table.setItem(r, 3, QTableWidgetItem(f.title))
            self.findings_table.setItem(r, 4, QTableWidgetItem(f"+{f.weight}" if f.weight else "0"))
            self.findings_table.setItem(r, 5, QTableWidgetItem(f.detail))

        # Hardening & Signatures box
        h_lines: list[str] = []
        if report.signature_matches:
            h_lines.append("=== Matched Malware Family / TTP Archetypes ===")
            for sm in report.signature_matches:
                h_lines.append(
                    f"[!] [{sm.confidence}] {sm.name} ({sm.family}) [{sm.mitre}] — {', '.join(sm.matched_indicators)}"
                )
            h_lines.append("")
        h_lines.append(f"=== App Hardening & Privacy Notes ({len(report.hardening_notes)}) ===")
        if not report.hardening_notes:
            h_lines.append("No hardening warnings.")
        else:
            for h in report.hardening_notes:
                h_lines.append(f"[{h.severity}] [{h.category}] {h.title} — {h.detail}")
        self.hardening_console.set_text("\n".join(h_lines))

        # 2. Online TI Table & IOCs Console
        hits = report.threat_intel.hits
        self.ti_table.setRowCount(len(hits))
        verdict_colors = {
            "MALICIOUS": QColor("#ef4444"),
            "SUSPICIOUS": QColor("#f97316"),
            "CLEAN": QColor("#22c55e"),
            "UNKNOWN": QColor("#94a3b8"),
            "NO_KEY": QColor("#eab308"),
            "ERROR": QColor("#f43f5e"),
        }
        for r, hit in enumerate(hits):
            p_item = QTableWidgetItem(hit.provider)
            p_item.setData(Qt.ItemDataRole.UserRole, hit.reference_url)
            self.ti_table.setItem(r, 0, p_item)
            self.ti_table.setItem(r, 1, QTableWidgetItem(hit.ioc_type))
            self.ti_table.setItem(r, 2, QTableWidgetItem(hit.indicator[:48]))
            v_item = QTableWidgetItem(hit.verdict)
            v_item.setForeground(verdict_colors.get(hit.verdict, QColor("#e2e8f0")))
            self.ti_table.setItem(r, 3, v_item)
            self.ti_table.setItem(r, 4, QTableWidgetItem(hit.detections or "-"))
            fam_tags = hit.malware_family
            if hit.tags:
                fam_tags = f"{fam_tags} ({', '.join(hit.tags[:4])})" if fam_tags else ", ".join(hit.tags[:4])
            self.ti_table.setItem(r, 5, QTableWidgetItem(fam_tags or "-"))
            self.ti_table.setItem(r, 6, QTableWidgetItem(hit.summary))

        ioc_lines: list[str] = []
        if report.threat_intel.enabled:
            ioc_lines.append(
                f"TI Providers Queried: {', '.join(report.threat_intel.providers_used)} | "
                f"Skipped: {', '.join(report.threat_intel.providers_skipped) or 'none'}"
            )
            if report.threat_intel.ip_enrichment:
                ioc_lines.append("\n--- IP ASN / Geo Enrichment ---")
                for ip, info in report.threat_intel.ip_enrichment.items():
                    ioc_lines.append(f"  {ip:<16} [{info.get('country', '?')}] {info.get('asn', '')} {info.get('org', '')}")
        else:
            ioc_lines.append("Online Threat Intelligence lookup was disabled. Enable 'Online IOC Lookup (TI)' or click 'Re-Check Online IOCs'.")

        if report.decoded_strings:
            ioc_lines.append(f"\n--- Deobfuscated Strings (Base64 / Hex / Reversed: {len(report.decoded_strings)}) ---")
            for ds in report.decoded_strings:
                ioc_lines.append(f"  {ds}")
        for label, key in (
            ("High-Confidence C2 / Exfiltration", "c2_endpoints"),
            ("Raw-IP URLs", "raw_ip_urls"),
            ("Hardcoded Secrets", "secrets"),
            ("Crypto Wallet Addresses", "crypto_wallets"),
            ("Custom / Unknown Domains", "custom_domains"),
            ("Public IPv4 Addresses", "ips"),
        ):
            vals = report.iocs.get(key, [])
            if vals:
                ioc_lines.append(f"\n--- {label} ({len(vals)}) ---")
                for val in vals[:40]:
                    ioc_lines.append(f"  - {val}")
        self.iocs_console.set_text("\n".join(ioc_lines))

        # 3. Manifest, Permissions & Certs Console
        m_lines = ["=== APK Metadata ==="]
        for k, v in report.metadata.items():
            if v not in (None, "", []):
                m_lines.append(f"  {k}: {v}")
        m_lines.append(f"\n=== Signing Certificates ({len(report.certificates)}) ===")
        for c in report.certificates:
            val = f" ({c['valid_from']} .. {c['valid_to']})" if c.get("valid_from") else ""
            m_lines.append(f"  Subject: {c.get('subject', '?')}{val}")
            m_lines.append(f"  Issuer:  {c.get('issuer', '?')}")
            m_lines.append(f"  SHA-256: {c.get('sha256', '?')} | SHA-1: {c.get('sha1', '?')}")
        dang = [p for p in report.permissions if p in HIGH_RISK_PERMISSIONS]
        m_lines.append(f"\n=== Sensitive Permissions ({len(dang)} / {len(report.permissions)} total) ===")
        for p in sorted(dang):
            m_lines.append(f"  - {p} — {HIGH_RISK_PERMISSIONS[p][1]}")
        m_lines.append(f"\n=== Exported Unprotected Components ({len(report.exported_components)}) ===")
        for comp in report.exported_components:
            m_lines.append(f"  - {comp}")
        self.manifest_console.set_text("\n".join(m_lines))

        # 4. DEX, Native ELF & Signatures
        self.elf_table.setRowCount(len(report.native_binaries))
        for r, nb in enumerate(report.native_binaries):
            self.elf_table.setItem(r, 0, QTableWidgetItem(nb.name))
            self.elf_table.setItem(r, 1, QTableWidgetItem(nb.abi))
            self.elf_table.setItem(r, 2, QTableWidgetItem(nb.arch))
            nx_txt = "OK (NX)" if nb.nx else ("VULN (NO-NX)" if nb.nx is False else "?")
            self.elf_table.setItem(r, 3, QTableWidgetItem(nx_txt))
            self.elf_table.setItem(r, 4, QTableWidgetItem("RELRO" if nb.relro else "NO-RELRO"))
            self.elf_table.setItem(r, 5, QTableWidgetItem("Yes" if nb.has_jni_onload else "No"))
            self.elf_table.setItem(r, 6, QTableWidgetItem(f"{nb.entropy:.2f}" + (" (UPX!)" if nb.is_upx else "")))
            self.elf_table.setItem(r, 7, QTableWidgetItem(", ".join(nb.suspicious_symbols) or "-"))

        d_lines = [
            "=== DEX & Obfuscation Metrics ===",
            f"  DEX files: {report.dex_stats.get('dex_count', 0)} | Classes: {report.dex_stats.get('classes', 0)} "
            f"(App: {report.dex_stats.get('app_classes', 0)}, SDK: {report.dex_stats.get('sdk_classes', 0)}) | "
            f"Methods: {report.dex_stats.get('methods', 0)} | Strings: {report.dex_stats.get('strings', 0)}",
            f"  Obfuscation Index: {report.dex_stats.get('obfuscation_pct', 0)}%",
            f"  Detected SDKs: {', '.join(report.detected_sdks) or 'None'}",
            f"  Privacy / Ad Trackers ({len(report.detected_trackers)}): {', '.join(report.detected_trackers) or 'None'}",
            f"  Packers / Protectors: {', '.join(report.packers) or 'None detected'}",
            f"  Active DEX Behavioral Signals: {', '.join(report.dex_signals) or 'None'}",
        ]
        if report.app_call_sites:
            d_lines.append("\n=== App-Code Sensitive API Call Sites (non-SDK, ready for JADX) ===")
            for sig_k, sites in sorted(report.app_call_sites.items()):
                d_lines.append(f"  [{sig_k}]")
                for site in sites:
                    d_lines.append(f"    - {site}")
        self.dex_console.set_text("\n".join(d_lines))

        # 5. Full Text Report
        self.apk_console.set_text(report.format_text())
        self.apk_result_tabs.setCurrentIndex(0)

    def _run_malware_scan(
        self,
        override_path: str = "",
        cleanup_after: bool = False,
        extra_splits: list[str] | None = None,
        device_context: DevicePackageContext | None = None,
    ) -> None:
        path = (override_path or self.apk_path_edit.text()).strip()
        if not path or not os.path.isfile(path):
            CopyableMessageBox.warn(self, "Invalid File", "Please select a valid .apk file.")
            return
        use_online_ti = self.online_ti_chk.isChecked()
        self.malware_scan_btn.setEnabled(False)
        self.pull_scan_btn.setEnabled(False)
        self.recheck_ti_btn.setEnabled(False)
        self.malware_scan_btn.setText("Scanning..." if not use_online_ti else "Scanning + TI...")
        self.malware_verdict_lbl.setVisible(False)
        self.malware_risk_bar.setVisible(False)
        split_note = f" (+ {len(extra_splits)} split APK(s))" if extra_splits else ""
        self.apk_console.set_text(
            f"Running pro static malware analysis on {os.path.basename(path)}{split_note}"
            + (" with live Online IOC Threat Intelligence lookup...\n" if use_online_ti else "...\n")
        )
        self.apk_result_tabs.setCurrentIndex(4)

        def _worker() -> MalwareReport:
            try:
                return analyze_apk_malware(
                    path,
                    online_ti=use_online_ti,
                    extra_split_apks=extra_splits,
                    device_context=device_context,
                )
            finally:
                if cleanup_after:
                    for p in [path, *(extra_splits or [])]:
                        if p and os.path.isfile(p):
                            try:
                                os.remove(p)
                            except OSError:
                                pass

        def _done(report: MalwareReport) -> None:
            self.malware_scan_btn.setEnabled(True)
            self.pull_scan_btn.setEnabled(True)
            self.malware_scan_btn.setText("Pro Malware Scan")
            self._populate_malware_report_views(report)

        def _err(err: str) -> None:
            self.malware_scan_btn.setEnabled(True)
            self.pull_scan_btn.setEnabled(True)
            self.malware_scan_btn.setText("Pro Malware Scan")
            self.apk_console.set_text(f"[ERROR] Static malware analysis failed: {err}")

        run_async(_worker, on_finished=_done, on_error=_err)

    def _recheck_online_ti(self) -> None:
        if self._last_malware_report is None:
            return
        report = self._last_malware_report
        self.recheck_ti_btn.setEnabled(False)
        self.recheck_ti_btn.setText("Querying TI Feeds...")

        def _worker() -> MalwareReport:
            return enrich_report_with_ti(report, use_cache=False)

        def _done(updated: MalwareReport) -> None:
            self.recheck_ti_btn.setEnabled(True)
            self.recheck_ti_btn.setText("Re-Check Online IOCs")
            self._populate_malware_report_views(updated)
            self.apk_result_tabs.setCurrentIndex(1)

        def _err(err: str) -> None:
            self.recheck_ti_btn.setEnabled(True)
            self.recheck_ti_btn.setText("Re-Check Online IOCs")
            self.iocs_console.append_line(f"[ERROR] Online TI enrichment failed: {err}")

        run_async(_worker, on_finished=_done, on_error=_err)

    def _send_targeted_frida_hooks(self) -> None:
        if self._last_malware_report is None:
            return
        script = self._last_malware_report.generate_targeted_frida_script()
        pkg = str(self._last_malware_report.metadata.get("Package") or "")
        self.frida_editor.setPlainText(script)
        if pkg:
            self.frida_target.setCurrentText(pkg)
        self.sub_tabs.setCurrentIndex(0)
        self.frida_console.append_line(
            f"[+] Loaded targeted Frida malware hooks for {pkg or self._last_malware_report.file_name} from Static Analyzer."
        )

    def _pull_and_scan_device_app(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device first.")
            return
        self.pull_scan_btn.setEnabled(False)
        self.pull_scan_btn.setText("Loading Apps...")

        def _list_done(res: tuple[int, str]) -> None:
            self.pull_scan_btn.setEnabled(True)
            self.pull_scan_btn.setText("Pull & Scan Device App")
            rc, out = res
            if rc != 0:
                self.apk_console.set_text(f"[ERROR] Could not list packages: {out}")
                return
            pkgs = sorted(
                line.replace("package:", "").strip()
                for line in out.splitlines()
                if line.startswith("package:")
            )
            if not pkgs:
                CopyableMessageBox.warn(self, "No Apps", "No user packages found on device.")
                return
            pkg, ok = QInputDialog.getItem(
                self, "Pull & Scan Device App", "Select installed package to scan:", pkgs, 0, True
            )
            pkg = pkg.strip()
            if not ok or not pkg:
                return
            if not is_valid_package_name(pkg):
                CopyableMessageBox.warn(self, "Invalid Package", f"Invalid package name: {pkg}")
                return

            self._pull_and_scan_specific_package(pkg)

        run_async(
            self.dm.execute_shell,
            "pm list packages -3",
            False,
            on_finished=_list_done,
            on_error=lambda e: (
                self.pull_scan_btn.setEnabled(True),
                self.pull_scan_btn.setText("Pull & Scan Device App"),
                self.apk_console.set_text(f"[ERROR] {e}"),
            ),
        )

    def _pull_and_scan_specific_package(self, pkg: str) -> None:
        if not self.dm.current_device:
            return
        self.pull_scan_btn.setEnabled(False)
        self.malware_scan_btn.setEnabled(False)
        self.apk_result_tabs.setCurrentIndex(4)
        self.apk_console.set_text(
            f"Collecting live device provenance & pulling base APK + native ABI splits for {pkg}...\n"
        )

        def _pull_worker() -> tuple[str, list[str], DevicePackageContext]:
            dev_ctx = collect_device_package_context(self.dm, pkg)
            rc_p, out_p = self.dm.execute_shell(f"pm path {shell_quote(pkg)}", timeout=15)
            if rc_p != 0:
                raise RuntimeError(f"pm path failed: {out_p}")
            remote_apk = ""
            remote_splits: list[str] = []
            for line in out_p.splitlines():
                if line.startswith("package:"):
                    cand = line.split("package:", 1)[1].strip()
                    if cand.endswith("base.apk") or not remote_apk:
                        remote_apk = cand
                    elif any(abi in cand.lower() for abi in ("arm64", "armeabi", "x86", "lib")):
                        remote_splits.append(cand)
            if not remote_apk:
                raise RuntimeError(f"No APK path found for {pkg}.")
            tag = uuid.uuid4().hex[:6]
            tmp_apk = os.path.join(tempfile.gettempdir(), f"act_scan_{pkg}_{tag}_base.apk")
            rc_pull, out_pull = self.dm.execute_adb_command(["pull", remote_apk, tmp_apk], timeout=120)
            if rc_pull != 0 or not os.path.isfile(tmp_apk):
                raise RuntimeError(f"adb pull failed: {out_pull}")
            local_splits: list[str] = []
            for idx, sp in enumerate(remote_splits[:3]):
                sp_local = os.path.join(tempfile.gettempdir(), f"act_scan_{pkg}_{tag}_split{idx}.apk")
                rc_s, _ = self.dm.execute_adb_command(["pull", sp, sp_local], timeout=120)
                if rc_s == 0 and os.path.isfile(sp_local):
                    local_splits.append(sp_local)
            return tmp_apk, local_splits, dev_ctx

        def _pull_done(res: tuple[str, list[str], DevicePackageContext]) -> None:
            tmp_apk, local_splits, dev_ctx = res
            self._run_malware_scan(
                override_path=tmp_apk,
                cleanup_after=True,
                extra_splits=local_splits,
                device_context=dev_ctx,
            )

        def _pull_err(err: str) -> None:
            self.pull_scan_btn.setEnabled(True)
            self.malware_scan_btn.setEnabled(True)
            self.apk_console.set_text(f"[ERROR] Pull failed: {err}")

        run_async(_pull_worker, on_finished=_pull_done, on_error=_pull_err)

    def _audit_all_device_apps(self) -> None:
        """Jump straight into the high-end Full Phone Malware Scanner and start scanning all apps."""
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device first.")
            return
        self.sub_tabs.setCurrentIndex(2)  # Full Phone Malware Scan tab
        if self._full_scan_worker is None or not self._full_scan_worker.isRunning():
            self.fs_scope_combo.setCurrentIndex(0)  # All User Apps (Deep Scan)
            self._start_full_phone_scan()

    def _export_malware_report(self) -> None:
        if self._last_malware_report is None:
            return
        default_name = f"{self._last_malware_report.file_name}_malware_report.html"
        path, selected_filter = QFileDialog.getSaveFileName(
            self,
            "Export Static Malware Report",
            default_name,
            "HTML Interactive Report (*.html);;JSON Report (*.json);;STIX 2.1 IOC Bundle (*.stix.json);;Text Report (*.txt)",
        )
        if not path:
            return
        low = path.lower()
        if low.endswith(".html") or "HTML" in selected_filter:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self._last_malware_report.format_html())
        elif low.endswith(".stix.json") or "STIX" in selected_filter:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._last_malware_report.format_stix_bundle(), f, indent=2, ensure_ascii=False)
        elif low.endswith(".txt") or "Text" in selected_filter:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self._last_malware_report.format_text())
        else:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._last_malware_report.to_dict(), f, indent=2, ensure_ascii=False)
        self.apk_console.append_line(f"\n[OK] Exported report to: {path}")

    def _analyze_apk(self) -> None:
        path = self.apk_path_edit.text().strip()
        if not path or not os.path.isfile(path):
            CopyableMessageBox.warn(self, "Invalid File", "Please select a valid .apk file.")
            return
        self.apk_result_tabs.setCurrentIndex(4)
        self.apk_console.set_text(f"Analyzing {path}...\n")

        def _worker():
            lines = [f"=== APK Static Analysis: {os.path.basename(path)} ==="]
            lines.append(f"Size: {os.path.getsize(path) / (1024 * 1024):.2f} MB")

            # 1. Try aapt2 / aapt badging
            aapt = app_settings.aapt_path()
            if shutil.which(aapt) or os.path.isfile(aapt):
                rc, out, _ = run_subprocess([aapt, "dump", "badging", path], timeout=20)
                if rc == 0:
                    lines.append("\n--- AAPT Badging ---")
                    lines.append(out[:6000])

            # 2. Try optional androguard (may live in local tools/pylibs)
            try:
                app_settings.ensure_local_pylibs_on_path()
                # Silence Androguard 4.x (loguru) & 3.x (stdlib logging) verbose parser spam
                logging.getLogger("androguard").setLevel(logging.ERROR)
                try:
                    importlib.import_module("loguru").logger.disable("androguard")
                except Exception:
                    pass
                apk_mod = importlib.import_module("androguard.core.apk")
                apk = apk_mod.APK(path)
                lines.append("\n--- Androguard Summary ---")
                lines.append(f"Package: {apk.get_package()}")
                lines.append(f"App Name: {apk.get_app_name()}")
                lines.append(f"Version: {apk.get_androidversion_name()} ({apk.get_androidversion_code()})")
                lines.append(f"Min/Target SDK: {apk.get_min_sdk_version()} / {apk.get_target_sdk_version()}")
                lines.append(f"Main Activity: {apk.get_main_activity()}")
                lines.append(f"Permissions ({len(apk.get_permissions())}):")
                for p in sorted(apk.get_permissions()):
                    lines.append(f"  - {p}")
                lines.append(f"Activities ({len(apk.get_activities())}): " + ", ".join(apk.get_activities()[:15]))
                lines.append(f"Services ({len(apk.get_services())}): " + ", ".join(apk.get_services()[:15]))
                lines.append(f"Receivers ({len(apk.get_receivers())}): " + ", ".join(apk.get_receivers()[:15]))

                # Static Security Audit via Manifest XML
                lines.append("\n--- Static Security Audit ---")
                try:
                    manifest = apk.get_android_manifest_xml()
                    ns = "{http://schemas.android.com/apk/res/android}"
                    app_el = manifest.find("application") if manifest is not None else None
                    if app_el is not None:
                        dbg = app_el.attrib.get(f"{ns}debuggable", "false")
                        bak = app_el.attrib.get(f"{ns}allowBackup", "true (default)")
                        clr = app_el.attrib.get(f"{ns}usesCleartextTraffic", "unspecified")
                        nsc = app_el.attrib.get(f"{ns}networkSecurityConfig", "none")
                        lines.append(f"  [{'WARN' if dbg == 'true' else 'OK'}] android:debuggable = {dbg}")
                        lines.append(f"  [{'WARN' if 'true' in bak else 'OK'}] android:allowBackup = {bak}")
                        lines.append(f"  [{'WARN' if clr == 'true' else 'INFO'}] android:usesCleartextTraffic = {clr}")
                        lines.append(f"  [INFO] android:networkSecurityConfig = {nsc}")
                        exported_unprotected: list[str] = []
                        for tag in ("activity", "service", "receiver", "provider"):
                            for el in app_el.findall(tag):
                                exp = el.attrib.get(f"{ns}exported")
                                perm = el.attrib.get(f"{ns}permission")
                                has_filter = el.find("intent-filter") is not None
                                if (exp == "true" or (exp is None and has_filter)) and not perm:
                                    cname = el.attrib.get(f"{ns}name", "?")
                                    exported_unprotected.append(f"{tag}: {cname}")
                        lines.append(f"  Exported components without permission ({len(exported_unprotected)}):")
                        for item in exported_unprotected[:20]:
                            lines.append(f"    - {item}")
                except Exception as audit_exc:
                    lines.append(f"  [Audit note] Could not inspect manifest flags: {audit_exc}")
            except ImportError:
                lines.append("\n[Note] Optional 'androguard' package not installed. Showing ZIP/DEX structure:")
            except Exception as exc:
                lines.append(f"\n[Androguard warning]: {exc}")

            # 3. Always inspect ZIP / DEX / Native libs / Signing & Hardcoded Endpoints
            try:
                with zipfile.ZipFile(path, "r") as zf:
                    names = zf.namelist()
                    dex_files = [n for n in names if n.endswith(".dex")]
                    so_files = [n for n in names if n.endswith(".so")]
                    sigs = [n for n in names if n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC", ".SF"))]
                    has_nsc = any("network_security_config" in n for n in names)
                    lines.append("\n--- Archive Contents ---")
                    lines.append(f"Total entries: {len(names)}")
                    lines.append(f"DEX files ({len(dex_files)}): {', '.join(dex_files)}")
                    lines.append(f"Signatures: {', '.join(sigs) or 'v2/v3 only (no v1 META-INF sig)'}")
                    lines.append(f"Network Security Config file present: {has_nsc}")
                    lines.append(f"Native libraries ({len(so_files)}):")
                    for so in so_files[:30]:
                        lines.append(f"  - {so}")

                    # Lightweight secret / cleartext URL scan on primary DEX
                    if dex_files:
                        dex_bytes = zf.read(dex_files[0])[:8 * 1024 * 1024]
                        http_urls = sorted(set(
                            m.decode("ascii", errors="ignore")
                            for m in re.findall(rb"http://[A-Za-z0-9._:/?&=%-]{6,80}", dex_bytes)
                        ))
                        secret_hits = re.findall(
                            rb"(?:AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)",
                            dex_bytes,
                        )
                        lines.append("\n--- Quick DEX String Scan (classes.dex) ---")
                        lines.append(f"Potential hardcoded secrets/keys: {len(secret_hits)}")
                        lines.append(f"Cleartext http:// URLs ({len(http_urls)}):")
                        for u in http_urls[:15]:
                            lines.append(f"  - {u}")
            except Exception as exc:
                lines.append(f"ZIP read error: {exc}")

            return "\n".join(lines)

        run_async(_worker, on_finished=self.apk_console.set_text)

    def _open_in_jadx(self) -> None:
        path = self.apk_path_edit.text().strip()
        jadx = app_settings.jadx_path()
        if not shutil.which(jadx) and not os.path.isfile(jadx):
            CopyableMessageBox.warn(
                self, "JADX Not Found",
                "JADX-GUI was not found. Configure its path or install it in the Settings tab."
            )
            return
        import subprocess
        from act.core.settings import IS_WINDOWS, subprocess_creation_flags
        args = [jadx, path] if path else [jadx]
        if IS_WINDOWS and jadx.lower().endswith((".bat", ".cmd")):
            args = ["cmd.exe", "/c", *args]
        try:
            subprocess.Popen(args, creationflags=subprocess_creation_flags())
        except OSError as exc:
            CopyableMessageBox.error(self, "Failed to Launch JADX", f"Could not start '{jadx}':\n{exc}")

    # --- Sub-tab 2b: Full Phone Malware Scan & OS Security Audit ---

    def _make_kpi_card(self, title: str, accent: str, initial: str = "0") -> tuple[QFrame, QLabel]:
        card = QFrame()
        card.setStyleSheet(
            f"QFrame {{"
            f"  background-color: #111827;"
            f"  border: 1px solid #1f2937;"
            f"  border-top: 3px solid {accent};"
            f"  border-radius: 8px;"
            f"  padding: 6px 10px;"
            f"}}"
        )
        cl = QVBoxLayout(card)
        cl.setContentsMargins(6, 4, 6, 4)
        cl.setSpacing(2)
        val_lbl = QLabel(initial)
        val_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        val_lbl.setStyleSheet(f"color: {accent}; font-size: 20px; font-weight: 800; border: none; background: transparent;")
        t_lbl = QLabel(title)
        t_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        t_lbl.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: 600; border: none; background: transparent;")
        cl.addWidget(val_lbl)
        cl.addWidget(t_lbl)
        return card, val_lbl

    def _build_full_phone_scan_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setSpacing(10)

        # Top Control Bar
        ctrl = QHBoxLayout()
        ctrl.addWidget(QLabel("Scan Scope:"))
        self.fs_scope_combo = QComboBox()
        self.fs_scope_combo.addItem("All User Apps (Deep Scan)", "user_all")
        self.fs_scope_combo.addItem("Sideloaded & High-Risk Only (Fast)", "risky_only")
        self.fs_scope_combo.addItem("User + Updated System Apps", "user_and_updated_sys")
        self.fs_scope_combo.setMinimumWidth(220)
        ctrl.addWidget(self.fs_scope_combo)

        self.fs_ti_chk = QCheckBox("Online IOC Lookup (TI)")
        self.fs_ti_chk.setChecked(bool(app_settings.get("ti_online_enabled", True, value_type=bool)))
        self.fs_ti_chk.setToolTip("Match every app's SHA-256 & extracted C2 IOCs against live Threat Intelligence feeds")
        ctrl.addWidget(self.fs_ti_chk)

        self.fs_splits_chk = QCheckBox("Native ABI Splits (.so)")
        self.fs_splits_chk.setChecked(True)
        self.fs_splits_chk.setToolTip("Also pull & inspect native ELF libraries inside split_config.<abi>.apk")
        ctrl.addWidget(self.fs_splits_chk)

        ctrl.addStretch()

        self.fs_pick_btn = QPushButton("Select Apps...")
        self.fs_pick_btn.setToolTip("Pick any multiple apps from device triage list and scan all of them with live progress")
        self.fs_pick_btn.clicked.connect(self._open_multi_app_picker)

        self.fs_start_btn = QPushButton("Start Full Phone Scan")
        self.fs_start_btn.setObjectName("PrimaryButton")
        self.fs_start_btn.setStyleSheet(
            "QPushButton { background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #0284c7, stop:1 #4f46e5); "
            "color: #ffffff; font-weight: 700; padding: 6px 16px; border-radius: 6px; border: none; }"
            "QPushButton:hover { background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #0ea5e9, stop:1 #6366f1); }"
            "QPushButton:disabled { background: #334155; color: #94a3b8; }"
        )
        self.fs_start_btn.clicked.connect(lambda: self._start_full_phone_scan())

        self.fs_stop_btn = QPushButton("Stop Scan")
        self.fs_stop_btn.setObjectName("DangerButton")
        self.fs_stop_btn.setEnabled(False)
        self.fs_stop_btn.clicked.connect(self._stop_full_phone_scan)

        self.fs_export_btn = QPushButton("Export Phone Audit")
        self.fs_export_btn.setEnabled(False)
        self.fs_export_btn.setToolTip("Export full device audit report as Dark-Mode HTML or JSON")
        self.fs_export_btn.clicked.connect(self._export_full_phone_report)

        ctrl.addWidget(self.fs_pick_btn)
        ctrl.addWidget(self.fs_start_btn)
        ctrl.addWidget(self.fs_stop_btn)
        ctrl.addWidget(self.fs_export_btn)
        l.addLayout(ctrl)

        # Stylish KPI Stat Cards Row
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)
        c1, self.fs_kpi_scanned = self._make_kpi_card("Apps Scanned", "#38bdf8", "0 / 0")
        c2, self.fs_kpi_critical = self._make_kpi_card("Critical / Malware", "#ef4444", "0")
        c3, self.fs_kpi_high = self._make_kpi_card("High Risk", "#f97316", "0")
        c4, self.fs_kpi_sideload = self._make_kpi_card("Sideloaded", "#eab308", "0")
        c5, self.fs_kpi_clean = self._make_kpi_card("Clean Apps", "#22c55e", "0")
        for c in (c1, c2, c3, c4, c5):
            kpi_row.addWidget(c, 1)
        l.addLayout(kpi_row)

        # Stylish Live Progress Banner Card
        prog_card = QFrame()
        prog_card.setStyleSheet(
            "QFrame { background-color: #0f172a; border: 1px solid #1e293b; border-radius: 8px; padding: 8px 12px; }"
        )
        pl = QVBoxLayout(prog_card)
        pl.setContentsMargins(8, 6, 8, 6)
        pl.setSpacing(6)
        p_top = QHBoxLayout()
        self.fs_phase_lbl = QLabel("Ready — Connect an ADB device and click 'Start Full Phone Scan'.")
        self.fs_phase_lbl.setStyleSheet("color: #f8fafc; font-weight: 700; font-size: 13px; border: none;")
        self.fs_current_lbl = QLabel("")
        self.fs_current_lbl.setStyleSheet("color: #38bdf8; font-size: 12px; border: none;")
        self.fs_timer_lbl = QLabel("00:00")
        self.fs_timer_lbl.setStyleSheet("color: #94a3b8; font-family: monospace; font-weight: 700; font-size: 12px; border: none;")
        p_top.addWidget(self.fs_phase_lbl)
        p_top.addSpacing(12)
        p_top.addWidget(self.fs_current_lbl, 1)
        p_top.addWidget(self.fs_timer_lbl)
        pl.addLayout(p_top)

        self.fs_progress = QProgressBar()
        self.fs_progress.setRange(0, 100)
        self.fs_progress.setValue(0)
        self.fs_progress.setFixedHeight(18)
        self.fs_progress.setFormat("%p%")
        self.fs_progress.setStyleSheet(
            "QProgressBar { border: 1px solid #334155; border-radius: 6px; background: #1e293b; "
            "color: #f8fafc; text-align: center; font-weight: 700; font-size: 11px; }"
            "QProgressBar::chunk { background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #0ea5e9, stop:1 #6366f1); "
            "border-radius: 5px; }"
        )
        pl.addWidget(self.fs_progress)
        l.addWidget(prog_card)

        # Main Split Workspace: Top = Live App Results Table, Bottom = Live Progress Logs + OS Integrity
        vsplit = QSplitter(Qt.Orientation.Vertical)

        # Top: Live Scanned Apps Table + Real-Time Filter Bar
        top_box = QWidget()
        tl = QVBoxLayout(top_box)
        tl.setContentsMargins(0, 0, 0, 0)
        tl.setSpacing(6)
        flt_row = QHBoxLayout()
        tbl_hint = QLabel("Scanned Apps (double-click to open full forensic report):")
        tbl_hint.setStyleSheet("color: #94a3b8; font-size: 12px;")
        self.fs_filter_combo = QComboBox()
        self.fs_filter_combo.addItems(["All Apps", "Critical & High Only", "Moderate+", "Sideloaded Only"])
        self.fs_filter_combo.currentIndexChanged.connect(self._refresh_fs_table)
        self.fs_search_edit = QLineEdit()
        self.fs_search_edit.setPlaceholderText("Filter by package, app name or finding...")
        self.fs_search_edit.setMaximumWidth(280)
        self.fs_search_edit.textChanged.connect(self._refresh_fs_table)
        flt_row.addWidget(tbl_hint)
        flt_row.addStretch()
        flt_row.addWidget(self.fs_filter_combo)
        flt_row.addWidget(self.fs_search_edit)
        tl.addLayout(flt_row)
        self.fs_table = QTableWidget(0, 7)
        self.fs_table.setHorizontalHeaderLabels(
            ["Score", "Verdict", "Package", "App Name", "Provenance", "Top Finding / Signature", "Online TI"]
        )
        self.fs_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.fs_table.horizontalHeader().setStretchLastSection(True)
        self.fs_table.setColumnWidth(0, 62)
        self.fs_table.setColumnWidth(1, 165)
        self.fs_table.setColumnWidth(2, 220)
        self.fs_table.setColumnWidth(3, 140)
        self.fs_table.setColumnWidth(4, 145)
        self.fs_table.setColumnWidth(5, 290)
        self.fs_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.fs_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.fs_table.setAlternatingRowColors(True)
        self.fs_table.cellDoubleClicked.connect(self._on_full_scan_row_double_clicked)
        tl.addWidget(self.fs_table, 1)
        vsplit.addWidget(top_box)

        # Bottom: Horizontal split -> Live Progress Log (left) + OS Integrity Table (right)
        hsplit = QSplitter(Qt.Orientation.Horizontal)

        log_box = QWidget()
        ll = QVBoxLayout(log_box)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.setSpacing(4)
        ll.addWidget(QLabel("Live In-Progress Scan Log:"))
        self.fs_log = QTextEdit()
        self.fs_log.setReadOnly(True)
        self.fs_log.setStyleSheet(
            "QTextEdit { background-color: #0b1120; color: #e2e8f0; border: 1px solid #1e293b; "
            "border-radius: 6px; font-family: monospace; font-size: 12px; padding: 6px; }"
        )
        ll.addWidget(self.fs_log, 1)
        hsplit.addWidget(log_box)

        os_box = QWidget()
        ol = QVBoxLayout(os_box)
        ol.setContentsMargins(0, 0, 0, 0)
        ol.setSpacing(4)
        ol.addWidget(QLabel("OS & System Integrity Audit:"))
        self.fs_os_table = QTableWidget(0, 3)
        self.fs_os_table.setHorizontalHeaderLabels(["Severity", "Area", "Finding"])
        self.fs_os_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.fs_os_table.horizontalHeader().setStretchLastSection(True)
        self.fs_os_table.setColumnWidth(0, 78)
        self.fs_os_table.setColumnWidth(1, 105)
        self.fs_os_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.fs_os_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        ol.addWidget(self.fs_os_table, 1)
        hsplit.addWidget(os_box)

        hsplit.setStretchFactor(0, 3)
        hsplit.setStretchFactor(1, 2)
        vsplit.addWidget(hsplit)
        vsplit.setStretchFactor(0, 3)
        vsplit.setStretchFactor(1, 2)

        l.addWidget(vsplit, 1)
        return w

    def _append_fs_log(self, level: str, msg: str) -> None:
        ts = time.strftime("%H:%M:%S")
        palette = {
            "PHASE": ("#38bdf8", True),
            "ALERT": ("#ef4444", True),
            "WARN": ("#f97316", False),
            "OK": ("#22c55e", False),
            "ERR": ("#f43f5e", True),
            "INFO": ("#cbd5e1", False),
        }
        color, bold = palette.get(level, ("#cbd5e1", False))
        weight = "700" if bold else "400"
        safe_msg = html.escape(msg)
        self.fs_log.append(
            f"<span style='color:#64748b'>[{ts}]</span> "
            f"<span style='color:{color};font-weight:{weight}'>[{level:<5}] {safe_msg}</span>"
        )
        sb = self.fs_log.verticalScrollBar()
        if sb is not None:
            sb.setValue(sb.maximum())

    def _tick_full_scan_timer(self) -> None:
        elapsed = max(0.0, time.monotonic() - self._full_scan_start_ts)
        mins, secs = divmod(int(elapsed), 60)
        done_cnt = len(self._full_scan_app_reports)
        eta_txt = ""
        if done_cnt >= 1 and self._full_scan_total > done_cnt:
            avg = elapsed / done_cnt
            rem = int(avg * (self._full_scan_total - done_cnt))
            rm, rs = divmod(rem, 60)
            eta_txt = f"  |  ETA ~{rm:02d}:{rs:02d}"
        self.fs_timer_lbl.setText(f"{mins:02d}:{secs:02d}{eta_txt}")

    def _open_multi_app_picker(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device first.")
            return
        self.fs_pick_btn.setEnabled(False)
        self.fs_pick_btn.setText("Loading Apps...")

        def _done(entries: list[DeviceTriageEntry]) -> None:
            self.fs_pick_btn.setEnabled(True)
            self.fs_pick_btn.setText("Select Apps...")
            if not entries:
                CopyableMessageBox.info(self, "Select Apps", "No third-party apps found on device.")
                return
            dlg = QDialog(self)
            dlg.setWindowTitle(f"Select Apps for Multi-App Malware Scan ({len(entries)} installed)")
            dlg.resize(900, 560)
            v = QVBoxLayout(dlg)

            top_bar = QHBoxLayout()
            search = QLineEdit()
            search.setPlaceholderText("Filter packages...")
            sel_all_btn = QPushButton("Select All")
            sel_side_btn = QPushButton("Sideloaded / High-Risk Only")
            sel_none_btn = QPushButton("Deselect All")
            top_bar.addWidget(search, 1)
            top_bar.addWidget(sel_all_btn)
            top_bar.addWidget(sel_side_btn)
            top_bar.addWidget(sel_none_btn)
            v.addLayout(top_bar)

            tbl = QTableWidget(len(entries), 5)
            tbl.setHorizontalHeaderLabels(["Scan", "Triage", "Package", "Provenance", "Active Runtime Flags"])
            tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
            tbl.horizontalHeader().setStretchLastSection(True)
            tbl.setColumnWidth(0, 48)
            tbl.setColumnWidth(1, 78)
            tbl.setColumnWidth(2, 250)
            tbl.setColumnWidth(3, 180)
            tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)

            lvl_colors = {
                "CRITICAL": QColor("#ef4444"),
                "HIGH": QColor("#f97316"),
                "MEDIUM": QColor("#eab308"),
                "LOW": QColor("#22c55e"),
            }
            for r, e in enumerate(entries):
                chk = QTableWidgetItem()
                chk.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
                chk.setCheckState(Qt.CheckState.Checked)
                tbl.setItem(r, 0, chk)
                ri = QTableWidgetItem(e.risk_level)
                ri.setForeground(lvl_colors.get(e.risk_level, QColor("#e2e8f0")))
                tbl.setItem(r, 1, ri)
                tbl.setItem(r, 2, QTableWidgetItem(e.package))
                tbl.setItem(r, 3, QTableWidgetItem(e.installer_label))
                tbl.setItem(r, 4, QTableWidgetItem(", ".join(e.active_flags) or "Clean"))
            v.addWidget(tbl, 1)

            def _apply_filter(txt: str) -> None:
                q = txt.strip().lower()
                for r in range(tbl.rowCount()):
                    pkg_txt = (tbl.item(r, 2).text() if tbl.item(r, 2) else "").lower()
                    prov_txt = (tbl.item(r, 3).text() if tbl.item(r, 3) else "").lower()
                    tbl.setRowHidden(r, bool(q) and q not in pkg_txt and q not in prov_txt)

            def _set_checks(mode: str) -> None:
                for r, e in enumerate(entries):
                    if tbl.isRowHidden(r):
                        continue
                    state = Qt.CheckState.Checked if (
                        mode == "all" or (mode == "risky" and (e.is_sideloaded or e.triage_score >= 15))
                    ) else Qt.CheckState.Unchecked
                    item = tbl.item(r, 0)
                    if item:
                        item.setCheckState(state)

            search.textChanged.connect(_apply_filter)
            sel_all_btn.clicked.connect(lambda: _set_checks("all"))
            sel_side_btn.clicked.connect(lambda: _set_checks("risky"))
            sel_none_btn.clicked.connect(lambda: _set_checks("none"))

            btn_row = QHBoxLayout()
            run_btn = QPushButton("Scan Checked Apps with Live Progress")
            run_btn.setObjectName("PrimaryButton")
            run_btn.clicked.connect(dlg.accept)
            cancel_btn = QPushButton("Cancel")
            cancel_btn.clicked.connect(dlg.reject)
            btn_row.addStretch()
            btn_row.addWidget(run_btn)
            btn_row.addWidget(cancel_btn)
            v.addLayout(btn_row)

            if dlg.exec() == QDialog.DialogCode.Accepted:
                chosen = [
                    entries[r].package
                    for r in range(len(entries))
                    if tbl.item(r, 0) and tbl.item(r, 0).checkState() == Qt.CheckState.Checked
                ]
                if chosen:
                    self._start_full_phone_scan(custom_packages=chosen)

        def _err(err: str) -> None:
            self.fs_pick_btn.setEnabled(True)
            self.fs_pick_btn.setText("Select Apps...")
            CopyableMessageBox.error(self, "Failed to Load Apps", str(err))

        run_async(triage_all_device_apps, self.dm, on_finished=_done, on_error=_err)

    def _start_full_phone_scan(self, custom_packages: list[str] | None = None) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device first.")
            return
        if self._full_scan_worker is not None and self._full_scan_worker.isRunning():
            return

        # Reset UI state
        self._full_scan_app_reports.clear()
        self._last_full_scan_report = None
        self._full_scan_total = len(custom_packages) if custom_packages else 0
        self.fs_table.setRowCount(0)
        self.fs_os_table.setRowCount(0)
        self.fs_log.clear()
        self.fs_kpi_scanned.setText(f"0 / {self._full_scan_total or '?'}")
        self.fs_kpi_critical.setText("0")
        self.fs_kpi_high.setText("0")
        self.fs_kpi_sideload.setText("0")
        self.fs_kpi_clean.setText("0")
        self.fs_progress.setValue(0)
        self.fs_phase_lbl.setStyleSheet("color: #f8fafc; font-weight: 700; font-size: 13px; border: none;")
        self.fs_export_btn.setEnabled(False)
        self.fs_start_btn.setEnabled(False)
        self.fs_pick_btn.setEnabled(False)
        self.fs_stop_btn.setEnabled(True)

        self._full_scan_start_ts = time.monotonic()
        self._full_scan_timer.start()

        scope = "custom" if custom_packages else str(self.fs_scope_combo.currentData() or "user_all")
        worker = FullPhoneScanWorker(
            self.dm,
            scope=scope,
            online_ti=self.fs_ti_chk.isChecked(),
            include_splits=self.fs_splits_chk.isChecked(),
            custom_packages=custom_packages,
            parent=self,
        )
        self._full_scan_worker = worker
        worker.progress_updated.connect(self._on_fs_progress)
        worker.log_message.connect(self._append_fs_log)
        worker.os_audit_ready.connect(self._on_fs_os_audit)
        worker.app_count_known.connect(self._on_fs_app_count)
        worker.app_scanned.connect(self._on_fs_app_scanned)
        worker.scan_completed.connect(self._on_fs_completed)
        worker.start()

    def _stop_full_phone_scan(self) -> None:
        if self._full_scan_worker is not None and self._full_scan_worker.isRunning():
            self._full_scan_worker.cancel()
            self.fs_stop_btn.setEnabled(False)
            self.fs_phase_lbl.setText("Cancelling scan (finishing current app)...")

    def _on_fs_progress(self, pct: int, phase: str, current_item: str) -> None:
        self.fs_progress.setValue(pct)
        self.fs_phase_lbl.setText(phase)
        self.fs_current_lbl.setText(f"Active: {current_item}" if current_item else "")

    def _on_fs_app_count(self, total: int) -> None:
        self._full_scan_total = total
        self.fs_kpi_scanned.setText(f"0 / {total}")

    def _on_fs_os_audit(self, _meta: dict, findings: list) -> None:
        sev_colors = {
            "CRITICAL": QColor("#ef4444"),
            "HIGH": QColor("#f97316"),
            "MEDIUM": QColor("#eab308"),
            "LOW": QColor("#38bdf8"),
            "INFO": QColor("#94a3b8"),
        }
        self.fs_os_table.setRowCount(len(findings))
        for r, f in enumerate(findings):
            if not isinstance(f, OsIntegrityFinding):
                continue
            si = QTableWidgetItem(f.severity)
            si.setForeground(sev_colors.get(f.severity, QColor("#e2e8f0")))
            self.fs_os_table.setItem(r, 0, si)
            self.fs_os_table.setItem(r, 1, QTableWidgetItem(f.area))
            desc = f"{f.title} — {f.detail}" if f.detail else f.title
            self.fs_os_table.setItem(r, 2, QTableWidgetItem(desc))

    def _on_fs_app_scanned(self, report: MalwareReport) -> None:
        pkg = str(report.metadata.get("Package") or report.file_name)
        self._full_scan_app_reports[pkg] = report

        # Update KPI counters live
        all_reps = list(self._full_scan_app_reports.values())
        self.fs_kpi_scanned.setText(f"{len(all_reps)} / {self._full_scan_total or len(all_reps)}")
        self.fs_kpi_critical.setText(str(sum(1 for r in all_reps if r.risk_score >= 65)))
        self.fs_kpi_high.setText(str(sum(1 for r in all_reps if 40 <= r.risk_score < 65)))
        self.fs_kpi_sideload.setText(str(sum(1 for r in all_reps if r.device_context.get("is_sideloaded"))))
        self.fs_kpi_clean.setText(str(sum(1 for r in all_reps if r.risk_score < 20)))

        self._refresh_fs_table()

    def _refresh_fs_table(self) -> None:
        all_reps = list(self._full_scan_app_reports.values())
        mode = self.fs_filter_combo.currentText() if hasattr(self, "fs_filter_combo") else "All Apps"
        q = self.fs_search_edit.text().strip().lower() if hasattr(self, "fs_search_edit") else ""

        filtered: list[MalwareReport] = []
        for r in all_reps:
            if mode == "Critical & High Only" and r.risk_score < 40:
                continue
            if mode == "Moderate+" and r.risk_score < 20:
                continue
            if mode == "Sideloaded Only" and not r.device_context.get("is_sideloaded"):
                continue
            if q:
                hay = " ".join([
                    str(r.metadata.get("Package") or ""),
                    str(r.metadata.get("App Name") or ""),
                    r.verdict,
                    r.findings[0].title if r.findings else "",
                ]).lower()
                if q not in hay:
                    continue
            filtered.append(r)

        ordered = sorted(filtered, key=lambda r: (-r.risk_score, str(r.metadata.get("Package") or "")))
        self.fs_table.setRowCount(len(ordered))
        for row, r in enumerate(ordered):
            r_pkg = str(r.metadata.get("Package") or r.file_name)
            r_name = str(r.metadata.get("App Name") or "-")
            r_prov = str(r.device_context.get("installer_label") or "-")
            top_f = (
                r.signature_matches[0].name
                if r.signature_matches
                else (r.findings[0].title if r.findings else "No static threats")
            )
            ti_s = (
                f"{r.threat_intel.malicious_count} mal / {r.threat_intel.suspicious_count} susp"
                if r.threat_intel.enabled
                else "Offline"
            )
            c = (
                QColor("#ef4444") if r.risk_score >= 65
                else (QColor("#f97316") if r.risk_score >= 40 else (QColor("#eab308") if r.risk_score >= 20 else QColor("#22c55e")))
            )
            score_item = QTableWidgetItem(f"{r.risk_score}/100")
            score_item.setForeground(c)
            verdict_item = QTableWidgetItem(r.verdict)
            verdict_item.setForeground(c)
            pkg_item = QTableWidgetItem(r_pkg)
            pkg_item.setData(Qt.ItemDataRole.UserRole, r_pkg)

            self.fs_table.setItem(row, 0, score_item)
            self.fs_table.setItem(row, 1, verdict_item)
            self.fs_table.setItem(row, 2, pkg_item)
            self.fs_table.setItem(row, 3, QTableWidgetItem(r_name))
            self.fs_table.setItem(row, 4, QTableWidgetItem(r_prov))
            self.fs_table.setItem(row, 5, QTableWidgetItem(top_f))
            self.fs_table.setItem(row, 6, QTableWidgetItem(ti_s))

    def _on_fs_completed(self, full_report: FullDeviceScanReport) -> None:
        self._full_scan_timer.stop()
        self._last_full_scan_report = full_report
        self.fs_start_btn.setEnabled(True)
        self.fs_pick_btn.setEnabled(True)
        self.fs_stop_btn.setEnabled(False)
        self.fs_export_btn.setEnabled(True)
        color = (
            "#ef4444" if full_report.critical_count > 0
            else ("#f97316" if full_report.high_count > 0 else ("#eab308" if full_report.moderate_count > 0 else "#22c55e"))
        )
        self.fs_phase_lbl.setStyleSheet(f"color: {color}; font-weight: 800; font-size: 13px; border: none;")
        self.fs_phase_lbl.setText(f"● {full_report.overall_verdict}")

    def _on_full_scan_row_double_clicked(self, row: int, _col: int) -> None:
        item = self.fs_table.item(row, 2)
        if item is None:
            return
        pkg = item.data(Qt.ItemDataRole.UserRole) or item.text()
        rep = self._full_scan_app_reports.get(str(pkg))
        if rep is not None:
            self._populate_malware_report_views(rep)
            self.sub_tabs.setCurrentIndex(1)  # Switch to APK Static Analysis & JADX tab

    def _export_full_phone_report(self) -> None:
        if self._last_full_scan_report is None:
            return
        dev = self._last_full_scan_report.device_serial or "device"
        path, selected_filter = QFileDialog.getSaveFileName(
            self,
            "Export Full Phone Security Audit",
            f"phone_malware_audit_{dev}.html",
            "HTML Executive Report (*.html);;JSON Report (*.json)",
        )
        if not path:
            return
        if path.lower().endswith(".json") or "JSON" in selected_filter:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._last_full_scan_report.to_dict(), f, indent=2, ensure_ascii=False)
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self._last_full_scan_report.format_html())
        self._append_fs_log("OK", f"Exported Full Phone Audit report to: {path}")

    # --- Sub-tab 3: Xposed / LSPosed Hook Studio ---

    def _build_xposed_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        info = QLabel(
            "Create & deploy dynamic Xposed / LSPosed hook definitions to /data/local/tmp/xposed_hooks/ (requires Root + LSPosed)."
        )
        info.setObjectName("MutedLabel")
        l.addWidget(info)

        g = QGridLayout()
        self.xp_pkg = QLineEdit()
        self.xp_pkg.setPlaceholderText("Target package (e.g. com.example.app)")
        self.xp_cls = QLineEdit()
        self.xp_cls.setPlaceholderText("Target class (e.g. com.example.SecurityCheck)")
        self.xp_method = QLineEdit()
        self.xp_method.setPlaceholderText("Method name (e.g. isRooted)")
        self.xp_ret = QLineEdit("false")

        g.addWidget(QLabel("Package:"), 0, 0)
        g.addWidget(self.xp_pkg, 0, 1)
        g.addWidget(QLabel("Class:"), 0, 2)
        g.addWidget(self.xp_cls, 0, 3)
        g.addWidget(QLabel("Method:"), 1, 0)
        g.addWidget(self.xp_method, 1, 1)
        g.addWidget(QLabel("Return Value:"), 1, 2)
        g.addWidget(self.xp_ret, 1, 3)
        l.addLayout(g)

        btns = QHBoxLayout()
        deploy_btn = QPushButton("Deploy Hook JSON to Device (Root)")
        deploy_btn.setObjectName("PrimaryButton")
        deploy_btn.clicked.connect(self._deploy_xposed_hook)
        list_btn = QPushButton("List Deployed Hooks")
        list_btn.clicked.connect(self._list_xposed_hooks)
        clr_btn = QPushButton("Clear All Hooks")
        clr_btn.setObjectName("DangerButton")
        clr_btn.clicked.connect(self._clear_xposed_hooks)
        btns.addWidget(deploy_btn)
        btns.addWidget(list_btn)
        btns.addWidget(clr_btn)
        btns.addStretch()
        l.addLayout(btns)

        self.xp_console = OutputConsole("Xposed / LSPosed Log")
        l.addWidget(self.xp_console, 1)
        return w

    def _deploy_xposed_hook(self) -> None:
        if not self.dm.current_device:
            return
        import json
        pkg = self.xp_pkg.text().strip()
        if not pkg:
            return
        if not is_valid_package_name(pkg):
            CopyableMessageBox.warn(
                self, "Invalid Package Name",
                "Package name may only contain letters, digits, '.', '_' and '-'."
            )
            return
        payload = json.dumps({
            "package": pkg,
            "class": self.xp_cls.text().strip(),
            "method": self.xp_method.text().strip(),
            "return_value": self.xp_ret.text().strip(),
        }, indent=2)
        remote_file = f"/data/local/tmp/xposed_hooks/{pkg}.json"
        cmd = (
            f"mkdir -p /data/local/tmp/xposed_hooks && "
            f"printf '%s' {shell_quote(payload)} > {shell_quote(remote_file)} && "
            f"chmod 644 {shell_quote(remote_file)}"
        )
        run_async(
            self.dm.execute_shell,
            cmd,
            True,
            on_finished=lambda r: self.xp_console.append_line(f"Deployed hook for {pkg} (rc={r[0]}) {r[1]}"),
        )

    def _list_xposed_hooks(self) -> None:
        if not self.dm.current_device:
            return
        run_async(
            self.dm.execute_shell,
            "ls -la /data/local/tmp/xposed_hooks 2>/dev/null || echo 'No hooks deployed.'",
            True,
            on_finished=lambda r: self.xp_console.append_line(r[1]),
        )

    def _clear_xposed_hooks(self) -> None:
        if not self.dm.current_device:
            return
        run_async(
            self.dm.execute_shell,
            "rm -rf /data/local/tmp/xposed_hooks/* && echo 'Cleared all hooks.'",
            True,
            on_finished=lambda r: self.xp_console.append_line(r[1]),
        )

    # --- Sub-tab 4: App Data & SQLite / SharedPrefs Inspector (Root) ---

    def _build_app_data_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)

        top = QHBoxLayout()
        self.ad_pkg_edit = QLineEdit()
        self.ad_pkg_edit.setPlaceholderText("Target package name (e.g. com.example.app)")
        self.ad_pkg_edit.returnPressed.connect(self._scan_app_data)
        scan_btn = QPushButton("List SharedPrefs & SQLite DBs (Root)")
        scan_btn.setObjectName("PrimaryButton")
        scan_btn.clicked.connect(self._scan_app_data)
        top.addWidget(QLabel("Package:"))
        top.addWidget(self.ad_pkg_edit, 1)
        top.addWidget(scan_btn)
        l.addLayout(top)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.ad_tree = QTreeWidget()
        self.ad_tree.setHeaderLabels(["App Data Files (/data/data/<pkg>)"])
        self.ad_tree.itemClicked.connect(self._on_app_data_item_clicked)
        splitter.addWidget(self.ad_tree)

        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(6, 0, 0, 0)

        sql_bar = QHBoxLayout()
        self.ad_table_combo = QComboBox()
        self.ad_table_combo.currentTextChanged.connect(self._load_sqlite_table)
        self.ad_sql_edit = QLineEdit()
        self.ad_sql_edit.setPlaceholderText("Read-only SQL query (e.g. SELECT * FROM table LIMIT 100)")
        self.ad_sql_edit.returnPressed.connect(self._run_sqlite_query)
        sql_run_btn = QPushButton("Run SQL")
        sql_run_btn.clicked.connect(self._run_sqlite_query)
        sql_bar.addWidget(QLabel("SQLite Table:"))
        sql_bar.addWidget(self.ad_table_combo)
        sql_bar.addWidget(self.ad_sql_edit, 1)
        sql_bar.addWidget(sql_run_btn)
        rl.addLayout(sql_bar)

        self.ad_table = QTableWidget()
        self.ad_table.setAlternatingRowColors(True)
        rl.addWidget(self.ad_table, 2)

        self.ad_text = QPlainTextEdit()
        self.ad_text.setObjectName("Terminal")
        self.ad_text.setReadOnly(True)
        self.ad_text.setPlaceholderText("SharedPreferences XML content or status messages appear here...")
        rl.addWidget(self.ad_text, 2)

        splitter.addWidget(right)
        splitter.setSizes([320, 760])
        l.addWidget(splitter, 1)
        return w

    def _scan_app_data(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect a rooted ADB device first.")
            return
        pkg = self.ad_pkg_edit.text().strip()
        if not pkg or not is_valid_package_name(pkg):
            CopyableMessageBox.warn(self, "Invalid Package", "Enter a valid Android package name.")
            return
        self.ad_text.setPlainText(f"Scanning /data/user/0/{pkg} ...")
        qbase = shell_quote(f"/data/user/0/{pkg}")
        qbase_legacy = shell_quote(f"/data/data/{pkg}")
        cmd = (
            f"BASE={qbase}; [ -d \"$BASE\" ] || BASE={qbase_legacy}; "
            f"[ -d \"$BASE\" ] || {{ echo '---MISSING---'; exit 0; }}; "
            f"echo \"---BASE---$BASE\"; "
            f"echo ---PREFS---; ls -1 \"$BASE/shared_prefs\" 2>/dev/null || true; "
            f"echo ---DBS---; ls -1 \"$BASE/databases\" 2>/dev/null || true"
        )
        run_async(
            self.dm.execute_shell,
            cmd,
            True,
            on_finished=lambda r: self._populate_app_data(pkg, r),
            on_error=lambda e: self.ad_text.setPlainText(f"Error: {e}"),
        )

    def _populate_app_data(self, pkg: str, res: tuple[int, str]) -> None:
        rc, out = res
        self.ad_tree.clear()
        if rc != 0:
            self.ad_text.setPlainText(f"Root scan failed (rc={rc}):\n{out}")
            return
        if "---MISSING---" in out:
            self.ad_text.setPlainText(
                f"App data directory not found for '{pkg}' (/data/user/0/{pkg}).\n"
                "Verify the package name is installed and that Root (su) permission was granted."
            )
            return
        base_dir = f"/data/user/0/{pkg}"
        prefs_root = QTreeWidgetItem(["SharedPreferences (XML)"])
        dbs_root = QTreeWidgetItem(["SQLite Databases"])
        section = ""
        p_count = d_count = 0
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("---BASE---"):
                base_dir = s[len("---BASE---"):].strip() or base_dir
                continue
            if s == "---PREFS---":
                section = "prefs"
                continue
            if s == "---DBS---":
                section = "dbs"
                continue
            if not s:
                continue
            if section == "prefs" and s.endswith(".xml"):
                it = QTreeWidgetItem([s])
                it.setData(0, Qt.ItemDataRole.UserRole, ("xml", f"{base_dir}/shared_prefs/{s}"))
                prefs_root.addChild(it)
                p_count += 1
            elif section == "dbs" and not s.endswith(("-journal", "-wal", "-shm")):
                it = QTreeWidgetItem([s])
                it.setData(0, Qt.ItemDataRole.UserRole, ("db", f"{base_dir}/databases/{s}"))
                dbs_root.addChild(it)
                d_count += 1
        self.ad_tree.addTopLevelItem(prefs_root)
        self.ad_tree.addTopLevelItem(dbs_root)
        prefs_root.setExpanded(True)
        dbs_root.setExpanded(True)
        self.ad_text.setPlainText(f"Found {p_count} SharedPreferences XML(s) and {d_count} database file(s) in {base_dir}.")

    def _on_app_data_item_clicked(self, item: QTreeWidgetItem) -> None:
        meta = item.data(0, Qt.ItemDataRole.UserRole)
        if not meta:
            return
        kind, remote_path = meta
        if kind == "xml":
            self.ad_text.setPlainText(f"Reading {remote_path}...")
            run_async(
                self.dm.execute_shell,
                f"cat {shell_quote(remote_path)}",
                True,
                on_finished=lambda r: self.ad_text.setPlainText(r[1] if r[0] == 0 else f"Read error: {r[1]}"),
            )
        elif kind == "db":
            self._pull_and_open_sqlite(remote_path)

    def _pull_and_open_sqlite(self, remote_path: str) -> None:
        self.ad_text.setPlainText(f"Pulling SQLite DB {remote_path} (Root)...")

        def _worker() -> tuple[str, list[str]]:
            stage_base = f"/data/local/tmp/_act_db_{uuid.uuid4().hex}.db"
            fd, local_db = tempfile.mkstemp(prefix="act_sqlite_", suffix=".db")
            os.close(fd)
            # Copy main DB plus optional SQLite WAL/SHM sidecar files so uncommitted WAL data is visible
            copy_cmd = (
                f"cp {shell_quote(remote_path)} {shell_quote(stage_base)} && "
                f"chmod 644 {shell_quote(stage_base)} && "
                f"for ext in -wal -shm; do "
                f"  if [ -f {shell_quote(remote_path)}\"$ext\" ]; then "
                f"    cp {shell_quote(remote_path)}\"$ext\" {shell_quote(stage_base)}\"$ext\" && "
                f"    chmod 644 {shell_quote(stage_base)}\"$ext\"; "
                f"  fi; "
                f"done"
            )
            rc1, out1 = self.dm.execute_shell(copy_cmd, True, timeout=30)
            if rc1 != 0:
                os.remove(local_db)
                raise RuntimeError(f"Root copy failed: {out1}")
            rc2, out2 = self.dm.execute_adb_command(["pull", stage_base, local_db], timeout=60)
            # Best-effort pull of WAL/SHM sidecars if present
            for ext in ("-wal", "-shm"):
                self.dm.execute_adb_command(["pull", stage_base + ext, local_db + ext], timeout=30)
            self.dm.execute_shell(
                f"rm -f {shell_quote(stage_base)} {shell_quote(stage_base + '-wal')} {shell_quote(stage_base + '-shm')}",
                True,
                timeout=10,
            )
            if rc2 != 0:
                for ext in ("", "-wal", "-shm"):
                    if os.path.exists(local_db + ext):
                        os.remove(local_db + ext)
                raise RuntimeError(f"adb pull failed: {out2}")

            conn = sqlite3.connect(f"file:{local_db}?mode=ro", uri=True)
            try:
                cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;")
                tables = [row[0] for row in cur.fetchall()]
            finally:
                conn.close()
            return local_db, tables

        def _done(res: tuple[str, list[str]]) -> None:
            local_db, tables = res
            self._cleanup_local_db()
            self._local_db_path = local_db
            self.ad_table_combo.blockSignals(True)
            self.ad_table_combo.clear()
            self.ad_table_combo.addItems(tables)
            self.ad_table_combo.blockSignals(False)
            self.ad_text.setPlainText(f"Opened SQLite DB ({len(tables)} tables): {', '.join(tables) or '(empty)'}")
            if tables:
                self._load_sqlite_table(tables[0])

        run_async(_worker, on_finished=_done, on_error=lambda e: self.ad_text.setPlainText(f"[ERROR] {e}"))

    def _load_sqlite_table(self, table_name: str) -> None:
        if not table_name or not self._local_db_path:
            return
        safe_tbl = table_name.replace('"', '""')
        self.ad_sql_edit.setText(f'SELECT * FROM "{safe_tbl}" LIMIT 200;')
        self._run_sqlite_query()

    def _run_sqlite_query(self) -> None:
        if not self._local_db_path or not os.path.isfile(self._local_db_path):
            return
        sql = self.ad_sql_edit.text().strip()
        if not sql:
            return
        try:
            conn = sqlite3.connect(f"file:{self._local_db_path}?mode=ro", uri=True)
            try:
                cur = conn.execute(sql)
                cols = [d[0] for d in (cur.description or [])]
                rows = cur.fetchall()
            finally:
                conn.close()
            self.ad_table.clear()
            self.ad_table.setColumnCount(len(cols))
            self.ad_table.setRowCount(len(rows))
            self.ad_table.setHorizontalHeaderLabels(cols)
            for r_idx, row in enumerate(rows):
                for c_idx, val in enumerate(row):
                    self.ad_table.setItem(r_idx, c_idx, QTableWidgetItem("" if val is None else str(val)))
            self.ad_table.resizeColumnsToContents()
            self.ad_text.setPlainText(f"Query returned {len(rows)} row(s).")
        except Exception as exc:
            self.ad_text.setPlainText(f"SQLite error: {exc}")

    # --- Sub-tab 5: MitM / System CA Certificate Assistant ---

    def _build_mitm_ca_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)

        info = QLabel(
            "Convert Burp Suite / mitmproxy CA certificates (.der / .pem / .crt) to Android <hash>.0 format "
            "and install into the System Trust Store (supports Android 14+ APEX Conscrypt & legacy /system)."
        )
        info.setObjectName("MutedLabel")
        info.setWordWrap(True)
        l.addWidget(info)

        row = QHBoxLayout()
        self.mitm_cert_edit = QLineEdit()
        self.mitm_cert_edit.setPlaceholderText("Select Burp / mitmproxy CA certificate (.der, .pem, .crt, .cer)...")
        browse = QPushButton("Browse Cert")
        browse.clicked.connect(self._browse_mitm_cert)
        inspect_btn = QPushButton("Inspect & Convert (<hash>.0)")
        inspect_btn.setObjectName("PrimaryButton")
        inspect_btn.clicked.connect(self._inspect_mitm_cert)
        row.addWidget(self.mitm_cert_edit, 1)
        row.addWidget(browse)
        row.addWidget(inspect_btn)
        l.addLayout(row)

        btns = QHBoxLayout()
        live_btn = QPushButton("Live Inject into System Store (Root, No Reboot)")
        live_btn.setObjectName("SuccessButton")
        live_btn.clicked.connect(self._install_mitm_live)
        mod_btn = QPushButton("Install Persistent Magisk/KSU CA Module (Root)")
        mod_btn.setObjectName("PrimaryButton")
        mod_btn.clicked.connect(self._install_mitm_module)
        list_btn = QPushButton("List System CA Certs")
        list_btn.clicked.connect(self._list_system_certs)
        for b in (live_btn, mod_btn, list_btn):
            btns.addWidget(b)
        btns.addStretch()
        l.addLayout(btns)

        self.mitm_console = OutputConsole("MitM / CA Assistant Output")
        l.addWidget(self.mitm_console, 1)
        return w

    def _browse_mitm_cert(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select CA Certificate", "", "Certificates (*.pem *.crt *.cer *.der);;All Files (*)"
        )
        if path:
            self.mitm_cert_edit.setText(path)
            self._inspect_mitm_cert()

    @staticmethod
    def convert_cert_to_android_pem(cert_path: str) -> tuple[str, bytes, str]:
        """Convert PEM or DER certificate via openssl into (hash_filename, pem_bytes, summary)."""
        openssl = shutil.which("openssl")
        if not openssl:
            raise RuntimeError("'openssl' CLI not found in PATH. Install openssl to convert certificates.")
        with open(cert_path, "rb") as f:
            raw = f.read()
        inform = "PEM" if b"-----BEGIN CERTIFICATE-----" in raw else "DER"

        rc_h, out_h, err_h = run_subprocess(
            [openssl, "x509", "-inform", inform, "-subject_hash_old", "-noout", "-in", cert_path], timeout=10
        )
        if rc_h != 0 or not out_h.strip():
            raise RuntimeError(f"openssl hash failed: {err_h or out_h}")
        cert_hash = out_h.strip().splitlines()[0].strip()

        rc_p, out_p, err_p = run_subprocess(
            [openssl, "x509", "-inform", inform, "-in", cert_path, "-outform", "PEM"], timeout=10
        )
        if rc_p != 0 or "BEGIN CERTIFICATE" not in out_p:
            raise RuntimeError(f"openssl PEM conversion failed: {err_p or out_p}")

        rc_i, out_i, _ = run_subprocess(
            [openssl, "x509", "-inform", inform, "-subject", "-issuer", "-dates", "-noout", "-in", cert_path], timeout=10
        )
        return f"{cert_hash}.0", out_p.encode("utf-8"), out_i.strip()

    def _inspect_mitm_cert(self) -> None:
        path = self.mitm_cert_edit.text().strip()
        if not path or not os.path.isfile(path):
            CopyableMessageBox.warn(self, "Invalid Certificate", "Select a valid certificate file first.")
            return
        try:
            fname, pem_bytes, summary = self.convert_cert_to_android_pem(path)
            self._mitm_cert_hash = fname
            self._mitm_cert_pem = pem_bytes
            self.mitm_console.set_text(
                f"Converted successfully!\n"
                f"Android System Filename: {fname}\n"
                f"{summary}\n"
            )
        except Exception as exc:
            self.mitm_console.append_line(f"[ERROR] {exc}")

    def _install_mitm_live(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect a rooted ADB device first.")
            return
        if not self._mitm_cert_pem or not self._mitm_cert_hash:
            self._inspect_mitm_cert()
            if not self._mitm_cert_pem:
                return
        fname = self._mitm_cert_hash
        pem_bytes = self._mitm_cert_pem
        self.mitm_console.append_line(f"Live-injecting {fname} into Android System Trust Store...")

        def _worker() -> tuple[int, str]:
            fd, tmp_local = tempfile.mkstemp(prefix="act_ca_", suffix=".0")
            with os.fdopen(fd, "wb") as f:
                f.write(pem_bytes)
            remote_tmp = f"/data/local/tmp/{fname}"
            try:
                rc_p, out_p = self.dm.execute_adb_command(["push", tmp_local, remote_tmp], timeout=30)
                if rc_p != 0:
                    return rc_p, out_p
                script = (
                    "if [ -d /apex/com.android.conscrypt/cacerts ]; then "
                    "  TARGET=/apex/com.android.conscrypt/cacerts; APEX=1; "
                    "else "
                    "  TARGET=/system/etc/security/cacerts; APEX=0; "
                    "fi; "
                    "TMPDIR=/data/local/tmp/act_cacerts_stage; "
                    "rm -rf $TMPDIR && mkdir -p $TMPDIR && "
                    "cp -f $TARGET/* $TMPDIR/ && "
                    f"cp -f {shell_quote(remote_tmp)} $TMPDIR/{shell_quote(fname)} && "
                    "mount -t tmpfs tmpfs $TARGET && "
                    "cp -f $TMPDIR/* $TARGET/ && "
                    "chown root:root $TARGET/* && chmod 644 $TARGET/* && "
                    "chcon u:object_r:system_file:s0 $TARGET/* 2>/dev/null || true; "
                    "if [ \"$APEX\" = \"1\" ] && command -v nsenter >/dev/null 2>&1; then "
                    "  for ZPID in $(pidof zygote zygote64 2>/dev/null); do "
                    "    nsenter --mount=/proc/$ZPID/ns/mnt -- mount --bind $TARGET $TARGET 2>/dev/null || true; "
                    "  done; "
                    "fi; "
                    f"rm -rf $TMPDIR {shell_quote(remote_tmp)}; "
                    f"echo \"Injected {fname} into $TARGET (total $(ls -1 $TARGET | wc -l) certs, apex_nsenter=$APEX)\""
                )
                return self.dm.execute_shell(script, True, timeout=30)
            finally:
                if os.path.exists(tmp_local):
                    try:
                        os.remove(tmp_local)
                    except OSError:
                        pass

        run_async(
            _worker,
            on_finished=lambda r: self.mitm_console.append_line(r[1] or f"Done (rc={r[0]})"),
            on_error=lambda e: self.mitm_console.append_line(f"[ERROR] {e}"),
        )

    def _install_mitm_module(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect a rooted ADB device first.")
            return
        if not self._mitm_cert_pem or not self._mitm_cert_hash:
            self._inspect_mitm_cert()
            if not self._mitm_cert_pem:
                return
        fname = self._mitm_cert_hash
        pem_bytes = self._mitm_cert_pem
        self.mitm_console.append_line(f"Building & installing persistent System CA Magisk/KSU module for {fname}...")

        def _worker() -> tuple[int, str]:
            from act.tabs.root_rom_tab import RootRomTab

            mod_id = f"act_mitm_ca_{fname.split('.')[0]}"
            post_fs = (
                "#!/system/bin/sh\n"
                "MODDIR=${0%/*}\n"
                "if [ -d /apex/com.android.conscrypt/cacerts ]; then\n"
                "  TMP=/data/local/tmp/act_apex_ca\n"
                "  rm -rf $TMP && mkdir -p $TMP\n"
                "  cp -f /apex/com.android.conscrypt/cacerts/* $TMP/\n"
                "  cp -f $MODDIR/system/etc/security/cacerts/* $TMP/\n"
                "  mount -t tmpfs tmpfs /apex/com.android.conscrypt/cacerts\n"
                "  cp -f $TMP/* /apex/com.android.conscrypt/cacerts/\n"
                "  chown root:root /apex/com.android.conscrypt/cacerts/*\n"
                "  chmod 644 /apex/com.android.conscrypt/cacerts/*\n"
                "  chcon u:object_r:system_file:s0 /apex/com.android.conscrypt/cacerts/* 2>/dev/null || true\n"
                "  rm -rf $TMP\n"
                "fi\n"
            ).encode("utf-8")

            tmp_zip = os.path.join(tempfile.gettempdir(), f"{mod_id}.zip")
            remote_zip = f"/data/local/tmp/{mod_id}.zip"
            try:
                RootRomTab.build_systemless_module_zip(
                    tmp_zip,
                    mod_id=mod_id,
                    name=f"ACT MitM System CA ({fname})",
                    version="1.0.0",
                    author="ACT",
                    system_prop_text="",
                    extra_files={
                        f"system/etc/security/cacerts/{fname}": pem_bytes,
                        "post-fs-data.sh": post_fs,
                    },
                )
                rc_p, out_p = self.dm.execute_adb_command(["push", tmp_zip, remote_zip], timeout=60)
                if rc_p != 0:
                    return rc_p, out_p
                cmd = (
                    f"if command -v ksud >/dev/null 2>&1; then ksud module install {shell_quote(remote_zip)}; "
                    f"elif command -v apd >/dev/null 2>&1; then apd module install {shell_quote(remote_zip)}; "
                    f"else magisk --install-module {shell_quote(remote_zip)}; fi; rm -f {shell_quote(remote_zip)}"
                )
                return self.dm.execute_shell(cmd, True, timeout=120)
            finally:
                if os.path.exists(tmp_zip):
                    try:
                        os.remove(tmp_zip)
                    except OSError:
                        pass

        run_async(
            _worker,
            on_finished=lambda r: self.mitm_console.append_line(r[1] or f"Module install rc={r[0]} (reboot to apply)"),
            on_error=lambda e: self.mitm_console.append_line(f"[ERROR] {e}"),
        )

    def _list_system_certs(self) -> None:
        if not self.dm.current_device:
            return
        cmd = (
            "if [ -d /apex/com.android.conscrypt/cacerts ]; then "
            "  echo 'Store: /apex/com.android.conscrypt/cacerts'; ls -la /apex/com.android.conscrypt/cacerts | tail -n 25; "
            "else "
            "  echo 'Store: /system/etc/security/cacerts'; ls -la /system/etc/security/cacerts | tail -n 25; "
            "fi"
        )
        run_async(
            self.dm.execute_shell,
            cmd,
            True,
            on_finished=lambda r: self.mitm_console.append_line(r[1]),
        )

    # --- Sub-tab 6: Live Frida CodeShare Repository Browser ---

    def _on_sub_tab_changed(self, idx: int) -> None:
        if self.sub_tabs.widget(idx) is self._codeshare_tab and not self._cs_loaded:
            self._cs_load_browse(1)

    def _build_codeshare_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(10, 10, 10, 10)
        l.setSpacing(8)

        top = QHBoxLayout()
        self.cs_search_input = QLineEdit()
        self.cs_search_input.setPlaceholderText(
            "Search codeshare.frida.re (e.g. android, ssl, root, okhttp, crypto, bypass)..."
        )
        self.cs_search_input.returnPressed.connect(self._cs_search)
        self.cs_search_btn = QPushButton("Search")
        self.cs_search_btn.setObjectName("PrimaryButton")
        self.cs_search_btn.clicked.connect(self._cs_search)
        self.cs_popular_btn = QPushButton("Browse Popular")
        self.cs_popular_btn.clicked.connect(lambda: self._cs_load_browse(1))
        self.cs_prev_btn = QPushButton("< Prev")
        self.cs_prev_btn.setEnabled(False)
        self.cs_prev_btn.clicked.connect(self._cs_prev_page)
        self.cs_page_lbl = QLabel("Page 1 / 1")
        self.cs_next_btn = QPushButton("Next >")
        self.cs_next_btn.setEnabled(False)
        self.cs_next_btn.clicked.connect(self._cs_next_page)
        ext_btn = QPushButton("Web")
        ext_btn.setToolTip("Open https://codeshare.frida.re/browse in external browser")
        ext_btn.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl("https://codeshare.frida.re/browse"))
        )

        top.addWidget(self.cs_search_input, 1)
        top.addWidget(self.cs_search_btn)
        top.addWidget(self.cs_popular_btn)
        top.addWidget(self.cs_prev_btn)
        top.addWidget(self.cs_page_lbl)
        top.addWidget(self.cs_next_btn)
        top.addWidget(ext_btn)
        l.addLayout(top)

        self.cs_status_lbl = QLabel("Click 'Browse Popular' or search to load scripts from codeshare.frida.re.")
        self.cs_status_lbl.setObjectName("MutedText")
        l.addWidget(self.cs_status_lbl)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.cs_table = QTableWidget(0, 5)
        self.cs_table.setHorizontalHeaderLabels(["Project", "Author", "Likes", "Views", "Description"])
        self.cs_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.cs_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.cs_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.cs_table.verticalHeader().setVisible(False)
        self.cs_table.horizontalHeader().setStretchLastSection(True)
        self.cs_table.setColumnWidth(0, 230)
        self.cs_table.setColumnWidth(1, 110)
        self.cs_table.setColumnWidth(2, 55)
        self.cs_table.setColumnWidth(3, 65)
        self.cs_table.itemSelectionChanged.connect(self._cs_on_row_selected)
        self.cs_table.cellDoubleClicked.connect(lambda _r, _c: self._cs_send_to_frida(append=False, run_now=False))
        splitter.addWidget(self.cs_table)

        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(6, 0, 0, 0)
        rl.setSpacing(6)

        self.cs_preview_title = QLabel("Select a CodeShare script to preview its source code on demand.")
        self.cs_preview_title.setWordWrap(True)
        rl.addWidget(self.cs_preview_title)

        self.cs_preview_edit = QPlainTextEdit()
        self.cs_preview_edit.setObjectName("Terminal")
        self.cs_preview_edit.setReadOnly(True)
        self.cs_preview_edit.setPlaceholderText("// Source code preview will appear here...")
        rl.addWidget(self.cs_preview_edit, 1)

        act_row = QHBoxLayout()
        self.cs_load_btn = QPushButton("Load into Frida Studio")
        self.cs_load_btn.setObjectName("PrimaryButton")
        self.cs_load_btn.setEnabled(False)
        self.cs_load_btn.clicked.connect(lambda: self._cs_send_to_frida(append=False, run_now=False))
        self.cs_append_studio_btn = QPushButton("+ Append to Frida Studio")
        self.cs_append_studio_btn.setEnabled(False)
        self.cs_append_studio_btn.clicked.connect(lambda: self._cs_send_to_frida(append=True, run_now=False))
        self.cs_run_studio_btn = QPushButton("Run --codeshare")
        self.cs_run_studio_btn.setObjectName("SuccessButton")
        self.cs_run_studio_btn.setEnabled(False)
        self.cs_run_studio_btn.clicked.connect(lambda: self._cs_send_to_frida(append=False, run_now=True))
        for b in (self.cs_load_btn, self.cs_append_studio_btn, self.cs_run_studio_btn):
            act_row.addWidget(b)
        act_row.addStretch()
        rl.addLayout(act_row)

        splitter.addWidget(right)
        splitter.setSizes([560, 460])
        l.addWidget(splitter, 1)
        return w

    @staticmethod
    def _parse_codeshare_listing(body: str) -> tuple[list[tuple[str, str, str, str, str, str]], int]:
        items: list[tuple[str, str, str, str, str, str]] = []
        for block in re.findall(r"<article>(.*?)</article>", body, re.S):
            m_link = re.search(
                r'<h2>\s*<a[^>]+href=["\']https?://codeshare\.frida\.re/@([^/"\']+)/([^/"\']+)/?["\'][^>]*>(.*?)</a>\s*</h2>',
                block,
                re.S,
            )
            if not m_link:
                continue
            owner, slug_part, raw_title = m_link.group(1), m_link.group(2), m_link.group(3)
            title = html.unescape(re.sub(r"<[^>]+>", "", raw_title)).strip()
            m_stats = re.search(
                r"fa-thumbs-o-up[^>]*></i>\s*([^|<]+)\|\s*<i[^>]*fa-eye[^>]*></i>\s*([^<\s]+)",
                block,
                re.S,
            )
            likes = m_stats.group(1).strip() if m_stats else ""
            views = m_stats.group(2).strip() if m_stats else ""
            m_desc = re.search(r"<p>(.*?)</p>", block, re.S)
            desc = html.unescape(re.sub(r"<[^>]+>", "", m_desc.group(1))).strip() if m_desc else ""
            items.append((f"{owner}/{slug_part}", title, f"@{owner}", likes, views, desc))
        pages = [int(p) for p in re.findall(r"\?page=(\d+)", body)]
        max_page = max(pages) if pages else 1
        return items, max_page

    def _cs_set_busy(self, busy: bool, status: str = "") -> None:
        self.cs_search_btn.setEnabled(not busy)
        self.cs_popular_btn.setEnabled(not busy)
        if busy:
            self.cs_prev_btn.setEnabled(False)
            self.cs_next_btn.setEnabled(False)
        if status:
            self.cs_status_lbl.setText(status)

    def _cs_load_browse(self, page: int = 1) -> None:
        page = max(1, page)
        self._cs_loaded = True
        self._cs_set_busy(True, f"Loading codeshare.frida.re/browse?page={page} ...")

        def _worker():
            r = requests.get("https://codeshare.frida.re/browse", params={"page": page}, timeout=20)
            r.raise_for_status()
            items, max_page = self._parse_codeshare_listing(r.text)
            return page, max(max_page, page), items

        def _done(res) -> None:
            pg, max_pg, items = res
            self._cs_page = pg
            self._cs_max_page = max_pg
            self._cs_populate_table(items, f"Popular CodeShare scripts — Page {pg} / {max_pg} ({len(items)} shown)")
            self._cs_set_busy(False)
            self.cs_page_lbl.setText(f"Page {pg} / {max_pg}")
            self.cs_prev_btn.setEnabled(pg > 1)
            self.cs_next_btn.setEnabled(pg < max_pg)

        def _err(err: str) -> None:
            self._cs_set_busy(False, f"[ERROR] Could not load CodeShare browse page: {err}")

        run_async(_worker, on_finished=_done, on_error=_err)

    def _cs_search(self) -> None:
        q = self.cs_search_input.text().strip()
        if not q:
            self._cs_load_browse(1)
            return
        self._cs_loaded = True
        self._cs_set_busy(True, f"Searching codeshare.frida.re for '{q}' ...")

        def _worker():
            r = requests.get("https://codeshare.frida.re/search/", params={"query": q}, timeout=20)
            r.raise_for_status()
            items, _ = self._parse_codeshare_listing(r.text)
            return items

        def _done(items) -> None:
            self._cs_page = 1
            self._cs_max_page = 1
            self._cs_populate_table(items, f"Search results for '{q}': {len(items)} project(s)")
            self._cs_set_busy(False)
            self.cs_page_lbl.setText("Search")
            self.cs_prev_btn.setEnabled(False)
            self.cs_next_btn.setEnabled(False)

        def _err(err: str) -> None:
            self._cs_set_busy(False, f"[ERROR] CodeShare search failed: {err}")

        run_async(_worker, on_finished=_done, on_error=_err)

    def _cs_prev_page(self) -> None:
        if self._cs_page > 1:
            self._cs_load_browse(self._cs_page - 1)

    def _cs_next_page(self) -> None:
        if self._cs_page < self._cs_max_page:
            self._cs_load_browse(self._cs_page + 1)

    def _cs_populate_table(self, items: list[tuple[str, str, str, str, str, str]], status: str) -> None:
        self._cs_items = items
        self.cs_table.setRowCount(0)
        for row, (slug, title, author, likes, views, desc) in enumerate(items):
            self.cs_table.insertRow(row)
            title_item = QTableWidgetItem(title)
            title_item.setToolTip(slug)
            self.cs_table.setItem(row, 0, title_item)
            self.cs_table.setItem(row, 1, QTableWidgetItem(author))
            self.cs_table.setItem(row, 2, QTableWidgetItem(likes))
            self.cs_table.setItem(row, 3, QTableWidgetItem(views))
            self.cs_table.setItem(row, 4, QTableWidgetItem(desc))
        self.cs_status_lbl.setText(status)

    def _cs_on_row_selected(self) -> None:
        row = self.cs_table.currentRow()
        if row < 0 or row >= len(self._cs_items):
            return
        slug, title, author, likes, views, desc = self._cs_items[row]
        self._cs_selected_slug = slug
        self.cs_preview_title.setText(
            f"<b>{html.escape(title)}</b> ({html.escape(slug)}) — {html.escape(author)} | 👍 {html.escape(likes)} | 👁 {html.escape(views)}"
        )
        self.cs_run_studio_btn.setEnabled(True)

        if slug in self._cs_cache:
            self._cs_selected_source = self._cs_cache[slug]
            self.cs_preview_edit.setPlainText(self._cs_selected_source)
            self.cs_load_btn.setEnabled(True)
            self.cs_append_studio_btn.setEnabled(True)
            return

        self._cs_selected_source = ""
        self.cs_load_btn.setEnabled(False)
        self.cs_append_studio_btn.setEnabled(False)
        self.cs_preview_edit.setPlainText(f"// Fetching source for {slug} ...")

        def _worker() -> str:
            r = requests.get(f"https://codeshare.frida.re/api/project/{slug}/", timeout=20)
            r.raise_for_status()
            data = r.json()
            src = data.get("source") or ""
            header = (
                f"// Frida CodeShare: {title}\n"
                f"// https://codeshare.frida.re/@{slug}/ (likes: {likes})\n"
            )
            return header + src

        def _done(script: str) -> None:
            self._cs_cache[slug] = script
            if self._cs_selected_slug != slug:
                return
            self._cs_selected_source = script
            self.cs_preview_edit.setPlainText(script)
            self.cs_load_btn.setEnabled(True)
            self.cs_append_studio_btn.setEnabled(True)

        def _err(err: str) -> None:
            if self._cs_selected_slug == slug:
                self.cs_preview_edit.setPlainText(f"// Failed to load source for {slug}: {err}")

        run_async(_worker, on_finished=_done, on_error=_err)

    def _cs_send_to_frida(self, append: bool = False, run_now: bool = False) -> None:
        slug = self._cs_selected_slug
        if not slug:
            return
        if run_now:
            self.sub_tabs.setCurrentIndex(0)
            self._run_frida_codeshare(slug)
            return
        src = self._cs_selected_source
        if not src:
            return
        if append:
            existing = self.frida_editor.toPlainText().rstrip()
            self.frida_editor.setPlainText(f"{existing}\n\n{src}" if existing else src)
            self.frida_console.append_line(f"[OK] Appended CodeShare '{slug}' into Frida Studio.")
        else:
            self.frida_editor.setPlainText(src)
            self.frida_console.append_line(f"[OK] Loaded CodeShare '{slug}' into Frida Studio.")
        self.sub_tabs.setCurrentIndex(0)
