"""Automation & Macro Engine with Live Streaming, Variables, File/APK Directives & Multi-Device Parallel Runner."""

from __future__ import annotations

import json
import os
import re
import shlex
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import run_async, shell_quote, split_cli_args
from act.core.device_manager import DeviceManager
from act.ui.widgets import OutputConsole

_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


MACRO_TEMPLATES: dict[str, str] = {
    "Performance & Snappiness Boost": (
        "# Set 0.5x animations & stay awake on USB\n"
        "set: SCALE=0.5\n"
        "shell: settings put global window_animation_scale $SCALE\n"
        "shell: settings put global transition_animation_scale $SCALE\n"
        "shell: settings put global animator_duration_scale $SCALE\n"
        "shell: svc power stayon usb\n"
    ),
    "Pentest / Burp + Frida Prep": (
        "# Forward Frida & Reverse Burp 8080 + Set Global Proxy\n"
        "set: PROXY_PORT=8080\n"
        "adb: forward tcp:27042 tcp:27042\n"
        "adb: reverse tcp:$PROXY_PORT tcp:$PROXY_PORT\n"
        "shell: settings put global http_proxy 127.0.0.1:$PROXY_PORT\n"
    ),
    "Device Security & Telemetry Audit": (
        "# Collect key security & build telemetry + screenshot\n"
        "shell: getprop ro.product.model\n"
        "shell: getprop ro.build.version.security_patch\n"
        "shell: getenforce\n"
        "shell: getprop ro.boot.verifiedbootstate\n"
        "screenshot: audit_${DEVICE}_${TIMESTAMP}.png\n"
    ),
    "Wake & Unlock Screen": (
        "key: 224\n"
        "sleep: 0.5\n"
        "shell: input swipe 500 1800 500 600 200\n"
    ),
}


def expand_macro_vars(text: str, variables: dict[str, str]) -> str:
    """Replace $VAR and ${VAR} references with values from variables."""
    def _repl(match: re.Match) -> str:
        name = match.group(1) or match.group(2)
        return variables.get(name, match.group(0))
    return _VAR_RE.sub(_repl, text)


class MacroTab(QWidget):
    """Multi-step ADB/Shell/Root Automation Engine with live streaming & multi-device parallelism."""

    def __init__(self, device_manager: DeviceManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._cancel_event = threading.Event()
        self._running = False
        self._init_ui()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        hdr = QHBoxLayout()
        title = QLabel("Automation Macros & Multi-Device Batch Runner")
        title.setObjectName("SectionTitle")
        hdr.addWidget(title)
        hdr.addStretch()

        self.template_combo = QComboBox()
        self.template_combo.addItem("Load Template...")
        self.template_combo.addItems(list(MACRO_TEMPLATES.keys()))
        self.template_combo.currentTextChanged.connect(self._load_template)

        load_btn = QPushButton("Load File")
        load_btn.clicked.connect(self._load_file)
        save_btn = QPushButton("Save File")
        save_btn.clicked.connect(self._save_file)
        hdr.addWidget(self.template_combo)
        hdr.addWidget(load_btn)
        hdr.addWidget(save_btn)
        layout.addLayout(hdr)

        hint = QLabel(
            "Directives:  set: K=V  |  shell: <cmd>  |  root: <cmd>  |  adb: <args>  |  key: <code>  |  "
            "sleep: <sec>  |  push: <local> <remote>  |  pull: <remote> <local>  |  screenshot: <file.png>  |  install: <file.apk>  "
            "(Vars: $DEVICE, $TIMESTAMP, $K)"
        )
        hint.setObjectName("MutedLabel")
        hint.setWordWrap(True)
        layout.addWidget(hint)

        self.editor = QPlainTextEdit()
        self.editor.setObjectName("Terminal")
        self.editor.setPlainText(MACRO_TEMPLATES["Performance & Snappiness Boost"])
        layout.addWidget(self.editor, 1)

        run_row = QHBoxLayout()
        self.all_devices_cb = QCheckBox("Run on ALL Connected ADB Devices in Parallel")
        self.run_btn = QPushButton("Execute Macro")
        self.run_btn.setObjectName("PrimaryButton")
        self.run_btn.clicked.connect(self._run_macro)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setObjectName("DangerButton")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._cancel_macro)
        run_row.addWidget(self.all_devices_cb)
        run_row.addStretch()
        run_row.addWidget(self.run_btn)
        run_row.addWidget(self.stop_btn)
        layout.addLayout(run_row)

        self.console = OutputConsole("Macro Execution Output (Live)")
        layout.addWidget(self.console, 1)

    def append_step(self, step: str) -> None:
        """Append a macro step programmatically (e.g. from Layout Inspector)."""
        existing = self.editor.toPlainText().rstrip()
        self.editor.setPlainText(f"{existing}\n{step}\n" if existing else f"{step}\n")

    def _load_template(self, name: str) -> None:
        if name in MACRO_TEMPLATES:
            self.editor.setPlainText(MACRO_TEMPLATES[name])
            self.template_combo.setCurrentIndex(0)

    def _load_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Load Macro", "", "Macro (*.actmacro *.txt *.json)")
        if not path:
            return
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        if path.endswith(".json"):
            try:
                data = json.loads(content)
                content = "\n".join(data.get("steps", []))
            except Exception:
                pass
        self.editor.setPlainText(content)

    def _save_file(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save Macro", "workflow.actmacro", "ACT Macro (*.actmacro);;Text (*.txt)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.editor.toPlainText())

    def _cancel_macro(self) -> None:
        self._cancel_event.set()
        self.console.append_line("[CANCEL] Cancellation requested — stopping after active step...")

    def _run_macro(self) -> None:
        if self._running:
            return
        steps = [
            ln.strip()
            for ln in self.editor.toPlainText().splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        if not steps:
            return

        if self.all_devices_cb.isChecked():
            targets = [d["id"] for d in self.dm.devices if d.get("type") == "adb"]
        else:
            targets = [self.dm.current_device] if self.dm.current_device else []

        if not targets:
            self.console.append_line("[ERROR] No target ADB devices connected.")
            return

        self._cancel_event.clear()
        self._running = True
        self.run_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.console.append_line(f"\n=== Running {len(steps)} step(s) on {len(targets)} device(s) ===")

        def _exec_for_device(emit_progress, dev_id: str) -> None:
            safe_dev = re.sub(r"[^A-Za-z0-9._-]", "_", dev_id)
            variables: dict[str, str] = {
                "DEVICE": safe_dev,
                "DEVICE_ID": dev_id,
                "TIMESTAMP": time.strftime("%Y%m%d_%H%M%S"),
            }
            emit_progress(0, f"[{dev_id}] Starting macro...")
            for idx, raw_step in enumerate(steps, start=1):
                if self._cancel_event.is_set():
                    emit_progress(idx, f"[{dev_id}] Cancelled at step {idx}.")
                    return
                step = expand_macro_vars(raw_step, variables)
                if ":" not in step:
                    rc, out = self.dm.execute_shell(step, device_id=dev_id)
                    emit_progress(idx, f"[{dev_id}] ({idx}/{len(steps)}) $ {step} -> rc={rc} {out}")
                    continue

                kind, payload = step.split(":", 1)
                kind = kind.strip().lower()
                payload = payload.strip()

                if kind == "set":
                    if "=" in payload:
                        k, v = payload.split("=", 1)
                        variables[k.strip()] = v.strip()
                        emit_progress(idx, f"[{dev_id}] set {k.strip()}={v.strip()}")
                    else:
                        emit_progress(idx, f"[{dev_id}] [ERROR] Invalid set syntax (expected KEY=VALUE): {payload}")
                elif kind == "sleep":
                    try:
                        secs = max(0.0, float(payload))
                    except ValueError:
                        emit_progress(idx, f"[{dev_id}] [ERROR] Invalid sleep duration: {payload!r}")
                        continue
                    emit_progress(idx, f"[{dev_id}] sleep {secs}s...")
                    # Interruptible sleep
                    self._cancel_event.wait(timeout=secs)
                elif kind == "shell":
                    rc, out = self.dm.execute_shell(payload, as_root=False, device_id=dev_id)
                    emit_progress(idx, f"[{dev_id}] ({idx}/{len(steps)}) shell: {payload} -> rc={rc} {out}")
                elif kind == "root":
                    rc, out = self.dm.execute_shell(payload, as_root=True, device_id=dev_id)
                    emit_progress(idx, f"[{dev_id}] ({idx}/{len(steps)}) root: {payload} -> rc={rc} {out}")
                elif kind == "adb":
                    rc, out = self.dm.execute_adb_command(payload, device_id=dev_id)
                    emit_progress(idx, f"[{dev_id}] ({idx}/{len(steps)}) adb: {payload} -> rc={rc} {out}")
                elif kind == "key":
                    rc, out = self.dm.execute_shell(f"input keyevent {shell_quote(payload)}", device_id=dev_id)
                    emit_progress(idx, f"[{dev_id}] ({idx}/{len(steps)}) key: {payload} -> rc={rc}")
                elif kind == "push":
                    parts = split_cli_args(payload)
                    if len(parts) < 2:
                        emit_progress(idx, f"[{dev_id}] [ERROR] push requires <local> <remote>")
                        continue
                    rc, out = self.dm.execute_adb_command(["push", parts[0], parts[1]], timeout=300, device_id=dev_id)
                    emit_progress(idx, f"[{dev_id}] ({idx}/{len(steps)}) push {parts[0]} -> {parts[1]} (rc={rc}) {out}")
                elif kind == "pull":
                    parts = split_cli_args(payload)
                    if len(parts) < 2:
                        emit_progress(idx, f"[{dev_id}] [ERROR] pull requires <remote> <local>")
                        continue
                    rc, out = self.dm.execute_adb_command(["pull", parts[0], parts[1]], timeout=300, device_id=dev_id)
                    emit_progress(idx, f"[{dev_id}] ({idx}/{len(steps)}) pull {parts[0]} -> {parts[1]} (rc={rc}) {out}")
                elif kind == "screenshot":
                    out_path = os.path.expanduser(payload or f"macro_{safe_dev}_{int(time.time())}.png")
                    rc, msg = self.dm.capture_screenshot(out_path, device_id=dev_id)
                    emit_progress(idx, f"[{dev_id}] ({idx}/{len(steps)}) screenshot -> rc={rc} {msg}")
                elif kind == "install":
                    apk_path = os.path.expanduser(payload)
                    rc, out = self.dm.execute_adb_command(["install", "-r", "-g", apk_path], timeout=180, device_id=dev_id)
                    emit_progress(idx, f"[{dev_id}] ({idx}/{len(steps)}) install {apk_path} -> rc={rc} {out}")
                else:
                    emit_progress(idx, f"[{dev_id}] [WARN] Unknown step directive: {kind}")

            emit_progress(len(steps), f"[{dev_id}] Macro completed.")

        def _worker(emit_progress):
            with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
                futs = [pool.submit(_exec_for_device, emit_progress, dev) for dev in targets]
                for f in futs:
                    f.result()
            return "=== Macro run finished ==="

        def _done(msg: str) -> None:
            self._running = False
            self.run_btn.setEnabled(True)
            self.stop_btn.setEnabled(False)
            self.console.append_line(msg)

        def _err(err: str) -> None:
            self._running = False
            self.run_btn.setEnabled(True)
            self.stop_btn.setEnabled(False)
            self.console.append_line(f"[ERROR] Macro execution failed: {err}")

        run_async(
            _worker,
            pass_progress=True,
            on_progress=lambda _pct, line: self.console.append_line(line),
            on_finished=_done,
            on_error=_err,
        )

    def cleanup(self) -> None:
        self._cancel_event.set()
