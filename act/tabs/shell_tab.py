"""PowerUser Interactive ADB / Root Shell with Persistent Session, History & Snippet Library."""

from __future__ import annotations

import json
import os

from PyQt6.QtCore import QStandardPaths, Qt
from PyQt6.QtGui import QTextCursor
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import StreamingProcess, strip_ansi
from act.core.device_manager import DeviceManager
from act.ui.widgets import OutputConsole


def _shell_history_path() -> str:
    base = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppDataLocation)
    if not base:
        base = os.path.join(os.path.expanduser("~"), ".android_control_tool")
    os.makedirs(base, exist_ok=True)
    return os.path.join(base, "shell_history.json")


class ShellTab(QWidget):
    """Persistent or One-Shot ADB/Root Shell with Up/Down history and PowerUser snippets."""

    SNIPPETS: dict[str, str] = {
        "System Info (uname + props)": "uname -a && getprop ro.build.fingerprint",
        "Disk Usage (df -h)": "df -h",
        "Memory (free -m)": "free -m || head -n 8 /proc/meminfo",
        "Top Processes (top -n 1)": "top -b -n 1 | head -n 30",
        "Network Interfaces (ip addr)": "ip addr",
        "Active Sockets (ss / netstat)": "ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null",
        "Battery Dump": "dumpsys battery",
        "SELinux Status": "getenforce && id",
        "Mount Points": "mount | head -n 40",
        "Kernel Log (dmesg tail) [Root]": "dmesg | tail -n 60",
        "Magisk / KSU Modules [Root]": "ls -la /data/adb/modules",
        "Running Services": "service list | head -n 50",
        "Thermal Zones": "for z in /sys/class/thermal/thermal_zone*; do echo $(cat $z/type 2>/dev/null): $(cat $z/temp 2>/dev/null); done",
    }

    def __init__(self, device_manager: DeviceManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._history: list[str] = self._load_history()
        self._hist_idx: int = len(self._history)
        self._session_device: str = ""
        self._session_root: bool = False
        self._proc = StreamingProcess(self)
        self._proc.output_received.connect(self._on_output)
        self._proc.finished.connect(self._on_finished)
        self._init_ui()
        self.dm.current_device_changed.connect(self._on_device_changed)

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        hdr = QHBoxLayout()
        title = QLabel("Interactive ADB & Root Shell")
        title.setObjectName("SectionTitle")
        hdr.addWidget(title)
        hdr.addStretch()

        self.persistent_cb = QCheckBox("Persistent Session (keeps cd/env)")
        self.persistent_cb.setChecked(True)
        self.persistent_cb.toggled.connect(self._on_mode_changed)
        hdr.addWidget(self.persistent_cb)

        self.root_cb = QCheckBox("Root (su)")
        self.root_cb.toggled.connect(self._on_root_toggled)
        hdr.addWidget(self.root_cb)

        self.snippet_combo = QComboBox()
        self.snippet_combo.addItem("Quick Snippets...")
        self.snippet_combo.addItems(list(self.SNIPPETS.keys()))
        self.snippet_combo.currentTextChanged.connect(self._run_snippet)
        hdr.addWidget(self.snippet_combo)

        self.reconnect_btn = QPushButton("Start / Reset")
        self.reconnect_btn.clicked.connect(self._restart_persistent_session)
        hdr.addWidget(self.reconnect_btn)

        self.sigint_btn = QPushButton("Ctrl+C")
        self.sigint_btn.setToolTip("Send SIGINT (\\x03) to interrupt running command without closing session")
        self.sigint_btn.setEnabled(False)
        self.sigint_btn.clicked.connect(self._send_sigint)
        hdr.addWidget(self.sigint_btn)

        self.stop_btn = QPushButton("Kill / Disconnect")
        self.stop_btn.setObjectName("DangerButton")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._stop_session)
        hdr.addWidget(self.stop_btn)
        layout.addLayout(hdr)

        self.session_lbl = QLabel("Session: Idle (starts automatically on first command)")
        self.session_lbl.setObjectName("MutedLabel")
        layout.addWidget(self.session_lbl)

        self.console = OutputConsole("Shell Session")
        layout.addWidget(self.console, 1)

        cmd_row = QHBoxLayout()
        self.prompt_lbl = QLabel("$")
        self.prompt_lbl.setStyleSheet("font-weight: 800; font-size: 12pt;")

        self.cmd_input = QLineEdit()
        self.cmd_input.setPlaceholderText("Enter Android shell command (Up/Down for history, Ctrl+C via Kill)...")
        self.cmd_input.returnPressed.connect(self._execute)
        self.cmd_input.installEventFilter(self)

        run_btn = QPushButton("Run")
        run_btn.setObjectName("PrimaryButton")
        run_btn.clicked.connect(self._execute)

        cmd_row.addWidget(self.prompt_lbl)
        cmd_row.addWidget(self.cmd_input, 1)
        cmd_row.addWidget(run_btn)
        layout.addLayout(cmd_row)

    def eventFilter(self, obj, event) -> bool:
        if obj is self.cmd_input and event.type() == event.Type.KeyPress:
            if event.key() == Qt.Key.Key_Up and self._history:
                self._hist_idx = max(0, self._hist_idx - 1) if self._hist_idx >= 0 else len(self._history) - 1
                self.cmd_input.setText(self._history[self._hist_idx])
                return True
            if event.key() == Qt.Key.Key_Down and self._history:
                if self._hist_idx < len(self._history) - 1:
                    self._hist_idx += 1
                    self.cmd_input.setText(self._history[self._hist_idx])
                else:
                    self._hist_idx = len(self._history)
                    self.cmd_input.clear()
                return True
        return super().eventFilter(obj, event)

    def _on_root_toggled(self, as_root: bool) -> None:
        self.prompt_lbl.setText("#" if as_root else "$")
        if self.persistent_cb.isChecked() and self._proc.is_running:
            self._restart_persistent_session()

    def _on_mode_changed(self, persistent: bool) -> None:
        if self._proc.is_running:
            self._stop_session()
        if not persistent:
            self.session_lbl.setText("Mode: One-Shot (each command runs in a fresh adb shell)")
        else:
            self.session_lbl.setText("Session: Idle (starts automatically on first command)")

    def _on_device_changed(self, dev_id: str) -> None:
        if self._proc.is_running and dev_id != self._session_device:
            self._stop_session()

    def _start_persistent_session(self) -> bool:
        if not self.dm.current_device:
            self.console.append_line("[ERROR] No device connected.")
            return False
        as_root = self.root_cb.isChecked()
        dev = self.dm.current_device
        cmd = [self.dm.adb_path, "-s", dev, "shell"]
        if as_root:
            cmd.append("su")
        self._session_device = dev
        self._session_root = as_root
        self._proc.start(cmd)
        self.stop_btn.setEnabled(True)
        self.sigint_btn.setEnabled(True)
        mode_str = "ROOT (su)" if as_root else "USER"
        self.session_lbl.setText(f"Session: Connected [{dev}] • {mode_str} (persistent)")
        self._append_raw(f"--- Persistent {mode_str} shell started on {dev} ---\n")
        return True

    def _restart_persistent_session(self) -> None:
        if not self.persistent_cb.isChecked():
            self.persistent_cb.setChecked(True)
        self._stop_session()
        self._start_persistent_session()

    def _send_sigint(self) -> None:
        if self._proc.is_running:
            self._proc.write("\x03")
            self.console.append_line("^C")

    def _stop_session(self) -> None:
        self._proc.stop()
        self.stop_btn.setEnabled(False)
        self.sigint_btn.setEnabled(False)
        self.session_lbl.setText("Session: Disconnected")

    def _run_snippet(self, name: str) -> None:
        if name in self.SNIPPETS:
            self.cmd_input.setText(self.SNIPPETS[name])
            self.snippet_combo.setCurrentIndex(0)
            self._execute()

    def _execute(self) -> None:
        cmd = self.cmd_input.text().strip()
        if not cmd:
            return
        if not self.dm.current_device:
            self.console.append_line("[ERROR] No device connected.")
            return

        if not self._history or self._history[-1] != cmd:
            self._history.append(cmd)
            if len(self._history) > 300:
                self._history = self._history[-300:]
            self._save_history()
        self._hist_idx = len(self._history)
        self.cmd_input.clear()

        as_root = self.root_cb.isChecked()
        prefix = "#" if as_root else "$"

        if self.persistent_cb.isChecked():
            needs_start = (
                not self._proc.is_running
                or self._session_device != self.dm.current_device
                or self._session_root != as_root
            )
            if needs_start and not self._start_persistent_session():
                return
            self._append_raw(f"\n{prefix} {cmd}\n")
            self._proc.write(cmd + "\n")
            return

        # One-shot fallback mode
        self._append_raw(f"\n{prefix} {cmd}\n")
        if as_root:
            escaped = cmd.replace("'", "'\"'\"'")
            full = [self.dm.adb_path, "-s", self.dm.current_device, "shell", f"su -c '{escaped}'"]
        else:
            full = [self.dm.adb_path, "-s", self.dm.current_device, "shell", cmd]

        self.stop_btn.setEnabled(True)
        self._proc.start(full, timeout_sec=120)

    def _append_raw(self, text: str) -> None:
        if not text:
            return
        cursor = self.console.text.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(text)
        sb = self.console.text.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _on_output(self, chunk: str) -> None:
        clean = strip_ansi(chunk)
        if clean:
            self._append_raw(clean)

    def _on_finished(self, code: int, _err: str) -> None:
        self.stop_btn.setEnabled(False)
        self.sigint_btn.setEnabled(False)
        if self.persistent_cb.isChecked():
            self.session_lbl.setText(f"Session: Exited (code={code})")
            self.console.append_line(f"\n--- Shell session ended (code={code}) ---")
        elif code != 0:
            self.console.append_line(f"[exit code: {code}]")

    @staticmethod
    def _load_history() -> list[str]:
        path = _shell_history_path()
        if not os.path.isfile(path):
            return []
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return [str(x) for x in data][-300:] if isinstance(data, list) else []
        except Exception:
            return []

    def _save_history(self) -> None:
        try:
            with open(_shell_history_path(), "w", encoding="utf-8") as f:
                json.dump(self._history[-300:], f, indent=2)
        except Exception:
            pass

    def cleanup(self) -> None:
        """Stop active shell process cleanly on app exit."""
        self._proc.stop()
