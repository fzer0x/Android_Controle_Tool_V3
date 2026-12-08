"""Structured, Color-Coded, Regex-Filtered Live Logcat Viewer."""

from __future__ import annotations

import re
from collections import deque

from PyQt6.QtCore import QTimer
from PyQt6.QtGui import QColor, QTextCharFormat, QTextCursor
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import run_async, shell_quote
from act.core.device_manager import DeviceManager
from act.core.managers import LogcatManager

LEVEL_ORDER = {"V": 0, "D": 1, "I": 2, "W": 3, "E": 4, "F": 5}
LEVEL_COLORS = {
    "V": "#8b949e",
    "D": "#38bdf8",
    "I": "#4ade80",
    "W": "#fbbf24",
    "E": "#f87171",
    "F": "#f472b6",
}
LOGCAT_LEVEL_RE = re.compile(r"\s([VDIWEF])\s")


class LogcatTab(QWidget):
    """Structured Logcat with regex, level coloring, crash presets, and package-to-PID filtering."""

    def __init__(self, device_manager: DeviceManager, logcat_manager: LogcatManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self.lm = logcat_manager
        self._buffer: deque[str] = deque(maxlen=15000)
        self._pending_lines: list[str] = []
        self._paused = False
        self._regex: re.Pattern | None = None
        self._filter_timer = QTimer(self)
        self._filter_timer.setSingleShot(True)
        self._filter_timer.setInterval(200)
        self._filter_timer.timeout.connect(self._refilter)

        self._flush_timer = QTimer(self)
        self._flush_timer.setInterval(60)
        self._flush_timer.timeout.connect(self._flush_pending)
        self._flush_timer.start()

        self._init_ui()

        self.lm.line_received.connect(self._on_line)
        self.lm.state_changed.connect(self._on_state_changed)
        self.dm.current_device_changed.connect(self._on_device_changed)

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(8)

        # Row 1: Controls
        r1 = QHBoxLayout()
        title = QLabel("Live Logcat")
        title.setObjectName("SectionTitle")
        r1.addWidget(title)
        r1.addStretch()

        self.start_btn = QPushButton("Start")
        self.start_btn.setObjectName("PrimaryButton")
        self.start_btn.clicked.connect(self._start)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.lm.stop)
        self.pause_btn = QPushButton("Pause")
        self.pause_btn.setCheckable(True)
        self.pause_btn.toggled.connect(self._toggle_pause)
        clear_ui_btn = QPushButton("Clear View")
        clear_ui_btn.clicked.connect(self._clear_view)
        clear_dev_btn = QPushButton("Clear Device (-c)")
        clear_dev_btn.clicked.connect(self.lm.clear_device_log)
        save_btn = QPushButton("Export")
        save_btn.clicked.connect(self._export)

        for b in (self.start_btn, self.stop_btn, self.pause_btn, clear_ui_btn, clear_dev_btn, save_btn):
            r1.addWidget(b)
        layout.addLayout(r1)

        # Row 2: Filters
        r2 = QHBoxLayout()
        self.buffer_combo = QComboBox()
        self.buffer_combo.addItems(["default", "all", "main", "system", "crash", "events", "radio"])
        self.buffer_combo.setToolTip("Android logcat ring buffer (-b)")

        self.level_combo = QComboBox()
        self.level_combo.addItems(["V - Verbose", "D - Debug", "I - Info", "W - Warning", "E - Error", "F - Fatal"])
        self.level_combo.currentIndexChanged.connect(self._refilter)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Regex / text filter (e.g. AndroidRuntime|FATAL|Exception)...")
        self.search_input.textChanged.connect(lambda _: self._filter_timer.start())

        self.pkg_input = QLineEdit()
        self.pkg_input.setPlaceholderText("Filter by package name...")
        self.pkg_input.setMaximumWidth(210)
        pid_btn = QPushButton("Resolve PID")
        pid_btn.clicked.connect(self._filter_by_package)

        self.autoscroll_cb = QCheckBox("Auto-scroll")
        self.autoscroll_cb.setChecked(True)

        r2.addWidget(QLabel("Buffer:"))
        r2.addWidget(self.buffer_combo)
        r2.addWidget(QLabel("Min Level:"))
        r2.addWidget(self.level_combo)
        r2.addWidget(self.search_input, 1)
        r2.addWidget(self.pkg_input)
        r2.addWidget(pid_btn)
        r2.addWidget(self.autoscroll_cb)
        layout.addLayout(r2)

        # Row 3: Quick Presets
        r3 = QHBoxLayout()
        r3.addWidget(QLabel("Presets:"))
        for label, pat in [
            ("Crashes / Exceptions", r"FATAL EXCEPTION|AndroidRuntime|SIGSEGV|SIGABRT|backtrace"),
            ("ANR", r"ANR in |Application Not Responding"),
            ("SELinux Denials", r"avc:\s+denied"),
            ("ActivityManager", r"ActivityManager|ActivityTaskManager"),
            ("Clear Filter", ""),
        ]:
            b = QPushButton(label)
            b.setFixedHeight(26)
            b.clicked.connect(lambda _=False, p=pat: self.search_input.setText(p))
            r3.addWidget(b)
        r3.addStretch()
        layout.addLayout(r3)

        self.view = QPlainTextEdit()
        self.view.setObjectName("Terminal")
        self.view.setReadOnly(True)
        self.view.setMaximumBlockCount(10000)
        layout.addWidget(self.view, 1)

    def _on_device_changed(self, _dev_id: str) -> None:
        if self.lm.is_running:
            self.lm.stop()
        self._pending_lines.clear()

    def filter_for_package(self, package: str) -> None:
        """Cross-tab entry point: set package filter, start logcat if idle, and resolve PID."""
        self.pkg_input.setText(package)
        if not self.lm.is_running:
            self._start()
        self._filter_by_package()

    def _start(self) -> None:
        buf = self.buffer_combo.currentText()
        extra = ["-b", buf] if buf != "default" else None
        self.lm.start(extra_args=extra)

    def _on_state_changed(self, running: bool) -> None:
        self.start_btn.setEnabled(not running)
        self.stop_btn.setEnabled(running)

    def _toggle_pause(self, paused: bool) -> None:
        self._paused = paused
        self.pause_btn.setText("Resume" if paused else "Pause")

    def _clear_view(self) -> None:
        self._buffer.clear()
        self.view.clear()

    def _filter_by_package(self) -> None:
        pkg = self.pkg_input.text().strip()
        if not pkg or not self.dm.current_device:
            return
        run_async(
            self.dm.execute_shell,
            f"pidof -s {shell_quote(pkg)}",
            on_finished=self._on_pid_resolved,
        )

    def _on_pid_resolved(self, res: tuple[int, str]) -> None:
        pid = res[1].strip()
        if pid.isdigit():
            # Match the PID column in `logcat -v threadtime` output
            self.search_input.setText(rf"^\d{{2}}-\d{{2}}\s+\d{{2}}:\d{{2}}:\d{{2}}\.\d+\s+{pid}\s+")

    def _min_level(self) -> int:
        return self.level_combo.currentIndex()

    def _matches(self, line: str) -> bool:
        m = LOGCAT_LEVEL_RE.search(line)
        lvl = LEVEL_ORDER.get(m.group(1), 0) if m else 2
        if lvl < self._min_level():
            return False
        if self._regex is not None and not self._regex.search(line):
            return False
        return True

    def _append_batch(self, lines: list[str]) -> None:
        if not lines:
            return
        cursor = self.view.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.beginEditBlock()
        try:
            for line in lines:
                m = LOGCAT_LEVEL_RE.search(line)
                lvl = m.group(1) if m else "I"
                color = LEVEL_COLORS.get(lvl, "#c9d1d9")
                fmt = QTextCharFormat()
                fmt.setForeground(QColor(color))
                cursor.insertText(line + "\n", fmt)
        finally:
            cursor.endEditBlock()

        if self.autoscroll_cb.isChecked():
            sb = self.view.verticalScrollBar()
            sb.setValue(sb.maximum())

    def _on_line(self, line: str) -> None:
        self._buffer.append(line)
        if not self._paused and self._matches(line):
            self._pending_lines.append(line)

    def _flush_pending(self) -> None:
        if not self._pending_lines or self._paused:
            return
        batch = self._pending_lines
        self._pending_lines = []
        self._append_batch(batch)

    def _refilter(self) -> None:
        q = self.search_input.text().strip()
        try:
            self._regex = re.compile(q, re.IGNORECASE) if q else None
        except re.error:
            self._regex = re.compile(re.escape(q), re.IGNORECASE)
        self._pending_lines.clear()
        matched = [line for line in self._buffer if self._matches(line)]
        self.view.setUpdatesEnabled(False)
        try:
            self.view.clear()
            self._append_batch(matched)
        finally:
            self.view.setUpdatesEnabled(True)

    def cleanup(self) -> None:
        self._flush_timer.stop()
        self._filter_timer.stop()
        self.lm.stop()

    def _export(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save Logcat", "logcat.txt", "Text Files (*.txt);;Log (*.log)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.view.toPlainText())
