"""Performance Profiler, Live Process Manager, Diagnostics/Bugreport, and Monkey Stress Tester."""

from __future__ import annotations

import time

from PyQt6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import StreamingProcess, run_async, shell_quote
from act.core.device_manager import DeviceManager
from act.ui.widgets import OutputConsole


class _NumericProcessItem(QTreeWidgetItem):
    """QTreeWidgetItem with numeric sorting for PID (0), RSS (2), and CPU% (3)."""

    _NUMERIC_COLS = {0, 2, 3}

    def __lt__(self, other: QTreeWidgetItem) -> bool:
        tree = self.treeWidget()
        col = tree.sortColumn() if tree else 0
        if col in self._NUMERIC_COLS:
            try:
                return float(self.text(col)) < float(other.text(col))
            except ValueError:
                pass
        return self.text(col).lower() < other.text(col).lower()


class PerformanceTab(QWidget):
    """Unified Performance Profiler: Process Manager, Dumpsys/Bugreport, and Monkey Tester."""

    def __init__(self, device_manager: DeviceManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._monkey_proc = StreamingProcess(self)
        self._monkey_proc.output_received.connect(lambda s: self.monkey_console.append_line(s.rstrip()))
        self._monkey_proc.finished.connect(self._on_monkey_finished)
        self._all_procs: list[tuple[str, str, str, str, str]] = []
        self._init_ui()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        title = QLabel("Performance Profiler, Processes & Stress Testing")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        tabs = QTabWidget()
        tabs.addTab(self._build_process_tab(), "Process Manager")
        tabs.addTab(self._build_profiler_tab(), "Dumpsys & Bugreport")
        tabs.addTab(self._build_monkey_tab(), "Monkey Stress Tester")
        layout.addWidget(tabs, 1)

    # --- Sub-tab 1: Process Manager ---

    def _build_process_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.proc_filter = QLineEdit()
        self.proc_filter.setPlaceholderText("Filter processes by name, user, or PID...")
        self.proc_filter.textChanged.connect(self._filter_procs)
        ref_btn = QPushButton("Refresh Processes")
        ref_btn.setObjectName("PrimaryButton")
        ref_btn.clicked.connect(self.refresh_processes)
        mem_btn = QPushButton("Inspect Meminfo")
        mem_btn.clicked.connect(self._inspect_proc_mem)
        kill_btn = QPushButton("Force Stop / Kill")
        kill_btn.setObjectName("DangerButton")
        kill_btn.clicked.connect(self._kill_selected_proc)

        bar.addWidget(self.proc_filter, 1)
        bar.addWidget(ref_btn)
        bar.addWidget(mem_btn)
        bar.addWidget(kill_btn)
        l.addLayout(bar)

        self.proc_tree = QTreeWidget()
        self.proc_tree.setHeaderLabels(["PID", "User", "RSS (MB)", "CPU %", "Process Name"])
        self.proc_tree.setAlternatingRowColors(True)
        self.proc_tree.setSortingEnabled(True)
        l.addWidget(self.proc_tree, 2)

        self.proc_console = OutputConsole("Process Inspector")
        self.proc_console.setMaximumHeight(180)
        l.addWidget(self.proc_console, 1)
        return w

    def refresh_processes(self) -> None:
        if not self.dm.current_device:
            return
        run_async(
            self.dm.execute_shell,
            "ps -A -o PID,USER,RSS,PCPU,NAME 2>/dev/null || ps -A",
            on_finished=self._on_procs_loaded,
        )

    def _on_procs_loaded(self, res: tuple[int, str]) -> None:
        rc, out = res
        if rc != 0:
            return
        procs = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 5:
                pid, user, rss_k, cpu, name = parts[0], parts[1], parts[2], parts[3], " ".join(parts[4:])
                try:
                    rss_mb = f"{int(rss_k) / 1024.0:.1f}"
                except ValueError:
                    rss_mb = rss_k
                procs.append((pid, user, rss_mb, cpu, name))
        self._all_procs = procs
        self._filter_procs(self.proc_filter.text())

    def _filter_procs(self, query: str) -> None:
        q = query.strip().lower()
        self.proc_tree.setSortingEnabled(False)
        self.proc_tree.clear()
        for row in self._all_procs:
            if q and q not in " ".join(row).lower():
                continue
            self.proc_tree.addTopLevelItem(_NumericProcessItem(list(row)))
        self.proc_tree.setSortingEnabled(True)
        self.proc_tree.resizeColumnToContents(4)

    def _inspect_proc_mem(self) -> None:
        item = self.proc_tree.currentItem()
        if not item:
            return
        pid, name = item.text(0), item.text(4)
        self.proc_console.append_line(f"\n--- dumpsys meminfo {name} (PID {pid}) ---")
        run_async(
            self.dm.execute_shell,
            f"dumpsys meminfo {shell_quote(pid)}",
            on_finished=lambda r: self.proc_console.append_line(r[1]),
        )

    def _kill_selected_proc(self) -> None:
        item = self.proc_tree.currentItem()
        if not item:
            return
        pid, name = item.text(0), item.text(4)
        run_async(
            self.dm.execute_shell,
            f"am force-stop {shell_quote(name)}; kill -9 {shell_quote(pid)} 2>/dev/null",
            on_finished=lambda r: (self.proc_console.append_line(f"Killed {name} ({pid})"), self.refresh_processes()),
        )

    # --- Sub-tab 2: Dumpsys & Bugreport ---

    def _build_profiler_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        grid = QGridLayout()
        dumps = [
            ("CPU Info", "dumpsys cpuinfo | head -n 45"),
            ("Memory Summary", "dumpsys meminfo | head -n 60"),
            ("Battery Stats", "dumpsys batterystats --charged | head -n 60"),
            ("Top Activity & Window", "dumpsys activity top | head -n 50"),
            ("GPU / SurfaceFlinger", "dumpsys SurfaceFlinger --latency 2>/dev/null; dumpsys gfxinfo | head -n 50"),
            ("Power & Wakelocks", "dumpsys power | grep -E 'Wake Locks|mWakefulness|mScreenBrightness' -A 10 | head -n 50"),
        ]
        for idx, (lbl, cmd) in enumerate(dumps):
            b = QPushButton(lbl)
            b.clicked.connect(lambda _=False, t=lbl, c=cmd: self._run_dump(t, c))
            grid.addWidget(b, idx // 3, idx % 3)

        bug_btn = QPushButton("Generate Full ADB Bugreport (.zip)")
        bug_btn.setObjectName("PrimaryButton")
        bug_btn.clicked.connect(self._generate_bugreport)
        grid.addWidget(bug_btn, 2, 0, 1, 3)
        l.addLayout(grid)

        self.prof_console = OutputConsole("Diagnostics Output")
        l.addWidget(self.prof_console, 1)
        return w

    def _run_dump(self, title: str, cmd: str) -> None:
        if not self.dm.current_device:
            return
        self.prof_console.set_text(f"Running {title}...")
        run_async(
            self.dm.execute_shell,
            cmd,
            on_finished=lambda r: self.prof_console.set_text(r[1] or "(empty)"),
        )

    def _generate_bugreport(self) -> None:
        if not self.dm.current_device:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Bugreport ZIP", f"bugreport_{int(time.time())}.zip", "ZIP Archive (*.zip)"
        )
        if not path:
            return
        self.prof_console.append_line(f"Generating bugreport -> {path} (this may take 1-2 minutes)...")
        run_async(
            self.dm.execute_adb_command,
            ["bugreport", path],
            300,
            on_finished=lambda r: self.prof_console.append_line(f"Bugreport finished (rc={r[0]}): {r[1] or path}"),
        )

    # --- Sub-tab 3: Monkey Stress Tester ---

    def _build_monkey_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        box = QGroupBox("Monkey UI Stress Test Configuration")
        g = QGridLayout(box)
        self.m_pkg = QLineEdit()
        self.m_pkg.setPlaceholderText("Target package (e.g. com.example.app)")
        self.m_events = QSpinBox()
        self.m_events.setRange(10, 500000)
        self.m_events.setValue(1000)
        self.m_throttle = QSpinBox()
        self.m_throttle.setRange(0, 5000)
        self.m_throttle.setValue(50)
        self.m_throttle.setSuffix(" ms")
        self.m_seed = QSpinBox()
        self.m_seed.setRange(0, 999999)
        self.m_seed.setValue(42)
        self.m_ignore_crash = QCheckBox("Ignore Crashes")
        self.m_ignore_crash.setChecked(True)
        self.m_ignore_timeout = QCheckBox("Ignore Timeouts (ANR)")
        self.m_ignore_timeout.setChecked(True)

        self.m_start_btn = QPushButton("Start Monkey Test")
        self.m_start_btn.setObjectName("PrimaryButton")
        self.m_start_btn.clicked.connect(self._start_monkey)
        self.m_stop_btn = QPushButton("Stop")
        self.m_stop_btn.setObjectName("DangerButton")
        self.m_stop_btn.setEnabled(False)
        self.m_stop_btn.clicked.connect(self._stop_monkey)

        g.addWidget(QLabel("Package:"), 0, 0)
        g.addWidget(self.m_pkg, 0, 1, 1, 3)
        g.addWidget(QLabel("Events:"), 1, 0)
        g.addWidget(self.m_events, 1, 1)
        g.addWidget(QLabel("Throttle:"), 1, 2)
        g.addWidget(self.m_throttle, 1, 3)
        g.addWidget(QLabel("Seed:"), 2, 0)
        g.addWidget(self.m_seed, 2, 1)
        g.addWidget(self.m_ignore_crash, 2, 2)
        g.addWidget(self.m_ignore_timeout, 2, 3)
        g.addWidget(self.m_start_btn, 3, 0, 1, 2)
        g.addWidget(self.m_stop_btn, 3, 2, 1, 2)
        l.addWidget(box)

        self.monkey_console = OutputConsole("Monkey Output")
        l.addWidget(self.monkey_console, 1)
        return w

    def _start_monkey(self) -> None:
        if not self.dm.current_device:
            return
        pkg = self.m_pkg.text().strip()
        cmd = [self.dm.adb_path, "-s", self.dm.current_device, "shell", "monkey", "-v"]
        if pkg:
            cmd.extend(["-p", pkg])
        cmd.extend(["--throttle", str(self.m_throttle.value()), "-s", str(self.m_seed.value())])
        if self.m_ignore_crash.isChecked():
            cmd.append("--ignore-crashes")
        if self.m_ignore_timeout.isChecked():
            cmd.append("--ignore-timeouts")
        cmd.append(str(self.m_events.value()))

        self.monkey_console.append_line(f"Starting: {' '.join(cmd)}")
        self.m_start_btn.setEnabled(False)
        self.m_stop_btn.setEnabled(True)
        self._monkey_proc.start(cmd)

    def _stop_monkey(self) -> None:
        self._monkey_proc.stop()
        run_async(self.dm.execute_shell, "pkill -f com.android.commands.monkey")

    def _on_monkey_finished(self, code: int, _err: str) -> None:
        self.m_start_btn.setEnabled(True)
        self.m_stop_btn.setEnabled(False)
        self.monkey_console.append_line(f"Monkey finished (rc={code}).")

    def cleanup(self) -> None:
        """Stop active Monkey process on app exit."""
        self._monkey_proc.stop()
