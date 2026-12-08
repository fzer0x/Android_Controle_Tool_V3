"""Live Android Forensics, Network Socket Attribution & Incident Response Tab."""

from __future__ import annotations

import json
import time
from typing import Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import run_async, shell_quote
from act.core.device_manager import DeviceManager
from act.core.forensics_engine import (
    ForensicFinding,
    ForensicSnapshot,
    MemoryMapRegion,
    NetworkSocketEntry,
    build_forensic_snapshot,
    collect_live_sockets,
    collect_persistence_audit,
    inspect_process_maps,
)
from act.ui.widgets import CopyableMessageBox

_SEV_COLORS: dict[str, str] = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#38bdf8",
    "INFO": "#94a3b8",
}


class ForensicsTab(QWidget):
    """Real-time Socket Attribution, Persistence Audit & Process Memory Maps Inspector."""

    open_in_frida = pyqtSignal(str)
    open_in_audit = pyqtSignal(str)
    open_in_app_data = pyqtSignal(str)

    def __init__(self, device_manager: DeviceManager, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._all_sockets: list[NetworkSocketEntry] = []
        self._all_maps: list[MemoryMapRegion] = []
        self._last_snapshot: Optional[ForensicSnapshot] = None
        self._init_ui()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        hdr = QHBoxLayout()
        title = QLabel("Live Forensics & Incident Response")
        title.setObjectName("SectionTitle")
        hdr.addWidget(title)
        hdr.addStretch()

        self.root_chk = QCheckBox("Use Root (su)")
        self.root_chk.setToolTip("Use root privileges for full /proc/net, /proc/<pid>/maps, and /data/adb visibility")
        self.snapshot_btn = QPushButton("Full Forensic Snapshot")
        self.snapshot_btn.setObjectName("PrimaryButton")
        self.snapshot_btn.clicked.connect(self._run_full_snapshot)
        self.export_btn = QPushButton("Export HTML / JSON")
        self.export_btn.setEnabled(False)
        self.export_btn.clicked.connect(self._export_snapshot)

        for w in (self.root_chk, self.snapshot_btn, self.export_btn):
            hdr.addWidget(w)
        layout.addLayout(hdr)

        self.status_lbl = QLabel("Ready — inspect live sockets with package attribution, persistence mechanisms, or process memory maps.")
        self.status_lbl.setObjectName("MutedLabel")
        layout.addWidget(self.status_lbl)

        self.sub_tabs = QTabWidget()
        self.sub_tabs.addTab(self._build_sockets_tab(), "Live Network Sockets")
        self.sub_tabs.addTab(self._build_persistence_tab(), "Persistence & OS Integrity")
        self.sub_tabs.addTab(self._build_maps_tab(), "Process Memory Maps (/proc/maps)")
        layout.addWidget(self.sub_tabs, 1)

    # --- Sub-tab 1: Live Network Sockets ---

    def _build_sockets_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setSpacing(8)

        bar = QHBoxLayout()
        self.sock_refresh_btn = QPushButton("Refresh Live Sockets")
        self.sock_refresh_btn.setObjectName("PrimaryButton")
        self.sock_refresh_btn.clicked.connect(self._refresh_sockets)
        self.ext_only_chk = QCheckBox("External IPs Only")
        self.ext_only_chk.toggled.connect(self._render_sockets)
        self.sock_filter = QLineEdit()
        self.sock_filter.setPlaceholderText("Filter by package, IP, port, or state...")
        self.sock_filter.textChanged.connect(self._render_sockets)

        frida_btn = QPushButton("Send App to Frida")
        frida_btn.clicked.connect(lambda: self._dispatch_selected_pkg(self.open_in_frida))
        audit_btn = QPushButton("Audit App Surface")
        audit_btn.clicked.connect(lambda: self._dispatch_selected_pkg(self.open_in_audit))
        data_btn = QPushButton("Inspect App Data")
        data_btn.clicked.connect(lambda: self._dispatch_selected_pkg(self.open_in_app_data))

        bar.addWidget(self.sock_refresh_btn)
        bar.addWidget(self.ext_only_chk)
        bar.addWidget(self.sock_filter, 1)
        bar.addWidget(frida_btn)
        bar.addWidget(audit_btn)
        bar.addWidget(data_btn)
        l.addLayout(bar)

        self.sock_table = QTableWidget(0, 7)
        self.sock_table.setHorizontalHeaderLabels(
            ["Proto", "Local Address", "Remote Address", "State", "UID", "Android Package", "Scope"]
        )
        self.sock_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.sock_table.horizontalHeader().setStretchLastSection(True)
        self.sock_table.setColumnWidth(0, 65)
        self.sock_table.setColumnWidth(1, 175)
        self.sock_table.setColumnWidth(2, 185)
        self.sock_table.setColumnWidth(3, 110)
        self.sock_table.setColumnWidth(4, 65)
        self.sock_table.setColumnWidth(5, 280)
        self.sock_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.sock_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.sock_table.setAlternatingRowColors(True)
        l.addWidget(self.sock_table, 1)
        return w

    def _refresh_sockets(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device first.")
            return
        self.sock_refresh_btn.setEnabled(False)
        self.status_lbl.setText("Reading /proc/net/* and resolving UIDs to packages...")

        def _done(res: tuple[list[NetworkSocketEntry], int]) -> None:
            self.sock_refresh_btn.setEnabled(True)
            self._all_sockets, uid_cnt = res
            self._render_sockets()
            ext = sum(1 for s in self._all_sockets if s.is_external)
            self.status_lbl.setText(
                f"Loaded {len(self._all_sockets)} socket(s) ({ext} external) using {uid_cnt} UID mappings."
            )

        def _err(err: str) -> None:
            self.sock_refresh_btn.setEnabled(True)
            self.status_lbl.setText(f"[ERROR] Socket scan failed: {err}")

        run_async(collect_live_sockets, self.dm, self.root_chk.isChecked(), on_finished=_done, on_error=_err)

    def _render_sockets(self) -> None:
        ext_only = self.ext_only_chk.isChecked()
        q = self.sock_filter.text().strip().lower()
        self.sock_table.setRowCount(0)
        for s in self._all_sockets:
            if ext_only and not s.is_external:
                continue
            hay = f"{s.proto} {s.local_ip}:{s.local_port} {s.remote_ip}:{s.remote_port} {s.state} {s.uid} {s.package}".lower()
            if q and q not in hay:
                continue
            row = self.sock_table.rowCount()
            self.sock_table.insertRow(row)
            scope = "EXTERNAL" if s.is_external else "LOCAL/LAN"
            scope_item = QTableWidgetItem(scope)
            if s.is_external:
                scope_item.setForeground(QColor("#f97316"))
            pkg_item = QTableWidgetItem(s.package)
            pkg_item.setData(Qt.ItemDataRole.UserRole, s.package)
            self.sock_table.setItem(row, 0, QTableWidgetItem(s.proto))
            self.sock_table.setItem(row, 1, QTableWidgetItem(f"{s.local_ip}:{s.local_port}"))
            self.sock_table.setItem(row, 2, QTableWidgetItem(f"{s.remote_ip}:{s.remote_port}"))
            self.sock_table.setItem(row, 3, QTableWidgetItem(s.state))
            self.sock_table.setItem(row, 4, QTableWidgetItem(str(s.uid)))
            self.sock_table.setItem(row, 5, pkg_item)
            self.sock_table.setItem(row, 6, scope_item)

    def _dispatch_selected_pkg(self, signal) -> None:
        row = self.sock_table.currentRow()
        if row < 0:
            return
        raw_pkg = str(self.sock_table.item(row, 5).data(Qt.ItemDataRole.UserRole) or "")
        pkg = raw_pkg.split(",")[0].strip()
        if "." in pkg and not pkg.startswith("uid:"):
            signal.emit(pkg)
        else:
            CopyableMessageBox.warn(self, "System UID", f"'{raw_pkg}' is a system UID rather than a user Android package.")

    # --- Sub-tab 2: Persistence & OS Integrity ---

    def _build_persistence_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setSpacing(8)

        bar = QHBoxLayout()
        self.persist_btn = QPushButton("Run Persistence & Integrity Audit")
        self.persist_btn.setObjectName("PrimaryButton")
        self.persist_btn.clicked.connect(self._run_persistence_audit)
        bar.addWidget(self.persist_btn)
        bar.addStretch()
        l.addLayout(bar)

        self.persist_table = QTableWidget(0, 4)
        self.persist_table.setHorizontalHeaderLabels(["Severity", "Category", "Finding", "Evidence / Detail"])
        self.persist_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.persist_table.horizontalHeader().setStretchLastSection(True)
        self.persist_table.setColumnWidth(0, 90)
        self.persist_table.setColumnWidth(1, 130)
        self.persist_table.setColumnWidth(2, 280)
        self.persist_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.persist_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.persist_table.setAlternatingRowColors(True)
        l.addWidget(self.persist_table, 1)
        return w

    def _run_persistence_audit(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device first.")
            return
        self.persist_btn.setEnabled(False)
        self.status_lbl.setText("Auditing live persistence, OS integrity & runtime anomalies...")

        def _done(findings: list[ForensicFinding]) -> None:
            self.persist_btn.setEnabled(True)
            self._populate_findings(findings)
            self.status_lbl.setText(f"Persistence & integrity audit complete ({len(findings)} item(s)).")

        def _err(err: str) -> None:
            self.persist_btn.setEnabled(True)
            self.status_lbl.setText(f"[ERROR] Persistence audit failed: {err}")

        run_async(collect_persistence_audit, self.dm, self.root_chk.isChecked(), on_finished=_done, on_error=_err)

    def _populate_findings(self, findings: list[ForensicFinding]) -> None:
        self.persist_table.setRowCount(0)
        for f in findings:
            row = self.persist_table.rowCount()
            self.persist_table.insertRow(row)
            s_item = QTableWidgetItem(f.severity)
            s_item.setForeground(QColor(_SEV_COLORS.get(f.severity, "#94a3b8")))
            self.persist_table.setItem(row, 0, s_item)
            self.persist_table.setItem(row, 1, QTableWidgetItem(f.category))
            self.persist_table.setItem(row, 2, QTableWidgetItem(f.title))
            self.persist_table.setItem(row, 3, QTableWidgetItem(f.detail))

    # --- Sub-tab 3: Process Memory Maps ---

    def _build_maps_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setSpacing(8)

        bar = QHBoxLayout()
        bar.addWidget(QLabel("PID:"))
        self.pid_edit = QLineEdit()
        self.pid_edit.setPlaceholderText("Numeric PID (or resolve by package below)")
        self.pid_edit.setMaximumWidth(140)
        self.maps_pkg_edit = QLineEdit()
        self.maps_pkg_edit.setPlaceholderText("Resolve PID by package name (e.g. com.example.app)")
        resolve_btn = QPushButton("Resolve PID")
        resolve_btn.clicked.connect(self._resolve_pid_for_maps)
        self.maps_inspect_btn = QPushButton("Inspect /proc/<pid>/maps")
        self.maps_inspect_btn.setObjectName("PrimaryButton")
        self.maps_inspect_btn.clicked.connect(self._inspect_maps)
        self.maps_susp_chk = QCheckBox("Flagged / RWX Only")
        self.maps_susp_chk.toggled.connect(self._render_maps)
        self.maps_filter = QLineEdit()
        self.maps_filter.setPlaceholderText("Filter path / .so...")
        self.maps_filter.textChanged.connect(self._render_maps)

        for widget in (
            self.pid_edit,
            self.maps_pkg_edit,
            resolve_btn,
            self.maps_inspect_btn,
            self.maps_susp_chk,
            self.maps_filter,
        ):
            bar.addWidget(widget)
        l.addLayout(bar)

        self.maps_table = QTableWidget(0, 5)
        self.maps_table.setHorizontalHeaderLabels(["Address Range", "Perms", "Size (KB)", "Mapping Path", "Anomaly / Note"])
        self.maps_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.maps_table.horizontalHeader().setStretchLastSection(True)
        self.maps_table.setColumnWidth(0, 210)
        self.maps_table.setColumnWidth(1, 65)
        self.maps_table.setColumnWidth(2, 85)
        self.maps_table.setColumnWidth(3, 360)
        self.maps_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.maps_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.maps_table.setAlternatingRowColors(True)
        l.addWidget(self.maps_table, 1)
        return w

    def _resolve_pid_for_maps(self) -> None:
        pkg = self.maps_pkg_edit.text().strip()
        if not pkg or not self.dm.current_device:
            return
        run_async(
            self.dm.execute_shell,
            f"pidof {shell_quote(pkg)}",
            False,
            on_finished=lambda r: self._on_pid_resolved(r[1]),
        )

    def _on_pid_resolved(self, out: str) -> None:
        toks = out.strip().split()
        if toks and toks[0].isdigit():
            self.pid_edit.setText(toks[0])
            self.status_lbl.setText(f"Resolved PID: {toks[0]}")
        else:
            self.status_lbl.setText("Process not currently running (pidof returned empty).")

    def _inspect_maps(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device first.")
            return
        pid = self.pid_edit.text().strip()
        if not pid.isdigit():
            CopyableMessageBox.warn(self, "Invalid PID", "Enter a numeric PID first.")
            return
        self.maps_inspect_btn.setEnabled(False)
        self.status_lbl.setText(f"Inspecting /proc/{pid}/maps...")

        def _done(regions: list[MemoryMapRegion]) -> None:
            self.maps_inspect_btn.setEnabled(True)
            self._all_maps = regions
            self._render_maps()
            flagged = sum(1 for r in regions if r.suspicious)
            self.status_lbl.setText(f"Loaded {len(regions)} memory mapping(s) for PID {pid} ({flagged} flagged).")

        def _err(err: str) -> None:
            self.maps_inspect_btn.setEnabled(True)
            self.status_lbl.setText(f"[ERROR] {err}")

        run_async(inspect_process_maps, self.dm, pid, True, on_finished=_done, on_error=_err)

    def _render_maps(self) -> None:
        only_susp = self.maps_susp_chk.isChecked()
        q = self.maps_filter.text().strip().lower()
        self.maps_table.setRowCount(0)
        for r in self._all_maps:
            if only_susp and not r.suspicious:
                continue
            if q and q not in r.pathname.lower() and q not in r.perms.lower():
                continue
            row = self.maps_table.rowCount()
            self.maps_table.insertRow(row)
            perm_item = QTableWidgetItem(r.perms)
            if r.suspicious:
                perm_item.setForeground(QColor("#ef4444"))
            self.maps_table.setItem(row, 0, QTableWidgetItem(r.address_range))
            self.maps_table.setItem(row, 1, perm_item)
            self.maps_table.setItem(row, 2, QTableWidgetItem(str(r.size_kb)))
            self.maps_table.setItem(row, 3, QTableWidgetItem(r.pathname))
            self.maps_table.setItem(row, 4, QTableWidgetItem(r.reason))

    # --- Full Forensic Snapshot & Export ---

    def _run_full_snapshot(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device first.")
            return
        self.snapshot_btn.setEnabled(False)
        self.snapshot_btn.setText("Collecting...")
        self.status_lbl.setText("Collecting full live forensic snapshot (sockets + persistence + OS integrity)...")

        def _done(snap: ForensicSnapshot) -> None:
            self.snapshot_btn.setEnabled(True)
            self.snapshot_btn.setText("Full Forensic Snapshot")
            self._last_snapshot = snap
            self._all_sockets = snap.sockets
            self._render_sockets()
            self._populate_findings(snap.findings)
            self.export_btn.setEnabled(True)
            self.status_lbl.setText(
                f"[OK] Snapshot captured at {snap.collected_at}: {len(snap.sockets)} socket(s), {len(snap.findings)} finding(s)."
            )

        def _err(err: str) -> None:
            self.snapshot_btn.setEnabled(True)
            self.snapshot_btn.setText("Full Forensic Snapshot")
            self.status_lbl.setText(f"[ERROR] Snapshot failed: {err}")

        run_async(build_forensic_snapshot, self.dm, self.root_chk.isChecked(), on_finished=_done, on_error=_err)

    def _export_snapshot(self) -> None:
        if not self._last_snapshot:
            return
        path, flt = QFileDialog.getSaveFileName(
            self,
            "Export Forensic Snapshot",
            f"forensic_snapshot_{int(time.time())}.html",
            "HTML Report (*.html);;JSON Data (*.json)",
        )
        if not path:
            return
        if path.lower().endswith(".json") or "JSON" in flt:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._last_snapshot.to_dict(), f, indent=2)
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self._last_snapshot.format_html())
        self.status_lbl.setText(f"[OK] Exported forensic snapshot to {path}")
