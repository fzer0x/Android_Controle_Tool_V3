"""Component Security Auditor (OWASP MASVS, Exported IPC, Deep Links) & YARA Rule Lab."""

from __future__ import annotations

import json
import os
import tempfile
import time
from typing import Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import run_async, shell_quote
from act.core.component_auditor import (
    ComponentInfo,
    PackageAuditReport,
    audit_device_package,
    build_component_launch_cmd,
)
from act.core.device_manager import DeviceManager
from act.core.yara_engine import (
    DEFAULT_ANDROID_YARA_RULES,
    YaraMatch,
    parse_yara_rules,
    scan_file_or_apk,
)
from act.ui.widgets import CopyableMessageBox, OutputConsole

_SEV_COLORS: dict[str, str] = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#38bdf8",
    "INFO": "#94a3b8",
}


class ComponentAuditTab(QWidget):
    """Live App Component / OWASP MASVS Surface Auditor + Custom YARA Scanner."""

    open_in_frida = pyqtSignal(str)

    def __init__(self, device_manager: DeviceManager, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._last_report: Optional[PackageAuditReport] = None
        self._last_yara_matches: list[YaraMatch] = []
        self._init_ui()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        title = QLabel("Component Security Audit & YARA Rule Lab")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        self.sub_tabs = QTabWidget()
        self.sub_tabs.addTab(self._build_audit_subtab(), "Component & OWASP MASVS Audit")
        self.sub_tabs.addTab(self._build_yara_subtab(), "YARA Rule Studio & Scanner")
        layout.addWidget(self.sub_tabs, 1)

    # --- Public cross-tab entry point ---

    def audit_package(self, package: str) -> None:
        self.sub_tabs.setCurrentIndex(0)
        self.pkg_combo.setCurrentText(package)
        self._run_package_audit()

    # --- Sub-tab 1: Component & OWASP MASVS Auditor ---

    def _build_audit_subtab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setSpacing(8)

        bar = QHBoxLayout()
        bar.addWidget(QLabel("Package:"))
        self.pkg_combo = QComboBox()
        self.pkg_combo.setEditable(True)
        self.pkg_combo.setMinimumWidth(280)
        self.pkg_combo.lineEdit().setPlaceholderText("com.example.app")
        bar.addWidget(self.pkg_combo, 1)

        load_btn = QPushButton("Load Apps")
        load_btn.clicked.connect(self._load_packages)
        self.audit_btn = QPushButton("Audit Surface")
        self.audit_btn.setObjectName("PrimaryButton")
        self.audit_btn.clicked.connect(self._run_package_audit)
        frida_btn = QPushButton("Send to Frida")
        frida_btn.clicked.connect(self._send_to_frida)
        self.export_audit_btn = QPushButton("Export JSON")
        self.export_audit_btn.setEnabled(False)
        self.export_audit_btn.clicked.connect(self._export_audit_json)

        for b in (load_btn, self.audit_btn, frida_btn, self.export_audit_btn):
            bar.addWidget(b)
        l.addLayout(bar)

        self.audit_summary_lbl = QLabel("Select an installed Android package and click 'Audit Surface' (no root required).")
        self.audit_summary_lbl.setObjectName("MutedLabel")
        self.audit_summary_lbl.setWordWrap(True)
        l.addWidget(self.audit_summary_lbl)

        inner_tabs = QTabWidget()

        # Tab A: Exported Components
        comp_w = QWidget()
        cl = QVBoxLayout(comp_w)
        cl.setContentsMargins(6, 6, 6, 6)
        self.comp_table = QTableWidget(0, 5)
        self.comp_table.setHorizontalHeaderLabels(["Risk", "Type", "Component Name", "Actions / Authority", "Notes"])
        self.comp_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.comp_table.horizontalHeader().setStretchLastSection(True)
        self.comp_table.setColumnWidth(0, 75)
        self.comp_table.setColumnWidth(1, 85)
        self.comp_table.setColumnWidth(2, 330)
        self.comp_table.setColumnWidth(3, 240)
        self.comp_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.comp_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.comp_table.setAlternatingRowColors(True)
        cl.addWidget(self.comp_table, 1)

        comp_act = QHBoxLayout()
        self.comp_uri_edit = QLineEdit()
        self.comp_uri_edit.setPlaceholderText("Optional URI for Activity/Provider test (e.g. content://authority/table)")
        invoke_btn = QPushButton("Invoke / Query Selected")
        invoke_btn.setObjectName("PrimaryButton")
        invoke_btn.clicked.connect(self._invoke_selected_component)
        copy_cmd_btn = QPushButton("Copy ADB Command")
        copy_cmd_btn.clicked.connect(self._copy_component_cmd)
        comp_act.addWidget(self.comp_uri_edit, 1)
        comp_act.addWidget(invoke_btn)
        comp_act.addWidget(copy_cmd_btn)
        cl.addLayout(comp_act)
        inner_tabs.addTab(comp_w, "Exported Components & IPC")

        # Tab B: OWASP MASVS Findings
        masvs_w = QWidget()
        ml = QVBoxLayout(masvs_w)
        ml.setContentsMargins(6, 6, 6, 6)
        self.masvs_table = QTableWidget(0, 3)
        self.masvs_table.setHorizontalHeaderLabels(["Severity", "OWASP MASVS Finding", "Recommended Remediation"])
        self.masvs_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.masvs_table.horizontalHeader().setStretchLastSection(True)
        self.masvs_table.setColumnWidth(0, 90)
        self.masvs_table.setColumnWidth(1, 340)
        self.masvs_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.masvs_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.masvs_table.setAlternatingRowColors(True)
        ml.addWidget(self.masvs_table, 1)
        inner_tabs.addTab(masvs_w, "OWASP MASVS Findings")

        # Tab C: Deep Links
        dl_w = QWidget()
        dll = QVBoxLayout(dl_w)
        dll.setContentsMargins(6, 6, 6, 6)
        self.dl_table = QTableWidget(0, 4)
        self.dl_table.setHorizontalHeaderLabels(["Scheme", "Host", "Path", "Component"])
        self.dl_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.dl_table.horizontalHeader().setStretchLastSection(True)
        self.dl_table.setColumnWidth(0, 100)
        self.dl_table.setColumnWidth(1, 200)
        self.dl_table.setColumnWidth(2, 160)
        self.dl_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.dl_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.dl_table.setAlternatingRowColors(True)
        dll.addWidget(self.dl_table, 1)

        dl_row = QHBoxLayout()
        launch_dl_btn = QPushButton("Launch Selected Deep Link")
        launch_dl_btn.setObjectName("PrimaryButton")
        launch_dl_btn.clicked.connect(self._launch_selected_deeplink)
        dl_row.addStretch()
        dl_row.addWidget(launch_dl_btn)
        dll.addLayout(dl_row)
        inner_tabs.addTab(dl_w, "Deep Links & URI Schemes")

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(inner_tabs)
        self.audit_console = OutputConsole("Component Audit & IPC Console")
        self.audit_console.setMaximumHeight(180)
        splitter.addWidget(self.audit_console)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)
        l.addWidget(splitter, 1)
        return w

    def _load_packages(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device first.")
            return
        run_async(
            self.dm.execute_shell,
            "pm list packages -3",
            False,
            on_finished=self._on_packages_loaded,
        )

    def _on_packages_loaded(self, res: tuple[int, str]) -> None:
        rc, out = res
        if rc != 0:
            return
        pkgs = sorted(line[8:].strip() for line in out.splitlines() if line.startswith("package:"))
        cur = self.pkg_combo.currentText()
        self.pkg_combo.clear()
        self.pkg_combo.addItems(pkgs)
        if cur:
            self.pkg_combo.setCurrentText(cur)
        self.audit_console.append_line(f"Loaded {len(pkgs)} third-party package(s).")

    def _run_package_audit(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device first.")
            return
        pkg = self.pkg_combo.currentText().strip()
        if not pkg:
            CopyableMessageBox.warn(self, "Missing Package", "Enter or select a package name.")
            return
        self.audit_btn.setEnabled(False)
        self.audit_btn.setText("Auditing...")
        self.audit_console.append_line(f"Running dumpsys package audit for {pkg}...")

        def _done(report: PackageAuditReport) -> None:
            self.audit_btn.setEnabled(True)
            self.audit_btn.setText("Audit Surface")
            self._populate_audit(report)

        def _err(err: str) -> None:
            self.audit_btn.setEnabled(True)
            self.audit_btn.setText("Audit Surface")
            self.audit_console.append_line(f"[ERROR] Audit failed: {err}")

        run_async(audit_device_package, self.dm, pkg, on_finished=_done, on_error=_err)

    def _populate_audit(self, report: PackageAuditReport) -> None:
        self._last_report = report
        self.export_audit_btn.setEnabled(True)

        flags = []
        if report.debuggable:
            flags.append("DEBUGGABLE")
        if report.allow_backup:
            flags.append("ALLOW_BACKUP")
        if report.cleartext_traffic:
            flags.append("CLEARTEXT")
        flag_txt = ", ".join(flags) if flags else "Hardened flags"

        self.audit_summary_lbl.setText(
            f"<b>{report.package}</b> v{report.version_name or '?'} (targetSdk={report.target_sdk or '?'}, UID={report.uid or '?'})  •  "
            f"Components: <b>{len(report.components)}</b>  •  Providers: <b>{len(report.providers)}</b>  •  "
            f"Deep Links: <b>{len(report.deep_links)}</b>  •  Flags: <b>{flag_txt}</b>"
        )

        # Populate Components
        self.comp_table.setRowCount(0)
        for comp in report.components:
            row = self.comp_table.rowCount()
            self.comp_table.insertRow(row)
            r_item = QTableWidgetItem(comp.risk)
            r_item.setForeground(QColor(_SEV_COLORS.get(comp.risk, "#94a3b8")))
            r_item.setData(Qt.ItemDataRole.UserRole, comp)
            extra = (
                f"content://{comp.authority}" if comp.authority else ", ".join(comp.actions[:3])
            )
            self.comp_table.setItem(row, 0, r_item)
            self.comp_table.setItem(row, 1, QTableWidgetItem(comp.kind))
            self.comp_table.setItem(row, 2, QTableWidgetItem(comp.name))
            self.comp_table.setItem(row, 3, QTableWidgetItem(extra))
            self.comp_table.setItem(row, 4, QTableWidgetItem(comp.notes))

        # Populate OWASP MASVS Findings
        self.masvs_table.setRowCount(0)
        for sev, title, rem in report.findings:
            row = self.masvs_table.rowCount()
            self.masvs_table.insertRow(row)
            s_item = QTableWidgetItem(sev)
            s_item.setForeground(QColor(_SEV_COLORS.get(sev, "#94a3b8")))
            self.masvs_table.setItem(row, 0, s_item)
            self.masvs_table.setItem(row, 1, QTableWidgetItem(title))
            self.masvs_table.setItem(row, 2, QTableWidgetItem(rem))

        # Populate Deep Links
        self.dl_table.setRowCount(0)
        for dl in report.deep_links:
            row = self.dl_table.rowCount()
            self.dl_table.insertRow(row)
            s_item = QTableWidgetItem(dl.scheme)
            s_item.setData(Qt.ItemDataRole.UserRole, dl.sample_uri)
            self.dl_table.setItem(row, 0, s_item)
            self.dl_table.setItem(row, 1, QTableWidgetItem(dl.host))
            self.dl_table.setItem(row, 2, QTableWidgetItem(dl.path))
            self.dl_table.setItem(row, 3, QTableWidgetItem(dl.component))

        self.audit_console.append_line(
            f"[OK] Audited {report.package}: {len(report.components)} component(s), "
            f"{len(report.findings)} MASVS finding(s), {len(report.deep_links)} deep link(s)."
        )

    def _selected_component(self) -> Optional[ComponentInfo]:
        row = self.comp_table.currentRow()
        if row < 0:
            return None
        item = self.comp_table.item(row, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _invoke_selected_component(self) -> None:
        comp = self._selected_component()
        if not comp:
            CopyableMessageBox.warn(self, "No Selection", "Select a component row first.")
            return
        if not self.dm.current_device:
            return
        cmd = build_component_launch_cmd(comp, self.comp_uri_edit.text())
        self.audit_console.append_line(f"$ adb shell {cmd}")
        run_async(
            self.dm.execute_shell,
            cmd,
            False,
            on_finished=lambda r: self.audit_console.append_line(r[1] or f"(rc={r[0]})"),
            on_error=lambda e: self.audit_console.append_line(f"[ERROR] {e}"),
        )

    def _copy_component_cmd(self) -> None:
        comp = self._selected_component()
        if not comp:
            return
        cmd = f"adb shell {build_component_launch_cmd(comp, self.comp_uri_edit.text())}"
        QApplication.clipboard().setText(cmd)
        self.audit_console.append_line(f"Copied to clipboard: {cmd}")

    def _launch_selected_deeplink(self) -> None:
        row = self.dl_table.currentRow()
        if row < 0 or not self.dm.current_device:
            return
        uri = str(self.dl_table.item(row, 0).data(Qt.ItemDataRole.UserRole) or "")
        if not uri:
            return
        cmd = f"am start -a android.intent.action.VIEW -d {shell_quote(uri)}"
        self.audit_console.append_line(f"$ adb shell {cmd}")
        run_async(
            self.dm.execute_shell,
            cmd,
            False,
            on_finished=lambda r: self.audit_console.append_line(r[1] or f"(rc={r[0]})"),
        )

    def _send_to_frida(self) -> None:
        pkg = self.pkg_combo.currentText().strip()
        if pkg:
            self.open_in_frida.emit(pkg)

    def _export_audit_json(self) -> None:
        if not self._last_report:
            return
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Component Audit",
            f"audit_{self._last_report.package}_{int(time.time())}.json",
            "JSON (*.json)",
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._last_report.to_dict(), f, indent=2)
            self.audit_console.append_line(f"[OK] Saved audit JSON to {path}")

    # --- Sub-tab 2: YARA Rule Studio & Scanner ---

    def _build_yara_subtab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setSpacing(8)

        top = QHBoxLayout()
        self.yara_target_edit = QLineEdit()
        self.yara_target_edit.setPlaceholderText("Select local APK, DEX, ELF (.so), or binary file to scan...")
        browse_btn = QPushButton("Browse File / APK")
        browse_btn.clicked.connect(self._browse_yara_target)
        self.yara_scan_btn = QPushButton("Run YARA Scan")
        self.yara_scan_btn.setObjectName("PrimaryButton")
        self.yara_scan_btn.clicked.connect(self._run_yara_scan)
        load_yar_btn = QPushButton("Load .yar")
        load_yar_btn.clicked.connect(self._load_yara_file)
        save_yar_btn = QPushButton("Save .yar")
        save_yar_btn.clicked.connect(self._save_yara_file)
        reset_yar_btn = QPushButton("Reset Built-in")
        reset_yar_btn.clicked.connect(lambda: self.yara_editor.setPlainText(DEFAULT_ANDROID_YARA_RULES))
        self.export_yara_btn = QPushButton("Export Matches")
        self.export_yara_btn.setEnabled(False)
        self.export_yara_btn.clicked.connect(self._export_yara_matches)

        top.addWidget(self.yara_target_edit, 1)
        for b in (browse_btn, self.yara_scan_btn, load_yar_btn, save_yar_btn, reset_yar_btn, self.export_yara_btn):
            top.addWidget(b)
        l.addLayout(top)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.yara_editor = QPlainTextEdit()
        self.yara_editor.setObjectName("Terminal")
        self.yara_editor.setPlainText(DEFAULT_ANDROID_YARA_RULES)
        splitter.addWidget(self.yara_editor)

        self.yara_table = QTableWidget(0, 6)
        self.yara_table.setHorizontalHeaderLabels(["Severity", "Rule", "Category", "Target Entry", "Hits", "Preview / Description"])
        self.yara_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.yara_table.horizontalHeader().setStretchLastSection(True)
        self.yara_table.setColumnWidth(0, 85)
        self.yara_table.setColumnWidth(1, 220)
        self.yara_table.setColumnWidth(2, 140)
        self.yara_table.setColumnWidth(3, 210)
        self.yara_table.setColumnWidth(4, 55)
        self.yara_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.yara_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.yara_table.setAlternatingRowColors(True)
        splitter.addWidget(self.yara_table)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 1)
        l.addWidget(splitter, 1)

        self.yara_status = QLabel("Pure-Python YARA engine ready (supports text, nocase/wide, hex ?? wildcards, regex & boolean conditions).")
        self.yara_status.setObjectName("MutedLabel")
        l.addWidget(self.yara_status)
        return w

    def _browse_yara_target(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select APK or Binary to Scan", "", "Android / Binaries (*.apk *.dex *.so *.zip *.bin);;All Files (*)"
        )
        if path:
            self.yara_target_edit.setText(path)

    def _load_yara_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Load YARA Rules", "", "YARA Rules (*.yar *.yara);;All Files (*)")
        if path:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                self.yara_editor.setPlainText(f.read())

    def _save_yara_file(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save YARA Rules", "android_rules.yar", "YARA Rules (*.yar)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.yara_editor.toPlainText())

    def _run_yara_scan(self) -> None:
        target = self.yara_target_edit.text().strip()
        if not target or not os.path.isfile(target):
            CopyableMessageBox.warn(self, "Missing Target", "Select an existing local APK or binary file to scan.")
            return
        try:
            rules = parse_yara_rules(self.yara_editor.toPlainText())
        except Exception as exc:
            CopyableMessageBox.warn(self, "YARA Syntax Error", str(exc))
            return

        self.yara_scan_btn.setEnabled(False)
        self.yara_scan_btn.setText("Scanning...")
        self.yara_status.setText(f"Compiled {len(rules)} YARA rule(s) — scanning {os.path.basename(target)}...")

        def _done(matches: list[YaraMatch]) -> None:
            self.yara_scan_btn.setEnabled(True)
            self.yara_scan_btn.setText("Run YARA Scan")
            self._last_yara_matches = matches
            self.export_yara_btn.setEnabled(bool(matches))
            self.yara_table.setRowCount(0)
            for m in matches:
                row = self.yara_table.rowCount()
                self.yara_table.insertRow(row)
                s_item = QTableWidgetItem(m.severity)
                s_item.setForeground(QColor(_SEV_COLORS.get(m.severity, "#94a3b8")))
                preview = "; ".join(f"{h.identifier}@0x{h.offset:x}={h.matched_preview}" for h in m.hits[:3])
                if m.description:
                    preview = f"{m.description} | {preview}" if preview else m.description
                self.yara_table.setItem(row, 0, s_item)
                self.yara_table.setItem(row, 1, QTableWidgetItem(m.rule_name))
                self.yara_table.setItem(row, 2, QTableWidgetItem(m.category))
                self.yara_table.setItem(row, 3, QTableWidgetItem(m.target))
                self.yara_table.setItem(row, 4, QTableWidgetItem(str(len(m.hits))))
                self.yara_table.setItem(row, 5, QTableWidgetItem(preview))
            self.yara_status.setText(
                f"Scan complete: {len(matches)} match(es) across {len(rules)} rule(s) on {os.path.basename(target)}."
            )

        def _err(err: str) -> None:
            self.yara_scan_btn.setEnabled(True)
            self.yara_scan_btn.setText("Run YARA Scan")
            self.yara_status.setText(f"[ERROR] YARA scan failed: {err}")

        run_async(scan_file_or_apk, target, rules, on_finished=_done, on_error=_err)

    def _export_yara_matches(self) -> None:
        if not self._last_yara_matches:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export YARA Matches", f"yara_matches_{int(time.time())}.json", "JSON (*.json)"
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                json.dump([m.to_dict() for m in self._last_yara_matches], f, indent=2)
            self.yara_status.setText(f"Saved {len(self._last_yara_matches)} YARA match(es) to {path}.")
