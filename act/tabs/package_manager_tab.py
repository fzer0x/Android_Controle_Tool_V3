"""PowerUser Package Manager: Split APKs, APK Extraction, Permissions, AppOps, Debloat."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from typing import Any

from PyQt6.QtCore import QStandardPaths, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import run_async
from act.core.device_manager import DeviceManager
from act.core.managers import PackageManager
from act.ui.widgets import CopyableMessageBox


DEBLOAT_PROFILES: dict[str, list[tuple[str, str]]] = {
    "Google Safe Bloat": [
        ("com.google.android.videos", "Google TV / Play Movies"),
        ("com.google.android.apps.youtube.music", "YouTube Music"),
        ("com.google.android.apps.subscriptions.red", "Google One"),
        ("com.google.android.apps.podcasts", "Google Podcasts"),
        ("com.google.android.apps.tachyon", "Google Meet / Duo"),
        ("com.google.android.feedback", "Google Market Feedback Agent"),
        ("com.google.android.apps.wellbeing", "Digital Wellbeing"),
        ("com.google.android.apps.googleassistant", "Google Assistant"),
        ("com.google.ar.core", "Google Play Services for AR"),
        ("com.google.android.projection.gearhead", "Android Auto"),
    ],
    "Facebook / Meta Stubs": [
        ("com.facebook.appmanager", "Meta App Manager (preinstalled stub)"),
        ("com.facebook.services", "Meta Services (background updater)"),
        ("com.facebook.system", "Meta App Installer (system stub)"),
        ("com.facebook.katana", "Facebook App"),
    ],
    "Samsung Safe Bloat": [
        ("com.samsung.android.bixby.agent", "Bixby Voice"),
        ("com.samsung.android.bixby.wakeup", "Bixby Wakeup"),
        ("com.samsung.android.app.spage", "Samsung Free / Bixby Home"),
        ("com.samsung.android.arzone", "Samsung AR Zone"),
        ("com.samsung.android.ardrawing", "AR Doodle"),
        ("com.samsung.android.game.gamehome", "Samsung Gaming Hub"),
        ("com.samsung.android.kidsinstaller", "Samsung Kids Installer"),
        ("com.microsoft.appmanager", "Link to Windows stub"),
    ],
    "Xiaomi / MIUI / HyperOS Safe Bloat": [
        ("com.miui.analytics", "MIUI Analytics Telemetry"),
        ("com.miui.msa.global", "MIUI System Ads (MSA)"),
        ("com.miui.daemon", "MIUI Daemon Telemetry"),
        ("com.miui.yellowpage", "MIUI Yellow Pages"),
        ("com.xiaomi.mipicks", "GetApps Store"),
        ("com.xiaomi.glgm", "Xiaomi Games"),
        ("com.miui.bugreport", "MIUI Feedback / Bugreport"),
    ],
    "OEM Telemetry & Partner Stubs": [
        ("com.miui.analytics", "MIUI Analytics"),
        ("com.google.android.feedback", "Google Feedback Agent"),
        ("com.facebook.services", "Meta Services"),
        ("com.facebook.appmanager", "Meta App Manager"),
        ("com.amazon.appmanager", "Amazon App Manager Stub"),
        ("com.netflix.partner.activation", "Netflix Partner Activation"),
    ],
}


def _debloat_history_path() -> str:
    base = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppDataLocation)
    if not base:
        base = os.path.join(os.path.expanduser("~"), ".android_control_tool")
    os.makedirs(base, exist_ok=True)
    return os.path.join(base, "debloat_history.json")


class PackageManagerTab(QWidget):
    """Full-featured Package Manager with Split APK install, Permissions & AppOps editor."""

    open_in_frida = pyqtSignal(str)
    open_in_app_data = pyqtSignal(str)
    open_in_logcat = pyqtSignal(str)
    open_apk_in_re = pyqtSignal(str)
    open_in_audit = pyqtSignal(str)

    _history_lock = threading.Lock()

    COMMON_APPOPS = [
        "RUN_IN_BACKGROUND",
        "RUN_ANY_IN_BACKGROUND",
        "WAKE_LOCK",
        "COARSE_LOCATION",
        "FINE_LOCATION",
        "READ_CLIPBOARD",
        "WRITE_CLIPBOARD",
        "SYSTEM_ALERT_WINDOW",
        "CAMERA",
        "RECORD_AUDIO",
        "POST_NOTIFICATION",
    ]

    def __init__(self, device_manager: DeviceManager, package_manager: PackageManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self.pm = package_manager
        self._all_packages: list[dict[str, str]] = []
        self._current_pkg: str = ""
        self._init_ui()
        self.dm.current_device_changed.connect(self._on_device_changed)

    def _on_device_changed(self, dev_id: str) -> None:
        self._all_packages.clear()
        self._current_pkg = ""
        self.pkg_tree.clear()
        self.perm_list.clear()
        self.appops_list.clear()
        self.info_label.setText("Select a package to inspect details, permissions, and AppOps.")
        if dev_id and self.isVisible():
            self.refresh_packages()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        # Header + Filter bar
        hdr = QHBoxLayout()
        title = QLabel("Package Manager & App Inspector")
        title.setObjectName("SectionTitle")
        hdr.addWidget(title)
        hdr.addStretch()

        self.filter_combo = QComboBox()
        self.filter_combo.addItems(["all", "user", "system", "disabled", "enabled"])
        self.filter_combo.currentTextChanged.connect(lambda _: self.refresh_packages())
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Filter packages (name or path)...")
        self.search_edit.setMinimumWidth(240)
        self.search_edit.textChanged.connect(self._apply_search)

        ref_btn = QPushButton("Refresh")
        ref_btn.clicked.connect(self.refresh_packages)
        debloat_btn = QPushButton("Debloat Profiles & Restore")
        debloat_btn.clicked.connect(self._open_debloat_dialog)
        inst_btn = QPushButton("Install APK / Split-APK")
        inst_btn.setObjectName("PrimaryButton")
        inst_btn.clicked.connect(self._install_apk)

        hdr.addWidget(QLabel("Scope:"))
        hdr.addWidget(self.filter_combo)
        hdr.addWidget(self.search_edit)
        hdr.addWidget(ref_btn)
        hdr.addWidget(debloat_btn)
        hdr.addWidget(inst_btn)
        layout.addLayout(hdr)

        # Splitter: Package list (left) + Inspector & Permissions/AppOps (right)
        splitter = QSplitter(Qt.Orientation.Horizontal)

        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 4, 0)
        self.pkg_tree = QTreeWidget()
        self.pkg_tree.setHeaderLabels(["Package Name", "Type", "State"])
        self.pkg_tree.setAlternatingRowColors(True)
        self.pkg_tree.setSelectionMode(QTreeWidget.SelectionMode.ExtendedSelection)
        self.pkg_tree.itemSelectionChanged.connect(self._on_pkg_selected)
        ll.addWidget(self.pkg_tree, 1)

        # Batch action bar
        act1 = QHBoxLayout()
        for label, cb, style in [
            ("Launch", self._launch_selected, None),
            ("Force Stop", lambda: self._batch_op("Force Stop", self.pm.force_stop), None),
            ("Clear Data", lambda: self._batch_op("Clear Data", self.pm.clear_data), None),
            ("Extract APK", self._extract_selected, "PrimaryButton"),
        ]:
            b = QPushButton(label)
            if style:
                b.setObjectName(style)
            b.clicked.connect(cb)
            act1.addWidget(b)
        ll.addLayout(act1)

        act2 = QHBoxLayout()
        for label, cb, style in [
            ("Disable / Freeze", lambda: self._batch_op("Disable", lambda p: self.pm.set_enabled(p, False)), None),
            ("Enable / Unfreeze", lambda: self._batch_op("Enable", lambda p: self.pm.set_enabled(p, True)), None),
            ("Debloat (--user 0)", self._debloat_selected, "DangerButton"),
            ("Uninstall", self._uninstall_selected, "DangerButton"),
        ]:
            b = QPushButton(label)
            if style:
                b.setObjectName(style)
            b.clicked.connect(cb)
            act2.addWidget(b)
        ll.addLayout(act2)

        # Right: Inspector
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(4, 0, 0, 0)
        rl.setSpacing(8)

        info_box = QGroupBox("Package Metadata & Cross-Tab Workflows")
        il = QVBoxLayout(info_box)
        self.info_label = QLabel("Select a package to inspect details, permissions, and AppOps.")
        self.info_label.setWordWrap(True)
        self.info_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        il.addWidget(self.info_label)

        wf_row = QHBoxLayout()
        for lbl, cb in [
            ("→ Frida Studio", self._send_to_frida),
            ("→ Component Audit", self._send_to_audit),
            ("→ App Data (Root)", self._send_to_app_data),
            ("→ Live Logcat", self._send_to_logcat),
            ("→ Extract & Audit APK", self._extract_and_audit_apk),
        ]:
            b = QPushButton(lbl)
            b.setFixedHeight(26)
            b.clicked.connect(cb)
            wf_row.addWidget(b)
        wf_row.addStretch()
        il.addLayout(wf_row)
        rl.addWidget(info_box)

        perm_box = QGroupBox("Permissions Manager (Grant / Revoke)")
        pl = QVBoxLayout(perm_box)
        self.perm_list = QListWidget()
        pl.addWidget(self.perm_list, 1)
        pbtns = QHBoxLayout()
        grant_btn = QPushButton("Grant Selected")
        grant_btn.setObjectName("SuccessButton")
        grant_btn.clicked.connect(lambda: self._toggle_perm(True))
        revoke_btn = QPushButton("Revoke Selected")
        revoke_btn.setObjectName("DangerButton")
        revoke_btn.clicked.connect(lambda: self._toggle_perm(False))
        pbtns.addWidget(grant_btn)
        pbtns.addWidget(revoke_btn)
        pl.addLayout(pbtns)
        rl.addWidget(perm_box, 1)

        ops_box = QGroupBox("AppOps Inspector & Control")
        ovl = QVBoxLayout(ops_box)
        self.appops_list = QListWidget()
        self.appops_list.setMaximumHeight(110)
        self.appops_list.itemClicked.connect(self._on_appop_clicked)
        ovl.addWidget(self.appops_list)
        ol = QHBoxLayout()
        self.appops_combo = QComboBox()
        self.appops_combo.addItems(self.COMMON_APPOPS)
        self.appops_combo.setEditable(True)
        self.appops_mode = QComboBox()
        self.appops_mode.addItems(["allow", "ignore", "deny", "default"])
        ops_apply = QPushButton("Apply AppOp")
        ops_apply.clicked.connect(self._apply_appop)
        ol.addWidget(self.appops_combo, 2)
        ol.addWidget(self.appops_mode, 1)
        ol.addWidget(ops_apply)
        ovl.addLayout(ol)
        rl.addWidget(ops_box)

        splitter.addWidget(left)
        splitter.addWidget(right)
        splitter.setSizes([640, 480])
        layout.addWidget(splitter, 1)

        self.status_lbl = QLabel("Ready.")
        self.status_lbl.setObjectName("MutedLabel")
        layout.addWidget(self.status_lbl)

    def refresh_packages(self) -> None:
        if not self.dm.current_device:
            return
        mode = self.filter_combo.currentText()
        self.status_lbl.setText(f"Loading packages ({mode})...")
        run_async(
            self.pm.list_packages,
            mode,
            on_finished=self._on_packages_loaded,
            on_error=lambda e: self.status_lbl.setText(f"Error: {e}"),
        )

    def _on_packages_loaded(self, pkgs: list[dict[str, str]]) -> None:
        self._all_packages = pkgs
        self._apply_search(self.search_edit.text())

    def _apply_search(self, query: str) -> None:
        q = query.strip().lower()
        self.pkg_tree.clear()
        shown = 0
        for p in self._all_packages:
            if q and q not in p["package"].lower() and q not in p["apk_path"].lower():
                continue
            item = QTreeWidgetItem([p["package"], p["type"], p["state"]])
            item.setData(0, Qt.ItemDataRole.UserRole, p)
            self.pkg_tree.addTopLevelItem(item)
            shown += 1
        self.pkg_tree.resizeColumnToContents(0)
        self.status_lbl.setText(f"Showing {shown} / {len(self._all_packages)} packages.")

    def _selected_packages(self) -> list[str]:
        return [it.text(0) for it in self.pkg_tree.selectedItems()]

    def _on_pkg_selected(self) -> None:
        pkgs = self._selected_packages()
        if not pkgs:
            return
        pkg = pkgs[0]
        self._current_pkg = pkg
        self.info_label.setText(f"Inspecting {pkg}...")
        run_async(self.pm.get_package_details, pkg, on_finished=self._show_details)
        run_async(self.pm.get_appops, pkg, on_finished=lambda ops, p=pkg: self._show_appops(p, ops))

    def _show_appops(self, pkg: str, ops: list[tuple[str, str]]) -> None:
        if pkg != self._current_pkg:
            return
        self.appops_list.clear()
        for op, mode in ops:
            it = QListWidgetItem(f"{op}:  {mode}")
            it.setData(Qt.ItemDataRole.UserRole, (op, mode))
            self.appops_list.addItem(it)

    def _on_appop_clicked(self, item: QListWidgetItem) -> None:
        data = item.data(Qt.ItemDataRole.UserRole)
        if data:
            op, mode = data
            self.appops_combo.setCurrentText(op)
            if mode in ("allow", "ignore", "deny", "default"):
                self.appops_mode.setCurrentText(mode)

    def _send_to_frida(self) -> None:
        if self._current_pkg:
            self.open_in_frida.emit(self._current_pkg)

    def _send_to_audit(self) -> None:
        if self._current_pkg:
            self.open_in_audit.emit(self._current_pkg)

    def _send_to_app_data(self) -> None:
        if self._current_pkg:
            self.open_in_app_data.emit(self._current_pkg)

    def _send_to_logcat(self) -> None:
        if self._current_pkg:
            self.open_in_logcat.emit(self._current_pkg)

    def _extract_and_audit_apk(self) -> None:
        if not self._current_pkg or not self.dm.current_device:
            return
        pkg = self._current_pkg
        dest = os.path.join(tempfile.gettempdir(), "act_apk_audit")
        self.status_lbl.setText(f"Extracting {pkg} for static audit...")

        def _worker() -> str:
            ok, msg = self.pm.extract_apk(pkg, dest)
            if not ok:
                raise RuntimeError(msg)
            base_apk = os.path.join(dest, f"{pkg}.apk")
            if os.path.isfile(base_apk):
                return base_apk
            for fn in sorted(os.listdir(dest)):
                if fn.startswith(f"{pkg}_") and fn.endswith(".apk"):
                    return os.path.join(dest, fn)
            raise RuntimeError("Extracted APK file not found.")

        run_async(
            _worker,
            on_finished=lambda p: (self.status_lbl.setText(f"Opened {os.path.basename(p)} in APK Audit."), self.open_apk_in_re.emit(p)),
            on_error=lambda e: self.status_lbl.setText(f"Extract & Audit failed: {e}"),
        )

    def _show_details(self, info: dict[str, Any]) -> None:
        if info.get("package") != self._current_pkg:
            return
        lines = [
            f"<b>Package:</b> {info.get('package')}",
            f"<b>Version:</b> {info.get('version_name', '?')} (code {info.get('version_code', '?')})",
            f"<b>SDK:</b> target={info.get('target_sdk', '?')} | min={info.get('min_sdk', '?')} | UID={info.get('uid', '?')}",
            f"<b>Installer:</b> {info.get('installer', 'unknown')}",
            f"<b>Updated:</b> {info.get('last_update', '?')}",
        ]
        self.info_label.setText("<br>".join(lines))
        self.perm_list.clear()
        for perm, granted in info.get("permissions", []):
            badge = "[GRANTED]" if granted else "[DENIED] "
            item = QListWidgetItem(f"{badge}  {perm}")
            item.setData(Qt.ItemDataRole.UserRole, perm)
            self.perm_list.addItem(item)

    def _install_apk(self) -> None:
        if not self.dm.current_device:
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "Select APK or Split-APK Bundle", "",
            "Android Packages (*.apk *.apks *.xapk *.apkm);;All Files (*)"
        )
        if not path:
            return
        self.status_lbl.setText(f"Installing {os.path.basename(path)}...")
        run_async(
            self.pm.install_apk,
            path,
            on_finished=lambda r: (
                self.status_lbl.setText(f"Install rc={r[0]}: {r[1]}"),
                self.refresh_packages(),
            ),
        )

    def _extract_selected(self) -> None:
        pkgs = self._selected_packages()
        if not pkgs:
            return
        dest = QFileDialog.getExistingDirectory(self, "Choose Output Directory for APKs")
        if not dest:
            return
        self.status_lbl.setText(f"Extracting {len(pkgs)} APK(s)...")

        def _worker():
            ok = 0
            for p in pkgs:
                success, _ = self.pm.extract_apk(p, dest)
                if success:
                    ok += 1
            return ok, len(pkgs), dest

        run_async(
            _worker,
            on_finished=lambda r: self.status_lbl.setText(f"Extracted {r[0]}/{r[1]} packages to {r[2]}"),
        )

    def _launch_selected(self) -> None:
        pkgs = self._selected_packages()
        if pkgs:
            run_async(self.pm.launch_package, pkgs[0], on_finished=lambda r: self.status_lbl.setText(f"Launch -> {r[1]}"))

    def _batch_op(self, name: str, fn) -> None:
        pkgs = self._selected_packages()
        if not pkgs:
            return
        self.status_lbl.setText(f"Running {name} on {len(pkgs)} package(s)...")

        def _worker():
            ok = sum(1 for p in pkgs if fn(p)[0] == 0)
            return ok, len(pkgs)

        run_async(
            _worker,
            on_finished=lambda r: (
                self.status_lbl.setText(f"{name}: {r[0]}/{r[1]} succeeded."),
                self.refresh_packages(),
            ),
        )

    def _debloat_selected(self) -> None:
        pkgs = self._selected_packages()
        if not pkgs:
            return
        if QMessageBox.question(
            self, "Safe Debloat (--user 0)",
            f"Uninstall {len(pkgs)} package(s) for user 0? (Reversible via factory reset or pm install-existing)"
        ) != QMessageBox.StandardButton.Yes:
            return
        dev_id = self.dm.current_device or "unknown"
        self.status_lbl.setText(f"Debloating {len(pkgs)} package(s)...")

        def _worker():
            removed = []
            for p in pkgs:
                rc, _ = self.pm.uninstall_package(p, user_zero_only=True)
                if rc == 0:
                    removed.append(p)
            if removed:
                self._record_debloated(dev_id, removed)
            return len(removed), len(pkgs)

        run_async(
            _worker,
            on_finished=lambda r: (
                self.status_lbl.setText(f"Debloat: {r[0]}/{r[1]} succeeded (saved to restore history)."),
                self.refresh_packages(),
            ),
        )

    @staticmethod
    def _load_debloat_history() -> dict[str, list[dict[str, str]]]:
        path = _debloat_history_path()
        if not os.path.isfile(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    @classmethod
    def _save_debloat_history(cls, data: dict[str, list[dict[str, str]]]) -> None:
        path = _debloat_history_path()
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    @classmethod
    def _record_debloated(cls, dev_id: str, packages: list[str]) -> None:
        with cls._history_lock:
            hist = cls._load_debloat_history()
            entries = hist.setdefault(dev_id, [])
            existing = {e.get("package") for e in entries}
            ts = time.strftime("%Y-%m-%d %H:%M:%S")
            for pkg in packages:
                if pkg not in existing:
                    entries.append({"package": pkg, "removed_at": ts})
            cls._save_debloat_history(hist)

    def _open_debloat_dialog(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device first.")
            return
        dev_id = self.dm.current_device
        if self.filter_combo.currentText() == "all" and self._all_packages:
            installed_set = {p["package"] for p in self._all_packages}
        else:
            # Ensure system packages are included even if the main table is filtered to 'user' or 'disabled'
            rc, out = self.dm.execute_shell("pm list packages", timeout=15)
            installed_set = (
                {l[len("package:"):].strip() for l in out.splitlines() if l.startswith("package:")}
                if rc == 0
                else {p["package"] for p in self._all_packages}
            )

        dlg = QDialog(self)
        dlg.setWindowTitle(f"Debloat Profiles & 1-Click Restore — [{dev_id}]")
        dlg.resize(760, 520)
        vl = QVBoxLayout(dlg)

        tabs = QTabWidget()

        # Tab 1: Curated Profiles
        prof_w = QWidget()
        pl = QVBoxLayout(prof_w)
        top = QHBoxLayout()
        prof_combo = QComboBox()
        prof_combo.addItems(list(DEBLOAT_PROFILES.keys()))
        top.addWidget(QLabel("Profile:"))
        top.addWidget(prof_combo, 1)
        pl.addLayout(top)

        prof_list = QListWidget()
        pl.addWidget(prof_list, 1)

        def _populate_profile(name: str) -> None:
            prof_list.clear()
            for pkg, desc in DEBLOAT_PROFILES.get(name, []):
                is_inst = pkg in installed_set
                tag = "[INSTALLED]" if is_inst else "[not present]"
                it = QListWidgetItem(f"{tag}  {pkg}  —  {desc}")
                it.setData(Qt.ItemDataRole.UserRole, pkg)
                it.setFlags(it.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                it.setCheckState(Qt.CheckState.Checked if is_inst else Qt.CheckState.Unchecked)
                prof_list.addItem(it)

        prof_combo.currentTextChanged.connect(_populate_profile)
        _populate_profile(prof_combo.currentText())

        prof_btns = QHBoxLayout()
        run_debloat_btn = QPushButton("Debloat Checked (--user 0)")
        run_debloat_btn.setObjectName("DangerButton")
        prof_btns.addWidget(run_debloat_btn)
        prof_btns.addStretch()
        pl.addLayout(prof_btns)

        # Tab 2: Restore History
        rest_w = QWidget()
        rl = QVBoxLayout(rest_w)
        hist_list = QListWidget()
        hist_list.setSelectionMode(QListWidget.SelectionMode.ExtendedSelection)
        rl.addWidget(hist_list, 1)

        def _refresh_hist() -> None:
            hist_list.clear()
            for entry in self._load_debloat_history().get(dev_id, []):
                pkg = entry.get("package", "")
                ts = entry.get("removed_at", "")
                it = QListWidgetItem(f"{pkg}   (removed {ts})")
                it.setData(Qt.ItemDataRole.UserRole, pkg)
                hist_list.addItem(it)

        _refresh_hist()

        rest_btns = QHBoxLayout()
        restore_sel_btn = QPushButton("Restore Selected (pm install-existing)")
        restore_sel_btn.setObjectName("SuccessButton")
        restore_custom_btn = QPushButton("Restore by Package Name...")
        export_btn = QPushButton("Export List (JSON)")
        import_btn = QPushButton("Import & Restore (JSON)")
        for b in (restore_sel_btn, restore_custom_btn, export_btn, import_btn):
            rest_btns.addWidget(b)
        rl.addLayout(rest_btns)

        dlg_status = QLabel("Ready.")
        dlg_status.setObjectName("MutedLabel")

        def _do_profile_debloat() -> None:
            chosen = [
                prof_list.item(i).data(Qt.ItemDataRole.UserRole)
                for i in range(prof_list.count())
                if prof_list.item(i).checkState() == Qt.CheckState.Checked
            ]
            if not chosen:
                return
            dlg_status.setText(f"Debloating {len(chosen)} package(s)...")

            def _w():
                ok = []
                for p in chosen:
                    rc, _ = self.pm.uninstall_package(p, user_zero_only=True)
                    if rc == 0:
                        ok.append(p)
                if ok:
                    self._record_debloated(dev_id, ok)
                return ok, len(chosen)

            def _done(res):
                ok, total = res
                for p in ok:
                    installed_set.discard(p)
                _populate_profile(prof_combo.currentText())
                _refresh_hist()
                self.refresh_packages()
                dlg_status.setText(f"Debloated {len(ok)}/{total} packages.")

            run_async(_w, on_finished=_done)

        def _restore_packages(pkgs_to_restore: list[str]) -> None:
            if not pkgs_to_restore:
                return
            dlg_status.setText(f"Restoring {len(pkgs_to_restore)} package(s)...")

            def _w():
                ok = []
                for p in pkgs_to_restore:
                    rc, _ = self.pm.restore_package(p)
                    if rc == 0:
                        ok.append(p)
                if ok:
                    hist = self._load_debloat_history()
                    hist[dev_id] = [e for e in hist.get(dev_id, []) if e.get("package") not in set(ok)]
                    self._save_debloat_history(hist)
                return ok, len(pkgs_to_restore)

            def _done(res):
                ok, total = res
                for p in ok:
                    installed_set.add(p)
                _populate_profile(prof_combo.currentText())
                _refresh_hist()
                self.refresh_packages()
                dlg_status.setText(f"Restored {len(ok)}/{total} packages.")

            run_async(_w, on_finished=_done)

        def _restore_custom() -> None:
            pkg, ok = QInputDialog.getText(dlg, "Restore System Package", "Exact package name:")
            if ok and pkg.strip():
                _restore_packages([pkg.strip()])

        def _export_hist() -> None:
            path, _ = QFileDialog.getSaveFileName(dlg, "Export Debloat List", f"debloat_{dev_id}.json", "JSON (*.json)")
            if path:
                entries = self._load_debloat_history().get(dev_id, [])
                with open(path, "w", encoding="utf-8") as f:
                    json.dump({"device": dev_id, "packages": [e["package"] for e in entries]}, f, indent=2)
                dlg_status.setText(f"Exported {len(entries)} packages to {path}")

        def _import_restore() -> None:
            path, _ = QFileDialog.getOpenFileName(dlg, "Import Debloat List", "", "JSON (*.json)")
            if not path:
                return
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                pkgs_list = data.get("packages", []) if isinstance(data, dict) else []
                if pkgs_list:
                    _restore_packages([str(p) for p in pkgs_list])
            except Exception as exc:
                dlg_status.setText(f"Import failed: {exc}")

        run_debloat_btn.clicked.connect(_do_profile_debloat)
        restore_sel_btn.clicked.connect(
            lambda: _restore_packages([it.data(Qt.ItemDataRole.UserRole) for it in hist_list.selectedItems()])
        )
        restore_custom_btn.clicked.connect(_restore_custom)
        export_btn.clicked.connect(_export_hist)
        import_btn.clicked.connect(_import_restore)

        tabs.addTab(prof_w, "Curated Profiles")
        tabs.addTab(rest_w, "Removed History & Restore")
        vl.addWidget(tabs, 1)
        vl.addWidget(dlg_status)
        dlg.exec()

    def _uninstall_selected(self) -> None:
        pkgs = self._selected_packages()
        if not pkgs:
            return
        if QMessageBox.question(
            self, "Confirm Uninstall", f"Uninstall {len(pkgs)} package(s)?"
        ) != QMessageBox.StandardButton.Yes:
            return
        self._batch_op("Uninstall", lambda p: self.pm.uninstall_package(p, user_zero_only=False))

    def _toggle_perm(self, grant: bool) -> None:
        item = self.perm_list.currentItem()
        if not item or not self._current_pkg:
            return
        perm = item.data(Qt.ItemDataRole.UserRole)
        run_async(
            self.pm.grant_permission,
            self._current_pkg,
            perm,
            grant,
            on_finished=lambda r: (
                self.status_lbl.setText(f"{'Grant' if grant else 'Revoke'} {perm}: rc={r[0]} {r[1]}"),
                self._on_pkg_selected(),
            ),
        )

    def _apply_appop(self) -> None:
        if not self._current_pkg:
            return
        op = self.appops_combo.currentText().strip()
        mode = self.appops_mode.currentText().strip()
        run_async(
            self.pm.set_appops,
            self._current_pkg,
            op,
            mode,
            on_finished=lambda r: (
                self.status_lbl.setText(f"AppOps {op}={mode} -> rc={r[0]} {r[1]}"),
                run_async(self.pm.get_appops, self._current_pkg, on_finished=lambda ops, p=self._current_pkg: self._show_appops(p, ops)),
            ),
        )
