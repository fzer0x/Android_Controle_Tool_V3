"""Smart Backup & Restore: Media Pull, Batch APK Backup, ADB .ab Backup, Root Partition Dump."""

from __future__ import annotations

import os
import time

from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import is_valid_partition_name, run_async, shell_quote
from act.core.device_manager import DeviceManager
from act.core.managers import PackageManager
from act.ui.widgets import CopyableMessageBox, OutputConsole


class BackupTab(QWidget):
    """Smart Media/APK Backup, ADB Backup/Restore, and Root Partition DD Dump."""

    def __init__(self, device_manager: DeviceManager, package_manager: PackageManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self.pm = package_manager
        self._init_ui()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        title = QLabel("Smart Backup, Restore & Partition Dumper")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        # 1. Smart Folder & APK Backup
        smart_box = QGroupBox("Smart One-Click Backups")
        sg = QGridLayout(smart_box)
        self.dest_edit = QLineEdit(os.path.join(os.path.expanduser("~"), "AndroidBackups"))
        browse_dest = QPushButton("Choose Folder")
        browse_dest.clicked.connect(self._browse_dest)
        sg.addWidget(QLabel("Backup Folder:"), 0, 0)
        sg.addWidget(self.dest_edit, 0, 1, 1, 2)
        sg.addWidget(browse_dest, 0, 3)

        for idx, (lbl, remote) in enumerate([
            ("Backup DCIM (Photos/Videos)", "/sdcard/DCIM"),
            ("Backup Downloads", "/sdcard/Download"),
            ("Backup Documents", "/sdcard/Documents"),
            ("Backup All User APKs", "__APKS__"),
        ]):
            b = QPushButton(lbl)
            b.setObjectName("PrimaryButton" if idx == 3 else "")
            b.clicked.connect(lambda _=False, r=remote, l=lbl: self._smart_backup(l, r))
            sg.addWidget(b, 1, idx)
        layout.addWidget(smart_box)

        # 2. Legacy ADB .ab Backup / Restore
        ab_box = QGroupBox("ADB Backup / Restore (.ab)")
        ag = QHBoxLayout(ab_box)
        self.cb_apk = QCheckBox("Include APKs")
        self.cb_apk.setChecked(True)
        self.cb_shared = QCheckBox("Include Shared Storage")
        bak_btn = QPushButton("Create .ab Backup")
        bak_btn.clicked.connect(self._adb_backup)
        rest_btn = QPushButton("Restore .ab Backup")
        rest_btn.clicked.connect(self._adb_restore)
        for w in (self.cb_apk, self.cb_shared, bak_btn, rest_btn):
            ag.addWidget(w)
        ag.addStretch()
        layout.addWidget(ab_box)

        # 3. Root Partition DD Dumper
        dd_box = QGroupBox("Root Partition Dumper (dd -> Pull to PC)")
        dg = QHBoxLayout(dd_box)
        self.dump_part = QComboBox()
        self.dump_part.setEditable(True)
        self.dump_part.addItems(["init_boot_a", "init_boot_b", "boot_a", "boot_b", "boot", "vbmeta_a", "recovery", "efs"])
        dump_btn = QPushButton("Dump Partition (Root)")
        dump_btn.setObjectName("PrimaryButton")
        dump_btn.clicked.connect(self._dump_partition)
        dg.addWidget(QLabel("Partition (/dev/block/by-name/):"))
        dg.addWidget(self.dump_part, 1)
        dg.addWidget(dump_btn)
        layout.addWidget(dd_box)

        self.console = OutputConsole("Backup Log")
        layout.addWidget(self.console, 1)

    def _browse_dest(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Select Backup Directory", self.dest_edit.text())
        if d:
            self.dest_edit.setText(d)

    def _smart_backup(self, label: str, remote: str) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect a device first.")
            return
        base = os.path.join(self.dest_edit.text().strip(), time.strftime("%Y%m%d_%H%M%S"))
        os.makedirs(base, exist_ok=True)
        self.console.append_line(f"Starting: {label} -> {base}")

        if remote == "__APKS__":
            def _apk_worker():
                pkgs = self.pm.list_packages("user")
                ok = 0
                out_dir = os.path.join(base, "apks")
                for p in pkgs:
                    s, _ = self.pm.extract_apk(p["package"], out_dir)
                    if s:
                        ok += 1
                return f"Extracted {ok}/{len(pkgs)} user APKs to {out_dir}"
            run_async(_apk_worker, on_finished=self.console.append_line)
        else:
            run_async(
                self.dm.execute_adb_command,
                ["pull", remote, base],
                600,
                on_finished=lambda r: self.console.append_line(f"[{label}] rc={r[0]} {r[1]}"),
            )

    def _adb_backup(self) -> None:
        if not self.dm.current_device:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save ADB Backup", "backup.ab", "Android Backup (*.ab)")
        if not path:
            return
        cmd = ["backup", "-all", "-f", path]
        if self.cb_apk.isChecked():
            cmd.append("-apk")
        if self.cb_shared.isChecked():
            cmd.append("-shared")
        self.console.append_line("Confirm backup on your Android screen...")
        run_async(
            self.dm.execute_adb_command,
            cmd,
            600,
            on_finished=lambda r: self.console.append_line(f"ADB Backup rc={r[0]}: {r[1]}"),
        )

    def _adb_restore(self) -> None:
        if not self.dm.current_device:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Select ADB Backup", "", "Android Backup (*.ab)")
        if not path:
            return
        self.console.append_line("Confirm restore on your Android screen...")
        run_async(
            self.dm.execute_adb_command,
            ["restore", path],
            600,
            on_finished=lambda r: self.console.append_line(f"ADB Restore rc={r[0]}: {r[1]}"),
        )

    def _dump_partition(self) -> None:
        if not self.dm.current_device:
            return
        part = self.dump_part.currentText().strip()
        if not is_valid_partition_name(part):
            CopyableMessageBox.warn(
                self, "Invalid Partition Name",
                "Partition name may only contain letters, digits, '_', '-', and '.' (no slashes or '..')."
            )
            return
        dest_dir = self.dest_edit.text().strip()
        os.makedirs(dest_dir, exist_ok=True)
        local_img = os.path.join(dest_dir, f"{part}_{int(time.time())}.img")
        self.console.append_line(f"Dumping /dev/block/by-name/{part} -> {local_img}...")

        def _worker():
            src_dev = f"/dev/block/by-name/{part}"
            tmp = f"/data/local/tmp/_act_dump_{part}.img"
            rc, out = self.dm.execute_shell(
                f"dd if={shell_quote(src_dev)} of={shell_quote(tmp)} bs=4M && chmod 644 {shell_quote(tmp)}",
                True,
                timeout=180,
            )
            if rc != 0:
                self.dm.execute_shell(f"rm -f {shell_quote(tmp)}", True, timeout=15)
                return rc, out
            rc2, out2 = self.dm.execute_adb_command(["pull", tmp, local_img], timeout=300)
            self.dm.execute_shell(f"rm -f {shell_quote(tmp)}", True, timeout=15)
            return rc2, f"{out}\n{out2}\nSaved: {local_img}"

        run_async(_worker, on_finished=lambda r: self.console.append_line(r[1]))
