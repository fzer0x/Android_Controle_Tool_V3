"""Bootloader, Fastboot, Fastbootd, A/B Slots, ADB Sideload & TWRP Recovery Tab."""

from __future__ import annotations

from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import run_async
from act.core.device_manager import DeviceManager
from act.ui.widgets import CopyableMessageBox, OutputConsole


class BootloaderTab(QWidget):
    """Fastboot, Fastbootd, A/B Slot Manager, Magisk/KSU Image Flasher, Sideload & TWRP."""

    PARTITIONS = [
        "init_boot", "boot", "vendor_boot", "recovery", "vbmeta",
        "dtbo", "system", "vendor", "product", "super", "userdata", "cache",
    ]

    def __init__(self, device_manager: DeviceManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._init_ui()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        title = QLabel("Bootloader, Fastboot, Fastbootd & Recovery")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        grid = QGridLayout()
        grid.setSpacing(10)

        # 1. Partition Flasher
        flash_box = QGroupBox("Fastboot Partition Flasher & Live Boot")
        fg = QGridLayout(flash_box)
        self.part_combo = QComboBox()
        self.part_combo.setEditable(True)
        self.part_combo.addItems(self.PARTITIONS)
        self.img_edit = QLineEdit()
        self.img_edit.setPlaceholderText("Select .img file (e.g. magisk_patched_init_boot.img)...")
        browse_img = QPushButton("Browse")
        browse_img.clicked.connect(self._browse_img)
        self.vbmeta_flags = QCheckBox("--disable-verity --disable-verification (for vbmeta)")

        flash_btn = QPushButton("Flash Partition")
        flash_btn.setObjectName("DangerButton")
        flash_btn.clicked.connect(self._flash_partition)
        boot_btn = QPushButton("Live Boot (No Flash)")
        boot_btn.setObjectName("PrimaryButton")
        boot_btn.clicked.connect(self._boot_image)
        erase_btn = QPushButton("Erase Partition")
        erase_btn.setObjectName("DangerButton")
        erase_btn.clicked.connect(self._erase_partition)

        fg.addWidget(QLabel("Partition:"), 0, 0)
        fg.addWidget(self.part_combo, 0, 1)
        fg.addWidget(self.vbmeta_flags, 0, 2, 1, 2)
        fg.addWidget(QLabel("Image File:"), 1, 0)
        fg.addWidget(self.img_edit, 1, 1, 1, 2)
        fg.addWidget(browse_img, 1, 3)
        fg.addWidget(flash_btn, 2, 0, 1, 2)
        fg.addWidget(boot_btn, 2, 2)
        fg.addWidget(erase_btn, 2, 3)
        grid.addWidget(flash_box, 0, 0)

        # 2. A/B Slots & Device Info
        slot_box = QGroupBox("A/B Slots, Fastboot Info & Reboots")
        sg = QGridLayout(slot_box)
        fb_actions = [
            ("getvar all", ["getvar", "all"]),
            ("Current Slot", ["getvar", "current-slot"]),
            ("Set Active Slot A", ["--set-active=a"]),
            ("Set Active Slot B", ["--set-active=b"]),
            ("Reboot System", ["reboot"]),
            ("Reboot Bootloader", ["reboot-bootloader"]),
            ("Reboot Fastbootd", ["reboot", "fastboot"]),
            ("Reboot Recovery", ["reboot", "recovery"]),
        ]
        for idx, (lbl, args) in enumerate(fb_actions):
            b = QPushButton(lbl)
            b.clicked.connect(lambda _=False, a=args, t=lbl: self._run_fb(t, a))
            sg.addWidget(b, idx // 2, idx % 2)
        grid.addWidget(slot_box, 0, 1)

        # 3. ADB Sideload & TWRP CLI
        rec_box = QGroupBox("ADB Sideload & TWRP Recovery CLI")
        rg = QGridLayout(rec_box)
        self.zip_edit = QLineEdit()
        self.zip_edit.setPlaceholderText("Select ROM / Magisk / OTA .zip file...")
        browse_zip = QPushButton("Browse ZIP")
        browse_zip.clicked.connect(self._browse_zip)
        sideload_btn = QPushButton("ADB Sideload ZIP")
        sideload_btn.setObjectName("PrimaryButton")
        sideload_btn.clicked.connect(self._sideload)
        twrp_wipe = QPushButton("TWRP Wipe Cache/Dalvik")
        twrp_wipe.clicked.connect(lambda: self._run_adb("TWRP Wipe", ["shell", "twrp wipe cache && twrp wipe dalvik"]))
        twrp_bak = QPushButton("TWRP Backup (Boot+Data)")
        twrp_bak.clicked.connect(lambda: self._run_adb("TWRP Backup", ["shell", "twrp backup BDO"]))

        rg.addWidget(self.zip_edit, 0, 0, 1, 2)
        rg.addWidget(browse_zip, 0, 2)
        rg.addWidget(sideload_btn, 1, 0)
        rg.addWidget(twrp_wipe, 1, 1)
        rg.addWidget(twrp_bak, 1, 2)
        grid.addWidget(rec_box, 1, 0, 1, 2)

        layout.addLayout(grid)

        self.console = OutputConsole("Fastboot / Recovery Output")
        layout.addWidget(self.console, 1)

    def _browse_img(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Image", "", "Image Files (*.img *.bin);;All Files (*)")
        if path:
            self.img_edit.setText(path)

    def _browse_zip(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select ZIP", "", "ZIP Archives (*.zip);;All Files (*)")
        if path:
            self.zip_edit.setText(path)

    def _run_fb(self, label: str, args: list[str]) -> None:
        self.console.append_line(f"\n$ fastboot {' '.join(args)}")
        run_async(
            self.dm.execute_fastboot_command,
            args,
            180,
            on_finished=lambda r: self.console.append_line(r[1] or f"[{label}] rc={r[0]}"),
        )

    def _run_adb(self, label: str, args: list[str]) -> None:
        self.console.append_line(f"\n$ adb {' '.join(args)}")
        run_async(
            self.dm.execute_adb_command,
            args,
            300,
            on_finished=lambda r: self.console.append_line(r[1] or f"[{label}] rc={r[0]}"),
        )

    def _flash_partition(self) -> None:
        part = self.part_combo.currentText().strip()
        img = self.img_edit.text().strip()
        if not part or not img:
            CopyableMessageBox.warn(self, "Missing Input", "Select both a partition and an .img file.")
            return
        if QMessageBox.question(
            self, "Confirm Fastboot Flash",
            f"Flash '{img}' to partition '{part}'?\nMake sure the image matches your exact device & slot!"
        ) != QMessageBox.StandardButton.Yes:
            return
        args = ["flash"]
        if self.vbmeta_flags.isChecked():
            args.extend(["--disable-verity", "--disable-verification"])
        args.extend([part, img])
        self._run_fb(f"Flash {part}", args)

    def _boot_image(self) -> None:
        img = self.img_edit.text().strip()
        if not img:
            return
        self._run_fb("Live Boot", ["boot", img])

    def _erase_partition(self) -> None:
        part = self.part_combo.currentText().strip()
        if not part:
            return
        if QMessageBox.question(self, "Confirm Erase", f"Erase partition '{part}'?") == QMessageBox.StandardButton.Yes:
            self._run_fb(f"Erase {part}", ["erase", part])

    def _sideload(self) -> None:
        z = self.zip_edit.text().strip()
        if not z:
            return
        self._run_adb("ADB Sideload", ["sideload", z])
