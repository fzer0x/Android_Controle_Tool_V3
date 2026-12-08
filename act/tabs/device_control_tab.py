"""Device Control Tab: Input/Keyevents, Clipboard, Screen Recording, Display Tweaks, Power Matrix."""

from __future__ import annotations

import os
import time
from typing import Optional

from PyQt6.QtCore import QProcess, QTimer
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
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import run_async, shell_quote
from act.core.device_manager import DeviceManager
from act.ui.widgets import CopyableMessageBox, OutputConsole


class DeviceControlTab(QWidget):
    """Comprehensive hardware, input, screen recording, and power control."""

    def __init__(self, device_manager: DeviceManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._rec_proc: Optional[QProcess] = None
        self._rec_remote_path = "/sdcard/act_screenrecord.mp4"
        self._rec_local_path = ""
        self._shutting_down: bool = False
        self._init_ui()

    def _init_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)

        title = QLabel("Device Control & Input")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        top_grid = QGridLayout()
        top_grid.setSpacing(12)

        # 1. Hardware & Navigation Keys
        keys_box = QGroupBox("Hardware & Navigation Keyevents")
        kg = QGridLayout(keys_box)
        key_buttons = [
            ("Power", 26, 0, 0), ("Wakeup", 224, 0, 1), ("Sleep", 223, 0, 2), ("Camera", 27, 0, 3),
            ("Vol +", 24, 1, 0), ("Vol -", 25, 1, 1), ("Mute", 164, 1, 2), ("Play/Pause", 85, 1, 3),
            ("Back", 4, 2, 0), ("Home", 3, 2, 1), ("Recents", 187, 2, 2), ("Menu", 82, 2, 3),
            ("Up", 19, 3, 1), ("Left", 21, 4, 0), ("Enter", 66, 4, 1), ("Right", 22, 4, 2),
            ("Down", 20, 5, 1), ("Bright -", 220, 3, 3), ("Bright +", 221, 4, 3), ("Unlock", 82, 5, 3),
        ]
        for label, code, r, c in key_buttons:
            btn = QPushButton(label)
            btn.clicked.connect(lambda _=False, kc=code: self._send_keyevent(kc))
            kg.addWidget(btn, r, c)
        top_grid.addWidget(keys_box, 0, 0)

        # 2. Power & Reboot Matrix
        power_box = QGroupBox("Power & Reboot Matrix")
        pg = QGridLayout(power_box)
        reboots = [
            ("Reboot System", ""),
            ("Recovery", "recovery"),
            ("Bootloader / Fastboot", "bootloader"),
            ("Fastbootd (Userspace)", "fastboot"),
            ("Download / Odin", "download"),
            ("EDL (9008)", "edl"),
            ("ADB Sideload", "sideload"),
            ("Soft Reboot (Root)", "__soft__"),
            ("Power Off", "__poweroff__"),
        ]
        for idx, (lbl, mode) in enumerate(reboots):
            btn = QPushButton(lbl)
            if mode in ("__poweroff__", "edl"):
                btn.setObjectName("DangerButton")
            btn.clicked.connect(lambda _=False, m=mode, t=lbl: self._reboot(m, t))
            pg.addWidget(btn, idx // 3, idx % 3)
        top_grid.addWidget(power_box, 0, 1)

        # 3. Text Input & Clipboard Sync
        text_box = QGroupBox("Text Injection & Clipboard")
        tl = QVBoxLayout(text_box)
        row1 = QHBoxLayout()
        self.text_input = QLineEdit()
        self.text_input.setPlaceholderText("Type text to inject directly into focused Android field...")
        self.text_input.returnPressed.connect(self._send_text)
        send_txt_btn = QPushButton("Send Text")
        send_txt_btn.setObjectName("PrimaryButton")
        send_txt_btn.clicked.connect(self._send_text)
        row1.addWidget(self.text_input)
        row1.addWidget(send_txt_btn)
        tl.addLayout(row1)

        row2 = QHBoxLayout()
        self.clip_input = QLineEdit()
        self.clip_input.setPlaceholderText("Clipboard text...")
        get_clip_btn = QPushButton("Get Device Clipboard")
        get_clip_btn.clicked.connect(self._get_clipboard)
        set_clip_btn = QPushButton("Set Device Clipboard")
        set_clip_btn.clicked.connect(self._set_clipboard)
        row2.addWidget(self.clip_input)
        row2.addWidget(get_clip_btn)
        row2.addWidget(set_clip_btn)
        tl.addLayout(row2)
        top_grid.addWidget(text_box, 1, 0)

        # 4. Screen Recording & Screenshot
        rec_box = QGroupBox("Screen Capture & Recording")
        rl = QGridLayout(rec_box)
        self.rec_res = QComboBox()
        self.rec_res.addItems(["Native", "1920x1080", "1280x720", "720x1280", "1080x2400"])
        self.rec_bitrate = QSpinBox()
        self.rec_bitrate.setRange(1, 50)
        self.rec_bitrate.setValue(8)
        self.rec_bitrate.setSuffix(" Mbps")
        self.rec_limit = QSpinBox()
        self.rec_limit.setRange(5, 180)
        self.rec_limit.setValue(60)
        self.rec_limit.setSuffix(" s")
        self.rec_bugreport = QCheckBox("Overlay timestamp/info")

        self.rec_btn = QPushButton("Start Recording")
        self.rec_btn.setObjectName("PrimaryButton")
        self.rec_btn.clicked.connect(self._toggle_recording)
        ss_btn = QPushButton("Take Screenshot (PNG)")
        ss_btn.clicked.connect(self._take_screenshot)

        rl.addWidget(QLabel("Resolution:"), 0, 0)
        rl.addWidget(self.rec_res, 0, 1)
        rl.addWidget(QLabel("Bitrate:"), 0, 2)
        rl.addWidget(self.rec_bitrate, 0, 3)
        rl.addWidget(QLabel("Max Time:"), 1, 0)
        rl.addWidget(self.rec_limit, 1, 1)
        rl.addWidget(self.rec_bugreport, 1, 2, 1, 2)
        rl.addWidget(self.rec_btn, 2, 0, 1, 2)
        rl.addWidget(ss_btn, 2, 2, 1, 2)
        top_grid.addWidget(rec_box, 1, 1)

        layout.addLayout(top_grid)

        # 5. Developer Display & Input Quick Toggles (responsive 2x4 grid)
        dev_box = QGroupBox("Quick Developer & Display Toggles")
        dl = QGridLayout(dev_box)
        toggles = [
            ("Stay Awake ON", "svc power stayon usb"),
            ("Stay Awake OFF", "svc power stayon false"),
            ("Dark Mode ON", "cmd uimode night yes"),
            ("Dark Mode OFF", "cmd uimode night no"),
            ("Show Touches ON", "settings put system show_touches 1"),
            ("Show Touches OFF", "settings put system show_touches 0"),
            ("Airplane ON", "cmd connectivity airplane-mode enable"),
            ("Airplane OFF", "cmd connectivity airplane-mode disable"),
        ]
        for idx, (lbl, cmd) in enumerate(toggles):
            b = QPushButton(lbl)
            b.clicked.connect(lambda _=False, c=cmd, l=lbl: self._run_quick(l, c))
            dl.addWidget(b, idx // 4, idx % 4)
        layout.addWidget(dev_box)

        self.console = OutputConsole("Control Log")
        self.console.setMinimumHeight(140)
        layout.addWidget(self.console)

        scroll.setWidget(container)
        outer.addWidget(scroll)

    def _ensure_device(self) -> bool:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Please connect and select a device first.")
            return False
        return True

    def _send_keyevent(self, code: int) -> None:
        if not self._ensure_device():
            return
        run_async(
            self.dm.execute_shell,
            f"input keyevent {code}",
            on_finished=lambda r: self.console.append_line(f"keyevent {code} -> rc={r[0]}"),
        )

    def _send_text(self) -> None:
        if not self._ensure_device():
            return
        txt = self.text_input.text()
        if not txt:
            return
        # Android `input text` treats %s as space; single-quoting protects all shell metacharacters.
        encoded = txt.replace(" ", "%s")
        self.text_input.clear()
        run_async(
            self.dm.execute_shell,
            f"input text {shell_quote(encoded)}",
            on_finished=lambda r: self.console.append_line(f"input text -> rc={r[0]} {r[1]}"),
            on_error=lambda e: self.console.append_line(f"input text error: {e}"),
        )

    def _get_clipboard(self) -> None:
        if not self._ensure_device():
            return
        def _cb():
            # Android 10+ `cmd clipboard` or service call fallback
            rc, out = self.dm.execute_shell("cmd clipboard get-text 2>/dev/null || service call clipboard 2 i32 1")
            return rc, out
        run_async(_cb, on_finished=lambda r: (self.clip_input.setText(r[1]), self.console.append_line(f"Clipboard: {r[1]}")))

    def _set_clipboard(self) -> None:
        if not self._ensure_device():
            return
        txt = self.clip_input.text()
        run_async(
            self.dm.execute_shell,
            f"cmd clipboard set-text {shell_quote(txt)}",
            on_finished=lambda r: self.console.append_line(f"Set clipboard -> rc={r[0]} {r[1]}"),
            on_error=lambda e: self.console.append_line(f"Set clipboard error: {e}"),
        )

    def _reboot(self, mode: str, label: str) -> None:
        if not self._ensure_device():
            return
        if mode in ("__poweroff__", "edl", "download"):
            if QMessageBox.question(
                self,
                f"Confirm {label}",
                f"Execute '{label}' on device [{self.dm.current_device}]?",
            ) != QMessageBox.StandardButton.Yes:
                return
        if mode == "__soft__":
            run_async(
                self.dm.execute_shell,
                "setprop ctl.restart zygote",
                True,
                on_finished=lambda r: self.console.append_line(f"Soft reboot -> {r[1] or 'Triggered'}"),
            )
            return
        if mode == "__poweroff__":
            run_async(
                self.dm.execute_shell,
                "reboot -p",
                on_finished=lambda r: self.console.append_line(f"Power off -> {r[1] or 'Triggered'}"),
            )
            return
        run_async(
            self.dm.reboot_device,
            mode,
            on_finished=lambda r: self.console.append_line(f"{label} -> rc={r[0]} {r[1]}"),
        )

    def _run_quick(self, label: str, cmd: str) -> None:
        if not self._ensure_device():
            return
        run_async(
            self.dm.execute_shell,
            cmd,
            on_finished=lambda r: self.console.append_line(f"[{label}] rc={r[0]} {r[1]}"),
        )

    def _take_screenshot(self) -> None:
        if not self._ensure_device():
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Screenshot", f"screenshot_{int(time.time())}.png", "PNG (*.png)"
        )
        if not path:
            return
        if not path.lower().endswith(".png"):
            path += ".png"

        run_async(
            self.dm.capture_screenshot,
            path,
            on_finished=lambda r: self.console.append_line(
                f"Screenshot saved: {r[1]}" if r[0] == 0 else f"Screenshot failed (rc={r[0]}): {r[1]}"
            ),
            on_error=lambda e: self.console.append_line(f"Screenshot error: {e}"),
        )

    def _toggle_recording(self) -> None:
        if self._rec_proc is not None and self._rec_proc.state() != QProcess.ProcessState.NotRunning:
            self._stop_recording()
            return

        if not self._ensure_device():
            return
        save_path, _ = QFileDialog.getSaveFileName(
            self, "Save Screen Recording", f"recording_{int(time.time())}.mp4", "MP4 Video (*.mp4)"
        )
        if not save_path:
            return
        if not save_path.lower().endswith(".mp4"):
            save_path += ".mp4"
        self._rec_local_path = save_path

        args = ["-s", self.dm.current_device, "shell", "screenrecord"]
        res = self.rec_res.currentText()
        if res != "Native":
            args.extend(["--size", res])
        args.extend(["--bit-rate", str(self.rec_bitrate.value() * 1_000_000)])
        args.extend(["--time-limit", str(self.rec_limit.value())])
        if self.rec_bugreport.isChecked():
            args.append("--bugreport")
        args.append(self._rec_remote_path)

        proc = QProcess(self)
        self._rec_proc = proc
        proc.finished.connect(self._on_recording_stopped)
        proc.start(self.dm.adb_path, args)
        self.rec_btn.setText("Stop Recording")
        self.rec_btn.setObjectName("DangerButton")
        self.rec_btn.style().unpolish(self.rec_btn)
        self.rec_btn.style().polish(self.rec_btn)
        self.console.append_line(f"Recording started -> {self._rec_remote_path}")

    def _stop_recording(self) -> None:
        if self._rec_proc is not None:
            # Send SIGINT to remote screenrecord so MP4 moov atom is finalized properly
            run_async(self.dm.execute_shell, "pkill -2 screenrecord || killall -2 screenrecord")
            QTimer.singleShot(1200, self._force_stop_rec_proc)

    def _force_stop_rec_proc(self) -> None:
        if self._rec_proc and self._rec_proc.state() != QProcess.ProcessState.NotRunning:
            self._rec_proc.terminate()

    def _on_recording_stopped(self) -> None:
        if self._shutting_down:
            return
        self.rec_btn.setText("Start Recording")
        self.rec_btn.setObjectName("PrimaryButton")
        self.rec_btn.style().unpolish(self.rec_btn)
        self.rec_btn.style().polish(self.rec_btn)
        self.console.append_line("Recording stopped. Pulling MP4 from device...")

        def _pull():
            time.sleep(0.6)
            rc, out = self.dm.execute_adb_command(["pull", self._rec_remote_path, self._rec_local_path], timeout=120)
            self.dm.execute_shell(f"rm -f {self._rec_remote_path}")
            return rc, out

        run_async(
            _pull,
            on_finished=lambda r: self.console.append_line(
                f"Saved recording to {self._rec_local_path}" if r[0] == 0 else f"Pull error: {r[1]}"
            ),
            on_error=lambda e: self.console.append_line(f"Pull error: {e}"),
        )

    def cleanup(self) -> None:
        """Stop active screen recording cleanly on app exit without triggering post-pull."""
        self._shutting_down = True
        if self._rec_proc is not None and self._rec_proc.state() != QProcess.ProcessState.NotRunning:
            try:
                self._rec_proc.finished.disconnect(self._on_recording_stopped)
            except (TypeError, RuntimeError):
                pass
            self._rec_proc.terminate()
            if not self._rec_proc.waitForFinished(1000):
                self._rec_proc.kill()
                self._rec_proc.waitForFinished(500)
