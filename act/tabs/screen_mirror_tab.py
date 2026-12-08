"""scrcpy v2/v3 Screen Mirror, Virtual Display, Camera, Audio & Recording Controller."""

from __future__ import annotations

import os
import shutil
import time

from PyQt6.QtCore import pyqtSignal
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
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import StreamingProcess, run_async
from act.core.device_manager import DeviceManager
from act.core.settings import app_settings, install_latest_scrcpy
from act.ui.widgets import CopyableMessageBox, OutputConsole


class ScreenMirrorTab(QWidget):
    """Full scrcpy v2/v3 launcher with Profiles, Virtual Display, Camera, Audio, UHID, and Recording."""

    scrcpy_installed = pyqtSignal(str)

    PROFILES: dict[str, dict[str, object]] = {
        "Low-Latency Gaming (120fps / 16M)": {
            "max_size": "1600", "bitrate": 16, "max_fps": "120", "vcodec": "h264",
            "video_source": "display", "audio": True, "vdisplay": False, "uhid": True,
        },
        "Desktop Mode (Virtual Display 1080p)": {
            "max_size": "Native", "bitrate": 12, "max_fps": "60", "vcodec": "h265",
            "video_source": "display", "audio": True, "vdisplay": True, "vdisplay_res": "1920x1080/240", "uhid": True,
        },
        "Camera / Webcam Stream": {
            "max_size": "1920", "bitrate": 12, "max_fps": "60", "vcodec": "h264",
            "video_source": "camera", "audio": False, "vdisplay": False, "uhid": False,
        },
        "Bandwidth Saver (720p / 30fps / 4M)": {
            "max_size": "1280", "bitrate": 4, "max_fps": "30", "vcodec": "h265",
            "video_source": "display", "audio": True, "vdisplay": False, "uhid": False,
        },
    }

    def __init__(self, device_manager: DeviceManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._loading_prefs = False
        self._installing_scrcpy = False
        self._proc = StreamingProcess(self)
        self._proc.output_received.connect(lambda s: self.console.append_line(s.rstrip()))
        self._proc.finished.connect(self._on_finished)
        self._init_ui()
        self._load_prefs()
        self._update_preview()
        self.dm.current_device_changed.connect(lambda _: self._update_preview())

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        hdr = QHBoxLayout()
        title = QLabel("Screen Mirroring (scrcpy v2 / v3)")
        title.setObjectName("SectionTitle")
        hdr.addWidget(title)
        hdr.addStretch()

        self.profile_combo = QComboBox()
        self.profile_combo.addItem("Apply Preset Profile...")
        self.profile_combo.addItems(list(self.PROFILES.keys()))
        self.profile_combo.currentTextChanged.connect(self._apply_profile)
        hdr.addWidget(self.profile_combo)

        self.start_btn = QPushButton("Launch scrcpy")
        self.start_btn.setObjectName("PrimaryButton")
        self.start_btn.clicked.connect(self._start)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setObjectName("DangerButton")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._proc.stop)
        hdr.addWidget(self.start_btn)
        hdr.addWidget(self.stop_btn)
        layout.addLayout(hdr)

        # Video & Audio Settings
        grid = QGridLayout()
        grid.setSpacing(10)

        video_box = QGroupBox("Video & Display")
        vg = QGridLayout(video_box)
        self.max_size = QComboBox()
        self.max_size.addItems(["Native", "1920", "1600", "1280", "1024", "800"])
        self.bitrate = QSpinBox()
        self.bitrate.setRange(1, 50)
        self.bitrate.setValue(12)
        self.bitrate.setSuffix(" M")
        self.max_fps = QComboBox()
        self.max_fps.addItems(["60", "120", "90", "30", "144", "Unlimited"])
        self.vcodec = QComboBox()
        self.vcodec.addItems(["h264", "h265", "av1"])
        self.video_source = QComboBox()
        self.video_source.addItems(["display", "camera"])

        vg.addWidget(QLabel("Max Resolution:"), 0, 0)
        vg.addWidget(self.max_size, 0, 1)
        vg.addWidget(QLabel("Bitrate:"), 0, 2)
        vg.addWidget(self.bitrate, 0, 3)
        vg.addWidget(QLabel("Max FPS:"), 1, 0)
        vg.addWidget(self.max_fps, 1, 1)
        vg.addWidget(QLabel("Video Codec:"), 1, 2)
        vg.addWidget(self.vcodec, 1, 3)
        vg.addWidget(QLabel("Source:"), 2, 0)
        vg.addWidget(self.video_source, 2, 1)
        grid.addWidget(video_box, 0, 0)

        # Audio & Virtual Display (scrcpy 3.0)
        adv_box = QGroupBox("Audio, Virtual Display & Recording")
        ag = QGridLayout(adv_box)
        self.audio_cb = QCheckBox("Forward Audio (Android 11+)")
        self.audio_cb.setChecked(True)
        self.audio_source = QComboBox()
        self.audio_source.addItems(["output", "mic"])
        self.acodec = QComboBox()
        self.acodec.addItems(["opus", "aac", "flac", "raw"])
        self.vdisplay_cb = QCheckBox("Virtual Display (scrcpy 3.0):")
        self.vdisplay_res = QLineEdit("1920x1080/240")
        self.start_app_edit = QLineEdit()
        self.start_app_edit.setPlaceholderText("Optional --start-app (e.g. com.android.chrome)")
        self.record_edit = QLineEdit()
        self.record_edit.setPlaceholderText("Optional: Record to MP4/MKV path...")
        rec_browse = QPushButton("Browse")
        rec_browse.clicked.connect(self._browse_record)

        ag.addWidget(self.audio_cb, 0, 0)
        ag.addWidget(self.audio_source, 0, 1)
        ag.addWidget(QLabel("Codec:"), 0, 2)
        ag.addWidget(self.acodec, 0, 3)
        ag.addWidget(self.vdisplay_cb, 1, 0, 1, 2)
        ag.addWidget(self.vdisplay_res, 1, 2, 1, 2)
        ag.addWidget(QLabel("Start App:"), 2, 0)
        ag.addWidget(self.start_app_edit, 2, 1, 1, 3)
        ag.addWidget(QLabel("Record File:"), 3, 0)
        ag.addWidget(self.record_edit, 3, 1, 1, 2)
        ag.addWidget(rec_browse, 3, 3)
        grid.addWidget(adv_box, 0, 1)
        layout.addLayout(grid)

        # Advanced Flags
        flags_box = QGroupBox("Advanced Flags")
        fg = QGridLayout(flags_box)
        self.cb_screen_off = QCheckBox("Turn Screen Off (-S)")
        self.cb_stay_awake = QCheckBox("Stay Awake (-w)")
        self.cb_stay_awake.setChecked(True)
        self.cb_show_touches = QCheckBox("Show Touches (-t)")
        self.cb_always_top = QCheckBox("Always on Top")
        self.cb_borderless = QCheckBox("Borderless Window")
        self.cb_fullscreen = QCheckBox("Fullscreen (-f)")
        self.cb_uhid = QCheckBox("UHID Keyboard & Mouse")
        self.cb_power_off_close = QCheckBox("Power Off on Close")
        self.cb_otg = QCheckBox("OTG HID Mode (--otg)")

        cbs = [
            self.cb_screen_off, self.cb_stay_awake, self.cb_show_touches, self.cb_always_top,
            self.cb_borderless, self.cb_fullscreen, self.cb_uhid, self.cb_power_off_close, self.cb_otg,
        ]
        for idx, cb in enumerate(cbs):
            cb.toggled.connect(self._on_setting_changed)
            fg.addWidget(cb, idx // 5, idx % 5)
        layout.addWidget(flags_box)

        # Connect signals for live preview & persistence
        for w in (self.max_size, self.max_fps, self.vcodec, self.video_source, self.audio_source, self.acodec):
            w.currentTextChanged.connect(self._on_setting_changed)
        self.bitrate.valueChanged.connect(self._on_setting_changed)
        self.audio_cb.toggled.connect(self._on_setting_changed)
        self.vdisplay_cb.toggled.connect(self._on_setting_changed)
        self.vdisplay_res.textChanged.connect(self._on_setting_changed)
        self.start_app_edit.textChanged.connect(self._on_setting_changed)
        self.record_edit.textChanged.connect(self._on_setting_changed)

        prev_row = QHBoxLayout()
        prev_row.addWidget(QLabel("CLI Preview:"))
        self.preview_edit = QLineEdit()
        self.preview_edit.setReadOnly(True)
        prev_row.addWidget(self.preview_edit, 1)
        layout.addLayout(prev_row)

        self.console = OutputConsole("scrcpy Output")
        layout.addWidget(self.console, 1)

    def _browse_record(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Record scrcpy Session", f"scrcpy_{int(time.time())}.mp4", "MP4 (*.mp4);;MKV (*.mkv)"
        )
        if path:
            self.record_edit.setText(path)

    def _apply_profile(self, name: str) -> None:
        prof = self.PROFILES.get(name)
        if not prof:
            return
        self._loading_prefs = True
        try:
            self.max_size.setCurrentText(str(prof["max_size"]))
            self.bitrate.setValue(int(prof["bitrate"]))
            self.max_fps.setCurrentText(str(prof["max_fps"]))
            self.vcodec.setCurrentText(str(prof["vcodec"]))
            self.video_source.setCurrentText(str(prof["video_source"]))
            self.audio_cb.setChecked(bool(prof["audio"]))
            self.vdisplay_cb.setChecked(bool(prof["vdisplay"]))
            if "vdisplay_res" in prof:
                self.vdisplay_res.setText(str(prof["vdisplay_res"]))
            self.cb_uhid.setChecked(bool(prof["uhid"]))
        finally:
            self._loading_prefs = False
            self.profile_combo.setCurrentIndex(0)
        self._on_setting_changed()

    def _load_prefs(self) -> None:
        self._loading_prefs = True
        try:
            self.max_size.setCurrentText(str(app_settings.get("scrcpy/max_size", "Native")))
            self.bitrate.setValue(int(app_settings.get("scrcpy/bitrate", 12)))
            self.max_fps.setCurrentText(str(app_settings.get("scrcpy/max_fps", "60")))
            self.vcodec.setCurrentText(str(app_settings.get("scrcpy/vcodec", "h264")))
            self.video_source.setCurrentText(str(app_settings.get("scrcpy/video_source", "display")))
            self.audio_cb.setChecked(bool(app_settings.get("scrcpy/audio", True, value_type=bool)))
            self.audio_source.setCurrentText(str(app_settings.get("scrcpy/audio_source", "output")))
            self.acodec.setCurrentText(str(app_settings.get("scrcpy/acodec", "opus")))
            self.vdisplay_cb.setChecked(bool(app_settings.get("scrcpy/vdisplay", False, value_type=bool)))
            self.vdisplay_res.setText(str(app_settings.get("scrcpy/vdisplay_res", "1920x1080/240")))
            self.cb_screen_off.setChecked(bool(app_settings.get("scrcpy/screen_off", False, value_type=bool)))
            self.cb_stay_awake.setChecked(bool(app_settings.get("scrcpy/stay_awake", True, value_type=bool)))
            self.cb_show_touches.setChecked(bool(app_settings.get("scrcpy/show_touches", False, value_type=bool)))
            self.cb_always_top.setChecked(bool(app_settings.get("scrcpy/always_top", False, value_type=bool)))
            self.cb_borderless.setChecked(bool(app_settings.get("scrcpy/borderless", False, value_type=bool)))
            self.cb_fullscreen.setChecked(bool(app_settings.get("scrcpy/fullscreen", False, value_type=bool)))
            self.cb_uhid.setChecked(bool(app_settings.get("scrcpy/uhid", False, value_type=bool)))
            self.cb_power_off_close.setChecked(bool(app_settings.get("scrcpy/power_off_close", False, value_type=bool)))
            self.cb_otg.setChecked(bool(app_settings.get("scrcpy/otg", False, value_type=bool)))
        finally:
            self._loading_prefs = False

    def _on_setting_changed(self, *_args) -> None:
        if not self._loading_prefs:
            app_settings.set("scrcpy/max_size", self.max_size.currentText())
            app_settings.set("scrcpy/bitrate", self.bitrate.value())
            app_settings.set("scrcpy/max_fps", self.max_fps.currentText())
            app_settings.set("scrcpy/vcodec", self.vcodec.currentText())
            app_settings.set("scrcpy/video_source", self.video_source.currentText())
            app_settings.set("scrcpy/audio", self.audio_cb.isChecked())
            app_settings.set("scrcpy/audio_source", self.audio_source.currentText())
            app_settings.set("scrcpy/acodec", self.acodec.currentText())
            app_settings.set("scrcpy/vdisplay", self.vdisplay_cb.isChecked())
            app_settings.set("scrcpy/vdisplay_res", self.vdisplay_res.text().strip())
            app_settings.set("scrcpy/screen_off", self.cb_screen_off.isChecked())
            app_settings.set("scrcpy/stay_awake", self.cb_stay_awake.isChecked())
            app_settings.set("scrcpy/show_touches", self.cb_show_touches.isChecked())
            app_settings.set("scrcpy/always_top", self.cb_always_top.isChecked())
            app_settings.set("scrcpy/borderless", self.cb_borderless.isChecked())
            app_settings.set("scrcpy/fullscreen", self.cb_fullscreen.isChecked())
            app_settings.set("scrcpy/uhid", self.cb_uhid.isChecked())
            app_settings.set("scrcpy/power_off_close", self.cb_power_off_close.isChecked())
            app_settings.set("scrcpy/otg", self.cb_otg.isChecked())
        self._update_preview()

    def _build_args(self) -> list[str]:
        scrcpy_bin = app_settings.scrcpy_path()
        cmd = [scrcpy_bin]
        if self.dm.current_device:
            cmd.extend(["-s", self.dm.current_device])
        if self.cb_otg.isChecked():
            cmd.append("--otg")
            return cmd
        if self.max_size.currentText() != "Native":
            cmd.extend(["-m", self.max_size.currentText()])
        cmd.extend(["--video-bit-rate", f"{self.bitrate.value()}M"])
        if self.max_fps.currentText() != "Unlimited":
            cmd.extend(["--max-fps", self.max_fps.currentText()])
        cmd.extend(["--video-codec", self.vcodec.currentText()])
        if self.video_source.currentText() == "camera":
            cmd.append("--video-source=camera")
        if not self.audio_cb.isChecked():
            cmd.append("--no-audio")
        else:
            if self.audio_source.currentText() != "output":
                cmd.append(f"--audio-source={self.audio_source.currentText()}")
            cmd.extend(["--audio-codec", self.acodec.currentText()])
        if self.vdisplay_cb.isChecked() and self.vdisplay_res.text().strip():
            cmd.append(f"--new-display={self.vdisplay_res.text().strip()}")
        if self.start_app_edit.text().strip():
            cmd.append(f"--start-app={self.start_app_edit.text().strip()}")
        if self.record_edit.text().strip():
            cmd.extend(["--record", self.record_edit.text().strip()])
        if self.cb_screen_off.isChecked():
            cmd.append("-S")
        if self.cb_stay_awake.isChecked():
            cmd.append("-w")
        if self.cb_show_touches.isChecked():
            cmd.append("-t")
        if self.cb_always_top.isChecked():
            cmd.append("--always-on-top")
        if self.cb_borderless.isChecked():
            cmd.append("--window-borderless")
        if self.cb_fullscreen.isChecked():
            cmd.append("-f")
        if self.cb_uhid.isChecked():
            cmd.extend(["--keyboard=uhid", "--mouse=uhid"])
        if self.cb_power_off_close.isChecked():
            cmd.append("--power-off-on-close")
        return cmd

    def _update_preview(self) -> None:
        self.preview_edit.setText(" ".join(self._build_args()))

    def _start(self) -> None:
        if self._installing_scrcpy:
            return
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device first.")
            return
        cmd = self._build_args()
        if not shutil.which(cmd[0]) and not os.path.isfile(cmd[0]):
            self._auto_download_and_launch()
            return
        self._launch_scrcpy(cmd)

    def _launch_scrcpy(self, cmd: list[str]) -> None:
        self.console.append_line(f"Launching: {' '.join(cmd)}")
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self._proc.start(cmd)

    def _auto_download_and_launch(self) -> None:
        self._installing_scrcpy = True
        self.start_btn.setEnabled(False)
        self.start_btn.setText("Downloading scrcpy...")
        self.console.append_line("scrcpy not found — auto-downloading latest release from GitHub...")

        def _done(result: tuple[str, str]) -> None:
            bin_path, tag = result
            self._installing_scrcpy = False
            self.start_btn.setText("Launch scrcpy")
            self.console.append_line(f"Installed scrcpy {tag} to {bin_path} (saved to Settings).")
            self.scrcpy_installed.emit(bin_path)
            self._update_preview()
            if not self.dm.current_device:
                self.start_btn.setEnabled(True)
                self.console.append_line("Device disconnected during download. Click Launch scrcpy when ready.")
                return
            self._launch_scrcpy(self._build_args())

        def _err(e: str) -> None:
            self._installing_scrcpy = False
            self.start_btn.setEnabled(True)
            self.start_btn.setText("Launch scrcpy")
            self.console.append_line(f"scrcpy auto-download failed: {e}")
            CopyableMessageBox.warn(
                self,
                "scrcpy Auto-Download Failed",
                f"Could not download scrcpy automatically:\n{e}\n\n"
                "You can also install it manually or configure its path in the Settings tab.",
            )

        run_async(install_latest_scrcpy, on_finished=_done, on_error=_err)

    def _on_finished(self, code: int, _err: str) -> None:
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.console.append_line(f"scrcpy exited (code={code}).")

    def cleanup(self) -> None:
        """Stop active scrcpy process cleanly on app exit."""
        self._proc.stop()
