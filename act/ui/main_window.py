"""Modern Sidebar MainWindow with Command Palette (Ctrl+K), Multi-Device Bar & Live Themes."""

from __future__ import annotations

import time
import webbrowser
from typing import Any, Callable

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QAction, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSplitter,
    QStackedWidget,
    QStatusBar,
    QVBoxLayout,
    QWidget,
)

from act import APP_NAME, CODENAME, DEVELOPER, SUPPORTED_ANDROID_VERSIONS, VERSION
from act.core.async_runner import run_async
from act.core.device_manager import DeviceManager
from act.core.managers import FileManager, LogcatManager, PackageManager
from act.core.settings import app_settings
from act.tabs.backup_tab import BackupTab
from act.tabs.bootloader_tab import BootloaderTab
from act.tabs.component_audit_tab import ComponentAuditTab
from act.tabs.dashboard_tab import DashboardTab
from act.tabs.device_control_tab import DeviceControlTab
from act.tabs.file_explorer_tab import FileExplorerTab
from act.tabs.forensics_tab import ForensicsTab
from act.tabs.layout_inspector_tab import LayoutInspectorTab
from act.tabs.logcat_tab import LogcatTab
from act.tabs.macro_tab import MacroTab
from act.tabs.network_debug_tab import NetworkDebugTab
from act.tabs.package_manager_tab import PackageManagerTab
from act.tabs.performance_tab import PerformanceTab
from act.tabs.properties_tab import PropertiesTab
from act.tabs.root_rom_tab import RootRomTab
from act.tabs.screen_mirror_tab import ScreenMirrorTab
from act.tabs.security_re_tab import SecurityRETab
from act.tabs.settings_tab import SettingsTab
from act.tabs.shell_tab import ShellTab
from act.ui.theme import build_stylesheet
from act.ui.widgets import CommandPaletteDialog


class MainWindow(QMainWindow):
    """Android Control Tool v3.0.0 — Main Sidebar Workspace."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} v{VERSION} — {CODENAME}")
        self.resize(1380, 860)

        # Core managers
        self.device_manager = DeviceManager(self)
        self.file_manager = FileManager(self.device_manager, self)
        self.package_manager = PackageManager(self.device_manager, self)
        self.logcat_manager = LogcatManager(self.device_manager, self)

        self._nav_buttons: list[QPushButton] = []
        self._page_meta: list[tuple[str, str, QWidget]] = []

        self._init_ui()
        self._restore_window_state()
        self._apply_theme(str(app_settings.get("theme", "Obsidian Dark")))
        self._bind_shortcuts()

        self.device_manager.devices_updated.connect(self._on_devices_updated)
        self.device_manager.device_details_updated.connect(self._on_details_updated)
        self.device_manager.command_logged.connect(self._on_command_logged)
        self.device_manager.start_adb_server()

    def _init_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # --- Left Sidebar ---
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(230)
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(10, 14, 10, 10)
        sb_layout.setSpacing(2)

        brand = QLabel(f"⚡ ACT v{VERSION}")
        brand.setStyleSheet("font-size: 13pt; font-weight: 800; padding: 4px 10px 2px 10px;")
        sub = QLabel(CODENAME)
        sub.setObjectName("MutedLabel")
        sub.setStyleSheet("font-size: 8.5pt; padding: 0 10px 10px 10px;")
        sb_layout.addWidget(brand)
        sb_layout.addWidget(sub)

        cmd_btn = QPushButton("⌘ Command Palette  (Ctrl+K)")
        cmd_btn.clicked.connect(self.open_command_palette)
        sb_layout.addWidget(cmd_btn)

        # Scrollable nav list
        nav_scroll = QScrollArea()
        nav_scroll.setWidgetResizable(True)
        nav_scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        nav_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        nav_inner = QWidget()
        nav_inner.setStyleSheet("background: transparent;")
        self._nav_layout = QVBoxLayout(nav_inner)
        self._nav_layout.setContentsMargins(0, 6, 0, 6)
        self._nav_layout.setSpacing(2)

        # --- Right Workspace (TopBar + Stacked Pages) ---
        right_col = QWidget()
        rc_layout = QVBoxLayout(right_col)
        rc_layout.setContentsMargins(0, 0, 0, 0)
        rc_layout.setSpacing(0)

        topbar = QFrame()
        topbar.setObjectName("TopBar")
        topbar.setFixedHeight(52)
        tb = QHBoxLayout(topbar)
        tb.setContentsMargins(14, 6, 14, 6)
        tb.setSpacing(8)

        tb.addWidget(QLabel("<b>Device:</b>"))
        self.device_combo = QComboBox()
        self.device_combo.setMinimumWidth(280)
        self.device_combo.currentIndexChanged.connect(self._on_device_combo_changed)
        tb.addWidget(self.device_combo)

        ref_btn = QPushButton("Refresh")
        ref_btn.clicked.connect(self.device_manager.update_devices)
        tb.addWidget(ref_btn)

        self.badge_label = QLabel("No device connected")
        self.badge_label.setObjectName("MutedLabel")
        tb.addWidget(self.badge_label, 1)

        ss_btn = QPushButton("Screenshot")
        ss_btn.clicked.connect(self.quick_screenshot)
        tb.addWidget(ss_btn)

        self.cmd_log_btn = QPushButton("Cmd Log")
        self.cmd_log_btn.setCheckable(True)
        self.cmd_log_btn.setToolTip("Toggle ADB / Fastboot Command Log Drawer (Ctrl+J)")
        self.cmd_log_btn.toggled.connect(self._set_cmd_log_visible)
        tb.addWidget(self.cmd_log_btn)

        reboot_btn = QPushButton("Reboot ▾")
        reboot_menu = QMenu(self)
        for lbl, mode in [
            ("Normal Reboot", ""),
            ("Recovery", "recovery"),
            ("Bootloader / Fastboot", "bootloader"),
            ("Fastbootd", "fastboot"),
            ("EDL (9008)", "edl"),
        ]:
            act = QAction(lbl, self)
            act.triggered.connect(lambda _=False, m=mode, t=lbl: self._confirm_and_reboot(m, t))
            reboot_menu.addAction(act)
        reboot_btn.setMenu(reboot_menu)
        tb.addWidget(reboot_btn)

        rc_layout.addWidget(topbar)

        self.main_splitter = QSplitter(Qt.Orientation.Vertical)
        self.stack = QStackedWidget()
        self.main_splitter.addWidget(self.stack)

        # Collapsible ADB / Fastboot Command Log Drawer
        self.cmd_log_drawer = QFrame()
        self.cmd_log_drawer.setObjectName("Card")
        dl = QVBoxLayout(self.cmd_log_drawer)
        dl.setContentsMargins(10, 6, 10, 8)
        dl.setSpacing(6)
        dhdr = QHBoxLayout()
        self.cmd_log_title = QLabel("<b>ADB / Fastboot Command Log</b> (0)")
        dhdr.addWidget(self.cmd_log_title)
        dhdr.addStretch()
        copy_sel_btn = QPushButton("Copy Selected CLI")
        copy_sel_btn.setFixedHeight(26)
        copy_sel_btn.clicked.connect(self._copy_selected_cmd)
        clear_log_btn = QPushButton("Clear")
        clear_log_btn.setFixedHeight(26)
        clear_log_btn.clicked.connect(self._clear_cmd_log)
        hide_log_btn = QPushButton("Hide")
        hide_log_btn.setFixedHeight(26)
        hide_log_btn.clicked.connect(lambda: self.cmd_log_btn.setChecked(False))
        for b in (copy_sel_btn, clear_log_btn, hide_log_btn):
            dhdr.addWidget(b)
        dl.addLayout(dhdr)

        self.cmd_log_list = QListWidget()
        self.cmd_log_list.setAlternatingRowColors(True)
        self.cmd_log_list.itemDoubleClicked.connect(lambda _: self._copy_selected_cmd())
        dl.addWidget(self.cmd_log_list)
        self.cmd_log_drawer.setVisible(False)
        self.main_splitter.addWidget(self.cmd_log_drawer)
        self.main_splitter.setStretchFactor(0, 4)
        self.main_splitter.setStretchFactor(1, 1)
        rc_layout.addWidget(self.main_splitter, 1)

        # Instantiate all tabs
        self.dashboard_tab = DashboardTab(self.device_manager)
        self.control_tab = DeviceControlTab(self.device_manager)
        self.file_tab = FileExplorerTab(self.device_manager, self.file_manager)
        self.pkg_tab = PackageManagerTab(self.device_manager, self.package_manager)
        self.mirror_tab = ScreenMirrorTab(self.device_manager)
        self.logcat_tab = LogcatTab(self.device_manager, self.logcat_manager)
        self.shell_tab = ShellTab(self.device_manager)
        self.layout_tab = LayoutInspectorTab(self.device_manager)
        self.network_tab = NetworkDebugTab(self.device_manager)
        self.perf_tab = PerformanceTab(self.device_manager)
        self.security_tab = SecurityRETab(self.device_manager)
        self.component_audit_tab = ComponentAuditTab(self.device_manager)
        self.forensics_tab = ForensicsTab(self.device_manager)
        self.root_tab = RootRomTab(self.device_manager)
        self.bootloader_tab = BootloaderTab(self.device_manager)
        self.props_tab = PropertiesTab(self.device_manager)
        self.backup_tab = BackupTab(self.device_manager, self.package_manager)
        self.macro_tab = MacroTab(self.device_manager)
        self.settings_tab = SettingsTab(self.device_manager)
        self.settings_tab.theme_changed.connect(self._apply_theme)

        # Wire cross-tab workflows
        self.pkg_tab.open_in_frida.connect(self._open_pkg_in_frida)
        self.pkg_tab.open_in_audit.connect(self._open_pkg_in_audit)
        self.pkg_tab.open_in_app_data.connect(self._open_pkg_in_app_data)
        self.pkg_tab.open_in_logcat.connect(self._open_pkg_in_logcat)
        self.pkg_tab.open_apk_in_re.connect(self._open_apk_in_re)
        self.component_audit_tab.open_in_frida.connect(self._open_pkg_in_frida)
        self.forensics_tab.open_in_frida.connect(self._open_pkg_in_frida)
        self.forensics_tab.open_in_audit.connect(self._open_pkg_in_audit)
        self.forensics_tab.open_in_app_data.connect(self._open_pkg_in_app_data)
        self.layout_tab.macro_step_generated.connect(self._append_layout_macro_step)
        self.mirror_tab.scrcpy_installed.connect(
            lambda path: self.settings_tab.sync_tool_path("scrcpy_path", path)
        )

        nav_sections = [
            ("CORE", [
                ("Dashboard", self.dashboard_tab),
                ("Device Control", self.control_tab),
                ("Screen Mirror (scrcpy)", self.mirror_tab),
                ("File Explorer", self.file_tab),
                ("Package Manager", self.pkg_tab),
            ]),
            ("DEVELOPER & DEBUG", [
                ("Live Logcat", self.logcat_tab),
                ("Interactive Shell", self.shell_tab),
                ("UI Layout Inspector", self.layout_tab),
                ("Network & Intents", self.network_tab),
                ("Profiler & Processes", self.perf_tab),
                ("Properties & Settings", self.props_tab),
            ]),
            ("SECURITY & ROOT", [
                ("Frida & APK RE Hub", self.security_tab),
                ("Component Audit & YARA", self.component_audit_tab),
                ("Live Forensics & IR", self.forensics_tab),
                ("Root & ROM Mods", self.root_tab),
                ("Bootloader & Recovery", self.bootloader_tab),
            ]),
            ("AUTOMATION & SYSTEM", [
                ("Macros & Multi-Device", self.macro_tab),
                ("Backup & Partition Dump", self.backup_tab),
                ("Settings & Toolchain", self.settings_tab),
            ]),
        ]

        for category, items in nav_sections:
            cat_lbl = QLabel(category)
            cat_lbl.setObjectName("SidebarCategory")
            self._nav_layout.addWidget(cat_lbl)
            for name, widget in items:
                idx = self.stack.addWidget(widget)
                btn = QPushButton(name)
                btn.setObjectName("NavButton")
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                btn.clicked.connect(lambda _=False, i=idx: self.switch_page(i))
                self._nav_layout.addWidget(btn)
                self._nav_buttons.append(btn)
                self._page_meta.append((category, name, widget))

        self._nav_layout.addStretch()
        nav_scroll.setWidget(nav_inner)
        sb_layout.addWidget(nav_scroll, 1)

        outer.addWidget(sidebar)
        outer.addWidget(right_col, 1)

        # Status bar & menu
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Ready — Press Ctrl+K for Command Palette")
        self._create_menu_bar()
        self.switch_page(0)

    def _create_menu_bar(self) -> None:
        mb = self.menuBar()
        file_m = mb.addMenu("File")
        file_m.addAction("Command Palette (Ctrl+K)", self.open_command_palette)
        file_m.addAction("Refresh Devices (Ctrl+R)", self.device_manager.update_devices)
        file_m.addSeparator()
        file_m.addAction("Exit", self.close)

        help_m = mb.addMenu("Help")
        help_m.addAction("Discord Community", lambda: webbrowser.open("https://discord.gg/dDzZkCj95D"))
        help_m.addAction("About ACT", self._show_about)

    def _bind_shortcuts(self) -> None:
        QShortcut(QKeySequence("Ctrl+K"), self).activated.connect(self.open_command_palette)
        QShortcut(QKeySequence("Ctrl+R"), self).activated.connect(self.device_manager.update_devices)
        QShortcut(QKeySequence("Ctrl+J"), self).activated.connect(self._toggle_cmd_log)
        for i in range(min(9, len(self._nav_buttons))):
            QShortcut(QKeySequence(f"Ctrl+{i + 1}"), self).activated.connect(
                lambda idx=i: self.switch_page(idx)
            )

    def _toggle_cmd_log(self) -> None:
        self.cmd_log_btn.setChecked(not self.cmd_log_btn.isChecked())

    def _set_cmd_log_visible(self, visible: bool) -> None:
        self.cmd_log_drawer.setVisible(visible)
        if visible:
            self.main_splitter.setSizes([660, 200])

    def _on_command_logged(self, cmd: str, status: str) -> None:
        ts = time.strftime("%H:%M:%S")
        preview = cmd if len(cmd) <= 180 else cmd[:177] + "..."
        item = QListWidgetItem(f"[{ts}] ({status})  {preview}")
        item.setData(Qt.ItemDataRole.UserRole, cmd)
        self.cmd_log_list.addItem(item)
        if self.cmd_log_list.count() > 500:
            self.cmd_log_list.takeItem(0)
        self.cmd_log_list.scrollToBottom()
        self.cmd_log_title.setText(f"<b>ADB / Fastboot Command Log</b> ({self.cmd_log_list.count()})")

    def _copy_selected_cmd(self) -> None:
        item = self.cmd_log_list.currentItem()
        if item is not None:
            raw = item.data(Qt.ItemDataRole.UserRole) or item.text()
            QApplication.clipboard().setText(str(raw))
            self.status_bar.showMessage("Copied CLI command to clipboard.", 3000)

    def _clear_cmd_log(self) -> None:
        self.cmd_log_list.clear()
        self.cmd_log_title.setText("<b>ADB / Fastboot Command Log</b> (0)")

    def _apply_theme(self, theme_name: str) -> None:
        self.setStyleSheet(build_stylesheet(theme_name))
        self.dashboard_tab.apply_theme(theme_name)

    def switch_page(self, index: int) -> None:
        if not (0 <= index < self.stack.count()):
            return
        self.stack.setCurrentIndex(index)
        for i, btn in enumerate(self._nav_buttons):
            btn.setProperty("active", i == index)
            btn.style().unpolish(btn)
            btn.style().polish(btn)

        w = self.stack.widget(index)
        if w is self.pkg_tab and not self.pkg_tab._all_packages:
            self.pkg_tab.refresh_packages()
        elif w is self.file_tab:
            self.file_tab.refresh_remote()
        elif w is self.props_tab and not self.props_tab._props:
            self.props_tab.refresh_properties()

    def open_command_palette(self) -> None:
        commands: list[tuple[str, str, Callable[[], None]]] = []
        for idx, (cat, name, _w) in enumerate(self._page_meta):
            commands.append((f"Go to {cat}", name, lambda i=idx: self.switch_page(i)))
        commands.extend([
            ("Action", "Refresh Connected Devices", self.device_manager.update_devices),
            ("Action", "Take Screenshot (PNG)", self.quick_screenshot),
            ("Action", "Reboot System", lambda: run_async(self.device_manager.reboot_device, "")),
            ("Action", "Reboot to Recovery", lambda: run_async(self.device_manager.reboot_device, "recovery")),
            ("Action", "Reboot to Bootloader", lambda: run_async(self.device_manager.reboot_device, "bootloader")),
            ("Action", "Reboot to Fastbootd", lambda: run_async(self.device_manager.reboot_device, "fastboot")),
            ("Action", "Start Logcat", lambda: (self.switch_page(self.stack.indexOf(self.logcat_tab)), self.logcat_tab._start())),
            ("Action", "Capture UI Layout", lambda: (self.switch_page(self.stack.indexOf(self.layout_tab)), self.layout_tab.capture_layout())),
            ("Action", "Toggle ADB Command Log Drawer (Ctrl+J)", self._toggle_cmd_log),
            ("Action", "Refresh Packages", lambda: (self.switch_page(self.stack.indexOf(self.pkg_tab)), self.pkg_tab.refresh_packages())),
            ("Action", "Run Live Forensic Snapshot", lambda: (self.switch_page(self.stack.indexOf(self.forensics_tab)), self.forensics_tab._run_full_snapshot())),
            ("Action", "Refresh Live Network Sockets", lambda: (self.switch_page(self.stack.indexOf(self.forensics_tab)), self.forensics_tab._refresh_sockets())),
            ("Action", "Open YARA Rule Studio", lambda: (self.switch_page(self.stack.indexOf(self.component_audit_tab)), self.component_audit_tab.sub_tabs.setCurrentIndex(1))),
            ("Action", "Refresh Root Modules", lambda: (self.switch_page(self.stack.indexOf(self.root_tab)), self.root_tab.refresh_modules())),
        ])
        dlg = CommandPaletteDialog(commands, self)
        dlg.exec()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        QTimer.singleShot(150, self.device_manager.update_devices)

    def _on_devices_updated(self, devices: list[dict[str, Any]]) -> None:
        self.device_combo.blockSignals(True)
        self.device_combo.clear()
        for d in devices:
            label = f"{d['model']} [{d['id']}]" if d.get("model") else f"{d['id']} ({d['type'].upper()})"
            self.device_combo.addItem(label, d["id"])
        if self.device_manager.current_device:
            for i in range(self.device_combo.count()):
                if self.device_combo.itemData(i) == self.device_manager.current_device:
                    self.device_combo.setCurrentIndex(i)
                    break
        self.device_combo.blockSignals(False)
        if not devices:
            self.badge_label.setText("No device connected")

    def _on_device_combo_changed(self, index: int) -> None:
        if index >= 0:
            self.device_manager.set_current_device(self.device_combo.itemData(index))

    def _on_details_updated(self, d: dict[str, Any]) -> None:
        if not d:
            self.badge_label.setText("No device connected")
            return
        if d.get("type") == "fastboot":
            self.badge_label.setText(f"FASTBOOT | {d.get('model', d.get('id'))}")
            return
        root = d.get("root_method", "Unrooted")
        self.badge_label.setText(
            f"Android {d.get('android_version', '?')} (API {d.get('sdk', '?')})  •  {root}  •  IP: {d.get('wifi_ip', 'N/A')}"
        )

    def quick_screenshot(self) -> None:
        if not self.device_manager.current_device:
            self.status_bar.showMessage("No device connected for screenshot.", 4000)
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Screenshot", f"screenshot_{int(time.time())}.png", "PNG (*.png)"
        )
        if not path:
            return
        if not path.lower().endswith(".png"):
            path += ".png"

        run_async(
            self.device_manager.capture_screenshot,
            path,
            on_finished=lambda r: self.status_bar.showMessage(
                f"Screenshot saved: {r[1]}" if r[0] == 0 else f"Screenshot failed: {r[1]}", 5000
            ),
            on_error=lambda e: self.status_bar.showMessage(f"Screenshot error: {e}", 5000),
        )

    def _show_about(self) -> None:
        QMessageBox.about(
            self,
            f"About {APP_NAME}",
            f"<h2>{APP_NAME} v{VERSION}</h2>"
            f"<p><b>{CODENAME}</b> — by {DEVELOPER}</p>"
            f"<p>Modular, cross-platform PyQt6 suite for Android device management, diagnostics, security research, ADB, Fastboot, "
            f"scrcpy v2/v3, Frida Studio, Static APK Malware & Threat-Intel Analysis, OWASP Component Auditing, "
            f"YARA Rule Lab, Live Forensics, Magisk/KernelSU/APatch, Network Tunnels, Live Telemetry & Multi-Device Macros.</p>"
            f"<p>Supported Android versions: {', '.join(SUPPORTED_ANDROID_VERSIONS)}</p>",
        )

    def _confirm_and_reboot(self, mode: str, label: str) -> None:
        if not self.device_manager.current_device:
            self.status_bar.showMessage("No device connected.", 3000)
            return
        if mode in ("edl", "bootloader", "recovery", "fastboot"):
            if QMessageBox.question(
                self,
                f"Confirm {label}",
                f"Reboot [{self.device_manager.current_device}] into {label}?",
            ) != QMessageBox.StandardButton.Yes:
                return
        run_async(self.device_manager.reboot_device, mode)

    def _open_pkg_in_frida(self, pkg: str) -> None:
        self.switch_page(self.stack.indexOf(self.security_tab))
        self.security_tab.open_frida_target(pkg)

    def _open_pkg_in_audit(self, pkg: str) -> None:
        self.switch_page(self.stack.indexOf(self.component_audit_tab))
        self.component_audit_tab.audit_package(pkg)

    def _open_pkg_in_app_data(self, pkg: str) -> None:
        self.switch_page(self.stack.indexOf(self.security_tab))
        self.security_tab.open_app_data_target(pkg)

    def _open_pkg_in_logcat(self, pkg: str) -> None:
        self.switch_page(self.stack.indexOf(self.logcat_tab))
        self.logcat_tab.filter_for_package(pkg)

    def _open_apk_in_re(self, apk_path: str) -> None:
        self.switch_page(self.stack.indexOf(self.security_tab))
        self.security_tab.open_apk_audit(apk_path)

    def _append_layout_macro_step(self, step: str) -> None:
        self.macro_tab.append_step(step)
        self.status_bar.showMessage("Appended UI tap step to Automation Macros tab.", 4000)

    def _restore_window_state(self) -> None:
        geom = app_settings.get("ui/geometry")
        if geom is not None:
            try:
                self.restoreGeometry(geom)
            except Exception:
                pass

    def closeEvent(self, event) -> None:
        app_settings.set("ui/geometry", self.saveGeometry())
        self.device_manager.stop_timers()
        self.logcat_manager.stop()
        for i in range(self.stack.count()):
            w = self.stack.widget(i)
            cleanup = getattr(w, "cleanup", None)
            if callable(cleanup):
                cleanup()
        super().closeEvent(event)
