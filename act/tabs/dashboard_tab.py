"""Live Telemetry Dashboard & Android 11+ Wireless ADB Hub."""

from __future__ import annotations

from collections import deque
from typing import Any

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtWidgets import (
    QCheckBox,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import run_async
from act.core.device_manager import DeviceManager
from act.ui.theme import get_theme_palette
from act.ui.widgets import CopyableMessageBox, MetricCard

try:
    import pyqtgraph as pg
    HAS_PYQTGRAPH = True
except ImportError:
    HAS_PYQTGRAPH = False


class DashboardTab(QWidget):
    """Real-time device telemetry, hardware specs, and Wireless ADB Pairing Hub."""

    def __init__(self, device_manager: DeviceManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._prev_cpu_total = 0
        self._prev_cpu_idle = 0
        self._cpu_hist: deque[float] = deque([0.0] * 60, maxlen=60)
        self._ram_hist: deque[float] = deque([0.0] * 60, maxlen=60)
        self._temp_hist: deque[float] = deque([0.0] * 60, maxlen=60)

        self._init_ui()

        self.dm.device_details_updated.connect(self._on_details_updated)
        self.dm.telemetry_updated.connect(self._on_telemetry_updated)
        self.dm.current_device_changed.connect(self._reset_telemetry_state)

        self._poll_timer = QTimer(self)
        self._poll_timer.timeout.connect(self._poll_telemetry)
        self._poll_timer.start(2500)

    def apply_theme(self, theme_name: str) -> None:
        """Sync pyqtgraph plot backgrounds, axes, and titles with the active QSS theme."""
        if not HAS_PYQTGRAPH:
            return
        pal = get_theme_palette(theme_name)
        bg = pal["sidebar_bg"]
        fg = pal["text"]
        axis_pen = pg.mkPen(pal["border"])
        for plot, title in (
            (self.cpu_ram_plot, "CPU % (Blue) & RAM % (Purple)"),
            (self.temp_plot, "Battery Temperature (°C)"),
        ):
            plot.setBackground(bg)
            plot.setTitle(title, color=fg)
            for axis_name in ("left", "bottom"):
                ax = plot.getAxis(axis_name)
                ax.setPen(axis_pen)
                ax.setTextPen(fg)

    def _reset_telemetry_state(self, _dev_id: str) -> None:
        self._prev_cpu_total = 0
        self._prev_cpu_idle = 0
        self._cpu_hist = deque([0.0] * 60, maxlen=60)
        self._ram_hist = deque([0.0] * 60, maxlen=60)
        self._temp_hist = deque([0.0] * 60, maxlen=60)
        if HAS_PYQTGRAPH:
            self.cpu_curve.setData(list(self._cpu_hist))
            self.ram_curve.setData(list(self._ram_hist))
            self.temp_curve.setData(list(self._temp_hist))

    def cleanup(self) -> None:
        """Stop live telemetry timer cleanly on app exit."""
        self._poll_timer.stop()

    def _init_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(14)

        # Header row
        hdr = QHBoxLayout()
        title = QLabel("Live Device Dashboard")
        title.setObjectName("SectionTitle")
        hdr.addWidget(title)
        hdr.addStretch()

        self.live_toggle = QCheckBox("Live Telemetry (2.5s)")
        self.live_toggle.setChecked(True)
        self.live_toggle.toggled.connect(self._toggle_polling)
        hdr.addWidget(self.live_toggle)

        refresh_btn = QPushButton("Refresh Now")
        refresh_btn.clicked.connect(self._manual_refresh)
        hdr.addWidget(refresh_btn)
        layout.addLayout(hdr)

        # KPI Metric Cards
        cards_row = QHBoxLayout()
        cards_row.setSpacing(10)
        self.card_battery = MetricCard("Battery", "—", "Waiting for device", "#22c55e")
        self.card_cpu = MetricCard("CPU Usage", "—", "Load: —", "#3b82f6")
        self.card_ram = MetricCard("Memory (RAM)", "—", "Used / Total", "#a855f7")
        self.card_storage = MetricCard("Data Storage", "—", "/data partition", "#f59e0b")
        self.card_root = MetricCard("Root & Security", "—", "SELinux: —", "#06b6d4")
        for c in (self.card_battery, self.card_cpu, self.card_ram, self.card_storage, self.card_root):
            cards_row.addWidget(c)
        layout.addLayout(cards_row)

        # Live Charts (pyqtgraph)
        if HAS_PYQTGRAPH:
            charts_group = QGroupBox("Real-Time Telemetry Graphs")
            charts_layout = QHBoxLayout(charts_group)

            pg.setConfigOptions(antialias=True)
            self.cpu_ram_plot = pg.PlotWidget(title="CPU % (Blue) & RAM % (Purple)")
            self.cpu_ram_plot.setBackground("#0d0f14")
            self.cpu_ram_plot.setYRange(0, 100)
            self.cpu_ram_plot.showGrid(x=True, y=True, alpha=0.2)
            self.cpu_ram_plot.setMinimumHeight(190)
            self.cpu_curve = self.cpu_ram_plot.plot(list(self._cpu_hist), pen=pg.mkPen("#3b82f6", width=2))
            self.ram_curve = self.cpu_ram_plot.plot(list(self._ram_hist), pen=pg.mkPen("#a855f7", width=2))

            self.temp_plot = pg.PlotWidget(title="Battery Temperature (°C)")
            self.temp_plot.setBackground("#0d0f14")
            self.temp_plot.setYRange(15, 60)
            self.temp_plot.showGrid(x=True, y=True, alpha=0.2)
            self.temp_plot.setMinimumHeight(190)
            self.temp_curve = self.temp_plot.plot(list(self._temp_hist), pen=pg.mkPen("#f59e0b", width=2))

            charts_layout.addWidget(self.cpu_ram_plot, 1)
            charts_layout.addWidget(self.temp_plot, 1)
            layout.addWidget(charts_group)

        # Middle split: Device Specs + Wireless ADB Hub
        mid_row = QHBoxLayout()
        mid_row.setSpacing(12)

        # Hardware & OS Specs
        specs_box = QGroupBox("Hardware, Build & Security Specs")
        self.specs_form = QFormLayout(specs_box)
        self.specs_form.setSpacing(6)
        self._spec_labels: dict[str, QLabel] = {}
        spec_fields = [
            ("model", "Model / Brand"),
            ("codename", "Device Codename"),
            ("android", "Android / SDK"),
            ("patch", "Security Patch"),
            ("kernel", "Kernel Version"),
            ("abi", "CPU ABI / Slot"),
            ("screen", "Display / DPI"),
            ("wifi_ip", "WiFi IP Address"),
            ("verified_boot", "Verified Boot / Lock"),
            ("foreground", "Foreground Focus"),
        ]
        for key, label_text in spec_fields:
            lbl = QLabel("—")
            lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            lbl.setWordWrap(True)
            self._spec_labels[key] = lbl
            self.specs_form.addRow(f"<b>{label_text}:</b>", lbl)
        mid_row.addWidget(specs_box, 3)

        # Wireless ADB (Android 11+ Pairing + Connect + mDNS)
        wifi_box = QGroupBox("Wireless ADB Hub (Android 11+ Pairing & mDNS)")
        wifi_layout = QVBoxLayout(wifi_box)
        wifi_layout.setSpacing(8)

        pair_grid = QGridLayout()
        self.pair_addr_input = QLineEdit()
        self.pair_addr_input.setPlaceholderText("Pairing IP:Port (e.g. 192.168.1.42:37123)")
        self.pair_code_input = QLineEdit()
        self.pair_code_input.setPlaceholderText("6-digit Pairing Code")
        pair_btn = QPushButton("Pair (Android 11+)")
        pair_btn.setObjectName("PrimaryButton")
        pair_btn.clicked.connect(self._pair_wireless)
        pair_grid.addWidget(self.pair_addr_input, 0, 0)
        pair_grid.addWidget(self.pair_code_input, 0, 1)
        pair_grid.addWidget(pair_btn, 0, 2)

        self.connect_addr_input = QLineEdit()
        self.connect_addr_input.setPlaceholderText("Connect IP:Port (e.g. 192.168.1.42:5555)")
        conn_btn = QPushButton("Connect")
        conn_btn.clicked.connect(self._connect_wireless)
        disc_btn = QPushButton("Disconnect All")
        disc_btn.clicked.connect(self._disconnect_wireless)
        pair_grid.addWidget(self.connect_addr_input, 1, 0)
        pair_grid.addWidget(conn_btn, 1, 1)
        pair_grid.addWidget(disc_btn, 1, 2)
        wifi_layout.addLayout(pair_grid)

        btn_row = QHBoxLayout()
        tcpip_btn = QPushButton("Enable USB → WiFi (tcpip:5555)")
        tcpip_btn.clicked.connect(self._enable_tcpip)
        mdns_btn = QPushButton("Discover mDNS Services")
        mdns_btn.clicked.connect(self._discover_mdns)
        btn_row.addWidget(tcpip_btn)
        btn_row.addWidget(mdns_btn)
        wifi_layout.addLayout(btn_row)

        self.wifi_status = QLabel("Ready. Use Developer Options → Wireless Debugging for Android 11+ pairing.")
        self.wifi_status.setObjectName("MutedLabel")
        self.wifi_status.setWordWrap(True)
        wifi_layout.addWidget(self.wifi_status)

        # Thermal zones preview
        self.thermal_label = QLabel("Thermal Sensors: —")
        self.thermal_label.setObjectName("MutedLabel")
        self.thermal_label.setWordWrap(True)
        wifi_layout.addWidget(self.thermal_label)
        wifi_layout.addStretch()

        mid_row.addWidget(wifi_box, 2)
        layout.addLayout(mid_row)
        layout.addStretch()

        scroll.setWidget(container)
        outer.addWidget(scroll)

    def _toggle_polling(self, enabled: bool) -> None:
        if enabled:
            self._poll_timer.start(2500)
        else:
            self._poll_timer.stop()

    def _poll_telemetry(self) -> None:
        if self.isVisible() and self.dm.current_device and self.dm.current_device_type == "adb":
            self.dm.fetch_live_telemetry()

    def _manual_refresh(self) -> None:
        self.dm.update_devices()
        self.dm.update_device_details()
        self.dm.fetch_live_telemetry()

    def _on_details_updated(self, d: dict[str, Any]) -> None:
        if not d:
            for lbl in self._spec_labels.values():
                lbl.setText("—")
            self.card_root.set_metric("—", "No device", "#8b949e")
            return

        self._spec_labels["model"].setText(f"{d.get('manufacturer', '')} {d.get('model', 'Unknown')}".strip())
        self._spec_labels["codename"].setText(d.get("codename", "—"))
        self._spec_labels["android"].setText(f"Android {d.get('android_version', '?')} (API {d.get('sdk', '?')})")
        self._spec_labels["patch"].setText(d.get("security_patch", "—"))
        self._spec_labels["kernel"].setText(d.get("kernel", "—"))
        self._spec_labels["abi"].setText(f"{d.get('abi', '?')}  |  Slot: {d.get('slot', '—')}")
        self._spec_labels["screen"].setText(f"{d.get('screen_size', '?')} @ {d.get('screen_density', '?')} dpi")
        self._spec_labels["wifi_ip"].setText(d.get("wifi_ip", "N/A"))
        self._spec_labels["verified_boot"].setText(
            f"AVB: {d.get('verified_boot', '?')}  |  Locked: {d.get('bootloader_locked', '?')}"
        )

        root_str = d.get("root_method", "Unrooted")
        selinux = d.get("selinux", "?")
        accent = "#22c55e" if d.get("is_rooted") else "#94a3b8"
        self.card_root.set_metric(
            "ROOTED" if d.get("is_rooted") else "STOCK",
            f"{root_str} | SELinux: {selinux}",
            accent,
        )

    def _on_telemetry_updated(self, t: dict[str, Any]) -> None:
        if not t:
            return

        # Battery
        lvl = t.get("battery_level", 0)
        temp = t.get("battery_temp_c", 0.0)
        volt = t.get("battery_voltage_v", 0.0)
        bstat = t.get("battery_status", "")
        bcolor = "#22c55e" if lvl >= 50 else ("#f59e0b" if lvl >= 20 else "#ef4444")
        self.card_battery.set_metric(f"{lvl}%", f"{bstat} | {temp}°C | {volt}V", bcolor)

        # CPU %
        cpu_pct = 0.0
        if "cpu_total" in t and "cpu_idle" in t:
            dt = t["cpu_total"] - self._prev_cpu_total
            di = t["cpu_idle"] - self._prev_cpu_idle
            if self._prev_cpu_total > 0 and dt > 0:
                cpu_pct = max(0.0, min(100.0, (1.0 - di / dt) * 100.0))
            self._prev_cpu_total = t["cpu_total"]
            self._prev_cpu_idle = t["cpu_idle"]
        load1 = t.get("load_1m", 0.0)
        self.card_cpu.set_metric(f"{cpu_pct:.1f}%", f"Load avg: {load1:.2f} (1m)")

        # RAM
        ram_pct = t.get("ram_pct", 0.0)
        ram_u = t.get("ram_used_mb", 0.0) / 1024.0
        ram_t = t.get("ram_total_mb", 0.0) / 1024.0
        self.card_ram.set_metric(f"{ram_pct:.0f}%", f"{ram_u:.2f} / {ram_t:.2f} GB")

        # Storage
        if "storage_pct" in t:
            self.card_storage.set_metric(
                f"{t['storage_pct']}%",
                f"{t.get('storage_used_gb', 0):.1f} / {t.get('storage_total_gb', 0):.1f} GB",
            )

        # Foreground app
        fg = t.get("foreground_app", "")
        if fg:
            self._spec_labels["foreground"].setText(fg)

        # Thermals
        thermals = t.get("thermals", {})
        if thermals:
            parts = [f"{k}: {v}°C" for k, v in list(thermals.items())[:6]]
            self.thermal_label.setText("Thermal Zones:  " + "  |  ".join(parts))

        # Update charts
        self._cpu_hist.append(cpu_pct)
        self._ram_hist.append(ram_pct)
        self._temp_hist.append(temp)
        if HAS_PYQTGRAPH:
            self.cpu_curve.setData(list(self._cpu_hist))
            self.ram_curve.setData(list(self._ram_hist))
            self.temp_curve.setData(list(self._temp_hist))

    # --- Wireless ADB ---

    def _pair_wireless(self) -> None:
        addr = self.pair_addr_input.text().strip()
        code = self.pair_code_input.text().strip()
        if not addr or not code:
            CopyableMessageBox.warn(self, "Missing Input", "Enter both Pairing IP:Port and 6-digit Pairing Code.")
            return
        self.wifi_status.setText(f"Pairing with {addr}...")
        run_async(
            self.dm.pair_wireless,
            addr,
            code,
            on_finished=lambda res: self._on_wifi_done("Pair", res),
        )

    def _connect_wireless(self) -> None:
        addr = self.connect_addr_input.text().strip()
        if not addr:
            CopyableMessageBox.warn(self, "Missing Input", "Enter device IP:Port (e.g. 192.168.1.42:5555).")
            return
        self.wifi_status.setText(f"Connecting to {addr}...")
        run_async(
            self.dm.connect_wireless,
            addr,
            on_finished=lambda res: self._on_wifi_done("Connect", res),
        )

    def _disconnect_wireless(self) -> None:
        run_async(
            self.dm.disconnect_wireless,
            "",
            on_finished=lambda res: self._on_wifi_done("Disconnect", res),
        )

    def _enable_tcpip(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect a device via USB first.")
            return
        ip = self.dm.device_details.get("wifi_ip", "")
        def _worker():
            rc, out = self.dm.execute_adb_command(["tcpip", "5555"], timeout=10)
            if rc == 0 and ip and ip != "N/A":
                rc2, out2 = self.dm.connect_wireless(f"{ip}:5555")
                return rc2, f"{out}\n{out2}".strip()
            return rc, out
        self.wifi_status.setText("Enabling ADB over TCP/IP (port 5555)...")
        run_async(_worker, on_finished=lambda res: self._on_wifi_done("TCP/IP 5555", res))

    def _discover_mdns(self) -> None:
        self.wifi_status.setText("Scanning mDNS ADB services...")
        run_async(
            self.dm.discover_mdns_services,
            on_finished=lambda res: self._on_wifi_done("mDNS", res),
        )

    def _on_wifi_done(self, action: str, res: tuple[int, str]) -> None:
        rc, out = res
        self.wifi_status.setText(f"[{action}] {out or ('OK' if rc == 0 else 'Failed')}")
        self.dm.update_devices()
