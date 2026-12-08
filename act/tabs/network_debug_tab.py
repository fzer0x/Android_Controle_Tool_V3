"""PowerUser Network, Proxy, Port Forwarding/Reverse, Private DNS & Intent/Deep-Link Lab."""

from __future__ import annotations

import shlex
import time
from typing import Optional

from PyQt6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import StreamingProcess, run_async, shell_quote
from act.core.device_manager import DeviceManager
from act.ui.widgets import CopyableMessageBox, OutputConsole


class NetworkDebugTab(QWidget):
    """Port Forwarding, Reverse Tunnels, HTTP Proxy, Private DNS, tcpdump & Intent Lab."""

    def __init__(self, device_manager: DeviceManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._tcpdump_proc = StreamingProcess(self)
        self._tcpdump_proc.output_received.connect(lambda s: self.console.append_line(s.rstrip()))
        self._tcpdump_proc.finished.connect(self._on_tcpdump_finished)
        self._tcpdump_remote = "/data/local/tmp/act_capture.pcap"
        self._tcpdump_local = ""
        self._shutting_down = False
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

        title = QLabel("Network, Tunnels, Proxy & Intent Lab")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        grid = QGridLayout()
        grid.setSpacing(12)

        # 1. Port Forwarding & Reverse Tunnels
        tun_box = QGroupBox("ADB Port Forward & Reverse Tunnels")
        tg = QGridLayout(tun_box)
        self.tun_dir = QComboBox()
        self.tun_dir.addItems(["reverse (Device -> PC)", "forward (PC -> Device)"])
        self.tun_src = QLineEdit("tcp:8080")
        self.tun_dst = QLineEdit("tcp:8080")
        add_tun = QPushButton("Add Tunnel")
        add_tun.setObjectName("PrimaryButton")
        add_tun.clicked.connect(self._add_tunnel)
        list_tun = QPushButton("List Active")
        list_tun.clicked.connect(self._list_tunnels)
        clear_tun = QPushButton("Remove All")
        clear_tun.setObjectName("DangerButton")
        clear_tun.clicked.connect(self._clear_tunnels)

        tg.addWidget(QLabel("Direction:"), 0, 0)
        tg.addWidget(self.tun_dir, 0, 1, 1, 2)
        tg.addWidget(QLabel("Source:"), 1, 0)
        tg.addWidget(self.tun_src, 1, 1)
        tg.addWidget(QLabel("Dest:"), 1, 2)
        tg.addWidget(self.tun_dst, 1, 3)
        tg.addWidget(add_tun, 2, 0, 1, 2)
        tg.addWidget(list_tun, 2, 2)
        tg.addWidget(clear_tun, 2, 3)

        # Presets
        preset_row = QHBoxLayout()
        for lbl, d, s, t in [
            ("Burp/mitmproxy (8080)", "reverse", "tcp:8080", "tcp:8080"),
            ("Frida (27042)", "forward", "tcp:27042", "tcp:27042"),
            ("Dev Server (3000)", "reverse", "tcp:3000", "tcp:3000"),
        ]:
            b = QPushButton(lbl)
            b.clicked.connect(lambda _=False, dr=d, sr=s, ds=t: self._add_preset_tunnel(dr, sr, ds))
            preset_row.addWidget(b)
        tg.addLayout(preset_row, 3, 0, 1, 4)

        self.tunnel_tree = QTreeWidget()
        self.tunnel_tree.setHeaderLabels(["Direction", "Source", "Destination"])
        self.tunnel_tree.setMaximumHeight(95)
        self.tunnel_tree.setAlternatingRowColors(True)
        tg.addWidget(self.tunnel_tree, 4, 0, 1, 3)
        rem_sel_btn = QPushButton("Remove Selected")
        rem_sel_btn.clicked.connect(self._remove_selected_tunnel)
        tg.addWidget(rem_sel_btn, 4, 3)
        grid.addWidget(tun_box, 0, 0)

        # 2. HTTP Proxy & Private DNS
        proxy_box = QGroupBox("Global HTTP Proxy & Private DNS (DoT)")
        pg = QGridLayout(proxy_box)
        self.proxy_input = QLineEdit()
        self.proxy_input.setPlaceholderText("e.g. 127.0.0.1:8080 or 192.168.1.10:8080")
        set_proxy = QPushButton("Set Proxy")
        set_proxy.setObjectName("PrimaryButton")
        set_proxy.clicked.connect(self._set_proxy)
        clr_proxy = QPushButton("Clear Proxy")
        clr_proxy.clicked.connect(self._clear_proxy)

        self.dns_combo = QComboBox()
        self.dns_combo.setEditable(True)
        self.dns_combo.addItems([
            "dns.adguard-dns.com",
            "one.one.one.one",
            "dns.quad9.net",
            "dns.google",
            "dns.mullvad.net",
        ])
        set_dns = QPushButton("Enable Private DNS")
        set_dns.clicked.connect(self._set_dns)
        off_dns = QPushButton("DNS Auto/Off")
        off_dns.clicked.connect(self._clear_dns)

        pg.addWidget(QLabel("HTTP Proxy:"), 0, 0)
        pg.addWidget(self.proxy_input, 0, 1)
        pg.addWidget(set_proxy, 0, 2)
        pg.addWidget(clr_proxy, 0, 3)
        pg.addWidget(QLabel("Private DNS:"), 1, 0)
        pg.addWidget(self.dns_combo, 1, 1)
        pg.addWidget(set_dns, 1, 2)
        pg.addWidget(off_dns, 1, 3)
        grid.addWidget(proxy_box, 0, 1)

        # 3. Intent & Deep-Link Launcher
        intent_box = QGroupBox("Intent, Activity & Deep-Link Launcher")
        ig = QGridLayout(intent_box)
        self.intent_type = QComboBox()
        self.intent_type.addItems(["start (Activity / Deep Link)", "broadcast", "startservice"])
        self.intent_action = QLineEdit("android.intent.action.VIEW")
        self.intent_uri = QLineEdit()
        self.intent_uri.setPlaceholderText("URI / Deep Link (e.g. https://example.com or myapp://open/123)")
        self.intent_comp = QLineEdit()
        self.intent_comp.setPlaceholderText("Optional Component (e.g. com.pkg/.MainActivity)")
        self.intent_extras = QLineEdit()
        self.intent_extras.setPlaceholderText('Optional Extras/Flags (e.g. --es user "alice" --ei id 42 --ez debug true -f 0x10000000)')
        fire_btn = QPushButton("Fire Intent")
        fire_btn.setObjectName("PrimaryButton")
        fire_btn.clicked.connect(self._fire_intent)

        ig.addWidget(QLabel("Mode:"), 0, 0)
        ig.addWidget(self.intent_type, 0, 1)
        ig.addWidget(QLabel("Action:"), 0, 2)
        ig.addWidget(self.intent_action, 0, 3)
        ig.addWidget(QLabel("Data URI:"), 1, 0)
        ig.addWidget(self.intent_uri, 1, 1, 1, 3)
        ig.addWidget(QLabel("Component:"), 2, 0)
        ig.addWidget(self.intent_comp, 2, 1, 1, 2)
        ig.addWidget(fire_btn, 2, 3)
        ig.addWidget(QLabel("Extras / Flags:"), 3, 0)
        ig.addWidget(self.intent_extras, 3, 1, 1, 3)
        grid.addWidget(intent_box, 1, 0, 1, 2)

        layout.addLayout(grid)

        # 4. Network Diagnostics
        diag_row = QHBoxLayout()
        for lbl, cmd, root in [
            ("IP Interfaces", "ip addr", False),
            ("Routing Table", "ip route", False),
            ("Active Sockets", "ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null", False),
            ("Ping 1.1.1.1", "ping -c 4 1.1.1.1", False),
            ("WiFi Info", "dumpsys wifi | grep -E 'mWifiInfo|SSID|BSSID|Link speed' | head -n 15", False),
            ("Saved WiFi Passwords (Root)", "cat /data/misc/apexdata/com.android.wifi/WifiConfigStore.xml 2>/dev/null || cat /data/misc/wifi/WifiConfigStore.xml 2>/dev/null", True),
        ]:
            b = QPushButton(lbl)
            b.clicked.connect(lambda _=False, c=cmd, r=root, t=lbl: self._run_shell(t, c, r))
            diag_row.addWidget(b)
        self.pcap_btn = QPushButton("Start tcpdump (.pcap, Root)")
        self.pcap_btn.setObjectName("PrimaryButton")
        self.pcap_btn.clicked.connect(self._toggle_tcpdump)
        diag_row.addWidget(self.pcap_btn)
        layout.addLayout(diag_row)

        self.console = OutputConsole("Network & Intent Output")
        self.console.setMinimumHeight(200)
        layout.addWidget(self.console, 1)

        scroll.setWidget(container)
        outer.addWidget(scroll)

    def _run_adb(self, args: list[str]) -> None:
        if not self.dm.current_device:
            self.console.append_line("[ERROR] No device connected.")
            return
        self.console.append_line(f"$ adb {' '.join(args)}")
        run_async(
            self.dm.execute_adb_command,
            args,
            on_finished=lambda r: self.console.append_line(r[1] or f"Done (rc={r[0]})"),
        )

    def _run_shell(self, title: str, cmd: str, root: bool = False) -> None:
        if not self.dm.current_device:
            self.console.append_line("[ERROR] No device connected.")
            return
        self.console.append_line(f"\n--- {title} ---")
        run_async(
            self.dm.execute_shell,
            cmd,
            root,
            on_finished=lambda r: self.console.append_line(r[1] or f"Done (rc={r[0]})"),
        )

    def _add_preset_tunnel(self, verb: str, src: str, dst: str) -> None:
        if not self.dm.current_device:
            self.console.append_line("[ERROR] No device connected.")
            return
        run_async(
            self.dm.execute_adb_command,
            [verb, src, dst],
            on_finished=lambda r: (self.console.append_line(r[1] or f"$ adb {verb} {src} {dst} (rc={r[0]})"), self._list_tunnels()),
        )

    def _add_tunnel(self) -> None:
        verb = "reverse" if self.tun_dir.currentIndex() == 0 else "forward"
        self._add_preset_tunnel(verb, self.tun_src.text().strip(), self.tun_dst.text().strip())

    def _list_tunnels(self) -> None:
        if not self.dm.current_device:
            return

        def _worker() -> list[tuple[str, str, str]]:
            rows: list[tuple[str, str, str]] = []
            for verb in ("forward", "reverse"):
                rc, out = self.dm.execute_adb_command([verb, "--list"], timeout=10)
                if rc != 0:
                    continue
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) >= 3:
                        rows.append((verb, parts[1], parts[2]))
            return rows

        def _done(rows: list[tuple[str, str, str]]) -> None:
            self.tunnel_tree.clear()
            for verb, src, dst in rows:
                self.tunnel_tree.addTopLevelItem(QTreeWidgetItem([verb, src, dst]))
            self.console.append_line(f"Active tunnels: {len(rows)}")

        run_async(_worker, on_finished=_done)

    def _remove_selected_tunnel(self) -> None:
        it = self.tunnel_tree.currentItem()
        if not it or not self.dm.current_device:
            return
        verb, src = it.text(0), it.text(1)
        run_async(
            self.dm.execute_adb_command,
            [verb, "--remove", src],
            on_finished=lambda r: (self.console.append_line(f"Removed {verb} {src} (rc={r[0]})"), self._list_tunnels()),
        )

    def _clear_tunnels(self) -> None:
        if not self.dm.current_device:
            return

        def _worker():
            self.dm.execute_adb_command(["forward", "--remove-all"])
            return self.dm.execute_adb_command(["reverse", "--remove-all"])

        run_async(_worker, on_finished=lambda r: (self.console.append_line("Cleared all forward/reverse tunnels."), self._list_tunnels()))

    def _set_proxy(self) -> None:
        val = self.proxy_input.text().strip()
        if val:
            self._run_shell("Set Proxy", f"settings put global http_proxy {shell_quote(val)}")

    def _clear_proxy(self) -> None:
        self._run_shell("Clear Proxy", "settings put global http_proxy :0 && settings delete global http_proxy")

    def _set_dns(self) -> None:
        host = self.dns_combo.currentText().strip()
        if host:
            self._run_shell(
                "Enable Private DNS",
                f"settings put global private_dns_mode hostname && settings put global private_dns_specifier {shell_quote(host)}",
            )

    def _clear_dns(self) -> None:
        self._run_shell("Reset Private DNS", "settings put global private_dns_mode opportunistic")

    def _fire_intent(self) -> None:
        mode = self.intent_type.currentText().split()[0]
        parts = ["am", mode]
        action = self.intent_action.text().strip()
        uri = self.intent_uri.text().strip()
        comp = self.intent_comp.text().strip()
        if action:
            parts.extend(["-a", shell_quote(action)])
        if uri:
            parts.extend(["-d", shell_quote(uri)])
        if comp:
            parts.extend(["-n", shell_quote(comp)])
        extras_raw = self.intent_extras.text().strip()
        if extras_raw:
            try:
                for tok in shlex.split(extras_raw):
                    parts.append(shell_quote(tok))
            except ValueError as exc:
                self.console.append_line(f"[ERROR] Invalid extras quoting: {exc}")
                return
        self._run_shell("Fire Intent", " ".join(parts))

    def _toggle_tcpdump(self) -> None:
        if self._tcpdump_proc.is_running:
            run_async(self.dm.execute_shell, "pkill -2 tcpdump || killall -2 tcpdump", True)
            self._tcpdump_proc.stop()
            return
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect a rooted ADB device first.")
            return
        save_path, _ = QFileDialog.getSaveFileName(
            self, "Save Packet Capture (.pcap)", f"capture_{int(time.time())}.pcap", "PCAP (*.pcap)"
        )
        if not save_path:
            return
        if not save_path.lower().endswith(".pcap"):
            save_path += ".pcap"
        self._tcpdump_local = save_path
        cmd = [
            self.dm.adb_path, "-s", self.dm.current_device, "shell",
            f"su -c 'tcpdump -i any -s 0 -w {shell_quote(self._tcpdump_remote)}'",
        ]
        self.pcap_btn.setText("Stop tcpdump & Pull .pcap")
        self.pcap_btn.setObjectName("DangerButton")
        self.pcap_btn.style().unpolish(self.pcap_btn)
        self.pcap_btn.style().polish(self.pcap_btn)
        self.console.append_line(f"Starting tcpdump -> {self._tcpdump_remote} (requires tcpdump binary on device)...")
        self._tcpdump_proc.start(cmd)

    def _on_tcpdump_finished(self, code: int, _err: str) -> None:
        self.pcap_btn.setText("Start tcpdump (.pcap, Root)")
        self.pcap_btn.setObjectName("PrimaryButton")
        self.pcap_btn.style().unpolish(self.pcap_btn)
        self.pcap_btn.style().polish(self.pcap_btn)
        if self._shutting_down or not self._tcpdump_local:
            return
        self.console.append_line(f"tcpdump stopped (rc={code}). Pulling {self._tcpdump_remote}...")
        local_dst = self._tcpdump_local
        self._tcpdump_local = ""

        def _pull():
            self.dm.execute_shell(f"chmod 644 {shell_quote(self._tcpdump_remote)} 2>/dev/null || true", True, timeout=10)
            rc, out = self.dm.execute_adb_command(["pull", self._tcpdump_remote, local_dst], timeout=120)
            self.dm.execute_shell(f"rm -f {shell_quote(self._tcpdump_remote)}", True, timeout=10)
            return rc, out

        run_async(
            _pull,
            on_finished=lambda r: self.console.append_line(
                f"Saved PCAP to {local_dst}" if r[0] == 0 else f"PCAP pull failed: {r[1]}"
            ),
        )

    def cleanup(self) -> None:
        self._shutting_down = True
        self._tcpdump_proc.stop()
