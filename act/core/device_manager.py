"""Async ADB, Fastboot, Wireless ADB (Android 11+ Pairing), and Live Telemetry DeviceManager."""

from __future__ import annotations

import logging
import re
import shlex
import subprocess
from typing import Any, Optional

from PyQt6.QtCore import QObject, QTimer, pyqtSignal

from act.core.async_runner import run_async, run_subprocess, split_cli_args
from act.core.settings import app_settings, subprocess_creation_flags

logger = logging.getLogger(__name__)


def parse_telemetry_output(out: str) -> dict[str, Any]:
    """Parse batched shell telemetry sections into a normalized metrics dictionary."""
    sections: dict[str, list[str]] = {}
    cur = ""
    for line in out.splitlines():
        m = re.match(r"^---([A-Z]+)---$", line.strip())
        if m:
            cur = m.group(1)
            sections[cur] = []
        elif cur:
            sections[cur].append(line)

    result: dict[str, Any] = {}

    # Memory
    mem_total = mem_avail = mem_free = 0.0
    for line in sections.get("MEM", []):
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            val_mb = int(parts[1]) / 1024.0
            if line.startswith("MemTotal:"):
                mem_total = val_mb
            elif line.startswith("MemAvailable:"):
                mem_avail = val_mb
            elif line.startswith("MemFree:"):
                mem_free = val_mb
    if mem_avail == 0.0:
        mem_avail = mem_free
    mem_used = max(0.0, mem_total - mem_avail)
    result["ram_total_mb"] = round(mem_total, 1)
    result["ram_used_mb"] = round(mem_used, 1)
    result["ram_pct"] = round((mem_used / mem_total * 100.0), 1) if mem_total > 0 else 0.0

    # Loadavg & CPU stat
    load_lines = sections.get("LOAD", [])
    if load_lines:
        lparts = load_lines[0].split()
        try:
            result["load_1m"] = float(lparts[0]) if lparts else 0.0
            result["load_5m"] = float(lparts[1]) if len(lparts) > 1 else 0.0
        except ValueError:
            result["load_1m"] = 0.0
            result["load_5m"] = 0.0
    cpu_lines = sections.get("CPU", [])
    if cpu_lines and cpu_lines[0].startswith("cpu "):
        nums = [int(x) for x in cpu_lines[0].split()[1:8] if x.isdigit()]
        if len(nums) >= 4:
            result["cpu_total"] = sum(nums)
            result["cpu_idle"] = nums[3]

    # Battery
    bat: dict[str, str] = {}
    for line in sections.get("BAT", []):
        if ":" in line:
            k, v = line.split(":", 1)
            bat[k.strip().lower()] = v.strip()
    try:
        result["battery_level"] = int(bat.get("level", "0") or 0)
    except ValueError:
        result["battery_level"] = 0
    try:
        result["battery_temp_c"] = round(int(bat.get("temperature", "0")) / 10.0, 1)
    except ValueError:
        result["battery_temp_c"] = 0.0
    try:
        volt = int(bat.get("voltage", "0"))
        result["battery_voltage_v"] = round(volt / 1000.0 if volt > 100 else volt, 2)
    except ValueError:
        result["battery_voltage_v"] = 0.0
    status_map = {"1": "Unknown", "2": "Charging", "3": "Discharging", "4": "Not Charging", "5": "Full"}
    result["battery_status"] = status_map.get(bat.get("status", ""), bat.get("status", "Unknown"))

    # Storage /data
    df_lines = sections.get("DF", [])
    if df_lines:
        parts = df_lines[0].split()
        if len(parts) >= 5:
            try:
                total_gb = int(parts[1]) / (1024 * 1024)
                used_gb = int(parts[2]) / (1024 * 1024)
                pct = int(parts[4].rstrip("%"))
                result["storage_total_gb"] = round(total_gb, 1)
                result["storage_used_gb"] = round(used_gb, 1)
                result["storage_pct"] = pct
            except ValueError:
                pass

    # Thermal zones
    thermals: dict[str, float] = {}
    for line in sections.get("THERM", []):
        if "=" in line:
            k, v = line.split("=", 1)
            try:
                val = float(v)
                if val > 1000:
                    val /= 1000.0
                elif val > 200:
                    val /= 10.0
                if 5.0 < val < 130.0:
                    thermals[k.strip()] = round(val, 1)
            except ValueError:
                pass
    result["thermals"] = thermals

    # Foreground app
    top_lines = sections.get("TOP", [])
    result["foreground_app"] = top_lines[0].strip() if top_lines else ""

    return result


class DeviceManager(QObject):
    """Centralized, non-blocking Android device controller."""

    devices_updated = pyqtSignal(list)          # list[dict]
    device_details_updated = pyqtSignal(dict)   # dict of static device properties
    telemetry_updated = pyqtSignal(dict)        # dict of live metrics
    connection_status_changed = pyqtSignal(bool)
    current_device_changed = pyqtSignal(str)
    command_logged = pyqtSignal(str, str)       # (cmd, short_status)

    def __init__(self, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self.devices: list[dict[str, Any]] = []
        self.current_device: Optional[str] = None
        self.current_device_type: str = "adb"
        self.device_details: dict[str, Any] = {}
        self.suppress_no_device_warning: bool = True
        self._scanning: bool = False
        self._telemetry_in_flight: bool = False
        self._auto_refresh_timer = QTimer(self)
        self._auto_refresh_timer.timeout.connect(self.update_devices)
        interval_ms = int(app_settings.get("refresh_interval_ms", 4000))
        if interval_ms > 0:
            self._auto_refresh_timer.start(max(1500, interval_ms))

    # --- Dynamic Tool Paths ---

    @property
    def adb_path(self) -> str:
        return app_settings.adb_path()

    @property
    def fastboot_path(self) -> str:
        return app_settings.fastboot_path()

    @property
    def scrcpy_path(self) -> str:
        return app_settings.scrcpy_path()

    def set_refresh_interval(self, interval_ms: int) -> None:
        app_settings.set("refresh_interval_ms", interval_ms)
        if interval_ms <= 0:
            self._auto_refresh_timer.stop()
        else:
            self._auto_refresh_timer.start(max(1000, interval_ms))

    def stop_timers(self) -> None:
        """Stop background polling timers cleanly during app shutdown."""
        self._auto_refresh_timer.stop()

    # --- Device Scanning ---

    def start_adb_server(self) -> None:
        run_async(run_subprocess, [self.adb_path, "start-server"], 10)

    def update_devices(self) -> None:
        if self._scanning:
            return
        self._scanning = True
        run_async(
            self._scan_devices_sync,
            on_finished=self._on_devices_scanned,
            on_error=self._on_scan_error,
        )

    def _scan_devices_sync(self) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []

        # 1. ADB devices (-l gives model/product/transport_id without extra calls!)
        rc, out, _ = run_subprocess([self.adb_path, "devices", "-l"], timeout=6)
        if rc == 0:
            for line in out.splitlines()[1:]:
                line = line.strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) < 2:
                    continue
                dev_id, status = parts[0], parts[1]
                meta = {}
                for token in parts[2:]:
                    if ":" in token:
                        k, v = token.split(":", 1)
                        meta[k] = v
                model = meta.get("model", "").replace("_", " ")
                found.append(
                    {
                        "id": dev_id,
                        "type": "adb",
                        "status": status,
                        "model": model,
                        "product": meta.get("product", ""),
                        "transport_id": meta.get("transport_id", ""),
                    }
                )

        # 2. Fastboot devices
        rc_fb, out_fb, _ = run_subprocess([self.fastboot_path, "devices"], timeout=4)
        if rc_fb == 0:
            for line in out_fb.splitlines():
                line = line.strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    found.append(
                        {
                            "id": parts[0],
                            "type": "fastboot",
                            "status": parts[1],
                            "model": "Fastboot Device",
                            "product": "",
                            "transport_id": "",
                        }
                    )

        return found

    def _on_devices_scanned(self, devices: list[dict[str, Any]]) -> None:
        self._scanning = False
        old_state = [(d["id"], d["type"], d["status"]) for d in self.devices]
        new_state = [(d["id"], d["type"], d["status"]) for d in devices]
        old_status_by_id = {d["id"]: d["status"] for d in self.devices}
        new_ids = [d["id"] for d in devices]
        self.devices = devices

        if old_state != new_state:
            self.devices_updated.emit(devices)

        if not devices:
            if self.current_device is not None:
                self.current_device = None
                self.device_details = {}
                self.connection_status_changed.emit(False)
                self.current_device_changed.emit("")
                self.device_details_updated.emit({})
        else:
            if self.current_device not in new_ids:
                self.set_current_device(devices[0]["id"])
            else:
                cur_dev = next((d for d in devices if d["id"] == self.current_device), None)
                self.connection_status_changed.emit(True)
                if cur_dev and old_status_by_id.get(self.current_device) != cur_dev["status"]:
                    self.current_device_type = cur_dev["type"]
                    if cur_dev["status"] in ("device", "fastboot"):
                        self.update_device_details()

    def _on_scan_error(self, err: str) -> None:
        self._scanning = False
        logger.warning("Device scan error: %s", err)

    def set_current_device(self, device_id: Optional[str]) -> None:
        if not device_id:
            self.current_device = None
            self.device_details = {}
            self.connection_status_changed.emit(False)
            self.device_details_updated.emit({})
            return

        self.current_device = device_id
        dev = next((d for d in self.devices if d["id"] == device_id), None)
        self.current_device_type = dev["type"] if dev else "adb"
        self.connection_status_changed.emit(True)
        self.current_device_changed.emit(device_id)
        self.update_device_details()

    # --- Static Device Details ---

    def update_device_details(self) -> None:
        if not self.current_device:
            self.device_details_updated.emit({})
            return
        dev_id = self.current_device
        dev_type = self.current_device_type
        run_async(
            self._fetch_device_details_sync,
            dev_id,
            dev_type,
            on_finished=self._on_details_ready,
        )

    def _emit_command_log(self, cmd: str, status: str) -> None:
        """Safely emit command_logged even if called from a worker during shutdown."""
        try:
            self.command_logged.emit(cmd, status)
        except RuntimeError:
            pass

    def _on_details_ready(self, details: dict[str, Any]) -> None:
        if details and details.get("id") and details.get("id") != self.current_device:
            return
        self.device_details = details
        self.device_details_updated.emit(details)

    def _fetch_device_details_sync(self, dev_id: str, dev_type: str) -> dict[str, Any]:
        if dev_type == "fastboot":
            rc, out, err = run_subprocess([self.fastboot_path, "-s", dev_id, "getvar", "all"], timeout=8)
            combined = out + "\n" + err
            info: dict[str, Any] = {"id": dev_id, "type": "fastboot", "model": "Fastboot Device"}
            for line in combined.splitlines():
                m = re.search(r"\(bootloader\)\s*([^:]+):\s*(.+)", line)
                if m:
                    info[m.group(1).strip()] = m.group(2).strip()
            if "product" in info:
                info["model"] = info["product"]
            return info

        # Batch all property & root queries in ONE shell call for blazing speed!
        probe_script = (
            "echo MODEL=$(getprop ro.product.model);"
            "echo BRAND=$(getprop ro.product.brand);"
            "echo MANUFACTURER=$(getprop ro.product.manufacturer);"
            "echo DEVICE=$(getprop ro.product.device);"
            "echo ANDROID=$(getprop ro.build.version.release);"
            "echo SDK=$(getprop ro.build.version.sdk);"
            "echo PATCH=$(getprop ro.build.version.security_patch);"
            "echo BUILD=$(getprop ro.build.display.id);"
            "echo ABI=$(getprop ro.product.cpu.abi);"
            "echo SLOT=$(getprop ro.boot.slot_suffix);"
            "echo VBOOT=$(getprop ro.boot.verifiedbootstate);"
            "echo FLASHLOCKED=$(getprop ro.boot.flash.locked);"
            "echo SELINUX=$(getenforce 2>/dev/null || echo unknown);"
            "echo KERNEL=$(uname -r);"
            "echo ROOT_SU=$(which su 2>/dev/null || echo none);"
            "echo MAGISK=$(su -c 'magisk -v' 2>/dev/null || echo none);"
            "echo KSU=$(su -c 'ksud -V' 2>/dev/null || ([ -d /data/adb/ksu ] && echo KernelSU) || echo none);"
            "echo APATCH=$([ -d /data/adb/ap ] && echo APatch || echo none);"
            "echo WM_SIZE=$(wm size 2>/dev/null | tail -n1);"
            "echo WM_DENSITY=$(wm density 2>/dev/null | tail -n1);"
            "echo IP=$(ip -4 addr show wlan0 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1 | head -n1);"
        )
        rc, out, _ = self.execute_adb_on(dev_id, ["shell", probe_script], timeout=8)
        kv: dict[str, str] = {}
        if rc == 0:
            for line in out.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k.strip()] = v.strip()

        # Determine root solution
        root_method = "Unrooted"
        if kv.get("KSU", "none") not in ("", "none"):
            root_method = f"KernelSU ({kv['KSU']})"
        elif kv.get("APATCH", "none") not in ("", "none"):
            root_method = "APatch"
        elif kv.get("MAGISK", "none") not in ("", "none"):
            root_method = f"Magisk ({kv['MAGISK']})"
        elif kv.get("ROOT_SU", "none") not in ("", "none"):
            root_method = f"Root ({kv['ROOT_SU']})"

        return {
            "id": dev_id,
            "type": "adb",
            "model": kv.get("MODEL", "Unknown"),
            "brand": kv.get("BRAND", ""),
            "manufacturer": kv.get("MANUFACTURER", ""),
            "codename": kv.get("DEVICE", ""),
            "android_version": kv.get("ANDROID", "Unknown"),
            "sdk": kv.get("SDK", "?"),
            "security_patch": kv.get("PATCH", "?"),
            "build_id": kv.get("BUILD", ""),
            "abi": kv.get("ABI", "?"),
            "slot": kv.get("SLOT", "non-A/B") or "non-A/B",
            "verified_boot": kv.get("VBOOT", "?"),
            "bootloader_locked": kv.get("FLASHLOCKED", "?"),
            "selinux": kv.get("SELINUX", "?"),
            "kernel": kv.get("KERNEL", "?"),
            "root_method": root_method,
            "is_rooted": root_method != "Unrooted",
            "screen_size": kv.get("WM_SIZE", "").replace("Physical size:", "").strip(),
            "screen_density": kv.get("WM_DENSITY", "").replace("Physical density:", "").strip(),
            "wifi_ip": kv.get("IP", "N/A") or "N/A",
        }

    # --- Live Telemetry ---

    def fetch_live_telemetry(self) -> None:
        if not self.current_device or self.current_device_type != "adb" or self._telemetry_in_flight:
            return
        dev_id = self.current_device
        self._telemetry_in_flight = True
        run_async(
            self._fetch_telemetry_sync,
            dev_id,
            on_finished=lambda res, d=dev_id: self._on_telemetry_ready(d, res),
            on_error=self._on_telemetry_error,
        )

    def _on_telemetry_ready(self, dev_id: str, data: dict[str, Any]) -> None:
        self._telemetry_in_flight = False
        if dev_id == self.current_device and data:
            self.telemetry_updated.emit(data)

    def _on_telemetry_error(self, err: str) -> None:
        self._telemetry_in_flight = False
        logger.debug("Telemetry fetch error: %s", err)

    def _fetch_telemetry_sync(self, dev_id: str) -> dict[str, Any]:
        script = (
            "echo ---MEM---; head -n 5 /proc/meminfo 2>/dev/null;"
            "echo ---LOAD---; cat /proc/loadavg 2>/dev/null;"
            "echo ---CPU---; head -n 1 /proc/stat 2>/dev/null;"
            "echo ---BAT---; dumpsys battery 2>/dev/null | grep -E 'level:|temperature:|voltage:|status:|health:|AC powered:|USB powered:|Wireless powered:';"
            "echo ---DF---; df -k /data 2>/dev/null | tail -n 1;"
            "echo ---THERM---; for z in /sys/class/thermal/thermal_zone*; do "
            "t=$(cat $z/type 2>/dev/null); v=$(cat $z/temp 2>/dev/null); "
            "[ -n \"$t\" ] && [ -n \"$v\" ] && echo \"$t=$v\"; done | head -n 12;"
            "echo ---TOP---; dumpsys window 2>/dev/null | grep -E 'mCurrentFocus|mFocusedApp' | head -n 1;"
        )
        rc, out, _ = self.execute_adb_on(dev_id, ["shell", script], timeout=6)
        if rc != 0:
            return {}
        return parse_telemetry_output(out)

    # --- Command Execution ---

    def execute_adb_on(
        self,
        device_id: Optional[str],
        args: list[str] | str,
        timeout: int = 30,
    ) -> tuple[int, str, str]:
        """Run an ADB command on a specific device (or without -s if device_id is None)."""
        cmd = [self.adb_path]
        if device_id:
            cmd.extend(["-s", device_id])
        if isinstance(args, str):
            cmd.extend(split_cli_args(args))
        else:
            cmd.extend(args)
        rc, out, err = run_subprocess(cmd, timeout=timeout)
        self._emit_command_log(" ".join(cmd), f"rc={rc}")
        return rc, out, err

    def execute_adb_command(
        self,
        command: list[str] | str,
        timeout: int = 30,
        device_id: Optional[str] = None,
    ) -> tuple[int, str]:
        """Compatibility wrapper returning (returncode, combined_output)."""
        target = device_id if device_id is not None else self.current_device
        if not target:
            return -1, "No device selected"
        rc, out, err = self.execute_adb_on(target, command, timeout=timeout)
        combined = out.strip()
        if err.strip():
            combined = f"{combined}\n{err.strip()}".strip()
        return rc, combined

    def execute_shell(
        self,
        shell_cmd: str,
        as_root: bool = False,
        timeout: int = 30,
        device_id: Optional[str] = None,
    ) -> tuple[int, str]:
        """Run a shell command on the device, optionally wrapped in `su -c`."""
        target = device_id if device_id is not None else self.current_device
        if not target:
            return -1, "No device selected"
        if as_root:
            escaped = shell_cmd.replace("'", "'\"'\"'")
            args = ["shell", f"su -c '{escaped}'"]
        else:
            args = ["shell", shell_cmd]
        rc, out, err = self.execute_adb_on(target, args, timeout=timeout)
        combined = out.strip()
        if err.strip():
            combined = f"{combined}\n{err.strip()}".strip()
        return rc, combined

    def execute_fastboot_command(
        self,
        command: list[str] | str,
        timeout: int = 120,
        device_id: Optional[str] = None,
    ) -> tuple[int, str]:
        target = device_id if device_id is not None else self.current_device
        cmd = [self.fastboot_path]
        if target:
            cmd.extend(["-s", target])
        if isinstance(command, str):
            cmd.extend(split_cli_args(command))
        else:
            cmd.extend(command)
        rc, out, err = run_subprocess(cmd, timeout=timeout)
        self._emit_command_log(" ".join(cmd), f"rc={rc}")
        combined = "\n".join(x for x in (out.strip(), err.strip()) if x)
        return rc, combined

    def capture_screenshot(
        self, local_path: str, device_id: Optional[str] = None, timeout: int = 15
    ) -> tuple[int, str]:
        """Capture PNG screenshot via `adb exec-out screencap -p` without creating corrupt files on failure."""
        target = device_id if device_id is not None else self.current_device
        if not target:
            return -1, "No device selected"
        dev_meta = next((d for d in self.devices if d["id"] == target), None)
        dev_type = dev_meta["type"] if dev_meta else self.current_device_type
        if dev_type == "fastboot":
            return -1, "Screenshots are not supported in Fastboot mode."
        cmd = [self.adb_path, "-s", target, "exec-out", "screencap", "-p"]
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                creationflags=subprocess_creation_flags(),
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            self._emit_command_log(" ".join(cmd), "rc=-2")
            return -2, f"Screenshot timed out after {timeout}s"
        except Exception as exc:
            self._emit_command_log(" ".join(cmd), "rc=-1")
            return -1, f"Screenshot error: {exc}"

        self._emit_command_log(" ".join(cmd), f"rc={res.returncode}")
        if res.returncode != 0 or not res.stdout or not res.stdout.startswith(b"\x89PNG"):
            err_txt = res.stderr.decode("utf-8", errors="replace").strip() if res.stderr else ""
            return res.returncode or -1, err_txt or "Device returned invalid PNG data"

        try:
            with open(local_path, "wb") as f:
                f.write(res.stdout)
        except OSError as exc:
            return -1, f"Failed to write file: {exc}"
        return 0, local_path

    # --- Wireless ADB (Android 11+ Pairing & Connect & mDNS) ---

    def pair_wireless(self, ip_port: str, pairing_code: str) -> tuple[int, str]:
        cmd = [self.adb_path, "pair", ip_port.strip(), pairing_code.strip()]
        rc, out, err = run_subprocess(cmd, timeout=20)
        self._emit_command_log(f"{self.adb_path} pair {ip_port.strip()} ******", f"rc={rc}")
        return rc, (out + "\n" + err).strip()

    def connect_wireless(self, ip_port: str) -> tuple[int, str]:
        cmd = [self.adb_path, "connect", ip_port.strip()]
        rc, out, err = run_subprocess(cmd, timeout=15)
        self._emit_command_log(" ".join(cmd), f"rc={rc}")
        return rc, (out + "\n" + err).strip()

    def disconnect_wireless(self, ip_port: str = "") -> tuple[int, str]:
        cmd = [self.adb_path, "disconnect"]
        if ip_port.strip():
            cmd.append(ip_port.strip())
        rc, out, err = run_subprocess(cmd, timeout=10)
        self._emit_command_log(" ".join(cmd), f"rc={rc}")
        return rc, (out + "\n" + err).strip()

    def discover_mdns_services(self) -> tuple[int, str]:
        cmd = [self.adb_path, "mdns", "services"]
        rc, out, err = run_subprocess(cmd, timeout=8)
        self._emit_command_log(" ".join(cmd), f"rc={rc}")
        return rc, (out + "\n" + err).strip()

    def reboot_device(self, mode: str = "") -> tuple[int, str]:
        """Reboot device into system (''), recovery, bootloader, fastboot (fastbootd), edl, sideload."""
        if self.current_device_type == "fastboot":
            if mode == "bootloader":
                return self.execute_fastboot_command(["reboot-bootloader"])
            elif mode == "fastboot":
                return self.execute_fastboot_command(["reboot", "fastboot"])
            elif mode == "recovery":
                return self.execute_fastboot_command(["reboot", "recovery"])
            return self.execute_fastboot_command(["reboot"])
        args = ["reboot"] + ([mode] if mode else [])
        return self.execute_adb_command(args, timeout=15)
