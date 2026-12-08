"""Domain managers: FileManager, PackageManager, BackupManager, LogcatManager."""

from __future__ import annotations

import codecs
import logging
import os
import re
import shutil
import tempfile
import uuid
import zipfile
from typing import Any, Optional

from PyQt6.QtCore import QObject, QProcess, pyqtSignal

from act.core.async_runner import (
    is_valid_chmod_mode,
    run_async,
    safe_extract_zip,
    shell_quote,
)
from act.core.device_manager import DeviceManager

logger = logging.getLogger(__name__)


def parse_ls_output(out: str) -> list[dict[str, Any]]:
    """Parse Android toybox/busybox `ls -la` output into structured entries."""
    entries: list[dict[str, Any]] = []
    for line in out.splitlines():
        line = line.strip()
        if not line or line.startswith("total "):
            continue
        parts = line.split(None, 7)
        if len(parts) < 8:
            parts = line.split(None, 6)
            if len(parts) < 7:
                continue
            perms, _links, owner, group, size, date_str, name = parts
        else:
            perms, _links, owner, group, size, d1, d2, name = parts
            date_str = f"{d1} {d2}"

        if name in (".", ".."):
            continue
        is_dir = perms.startswith("d")
        is_link = perms.startswith("l")
        display_name = name.split(" -> ")[0] if is_link and " -> " in name else name
        entries.append(
            {
                "name": display_name,
                "raw_name": name,
                "is_dir": is_dir,
                "is_link": is_link,
                "perms": perms,
                "owner": f"{owner}:{group}",
                "size": size if not is_dir else "",
                "date": date_str,
            }
        )
    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
    return entries


class FileManager(QObject):
    """Handles remote/local file listings, transfers, and root file operations."""

    transfer_started = pyqtSignal(str)
    transfer_finished = pyqtSignal(bool, str)

    def __init__(self, device_manager: DeviceManager, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self.dm = device_manager

    def list_remote(self, path: str, use_root: bool = False) -> list[dict[str, Any]]:
        """Return parsed directory listing from device (follows symlinked dirs like /sdcard)."""
        norm = path.rstrip("/") + "/" if path != "/" else "/"
        cmd = f"ls -la {shell_quote(norm)}"
        rc, out = self.dm.execute_shell(cmd, as_root=use_root, timeout=15)
        if rc != 0:
            return []
        return parse_ls_output(out)

    def is_remote_dir(self, path: str, use_root: bool = False) -> bool:
        """Check whether a remote path (following symlinks) is a directory."""
        rc, _ = self.dm.execute_shell(f"[ -d {shell_quote(path)} ]", as_root=use_root, timeout=8)
        return rc == 0

    def push(self, local_path: str, remote_path: str, use_root: bool = False) -> tuple[int, str]:
        if not use_root:
            return self.dm.execute_adb_command(["push", local_path, remote_path], timeout=300)
        rc, out = self.dm.execute_adb_command(["push", local_path, remote_path], timeout=300)
        if rc == 0:
            return rc, out
        # Root fallback: stage via /data/local/tmp and move with su
        stage = f"/data/local/tmp/_act_push_{uuid.uuid4().hex}"
        rc1, out1 = self.dm.execute_adb_command(["push", local_path, stage], timeout=300)
        if rc1 != 0:
            return rc1, out1
        base = os.path.basename(local_path.rstrip("/\\"))
        is_dir = remote_path.endswith("/") or self.is_remote_dir(remote_path, use_root=True)
        dest = f"{remote_path.rstrip('/')}/{base}" if is_dir else remote_path
        rc2, out2 = self.dm.execute_shell(
            f"cp -r {shell_quote(stage)} {shell_quote(dest)} && rm -rf {shell_quote(stage)}",
            as_root=True,
            timeout=120,
        )
        if rc2 != 0:
            self.dm.execute_shell(f"rm -rf {shell_quote(stage)}", as_root=True, timeout=15)
        return rc2, out2

    def pull(self, remote_path: str, local_path: str, use_root: bool = False) -> tuple[int, str]:
        if not use_root:
            return self.dm.execute_adb_command(["pull", remote_path, local_path], timeout=300)
        rc, out = self.dm.execute_adb_command(["pull", remote_path, local_path], timeout=300)
        if rc == 0:
            return rc, out
        # Root fallback: stage readable copy in /data/local/tmp
        base = os.path.basename(remote_path.rstrip("/")) or "item"
        stage_dir = f"/data/local/tmp/_act_pull_{uuid.uuid4().hex}"
        stage_item = f"{stage_dir}/{base}"
        rc1, out1 = self.dm.execute_shell(
            f"mkdir -p {shell_quote(stage_dir)} && cp -r {shell_quote(remote_path)} {shell_quote(stage_item)} && chmod -R a+rX {shell_quote(stage_dir)}",
            as_root=True,
            timeout=120,
        )
        if rc1 != 0:
            self.dm.execute_shell(f"rm -rf {shell_quote(stage_dir)}", as_root=True, timeout=15)
            return rc1, out1
        rc2, out2 = self.dm.execute_adb_command(["pull", stage_item, local_path], timeout=300)
        self.dm.execute_shell(f"rm -rf {shell_quote(stage_dir)}", as_root=True, timeout=15)
        return rc2, out2

    def delete_remote(self, remote_path: str, use_root: bool = False) -> tuple[int, str]:
        if remote_path.strip() in ("/", ""):
            return -1, "Refusing to delete root directory '/'."
        return self.dm.execute_shell(f"rm -rf {shell_quote(remote_path)}", as_root=use_root, timeout=30)

    def mkdir_remote(self, remote_path: str, use_root: bool = False) -> tuple[int, str]:
        return self.dm.execute_shell(f"mkdir -p {shell_quote(remote_path)}", as_root=use_root, timeout=15)

    def chmod_remote(self, remote_path: str, mode: str, use_root: bool = False) -> tuple[int, str]:
        mode = mode.strip()
        if not is_valid_chmod_mode(mode):
            return -1, f"Invalid chmod mode: {mode}"
        return self.dm.execute_shell(f"chmod {shell_quote(mode)} {shell_quote(remote_path)}", as_root=use_root, timeout=15)

    def rename_remote(self, old_path: str, new_path: str, use_root: bool = False) -> tuple[int, str]:
        if old_path.strip() in ("/", "") or new_path.strip() in ("/", ""):
            return -1, "Invalid source or destination path."
        return self.dm.execute_shell(
            f"mv {shell_quote(old_path)} {shell_quote(new_path)}", as_root=use_root, timeout=15
        )

    def read_remote_text(self, remote_path: str, use_root: bool = False, max_bytes: int = 512_000) -> tuple[int, str]:
        """Read a UTF-8 text file from device (size-capped for UI safety)."""
        cmd = f"head -c {int(max_bytes)} {shell_quote(remote_path)}"
        return self.dm.execute_shell(cmd, as_root=use_root, timeout=20)

    def write_remote_text(self, remote_path: str, content: str, use_root: bool = False) -> tuple[int, str]:
        """Write text safely to a remote file via temp file + push (supports Root)."""
        fd, tmp_local = tempfile.mkstemp(prefix="act_edit_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
            return self.push(tmp_local, remote_path, use_root=use_root)
        finally:
            if os.path.exists(tmp_local):
                try:
                    os.remove(tmp_local)
                except OSError:
                    pass


class PackageManager(QObject):
    """PowerUser Android Package Manager: Split APKs, Permissions, AppOps, Debloat, Extraction."""

    def __init__(self, device_manager: DeviceManager, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self.dm = device_manager

    def list_packages(self, filter_mode: str = "all") -> list[dict[str, str]]:
        """Return list of packages in ONE batched shell call: all | user | system | disabled | enabled."""
        flag_map = {
            "all": "",
            "user": "-3",
            "system": "-s",
            "disabled": "-d",
            "enabled": "-e",
        }
        flag = flag_map.get(filter_mode, "")
        script = (
            f"echo ---MAIN---; pm list packages -f {flag}; "
            "echo ---DIS---; pm list packages -d; "
            "echo ---USR---; pm list packages -3"
        )
        rc, out = self.dm.execute_shell(script, timeout=25)
        if rc != 0:
            return []

        main_lines: list[str] = []
        disabled_set: set[str] = set()
        user_set: set[str] = set()
        sec = ""
        for line in out.splitlines():
            s = line.strip()
            if s == "---MAIN---":
                sec = "main"
                continue
            if s == "---DIS---":
                sec = "dis"
                continue
            if s == "---USR---":
                sec = "usr"
                continue
            if not s.startswith("package:"):
                continue
            if sec == "main":
                main_lines.append(s)
            elif sec == "dis":
                disabled_set.add(s[len("package:"):].strip())
            elif sec == "usr":
                user_set.add(s[len("package:"):].strip())

        packages: list[dict[str, str]] = []
        for line in main_lines:
            body = line[len("package:"):]
            if "=" in body:
                apk_path, pkg = body.rsplit("=", 1)
            else:
                apk_path, pkg = "", body
            packages.append(
                {
                    "package": pkg,
                    "apk_path": apk_path,
                    "type": "User" if pkg in user_set else "System",
                    "state": "Disabled" if pkg in disabled_set else "Enabled",
                }
            )
        packages.sort(key=lambda p: p["package"].lower())
        return packages

    def get_package_details(self, package: str) -> dict[str, Any]:
        rc, out = self.dm.execute_shell(f"dumpsys package {shell_quote(package)}", timeout=15)
        info: dict[str, Any] = {"package": package, "raw": out if rc == 0 else ""}
        if rc != 0:
            return info

        for key, pat in (
            ("version_name", r"versionName=([^\s]+)"),
            ("version_code", r"versionCode=(\d+)"),
            ("target_sdk", r"targetSdk=(\d+)"),
            ("min_sdk", r"minSdk=(\d+)"),
            ("uid", r"userId=(\d+)"),
            ("installer", r"installerPackageName=([^\s]+)"),
            ("first_install", r"firstInstallTime=(.+)"),
            ("last_update", r"lastUpdateTime=(.+)"),
        ):
            m = re.search(pat, out)
            if m:
                info[key] = m.group(1).strip()

        # Requested & granted permissions
        perms = []
        in_runtime = False
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("runtime permissions:") or s.startswith("install permissions:"):
                in_runtime = True
                continue
            if in_runtime:
                if not line.startswith("        "):
                    in_runtime = False
                    continue
                m = re.match(r"([a-zA-Z0-9_.]+):\s*granted=(true|false)", s)
                if m:
                    perms.append((m.group(1), m.group(2) == "true"))
        info["permissions"] = perms
        return info

    def install_apk(self, file_path: str, flags: Optional[list[str]] = None) -> tuple[int, str]:
        """Install standard .apk or split-APK bundles (.apks / .xapk / .apkm)."""
        ext = os.path.splitext(file_path)[1].lower()
        extra = flags or ["-r", "-g"]

        if ext in (".apks", ".xapk", ".apkm", ".zip"):
            tmp_dir = tempfile.mkdtemp(prefix="act_split_")
            try:
                safe_extract_zip(file_path, tmp_dir)
                apks = []
                for root, _, files in os.walk(tmp_dir):
                    for fn in files:
                        if fn.lower().endswith(".apk"):
                            apks.append(os.path.join(root, fn))
                if not apks:
                    return -1, "No .apk files found inside bundle."
                cmd = ["install-multiple"] + extra + apks
                return self.dm.execute_adb_command(cmd, timeout=300)
            except (zipfile.BadZipFile, ValueError) as exc:
                return -1, f"Corrupt or unsafe APK bundle: {exc}"
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)

        return self.dm.execute_adb_command(["install"] + extra + [file_path], timeout=180)

    def extract_apk(self, package: str, dest_dir: str) -> tuple[bool, str]:
        rc, out = self.dm.execute_shell(f"pm path {shell_quote(package)}", timeout=10)
        if rc != 0:
            return False, out
        paths = [l.replace("package:", "").strip() for l in out.splitlines() if l.startswith("package:")]
        if not paths:
            return False, "No APK path found."
        os.makedirs(dest_dir, exist_ok=True)
        pulled = []
        for idx, rpath in enumerate(paths):
            fname = os.path.basename(rpath)
            if len(paths) == 1:
                fname = f"{package}.apk"
            else:
                fname = f"{package}_{idx}_{fname}"
            target = os.path.join(dest_dir, fname)
            prc, pout = self.dm.execute_adb_command(["pull", rpath, target], timeout=120)
            if prc != 0:
                return False, pout
            pulled.append(target)
        return True, f"Extracted {len(pulled)} APK(s) to {dest_dir}"

    def uninstall_package(self, package: str, user_zero_only: bool = False, keep_data: bool = False) -> tuple[int, str]:
        if user_zero_only:
            args = f"pm uninstall {'-k ' if keep_data else ''}--user 0 {shell_quote(package)}"
            return self.dm.execute_shell(args, timeout=30)
        cmd = ["uninstall"]
        if keep_data:
            cmd.append("-k")
        cmd.append(package)
        return self.dm.execute_adb_command(cmd, timeout=30)

    def restore_package(self, package: str) -> tuple[int, str]:
        """Restore a system package previously removed for user 0 via `pm install-existing`."""
        return self.dm.execute_shell(f"pm install-existing --user 0 {shell_quote(package)}", timeout=30)

    def set_enabled(self, package: str, enable: bool) -> tuple[int, str]:
        verb = "enable" if enable else "disable-user --user 0"
        return self.dm.execute_shell(f"pm {verb} {shell_quote(package)}", timeout=15)

    def clear_data(self, package: str) -> tuple[int, str]:
        return self.dm.execute_shell(f"pm clear {shell_quote(package)}", timeout=15)

    def force_stop(self, package: str) -> tuple[int, str]:
        return self.dm.execute_shell(f"am force-stop {shell_quote(package)}", timeout=10)

    def grant_permission(self, package: str, perm: str, grant: bool = True) -> tuple[int, str]:
        verb = "grant" if grant else "revoke"
        return self.dm.execute_shell(f"pm {verb} {shell_quote(package)} {shell_quote(perm)}", timeout=10)

    def get_appops(self, package: str) -> list[tuple[str, str]]:
        """Query current AppOps states for a package via `cmd appops get`."""
        rc, out = self.dm.execute_shell(f"cmd appops get {shell_quote(package)}", timeout=12)
        if rc != 0:
            return []
        ops: list[tuple[str, str]] = []
        for line in out.splitlines():
            s = line.strip()
            if not s or s.startswith("Uid mode:"):
                continue
            if ":" in s:
                op, rest = s.split(":", 1)
                mode = rest.strip().split(";")[0].strip()
                if op.strip() and mode:
                    ops.append((op.strip(), mode))
        return ops

    def set_appops(self, package: str, op: str, mode: str) -> tuple[int, str]:
        return self.dm.execute_shell(
            f"cmd appops set {shell_quote(package)} {shell_quote(op)} {shell_quote(mode)}", timeout=10
        )

    def launch_package(self, package: str) -> tuple[int, str]:
        return self.dm.execute_shell(
            f"monkey -p {shell_quote(package)} -c android.intent.category.LAUNCHER 1", timeout=10
        )


class LogcatManager(QObject):
    """Streaming ADB Logcat process with structured line emission."""

    line_received = pyqtSignal(str)
    state_changed = pyqtSignal(bool)

    def __init__(self, device_manager: DeviceManager, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._proc: Optional[QProcess] = None
        self._buffer: str = ""
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    @property
    def is_running(self) -> bool:
        return (
            self._proc is not None
            and self._proc.state() != QProcess.ProcessState.NotRunning
        )

    def start(self, extra_args: Optional[list[str]] = None) -> bool:
        if not self.dm.current_device:
            return False
        self.stop()
        proc = QProcess(self)
        self._proc = proc
        self._buffer = ""
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        proc.readyReadStandardOutput.connect(self._on_ready)
        proc.finished.connect(lambda _c, _s: self.state_changed.emit(False))

        args = ["-s", self.dm.current_device, "logcat", "-v", "threadtime"]
        if extra_args:
            args.extend(extra_args)
        proc.start(self.dm.adb_path, args)
        self.state_changed.emit(True)
        return True

    def stop(self) -> None:
        if self._proc is not None:
            if self._proc.state() != QProcess.ProcessState.NotRunning:
                self._proc.terminate()
                if not self._proc.waitForFinished(1000):
                    self._proc.kill()
                    self._proc.waitForFinished(500)
            self._proc.deleteLater()
            self._proc = None
        self.state_changed.emit(False)

    def clear_device_log(self) -> None:
        if self.dm.current_device:
            run_async(self.dm.execute_adb_command, ["logcat", "-c"], 10)

    def _on_ready(self) -> None:
        if self._proc is None:
            return
        raw = self._proc.readAllStandardOutput().data()
        if not raw:
            return
        chunk = self._decoder.decode(raw, final=False)
        self._buffer += chunk
        lines = self._buffer.splitlines(keepends=True)
        self._buffer = ""
        for line in lines:
            if line.endswith("\n") or line.endswith("\r"):
                self.line_received.emit(line.rstrip("\r\n"))
            else:
                self._buffer = line
