"""Async execution primitives: QThreadPool tasks and PyQt6-safe QProcess workers."""

from __future__ import annotations

import codecs
import logging
import os
import re
import shlex
import subprocess
import sys
import tarfile
import traceback
import zipfile
from pathlib import Path
from typing import Any, Callable, Optional

from PyQt6.QtCore import QObject, QProcess, QRunnable, QThreadPool, QTimer, pyqtSignal

from act.core.settings import subprocess_creation_flags

logger = logging.getLogger(__name__)

_CHMOD_MODE_RE = re.compile(r"^([0-7]{3,4}|[ugoa]*[+-=][rwxXst]+(,[ugoa]*[+-=][rwxXst]+)*)$")
_PKG_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_PART_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_MODULE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_RESOLUTION_RE = re.compile(r"^\d{2,5}x\d{2,5}$")
_ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def shell_quote(value: str) -> str:
    """Safely POSIX-quote an argument for remote Android `sh` commands."""
    return shlex.quote(value)


def is_valid_chmod_mode(mode: str) -> bool:
    """Validate octal (e.g. 755) or symbolic (e.g. u+x) chmod modes."""
    return bool(_CHMOD_MODE_RE.match(mode.strip()))


def is_valid_package_name(pkg: str) -> bool:
    """Validate an Android package/identifier name for safe path & shell usage."""
    s = pkg.strip()
    return bool(s and ".." not in s and _PKG_NAME_RE.match(s))


def is_valid_partition_name(part: str) -> bool:
    """Validate a /dev/block/by-name partition identifier (no slashes or traversal)."""
    s = part.strip()
    return bool(s and ".." not in s and "/" not in s and "\\" not in s and _PART_NAME_RE.match(s))


def is_valid_module_id(mod_id: str) -> bool:
    """Validate a Magisk/KernelSU/APatch module directory name."""
    s = mod_id.strip()
    return bool(s and s not in (".", "..") and ".." not in s and "/" not in s and _MODULE_ID_RE.match(s))


def is_valid_resolution(res: str) -> bool:
    """Validate a `wm size` resolution string like 1080x2400."""
    return bool(_RESOLUTION_RE.match(res.strip()))


def strip_ansi(text: str) -> str:
    """Remove ANSI/VT100 terminal escape sequences."""
    return _ANSI_ESCAPE_RE.sub("", text)


def safe_extract_zip(
    zip_path: str | os.PathLike,
    dest_dir: str | os.PathLike,
    *,
    skip_prefixes: tuple[str, ...] = (),
) -> list[str]:
    """Extract a ZIP archive while preventing Zip-Slip path traversal attacks."""
    dest_root = Path(dest_dir).resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            name = member.filename
            if any(name.startswith(pref) for pref in skip_prefixes):
                continue
            target = (dest_root / name).resolve()
            if target != dest_root and dest_root not in target.parents:
                raise ValueError(f"Unsafe ZIP entry path detected (Zip-Slip blocked): {name!r}")
            zf.extract(member, dest_root)
            extracted.append(str(target))
    return extracted


def safe_extract_tar(
    tar_path: str | os.PathLike,
    dest_dir: str | os.PathLike,
) -> list[str]:
    """Extract a TAR/TAR.GZ archive while preventing Tar-Slip path traversal attacks."""
    dest_root = Path(dest_dir).resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []

    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf.getmembers():
            name = member.name
            target = (dest_root / name).resolve()
            if target != dest_root and dest_root not in target.parents:
                raise ValueError(f"Unsafe TAR entry path detected (Tar-Slip blocked): {name!r}")
            if member.issym() or member.islnk():
                link_target = (target.parent / member.linkname).resolve()
                if link_target != dest_root and dest_root not in link_target.parents:
                    raise ValueError(f"Unsafe TAR link target detected (Tar-Slip blocked): {name!r} -> {member.linkname!r}")
            tf.extract(member, dest_root, filter="data") if sys.version_info >= (3, 12) else tf.extract(member, dest_root)
            extracted.append(str(target))
    return extracted


class TaskSignals(QObject):
    finished = pyqtSignal(object)
    error = pyqtSignal(str)
    progress = pyqtSignal(int, str)


class AsyncTask(QRunnable):
    """Run any callable on the global QThreadPool without blocking the UI."""

    def __init__(self, fn: Callable, *args: Any, pass_progress: bool = False, **kwargs: Any):
        super().__init__()
        self.setAutoDelete(True)
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.pass_progress = pass_progress
        self.signals = TaskSignals()

    def _emit_progress(self, pct: int, msg: str) -> None:
        try:
            self.signals.progress.emit(pct, msg)
        except RuntimeError:
            pass  # App is shutting down and Qt signal object was already destroyed

    def run(self) -> None:
        try:
            if self.pass_progress:
                result = self.fn(self._emit_progress, *self.args, **self.kwargs)
            else:
                result = self.fn(*self.args, **self.kwargs)
            try:
                self.signals.finished.emit(result)
            except RuntimeError:
                pass  # App is shutting down and Qt signal object was already destroyed
        except Exception as exc:
            logger.error("AsyncTask error: %s", exc)
            logger.debug("AsyncTask traceback:\n%s", traceback.format_exc())
            try:
                self.signals.error.emit(str(exc))
            except RuntimeError:
                pass


def run_async(
    fn: Callable,
    *args: Any,
    on_finished: Optional[Callable[[Any], None]] = None,
    on_error: Optional[Callable[[str], None]] = None,
    on_progress: Optional[Callable[[int, str], None]] = None,
    pass_progress: bool = False,
    **kwargs: Any,
) -> AsyncTask:
    """Schedule a function on QThreadPool and wire optional callbacks."""
    task = AsyncTask(fn, *args, pass_progress=pass_progress, **kwargs)
    if on_finished is not None:
        task.signals.finished.connect(on_finished)
    if on_error is not None:
        task.signals.error.connect(on_error)
    if on_progress is not None:
        task.signals.progress.connect(on_progress)
    QThreadPool.globalInstance().start(task)
    return task


def split_cli_args(text: str) -> list[str]:
    """Split CLI arguments while preserving Windows backslashes and stripping outer quotes."""
    is_win = sys.platform == "win32"
    parts = shlex.split(text, posix=not is_win)
    if is_win:
        cleaned: list[str] = []
        for p in parts:
            if len(p) >= 2 and p[0] == p[-1] and p[0] in ('"', "'"):
                cleaned.append(p[1:-1])
            else:
                cleaned.append(p)
        return cleaned
    return parts


def _normalize_windows_batch_cmd(cmd: list[str]) -> list[str]:
    """Wrap .bat/.cmd launchers with cmd.exe /c on Windows for reliable execution."""
    if sys.platform == "win32" and cmd:
        low = cmd[0].lower()
        if low.endswith(".bat") or low.endswith(".cmd"):
            return ["cmd.exe", "/c", *cmd]
    return cmd


def run_subprocess(
    cmd: list[str],
    timeout: int = 30,
    cwd: Optional[str] = None,
    input_data: Optional[str] = None,
) -> tuple[int, str, str]:
    """Safe cross-platform subprocess runner (intended for worker threads)."""
    exec_cmd = _normalize_windows_batch_cmd(list(cmd))
    try:
        res = subprocess.run(
            exec_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            cwd=cwd,
            input=input_data,
            creationflags=subprocess_creation_flags(),
        )
        return res.returncode, res.stdout, res.stderr
    except subprocess.TimeoutExpired:
        return -2, "", f"Command timed out after {timeout}s: {' '.join(cmd)}"
    except FileNotFoundError:
        return -1, "", f"Executable not found: {cmd[0]}"
    except Exception as exc:
        return -1, "", f"Execution error: {exc}"


class StreamingProcess(QObject):
    """PyQt6-clean streaming QProcess wrapper with real-time stdout/stderr & timeout."""

    output_received = pyqtSignal(str)
    finished = pyqtSignal(int, str)

    def __init__(self, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self._process: Optional[QProcess] = None
        self._timeout_timer: Optional[QTimer] = None
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    @property
    def is_running(self) -> bool:
        return (
            self._process is not None
            and self._process.state() != QProcess.ProcessState.NotRunning
        )

    def start(
        self,
        command: list[str] | str,
        cwd: Optional[str] = None,
        timeout_sec: Optional[int] = None,
    ) -> None:
        if self.is_running:
            self.stop()

        if isinstance(command, str):
            parts = split_cli_args(command)
        else:
            parts = list(command)

        if not parts:
            self.finished.emit(-1, "Empty command")
            return

        parts = _normalize_windows_batch_cmd(parts)

        proc = QProcess(self)
        self._process = proc
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        if cwd:
            proc.setWorkingDirectory(cwd)
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        proc.readyReadStandardOutput.connect(self._on_ready_read)
        proc.finished.connect(self._on_finished)
        proc.errorOccurred.connect(self._on_error)

        if timeout_sec and timeout_sec > 0:
            self._timeout_timer = QTimer(self)
            self._timeout_timer.setSingleShot(True)
            self._timeout_timer.timeout.connect(lambda: self._on_timeout(timeout_sec))
            self._timeout_timer.start(timeout_sec * 1000)

        proc.start(parts[0], parts[1:])

    def write(self, text: str) -> None:
        if self.is_running and self._process is not None:
            self._process.write(text.encode("utf-8"))

    def stop(self) -> None:
        if self._timeout_timer:
            self._timeout_timer.stop()
            self._timeout_timer.deleteLater()
            self._timeout_timer = None
        if self._process is not None:
            if self._process.state() != QProcess.ProcessState.NotRunning:
                self._process.terminate()
                if not self._process.waitForFinished(1500):
                    self._process.kill()
                    self._process.waitForFinished(1000)
            self._process.deleteLater()
            self._process = None

    def _on_ready_read(self) -> None:
        if self._process is None:
            return
        raw = self._process.readAllStandardOutput().data()
        if raw:
            data = self._decoder.decode(raw, final=False)
            if data:
                self.output_received.emit(data)

    def _on_finished(self, exit_code: int, _exit_status) -> None:
        self._on_ready_read()
        tail = self._decoder.decode(b"", final=True)
        if tail:
            self.output_received.emit(tail)
        if self._timeout_timer:
            self._timeout_timer.stop()
        self.finished.emit(exit_code, "")

    def _on_error(self, error) -> None:
        if error == QProcess.ProcessError.FailedToStart:
            self.output_received.emit("Failed to start process — check executable path.\n")
            self.finished.emit(-1, "Failed to start process")

    def _on_timeout(self, timeout_sec: int) -> None:
        if self.is_running:
            self.output_received.emit(f"\n[TIMEOUT] Process exceeded {timeout_sec}s limit.\n")
            self.stop()
            self.finished.emit(-2, f"Timed out after {timeout_sec}s")
