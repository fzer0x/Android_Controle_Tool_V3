"""Thread-safe application settings and cross-platform external tool discovery."""

from __future__ import annotations

import importlib
import importlib.metadata
import importlib.util
import os
import shutil
import sys
import sysconfig
import threading
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import QSettings

IS_WINDOWS = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")

EXE_EXT = ".exe" if IS_WINDOWS else ""


def get_app_base_dir() -> Path:
    """Return the persistent root directory of the application."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent.parent


def get_tools_dir() -> Path:
    """Return the local tools directory for auto-installed binaries."""
    d = get_app_base_dir() / "tools"
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_pylibs_dir() -> Path:
    """Return the local Python packages directory for auto-installed libraries."""
    d = get_tools_dir() / "pylibs"
    d.mkdir(parents=True, exist_ok=True)
    return d


class AppSettings:
    """Thread-safe wrapper around QSettings with smart cross-platform tool discovery."""

    def __init__(self) -> None:
        self._qs = QSettings("AndroidToolMaster", "UACT")
        self._lock = threading.Lock()
        self._init_sdk_env()
        self.ensure_local_pylibs_on_path()

    def ensure_local_pylibs_on_path(self) -> None:
        """Expose local tools/pylibs (and any custom Androguard directory) to Python imports."""
        candidates: list[str] = []
        configured = str(self.get("androguard_path", "") or "").strip()
        if configured and os.path.isdir(configured):
            candidates.append(configured)
        pylibs = get_tools_dir() / "pylibs"
        if pylibs.is_dir():
            candidates.append(str(pylibs))
        for path in candidates:
            if path not in sys.path:
                sys.path.insert(0, path)
        importlib.invalidate_caches()

    def _init_sdk_env(self) -> None:
        sdk_env = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME")
        if sdk_env and os.path.isdir(os.path.join(sdk_env, "platform-tools")):
            os.environ["ANDROID_SDK_ROOT"] = sdk_env
            return
        local_sdk = get_tools_dir() / "sdk"
        if (local_sdk / "platform-tools").is_dir():
            os.environ["ANDROID_SDK_ROOT"] = str(local_sdk)

    def get(self, key: str, default=None, value_type=None):
        with self._lock:
            if value_type is not None:
                return self._qs.value(key, default, type=value_type)
            val = self._qs.value(key, default)
            return default if val is None else val

    def set(self, key: str, value) -> None:
        with self._lock:
            self._qs.setValue(key, value)
            self._qs.sync()

    def clear(self) -> None:
        with self._lock:
            self._qs.clear()
            self._qs.sync()

    # --- Tool Path Resolution ---

    def find_tool(
        self,
        setting_key: str,
        binary_names: list[str],
        local_subpaths: Optional[list[str]] = None,
    ) -> str:
        """Resolve an executable path: user setting -> local tools -> SDK -> PATH -> default."""
        configured = str(self.get(setting_key, "") or "").strip()
        if configured:
            if os.path.isfile(configured):
                return configured
            found = shutil.which(configured)
            if found:
                return found

        tools_dir = get_tools_dir()
        for sub in local_subpaths or []:
            candidate = tools_dir / sub
            if candidate.is_file():
                return str(candidate)

        sdk_root = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME")
        if sdk_root:
            for folder in ("platform-tools", "emulator", "cmdline-tools/latest/bin", "build-tools"):
                base = Path(sdk_root) / folder
                if not base.is_dir():
                    continue
                for name in binary_names:
                    direct = base / name
                    if direct.is_file():
                        return str(direct)
                if folder == "build-tools":
                    versions = sorted(base.iterdir(), reverse=True)
                    for vdir in versions:
                        for name in binary_names:
                            cand = vdir / name
                            if cand.is_file():
                                return str(cand)

        for name in binary_names:
            found = shutil.which(name)
            if found:
                return found

        return binary_names[0]

    def adb_path(self) -> str:
        name = f"adb{EXE_EXT}"
        return self.find_tool(
            "adb_path",
            [name],
            [f"platform-tools/{name}", f"sdk/platform-tools/{name}"],
        )

    def fastboot_path(self) -> str:
        name = f"fastboot{EXE_EXT}"
        return self.find_tool(
            "fastboot_path",
            [name],
            [f"platform-tools/{name}", f"sdk/platform-tools/{name}"],
        )

    def scrcpy_path(self) -> str:
        name = f"scrcpy{EXE_EXT}"
        # Also search inside tools/scrcpy/*
        tools_dir = get_tools_dir()
        scrcpy_dir = tools_dir / "scrcpy"
        extra_subs = [f"scrcpy/{name}"]
        if scrcpy_dir.is_dir():
            for child in scrcpy_dir.iterdir():
                if child.is_dir() and (child / name).is_file():
                    extra_subs.append(f"scrcpy/{child.name}/{name}")
        return self.find_tool("scrcpy_path", [name], extra_subs)

    def jadx_path(self) -> str:
        names = ["jadx-gui.bat", "jadx-gui"] if IS_WINDOWS else ["jadx-gui", "jadx"]
        return self.find_tool(
            "jadx_path",
            names,
            [f"jadx/bin/{names[0]}"],
        )

    def frida_path(self) -> str:
        name = f"frida{EXE_EXT}"
        return self.find_tool("frida_path", [name], [])

    def aapt_path(self) -> str:
        names = [f"aapt2{EXE_EXT}", f"aapt{EXE_EXT}"]
        return self.find_tool(
            "aapt_path",
            names,
            [
                f"build-tools/{names[0]}",
                f"build-tools/{names[1]}",
                f"aapt2/{names[0]}",
            ],
        )

    def java_path(self) -> str:
        name = f"java{EXE_EXT}"
        java_home = os.environ.get("JAVA_HOME")
        if java_home:
            cand = Path(java_home) / "bin" / name
            if cand.is_file():
                return str(cand)
        return self.find_tool("java_path", [name], [f"jdk/bin/{name}"])

    def androguard_status(self) -> tuple[bool, str]:
        """Check whether the Androguard Python package (or CLI) is available."""
        self.ensure_local_pylibs_on_path()
        configured = str(self.get("androguard_path", "") or "").strip()
        if configured and os.path.isfile(configured):
            return True, configured

        spec = importlib.util.find_spec("androguard")
        if spec is not None:
            origin = spec.origin or ""
            loc = str(Path(origin).parent) if origin else "Python environment"
            try:
                ver = importlib.metadata.version("androguard")
            except importlib.metadata.PackageNotFoundError:
                ver = ""
            label = f"androguard {ver}" if ver else "androguard"
            return True, f"{label} ({loc})"

        cli = shutil.which(f"androguard{EXE_EXT}")
        if cli:
            return True, cli

        return False, "Not found (use Auto-Install Androguard or pip install androguard)"

    def tool_status_report(self) -> dict[str, tuple[bool, str]]:
        """Check availability of all external power-user tools."""
        checks = {
            "ADB": self.adb_path(),
            "Fastboot": self.fastboot_path(),
            "scrcpy": self.scrcpy_path(),
            "Java": self.java_path(),
            "JADX": self.jadx_path(),
            "Frida CLI": self.frida_path(),
            "AAPT / AAPT2": self.aapt_path(),
        }
        report = {}
        for label, path in checks.items():
            exists = os.path.isfile(path) or shutil.which(path) is not None
            report[label] = (exists, path if exists else f"Not found ({path})")
        report["Androguard"] = self.androguard_status()
        return report


# Global singleton
app_settings = AppSettings()


def build_frida_pip_upgrade_cmd() -> tuple[list[str], str]:
    """Return (command, description) to install/upgrade frida & frida-tools via pip."""
    if getattr(sys, "frozen", False):
        py = shutil.which("python3") or shutil.which("python")
        if not py:
            raise RuntimeError(
                "Python interpreter not found on PATH. Install Python 3 to upgrade Frida via pip."
            )
        cmd = [py, "-m", "pip", "install", "--upgrade", "--user", "frida", "frida-tools"]
        return cmd, f"Updating Frida CLI via {py}..."

    py = sys.executable
    in_venv = sys.prefix != sys.base_prefix
    if in_venv:
        cmd = [py, "-m", "pip", "install", "--upgrade", "frida", "frida-tools"]
        return cmd, f"Updating Frida CLI in virtual environment ({sys.prefix})..."

    cmd = [py, "-m", "pip", "install", "--upgrade", "--user"]
    if not IS_WINDOWS:
        stdlib_dir = sysconfig.get_path("stdlib") or ""
        if stdlib_dir and os.path.exists(os.path.join(stdlib_dir, "EXTERNALLY-MANAGED")):
            cmd.append("--break-system-packages")
    cmd.extend(["frida", "frida-tools"])
    return cmd, f"Updating Frida CLI via {py} (--user)..."


def subprocess_creation_flags() -> int:
    """Return CREATE_NO_WINDOW on Windows and 0 on POSIX systems."""
    if IS_WINDOWS:
        import subprocess
        return getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return 0
