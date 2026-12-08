"""Thread-safe application settings and cross-platform external tool discovery."""

from __future__ import annotations

import importlib
import importlib.metadata
import importlib.util
import os
import platform
import shutil
import stat
import sys
import sysconfig
import tempfile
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


def _is_writable_dir(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".act_write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def get_tools_dir() -> Path:
    """Return the local tools directory for auto-installed binaries.

    Prefers `<app_dir>/tools` (portable mode) and falls back to a user-writable
    data directory if the application is installed in a read-only folder (e.g.
    `C:\\Program Files\\...` on Windows or `/opt/...` on Linux).
    """
    primary = get_app_base_dir() / "tools"
    if _is_writable_dir(primary):
        return primary
    if IS_WINDOWS:
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        fallback = base / "AndroidControlTool" / "tools"
    elif IS_MAC:
        fallback = Path.home() / "Library" / "Application Support" / "AndroidControlTool" / "tools"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))
        fallback = base / "AndroidControlTool" / "tools"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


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
        names = ["jadx-gui.bat", "jadx-gui", "jadx.bat"] if IS_WINDOWS else ["jadx-gui", "jadx"]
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
        """Check availability of all external CLI tools."""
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


def _find_external_python_cmd() -> list[str]:
    """Find an external Python 3 interpreter command when running as a frozen executable."""
    for name in ("python3", "python"):
        found = shutil.which(name)
        if found:
            return [found]
    if IS_WINDOWS:
        py_launcher = shutil.which("py")
        if py_launcher:
            return [py_launcher, "-3"]
    raise RuntimeError(
        "Python 3 interpreter not found on PATH. Install Python 3 to install/upgrade Python packages."
    )


def build_frida_pip_upgrade_cmd() -> tuple[list[str], str]:
    """Return (command, description) to install/upgrade frida & frida-tools via pip."""
    if getattr(sys, "frozen", False):
        py_cmd = _find_external_python_cmd()
        cmd = [*py_cmd, "-m", "pip", "install", "--upgrade", "--user", "frida", "frida-tools"]
        return cmd, f"Updating Frida CLI via {' '.join(py_cmd)}..."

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


def build_androguard_pip_install_cmd() -> tuple[list[str], str]:
    """Return (command, description) to install/upgrade androguard via pip."""
    target = get_pylibs_dir()
    if getattr(sys, "frozen", False):
        py_cmd = _find_external_python_cmd()
        cmd = [*py_cmd, "-m", "pip", "install", "--upgrade", "--target", str(target), "androguard"]
        return cmd, f"Installing Androguard into local toolchain directory ({target}) via {' '.join(py_cmd)}..."

    in_venv = sys.prefix != sys.base_prefix
    if in_venv:
        cmd = [sys.executable, "-m", "pip", "install", "--upgrade", "androguard"]
        return cmd, f"Installing Androguard into active virtual environment ({sys.prefix})..."

    cmd = [sys.executable, "-m", "pip", "install", "--upgrade", "--target", str(target), "androguard"]
    return cmd, f"Installing Androguard into local toolchain directory ({target})..."


def subprocess_creation_flags() -> int:
    """Return CREATE_NO_WINDOW on Windows and 0 on POSIX systems."""
    if IS_WINDOWS:
        import subprocess
        return getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return 0


def select_scrcpy_asset(
    assets: list[dict],
    *,
    is_windows: bool = IS_WINDOWS,
    is_mac: bool = IS_MAC,
    arch: str | None = None,
) -> tuple[str, str]:
    """Choose the best matching scrcpy release asset (name, download_url) for OS/arch."""
    machine = (arch if arch is not None else platform.machine()).lower()
    is_arm = any(tok in machine for tok in ("arm64", "aarch64"))
    is_32bit = machine in ("x86", "i386", "i686")

    if is_windows:
        if is_arm:
            prefixes = ("scrcpy-winarm64-", "scrcpy-win64-", "scrcpy-win32-")
        elif is_32bit:
            prefixes = ("scrcpy-win32-", "scrcpy-win64-")
        else:
            prefixes = ("scrcpy-win64-", "scrcpy-win32-")
        exts = (".zip",)
    elif is_mac:
        prefixes = (
            ("scrcpy-macos-aarch64-", "scrcpy-macos-x86_64-")
            if is_arm
            else ("scrcpy-macos-x86_64-", "scrcpy-macos-aarch64-")
        )
        exts = (".tar.gz", ".zip")
    else:
        prefixes = (
            ("scrcpy-linux-aarch64-", "scrcpy-linux-x86_64-")
            if is_arm
            else ("scrcpy-linux-x86_64-",)
        )
        exts = (".tar.gz", ".zip")

    for pref in prefixes:
        for ext in exts:
            for asset in assets:
                name = str(asset.get("name", ""))
                url = str(asset.get("browser_download_url", ""))
                if name.startswith(pref) and name.endswith(ext) and url:
                    return name, url

    raise RuntimeError(
        f"No compatible scrcpy release asset found for platform={sys.platform}, arch={machine}."
    )


def install_latest_scrcpy() -> tuple[str, str]:
    """Download and install the latest scrcpy release into tools/scrcpy and save scrcpy_path.

    Returns (installed_binary_path, release_tag).
    """
    import requests
    from act.core.async_runner import safe_extract_tar, safe_extract_zip

    resp = requests.get("https://api.github.com/repos/Genymobile/scrcpy/releases/latest", timeout=20)
    resp.raise_for_status()
    payload = resp.json()
    tag = str(payload.get("tag_name") or "latest")
    assets = payload.get("assets", [])
    asset_name, download_url = select_scrcpy_asset(assets)

    tmp_path = os.path.join(tempfile.gettempdir(), asset_name)
    try:
        with requests.get(download_url, stream=True, timeout=300) as dl:
            dl.raise_for_status()
            with open(tmp_path, "wb") as f:
                for chunk in dl.iter_content(chunk_size=65536):
                    if chunk:
                        f.write(chunk)

        target = get_tools_dir() / "scrcpy"
        if target.exists():
            shutil.rmtree(target)
        target.mkdir(parents=True, exist_ok=True)

        if asset_name.endswith(".zip"):
            safe_extract_zip(tmp_path, target)
        else:
            safe_extract_tar(tmp_path, target)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    exe_name = f"scrcpy{EXE_EXT}"
    found_bin: Path | None = None
    direct = target / exe_name
    if direct.is_file():
        found_bin = direct
    else:
        for candidate in sorted(target.rglob(exe_name)):
            if candidate.is_file():
                found_bin = candidate
                break

    if found_bin is None:
        raise RuntimeError(f"scrcpy binary ({exe_name}) not found after extracting {asset_name}.")

    if not IS_WINDOWS:
        found_bin.chmod(found_bin.stat().st_mode | stat.S_IEXEC)
        bundled_adb = found_bin.parent / "adb"
        if bundled_adb.is_file():
            bundled_adb.chmod(bundled_adb.stat().st_mode | stat.S_IEXEC)

    bin_str = str(found_bin.resolve())
    app_settings.set("scrcpy_path", bin_str)
    return bin_str, tag
