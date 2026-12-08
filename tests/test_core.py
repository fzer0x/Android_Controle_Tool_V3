"""Automated unit tests for ACT core validators, parsers, security guards, and builders.

Runnable via both `pytest` and standard-library `python3 -m unittest tests/test_core.py`.
"""

from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from act.core.async_runner import (
    is_valid_chmod_mode,
    is_valid_module_id,
    is_valid_package_name,
    is_valid_partition_name,
    is_valid_resolution,
    safe_extract_zip,
    shell_quote,
    strip_ansi,
)
from act.core.device_manager import parse_telemetry_output
from act.core.managers import parse_ls_output
from act.tabs.layout_inspector_tab import parse_uiautomator_xml
from act.tabs.macro_tab import expand_macro_vars
from act.tabs.root_rom_tab import RootRomTab


class TestValidatorsAndQuoting(unittest.TestCase):
    def test_shell_quote_protects_metacharacters(self) -> None:
        self.assertEqual(shell_quote("foo; rm -rf /"), "'foo; rm -rf /'")

    def test_chmod_mode_validation(self) -> None:
        for mode, expected in [
            ("755", True),
            ("0644", True),
            ("u+x", True),
            ("a+rX", True),
            ("755; id", False),
            ("999", False),
            ("", False),
        ]:
            self.assertIs(is_valid_chmod_mode(mode), expected, msg=mode)

    def test_package_name_validation(self) -> None:
        for pkg, expected in [
            ("com.example.app", True),
            ("org.test_app-1", True),
            ("../etc/passwd", False),
            ("com.app; id", False),
            ("", False),
        ]:
            self.assertIs(is_valid_package_name(pkg), expected, msg=pkg)

    def test_partition_name_validation(self) -> None:
        for part, expected in [
            ("init_boot_a", True),
            ("boot", True),
            ("vbmeta_system_a", True),
            ("../mmcblk0", False),
            ("boot; rm -rf /", False),
            ("/dev/block/boot", False),
            ("", False),
        ]:
            self.assertIs(is_valid_partition_name(part), expected, msg=part)

    def test_module_id_validation(self) -> None:
        for mid, expected in [
            ("magisk_mod_1.0", True),
            ("..", False),
            ("a/b", False),
            ("mod;id", False),
        ]:
            self.assertIs(is_valid_module_id(mid), expected, msg=mid)

    def test_resolution_validation(self) -> None:
        for res, expected in [
            ("1080x2400", True),
            ("720x1280", True),
            ("1080x2400; reboot", False),
            ("reset", False),
        ]:
            self.assertIs(is_valid_resolution(res), expected, msg=res)

    def test_strip_ansi(self) -> None:
        raw = "\x1b[32mhello\x1b[0m \x1b[1;31mworld\x1b[0m"
        self.assertEqual(strip_ansi(raw), "hello world")


class TestSafeExtractZip(unittest.TestCase):
    def test_extracts_valid_archive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            zpath = tmp_path / "good.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("sub/hello.txt", "ok")
                zf.writestr("META-INF/MANIFEST.MF", "skipme")
            out_dir = tmp_path / "out"
            extracted = safe_extract_zip(zpath, out_dir, skip_prefixes=("META-INF/",))
            self.assertEqual((out_dir / "sub" / "hello.txt").read_text(), "ok")
            self.assertFalse((out_dir / "META-INF").exists())
            self.assertEqual(len(extracted), 1)

    def test_blocks_zip_slip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            zpath = tmp_path / "evil.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("../../escaped.txt", "pwned")
            with self.assertRaisesRegex(ValueError, "Zip-Slip"):
                safe_extract_zip(zpath, tmp_path / "dest")


class TestParsers(unittest.TestCase):
    def test_parse_telemetry_output(self) -> None:
        sample = (
            "---MEM---\n"
            "MemTotal:        8000000 kB\n"
            "MemFree:         1000000 kB\n"
            "MemAvailable:    4000000 kB\n"
            "---LOAD---\n"
            "1.25 0.90 0.50 2/400 1234\n"
            "---CPU---\n"
            "cpu  100 20 30 500 10 0 5 0\n"
            "---BAT---\n"
            "  level: 85\n"
            "  temperature: 325\n"
            "  voltage: 4120\n"
            "  status: 2\n"
            "---DF---\n"
            "/dev/block/dm-5 104857600 52428800 52428800 50% /data\n"
            "---THERM---\n"
            "cpu-0-0=42500\n"
            "---TOP---\n"
            "mCurrentFocus=Window{abc u0 com.example.app/.MainActivity}\n"
        )
        t = parse_telemetry_output(sample)
        self.assertEqual(t["ram_pct"], 50.0)
        self.assertEqual(t["load_1m"], 1.25)
        self.assertEqual(t["cpu_idle"], 500)
        self.assertEqual(t["battery_level"], 85)
        self.assertEqual(t["battery_temp_c"], 32.5)
        self.assertEqual(t["battery_voltage_v"], 4.12)
        self.assertEqual(t["battery_status"], "Charging")
        self.assertEqual(t["storage_pct"], 50)
        self.assertEqual(t["thermals"]["cpu-0-0"], 42.5)
        self.assertIn("com.example.app", t["foreground_app"])

    def test_parse_ls_output(self) -> None:
        sample = (
            "total 16\n"
            "drwxrwx--x 4 root sdcard_rw 4096 2026-12-01 10:00 Download\n"
            "-rw-rw---- 1 root sdcard_rw 1234 2026-12-01 10:01 my file.txt\n"
            "lrw-r--r-- 1 root root 21 2026-12-01 10:02 sdcard -> /storage/self/primary\n"
        )
        entries = parse_ls_output(sample)
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0]["name"], "Download")
        self.assertTrue(entries[0]["is_dir"])
        self.assertTrue(any(e["name"] == "my file.txt" and e["size"] == "1234" for e in entries))
        self.assertTrue(any(e["name"] == "sdcard" and e["is_link"] for e in entries))

    def test_parse_uiautomator_xml(self) -> None:
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<hierarchy rotation="0">'
            '<node class="android.widget.FrameLayout" resource-id="" text="" content-desc="" '
            'package="com.demo" bounds="[0,0][1080,2400]" clickable="false" enabled="true" scrollable="false">'
            '<node class="android.widget.Button" resource-id="com.demo:id/login_btn" text="Login" '
            'content-desc="" package="com.demo" bounds="[100,200][500,300]" clickable="true" enabled="true" scrollable="false"/>'
            '</node></hierarchy>'
        )
        roots, flat = parse_uiautomator_xml(xml)
        self.assertEqual(len(roots), 1)
        self.assertEqual(len(flat), 2)
        btn = flat[1]
        self.assertEqual(btn.short_class, "Button")
        self.assertEqual(btn.center, (300, 250))
        self.assertTrue(btn.contains(300, 250))

    def test_expand_macro_vars(self) -> None:
        res = expand_macro_vars("screenshot: ${DEVICE}_$TAG.png", {"DEVICE": "pixel9", "TAG": "ok"})
        self.assertEqual(res, "screenshot: pixel9_ok.png")


class TestModuleGenerator(unittest.TestCase):
    def test_build_systemless_module_zip_sets_exec_bits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_zip = Path(td) / "mod.zip"
            RootRomTab.build_systemless_module_zip(
                str(out_zip),
                mod_id="act_test",
                name="ACT Test",
                version="1.0",
                author="Tester",
                system_prop_text="ro.test=1",
                extra_files={"post-fs-data.sh": b"#!/system/bin/sh\necho hi\n"},
            )
            with zipfile.ZipFile(out_zip, "r") as zf:
                names = set(zf.namelist())
                self.assertTrue(
                    {"module.prop", "system.prop", "post-fs-data.sh", "META-INF/com/google/android/update-binary"} <= names
                )
                sh_info = zf.getinfo("post-fs-data.sh")
                ub_info = zf.getinfo("META-INF/com/google/android/update-binary")
                self.assertEqual((sh_info.external_attr >> 16) & 0o111, 0o111)
                self.assertEqual((ub_info.external_attr >> 16) & 0o111, 0o111)


class TestScrcpyAutoInstaller(unittest.TestCase):
    SAMPLE_ASSETS = [
        {"name": "scrcpy-linux-x86_64-v5.0.1.tar.gz", "browser_download_url": "https://example/linux.tar.gz"},
        {"name": "scrcpy-macos-aarch64-v5.0.1.tar.gz", "browser_download_url": "https://example/mac-arm.tar.gz"},
        {"name": "scrcpy-macos-x86_64-v5.0.1.tar.gz", "browser_download_url": "https://example/mac-x64.tar.gz"},
        {"name": "scrcpy-win32-v5.0.1.zip", "browser_download_url": "https://example/win32.zip"},
        {"name": "scrcpy-win64-v5.0.1.zip", "browser_download_url": "https://example/win64.zip"},
        {"name": "scrcpy-winarm64-v5.0.1.zip", "browser_download_url": "https://example/winarm64.zip"},
    ]

    def test_select_scrcpy_asset_by_platform(self) -> None:
        from act.core.settings import select_scrcpy_asset

        name, url = select_scrcpy_asset(self.SAMPLE_ASSETS, is_windows=True, is_mac=False, arch="AMD64")
        self.assertEqual(name, "scrcpy-win64-v5.0.1.zip")
        self.assertEqual(url, "https://example/win64.zip")

        name, _ = select_scrcpy_asset(self.SAMPLE_ASSETS, is_windows=True, is_mac=False, arch="ARM64")
        self.assertEqual(name, "scrcpy-winarm64-v5.0.1.zip")

        name, _ = select_scrcpy_asset(self.SAMPLE_ASSETS, is_windows=False, is_mac=False, arch="x86_64")
        self.assertEqual(name, "scrcpy-linux-x86_64-v5.0.1.tar.gz")

        name, _ = select_scrcpy_asset(self.SAMPLE_ASSETS, is_windows=False, is_mac=True, arch="arm64")
        self.assertEqual(name, "scrcpy-macos-aarch64-v5.0.1.tar.gz")

    def test_safe_extract_tar_blocks_traversal(self) -> None:
        import io
        import tarfile
        from act.core.async_runner import safe_extract_tar

        with tempfile.TemporaryDirectory() as td:
            tar_path = Path(td) / "evil.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                info = tarfile.TarInfo("../escape.txt")
                data = b"pwn"
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            with self.assertRaises(ValueError):
                safe_extract_tar(tar_path, Path(td) / "out")

    def test_windows_cli_arg_splitting_and_batch_wrapping(self) -> None:
        from unittest.mock import patch
        from act.core.async_runner import _normalize_windows_batch_cmd, split_cli_args

        with patch("act.core.async_runner.sys.platform", "win32"):
            parts = split_cli_args(r'"C:\Users\Max Mustermann\app.apk" /sdcard/Download/')
            self.assertEqual(parts, [r"C:\Users\Max Mustermann\app.apk", "/sdcard/Download/"])

            wrapped = _normalize_windows_batch_cmd([r"C:\ACT\tools\jadx\bin\jadx-gui.bat", r"C:\a.apk"])
            self.assertEqual(wrapped, ["cmd.exe", "/c", r"C:\ACT\tools\jadx\bin\jadx-gui.bat", r"C:\a.apk"])

        with patch("act.core.async_runner.sys.platform", "linux"):
            self.assertEqual(
                _normalize_windows_batch_cmd(["/usr/bin/jadx-gui", "/tmp/a.apk"]),
                ["/usr/bin/jadx-gui", "/tmp/a.apk"],
            )


if __name__ == "__main__":
    unittest.main()
