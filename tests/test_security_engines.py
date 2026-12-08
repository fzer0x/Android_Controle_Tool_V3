"""Unit tests for ACT v3.0.0 security research and forensics engines."""

from __future__ import annotations

import os
import tempfile
import unittest
import zipfile

from act.core.component_auditor import (
    build_component_launch_cmd,
    parse_dumpsys_package,
)
from act.core.forensics_engine import (
    ForensicFinding,
    ForensicSnapshot,
    parse_proc_maps,
    parse_proc_net_table,
    parse_uid_package_map,
)
from act.core.frida_library import FRIDA_SCRIPTS, generate_method_trace_script
from act.core.yara_engine import (
    DEFAULT_ANDROID_YARA_RULES,
    parse_yara_rules,
    scan_bytes,
    scan_file_or_apk,
)


SAMPLE_DUMPSYS = """
Activity Resolver Table:
  Schemes:
      myapp:
        1234abc com.example.bank/.DeepLinkActivity filter 9988aa
          Action: "android.intent.action.VIEW"
          Scheme: "myapp"
          Authority: "pay": -1
          Path: "PatternMatcher{PREFIX: /transfer}"
  Non-Data Actions:
      android.intent.action.MAIN:
        5678def com.example.bank/.MainActivity filter 1122bb
          Action: "android.intent.action.MAIN"

Receiver Resolver Table:
  Non-Data Actions:
      com.example.bank.SYNC:
        aaaa111 com.example.bank/.SyncReceiver filter 3344cc
          Action: "com.example.bank.SYNC"

Service Resolver Table:
  Non-Data Actions:
      com.example.bank.BG:
        bbbb222 com.example.bank/.BackgroundService filter 5566dd
          Action: "com.example.bank.BG"

Registered ContentProviders:
  com.example.bank/.UserDataProvider:
    Provider{7788ee com.example.bank/.UserDataProvider}

ContentProvider Authorities:
  [com.example.bank.provider]:
    Provider{7788ee com.example.bank/.UserDataProvider}
      applicationInfo=ApplicationInfo{123 com.example.bank}

Packages:
  Package [com.example.bank] (abc):
    userId=10245
    versionCode=42 minSdk=24 targetSdk=30
    versionName=2.4.1
    pkgFlags=[ HAS_CODE ALLOW_CLEAR_USER_DATA DEBUGGABLE ALLOW_BACKUP USES_CLEARTEXT_TRAFFIC ]
    installerPackageName=com.android.shell
    requested permissions:
      android.permission.INTERNET
      android.permission.READ_CONTACTS
    install permissions:
      android.permission.INTERNET: granted=true
    runtime permissions:
      android.permission.READ_CONTACTS: granted=true
"""


class TestComponentAuditor(unittest.TestCase):
    def test_parse_dumpsys_package_extracts_components_flags_and_deeplinks(self) -> None:
        report = parse_dumpsys_package("com.example.bank", SAMPLE_DUMPSYS)
        self.assertEqual(report.version_name, "2.4.1")
        self.assertEqual(report.target_sdk, 30)
        self.assertEqual(report.uid, "10245")
        self.assertTrue(report.debuggable)
        self.assertTrue(report.allow_backup)
        self.assertTrue(report.cleartext_traffic)

        kinds = {c.kind for c in report.components}
        self.assertEqual(kinds, {"Activity", "Receiver", "Service", "Provider"})
        self.assertEqual(len(report.providers), 1)
        self.assertEqual(report.providers[0].authority, "com.example.bank.provider")
        self.assertEqual(len(report.deep_links), 1)
        self.assertEqual(report.deep_links[0].sample_uri, "myapp://pay/transfer")
        self.assertIn("android.permission.READ_CONTACTS", report.granted_permissions)
        self.assertTrue(any("debuggable" in f[1].lower() for f in report.findings))

    def test_build_component_launch_cmd_quotes_arguments(self) -> None:
        report = parse_dumpsys_package("com.example.bank", SAMPLE_DUMPSYS)
        provider = report.providers[0]
        cmd = build_component_launch_cmd(provider)
        self.assertIn("content query --uri", cmd)
        self.assertIn("content://com.example.bank.provider/", cmd)


class TestForensicsEngine(unittest.TestCase):
    def test_parse_proc_net_tcp_and_tcp6_with_uid_attribution(self) -> None:
        pm_out = "package:com.example.chat uid:10201\npackage:com.android.chrome uid:10150\n"
        uid_map = parse_uid_package_map(pm_out)
        self.assertEqual(uid_map[10201], "com.example.chat")

        # 0100007F -> 127.0.0.1, 08080808 -> 8.8.8.8, port 01BB -> 443
        tcp_raw = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 0100007F:9C40 08080808:01BB 01 00000000:00000000 00:00000000 00000000 10201 0 99112\n"
            "   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  2000 0 99113\n"
        )
        entries = parse_proc_net_table(tcp_raw, "TCP", uid_map)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].local_ip, "127.0.0.1")
        self.assertEqual(entries[0].remote_ip, "8.8.8.8")
        self.assertEqual(entries[0].remote_port, 443)
        self.assertEqual(entries[0].state, "ESTABLISHED")
        self.assertEqual(entries[0].package, "com.example.chat")
        self.assertTrue(entries[0].is_external)
        self.assertFalse(entries[1].is_external)
        self.assertEqual(entries[1].state, "LISTEN")

        # IPv4-mapped IPv6 ::ffff:1.1.1.1 -> 00000000 00000000 FFFF0000 01010101
        tcp6_raw = (
            "   0: 00000000000000000000000001000000:C350 "
            "0000000000000000FFFF000001010101:01BB 01 0:0 0:0 0 10150 0 55111\n"
        )
        v6 = parse_proc_net_table(tcp6_raw, "TCP6", uid_map)
        self.assertEqual(len(v6), 1)
        self.assertEqual(v6[0].remote_ip, "1.1.1.1")
        self.assertTrue(v6[0].is_external)
        self.assertEqual(v6[0].package, "com.android.chrome")

    def test_parse_proc_maps_flags_rwx_and_deleted_exec(self) -> None:
        raw = (
            "70000000-70010000 r-xp 00000000 fd:00 123 /system/lib64/libc.so\n"
            "71000000-71020000 rwxp 00000000 00:00 0   [anon:jit-code]\n"
            "72000000-72004000 r-xp 00000000 fd:00 456 /data/local/tmp/agent.so (deleted)\n"
        )
        regions = parse_proc_maps(raw)
        self.assertEqual(len(regions), 3)
        self.assertFalse(regions[0].suspicious)
        self.assertTrue(regions[1].suspicious)
        self.assertIn("RWX", regions[1].reason)
        self.assertTrue(regions[2].suspicious)
        self.assertIn("deleted", regions[2].reason.lower())

    def test_forensic_snapshot_html_export(self) -> None:
        snap = ForensicSnapshot(
            device_serial="emulator-5554",
            device_model="Pixel 8",
            android_version="15",
            collected_at="2026-12-08 10:00:00 UTC",
            findings=[ForensicFinding("HIGH", "Persistence", "Test Finding", "<script>alert(1)</script>")],
        )
        html_out = snap.format_html()
        self.assertIn("ACT Live Forensic Triage Snapshot", html_out)
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;", html_out)


class TestYaraEngine(unittest.TestCase):
    def test_default_ruleset_compiles_and_matches_apk_entries(self) -> None:
        rules = parse_yara_rules(DEFAULT_ANDROID_YARA_RULES)
        self.assertGreaterEqual(len(rules), 7)

        payload = b"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA..."
        matches = scan_bytes(payload, rules, target_label="assets/key.pem")
        names = {m.rule_name for m in matches}
        self.assertIn("Hardcoded_Private_Key_PEM", names)

        # Synthetic APK with DEX magic & AWS key
        with tempfile.TemporaryDirectory() as td:
            apk_path = os.path.join(td, "sample.apk")
            with zipfile.ZipFile(apk_path, "w") as zf:
                zf.writestr("classes.dex", b"dex\n039\x00somecode AKIAIOSFODNN7EXAMPLE")
                zf.writestr("res/icon.png", b"\x89PNG\r\n\x1a\n" + b"AKIAIOSFODNN7EXAMPLE")
            apk_matches = scan_file_or_apk(apk_path, rules)
            matched_rules = {(m.rule_name, m.target) for m in apk_matches}
            self.assertIn(("Hardcoded_AWS_Access_Key", "classes.dex"), matched_rules)
            self.assertIn(("Embedded_DEX_Magic_Header", "classes.dex"), matched_rules)
            # PNG image should be skipped for speed
            self.assertNotIn(("Hardcoded_AWS_Access_Key", "res/icon.png"), matched_rules)

    def test_yara_hex_wildcards_nocase_and_quantifier_condition(self) -> None:
        src = r'''
        rule Custom_Hex_And_Combo {
            meta:
                severity = "HIGH"
                category = "Test"
            strings:
                $h = { DE AD ?? EF }
                $s1 = "SecretToken" nocase
                $s2 = "EndpointA"
                $s3 = "EndpointB"
            condition:
                $h and $s1 and 1 of ($s2, $s3)
        }
        '''
        rules = parse_yara_rules(src)
        hit = scan_bytes(b"\xde\xad\x42\xef ... secrettoken ... EndpointB", rules)
        self.assertEqual(len(hit), 1)
        miss = scan_bytes(b"\xde\xad\x42\xef ... secrettoken only", rules)
        self.assertEqual(len(miss), 0)


class TestFridaLibrary(unittest.TestCase):
    def test_frida_library_and_tracer_generator(self) -> None:
        self.assertGreaterEqual(len(FRIDA_SCRIPTS), 10)
        s1 = generate_method_trace_script("com.example.Auth", "verifyToken")
        self.assertIn('Java.use(targetClass)', s1)
        self.assertIn("verifyToken", s1)
        s2 = generate_method_trace_script("com.example.Auth")
        self.assertIn("getDeclaredMethods", s2)


if __name__ == "__main__":
    unittest.main()
