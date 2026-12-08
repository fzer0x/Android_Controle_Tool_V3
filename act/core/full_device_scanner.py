"""Full-Device Security Audit & Batch Static Malware Scanner.

Performs a multi-phase, cancellable, real-time security & malware scan of an entire
connected Android device:
  Phase 1: OS & System Integrity Audit (SELinux, verified boot, build tags, user CAs,
           active Accessibility / Device Admin / Notification Listeners / VPN, /data/local/tmp)
  Phase 2: Installed Package Discovery & Risk Prioritization (sideloaded & high-risk first)
  Phase 3: Deep Static Malware Analysis (+ optional ABI Split APKs & live Online IOC TI)
           for every selected app, streaming progress & logs in real time
  Phase 4: Final Device Threat Assessment + standalone HTML / JSON Executive Export
"""

from __future__ import annotations

import html as html_lib
import os
import re
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from PyQt6.QtCore import QThread, pyqtSignal

from act.core.async_runner import shell_quote
from act.core.device_audit import (
    DevicePackageContext,
    classify_installer,
    collect_device_package_context,
    triage_all_device_apps,
)
from act.core.device_manager import DeviceManager
from act.core.malware_analyzer import MalwareReport, analyze_apk_malware


@dataclass
class OsIntegrityFinding:
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    area: str
    title: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "area": self.area,
            "title": self.title,
            "detail": self.detail,
        }


@dataclass
class FullDeviceScanReport:
    device_serial: str
    device_model: str = ""
    android_version: str = ""
    security_patch: str = ""
    started_at: str = ""
    finished_at: str = ""
    duration_sec: float = 0.0
    scope: str = ""
    cancelled: bool = False
    os_findings: list[OsIntegrityFinding] = field(default_factory=list)
    app_reports: list[MalwareReport] = field(default_factory=list)
    failed_apps: list[tuple[str, str]] = field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for r in self.app_reports if r.risk_score >= 65)

    @property
    def high_count(self) -> int:
        return sum(1 for r in self.app_reports if 40 <= r.risk_score < 65)

    @property
    def moderate_count(self) -> int:
        return sum(1 for r in self.app_reports if 20 <= r.risk_score < 40)

    @property
    def clean_count(self) -> int:
        return sum(1 for r in self.app_reports if r.risk_score < 20)

    @property
    def sideloaded_count(self) -> int:
        return sum(1 for r in self.app_reports if r.device_context.get("is_sideloaded"))

    @property
    def overall_verdict(self) -> str:
        if self.critical_count > 0:
            return f"CRITICAL — {self.critical_count} LIKELY MALICIOUS APP(S) DETECTED"
        if self.high_count > 0:
            return f"HIGH RISK — {self.high_count} SUSPICIOUS APP(S) REQUIRE REVIEW"
        if self.moderate_count > 0 or any(f.severity in ("CRITICAL", "HIGH") for f in self.os_findings):
            return "MODERATE — REVIEW FLAGGED ITEMS"
        return "CLEAN — NO SIGNIFICANT MALWARE DETECTED"

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_serial": self.device_serial,
            "device_model": self.device_model,
            "android_version": self.android_version,
            "security_patch": self.security_patch,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_sec": round(self.duration_sec, 1),
            "scope": self.scope,
            "cancelled": self.cancelled,
            "overall_verdict": self.overall_verdict,
            "summary": {
                "scanned": len(self.app_reports),
                "critical": self.critical_count,
                "high": self.high_count,
                "moderate": self.moderate_count,
                "clean": self.clean_count,
                "sideloaded": self.sideloaded_count,
                "failed": len(self.failed_apps),
            },
            "os_findings": [f.to_dict() for f in self.os_findings],
            "app_reports": [r.to_dict() for r in self.app_reports],
            "failed_apps": [{"package": p, "error": e} for p, e in self.failed_apps],
        }

    def format_html(self) -> str:
        esc = html_lib.escape
        accent = (
            "#ef4444" if self.critical_count > 0
            else ("#f97316" if self.high_count > 0 else ("#eab308" if self.moderate_count > 0 else "#22c55e"))
        )
        sev_colors = {
            "CRITICAL": "#ef4444",
            "HIGH": "#f97316",
            "MEDIUM": "#eab308",
            "LOW": "#38bdf8",
            "INFO": "#94a3b8",
        }
        os_rows = "".join(
            f"<tr><td><span class='badge' style='background:{sev_colors.get(f.severity, '#94a3b8')}'>{esc(f.severity)}</span></td>"
            f"<td>{esc(f.area)}</td><td><b>{esc(f.title)}</b><br><small>{esc(f.detail)}</small></td></tr>"
            for f in self.os_findings
        )
        sorted_apps = sorted(self.app_reports, key=lambda r: -r.risk_score)
        app_rows = []
        for r in sorted_apps:
            c = "#ef4444" if r.risk_score >= 65 else ("#f97316" if r.risk_score >= 40 else ("#eab308" if r.risk_score >= 20 else "#22c55e"))
            pkg = str(r.metadata.get("Package") or r.file_name)
            app_name = str(r.metadata.get("App Name") or "-")
            prov = str(r.device_context.get("installer_label") or "-")
            top_f = r.findings[0].title if r.findings else "Clean"
            ti_s = (
                f"{r.threat_intel.malicious_count} mal / {r.threat_intel.suspicious_count} susp"
                if r.threat_intel.enabled else "Offline"
            )
            app_rows.append(
                f"<tr><td><span class='badge' style='background:{c}'>{r.risk_score}/100</span></td>"
                f"<td><code>{esc(pkg)}</code><br><small>{esc(app_name)}</small></td>"
                f"<td>{esc(prov)}</td><td>{esc(top_f)}</td><td>{esc(ti_s)}</td>"
                f"<td><code>{esc(r.hashes.get('sha256', '')[:16])}…</code></td></tr>"
            )

        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Full Phone Security &amp; Malware Audit — {esc(self.device_model or self.device_serial)}</title>
<style>
body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1120;color:#e2e8f0;margin:0;padding:24px;}}
.card{{background:#111827;border:1px solid #1f2937;border-radius:12px;padding:18px;margin-bottom:18px;}}
.grid{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:18px;}}
.kpi{{background:#111827;border:1px solid #1f2937;border-radius:10px;padding:14px;text-align:center;}}
.kpi .val{{font-size:26px;font-weight:800;}}
.kpi .lbl{{font-size:12px;color:#94a3b8;margin-top:4px;}}
h1,h2{{margin-top:0;color:#f8fafc;}}
.verdict{{font-size:20px;font-weight:800;color:{accent};}}
table{{width:100%;border-collapse:collapse;font-size:13px;}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #1f2937;vertical-align:top;}}
th{{color:#94a3b8;font-weight:600;}}
.badge{{display:inline-block;padding:2px 8px;border-radius:4px;color:#0b1120;font-weight:700;font-size:11px;}}
code{{background:#0b1120;padding:2px 5px;border-radius:4px;color:#38bdf8;font-size:12px;}}
small{{color:#94a3b8;}}
</style></head><body>
<div class="card">
  <h1>Full Phone Security &amp; Malware Audit Report</h1>
  <div class="verdict">{esc(self.overall_verdict)}</div>
  <p><b>Device:</b> {esc(self.device_model)} (<code>{esc(self.device_serial)}</code>) |
     <b>Android:</b> {esc(self.android_version)} (Patch: {esc(self.security_patch)}) |
     <b>Scope:</b> {esc(self.scope)} | <b>Duration:</b> {self.duration_sec:.1f}s</p>
</div>
<div class="grid">
  <div class="kpi"><div class="val" style="color:#38bdf8">{len(self.app_reports)}</div><div class="lbl">Apps Scanned</div></div>
  <div class="kpi"><div class="val" style="color:#ef4444">{self.critical_count}</div><div class="lbl">Critical / Malware</div></div>
  <div class="kpi"><div class="val" style="color:#f97316">{self.high_count}</div><div class="lbl">High Risk</div></div>
  <div class="kpi"><div class="val" style="color:#eab308">{self.sideloaded_count}</div><div class="lbl">Sideloaded</div></div>
  <div class="kpi"><div class="val" style="color:#22c55e">{self.clean_count}</div><div class="lbl">Clean Apps</div></div>
</div>
<div class="card">
  <h2>OS &amp; System Integrity Checks ({len(self.os_findings)})</h2>
  <table><tr><th>Severity</th><th>Area</th><th>Finding</th></tr>
  {os_rows or '<tr><td colspan="3">No OS integrity warnings detected.</td></tr>'}
  </table>
</div>
<div class="card">
  <h2>Scanned Applications ({len(self.app_reports)})</h2>
  <table><tr><th>Score</th><th>Package / App</th><th>Provenance</th><th>Top Finding</th><th>Online TI</th><th>SHA-256</th></tr>
  {''.join(app_rows) or '<tr><td colspan="6">No apps scanned.</td></tr>'}
  </table>
</div>
</body></html>"""


def audit_device_os_integrity(dm: DeviceManager) -> tuple[dict[str, str], list[OsIntegrityFinding]]:
    """Run Phase 1 OS & runtime integrity audit via a single batched ADB shell command."""
    meta: dict[str, str] = {"model": "", "android": "", "patch": ""}
    findings: list[OsIntegrityFinding] = []
    if not dm.current_device:
        return meta, findings

    cmd = (
        "echo '---PROPS---';"
        "echo model=$(getprop ro.product.model);"
        "echo android=$(getprop ro.build.version.release);"
        "echo patch=$(getprop ro.build.version.security_patch);"
        "echo tags=$(getprop ro.build.tags);"
        "echo vboot=$(getprop ro.boot.verifiedbootstate);"
        "echo selinux=$(getenforce 2>/dev/null);"
        "echo '---USERCA---'; ls /data/misc/user/0/cacerts-added 2>/dev/null | head -n 20;"
        "echo '---TMP---'; ls -la /data/local/tmp 2>/dev/null | head -n 30;"
        "echo '---ACC---'; settings get secure enabled_accessibility_services 2>/dev/null;"
        "echo '---NL---'; settings get secure enabled_notification_listeners 2>/dev/null;"
        "echo '---DP---'; dumpsys device_policy 2>/dev/null | grep -F 'ComponentInfo{' | head -n 15;"
        "echo '---VPN---'; dumpsys connectivity 2>/dev/null | grep -iE 'VPN|tun0' | head -n 6;"
        "echo '---ROOT---'; which su 2>/dev/null || true"
    )
    _, out = dm.execute_shell(cmd, timeout=20)
    sections: dict[str, str] = {}
    cur = ""
    for line in (out or "").splitlines():
        if line.startswith("---") and line.endswith("---"):
            cur = line.strip("-")
            sections[cur] = ""
        elif cur:
            sections[cur] += line + "\n"

    props: dict[str, str] = {}
    for line in sections.get("PROPS", "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()

    meta["model"] = props.get("model", "")
    meta["android"] = props.get("android", "")
    meta["patch"] = props.get("patch", "")

    selinux = props.get("selinux", "")
    if selinux.lower() == "permissive":
        findings.append(
            OsIntegrityFinding("HIGH", "SELinux", "SELinux is in Permissive mode", "Mandatory Access Control is not enforcing.")
        )
    elif selinux:
        findings.append(
            OsIntegrityFinding("INFO", "SELinux", f"SELinux status: {selinux}", "Normal enforcing state." if selinux.lower() == "enforcing" else "")
        )

    vboot = props.get("vboot", "").lower()
    if vboot in ("orange", "yellow"):
        findings.append(
            OsIntegrityFinding("MEDIUM", "Bootloader", f"Verified Boot state: {vboot}", "Bootloader is unlocked or custom-signed.")
        )

    tags = props.get("tags", "")
    if "test-keys" in tags:
        findings.append(
            OsIntegrityFinding("MEDIUM", "OS Build", "OS signed with test-keys", f"ro.build.tags={tags} (custom ROM or unofficial build).")
        )

    user_cas = [l.strip() for l in sections.get("USERCA", "").splitlines() if l.strip()]
    if user_cas:
        findings.append(
            OsIntegrityFinding(
                "MEDIUM",
                "Certificates",
                f"{len(user_cas)} user-installed CA certificate(s) found",
                f"Files: {', '.join(user_cas[:5])} — verify no unauthorized MitM proxy cert is installed.",
            )
        )

    acc_raw = sections.get("ACC", "").strip()
    if acc_raw and acc_raw != "null":
        svcs = [s.strip() for s in acc_raw.split(":") if s.strip()]
        findings.append(
            OsIntegrityFinding(
                "MEDIUM",
                "Accessibility",
                f"{len(svcs)} active Accessibility Service(s) enabled",
                ", ".join(svcs[:5]),
            )
        )

    dp_matches = re.findall(r"ComponentInfo\{([^}]+)\}", sections.get("DP", ""))
    if dp_matches:
        findings.append(
            OsIntegrityFinding(
                "LOW",
                "Device Admin",
                f"{len(dp_matches)} active Device Admin receiver(s)",
                ", ".join(dp_matches[:5]),
            )
        )

    tmp_lines = [
        l.strip() for l in sections.get("TMP", "").splitlines()
        if l.strip() and not l.startswith("total ") and not l.endswith((" .", " .."))
    ]
    suspicious_tmp = [l for l in tmp_lines if any(tok in l.lower() for tok in ("frida", ".sh", ".dex", ".apk", "rwx"))]
    if suspicious_tmp:
        findings.append(
            OsIntegrityFinding(
                "LOW",
                "/data/local/tmp",
                f"{len(suspicious_tmp)} executable/staging artifact(s) in /data/local/tmp",
                " | ".join(suspicious_tmp[:3]),
            )
        )

    if sections.get("ROOT", "").strip():
        findings.append(
            OsIntegrityFinding("INFO", "Root", f"su binary present ({sections['ROOT'].strip()})", "Device is rooted.")
        )

    return meta, findings


class FullPhoneScanWorker(QThread):
    """Cancellable background worker that performs a full multi-phase phone malware audit."""

    progress_updated = pyqtSignal(int, str, str)        # percent (0..100), phase_label, current_item
    log_message = pyqtSignal(str, str)                  # level (PHASE/INFO/OK/WARN/ALERT/ERR), message
    os_audit_ready = pyqtSignal(dict, list)             # meta dict, list[OsIntegrityFinding]
    app_count_known = pyqtSignal(int)                   # total apps to scan
    app_scanned = pyqtSignal(object)                    # MalwareReport
    app_failed = pyqtSignal(str, str)                   # package, error
    scan_completed = pyqtSignal(object)                 # FullDeviceScanReport

    def __init__(
        self,
        dm: DeviceManager,
        scope: str = "user_all",      # user_all | risky_only | user_and_updated_sys | custom
        online_ti: bool = True,
        include_splits: bool = True,
        custom_packages: list[str] | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.dm = dm
        self.scope = scope
        self.online_ti = online_ti
        self.include_splits = include_splits
        self.custom_packages = list(custom_packages or [])
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        t0 = time.monotonic()
        started_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        serial = str(self.dm.current_device or "")
        scope_labels = {
            "user_all": "All User Apps (Deep Scan)",
            "risky_only": "Sideloaded & High-Risk Apps (Fast)",
            "user_and_updated_sys": "User + Updated System Apps",
            "custom": f"Custom Selection ({len(self.custom_packages)} apps)",
        }
        report = FullDeviceScanReport(
            device_serial=serial,
            started_at=started_at,
            scope=scope_labels.get(self.scope, self.scope),
        )

        try:
            # --- Phase 1: OS & Runtime Integrity Audit ---
            self.progress_updated.emit(3, "Phase 1/4 — OS & System Integrity Audit", serial)
            self.log_message.emit("PHASE", f"Starting Full Phone Security & Malware Scan on device {serial}...")
            meta, os_findings = audit_device_os_integrity(self.dm)
            report.device_model = meta.get("model") or serial
            report.android_version = meta.get("android") or "?"
            report.security_patch = meta.get("patch") or "?"
            report.os_findings = os_findings
            self.os_audit_ready.emit(meta, os_findings)
            self.log_message.emit(
                "INFO",
                f"Device: {report.device_model} | Android {report.android_version} (Security Patch {report.security_patch})",
            )
            for f in os_findings:
                lvl = "ALERT" if f.severity in ("CRITICAL", "HIGH") else ("WARN" if f.severity == "MEDIUM" else "INFO")
                self.log_message.emit(lvl, f"[OS/{f.area}] {f.title}" + (f" — {f.detail}" if f.detail else ""))

            if self._cancelled:
                self._finish(report, t0, cancelled=True)
                return

            # --- Phase 2: Package Discovery & Triage Prioritization ---
            self.progress_updated.emit(12, "Phase 2/4 — Package Discovery & Risk Prioritization", "Enumerating packages...")
            self.log_message.emit("PHASE", "Enumerating installed packages and active runtime privileges...")
            triage_entries = triage_all_device_apps(self.dm)
            target_pkgs: list[str] = []

            if self.scope == "custom" and self.custom_packages:
                triage_order = {e.package: i for i, e in enumerate(triage_entries)}
                target_pkgs = sorted(set(self.custom_packages), key=lambda p: triage_order.get(p, 999999))
            elif self.scope == "risky_only":
                target_pkgs = [e.package for e in triage_entries if e.is_sideloaded or e.triage_score >= 15]
            elif self.scope == "user_and_updated_sys":
                target_pkgs = [e.package for e in triage_entries]
                rc_sys, out_sys = self.dm.execute_shell("pm list packages -s -u 2>/dev/null", timeout=15)
                if rc_sys == 0:
                    seen = set(target_pkgs)
                    for line in out_sys.splitlines():
                        if line.startswith("package:"):
                            p = line.split("package:", 1)[1].strip()
                            if p and p not in seen:
                                seen.add(p)
                                target_pkgs.append(p)
            else:
                target_pkgs = [e.package for e in triage_entries]

            total = len(target_pkgs)
            self.app_count_known.emit(total)
            sideload_cnt = sum(1 for e in triage_entries if e.is_sideloaded)
            self.log_message.emit(
                "INFO",
                f"Queued {total} app(s) for deep static malware analysis ({sideload_cnt} sideloaded prioritized first).",
            )

            if total == 0:
                self.log_message.emit("OK", "No matching packages to scan for the selected scope.")
                self._finish(report, t0, cancelled=False)
                return

            # --- Phase 3: Deep Static Malware Analysis per App ---
            self.log_message.emit(
                "PHASE",
                f"Phase 3/4 — Deep APK Analysis (Online TI={'ON' if self.online_ti else 'OFF'}, "
                f"Native Splits={'ON' if self.include_splits else 'OFF'})",
            )
            tmp_dir = tempfile.mkdtemp(prefix="act_fullscan_")
            try:
                for idx, pkg in enumerate(target_pkgs, start=1):
                    if self._cancelled:
                        self.log_message.emit("WARN", f"Scan cancelled by user at {idx - 1}/{total} apps.")
                        self._finish(report, t0, cancelled=True)
                        return

                    base_pct = 15 + int((idx - 1) / max(1, total) * 80)
                    step_span = max(1, int(80 / max(1, total)))
                    self.progress_updated.emit(base_pct, f"Phase 3/4 — App {idx} / {total} (Pulling APK)", pkg)
                    self.log_message.emit("INFO", f"[{idx}/{total}] Pulling & analyzing {pkg}...")

                    local_files: list[str] = []
                    try:
                        dev_ctx: DevicePackageContext = collect_device_package_context(self.dm, pkg)
                        rc_p, out_p = self.dm.execute_shell(f"pm path {shell_quote(pkg)}", timeout=15)
                        if rc_p != 0:
                            raise RuntimeError(f"pm path failed: {out_p}")

                        remote_apk = ""
                        remote_splits: list[str] = []
                        for line in out_p.splitlines():
                            if line.startswith("package:"):
                                cand = line.split("package:", 1)[1].strip()
                                if cand.endswith("base.apk") or not remote_apk:
                                    remote_apk = cand
                                elif self.include_splits and any(
                                    abi in cand.lower() for abi in ("arm64", "armeabi", "x86", "lib")
                                ):
                                    remote_splits.append(cand)

                        if not remote_apk:
                            raise RuntimeError("No APK path returned by pm path")

                        tag = uuid.uuid4().hex[:6]
                        base_local = os.path.join(tmp_dir, f"{pkg}_{tag}_base.apk")
                        rc_pull, out_pull = self.dm.execute_adb_command(["pull", remote_apk, base_local], timeout=120)
                        if rc_pull != 0 or not os.path.isfile(base_local):
                            raise RuntimeError(f"adb pull failed: {out_pull}")
                        local_files.append(base_local)

                        split_locals: list[str] = []
                        for s_i, sp in enumerate(remote_splits[:2]):
                            sp_local = os.path.join(tmp_dir, f"{pkg}_{tag}_split{s_i}.apk")
                            rc_s, _ = self.dm.execute_adb_command(["pull", sp, sp_local], timeout=90)
                            if rc_s == 0 and os.path.isfile(sp_local):
                                split_locals.append(sp_local)
                                local_files.append(sp_local)

                        self.progress_updated.emit(
                            min(95, base_pct + max(1, step_span // 2)),
                            f"Phase 3/4 — App {idx} / {total} ({'Static + Online TI' if self.online_ti else 'Static Analysis'})",
                            pkg,
                        )
                        app_rep = analyze_apk_malware(
                            base_local,
                            online_ti=self.online_ti,
                            extra_split_apks=split_locals,
                            device_context=dev_ctx,
                        )
                        report.app_reports.append(app_rep)
                        self.app_scanned.emit(app_rep)
                        self.progress_updated.emit(
                            min(96, 15 + int(idx / max(1, total) * 80)),
                            f"Phase 3/4 — Completed {idx} / {total}",
                            pkg,
                        )

                        if app_rep.risk_score >= 65:
                            self.log_message.emit(
                                "ALERT",
                                f"  [!] CRITICAL ({app_rep.risk_score}/100) {pkg} — {app_rep.verdict} "
                                f"({len(app_rep.findings)} findings)",
                            )
                        elif app_rep.risk_score >= 40:
                            self.log_message.emit(
                                "WARN",
                                f"  [!] HIGH RISK ({app_rep.risk_score}/100) {pkg} — {app_rep.verdict}",
                            )
                        elif app_rep.risk_score >= 20:
                            self.log_message.emit(
                                "WARN",
                                f"  [~] MODERATE ({app_rep.risk_score}/100) {pkg} — {len(app_rep.findings)} finding(s)",
                            )
                        else:
                            self.log_message.emit(
                                "OK",
                                f"  [✓] CLEAN ({app_rep.risk_score}/100) {pkg} ({dev_ctx.installer_label})",
                            )
                    except Exception as exc:
                        err_msg = str(exc)
                        report.failed_apps.append((pkg, err_msg))
                        self.app_failed.emit(pkg, err_msg)
                        self.log_message.emit("ERR", f"  [✗] Failed {pkg}: {err_msg}")
                    finally:
                        for lf in local_files:
                            if os.path.isfile(lf):
                                try:
                                    os.remove(lf)
                                except OSError:
                                    pass
            finally:
                try:
                    os.rmdir(tmp_dir)
                except OSError:
                    pass

            self._finish(report, t0, cancelled=False)
        except Exception as exc:
            self.log_message.emit("ERR", f"Fatal full-phone scan error: {exc}")
            self._finish(report, t0, cancelled=True)

    def _finish(self, report: FullDeviceScanReport, t0: float, cancelled: bool) -> None:
        report.cancelled = cancelled
        report.duration_sec = time.monotonic() - t0
        report.finished_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        pct = 100 if not cancelled else 0
        status = "Scan Cancelled" if cancelled else f"Phase 4/4 — Completed ({report.overall_verdict})"
        self.progress_updated.emit(pct, status, "")
        self.log_message.emit(
            "PHASE",
            f"Finished in {report.duration_sec:.1f}s | Scanned: {len(report.app_reports)} | "
            f"Critical: {report.critical_count} | High: {report.high_count} | "
            f"Moderate: {report.moderate_count} | Clean: {report.clean_count}",
        )
        self.scan_completed.emit(report)
