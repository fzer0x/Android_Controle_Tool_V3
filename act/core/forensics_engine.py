"""Live Android Forensics, Network Socket Attribution & Incident Response Engine.

Collects real-time defensive telemetry from a connected Android device:
  1. Active TCP / TCP6 / UDP sockets parsed directly from ``/proc/net/*`` with
     UID-to-Android-Package attribution (works without ``ss`` or ``netstat``).
  2. Live Persistence & System Integrity audit (Accessibility, Device Admin,
     Notification Listeners, VPN, /data/local/tmp artifacts, deleted-exe processes).
  3. Process Memory Map inspector (``/proc/<pid>/maps`` parser highlighting RWX
     anonymous regions, loaded native ``.so`` modules, and deleted mappings).
  4. Standalone JSON & HTML Forensic Triage Snapshot exporter.
"""

from __future__ import annotations

import html as html_lib
import ipaddress
import re
import socket
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from act.core.device_manager import DeviceManager

TCP_STATES: dict[str, str] = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}

WELL_KNOWN_SYSTEM_UIDS: dict[int, str] = {
    0: "root (system)",
    1000: "android.uid.system",
    1001: "android.uid.phone",
    1002: "android.uid.bluetooth",
    1010: "wifi",
    1013: "media",
    1023: "media_rw",
    1051: "netd",
    2000: "com.android.shell (adb)",
    9999: "nobody",
}


@dataclass
class NetworkSocketEntry:
    proto: str  # TCP, TCP6, UDP, UDP6
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    uid: int
    package: str = ""
    inode: str = ""

    @property
    def is_external(self) -> bool:
        if not self.remote_ip or self.remote_ip in ("0.0.0.0", "::", "127.0.0.1", "::1"):
            return False
        try:
            ip = ipaddress.ip_address(self.remote_ip)
            return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified)
        except ValueError:
            return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "proto": self.proto,
            "local": f"{self.local_ip}:{self.local_port}",
            "remote": f"{self.remote_ip}:{self.remote_port}",
            "state": self.state,
            "uid": self.uid,
            "package": self.package,
            "external": self.is_external,
        }


@dataclass
class MemoryMapRegion:
    address_range: str
    perms: str
    offset: str
    pathname: str
    size_kb: int = 0
    suspicious: bool = False
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "address_range": self.address_range,
            "perms": self.perms,
            "offset": self.offset,
            "pathname": self.pathname,
            "size_kb": self.size_kb,
            "suspicious": self.suspicious,
            "reason": self.reason,
        }


@dataclass
class ForensicFinding:
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    category: str
    title: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "detail": self.detail,
        }


@dataclass
class ForensicSnapshot:
    device_serial: str
    device_model: str = ""
    android_version: str = ""
    collected_at: str = ""
    sockets: list[NetworkSocketEntry] = field(default_factory=list)
    findings: list[ForensicFinding] = field(default_factory=list)
    uid_map_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_serial": self.device_serial,
            "device_model": self.device_model,
            "android_version": self.android_version,
            "collected_at": self.collected_at,
            "summary": {
                "total_sockets": len(self.sockets),
                "external_sockets": sum(1 for s in self.sockets if s.is_external),
                "findings_total": len(self.findings),
                "critical_high": sum(1 for f in self.findings if f.severity in ("CRITICAL", "HIGH")),
            },
            "findings": [f.to_dict() for f in self.findings],
            "sockets": [s.to_dict() for s in self.sockets],
        }

    def format_html(self) -> str:
        esc = html_lib.escape
        sev_colors = {
            "CRITICAL": "#ef4444",
            "HIGH": "#f97316",
            "MEDIUM": "#eab308",
            "LOW": "#38bdf8",
            "INFO": "#94a3b8",
        }
        finding_rows = "".join(
            f"<tr><td style='color:{sev_colors.get(f.severity, '#94a3b8')};font-weight:700'>{esc(f.severity)}</td>"
            f"<td>{esc(f.category)}</td><td>{esc(f.title)}</td><td><code>{esc(f.detail)}</code></td></tr>"
            for f in self.findings
        )
        socket_rows = "".join(
            f"<tr><td>{esc(s.proto)}</td><td><code>{esc(s.local_ip)}:{s.local_port}</code></td>"
            f"<td><code>{esc(s.remote_ip)}:{s.remote_port}</code></td><td>{esc(s.state)}</td>"
            f"<td>{s.uid}</td><td>{esc(s.package)}</td></tr>"
            for s in self.sockets
        )
        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>ACT Forensic Snapshot — {esc(self.device_serial)}</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:24px;}}
h1,h2{{color:#38bdf8;}} table{{border-collapse:collapse;width:100%;margin:12px 0 24px 0;font-size:13px;}}
th,td{{border:1px solid #334155;padding:7px 10px;text-align:left;}} th{{background:#1e293b;}}
tr:nth-child(even){{background:#111827;}} code{{color:#a5f3fc;}}
</style></head><body>
<h1>ACT Live Forensic Triage Snapshot</h1>
<p><b>Device:</b> {esc(self.device_model)} (<code>{esc(self.device_serial)}</code>) &nbsp;|&nbsp;
<b>Android:</b> {esc(self.android_version)} &nbsp;|&nbsp; <b>Collected:</b> {esc(self.collected_at)}</p>
<h2>Persistence &amp; Integrity Findings ({len(self.findings)})</h2>
<table><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th></tr>{finding_rows}</table>
<h2>Active Network Sockets ({len(self.sockets)})</h2>
<table><tr><th>Proto</th><th>Local</th><th>Remote</th><th>State</th><th>UID</th><th>Package</th></tr>{socket_rows}</table>
</body></html>"""


def _decode_ipv4_hex(hex_str: str) -> str:
    """Decode Linux /proc/net/tcp little-endian 8-hex-char IPv4 address."""
    try:
        raw = int(hex_str, 16)
        return socket.inet_ntoa(struct.pack("<I", raw))
    except Exception:
        return hex_str


def _decode_ipv6_hex(hex_str: str) -> str:
    """Decode Linux /proc/net/tcp6 32-hex-char IPv6 address (4 little-endian 32-bit words)."""
    try:
        if len(hex_str) != 32:
            return hex_str
        words = [struct.pack("<I", int(hex_str[i : i + 8], 16)) for i in range(0, 32, 8)]
        addr = ipaddress.IPv6Address(b"".join(words))
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr)
    except Exception:
        return hex_str


def parse_uid_package_map(pm_output: str) -> dict[int, str]:
    """Parse ``pm list packages -U`` output into ``{uid: package_name}``."""
    mapping: dict[int, str] = dict(WELL_KNOWN_SYSTEM_UIDS)
    for line in pm_output.splitlines():
        m = re.match(r"package:([^\s]+)\s+uid:(\d+)", line.strip())
        if m:
            pkg, uid = m.group(1), int(m.group(2))
            if uid in mapping and mapping[uid] != pkg and not mapping[uid].startswith("android.uid."):
                if pkg not in mapping[uid]:
                    mapping[uid] = f"{mapping[uid]}, {pkg}"
            else:
                mapping[uid] = pkg
    return mapping


def parse_proc_net_table(
    raw: str,
    proto: str,
    uid_map: dict[int, str] | None = None,
) -> list[NetworkSocketEntry]:
    """Parse ``/proc/net/tcp``, ``tcp6``, ``udp``, or ``udp6`` into NetworkSocketEntry objects."""
    entries: list[NetworkSocketEntry] = []
    is_v6 = proto.endswith("6")
    is_udp = proto.startswith("UDP")
    lookup = uid_map or WELL_KNOWN_SYSTEM_UIDS

    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 10 or not parts[0].endswith(":"):
            continue
        if ":" not in parts[1] or ":" not in parts[2]:
            continue
        l_ip_hex, l_port_hex = parts[1].split(":", 1)
        r_ip_hex, r_port_hex = parts[2].split(":", 1)
        state_hex = parts[3].upper()
        try:
            l_port = int(l_port_hex, 16)
            r_port = int(r_port_hex, 16)
            uid = int(parts[7])
        except ValueError:
            continue
        inode = parts[9]
        l_ip = _decode_ipv6_hex(l_ip_hex) if is_v6 else _decode_ipv4_hex(l_ip_hex)
        r_ip = _decode_ipv6_hex(r_ip_hex) if is_v6 else _decode_ipv4_hex(r_ip_hex)
        state = "UDP_OPEN" if is_udp and state_hex == "07" else TCP_STATES.get(state_hex, state_hex)
        pkg = lookup.get(uid, f"uid:{uid}")
        entries.append(
            NetworkSocketEntry(
                proto=proto,
                local_ip=l_ip,
                local_port=l_port,
                remote_ip=r_ip,
                remote_port=r_port,
                state=state,
                uid=uid,
                package=pkg,
                inode=inode,
            )
        )
    return entries


def parse_proc_maps(raw: str) -> list[MemoryMapRegion]:
    """Parse ``/proc/<pid>/maps`` and flag suspicious RWX / deleted / tmp-loaded regions."""
    regions: list[MemoryMapRegion] = []
    for line in raw.splitlines():
        parts = line.strip().split(None, 5)
        if len(parts) < 5 or "-" not in parts[0]:
            continue
        addr_range, perms, offset = parts[0], parts[1], parts[2]
        pathname = parts[5].strip() if len(parts) >= 6 else "[anonymous]"
        size_kb = 0
        try:
            start_s, end_s = addr_range.split("-", 1)
            size_kb = max(0, (int(end_s, 16) - int(start_s, 16)) // 1024)
        except ValueError:
            pass

        suspicious = False
        reasons: list[str] = []
        if "rwx" in perms:
            suspicious = True
            reasons.append("RWX executable+writable region (JIT/unpacked code/injection)")
        if "(deleted)" in pathname and "x" in perms:
            suspicious = True
            reasons.append("Executable mapping backed by deleted file")
        if "/data/local/tmp" in pathname and "x" in perms:
            suspicious = True
            reasons.append("Executable loaded from /data/local/tmp")
        if "frida" in pathname.lower():
            suspicious = True
            reasons.append("Frida instrumentation library present")

        regions.append(
            MemoryMapRegion(
                address_range=addr_range,
                perms=perms,
                offset=offset,
                pathname=pathname,
                size_kb=size_kb,
                suspicious=suspicious,
                reason="; ".join(reasons),
            )
        )
    return regions


def collect_live_sockets(dm: DeviceManager, use_root: bool = False) -> tuple[list[NetworkSocketEntry], int]:
    """Fetch active TCP/TCP6/UDP/UDP6 sockets and resolve UIDs to Android package names."""
    _, pm_out = dm.execute_shell("pm list packages -U", timeout=12)
    uid_map = parse_uid_package_map(pm_out)

    cmd = (
        "echo '===TCP==='; cat /proc/net/tcp 2>/dev/null; "
        "echo '===TCP6==='; cat /proc/net/tcp6 2>/dev/null; "
        "echo '===UDP==='; cat /proc/net/udp 2>/dev/null; "
        "echo '===UDP6==='; cat /proc/net/udp6 2>/dev/null"
    )
    _, raw = dm.execute_shell(cmd, as_root=use_root, timeout=12)

    sections: dict[str, list[str]] = {}
    cur = ""
    for line in raw.splitlines():
        m = re.match(r"^===([A-Z0-9]+)===$", line.strip())
        if m:
            cur = m.group(1)
            sections[cur] = []
        elif cur:
            sections[cur].append(line)

    all_sockets: list[NetworkSocketEntry] = []
    for proto in ("TCP", "TCP6", "UDP", "UDP6"):
        if proto in sections:
            all_sockets.extend(parse_proc_net_table("\n".join(sections[proto]), proto, uid_map))

    # External established connections first
    all_sockets.sort(key=lambda s: (not s.is_external, s.state != "ESTABLISHED", s.proto, s.local_port))
    return all_sockets, len(uid_map)


def collect_persistence_audit(dm: DeviceManager, use_root: bool = False) -> list[ForensicFinding]:
    """Audit live Android persistence mechanisms, privileged services, and runtime anomalies."""
    cmd = (
        "echo '===ACC==='; settings get secure enabled_accessibility_services 2>/dev/null; "
        "echo '===NOTIF==='; settings get secure enabled_notification_listeners 2>/dev/null; "
        "echo '===IME==='; settings get secure default_input_method 2>/dev/null; "
        "echo '===ADMIN==='; dumpsys device_policy 2>/dev/null | grep -E 'ComponentInfo|admin=' | head -n 20; "
        "echo '===VPN==='; dumpsys connectivity 2>/dev/null | grep -iE 'VPN|tun0' | head -n 10; "
        "echo '===TMP==='; ls -la /data/local/tmp 2>/dev/null | head -n 40; "
        "echo '===SELINUX==='; getenforce 2>/dev/null; "
        "echo '===BOOT==='; getprop ro.boot.verifiedbootstate 2>/dev/null; "
        "echo '===ADB_SCRIPTS==='; ls -la /data/adb/service.d /data/adb/post-fs-data.d 2>/dev/null; "
        "echo '===DELETED==='; ls -l /proc/[0-9]*/exe 2>/dev/null | grep deleted | head -n 15"
    )
    _, raw = dm.execute_shell(cmd, as_root=use_root, timeout=18)

    sections: dict[str, str] = {}
    cur = ""
    buf: list[str] = []
    for line in raw.splitlines():
        m = re.match(r"^===([A-Z_]+)===$", line.strip())
        if m:
            if cur:
                sections[cur] = "\n".join(buf).strip()
            cur = m.group(1)
            buf = []
        elif cur:
            buf.append(line)
    if cur:
        sections[cur] = "\n".join(buf).strip()

    findings: list[ForensicFinding] = []

    acc = sections.get("ACC", "")
    if acc and acc != "null":
        findings.append(ForensicFinding(
            "HIGH", "Persistence", "Active Accessibility Service(s)", acc
        ))
    else:
        findings.append(ForensicFinding("INFO", "Persistence", "No active Accessibility Services", "Clean"))

    notif = sections.get("NOTIF", "")
    if notif and notif != "null":
        findings.append(ForensicFinding(
            "MEDIUM", "Persistence", "Active Notification Listener(s)", notif
        ))

    admin = sections.get("ADMIN", "")
    if admin:
        findings.append(ForensicFinding(
            "HIGH", "Persistence", "Active Device Admin(s) detected", admin.replace("\n", " | ")[:300]
        ))

    selinux = sections.get("SELINUX", "").strip()
    if selinux and selinux.lower() != "enforcing":
        findings.append(ForensicFinding(
            "CRITICAL", "OS Integrity", f"SELinux is {selinux} (not Enforcing)", "Mandatory Access Control weakened"
        ))
    elif selinux:
        findings.append(ForensicFinding("INFO", "OS Integrity", "SELinux Enforcing", selinux))

    vboot = sections.get("BOOT", "").strip()
    if vboot and vboot.lower() != "green":
        findings.append(ForensicFinding(
            "MEDIUM", "OS Integrity", f"Verified Boot State: {vboot}", "Bootloader unlocked or custom OS image"
        ))

    tmp_listing = sections.get("TMP", "")
    exec_files = [
        line for line in tmp_listing.splitlines()
        if line.startswith("-") and "x" in line[:10]
    ]
    if exec_files:
        findings.append(ForensicFinding(
            "MEDIUM",
            "Filesystem",
            f"{len(exec_files)} executable file(s) in /data/local/tmp",
            "; ".join(f.split()[-1] for f in exec_files[:8]),
        ))

    adb_scripts = sections.get("ADB_SCRIPTS", "")
    if adb_scripts and not adb_scripts.startswith("ls:"):
        script_lines = [l for l in adb_scripts.splitlines() if l.startswith("-")]
        if script_lines:
            findings.append(ForensicFinding(
                "MEDIUM",
                "Root Boot Scripts",
                f"{len(script_lines)} boot script(s) in /data/adb/*.d",
                "; ".join(l.split()[-1] for l in script_lines[:8]),
            ))

    deleted = sections.get("DELETED", "")
    if deleted:
        findings.append(ForensicFinding(
            "CRITICAL",
            "Runtime Anomaly",
            "Process(es) running from deleted executable",
            deleted.replace("\n", " | ")[:300],
        ))

    vpn = sections.get("VPN", "")
    if vpn:
        findings.append(ForensicFinding(
            "INFO", "Network", "Active VPN / Tunnel Interface detected", vpn.splitlines()[0][:200]
        ))

    ime = sections.get("IME", "")
    if ime and ime != "null":
        findings.append(ForensicFinding("INFO", "Input", "Default Input Method (IME)", ime))

    return findings


def inspect_process_maps(dm: DeviceManager, pid: str, use_root: bool = True) -> list[MemoryMapRegion]:
    """Read and analyze ``/proc/<pid>/maps`` for a running Android process."""
    pid_clean = pid.strip()
    if not pid_clean.isdigit():
        raise ValueError(f"PID must be numeric, got: {pid!r}")
    rc, raw = dm.execute_shell(f"cat /proc/{pid_clean}/maps", as_root=use_root, timeout=15)
    if rc != 0 or not raw.strip():
        raise RuntimeError(f"Could not read /proc/{pid_clean}/maps (Root required for other apps): {raw.strip()}")
    regions = parse_proc_maps(raw)
    regions.sort(key=lambda r: (not r.suspicious, -r.size_kb))
    return regions


def build_forensic_snapshot(dm: DeviceManager, use_root: bool = False) -> ForensicSnapshot:
    """Run a complete live forensic triage snapshot (sockets + persistence + OS integrity)."""
    sockets, uid_count = collect_live_sockets(dm, use_root=use_root)
    findings = collect_persistence_audit(dm, use_root=use_root)
    ext_count = sum(1 for s in sockets if s.is_external)
    if ext_count > 0:
        findings.insert(
            0,
            ForensicFinding(
                "INFO",
                "Network",
                f"{ext_count} active external network socket(s) across {len(sockets)} total",
                ", ".join(sorted({f"{s.package}->{s.remote_ip}:{s.remote_port}" for s in sockets if s.is_external})[:6]),
            ),
        )
    return ForensicSnapshot(
        device_serial=dm.current_device or "unknown",
        device_model=str(dm.device_details.get("model", "")),
        android_version=str(dm.device_details.get("android_version", "")),
        collected_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        sockets=sockets,
        findings=findings,
        uid_map_count=uid_count,
    )
