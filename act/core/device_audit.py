"""Live ADB Device Provenance, Active Privileges & Batch App Security Triage Engine.

Collects real-time runtime security context directly from a connected Android device:
- Installer provenance (Google Play / F-Droid / Galaxy Store vs Sideloaded via Browser/Telegram/ADB)
- Currently granted high-risk runtime privileges (Accessibility Service, Device Admin,
  Notification Listener, Draw over other apps, Install Unknown Apps)
- Fast device-wide triage of all installed user apps ranked by security risk score.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from act.core.async_runner import shell_quote
from act.core.device_manager import DeviceManager

TRUSTED_INSTALLERS: dict[str, str] = {
    "com.android.vending": "Google Play Store",
    "com.sec.android.app.samsungapps": "Samsung Galaxy Store",
    "com.amazon.venezia": "Amazon Appstore",
    "org.fdroid.fdroid": "F-Droid",
    "org.fdroid.fdroid.privileged": "F-Droid Privileged",
    "com.aurora.store": "Aurora Store",
    "com.huawei.appmarket": "Huawei AppGallery",
    "com.xiaomi.mipicks": "Xiaomi GetApps",
}

SIDELOAD_INSTALLERS: dict[str, str] = {
    "com.google.android.packageinstaller": "Local APK / Sideload",
    "com.android.packageinstaller": "Local APK / Sideload",
    "com.android.shell": "ADB Sideload",
    "com.android.chrome": "Chrome Download Sideload",
    "org.telegram.messenger": "Telegram Sideload",
    "com.whatsapp": "WhatsApp Sideload",
    "null": "Unknown / Sideload (null)",
    "": "Unknown / Sideload",
}

_SENSITIVE_GRANTED_PERMS: dict[str, int] = {
    "android.permission.SEND_SMS": 12,
    "android.permission.RECEIVE_SMS": 10,
    "android.permission.READ_SMS": 10,
    "android.permission.PROCESS_OUTGOING_CALLS": 8,
    "android.permission.READ_CALL_LOG": 6,
    "android.permission.RECORD_AUDIO": 5,
    "android.permission.ACCESS_BACKGROUND_LOCATION": 6,
    "android.permission.CAMERA": 3,
    "android.permission.READ_CONTACTS": 3,
    "android.permission.MANAGE_EXTERNAL_STORAGE": 5,
    "android.permission.REQUEST_INSTALL_PACKAGES": 8,
    "android.permission.SYSTEM_ALERT_WINDOW": 8,
}


@dataclass
class DevicePackageContext:
    package: str
    installer_package: str = ""
    installer_label: str = "Unknown"
    is_sideloaded: bool = False
    is_system_app: bool = False
    first_install_time: str = ""
    last_update_time: str = ""
    active_accessibility: bool = False
    active_device_admin: bool = False
    active_notification_listener: bool = False
    active_overlay: bool = False
    active_install_unknown: bool = False
    granted_sensitive_perms: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "installer_package": self.installer_package,
            "installer_label": self.installer_label,
            "is_sideloaded": self.is_sideloaded,
            "is_system_app": self.is_system_app,
            "first_install_time": self.first_install_time,
            "last_update_time": self.last_update_time,
            "active_accessibility": self.active_accessibility,
            "active_device_admin": self.active_device_admin,
            "active_notification_listener": self.active_notification_listener,
            "active_overlay": self.active_overlay,
            "active_install_unknown": self.active_install_unknown,
            "granted_sensitive_perms": self.granted_sensitive_perms,
        }


@dataclass
class DeviceTriageEntry:
    package: str
    installer_package: str
    installer_label: str
    is_sideloaded: bool
    triage_score: int
    risk_level: str  # CRITICAL, HIGH, MEDIUM, LOW
    active_flags: list[str] = field(default_factory=list)


def classify_installer(installer_pkg: str) -> tuple[str, bool]:
    """Return (human_label, is_sideloaded) for an Android installerPackageName."""
    inst = (installer_pkg or "").strip()
    if inst in TRUSTED_INSTALLERS:
        return TRUSTED_INSTALLERS[inst], False
    if inst in SIDELOAD_INSTALLERS:
        return SIDELOAD_INSTALLERS[inst], True
    return f"Third-Party / Sideload ({inst})", True


def _parse_active_components(raw: str) -> set[str]:
    """Extract package names from colon-separated component lists (accessibility/notification listeners)."""
    pkgs: set[str] = set()
    cleaned = (raw or "").strip()
    if not cleaned or cleaned == "null":
        return pkgs
    for token in cleaned.split(":"):
        token = token.strip()
        if "/" in token:
            pkgs.add(token.split("/", 1)[0].strip())
    return pkgs


def _parse_device_admins(dumpsys_dp: str) -> set[str]:
    """Extract active Device Admin package names from `dumpsys device_policy`."""
    pkgs: set[str] = set()
    for m in re.finditer(r"ComponentInfo\{([A-Za-z0-9._]+)/", dumpsys_dp or ""):
        pkgs.add(m.group(1))
    return pkgs


def collect_device_package_context(dm: DeviceManager, package: str) -> DevicePackageContext:
    """Query live ADB device provenance & active high-risk runtime privileges for a single package."""
    ctx = DevicePackageContext(package=package)
    if not dm.current_device:
        return ctx

    qpkg = shell_quote(package)
    cmd = (
        f"echo '---ACC---'; settings get secure enabled_accessibility_services 2>/dev/null; "
        f"echo '---NL---'; settings get secure enabled_notification_listeners 2>/dev/null; "
        f"echo '---DP---'; dumpsys device_policy 2>/dev/null | grep -F 'ComponentInfo{{' | head -n 20; "
        f"echo '---OPS---'; appops get {qpkg} SYSTEM_ALERT_WINDOW REQUEST_INSTALL_PACKAGES 2>/dev/null; "
        f"echo '---PKG---'; dumpsys package {qpkg} 2>/dev/null | grep -E 'installerPackageName=|firstInstallTime=|lastUpdateTime=|pkgFlags=|granted=true' | head -n 120"
    )
    rc, out = dm.execute_shell(cmd, timeout=20)
    if rc != 0 and not out:
        return ctx

    sections: dict[str, str] = {}
    cur = ""
    for line in out.splitlines():
        if line.startswith("---") and line.endswith("---"):
            cur = line.strip("-")
            sections[cur] = ""
        elif cur:
            sections[cur] += line + "\n"

    acc_pkgs = _parse_active_components(sections.get("ACC", ""))
    nl_pkgs = _parse_active_components(sections.get("NL", ""))
    dp_pkgs = _parse_device_admins(sections.get("DP", ""))

    ctx.active_accessibility = package in acc_pkgs
    ctx.active_notification_listener = package in nl_pkgs
    ctx.active_device_admin = package in dp_pkgs

    ops_txt = sections.get("OPS", "")
    for line in ops_txt.splitlines():
        up = line.upper()
        if "SYSTEM_ALERT_WINDOW" in up and "ALLOW" in up:
            ctx.active_overlay = True
        if "REQUEST_INSTALL_PACKAGES" in up and "ALLOW" in up:
            ctx.active_install_unknown = True

    pkg_txt = sections.get("PKG", "")
    m_inst = re.search(r"installerPackageName=([^\s]+)", pkg_txt)
    if m_inst:
        ctx.installer_package = m_inst.group(1).strip()
    ctx.installer_label, ctx.is_sideloaded = classify_installer(ctx.installer_package)

    m_fi = re.search(r"firstInstallTime=([^\n]+)", pkg_txt)
    if m_fi:
        ctx.first_install_time = m_fi.group(1).strip()
    m_lu = re.search(r"lastUpdateTime=([^\n]+)", pkg_txt)
    if m_lu:
        ctx.last_update_time = m_lu.group(1).strip()
    if "SYSTEM" in pkg_txt and "pkgFlags=" in pkg_txt:
        ctx.is_system_app = True

    granted: set[str] = set()
    for perm in _SENSITIVE_GRANTED_PERMS:
        if f"{perm}: granted=true" in pkg_txt:
            granted.add(perm)
    ctx.granted_sensitive_perms = sorted(granted)
    return ctx


def triage_all_device_apps(dm: DeviceManager) -> list[DeviceTriageEntry]:
    """Fast device-wide security triage of all installed third-party apps via a single batched shell call."""
    if not dm.current_device:
        return []

    cmd = (
        "echo '---PKGS---'; pm list packages -3 -i 2>/dev/null; "
        "echo '---ACC---'; settings get secure enabled_accessibility_services 2>/dev/null; "
        "echo '---NL---'; settings get secure enabled_notification_listeners 2>/dev/null; "
        "echo '---DP---'; dumpsys device_policy 2>/dev/null | grep -F 'ComponentInfo{' | head -n 30; "
        "echo '---OVL---'; dumpsys appops --op SYSTEM_ALERT_WINDOW 2>/dev/null | grep -B1 -E 'mode=allow|allow' | head -n 120; "
        "echo '---INST---'; dumpsys appops --op REQUEST_INSTALL_PACKAGES 2>/dev/null | grep -B1 -E 'mode=allow|allow' | head -n 120"
    )
    rc, out = dm.execute_shell(cmd, timeout=25)
    if rc != 0 and not out:
        return []

    sections: dict[str, str] = {}
    cur = ""
    for line in out.splitlines():
        if line.startswith("---") and line.endswith("---"):
            cur = line.strip("-")
            sections[cur] = ""
        elif cur:
            sections[cur] += line + "\n"

    acc_pkgs = _parse_active_components(sections.get("ACC", ""))
    nl_pkgs = _parse_active_components(sections.get("NL", ""))
    dp_pkgs = _parse_device_admins(sections.get("DP", ""))
    ovl_txt = sections.get("OVL", "")
    inst_txt = sections.get("INST", "")

    entries: list[DeviceTriageEntry] = []
    for line in sections.get("PKGS", "").splitlines():
        line = line.strip()
        if not line.startswith("package:"):
            continue
        # Format: package:com.example.app  installer=com.android.vending
        m = re.match(r"package:([^\s]+)(?:\s+installer=([^\s]*))?", line)
        if not m:
            continue
        pkg = m.group(1).strip()
        inst = (m.group(2) or "").strip()
        label, is_sideloaded = classify_installer(inst)

        score = 0
        flags: list[str] = []

        if is_sideloaded:
            score += 18
            flags.append(f"Sideloaded ({label})")
        if pkg in acc_pkgs:
            score += 35 if is_sideloaded else 20
            flags.append("ACTIVE Accessibility Service")
        if pkg in dp_pkgs:
            score += 35 if is_sideloaded else 20
            flags.append("ACTIVE Device Admin")
        if pkg in nl_pkgs:
            score += 25 if is_sideloaded else 12
            flags.append("ACTIVE Notification Listener")
        if f"Package {pkg}:" in ovl_txt or f" {pkg}:" in ovl_txt:
            score += 12 if is_sideloaded else 6
            flags.append("Overlay Allowed")
        if f"Package {pkg}:" in inst_txt or f" {pkg}:" in inst_txt:
            score += 15 if is_sideloaded else 6
            flags.append("Install Unknown Apps Allowed")

        score = min(100, score)
        if score >= 50:
            lvl = "CRITICAL"
        elif score >= 30:
            lvl = "HIGH"
        elif score >= 15:
            lvl = "MEDIUM"
        else:
            lvl = "LOW"

        entries.append(
            DeviceTriageEntry(
                package=pkg,
                installer_package=inst,
                installer_label=label,
                is_sideloaded=is_sideloaded,
                triage_score=score,
                risk_level=lvl,
                active_flags=flags,
            )
        )

    entries.sort(key=lambda e: (-e.triage_score, e.package))
    return entries
