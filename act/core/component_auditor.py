"""Live Android Package Component, Permission & Deep-Link Security Auditor.

Parses ``dumpsys package <pkg>`` directly from a connected device (no root required)
to enumerate exported Activities, Services, BroadcastReceivers, ContentProviders,
registered URI schemes / deep links, and OWASP MASVS configuration flags.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from act.core.async_runner import is_valid_package_name, shell_quote
from act.core.device_manager import DeviceManager


@dataclass
class ComponentInfo:
    """Single Android app component extracted from dumpsys package."""

    kind: str  # Activity, Service, Receiver, Provider
    name: str
    exported: bool = True
    permission: str = ""
    authority: str = ""
    actions: list[str] = field(default_factory=list)
    schemes: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    risk: str = "INFO"  # HIGH, MEDIUM, LOW, INFO
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "exported": self.exported,
            "permission": self.permission,
            "authority": self.authority,
            "actions": self.actions,
            "schemes": self.schemes,
            "hosts": self.hosts,
            "paths": self.paths,
            "risk": self.risk,
            "notes": self.notes,
        }


@dataclass
class DeepLinkEntry:
    """Registered URI deep-link pattern discovered in an app's intent filters."""

    component: str
    scheme: str
    host: str = ""
    path: str = ""
    sample_uri: str = ""


@dataclass
class PackageAuditReport:
    """Full live component & configuration security audit for one Android package."""

    package: str
    version_name: str = ""
    version_code: str = ""
    target_sdk: int = 0
    min_sdk: int = 0
    uid: str = ""
    installer: str = ""
    debuggable: bool = False
    allow_backup: bool = False
    cleartext_traffic: bool = False
    test_only: bool = False
    components: list[ComponentInfo] = field(default_factory=list)
    deep_links: list[DeepLinkEntry] = field(default_factory=list)
    providers: list[ComponentInfo] = field(default_factory=list)
    requested_permissions: list[str] = field(default_factory=list)
    granted_permissions: list[str] = field(default_factory=list)
    findings: list[tuple[str, str, str]] = field(default_factory=list)  # (severity, title, remediation)

    @property
    def exposed_unprotected_count(self) -> int:
        return sum(1 for c in self.components if c.exported and not c.permission)

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "version_name": self.version_name,
            "version_code": self.version_code,
            "target_sdk": self.target_sdk,
            "min_sdk": self.min_sdk,
            "uid": self.uid,
            "installer": self.installer,
            "flags": {
                "debuggable": self.debuggable,
                "allow_backup": self.allow_backup,
                "cleartext_traffic": self.cleartext_traffic,
                "test_only": self.test_only,
            },
            "summary": {
                "total_components": len(self.components),
                "exposed_unprotected": self.exposed_unprotected_count,
                "providers": len(self.providers),
                "deep_links": len(self.deep_links),
                "granted_permissions": len(self.granted_permissions),
            },
            "findings": [
                {"severity": s, "title": t, "remediation": r} for s, t, r in self.findings
            ],
            "components": [c.to_dict() for c in self.components],
            "deep_links": [
                {
                    "component": d.component,
                    "scheme": d.scheme,
                    "host": d.host,
                    "path": d.path,
                    "sample_uri": d.sample_uri,
                }
                for d in self.deep_links
            ],
        }


_SECTION_MAP = {
    "Activity Resolver Table:": "Activity",
    "Receiver Resolver Table:": "Receiver",
    "Service Resolver Table:": "Service",
    "Provider Resolver Table:": "Provider",
}

_COMP_RE = re.compile(r"\b([a-zA-Z0-9_.]+\/[a-zA-Z0-9_.$]+)\b")
_FILTER_RE = re.compile(r"filter\s+[0-9a-fA-F]+")
_ACTION_RE = re.compile(r'Action:\s*"([^"]+)"')
_SCHEME_RE = re.compile(r'Scheme:\s*"([^"]+)"')
_AUTH_RE = re.compile(r'Authority:\s*"([^"]+)"')
_PATH_RE = re.compile(r'Path:\s*"(?:PatternMatcher\{[^:]*:\s*)?([^"}]+)')
_PROVIDER_LINE_RE = re.compile(
    r"Provider\{[0-9a-fA-F]+\s+([a-zA-Z0-9_.]+\/[a-zA-Z0-9_.$]+)\}"
)


def parse_dumpsys_package(package: str, raw: str) -> PackageAuditReport:
    """Parse ``dumpsys package <pkg>`` output into a structured PackageAuditReport."""
    report = PackageAuditReport(package=package)
    if not raw:
        return report

    # Basic metadata
    if m := re.search(r"versionName=([^\s]+)", raw):
        report.version_name = m.group(1)
    if m := re.search(r"versionCode=(\d+)", raw):
        report.version_code = m.group(1)
    if m := re.search(r"targetSdk=(\d+)", raw):
        report.target_sdk = int(m.group(1))
    if m := re.search(r"minSdk=(\d+)", raw):
        report.min_sdk = int(m.group(1))
    if m := re.search(r"userId=(\d+)", raw):
        report.uid = m.group(1)
    if m := re.search(r"installerPackageName=([^\s]+)", raw):
        report.installer = m.group(1)

    # pkgFlags / Application flags
    flags_match = re.search(r"pkgFlags=\[([^\]]*)\]", raw)
    flags_str = flags_match.group(1) if flags_match else ""
    report.debuggable = "DEBUGGABLE" in flags_str
    report.allow_backup = "ALLOW_BACKUP" in flags_str
    report.cleartext_traffic = "USES_CLEARTEXT_TRAFFIC" in flags_str
    report.test_only = "TEST_ONLY" in flags_str

    # Walk lines for Resolver Tables, ContentProviders & Permissions
    current_section: str = ""
    in_content_providers = False
    in_req_perms = False
    in_runtime_perms = False
    comp_map: dict[tuple[str, str], ComponentInfo] = {}
    active_comp: ComponentInfo | None = None
    last_provider_authority: str = ""

    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        # Detect top-level section transitions
        matched_section = False
        for header, kind in _SECTION_MAP.items():
            if stripped.startswith(header):
                current_section = kind
                in_content_providers = False
                in_req_perms = False
                in_runtime_perms = False
                active_comp = None
                matched_section = True
                break
        if matched_section:
            continue

        if stripped.startswith("Registered ContentProviders:"):
            current_section = ""
            in_content_providers = True
            in_req_perms = False
            in_runtime_perms = False
            active_comp = None
            continue
        if stripped.startswith("ContentProvider Authorities:"):
            current_section = ""
            in_content_providers = True
            in_req_perms = False
            in_runtime_perms = False
            active_comp = None
            continue
        if stripped.startswith("requested permissions:"):
            current_section = ""
            in_content_providers = False
            in_req_perms = True
            in_runtime_perms = False
            continue
        if stripped.startswith("runtime permissions:") or stripped.startswith("install permissions:"):
            current_section = ""
            in_content_providers = False
            in_req_perms = False
            in_runtime_perms = True
            continue
        if stripped.startswith(("Domain verification", "Key Set Manager:", "Dexopt state:", "Packages:")):
            current_section = ""
            in_content_providers = False
            in_req_perms = False
            in_runtime_perms = False
            active_comp = None
            continue

        # Permissions
        if in_req_perms:
            if stripped.startswith("android.permission.") or "." in stripped.split(":")[0]:
                perm = stripped.split(":")[0].strip()
                if perm and perm not in report.requested_permissions:
                    report.requested_permissions.append(perm)
            continue

        if in_runtime_perms:
            if "granted=true" in stripped:
                perm = stripped.split(":")[0].strip()
                if perm and perm not in report.granted_permissions:
                    report.granted_permissions.append(perm)
            continue

        # ContentProvider Authorities & Registered ContentProviders
        if in_content_providers:
            if stripped.startswith("[") and stripped.endswith("]:"):
                last_provider_authority = stripped[1:-2].strip()
                continue
            pm = _PROVIDER_LINE_RE.search(stripped)
            if pm:
                cname = pm.group(1)
                key = ("Provider", cname)
                comp = comp_map.get(key)
                if comp is None:
                    comp = ComponentInfo(kind="Provider", name=cname, exported=True)
                    comp_map[key] = comp
                if last_provider_authority and not comp.authority:
                    comp.authority = last_provider_authority
                continue
            if "applicationInfo=" in stripped:
                last_provider_authority = ""
            continue

        # Resolver tables (Activities, Receivers, Services, Providers)
        if current_section:
            cm = _COMP_RE.search(stripped)
            if cm and (_FILTER_RE.search(stripped) or stripped.startswith(cm.group(1)) or " " in stripped):
                cname = cm.group(1)
                if cname.startswith(package + "/"):
                    key = (current_section, cname)
                    if key not in comp_map:
                        comp_map[key] = ComponentInfo(kind=current_section, name=cname, exported=True)
                    active_comp = comp_map[key]
                    continue

            if active_comp is not None:
                if am := _ACTION_RE.search(stripped):
                    act = am.group(1)
                    if act not in active_comp.actions:
                        active_comp.actions.append(act)
                if sm := _SCHEME_RE.search(stripped):
                    sch = sm.group(1)
                    if sch not in active_comp.schemes:
                        active_comp.schemes.append(sch)
                if aum := _AUTH_RE.search(stripped):
                    host = aum.group(1)
                    if host not in active_comp.hosts:
                        active_comp.hosts.append(host)
                if patm := _PATH_RE.search(stripped):
                    pth = patm.group(1)
                    if pth not in active_comp.paths:
                        active_comp.paths.append(pth)

    # Risk-classify components and synthesize deep links
    seen_dl: set[tuple[str, str, str]] = set()
    for comp in comp_map.values():
        is_launcher = "android.intent.action.MAIN" in comp.actions
        if comp.kind == "Provider":
            comp.risk = "HIGH" if not comp.permission else "LOW"
            comp.notes = (
                f"Authority: content://{comp.authority}" if comp.authority else "Registered ContentProvider"
            )
            report.providers.append(comp)
        elif comp.kind == "Service":
            comp.risk = "HIGH" if not comp.permission else "LOW"
            comp.notes = "Exported Service without permission guard" if not comp.permission else f"Protected ({comp.permission})"
        elif comp.kind == "Receiver":
            comp.risk = "MEDIUM" if not comp.permission else "LOW"
            comp.notes = f"Actions: {', '.join(comp.actions[:3])}" if comp.actions else "Exported BroadcastReceiver"
        else:
            if comp.schemes:
                comp.risk = "MEDIUM"
                comp.notes = f"Deep-Link Schemes: {', '.join(comp.schemes[:4])}"
            elif is_launcher:
                comp.risk = "INFO"
                comp.notes = "Main Launcher Activity"
            else:
                comp.risk = "LOW"
                comp.notes = f"Actions: {', '.join(comp.actions[:3])}" if comp.actions else "Exported Activity"

        report.components.append(comp)

        for sch in comp.schemes:
            hosts = comp.hosts or [""]
            paths = comp.paths or [""]
            for h in hosts[:4]:
                for p in paths[:3]:
                    dl_key = (comp.name, sch, f"{h}{p}")
                    if dl_key in seen_dl:
                        continue
                    seen_dl.add(dl_key)
                    sample = f"{sch}://{h}{p}" if h else f"{sch}://{p.lstrip('/')}"
                    report.deep_links.append(
                        DeepLinkEntry(
                            component=comp.name,
                            scheme=sch,
                            host=h,
                            path=p,
                            sample_uri=sample,
                        )
                    )

    # Sort components: HIGH -> MEDIUM -> LOW -> INFO
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    report.components.sort(key=lambda c: (order.get(c.risk, 9), c.kind, c.name))

    # Build OWASP MASVS configuration findings
    if report.debuggable:
        report.findings.append((
            "CRITICAL",
            "MASVS-RESILIENCE: android:debuggable=true",
            "Disable android:debuggable in release builds to prevent JDWP attachment and runtime tampering.",
        ))
    if report.allow_backup:
        report.findings.append((
            "MEDIUM",
            "MASVS-STORAGE: android:allowBackup=true",
            "Set android:allowBackup='false' or configure strict backup extraction rules for sensitive data.",
        ))
    if report.cleartext_traffic:
        report.findings.append((
            "HIGH",
            "MASVS-NETWORK: android:usesCleartextTraffic=true",
            "Enforce HTTPS via network_security_config.xml with cleartextTrafficPermitted='false'.",
        ))
    if report.target_sdk and report.target_sdk < 31:
        report.findings.append((
            "MEDIUM",
            f"MASVS-PLATFORM: Outdated targetSdkVersion ({report.target_sdk})",
            "Target Android 12+ (API 31+) to enforce explicit android:exported declarations and modern sandboxing.",
        ))
    if report.providers:
        report.findings.append((
            "HIGH",
            f"MASVS-PLATFORM: {len(report.providers)} Registered ContentProvider(s) discovered",
            "Verify android:exported='false' or enforce signature-level read/write permissions and parameterized queries.",
        ))
    if report.deep_links:
        report.findings.append((
            "MEDIUM",
            f"MASVS-PLATFORM: {len(report.deep_links)} Deep-Link URI handler(s) exposed",
            "Validate and sanitize all incoming Intent URI parameters and prefer verified Android App Links.",
        ))

    return report


def audit_device_package(dm: DeviceManager, package: str) -> PackageAuditReport:
    """Query ``dumpsys package <pkg>`` on the active device and parse its security surface."""
    if not is_valid_package_name(package):
        raise ValueError(f"Invalid Android package name: {package}")
    rc, out = dm.execute_shell(f"dumpsys package {shell_quote(package)}", timeout=20)
    if rc != 0 or not out.strip():
        raise RuntimeError(f"dumpsys package failed for {package} (rc={rc}): {out.strip()}")
    return parse_dumpsys_package(package, out)


def build_component_launch_cmd(comp: ComponentInfo, extra_uri: str = "") -> str:
    """Build a safe ADB shell command to invoke/inspect a component for QA & auditing."""
    quoted_name = shell_quote(comp.name)
    if comp.kind == "Activity":
        if extra_uri.strip():
            return f"am start -n {quoted_name} -a android.intent.action.VIEW -d {shell_quote(extra_uri.strip())}"
        return f"am start -n {quoted_name}"
    if comp.kind == "Service":
        return f"am startservice -n {quoted_name}"
    if comp.kind == "Receiver":
        action = comp.actions[0] if comp.actions else "android.intent.action.MAIN"
        return f"am broadcast -n {quoted_name} -a {shell_quote(action)}"
    if comp.kind == "Provider":
        uri = extra_uri.strip() or (f"content://{comp.authority}/" if comp.authority else f"content://{comp.name.split('/')[0]}/")
        return f"content query --uri {shell_quote(uri)}"
    return f"am start -n {quoted_name}"
