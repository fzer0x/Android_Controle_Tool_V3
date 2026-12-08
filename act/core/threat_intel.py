"""Online Threat Intelligence & Live IOC Enrichment Engine.

Queries multiple Threat Intelligence feeds concurrently for APK hashes,
extracted C2 URLs, suspicious domains, and public IPv4 addresses.

Privacy guarantee:
- NEVER uploads the APK binary or private files.
- Only queries cryptographic hashes (SHA-256) and extracted network IOCs.

Supported providers:
- MalwareBazaar (abuse.ch) — SHA-256 malware lookup (free; optional Auth-Key)
- ThreatFox (abuse.ch)     — SHA-256, IP, Domain, URL C2 IOC lookup (free; optional Auth-Key)
- URLhaus (abuse.ch)       — Malicious URL & Host lookup (free; optional Auth-Key)
- AlienVault OTX           — Hash, IP, Domain pulse intelligence (optional API key)
- VirusTotal v3            — Multi-AV file/domain/IP reputation (requires API key)
- AbuseIPDB v2             — IP abuse confidence & ASN/ISP (requires API key)
- Koodous                  — Android-specific APK reputation & YARA matches (optional token)
- IP-API                   — Lightweight ASN/Org/Country enrichment for suspicious IPs
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlparse

import requests

from act.core.settings import app_settings

_USER_AGENT = "AndroidControlTool-ThreatIntel/2.0"
_CACHE_TTL_SEC = 24 * 3600
_CACHE_LOCK = threading.Lock()

# Shared hosting, CDNs, code hosts, and social platforms that MUST NOT be queried
# by bare domain against ThreatFox/URLhaus (they host millions of benign repos/pages
# alongside occasional abuse, causing massive false positives like ClearFake/Vidar).
_SHARED_PLATFORM_SUFFIXES: tuple[str, ...] = (
    "github.io",
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "gitlab.io",
    "bitbucket.org",
    "codeberg.org",
    "sourceforge.net",
    "t.me",
    "telegram.me",
    "telegram.org",
    "discord.gg",
    "discord.com",
    "discordapp.com",
    "jsdelivr.net",
    "unpkg.com",
    "cloudflare.com",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "appspot.com",
    "amazonaws.com",
    "azurewebsites.net",
    "f-droid.org",
    "mozilla.org",
    "firefox.com",
    "wikipedia.org",
    "wikimedia.org",
    "archive.org",
    "reddit.com",
    "youtube.com",
    "youtu.be",
    "instagram.com",
    "tiktok.com",
    "whatsapp.com",
    "openai.com",
    "anthropic.com",
    "spotify.com",
    "xda-developers.com",
    "bit.ly",
    "tinyurl.com",
    "telegra.ph",
    "steamcommunity.com",
    "medium.com",
    "wordpress.com",
    "blogspot.com",
    "apkmirror.com",
    "aptoide.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "android.com",
    "applovin.com",
    "applvn.com",
    "vungle.com",
    "inmobi.com",
    "pangle.io",
    "pubnative.net",
    "bidmachine.io",
)


def _is_shared_platform_domain(host: str) -> bool:
    h = (host or "").strip().lower().strip(".")
    return any(h == s or h.endswith("." + s) for s in _SHARED_PLATFORM_SUFFIXES)


def _cache_path() -> str:
    return os.path.join(tempfile.gettempdir(), "act_threat_intel_cache.json")


def _load_cache() -> dict[str, dict[str, Any]]:
    with _CACHE_LOCK:
        path = _cache_path()
        if not os.path.isfile(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                now = time.time()
                return {
                    k: v
                    for k, v in data.items()
                    if isinstance(v, dict) and (now - float(v.get("ts", 0))) < _CACHE_TTL_SEC
                }
        except Exception:
            pass
        return {}


def _save_cache(cache: dict[str, dict[str, Any]]) -> None:
    with _CACHE_LOCK:
        path = _cache_path()
        try:
            # Cap cache size to 1000 entries
            if len(cache) > 1000:
                items = sorted(cache.items(), key=lambda kv: float(kv[1].get("ts", 0)), reverse=True)[:800]
                cache = dict(items)
            with open(path, "w", encoding="utf-8") as f:
                json.dump(cache, f)
        except Exception:
            pass


def clear_ti_cache() -> None:
    """Clear the local Threat Intelligence lookup cache."""
    with _CACHE_LOCK:
        path = _cache_path()
        if os.path.isfile(path):
            try:
                os.remove(path)
            except OSError:
                pass


@dataclass
class ThreatIntelHit:
    provider: str
    ioc_type: str       # sha256, url, domain, ip
    indicator: str
    verdict: str        # MALICIOUS, SUSPICIOUS, CLEAN, UNKNOWN, ERROR, NO_KEY
    score_impact: int = 0
    detections: str = ""
    malware_family: str = ""
    tags: list[str] = field(default_factory=list)
    summary: str = ""
    reference_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "ioc_type": self.ioc_type,
            "indicator": self.indicator,
            "verdict": self.verdict,
            "score_impact": self.score_impact,
            "detections": self.detections,
            "malware_family": self.malware_family,
            "tags": self.tags,
            "summary": self.summary,
            "reference_url": self.reference_url,
        }


@dataclass
class ThreatIntelSummary:
    enabled: bool = False
    queried_at: str = ""
    providers_used: list[str] = field(default_factory=list)
    providers_skipped: list[str] = field(default_factory=list)
    hits: list[ThreatIntelHit] = field(default_factory=list)
    ip_enrichment: dict[str, dict[str, str]] = field(default_factory=dict)
    malicious_count: int = 0
    suspicious_count: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "queried_at": self.queried_at,
            "providers_used": self.providers_used,
            "providers_skipped": self.providers_skipped,
            "malicious_count": self.malicious_count,
            "suspicious_count": self.suspicious_count,
            "hits": [h.to_dict() for h in self.hits],
            "ip_enrichment": self.ip_enrichment,
            "errors": self.errors,
        }


def get_ti_api_keys() -> dict[str, str]:
    """Read configured Threat Intelligence API keys from app_settings."""
    return {
        "virustotal": str(app_settings.get("ti_virustotal_key", "") or "").strip(),
        "abusech": str(app_settings.get("ti_abusech_key", "") or "").strip(),
        "abuseipdb": str(app_settings.get("ti_abuseipdb_key", "") or "").strip(),
        "otx": str(app_settings.get("ti_otx_key", "") or "").strip(),
        "koodous": str(app_settings.get("ti_koodous_key", "") or "").strip(),
    }


def _session() -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": _USER_AGENT})
    return s


# ---------------------------------------------------------------------------
# Provider Query Functions
# ---------------------------------------------------------------------------

def _query_malwarebazaar(sha256: str, auth_key: str, timeout: int = 8) -> ThreatIntelHit:
    ref = f"https://bazaar.abuse.ch/sample/{sha256}/"
    headers = {"Auth-Key": auth_key} if auth_key else {}
    try:
        r = _session().post(
            "https://mb-api.abuse.ch/api/v1/",
            data={"query": "get_info", "hash": sha256},
            headers=headers,
            timeout=timeout,
        )
        if r.status_code == 401:
            return ThreatIntelHit(
                "MalwareBazaar", "sha256", sha256, "NO_KEY",
                summary="Requires free abuse.ch Auth-Key (configure in Settings / TI API Keys).",
                reference_url=ref,
            )
        r.raise_for_status()
        data = r.json()
        qstatus = data.get("query_status", "")
        if qstatus == "ok" and data.get("data"):
            sample = data["data"][0]
            sig = str(sample.get("signature") or "Unknown Malware")
            tags = [str(t) for t in (sample.get("tags") or [])][:8]
            first_seen = sample.get("first_seen", "?")
            delivery = sample.get("delivery_method") or ""
            summary = f"Known malware sample! Family: {sig} | First seen: {first_seen}"
            if delivery:
                summary += f" | Delivery: {delivery}"
            return ThreatIntelHit(
                "MalwareBazaar", "sha256", sha256, "MALICIOUS",
                score_impact=45,
                detections="Confirmed Match",
                malware_family=sig,
                tags=tags,
                summary=summary,
                reference_url=ref,
            )
        if qstatus == "hash_not_found":
            return ThreatIntelHit(
                "MalwareBazaar", "sha256", sha256, "CLEAN",
                detections="0 matches",
                summary="Hash not present in MalwareBazaar database.",
                reference_url=ref,
            )
        return ThreatIntelHit(
            "MalwareBazaar", "sha256", sha256, "UNKNOWN",
            summary=f"Query status: {qstatus}",
            reference_url=ref,
        )
    except Exception as exc:
        return ThreatIntelHit("MalwareBazaar", "sha256", sha256, "ERROR", summary=str(exc), reference_url=ref)


def _query_threatfox(ioc: str, ioc_type: str, auth_key: str, timeout: int = 8) -> ThreatIntelHit:
    ref = f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{quote(ioc)}"
    headers = {"Auth-Key": auth_key} if auth_key else {}
    try:
        r = _session().post(
            "https://threatfox-api.abuse.ch/api/v1/",
            json={"query": "search_ioc", "search_term": ioc},
            headers=headers,
            timeout=timeout,
        )
        if r.status_code == 401:
            return ThreatIntelHit(
                "ThreatFox", ioc_type, ioc, "NO_KEY",
                summary="Requires free abuse.ch Auth-Key.",
                reference_url=ref,
            )
        r.raise_for_status()
        data = r.json()
        qstatus = data.get("query_status", "")
        if qstatus == "ok" and data.get("data"):
            hit = data["data"][0]
            family = str(hit.get("malware_printable") or hit.get("malware") or "Unknown")
            ttype = str(hit.get("threat_type") or "")
            conf = int(hit.get("confidence_level") or 0)
            tags = [str(t) for t in (hit.get("tags") or [])][:6]
            return ThreatIntelHit(
                "ThreatFox", ioc_type, ioc, "MALICIOUS",
                score_impact=30 if conf >= 75 else 20,
                detections=f"Confidence {conf}%",
                malware_family=family,
                tags=tags,
                summary=f"Active ThreatFox IOC ({ttype}) — Family: {family} (confidence {conf}%)",
                reference_url=ref,
            )
        if qstatus == "no_result":
            return ThreatIntelHit(
                "ThreatFox", ioc_type, ioc, "CLEAN",
                detections="0 matches",
                summary="No matching C2 IOC in ThreatFox.",
                reference_url=ref,
            )
        return ThreatIntelHit("ThreatFox", ioc_type, ioc, "UNKNOWN", summary=f"Status: {qstatus}", reference_url=ref)
    except Exception as exc:
        return ThreatIntelHit("ThreatFox", ioc_type, ioc, "ERROR", summary=str(exc), reference_url=ref)


def _query_urlhaus(indicator: str, ioc_type: str, auth_key: str, timeout: int = 8) -> ThreatIntelHit:
    headers = {"Auth-Key": auth_key} if auth_key else {}
    is_url = ioc_type == "url"
    endpoint = "https://urlhaus-api.abuse.ch/v1/url/" if is_url else "https://urlhaus-api.abuse.ch/v1/host/"
    payload = {"url": indicator} if is_url else {"host": indicator}
    ref = f"https://urlhaus.abuse.ch/browse.php?search={quote(indicator)}"
    try:
        r = _session().post(endpoint, data=payload, headers=headers, timeout=timeout)
        if r.status_code == 401:
            return ThreatIntelHit(
                "URLhaus", ioc_type, indicator, "NO_KEY",
                summary="Requires free abuse.ch Auth-Key.",
                reference_url=ref,
            )
        r.raise_for_status()
        data = r.json()
        qstatus = data.get("query_status", "")
        if qstatus == "ok":
            if is_url:
                threat = str(data.get("threat") or "malware_download")
                status = str(data.get("url_status") or "?")
                tags = [str(t) for t in (data.get("tags") or [])][:6]
                return ThreatIntelHit(
                    "URLhaus", ioc_type, indicator, "MALICIOUS",
                    score_impact=30,
                    detections=f"Status: {status}",
                    malware_family=threat,
                    tags=tags,
                    summary=f"Listed in URLhaus ({threat}, {status})",
                    reference_url=str(data.get("urlhaus_reference") or ref),
                )
            url_count = int(data.get("url_count") or 0)
            if url_count > 0:
                urls = data.get("urls") or []
                tags_set: set[str] = set()
                for u in urls[:5]:
                    for t in (u.get("tags") or []):
                        tags_set.add(str(t))
                return ThreatIntelHit(
                    "URLhaus", ioc_type, indicator, "MALICIOUS",
                    score_impact=25,
                    detections=f"{url_count} malicious URL(s)",
                    malware_family="Malware Host",
                    tags=sorted(tags_set)[:6],
                    summary=f"Host has {url_count} malware distribution URL(s) in URLhaus.",
                    reference_url=str(data.get("urlhaus_reference") or ref),
                )
        if qstatus == "no_results":
            return ThreatIntelHit(
                "URLhaus", ioc_type, indicator, "CLEAN",
                detections="0 matches",
                summary="Not listed in URLhaus.",
                reference_url=ref,
            )
        return ThreatIntelHit("URLhaus", ioc_type, indicator, "UNKNOWN", summary=f"Status: {qstatus}", reference_url=ref)
    except Exception as exc:
        return ThreatIntelHit("URLhaus", ioc_type, indicator, "ERROR", summary=str(exc), reference_url=ref)


def _query_virustotal(indicator: str, ioc_type: str, api_key: str, timeout: int = 10) -> ThreatIntelHit:
    if ioc_type == "sha256":
        url = f"https://www.virustotal.com/api/v3/files/{indicator}"
        ref = f"https://www.virustotal.com/gui/file/{indicator}"
    elif ioc_type == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{indicator}"
        ref = f"https://www.virustotal.com/gui/domain/{indicator}"
    else:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}"
        ref = f"https://www.virustotal.com/gui/ip-address/{indicator}"

    try:
        r = _session().get(url, headers={"x-apikey": api_key}, timeout=timeout)
        if r.status_code == 404:
            return ThreatIntelHit(
                "VirusTotal", ioc_type, indicator, "UNKNOWN",
                detections="Not in VT",
                summary="Indicator not previously seen by VirusTotal.",
                reference_url=ref,
            )
        if r.status_code == 429:
            return ThreatIntelHit(
                "VirusTotal", ioc_type, indicator, "ERROR",
                summary="Rate limit exceeded (429).",
                reference_url=ref,
            )
        r.raise_for_status()
        attrs = r.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats") or {}
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values()) or 1

        family = ""
        ptc = attrs.get("popular_threat_classification") or {}
        if isinstance(ptc, dict):
            family = str(ptc.get("suggested_threat_label") or "")
        tags = [str(t) for t in (attrs.get("tags") or [])][:6]

        if mal >= 3:
            impact = 50 if (ioc_type == "sha256" and mal >= 8) else (35 if ioc_type == "sha256" else 25)
            return ThreatIntelHit(
                "VirusTotal", ioc_type, indicator, "MALICIOUS",
                score_impact=impact,
                detections=f"{mal}/{total} malicious",
                malware_family=family or "Malicious",
                tags=tags,
                summary=f"VirusTotal: {mal}/{total} engines flagged malicious ({susp} suspicious)"
                + (f" — {family}" if family else ""),
                reference_url=ref,
            )
        if mal >= 1 or susp >= 2:
            return ThreatIntelHit(
                "VirusTotal", ioc_type, indicator, "SUSPICIOUS",
                score_impact=12,
                detections=f"{mal} mal / {susp} susp ({total} total)",
                malware_family=family,
                tags=tags,
                summary=f"VirusTotal: {mal} malicious, {susp} suspicious out of {total} engines.",
                reference_url=ref,
            )
        return ThreatIntelHit(
            "VirusTotal", ioc_type, indicator, "CLEAN",
            detections=f"0/{total}",
            tags=tags,
            summary=f"VirusTotal: 0/{total} engines flagged.",
            reference_url=ref,
        )
    except Exception as exc:
        return ThreatIntelHit("VirusTotal", ioc_type, indicator, "ERROR", summary=str(exc), reference_url=ref)


def _query_abuseipdb(ip: str, api_key: str, timeout: int = 8) -> ThreatIntelHit:
    ref = f"https://www.abuseipdb.com/check/{ip}"
    try:
        r = _session().get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": "90"},
            timeout=timeout,
        )
        r.raise_for_status()
        d = r.json().get("data", {})
        score = int(d.get("abuseConfidenceScore") or 0)
        reports = int(d.get("totalReports") or 0)
        isp = str(d.get("isp") or "")
        cc = str(d.get("countryCode") or "")
        if score >= 75:
            return ThreatIntelHit(
                "AbuseIPDB", "ip", ip, "MALICIOUS",
                score_impact=22,
                detections=f"Confidence {score}% ({reports} reports)",
                tags=[cc, isp] if cc else [],
                summary=f"High abuse confidence ({score}%, {reports} reports) | {cc} {isp}",
                reference_url=ref,
            )
        if score >= 25:
            return ThreatIntelHit(
                "AbuseIPDB", "ip", ip, "SUSPICIOUS",
                score_impact=10,
                detections=f"Confidence {score}% ({reports} reports)",
                tags=[cc, isp] if cc else [],
                summary=f"Moderate abuse confidence ({score}%, {reports} reports) | {cc} {isp}",
                reference_url=ref,
            )
        return ThreatIntelHit(
            "AbuseIPDB", "ip", ip, "CLEAN",
            detections=f"{score}% ({reports} reports)",
            summary=f"Clean in AbuseIPDB ({cc} {isp}).",
            reference_url=ref,
        )
    except Exception as exc:
        return ThreatIntelHit("AbuseIPDB", "ip", ip, "ERROR", summary=str(exc), reference_url=ref)


def _query_otx(indicator: str, ioc_type: str, api_key: str, timeout: int = 8) -> ThreatIntelHit:
    section_map = {"sha256": "file", "domain": "domain", "ip": "IPv4"}
    sec = section_map.get(ioc_type, "file")
    url = f"https://otx.alienvault.com/api/v1/indicators/{sec}/{indicator}/general"
    ref = f"https://otx.alienvault.com/indicator/{sec}/{indicator}"
    headers = {"X-OTX-API-KEY": api_key} if api_key else {}
    try:
        r = _session().get(url, headers=headers, timeout=timeout)
        if r.status_code in (401, 403):
            return ThreatIntelHit(
                "AlienVault OTX", ioc_type, indicator, "NO_KEY",
                summary="OTX API key required for this endpoint.",
                reference_url=ref,
            )
        if r.status_code == 404:
            return ThreatIntelHit(
                "AlienVault OTX", ioc_type, indicator, "CLEAN",
                detections="0 pulses",
                summary="Not found in AlienVault OTX.",
                reference_url=ref,
            )
        r.raise_for_status()
        data = r.json()
        pinfo = data.get("pulse_info") or {}
        count = int(pinfo.get("count") or 0)
        pulses = pinfo.get("pulses") or []
        tags: list[str] = []
        for p in pulses[:4]:
            for t in (p.get("tags") or [])[:3]:
                if str(t) not in tags:
                    tags.append(str(t))
        if count >= 3:
            return ThreatIntelHit(
                "AlienVault OTX", ioc_type, indicator, "MALICIOUS",
                score_impact=25 if ioc_type == "sha256" else 15,
                detections=f"{count} OTX pulse(s)",
                malware_family=str(pulses[0].get("name", ""))[:50] if pulses else "",
                tags=tags[:6],
                summary=f"Referenced in {count} AlienVault OTX threat pulse(s).",
                reference_url=ref,
            )
        if count >= 1:
            return ThreatIntelHit(
                "AlienVault OTX", ioc_type, indicator, "SUSPICIOUS",
                score_impact=8,
                detections=f"{count} OTX pulse(s)",
                tags=tags[:6],
                summary=f"Mentioned in {count} OTX pulse(s).",
                reference_url=ref,
            )
        return ThreatIntelHit(
            "AlienVault OTX", ioc_type, indicator, "CLEAN",
            detections="0 pulses",
            summary="No threat pulses in AlienVault OTX.",
            reference_url=ref,
        )
    except Exception as exc:
        return ThreatIntelHit("AlienVault OTX", ioc_type, indicator, "ERROR", summary=str(exc), reference_url=ref)


def _query_koodous(sha256: str, token: str, timeout: int = 8) -> ThreatIntelHit:
    ref = f"https://koodous.com/apks/{sha256}"
    headers = {"Authorization": f"Token {token}"} if token else {}
    try:
        r = _session().get(f"https://api.koodous.com/apks/{sha256}", headers=headers, timeout=timeout)
        if r.status_code == 404:
            return ThreatIntelHit(
                "Koodous", "sha256", sha256, "UNKNOWN",
                detections="Not indexed",
                summary="APK SHA-256 not found in Koodous.",
                reference_url=ref,
            )
        if r.status_code in (401, 403):
            return ThreatIntelHit(
                "Koodous", "sha256", sha256, "NO_KEY",
                summary="Koodous API token required.",
                reference_url=ref,
            )
        r.raise_for_status()
        d = r.json()
        detected = bool(d.get("detected"))
        rating = int(d.get("rating") or 0)
        corrupted = bool(d.get("corrupted"))
        tags = [str(t) for t in (d.get("tags") or [])][:6]
        if detected or rating <= -2:
            return ThreatIntelHit(
                "Koodous", "sha256", sha256, "MALICIOUS",
                score_impact=35,
                detections=f"Detected={detected}, Rating={rating}",
                malware_family="Koodous YARA Match",
                tags=tags,
                summary=f"Flagged on Koodous Android Malware Platform (detected={detected}, rating={rating}).",
                reference_url=ref,
            )
        return ThreatIntelHit(
            "Koodous", "sha256", sha256, "CLEAN",
            detections=f"Rating={rating}" + (" (corrupted)" if corrupted else ""),
            tags=tags,
            summary=f"Indexed in Koodous without malware detection (rating={rating}).",
            reference_url=ref,
        )
    except Exception as exc:
        return ThreatIntelHit("Koodous", "sha256", sha256, "ERROR", summary=str(exc), reference_url=ref)


def _enrich_ip_asn(ip: str, timeout: int = 5) -> tuple[str, dict[str, str]]:
    try:
        r = _session().get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,countryCode,org,as,isp"},
            timeout=timeout,
        )
        if r.status_code == 200:
            d = r.json()
            if d.get("status") == "success":
                return ip, {
                    "country": str(d.get("countryCode") or "?"),
                    "asn": str(d.get("as") or ""),
                    "org": str(d.get("org") or d.get("isp") or ""),
                }
    except Exception:
        pass
    return ip, {}


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def run_online_ioc_lookup(
    sha256: str,
    c2_urls: list[str] | None = None,
    raw_ip_urls: list[str] | None = None,
    domains: list[str] | None = None,
    ips: list[str] | None = None,
    extra_hashes: list[str] | None = None,
    api_keys: dict[str, str] | None = None,
    use_cache: bool = True,
    max_workers: int = 8,
) -> ThreatIntelSummary:
    """Concurrently enrich APK hash and top suspicious IOCs against online TI feeds."""
    from datetime import datetime, timezone

    keys = api_keys if api_keys is not None else get_ti_api_keys()
    cache = _load_cache() if use_cache else {}

    summary = ThreatIntelSummary(
        enabled=True,
        queried_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )

    vt_key = keys.get("virustotal", "")
    ab_key = keys.get("abusech", "")
    aip_key = keys.get("abuseipdb", "")
    otx_key = keys.get("otx", "")
    koodous_key = keys.get("koodous", "")

    providers_used: set[str] = {"MalwareBazaar", "ThreatFox", "URLhaus", "AlienVault OTX", "IP-API"}
    if vt_key:
        providers_used.add("VirusTotal")
    else:
        summary.providers_skipped.append("VirusTotal (no API key)")
    if aip_key:
        providers_used.add("AbuseIPDB")
    else:
        summary.providers_skipped.append("AbuseIPDB (no API key)")
    if koodous_key:
        providers_used.add("Koodous")
    else:
        summary.providers_skipped.append("Koodous (no API token)")

    summary.providers_used = sorted(providers_used)

    # Deduplicate and cap IOCs to stay respectful of public API rate limits
    target_urls: list[str] = []
    for u in list(raw_ip_urls or []) + list(c2_urls or []):
        # Strip prefix labels like "Dynamic DNS / Onion URL: https://..."
        if "http://" in u or "https://" in u:
            idx = u.find("http")
            clean_u = u[idx:].strip()
            if clean_u and clean_u not in target_urls and ".onion" not in clean_u:
                target_urls.append(clean_u)
    target_urls = target_urls[:5]

    target_domains: list[str] = []
    for d in list(domains or []):
        d_clean = d.strip().lower()
        if (
            d_clean
            and d_clean not in target_domains
            and not d_clean.endswith(".onion")
            and not _is_shared_platform_domain(d_clean)
        ):
            target_domains.append(d_clean)
    target_domains = target_domains[:5]

    target_ips: list[str] = []
    for u in target_urls:
        host = urlparse(u).hostname or ""
        if host and all(part.isdigit() for part in host.split(".")) and host not in target_ips:
            target_ips.append(host)
    for ip in list(ips or []):
        ip_clean = ip.strip()
        if ip_clean and ip_clean not in target_ips:
            target_ips.append(ip_clean)
    target_ips = target_ips[:5]

    target_hashes: list[str] = [sha256] if sha256 else []
    for h in list(extra_hashes or [])[:2]:
        if h and h not in target_hashes:
            target_hashes.append(h)

    tasks: list[tuple[str, Any]] = []  # (cache_key, callable)

    for h in target_hashes:
        tasks.append((f"mb:{h}", lambda h=h: _query_malwarebazaar(h, ab_key)))
        tasks.append((f"tf:sha256:{h}", lambda h=h: _query_threatfox(h, "sha256", ab_key)))
        tasks.append((f"otx:sha256:{h}", lambda h=h: _query_otx(h, "sha256", otx_key)))
        if vt_key:
            tasks.append((f"vt:sha256:{h}", lambda h=h: _query_virustotal(h, "sha256", vt_key)))
        if koodous_key and h == sha256:
            tasks.append((f"koodous:{h}", lambda h=h: _query_koodous(h, koodous_key)))

    for u in target_urls:
        tasks.append((f"uh:url:{u}", lambda u=u: _query_urlhaus(u, "url", ab_key)))
        tasks.append((f"tf:url:{u}", lambda u=u: _query_threatfox(u, "url", ab_key)))

    for d in target_domains:
        tasks.append((f"uh:host:{d}", lambda d=d: _query_urlhaus(d, "domain", ab_key)))
        tasks.append((f"tf:domain:{d}", lambda d=d: _query_threatfox(d, "domain", ab_key)))
        if vt_key:
            tasks.append((f"vt:domain:{d}", lambda d=d: _query_virustotal(d, "domain", vt_key)))

    for ip in target_ips:
        tasks.append((f"tf:ip:{ip}", lambda ip=ip: _query_threatfox(ip, "ip", ab_key)))
        if aip_key:
            tasks.append((f"aip:{ip}", lambda ip=ip: _query_abuseipdb(ip, aip_key)))
        if vt_key:
            tasks.append((f"vt:ip:{ip}", lambda ip=ip: _query_virustotal(ip, "ip", vt_key)))

    hits: list[ThreatIntelHit] = []
    uncached_tasks: list[tuple[str, Any]] = []

    for ckey, fn in tasks:
        if use_cache and ckey in cache:
            raw = cache[ckey].get("hit")
            if isinstance(raw, dict):
                try:
                    hits.append(ThreatIntelHit(**raw))
                    continue
                except TypeError:
                    pass
        uncached_tasks.append((ckey, fn))

    cache_dirty = False
    if uncached_tasks or target_ips:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            fut_map = {pool.submit(fn): ckey for ckey, fn in uncached_tasks}
            ip_futs = {pool.submit(_enrich_ip_asn, ip): ip for ip in target_ips}

            for fut in as_completed(fut_map):
                ckey = fut_map[fut]
                try:
                    hit: ThreatIntelHit = fut.result()
                    hits.append(hit)
                    if use_cache and hit.verdict not in ("ERROR", "NO_KEY"):
                        cache[ckey] = {"ts": time.time(), "hit": hit.to_dict()}
                        cache_dirty = True
                    elif hit.verdict == "ERROR":
                        summary.errors.append(f"{hit.provider} ({hit.indicator[:24]}): {hit.summary}")
                except Exception as exc:
                    summary.errors.append(str(exc))

            for fut in as_completed(ip_futs):
                try:
                    ip_addr, info = fut.result()
                    if info:
                        summary.ip_enrichment[ip_addr] = info
                except Exception:
                    pass

    if cache_dirty and use_cache:
        _save_cache(cache)

    # Sort hits: MALICIOUS first, then SUSPICIOUS, then CLEAN, then UNKNOWN/NO_KEY/ERROR
    order = {"MALICIOUS": 0, "SUSPICIOUS": 1, "CLEAN": 2, "UNKNOWN": 3, "NO_KEY": 4, "ERROR": 5}
    hits.sort(key=lambda h: (order.get(h.verdict, 9), -h.score_impact, h.provider, h.indicator))

    summary.hits = hits
    summary.malicious_count = sum(1 for h in hits if h.verdict == "MALICIOUS")
    summary.suspicious_count = sum(1 for h in hits if h.verdict == "SUSPICIOUS")
    return summary
