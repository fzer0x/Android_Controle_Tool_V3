"""Pure-Python YARA-compatible static rule engine & Android defensive ruleset.

Supports standard YARA rule syntax for scanning local files, native ELF binaries,
DEX bytecode, and complete APK ZIP archives without requiring native C bindings:
  - ``meta:`` key/value pairs (severity, description, author, category)
  - ``strings:`` text literals (``nocase``, ``wide``, ``ascii``), hex byte sequences
    with ``??`` wildcards (``{ 64 65 78 0a ?? 35 }``), and ``/regex/`` patterns
  - ``condition:`` ``all of them``, ``any of them``, ``N of them``, ``N of ($prefix*)``,
    and boolean expressions (``and``, ``or``, ``not``, parentheses)
"""

from __future__ import annotations

import os
import re
import zipfile
from dataclasses import dataclass, field
from typing import Any


@dataclass
class YaraStringPattern:
    identifier: str  # e.g. "$a"
    kind: str  # "text", "hex", "regex"
    raw_value: str
    compiled: re.Pattern[bytes]


@dataclass
class YaraRule:
    name: str
    meta: dict[str, str] = field(default_factory=dict)
    strings: list[YaraStringPattern] = field(default_factory=list)
    condition: str = "any of them"


@dataclass
class YaraStringHit:
    identifier: str
    offset: int
    matched_preview: str


@dataclass
class YaraMatch:
    rule_name: str
    target: str
    severity: str
    description: str
    category: str
    hits: list[YaraStringHit] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule_name,
            "target": self.target,
            "severity": self.severity,
            "category": self.category,
            "description": self.description,
            "hits": [
                {"id": h.identifier, "offset": h.offset, "preview": h.matched_preview}
                for h in self.hits
            ],
        }


DEFAULT_ANDROID_YARA_RULES = r'''
rule Hardcoded_AWS_Access_Key {
    meta:
        severity = "HIGH"
        category = "Secret Leak"
        description = "Detects hardcoded AWS IAM Access Key IDs (AKIA/ASIA)"
    strings:
        $akia = /AKIA[0-9A-Z]{16}/
        $asia = /ASIA[0-9A-Z]{16}/
    condition:
        any of them
}

rule Hardcoded_Private_Key_PEM {
    meta:
        severity = "CRITICAL"
        category = "Secret Leak"
        description = "Detects embedded RSA, EC, or PKCS8 private keys in app assets or bytecode"
    strings:
        $rsa = "-----BEGIN RSA PRIVATE KEY-----"
        $ec = "-----BEGIN EC PRIVATE KEY-----"
        $priv = "-----BEGIN PRIVATE KEY-----"
        $openssh = "-----BEGIN OPENSSH PRIVATE KEY-----"
    condition:
        any of them
}

rule Hardcoded_Google_Firebase_API_Key {
    meta:
        severity = "MEDIUM"
        category = "Secret Leak"
        description = "Detects Google Cloud / Firebase API keys and open Realtime DB URLs"
    strings:
        $gkey = /AIza[0-9A-Za-z\-_]{35}/
        $fbdb = /https:\/\/[a-z0-9\-]+\.firebaseio\.com/
    condition:
        $gkey and $fbdb
}

rule Hardcoded_Telegram_Bot_Token {
    meta:
        severity = "HIGH"
        category = "C2 / Exfiltration"
        description = "Detects embedded Telegram Bot API token frequently abused for data exfiltration"
    strings:
        $api = "api.telegram.org/bot" nocase
        $tok = /[0-9]{8,11}:AA[0-9A-Za-z_\-]{33}/
    condition:
        $api or $tok
}

rule Dynamic_DEX_Loader_Indicators {
    meta:
        severity = "MEDIUM"
        category = "Dynamic Code Loading"
        description = "Detects dynamic DEX / in-memory bytecode loading APIs"
    strings:
        $dcl = "Ldalvik/system/DexClassLoader;"
        $imdcl = "Ldalvik/system/InMemoryDexClassLoader;"
        $loaddex = "loadDex"
    condition:
        any of them
}

rule Packed_UPX_Native_Binary {
    meta:
        severity = "HIGH"
        category = "Packing / Obfuscation"
        description = "Detects UPX-packed ELF native library"
    strings:
        $elf = { 7F 45 4C 46 }
        $upx0 = "UPX0"
        $upx1 = "UPX1"
        $upx_sig = "UPX!"
    condition:
        $elf and ($upx_sig or ($upx0 and $upx1))
}

rule Embedded_DEX_Magic_Header {
    meta:
        severity = "MEDIUM"
        category = "Suspicious Payload"
        description = "Detects raw Dalvik Executable (DEX 035-041) magic header"
    strings:
        $dex = { 64 65 78 0A 30 ?? ?? 00 }
    condition:
        $dex
}

rule Suspicious_Accessibility_AutoClick_Combo {
    meta:
        severity = "HIGH"
        category = "Behavioral Risk"
        description = "Detects AccessibilityService combined with programmatic click/gesture dispatch"
    strings:
        $acc = "AccessibilityService"
        $glob = "performGlobalAction"
        $gest = "dispatchGesture"
        $click = "ACTION_CLICK"
    condition:
        $acc and 2 of ($glob, $gest, $click)
}
'''.strip()


def _strip_comments(text: str) -> str:
    """Remove // line comments and /* ... */ block comments while preserving string/regex literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    in_regex = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if in_regex:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == "/":
                in_regex = False
            i += 1
            continue

        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        elif ch == "/" and i > 0 and text[i - 1] in ("=", " ", "\t"):
            in_regex = True
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _compile_hex_pattern(hex_body: str) -> re.Pattern[bytes]:
    tokens = hex_body.strip().split()
    parts: list[bytes] = []
    for tok in tokens:
        t = tok.strip()
        if not t:
            continue
        if t == "??":
            parts.append(b".")
        elif len(t) == 2 and all(c in "0123456789abcdefABCDEF?" for c in t):
            if "?" in t:
                parts.append(b".")
            else:
                parts.append(re.escape(bytes([int(t, 16)])))
        else:
            raise ValueError(f"Unsupported hex token in YARA rule: {t!r}")
    return re.compile(b"".join(parts), re.DOTALL)


def _compile_text_pattern(literal: str, modifiers: set[str]) -> re.Pattern[bytes]:
    # Unescape common sequences
    unescaped = (
        literal.replace(r"\\", "\x00BS\x00")
        .replace(r"\n", "\n")
        .replace(r"\r", "\r")
        .replace(r"\t", "\t")
        .replace(r'\"', '"')
        .replace("\x00BS\x00", "\\")
    )
    flags = re.IGNORECASE if "nocase" in modifiers else 0
    raw_ascii = unescaped.encode("utf-8")
    if "wide" in modifiers and "ascii" in modifiers:
        raw_wide = unescaped.encode("utf-16le")
        return re.compile(re.escape(raw_ascii) + b"|" + re.escape(raw_wide), flags)
    if "wide" in modifiers:
        return re.compile(re.escape(unescaped.encode("utf-16le")), flags)
    return re.compile(re.escape(raw_ascii), flags)


def parse_yara_rules(source: str) -> list[YaraRule]:
    """Parse one or more YARA rules from text into compiled YaraRule objects."""
    cleaned = _strip_comments(source)
    rules: list[YaraRule] = []
    rule_header_re = re.compile(r"\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^{]*)?\{", re.MULTILINE)

    pos = 0
    while True:
        m = rule_header_re.search(cleaned, pos)
        if not m:
            break
        name = m.group(1)
        brace_start = m.end() - 1
        depth = 0
        i = brace_start
        in_str = False
        while i < len(cleaned):
            ch = cleaned[i]
            if ch == '"' and (i == 0 or cleaned[i - 1] != "\\"):
                in_str = not in_str
            elif not in_str:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
            i += 1
        if depth != 0:
            raise ValueError(f"Unclosed brace in YARA rule '{name}'")
        body = cleaned[brace_start + 1 : i]
        pos = i + 1
        rules.append(_parse_rule_body(name, body))

    if not rules:
        raise ValueError("No valid YARA rules found in input.")
    return rules


def _parse_rule_body(name: str, body: str) -> YaraRule:
    sec_re = re.compile(r"(?m)^\s*(meta|strings|condition)\s*:")
    matches = list(sec_re.finditer(body))
    sections: dict[str, str] = {}
    for idx, sm in enumerate(matches):
        sec_name = sm.group(1)
        start = sm.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body)
        sections[sec_name] = body[start:end].strip()

    meta: dict[str, str] = {}
    for line in sections.get("meta", "").splitlines():
        mm = re.match(r'\s*([A-Za-z0-9_]+)\s*=\s*"([^"]*)"', line)
        if mm:
            meta[mm.group(1)] = mm.group(2)
        else:
            mm2 = re.match(r"\s*([A-Za-z0-9_]+)\s*=\s*([^\s]+)", line)
            if mm2:
                meta[mm2.group(1)] = mm2.group(2)

    strings: list[YaraStringPattern] = []
    for line in sections.get("strings", "").splitlines():
        line = line.strip()
        if not line:
            continue
        # Text string: $id = "..." [modifiers]
        tm = re.match(r'^(\$[A-Za-z0-9_]+)\s*=\s*"((?:[^"\\]|\\.)*)"(.*)$', line)
        if tm:
            sid, val, mods_str = tm.group(1), tm.group(2), tm.group(3)
            mods = {w.strip().lower() for w in mods_str.split() if w.strip()}
            strings.append(YaraStringPattern(sid, "text", val, _compile_text_pattern(val, mods)))
            continue
        # Hex string: $id = { AA BB ?? CC }
        hm = re.match(r"^(\$[A-Za-z0-9_]+)\s*=\s*\{([^}]+)\}", line)
        if hm:
            sid, hex_body = hm.group(1), hm.group(2)
            strings.append(YaraStringPattern(sid, "hex", hex_body.strip(), _compile_hex_pattern(hex_body)))
            continue
        # Regex string: $id = /pattern/[i]
        rm = re.match(r"^(\$[A-Za-z0-9_]+)\s*=\s*/((?:[^/\\]|\\.)*)/([is]*)(.*)$", line)
        if rm:
            sid, pat, rflags, extra = rm.group(1), rm.group(2), rm.group(3), rm.group(4)
            flags = 0
            if "i" in rflags or "nocase" in extra.lower():
                flags |= re.IGNORECASE
            if "s" in rflags:
                flags |= re.DOTALL
            strings.append(YaraStringPattern(sid, "regex", pat, re.compile(pat.encode("utf-8"), flags)))
            continue

    condition = sections.get("condition", "any of them").strip() or "any of them"
    return YaraRule(name=name, meta=meta, strings=strings, condition=condition)


def _evaluate_condition(condition: str, matched_ids: set[str], all_ids: list[str]) -> bool:
    """Safely evaluate a YARA condition expression without arbitrary code execution."""
    expr = condition.strip()
    if expr == "true":
        return True
    if expr == "false":
        return False

    # Replace quantifiers: "all of them", "any of them", "N of them", "N of ($a, $b)", "N of ($a*)"
    def _eval_quantifier(m: re.Match[str]) -> str:
        quant = m.group(1).lower()
        target = m.group(2).strip()
        if target == "them":
            pool = all_ids
        elif target.startswith("(") and target.endswith(")"):
            inner = target[1:-1]
            pool = []
            for tok in inner.split(","):
                tok = tok.strip()
                if tok.endswith("*"):
                    pref = tok[:-1]
                    pool.extend([sid for sid in all_ids if sid.startswith(pref)])
                elif tok in all_ids:
                    pool.append(tok)
        else:
            pool = all_ids

        hit_cnt = sum(1 for sid in set(pool) if sid in matched_ids)
        if quant == "all":
            ok = len(pool) > 0 and hit_cnt == len(set(pool))
        elif quant == "any":
            ok = hit_cnt >= 1
        else:
            ok = hit_cnt >= int(quant)
        return "True" if ok else "False"

    expr = re.sub(
        r"\b(all|any|\d+)\s+of\s+(them|\([^)]+\))",
        _eval_quantifier,
        expr,
        flags=re.IGNORECASE,
    )

    # Replace individual string identifiers ($foo) with True/False
    expr = re.sub(
        r"\$[A-Za-z0-9_]+",
        lambda m: "True" if m.group(0) in matched_ids else "False",
        expr,
    )

    # Strict whitelist validation before eval: only boolean ops, True/False, parens, whitespace
    tokens = re.findall(r"[A-Za-z0-9_]+|[()]", expr)
    allowed = {"True", "False", "and", "or", "not", "(", ")"}
    if not tokens or any(t not in allowed for t in tokens):
        return bool(matched_ids)

    try:
        return bool(eval(expr, {"__builtins__": {}}, {}))  # noqa: S307 - strictly whitelisted bool AST
    except Exception:
        return bool(matched_ids)


def scan_bytes(data: bytes, rules: list[YaraRule], target_label: str = "buffer") -> list[YaraMatch]:
    """Scan an in-memory bytes buffer against compiled YARA rules."""
    matches: list[YaraMatch] = []
    for rule in rules:
        all_ids = [s.identifier for s in rule.strings]
        matched_ids: set[str] = set()
        hits: list[YaraStringHit] = []
        for pat in rule.strings:
            found_any = False
            for m in pat.compiled.finditer(data):
                found_any = True
                if len(hits) < 12:
                    raw_slice = m.group(0)[:48]
                    try:
                        preview = raw_slice.decode("utf-8")
                        if not preview.isprintable():
                            preview = raw_slice.hex(" ")
                    except UnicodeDecodeError:
                        preview = raw_slice.hex(" ")
                    hits.append(YaraStringHit(pat.identifier, m.start(), preview))
                if len(hits) >= 12:
                    break
            if found_any:
                matched_ids.add(pat.identifier)

        if _evaluate_condition(rule.condition, matched_ids, all_ids):
            matches.append(
                YaraMatch(
                    rule_name=rule.name,
                    target=target_label,
                    severity=rule.meta.get("severity", "MEDIUM").upper(),
                    category=rule.meta.get("category", "YARA Match"),
                    description=rule.meta.get("description", ""),
                    hits=hits,
                )
            )
    return matches


def scan_file_or_apk(path: str, rules: list[YaraRule], max_entry_mb: int = 25) -> list[YaraMatch]:
    """Scan a local file — or if it is an APK/ZIP archive, scan every DEX, SO, XML & asset entry."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    max_bytes = max_entry_mb * 1024 * 1024
    results: list[YaraMatch] = []

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir() or info.file_size == 0 or info.file_size > max_bytes:
                    continue
                low = info.filename.lower()
                # Skip large media/images to keep APK scans blazingly fast
                if low.endswith((".png", ".jpg", ".jpeg", ".webp", ".ogg", ".mp3", ".mp4", ".ttf", ".otf")):
                    continue
                try:
                    blob = zf.read(info.filename)
                except Exception:
                    continue
                results.extend(scan_bytes(blob, rules, target_label=info.filename))
    else:
        with open(path, "rb") as f:
            blob = f.read(max_bytes)
        results.extend(scan_bytes(blob, rules, target_label=os.path.basename(path)))

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    results.sort(key=lambda m: (sev_order.get(m.severity, 9), m.rule_name, m.target))
    return results
