"""Fast pure-Python DEX structural parser for App-vs-SDK class attribution and API call-sites.

Parses DEX string_ids, type_ids, method_ids, and class_defs directly using struct/ULEB128
(typically < 80ms even on 15,000+ class APKs), skips known third-party SDK packages, and
scans only App-owned class bytecode for invoke-* references to sensitive Android APIs.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

# Known benign SDK package prefixes excluded from App-code API attribution
SDK_CLASS_PREFIXES: tuple[str, ...] = (
    "Landroid/",
    "Landroidx/",
    "Lcom/google/",
    "Lcom/android/",
    "Lkotlin/",
    "Lkotlinx/",
    "Ljava/",
    "Ljavax/",
    "Ldalvik/",
    "Lokhttp3/",
    "Lokio/",
    "Lretrofit2/",
    "Lio/flutter/",
    "Lcom/facebook/",
    "Lcom/unity3d/",
    "Lcom/epicgames/",
    "Lcom/onesignal/",
    "Lcom/adjust/",
    "Lcom/appsflyer/",
    "Lcom/bumptech/",
    "Lio/sentry/",
    "Lorg/apache/",
    "Lorg/json/",
    "Lorg/jetbrains/",
    "Lcom/squareup/",
    "Lio/reactivex/",
    "Lcom/ironsource/",
    "Lcom/applovin/",
    "Lcom/vungle/",
    "Lcom/chartboost/",
    "Lcom/bytedance/sdk/",
    "Lcom/yandex/metrica/",
    "Lcom/mixpanel/",
    "Lio/bidmachine/",
    "Lnet/pubnative/",
    "Lcom/inmobi/",
    "Lcom/apm/insight/",
    "Lorg/fmod/",
    "Lcom/moloco/",
    "Lcom/fyber/",
)

# Sensitive API targets: (class_prefix_or_exact, method_name) -> signal_key
SENSITIVE_API_CALLS: dict[tuple[str, str], str] = {
    ("Ldalvik/system/DexClassLoader;", "<init>"): "dex_class_loader",
    ("Ldalvik/system/InMemoryDexClassLoader;", "<init>"): "dex_class_loader",
    ("Ldalvik/system/DexFile;", "loadDex"): "dex_file",
    ("Landroid/telephony/SmsManager;", "sendTextMessage"): "sms_send",
    ("Landroid/telephony/SmsManager;", "sendMultipartTextMessage"): "sms_send",
    ("Landroid/telephony/SmsManager;", "sendDataMessage"): "sms_send",
    ("Landroid/content/BroadcastReceiver;", "abortBroadcast"): "abort_broadcast",
    ("Landroid/accessibilityservice/AccessibilityService;", "performGlobalAction"): "accessibility_global",
    ("Landroid/accessibilityservice/AccessibilityService;", "dispatchGesture"): "accessibility_gesture",
    ("Landroid/view/accessibility/AccessibilityNodeInfo;", "performAction"): "accessibility_click",
    ("Landroid/app/admin/DevicePolicyManager;", "lockNow"): "device_admin_lock",
    ("Landroid/app/admin/DevicePolicyManager;", "resetPassword"): "device_admin_lock",
    ("Landroid/app/admin/DevicePolicyManager;", "wipeData"): "device_admin_lock",
    ("Landroid/content/pm/PackageManager;", "setComponentEnabledSetting"): "hide_icon",
    ("Landroid/media/projection/MediaProjectionManager;", "getMediaProjection"): "screen_capture_api",
    ("Landroid/media/projection/MediaProjectionManager;", "createScreenCaptureIntent"): "screen_capture_api",
    ("Landroid/media/projection/MediaProjection;", "createVirtualDisplay"): "virtual_display",
    ("Landroid/media/MediaRecorder;", "start"): "media_recorder",
    ("Landroid/media/AudioRecord;", "startRecording"): "media_recorder",
    ("Landroid/webkit/WebView;", "addJavascriptInterface"): "webview_js",
    ("Ljava/lang/Runtime;", "exec"): "runtime_exec",
    ("Ljava/lang/ProcessBuilder;", "start"): "runtime_exec",
    ("Landroid/content/ClipboardManager;", "setPrimaryClip"): "clipboard_rw",
    ("Landroid/content/ClipboardManager;", "getPrimaryClip"): "clipboard_rw",
    ("Landroid/net/VpnService$Builder;", "establish"): "vpn_builder",
    ("Landroid/os/Debug;", "isDebuggerConnected"): "anti_debug_java",
}


@dataclass
class DexAppAnalysis:
    total_classes: int = 0
    app_classes: int = 0
    sdk_classes: int = 0
    app_signals: set[str] = field(default_factory=set)
    # signal_key -> list of "com.pkg.ClassName -> TargetClass.method"
    call_sites: dict[str, list[str]] = field(default_factory=dict)


def _read_uleb128(blob: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    n = len(blob)
    while pos < n:
        b = blob[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return result, pos


def _read_mutf8_string(blob: bytes, str_data_off: int) -> str:
    if str_data_off <= 0 or str_data_off >= len(blob):
        return ""
    _, pos = _read_uleb128(blob, str_data_off)
    end = blob.find(b"\x00", pos, min(len(blob), pos + 256))
    if end == -1:
        end = min(len(blob), pos + 256)
    return blob[pos:end].decode("utf-8", errors="ignore")


def _pretty_class(desc: str) -> str:
    if desc.startswith("L") and desc.endswith(";"):
        return desc[1:-1].replace("/", ".")
    return desc


def analyze_dex_app_calls(blob: bytes, max_app_classes: int = 2500) -> DexAppAnalysis:
    """Inspect a DEX binary to attribute sensitive API invocations strictly to App-owned classes."""
    res = DexAppAnalysis()
    if len(blob) < 112 or not blob.startswith(b"dex\n"):
        return res

    try:
        (
            str_size, str_off,
            type_size, type_off,
            _proto_size, _proto_off,
            _field_size, _field_off,
            meth_size, meth_off,
            cls_size, cls_off,
        ) = struct.unpack_from("<IIIIIIIIIIII", blob, 56)
    except struct.error:
        return res

    n = len(blob)
    if str_off + str_size * 4 > n or type_off + type_size * 4 > n or meth_off + meth_size * 8 > n or cls_off + cls_size * 32 > n:
        return res

    res.total_classes = cls_size

    # Lazy string cache (only decode strings we actually need)
    str_cache: dict[int, str] = {}

    def get_str(idx: int) -> str:
        if idx in str_cache:
            return str_cache[idx]
        if idx >= str_size:
            return ""
        data_off = struct.unpack_from("<I", blob, str_off + idx * 4)[0]
        s = _read_mutf8_string(blob, data_off)
        str_cache[idx] = s
        return s

    def get_type(idx: int) -> str:
        if idx >= type_size:
            return ""
        s_idx = struct.unpack_from("<I", blob, type_off + idx * 4)[0]
        return get_str(s_idx)

    # Pre-index only the method_ids that match our SENSITIVE_API_CALLS table!
    # This makes the bytecode scan O(1) lookup per invoke instruction.
    target_method_ids: dict[int, tuple[str, str]] = {}  # meth_idx -> (signal_key, pretty_target)
    # First find type_ids that appear in SENSITIVE_API_CALLS
    wanted_classes = {cls for cls, _ in SENSITIVE_API_CALLS}
    wanted_type_ids: dict[int, str] = {}
    for t_idx in range(type_size):
        t_name = get_type(t_idx)
        if t_name in wanted_classes:
            wanted_type_ids[t_idx] = t_name

    if wanted_type_ids:
        for m_idx in range(meth_size):
            c_idx, _p_idx, name_idx = struct.unpack_from("<HHI", blob, meth_off + m_idx * 8)
            c_name = wanted_type_ids.get(c_idx)
            if c_name is None:
                continue
            m_name = get_str(name_idx)
            sig_key = SENSITIVE_API_CALLS.get((c_name, m_name))
            if sig_key:
                target_method_ids[m_idx] = (sig_key, f"{_pretty_class(c_name)}.{m_name}()")

    # Walk class_defs: separate SDK vs App classes, scan bytecode of App classes only
    scanned_app = 0
    for c_i in range(cls_size):
        base = cls_off + c_i * 32
        cls_type_idx = struct.unpack_from("<I", blob, base)[0]
        class_data_off = struct.unpack_from("<I", blob, base + 24)[0]
        cls_desc = get_type(cls_type_idx)
        if not cls_desc:
            continue

        if any(cls_desc.startswith(pref) for pref in SDK_CLASS_PREFIXES):
            res.sdk_classes += 1
            continue

        res.app_classes += 1
        if not target_method_ids or class_data_off == 0 or class_data_off >= n or scanned_app >= max_app_classes:
            continue
        scanned_app += 1

        # Parse class_data_item (4 ULEB128 counts, then fields, then direct & virtual methods)
        pos = class_data_off
        sf_cnt, pos = _read_uleb128(blob, pos)
        if_cnt, pos = _read_uleb128(blob, pos)
        dm_cnt, pos = _read_uleb128(blob, pos)
        vm_cnt, pos = _read_uleb128(blob, pos)

        # Skip static & instance fields (2 ULEB128 each)
        for _ in range(sf_cnt + if_cnt):
            _, pos = _read_uleb128(blob, pos)
            _, pos = _read_uleb128(blob, pos)

        pretty_cls = _pretty_class(cls_desc)
        # Inspect direct & virtual methods (3 ULEB128 each: method_idx_diff, access_flags, code_off)
        for _ in range(dm_cnt + vm_cnt):
            _, pos = _read_uleb128(blob, pos)
            _, pos = _read_uleb128(blob, pos)
            code_off, pos = _read_uleb128(blob, pos)
            if code_off == 0 or code_off + 16 > n:
                continue
            insns_size = struct.unpack_from("<I", blob, code_off + 12)[0]
            insns_start = code_off + 16
            insns_end = insns_start + insns_size * 2
            if insns_end > n or insns_size > 20000:
                continue

            # Scan 16-bit code units for invoke-* opcodes (0x6E..0x72, 0x74..0x78)
            # In Dalvik 35c/3rc format, invoke instructions are 3 code units (6 bytes):
            # unit 0: low byte = opcode; unit 1: 16-bit method_id index.
            ip = insns_start
            while ip + 4 <= insns_end:
                op = blob[ip]
                if (0x6E <= op <= 0x72) or (0x74 <= op <= 0x78):
                    called_mid = struct.unpack_from("<H", blob, ip + 2)[0]
                    hit = target_method_ids.get(called_mid)
                    if hit is not None:
                        sig_key, target_desc = hit
                        res.app_signals.add(sig_key)
                        sites = res.call_sites.setdefault(sig_key, [])
                        entry = f"{pretty_cls} -> {target_desc}"
                        if entry not in sites and len(sites) < 12:
                            sites.append(entry)
                    ip += 6
                else:
                    ip += 2

    return res
