"""Curated Frida Diagnostic & Instrumentation Script Library + Dynamic Hook Generator."""

from __future__ import annotations

FRIDA_SCRIPTS: dict[str, str] = {
    "Universal SSL Pinning Bypass": """Java.perform(function () {
    console.log("[*] Loading Universal SSL Pinning Bypass...");
    try {
        var TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
        TrustManagerImpl.verifyChain.implementation = function (untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {
            console.log("[+] Bypassed TrustManagerImpl.verifyChain for: " + host);
            return untrustedChain;
        };
    } catch (e) { console.log("[-] TrustManagerImpl not found: " + e); }
    try {
        var CertificatePinner = Java.use("okhttp3.CertificatePinner");
        CertificatePinner.check.overload("java.lang.String", "java.util.List").implementation = function (host, certs) {
            console.log("[+] Bypassed OkHttp3 CertificatePinner for: " + host);
            return;
        };
    } catch (e) {}
});
""",
    "Root Detection Bypass": """Java.perform(function () {
    console.log("[*] Loading Root Detection Bypass...");
    var File = Java.use("java.io.File");
    var rootPaths = ["/system/xbin/su", "/system/bin/su", "/sbin/su", "/su/bin/su", "/data/adb/magisk", "/data/adb/ksu"];
    File.exists.implementation = function () {
        var path = this.getAbsolutePath();
        for (var i = 0; i < rootPaths.length; i++) {
            if (path.indexOf(rootPaths[i]) !== -1) {
                console.log("[+] Hid root path: " + path);
                return false;
            }
        }
        return this.exists();
    };
});
""",
    "OkHttp3 & HttpURLConnection Logger": """Java.perform(function () {
    console.log("[*] Tracing HTTP/HTTPS Requests (HttpURLConnection & OkHttp3)...");
    try {
        var URL = Java.use("java.net.URL");
        URL.openConnection.overload().implementation = function () {
            console.log("[URL.openConnection] " + this.toString());
            return this.openConnection();
        };
    } catch (e) {}
    try {
        var Builder = Java.use("okhttp3.Request$Builder");
        Builder.build.implementation = function () {
            var req = this.build();
            console.log("[OkHttp3] " + req.method() + " " + req.url().toString());
            return req;
        };
    } catch (e) { console.log("[-] OkHttp3 not loaded in this app."); }
});
""",
    "Crypto / Cipher & Key Tracer": """Java.perform(function () {
    console.log("[*] Tracing javax.crypto.Cipher & SecretKeySpec...");
    function toHex(bytes) {
        if (!bytes) return "null";
        var out = [];
        for (var i = 0; i < Math.min(bytes.length, 64); i++) {
            out.push(("0" + (bytes[i] & 0xff).toString(16)).slice(-2));
        }
        return out.join("") + (bytes.length > 64 ? "...(" + bytes.length + "B)" : "");
    }
    var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
    SecretKeySpec.$init.overload("[B", "java.lang.String").implementation = function (key, algo) {
        console.log("[SecretKeySpec] algo=" + algo + " key_hex=" + toHex(key));
        return this.$init(key, algo);
    };
    var Cipher = Java.use("javax.crypto.Cipher");
    Cipher.doFinal.overload("[B").implementation = function (input) {
        var res = this.doFinal(input);
        console.log("[Cipher.doFinal] algo=" + this.getAlgorithm() + " in=" + toHex(input) + " out=" + toHex(res));
        return res;
    };
});
""",
    "SharedPreferences Monitor": """Java.perform(function () {
    console.log("[*] Monitoring SharedPreferences reads & writes...");
    var SP = Java.use("android.app.SharedPreferencesImpl");
    SP.getString.implementation = function (key, def) {
        var val = this.getString(key, def);
        console.log("[SP.getString] " + key + " = " + val);
        return val;
    };
    var Editor = Java.use("android.app.SharedPreferencesImpl$EditorImpl");
    Editor.putString.implementation = function (key, val) {
        console.log("[SP.putString] " + key + " = " + val);
        return this.putString(key, val);
    };
});
""",
    "SQLite Query & Database Logger": """Java.perform(function () {
    console.log("[*] Tracing android.database.sqlite.SQLiteDatabase queries...");
    var DB = Java.use("android.database.sqlite.SQLiteDatabase");
    DB.rawQuery.overload("java.lang.String", "[Ljava.lang.String;").implementation = function (sql, args) {
        console.log("[SQLite.rawQuery] " + sql + (args ? " | args=" + JSON.stringify(args) : ""));
        return this.rawQuery(sql, args);
    };
    DB.execSQL.overload("java.lang.String").implementation = function (sql) {
        console.log("[SQLite.execSQL] " + sql);
        return this.execSQL(sql);
    };
});
""",
    "Dynamic DEX / ClassLoader Inspector": """Java.perform(function () {
    console.log("[*] Monitoring Dynamic DEX & ClassLoader calls...");
    try {
        var DCL = Java.use("dalvik.system.DexClassLoader");
        DCL.$init.implementation = function (dexPath, optDir, libPath, parent) {
            console.log("[DexClassLoader] dexPath=" + dexPath + " libPath=" + libPath);
            return this.$init(dexPath, optDir, libPath, parent);
        };
    } catch (e) {}
    try {
        var IMDCL = Java.use("dalvik.system.InMemoryDexClassLoader");
        IMDCL.$init.overload("java.nio.ByteBuffer", "java.lang.ClassLoader").implementation = function (buf, parent) {
            console.log("[InMemoryDexClassLoader] ByteBuffer capacity=" + buf.capacity());
            return this.$init(buf, parent);
        };
    } catch (e) {}
});
""",
    "Native dlopen & JNI Library Tracer": """Interceptor.attach(Module.findExportByName(null, "android_dlopen_ext") || Module.findExportByName(null, "dlopen"), {
    onEnter: function (args) {
        this.libName = args[0].readUtf8String();
    },
    onLeave: function (retval) {
        if (this.libName) {
            console.log("[dlopen] " + this.libName + " -> " + retval);
        }
    }
});
console.log("[*] Tracing native dlopen / android_dlopen_ext...");
""",
    "WebView URL & JS Bridge Monitor": """Java.perform(function () {
    console.log("[*] Monitoring WebView loadUrl & addJavascriptInterface...");
    var WebView = Java.use("android.webkit.WebView");
    WebView.loadUrl.overload("java.lang.String").implementation = function (url) {
        console.log("[WebView.loadUrl] " + url);
        return this.loadUrl(url);
    };
    WebView.addJavascriptInterface.implementation = function (obj, name) {
        console.log("[WebView.addJavascriptInterface] name=" + name + " class=" + obj.$className);
        return this.addJavascriptInterface(obj, name);
    };
});
""",
    "Intent & Activity Tracer": """Java.perform(function () {
    console.log("[*] Tracing startActivity & sendBroadcast Intents...");
    var Activity = Java.use("android.app.Activity");
    Activity.startActivity.overload("android.content.Intent").implementation = function (intent) {
        console.log("[startActivity] " + intent.toUri(0));
        return this.startActivity(intent);
    };
    var ContextWrapper = Java.use("android.content.ContextWrapper");
    ContextWrapper.sendBroadcast.overload("android.content.Intent").implementation = function (intent) {
        console.log("[sendBroadcast] " + intent.toUri(0));
        return this.sendBroadcast(intent);
    };
});
""",
    "Loaded Classes Enumerator (Filter)": """Java.perform(function () {
    var FILTER = "com.example"; // Change to target package prefix
    console.log("[*] Enumerating loaded Java classes matching: " + FILTER);
    var count = 0;
    Java.enumerateLoadedClasses({
        onMatch: function (name) {
            if (name.indexOf(FILTER) !== -1) {
                console.log("  [Class] " + name);
                count++;
            }
        },
        onComplete: function () {
            console.log("[*] Done. Matched " + count + " class(es).");
        }
    });
});
""",
}


def generate_method_trace_script(class_name: str, method_name: str = "") -> str:
    """Generate a ready-to-run Frida Java tracer script for a specific class (and optional method)."""
    cls = class_name.strip()
    mth = method_name.strip()
    if not cls:
        raise ValueError("Class name must not be empty.")

    if mth:
        return f"""Java.perform(function () {{
    var targetClass = "{cls}";
    var targetMethod = "{mth}";
    var Cls = Java.use(targetClass);
    var overloads = Cls[targetMethod].overloads;
    console.log("[*] Hooking " + targetClass + "." + targetMethod + " (" + overloads.length + " overload(s))");
    overloads.forEach(function (ov) {{
        ov.implementation = function () {{
            var args = Array.prototype.slice.call(arguments).map(function (a) {{ return String(a); }});
            console.log("[CALL] " + targetClass + "." + targetMethod + "(" + args.join(", ") + ")");
            var ret = ov.apply(this, arguments);
            console.log("[RET]  " + targetClass + "." + targetMethod + " -> " + String(ret));
            return ret;
        }};
    }});
}});
"""

    return f"""Java.perform(function () {{
    var targetClass = "{cls}";
    var Cls = Java.use(targetClass);
    var methods = Cls.class.getDeclaredMethods();
    console.log("[*] Listing & tracing declared methods of " + targetClass + " (" + methods.length + ")");
    var seen = {{}};
    for (var i = 0; i < methods.length; i++) {{
        var name = methods[i].getName();
        if (seen[name] || !Cls[name] || !Cls[name].overloads) continue;
        seen[name] = true;
        (function (mName) {{
            Cls[mName].overloads.forEach(function (ov) {{
                ov.implementation = function () {{
                    console.log("[CALL] " + targetClass + "." + mName + "()");
                    return ov.apply(this, arguments);
                }};
            }});
        }})(name);
    }}
}});
"""
