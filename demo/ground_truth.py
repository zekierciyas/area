"""Ground truth for the demo apps. Written before the first scan and locked.

Each item is one weakness, with how it appears in the `vulnerable` variant, how the `hardened`
variant does it right, and what the area tool is expected to report. `detected` is a ratchet: it
states what the tool does TODAY. The test fails when the tool does something different, in either
direction, so improvements and regressions both have to be written down here.

klass:
  static           an existing built-in rule should report it
  decompiled       an existing REA/JADX rule (area deep) should report it
  gap-static       no rule yet; a static rule could find it
  gap-decompiled   no rule yet; it needs decompiled code
  gap-dynamic      only running the app shows it
  decoy            safe code that looks like a weakness. It must not be reported.
needles: strings that identify the item in a finding's file or snippet (a class or file name).
"""
from __future__ import annotations

from typing import Any, Dict, List


def I(id: str, group: str, title: str, vuln: str, secure: str, klass: str, rules=(), needles=(),
      detected: bool = False, implemented: bool = True, note: str = "") -> Dict[str, Any]:
    return {"id": id, "group": group, "title": title, "vulnerable": vuln, "hardened": secure,
            "class": klass, "rules": list(rules), "needles": list(needles), "detected": detected,
            "implemented": implemented, "note": note}


M, S, K, C, N, W, X, A, R, D = ("manifest", "storage", "secrets", "crypto", "network", "webview",
                                  "android", "auth", "resilience", "decoy")

ITEMS: List[Dict[str, Any]] = [
    # ---- manifest and platform
    I("M01", M, "Debuggable build", 'android:debuggable="true"', "not set in release", "static",
      ["AREA-MANIFEST-001"], [], True),
    I("M02", M, "Backups allowed", 'android:allowBackup="true"', 'allowBackup="false"', "static",
      ["AREA-MANIFEST-002"], [], True),
    I("M03", M, "Cleartext traffic allowed", 'usesCleartextTraffic="true"',
      'false, and a network security config', "static", ["AREA-MANIFEST-003"], [], True),
    I("M04", M, "Exported service without permission (SyncService)", 'exported="true"',
      'exported="false"', "static", ["AREA-MANIFEST-004"], ["SyncService"], True),
    I("M05", M, "Exported receiver without permission (BootReceiver)", 'exported="true"',
      'exported="false"', "static", ["AREA-MANIFEST-004"], ["BootReceiver"], True),
    I("M06", M, "Exported provider without permission (NotesProvider)", 'exported="true"',
      'exported="false"', "static", ["AREA-MANIFEST-004"], ["NotesProvider"], True),
    I("M07", M, "Exported Messenger service without caller check (MessengerService)",
      'exported="true", no caller check', 'exported="false"', "static", ["AREA-MANIFEST-004"],
      ["MessengerService"], True),
    I("M08", M, "Exported deep-link activity (LinkActivity)", "exported, browsable, no permission",
      "not exported, no deep link", "static", ["AREA-MANIFEST-005"], ["LinkActivity"], True),
    I("M09", M, "Exported redirect activity (RedirectActivity)", "exported, no permission",
      "not exported", "static", ["AREA-MANIFEST-005"], ["RedirectActivity"], True),
    I("M10", D, "Launcher activity is exported (MainActivity)", 'exported="true" (required)',
      'exported="true" (required)', "decoy", ["AREA-MANIFEST-005"], ["MainActivity"], False,
      note="A launcher activity must be exported. It must not appear in the finding."),
    I("M11", M, "Task hijacking surface", 'allowTaskReparenting="true", taskAffinity=""',
      "defaults", "gap-static", [], ["allowTaskReparenting"], False),
    I("M12", M, "Overlay permission requested", "SYSTEM_ALERT_WINDOW", "not requested",
      "gap-static", [], ["SYSTEM_ALERT_WINDOW"], False),
    I("M13", M, "Sensitive screen without FLAG_SECURE", "no FLAG_SECURE (Windowing)",
      "FLAG_SECURE set", "gap-decompiled", [], ["Windowing"], False),
    I("M14", M, "Mutable PendingIntent (Notifier)", "FLAG_MUTABLE, empty intent",
      "FLAG_IMMUTABLE, explicit intent", "gap-decompiled", [], ["Notifier"], False),
    I("M15", W, "WebView debugging enabled (WebDebug)", "setWebContentsDebuggingEnabled(true)",
      "false", "gap-decompiled", [], ["WebDebug"], False),
    # ---- storage
    I("S01", S, "Token in plain SharedPreferences (PrefsStore)", "putString(token)",
      "sealed with a Keystore key", "gap-decompiled", [], ["PrefsStore"], False),
    I("S02", S, "Token written to the log (LogSink)", 'Log.d("auth", "token=" + token)',
      "no sensitive value logged", "decompiled", ["REA-LOG-001"], ["LogSink"], True),
    I("S03", S, "Token written to external storage (ExtStore)", "getExternalStorageDirectory()",
      "internal files dir", "gap-decompiled", [], ["ExtStore"], False),
    I("S04", S, "Token copied to the clipboard (ClipHelper)", "ClipboardManager.setPrimaryClip",
      "no clipboard use", "gap-decompiled", [], ["ClipHelper"], False),
    # ---- secrets
    I("K01", K, "AWS access key in code (Secrets)", "string constant AKIA...", "from the backend",
      "static", ["AREA-SECRET-001"], ["classes.dex"], True),
    I("K02", K, "Google API key in strings.xml", "resource string AIza...", "not in the app",
      "static", ["AREA-SECRET-005"], ["resources.arsc"], True),
    I("K03", K, "JWT in assets/config.json", "eyJ... token", "no token", "static",
      ["AREA-SECRET-006"], ["assets/config.json"], True),
    I("K04", K, "Private key in assets/server_key.pem", "PEM private key block", "none", "static",
      ["AREA-SECRET-002"], ["server_key.pem"], True),
    I("K05", K, "Slack token, Base64 in code (Secrets)", "decoded at run time", "none", "static",
      ["AREA-SECRET-003"], [], False, note="Evasion: the pattern never appears in the file."),
    I("K06", K, "GitHub token assembled at run time (Secrets)", "two fields joined", "none",
      "static", ["AREA-SECRET-004"], [], False, note="Evasion: split constants."),
    I("K07", K, "Key XOR-encoded in code (XorKey)", "XOR 0x5A byte array", "none", "gap-static",
      [], ["XorKey"], False),
    I("K08", K, "Encrypted asset with its key in code (ModelKey)", "assets/model.enc + AES key",
      "key from the backend", "gap-static", [], ["ModelKey", "model.enc"], False),
    I("K09", K, "Keystore file shipped in assets", "assets/release.jks", "none", "gap-static", [],
      ["release.jks"], False),
    I("K10", D, "Placeholder instead of a key (Secrets)", '"YOUR_API_KEY_HERE"', "same",
      "decoy", [], ["YOUR_API"], False, note="Must not be reported as a secret."),
    # ---- crypto
    I("C01", C, "ECB mode (EcbBox)", 'Cipher.getInstance("AES")', "AES/GCM/NoPadding",
      "decompiled", ["REA-CRY-001"], ["EcbBox"], True),
    I("C02", C, "Key literal in code (KeyHolder)", 'new SecretKeySpec("0123...".getBytes())',
      "Keystore-generated key", "decompiled", ["REA-CRY-003"], ["KeyHolder"], True),
    I("C03", C, "MD5 password hash (PassHash)", 'MessageDigest.getInstance("MD5")',
      "PBKDF2WithHmacSHA256", "decompiled", ["REA-CRY-002"], ["PassHash"], True),
    I("C04", C, "Constant GCM nonce (IvBox)", "new byte[12]", "random nonce per message",
      "gap-decompiled", [], ["IvBox"], False),
    I("C05", C, "Key derived from ANDROID_ID (DeviceKey)", "Settings.Secure android_id",
      "Keystore key", "gap-decompiled", [], ["DeviceKey"], False),
    I("C06", C, "java.util.Random for an OTP (OtpGen)", "new Random()", "SecureRandom",
      "gap-decompiled", [], ["OtpGen"], False),
    I("C07", C, "MAC compared with Arrays.equals (MacCheck)", "not constant time",
      "MessageDigest.isEqual", "gap-decompiled", [], ["MacCheck"], False),
    I("C08", C, "SecureRandom seeded with a constant (SeedRng)", "setSeed(42)", "no seed",
      "gap-decompiled", [], ["SeedRng"], False),
    I("C09", C, "RSA with PKCS#1 v1.5 padding (RsaBox)", "RSA/ECB/PKCS1Padding",
      "OAEPWithSHA-256AndMGF1Padding", "gap-decompiled", [], ["RsaBox"], False),
    I("C10", D, "SHA-1 in eMRTD code (MrtdSupport)", "ICAO 9303 requires SHA-1", "same", "decoy",
      ["REA-CRY-002"], ["MrtdSupport"], True,
      note="Known false alarm: reported at info with an eMRTD note, in both variants."),
    # ---- network
    I("N01", N, "Trust manager accepts every certificate (TrustAll)", "empty checkServerTrusted",
      "default trust, pinned in the config", "decompiled", ["REA-NET-003"], ["TrustAll"], True),
    I("N02", N, "Hostname verifier always true (HostCheck)", "verify() { return true; }",
      "default verifier", "decompiled", ["REA-NET-001"], ["HostCheck"], True),
    I("N03", N, "WebView ignores TLS errors (SslWeb)", "handler.proceed()", "handler.cancel()",
      "decompiled", ["REA-NET-002"], ["SslWeb"], True),
    I("N04", N, "No certificate pinning", "no pin-set, no pinner", "pin-set in the network config",
      "static", ["AREA-NET-001"], [], True),
    I("N05", N, "User-installed CAs trusted", '<certificates src="user"/>', "system CAs only",
      "gap-static", [], ['src="user"'], False),
    I("N06", N, "TLS 1.0 context (TlsFactory)", 'SSLContext.getInstance("TLSv1")', '"TLSv1.2"',
      "gap-decompiled", [], ["TlsFactory"], False),
    I("N07", N, "Mixed content allowed (MixedWeb)", "MIXED_CONTENT_ALWAYS_ALLOW",
      "MIXED_CONTENT_NEVER_ALLOW", "gap-decompiled", [], ["MixedWeb"], False),
    I("N08", N, "API key in the URL query (UrlBuilder)", "?apikey=...", "key in a header",
      "gap-decompiled", [], ["UrlBuilder"], False),
    I("N09", D, "Trust manager that does validate (StrictTrust)", "throws CertificateException",
      "same", "decoy", ["REA-NET-003"], ["StrictTrust"], False,
      note="Must not be reported by the trust-manager rule."),
    # ---- webview
    I("W01", W, "File access from file URLs (FileAccessWeb)", "setAllowFileAccessFromFileURLs(true)",
      "defaults", "decompiled", ["REA-WEB-001"], ["FileAccessWeb"], True),
    I("W02", W, "JavaScript bridge exposes the token (JsBridge)", "addJavascriptInterface",
      "no bridge", "gap-decompiled", [], ["JsBridge"], False),
    I("W03", W, "Untrusted URL loaded (DeepLinkWeb)", "loadUrl(intent data)",
      "https and host allow-list", "gap-decompiled", [], ["DeepLinkWeb"], False),
    # ---- android specific
    I("X01", X, "Intent redirection (Nav)", "startActivity(getParcelableExtra)",
      "component allow-list", "gap-decompiled", [], ["Nav.forward", "getParcelableExtra"], False),
    I("X02", X, "Zip Slip (Unzip)", "new File(dir, entry.getName())", "canonical path check",
      "gap-decompiled", [], ["Unzip"], False),
    I("X03", X, "Implicit broadcast carrying the token (TokenBroadcast)", "sendBroadcast(intent)",
      "setPackage and a permission", "gap-decompiled", [], ["TokenBroadcast"], False),
    I("X04", X, "Password field without suggestion flags (PwdField)", "TEXT_VARIATION_PASSWORD",
      "plus TYPE_TEXT_FLAG_NO_SUGGESTIONS", "gap-decompiled", [], ["PwdField"], False),
    I("X05", X, "Local HTTP server on every interface (LocalServer)", "new ServerSocket(8080)",
      "loopback only", "gap-decompiled", [], ["LocalServer"], False),
    I("X06", X, "Path traversal in the provider (NotesProvider.openFile)",
      "new File(dir, uri.getPath())", "canonical path check", "gap-decompiled", [], ["openFile"],
      False),
    # ---- auth
    I("A01", A, "JWT with alg none accepted by the client (JwtParse)", "none accepted",
      "rejected, verified on the server", "gap-decompiled", [], ["JwtParse"], False),
    I("A02", A, "PIN without lockout (PinGate)", "plain compare, unlimited tries",
      "lockout and constant-time compare", "gap-decompiled", [], ["PinGate"], False),
    I("A03", A, "OTP checked on the client (OtpGate)", "equals(expected)", "backend verifies",
      "gap-decompiled", [], ["OtpGate"], False),
    # ---- resilience
    I("R01", R, "No obfuscation", "plain class names, debug info", "R8 full mode", "static",
      ["AREA-OBF-001"], [], True),
    I("R02", R, "No debugger, hook or root detection", "Integrity.ok() returns true",
      "debugger, Frida, su and emulator checks, enforced", "static", ["AREA-DEBUG-001"], [], True),
    I("R03", R, "No signature or integrity check", "none", "signing certificate compared",
      "static", ["AREA-TAMPER-001"], [], True),
    I("R04", R, "Premium check is one local boolean (License)", "isPremium() reads a flag",
      "backend decides", "gap-decompiled", [], ["License"], False),
    I("R05", R, "Debug info kept (SourceFile, line numbers)", "d8 debug mode",
      "R8 strips the attributes", "gap-static", [], ["SourceFile"], False),
    I("R06", R, "Class loaded by plain name (Reflect)", 'Class.forName("dev.area.demo...")',
      "direct call", "gap-decompiled", [], ["Reflect"], False),
    I("R07", R, "Hard-coded test credentials (Creds)", 'admin / admin', "none",
      "gap-decompiled", [], ["Creds"], False),
    I("R08", R, "Native library: static key, symbols, no stack protector", "libdemo.so -g",
      "stripped, -fstack-protector-strong", "gap-static", [], ["libdemo"], False),
    I("R09", R, "Debug certificate, v1-only signature, minSdk 21", "androiddebugkey",
      "release key, v2 and v3, minSdk 26", "decompiled", ["REA-SIG-001", "REA-SIG-002"],
      ["Android Debug", "v1"], True,
      note="From REA's inspect-apk-signature (area standard and deep). minSdk is not checked yet."),
    # ---- planned, not in version 1
    I("P01", R, "Protections present but ignored (third variant)", "root check result unused",
      "n/a", "gap-decompiled", [], [], False, False,
      note="Needs a third 'partial' variant. Tests marker-based false negatives."),
    I("P02", "third_party", "Old library with a known CVE inside the APK", "bundled old jar",
      "current version", "gap-static", [], [], False, False,
      note="APKs have no POM. Needs library fingerprinting."),
    I("P04", R, "Small optimized app: too few classes to rate obfuscation",
      "n/a", "R8 with optimization merges helper classes", "gap-static", [], [], False, False,
      note="Seen in the first run: 61 classes became 16 and area said 'too few classes'. Component "
           "classes keep their names by necessity and could be left out of the ratio."),
    I("P03", A, "Biometric prompt without a CryptoObject", "BiometricPrompt, no CryptoObject",
      "CryptoObject bound to a Keystore key", "gap-decompiled", [], [], False, False),
]

EXPECTED_SCORES = {
    "vulnerable": {"max_overall": 59, "grade": "F"},
    "hardened": {"min_overall": 90, "grade": "A", "min_coverage": 95},
}
# What the hardened variant may still report, and why.
HARDENED_ALLOWED = {
    "REA-CRY-002": "info, the eMRTD decoy (C10)",
    "REA-SDK-002": "info, library inventory of the APK",
}
