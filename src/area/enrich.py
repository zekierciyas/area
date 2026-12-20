"""Finding model v3: fills what a reviewer needs beyond the title and the evidence.

`enrich(result)` adds, per finding: the basis of the claim, a weakness id (CWE), likelihood, the
conditions that must hold, an attacker scenario, a manual or dynamic check, and a before/after fix
example. It also computes the confidence from the basis and from corroboration, and marks findings as
`possible` when the evidence is too thin to count against the score.

It is deterministic and idempotent: the same findings always give the same result, and running it
twice changes nothing. Fields a rule or a REA import already set are kept.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .catalog import lookup
from .models import Finding, ScanResult

BASES = ("manifest", "metadata", "signature", "decompiled", "flow", "native", "pattern", "chain")
# A single signal of this kind cannot be more certain than this.
BASIS_CAP = {"manifest": 1.0, "metadata": 1.0, "signature": 0.9, "flow": 0.9, "decompiled": 0.8, "native": 0.6,
             "pattern": 0.7, "chain": 0.9}
CORROBORATION = 0.1
MAX_CORROBORATION = 2
CONFIDENCE_CEILING = 0.95
POSSIBLE_BELOW = 0.5
PATTERN_CONFIRMED = 0.8   # REA read the code and agreed, but did not trace it
LIKELIHOODS = ("high", "medium", "low")

# id -> (cwe, likelihood, preconditions, dynamic check). Empty strings mean "nothing to add".
Row = Tuple[str, str, Tuple[str, ...], str]
TABLE: Dict[str, Row] = {
    "AREA-MANIFEST-001": ("CWE-489", "high", ("the attacker can install the build or connect adb",),
                          "Run `adb shell run-as <package>` or attach jdb to the process."),
    "AREA-MANIFEST-002": ("CWE-530", "medium", ("brief physical or adb access to an unlocked device",),
                          "Run `adb backup` for the package and list what the archive holds."),
    "AREA-MANIFEST-003": ("CWE-319", "medium", ("the attacker is on the network path (public Wi-Fi)",),
                          "Proxy the app and look for http:// requests that succeed."),
    "AREA-MANIFEST-004": ("CWE-926", "medium", ("a malicious app is installed on the same device",),
                          "Start the component from another app or `adb shell am` and observe the result."),
    "AREA-MANIFEST-005": ("CWE-926", "low", ("a malicious app is installed on the same device",),
                          "Start the activity with crafted extras from `adb shell am start`."),
    "AREA-MANIFEST-006": ("CWE-1021", "low", ("a malicious app is installed on the same device",),
                          "Install a test app that uses the same task affinity and open the app."),
    "AREA-NET-001": ("CWE-295", "medium", ("the attacker can install a CA on the device or has a "
                     "network position and a mis-issued certificate",),
                     "Route the app through a proxy with a user CA and check the traffic is readable."),
    "AREA-NET-002": ("CWE-295", "medium", ("the attacker can install a user CA on the device",),
                     "Install a proxy CA as a user certificate and check that TLS to the backend works."),
    "AREA-DEBUG-001": ("", "medium", ("the attacker controls the device",),
                       "Run the app under Frida or on a rooted device and see whether it reacts."),
    "AREA-TAMPER-001": ("", "medium", ("the attacker can repackage and re-sign the app",),
                        "Repack with apktool, re-sign, install and see whether the app still runs."),
    "AREA-OBF-001": ("", "high", ("the attacker has the package",),
                     "Open the APK in jadx and judge how fast the main flows can be followed."),
    "AREA-OBF-002": ("", "high", ("the attacker has the package",), ""),
    "REA-NET-001": ("CWE-297", "medium", ("the attacker is on the network path",),
                    "Present a certificate for another host and check the request still goes out."),
    "REA-NET-002": ("CWE-295", "medium", ("the attacker is on the network path",),
                    "Load an https page with a bad certificate in the WebView."),
    "REA-NET-003": ("CWE-295", "medium", ("the attacker is on the network path",),
                    "Proxy the app with a self-signed certificate and check the request goes through."),
    "REA-NET-004": ("CWE-327", "low", ("the server still accepts the old protocol",),
                    "Connect with `openssl s_client -tls1` to the backend."),
    "REA-NET-005": ("CWE-598", "medium", ("someone can read URLs: proxies, logs, browser history",),
                    "Find the request in a proxy and check where the secret appears."),
    "REA-NET-006": ("CWE-668", "medium", ("the attacker is on the same network",),
                    "Run `nmap` against the device while the app runs and look for the port."),
    "REA-CRY-001": ("CWE-327", "medium", ("the attacker sees ciphertext",), ""),
    "REA-CRY-002": ("CWE-328", "low", ("the hash protects something an attacker wants to forge",), ""),
    "REA-CRY-003": ("CWE-321", "high", ("the attacker has the package",), ""),
    "REA-CRY-004": ("CWE-329", "medium", ("the attacker sees several ciphertexts under one key",), ""),
    "REA-CRY-005": ("CWE-330", "medium", ("the attacker can read the device identifier",), ""),
    "REA-CRY-006": ("CWE-338", "medium", ("the value protects something an attacker wants to guess",), ""),
    "REA-CRY-007": ("CWE-208", "low", ("the attacker can time many requests",), ""),
    "REA-CRY-008": ("CWE-336", "medium", ("the attacker has the package",), ""),
    "REA-CRY-009": ("CWE-780", "low", ("the attacker can send many chosen ciphertexts",), ""),
    "REA-CRY-010": ("CWE-916", "medium", ("the attacker has the stored hash or ciphertext",), ""),
    "REA-CRY-011": ("CWE-327", "medium", ("the attacker sees ciphertext",), ""),
    "REA-CRY-012": ("CWE-798", "high", ("the attacker has the package",), ""),
    "REA-SEC-001": ("CWE-798", "high", ("the attacker has the package",), ""),
    "REA-WEB-001": ("CWE-200", "medium", ("the WebView loads attacker-influenced content",),
                    "Load a local HTML file that reads another file through file://."),
    "REA-WEB-002": ("CWE-749", "medium", ("the WebView loads content the attacker can influence",),
                    "Load a test page that calls the bridge object from JavaScript."),
    "REA-WEB-003": ("CWE-601", "medium", ("the attacker can send a link or intent to the app",),
                    "Send the deep link or intent with a URL of your own and watch the WebView."),
    "REA-WEB-004": ("CWE-319", "low", ("the attacker is on the network path",), ""),
    "REA-WEB-005": ("CWE-489", "low", ("the attacker can connect the device to a computer",),
                    "Open chrome://inspect with the device connected."),
    "REA-STO-001": ("CWE-312", "medium", ("the attacker reads app data: backup, root, another bug",),
                    "Read shared_prefs/*.xml with `run-as` on a debuggable build or on a rooted device."),
    "REA-STO-002": ("CWE-732", "high", ("a malicious app is installed on the same device",),
                    "List the file permissions with `adb shell ls -l` in the app data folder."),
    "REA-STO-003": ("CWE-922", "medium", ("a malicious app has storage access",),
                    "Look in /sdcard/Android/data/<package> after using the feature."),
    "REA-STO-004": ("CWE-200", "low", ("another app reads the clipboard",), ""),
    "REA-STO-005": ("CWE-200", "low", ("the attacker can screenshot or record the screen",),
                    "Take a screenshot on the sensitive screen and check the result."),
    "REA-STO-006": ("CWE-525", "low", ("the keyboard keeps a dictionary of typed words",), ""),
    "REA-IPC-001": ("CWE-927", "medium", ("a malicious app can get the PendingIntent",), ""),
    "REA-IPC-002": ("CWE-926", "high", ("the component is reachable by another app",),
                    "Send an intent whose extra holds a nested intent aimed at a private component."),
    "REA-IPC-003": ("CWE-927", "medium", ("a malicious app registers a receiver",), ""),
    "REA-IPC-004": ("CWE-22", "high", ("the provider is exported or reachable by a grant",),
                    "Query the provider with `../` in the path with `adb shell content read`."),
    "REA-IPC-005": ("CWE-22", "high", ("the app unpacks an archive the attacker controls",), ""),
    "REA-AUTH-001": ("CWE-798", "medium", ("the attacker has the package",), ""),
    "REA-AUTH-002": ("CWE-347", "high", ("the attacker can send a token to the checker",), ""),
    "REA-AUTH-003": ("CWE-307", "medium", ("the attacker has the device or its data",), ""),
    "REA-AUTH-005": ("CWE-798", "medium", ("the attacker has the package",), ""),
    "REA-AUTH-004": ("CWE-602", "medium", ("the attacker can patch or hook the app",), ""),
    "REA-BIZ-001": ("CWE-602", "medium", ("the attacker can patch or hook the app",),
                    "Hook the check with Frida and see whether the paid feature unlocks."),
    "REA-REF-001": ("", "low", ("the attacker can rename or hook the class",), ""),
    "REA-LOG-001": ("CWE-532", "low", ("the attacker can read logcat (debug build or adb)",),
                    "Use the feature and read `adb logcat` for the value."),
    "REA-LOGIC-001": ("CWE-696", "medium", ("the attacker can run the app on a device they control",),
                      "Run on a rooted or hooked device and see whether anything changes."),
    "REA-LOGIC-002": ("CWE-636", "high", ("the attacker can make the check fail (hook, bad input)",),
                      "Force the check to throw and see whether access is granted."),
    "REA-FLOW-001": ("CWE-79", "medium", ("the attacker can send the link or intent to the app",),
                     "Send the entry point a URL of your own and see whether the WebView loads it."),
    "REA-FLOW-002": ("CWE-926", "high", ("the entry point is reachable by another app",),
                     "Send the entry point a nested intent aimed at a private component."),
    "REA-FLOW-003": ("CWE-22", "high", ("the entry point is reachable by another app",),
                     "Send a `../` path through the entry point and check which file is touched."),
    "REA-FLOW-004": ("CWE-89", "high", ("the entry point is reachable by another app",),
                     "Send a quote character through the entry point and watch for an SQL error."),
    "REA-FLOW-005": ("CWE-77", "high", ("the entry point is reachable by another app",), ""),
    "REA-FLOW-006": ("CWE-532", "medium", ("the attacker can read logcat",),
                     "Use the feature and read `adb logcat`."),
    "REA-FLOW-007": ("CWE-312", "medium", ("the attacker reads app data",),
                     "Read shared_prefs after the secret is stored."),
    "REA-FLOW-008": ("CWE-200", "low", ("another app reads the clipboard",), ""),
    "REA-FLOW-009": ("CWE-927", "medium", ("a malicious app registers a receiver",), ""),
    "REA-FLOW-010": ("CWE-598", "medium", ("someone can read URLs",), ""),
    "REA-NATIVE-001": ("CWE-120", "low", ("the attacker controls the input length",), ""),
    "REA-NATIVE-002": ("CWE-78", "medium", ("the attacker controls part of the command",), ""),
    "REA-NATIVE-003": ("CWE-321", "high", ("the attacker has the package",), ""),
    "REA-NATIVE-004": ("CWE-327", "medium", ("the attacker sees ciphertext or hashes",), ""),
    "REA-NATIVE-005": ("CWE-295", "medium", ("the attacker is on the network path",), ""),
    "REA-NATIVE-006": ("CWE-134", "low", ("the attacker controls the string",), ""),
    "REA-NATIVE-007": ("", "low", ("the attacker can patch or hook the app",), ""),
    "REA-NAT-001": ("CWE-693", "low", ("a separate memory bug exists",), ""),
    "REA-NAT-002": ("CWE-693", "low", ("a separate memory bug exists",), ""),
    "REA-NAT-003": ("CWE-693", "low", ("a separate memory bug exists",), ""),
    "REA-NAT-004": ("CWE-693", "low", ("a separate memory bug exists",), ""),
    "REA-NAT-005": ("", "high", ("the attacker has the package",), ""),
    "REA-NAT-006": ("CWE-426", "low", ("the attacker can place a library on the search path",), ""),
    "REA-NAT-007": ("CWE-693", "low", ("a separate memory bug exists",), ""),
    "REA-NAT-008": ("", "medium", ("the attacker can repackage the binary",), ""),
    "REA-UNITY-001": ("", "high", ("the attacker has the package",), ""),
    "REA-JNI-001": ("", "high", ("the attacker has the package",), ""),
    "REA-JNI-002": ("", "low", ("the missing code matters at run time",), ""),
    "REA-FUSE-001": ("CWE-693", "low", ("the attacker can place or link file:// content",), ""),
}

# Families when an id is not in the table.
FAMILY: Dict[str, Row] = {
    "AREA-SECRET": ("CWE-798", "high", ("the attacker has the package",), ""),
    "IOS": ("", "medium", ("the attacker has the app bundle",), ""),
    "AREA-ELEC": ("", "medium", ("the attacker can run or open the app",), ""),
    "AREA-DOTNET": ("", "high", ("the attacker has the package",), ""),
    "AREA-JS": ("", "high", ("the attacker has the bundle",), ""),
    "AREA-WEB": ("", "medium", ("a victim visits the site, or the attacker is on the network path",),
                 "Open the page in a browser with developer tools and read the response headers."),
    "REA-PKG": ("", "medium", ("the attacker has the package",), ""),
    "REA-SIG": ("CWE-347", "medium", ("the attacker can repackage and re-sign the app",), ""),
    "REA-VULN": ("CWE-1395", "medium", ("the vulnerable code is reachable from app input",), ""),
}

# Rules whose evidence is a decision made from metadata, not a code pattern.
METADATA = ("REA-SIG-", "REA-PKG-", "REA-VULN-", "REA-DEP-", "REA-SDK-", "AREA-ELEC-", "AREA-WEB-",
            "AREA-DOTNET-", "IOS-")

# Fix examples: id -> (language, before, after). Short, and only where the change is a few lines.
FIX_EXAMPLES: Dict[str, Tuple[str, str, str]] = {
    "AREA-MANIFEST-001": ("kotlin", "android { buildTypes { release { isDebuggable = true } } }",
                          "android { buildTypes { release { isDebuggable = false } } }"),
    "AREA-MANIFEST-002": ("xml", '<application android:allowBackup="true" ...>',
                          '<application android:allowBackup="false" ...>'),
    "AREA-MANIFEST-003": ("xml", '<application android:usesCleartextTraffic="true" ...>',
                          '<application android:usesCleartextTraffic="false" ...>'),
    "AREA-MANIFEST-004": ("xml", '<service android:name=".Sync" android:exported="true"/>',
                          '<service android:name=".Sync" android:exported="false"/>'),
    "AREA-MANIFEST-005": ("xml", '<activity android:name=".Pay" android:exported="true"/>',
                          '<activity android:name=".Pay" android:exported="false"/>'),
    "REA-CRY-001": ("java", 'Cipher.getInstance("AES/ECB/PKCS5Padding")',
                    'Cipher.getInstance("AES/GCM/NoPadding")  // new random 12 byte IV per message'),
    "REA-CRY-002": ("java", 'MessageDigest.getInstance("MD5")', 'MessageDigest.getInstance("SHA-256")'),
    "REA-CRY-004": ("java", "byte[] iv = new byte[16];  // all zero",
                    "byte[] iv = new byte[12];\nnew SecureRandom().nextBytes(iv);"),
    "REA-CRY-006": ("java", "int code = new Random().nextInt(1000000);",
                    "int code = new SecureRandom().nextInt(1000000);"),
    "REA-CRY-007": ("java", "if (token.equals(expected)) { ... }",
                    "if (MessageDigest.isEqual(token.getBytes(UTF_8), expected.getBytes(UTF_8))) { ... }"),
    "REA-NET-001": ("java", "public boolean verify(String host, SSLSession s) { return true; }",
                    "// remove the custom verifier and use the default one"),
    "REA-NET-002": ("java", "handler.proceed();", "handler.cancel();"),
    "REA-NET-003": ("java", "public void checkServerTrusted(X509Certificate[] c, String a) { }",
                    "// remove the custom TrustManager; pin with network_security_config"),
    "REA-WEB-001": ("java", "settings.setAllowFileAccessFromFileURLs(true);",
                    "settings.setAllowFileAccessFromFileURLs(false);"),
    "REA-WEB-005": ("java", "WebView.setWebContentsDebuggingEnabled(true);",
                    "WebView.setWebContentsDebuggingEnabled(BuildConfig.DEBUG);"),
    "REA-STO-001": ("java", 'prefs.edit().putString("token", token).apply();',
                    "// keep the token in EncryptedSharedPreferences, or a Keystore-wrapped key\n"
                    "EncryptedSharedPreferences.create(...).edit().putString(\"token\", token).apply();"),
    "REA-STO-002": ("java", 'openFileOutput(name, Context.MODE_WORLD_READABLE)',
                    "openFileOutput(name, Context.MODE_PRIVATE)"),
    "REA-STO-005": ("java", "// no flag set",
                    "getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,\n"
                    "                     WindowManager.LayoutParams.FLAG_SECURE);"),
    "REA-IPC-001": ("java", "PendingIntent.getActivity(ctx, 0, i, 0)",
                    "PendingIntent.getActivity(ctx, 0, i, PendingIntent.FLAG_IMMUTABLE)"),
    "REA-IPC-004": ("java", "File f = new File(base, uri.getPath());",
                    "File f = new File(base, uri.getLastPathSegment()).getCanonicalFile();\n"
                    "if (!f.getPath().startsWith(base.getCanonicalPath() + File.separator)) throw new SecurityException();"),
    "REA-FLOW-001": ("java", "webView.loadUrl(getIntent().getData().toString());",
                     'Uri u = getIntent().getData();\nif (u != null && "https".equals(u.getScheme())\n'
                     '    && ALLOWED_HOSTS.contains(u.getHost())) webView.loadUrl(u.toString());'),
    "REA-FLOW-002": ("java", "startActivity((Intent) getIntent().getParcelableExtra(\"next\"));",
                     "// start a fixed, private component and pass only the data you need\n"
                     "startActivity(new Intent(this, NextActivity.class).putExtra(\"id\", id));"),
    "REA-FLOW-003": ("java", "new File(dir, name)",
                     "File f = new File(dir, name).getCanonicalFile();\n"
                     "if (!f.getPath().startsWith(dir.getCanonicalPath() + File.separator)) throw new SecurityException();"),
    "REA-FLOW-004": ("java", 'db.rawQuery("SELECT * FROM t WHERE id=" + id, null);',
                     'db.rawQuery("SELECT * FROM t WHERE id=?", new String[]{id});'),
    "REA-FLOW-006": ("java", 'Log.d(TAG, "token=" + token);', "// do not log secrets; log an event name only"),
    "REA-FLOW-007": ("java", 'prefs.edit().putString("password", password).apply();',
                     "// do not store the password; keep a Keystore-backed token instead"),
}

# One sentence about the scenario when the catalog text is general. Used by family.
SCENARIO_BY_BASIS = {
    "flow": "Input from outside reaches the sink along the path shown, so an attacker who can reach the "
            "entry point chooses what the sink receives.",
    "native": "An attacker with the package reads the decompiled native code and uses the weak spot found.",
}


def basis_of(f: Finding) -> str:
    if f.chain:
        return "chain"
    if f.flow:
        return "flow"
    if f.id.startswith(("REA-NATIVE-", "REA-NAT-", "REA-UNITY-")):
        return "native"
    if f.id.startswith("AREA-SECRET-"):     # a match on a known key format, not a loose word
        return "signature"
    if f.id.startswith(METADATA):
        return "metadata"
    file = f.evidence.file
    if file.startswith("jadx:"):
        return "decompiled"
    if file.endswith(("AndroidManifest.xml", "Info.plist", ".plist", "network_security_config.xml")) \
            or f.id.startswith("AREA-MANIFEST-"):
        return "manifest"
    return "pattern"


def _row(fid: str) -> Optional[Row]:
    if fid in TABLE:
        return TABLE[fid]
    best = ""
    for p in FAMILY:
        if fid.startswith(p + "-") and len(p) > len(best):
            best = p
    return FAMILY.get(best)


def _corroboration(f: Finding, basis: str, all_: List[Finding]) -> int:
    """How many other findings support this one from a different angle: another basis, same masvs
    control or same file."""
    n = 0
    for g in all_:
        if g is f or g.chain or g.id == f.id or g.inconclusive:
            continue
        if g.evidence.file == f.evidence.file and f.evidence.file and g.evidence.line == f.evidence.line:
            same = True
        else:
            same = bool(f.masvs) and g.masvs == f.masvs and g.category == f.category
        if same and basis_of(g) != basis:
            n += 1
    return min(n, MAX_CORROBORATION)


def compute_confidence(f: Finding, basis: str, corroborated: int) -> float:
    """The rule's own confidence, held down by what one signal of this kind can prove, then raised
    when other signals agree. `base_confidence` keeps the first value, so a second run changes
    nothing."""
    lim = f.evidence.limitations
    cap = BASIS_CAP[basis]
    if "REA confirmed (traced)" in lim:
        cap = CONFIDENCE_CEILING
    elif "REA confirmed (" in lim:
        cap = max(cap, PATTERN_CONFIRMED)
    base = min(f.base_confidence or f.confidence, cap)
    top = 1.0 if cap >= 1.0 else CONFIDENCE_CEILING
    return round(min(base + CORROBORATION * corroborated, top), 2)


def tier_of(f: Finding) -> str:
    if f.inconclusive:
        return ""
    if f.chain:
        return "confirmed" if f.confidence >= 0.8 else "likely"
    if f.confidence < POSSIBLE_BELOW or (f.likelihood == "low" and f.basis in ("pattern", "native")
                                         and f.severity.value in ("low", "info")):
        return "possible"
    return "confirmed" if f.confidence >= 0.8 else "likely"


def enrich(result: ScanResult) -> ScanResult:
    findings = result.findings
    for f in findings:
        if f.inconclusive:
            continue
        f.basis = f.basis if f.basis in BASES else basis_of(f)
        row = _row(f.id)
        cat = lookup(f.id)
        if row:
            cwe, likelihood, pre, dyn = row
            if not f.cwe and cwe:
                f.cwe = [cwe]
            f.likelihood = f.likelihood if f.likelihood in LIKELIHOODS else likelihood
            if not f.preconditions:
                f.preconditions = list(pre)
            if not f.dynamic_check:
                f.dynamic_check = dyn
        if f.likelihood not in LIKELIHOODS:
            f.likelihood = "high" if f.flow else "medium"
        if not f.attacker_scenario:
            f.attacker_scenario = SCENARIO_BY_BASIS.get(f.basis, "") if f.basis in SCENARIO_BY_BASIS \
                else ""
            if cat and cat.get("attack") and not f.attacker_scenario:
                f.attacker_scenario = cat["attack"]
        if f.basis in ("pattern", "native", "decompiled") and f.severity.value != "info":
            f.needs_manual_verification = True
        # an imported finding keeps the reviewer's own "needs a server to confirm" flag
        if (f.basis in ("manifest", "metadata", "flow") or f.chain) and f.source != "rea":
            f.needs_manual_verification = False
        ex = FIX_EXAMPLES.get(f.id)
        if ex:
            if not f.fix.lang:
                f.fix.lang = ex[0]
            if not f.fix.before:
                f.fix.before = ex[1]
                f.fix.code = ex[2]      # the pair must match: same language, same change
            elif not f.fix.code:
                f.fix.code = ex[2]
    for f in findings:
        if f.inconclusive or f.chain:
            continue
        if not f.base_confidence:
            f.base_confidence = f.confidence
        f.confidence = compute_confidence(f, f.basis, _corroboration(f, f.basis, findings))
    by_id = {g.id: g for g in findings}
    for f in findings:
        if f.chain and not f.cwe:       # a chain carries the weaknesses of its members
            for m in f.chain:
                for c in (by_id[m].cwe if m in by_id else []):
                    if c not in f.cwe and len(f.cwe) < 4:
                        f.cwe.append(c)
    for f in findings:
        f.tier = tier_of(f)
    return result


def enrich_dict(scan: Dict[str, Any]) -> Dict[str, Any]:
    """Upgrade a scan dict of an older schema version (or one fresh from a check) to version 3."""
    from . import SCHEMA_VERSION

    result = enrich(ScanResult.from_dict(scan))
    out = result.to_dict()
    out["schema_version"] = SCHEMA_VERSION
    return out
