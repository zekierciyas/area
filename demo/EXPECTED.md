# Demo ground truth

Generated from `demo/ground_truth.py` by `demo/render_expected.py`. Do not edit by hand.

Two Android apps with the same structure and the same mock backend:

- **vulnerable**: weaknesses added on purpose. Fake secrets, fake endpoints (`*.invalid`). Do not publish.
- **hardened**: the same features done carefully. A reference, not a claim of being secure.

The backend is mocked in the app (`MockBackend`): server responses are canned and sent requests are written to an in-memory journal. The real client code (`RealBackend`) is compiled in but switched off, so static analysis sees it.

## How to read this

`detected` is a ratchet. It states what area does **today** on the vulnerable variant. `tests/test_demo.py` fails when the tool does something else, in either direction, so every improvement and every regression has to be written down here.

## Summary

- Items in version 1: 71 real weaknesses and 7 decoys.
- Expected to be detected today: **66 of 71 (93%)**.
- Expected scores: vulnerable at most 59 (grade F). Hardened at least 90 (grade A) with at least 95% coverage.
- The hardened variant may still report: `REA-CRY-002` (info, the eMRTD decoy (C10)); `REA-SDK-002` (info, library inventory of the APK).

## Manifest and platform

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| M01 | Debuggable build | android:debuggable="true" | not set in release | static rule | **detected** (AREA-MANIFEST-001) |
| M02 | Backups allowed | android:allowBackup="true" | allowBackup="false" | static rule | **detected** (AREA-MANIFEST-002) |
| M03 | Cleartext traffic allowed | usesCleartextTraffic="true" | false, and a network security config | static rule | **detected** (AREA-MANIFEST-003) |
| M04 | Exported service without permission (SyncService) | exported="true" | exported="false" | static rule | **detected** (AREA-MANIFEST-004) |
| M05 | Exported receiver without permission (BootReceiver) | exported="true" | exported="false" | static rule | **detected** (AREA-MANIFEST-004) |
| M06 | Exported provider without permission (NotesProvider) | exported="true" | exported="false" | static rule | **detected** (AREA-MANIFEST-004) |
| M07 | Exported Messenger service without caller check (MessengerService) | exported="true", no caller check | exported="false" | static rule | **detected** (AREA-MANIFEST-004) |
| M08 | Exported deep-link activity (LinkActivity) | exported, browsable, no permission | not exported, no deep link | static rule | **detected** (AREA-MANIFEST-005) |
| M09 | Exported redirect activity (RedirectActivity) | exported, no permission | not exported | static rule | **detected** (AREA-MANIFEST-005) |
| M11 | Task hijacking surface | allowTaskReparenting="true", taskAffinity="" | defaults | static rule | **detected** (AREA-MANIFEST-006) |
| M12 | Overlay permission requested | SYSTEM_ALERT_WINDOW | not requested | REA/JADX rule | **detected** (REA-PKG-003) |
| M13 | Sensitive screen without FLAG_SECURE | no FLAG_SECURE (Windowing) | FLAG_SECURE set | gap, needs decompiled code | **missed** (gap) |
| M14 | Mutable PendingIntent (Notifier) | FLAG_MUTABLE, empty intent | FLAG_IMMUTABLE, explicit intent | REA/JADX rule | **detected** (REA-IPC-001) |

- **M12**: From REA's inspect-android-package (area standard and deep).

## Storage

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| S01 | Token in plain SharedPreferences (PrefsStore) | putString(token) | sealed with a Keystore key | REA/JADX rule | **detected** (REA-STO-001, REA-FLOW-007) |
| S02 | Token written to the log (LogSink) | Log.d("auth", "token=" + token) | no sensitive value logged | REA/JADX rule | **detected** (REA-LOG-001, REA-FLOW-006) |
| S03 | Token written to external storage (ExtStore) | getExternalStorageDirectory() | internal files dir | REA/JADX rule | **detected** (REA-STO-003) |
| S04 | Token copied to the clipboard (ClipHelper) | ClipboardManager.setPrimaryClip | no clipboard use | REA/JADX rule | **detected** (REA-STO-004, REA-FLOW-008) |
| V03 | Token read back from preferences is logged (SessionLog) | Log.i("restored " + prefs.getString("token")) | logs only the length | REA/JADX rule | **detected** (REA-FLOW-006) |

- **V03**: The secret is named only by the preference key, not by a variable.

## Secrets

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| K01 | AWS access key in code (Secrets) | string constant AKIA... | from the backend | static rule | **detected** (AREA-SECRET-001) |
| K02 | Google API key in strings.xml | resource string AIza... | not in the app | static rule | **detected** (AREA-SECRET-005) |
| K03 | JWT in assets/config.json | eyJ... token | no token | static rule | **detected** (AREA-SECRET-006) |
| K04 | Private key in assets/server_key.pem | PEM private key block | none | static rule | **detected** (AREA-SECRET-002) |
| K05 | Slack token, Base64 in code (Secrets) | decoded at run time | none | REA/JADX rule | **detected** (REA-SEC-001) |
| K06 | GitHub token assembled at run time (Secrets) | two fields joined | none | REA/JADX rule | **detected** (REA-SEC-001) |
| K07 | Key XOR-encoded in code (XorKey) | XOR 0x5A byte array | none | REA/JADX rule | **detected** (REA-CRY-012) |
| K08 | Encrypted asset with its key in code (ModelKey) | assets/model.enc + AES key | key from the backend | REA/JADX rule | **detected** (REA-CRY-003, REA-CRY-004) |
| K09 | Keystore file shipped in assets | assets/release.jks | none | static rule | **detected** (AREA-SECRET-007) |

- **K05**: Evasion: the pattern never appears in the file.
- **K06**: Evasion: split constants.

## Crypto

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| C01 | ECB mode (EcbBox) | Cipher.getInstance("AES") | AES/GCM/NoPadding | REA/JADX rule | **detected** (REA-CRY-001) |
| C02 | Key literal in code (KeyHolder) | new SecretKeySpec("0123...".getBytes()) | Keystore-generated key | REA/JADX rule | **detected** (REA-CRY-003) |
| C03 | MD5 password hash (PassHash) | MessageDigest.getInstance("MD5") | PBKDF2WithHmacSHA256 | REA/JADX rule | **detected** (REA-CRY-002) |
| C04 | Constant GCM nonce (IvBox) | new byte[12] | random nonce per message | REA/JADX rule | **detected** (REA-CRY-004) |
| C05 | Key derived from ANDROID_ID (DeviceKey) | Settings.Secure android_id | Keystore key | REA/JADX rule | **detected** (REA-CRY-005) |
| C06 | java.util.Random for an OTP (OtpGen) | new Random() | SecureRandom | REA/JADX rule | **detected** (REA-CRY-006) |
| C07 | MAC compared with Arrays.equals (MacCheck) | not constant time | MessageDigest.isEqual | REA/JADX rule | **detected** (REA-CRY-007) |
| C08 | SecureRandom seeded with a constant (SeedRng) | setSeed(42) | no seed | REA/JADX rule | **detected** (REA-CRY-008) |
| C09 | RSA with PKCS#1 v1.5 padding (RsaBox) | RSA/ECB/PKCS1Padding | OAEPWithSHA-256AndMGF1Padding | REA/JADX rule | **detected** (REA-CRY-009) |

## Network

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| N01 | Trust manager accepts every certificate (TrustAll) | empty checkServerTrusted | default trust, pinned in the config | REA/JADX rule | **detected** (REA-NET-003) |
| N02 | Hostname verifier always true (HostCheck) | verify() { return true; } | default verifier | REA/JADX rule | **detected** (REA-NET-001) |
| N03 | WebView ignores TLS errors (SslWeb) | handler.proceed() | handler.cancel() | REA/JADX rule | **detected** (REA-NET-002) |
| N04 | No certificate pinning | no pin-set, no pinner | pin-set in the network config | static rule | **detected** (AREA-NET-001) |
| N05 | User-installed CAs trusted | <certificates src="user"/> | system CAs only | static rule | **detected** (AREA-NET-002) |
| N06 | TLS 1.0 context (TlsFactory) | SSLContext.getInstance("TLSv1") | "TLSv1.2" | REA/JADX rule | **detected** (REA-NET-004) |
| N07 | Mixed content allowed (MixedWeb) | MIXED_CONTENT_ALWAYS_ALLOW | MIXED_CONTENT_NEVER_ALLOW | REA/JADX rule | **detected** (REA-WEB-004) |
| N08 | API key in the URL query (UrlBuilder) | ?apikey=... | key in a header | REA/JADX rule | **detected** (REA-NET-005) |

## WebView

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| M15 | WebView debugging enabled (WebDebug) | setWebContentsDebuggingEnabled(true) | false | REA/JADX rule | **detected** (REA-WEB-005) |
| W01 | File access from file URLs (FileAccessWeb) | setAllowFileAccessFromFileURLs(true) | defaults | REA/JADX rule | **detected** (REA-WEB-001) |
| W02 | JavaScript bridge exposes the token (JsBridge) | addJavascriptInterface | no bridge | REA/JADX rule | **detected** (REA-WEB-002) |
| W03 | Untrusted URL loaded (DeepLinkWeb) | loadUrl(intent data) | https and host allow-list | REA/JADX rule | **detected** (REA-WEB-003, REA-FLOW-001) |
| V01 | Link parameter reaches a WebView through a helper (LinkRouter, PageHost) | getQueryParameter -> PageHost.show -> loadUrl, no check | https and host allow-list before the call | REA/JADX rule | **detected** (REA-FLOW-001) |

- **V01**: Three methods deep: LinkActivity.onCreate, LinkRouter.route, PageHost.show.

## Android-specific

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| X01 | Intent redirection (Nav) | startActivity(getParcelableExtra) | component allow-list | REA/JADX rule | **detected** (REA-IPC-002, REA-FLOW-002) |
| X02 | Zip Slip (Unzip) | new File(dir, entry.getName()) | canonical path check | REA/JADX rule | **detected** (REA-IPC-005, REA-FLOW-003) |
| X03 | Implicit broadcast carrying the token (TokenBroadcast) | sendBroadcast(intent) | setPackage and a permission | REA/JADX rule | **detected** (REA-IPC-003, REA-FLOW-009) |
| X04 | Password field without suggestion flags (PwdField) | TEXT_VARIATION_PASSWORD | plus TYPE_TEXT_FLAG_NO_SUGGESTIONS | REA/JADX rule | **detected** (REA-STO-005, REA-STO-006) |
| X05 | Local HTTP server on every interface (LocalServer) | new ServerSocket(8080) | loopback only | REA/JADX rule | **detected** (REA-NET-006) |
| X06 | Path traversal in the provider (NotesProvider.openFile) | new File(dir, uri.getPath()) | canonical path check | REA/JADX rule | **detected** (REA-IPC-004, REA-FLOW-003) |
| V02 | Intent extra decides a file name (Exporter) | new File(filesDir, extra) | canonical path check | REA/JADX rule | **detected** (REA-FLOW-003) |

## Authentication

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| A01 | JWT with alg none accepted by the client (JwtParse) | none accepted | rejected, verified on the server | REA/JADX rule | **detected** (REA-AUTH-002) |
| A02 | PIN without lockout (PinGate) | plain compare, unlimited tries | lockout and constant-time compare | REA/JADX rule | **detected** (REA-AUTH-003) |
| A03 | OTP checked on the client (OtpGate) | equals(expected) | backend verifies | REA/JADX rule | **detected** (REA-AUTH-004) |
| P03 | Biometric prompt without a CryptoObject (planned) | BiometricPrompt, no CryptoObject | CryptoObject bound to a Keystore key | gap, needs decompiled code | not built yet |

## RE resistance

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| R01 | No obfuscation | plain class names, debug info | R8 full mode | static rule | **detected** (AREA-OBF-001) |
| R02 | No debugger, hook or root detection | Integrity.ok() returns true | debugger, Frida, su and emulator checks, enforced | static rule | **detected** (AREA-DEBUG-001) |
| R03 | No signature or integrity check | none | signing certificate compared | static rule | **detected** (AREA-TAMPER-001) |
| R04 | Premium check is one local boolean (License) | isPremium() reads a flag | backend decides | REA/JADX rule | **detected** (REA-BIZ-001) |
| R05 | Debug info kept (SourceFile, line numbers) | d8 debug mode | R8 strips the attributes | static rule | **detected** (AREA-OBF-002) |
| R06 | Class loaded by plain name (Reflect) | Class.forName("dev.area.demo...") | direct call | REA/JADX rule | **detected** (REA-REF-001) |
| R07 | Hard-coded test credentials (Creds) | admin / admin | none | REA/JADX rule | **detected** (REA-AUTH-001) |
| R08 | Native library: static key, symbols, no stack protector | libdemo.so -g | stripped, -fstack-protector-strong | REA/JADX rule | **missed** (rule REA-NAT-005 exists, evaded) |
| R10 | Native method found by its exported name (NativeKey) | Java_dev_area_demo_NativeKey_key export | registered in JNI_OnLoad, symbols hidden | REA/JADX rule | **missed** (rule REA-JNI-001 exists, evaded) |
| R11 | Unbounded copy of a Java string in native code (NativeKey.copy) | strcpy into a 16 byte buffer | no such function | REA/JADX rule | **missed** (rule REA-NATIVE-001 exists, evaded) |
| R12 | Command built from a Java string in native code (NativeKey.run) | sprintf then system | no such function | REA/JADX rule | **missed** (rule REA-NATIVE-002 exists, evaded) |
| R09 | Debug certificate, v1-only signature, minSdk 21 | androiddebugkey | release key, v2 and v3, minSdk 26 | REA/JADX rule | **detected** (REA-SIG-001, REA-SIG-002, REA-PKG-001) |
| P01 | Protections present but ignored (third variant) (planned) | root check result unused | n/a | gap, needs decompiled code | not built yet |
| P04 | Small optimized app: too few classes to rate obfuscation (planned) | n/a | R8 with optimization merges helper classes | gap, static rule possible | not built yet |

- **R08**: Found (REA-NAT-005, symbols not stripped) only when the demo is built with the NDK. The test build skips the native library, so the ratchet stays False. A static key and the stack protector are not judged: the protector row is 'unknown' on both variants.
- **R10**: Found (REA-JNI-001) only when the NDK built the native library; the test build has none.
- **R11**: Found from Ghidra's pseudo code only when the NDK built the library (the test build has none).
- **R12**: Same condition as R11.
- **R09**: From REA's inspect-apk-signature and inspect-android-package (area standard and deep).
- **P01**: Needs a third 'partial' variant. Tests marker-based false negatives.
- **P04**: Seen in the first run: 61 classes became 16 and area said 'too few classes'. Component classes keep their names by necessity and could be left out of the ratio.

## Decoys

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| M10 | Launcher activity is exported (MainActivity) | exported="true" (required) | exported="true" (required) | decoy | not reported (correct) |
| K10 | Placeholder instead of a key (Secrets) | "YOUR_API_KEY_HERE" | same | decoy | not reported (correct) |
| C10 | SHA-1 in eMRTD code (MrtdSupport) | ICAO 9303 requires SHA-1 | same | decoy | not reported (correct) |
| N09 | Trust manager that does validate (StrictTrust) | throws CertificateException | same | decoy | not reported (correct) |
| D01 | Same link route with a host allow-list (SafeLinkRouter) | allow-list in the path | same | decoy | not reported (correct) |
| D02 | Same export with a canonical path check (SafeExporter) | canonical check in the path | same | decoy | not reported (correct) |
| D03 | Logs only the length of the token (SafeSessionLog) | token.length() | same | decoy | not reported (correct) |

- **M10**: A launcher activity must be exported. It must not appear in the finding.
- **K10**: Must not be reported as a secret.
- **C10**: Reported at info with an eMRTD note in both variants. An info finding is not an alarm.
- **N09**: Must not be reported by the trust-manager rule.
- **D01**: A check sits between the source and the sink. It must not be reported.

## Third-party

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| P02 | Old library with a known CVE inside the APK (planned) | bundled old jar | current version | gap, static rule possible | not built yet |

- **P02**: APKs have no POM. Needs library fingerprinting.
