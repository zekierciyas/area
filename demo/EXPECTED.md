# Demo ground truth

Generated from `demo/ground_truth.py` by `demo/render_expected.py`. Do not edit by hand.

Two Android apps with the same structure and the same mock backend:

- **vulnerable**: weaknesses added on purpose. Fake secrets, fake endpoints (`*.invalid`). Do not publish.
- **hardened**: the same features done carefully. A reference, not a claim of being secure.

The backend is mocked in the app (`MockBackend`): server responses are canned and sent requests are written to an in-memory journal. The real client code (`RealBackend`) is compiled in but switched off, so static analysis sees it.

## How to read this

`detected` is a ratchet. It states what area does **today** on the vulnerable variant. `tests/test_demo.py` fails when the tool does something else, in either direction, so every improvement and every regression has to be written down here.

## Summary

- Items in version 1: 65 real weaknesses and 4 decoys.
- Expected to be detected today: **26 of 65 (40%)**.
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
| M11 | Task hijacking surface | allowTaskReparenting="true", taskAffinity="" | defaults | gap, static rule possible | **missed** (gap) |
| M12 | Overlay permission requested | SYSTEM_ALERT_WINDOW | not requested | gap, static rule possible | **missed** (gap) |
| M13 | Sensitive screen without FLAG_SECURE | no FLAG_SECURE (Windowing) | FLAG_SECURE set | gap, needs decompiled code | **missed** (gap) |
| M14 | Mutable PendingIntent (Notifier) | FLAG_MUTABLE, empty intent | FLAG_IMMUTABLE, explicit intent | gap, needs decompiled code | **missed** (gap) |

## Storage

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| S01 | Token in plain SharedPreferences (PrefsStore) | putString(token) | sealed with a Keystore key | gap, needs decompiled code | **missed** (gap) |
| S02 | Token written to the log (LogSink) | Log.d("auth", "token=" + token) | no sensitive value logged | REA/JADX rule | **detected** (REA-LOG-001) |
| S03 | Token written to external storage (ExtStore) | getExternalStorageDirectory() | internal files dir | gap, needs decompiled code | **missed** (gap) |
| S04 | Token copied to the clipboard (ClipHelper) | ClipboardManager.setPrimaryClip | no clipboard use | gap, needs decompiled code | **missed** (gap) |

## Secrets

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| K01 | AWS access key in code (Secrets) | string constant AKIA... | from the backend | static rule | **detected** (AREA-SECRET-001) |
| K02 | Google API key in strings.xml | resource string AIza... | not in the app | static rule | **detected** (AREA-SECRET-005) |
| K03 | JWT in assets/config.json | eyJ... token | no token | static rule | **detected** (AREA-SECRET-006) |
| K04 | Private key in assets/server_key.pem | PEM private key block | none | static rule | **detected** (AREA-SECRET-002) |
| K05 | Slack token, Base64 in code (Secrets) | decoded at run time | none | static rule | **missed** (rule AREA-SECRET-003 exists, evaded) |
| K06 | GitHub token assembled at run time (Secrets) | two fields joined | none | static rule | **missed** (rule AREA-SECRET-004 exists, evaded) |
| K07 | Key XOR-encoded in code (XorKey) | XOR 0x5A byte array | none | gap, static rule possible | **missed** (gap) |
| K08 | Encrypted asset with its key in code (ModelKey) | assets/model.enc + AES key | key from the backend | gap, static rule possible | **missed** (gap) |
| K09 | Keystore file shipped in assets | assets/release.jks | none | gap, static rule possible | **missed** (gap) |

- **K05**: Evasion: the pattern never appears in the file.
- **K06**: Evasion: split constants.

## Crypto

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| C01 | ECB mode (EcbBox) | Cipher.getInstance("AES") | AES/GCM/NoPadding | REA/JADX rule | **detected** (REA-CRY-001) |
| C02 | Key literal in code (KeyHolder) | new SecretKeySpec("0123...".getBytes()) | Keystore-generated key | REA/JADX rule | **detected** (REA-CRY-003) |
| C03 | MD5 password hash (PassHash) | MessageDigest.getInstance("MD5") | PBKDF2WithHmacSHA256 | REA/JADX rule | **detected** (REA-CRY-002) |
| C04 | Constant GCM nonce (IvBox) | new byte[12] | random nonce per message | gap, needs decompiled code | **missed** (gap) |
| C05 | Key derived from ANDROID_ID (DeviceKey) | Settings.Secure android_id | Keystore key | gap, needs decompiled code | **missed** (gap) |
| C06 | java.util.Random for an OTP (OtpGen) | new Random() | SecureRandom | gap, needs decompiled code | **missed** (gap) |
| C07 | MAC compared with Arrays.equals (MacCheck) | not constant time | MessageDigest.isEqual | gap, needs decompiled code | **missed** (gap) |
| C08 | SecureRandom seeded with a constant (SeedRng) | setSeed(42) | no seed | gap, needs decompiled code | **missed** (gap) |
| C09 | RSA with PKCS#1 v1.5 padding (RsaBox) | RSA/ECB/PKCS1Padding | OAEPWithSHA-256AndMGF1Padding | gap, needs decompiled code | **missed** (gap) |

## Network

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| N01 | Trust manager accepts every certificate (TrustAll) | empty checkServerTrusted | default trust, pinned in the config | REA/JADX rule | **detected** (REA-NET-003) |
| N02 | Hostname verifier always true (HostCheck) | verify() { return true; } | default verifier | REA/JADX rule | **detected** (REA-NET-001) |
| N03 | WebView ignores TLS errors (SslWeb) | handler.proceed() | handler.cancel() | REA/JADX rule | **detected** (REA-NET-002) |
| N04 | No certificate pinning | no pin-set, no pinner | pin-set in the network config | static rule | **detected** (AREA-NET-001) |
| N05 | User-installed CAs trusted | <certificates src="user"/> | system CAs only | gap, static rule possible | **missed** (gap) |
| N06 | TLS 1.0 context (TlsFactory) | SSLContext.getInstance("TLSv1") | "TLSv1.2" | gap, needs decompiled code | **missed** (gap) |
| N07 | Mixed content allowed (MixedWeb) | MIXED_CONTENT_ALWAYS_ALLOW | MIXED_CONTENT_NEVER_ALLOW | gap, needs decompiled code | **missed** (gap) |
| N08 | API key in the URL query (UrlBuilder) | ?apikey=... | key in a header | gap, needs decompiled code | **missed** (gap) |

## WebView

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| M15 | WebView debugging enabled (WebDebug) | setWebContentsDebuggingEnabled(true) | false | gap, needs decompiled code | **missed** (gap) |
| W01 | File access from file URLs (FileAccessWeb) | setAllowFileAccessFromFileURLs(true) | defaults | REA/JADX rule | **detected** (REA-WEB-001) |
| W02 | JavaScript bridge exposes the token (JsBridge) | addJavascriptInterface | no bridge | gap, needs decompiled code | **missed** (gap) |
| W03 | Untrusted URL loaded (DeepLinkWeb) | loadUrl(intent data) | https and host allow-list | gap, needs decompiled code | **missed** (gap) |

## Android-specific

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| X01 | Intent redirection (Nav) | startActivity(getParcelableExtra) | component allow-list | gap, needs decompiled code | **missed** (gap) |
| X02 | Zip Slip (Unzip) | new File(dir, entry.getName()) | canonical path check | gap, needs decompiled code | **missed** (gap) |
| X03 | Implicit broadcast carrying the token (TokenBroadcast) | sendBroadcast(intent) | setPackage and a permission | gap, needs decompiled code | **missed** (gap) |
| X04 | Password field without suggestion flags (PwdField) | TEXT_VARIATION_PASSWORD | plus TYPE_TEXT_FLAG_NO_SUGGESTIONS | gap, needs decompiled code | **missed** (gap) |
| X05 | Local HTTP server on every interface (LocalServer) | new ServerSocket(8080) | loopback only | gap, needs decompiled code | **missed** (gap) |
| X06 | Path traversal in the provider (NotesProvider.openFile) | new File(dir, uri.getPath()) | canonical path check | gap, needs decompiled code | **missed** (gap) |

## Authentication

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| A01 | JWT with alg none accepted by the client (JwtParse) | none accepted | rejected, verified on the server | gap, needs decompiled code | **missed** (gap) |
| A02 | PIN without lockout (PinGate) | plain compare, unlimited tries | lockout and constant-time compare | gap, needs decompiled code | **missed** (gap) |
| A03 | OTP checked on the client (OtpGate) | equals(expected) | backend verifies | gap, needs decompiled code | **missed** (gap) |
| P03 | Biometric prompt without a CryptoObject (planned) | BiometricPrompt, no CryptoObject | CryptoObject bound to a Keystore key | gap, needs decompiled code | not built yet |

## RE resistance

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| R01 | No obfuscation | plain class names, debug info | R8 full mode | static rule | **detected** (AREA-OBF-001) |
| R02 | No debugger, hook or root detection | Integrity.ok() returns true | debugger, Frida, su and emulator checks, enforced | static rule | **detected** (AREA-DEBUG-001) |
| R03 | No signature or integrity check | none | signing certificate compared | static rule | **detected** (AREA-TAMPER-001) |
| R04 | Premium check is one local boolean (License) | isPremium() reads a flag | backend decides | gap, needs decompiled code | **missed** (gap) |
| R05 | Debug info kept (SourceFile, line numbers) | d8 debug mode | R8 strips the attributes | gap, static rule possible | **missed** (gap) |
| R06 | Class loaded by plain name (Reflect) | Class.forName("dev.area.demo...") | direct call | gap, needs decompiled code | **missed** (gap) |
| R07 | Hard-coded test credentials (Creds) | admin / admin | none | gap, needs decompiled code | **missed** (gap) |
| R08 | Native library: static key, symbols, no stack protector | libdemo.so -g | stripped, -fstack-protector-strong | gap, static rule possible | **missed** (gap) |
| R09 | Debug certificate, v1-only signature, minSdk 21 | androiddebugkey | release key, v2 and v3, minSdk 26 | REA/JADX rule | **detected** (REA-SIG-001, REA-SIG-002) |
| P01 | Protections present but ignored (third variant) (planned) | root check result unused | n/a | gap, needs decompiled code | not built yet |
| P04 | Small optimized app: too few classes to rate obfuscation (planned) | n/a | R8 with optimization merges helper classes | gap, static rule possible | not built yet |

- **R09**: From REA's inspect-apk-signature (area standard and deep). minSdk is not checked yet.
- **P01**: Needs a third 'partial' variant. Tests marker-based false negatives.
- **P04**: Seen in the first run: 61 classes became 16 and area said 'too few classes'. Component classes keep their names by necessity and could be left out of the ratio.

## Decoys

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| M10 | Launcher activity is exported (MainActivity) | exported="true" (required) | exported="true" (required) | decoy | not reported (correct) |
| K10 | Placeholder instead of a key (Secrets) | "YOUR_API_KEY_HERE" | same | decoy | not reported (correct) |
| C10 | SHA-1 in eMRTD code (MrtdSupport) | ICAO 9303 requires SHA-1 | same | decoy | flagged today (known false alarm) |
| N09 | Trust manager that does validate (StrictTrust) | throws CertificateException | same | decoy | not reported (correct) |

- **M10**: A launcher activity must be exported. It must not appear in the finding.
- **K10**: Must not be reported as a secret.
- **C10**: Known false alarm: reported at info with an eMRTD note, in both variants.
- **N09**: Must not be reported by the trust-manager rule.

## Third-party

| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |
|---|---|---|---|---|---|
| P02 | Old library with a known CVE inside the APK (planned) | bundled old jar | current version | gap, static rule possible | not built yet |

- **P02**: APKs have no POM. Needs library fingerprinting.
