# Rule catalog

Every finding id that area can produce. "Libraries" means AAR and dylib targets, where some
severities are lower because protections are the host app's job. Info findings never change the score.
Controls are OWASP MASVS v2.

## Android (APK, AAB, AAR)

| Id | Finding | Category | Severity | MASVS |
|---|---|---|---|---|
| AREA-MANIFEST-000 | Manifest could not be analyzed (inconclusive) | several | info | none |
| AREA-MANIFEST-001 | Application is debuggable (APK, AAB) | anti_debug | critical | RESILIENCE-4 |
| AREA-MANIFEST-002 | Backups are allowed (APK, AAB) | storage | medium | STORAGE-1 |
| AREA-MANIFEST-003 | Cleartext HTTP traffic is allowed (APK, AAB) | network | high | NETWORK-1 |
| AREA-MANIFEST-004 | Exported services, receivers or providers without permission | exposure | medium | PLATFORM-1 |
| AREA-MANIFEST-005 | Exported activities without permission | exposure | low | PLATFORM-1 |
| AREA-OBF-000 | Too few classes to judge name obfuscation (inconclusive) | obfuscation | info | none |
| AREA-OBF-001 | Class names are not, or only partly, obfuscated | obfuscation | high, medium (libraries), low (partly) | RESILIENCE-3 |
| AREA-DEBUG-001 | No debugger, hook or root detection found | anti_debug | medium, low (libraries) | RESILIENCE-1, RESILIENCE-4 |
| AREA-TAMPER-001 | No signature or integrity verification found | anti_tamper | medium, low (libraries) | RESILIENCE-2, RESILIENCE-1 |
| AREA-NET-001 | No certificate pinning found | network | medium, low (libraries) | NETWORK-2 |
| AREA-MANIFEST-006 | Task hijacking surface (allowTaskReparenting) (APK, AAB) | exposure | medium | PLATFORM-1 |
| AREA-NET-002 | User-installed certificate authorities are trusted (network security config) | network | medium | NETWORK-2 |
| AREA-SECRET-007 | Keystore file shipped in the app | secrets | high | CRYPTO-2 |
| AREA-OBF-002 | Source file names are kept in the code | obfuscation | low | RESILIENCE-3 |

## Secrets (all target types)

| Id | Finding | Severity | MASVS |
|---|---|---|---|
| AREA-SECRET-001 | AWS access key ID | high | CRYPTO-2 |
| AREA-SECRET-002 | Private key material | critical | CRYPTO-2 |
| AREA-SECRET-003 | Slack token | high | CRYPTO-2 |
| AREA-SECRET-004 | GitHub token | high | CRYPTO-2 |
| AREA-SECRET-005 | Google API key | medium | CRYPTO-2 |
| AREA-SECRET-006 | JSON Web Token | medium | CRYPTO-2 |

Values are always masked in output. The value may be a placeholder or a restricted key.

## iOS (IPA, dylib)

| Id | Finding | Category | Severity | MASVS |
|---|---|---|---|---|
| IOS-000 | Info.plist or executable could not be analyzed (inconclusive) | several | info | none |
| IOS-001 | Build allows debugger attach (get-task-allow) | anti_debug | critical | RESILIENCE-4 |
| IOS-002 | App Transport Security is disabled | network | high | NETWORK-1 |
| IOS-003 | File sharing exposes the Documents folder | storage | medium | STORAGE-1 |
| IOS-004 | Custom URL schemes are registered | exposure | low | PLATFORM-1 |
| IOS-005 | Executable is not position independent (PIE) | exposure | medium | CODE-4 |
| IOS-006 | No stack protector symbol found | exposure | low | CODE-4 |
| IOS-007 | Local symbols are not stripped | obfuscation | medium, low (libraries) | RESILIENCE-3 |
| IOS-008 | Too few Objective-C classes to judge obfuscation (inconclusive) | obfuscation | info | none |
| IOS-009 | Class names unreadable: binary is encrypted (inconclusive) | obfuscation | info | none |
| IOS-010 | Class names are not, or only partly, obfuscated | obfuscation | high, medium (libraries), low (partly) | RESILIENCE-3 |
| IOS-011 | Strings unreadable: binary is encrypted (inconclusive) | several | info | none |
| IOS-012 | No debugger, jailbreak or hook detection found | anti_debug | medium, low (libraries) | RESILIENCE-1, RESILIENCE-4 |
| IOS-013 | No integrity or attestation check found | anti_tamper | medium, low (libraries) | RESILIENCE-2, RESILIENCE-1 |
| IOS-014 | No certificate pinning found | network | medium, low (libraries) | NETWORK-2 |
| IOS-015 | Keychain items may be accessible without a device lock | storage | medium | STORAGE-1 |
| IOS-016 | Secret scan incomplete: binary is encrypted (inconclusive) | secrets | info | none |

No MASVS control covers memory hardening directly. IOS-005 and IOS-006 use CODE-4 as the closest one.

## JavaScript and Electron

| Id | Finding | Category | Severity | MASVS |
|---|---|---|---|---|
| AREA-JS-000 | Too little application code to rate obfuscation (inconclusive) | obfuscation | info | none |
| AREA-JS-001 | Source code is readable, or minified but not obfuscated | obfuscation | high, medium (minified) | RESILIENCE-3 |
| AREA-JS-002 | Source maps are shipped | obfuscation | high | RESILIENCE-3 |
| AREA-JS-003 | Secret or key files are shipped | secrets | high | CRYPTO-2 |
| AREA-JS-004 | Cleartext http:// endpoints in code | network | low | NETWORK-1 |
| AREA-JS-005 | Login tokens are kept in localStorage or sessionStorage | storage | medium | STORAGE-1 |
| AREA-JS-006 | A message listener does not check the sender's origin | exposure | medium | PLATFORM-2 |
| AREA-JS-007 | Page address or message data is written into HTML or run as code | exposure | high | PLATFORM-2 |
| AREA-WEB-000 | Part of the site could not be fetched (inconclusive) | exposure | info | none |
| AREA-WEB-001 | No Content-Security-Policy, a report-only one, or one that does not stop injected script | exposure | medium, low | PLATFORM-2 |
| AREA-WEB-002 | No Strict-Transport-Security header, or a short max-age | network | medium, low | NETWORK-1 |
| AREA-WEB-003 | The page is served over http | network | high | NETWORK-1 |
| AREA-WEB-004 | The page can be framed by other sites | exposure | low | PLATFORM-2 |
| AREA-WEB-005 | X-Content-Type-Options: nosniff is missing | exposure | low | PLATFORM-2 |
| AREA-WEB-006 | Cookies without Secure or HttpOnly | exposure | medium, low | STORAGE-1 |
| AREA-WEB-007 | Scripts from other origins have no integrity attribute | third_party | low | CODE-3 |
| AREA-WEB-008 | Server software and version are disclosed | exposure | low | CODE-4 |
| AREA-WEB-009 | CORS allows any origin together with credentials | exposure | high | NETWORK-1 |
| AREA-WEB-010 | An https page loads resources over http | network | medium | NETWORK-1 |
| AREA-WEB-011 | The http:// address does not redirect to https | network | medium | NETWORK-1 |
| AREA-WEB-012 | The TLS certificate is not valid or expires soon | network | high, medium, low | NETWORK-1 |
| AREA-WEB-013 | The server negotiates an outdated TLS version | network | high | NETWORK-1 |
| AREA-WEB-014 | A client-side library has known vulnerabilities or is end of life | third_party | medium, low | CODE-3 |
| AREA-WEB-015 | A form sends data over plain http | network | high | NETWORK-1 |
| AREA-ELEC-001 | Node integration is enabled in a renderer | exposure | high | PLATFORM-2 |
| AREA-ELEC-002 | Context isolation is disabled | exposure | high | PLATFORM-2 |
| AREA-ELEC-003 | Web security is disabled | exposure | high | PLATFORM-2 |
| AREA-ELEC-004 | Renderer sandbox is disabled | exposure | medium | PLATFORM-2 |
| AREA-ELEC-005 | Remote module is enabled | exposure | medium | PLATFORM-2 |
| AREA-ELEC-006 | Insecure content is allowed | exposure | medium | PLATFORM-2 |
| AREA-ELEC-007 | DevTools is opened from code | anti_debug | medium | RESILIENCE-4 |
| AREA-ELEC-008 | Inspector or remote debugging flag in code | anti_debug | medium | RESILIENCE-4 |
| AREA-ELEC-009 | Electron fuses could not be read (inconclusive) | anti_tamper, anti_debug | info | none |
| AREA-ELEC-010 | RunAsNode fuse is enabled | anti_tamper | medium | RESILIENCE-2 |
| AREA-ELEC-011 | Node CLI inspect fuse is enabled | anti_debug | high | RESILIENCE-4 |
| AREA-ELEC-012 | NODE_OPTIONS fuse is enabled | anti_debug | medium | RESILIENCE-4 |
| AREA-ELEC-013 | ASAR integrity validation fuse is disabled | anti_tamper | high | RESILIENCE-2 |
| AREA-ELEC-014 | OnlyLoadAppFromAsar fuse is disabled | anti_tamper | medium | RESILIENCE-2 |
| AREA-ELEC-015 | An IPC handler runs a command or code from its argument | exposure | high | PLATFORM-2 |
| AREA-ELEC-016 | shell.openExternal is called with an unchecked URL | exposure | medium | PLATFORM-2 |

Files under `node_modules` are not judged as application code.

## .NET

| Id | Finding | Category | Severity | MASVS |
|---|---|---|---|---|
| AREA-DOTNET-001 | Assembly is not, or only partly, obfuscated | obfuscation | high, low (partly) | RESILIENCE-3 |
| AREA-DOTNET-002 | Build path leaks through the PDB reference | exposure | low | RESILIENCE-3 |
| AREA-DOTNET-003 | Assembly has no Authenticode signature | anti_tamper | medium | RESILIENCE-2 |
| AREA-DOTNET-004 | Assembly is not strong-name signed | anti_tamper | low | RESILIENCE-2 |
| AREA-DOTNET-005 | No debugger detection found | anti_debug | medium | RESILIENCE-4 |
| AREA-DOTNET-006 | Too few names to judge obfuscation (inconclusive) | obfuscation | info | none |
| AREA-DOTNET-007 | Weak cryptography is referenced | secrets | medium | CRYPTO-1 |
| AREA-DOTNET-008 | Certificate validation may be switched off | network | high, medium | NETWORK-1 |
| AREA-DOTNET-009 | The assembly starts external processes | exposure | medium | CODE-4 |
| AREA-DOTNET-010 | SQL text looks built by joining strings | exposure | medium | CODE-4 |
| AREA-DOTNET-011 | An unsafe deserializer is referenced | exposure | high | CODE-4 |

## Code analysis findings (deep)

Found by area's own code engine (`src/area/code`) in the Java that JADX decompiles from APK, AAB and AAR
targets, at the `deep` level. They are pattern, structure and flow checks on decompiled code: they find the
code, not proof that it runs or that an attacker controls the input. `REA-FLOW-*` findings carry the path a
value takes, step by step. Findings in library code (androidx, okhttp, ...) are rated one step lower. Rules
that depend on names (OTP, PIN, premium, isRooted) miss obfuscated code.

| Id | Finding | Category | Severity | MASVS |
|---|---|---|---|---|
| REA-SEC-001 | Secret hidden by encoding or splitting | secrets | high | CRYPTO-2 |
| REA-CRY-004 | IV or nonce is constant | secrets | high | CRYPTO-1 |
| REA-CRY-005 | Key is derived from a device identifier | secrets | medium | CRYPTO-2 |
| REA-CRY-006 | java.util.Random produces a security value | secrets | medium | CRYPTO-1 |
| REA-CRY-007 | Secret value is compared without a constant-time check | secrets | medium | CRYPTO-1 |
| REA-CRY-008 | SecureRandom is seeded with a constant | secrets | high | CRYPTO-1 |
| REA-CRY-009 | RSA uses PKCS#1 v1.5 padding | secrets | medium | CRYPTO-1 |
| REA-CRY-010 | Password-based key derivation uses few iterations | secrets | medium | CRYPTO-1 |
| REA-CRY-011 | Weak cipher algorithm | secrets | medium | CRYPTO-1 |
| REA-CRY-003 | Key material is written into the code | secrets | high | CRYPTO-2 |
| REA-CRY-012 | A constant is hidden with XOR and decoded at run time | obfuscation | low | RESILIENCE-3 |
| REA-NET-004 | Old TLS or SSL protocol | network | medium | NETWORK-1 |
| REA-NET-005 | Secret sent in the URL query | network | medium | NETWORK-1 |
| REA-WEB-002 | JavaScript bridge exposes app code to web content | exposure | medium | PLATFORM-2 |
| REA-WEB-003 | WebView loads a URL that comes from outside the app | exposure | medium | PLATFORM-2 |
| REA-WEB-004 | WebView allows mixed content | network | medium | NETWORK-1 |
| REA-WEB-005 | WebView debugging is switched on | exposure | medium | PLATFORM-2 |
| REA-STO-001 | Secret kept in SharedPreferences | storage | medium | STORAGE-1 |
| REA-STO-002 | File is world readable or writable | storage | high | STORAGE-1 |
| REA-STO-003 | Data is written to external storage | storage | medium | STORAGE-2 |
| REA-STO-004 | Sensitive value is copied to the clipboard | storage | medium | STORAGE-2 |
| REA-STO-005 | No screen capture protection (FLAG_SECURE) | storage | low | PLATFORM-3 |
| REA-STO-006 | Password field lets the keyboard suggest and learn | storage | low | PLATFORM-3 |
| REA-IPC-001 | Mutable PendingIntent | exposure | medium | PLATFORM-1 |
| REA-IPC-002 | Intent taken from an extra is started without a check | exposure | high | PLATFORM-1 |
| REA-IPC-003 | Sensitive data in an implicit broadcast | exposure | medium | PLATFORM-1 |
| REA-IPC-004 | Content provider builds a file path from the URI without a check | exposure | high | PLATFORM-1 |
| REA-IPC-005 | Zip entry name used as a file path (Zip Slip) | exposure | high | STORAGE-2 |
| REA-NET-006 | Local server listens on every network interface | network | medium | NETWORK-1 |
| REA-AUTH-001 | Hard-coded test credentials in the code | secrets | high | AUTH-1 |
| REA-AUTH-002 | JWT with algorithm none is accepted | secrets | high | AUTH-1 |
| REA-AUTH-003 | PIN check has no attempt limit | secrets | medium | AUTH-2 |
| REA-AUTH-004 | One-time code is checked on the device | secrets | medium | AUTH-3 |
| REA-AUTH-005 | A short numeric code is compared with a constant | secrets | medium | AUTH-2 |
| REA-BIZ-001 | Premium or license check is a value kept on the device | anti_tamper | medium | RESILIENCE-2 |
| REA-REF-001 | Class is loaded by its plain name | obfuscation | low | RESILIENCE-3 |
| REA-LOGIC-001 | A protection check is made but nothing acts on its result | anti_debug | medium | RESILIENCE-4 |
| REA-COV-001 | Decompilation was incomplete: some code was not analyzed | obfuscation | info | RESILIENCE-3 |
| REA-LOGIC-002 | A security check allows access when it fails | anti_tamper | high | RESILIENCE-2 |
| REA-FLOW-001 | Outside data reaches a WebView load | exposure | medium | PLATFORM-2 |
| REA-FLOW-002 | Outside data decides which Intent the app starts | exposure | high | PLATFORM-1 |
| REA-FLOW-003 | Outside data decides a file path | exposure | high | PLATFORM-1 |
| REA-FLOW-004 | Outside data is put into an SQL statement | exposure | high | PLATFORM-1 |
| REA-FLOW-005 | Outside data decides a command or a loaded class | exposure | high | CODE-4 |
| REA-FLOW-006 | A secret is written to the log | storage | medium | STORAGE-2 |
| REA-FLOW-007 | A secret is stored in plain preferences | storage | medium | STORAGE-1 |
| REA-FLOW-008 | A secret is put on the clipboard | storage | medium | STORAGE-2 |
| REA-FLOW-009 | A secret is sent in an implicit broadcast | exposure | medium | PLATFORM-1 |
| REA-FLOW-010 | A secret is put into a URL | network | medium | NETWORK-1 |

## Attack chains

A chain names findings that make each other worse and what an attacker gains from the set. It adds no new
evidence and is scored through its members (a chain is never counted twice). Chains are rebuilt on every
import. A baseline entry for a member removes the chain.

| Id | Chain | Category | Members |
|---|---|---|---|
| REA-CHAIN-001 | App data can be read from the device without root | storage | see the finding |
| REA-CHAIN-002 | Another app can read private files through an exported provider | exposure | see the finding |
| REA-CHAIN-003 | A link can open an attacker's page inside the app | exposure | see the finding |
| REA-CHAIN-004 | Traffic can be intercepted and nothing pins the server | network | see the finding |
| REA-CHAIN-005 | The app can be repackaged and re-signed unnoticed | anti_tamper | see the finding |
| REA-CHAIN-006 | Another app can make this app start its internal components | exposure | see the finding |

## Native code findings

From the pseudo code that REA's decompiler (Ghidra, Hopper or another provider) writes for native
functions, at the `deep` level when a provider is installed. Pattern checks on pseudo code.

| Id | Finding | Category | Severity | MASVS |
|---|---|---|---|---|
| REA-NATIVE-001 | Native code calls an unbounded string function | exposure | medium | CODE-4 |
| REA-NATIVE-002 | Native code runs a command built at run time | exposure | high | CODE-4 |
| REA-NATIVE-003 | Native code encrypts with a constant key | secrets | high | CRYPTO-2 |
| REA-NATIVE-004 | Native code uses weak cryptography | secrets | medium | CRYPTO-1 |
| REA-NATIVE-005 | Native code switches TLS certificate checks off | network | high | NETWORK-1 |
| REA-NATIVE-006 | Native code passes a variable as a format string | exposure | low | CODE-4 |
| REA-NATIVE-007 | Native debugger or jailbreak check only returns a value | anti_debug | low | RESILIENCE-4 |

## REA APK signature findings

Read from REA's `inspect-apk-signature` evidence (area `standard` and `deep`, APK only). area reads the
facts REA reports; it does not verify the signatures.

| Id | Finding | Category | Severity | MASVS |
|---|---|---|---|---|
| REA-SIG-001 | APK is signed with the Android debug certificate | anti_tamper | high | RESILIENCE-2 |
| REA-SIG-002 | APK uses only the v1 (JAR) signature scheme | anti_tamper | medium | RESILIENCE-2 |
| REA-SIG-003 | No v3 signature: the signing key cannot be rotated | anti_tamper | low | RESILIENCE-2 |
| REA-SIG-004 | Signature uses a SHA-1 or MD5 digest | anti_tamper | medium | RESILIENCE-2 |
| REA-SIG-005 | Signing schemes disagree about the signer | anti_tamper | medium | RESILIENCE-2 |

## REA native and package findings

Read from REA's `inspect-binary-hardening`, `inspect-android-package` and `inspect-il2cpp-metadata`
(area `standard` and `deep`). One finding names every library that has the weakness.

| Id | Finding | Category | Severity | MASVS |
|---|---|---|---|---|
| REA-NAT-001 | Native code has an executable stack (NX off) | exposure | high | CODE-4 |
| REA-NAT-002 | Native library has no RELRO | exposure | medium | CODE-4 |
| REA-NAT-003 | Native executable is not position independent (no ASLR) | exposure | medium | CODE-4 |
| REA-NAT-004 | Native code is built without stack protector | exposure | low | CODE-4 |
| REA-NAT-005 | Native library keeps its symbol table | obfuscation | low | RESILIENCE-3 |
| REA-NAT-006 | Native library sets RPATH or RUNPATH | exposure | low | CODE-4 |
| REA-NAT-007 | Native binary has no control-flow guard | exposure | low | CODE-4 |
| REA-NAT-008 | Native Mach-O binary has no code signature | anti_tamper | medium | RESILIENCE-2 |
| REA-PKG-001 | App still supports Android below 7.0 (minSdk) | anti_tamper | medium, low | CODE-1 |
| REA-PKG-002 | Target SDK is old | exposure | medium, low | CODE-1 |
| REA-PKG-003 | App requests the draw-over-other-apps permission | exposure | medium | PLATFORM-3 |
| REA-PKG-004 | App requests high-risk permissions | exposure | low | PRIVACY-1 |
| REA-UNITY-001 | Unity IL2CPP metadata is readable | obfuscation | medium | RESILIENCE-3 |
| REA-JNI-001 | Native methods are found by their exported names | obfuscation | low | RESILIENCE-3 |
| REA-JNI-002 | Native methods have no implementation in the shipped libraries | exposure | info | CODE-4 |
| REA-FUSE-001 | file:// pages get extra privileges (Electron fuse) | exposure | medium | PLATFORM-2 |

## REA findings

Ids look like `REA-XXX-001`. They are imported with `area import`, carry `source: "rea"`, and take
their category, severity and MASVS control from the REA findings file. See
[rea-hybrid.md](rea-hybrid.md).
