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

## REA findings

Ids look like `REA-XXX-001`. They are imported with `area import`, carry `source: "rea"`, and take
their category, severity and MASVS control from the REA findings file. See
[rea-hybrid.md](rea-hybrid.md).
