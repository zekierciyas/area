# Reverse-Engineering Resistance Report

**Target:** a.apk  
**Type:** android_apk  
**SHA-256:** `0000000000000000000000000000000000000000000000000000000000000000`  
**Scanned:** 2026-01-01T00:00:00+00:00  
**Analysis mode:** hybrid  
**Tool version:** area 0.2.0 (scoring v5)  

## Summary

**Overall score (RE resistance): 59 / 100 (grade F)**

Overall score is the RE resistance score: how hard the target is to reverse engineer or tamper with. Coverage: 37% of its weight was assessed. It covers only assessed categories.

The RE resistance score is capped at 59 because of a critical finding with confidence of at least 80%.

Dependency risk: not assessed. No dependency check ran.

Findings: 1 critical, 0 high, 1 medium, 1 low, 0 info

## Categories

| Category | Weight | Score | Findings |
|---|---|---|---|
| Obfuscation | 20 | not assessed | 0 |
| Anti-tamper | 15 | not assessed | 0 |
| Anti-debug and anti-hook | 15 | 60 | 1 |
| Secrets and keys | 15 | not assessed | 0 |
| Network security | 10 | not assessed | 0 |
| Data storage | 10 | 100 | 0 |
| Exposed surface | 10 | 89 | 1 |
| Third-party code | - | not assessed | 0 |

## Findings by category

### Anti-debug and anti-hook

#### Application is debuggable `AREA-MANIFEST-001`

Severity: **critical** | Attacker effort: hours | Fix effort: M | Confidence: 100% | MASVS: MASVS-RESILIENCE-4

**Evidence** (`AndroidManifest.xml`):

```
android:debuggable="true"
```

**Impact:** impact

**Fix:** remove it

```
android { buildTypes { release { isDebuggable = false } } }
```

### Data storage

#### No screen capture protection `REA-STO-005`

Severity: **low** | Attacker effort: hours | Fix effort: M | Confidence: 30% | MASVS: MASVS-PLATFORM-3

**Evidence** (`jadx:C.java`):

```
setContentView
```

**Impact:** impact

**Fix:** set the flag

```
getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                     WindowManager.LayoutParams.FLAG_SECURE);
```

### Exposed surface

#### Outside data reaches a WebView load `REA-FLOW-001`

Severity: **medium** | Attacker effort: hours | Fix effort: M | Confidence: 90% | MASVS: MASVS-PLATFORM-2

**Evidence** (`jadx:B.java`):

```
loadUrl(u)
```

**Impact:** impact

**Fix:** check the host

```
Uri u = getIntent().getData();
if (u != null && "https".equals(u.getScheme())
    && ALLOWED_HOSTS.contains(u.getHost())) webView.loadUrl(u.toString());
```

## MASVS coverage

OWASP MASVS v2 controls that area checks. "No findings" is not a pass: the checks are heuristics. Groups area does not check: Auth, Privacy.

| Control | Status | Findings |
|---|---|---|
| MASVS-STORAGE-1 | no findings | - |
| MASVS-CRYPTO-2 | not assessed | - |
| MASVS-NETWORK-1 | no findings | - |
| MASVS-NETWORK-2 | not assessed | - |
| MASVS-PLATFORM-1 | no findings | - |
| MASVS-PLATFORM-2 | findings | REA-FLOW-001 |
| MASVS-CODE-3 | no findings | - |
| MASVS-CODE-4 | not assessed | - |
| MASVS-RESILIENCE-1 | not assessed | - |
| MASVS-RESILIENCE-2 | not assessed | - |
| MASVS-RESILIENCE-3 | not assessed | - |
| MASVS-RESILIENCE-4 | findings | AREA-MANIFEST-001 |

## Scope and limitations

- Checks run: manifest, rea.
- Not assessed: Obfuscation, Anti-tamper, Secrets and keys, Network security, Third-party code.
- Hybrid analysis: built-in checks plus REA deep analysis (0 REA finding(s)).
- String and name heuristics can miss protections that are packed or encrypted, and can flag placeholders. Confidence is shown per finding.
- Secret values are masked in this report.
