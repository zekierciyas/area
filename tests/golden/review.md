# Security Review: Reverse-Engineering Resistance

**Target:** a.apk  
**Type:** android_apk  
**SHA-256:** `0000000000000000000000000000000000000000000000000000000000000000`  
**Scanned:** 2026-01-01T00:00:00+00:00  
**Level:** deep  

## 1. Executive summary

**Verdict:** Not ready to ship. 1 critical finding(s) are confirmed and an attacker can use them without special skill.

RE resistance: **59 / 100 (grade F)**, coverage 37%. Dependency risk: not assessed.

Findings that count: 1 critical, 0 high, 1 medium, 0 low. Listed but not scored: 1 possible.

**Fix these first:**

- **CRITICAL** `AREA-MANIFEST-001` Application is debuggable: remove it
- **MEDIUM** `REA-FLOW-001` Outside data reaches a WebView load: check the host

## 2. Scope and method

**Tool:** area 0.2.0 (scoring v5)  
**REA:** 6.10.1 via mcp  
**Checks:** manifest, rea  

| REA step | Result | Findings from it | Note |
|---|---|---|---|
| audit | ok | yes | fine |
| native-code | skipped | yes | no decompiler |

**What this result does not cover:**

- skipped step native-code: no decompiler
- Runtime behavior: nothing was executed, so hooks, root and emulator checks are judged by their code, not by trying to bypass them.
- Server side: the backend, its authentication and its authorization were not tested.
- Findings from pattern or decompiler results can be wrong. Each says so in its basis.

## 3. Attack surface map

1 component(s) declared, 1 exported.

| Kind | Component | Permission | Actions |
|---|---|---|---|
| activity | p.Main | none (open) | launcher |

#### Permissions

1 requested, 1 sensitive: CAMERA

- WebView in code: yes
- Local server socket in code: not seen
- Native libraries: none
- Network hosts seen in code: staging.example.org
- Third-party SDKs recognised: Firebase

## 4. Findings by severity

### Critical (1)

#### Application is debuggable `AREA-MANIFEST-001`

Severity: **critical** | Confidence: 100% (confirmed) | Basis: manifest | Likelihood: high | Attacker effort: hours | Fix effort: M | Weakness: CWE-489

**Evidence** `f1c716827c1ac27d` (`AndroidManifest.xml`):

```
android:debuggable="true"
```

**Impact:** impact

**How an attacker uses it:** adb or a repackaged install attaches jdb or Frida, reads memory and calls internal methods.

**Needs:**

- the attacker can install the build or connect adb

**Fix:** remove it

Before (kotlin):

```
android { buildTypes { release { isDebuggable = true } } }
```

After:

```
android { buildTypes { release { isDebuggable = false } } }
```

**Check on a device:** Run `adb shell run-as <package>` or attach jdb to the process.

## 5. Flow findings

#### Outside data reaches a WebView load `REA-FLOW-001`

Severity: **medium** | Confidence: 90% (confirmed) | Basis: flow | Likelihood: medium | Attacker effort: hours | Fix effort: M | Weakness: CWE-79

**Path through the code:**

| # | Role | Where | Code |
|---|---|---|---|
| 1 | source | A.java:3 | getIntent() |
| 2 | sink | B.java:9 | loadUrl(u) |

**Evidence** `41c7f6b3f4fd2a0c` (`jadx:B.java`:9):

```
loadUrl(u)
```

**Impact:** impact

**How an attacker uses it:** Input from outside reaches the sink along the path shown, so an attacker who can reach the entry point chooses what the sink receives.

**Needs:**

- the attacker can send the link or intent to the app

**Fix:** check the host

Before (java):

```
webView.loadUrl(getIntent().getData().toString());
```

After:

```
Uri u = getIntent().getData();
if (u != null && "https".equals(u.getScheme())
    && ALLOWED_HOSTS.contains(u.getHost())) webView.loadUrl(u.toString());
```

**Check on a device:** Send the entry point a URL of your own and see whether the WebView loads it.

## 6. Attack chains

No combination of findings forms a chain.

## 7. Reverse-engineering resistance review

| Area | Score | Findings |
|---|---|---|
| Obfuscation | not assessed | 0 |
| Anti tamper | not assessed | 0 |
| Anti debug | 60 | 1 |

**What an attacker recovers in minutes:** a live debugger.

- `AREA-MANIFEST-001` Application is debuggable: impact

## 8. Dependency and SDK review

Dependency risk: not assessed. Vulnerability lookup (OSV) did not run (use `--osv` with `area scan --level deep`).

No dependency finding.

SDKs recognised in the code (data may leave the app through them): Firebase.

## 9. Low-likelihood and possible items

| Topic | Result |
|---|---|
| Dynamic code loading and reflection | no finding (not proof) |
| Backup and device transfer | no finding (not proof) |
| Screenshots and recents thumbnails | REA-STO-005 |
| Keyboard cache of secret fields | no finding (not proof) |
| Clipboard exposure | no finding (not proof) |
| Secrets in logs | no finding (not proof) |
| Root, debugger and emulator checks: present and enforced | no finding (not proof) |
| Repackaging and signature checks | no finding (not proof) |
| Hidden or encoded secrets | no finding (not proof) |
| Local servers and open ports | no finding (not proof) |
| Staging or debug hosts in the code | staging.example.org |
| Analytics and data sharing SDKs | Firebase |
| Feature flags and remote config | not assessed |

**Possible findings** (thin evidence; listed, never scored):

#### No screen capture protection `REA-STO-005`

Severity: **low** | Confidence: 30% (possible) | Basis: decompiled | Likelihood: low | Attacker effort: hours | Fix effort: M | Weakness: CWE-200

**Evidence** `682cae1657150831` (`jadx:C.java`:4):

```
setContentView
```

**Impact:** impact

**How an attacker uses it:** An attacker who reads the code or the app's traffic uses it.

**Needs:**

- the attacker can screenshot or record the screen

**Fix:** set the flag

Before (java):

```
// no flag set
```

After:

```
getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                     WindowManager.LayoutParams.FLAG_SECURE);
```

**Check on a device:** Take a screenshot on the sensitive screen and check the result.

**Needs manual verification:** this is a pattern or decompiler result.

## 10. Refuted false positives

None. No finding was refuted by a deeper check.

## 11. What needs a device or a server to confirm

| Finding | Severity | Check |
|---|---|---|
| AREA-MANIFEST-001 | critical | Run `adb shell run-as <package>` or attach jdb to the process. |
| REA-FLOW-001 | medium | Send the entry point a URL of your own and see whether the WebView loads it. |
| REA-STO-005 | low | Take a screenshot on the sensitive screen and check the result. |

- Out of scope: runtime hooking and bypass attempts, backend tests, and network interception.
- Findings marked as needing manual verification are pattern or decompiler results.

## 12. MASVS coverage and appendices

OWASP MASVS v2 controls that area checks. "No findings" is not a pass. Groups not checked: Auth, Privacy.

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

### Appendix A: evidence index

| Finding | Evidence id | Where |
|---|---|---|
| AREA-MANIFEST-001 | f1c716827c1ac27d | AndroidManifest.xml |
| REA-FLOW-001 | 41c7f6b3f4fd2a0c | jadx:B.java:9 |
| REA-STO-005 | 682cae1657150831 | jadx:C.java:4 |

### Appendix B: reproduction

```
area scan <target> --level deep --authorized -o scan.json
area report scan.json -f md --audience reviewer -o review.md
area evidence bundle scan.json -o evidence.zip
area evidence verify evidence.zip
```
