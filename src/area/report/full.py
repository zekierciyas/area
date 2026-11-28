"""The maximum report: the review a senior reviewer would hand over after a deep scan.

Twelve sections in a fixed order. Everything is read from the scan JSON, so the same scan always gives
the same report. Blocks are the format-neutral blocks of model.py, so Markdown, HTML, PDF and DOCX all
carry the same content.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple

from ..compliance import matrix, uncovered_groups

Block = Tuple[Any, ...]
SEV = ["critical", "high", "medium", "low", "info"]
CAT_RE = ("obfuscation", "anti_tamper", "anti_debug")
RE_PREFIX = ("REA-NAT-", "REA-SIG-", "REA-UNITY-", "REA-NATIVE-")
STAGING = ("staging", "stage.", ".stg", "dev.", ".dev", "test.", ".test", "qa.", "uat", "sandbox",
           "internal", "debug", "preprod", "beta.")
# Topics a reviewer always considers, with the rules that speak to each.
TOPICS: List[Tuple[str, Tuple[str, ...], str]] = [
    ("Dynamic code loading and reflection", ("REA-FLOW-005", "REA-REF-001"), ""),
    ("Backup and device transfer", ("AREA-MANIFEST-002",), ""),
    ("Screenshots and recents thumbnails", ("REA-STO-005",), ""),
    ("Keyboard cache of secret fields", ("REA-STO-006",), ""),
    ("Clipboard exposure", ("REA-STO-004", "REA-FLOW-008"), ""),
    ("Secrets in logs", ("REA-LOG-001", "REA-FLOW-006"), ""),
    ("Root, debugger and emulator checks: present and enforced",
     ("AREA-DEBUG-001", "REA-LOGIC-001", "REA-LOGIC-002", "REA-NATIVE-007"), ""),
    ("Repackaging and signature checks", ("AREA-TAMPER-001", "REA-SIG-001", "REA-SIG-002"), ""),
    ("Hidden or encoded secrets", ("REA-SEC-001", "REA-CRY-012", "REA-CRY-003"), ""),
    ("Local servers and open ports", ("REA-NET-006",), ""),
]


def _sev(f: Dict[str, Any]) -> int:
    return SEV.index(f["severity"])


def _pct(f: Dict[str, Any]) -> str:
    return "%d%%" % int(round(f["confidence"] * 100))


def _first_fixes(findings: List[Dict[str, Any]], n: int = 3) -> List[Dict[str, Any]]:
    live = [f for f in findings if not f["inconclusive"] and f.get("tier") != "possible"
            and not f.get("chain") and _sev(f) <= 2]
    live.sort(key=lambda f: (_sev(f), -f["confidence"], {"S": 0, "M": 1, "L": 2}.get(f["effort"], 1), f["id"]))
    return live[:n]


def finding_card(f: Dict[str, Any]) -> List[Block]:
    ev = f["evidence"]
    meta = ["Severity: **%s**" % f["severity"], "Confidence: %s (%s)" % (_pct(f), f.get("tier") or "-"),
            "Basis: %s" % (f.get("basis") or "-"), "Likelihood: %s" % (f.get("likelihood") or "-"),
            "Attacker effort: %s" % f["attacker_effort"], "Fix effort: %s" % f["effort"]]
    if f.get("cwe"):
        meta.append("Weakness: %s" % ", ".join(f["cwe"]))
    out: List[Block] = [("h4", "%s `%s`" % (f["title"], f["id"])), ("p", " | ".join(meta)),
                        ("p", "**Evidence** `%s` (`%s`%s):" % (
                            ev["id"], ev["file"], ":%d" % ev["line"] if ev.get("line") else "")),
                        ("code", ev["snippet"])]
    if ev.get("limitations"):
        out.append(("p", "Limitation: %s" % ev["limitations"]))
    out.append(("p", "**Impact:** %s" % f["impact"]))
    if f.get("attacker_scenario"):
        out.append(("p", "**How an attacker uses it:** %s" % f["attacker_scenario"]))
    if f.get("preconditions"):
        out.append(("p", "**Needs:**"))
        out.append(("ul", list(f["preconditions"])))
    out.append(("p", "**Fix:** %s" % f["fix"]["summary"]))
    fx = f["fix"]
    if fx.get("before"):
        out.append(("p", "Before (%s):" % (fx.get("lang") or "code")))
        out.append(("code", fx["before"]))
    if fx.get("code"):
        out.append(("p", "After:" if fx.get("before") else "Fixed code:"))
        out.append(("code", fx["code"]))
    if f.get("dynamic_check"):
        out.append(("p", "**Check on a device:** %s" % f["dynamic_check"]))
    if f.get("needs_manual_verification"):
        out.append(("p", "**Needs manual verification:** this is a pattern or decompiler result."))
    return out


def flow_card(f: Dict[str, Any]) -> List[Block]:
    out = finding_card(f)[:2]
    out.append(("p", "**Path through the code:**"))
    rows = [[str(i), s.get("role", ""), "%s:%s" % (s.get("file", ""), s.get("line", "")),
             s.get("code", s.get("note", ""))[:120]] for i, s in enumerate(f["flow"], 1)]
    out.append(("table", ["#", "Role", "Where", "Code"], rows))
    return out + finding_card(f)[2:]


def _notes(scan: Dict[str, Any], section: str, fid: str = "") -> List[Block]:
    notes = [n for n in scan.get("reviewer_notes") or []
             if n["section"] == section and (section == "summary" or n.get("finding") == fid)]
    if not notes:
        return []
    return [("p", "**Reviewer notes**"),
            ("ul", ["%s (evidence: %s)" % (n["text"], ", ".join("`%s`" % e for e in n["evidence"]))
                    for n in notes])]


def _verdict(scan: Dict[str, Any], live: List[Dict[str, Any]]) -> str:
    sc = scan["score"]
    crit = [f for f in live if f["severity"] == "critical" and f.get("tier") == "confirmed"]
    high = [f for f in live if f["severity"] == "high"]
    if sc["overall"] is None:
        return "No score: no category could be assessed."
    if crit:
        return ("Not ready to ship. %d critical finding(s) are confirmed and an attacker can use them "
                "without special skill." % len(crit))
    if high:
        return "Needs work before release. %d high severity finding(s) should be fixed first." % len(high)
    if not live:
        return ("No finding counts against the target. That is not proof of safety: the checks are "
                "static, and runtime behavior and the server were not tested.")
    if sc["overall"] >= 80:
        return ("Resistant to casual reverse engineering. Only medium and low items remain. This is "
                "not proof of safety: the checks are static.")
    return "Moderate. No critical or high finding, but the protections are thin."


def build_reviewer_blocks(scan: Dict[str, Any]) -> List[Block]:
    prov, sc = scan["provenance"], scan["score"]
    method = scan.get("method") or {}
    surface = scan.get("surface") or {}
    findings: List[Dict[str, Any]] = scan["findings"]
    live = [f for f in findings if not f["inconclusive"] and f["severity"] != "info"]
    scored = [f for f in live if f.get("tier") != "possible"]
    B: List[Block] = [("title", "Security Review: Reverse-Engineering Resistance")]
    B.append(("lines", ["**Target:** %s" % prov["artifact_name"], "**Type:** %s" % prov["kind"],
                        "**SHA-256:** `%s`" % prov["artifact_sha256"],
                        "**Scanned:** %s" % prov["scan_timestamp"],
                        "**Level:** %s" % (method.get("level") or prov["analysis_mode"])]))

    # 1 ------------------------------------------------------------------ executive summary
    dep = sc["dependencies"]
    B.append(("h2", "1. Executive summary"))
    B.append(("p", "**Verdict:** " + _verdict(scan, scored)))
    if sc["overall"] is not None:
        B.append(("p", "RE resistance: **%d / 100 (grade %s)**, coverage %d%%. Dependency risk: %s." % (
            sc["overall"], sc["grade"], sc["coverage"],
            "**%d / 100 (grade %s)**" % (dep["score"], dep["grade"]) if dep["score"] is not None
            else "inconclusive (no declared dependency list to check, so it is left out)"
            if dep.get("inconclusive") else "not assessed")))
    if sc.get("blind"):
        from .model import blind_text
        B.append(("p", blind_text(sc["blind"])))
    counts = {s: sum(1 for f in scored if f["severity"] == s) for s in SEV[:4]}
    B.append(("p", "Findings that count: " + ", ".join("%d %s" % (counts[s], s) for s in SEV[:4]) +
              ". Listed but not scored: %d possible." % sum(1 for f in live if f.get("tier") == "possible")))
    first = _first_fixes(findings)
    if first:
        B.append(("p", "**Fix these first:**"))
        B.append(("ul", ["**%s** `%s` %s: %s" % (f["severity"].upper(), f["id"], f["title"],
                                                 f["fix"]["summary"]) for f in first]))
    chains = [f for f in findings if f.get("chain")]
    if chains:
        B.append(("p", "**Attack chains:** " + "; ".join(
            "`%s` %s" % (c["id"], c["title"]) for c in chains) + ". See section 6."))
    B.extend(_notes(scan, "summary"))

    # 2 ------------------------------------------------------------------ scope and method
    B.append(("h2", "2. Scope and method"))
    rea = method.get("rea") or {}
    B.append(("lines", ["**Tool:** area %s (scoring v%s)" % (prov["area_version"], sc["scoring_version"]),
                        "**REA:** %s" % (("%s via %s" % (rea.get("version") or "unknown", rea.get("via")))
                                         if rea else "not used"),
                        "**Checks:** %s" % (", ".join(prov["enabled_checks"]) or "none")]))
    steps = method.get("steps") or []
    gaps: List[str] = []
    if steps:
        B.append(("table", ["REA step", "Result", "Findings from it", "Note"],
                  [[s["step"], "skipped" if s["skipped"] else "ok" if s["ok"] else "FAILED",
                    "yes" if s.get("interpreted", True) else "no: evidence saved, not read",
                    s["note"][:140]] for s in steps]))
        unread = [s["step"] for s in steps if not s.get("interpreted", True) and s["ok"] and not s["skipped"]]
        if unread:
            gaps_extra = ["step %s ran, but area does not turn its evidence into findings yet" % x
                          for x in unread]
        else:
            gaps_extra = []
        gaps = ["%s step %s: %s" % ("skipped" if s["skipped"] else "failed", s["step"], s["note"][:100])
                for s in steps if s["skipped"] or not s["ok"]] + gaps_extra
    elif prov["analysis_mode"] == "builtin":
        gaps.append("REA did not run (quick scan): no decompiled code, no flow analysis, no chains")
    B.append(("p", "**What this result does not cover:**"))
    B.append(("ul", gaps + [
        "Runtime behavior: nothing was executed, so hooks, root and emulator checks are judged by "
        "their code, not by trying to bypass them.",
        "Server side: the backend, its authentication and its authorization were not tested.",
        "Findings from pattern or decompiler results can be wrong. Each says so in its basis."]))

    # 3 ------------------------------------------------------------------ attack surface
    B.append(("h2", "3. Attack surface map"))
    if not surface:
        B.append(("p", "The map is built for Android packages only. It was not built for this target."))
    else:
        comps = surface.get("components", [])
        exported = [c for c in comps if c["exported"]]
        B.append(("p", "%d component(s) declared, %d exported." % (len(comps), len(exported))))
        if exported:
            B.append(("table", ["Kind", "Component", "Permission", "Actions"],
                      [[c["kind"], c["name"], c["permission"] or "none (open)",
                        ", ".join(c["actions"]) or ("launcher" if c["launcher"] else "-")]
                       for c in exported]))
        if surface.get("deep_links"):
            B.append(("h4", "Deep links"))
            B.append(("table", ["Scheme", "Host", "Path", "Browsable", "Verified", "Component"],
                      [[d["scheme"], d["host"] or "*", d["path"] or "*", "yes" if d["browsable"] else "no",
                        "yes" if d["verified"] else "no", d["component"]] for d in surface["deep_links"]]))
        perms = surface.get("permissions", [])
        if perms:
            B.append(("h4", "Permissions"))
            B.append(("p", "%d requested, %d sensitive: %s" % (
                len(perms), sum(1 for p in perms if p["dangerous"]),
                ", ".join(p["name"].rsplit(".", 1)[-1] for p in perms if p["dangerous"]) or "none")))
        B.append(("ul", [
            "WebView in code: %s" % ("yes" if surface.get("webview") else "not seen"),
            "Local server socket in code: %s" % ("yes" if surface.get("local_server") else "not seen"),
            "Native libraries: %s" % (", ".join(surface.get("native_libs", [])) or "none"),
            "Network hosts seen in code: %s" % (", ".join(surface.get("endpoints", [])) or "none"),
            "Third-party SDKs recognised: %s" % (", ".join(surface.get("sdks", [])) or "none")]))

    # 4 ------------------------------------------------------------------ findings by severity
    plain = sorted((f for f in scored if not f["flow"] and not f.get("chain")),
                   key=lambda f: (_sev(f), -f["confidence"], f["id"]))
    B.append(("h2", "4. Findings by severity"))
    if not plain:
        B.append(("p", "No findings of this kind."))
    for s in SEV[:4]:
        grp = [f for f in plain if f["severity"] == s]
        if grp:
            B.append(("h3", "%s (%d)" % (s.capitalize(), len(grp))))
            for f in grp:
                B.extend(finding_card(f))
                B.extend(_notes(scan, "finding", f["id"]))

    # 5 ------------------------------------------------------------------ flow findings
    flows = sorted((f for f in scored if f["flow"] and not f.get("chain")),
                   key=lambda f: (_sev(f), f["id"]))
    B.append(("h2", "5. Flow findings"))
    if not flows:
        B.append(("p", "No flow from an outside source to a sensitive sink was proven. This is not a "
                       "guarantee: flows through lambdas, callbacks, reflection and native code are not "
                       "followed."))
    for f in flows:
        B.extend(flow_card(f))
        B.extend(_notes(scan, "finding", f["id"]))

    # 6 ------------------------------------------------------------------ chains
    B.append(("h2", "6. Attack chains"))
    if not chains:
        B.append(("p", "No combination of findings forms a chain."))
    for c in sorted(chains, key=lambda f: (_sev(f), f["id"])):
        B.append(("h4", "%s `%s`" % (c["title"], c["id"])))
        B.append(("p", "Severity **%s**, confidence %s. Members: %s." % (
            c["severity"], _pct(c), ", ".join("`%s`" % m for m in c["chain"]))))
        B.append(("p", "**Combined impact:** %s" % c["impact"]))
        if c.get("attacker_scenario"):
            B.append(("p", "**Scenario:** %s" % c["attacker_scenario"]))
        B.append(("p", "**Break the chain:** %s" % c["fix"]["summary"]))
        B.extend(_notes(scan, "finding", c["id"]))

    # 7 ------------------------------------------------------------------ RE resistance review
    B.append(("h2", "7. Reverse-engineering resistance review"))
    re_f = [f for f in live if f["category"] in CAT_RE or f["id"].startswith(RE_PREFIX)]
    cats = sc["categories"]
    B.append(("table", ["Area", "Score", "Findings"],
              [[k.replace("_", " ").capitalize(), str(cats[k]["score"]) if cats[k]["assessed"]
                else "not assessed", str(cats[k]["findings"])] for k in CAT_RE if k in cats]))
    B.append(("p", "**What an attacker recovers in minutes:** %s" % _minutes(re_f, findings)))
    B.append(("ul", ["`%s` %s: %s" % (f["id"], f["title"], f["impact"]) for f in
                     sorted(re_f, key=lambda f: (_sev(f), f["id"]))] or
                    ["The checks found no weakness in this area. Absence of a finding is not proof."]))

    # 8 ------------------------------------------------------------------ dependencies
    B.append(("h2", "8. Dependency and SDK review"))
    dep_f = [f for f in findings if f["category"] == "third_party" and not f["inconclusive"]]
    inv = [f for f in dep_f if f["id"] in ("REA-SDK-001", "REA-SDK-002")]
    vul = [f for f in dep_f if f["id"] not in ("REA-SDK-001", "REA-SDK-002") and f["severity"] != "info"]
    ran = any(s["step"] == "dependencies" and s["ok"] and not s["skipped"] for s in steps)
    B.append(("p", "Dependency risk: %s. Vulnerability lookup (OSV) %s." % (
        "%d / 100" % dep["score"] if dep["score"] is not None else "not assessed",
        "ran" if any(f["id"].startswith("REA-VULN") for f in dep_f) or ran else
        "did not run (use `--osv` with `area scan --level deep`)")))
    for f in inv:
        B.append(("p", "**%s**" % f["title"]))
        B.append(("code", f["evidence"]["snippet"]))
    if vul:
        B.append(("table", ["Id", "Severity", "Title", "Fix"],
                  [[f["id"], f["severity"], f["title"], f["fix"]["summary"]] for f in vul]))
    elif not inv:
        B.append(("p", "No dependency finding."))
    if surface.get("sdks"):
        B.append(("p", "SDKs recognised in the code (data may leave the app through them): %s."
                  % ", ".join(surface["sdks"])))

    # 9 ------------------------------------------------------------------ low likelihood
    B.append(("h2", "9. Low-likelihood and possible items"))
    ids = {f["id"] for f in live}
    rows = []
    for name, rules, _ in TOPICS:
        hit = [r for r in rules if r in ids]
        rows.append([name, ", ".join(hit) if hit else "no finding (not proof)"])
    stg = [h for h in surface.get("endpoints", []) if any(k in h for k in STAGING)]
    rows.append(["Staging or debug hosts in the code", ", ".join(stg) or "none seen"])
    rows.append(["Analytics and data sharing SDKs", ", ".join(
        s for s in surface.get("sdks", []) if s not in ("OkHttp", "Retrofit", "Glide", "Picasso", "Lottie",
                                                        "ExoPlayer")) or "none recognised"])
    rows.append(["Feature flags and remote config", "not assessed"])
    B.append(("table", ["Topic", "Result"], rows))
    poss = [f for f in live if f.get("tier") == "possible"]
    if poss:
        B.append(("p", "**Possible findings** (thin evidence; listed, never scored):"))
        for f in sorted(poss, key=lambda f: (_sev(f), f["id"])):
            B.extend(finding_card(f))
    low = [f for f in scored if f.get("likelihood") == "low"]
    if low:
        B.append(("p", "**Counted, but unlikely** (needs a rare precondition): " +
                  ", ".join("`%s`" % f["id"] for f in sorted(low, key=lambda f: f["id"]))))

    # 10 ----------------------------------------------------------------- refuted
    B.append(("h2", "10. Refuted false positives"))
    ref = scan.get("refuted") or []
    if ref:
        B.append(("table", ["Id", "File", "Why it was refuted"],
                  [[r["id"], r["file"], r["reason"]] for r in ref]))
    else:
        B.append(("p", "None. No finding was refuted by a deeper check."))

    # 11 ----------------------------------------------------------------- needs device or server
    B.append(("h2", "11. What needs a device or a server to confirm"))
    dyn = [[f["id"], f["severity"], f["dynamic_check"]] for f in sorted(live, key=lambda f: (_sev(f), f["id"]))
           if f.get("dynamic_check")]
    B.append(("table", ["Finding", "Severity", "Check"], dyn) if dyn else ("p", "No dynamic checks listed."))
    B.append(("ul", ["Out of scope: runtime hooking and bypass attempts, backend tests, and network "
                     "interception.",
                     "Findings marked as needing manual verification are pattern or decompiler results."]))

    # 12 ----------------------------------------------------------------- MASVS and appendices
    B.append(("h2", "12. MASVS coverage and appendices"))
    B.append(("p", "OWASP MASVS v2 controls that area checks. \"No findings\" is not a pass. Groups not "
                   "checked: %s." % ", ".join(uncovered_groups())))
    B.append(("table", ["Control", "Status", "Findings"],
              [[r["control"], r["status"], ", ".join(r["findings"]) or "-"] for r in matrix(scan)]))
    B.append(("h3", "Appendix A: evidence index"))
    B.append(("table", ["Finding", "Evidence id", "Where"],
              [[f["id"], f["evidence"]["id"], "%s%s" % (f["evidence"]["file"],
                                                        ":%d" % f["evidence"]["line"] if f["evidence"].get("line") else "")]
               for f in sorted(findings, key=lambda f: (_sev(f), f["id"])) if not f["inconclusive"]]))
    B.append(("h3", "Appendix B: reproduction"))
    B.append(("code", "area scan <target> --level deep --authorized -o scan.json\n"
                      "area report scan.json -f md --audience reviewer -o review.md\n"
                      "area evidence bundle scan.json -o evidence.zip\n"
                      "area evidence verify evidence.zip"))
    return B


def _minutes(re_f: List[Dict[str, Any]], findings: List[Dict[str, Any]]) -> str:
    ids = {f["id"] for f in findings}
    got = []
    if "AREA-OBF-001" in ids:
        got.append("class and method names (readable)")
    if "AREA-OBF-002" in ids:
        got.append("source file names")
    if any(i.startswith("AREA-SECRET") for i in ids):
        got.append("embedded keys")
    if "REA-NAT-005" in ids:
        got.append("native symbols")
    if "REA-UNITY-001" in ids:
        got.append("Unity metadata")
    if "AREA-MANIFEST-001" in ids:
        got.append("a live debugger")
    return (", ".join(got) + ".") if got else "nothing the checks could prove."
