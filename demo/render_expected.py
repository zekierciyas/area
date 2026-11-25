"""Render demo/expected.json and demo/EXPECTED.md from ground_truth.py.

Run: python3 demo/render_expected.py   (the test checks that both files are up to date)
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ground_truth as g  # noqa: E402

GROUP_TITLES = [
    ("manifest", "Manifest and platform"), ("storage", "Storage"), ("secrets", "Secrets"),
    ("crypto", "Crypto"), ("network", "Network"), ("webview", "WebView"),
    ("android", "Android-specific"), ("auth", "Authentication"), ("resilience", "RE resistance"),
    ("decoy", "Decoys"), ("third_party", "Third-party"),
]
CLASS_TEXT = {
    "static": "static rule", "decompiled": "REA/JADX rule", "gap-static": "gap, static rule possible",
    "gap-decompiled": "gap, needs decompiled code", "gap-dynamic": "gap, dynamic only",
    "decoy": "decoy",
}


def status(i):
    if i["class"] == "decoy":
        return "flagged today (known false alarm)" if i["detected"] else "not reported (correct)"
    if i["detected"]:
        return "**detected** (%s)" % ", ".join(i["rules"])
    if i["rules"]:
        return "**missed** (rule %s exists, evaded)" % ", ".join(i["rules"])
    return "**missed** (gap)"


def render():
    items = g.ITEMS
    real = [i for i in items if i["class"] != "decoy" and i["implemented"]]
    det = [i for i in real if i["detected"]]
    out = ["# Demo ground truth", "",
           "Generated from `demo/ground_truth.py` by `demo/render_expected.py`. Do not edit by hand.", "",
           "Two Android apps with the same structure and the same mock backend:", "",
           "- **vulnerable**: weaknesses added on purpose. Fake secrets, fake endpoints (`*.invalid`). Do "
           "not publish.",
           "- **hardened**: the same features done carefully. A reference, not a claim of being secure.", "",
           "The backend is mocked in the app (`MockBackend`): server responses are canned and sent "
           "requests are written to an in-memory journal. The real client code (`RealBackend`) is "
           "compiled in but switched off, so static analysis sees it.", "",
           "## How to read this", "",
           "`detected` is a ratchet. It states what area does **today** on the vulnerable variant. "
           "`tests/test_demo.py` fails when the tool does something else, in either direction, so every "
           "improvement and every regression has to be written down here.", "",
           "## Summary", "",
           "- Items in version 1: %d real weaknesses and %d decoys." % (
               len(real), sum(1 for i in items if i["class"] == "decoy")),
           "- Expected to be detected today: **%d of %d (%d%%)**." % (
               len(det), len(real), round(100 * len(det) / len(real))),
           "- Expected scores: vulnerable at most %d (grade %s). Hardened at least %d (grade %s) with at "
           "least %d%% coverage." % (
               g.EXPECTED_SCORES["vulnerable"]["max_overall"], g.EXPECTED_SCORES["vulnerable"]["grade"],
               g.EXPECTED_SCORES["hardened"]["min_overall"], g.EXPECTED_SCORES["hardened"]["grade"],
               g.EXPECTED_SCORES["hardened"]["min_coverage"]),
           "- The hardened variant may still report: " + "; ".join(
               "`%s` (%s)" % kv for kv in g.HARDENED_ALLOWED.items()) + ".", ""]
    for key, title in GROUP_TITLES:
        group = [i for i in items if i["group"] == key]
        if not group:
            continue
        out += ["## " + title, "", "| Id | Weakness | Vulnerable | Hardened (correct use) | Class | area today |",
                "|---|---|---|---|---|---|"]
        for i in group:
            title_ = i["title"] + ("" if i["implemented"] else " (planned)")
            out.append("| %s | %s | %s | %s | %s | %s |" % (
                i["id"], title_, i["vulnerable"].replace("|", "/"), i["hardened"].replace("|", "/"),
                CLASS_TEXT[i["class"]], status(i) if i["implemented"] else "not built yet"))
        notes = [i for i in group if i["note"]]
        if notes:
            out.append("")
            out += ["- **%s**: %s" % (i["id"], i["note"]) for i in notes]
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def main():
    with open(os.path.join(HERE, "expected.json"), "w", encoding="utf-8") as f:
        json.dump({"version": 1, "items": g.ITEMS, "scores": g.EXPECTED_SCORES,
                   "hardened_allowed": g.HARDENED_ALLOWED}, f, indent=2, ensure_ascii=False)
        f.write("\n")
    with open(os.path.join(HERE, "EXPECTED.md"), "w", encoding="utf-8") as f:
        f.write(render())


if __name__ == "__main__":
    main()
