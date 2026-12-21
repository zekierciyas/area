"""`area explain`: a rule or a command in plain words."""
from __future__ import annotations

import difflib
from typing import List

from . import catalog
from .commands_help import BY_NAME, COMMANDS
from .compliance import CONTROLS, controls_for
from .ui import Term

SEV_STYLE = {"critical": "red", "high": "orange", "medium": "amber", "low": "blue", "info": "gray"}


def _wrap(text: str, width: int, indent: str = "  ") -> List[str]:
    import textwrap

    return [indent + l for l in textwrap.wrap(text, width=max(30, width - len(indent)))] or [indent]


def suggestions(word: str) -> List[str]:
    pool = list(catalog.CATALOG) + list(BY_NAME)
    return difflib.get_close_matches(word.upper() if "-" in word else word, pool, n=4, cutoff=0.5)


def explain_rule(rule_id: str, t: Term, width: int = 88) -> bool:
    e = catalog.lookup(rule_id)
    if not e:
        return False
    rid = rule_id.upper()
    sev = e["severity"].split(" ")[0]
    t.write()
    t.write("%s  %s" % (t.c(rid, "teal", "bold"), t.c(e["title"], "bold")))
    controls = controls_for({"id": rid, "masvs": None})
    chips = ["severity: " + e["severity"], "category: " + e["category"]]
    if controls:
        chips.append("MASVS: " + ", ".join(c.replace("MASVS-", "") for c in controls))
    t.write(t.c("  " + "   ".join(chips), SEV_STYLE.get(sev, "gray")))
    for head, key in (("Why it matters", "why"), ("How an attacker uses it", "attack"),
                      ("How to fix it", "fix"), ("How area finds it", "how")):
        t.write()
        t.write(t.c(head, "bold"))
        for line in _wrap(e[key], width):
            t.write(line)
    t.write()
    t.write(t.c("Next: area fix <scan.json> %s" % rid, "gray"))
    return True


def explain_command(name: str, t: Term, width: int = 88) -> bool:
    c = BY_NAME.get(name)
    if not c:
        return False
    t.write()
    t.write("%s  %s" % (t.c("area " + c["name"], "teal", "bold"), c["summary"]))
    t.write()
    t.write(t.c("Usage", "bold"))
    t.write("  " + c["usage"])
    if c["details"]:
        t.write()
        for d in c["details"]:
            for line in _wrap(d, width):
                t.write(line)
    if c["modes"]:
        t.write()
        t.write(t.c("Modes", "bold"))
        pad = max(len(m[0]) for m in c["modes"]) + 2
        for m in c["modes"]:
            t.write("  %s%s" % (t.c(m[0].ljust(pad), "teal"), m[1]))
    if c["examples"]:
        t.write()
        t.write(t.c("Examples", "bold"))
        for ex in c["examples"]:
            t.write("  " + ex)
    return True


def explain_index(t: Term) -> None:
    t.write(t.c("Rules", "bold") + "  area explain <RULE-ID>, for example AREA-OBF-001")
    fam = sorted({k.rsplit("-", 1)[0] for k in catalog.CATALOG})
    t.write("  families: " + ", ".join(fam))
    t.write()
    t.write(t.c("Commands", "bold") + "  area explain <command>")
    t.write("  " + ", ".join(c["name"] for c in COMMANDS))


def explain(word: str, t: Term, width: int = 88) -> int:
    if not word:
        explain_index(t)
        return 0
    if explain_rule(word, t, width) or explain_command(word.lower(), t, width):
        return 0
    s = suggestions(word)
    t.write("No rule or command called '%s'." % word)
    if s:
        t.write("Did you mean: " + ", ".join(s))
    return 2
