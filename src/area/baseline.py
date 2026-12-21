"""Baselines: accepted risks that stay visible in reports but leave the score.

File format::

    {"version": 1, "entries": [
        {"id": "AREA-OBF-001", "category": "obfuscation", "reason": "...",
         "accepted_on": "2026-11-25", "expires": "2027-02-01"}]}

An entry needs a reason. It stops applying after its expiry date, so accepted risks are
reviewed again. Matching is by finding id and category.
"""
from __future__ import annotations

import datetime as dt
import re
from typing import Any, Dict, List, Optional, Tuple

from .models import ScanResult

VERSION = 1
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MAX_REASON = 500


def _date(value: Any, label: str) -> dt.date:
    if not isinstance(value, str) or not DATE_RE.match(value):
        raise ValueError("%s must be a YYYY-MM-DD date" % label)
    try:
        return dt.date.fromisoformat(value)
    except ValueError:
        raise ValueError("%s is not a valid date" % label)


def create_baseline(scan: Dict[str, Any], reason: str, ids: Optional[List[str]] = None,
                    expires: Optional[str] = None, today: Optional[dt.date] = None,
                    existing: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    reason = (reason or "").strip()
    if not reason:
        raise ValueError("a reason is required to accept a risk")
    if len(reason) > MAX_REASON:
        raise ValueError("reason is longer than %d characters" % MAX_REASON)
    today = today or dt.date.today()
    if expires is not None and _date(expires, "expires") <= today:
        raise ValueError("expires must be after today")
    candidates = [f for f in scan["findings"] if f["severity"] != "info"
                  and not f.get("inconclusive")]
    if ids:
        known = {f["id"] for f in candidates}
        missing = [i for i in ids if i not in known]
        if missing:
            raise ValueError("no such finding in the scan: %s" % ", ".join(missing))
        candidates = [f for f in candidates if f["id"] in ids]
    entries: List[Dict[str, Any]] = list((existing or {}).get("entries", []))
    have = {(e["id"], e.get("category")) for e in entries}
    for f in candidates:
        if (f["id"], f["category"]) in have:
            continue
        e = {"id": f["id"], "category": f["category"], "reason": reason,
             "accepted_on": today.isoformat()}
        if expires:
            e["expires"] = expires
        entries.append(e)
    return {"version": VERSION, "entries": entries}


def validate_baseline(data: Any) -> List[Dict[str, Any]]:
    if not isinstance(data, dict) or data.get("version") != VERSION \
            or not isinstance(data.get("entries"), list):
        raise ValueError("not a version %d baseline file" % VERSION)
    for e in data["entries"]:
        if not isinstance(e, dict) or not e.get("id") or not str(e.get("reason", "")).strip():
            raise ValueError("every baseline entry needs an id and a reason")
        _date(e.get("accepted_on"), "accepted_on")
        if e.get("expires") is not None:
            _date(e["expires"], "expires")
    return data["entries"]


def apply_baseline(scan: Dict[str, Any], baseline: Dict[str, Any],
                   today: Optional[dt.date] = None) -> Tuple[Dict[str, Any], List[str]]:
    """Move accepted findings out of the score. Returns the new scan dict and notes."""
    entries = validate_baseline(baseline)
    today = today or dt.date.today()
    result = ScanResult.from_dict(scan)
    notes: List[str] = []
    active = {}
    for e in entries:
        if e.get("expires") and _date(e["expires"], "expires") < today:
            notes.append("expired, applies again: %s (expired %s)" % (e["id"], e["expires"]))
            continue
        active[(e["id"], e.get("category"))] = e
    kept = []
    for f in result.findings:
        e = active.get((f.id, f.category.value)) or active.get((f.id, None))
        if e and not f.inconclusive and f.severity.value != "info":
            result.accepted.append({
                "id": f.id, "category": f.category.value, "severity": f.severity.value,
                "title": f.title, "reason": str(e["reason"])[:MAX_REASON],
                "accepted_on": e["accepted_on"], "expires": e.get("expires") or ""})
        else:
            kept.append(f)
    # an attack chain with an accepted member is accepted with it: the risk was taken knowingly
    accepted_ids = {a["id"] for a in result.accepted}
    for f in list(kept):
        if f.chain and set(f.chain) & accepted_ids:
            kept.remove(f)
            notes.append("chain %s left out: it includes an accepted finding" % f.id)
    result.findings = kept
    stale = [k[0] for k in active if not any(a["id"] == k[0] for a in result.accepted)]
    for ident in sorted(set(stale)):
        notes.append("baseline entry matches no finding (fixed or renamed?): %s" % ident)
    return result.to_dict(), notes
