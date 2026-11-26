"""Attack surface map of an Android package: what an outsider can reach or learn.

Read from the manifest and the archive only (no decompiler needed), so it is the same at every scan
level. Other target kinds return `None` and the report says the map was not built for them.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .models import TargetKind

COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")
DANGEROUS = {
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "WRITE_CONTACTS", "READ_CALL_LOG",
    "CALL_PHONE", "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE",
    "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE",
    "READ_PHONE_STATE", "GET_ACCOUNTS", "QUERY_ALL_PACKAGES", "USE_BIOMETRIC", "USE_FINGERPRINT",
}
SDKS = {
    "com/google/firebase": "Firebase", "com/google/android/gms": "Google Play services",
    "com/facebook": "Facebook SDK", "com/adjust": "Adjust", "com/appsflyer": "AppsFlyer",
    "io/sentry": "Sentry", "com/crashlytics": "Crashlytics", "com/mixpanel": "Mixpanel",
    "com/amplitude": "Amplitude", "com/segment": "Segment", "com/onesignal": "OneSignal",
    "com/braze": "Braze", "com/airbnb/lottie": "Lottie", "okhttp3": "OkHttp",
    "retrofit2": "Retrofit", "com/squareup/picasso": "Picasso", "com/bumptech/glide": "Glide",
    "com/google/android/exoplayer2": "ExoPlayer", "io/flutter": "Flutter",
    "com/unity3d": "Unity", "org/apache/cordova": "Cordova", "com/stripe": "Stripe",
}
URL_RE = re.compile(rb"https?://([A-Za-z0-9._-]{4,80})(?::\d+)?(?:/[\x21-\x7e]{0,60})?")
IGNORE_HOSTS = ("schemas.android.com", "www.w3.org", "xmlpull.org", "apache.org", "example.com",
                "developer.android.com", "developers.google.com", "localhost", "ns.adobe.com",
                "java.sun.com", "xml.org", "www.google.com", "play.google.com")
MAX = 40


def build_surface(path: str, kind: TargetKind) -> Optional[Dict[str, Any]]:
    if kind not in (TargetKind.ANDROID_APK, TargetKind.ANDROID_AAR):
        return None
    from .checks.android import Bundle

    try:
        b = Bundle(path)
        root, problem = b.manifest()
    except Exception:  # an unreadable archive is reported by the checks
        return None
    out: Dict[str, Any] = {"components": [], "deep_links": [], "permissions": [], "native_libs": [],
                           "endpoints": [], "sdks": [], "webview": False, "local_server": False,
                           "note": problem}
    if root is not None:
        pkg = root.get("package", "")
        app = root.child("application")
        for p in root.iter("uses-permission"):
            n = p.get("name") or ""
            short = n.rsplit(".", 1)[-1]
            out["permissions"].append({"name": n, "dangerous": short in DANGEROUS})
        out["permissions"].sort(key=lambda p: (not p["dangerous"], p["name"]))
        for comp in (app.children if app is not None else []):
            if comp.tag not in COMPONENTS:
                continue
            filters = [c for c in comp.children if c.tag == "intent-filter"]
            exp = comp.get("exported")
            exported = exp == "true" or (exp is None and bool(filters))
            name = comp.get("name") or "?"
            if name.startswith("."):
                name = pkg + name
            launcher = any(a.get("name") == "android.intent.action.MAIN" for a in comp.iter("action"))
            out["components"].append({
                "kind": comp.tag, "name": name, "exported": exported,
                "permission": comp.get("permission") or "", "launcher": launcher,
                "actions": sorted({a.get("name") or "" for f in filters for a in f.iter("action")} - {""})[:6]})
            for f in filters:
                cats = {c.get("name") for c in f.iter("category")}
                for d in f.iter("data"):
                    scheme = d.get("scheme")
                    if scheme and scheme not in ("content", "file"):
                        out["deep_links"].append({
                            "component": name, "scheme": scheme, "host": d.get("host") or "",
                            "path": d.get("path") or d.get("pathPrefix") or d.get("pathPattern") or "",
                            "browsable": "android.intent.category.BROWSABLE" in cats,
                            "verified": f.get("autoVerify") == "true"})
        out["components"].sort(key=lambda c: (not c["exported"], c["kind"], c["name"]))
    for n in b.names:
        if n.endswith(".so"):
            parts = n.split("/")
            out["native_libs"].append("%s (%s)" % (parts[-1], parts[1] if len(parts) > 2 else "?"))
    out["native_libs"] = sorted(set(out["native_libs"]))[:MAX]
    hosts, sdks = set(), set()
    for n, blob in b.code_blobs():
        if n.endswith(".so"):
            continue
        for m in URL_RE.finditer(blob):
            h = m.group(1).decode("ascii", "ignore").lower()
            if "." in h and not h.endswith(IGNORE_HOSTS) and h not in IGNORE_HOSTS:
                hosts.add(h)
        if b"android/webkit/WebView" in blob:
            out["webview"] = True
        if b"java/net/ServerSocket" in blob:
            out["local_server"] = True
    for c in b.class_names():
        for prefix, label in SDKS.items():
            if c.startswith(prefix):
                sdks.add(label)
    out["endpoints"] = sorted(hosts)[:MAX]
    out["sdks"] = sorted(sdks)
    return out
