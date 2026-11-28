"""Weak and hardened samples for the targets the Android demo does not cover: an iOS app and an
Electron app. They are small synthetic archives, built with the helpers the unit tests use, so a
scan of them has a known answer.

    python3 demo/samples.py out/demo/samples

writes ios-weak.ipa, ios-hardened.ipa, electron-weak.asar and electron-hardened.asar. `SAMPLES` says
what each must report. The Android native cases (a library with and without hardening) are part of the
two Android demo apps (R08), built when the NDK is installed.
"""
from __future__ import annotations

import os
import plistlib
import sys
from typing import Dict, List

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for p in (os.path.join(ROOT, "src"), os.path.join(ROOT, "tests")):
    if p not in sys.path:
        sys.path.insert(0, p)

# What each sample must report: ids that must be present, and whether it must be clean above info.
SAMPLES: Dict[str, Dict[str, object]] = {
    "ios-weak.ipa": {"must": ["IOS-001", "IOS-002", "IOS-003", "IOS-004", "IOS-005", "IOS-006", "IOS-007",
                              "IOS-010", "IOS-012", "IOS-013", "IOS-014", "IOS-015", "AREA-SECRET-001"],
                     "clean": False},
    "ios-hardened.ipa": {"must": [], "clean": True},
    "electron-weak.asar": {"must": ["AREA-ELEC-001", "AREA-ELEC-002", "AREA-ELEC-003", "AREA-ELEC-004",
                                    "AREA-ELEC-007", "AREA-JS-001", "AREA-JS-002", "AREA-JS-003",
                                    "AREA-JS-004", "AREA-SECRET-001"], "clean": False},
    "electron-hardened.asar": {"must": [], "clean": True},
}


def build(out_dir: str) -> List[str]:
    from test_ios import GOOD_NAMES, HARDENED, INFO, OBF_NAMES, make_ipa, make_macho
    from test_web import AWS_KEY, OBF_JS, READABLE_JS, build_asar

    os.makedirs(out_dir, exist_ok=True)
    paths = []

    weak = dict(INFO, NSAppTransportSecurity={"NSAllowsArbitraryLoads": True}, UIFileSharingEnabled=True,
                CFBundleURLTypes=[{"CFBundleURLSchemes": ["myapp"]}])
    ent = plistlib.dumps({"get-task-allow": True})
    p = os.path.join(out_dir, "ios-weak.ipa")
    make_ipa(p, weak, make_macho(flags=0, nlocalsym=500, classnames=GOOD_NAMES,
                                 extra=ent + b"kSecAttrAccessibleAlways"),
             {"config.json": '{"k": "%s"}' % AWS_KEY})
    paths.append(p)

    p = os.path.join(out_dir, "ios-hardened.ipa")
    make_ipa(p, INFO, make_macho(classnames=OBF_NAMES, extra=HARDENED))
    paths.append(p)

    main_js = (b"new BrowserWindow({webPreferences:{nodeIntegration:true,contextIsolation:false,"
               b"webSecurity:!1,sandbox:false}});win.webContents.openDevTools();"
               b"fetch('http://api.example-corp.com/v1');\n")
    p = os.path.join(out_dir, "electron-weak.asar")
    with open(p, "wb") as f:
        f.write(build_asar({"main.js": main_js + READABLE_JS, "bundle.js.map": b"{}", ".env": b"X=1",
                            "cfg.json": ('{"k":"%s"}' % AWS_KEY).encode()}))
    paths.append(p)

    p = os.path.join(out_dir, "electron-hardened.asar")
    with open(p, "wb") as f:
        f.write(build_asar({"main.js": OBF_JS}))
    paths.append(p)
    return paths


if __name__ == "__main__":
    for path in build(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "out", "demo", "samples")):
        print("wrote " + path)
