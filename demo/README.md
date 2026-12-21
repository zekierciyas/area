# Demo apps

Two small Android apps that exist to test area against a known answer.

- **vulnerable**: weaknesses added on purpose, listed in [EXPECTED.md](EXPECTED.md). Fake secrets and
  fake endpoints (`*.invalid`). **Never ship a build of it.** Some of the fake keys look like real ones on
  purpose; none of them works anywhere. `.github/secret_scanning.yml` tells GitHub's scanner to skip this folder.
- **hardened**: the same features done carefully, a reference for what area should leave alone. It is
  not a claim of being secure.

Both use a mock backend (`MockBackend`): server responses are canned values and the requests the app
"sends" go to an in-memory journal. The real client (`NetClient`) is compiled in but switched off, so
static analysis sees it.

## Build

No Gradle. The build uses `aapt2`, `javac`, `d8` (vulnerable) or R8 (hardened), `zipalign` and
`apksigner` from the Android SDK, and the NDK for a small native library if one is installed.

```bash
python3 demo/build.py all --out out/demo        # or: vulnerable | hardened, --skip-native
```

The vulnerable APK is signed with a debug certificate, v1 scheme only, `minSdk 21`, `targetSdk 28`. The
hardened one is signed with a release key, v2 and v3, `minSdk 26`. Keys are generated into
`out/demo/keys`.

## Run area on them

```bash
export PYTHONPATH=src
python3 -m area scan out/demo/vulnerable/demo-vulnerable.apk --authorized -o out/demo/vulnerable/scan.json
python3 -m area deep out/demo/vulnerable/demo-vulnerable.apk --authorized -o out/demo/vulnerable/deep
python3 -m area import out/demo/vulnerable/scan.json out/demo/vulnerable/deep/rea-findings.json \
    -o out/demo/vulnerable/merged.json
python3 demo/evaluate.py out/demo/vulnerable/merged.json vulnerable
```

`evaluate.py` prints how many weaknesses area found and lists every mismatch with the ground truth.
For the hardened APK pass `hardened` as the second argument.

## The ground truth

`ground_truth.py` is the source. `render_expected.py` writes `expected.json` and `EXPECTED.md` from
it. Each item says how the weakness appears in each variant and whether area reports it **today**.
That last field is a ratchet: `tests/test_demo.py` fails when the tool does something different, in
either direction. When you add a rule that finds a missed weakness, change `detected` to `True` and
run `python3 demo/render_expected.py`. When a change makes the tool miss something it found before,
the test tells you.

The tests build both APKs and scan them when the Android SDK and `area setup` are present, and skip
that part otherwise. The ground truth checks always run.

## Adding a weakness

1. Add an item to `ground_truth.py` first, with the rules and needles you expect. Write what the
   tool does today, not what you wish it did.
2. Add the code to both variants (`app/vulnerable`, `app/hardened`). Keep the class names the same.
3. Run `python3 demo/render_expected.py`, then the tests.

## What the first runs found

Writing the ground truth first and scanning second showed real defects in area, which are now fixed:

- A rule matched in several files showed only the first one, so a harmless match (eMRTD SHA-1) hid a
  real one (an MD5 password hash). Findings now name the worst file and list the others.
- Classes in the default package, which R8 produces, were not counted, so an obfuscated app was
  judged to have too few classes. Class names now come from the dex tables.
- The hardened build needed optimization off to keep enough classes. With it on, R8 merges them and
  area says "too few classes" (item P04, not fixed yet).

## Version 2: planted flows and decoys

Three flows cross method boundaries on purpose, each with a matching decoy that has a check in the path
(`SafeLinkRouter`, `SafeExporter`, `SafeSessionLog`, present in both variants):

| Item | Flow | Decoy |
|---|---|---|
| V01 | link parameter, `LinkRouter.route`, `PageHost.show`, `loadUrl` | D01 host allow-list |
| V02 | intent extra, `Exporter.save`, `new File(dir, name)` | D02 canonical path check |
| V03 | `getString("token")`, `Log.i` | D03 logs only `token.length()` |

A decoy counts as a false alarm only when it is reported above info (an `also: ... (info)` line or an
info finding is a note, not an alarm). The targets, checked by `tests/test_demo.py`: at least 58 of the
first 65 weaknesses found, no decoy reported, and the hardened app at grade A with nothing above info.

## Other target kinds

`python3 demo/samples.py out/demo/samples` writes a weak and a hardened iOS IPA and Electron asar, and
`SAMPLES` says what each must report (`tests/test_samples.py`). The native cases are R08 in the Android
apps: a library with symbols and no stack protector, and a stripped one with it. They need the NDK, so
the test build skips them and R08 stays `detected=False` there.

## Platform demos

One vulnerable and one hardened build per platform, with the expected result written before the scan
(`EXPECT` in `demo/platforms.py`, checked by `tests/test_platforms.py`).

```
python3 demo/platforms.py build [apk aar dotnet ios js electron]
python3 demo/platforms.py check [apk aar dotnet ios js electron] --level deep
```

Sources are in `demo/dotnet`, `demo/ios`, `demo/js` and `demo/electron`. Limits:

- APK: built by `demo/build.py`, judged by the locked ground truth, not `EXPECT`. The hardened APK is scanned with its mapping.
- AAR: the hardened build scores 89 B without `--mapping` (capped, name rules blind) and 100 A with it.
- .NET: needs `dotnet build`. Authenticode and strong name cannot be made here, so `AREA-DOTNET-003` and
  `AREA-DOTNET-004` are allowed on the hardened build.
- iOS: Objective-C built for macOS, relabelled iOS with `vtool`, ad-hoc signed. No iPhone SDK, so this is
  not a real IPA from Xcode.
- Electron: the `electron` binary is a stand-in Mach-O that carries the fuse wire. It is not real Electron.
- Flutter, Unity, native Windows PE and Swift or UIKit apps cannot be built here.

## Real apps

`python3 scripts/real_world_check.py <your apps> --level deep --save tests/fixtures/real` writes a stable
summary per app (no timestamps or paths). Review the findings by hand once, keep the confirmed summary,
and run with `--check tests/fixtures/real` later: it exits 1 on any new or missing finding or changed
score.

## A release-mode variant

`python3 demo/build.py release-flawed --out out/demo` builds the vulnerable code as a release: not
debuggable, R8 with renamed classes, a release key and v2 and v3 signatures. The weaknesses stay. It is not
part of the ground truth (the needles are class names, which R8 renames); it tests what area finds in code
whose names no longer explain it. `tests/test_demo.py` (`ReleaseBuildTests`) pins the result: flows, TLS,
crypto and secret findings survive; the rules that read names (PIN, OTP, premium) do not, which is the gap
phase 20 of PLAN.md closes.

