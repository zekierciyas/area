"""What each rule means, in plain words: `area explain <rule-id>` reads this.

Each entry: title, severity, category, why it matters, how an attacker uses it, how to fix it, how
area finds it (and what that can miss). Keep every field to a sentence or two.
"""
from __future__ import annotations

from typing import Dict, Optional

F = ("title", "severity", "category", "why", "attack", "fix", "how")


def _e(*v: str) -> Dict[str, str]:
    return dict(zip(F, v))


SECRET_FIX = ("Remove the value from the app, rotate the exposed credential, and issue short-lived "
              "credentials from your backend. Restrict keys by package name and signing certificate.")
SECRET_ATT = "Anyone can unpack the app and copy the value. They then act as your app, from anywhere."
SECRET_HOW = ("Pattern match over every file in the package, including resources and assets. It misses "
              "values that are split, encoded or encrypted, and it can flag placeholders.")

CATALOG: Dict[str, Dict[str, str]] = {
    # ---- Android manifest
    "AREA-MANIFEST-000": _e("Manifest could not be analyzed", "info", "several",
        "Manifest checks (debuggable, backup, cleartext, exported components) did not run.",
        "Nothing to exploit. It only means this part of the audit is missing.",
        "Scan an APK or AAR, or decode the AAB manifest first.",
        "The manifest was missing or not parseable (an AAB manifest is protobuf)."),
    "AREA-MANIFEST-001": _e("Application is debuggable", "critical", "anti_debug",
        "A debuggable build lets anyone attach a debugger and inspect or change the running app.",
        "adb or a repackaged install attaches jdb or Frida, reads memory and calls internal methods.",
        "Never ship debuggable builds. Remove android:debuggable from release builds.",
        "Reads android:debuggable from the manifest. Exact, but it only sees the manifest."),
    "AREA-MANIFEST-002": _e("Backups are allowed", "medium", "storage",
        "App data can be copied off the device with adb backup, exposing local storage for offline study.",
        "An attacker with a short USB session extracts databases and preferences and reads them later.",
        "Set android:allowBackup=\"false\", or limit what is backed up with data extraction rules.",
        "Reads android:allowBackup. A missing attribute counts as true, which is Android's default."),
    "AREA-MANIFEST-003": _e("Cleartext HTTP traffic is allowed", "high", "network",
        "Traffic can be read and changed on the network, and it shows the API to anyone watching.",
        "On shared Wi-Fi an attacker reads requests, steals tokens and rewrites responses.",
        "Set usesCleartextTraffic to false and use HTTPS everywhere, with a network security config.",
        "Reads android:usesCleartextTraffic. It does not look at URLs in code."),
    "AREA-MANIFEST-004": _e("Exported services, receivers or providers without permission", "medium",
        "exposure",
        "Other apps can call these components, and an attacker learns the internal interface from them.",
        "A malicious app on the same device sends crafted intents or reads provider data.",
        "Set exported=false, or protect each component with a signature permission.",
        "Reads the manifest: exported=true, or an intent filter without an exported attribute."),
    "AREA-MANIFEST-005": _e("Exported activities without permission", "low", "exposure",
        "Exported activities widen the entry points an attacker can drive. Launcher activities are excluded.",
        "Another app or a web page starts the activity with chosen extras.",
        "Export only activities that must be reachable and validate every extra they read.",
        "Reads the manifest. Whether the activity validates its input is not checked."),
    # ---- secrets (all targets)
    "AREA-SECRET-001": _e("Hardcoded secret: AWS access key ID", "high", "secrets",
        "An AWS key in the app gives its permissions to everyone who unpacks it.", SECRET_ATT, SECRET_FIX,
        SECRET_HOW),
    "AREA-SECRET-002": _e("Hardcoded secret: Private key material", "critical", "secrets",
        "A private key in the app is public the moment the app ships.",
        "Copy the key and sign or decrypt as the owner.", SECRET_FIX, SECRET_HOW),
    "AREA-SECRET-003": _e("Hardcoded secret: Slack token", "high", "secrets",
        "A Slack token lets anyone read or post in your workspace.", SECRET_ATT, SECRET_FIX, SECRET_HOW),
    "AREA-SECRET-004": _e("Hardcoded secret: GitHub token", "high", "secrets",
        "A GitHub token can read or change your repositories.", SECRET_ATT, SECRET_FIX, SECRET_HOW),
    "AREA-SECRET-005": _e("Hardcoded secret: Google API key", "medium", "secrets",
        "An unrestricted Google API key can be used and billed by others.", SECRET_ATT,
        "Restrict the key by Android package name and signing certificate, and rotate it if it is wide open.",
        SECRET_HOW),
    "AREA-SECRET-006": _e("Hardcoded secret: JSON Web Token", "medium", "secrets",
        "A token in the app can be replayed until it expires, and it may reveal user or tenant data.",
        SECRET_ATT, SECRET_FIX, SECRET_HOW),
    # ---- Android RE resistance
    "AREA-OBF-000": _e("Too few classes to judge name obfuscation", "info", "obfuscation",
        "Obfuscation could not be rated, so the category is left out of the score.",
        "Nothing to exploit. It is a gap in the audit.",
        "Scan a full build, or one where optimization has not merged the classes.",
        "Fewer than 20 classes were found, which is too few for the ratio to mean anything."),
    "AREA-OBF-001": _e("Class names are not, or only partly, obfuscated", "high to low", "obfuscation",
        "Decompiled code keeps its original structure and names, so the logic is easy to follow.",
        "jadx or a similar decompiler turns the app back into near-original code in seconds.",
        "Enable R8 (or a commercial obfuscator) for release builds. For libraries, keep only the public API.",
        "Share of class names of two characters or less. It does not measure string or control-flow protection."),
    "AREA-DEBUG-001": _e("No debugger, hook or root detection found", "medium", "anti_debug",
        "Debuggers and hooking tools such as Frida attach without any resistance.",
        "Frida scripts change return values, skip checks and dump secrets at run time.",
        "Add runtime checks for debuggers, hooking frameworks and rooted or emulated devices, and let the "
        "server decide what a failed check means.",
        "Searches the code for known markers (isDebuggerConnected, TracerPid, frida, su paths). Markers do "
        "not prove a check is enforced."),
    "AREA-TAMPER-001": _e("No signature or integrity verification found", "medium", "anti_tamper",
        "A modified and re-signed build runs without detection.",
        "An attacker patches the app, re-signs it and distributes it, or runs it with checks removed.",
        "Verify the signing certificate at run time and use Play Integrity (or App Attest on iOS) with "
        "server-side verification.",
        "Searches the code for signature and integrity API markers."),
    "AREA-NET-001": _e("No certificate pinning found", "medium", "network",
        "Traffic can be intercepted with a user-installed CA, exposing the backend API.",
        "A proxy such as mitmproxy with an installed CA reads and edits all HTTPS traffic.",
        "Pin the server public key with the network security config or OkHttp CertificatePinner, and plan "
        "key rotation.",
        "Looks for pin-set in the network security config and for pinning APIs in the code."),
    # ---- iOS
    "IOS-000": _e("Info.plist or executable could not be analyzed", "info", "several",
        "Plist or binary checks did not run, so those categories are left out of the score.",
        "Nothing to exploit. It is a gap in the audit.", "Provide a complete IPA.",
        "The plist or the main executable was missing or not parseable."),
    "IOS-001": _e("Build allows debugger attach (get-task-allow)", "critical", "anti_debug",
        "A development-signed build lets anyone attach a debugger.",
        "lldb attaches to the process, reads memory and calls methods.",
        "Ship only builds signed with a distribution profile.",
        "Reads the get-task-allow entitlement from the signature and the provisioning profile."),
    "IOS-002": _e("App Transport Security is disabled", "high", "network",
        "Cleartext HTTP and weak TLS are allowed, so traffic can be read or changed.",
        "On a shared network an attacker reads and edits requests.",
        "Remove NSAllowsArbitraryLoads and add per-domain exceptions only where unavoidable.",
        "Reads NSAppTransportSecurity in Info.plist."),
    "IOS-003": _e("File sharing exposes the Documents folder", "medium", "storage",
        "Users and tools can copy app documents off the device through Finder.",
        "Anyone with the device and a cable reads the documents.",
        "Set UIFileSharingEnabled to false unless the feature needs it.", "Reads Info.plist."),
    "IOS-004": _e("Custom URL schemes are registered", "low", "exposure",
        "Any app can invoke a custom scheme, and an attacker learns the app's entry points.",
        "A web page or another app opens the scheme with crafted data.",
        "Validate all URL input. Prefer Universal Links, which are bound to your domain.",
        "Reads CFBundleURLTypes in Info.plist."),
    "IOS-005": _e("Executable is not position independent (PIE)", "medium", "exposure",
        "Without ASLR, code addresses are predictable, which simplifies exploitation and patching.",
        "An attacker hardcodes addresses in an exploit or a patch.",
        "Build as a position independent executable (ENABLE_PIE = YES).", "Reads the Mach-O header flags."),
    "IOS-006": _e("No stack protector symbol found", "low", "exposure",
        "Stack overflows in native code are not detected at run time.",
        "A memory-corruption bug is easier to exploit.",
        "Enable stack protection for C, C++ and Objective-C code (-fstack-protector-all).",
        "Looks for ___stack_chk_fail. Pure Swift code may not use one, so this can be a false alarm."),
    "IOS-007": _e("Local symbols are not stripped", "medium", "obfuscation",
        "Function names stay visible in disassemblers, which speeds up analysis.",
        "A reverse engineer finds interesting functions by name.",
        "Strip symbols in release builds (STRIP_INSTALLED_PRODUCT = YES, STRIP_STYLE = all).",
        "Counts local symbols in the symbol table."),
    "IOS-008": _e("Too few Objective-C classes to judge name obfuscation", "info", "obfuscation",
        "Obfuscation could not be rated, so the category is left out of the score.",
        "Nothing to exploit. It is a gap in the audit.",
        "Scan a build with more Objective-C classes, or review Swift symbols by hand.",
        "Only the __objc_classname section is read, so Swift-only apps often end here."),
    "IOS-009": _e("Class names unreadable: binary is encrypted", "info", "obfuscation",
        "FairPlay encryption hides the code from this scan, so obfuscation was not rated.",
        "Nothing to exploit. It is a gap in the audit.",
        "Scan an unencrypted build, such as an Xcode archive export.", "App Store builds are always encrypted."),
    "IOS-010": _e("Class names are not, or only partly, obfuscated", "high to low", "obfuscation",
        "Class and method names reveal the structure and intent of the code.",
        "class-dump lists every class and method with its name.",
        "Use an iOS obfuscator and keep exported API names in an exclusion list.",
        "A heuristic on the shape of class names."),
    "IOS-011": _e("Strings unreadable: binary is encrypted", "info", "several",
        "FairPlay encryption hides code strings, so these categories were not rated.",
        "Nothing to exploit. It is a gap in the audit.",
        "Scan an unencrypted build, such as an Xcode archive export.", "App Store builds are always encrypted."),
    "IOS-012": _e("No debugger, jailbreak or hook detection found", "medium", "anti_debug",
        "Debuggers and hooking tools attach without resistance.",
        "Frida or Cycript changes behavior at run time.",
        "Add checks for debuggers, jailbroken devices and injected libraries, and react on the server.",
        "Searches the binary for known markers. Markers do not prove a check is enforced."),
    "IOS-013": _e("No integrity or attestation check found", "medium", "anti_tamper",
        "A repackaged or modified build runs without detection.",
        "An attacker patches and re-signs the app.",
        "Use App Attest with server-side verification and detect injected libraries.",
        "Searches the binary for App Attest and integrity markers."),
    "IOS-014": _e("No certificate pinning found", "medium", "network",
        "Traffic can be intercepted with a user-installed CA.",
        "A proxy reads and edits HTTPS traffic.",
        "Pin the server key with NSPinnedDomains (iOS 14+) or TrustKit.",
        "Looks for pinning markers in the binary and frameworks, and for NSPinnedDomains."),
    "IOS-015": _e("Keychain items may be accessible without a device lock", "medium", "storage",
        "Items stored with this class stay readable while the device is locked.",
        "Someone with a locked, unlocked-once device reads the item.",
        "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly or a stricter class.",
        "Looks for the constant in the binary. It may be referenced but unused."),
    "IOS-016": _e("Secret scan incomplete: binary is encrypted", "info", "secrets",
        "Secrets inside the encrypted code were not searched.", "Nothing to exploit. It is a gap in the audit.",
        "Scan an unencrypted build.", "Resource files were still searched."),
    # ---- JavaScript and Electron
    "AREA-JS-000": _e("Too little application code to rate obfuscation", "info", "obfuscation",
        "Obfuscation could not be rated.", "Nothing to exploit. It is a gap in the audit.",
        "Scan a full build.", "Files under node_modules are not rated."),
    "AREA-JS-001": _e("Source code is readable, or minified but not obfuscated", "high to medium",
        "obfuscation", "The shipped code is the original source, or a minified copy a beautifier restores.",
        "Open the package and read the logic, endpoints and checks.",
        "Use a JavaScript obfuscator or compile to V8 bytecode, and keep critical logic on the server.",
        "Line length and identifier patterns. It does not measure string or control-flow protection."),
    "AREA-JS-002": _e("Source maps are shipped", "high", "obfuscation",
        "Source maps restore original file names, comments and often the full source.",
        "A map file turns the bundle back into the original project.",
        "Do not ship source maps. Upload them to your error tracker instead.",
        "A sourceMappingURL comment or a .map file. The map itself is not parsed."),
    "AREA-JS-003": _e("Secret or key files are shipped", "high", "secrets",
        "Environment files and key stores in the package give attackers credentials.",
        "Open the package and read .env or the key file.",
        "Exclude them from the package with an allow-list and rotate anything they contained.",
        "File names only (.env, .pem, .p12, .jks and similar). The content is not judged."),
    "AREA-JS-004": _e("Cleartext http:// endpoints in code", "low", "network",
        "Requests to these hosts can be read and changed in transit.",
        "An attacker on the network edits the response.", "Use https:// for every endpoint.",
        "URL pattern match. Some URLs may be identifiers or links."),
    "AREA-ELEC-001": _e("Node integration is enabled in a renderer", "high", "exposure",
        "Any script that runs in the window gets full Node.js access, so an XSS becomes code execution.",
        "One injected script runs commands on the user's machine.",
        "Set nodeIntegration to false and expose a narrow API from a preload script.",
        "Pattern match on the app code (not node_modules)."),
    "AREA-ELEC-002": _e("Context isolation is disabled", "high", "exposure",
        "Page scripts can reach the preload script's globals and Electron internals.",
        "A page script calls privileged APIs.", "Enable contextIsolation and use contextBridge.",
        "Pattern match on the app code."),
    "AREA-ELEC-003": _e("Web security is disabled", "high", "exposure",
        "The same-origin policy is off, so any loaded page can read other origins' data.",
        "A remote page reads data from other sites.", "Remove webSecurity: false and fix the CORS problem.",
        "Pattern match on the app code."),
    "AREA-ELEC-004": _e("Renderer sandbox is disabled", "medium", "exposure",
        "A compromised renderer can reach the operating system without the Chromium sandbox.",
        "A renderer bug becomes a system compromise.", "Enable the sandbox for all windows.",
        "Pattern match on the app code."),
    "AREA-ELEC-005": _e("Remote module is enabled", "medium", "exposure",
        "Renderers can call main-process APIs directly, which widens the attack surface.",
        "A page reaches main-process objects.", "Remove the remote module and use explicit IPC handlers.",
        "Pattern match on the app code."),
    "AREA-ELEC-006": _e("Insecure content is allowed", "medium", "exposure",
        "HTTPS pages may load scripts over HTTP, which an attacker on the network can replace.",
        "A network attacker injects a script.", "Remove the option and serve everything over HTTPS.",
        "Pattern match on the app code."),
    "AREA-ELEC-007": _e("DevTools is opened from code", "medium", "anti_debug",
        "If this runs in release builds, anyone can inspect and change the app at run time.",
        "The user or an attacker edits state in DevTools.",
        "Open DevTools only when the app is not packaged.", "Pattern match, so a guarded call can still match."),
    "AREA-ELEC-008": _e("Inspector or remote debugging flag in code", "medium", "anti_debug",
        "A debugging port lets other processes attach to the app and run code in it.",
        "A local process connects to the port.", "Remove debugging switches from release builds.",
        "Pattern match on --inspect and --remote-debugging-port."),
    "AREA-ELEC-009": _e("Electron fuses could not be read", "info", "anti_tamper",
        "Anti-tamper and anti-debug fuse checks did not run.", "Nothing to exploit. It is a gap in the audit.",
        "Scan the unpacked app directory that contains the Electron binary.",
        "A lone .asar has no Electron binary."),
    "AREA-ELEC-010": _e("RunAsNode fuse is enabled", "medium", "anti_tamper",
        "The binary can be run as a plain Node.js interpreter.",
        "Run the app's binary with ELECTRON_RUN_AS_NODE to execute arbitrary code with its identity.",
        "Flip the RunAsNode fuse to false at package time.", "Reads the fuse bytes from the Electron binary."),
    "AREA-ELEC-011": _e("Node CLI inspect fuse is enabled", "high", "anti_debug",
        "The app accepts --inspect on the command line, so a debugger can attach.",
        "Start the app with --inspect and attach.", "Flip EnableNodeCliInspectArguments to false.",
        "Reads the fuse bytes."),
    "AREA-ELEC-012": _e("NODE_OPTIONS fuse is enabled", "medium", "anti_debug",
        "NODE_OPTIONS can inject code or debugger flags into the app.",
        "Set NODE_OPTIONS before launch.", "Flip EnableNodeOptionsEnvironmentVariable to false.",
        "Reads the fuse bytes."),
    "AREA-ELEC-013": _e("ASAR integrity validation fuse is disabled", "high", "anti_tamper",
        "A modified app.asar is loaded without detection.", "Edit app.asar and relaunch.",
        "Enable EnableEmbeddedAsarIntegrityValidation.", "Reads the fuse bytes."),
    "AREA-ELEC-014": _e("OnlyLoadAppFromAsar fuse is disabled", "medium", "anti_tamper",
        "The app loads code from an unpacked folder, which is easy to replace.",
        "Drop an app folder next to the binary.", "Enable OnlyLoadAppFromAsar.", "Reads the fuse bytes."),
    "AREA-ELEC-015": _e("An IPC handler runs a command or code from its argument", "high", "exposure",
        "A page the window loads can make the main process run a command with the user's rights.",
        "An injected script calls the handler with a command line.",
        "Never pass an IPC argument to exec, spawn or eval. Offer fixed, named actions.",
        "Pattern match in the handler's next lines. A check made elsewhere is not seen."),
    "AREA-ELEC-016": _e("shell.openExternal is called with an unchecked URL", "medium", "exposure",
        "A link in remote or user content can open file:, smb: or custom-protocol URLs and start programs.",
        "A crafted link opens a local program or a network share.",
        "Open only https URLs of a fixed list of hosts.",
        "Looks for a check near the call. A check in another function is not seen."),
    # ---- .NET
    "AREA-DOTNET-001": _e("Assembly is not, or only partly, obfuscated", "high to low", "obfuscation",
        "IL decompilers recreate near-original C# including names.",
        "ILSpy or dnSpy shows the source in seconds.",
        "Obfuscate release builds (rename, control flow, string encryption).",
        "Share of obfuscated-looking names in the metadata. Framework references stay readable."),
    "AREA-DOTNET-002": _e("Build path leaks through the PDB reference", "low", "exposure",
        "The path reveals user names and project layout.", "Read the path from the debug directory.",
        "Build releases with deterministic paths or no embedded PDB path.", "Searches the file for a .pdb path."),
    "AREA-DOTNET-003": _e("Assembly has no Authenticode signature", "medium", "anti_tamper",
        "A modified assembly cannot be told apart from the original.", "Patch and redistribute.",
        "Sign release builds with an Authenticode certificate and verify at startup.",
        "Reads the PE security directory. It does not verify a signature."),
    "AREA-DOTNET-004": _e("Assembly is not strong-name signed", "low", "anti_tamper",
        "Strong naming is weak integrity protection, but its absence makes swapping assemblies trivial.",
        "Replace the assembly.", "Strong-name sign the assembly in addition to Authenticode.",
        "Reads the CLR header flag. Strong naming is not a security boundary on modern .NET."),
    "AREA-DOTNET-005": _e("No debugger detection found", "medium", "anti_debug",
        "A debugger or profiler can attach without resistance.", "Attach dnSpy and step through.",
        "Add debugger checks and react on the server.", "Searches for debugger API markers."),
    "AREA-DOTNET-007": _e("Weak cryptography is referenced", "medium", "secrets",
        "MD5, SHA-1, DES, RC2 and ECB mode are broken or leak patterns.",
        "Hashes made with them are cracked quickly and ciphertext can be analyzed or forged.",
        "Use SHA-256 or better, PBKDF2 or Argon2 for passwords, and AES-GCM with a random nonce.",
        "Read from the assembly's metadata names. It shows the API is used, not how."),
    "AREA-DOTNET-008": _e("Certificate validation may be switched off", "high to medium", "network",
        "A callback that accepts every certificate lets anyone on the network read and change the traffic.",
        "A proxy with any certificate reads the API traffic.",
        "Remove the callback, or compare the certificate with a pinned hash.",
        "Read from the metadata names. A callback that checks something is fine; only the name is seen."),
    "AREA-DOTNET-009": _e("The assembly starts external processes", "medium", "exposure",
        "A command line built from input runs whatever the input says.",
        "Input with shell syntax runs a command with the app's rights.",
        "Call the API directly, or pass a fixed file name and an argument list.",
        "Read from the metadata names and strings. Whether the arguments hold outside data is not traced."),
    "AREA-DOTNET-010": _e("SQL text looks built by joining strings", "medium", "exposure",
        "A statement that ends in a quote or an equals sign is completed with a variable.",
        "Input with SQL syntax changes the query.", "Use parameters (@name) instead of joining.",
        "Judged from the string literal alone."),
    "AREA-DOTNET-011": _e("An unsafe deserializer is referenced", "high", "exposure",
        "These serializers build objects of any type named in the data, so crafted input runs code.",
        "Crafted input runs code in the app.",
        "Use a serializer that does not take type names from the data.",
        "Read from the metadata names. It shows the API is used, not what it reads."),
    "AREA-DOTNET-006": _e("Too few names to judge obfuscation", "info", "obfuscation",
        "Obfuscation could not be rated.", "Nothing to exploit. It is a gap in the audit.",
        "Scan a full build.", "Fewer than 20 names in the metadata."),
    # ---- REA / JADX deep checks
    "REA-NET-001": _e("Hostname verification always succeeds", "high", "network",
        "Any certificate is accepted for any host, so traffic can be intercepted.",
        "A proxy with any valid certificate reads the traffic.",
        "Use the default hostname verifier, or check the host name against the certificate.",
        "Pattern check on JADX-decompiled sources (area deep). It finds the code, not whether it runs."),
    "REA-NET-002": _e("TLS errors are ignored in a WebView", "high", "network",
        "Invalid certificates are accepted for pages loaded in the WebView.",
        "A proxy serves its own certificate.", "Call cancel() on SSL errors and fix the certificate.",
        "Pattern check on decompiled sources."),
    "REA-NET-003": _e("Trust manager accepts every certificate", "high", "network",
        "The TLS trust check does nothing, so any server certificate is accepted.",
        "A proxy with any certificate reads the traffic.",
        "Remove the custom trust manager, or make it validate the chain.", "Pattern check on decompiled sources."),
    "REA-CRY-001": _e("Cipher uses ECB mode", "medium", "secrets",
        "ECB mode leaks patterns in the data. A bare algorithm name defaults to ECB.",
        "Repeated blocks show in the ciphertext, and blocks can be swapped.",
        "Use an authenticated mode such as AES/GCM/NoPadding with a fresh IV.", "Pattern check on decompiled sources."),
    "REA-CRY-002": _e("Weak hash algorithm used", "low", "secrets",
        "MD5 and SHA-1 are broken for integrity and signatures.",
        "Collisions or fast cracking of hashed passwords.",
        "Use SHA-256 or stronger, and PBKDF2 or Argon2 for passwords, unless a protocol requires the weak one.",
        "Pattern check. A file that handles eMRTD data is rated info, because ICAO 9303 requires SHA-1."),
    "REA-CRY-003": _e("Key material is written into the code", "high", "secrets",
        "A key or IV in code can be read by anyone who decompiles the app.",
        "Copy the key and decrypt the data.", "Derive keys at run time or keep them in the Keystore.",
        "Pattern check on decompiled sources."),
    "REA-WEB-001": _e("WebView allows file access from file URLs", "high", "exposure",
        "A local file can read other files and origins through the WebView.",
        "A malicious file reads app data.", "Leave these settings at their default (false).",
        "Pattern check on decompiled sources."),
    "REA-LOG-001": _e("Sensitive values may be logged", "low", "storage",
        "Log output can be read on rooted devices and in bug reports.", "Read logcat.",
        "Do not log credentials or tokens. Strip Log calls in release builds.",
        "Pattern check: a log call that mentions password, token, secret, api key or authorization."),
    "REA-SIG-001": _e("APK is signed with the Android debug certificate", "high", "anti_tamper",
        "The debug key is public, so anyone can sign a modified app with an identical-looking key.",
        "Re-sign a modified app so it looks like the original.",
        "Sign release builds with a private release key.", "Read from REA's inspect-apk-signature."),
    "REA-SIG-002": _e("APK uses only the v1 (JAR) signature scheme", "medium", "anti_tamper",
        "v1 does not cover the whole file, so bytes can be added without breaking it (Janus).",
        "A modified APK passes signature checks on Android 5.0 to 8.0.",
        "Sign with v2 and v3 using apksigner.", "Read from REA's inspect-apk-signature."),
    "REA-SIG-003": _e("No v3 signature", "low", "anti_tamper",
        "Without v3 the signing key cannot be rotated.", "None directly. A leaked key cannot be replaced.",
        "Add the v3 scheme.", "Read from REA's inspect-apk-signature."),
    "REA-SIG-004": _e("Signature uses a SHA-1 or MD5 digest", "medium", "anti_tamper",
        "Weak digests make collisions practical.", "A forged file with the same digest.",
        "Sign with SHA-256 or stronger.", "Read from REA's inspect-apk-signature."),
    "REA-SIG-005": _e("Signing schemes disagree about the signer", "medium", "anti_tamper",
        "Different schemes name different signers.", "A repackaged app passes one check.",
        "Re-sign with one key for every scheme.", "Unless a declared key rotation explains it."),
    "REA-SDK-001": _e("Declared dependencies (inventory)", "info", "third_party",
        "Every dependency is code that ships with, or runs next to, the library and needs updates.",
        "Nothing by itself. It is the input for the vulnerability check.",
        "Check the versions against a vulnerability database on every release (area deep --osv).",
        "Read from the POM next to the AAR."),
    "REA-SDK-002": _e("Embedded packages (inventory)", "info", "third_party",
        "Embedded libraries add attack surface and need updates.", "Nothing by itself.",
        "Keep a list of embedded libraries and their versions.", "Package prefixes only, no versions."),
    "REA-DEP-001": _e("Dependencies with unpinned versions", "low", "third_party",
        "The resolved version can change between builds, so a vulnerable release can enter unnoticed.",
        "A compromised release of a dependency is pulled in automatically.",
        "Pin exact versions and update them on purpose.", "Reads version ranges, +, SNAPSHOT in the POM."),
}

def _add_native() -> None:
    from .native_checks import RULES

    for _, ident, title, category, sev, why, fix in RULES.values():
        CATALOG[ident] = _e(title, sev, category, why, "An attacker who finds a memory bug or reads the "
                            "binary has an easier job.", fix,
                            "Read from REA's inspect-binary-hardening. A missing sign can mean the binary "
                            "is stripped or static.")
    src = "Read from REA's inspect-android-package."
    CATALOG["REA-PKG-001"] = _e("App still supports Android below 7.0", "medium", "anti_tamper",
        "Old devices accept v1-only signatures, trust user CAs and allow cleartext by default.",
        "Attack through the weakest supported device.", "Raise minSdkVersion to 24 or higher.", src)
    CATALOG["REA-PKG-002"] = _e("Target SDK is old", "medium", "exposure",
        "Platform protections that depend on targetSdkVersion stay off.",
        "Use behavior the newer platform would block.", "Raise targetSdkVersion and fix the changes.", src)
    CATALOG["REA-PKG-003"] = _e("App requests the draw-over-other-apps permission", "medium", "exposure",
        "An overlay can cover another app's screen.", "Tapjacking or a phishing screen.",
        "Remove SYSTEM_ALERT_WINDOW unless it is needed.", src)
    CATALOG["REA-PKG-004"] = _e("App requests high-risk permissions", "low", "exposure",
        "Broad permissions are inherited by anyone who compromises the app.",
        "A compromised app reads SMS or installs packages.", "Request only what a feature needs.", src)
    CATALOG["REA-UNITY-001"] = _e("Unity IL2CPP metadata is readable", "medium", "obfuscation",
        "global-metadata.dat holds type, method and string names.",
        "Public tools rebuild a readable project from it.",
        "Encrypt or obfuscate the metadata file.", "Read from REA's inspect-il2cpp-metadata.")
    jni = "Read from REA's inspect-android-jni-bindings (area deep). Static candidates only."
    CATALOG["REA-JNI-001"] = _e("Native methods are found by their exported names", "low", "obfuscation",
        "An exported Java_* symbol names the Java class and method that calls it.",
        "A reverse engineer goes from the Java call straight to the native function.",
        "Register native methods in JNI_OnLoad, hide other symbols and strip the library.", jni)
    CATALOG["REA-JNI-002"] = _e("Native methods have no implementation in the shipped libraries", "info",
        "exposure", "The app declares native methods that no shipped library exports or registers at load time.",
        "Nothing to exploit by itself. The code is missing or loaded from elsewhere.",
        "Check where the implementation comes from and remove dead declarations.", jni)
    CATALOG["REA-FUSE-001"] = _e("file:// pages get extra privileges (Electron fuse)", "medium", "exposure",
        "The GrantFileProtocolExtraPrivileges fuse lets pages loaded from file:// act like a normal origin.",
        "Content placed on disk or reached through a link does more than it should.",
        "Turn the fuse off and serve app pages from a custom protocol.",
        "Read from REA's inspect-electron-fuses. It shows the fuse, not whether the app loads file:// pages.")


PREFIX = {
    "REA-VULN-": _e("A dependency has known vulnerabilities", "high to low", "third_party",
        "A dependency that ships with this library is in a version range with published vulnerabilities.",
        "An attacker uses a published exploit if the vulnerable code is reachable.",
        "Update the dependency to the version named in the finding, then re-check.",
        "Version match against OSV (area deep --osv). Reachability is not assessed, so confidence is 0.7."),
    "REA-EXP-": _e("REA release exposure", "high to low", "obfuscation",
        "Static analysis of the shipped artifact recovers something it should not (a source map, a debug "
        "symbol file).", "An attacker reads what the artifact gives away.",
        "Remove the item from the shipped artifact.", "REA's audit-release-exposure reported it as exposed."),
}


_add_native()


def _add_code_rules() -> None:
    from .code.rules import ALL_RULES

    for r in ALL_RULES:
        CATALOG[r.id] = _e(r.title, r.severity, r.category, r.impact,
                           "An attacker who reads the code or the app's traffic uses it.", r.fix,
                           r.limits or "Pattern check on JADX-decompiled sources (area deep).")
    CATALOG["AREA-MANIFEST-006"] = _e("Task hijacking surface (allowTaskReparenting)", "medium", "exposure",
        "An activity that may move to another task can be pulled under a malicious app's task.",
        "A malicious app shows its own screen in place of the real one.",
        "Remove allowTaskReparenting and set taskAffinity to an empty string.",
        "Manifest attributes only.")
    CATALOG["AREA-NET-002"] = _e("User-installed certificate authorities are trusted", "medium", "network",
        "A certificate the user or malware installed can intercept the app's TLS traffic.",
        "A proxy reads and changes the API traffic.",
        "Trust only system CAs and pin the server key.", "Network security config only.")
    CATALOG["AREA-SECRET-007"] = _e("Keystore file shipped in the app", "high", "secrets",
        "A key store holds private keys or certificates and its password is easy to find.",
        "Open the key store and reuse the keys.", "Remove key stores from the app.",
        "File name only. A public certificate store looks the same.")
    CATALOG["AREA-OBF-002"] = _e("Source file names are kept in the code", "low", "obfuscation",
        "Every class keeps the name of the file it came from.", "Names speed up reverse engineering.",
        "Strip the SourceFile attribute in release builds.", "Reads the dex class table.")


_add_code_rules()


def _add_chains_and_native() -> None:
    from .chains import _chain_defs

    for d in _chain_defs():
        CATALOG[d["id"]] = _e(d["title"], "high", d["cat"], d["impact"],
                              "An attacker uses the parts together.", d["fix"],
                              "Built from other findings. As certain as its weakest member.")
    nat = {
        "REA-NATIVE-001": ("Native code calls an unbounded string function", "medium", "exposure"),
        "REA-NATIVE-002": ("Native code runs a command built at run time", "high", "exposure"),
        "REA-NATIVE-003": ("Native code encrypts with a constant key", "high", "secrets"),
        "REA-NATIVE-004": ("Native code uses weak cryptography", "medium", "secrets"),
        "REA-NATIVE-005": ("Native code switches TLS certificate checks off", "high", "network"),
        "REA-NATIVE-006": ("Native code passes a variable as a format string", "low", "exposure"),
        "REA-NATIVE-007": ("Native debugger or jailbreak check only returns a value", "low", "anti_debug"),
    }
    for ident, (title, sev, cat) in nat.items():
        CATALOG[ident] = _e(title, sev, cat, "See the finding.", "An attacker who reads or feeds the native "
                            "code uses it.", "See the finding.",
                            "Pattern check on pseudo code from REA's decompiler.")


_add_chains_and_native()


def lookup(rule_id: str) -> Optional[Dict[str, str]]:
    key = rule_id.strip().upper()
    if key in CATALOG:
        return CATALOG[key]
    for p, e in PREFIX.items():
        if key.startswith(p):
            return e
    return None
