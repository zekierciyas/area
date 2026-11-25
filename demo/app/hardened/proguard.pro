# Hardened demo: R8 in full mode. The AAPT rules keep the manifest components.
# Optimization is off so the demo keeps its class structure. With it on, R8 merges the small helper
# classes into a handful, and area then has too few classes to rate obfuscation (see P04).
-dontoptimize
-allowaccessmodification
-repackageclasses ''
-dontwarn **
-keepclasseswithmembernames class * {
    native <methods>;
}
# No -keepattributes: line numbers and the source file name are stripped.
