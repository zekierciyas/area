package dev.area.demo;

import android.content.Context;

/** Hardened reference: a stripped native library with no key in it. */
public final class NativeKey {
    static {
        try {
            System.loadLibrary("demo");
        } catch (UnsatisfiedLinkError e) {
            // the demo also runs without the native library
        }
    }

    private NativeKey() {}

    static native int mix(int x);

    public static String demo(Context c, Backend b) {
        try {
            return "native mix " + mix(7);
        } catch (UnsatisfiedLinkError e) {
            return "native library not loaded";
        }
    }
}
