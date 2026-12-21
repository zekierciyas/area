package dev.area.demo;

import android.content.Context;

/** VULNERABLE demo (R08): a native library that returns a fixed key. */
public final class NativeKey {
    static {
        try {
            System.loadLibrary("demo");
        } catch (UnsatisfiedLinkError e) {
            // the demo also runs without the native library
        }
    }

    private NativeKey() {}

    static native String key();

    /** R11 and R12: native methods with an unbounded copy and a command built from the argument. */
    static native int copy(String s);

    static native int run(String s);

    public static String demo(Context c, Backend b) {
        try {
            return "native key " + key().length();
        } catch (UnsatisfiedLinkError e) {
            return "native library not loaded";
        }
    }
}
