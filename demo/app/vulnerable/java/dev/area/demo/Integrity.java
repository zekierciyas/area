package dev.area.demo;

import android.content.Context;

/** VULNERABLE demo (R02, R03): no debugger, hook, root or signature check at all. */
public final class Integrity {
    private Integrity() {}

    public static boolean ok(Context c) {
        return true;
    }

    public static String demo(Context c, Backend b) {
        return "integrity " + ok(c);
    }
}
