package dev.area.demo;

import android.content.Context;

/** Hardened reference: no clipboard use for sensitive data. */
public final class ClipHelper {
    private ClipHelper() {}

    public static String demo(Context c, Backend b) {
        return "clipboard not used";
    }
}
