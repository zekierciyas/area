package dev.area.demo;

import android.content.Context;

/** Hardened reference: no key material in the app. */
public final class XorKey {
    private XorKey() {}

    public static String demo(Context c, Backend b) {
        return "no key material in the app";
    }
}
