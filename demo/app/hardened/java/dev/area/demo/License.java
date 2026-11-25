package dev.area.demo;

import android.content.Context;

/** Hardened reference: the server decides about premium. */
public final class License {
    private License() {}

    public static String demo(Context c, Backend b) {
        return "premium " + b.isPremium("session");
    }
}
