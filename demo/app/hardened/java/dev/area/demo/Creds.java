package dev.area.demo;

import android.content.Context;

/** Hardened reference: no test credentials and no debug login. */
public final class Creds {
    private Creds() {}

    public static String demo(Context c, Backend b) {
        return "no debug login";
    }
}
