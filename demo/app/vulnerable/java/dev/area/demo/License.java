package dev.area.demo;

import android.content.Context;

/** VULNERABLE demo (R04): the premium decision is one local boolean the user can edit. */
public final class License {
    private License() {}

    static boolean isPremium(Context c) {
        return c.getSharedPreferences("lic", Context.MODE_PRIVATE).getBoolean("premium", false);
    }

    public static String demo(Context c, Backend b) {
        return "premium " + isPremium(c);
    }
}
