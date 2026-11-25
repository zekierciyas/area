package dev.area.demo;

import android.content.Context;
import android.content.Intent;

/** VULNERABLE demo (X01): forwards an intent that came from another app. */
public final class Nav {
    private Nav() {}

    public static void forward(Context c, Intent in) {
        Intent next = (Intent) in.getParcelableExtra("next");
        if (next != null) {
            c.startActivity(next);
        }
    }

    public static String demo(Context c, Backend b) {
        return "navigation ready";
    }
}
