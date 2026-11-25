package dev.area.demo;

import android.app.Activity;
import android.content.Context;

/** VULNERABLE demo (M13): sensitive screens are not protected from screenshots. */
public final class Windowing {
    private Windowing() {}

    public static void protect(Activity a) {
        // nothing
    }

    public static String demo(Context c, Backend b) {
        return "screens are capturable";
    }
}
