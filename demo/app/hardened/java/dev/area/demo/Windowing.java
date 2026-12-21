package dev.area.demo;

import android.app.Activity;
import android.content.Context;
import android.view.WindowManager;

/** Hardened reference: screenshots and the recent-apps preview are blocked. */
public final class Windowing {
    private Windowing() {}

    public static void protect(Activity a) {
        a.getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
    }

    public static String demo(Context c, Backend b) {
        return "screens are protected";
    }
}
