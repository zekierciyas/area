package dev.area.demo;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;

/** Hardened reference: only our own main screen may be the target. */
public final class Nav {
    private Nav() {}

    public static void forward(Context c, Intent in) {
        Intent next = (Intent) in.getParcelableExtra("next");
        if (next == null) {
            return;
        }
        ComponentName cn = next.getComponent();
        if (cn != null && c.getPackageName().equals(cn.getPackageName())
                && MainActivity.class.getName().equals(cn.getClassName())) {
            c.startActivity(new Intent(c, MainActivity.class));
        }
    }

    public static String demo(Context c, Backend b) {
        return "navigation ready";
    }
}
