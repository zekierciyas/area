package dev.area.demo;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;

/** VULNERABLE demo (M14): a mutable PendingIntent around an empty, implicit intent. */
public final class Notifier {
    private Notifier() {}

    public static String demo(Context c, Backend b) {
        PendingIntent pi = PendingIntent.getActivity(c, 0, new Intent(), PendingIntent.FLAG_MUTABLE);
        return "pending intent " + (pi != null);
    }
}
