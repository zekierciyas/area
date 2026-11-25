package dev.area.demo;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;

/** Hardened reference: an immutable PendingIntent around an explicit intent. */
public final class Notifier {
    private Notifier() {}

    public static String demo(Context c, Backend b) {
        PendingIntent pi = PendingIntent.getActivity(c, 0, new Intent(c, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE);
        return "pending intent " + (pi != null);
    }
}
