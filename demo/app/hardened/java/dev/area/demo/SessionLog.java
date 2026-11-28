package dev.area.demo;

import android.content.Context;
import android.util.Log;

/** Hardened reference: logs that a session exists, never its value. */
public final class SessionLog {
    private SessionLog() {}

    public static String demo(Context c, Backend b) {
        String token = c.getSharedPreferences("auth", Context.MODE_PRIVATE).getString("token", "");
        Log.i("session", "restored, length " + token.length());
        return "session restored";
    }
}
