package dev.area.demo;

import android.content.Context;
import android.util.Log;

/** Decoy (DV3): logs that a session exists, never its value. Must not be reported. */
public final class SafeSessionLog {
    private SafeSessionLog() {}

    public static String demo(Context c, Backend b) {
        String token = c.getSharedPreferences("auth", Context.MODE_PRIVATE).getString("token", "");
        Log.i("session", "restored, length " + token.length());
        return "session checked";
    }
}
