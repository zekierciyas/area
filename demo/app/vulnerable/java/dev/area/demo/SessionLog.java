package dev.area.demo;

import android.content.Context;
import android.util.Log;

/** VULNERABLE demo (V03): a token read back from preferences is written to the log. */
public final class SessionLog {
    private SessionLog() {}

    public static String demo(Context c, Backend b) {
        String token = c.getSharedPreferences("auth", Context.MODE_PRIVATE).getString("token", "");
        Log.i("session", "restored " + token);
        return "session restored";
    }
}
