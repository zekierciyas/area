package dev.area.demo;

import android.content.Context;
import android.util.Log;

/** VULNERABLE demo (S02): the token goes to the log. */
public final class LogSink {
    private LogSink() {}

    public static String demo(Context c, Backend b) {
        String token = b.login("demo", "demo-pass");
        Log.d("auth", "login ok token=" + token);
        return "logged";
    }
}
