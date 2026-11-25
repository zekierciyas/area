package dev.area.demo;

import android.content.Context;
import android.util.Log;

/** Hardened reference: nothing sensitive is logged (decoy D06: a harmless log line). */
public final class LogSink {
    private LogSink() {}

    public static String demo(Context c, Backend b) {
        Log.d("auth", "login finished");
        return "logged";
    }
}
