package dev.area.demo;

import android.content.Context;

/** VULNERABLE demo (S01): the session token in plain SharedPreferences. */
public final class PrefsStore {
    private PrefsStore() {}

    public static String demo(Context c, Backend b) {
        String token = b.login("demo", "demo-pass");
        c.getSharedPreferences("auth", Context.MODE_PRIVATE).edit().putString("token", token).apply();
        return "token stored";
    }
}
