package dev.area.demo;

import android.content.Context;

/** VULNERABLE demo (R07): a back door with fixed test credentials. */
public final class Creds {
    private Creds() {}

    static String debugLogin(String user, String pass) {
        if ("admin".equals(user) && "admin".equals(pass)) {
            return "debug-session";
        }
        return null;
    }

    public static String demo(Context c, Backend b) {
        return "debug login " + (debugLogin("a", "b") != null);
    }
}
