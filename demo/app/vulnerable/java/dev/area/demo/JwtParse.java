package dev.area.demo;

import android.content.Context;
import android.util.Base64;

/** VULNERABLE demo (A01): the client accepts a token whose header says alg none. */
public final class JwtParse {
    private JwtParse() {}

    static boolean accepts(String jwt) {
        String[] parts = jwt.split("\\.");
        String header = new String(Base64.decode(parts[0], Base64.URL_SAFE));
        return header.contains("\"alg\":\"none\"") || header.contains("HS256");
    }

    public static String demo(Context c, Backend b) {
        return "jwt ok " + accepts("e30.e30.");
    }
}
