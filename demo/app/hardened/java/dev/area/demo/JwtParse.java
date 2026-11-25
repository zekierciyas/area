package dev.area.demo;

import android.content.Context;

/** Hardened reference: the client does not decide about tokens. The server verifies them. */
public final class JwtParse {
    private JwtParse() {}

    public static String demo(Context c, Backend b) {
        return "tokens are verified by the server";
    }
}
