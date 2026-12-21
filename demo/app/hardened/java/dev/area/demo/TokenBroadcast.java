package dev.area.demo;

import android.content.Context;
import android.content.Intent;

/** Hardened reference: the broadcast stays inside this app and carries no token. */
public final class TokenBroadcast {
    private TokenBroadcast() {}

    public static String demo(Context c, Backend b) {
        Intent i = new Intent("dev.area.demo.TOKEN_UPDATED");
        i.setPackage(c.getPackageName());
        c.sendBroadcast(i);
        return "update broadcast";
    }
}
