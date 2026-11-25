package dev.area.demo;

import android.content.Context;
import android.content.Intent;

/** VULNERABLE demo (X03): the token goes out in an implicit broadcast. */
public final class TokenBroadcast {
    private TokenBroadcast() {}

    public static String demo(Context c, Backend b) {
        Intent i = new Intent("dev.area.demo.TOKEN");
        i.putExtra("token", b.login("demo", "demo-pass"));
        c.sendBroadcast(i);
        return "token broadcast";
    }
}
