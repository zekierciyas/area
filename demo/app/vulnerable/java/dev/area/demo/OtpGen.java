package dev.area.demo;

import android.content.Context;
import java.util.Random;

/** VULNERABLE demo (C06): a one-time code from java.util.Random. */
public final class OtpGen {
    private static String last = "";

    private OtpGen() {}

    static String last() {
        return last;
    }

    public static String demo(Context c, Backend b) {
        last = String.valueOf(new Random().nextInt(900000) + 100000);
        return "otp issued";
    }
}
