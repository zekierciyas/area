package dev.area.demo;

import android.content.Context;

/** VULNERABLE demo (A03): the one-time code is checked on the device. */
public final class OtpGate {
    private OtpGate() {}

    static boolean check(String entered) {
        return entered.equals(OtpGen.last());
    }

    public static String demo(Context c, Backend b) {
        return "otp gate " + check("000000");
    }
}
