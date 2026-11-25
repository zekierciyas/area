package dev.area.demo;

import android.content.Context;

/** Hardened reference: the server checks the code. */
public final class OtpGate {
    private OtpGate() {}

    public static String demo(Context c, Backend b) {
        return "otp gate " + b.verifyOtp("session", "000000");
    }
}
