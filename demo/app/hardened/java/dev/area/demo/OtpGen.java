package dev.area.demo;

import android.content.Context;
import java.security.SecureRandom;

/** Hardened reference: the server issues the code. The client only shows how a code is formed. */
public final class OtpGen {
    private OtpGen() {}

    public static String demo(Context c, Backend b) {
        return "otp issued by the server " + (new SecureRandom().nextInt(10) >= 0);
    }
}
