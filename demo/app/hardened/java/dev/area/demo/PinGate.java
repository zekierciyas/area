package dev.area.demo;

import android.content.Context;
import java.security.MessageDigest;

/** Hardened reference: lockout after five tries and a constant-time compare of a hash. */
public final class PinGate {
    private static int failures;
    private static final byte[] STORED = new byte[32];

    private PinGate() {}

    static boolean check(String pin) throws Exception {
        if (failures >= 5) {
            return false;
        }
        byte[] h = MessageDigest.getInstance("SHA-256").digest(("salt:" + pin).getBytes());
        boolean ok = MessageDigest.isEqual(h, STORED);
        if (!ok) {
            failures++;
        }
        return ok;
    }

    public static String demo(Context c, Backend b) {
        try {
            return "pin gate " + check("0000");
        } catch (Exception e) {
            return "pin gate error";
        }
    }
}
