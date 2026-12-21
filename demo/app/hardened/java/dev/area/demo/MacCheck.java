package dev.area.demo;

import android.content.Context;
import java.security.MessageDigest;
import javax.crypto.Mac;

/** Hardened reference: constant-time comparison. */
public final class MacCheck {
    private MacCheck() {}

    public static String demo(Context c, Backend b) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(new byte[32], "HmacSHA256"));
            byte[] a = mac.doFinal("msg".getBytes());
            byte[] other = mac.doFinal("msg".getBytes());
            return "mac equal " + MessageDigest.isEqual(a, other);
        } catch (Exception e) {
            return "mac error";
        }
    }
}
