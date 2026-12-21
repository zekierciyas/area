package dev.area.demo;

import android.content.Context;
import java.security.MessageDigest;

/** VULNERABLE demo (C03): a password hashed with MD5. */
public final class PassHash {
    private PassHash() {}

    public static String demo(Context c, Backend b) {
        try {
            byte[] h = MessageDigest.getInstance("MD5").digest("demo-pass".getBytes());
            return "pass hash " + h.length;
        } catch (Exception e) {
            return "hash error";
        }
    }
}
