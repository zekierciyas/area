package dev.area.demo;

import android.content.Context;
import java.security.SecureRandom;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/** Hardened reference: a salted, slow password hash. */
public final class PassHash {
    private PassHash() {}

    public static String demo(Context c, Backend b) {
        try {
            byte[] salt = new byte[16];
            new SecureRandom().nextBytes(salt);
            PBEKeySpec spec = new PBEKeySpec("demo-pass".toCharArray(), salt, 210000, 256);
            byte[] h = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return "pass hash " + h.length;
        } catch (Exception e) {
            return "hash error";
        }
    }
}
