package dev.area.demo;

import android.content.Context;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;

/** VULNERABLE demo (C04): the same GCM nonce for every message. */
public final class IvBox {
    private IvBox() {}

    public static String demo(Context c, Backend b) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, KeyHolder.key(), new GCMParameterSpec(128, new byte[12]));
            return "gcm " + cipher.doFinal("demo".getBytes()).length;
        } catch (Exception e) {
            return "gcm error";
        }
    }
}
