package dev.area.demo;

import android.content.Context;
import javax.crypto.Cipher;

/** Hardened reference: the Keystore picks a new random nonce for each encryption. */
public final class IvBox {
    private IvBox() {}

    public static String demo(Context c, Backend b) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, KeyHolder.key());
            return "gcm " + cipher.doFinal("demo".getBytes()).length;
        } catch (Exception e) {
            return "gcm error";
        }
    }
}
