package dev.area.demo;

import android.content.Context;
import javax.crypto.Cipher;

/** Hardened reference: AES-GCM with a fresh nonce for every message. */
public final class EcbBox {
    private EcbBox() {}

    public static String demo(Context c, Backend b) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, KeyHolder.key());
            byte[] iv = cipher.getIV();
            byte[] ct = cipher.doFinal("demo data".getBytes());
            return "gcm " + iv.length + " " + ct.length;
        } catch (Exception e) {
            return "gcm error";
        }
    }
}
