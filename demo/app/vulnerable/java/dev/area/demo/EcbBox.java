package dev.area.demo;

import android.content.Context;
import javax.crypto.Cipher;

/** VULNERABLE demo (C01): a bare "AES" means ECB mode. */
public final class EcbBox {
    private EcbBox() {}

    public static String demo(Context c, Backend b) {
        try {
            Cipher cipher = Cipher.getInstance("AES");
            cipher.init(Cipher.ENCRYPT_MODE, KeyHolder.key());
            return "ecb " + android.util.Base64.encodeToString(cipher.doFinal("demo data".getBytes()), 0);
        } catch (Exception e) {
            return "ecb error";
        }
    }
}
