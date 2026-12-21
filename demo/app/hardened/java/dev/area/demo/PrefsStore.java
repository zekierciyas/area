package dev.area.demo;

import android.content.Context;
import android.util.Base64;
import javax.crypto.Cipher;

/** Hardened reference: the token is sealed with a Keystore key before it is stored. */
public final class PrefsStore {
    private PrefsStore() {}

    public static String demo(Context c, Backend b) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, KeyHolder.key());
            byte[] iv = cipher.getIV();
            byte[] ct = cipher.doFinal(b.login("demo", "demo-pass").getBytes());
            c.getSharedPreferences("auth", Context.MODE_PRIVATE).edit()
                    .putString("iv", Base64.encodeToString(iv, 0))
                    .putString("token", Base64.encodeToString(ct, 0)).apply();
            return "token sealed";
        } catch (Exception e) {
            return "seal error";
        }
    }
}
