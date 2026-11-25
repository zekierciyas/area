package dev.area.demo;

import android.content.Context;
import java.io.InputStream;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** VULNERABLE demo: an encrypted asset whose key sits in the code. */
public final class ModelKey {
    private static final byte[] KEY = {
        0x6d, 0x6f, 0x64, 0x65, 0x6c, 0x2d, 0x64, 0x65, 0x6d, 0x6f, 0x2d, 0x6b, 0x65, 0x79, 0x31, 0x36
    };

    private ModelKey() {}

    public static String demo(Context c, Backend b) {
        try {
            InputStream in = c.getAssets().open("model.enc");
            byte[] data = new byte[in.available()];
            int n = in.read(data);
            in.close();
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(KEY, "AES"), new IvParameterSpec(new byte[16]));
            return "model bytes " + cipher.doFinal(data, 0, n - (n % 16)).length;
        } catch (Exception e) {
            return "model not loaded";
        }
    }
}
