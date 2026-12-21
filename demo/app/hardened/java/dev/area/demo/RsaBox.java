package dev.area.demo;

import android.content.Context;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import javax.crypto.Cipher;

/** Hardened reference: RSA with OAEP padding. */
public final class RsaBox {
    private RsaBox() {}

    public static String demo(Context c, Backend b) {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(3072);
            KeyPair kp = g.generateKeyPair();
            Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            cipher.init(Cipher.ENCRYPT_MODE, kp.getPublic());
            return "rsa " + cipher.doFinal("demo".getBytes()).length;
        } catch (Exception e) {
            return "rsa error";
        }
    }
}
