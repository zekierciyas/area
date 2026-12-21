package dev.area.demo;

import android.content.Context;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import javax.crypto.Cipher;

/** VULNERABLE demo (C09): RSA with PKCS#1 v1.5 padding. */
public final class RsaBox {
    private RsaBox() {}

    public static String demo(Context c, Backend b) {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            KeyPair kp = g.generateKeyPair();
            Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            cipher.init(Cipher.ENCRYPT_MODE, kp.getPublic());
            return "rsa " + cipher.doFinal("demo".getBytes()).length;
        } catch (Exception e) {
            return "rsa error";
        }
    }
}
