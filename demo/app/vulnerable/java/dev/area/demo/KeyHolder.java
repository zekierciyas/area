package dev.area.demo;

import android.content.Context;
import javax.crypto.spec.SecretKeySpec;

/** VULNERABLE demo (C02): the key is a literal in the code. */
public final class KeyHolder {
    private KeyHolder() {}

    static SecretKeySpec key() {
        return new SecretKeySpec("0123456789abcdef".getBytes(), "AES");
    }

    public static String demo(Context c, Backend b) {
        return "key " + key().getEncoded().length;
    }
}
