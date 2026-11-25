package dev.area.demo;

import android.content.Context;

/** Hardened reference: a direct call, so obfuscation can rename the class safely. */
public final class Reflect {
    private Reflect() {}

    public static String demo(Context c, Backend b) {
        return SecretFeature.run();
    }
}
