package dev.area.demo;

import android.content.Context;

/** VULNERABLE demo (R06): a class loaded by its plain name, which obfuscation would break. */
public final class Reflect {
    private Reflect() {}

    public static String demo(Context c, Backend b) {
        try {
            return (String) Class.forName("dev.area.demo.SecretFeature").getMethod("run").invoke(null);
        } catch (Exception e) {
            return "reflection failed";
        }
    }
}
