package dev.area.demo;

import android.content.Context;

/** Hardened reference: secrets come from the backend at run time. */
public final class Secrets {
    // Placeholder, not a secret (decoy K10). The lower-case x never matches a key pattern.
    static final String PLACEHOLDER = "YOUR_API_KEY_HERE";
    static final String EXAMPLE = "AKIAxxxxxxxxxxxxxxxx";

    private Secrets() {}

    public static String demo(Context c, Backend b) {
        String cfg = b.config();
        return "config " + cfg.length() + " " + PLACEHOLDER.length() + " " + EXAMPLE.length();
    }
}
