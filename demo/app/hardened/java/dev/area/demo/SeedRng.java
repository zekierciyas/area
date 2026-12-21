package dev.area.demo;

import android.content.Context;
import java.security.SecureRandom;

/** Hardened reference: SecureRandom is never seeded by hand. */
public final class SeedRng {
    private SeedRng() {}

    public static String demo(Context c, Backend b) {
        return "rng " + new SecureRandom().nextInt(10);
    }
}
