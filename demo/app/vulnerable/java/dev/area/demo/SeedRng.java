package dev.area.demo;

import android.content.Context;
import java.security.SecureRandom;

/** VULNERABLE demo (C08): SecureRandom seeded with a constant. */
public final class SeedRng {
    private SeedRng() {}

    public static String demo(Context c, Backend b) {
        SecureRandom r = new SecureRandom();
        r.setSeed(42L);
        return "rng " + r.nextInt(10);
    }
}
