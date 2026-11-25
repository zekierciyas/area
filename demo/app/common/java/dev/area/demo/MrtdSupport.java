package dev.area.demo;

import java.security.MessageDigest;

/** Decoy: eMRTD (passport chip) code where the standard requires SHA-1. */
public final class MrtdSupport {
    private MrtdSupport() {}

    public static String demo(android.content.Context c, Backend b) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA1");
            byte[] h = md.digest("ICAO 9303 document number".getBytes("UTF-8"));
            return "ICAO 9303 hash length " + h.length;
        } catch (Exception e) {
            return "mrtd error";
        }
    }
}
