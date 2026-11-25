package dev.area.demo;

import android.content.Context;

/** Hardened reference: keys come from the Keystore, not from device identifiers. */
public final class DeviceKey {
    private DeviceKey() {}

    public static String demo(Context c, Backend b) {
        try {
            return "device key " + KeyHolder.key().getAlgorithm();
        } catch (Exception e) {
            return "device key error";
        }
    }
}
