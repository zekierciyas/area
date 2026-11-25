package dev.area.demo;

import android.content.Context;
import android.provider.Settings;
import java.security.MessageDigest;

/** VULNERABLE demo (C05): a key derived from a value the device reveals. */
public final class DeviceKey {
    private DeviceKey() {}

    public static String demo(Context c, Backend b) {
        try {
            String id = Settings.Secure.getString(c.getContentResolver(), "android_id");
            byte[] k = MessageDigest.getInstance("SHA-256").digest(String.valueOf(id).getBytes());
            return "device key " + k.length;
        } catch (Exception e) {
            return "device key error";
        }
    }
}
