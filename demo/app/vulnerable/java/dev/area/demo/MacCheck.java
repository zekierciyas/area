package dev.area.demo;

import android.content.Context;
import java.util.Arrays;
import javax.crypto.Mac;

/** VULNERABLE demo (C07): a MAC compared in non-constant time. */
public final class MacCheck {
    private MacCheck() {}

    public static String demo(Context c, Backend b) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(KeyHolder.key());
            byte[] a = mac.doFinal("msg".getBytes());
            byte[] other = mac.doFinal("msg".getBytes());
            return "mac equal " + Arrays.equals(a, other);
        } catch (Exception e) {
            return "mac error";
        }
    }
}
