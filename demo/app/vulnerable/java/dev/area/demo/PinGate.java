package dev.area.demo;

import android.content.Context;

/** VULNERABLE demo (A02): a PIN compared in the clear, unlimited tries. */
public final class PinGate {
    private PinGate() {}

    static boolean check(String pin) {
        return "1234".equals(pin);
    }

    public static String demo(Context c, Backend b) {
        return "pin gate " + check("0000");
    }
}
