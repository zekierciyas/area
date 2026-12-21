package dev.area.demo;

import android.content.Context;

/** VULNERABLE demo: a key "hidden" with XOR is still in the app. */
public final class XorKey {
    private static final byte[] DATA = {(byte) 0x1E, (byte) 0x1F, (byte) 0x17, (byte) 0x15, (byte) 0x77, (byte) 0x02, (byte) 0x15, (byte) 0x08, (byte) 0x77, (byte) 0x09, (byte) 0x1F, (byte) 0x19, (byte) 0x08, (byte) 0x1F, (byte) 0x0E, (byte) 0x77, (byte) 0x6E, (byte) 0x68};

    private XorKey() {}

    public static String demo(Context c, Backend b) {
        byte[] out = new byte[DATA.length];
        for (int i = 0; i < DATA.length; i++) {
            out[i] = (byte) (DATA[i] ^ 0x5A);
        }
        return "xor key " + new String(out).length();
    }
}
