package dev.area.demo;

import android.content.Context;

/** Hardened reference: system trust plus the pins in network_security_config. No custom trust code. */
public final class NetTrust {
    private NetTrust() {}

    public static String demo(Context c, Backend b) {
        return "system trust " + new StrictTrust().getAcceptedIssuers().length;
    }
}
