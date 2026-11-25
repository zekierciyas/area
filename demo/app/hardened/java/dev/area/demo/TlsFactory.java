package dev.area.demo;

import android.content.Context;
import javax.net.ssl.SSLContext;

/** Hardened reference: TLS 1.2 or newer. */
public final class TlsFactory {
    private TlsFactory() {}

    public static String demo(Context c, Backend b) {
        try {
            return "tls " + SSLContext.getInstance("TLSv1.2").getProtocol();
        } catch (Exception e) {
            return "tls error";
        }
    }
}
