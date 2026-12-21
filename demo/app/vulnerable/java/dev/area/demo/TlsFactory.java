package dev.area.demo;

import android.content.Context;
import javax.net.ssl.SSLContext;

/** VULNERABLE demo (N06): an SSL context for TLS 1.0. */
public final class TlsFactory {
    private TlsFactory() {}

    public static String demo(Context c, Backend b) {
        try {
            return "tls " + SSLContext.getInstance("TLSv1").getProtocol();
        } catch (Exception e) {
            return "tls error";
        }
    }
}
