package dev.area.demo;

import android.content.Context;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;

/** VULNERABLE demo: installs the trust-all manager and the always-true host verifier. */
public final class NetTrust {
    private NetTrust() {}

    public static String demo(Context c, Backend b) {
        try {
            SSLContext ctx = SSLContext.getInstance("TLSv1.2");
            ctx.init(null, new TrustManager[] {new TrustAll()}, null);
            HttpsURLConnection.setDefaultSSLSocketFactory(ctx.getSocketFactory());
            HttpsURLConnection.setDefaultHostnameVerifier(new HostCheck());
            return "trust installed " + new StrictTrust().getAcceptedIssuers().length;
        } catch (Exception e) {
            return "trust error";
        }
    }
}
