package dev.area.demo;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSession;

/** VULNERABLE demo (N02): accepts any host name. */
public final class HostCheck implements HostnameVerifier {
    @Override
    public boolean verify(String host, SSLSession session) {
        return true;
    }
}
