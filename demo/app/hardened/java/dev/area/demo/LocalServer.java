package dev.area.demo;

import android.content.Context;
import java.net.InetAddress;
import java.net.ServerSocket;

/** Hardened reference: loopback only. */
public final class LocalServer {
    private LocalServer() {}

    public static String demo(Context c, Backend b) {
        try {
            ServerSocket s = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
            int port = s.getLocalPort();
            s.close();
            return "server on " + port;
        } catch (Exception e) {
            return "server error";
        }
    }
}
