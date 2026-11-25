package dev.area.demo;

import android.content.Context;
import java.net.ServerSocket;

/** VULNERABLE demo (X05): a local server on every network interface. */
public final class LocalServer {
    private LocalServer() {}

    public static String demo(Context c, Backend b) {
        try {
            ServerSocket s = new ServerSocket(8080);
            int port = s.getLocalPort();
            s.close();
            return "server on " + port;
        } catch (Exception e) {
            return "server error";
        }
    }
}
