package dev.area.demo;

import java.io.IOException;
import java.net.URL;
import javax.net.ssl.HttpsURLConnection;

/** The real client. Compiled in, switched off in the demo (see AppFactory). */
public final class NetClient implements Backend {
    private static final String BASE = "https://api.demo.invalid/v1";

    private NetClient() {}

    public static Backend create() {
        return new NetClient();
    }

    private static String fetch(String path) {
        try {
            HttpsURLConnection c = (HttpsURLConnection) new URL(BASE + path).openConnection();
            c.setConnectTimeout(5000);
            c.setReadTimeout(5000);
            return "HTTP " + c.getResponseCode();
        } catch (IOException e) {
            return "";
        }
    }

    @Override
    public String login(String user, String pass) {
        return fetch("/login");
    }

    @Override
    public String profile(String token) {
        return fetch("/profile");
    }

    @Override
    public String config() {
        return fetch("/config");
    }

    @Override
    public String pay(String token, int cents) {
        return fetch("/pay");
    }

    @Override
    public boolean verifyOtp(String token, String otp) {
        return fetch("/otp").length() > 0;
    }

    @Override
    public boolean isPremium(String token) {
        return fetch("/entitlements").length() > 0;
    }
}
