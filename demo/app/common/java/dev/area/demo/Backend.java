package dev.area.demo;

/** The server API the app talks to. The demo always uses MockBackend. */
public interface Backend {
    String login(String user, String pass);
    String profile(String token);
    String config();
    String pay(String token, int cents);
    boolean verifyOtp(String token, String otp);
    boolean isPremium(String token);
}
