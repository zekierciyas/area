package dev.area.demo;

/** Canned server. Every value here is made up. Its checks stand in for code that runs on a server. */
public final class MockBackend implements Backend {
    @Override
    public String login(String user, String pass) {
        Journal.add("> POST /login user=" + user);
        String token = "mock-session-" + user.length();
        Journal.add("< 200 token issued");
        return token;
    }

    @Override
    public String profile(String token) {
        Journal.add("> GET /profile");
        return "{\"name\":\"Demo User\",\"tier\":\"free\"}";
    }

    @Override
    public String config() {
        Journal.add("> GET /config");
        return "{\"awsKey\":\"fetched-at-runtime\",\"modelKey\":\"fetched-at-runtime\","
                + "\"flags\":{\"newUi\":true}}";
    }

    @Override
    public String pay(String token, int cents) {
        Journal.add("> POST /pay amount=" + cents);
        return "receipt-" + cents;
    }

    @Override
    public boolean verifyOtp(String token, String otp) {
        Journal.add("> POST /otp/verify");
        return ServerSim.accepts(token, otp);
    }

    @Override
    public boolean isPremium(String token) {
        Journal.add("> GET /entitlements");
        return false;
    }
}
