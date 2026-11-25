package dev.area.demo;

import android.content.Context;

/** VULNERABLE demo. Every value is fake. */
public final class Secrets {
    // K01: a recognizable key in code. javac joins the constants into one string.
    static final String AWS_KEY = "AKIA" + "DEMO0FAKE1KEY2XY";
    // K10 decoy: a placeholder, not a secret.
    static final String PLACEHOLDER = "YOUR_API_KEY_HERE";
    // K05: Base64 of a Slack-style token, decoded at run time.
    static final String SLACK_B64 = "eG94Yi0xMjM0NTY3ODkwLWFiY2RlZmdoaWo=";
    // K06: a GitHub-style token assembled at run time from two fields.
    static String p1 = "ghp_";
    static String p2 = "0123456789abcdefghijklmnopqrstuvwxyz";

    private Secrets() {}

    public static String demo(Context c, Backend b) {
        String slack = new String(android.util.Base64.decode(SLACK_B64, 0));
        String gh = new StringBuilder().append(p1).append(p2).toString();
        String maps = c.getString(R.string.maps_key);
        return "keys " + AWS_KEY.length() + " " + slack.length() + " " + gh.length() + " "
                + maps.length() + " " + PLACEHOLDER;
    }
}
