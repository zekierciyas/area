package dev.area.demo;

import android.content.Context;

/** VULNERABLE demo (N08): the API key goes in the URL query. */
public final class UrlBuilder {
    private UrlBuilder() {}

    public static String demo(Context c, Backend b) {
        return "https://api.demo.invalid/v1/data?apikey=demo-key-" + c.getPackageName();
    }
}
