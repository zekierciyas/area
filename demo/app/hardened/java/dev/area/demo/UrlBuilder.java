package dev.area.demo;

import android.content.Context;

/** Hardened reference: no secret in the URL. The key travels in a header. */
public final class UrlBuilder {
    private UrlBuilder() {}

    public static String demo(Context c, Backend b) {
        return "https://api.demo.invalid/v1/data (key sent in a header)";
    }
}
