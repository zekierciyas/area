package dev.area.demo;

import android.content.Context;
import android.webkit.WebView;

/** Hardened reference: no JavaScript bridge, JavaScript off. */
public final class JsBridge {
    private JsBridge() {}

    public static String demo(Context c, Backend b) {
        WebView wv = new WebView(c);
        wv.getSettings().setJavaScriptEnabled(false);
        return "no bridge";
    }
}
