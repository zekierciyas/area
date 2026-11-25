package dev.area.demo;

import android.content.Context;
import android.webkit.WebSettings;
import android.webkit.WebView;

/** Hardened reference: no mixed content. */
public final class MixedWeb {
    private MixedWeb() {}

    public static String demo(Context c, Backend b) {
        WebView wv = new WebView(c);
        wv.getSettings().setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        return "mixed content blocked";
    }
}
