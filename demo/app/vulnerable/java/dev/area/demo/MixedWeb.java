package dev.area.demo;

import android.content.Context;
import android.webkit.WebSettings;
import android.webkit.WebView;

/** VULNERABLE demo (N07): HTTPS pages may load HTTP content. */
public final class MixedWeb {
    private MixedWeb() {}

    public static String demo(Context c, Backend b) {
        WebView wv = new WebView(c);
        wv.getSettings().setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        return "mixed content allowed";
    }
}
