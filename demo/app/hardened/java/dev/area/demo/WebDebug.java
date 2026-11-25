package dev.area.demo;

import android.content.Context;
import android.webkit.WebView;

/** Hardened reference: WebView debugging stays off. */
public final class WebDebug {
    private WebDebug() {}

    public static String demo(Context c, Backend b) {
        WebView.setWebContentsDebuggingEnabled(false);
        return "web debugging off";
    }
}
