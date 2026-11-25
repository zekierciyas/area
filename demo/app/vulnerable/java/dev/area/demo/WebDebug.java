package dev.area.demo;

import android.content.Context;
import android.webkit.WebView;

/** VULNERABLE demo (M15): WebView debugging is on in the release build. */
public final class WebDebug {
    private WebDebug() {}

    public static String demo(Context c, Backend b) {
        WebView.setWebContentsDebuggingEnabled(true);
        return "web debugging on";
    }
}
