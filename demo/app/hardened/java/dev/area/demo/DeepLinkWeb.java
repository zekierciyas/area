package dev.area.demo;

import android.content.Context;
import android.net.Uri;
import android.webkit.WebView;

/** Hardened reference: https and one known host only. */
public final class DeepLinkWeb {
    private DeepLinkWeb() {}

    public static void open(Context c, Uri uri) {
        if (uri == null || !"https".equals(uri.getScheme()) || !"app.demo.invalid".equals(uri.getHost())) {
            return;
        }
        WebView wv = new WebView(c);
        wv.getSettings().setJavaScriptEnabled(false);
        wv.loadUrl(uri.toString());
    }

    public static String demo(Context c, Backend b) {
        return "deep link handler ready";
    }
}
