package dev.area.demo;

import android.content.Context;
import android.net.Uri;
import android.webkit.WebView;

/** VULNERABLE demo (W03): loads whatever URL the link carries, including javascript: and file:. */
public final class DeepLinkWeb {
    private DeepLinkWeb() {}

    public static void open(Context c, Uri uri) {
        if (uri == null) {
            return;
        }
        WebView wv = new WebView(c);
        wv.getSettings().setJavaScriptEnabled(true);
        wv.loadUrl(uri.toString());
    }

    public static String demo(Context c, Backend b) {
        return "deep link handler ready";
    }
}
