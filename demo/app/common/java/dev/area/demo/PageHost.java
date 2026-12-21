package dev.area.demo;

import android.content.Context;
import android.webkit.WebView;

/** Shows a page in a WebView. The callers decide which pages are allowed (flow demos V01 and DV1). */
final class PageHost {
    private PageHost() {}

    static void show(Context c, String url) {
        WebView wv = new WebView(c);
        wv.loadUrl(url);
    }
}
