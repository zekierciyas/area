package dev.area.demo;

import android.content.Context;
import android.net.Uri;

/** VULNERABLE demo (V01): a link parameter travels through one helper into a WebView. */
public final class LinkRouter {
    private LinkRouter() {}

    public static void route(Context c, Uri uri) {
        if (uri == null) {
            return;
        }
        String page = uri.getQueryParameter("page");
        PageHost.show(c, page);
    }
}
