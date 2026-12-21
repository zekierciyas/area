package dev.area.demo;

import android.content.Context;
import android.net.Uri;

/** Hardened reference: https and one known host before the page is shown. */
public final class LinkRouter {
    private LinkRouter() {}

    public static void route(Context c, Uri uri) {
        if (uri == null) {
            return;
        }
        String page = uri.getQueryParameter("page");
        Uri target = page == null ? null : Uri.parse(page);
        if (target == null || !"https".equals(target.getScheme())
                || !"app.demo.invalid".equals(target.getHost())) {
            return;
        }
        PageHost.show(c, page);
    }
}
