package dev.area.demo;

import android.content.Context;
import android.net.Uri;

/** Decoy (DV1): the same route as LinkRouter, with a host allow-list in the path. Must not be reported. */
public final class SafeLinkRouter {
    private SafeLinkRouter() {}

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
