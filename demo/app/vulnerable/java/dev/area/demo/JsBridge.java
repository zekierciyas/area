package dev.area.demo;

import android.content.Context;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;

/** VULNERABLE demo (W02): a JavaScript bridge that hands out the session token. */
public final class JsBridge {
    private JsBridge() {}

    public static final class Bridge {
        private final String token;

        Bridge(String token) {
            this.token = token;
        }

        @JavascriptInterface
        public String token() {
            return token;
        }
    }

    public static String demo(Context c, Backend b) {
        WebView wv = new WebView(c);
        wv.getSettings().setJavaScriptEnabled(true);
        wv.addJavascriptInterface(new Bridge(b.login("demo", "demo-pass")), "App");
        return "bridge added";
    }
}
