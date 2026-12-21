package dev.area.demo;

import android.content.Context;
import android.net.http.SslError;
import android.webkit.SslErrorHandler;
import android.webkit.WebView;
import android.webkit.WebViewClient;

/** Hardened reference: a TLS error ends the load. */
public final class SslWeb extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        handler.cancel();
    }

    public static String demo(Context c, Backend b) {
        WebView wv = new WebView(c);
        wv.setWebViewClient(new SslWeb());
        return "web client set";
    }
}
