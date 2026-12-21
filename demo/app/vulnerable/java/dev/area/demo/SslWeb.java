package dev.area.demo;

import android.content.Context;
import android.net.http.SslError;
import android.webkit.SslErrorHandler;
import android.webkit.WebView;
import android.webkit.WebViewClient;

/** VULNERABLE demo (N03): a WebView that carries on after a TLS error. */
public final class SslWeb extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        handler.proceed();
    }

    public static String demo(Context c, Backend b) {
        WebView wv = new WebView(c);
        wv.setWebViewClient(new SslWeb());
        return "web client set";
    }
}
