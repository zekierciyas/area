package dev.area.demo;

import android.content.Context;
import android.webkit.WebSettings;
import android.webkit.WebView;

/** Hardened reference: file access is switched off. */
public final class FileAccessWeb {
    private FileAccessWeb() {}

    public static String demo(Context c, Backend b) {
        WebSettings s = new WebView(c).getSettings();
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        return "file access off";
    }
}
