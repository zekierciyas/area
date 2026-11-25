package dev.area.demo;

import android.content.Context;
import android.webkit.WebSettings;
import android.webkit.WebView;

/** VULNERABLE demo (W01): file URLs can read other files and origins. */
public final class FileAccessWeb {
    private FileAccessWeb() {}

    public static String demo(Context c, Backend b) {
        WebSettings s = new WebView(c).getSettings();
        s.setAllowFileAccess(true);
        s.setAllowFileAccessFromFileURLs(true);
        s.setAllowUniversalAccessFromFileURLs(true);
        return "file access on";
    }
}
