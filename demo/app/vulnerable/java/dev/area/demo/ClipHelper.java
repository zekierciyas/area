package dev.area.demo;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;

/** VULNERABLE demo (S04): the token copied to the clipboard. */
public final class ClipHelper {
    private ClipHelper() {}

    public static String demo(Context c, Backend b) {
        ClipboardManager cm = (ClipboardManager) c.getSystemService(Context.CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText("token", b.login("demo", "demo-pass")));
        return "token copied";
    }
}
