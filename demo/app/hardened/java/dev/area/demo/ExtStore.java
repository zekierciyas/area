package dev.area.demo;

import android.content.Context;
import java.io.File;
import java.io.FileOutputStream;

/** Hardened reference: private internal storage only. */
public final class ExtStore {
    private ExtStore() {}

    public static String demo(Context c, Backend b) {
        try {
            FileOutputStream out = new FileOutputStream(new File(c.getFilesDir(), "state.txt"));
            out.write("ok".getBytes());
            out.close();
            return "state written";
        } catch (Exception e) {
            return "write failed";
        }
    }
}
