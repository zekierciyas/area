package dev.area.demo;

import android.content.Context;
import android.content.Intent;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

/** VULNERABLE demo (V02): a file name from an intent extra decides where the file is written. */
public final class Exporter {
    private Exporter() {}

    public static void save(Context c, Intent in) throws IOException {
        String name = in.getStringExtra("name");
        if (name == null) {
            return;
        }
        File f = new File(c.getFilesDir(), name);
        FileOutputStream out = new FileOutputStream(f);
        out.write(1);
        out.close();
    }
}
