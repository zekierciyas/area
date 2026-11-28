package dev.area.demo;

import android.content.Context;
import android.content.Intent;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

/** Decoy (DV2): the same export as Exporter, with a canonical path check. Must not be reported. */
public final class SafeExporter {
    private SafeExporter() {}

    public static void save(Context c, Intent in) throws IOException {
        String name = in.getStringExtra("safe_name");
        if (name == null) {
            return;
        }
        File dir = c.getFilesDir();
        File f = new File(dir, name).getCanonicalFile();
        if (!f.getPath().startsWith(dir.getCanonicalPath() + File.separator)) {
            throw new IOException("name leaves the export directory");
        }
        FileOutputStream out = new FileOutputStream(f);
        out.write(1);
        out.close();
    }
}
