package dev.area.demo;

import android.content.Context;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/** Hardened reference: an entry may not leave the target directory. */
public final class Unzip {
    private Unzip() {}

    static void extract(InputStream in, File dest) throws IOException {
        ZipInputStream z = new ZipInputStream(in);
        String root = dest.getCanonicalPath() + File.separator;
        ZipEntry e;
        byte[] buf = new byte[4096];
        while ((e = z.getNextEntry()) != null) {
            File f = new File(dest, e.getName());
            if (!f.getCanonicalPath().startsWith(root)) {
                throw new IOException("entry outside the target directory");
            }
            FileOutputStream out = new FileOutputStream(f);
            int n;
            while ((n = z.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
            out.close();
        }
    }

    public static String demo(Context c, Backend b) {
        return "unzip ready";
    }
}
