package dev.area.demo;

import android.content.Context;
import android.os.Environment;
import java.io.File;
import java.io.FileOutputStream;

/** VULNERABLE demo (S03): the token written to shared external storage. */
public final class ExtStore {
    private ExtStore() {}

    public static String demo(Context c, Backend b) {
        try {
            File f = new File(Environment.getExternalStorageDirectory(), "token.txt");
            FileOutputStream out = new FileOutputStream(f);
            out.write(b.login("demo", "demo-pass").getBytes());
            out.close();
            return "token file written";
        } catch (Exception e) {
            return "external write failed";
        }
    }
}
