package dev.area.demo;

import android.app.Activity;
import android.os.Bundle;

public class RedirectActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Nav.forward(this, getIntent());
        try {
            Exporter.save(this, getIntent());
            SafeExporter.save(this, getIntent());
        } catch (java.io.IOException e) {
            finish();
        }
        finish();
    }
}
