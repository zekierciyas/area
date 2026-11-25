package dev.area.demo;

import android.app.Activity;
import android.os.Bundle;

public class RedirectActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Nav.forward(this, getIntent());
        finish();
    }
}
