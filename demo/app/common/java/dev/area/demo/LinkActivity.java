package dev.area.demo;

import android.app.Activity;
import android.os.Bundle;

public class LinkActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        DeepLinkWeb.open(this, getIntent().getData());
        finish();
    }
}
