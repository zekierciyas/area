package dev.area.demo;

import android.app.Activity;
import android.os.Bundle;

public class LinkActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        DeepLinkWeb.open(this, getIntent().getData());
        LinkRouter.route(this, getIntent().getData());
        SafeLinkRouter.route(this, getIntent().getData());
        finish();
    }
}
