package dev.area.demo;

import android.app.Activity;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Windowing.protect(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        final TextView out = new TextView(this);
        out.setText("Demo app. The backend is a mock. Press the button.");
        Button run = new Button(this);
        run.setText("Run all demo actions");
        run.setOnClickListener(new android.view.View.OnClickListener() {
            @Override
            public void onClick(android.view.View v) {
                out.setText(Features.runAll(MainActivity.this, AppFactory.backend()) + "\n"
                        + Journal.dump());
            }
        });
        root.addView(run);
        root.addView(PwdField.create(this));
        ScrollView scroll = new ScrollView(this);
        scroll.addView(out);
        root.addView(scroll);
        setContentView(root);
    }
}
