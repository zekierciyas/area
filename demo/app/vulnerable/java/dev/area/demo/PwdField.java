package dev.area.demo;

import android.content.Context;
import android.text.InputType;
import android.widget.EditText;

/** VULNERABLE demo (X04): a password field that lets the keyboard learn the text. */
public final class PwdField {
    private PwdField() {}

    public static EditText create(Context c) {
        EditText e = new EditText(c);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        return e;
    }

    public static String demo(Context c, Backend b) {
        return "password field " + (create(c) != null);
    }
}
