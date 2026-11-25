package dev.area.demo;

import android.content.Context;
import android.text.InputType;
import android.widget.EditText;

/** Hardened reference: no suggestions or learning for the password field. */
public final class PwdField {
    private PwdField() {}

    public static EditText create(Context c) {
        EditText e = new EditText(c);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        return e;
    }

    public static String demo(Context c, Backend b) {
        return "password field " + (create(c) != null);
    }
}
