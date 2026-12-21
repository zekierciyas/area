package dev.area.demo;

import java.util.ArrayList;
import java.util.List;

/** In-memory record of what the app "sent" and "received". Shown on screen, never on the network. */
public final class Journal {
    private static final List<String> LINES = new ArrayList<>();

    private Journal() {}

    public static synchronized void add(String line) {
        LINES.add(line);
    }

    public static synchronized String dump() {
        StringBuilder sb = new StringBuilder();
        for (String s : LINES) {
            sb.append(s).append('\n');
        }
        return sb.toString();
    }
}
