package dev.area.demo;

public final class AppFactory {
    private AppFactory() {}

    /** The demo runs against the mock. The real client is compiled in but switched off. */
    public static Backend backend() {
        if (Boolean.getBoolean("demo.real")) {
            return NetClient.create();
        }
        return new MockBackend();
    }
}
