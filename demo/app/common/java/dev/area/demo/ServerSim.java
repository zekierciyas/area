package dev.area.demo;

/**
 * Stands in for server-side logic in the demo, which has no server. A real app does not contain this:
 * the one-time code is checked by the backend. It is a separate class so it is not mistaken for a check
 * in the app.
 */
final class ServerSim {
    private ServerSim() {}

    static boolean accepts(String session, String code) {
        return session != null && code != null && code.length() == 6;
    }
}
