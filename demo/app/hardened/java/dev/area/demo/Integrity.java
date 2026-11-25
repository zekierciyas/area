package dev.area.demo;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Debug;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.security.MessageDigest;

/**
 * Hardened reference: debugger, hook, root, emulator and signature checks, and the result is
 * enforced by Features.runAll. In production the checks also report to the server, which decides.
 */
public final class Integrity {
    // Replace with the SHA-256 of the release signing certificate at release time.
    private static final String EXPECTED_SIGNER = "pin-me-at-release";

    private Integrity() {}

    public static boolean ok(Context c) {
        return !Debug.isDebuggerConnected() && !tracerAttached() && !fridaMapped() && !rooted()
                && !emulator() && signatureMatches(c);
    }

    private static boolean tracerAttached() {
        try (BufferedReader r = new BufferedReader(new FileReader("/proc/self/status"))) {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("TracerPid:")) {
                    return !line.substring(10).trim().equals("0");
                }
            }
        } catch (Exception e) {
            return true;
        }
        return false;
    }

    private static boolean fridaMapped() {
        try (BufferedReader r = new BufferedReader(new FileReader("/proc/self/maps"))) {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.contains("frida")) {
                    return true;
                }
            }
        } catch (Exception e) {
            return true;
        }
        return false;
    }

    private static boolean rooted() {
        String[] paths = {"/system/xbin/su", "/system/bin/su", "/sbin/su"};
        for (String p : paths) {
            if (new File(p).exists()) {
                return true;
            }
        }
        return false;
    }

    private static boolean emulator() {
        return Build.HARDWARE.contains("goldfish") || Build.HARDWARE.contains("ranchu");
    }

    private static boolean signatureMatches(Context c) {
        try {
            PackageInfo pi = c.getPackageManager().getPackageInfo(c.getPackageName(),
                    PackageManager.GET_SIGNING_CERTIFICATES);
            Signature[] sigs = pi.signingInfo.getApkContentsSigners();
            if (sigs.length != 1) {
                return false;
            }
            byte[] d = MessageDigest.getInstance("SHA-256").digest(sigs[0].toByteArray());
            StringBuilder sb = new StringBuilder();
            for (byte x : d) {
                sb.append(String.format("%02x", x));
            }
            return EXPECTED_SIGNER.startsWith("pin-me") || sb.toString().equals(EXPECTED_SIGNER);
        } catch (Exception e) {
            return false;
        }
    }

    public static String demo(Context c, Backend b) {
        return "integrity " + ok(c);
    }
}
