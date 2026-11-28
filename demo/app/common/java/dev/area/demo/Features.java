package dev.area.demo;

import android.content.Context;

/** Runs every demo feature once, so each one is reachable from the launcher activity. */
public final class Features {
    private Features() {}

    public static String runAll(Context c, Backend b) {
        if (!Integrity.ok(c)) {
            return "blocked: integrity check failed";
        }
        String token = b.login("demo", "demo-pass");
        StringBuilder sb = new StringBuilder();
        String[] parts = {
            Secrets.demo(c, b), XorKey.demo(c, b), ModelKey.demo(c, b), EcbBox.demo(c, b),
            KeyHolder.demo(c, b), PassHash.demo(c, b), IvBox.demo(c, b), DeviceKey.demo(c, b),
            OtpGen.demo(c, b), MacCheck.demo(c, b), SeedRng.demo(c, b), RsaBox.demo(c, b),
            PrefsStore.demo(c, b), LogSink.demo(c, b), ExtStore.demo(c, b), ClipHelper.demo(c, b),
            NetTrust.demo(c, b), SslWeb.demo(c, b), TlsFactory.demo(c, b), UrlBuilder.demo(c, b),
            MixedWeb.demo(c, b), FileAccessWeb.demo(c, b), JsBridge.demo(c, b),
            DeepLinkWeb.demo(c, b), WebDebug.demo(c, b), Windowing.demo(c, b), Notifier.demo(c, b),
            PwdField.demo(c, b), Nav.demo(c, b), Unzip.demo(c, b), TokenBroadcast.demo(c, b),
            LocalServer.demo(c, b), JwtParse.demo(c, b), PinGate.demo(c, b), OtpGate.demo(c, b),
            License.demo(c, b), Creds.demo(c, b), Reflect.demo(c, b), NativeKey.demo(c, b),
            MrtdSupport.demo(c, b), SessionLog.demo(c, b), SafeSessionLog.demo(c, b), b.profile(token), b.pay(token, 499),
        };
        for (String p : parts) {
            sb.append(p).append('\n');
        }
        return sb.toString();
    }
}
