package dev.touchdashboard.app;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.HashMap;
import java.util.Map;

/**
 * A full-screen WebView around the bundled dashboard.
 *
 * The bundled page (assets/www) is served by shouldInterceptRequest at
 * http://appassets.androidplatform.net/, a name that never reaches the
 * network, with a Content-Security-Policy; file access is off (audit #15).
 * Up to v1.1.2 it was file:///android_asset/www/index.html with universal
 * file access, so any script injected into it could read the app's files and
 * every pairing token. http, not https: the PC serves the dashboard over
 * plain HTTP on the LAN, and an https page may not show its http images
 * (covers, app icons: WebView blocks them as mixed content whatever
 * setMixedContentMode says) and calls ws:// deprecated.
 *
 * localStorage (the PC's address, the pairing tokens) belongs to an origin:
 * the first start after the update opens MIGRATE_PAGES in turn (the old
 * file:// page's storage, then a test build's https one), each hands its
 * storage over through the bridge (migrate), and the page takes it once at
 * its start (takeStorage), so tablets stay paired. The TDAndroid bridge is
 * the page's way to the updater; only the bundled page may use it.
 */
public class MainActivity extends Activity implements AppUpdater.Listener {

    static final String ORIGIN_HOST = "appassets.androidplatform.net";
    static final String ORIGIN = "http://" + ORIGIN_HOST;
    static final String PAGE = ORIGIN + "/index.html";
    static final String MIGRATE_PAGE = "file:///android_asset/migrate.html";
    /** A test build served the page over https: its storage is carried over too. */
    static final String HTTPS_MIGRATE_PAGE = "https://" + ORIGIN_HOST + "/migrate.html";
    static final String[] MIGRATE_PAGES = {MIGRATE_PAGE, HTTPS_MIGRATE_PAGE};
    private static final String PREFS = "td_shell";
    private static final String PREF_MIGRATED = "storage_migrated_http";
    private static final String PREF_STORAGE = "migrated_storage";
    /** Everything the page may load or connect to: itself, the PC (any LAN host,
     *  plain http/ws), https images (Discord avatars, game art). */
    static final String CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            + "img-src 'self' data: blob: http: https:; connect-src 'self' ws: http:; media-src 'self' http:; "
            + "font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
    private static final Map<String, String> TYPES = new HashMap<>();
    static {
        TYPES.put("html", "text/html");
        TYPES.put("js", "application/javascript");
        TYPES.put("css", "text/css");
        TYPES.put("json", "application/json");
        TYPES.put("png", "image/png");
        TYPES.put("jpg", "image/jpeg");
        TYPES.put("webp", "image/webp");
        TYPES.put("svg", "image/svg+xml");
        TYPES.put("ico", "image/x-icon");
        TYPES.put("woff2", "font/woff2");
    }

    private WebView webView;
    private AppUpdater updater;
    /** Held while the app is in front: see createWifiLock(). Null without Wi-Fi. */
    private WifiManager.WifiLock wifiLock;
    /** Frame deadlines for the power HAL while the app is in front: see FrameHints. */
    private FrameHints frameHints;
    /** Updated on the UI thread; the bridge (a binder thread) only reads it. */
    private volatile String currentUrl = "";

    @SuppressWarnings("deprecation")
    @SuppressLint({"SetJavaScriptEnabled", "AddJavascriptInterface"})
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        updater = new AppUpdater(this, this);
        wifiLock = createWifiLock();
        frameHints = new FrameHints(this);

        // No layer type of its own: a hardware layer made the WebView draw
        // every frame into an extra full-screen texture first.
        webView = new WebView(this);
        webView.setBackgroundColor(0xFF000000);

        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        // No file access at all: the page comes from shouldInterceptRequest
        // (android_asset stays readable for MIGRATE_PAGE whatever this says).
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setAllowFileAccessFromFileURLs(false);
        s.setAllowUniversalAccessFromFileURLs(false);
        // An http page: nothing it loads is mixed content; keep anything https from loading http.
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setUseWideViewPort(true);
        s.setLoadWithOverviewMode(true);
        s.setSupportMultipleWindows(false);
        // The page reads its own version from here (showApkUpdateIfNeeded).
        s.setUserAgentString(s.getUserAgentString() + " TouchDashboard/" + versionName());

        webView.setWebChromeClient(new WebChromeClient());
        webView.setWebViewClient(new ShellClient());
        webView.addJavascriptInterface(new Bridge(), "TDAndroid");
        setContentView(webView);

        String start = migrated() ? PAGE : MIGRATE_PAGE;
        if (!migrated() || savedInstanceState == null || webView.restoreState(savedInstanceState) == null
                || webView.getUrl() == null || !webView.getUrl().startsWith(ORIGIN + "/")) {
            currentUrl = start;
            webView.loadUrl(start);
        } else {
            currentUrl = webView.getUrl();
        }
        enterFullScreen();
    }

    @Override
    protected void onResume() {
        super.onResume();
        webView.onResume();
        updater.onHostResumed();
        if (wifiLock != null) wifiLock.acquire();
        frameHints.start();
    }

    @Override
    protected void onPause() {
        frameHints.stop();
        if (wifiLock != null && wifiLock.isHeld()) wifiLock.release();
        webView.onPause();
        super.onPause();
    }

    /**
     * Wi-Fi power save holds every packet for the tablet until the radio next
     * wakes: measured from the PC at one ping a second (the dashboard's own
     * rate), replies took 2-110 ms and up to 529 ms, against 2 ms under steady
     * traffic. Every reading the PC sends after a key press waited that long.
     * Low-latency mode (Android 10+) keeps power save off, and works only while
     * the app is in front with the screen on; where a device lacks it, Android
     * falls back to high-performance mode, which also keeps power save off.
     */
    @SuppressWarnings("deprecation")
    private WifiManager.WifiLock createWifiLock() {
        WifiManager wifi = (WifiManager) getApplicationContext().getSystemService(WIFI_SERVICE);
        if (wifi == null) return null;
        int mode = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
                ? WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                : WifiManager.WIFI_MODE_FULL_HIGH_PERF;
        WifiManager.WifiLock lock = wifi.createWifiLock(mode, "TouchDashboard:link");
        lock.setReferenceCounted(false);
        return lock;
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        webView.saveState(outState);
    }

    @Override
    protected void onDestroy() {
        updater.detach();
        webView.removeJavascriptInterface("TDAndroid");
        webView.destroy();
        super.onDestroy();
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) enterFullScreen();
    }

    @SuppressWarnings("deprecation")
    @Override
    public void onBackPressed() {
        if (webView.canGoBack()) webView.goBack();
        else super.onBackPressed();
    }

    /** AppUpdater.Listener: forward an update event to the page. */
    @Override
    public void onUpdateEvent(JSONObject event) {
        runOnUiThread(() -> {
            if (webView == null) return;
            webView.evaluateJavascript(
                    "window.tdAppUpdate && window.tdAppUpdate(" + event + ")", null);
        });
    }

    @SuppressWarnings("deprecation")
    private void enterFullScreen() {
        Window w = getWindow();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            w.getAttributes().layoutInDisplayCutoutMode =
                    WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            w.setDecorFitsSystemWindows(false);
            WindowInsetsController c = w.getInsetsController();
            if (c != null) {
                c.hide(WindowInsets.Type.systemBars());
                c.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
            }
        } else {
            w.getDecorView().setSystemUiVisibility(
                    View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                            | View.SYSTEM_UI_FLAG_FULLSCREEN
                            | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                            | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                            | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                            | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
        }
    }

    private SharedPreferences prefs() {
        return getSharedPreferences(PREFS, MODE_PRIVATE);
    }

    private boolean migrated() {
        return prefs().getBoolean(PREF_MIGRATED, false);
    }

    static boolean isMigratePage(String url) {
        for (String page : MIGRATE_PAGES) if (page.equals(url)) return true;
        return false;
    }

    /** One migration page's storage, added to what earlier ones gave (a later one wins a key). */
    private void addMigrated(String storage) {
        if (storage == null || storage.length() >= 1_000_000) return;
        try {
            JSONObject merged = new JSONObject(prefs().getString(PREF_STORAGE, "{}"));
            JSONObject more = new JSONObject(storage);
            for (java.util.Iterator<String> it = more.keys(); it.hasNext(); ) {
                String k = it.next();
                if (!more.isNull(k)) merged.put(k, more.getString(k));
            }
            prefs().edit().putString(PREF_STORAGE, merged.toString()).commit();
        } catch (JSONException ignored) {
            // Not storage: nothing carried over from this page.
        }
    }

    /** After a migration page ran (or gave nothing): the next one, then the page itself, once. */
    private void nextMigrationStep(String finished) {
        runOnUiThread(() -> {
            if (webView == null || migrated() || !finished.equals(currentUrl)) return;
            String next = PAGE;
            for (int i = 0; i < MIGRATE_PAGES.length - 1; i++) {
                if (MIGRATE_PAGES[i].equals(finished)) next = MIGRATE_PAGES[i + 1];
            }
            if (PAGE.equals(next)) prefs().edit().putBoolean(PREF_MIGRATED, true).commit();
            currentUrl = next;
            webView.loadUrl(next);
        });
    }

    /** The page's own path → its asset under www/, or null (anything climbing out). */
    static String assetPath(Uri uri) {
        if (uri == null || !"http".equals(uri.getScheme()) || !ORIGIN_HOST.equals(uri.getHost())
                || uri.getPort() != -1 || uri.getUserInfo() != null) return null;
        String path = uri.getPath();
        if (path == null || path.isEmpty() || "/".equals(path)) path = "/index.html";
        if (path.contains("\\") || path.contains("//") || path.contains("\0")) return null;
        for (String seg : path.substring(1).split("/")) {
            if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) return null;
        }
        return "www" + path;
    }

    static String mimeType(String path) {
        int dot = path.lastIndexOf('.');
        String type = dot < 0 ? null : TYPES.get(path.substring(dot + 1).toLowerCase(java.util.Locale.ROOT));
        return type != null ? type : "application/octet-stream";
    }

    /** True for this app's own page (exact origin), never a page it was sent to. */
    static boolean isOwnPage(String url) {
        if (url == null) return false;
        Uri u = Uri.parse(url);
        return "http".equals(u.getScheme()) && ORIGIN_HOST.equals(u.getHost()) && u.getPort() == -1
                && u.getUserInfo() == null;
    }

    String versionName() {
        try {
            PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), 0);
            return info.versionName != null ? info.versionName : "0";
        } catch (PackageManager.NameNotFoundException e) {
            return "0";
        }
    }

    /** Only the bundled page stays in the app; other links open in the browser. */
    private final class ShellClient extends WebViewClient {
        @Override
        public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
            Uri uri = request.getUrl();
            if (uri == null || !ORIGIN_HOST.equals(uri.getHost())) return null;   // the PC, Discord's CDN…
            Map<String, String> headers = new HashMap<>();
            headers.put("Content-Security-Policy", CSP);
            headers.put("X-Content-Type-Options", "nosniff");
            headers.put("Cache-Control", "no-store");
            // https: only the test build's storage, handed over once (MIGRATE_PAGES).
            String path = HTTPS_MIGRATE_PAGE.equals(uri.toString()) ? "migrate.html" : assetPath(uri);
            if (path != null && "GET".equals(request.getMethod())) {
                try {
                    InputStream in = getAssets().open(path);
                    return new WebResourceResponse(mimeType(path), null, 200, "OK", headers, in);
                } catch (IOException ignored) {
                    // Not one of ours.
                }
            }
            return new WebResourceResponse("text/plain", "utf-8", 404, "Not Found", headers,
                    new ByteArrayInputStream(new byte[0]));
        }

        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            String url = request.getUrl().toString();
            if (isOwnPage(url) || isMigratePage(url)) return false;
            String scheme = request.getUrl().getScheme();
            if ("http".equals(scheme) || "https".equals(scheme)) {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, request.getUrl())
                            .addCategory(Intent.CATEGORY_BROWSABLE));
                } catch (ActivityNotFoundException ignored) {
                    // No browser: stay on the dashboard.
                }
            }
            return true;
        }

        @Override
        public void onPageStarted(WebView view, String url, android.graphics.Bitmap favicon) {
            currentUrl = url != null ? url : "";
        }

        @Override
        public void onPageFinished(WebView view, String url) {
            // A migration page ran (or failed): never leave the app on it.
            if (isMigratePage(url) && !migrated()) nextMigrationStep(url);
        }
    }

    /** window.TDAndroid. Called on a binder thread; refuses pages outside the app. */
    private final class Bridge {
        private boolean trusted() {
            return isOwnPage(currentUrl);
        }

        /** A migration page hands over its origin's localStorage, once each. */
        @JavascriptInterface
        public void migrate(String storage) {
            String from = currentUrl;
            if (!isMigratePage(from) || migrated()) return;
            addMigrated(storage);
            nextMigrationStep(from);
        }

        /** The page, at its start: the carried-over localStorage as JSON, once ("" after). */
        @JavascriptInterface
        public String takeStorage() {
            if (!trusted()) return "";
            SharedPreferences p = prefs();
            String out = p.getString(PREF_STORAGE, "");
            if (!out.isEmpty()) p.edit().remove(PREF_STORAGE).commit();
            return out;
        }

        /** {"version": "0.11.1", "versionCode": 11001, "sdk": 34, "selfUpdate": true} */
        @JavascriptInterface
        public String info() {
            if (!trusted()) return "{}";
            JSONObject o = new JSONObject();
            try {
                o.put("version", versionName());
                o.put("versionCode", AppUpdater.ownVersionCode(MainActivity.this));
                o.put("sdk", Build.VERSION.SDK_INT);
                o.put("selfUpdate", true);
            } catch (JSONException ignored) {
                // Plain values only.
            }
            return o.toString();
        }

        /** Download, check and install release `tag` (vX.Y.Z) of this app. */
        @JavascriptInterface
        public void update(String tag) {
            if (!trusted()) return;
            updater.start(tag);
        }

        /** Open this app's "Install unknown apps" switch (the first update asks for it). */
        @JavascriptInterface
        public void openInstallSettings() {
            if (!trusted()) return;
            runOnUiThread(() -> updater.openInstallPermissionSettings());
        }

        @JavascriptInterface
        public void openUrl(String url) {
            if (!trusted() || url == null || !(url.startsWith("https://") || url.startsWith("http://"))) return;
            runOnUiThread(() -> {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url))
                            .addCategory(Intent.CATEGORY_BROWSABLE));
                } catch (ActivityNotFoundException ignored) {
                    // No browser installed.
                }
            });
        }
    }
}
