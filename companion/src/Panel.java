package io.github.besire.concord;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.Drawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.lang.ref.WeakReference;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static java.nio.charset.StandardCharsets.UTF_8;

public final class Panel extends Activity {
    private static final String BASE = "https://concord.invalid/";
    private static volatile WeakReference<Panel> current = new WeakReference<>(null);
    private final ExecutorService commands = Executors.newCachedThreadPool();
    private WebView web;
    private volatile boolean needsRoot;
    private ValueCallback<Uri[]> picker;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        web = new WebView(this);
        setContentView(web);
        if (Build.VERSION.SDK_INT >= 35) {
            findViewById(android.R.id.content).setOnApplyWindowInsetsListener((v, insets) -> {
                android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars()
                    | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                v.setBackgroundColor(0xff202124);
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                return insets;
            });
        }
        web.getSettings().setAllowFileAccess(false);
        web.getSettings().setAllowContentAccess(false);
        web.getSettings().setDomStorageEnabled(true);
        web.getSettings().setJavaScriptEnabled(true);
        web.setWebViewClient(new Assets());
        web.setWebChromeClient(new WebChromeClient() {
            @Override public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback,
                                                        FileChooserParams params) {
                picker = callback;
                startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), 1);
                return true;
            }
        });
        web.addJavascriptInterface(new Ksu(), "ksu");
        web.loadUrl(BASE + "index.html");
        current = new WeakReference<>(this);
    }

    static void tileChanged() {
        // The notification shade can cover the panel without hiding the document.
        Panel panel = current.get();
        if (panel != null) panel.emit("document.dispatchEvent(new Event('visibilitychange'))");
    }

    @Override protected void onRestart() {
        super.onRestart();
        if (needsRoot) {
            needsRoot = false;
            web.reload();
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        Uri uri = result == RESULT_OK && data != null ? data.getData() : null;
        if (picker == null) {
            if (uri != null) Toast.makeText(this, "面板已重新加载，请重新选择文件", Toast.LENGTH_LONG).show();
            return;
        }
        picker.onReceiveValue(uri != null && "content".equals(uri.getScheme()) ? new Uri[]{uri} : null);
        picker = null;
    }

    @Override public void onBackPressed() {
        if (web.canGoBack()) web.goBack();
        else super.onBackPressed();
    }

    @Override protected void onDestroy() {
        ((ViewGroup) web.getParent()).removeView(web);
        web.destroy();
        commands.shutdown();
        super.onDestroy();
    }

    private static WebResourceResponse response(String type, byte[] data) {
        return new WebResourceResponse(type, "utf-8", new ByteArrayInputStream(data));
    }

    private static WebResourceResponse message(String text) {
        return response("text/html", ("<meta name=viewport content='width=device-width'><p>"
            + text).getBytes(UTF_8));
    }

    private final class Assets extends WebViewClient {
        @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            return true;
        }

        @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
            Uri uri = request.getUrl();
            String url = uri.toString();
            try {
                if (!request.isForMainFrame() && url.startsWith("ksu://icon/")) {
                    Drawable icon = getPackageManager().getApplicationIcon(uri.getLastPathSegment());
                    Bitmap bitmap = Bitmap.createBitmap(96, 96, Bitmap.Config.ARGB_8888);
                    icon.setBounds(0, 0, 96, 96);
                    icon.draw(new Canvas(bitmap));
                    ByteArrayOutputStream png = new ByteArrayOutputStream();
                    bitmap.compress(Bitmap.CompressFormat.PNG, 100, png);
                    return response("image/png", png.toByteArray());
                }
                String type;
                switch (url) {
                    case BASE + "index.html": type = "text/html"; break;
                    case BASE + "ui.css": type = "text/css"; break;
                    case BASE + "app.js":
                    case BASE + "manager.js": type = "application/javascript"; break;
                    default: return response("text/plain", new byte[0]);
                }
                Process p = Bridge.root("test -f " + Bridge.SCRIPT + " || exit 42; cat "
                    + Bridge.DIR + "webroot/" + uri.getLastPathSegment());
                byte[] content = Bridge.read(p);
                if (p.exitValue() == 0) return response(type, content);
                if (p.exitValue() == 42)
                    return message("请先安装 Concord for Root 模块并重启。");
            } catch (PackageManager.NameNotFoundException e) {
                return response("text/plain", new byte[0]);
            } catch (IOException | InterruptedException e) {
                // su unavailable or denied
            }
            needsRoot = true;
            return message("无法读取面板，请授予 Concord Root 权限后重新打开。");
        }
    }

    private void emit(String script) {
        runOnUiThread(() -> {
            if (!isDestroyed()) web.evaluateJavascript(script, null);
        });
    }

    private final class Ksu {
        @JavascriptInterface public void exec(String command, String options, String key) {
            if (key == null || !key.matches("cfr_[0-9]+_[0-9]+")) return;
            String callback = "window." + key + "?.(";
            if (!"{}".equals(options) || !Bridge.allowed(command)) {
                emit(callback + "2,'')");
                return;
            }
            commands.execute(() -> {
                try {
                    Process p = Bridge.root(command);
                    String out = new String(Bridge.read(p), UTF_8);
                    emit(callback + p.exitValue() + "," + JSONObject.quote(out) + ")");
                } catch (IOException | InterruptedException e) {
                    emit(callback + "1,'')");
                }
            });
        }

        @JavascriptInterface public void spawn(String command, String args, String options, String key)
                throws JSONException {
            if (!"sh".equals(command) || !"{}".equals(options) || args == null) return;
            JSONArray a = new JSONArray(args);
            String id = a.optString(2);
            if (a.length() != 3 || !Bridge.SCRIPT.equals(a.optString(0))
                    || !"watch".equals(a.optString(1)) || !id.matches(Bridge.ID)
                    || !("cfr_watch_" + id).equals(key)) return;
            commands.execute(() -> {
                String callback = "window." + key + "?.";
                try {
                    Process p = Bridge.root(Bridge.PREFIX + "watch " + id);
                    try (BufferedReader in = new BufferedReader(new InputStreamReader(p.getInputStream(), UTF_8))) {
                        String line;
                        while ((line = in.readLine()) != null && !isDestroyed())
                            emit(callback + "stdout.emit('data'," + JSONObject.quote(line) + ")");
                    }
                    emit(callback + "emit('exit'," + p.waitFor() + ")");
                } catch (IOException | InterruptedException e) {
                    emit(callback + "emit('exit',1)");
                }
            });
        }

        @JavascriptInterface public String getPackagesInfo(String names) throws JSONException {
            JSONArray packages = new JSONArray(names);
            JSONArray result = new JSONArray();
            PackageManager pm = getPackageManager();
            for (int i = 0; i < packages.length(); i++) {
                try {
                    ApplicationInfo info = pm.getApplicationInfo(packages.getString(i), 0);
                    result.put(new JSONObject().put("packageName", info.packageName)
                        .put("uid", info.uid).put("userId", info.uid / 100000)
                        .put("appLabel", info.loadLabel(pm).toString())
                        .put("isSystem", (info.flags & ApplicationInfo.FLAG_SYSTEM) != 0));
                } catch (PackageManager.NameNotFoundException e) {
                    // The controller also lists apps from other Android users.
                }
            }
            return result.toString();
        }
    }
}
