package app.r0ni.wallet;

import android.app.Activity;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;
import android.view.KeyEvent;
import android.webkit.DownloadListener;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import java.io.OutputStream;

/**
 * R0NI Wallet — offline WebView shell around the bundled milli-R0NI wallet
 * (assets/wallet-app.html, the same standalone file as the repo root copy).
 *
 * The wallet page does all the crypto itself (Ed25519 + EvoHash-11 in JS,
 * WebCrypto for the encrypted keystore). This shell only provides what a
 * bare WebView lacks:
 *  - a file picker for the wallet's <input type="file"> imports
 *    (keystore / ledger / media / certificate files), and
 *  - saving for the wallet's blob-URL exports (keystore, ledger, paper
 *    wallet data) via a small JS bridge into the phone's Downloads folder.
 *
 * No network: the page is loaded from assets and the app holds no
 * INTERNET permission. Prototype only — local ledger, no live network.
 */
public class MainActivity extends Activity {

    private static final int FILE_CHOOSER_REQUEST = 1001;
    private static final String WALLET_URL = "file:///android_asset/wallet-app.html";

    private WebView webView;
    private ValueCallback<Uri[]> filePathCallback;

    /** JS bridge the blob-download shim calls to save a file. */
    public class SaverBridge {
        @JavascriptInterface
        public void saveBase64(String base64, String fileName, String mimeType) {
            runOnUiThread(() -> saveToDownloads(base64, fileName, mimeType));
        }

        @JavascriptInterface
        public void saveFailed(String message) {
            runOnUiThread(() -> Toast.makeText(MainActivity.this,
                    "Save failed: " + message, Toast.LENGTH_LONG).show());
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        webView = new WebView(this);
        setContentView(webView);

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(true);
        settings.setBuiltInZoomControls(false);

        webView.addJavascriptInterface(new SaverBridge(), "R0niSaver");
        webView.setWebViewClient(new WebViewClient());

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view,
                                             ValueCallback<Uri[]> callback,
                                             FileChooserParams params) {
                if (filePathCallback != null) {
                    filePathCallback.onReceiveValue(null);
                }
                filePathCallback = callback;
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("*/*");
                String[] accept = params.getAcceptTypes();
                if (accept != null && accept.length > 0 && accept[0] != null
                        && !accept[0].isEmpty()) {
                    if (accept.length == 1) {
                        intent.setType(accept[0]);
                    } else {
                        intent.putExtra(Intent.EXTRA_MIME_TYPES, accept);
                    }
                }
                if (params.getMode() == WebChromeClient.FileChooserParams.MODE_OPEN_MULTIPLE) {
                    intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                }
                try {
                    startActivityForResult(intent, FILE_CHOOSER_REQUEST);
                } catch (Exception e) {
                    filePathCallback = null;
                    return false;
                }
                return true;
            }
        });

        webView.setDownloadListener(new DownloadListener() {
            @Override
            public void onDownloadStart(String url, String userAgent,
                                        String contentDisposition,
                                        String mimeType, long contentLength) {
                if (url.startsWith("blob:")) {
                    String fileName = guessFileName(contentDisposition);
                    String js = "(function(){"
                            + "fetch(" + jsString(url) + ")"
                            + ".then(function(r){return r.blob();})"
                            + ".then(function(b){"
                            + "  var fr=new FileReader();"
                            + "  fr.onload=function(){"
                            + "    var d=String(fr.result);"
                            + "    R0niSaver.saveBase64(d.substring(d.indexOf(',')+1),"
                            + "      " + jsString(fileName) + ", b.type||'application/octet-stream');"
                            + "  };"
                            + "  fr.onerror=function(){R0niSaver.saveFailed('read error');};"
                            + "  fr.readAsDataURL(b);"
                            + "})"
                            + ".catch(function(e){R0niSaver.saveFailed(String(e));});"
                            + "})()";
                    webView.evaluateJavascript(js, null);
                } else {
                    Toast.makeText(MainActivity.this,
                            "Downloads from the network are off in this offline app.",
                            Toast.LENGTH_LONG).show();
                }
            }
        });

        if (savedInstanceState != null) {
            webView.restoreState(savedInstanceState);
        } else {
            webView.loadUrl(WALLET_URL);
        }
    }

    private void saveToDownloads(String base64, String fileName, String mimeType) {
        try {
            byte[] data = Base64.decode(base64, Base64.DEFAULT);
            if (fileName == null || fileName.isEmpty()) {
                fileName = "r0ni-export.json";
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ContentValues values = new ContentValues();
                values.put(MediaStore.Downloads.DISPLAY_NAME, fileName);
                values.put(MediaStore.Downloads.MIME_TYPE,
                        mimeType != null ? mimeType : "application/octet-stream");
                values.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
                ContentResolver resolver = getContentResolver();
                Uri uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                if (uri == null) throw new Exception("MediaStore insert failed");
                try (OutputStream out = resolver.openOutputStream(uri)) {
                    out.write(data);
                }
            } else {
                // Pre-Android 10 fallback: app-private downloads dir.
                java.io.File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                java.io.File file = new java.io.File(dir, fileName);
                try (java.io.FileOutputStream out = new java.io.FileOutputStream(file)) {
                    out.write(data);
                }
            }
            Toast.makeText(this, "Saved to Downloads: " + fileName,
                    Toast.LENGTH_LONG).show();
        } catch (Exception e) {
            Toast.makeText(this, "Save failed: " + e.getMessage(),
                    Toast.LENGTH_LONG).show();
        }
    }

    private static String guessFileName(String contentDisposition) {
        if (contentDisposition != null) {
            for (String part : contentDisposition.split(";")) {
                String p = part.trim();
                if (p.startsWith("filename=")) {
                    String name = p.substring("filename=".length())
                            .replace("\"", "").trim();
                    if (!name.isEmpty()) return name;
                }
            }
        }
        return "r0ni-export.json";
    }

    /** Minimal JS string literal escaping for the two values we inject. */
    private static String jsString(String s) {
        return "'" + s.replace("\\", "\\\\").replace("'", "\\'")
                .replace("\n", "").replace("\r", "") + "'";
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != FILE_CHOOSER_REQUEST || filePathCallback == null) {
            return;
        }
        Uri[] results = null;
        if (resultCode == RESULT_OK && data != null) {
            if (data.getClipData() != null) {
                int count = data.getClipData().getItemCount();
                results = new Uri[count];
                for (int i = 0; i < count; i++) {
                    results[i] = data.getClipData().getItemAt(i).getUri();
                }
            } else if (data.getData() != null) {
                results = new Uri[]{data.getData()};
            }
        }
        filePathCallback.onReceiveValue(results);
        filePathCallback = null;
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (webView != null) webView.saveState(outState);
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        if (keyCode == KeyEvent.KEYCODE_BACK && webView != null && webView.canGoBack()) {
            webView.goBack();
            return true;
        }
        return super.onKeyDown(keyCode, event);
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }
}
