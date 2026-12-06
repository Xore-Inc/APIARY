package org.example.apiarytest;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/** Benign test app (#4182): logs a marker, writes a file in its own data
 * directory and makes one HTTP request to a test name that the sandbox's fake
 * internet answers. Nothing else. */
public class MainActivity extends Activity {
    static final String TAG = "APIARY-TEST";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView view = new TextView(this);
        view.setText("Apiary test app");
        setContentView(view);
        Log.i(TAG, "started");
        try (FileOutputStream out = new FileOutputStream(new File(getFilesDir(), "apiary-test-marker.txt"))) {
            out.write(("APIARY-TEST " + System.currentTimeMillis() + "\n").getBytes());
            Log.i(TAG, "wrote marker");
        } catch (Exception e) {
            Log.w(TAG, "marker: " + e);
        }
        new Thread(() -> {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL("http://cdn-update.example.net/apiary-test?os=android").openConnection();
                c.setConnectTimeout(8000);
                c.setReadTimeout(8000);
                int code = c.getResponseCode();
                try (InputStream in = c.getInputStream()) {
                    byte[] buf = new byte[128];
                    int n = in.read(buf);
                    Log.i(TAG, "http " + code + " " + (n > 0 ? new String(buf, 0, n) : ""));
                }
            } catch (Exception e) {
                Log.w(TAG, "http: " + e);
            }
        }).start();
    }
}
