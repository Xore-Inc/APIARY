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
import java.util.UUID;

/** Benign test app (#4182): logs a marker, writes a file with a run token in its own data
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
        // A token that is new on every launch: the marker file and the log carry it,
        // so a run's captured results tie the file write to this launch.
        String token = UUID.randomUUID().toString().replace("-", "");
        Log.i(TAG, "started token=" + token);
        File marker = new File(getFilesDir(), "apiary-test-marker.txt");
        try (FileOutputStream out = new FileOutputStream(marker)) {
            out.write(("APIARY-TEST token=" + token + " time=" + System.currentTimeMillis() + "\n").getBytes());
            Log.i(TAG, "wrote marker " + marker.getAbsolutePath() + " token=" + token);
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
