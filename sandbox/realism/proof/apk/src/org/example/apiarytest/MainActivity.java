package org.example.apiarytest;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.MalformedURLException;
import java.net.URL;
import java.util.UUID;

/** Benign test app (#4182): logs a marker, writes a file with a run token in its own data
 * directory and makes two HTTP requests: one to a test name that only the sandbox's fake
 * internet answers, and one to the public connectivity check the guest's own system
 * already contacts (so the app's traffic over the real-internet modes shows up too,
 * without any new domain). Both carry a User-Agent with the package and the run token,
 * which tells the app's request apart from the system's in the run's capture. Nothing else. */
public class MainActivity extends Activity {
    static final String TAG = "APIARY-TEST";
    /** The two fixed requests: a test name only the fake internet answers, and the public
     * connectivity check the guest's own system already makes. */
    static final URL FAKE_INTERNET;
    static final URL CONNECTIVITY_CHECK;

    static {
        try {
            FAKE_INTERNET = new URL("http://cdn-update.example.net/apiary-test?os=android");
            CONNECTIVITY_CHECK = new URL("http://connectivitycheck.gstatic.com/generate_204");
        } catch (MalformedURLException e) {
            throw new IllegalStateException(e);
        }
    }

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
        String agent = "ApiaryTest/1 (" + getPackageName() + "; token=" + token + ")";
        new Thread(() -> {
            fetch("http", FAKE_INTERNET, agent);
            fetch("connectivity", CONNECTIVITY_CHECK, agent);
        }).start();
    }

    static void fetch(String label, URL target, String agent) {
        try {
            HttpURLConnection c = (HttpURLConnection) target.openConnection();
            c.setRequestProperty("User-Agent", agent);
            c.setConnectTimeout(8000);
            c.setReadTimeout(8000);
            int code = c.getResponseCode();
            String body = "";
            if (code != 204) {
                try (InputStream in = c.getInputStream()) {
                    byte[] buf = new byte[128];
                    int n = in.read(buf);
                    body = n > 0 ? new String(buf, 0, n) : "";
                }
            }
            Log.i(TAG, label + " " + code + " " + body);
        } catch (Exception e) {
            Log.w(TAG, label + ": " + e);
        }
    }
}
