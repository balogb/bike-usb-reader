package local.bike.report;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.view.WindowManager;
import android.widget.*;
import java.io.*;

public final class Report extends Activity {
    private TextView output;
    private Button choose;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        ScrollView scroll = new ScrollView(this);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 24, 32, 24);
        scroll.addView(layout);
        setContentView(scroll);
        choose = new Button(this);
        choose.setText("Choose bugreport ZIP or TXT");
        layout.addView(choose);
        output = new TextView(this);
        output.setTextSize(22);
        output.setText("Bike USB Caller 1.5\nOffline. Select the existing report. No USB access.");
        layout.addView(output);
        choose.setOnClickListener(new View.OnClickListener() {
            public void onClick(View view) {
                Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
                    .putExtra(Intent.EXTRA_LOCAL_ONLY, true);
                startActivityForResult(picker, 1);
            }
        });
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code != 1 || result != RESULT_OK || data == null || data.getData() == null) return;
        choose.setEnabled(false);
        output.setText("Scanning on this console. Please wait...");
        new Thread(new Runnable() {
            public void run() {
                String message;
                try (InputStream stream = getContentResolver().openInputStream(data.getData())) {
                    if (stream == null) throw new IOException();
                    message = Scan.read(stream, new Scan.Lookup() {
                        public String[] packages(int uid) {
                            return getPackageManager().getPackagesForUid(uid);
                        }
                    });
                } catch (IOException | RuntimeException failed) {
                    message = "Could not read this file. Choose the main bugreport TXT in Download.";
                }
                final String report = message;
                runOnUiThread(new Runnable() {
                    public void run() {
                        if (isDestroyed()) return;
                        output.setText(report);
                        choose.setEnabled(true);
                    }
                });
            }
        }).start();
    }
}
