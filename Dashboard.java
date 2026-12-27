package local.bike.report;

import android.app.*;
import android.content.*;
import android.content.pm.*;
import android.hardware.usb.*;
import android.os.*;
import android.view.*;
import android.widget.*;
import java.io.*;

public final class Dashboard extends Activity {
    private static final String GRANT = "local.bike.diagnostics.GRANT";
    private UsbManager usb;
    private TextView summary, detail;
    private Button run, pick;
    private String live = "Ready. Keep the bike idle and leave the stock apps running.";
    private String saved = "Optional: select the original saved report. Only local data is read.";
    private String previous = "";
    private String pendingDevice;
    private Thread worker;
    private final BroadcastReceiver permission = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent result) {
            if (!GRANT.equals(result.getAction()) || pendingDevice == null) return;
            String expected = pendingDevice;
            pendingDevice = null;
            try {
                UsbDevice current = Driver.find(usb);
                if (current != null && current.getDeviceName().equals(expected) && usb.hasPermission(current)) {
                    probe(current);
                    return;
                }
                live = "Permission declined or device changed. No check performed.";
            } catch (RuntimeException denied) {
                live = "Permission unavailable.";
            }
            refresh();
        }
    };

    private TextView label(LinearLayout layout, int size) {
        TextView t = new TextView(this);
        t.setTextSize(size);
        t.setPadding(0, 8, 0, 8);
        layout.addView(t);
        return t;
    }

    private Button button(LinearLayout layout, String title) {
        Button b = new Button(this);
        b.setText(title);
        b.setTextSize(20);
        layout.addView(b, new LinearLayout.LayoutParams(0, -2, 1));
        return b;
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        usb = getSystemService(UsbManager.class);
        registerReceiver(permission, new IntentFilter(GRANT));
        ScrollView scroll = new ScrollView(this);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(24, 12, 24, 24);
        scroll.addView(layout);
        setContentView(scroll);
        label(layout, 22).setText("Bike USB Diagnostics 1.6   |   Offline   |   No interface claim or bike commands");
        LinearLayout bar = new LinearLayout(this);
        layout.addView(bar);
        run = button(bar, "Check driver (3 seconds)");
        pick = button(bar, "Choose saved ZIP or TXT");
        summary = label(layout, 18);
        summary.setTypeface(android.graphics.Typeface.MONOSPACE);
        detail = label(layout, 18);
        run.setOnClickListener(new View.OnClickListener() {
            public void onClick(View view) { startCheck(); }
        });
        pick.setOnClickListener(new View.OnClickListener() {
            public void onClick(View view) {
                try {
                    startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
                        .putExtra(Intent.EXTRA_LOCAL_ONLY, true), 1);
                } catch (ActivityNotFoundException missing) {
                    saved = "Android file picker unavailable.";
                    refresh();
                }
            }
        });
        refresh();
    }

    private String packages() {
        StringBuilder list = new StringBuilder("Installed versions (not running status):");
        for (String pkg : new String[]{"glassos_service","rivendell","gandalf","standalone","launcher","mithlond","arda"}) {
            try {
                PackageInfo info = getPackageManager().getPackageInfo("com.ifit." + pkg, 0);
                list.append("  ").append(pkg).append(" ").append(info.getLongVersionCode());
            } catch (PackageManager.NameNotFoundException missing) {
                list.append("  ").append(pkg).append(" ?");
            }
        }
        return list.toString();
    }

    private void refresh() {
        boolean idle = worker == null && pendingDevice == null;
        run.setEnabled(idle);
        pick.setEnabled(idle);
        String device;
        try { device = Driver.state(usb); }
        catch (RuntimeException blocked) { device = "USB inventory unavailable."; }
        String[] parts = saved.split("\n", 2);
        summary.setText("Android " + Build.VERSION.RELEASE + "   " + Build.DISPLAY + "   "
            + Build.SUPPORTED_ABIS[0] + "\n" + device + "\n" + live + "\n"
            + (previous.isEmpty() ? "" : "Previous: " + previous + "\n") + parts[0]);
        detail.setText((parts.length > 1 ? parts[1] + "\n" : "") + packages());
    }

    private void startCheck() {
        if (worker != null || pendingDevice != null) return;
        try {
            UsbDevice device = Driver.find(usb);
            if (device == null) {
                live = "No unique matching controller. Stopped.";
            } else if (usb.hasPermission(device)) {
                probe(device);
                return;
            } else {
                pendingDevice = device.getDeviceName();
                live = "Waiting for Android USB permission. Allow once, or cancel.";
                Intent result = new Intent(GRANT).setPackage(getPackageName());
                usb.requestPermission(device, PendingIntent.getBroadcast(this, 0, result, PendingIntent.FLAG_IMMUTABLE));
            }
        } catch (RuntimeException denied) {
            pendingDevice = null;
            live = "USB inventory or permission unavailable.";
        }
        refresh();
    }

    private void probe(final UsbDevice device) {
        if (worker != null) return;
        previous = live.startsWith("Driver:") ? live.split("\n")[0] : previous;
        live = "Checking the driver. Keep this screen open.";
        launch(new Job() {
            public String execute() { return Driver.sample(usb, device); }
        }, true);
    }

    interface Job { String execute() throws IOException; }

    private void launch(final Job job, final boolean driver) {
        worker = new Thread(new Runnable() {
            public void run() {
                String result;
                try { result = job.execute(); }
                catch (IOException | RuntimeException problem) {
                    result = driver ? "Android blocked or interrupted USB access." : "Choose the main bugreport TXT in Download.";
                }
                final String value = result;
                runOnUiThread(new Runnable() {
                    public void run() {
                        if (isDestroyed()) return;
                        worker = null;
                        if (driver) live = value;
                        else saved = value;
                        refresh();
                    }
                });
            }
        });
        refresh();
        worker.start();
    }

    @Override protected void onActivityResult(int request, int code, final Intent data) {
        super.onActivityResult(request, code, data);
        if (request != 1 || code != RESULT_OK || data == null || data.getData() == null || worker != null) return;
        if (!"content".equals(data.getData().getScheme())) return;
        saved = "Scanning locally...";
        launch(new Job() {
            public String execute() throws IOException {
                try (InputStream input = getContentResolver().openInputStream(data.getData())) {
                    if (input == null) throw new IOException();
                    return Scan.read(input, new Scan.Lookup() {
                        public String[] packages(int uid) { return getPackageManager().getPackagesForUid(uid); }
                    });
                }
            }
        }, false);
    }

    @Override protected void onStop() {
        if (worker != null) worker.interrupt();
        super.onStop();
    }

    @Override protected void onDestroy() {
        unregisterReceiver(permission);
        if (worker != null) worker.interrupt();
        super.onDestroy();
    }
}
