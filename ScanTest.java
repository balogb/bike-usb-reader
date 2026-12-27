package local.bike.report;

import java.io.*;
import java.util.zip.*;

public final class ScanTest {
    public static void main(String[] args) throws IOException {
        String grants = "DUMP OF SERVICE usb:\nuser_settings={\n device_permissions=[\n{\n"
            + "device_name=/dev/bus/usb/002/003\nuids=[\n 10021\n 10022\n]\n}\n"
            + "{\ndevice_name=/dev/bus/usb/002/004\nuids=10023\n}\n]\n}\nDUMP OF SERVICE package:\n";
        String apps = "Packages:\n  Package [com.ifit.player] (123):\n    userId=10021\n"
            + "  Package [example.shared] (234):\n    userId=10021\n";
        String summary = Scan.read(new ByteArrayInputStream((grants + apps).getBytes("UTF-8")),
            new Scan.Lookup() {
                public String[] packages(int uid) {
                    if (uid != 10022) throw new AssertionError(uid);
                    return new String[]{"example.installed"};
                }
            });
        if (!summary.contains("UID 10021") || !summary.contains("example.shared")
                || !summary.contains("Installed now: [example.installed]") || summary.contains("10023"))
            throw new AssertionError(summary);
        String single = "DUMP OF SERVICE usb:\ndevice_permissions={\ndevice_name=/dev/bus/usb/002/003\nuids=10021\n}\n";
        if (!Scan.read(new ByteArrayInputStream(single.getBytes("UTF-8"))).contains("UID 10021   Unresolved"))
            throw new AssertionError("Single UID");
        for (String marker : new String[]{"Permission denied", "timed out", "exit code 1"}) {
            String diagnostic = Scan.read(new ByteArrayInputStream(("------ LIST OF OPEN FILES (lsof) ------\n"
                + "lsof: " + marker + "\n").getBytes("UTF-8")));
            if (!diagnostic.contains("error") && !diagnostic.contains("timeout")) throw new AssertionError(diagnostic);
        }
        String ps = "------ PROCESSES AND THREADS (ps) ------\nUSER PID TID NAME\n"
            + "user 121 121 com.ifit.rivendell\nuser 121 122 Worker\n";
        String files = "------ LIST OF OPEN FILES (lsof) ------\nCOMMAND PID USER FD TYPE DEVICE SIZE NODE NAME\n";
        String row = "rivendell 121 user 45u CHR 189,130 0t0 99 /dev/bus/usb/002/003\n";
        String handles = Scan.read(new ByteArrayInputStream((ps + files + row
            + row.replace("003", "004") + "------ LOGS ------\n" + row.replace("121", "777")).getBytes("UTF-8")));
        if (!handles.contains("PID 121   com.ifit.rivendell   FD 45u") || !handles.contains("PID 777")
                || handles.contains("004")) throw new AssertionError(handles);
        if (!Scan.read(new ByteArrayInputStream(files.getBytes("UTF-8"))).contains("Path hits: 0   File table headers: 1"))
            throw new AssertionError("Empty list");
        String path = "/dev/bus/usb/002/003";
        String sample = "/proc/513/fd/8 -> " + path + "\n" + path + "0\n"
            + "android PRIVATE " + path + " " + path + "\n" + row;
        String wide = new String(new char[16380]).replace('\0', 'x') + path;
        String parsed = Scan.read(new ByteArrayInputStream((sample + wide).getBytes("UTF-8")));
        if (!parsed.contains("Path hits: 5") || !parsed.contains("PID 513   unknown   FD 8")
                || !parsed.contains("Possible FD rows: 2") || parsed.contains("PRIVATE"))
            throw new AssertionError(parsed);
        String data = "DUMP OF SERVICE usb:\r\nUSB MANAGER STATE (dumpsys usb):\n"
            + "vendor_id=8508\nproduct_id=2\nserial_number=PRIVATE\ndevice_permissions={\n"
            + "device_name=/dev/bus/usb/002/003\nuids=12345\n}\nDUMP OF SERVICE user:\nuids=999\n";
        byte[] raw = (data + sample).getBytes("UTF-8");
        String result = Scan.read(new ByteArrayInputStream(raw));
        if (!result.contains("vendor_id=8508") || !result.contains("UID 12345")
                || !result.contains("Possible FD rows: 2") || result.contains("PRIVATE")
                || result.contains("999")) throw new AssertionError(result);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
            zip.putNextEntry(new ZipEntry("dumpstate_log.txt"));
            zip.write(1);
            zip.putNextEntry(new ZipEntry("bugreport-test.txt"));
            zip.write(raw);
        }
        if (!result.equals(Scan.read(new ByteArrayInputStream(bytes.toByteArray()))))
            throw new AssertionError("ZIP mismatch");
        if (!Scan.read(new ByteArrayInputStream(new byte[0])).contains("missing"))
            throw new AssertionError("Missing section");
    }
}
