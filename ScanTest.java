package local.bike.report;

import java.io.*;
import java.util.zip.*;

public final class ScanTest {
    public static void main(String[] args) throws IOException {
        long usbfs = 0x7366627375L;
        if (!Results.driver(usbfs).equals("usbfs") || !Results.driver(-61).contains("unbound")
                || !Results.driver(-16).contains("busy") || !Results.driver(-19).contains("gone")
                || !Results.driver(-13).contains("denied") || !Results.driver(-25).contains("unsupported")
                || !Results.series(new long[]{usbfs,usbfs,usbfs},1200).contains("usbfs x3")
                || !Results.series(new long[]{usbfs,-61},600).contains("unbound"))
            throw new AssertionError("driver decoding");
        String trace = "usb 2-1: usbfs: process 478 (PRIVATE) did not claim interface 0 before use\n"
            + "12-26 13:36:50.253 10071 889 900 I SDS : 213c:0002 permission denied PRIVATE\n"
            + "usbfs: already claimed /dev/bus/usb/002/004\n"
            + "------ PROCESSES AND THREADS (ps) ------\nUSER PID TID NAME\nuser 889 889 example.driver\n";
        String clues = Scan.read(new ByteArrayInputStream(trace.getBytes("UTF-8")));
        if (!clues.contains("message PID 478") || !clues.contains("889 example.driver x1")
                || !clues.contains("error clues 2") || clues.contains("PRIVATE")) throw new AssertionError(clues);
        String logHeader = "12-26 13:36:50.";
        String usb = "  548  907 I UsbService: open ";
        String capture = logHeader + "249 1000" + usb + "callingUid=10071 caller_pid: 111 packageName=com.ifit.glassos_service PRIVATE\n"
            + logHeader + "251" + usb + "uid=10072 pid=543 com.ifit.rivendell PRIVATE\n"
            + logHeader + "252" + usb + "PRIVATE\n"
            + logHeader + "252  549 907 I USB: open callerPid=887\n"
            + "------ PROCESSES AND THREADS (ps) ------\nUSER PID TID NAME\nuser 111 111 example.service\n"
            + "DUMP OF SERVICE package:\nPackages:\n  Package [example.first] (123):\n    userId=10071\n"
            + "  Package [example.second] (234):\n    userId=10071\n";
        String result15 = Scan.read(new ByteArrayInputStream(capture.getBytes("UTF-8")));
        for (String expected : new String[]{"L233107 .249", "L233121 .251", "L233135 .252",
                "calling UID 10071   report: [example.first, example.second]", "caller PID 111   snapshot only: example.service",
                "Message app com.ifit.glassos_service", "Unattributed UID 10072", "Mention com.ifit.rivendell",
                "No recognized caller fields", "Device matches: 0"}) {
            if (!result15.contains(expected) || result15.contains("PRIVATE") || result15.contains("887"))
                throw new AssertionError(result15);
        }
        String unrelated = Scan.read(new ByteArrayInputStream((logHeader + "249 548 907 I USB: close callerPid=123").getBytes("UTF-8")));
        if (!unrelated.contains("Expected entry not located") || unrelated.contains("caller PID 123"))
            throw new AssertionError(unrelated);
        String prefix = "12-27 09:01:02.300 ";
        String device = "/dev/bus/usb/002/003";
        String logs = prefix + "1000  157  219 I am_proc_start: [0,123,10071,com.ifit.glassos_service,service,test]\n"
            + prefix + "10071 123  321 D SDS     : openDevice " + device + " PRIVATE\n"
            + prefix + "123 321 W SindarinUsbDevice: claimInterface failed\n"
            + prefix + "157 219 I am_proc_died: [0,123,com.ifit.glassos_service,0,0]\n"
            + prefix + "123 321 D UsbDeviceConnection: close\n"
            + prefix + "123 321 D USB: open /dev/bus/usb/002/0030\n"
            + prefix + "123 321 D Other: open file PRIVATE\n"
            + "------ SYSTEM LOG ------\n"
            + prefix + "123 321 D SDS: releaseInterface 213c:0002\n"
            + prefix + "222 333 D USB: closed\n"
            + "------ PROCESSES AND THREADS (ps) ------\nUSER PID TID NAME\nuser 222 222 sample.process\n";
        String events = Scan.read(new ByteArrayInputStream(logs.getBytes("UTF-8")));
        for (String expected : new String[]{"Event candidates: 5", "Device matches: 2",
                "PID 123   earlier start: com.ifit.glassos_service", "claimInterface (possible error)",
                "PID 123   unresolved", "timing unverified", "PID 222   snapshot only: sample.process"}) {
            if (!events.contains(expected) || events.contains("PRIVATE")) throw new AssertionError(events);
        }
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
        byte[] raw = (data + sample + "\n" + logs + capture).getBytes("UTF-8");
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
