package local.bike.report;

import java.io.*;
import java.util.*;
import java.util.regex.*;
import java.util.zip.*;

final class Scan {
    private static final int LIMIT = 192 * 1024 * 1024;
    private static final Pattern FIELD = Pattern.compile(
        "(?:vendor_id|product_id|vendorId|productId|num_connects)\\s*[:=]\\s*([0-9]+)\\b");
    private static final Pattern PACKAGE = Pattern.compile(
        "\\b(com\\.ifit\\.[a-zA-Z0-9_.]+|local\\.bike\\.[a-zA-Z0-9_.]+)\\b", Pattern.CASE_INSENSITIVE);

    static String read(InputStream source) throws IOException {
        return read(source, null);
    }

    interface Lookup { String[] packages(int uid); }

    static String read(InputStream source, Lookup lookup) throws IOException {
        BufferedInputStream in = new BufferedInputStream(source, 65536);
        in.mark(4);
        boolean zip = in.read() == 'P' && in.read() == 'K';
        in.reset();
        if (!zip) return scan(in, lookup);
        try (ZipInputStream archive = new ZipInputStream(in)) {
            byte[] discard = new byte[32768];
            int budget = LIMIT;
            for (int i = 0; i < 512; i++) {
                ZipEntry entry = archive.getNextEntry();
                if (entry == null) break;
                if (entry.getName().matches("(?i)(?:.*/)?bugreport[^/]*\\.txt")) return scan(archive, lookup);
                int count;
                while ((count = archive.read(discard)) != -1) {
                    budget -= count;
                    if (budget < 0) throw new IOException();
                }
            }
            return "Main report missing. Choose the downloaded bugreport TXT.";
        }
    }

    private static String scan(InputStream in, Lookup lookup) throws IOException {
        Reader reader = new InputStreamReader(in, "UTF-8");
        char[] chunk = new char[32768];
        StringBuilder line = new StringBuilder();
        Scan parser = new Scan();
        int remaining = LIMIT;
        int count;
        while ((count = reader.read(chunk)) != -1) {
            remaining -= count;
            if (remaining < 0 || Thread.currentThread().isInterrupted()) throw new IOException();
            for (int i = 0; i < count; i++) {
                if (chunk[i] == '\n') {
                    parser.accept(line.toString());
                    line.setLength(0);
                } else {
                    if (line.length() == 16384) {
                        parser.search(line.toString(), 16384 - TARGET.length() + 1);
                        line.delete(0, 16384 - TARGET.length() + 1);
                    }
                    line.append(chunk[i]);
                }
            }
        }
        parser.accept(line.toString());
        return parser.summary(lookup);
    }

    private final Set<String> fields = new LinkedHashSet<>();
    private boolean inside, found, permissions, id;
    private static final String TARGET = "/dev/bus/usb/002/003";
    private static final Pattern ROW = Pattern.compile(
        "^\\s*([a-zA-Z0-9._:+/-]{1,128})\\s+(\\d{1,9})\\s+\\S+\\s+(\\d+[rwu-]?[A-Za-z]?)\\s+.*\\s"
        + Pattern.quote(TARGET) + "(?:\\s+\\(deleted\\))?\\s*$");
    private static final Pattern PROC = Pattern.compile("/proc/(\\d{1,9})/fd/(\\d{1,9})\\s*(?:->|=>|:)\\s*"
        + Pattern.quote(TARGET) + "(?=\\s|$)");
    private final Set<String> hints = new LinkedHashSet<>();
    private int hits, lines, headers, fdRows;

    private void search(String line, int end) {
        int offset = line.indexOf(TARGET);
        if (offset < 0) return;
        boolean hit = false;
        while (offset >= 0 && offset < end) {
            int after = offset + TARGET.length();
            if (after == line.length() || !Character.isDigit(line.charAt(after))) {
                hits++;
                hit = true;
            }
            offset = line.indexOf(TARGET, after);
        }
        if (!hit) return;
        String label = "Line " + lines + ": ";
        Matcher proc = PROC.matcher(line);
        Matcher row = ROW.matcher(line);
        if (proc.find()) {
            record(label, proc.group(1), "unknown", proc.group(2));
        } else if (row.matches()) {
            record(label, row.group(2), row.group(1), row.group(3));
        } else if (hints.size() < 10) {
            Matcher pkg = PACKAGE.matcher(line);
            String kind = inside || line.contains("device_address") || line.contains("device_name")
                ? "USB listing" : "other reference";
            hints.add(label + kind + (pkg.find() ? "   " + pkg.group() : ""));
        }
    }

    private void record(String label, String pid, String fallback, String fd) {
        fdRows++;
        if (matches.size() < 12) {
            matches.add(label + "PID " + pid + "   " + names.getOrDefault(pid, fallback) + "   FD " + fd);
        }
    }
    private final Set<String> matches = new LinkedHashSet<>();
    private final Map<String, String> names = new HashMap<>();
    private boolean processes;
    private int pidColumn = -1, tidColumn = -1, nameColumn = -1;

    private void inspect(String line) {
        if (line.startsWith("------")) {
            processes = line.startsWith("------ PROCESSES AND THREADS ");
            return;
        }
        if (processes && !line.trim().isEmpty()) {
            String[] cols = line.trim().split("\\s+", 40);
            if (line.contains("PID") && line.contains("USER")) {
                List<String> header = Arrays.asList(cols);
                pidColumn = header.indexOf("PID");
                tidColumn = header.indexOf("TID");
                nameColumn = header.indexOf("NAME");
                if (nameColumn < 0) nameColumn = header.indexOf("CMD");
            } else if (pidColumn >= 0 && nameColumn >= 0 && cols.length > Math.max(pidColumn, nameColumn)
                    && (tidColumn < 0 || (tidColumn < cols.length && cols[tidColumn].equals(cols[pidColumn])))
                    && names.size() < 4096 && cols[pidColumn].matches("[0-9]{1,9}")
                    && cols[nameColumn].matches("[a-zA-Z0-9._:+/-]{1,128}")) {
                names.put(cols[pidColumn], cols[nameColumn]);
            }
        }
    }

    private final Evidence evidence = new Evidence(TARGET);
    private final Results results = new Results(TARGET);
    private final Events events = new Events(TARGET);

    private void accept(String line) {
        lines++;
        results.accept(line, lines);
        events.accept(line, lines);
        if (line.contains("COMMAND") && line.contains("PID") && line.contains("FD")) headers++;
        search(line, line.length());
        inspect(line);
        if (line.startsWith("DUMP OF SERVICE")) {
            inside = line.endsWith(" usb:") || line.endsWith(" usb:\r");
        } else if (line.startsWith("------") || line.startsWith("--------- ")) {
            inside = false;
        }
        if (line.contains("USB MANAGER STATE (dumpsys usb)")) inside = true;
        evidence.accept(line, inside);
        if (!inside) return;
        found = true;
        permissions |= line.contains("device_permissions") || line.contains("Device permissions");
        id |= line.contains("213c:0002") || line.contains("213C:0002");
        Matcher field = FIELD.matcher(line);
        while (fields.size() < 28 && field.find()) fields.add(field.group());
    }

    private String summary(Lookup lookup) {
        StringBuilder out = new StringBuilder("Bike USB Diagnostics 1.6   " + TARGET + "\n");
        results.describe(out, names);
        out.append("Path hits: ").append(hits).append("   Possible FD rows: ").append(fdRows)
            .append("   Grant UIDs: ").append(evidence.grantCount()).append('\n');
        for (String match : matches) out.append(match).append('\n');
        events.focus(out, names, evidence);
        events.describe(out, names);
        evidence.describe(out, lookup);
        out.append("Path hits: ").append(hits).append("   File table headers: ").append(headers)
            .append("   Possible FD rows: ").append(fdRows).append('\n');
        out.append("Matches can include historical logs. USB ownership unknown.\n");
        for (String hint : hints) out.append(hint).append('\n');
        if (!found) return out.append("USB service section missing. Check the main bugreport.").toString();
        out.append("USB service found. Permission does not prove ownership.\n");
        if (id) out.append("213c:0002 appeared in USB section.\n");
        if (permissions) out.append("Device permissions section present.\n");
        for (String field : fields) out.append(field).append('\n');
        return out.toString();
    }
}
