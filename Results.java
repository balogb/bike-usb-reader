package local.bike.report;

import java.util.*;
import java.util.regex.*;

final class Results {
    static String driver(long code) {
        if (code == -61) return "unbound at sample";
        if (code == -16) return "busy (-16)";
        if (code == -13 || code == -1) return "access denied (" + code + ")";
        if (code == -19 || code == -2) return "device gone (" + code + ")";
        if (code == -25 || code == -22) return "unsupported (" + code + ")";
        if (code <= 0) return "unknown (" + code + ")";
        StringBuilder name = new StringBuilder();
        while (code > 0) {
            char ch = (char)(code & 255);
            if (!Character.isLetterOrDigit(ch) && ch != '-' && ch != '_') return "unrecognized";
            name.append(ch);
            code >>>= 8;
        }
        return name.length() == 7 ? name + " (prefix)" : name.toString();
    }

    static String series(long[] values, long elapsed) {
        Set<String> states = new LinkedHashSet<>();
        for (long value : values) states.add(driver(value));
        StringBuilder out = new StringBuilder("Driver: ");
        if (states.size() == 1) out.append(driver(values[0])).append(" x").append(values.length);
        else for (long v : values) out.append(driver(v)).append(" / ");
        out.append(" in ").append(elapsed).append(" ms. Connection closed.\n");
        if (states.contains("usbfs")) out.append("usbfs binding observed. The query cannot identify a client PID.");
        else if (states.contains("unbound at sample")) out.append("No driver at one or more samples. Exclusive access unproven.");
        else out.append("Driver binding only. This does not identify an app.");
        return out.toString();
    }

    private static final Pattern PROCESS = Pattern.compile("(?i)\\b(?:process|pid)\\s*[:= ]\\s*([0-9]{1,9})\\b");
    private static final Pattern IFIT = Pattern.compile("(?i)\\bcom\\.ifit\\.[a-z0-9_:.]{1,80}\\b");
    private static final Pattern LOG = Pattern.compile("^(?:\\d{4}-)?\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d\\.\\d+\\s+(?:\\S+\\s+)?(\\d{1,9})\\s+\\d+\\s+[VDIWEFAS]\\s+([^:]{1,100}):");
    private static final Pattern BUS = Pattern.compile("/dev/bus/usb/\\d+/\\d+");
    private final String target;
    private final Map<String,Integer> sources = new LinkedHashMap<>();
    private final Set<String> specific = new LinkedHashSet<>();
    private final Set<String> generic = new LinkedHashSet<>();
    private int conflicts, serviceRows, references;
    Results(String target) { this.target = target; }

    void accept(String line, int n) {
        if (line.length() < 4) return;
        if (!line.contains("usb") && !line.contains("USB") && !line.contains("Usb")
                && !line.contains("SDS") && !line.contains("GlassOSPlatformService")
                && !line.contains("213c:0002") && !line.contains("213C:0002")) return;
        String lower = line.toLowerCase(Locale.US);
        boolean stock = lower.contains("glassosplatformservice");
        boolean kernel = lower.contains("usbfs") || lower.contains("usbdevfs");
        boolean hardware = lower.contains("sindarinusbdevice") || lower.contains("213c:0002")
            || lower.contains("vid=213c") || lower.contains("fitpro") || line.contains(target);
        boolean error = lower.contains("already claimed") || lower.contains("did not claim")
            || lower.contains("ebusy") || lower.contains("device or resource busy")
            || lower.contains("claiminterface failed") || lower.contains("failed to claim")
            || lower.contains("permission denied") || lower.contains("access denied");
        Matcher path = BUS.matcher(line);
        if (path.find() && !path.group().equals(target)) return;
        if (stock) serviceRows++;
        if (hardware) references++;
        if (error) conflicts++;
        Matcher log = LOG.matcher(line);
        boolean logged = log.find();
        if (logged && (hardware || log.group(2).trim().equals("SDS") || kernel)) {
            String pid = log.group(1);
            if (sources.size() < 64 || sources.containsKey(pid)) sources.put(pid, sources.getOrDefault(pid,0)+1);
        }
        if (!(error || kernel || (hardware && logged) || (stock && logged))) return;
        Set<String> list = error || kernel ? specific : generic;
        if (list.size() >= 6) return;
        String reason = lower.contains("did not claim") ? "unclaimed interface"
            : lower.contains("already claimed") ? "already claimed" : error ? "access/claim error"
            : kernel ? "usbfs reference" : stock ? "platform service" : "device clue";
        String label = "L" + n + " " + reason;
        Matcher process = PROCESS.matcher(line);
        if (process.find()) label += "  message PID " + process.group(1);
        if (logged) label += "  logger " + log.group(1);
        Matcher app = IFIT.matcher(line);
        if (app.find()) label += "  mention " + app.group();
        list.add(label);
    }

    void describe(StringBuilder out, Map<String,String> names) {
        out.append("Saved report only: driver/access error clues ").append(conflicts)
            .append("   device references ").append(references).append("   platform service rows ").append(serviceRows).append('\n');
        out.append("USB or SDS loggers (PID, snapshot name, count): ");
        int shown = 0;
        for (Map.Entry<String,Integer> row : sources.entrySet()) {
            if (++shown > 8) { out.append("additional PIDs omitted"); break; }
            out.append(row.getKey()).append(" ").append(names.getOrDefault(row.getKey(), "?"))
                .append(" x").append(row.getValue()).append("   ");
        }
        if (sources.isEmpty()) out.append("none recognized");
        out.append("\nHistorical clues only. Other USB devices may appear.\n");
        for (String hint : specific) out.append(hint).append('\n');
        for (String hint : generic) out.append(hint).append('\n');
    }
}
