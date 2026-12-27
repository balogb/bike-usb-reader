package local.bike.report;

import java.util.*;
import java.util.regex.*;

/** Filter Android threadtime logs. Never print the raw message. */
final class Events {
    private static final Pattern LOG = Pattern.compile(
        "^(?:\\d{4}-)?(\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d\\.\\d+)\\s+"
        + "(?:\\S+\\s+)?(\\d{1,9})\\s+\\d{1,9}\\s+[VDIWEFAS]\\s+([^:]{1,120}):\\s*(.*)$");
    private static final Pattern ACTION = Pattern.compile(
        "(?i)(open(?:ed|ing)?|clos(?:e|ed|ing)|claim(?:ed|ing)?|releas(?:e|ed|ing))"
        + "(?:usb)?(?:deviceconnection|device|interface|connection)?\\b");
    private static final Pattern START = Pattern.compile(
        "\\[\\s*\\d+,\\s*(\\d+),\\s*\\d+,\\s*([a-zA-Z0-9_.:]{1,150})\\s*[,\\]]");
    private static final Pattern DIED = Pattern.compile("\\[\\s*\\d+,\\s*(\\d+),");
    private static final Pattern PATH = Pattern.compile("/dev/bus/usb/\\d+/\\d+");
    private static final Pattern FAIL = Pattern.compile("(?i)fail|denied|busy|error|exception|false|unable|cannot");
    private final String target;
    private final Map<String,String> live = new HashMap<>();
    private final Map<String,String> starts = new HashMap<>();
    private final Set<String> ambiguous = new HashSet<>();
    private final List<Event> sample = new ArrayList<>();
    private int logs, usb, actions, exact;

    Events(String target) { this.target = target; }

    // Anchor to the photographed log records, even when TXT extraction shifts line numbers.
    private static final int[] LINES = {233107, 233121, 233135};
    private static final String[] MILLIS = {"249", "251", "252"};
    private final Event[] focusRows = new Event[3];
    private final boolean[] duplicate = new boolean[3];
    private static final String KEY = "(?i)\\b(?:(caller|calling|client|requesting|requester)[ _-]*)?";
    private static final String SEP = "\\b\\s*(?:[:=]\\s*|\\s+)";
    private static final Pattern NUMBER = Pattern.compile(KEY + "(uid|pid)" + SEP + "(\\d{1,9})\\b");
    private static final Pattern APP = Pattern.compile(KEY
        + "(?:package(?:[ _-]*name)?|pkg|app(?:[ _-]*name)?|process(?:[ _-]*name)?|caller)" + SEP
        + "[\"']?([a-z][a-z0-9_]*(?:\\.[a-z][a-z0-9_]*)+(?::[a-z0-9_]+)?)(?=[\\s,;\\]}\"')]|$)");
    private static final Pattern BIKE = Pattern.compile("(?i)\\b(?:com\\.ifit|local\\.bike)\\.[a-z0-9_.:]{1,100}\\b");

    private static final class Event {
        String label, pid, process;
        boolean specific;
        final Map<String,String> details = new LinkedHashMap<>();
    }

    private void extract(Event e, String body) {
        Matcher number = NUMBER.matcher(body);
        while (e.details.size() < 8 && number.find()) {
            String role = number.group(1) == null ? "Unattributed" : number.group(1);
            String key = number.group(2).toUpperCase(Locale.US);
            String value = number.group(3);
            String detail = role + " " + key + " " + value;
            if (key.equals("PID") && live.containsKey(value)) detail += " (prior record: " + live.get(value) + ")";
            e.details.put(detail, key.equals("UID") ? value : null);
        }
        Matcher app = APP.matcher(body);
        while (e.details.size() < 12 && app.find()) {
            if (app.group(2).length() <= 150) e.details.put((app.group(1) == null ? "Message" : app.group(1))
                + " app " + app.group(2), null);
        }
        Matcher bike = BIKE.matcher(body);
        while (e.details.size() < 16 && bike.find()) e.details.put("Mention " + bike.group(), null);
    }

    void focus(StringBuilder out, Map<String,String> names, Evidence evidence) {
        out.append("Saved report: 12-26 13:36:50   Logger PID 548 (not necessarily the caller)\n");
        for (int i = 0; i < LINES.length; i++) {
            Event e = focusRows[i];
            out.append("L").append(LINES[i]).append(" .").append(MILLIS[i]).append("   ");
            if (e == null) {
                out.append("Expected entry not located\n");
                continue;
            }
            out.append(e.label).append('\n');
            if (duplicate[i]) out.append("  Multiple time matches. Prefer original line number.\n");
            if (e.details.isEmpty()) out.append("  No recognized caller fields or bike app names\n");
            for (String detail : e.details.keySet()) {
                out.append("  ").append(detail);
                if (e.details.get(detail) != null) {
                    int uid = Integer.parseInt(e.details.get(detail));
                    Set<String> apps = evidence.reportApps(uid);
                    if (apps != null) out.append("   report: ").append(apps);
                } else if (detail.contains(" PID ") && !detail.contains("(")) {
                    String pid = detail.substring(detail.lastIndexOf(' ') + 1);
                    if (!ambiguous.contains(pid) && names.containsKey(pid))
                        out.append("   snapshot only: ").append(names.get(pid));
                }
                out.append('\n');
            }
        }
        out.append("Unattributed IDs and mentions are clues only. No ownership inferred.\n\n");
    }

    void accept(String line, int number) {
        if (line.startsWith("------") || line.startsWith("--------- beginning of")) {
            live.clear();
            return;
        }
        if (line.length() < 20 || !Character.isDigit(line.charAt(0))) return;
        Matcher log = LOG.matcher(line);
        if (!log.matches()) return;
        logs++;
        String tag = log.group(3).trim().toLowerCase(Locale.US);
        String body = log.group(4);
        if (tag.equals("am_proc_start") || tag.equals("am_proc_died")) {
            boolean start = tag.equals("am_proc_start");
            Matcher life = (start ? START : DIED).matcher(body);
            if (life.find()) {
                String pid = life.group(1);
                if (live.size() < 4096 || live.containsKey(pid)) live.put(pid, start ? life.group(2) : "exited");
                if (start && starts.size() < 4096) {
                    String previous = starts.get(pid);
                    starts.put(pid, previous == null || previous.equals(life.group(2))
                        ? life.group(2) : "multiple");
                }
                if (ambiguous.size() < 8192) ambiguous.add(pid);
            }
            return;
        }
        String lower = body.toLowerCase(Locale.US);
        String kind;
        if (tag.contains("sindarinusbdevice") || lower.contains("sindarinusbdevice")) kind = "SindarinUsbDevice";
        else if (tag.equals("sds")) kind = "SDS";
        else if (body.contains(target) || lower.contains("213c:0002")) kind = "USB device";
        else if (tag.contains("usb") || lower.contains("usb")) kind = "USB";
        else return;
        usb++;
        Matcher action = ACTION.matcher(body);
        if (!action.find() || lower.contains("permission dialog")) return;
        Matcher path = PATH.matcher(body);
        boolean hasPath = path.find();
        if (hasPath && !path.group().equals(target)) return;
        boolean specific = hasPath || lower.contains("213c:0002");
        actions++;
        if (specific) exact++;
        Event e = new Event();
        e.pid = log.group(2);
        e.specific = specific;
        e.process = live.get(e.pid);
        e.label = "L" + number + " " + log.group(1) + " " + kind + " " + action.group()
            + (FAIL.matcher(body).find() ? " (possible error)" : "")
            + (specific ? " [device match]" : " [unverified device]");
        if (e.pid.equals("548") && log.group(1).startsWith("12-26 13:36:50.") && action.group().equalsIgnoreCase("open")) {
            for (int i = 0; i < LINES.length; i++) {
                if (!log.group(1).substring(15).startsWith(MILLIS[i])) continue;
                extract(e, body);
                duplicate[i] |= focusRows[i] != null;
                if (focusRows[i] == null || number == LINES[i]) focusRows[i] = e;
            }
        }
        if (sample.size() >= 16) {
            if (!specific) return;
            int index = 0;
            while (index < sample.size() && sample.get(index).specific) index++;
            if (index == sample.size()) return;
            sample.remove(index);
        }
        sample.add(e);
    }

    void describe(StringBuilder out, Map<String,String> names) {
        out.append("Log rows: ").append(logs).append("   USB/SDS rows: ").append(usb)
            .append("   Event candidates: ").append(actions).append("   Device matches: ").append(exact).append('\n');
        out.append("PID identifies the logger. A log entry alone cannot prove ownership.\n");
        if (sample.isEmpty()) out.append("No matching open, claim, release or close events parsed.\n");
        for (Event e : sample) {
            out.append(e.label).append("\n  PID ").append(e.pid);
            if (e.process != null && !e.process.equals("exited")) out.append("   earlier start: ").append(e.process);
            else if (e.process == null && starts.containsKey(e.pid))
                out.append("   other start records (timing unverified): ").append(starts.get(e.pid));
            else if (!ambiguous.contains(e.pid) && names.containsKey(e.pid))
                out.append("   snapshot only: ").append(names.get(e.pid));
            else out.append("   unresolved");
            out.append('\n');
        }
        if (actions > sample.size()) out.append("Showing up to 16 candidates, prioritizing device matches.\n");
    }
}
