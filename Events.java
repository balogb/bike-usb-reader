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

    private static final class Event {
        String label, pid, process;
        boolean specific;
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
        if (sample.size() >= 16) {
            if (!specific) return;
            int index = 0;
            while (index < sample.size() && sample.get(index).specific) index++;
            if (index == sample.size()) return;
            sample.remove(index);
        }
        Event e = new Event();
        e.pid = log.group(2);
        e.specific = specific;
        e.process = live.get(e.pid);
        e.label = "L" + number + " " + log.group(1) + " " + kind + " " + action.group()
            + (FAIL.matcher(body).find() ? " (possible error)" : "")
            + (specific ? " [device match]" : " [unverified device]");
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
