package local.bike.report;

import java.util.*;
import java.util.regex.*;

/** Extract only device grants, package names and open-file evidence. Never echo log lines. */
final class Evidence {
    private static final Pattern GRANT = Pattern.compile("device_permissions\\s*[:=]\\s*([\\[{])");
    private static final Pattern UID = Pattern.compile("uids?\\s*[:=]\\s*(.*)");
    private static final Pattern APP = Pattern.compile("Package \\[([a-zA-Z0-9_.]{1,150})\\].*");
    private static final Pattern APP_ID = Pattern.compile("userId=(\\d{1,5})\\b.*");
    private static final Pattern FD = Pattern.compile("^\\s*\\S+\\s+\\d+\\s+\\S+\\s+\\d+[a-zA-Z-]*\\s+.*");
    private final String path;
    private final Set<Integer> grants = new LinkedHashSet<>();
    private final Map<Integer, Set<String>> apps = new HashMap<>();
    private String pending;
    private boolean inPackages, inGrants, grouped, target, inList, deviceSeen;
    private boolean inFiles, section, header, denied, timedOut, failed;
    private int rows;

    Evidence(String path) { this.path = path; }

    int grantCount() { return grants.size(); }

    void accept(String raw, boolean usb) {
        if (raw.startsWith("------") || raw.startsWith("DUMP OF SERVICE")) {
            inFiles = raw.startsWith("------ LIST OF OPEN FILES") || raw.startsWith("------ LSOF ");
            inPackages = false;
            pending = null;
            inGrants = target = inList = false;
        }
        if (raw.contains("lsof") || raw.contains("LIST OF OPEN FILES") || inFiles) {
            if (raw.contains("LIST OF OPEN FILES")) section = true;
            if (raw.contains("lsof") || inFiles) {
                denied |= raw.contains("Permission denied") || raw.contains("Operation not permitted");
                timedOut |= raw.contains("timed out") || raw.contains("TIMEOUT");
                failed |= raw.contains("exit code") || raw.contains("failed to exec") || raw.contains("not found")
                    || raw.contains("failed:") || raw.contains("exited with") || raw.contains("killed by signal");
            }
        }
        if (raw.contains("COMMAND") && raw.contains("PID") && raw.contains("FD")) {
            header = true;
            inFiles = true;
        }
        if (inFiles && FD.matcher(raw).matches()) rows++;
        if (raw.startsWith("Packages:") || raw.equals("  Packages:")) inPackages = true;
        else if (raw.startsWith("Hidden system packages:") || raw.startsWith("Shared users:")) inPackages = false;
        if (inPackages) {
            String line = raw.trim();
            if (line.startsWith("Package [")) {
                Matcher m = APP.matcher(line);
                pending = m.matches() ? m.group(1) : null;
            } else if (pending != null && line.startsWith("userId=")) {
                Matcher m = APP_ID.matcher(line);
                if (m.matches() && apps.size() < 8192) {
                    int appId = Integer.parseInt(m.group(1));
                    if (!apps.containsKey(appId)) apps.put(appId, new LinkedHashSet<String>());
                    if (apps.get(appId).size() < 32) apps.get(appId).add(pending);
                }
                pending = null;
            }
        }
        if (usb) readGrant(raw.trim());
    }

    private void readGrant(String line) {
        if (GRANT.matcher(line).matches()) {
            inGrants = true;
            grouped = line.endsWith("[");
            target = inList = false;
        } else if (inGrants && line.equals("]") && !inList) {
            inGrants = target = false;
        } else if (inGrants && line.startsWith("device_name=")) {
            target = line.substring(12).trim().equals(path);
            deviceSeen |= target;
            inList = false;
        } else if (inGrants && line.startsWith("}")) {
            if (!grouped) inGrants = false;
            target = inList = false;
        } else if (target) {
            Matcher m = UID.matcher(line);
            if (m.matches()) {
                String value = m.group(1).trim();
                inList = value.startsWith("[") && !value.endsWith("]");
                addIds(value.replace("[", "").replace("]", ""));
            } else if (inList) {
                if (line.startsWith("]")) inList = false;
                else addIds(line);
            }
        }
    }

    private void addIds(String value) {
        for (String part : value.split("[,\\s]+")) {
            if (grants.size() < 64 && part.matches("[0-9]{1,9}")) grants.add(Integer.valueOf(part));
        }
    }

    Set<String> reportApps(int uid) {
        return apps.get(uid % 100000);
    }

    void describe(StringBuilder out, Scan.Lookup lookup) {
        out.append("USB grants at capture time\n");
        if (grants.isEmpty()) out.append(deviceSeen ? "Device found, no numeric grant parsed.\n"
            : "No matching device permission record found.\n");
        for (int uid : grants) {
            out.append("UID ").append(uid).append("   ");
            Set<String> mapped = apps.get(uid % 100000);
            if (mapped != null) {
                out.append("Report app ID match: ").append(mapped);
            } else {
                String[] current = lookup == null ? null : lookup.packages(uid);
                out.append(current == null || current.length == 0 ? "Unresolved"
                    : "Installed now: " + Arrays.toString(current));
            }
            out.append('\n');
        }
        out.append("lsof: ");
        if (timedOut) out.append("timeout indicated");
        else if (denied) out.append("access error recorded");
        else if (failed) out.append("command error indicated");
        else if (rows > 0) out.append("descriptor rows present");
        else if (header || section) out.append("heading present, no recognized descriptor rows");
        else out.append("no recognizable listing or failure message");
        out.append(" (rows: ").append(rows).append(")\n");
    }
}
