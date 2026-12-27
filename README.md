# Bike USB Diagnostics 1.6

[Download the signed Android 9 reader](https://github.com/balogb/bike-usb-reader/releases/download/4/b.apk)

Check the installer name before installing. It should say **Bike USB Diagnostics** (package `local.bike.usbdiagnostics`). The app has no network access. Android can ask for one-time USB device access after you select Check driver. It installs alongside the previous readers.

## Live check

Keep the bike idle, with nobody aboard. Leave stock services running. Tap Check driver once. This opens a matching device, checks interface 0 six times over three seconds with USBDEVFS_GETDRIVER, then closes the handle. It never claims an interface, detaches a driver, reads endpoint reports or sends controls. Android may deny the query. A usbfs result suggests a userspace claim but cannot name its owner. An unbound sample does not establish availability over time. Repeat manually to compare two snapshots if needed.

## Optional saved report

Choose the main Android bugreport TXT or its original ZIP. Saved results include USB driver errors, process clues, service references and the earlier offline scans. This build searches for `/dev/bus/usb/002/003` in the saved report. Another capture may have a different address. The reader lists numeric grants, package matches and possible open files. An ID can map to several packages. Current installed apps can differ from the snapshot. A grant or an open file alone cannot establish exclusive ownership.

This separate app searches Android threadtime logs for USB open, close, claim and release candidates. It shows up to 16 rows with line numbers, timestamps, logger PIDs and process hints. Device matches use the saved path or 213c:0002. An earlier start in the same log section is stronger evidence than a process snapshot. A PID may have been reused. A missing event can mean the logs rolled over. No raw messages appear in the results.

The first three results target 12-26 13:36:50.249, .251 and .252 from logger PID 548 in the original capture. The reader extracts numeric caller, calling, client and requester fields and labeled app names from the message. Unattributed IDs and package mentions remain separate. Missing fields may mean Android omitted them. The app installs separately from version 1.4.

Keep bug reports private. Never attach them to public issues.

## Verify

Run `shasum -a 256 b.apk` and compare with SHA256SUMS. Run `apksigner verify --print-certs b.apk` using Android SDK Build Tools. Signing certificate SHA-256 is `cc214777ff38dd14a8bf981a22655b8ca8492fd6d857d37e9b1a65810a199c8e`.

## Parser tests

With a JDK, run `javac -d out Scan.java Evidence.java Events.java Results.java ScanTest.java` then `java -cp out local.bike.report.ScanTest`. Compile Dashboard, Driver, Scan, Results, Evidence and Events against API 28. Report.java is the archived 1.5 screen. For the native mock tests use Python with unicorn 2.1.4 and pyelftools 0.32 and run `python3 verify_driver.py` from the repository root. The tests simulate the kernel and cannot verify a physical console.
