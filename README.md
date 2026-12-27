# Bike USB Caller 1.5

[Download the signed Android 9 reader](https://github.com/balogb/bike-usb-reader/releases/download/3/b.apk)

Check the installer name before installing. It should say **Bike USB Caller** (package `local.bike.usbcaller`). The app requests zero Android permissions. It reads a local file you select and has no USB or network access.

Choose the main Android bugreport TXT or its original ZIP. This build searches for `/dev/bus/usb/002/003` in the saved report. Another capture may have a different address. The reader lists numeric grants, package matches and possible open files. An ID can map to several packages. Current installed apps can differ from the snapshot. A grant or an open file alone cannot establish exclusive ownership.

This separate app searches Android threadtime logs for USB open, close, claim and release candidates. It shows up to 16 rows with line numbers, timestamps, logger PIDs and process hints. Device matches use the saved path or 213c:0002. An earlier start in the same log section is stronger evidence than a process snapshot. A PID may have been reused. A missing event can mean the logs rolled over. No raw messages appear in the results.

The first three results target 12-26 13:36:50.249, .251 and .252 from logger PID 548 in the original capture. The reader extracts numeric caller, calling, client and requester fields and labeled app names from the message. Unattributed IDs and package mentions remain separate. Missing fields may mean Android omitted them. The app installs separately from version 1.4.

Keep bug reports private. Never attach them to public issues.

## Verify

Run `shasum -a 256 b.apk` and compare with SHA256SUMS. Run `apksigner verify --print-certs b.apk` using Android SDK Build Tools. Signing certificate SHA-256 is `022eb1c702b5cb00b8e08e6ba14167511a6d831bae2a293b98e84ef0d21a3cba`.

## Parser tests

With a JDK, run `javac -d out Scan.java Evidence.java Events.java ScanTest.java` then `java -cp out local.bike.report.ScanTest`. Report.java requires Android API 28. Only Report.java, Scan.java Evidence.java and Events.java are compiled into the APK.
