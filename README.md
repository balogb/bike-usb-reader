# Bike USB Grants 1.3

[Download the signed Android 9 reader](https://github.com/balogb/bike-usb-reader/releases/download/1/b.apk)

Check the installer name before installing. It should say **Bike USB Grants** (package `local.bike.usbgrants`). The app requests zero Android permissions. It reads a local file you select and has no USB or network access.

Choose the main Android bugreport TXT or its original ZIP. This build searches for `/dev/bus/usb/002/003` in the saved report. Another capture may have a different address. The reader lists numeric grants, package matches and possible open files. An ID can map to several packages. Current installed apps can differ from the snapshot. A grant or an open file alone cannot establish exclusive ownership.

Keep bug reports private. Never attach them to public issues.

## Verify

Run `shasum -a 256 b.apk` and compare with SHA256SUMS. Run `apksigner verify --print-certs b.apk` using Android SDK Build Tools. Signing certificate SHA-256 is `4bd22faafc664035b09ea363b2fb6474728bb439dd3cb6f019e07305f54d6c85`.

## Parser tests

With a JDK, run `javac -d out Scan.java Evidence.java ScanTest.java` then `java -cp out local.bike.report.ScanTest`. Report.java requires Android API 28. Only Report.java, Scan.java and Evidence.java are compiled into the APK.
