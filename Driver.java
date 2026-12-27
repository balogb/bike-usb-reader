package local.bike.report;

import android.hardware.usb.*;
import android.os.SystemClock;

final class Driver {
    private static native long query(int fd, int iface);

    static UsbDevice find(UsbManager usb) {
        if (usb == null) return null;
        UsbDevice result = null;
        for (UsbDevice d : usb.getDeviceList().values()) {
            if (d.getVendorId() != 0x213c || d.getProductId() != 2) continue;
            if (result != null || d.getInterfaceCount() != 1) return null;
            UsbInterface iface = d.getInterface(0);
            if (iface.getId() != 0 || iface.getInterfaceClass() != 3 || iface.getEndpointCount() != 2) return null;
            int mask = 0;
            for (int i = 0; i < iface.getEndpointCount(); i++) {
                UsbEndpoint ep = iface.getEndpoint(i);
                if (ep.getType() != UsbConstants.USB_ENDPOINT_XFER_INT || ep.getMaxPacketSize() != 64) return null;
                if (ep.getAddress() == 0x81) mask |= 1;
                if (ep.getAddress() == 2) mask |= 2;
            }
            if (mask != 3) return null;
            result = d;
        }
        return result;
    }

    static String state(UsbManager usb) {
        UsbDevice d = find(usb);
        if (d == null) return "Expected HID missing or changed. No probe.";
        return d.getDeviceName() + "    213c:0002    HID 0    IN 81 / OUT 02    64 B    USB permission: "
            + (usb.hasPermission(d) ? "yes" : "tap Check driver to request once");
    }

    static String sample(UsbManager usb, UsbDevice target) {
        try {
            System.loadLibrary("driver");
        } catch (LinkageError failed) {
            return "Native query unavailable for this CPU. Use report analysis.";
        }
        String address = target.getDeviceName();
        long[] values = new long[6];
        long start = SystemClock.elapsedRealtime();
        UsbDeviceConnection link = usb.openDevice(target);
        if (link == null) return "Android could not open the device.";
        try {
            for (int i = 0; i < values.length; i++) {
                if (Thread.currentThread().isInterrupted()) return "Cancelled. Device closed.";
                if (i > 0) Thread.sleep(600);
                UsbDevice current = find(usb);
                if (current == null || !address.equals(current.getDeviceName())) return "Device changed. Results discarded.";
                values[i] = query(link.getFileDescriptor(), 0);
                if (values[i] < 0 && values[i] != -61) return "Driver check: " + Results.driver(values[i]);
            }
        } catch (InterruptedException stop) {
            Thread.currentThread().interrupt();
            return "Cancelled.";
        } finally {
            link.close();
        }
        return Results.series(values, SystemClock.elapsedRealtime() - start);
    }
}
