/* Android ARM only. The sole syscall is USBDEVFS_GETDRIVER, no interface claim.
 * No libc dependency. JNI signature (II)J, no Java objects dereferenced.
 * Return the first seven characters packed in little endian order or negative errno.
 */
struct driver_info { unsigned int interface; unsigned char name[256]; };
_Static_assert(sizeof(struct driver_info) == 260, "unexpected USBDEVFS_GETDRIVER ABI");
#define GETDRIVER 0x41045508UL

__attribute__((visibility("default")))
long long Java_local_bike_report_Driver_query(void *env, void *clazz, int fd, int iface) {
    if (fd < 0 || iface < 0 || iface > 255) return -22;
    struct driver_info info;
    info.interface = (unsigned)iface;
    volatile unsigned char *p = info.name;
    for (int i = 0; i < 256; ++i) p[i] = 0;
#if defined(__aarch64__)
    register long status __asm__("x0") = fd;
    register long request __asm__("x1") = GETDRIVER;
    register void *argument __asm__("x2") = &info;
    register long number __asm__("x8") = 29;
#elif defined(__arm__)
    register long status __asm__("r0") = fd;
    register long request __asm__("r1") = GETDRIVER;
    register void *argument __asm__("r2") = &info;
    register long number __asm__("r7") = 54;
#else
#error Android ARM or ARM64 required
#endif
    __asm__ volatile("svc #0" : "+r"(status) : "r"(request), "r"(argument), "r"(number) : "memory","cc");
    if (status < 0) return status;
    long long result = 0;
    int n = 0;
    while (n < 7 && p[n]) ++n;
    while (n > 0) result = (result << 8) | p[--n];
    return result;
}
