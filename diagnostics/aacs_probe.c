/*
 * Probe PS5 kernel ioctl handlers for sceSblIdataGetAacs (0xC0205364)
 * and sceSblIdataGetCprm (0xC0205365) on /dev/driveauth.
 * Prints return values and hex dumps to stdout + klog.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>

struct idata_args {
    uint64_t buf_ptr;
    uint64_t buf_len;
    uint64_t unk10;
    uint32_t status;
    uint32_t pad;
};

static void hexdump(const char *tag, const uint8_t *p, int n) {
    printf("%s (%d bytes):\n", tag, n);
    for (int i = 0; i < n; i += 16) {
        printf("  %04x:", i);
        for (int j = 0; j < 16 && i + j < n; j++) printf(" %02x", p[i + j]);
        printf("\n");
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("=== aacs_probe start ===\n");
    int fd = open("/dev/idata", O_RDWR);
    printf("open /dev/idata = %d errno=%d\n", fd, errno);
    if (fd < 0) return 1;

    static uint8_t buf[0x2000];
    struct idata_args a;

    /* GetAacsDeviceKey */
    memset(buf, 0xAA, sizeof(buf));
    memset(&a, 0, sizeof(a));
    a.buf_ptr = (uint64_t)(uintptr_t)buf;
    a.buf_len = 0x1660;
    errno = 0;
    int r = ioctl(fd, 0xC0205364, &a);
    printf("ioctl(0xC0205364) ret=%d errno=%d status=0x%08x\n", r, errno, a.status);
    if (r == 0) hexdump("AACS", buf, 0x1660);

    /* GetCprmDeviceKey */
    memset(buf, 0xBB, sizeof(buf));
    memset(&a, 0, sizeof(a));
    a.buf_ptr = (uint64_t)(uintptr_t)buf;
    a.buf_len = 0xd0;
    errno = 0;
    r = ioctl(fd, 0xC0205365, &a);
    printf("ioctl(0xC0205365) ret=%d errno=%d status=0x%08x\n", r, errno, a.status);
    if (r == 0) hexdump("CPRM", buf, 0xd0);

    close(fd);
    printf("=== aacs_probe done ===\n");
    return 0;
}
