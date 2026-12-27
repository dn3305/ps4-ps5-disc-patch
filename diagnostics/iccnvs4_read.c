#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>

static void hexdump(const char *tag, const uint8_t *p, int n) {
    printf("%s:\n", tag);
    for (int i = 0; i < n; i += 16) {
        printf("  %04x:", i);
        for (int j = 0; j < 16 && i + j < n; j++) printf(" %02x", p[i + j]);
        printf("\n");
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("=== iccnvs4_read start ===\n");
    int fd = open("/dev/iccnvs4", O_RDONLY);
    printf("open /dev/iccnvs4 = %d errno=%d\n", fd, errno);
    if (fd >= 0) {
        off_t offs[] = {0x0, 0xc00, 0xc30, 0x1000, 0x1040, 0x1080, 0x10c0, 0x1100, 0x1400, 0x1800, 0x2000, 0x3000, 0x4000};
        for (unsigned i = 0; i < sizeof(offs)/sizeof(offs[0]); i++) {
            uint8_t buf[64];
            memset(buf, 0xEE, sizeof(buf));
            ssize_t n = pread(fd, buf, sizeof(buf), offs[i]);
            char tag[64];
            snprintf(tag, sizeof(tag), "iccnvs4 @%#llx n=%zd errno=%d", (unsigned long long)offs[i], n, errno);
            if (n > 0) hexdump(tag, buf, (int)n);
            else printf("%s\n", tag);
        }
        close(fd);
    }
    /* ICC power status (read-only probes as in mini-syscore) */
    int pfd = open("/dev/icc_power", 0x00010002);
    printf("open /dev/icc_power = %d errno=%d\n", pfd, errno);
    if (pfd >= 0) {
        uint8_t st[16];
        memset(st, 0xCC, sizeof(st));
        errno = 0;
        int r = ioctl(pfd, 0xC0099902UL, st);
        printf("ioctl C0099902 ret=%d errno=%d data:", r, errno);
        for (int i = 0; i < 9; i++) printf(" %02x", st[i]);
        printf("\n");
        uint8_t b = 0xAA;
        errno = 0;
        r = ioctl(pfd, 0x40019907UL, &b);
        printf("ioctl 40019907 ret=%d errno=%d byte=%02x\n", r, errno, b);
        close(pfd);
    }
    int bfd = open("/dev/bdemuctl", O_RDONLY);
    printf("open /dev/bdemuctl = %d errno=%d\n", bfd, errno);
    if (bfd >= 0) close(bfd);
    printf("=== iccnvs4_read done ===\n");
    return 0;
}
