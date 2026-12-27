/*
 * Read the REAL DDD pairing status from SBL.
 * The existing kernel patch at text_base+0x500767 changes lea r14,[rbp-0xa8]
 * (pairing state at reply+8) to [rbp-0xac] (SBL status, 0). Here we
 * temporarily restore 0x58, query /dev/ddd GET_STATUS, then re-apply 0x54.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <ps5/kernel.h>

struct ioc40 {
    uint32_t pad0;      /* 0x00 */
    uint32_t in_len;    /* 0x04 */
    uint64_t in_ptr;    /* 0x08 */
    uint32_t out_len;   /* 0x10 */
    uint32_t pad1;      /* 0x14 */
    uint64_t out_ptr;   /* 0x18 */
    uint32_t status;    /* 0x20 */
    uint32_t pad2;      /* 0x24 */
};

static uint32_t do_ioctl(int fd, unsigned long cmd, const void *in, uint32_t in_len,
                         void *out, uint32_t out_len, int *retp) {
    struct ioc40 s;
    memset(&s, 0, sizeof(s));
    s.in_len = in_len;
    s.in_ptr = (uint64_t)(uintptr_t)in;
    s.out_len = out_len;
    s.out_ptr = (uint64_t)(uintptr_t)out;
    errno = 0;
    int r = ioctl(fd, cmd, &s);
    if (retp) *retp = r;
    return s.status;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("=== read_ddd_status start ===\n");
    intptr_t tb = KERNEL_ADDRESS_TEXT_BASE;
    printf("fw=0x%08x tb=%llx\n", kernel_get_fw_version(), (unsigned long long)tb);

    intptr_t pbyte = tb + 0x500767;
    uint8_t cur = 0;
    kernel_copyout(pbyte, &cur, 1);
    printf("kernel byte @%llx = %02x (expect 54 patched / 58 orig)\n",
           (unsigned long long)pbyte, cur);

    int fd = open("/dev/ddd", O_RDWR);
    printf("open /dev/ddd = %d errno=%d\n", fd, errno);

    uint8_t restore = 0x58, patched = 0x54;
    int did_revert = 0;
    if (cur == patched) {
        int rc = kernel_copyin(&restore, pbyte, 1);
        uint8_t v = 0; kernel_copyout(pbyte, &v, 1);
        printf("temporarily reverted -> rc=%d byte now=%02x\n", rc, v);
        did_revert = (rc == 0 && v == 0x58);
    } else if (cur != 0x58) {
        printf("ERROR: unexpected kernel byte\n");
    }

    if (fd >= 0) {
        uint32_t state = 0xDEADBEEF;
        int r = 0;
        uint32_t st = do_ioctl(fd, 0xC0284406UL, NULL, 0, &state, 4, &r);
        printf("GET_STATUS(NULL in): ioctl_ret=%d errno=%d sbl_status=0x%08x state=%u (0x%x)\n",
               r, errno, st, state, state);
        const char *names[] = {"PAIRED","PAIRED_TO_ANOTHER","NOT_PAIRED","REGISTER_INCOMPLETE",
                               "DELETE_INCOMPLETE","FACTORY_PAIRED","FACTORY_PAIRED_TO_ANOTHER"};
        if (state <= 6) printf("  state name: %s\n", names[state]);

        /* also try with 0xe0-byte zero input */
        uint8_t zin[0xe0]; memset(zin, 0, sizeof(zin));
        state = 0xDEADBEEF;
        st = do_ioctl(fd, 0xC0284406UL, zin, sizeof(zin), &state, 4, &r);
        printf("GET_STATUS(zero 0xe0 in): ioctl_ret=%d errno=%d sbl_status=0x%08x state=%u (0x%x)\n",
               r, errno, st, state, state);
        if (state <= 6) printf("  state name: %s\n", names[state]);

        if (did_revert) {
            kernel_copyin(&patched, pbyte, 1);
            uint8_t v = 0; kernel_copyout(pbyte, &v, 1);
            printf("re-applied patch -> byte now=%02x\n", v);
            state = 0xDEADBEEF;
            st = do_ioctl(fd, 0xC0284406UL, NULL, 0, &state, 4, &r);
            printf("GET_STATUS after re-patch: sbl_status=0x%08x state=%u\n", st, state);
        }
        close(fd);
    }
    printf("=== read_ddd_status done ===\n");
    return 0;
}
