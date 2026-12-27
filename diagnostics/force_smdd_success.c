/*
 * Runtime test payload: force _sceSblDriveauthSmDriveData to appear successful
 * in the kernel driveauth_ioctl handler (case 0xc0285301), to test whether
 * faking SmDriveData subcmd 1 success advances the PS4 disc registration
 * handshake past SCE_SBL_ERROR_DRIVEAUTH_NOT_PAIRED (0x800f0e3e).
 *
 * Patch: at text_base + 0x74e53b, change "test eax, eax" (85 c0) to
 * "xor eax, eax" (31 c0) so the post-call branch always takes the success path.
 *
 * RUNTIME / IN-MEMORY only. Reboot fully rolls it back. No on-disk changes.
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <ps5/kernel.h>
#include <ps5/klog.h>

#define PATCH_RVA      0x74e53b   /* test eax, eax after call 0x956ee0 */
#define PATCH_LEN      2
#define ORIG_U16       0xc085     /* bytes 85 c0 = test eax, eax (LE u16) */
#define PATCH_U16      0xc031     /* bytes 31 c0 = xor eax, eax  (LE u16) */

static void show(const char *tag, const uint8_t *p, int n) {
    char line[128];
    int off = snprintf(line, sizeof(line), "%s", tag);
    for (int i = 0; i < n && off < (int)sizeof(line) - 4; i++)
        off += snprintf(line + off, sizeof(line) - off, " %02x", p[i]);
    printf("%s\n", line);
    klog_printf("%s\n", line);
}

static int write_verify(intptr_t addr, const uint8_t *data, int len, const char *name) {
    uint8_t cur[8];
    memset(cur, 0xCC, sizeof(cur));
    int r = kernel_copyout(addr, cur, len);
    printf("[%s] copyout rc=%d\n", name, r);
    klog_printf("[%s] copyout rc=%d\n", name, r);
    show("  before:", cur, len);
    if (r == 0 && memcmp(cur, data, len) == 0) {
        printf("  already patched\n");
        klog_printf("  already patched\n");
        return 0;
    }
    r = kernel_copyin(data, addr, len);
    printf("  copyin rc=%d\n", r);
    klog_printf("  copyin rc=%d\n", r);
    memset(cur, 0xCC, sizeof(cur));
    r = kernel_copyout(addr, cur, len);
    printf("  verify copyout rc=%d\n", r);
    klog_printf("  verify copyout rc=%d\n", r);
    show("  after :", cur, len);
    if (memcmp(cur, data, len) == 0) {
        printf("  OK\n");
        klog_printf("  OK\n");
        return 0;
    }
    printf("  FAILED\n");
    klog_printf("  FAILED\n");
    return -1;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("=== force_smdd_success start ===\n");
    klog_printf("FSDD: start\n");

    uint32_t fw = kernel_get_fw_version();
    intptr_t tb = KERNEL_ADDRESS_TEXT_BASE;
    printf("fw=0x%08x text_base=%llx\n", fw, (unsigned long long)tb);
    klog_printf("FSDD: fw=0x%08x text_base=%llx\n", fw, (unsigned long long)tb);

    if (tb == 0) {
        printf("ERROR: text base is zero\n");
        return 1;
    }

    /* Sanity check: 13.60 code at text_base + 0x74de00 */
    static const uint8_t sanity[16] = {
        0x89,0xc1,0x31,0xc0,0x85,0xc9,0x74,0x02,0x5d,0xc3,
        0x48,0x8d,0x3d,0x6f,0x35,0xc6
    };
    uint8_t tmp[16];
    memset(tmp, 0xCC, sizeof(tmp));
    int rr = kernel_copyout(tb + 0x74de00, tmp, 16);
    printf("sanity copyout rc=%d\n", rr);
    klog_printf("FSDD: sanity copyout rc=%d\n", rr);
    show("sanity:", tmp, 16);
    if (rr != 0 || memcmp(tmp, sanity, 16) != 0) {
        printf("ERROR: sanity mismatch, aborting\n");
        klog_printf("FSDD: sanity mismatch, aborting\n");
        return 2;
    }

    intptr_t patch_addr = tb + PATCH_RVA;

    uint8_t orig[PATCH_LEN];
    memset(orig, 0xCC, sizeof(orig));
    rr = kernel_copyout(patch_addr, orig, PATCH_LEN);
    printf("patch @ %llx copyout rc=%d\n", (unsigned long long)patch_addr, rr);
    klog_printf("FSDD: patch @ %llx copyout rc=%d\n", (unsigned long long)patch_addr, rr);
    show("orig bytes:", orig, PATCH_LEN);

    uint16_t orig_u16 = (uint16_t)orig[0] | ((uint16_t)orig[1] << 8);
    printf("orig u16 = 0x%04x (expect 0x%04x)\n", orig_u16, ORIG_U16);

    if (rr != 0 || orig_u16 != ORIG_U16) {
        if (orig_u16 == PATCH_U16) {
            printf("already patched (xor eax,eax), nothing to do\n");
            klog_printf("FSDD: already patched\n");
        } else {
            printf("ERROR: unexpected bytes at patch site, aborting\n");
            klog_printf("FSDD: unexpected bytes at patch site\n");
            return 3;
        }
    } else {
        static const uint8_t patch[PATCH_LEN] = {0x31, 0xc0};
        if (write_verify(patch_addr, patch, PATCH_LEN, "test->xor") != 0) {
            printf("ERROR: patch apply failed\n");
            klog_printf("FSDD: patch apply failed\n");
            return 4;
        }
    }

    printf("Patch applied: driveauth_ioctl treats SmDriveData failure as success.\n");
    klog_printf("FSDD: patch applied\n");
    printf("=== force_smdd_success done ===\n");
    klog_printf("FSDD: done\n");
    return 0;
}
