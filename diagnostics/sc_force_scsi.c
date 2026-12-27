/*
 * Runtime mapping payload: patch SceShellCore (PID 59, base 0x3a974000)
 * in-memory to bypass the SCSI error checks around the SmDriveData subcommands
 * in the PS4 disc registration chain (0x17d9ab0 and 0x17da0a0), so we can see
 * the later gates.
 *
 * Also restores the 8 bytes at 0x17d9e0d that a debugger write corrupted
 * (expected corrupt bytes: cc bb aa ff 02 00 aa bd).
 *
 * Uses a direct page-table physical write (kernel_copyin to the process's
 * mapped physical page) instead of mdbg, since mdbg proc_write misbehaved.
 *
 * RUNTIME ONLY. Reboot restores everything.
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <ps5/kernel.h>

#define SC_PID   59
#define SC_BASE  0x3a974000UL

#define X86_PG_V   0x01
#define X86_PG_PS  0x80
#define PG_FRAME   (0xffffffffff000UL)

extern const off_t KERNEL_OFFSET_VMSPACE_VM_PMAP;

static int virt2phys(unsigned long pml4u, unsigned long cr3, unsigned long vaddr,
                     unsigned long *paddr, unsigned long *plen) {
    unsigned long dmap_base = pml4u - cr3;
    unsigned long table_offset, table_index, pte = cr3;
    for (long bitpos = 39; bitpos >= 12; bitpos -= 9) {
        table_index = (vaddr >> bitpos) & 0x1ffUL;
        table_offset = table_index * 8;
        pte &= PG_FRAME;
        if (kernel_copyout(dmap_base + table_offset + pte, &pte, sizeof(pte))) return -1;
        if (!(pte & X86_PG_V)) return -1;
        if ((pte & X86_PG_PS) || bitpos == 12) {
            *paddr = pte;
            *paddr &= (1UL << 52) - (1UL << bitpos);
            *paddr |= vaddr & ((1UL << bitpos) - 1);
            *plen = (*paddr | ((1UL << bitpos) - 1)) + 1 - *paddr;
            return 0;
        }
    }
    return -1;
}

static unsigned long g_pml4u, g_cr3;

static int get_vm(int *ok) {
    unsigned long proc = (unsigned long)kernel_get_proc(SC_PID);
    if (!proc) { *ok = 0; return 0; }
    unsigned long vmspace = 0, pml4u = 0, cr3 = 0;
    kernel_copyout(proc + KERNEL_OFFSET_PROC_P_VMSPACE, &vmspace, sizeof(vmspace));
    kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x20, &pml4u, sizeof(pml4u));
    kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x28, &cr3, sizeof(cr3));
    g_pml4u = pml4u;
    g_cr3 = cr3;
    *ok = (vmspace && pml4u && cr3);
    return 0;
}

static int proc_write_phys(unsigned long uaddr, const void *buf, unsigned long len) {
    const uint8_t *p = buf;
    for (unsigned long i = 0; i < len; ) {
        unsigned long paddr = 0, plen = 0;
        if (virt2phys(g_pml4u, g_cr3, uaddr + i, &paddr, &plen)) return -1;
        if (plen > len - i) plen = len - i;
        if (kernel_copyin(p + i, g_pml4u - g_cr3 + paddr, plen)) return -1;
        i += plen;
    }
    return 0;
}

static int proc_read_phys(unsigned long uaddr, void *buf, unsigned long len) {
    uint8_t *p = buf;
    for (unsigned long i = 0; i < len; ) {
        unsigned long paddr = 0, plen = 0;
        if (virt2phys(g_pml4u, g_cr3, uaddr + i, &paddr, &plen)) return -1;
        if (plen > len - i) plen = len - i;
        if (kernel_copyout(g_pml4u - g_cr3 + paddr, p + i, plen)) return -1;
        i += plen;
    }
    return 0;
}

static void show(const char *tag, const uint8_t *p, int n) {
    printf("%s", tag);
    for (int i = 0; i < n; i++) printf(" %02x", p[i]);
    printf("\n");
}

struct patch { uint32_t rva; uint8_t orig[8]; uint8_t newb[8]; int len; const char *name; };

static int apply_patch(const struct patch *pp) {
    unsigned long addr = SC_BASE + pp->rva;
    uint8_t cur[8];
    memset(cur, 0xCC, sizeof(cur));
    if (proc_read_phys(addr, cur, pp->len) != 0) {
        printf("[%s] @%#lx read FAILED\n", pp->name, addr);
        return -1;
    }
    printf("[%s] @ %#lx (%#x)\n", pp->name, addr, pp->rva);
    show("  before:", cur, pp->len);
    if (memcmp(cur, pp->newb, pp->len) == 0) {
        printf("  already patched\n");
        return 0;
    }
    if (memcmp(cur, pp->orig, pp->len) != 0) {
        printf("  ERROR: unexpected bytes, not patching\n");
        return -2;
    }
    if (proc_write_phys(addr, pp->newb, pp->len) != 0) {
        printf("  write FAILED\n");
        return -3;
    }
    memset(cur, 0xCC, sizeof(cur));
    if (proc_read_phys(addr, cur, pp->len) != 0 || memcmp(cur, pp->newb, pp->len) != 0) {
        printf("  verify FAILED\n");
        show("  after :", cur, pp->len);
        return -4;
    }
    show("  after :", cur, pp->len);
    printf("  OK\n");
    return 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("=== sc_force_scsi start ===\n");

    uint32_t fw = kernel_get_fw_version();
    intptr_t tb = KERNEL_ADDRESS_TEXT_BASE;
    printf("fw=0x%08x text_base=%llx\n", fw, (unsigned long long)tb);

    /* verify kernel SmDriveData force-success patch still active */
    uint8_t kb[8];
    kernel_copyout(tb + 0x74e53b, kb, 8);
    show("kern 74e53b:", kb, 8);

    /* resolve ShellCore vmspace */
    int ok = 0;
    get_vm(&ok);
    if (!ok) { printf("ERROR: cannot resolve ShellCore vmspace\n"); return 1; }
    printf("ShellCore vm: pml4u=%#lx cr3=%#lx\n", g_pml4u, g_cr3);

    /* sanity check ShellCore code */
    uint8_t san[16];
    if (proc_read_phys(SC_BASE + 0x17d9ab0, san, 16) != 0) {
        printf("ERROR: cannot read ShellCore 0x17d9ab0\n"); return 2;
    }
    show("sc 17d9ab0:", san, 16);

    /* expected original/patched byte patterns */
    static const uint8_t j6[6]     = {0x0f,0x85,0,0,0,0};
    static const uint8_t nop6[6]   = {0x90,0x90,0x90,0x90,0x90,0x90};
    static const uint8_t j2_a[2]   = {0x75,0x75};
    static const uint8_t j2_b[2]   = {0x75,0x56};
    static const uint8_t j2_c[2]   = {0x75,0x65};
    static const uint8_t nop2[2]   = {0x90,0x90};
    static const uint8_t testr15[3]= {0x45,0x85,0xff};
    static const uint8_t xor_r15[3]= {0x45,0x31,0xff};

    /* Special restore+patch of the 8 bytes corrupted by ps5dbg write */
    {
        unsigned long addr = SC_BASE + 0x17d9e0d;
        uint8_t cur[8];
        proc_read_phys(addr, cur, 8);
        printf("[restore+patch 17d9e0d]\n");
        show("  before:", cur, 8);
        static const uint8_t corrupt[8] = {0xcc,0xbb,0xaa,0xff,0x02,0x00,0xaa,0xbd};
        static const uint8_t orig8[8]   = {0x45,0x85,0xff,0x75,0x75,0x48,0x8b,0x85};
        static const uint8_t patched8[8]= {0x45,0x85,0xff,0x90,0x90,0x48,0x8b,0x85};
        if (memcmp(cur, patched8, 8) == 0) {
            printf("  already patched\n");
        } else if (memcmp(cur, orig8, 8) != 0 && memcmp(cur, corrupt, 8) != 0) {
            printf("  ERROR: unexpected bytes, not patching\n");
        } else {
            if (proc_write_phys(addr, patched8, 8) == 0) {
                uint8_t v[8]; proc_read_phys(addr, v, 8);
                show("  after :", v, 8);
                printf("  %s\n", memcmp(v, patched8, 8) == 0 ? "OK" : "VERIFY FAILED");
            } else {
                printf("  write FAILED\n");
            }
        }
    }

    /* Patch table for 0x17d9ab0 and 0x17da0a0 (excluding the special 8-byte site) */
    struct patch patches[] = {
        /* early SCSI check bypasses (robustness) */
        {0x17d9c79, {0x0f,0x85,0xe7,0x00,0x00,0x00,0,0}, {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne after sendkey1"},
        {0x17d9cd5, {0x0f,0x85,0x9a,0x00,0x00,0x00,0,0}, {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne after reportkey1"},
        {0x17d9ce6, {0x0f,0x85,0xab,0x00,0x00,0x00,0,0}, {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne reportkey1 size"},
        /* sendkey1r already handled by 17d9e0d write (75 75 -> 90 90) */
        /* sendkey2 error check at 0x17d9ef7 */
        {0x17d9ef7, {0x0f,0x85,0xe7,0x00,0x00,0x00,0,0}, {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne after sendkey2"},
        /* reportkey2 error check at 0x17d9f53 */
        {0x17d9f53, {0x0f,0x85,0x9d,0x00,0x00,0x00,0,0}, {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne after reportkey2"},
        /* reportkey2 size check at 0x17d9f64 */
        {0x17d9f64, {0x0f,0x85,0x9e,0x00,0x00,0x00,0,0}, {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne reportkey2 size"},
        /* final SCSI a3 in 0x17d9ab0: force r15d=0 so success branch taken */
        {0x17da06f, {0x45,0x85,0xff,0,0,0,0,0}, {0x45,0x31,0xff,0,0,0,0,0}, 3, "final a3 force success"},
        /* 0x17da0a0: SCSI 0xE1 error check at 0x17da220 */
        {0x17da220, {0x0f,0x85,0xa8,0x00,0x00,0x00,0,0}, {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne scsi e1"},
        /* 0x17da0a0: SCSI 0xE0 error check at 0x17da286 */
        {0x17da286, {0x75,0x56,0,0,0,0,0,0}, {0x90,0x90,0,0,0,0,0,0}, 2, "jne scsi e0"},
        /* 0x17da0a0: big-endian size check at 0x17da29b */
        {0x17da29b, {0x75,0x65,0,0,0,0,0,0}, {0x90,0x90,0,0,0,0,0,0}, 2, "jne pidi size"},
    };
    (void)j6; (void)j2_a; (void)j2_b; (void)j2_c; (void)testr15; (void)xor_r15; (void)nop6; (void)nop2;

    int fail = 0;
    for (unsigned i = 0; i < sizeof(patches)/sizeof(patches[0]); i++) {
        int r = apply_patch(&patches[i]);
        if (r < 0) fail++;
    }

    printf("=== sc_force_scsi done (failures=%d) ===\n", fail);
    return fail ? 3 : 0;
}
