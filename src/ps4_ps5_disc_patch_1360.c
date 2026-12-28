/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 unofficial_rd (https://github.com/dn3305)
 *
 * ps4_ps5_disc_patch - multi-firmware PS4/PS5 disc recognition/auth patch (PS5)
 *
 * Runtime-only, in-memory patches selected by firmware from a per-firmware
 * offsets table (src/ps4_ps5_disc_patch_offsets.h). The table contains entries
 * for PS5 13.20 and 13.60.
 *
 * For the selected firmware entry the payload applies:
 *   Kernel (kernel_copyin into text_base):
 *     - driveauth_ioctl capability check NOP
 *     - driveauth_ioctl DDD state check NOP
 *     - DDD GetPairingStatus -> return 0 (PAIRED)
 *     - force _sceSblDriveauthSmDriveData success
 *   SceShellCore code (direct page-table physical write; no mdbg write):
 *     - bypass SCSI/AACS error checks in 0x17d9ab0 / 0x17da0a0 so the
 *       registerDisc() path completes and the disc mounts (PS4 or PS5 game disc).
 *
 * Prerequisites:
 *   - Supported firmware (currently 13.20, 13.60)
 *   - Blu-Point jailbreak already running
 *   - Gl0ttis ps5-ddd-bypass already applied for this boot (kept powered,
 *     emulated DDD pairing, mount unblocked) — NOT included here
 *   - Kernel text write / XOM disabled (e.g. byepervisor_reborn loaded) so
 *     kernel_copyin on kernel text succeeds
 *
 * Nothing is written to disk. Reboot reverts every change.
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stddef.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <ps5/kernel.h>

#include "ps4_ps5_disc_patch_offsets.h"

/* x86 page table bits */
#define MY_X86_PG_V   0x01
#define MY_X86_PG_PS  0x80
#define MY_PG_FRAME   (0xffffffffff000UL)

extern const off_t KERNEL_OFFSET_PROC_P_VMSPACE;
extern const off_t KERNEL_OFFSET_VMSPACE_VM_PMAP;

/* ------------------------------------------------------------------ */
/*  PS5 toast notification                                             */
/* ------------------------------------------------------------------ */

typedef struct {
    char useless[45];
    char message[3075];
} pdp_notify_req_t;

int sceKernelSendNotificationRequest(int, pdp_notify_req_t *, size_t, int);

static void pdp_notify(int success, const char *detail) {
    uint32_t fw = kernel_get_fw_version();
    unsigned key = (fw >> 16) & 0xffffu;
    unsigned major = ((key >> 12) & 0xf) * 10 + ((key >> 8) & 0xf);
    unsigned minor = ((key >> 4) & 0xf) * 10 + (key & 0xf);

    pdp_notify_req_t req;
    memset(&req, 0, sizeof(req));
    if (success) {
        snprintf(req.message, sizeof(req.message),
                 "Welcome To DDD PS4/PS5 Disc Patch\n"
                 "PlayStation 5 FW: %u.%02u (Retail)\n"
                 "By unofficial_rd\n\n"
                 "DDD Patch for PS4/PS5 Disc: SUCCESS\n"
                 "Ready. Insert / reinsert the disc.",
                 major, minor);
    } else {
        snprintf(req.message, sizeof(req.message),
                 "Welcome To DDD PS4/PS5 Disc Patch\n"
                 "PlayStation 5 FW: %u.%02u (Retail)\n"
                 "By unofficial_rd\n\n"
                 "DDD Patch for PS4/PS5 Disc: FAILED\n"
                 "%s",
                 major, minor, detail ? detail : "Unknown error");
    }
    printf("NOTIFY: %s\n", req.message);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

/* ------------------------------------------------------------------ */
/*  Helpers                                                            */
/* ------------------------------------------------------------------ */

static void show(const char *tag, const uint8_t *p, int n) {
    printf("%s", tag);
    for (int i = 0; i < n; i++) printf(" %02x", p[i]);
    printf("\n");
}

static int find_proc_pid(const char *name, pid_t *out) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    size_t sz = 0;
    if (sysctl(mib, 4, NULL, &sz, NULL, 0) != 0 || sz == 0 || sz > (16u << 20))
        return -1;
    char *buf = malloc(sz);
    if (!buf) return -1;
    if (sysctl(mib, 4, buf, &sz, NULL, 0) != 0) { free(buf); return -1; }

    pid_t found = -1;
    size_t off = 0;
    while (off + sizeof(struct kinfo_proc) <= sz) {
        struct kinfo_proc *p = (struct kinfo_proc *)(void *)(buf + off);
        size_t rec = p->ki_structsize > 0 ? (size_t)p->ki_structsize : 0;
        if (rec < offsetof(struct kinfo_proc, ki_comm) + sizeof(p->ki_comm) ||
            rec > sz - off)
            break;
        off += rec;
        if (p->ki_pid > 0 && strncmp(p->ki_comm, name, sizeof(p->ki_comm)) == 0) {
            if (found != -1) { free(buf); return -2; }
            found = p->ki_pid;
        }
    }
    free(buf);
    if (found == -1) return -1;
    *out = found;
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Kernel text patch helpers                                          */
/* ------------------------------------------------------------------ */

static int ksite_state(intptr_t tb, const pdp_patch_t *p, int *state) {
    intptr_t addr = tb + p->rva;
    uint8_t cur[8];
    memset(cur, 0xCC, sizeof(cur));
    if (kernel_copyout(addr, cur, p->len) != 0) {
        printf("[K:%s] read failed @ %#llx\n", p->name, (unsigned long long)addr);
        return -1;
    }
    if (memcmp(cur, p->newb, p->len) == 0) { *state = 1; return 0; } /* patched */
    if (memcmp(cur, p->orig, p->len) == 0) { *state = 0; return 0; } /* needs write */
    printf("[K:%s] unexpected bytes @ %#llx\n", p->name, (unsigned long long)addr);
    show("  got:", cur, p->len);
    printf("  expected orig:");
    for (int i = 0; i < p->len; i++) printf(" %02x", p->orig[i]);
    printf("\n");
    return -1;
}

static int apply_kernel_patches(intptr_t tb, const pdp_fw_entry_t *e) {
    int fail = 0;
    /* validate every site before writing anything */
    for (uint32_t i = 0; i < e->kpatch_count; i++) {
        int st = 0;
        const pdp_patch_t *p = &e->kpatches[i];
        if (ksite_state(tb, p, &st) != 0) fail++;
        else if (st == 1)
            printf("[K:%s] already patched\n", p->name);
    }
    if (fail) {
        printf("Kernel validation failed (%d site(s)); no kernel writes performed.\n", fail);
        printf("(If the firmware is supported but sites differ, the table data for this build is wrong.)\n");
        return fail;
    }
    for (uint32_t i = 0; i < e->kpatch_count; i++) {
        const pdp_patch_t *p = &e->kpatches[i];
        int st = 0;
        if (ksite_state(tb, p, &st) != 0) { fail++; continue; }
        if (st == 1) continue; /* already patched */
        intptr_t addr = tb + p->rva;
        printf("[K:%s] writing @ %#llx\n", p->name, (unsigned long long)addr);
        show("  before:", p->orig, p->len);
        if (kernel_copyin(p->newb, addr, p->len) != 0) {
            printf("  ERROR: kernel_copyin failed (XOM still enabled?)\n");
            fail++;
            continue;
        }
        uint8_t cur[8];
        memset(cur, 0xCC, sizeof(cur));
        if (kernel_copyout(addr, cur, p->len) != 0 || memcmp(cur, p->newb, p->len) != 0) {
            printf("  ERROR: verify failed\n");
            show("  after :", cur, p->len);
            fail++;
            continue;
        }
        show("  after :", cur, p->len);
        printf("  OK\n");
    }
    return fail;
}

/* ------------------------------------------------------------------ */
/*  SceShellCore page-table writer                                     */
/* ------------------------------------------------------------------ */

static unsigned long g_pml4u, g_cr3;
static pid_t g_vm_pid = -1;

static int virt2phys(unsigned long pml4u, unsigned long cr3, unsigned long vaddr,
                     unsigned long *paddr, unsigned long *plen) {
    unsigned long dmap_base = pml4u - cr3;
    unsigned long table_offset, table_index, pte = cr3;
    for (long bitpos = 39; bitpos >= 12; bitpos -= 9) {
        table_index = (vaddr >> bitpos) & 0x1ffUL;
        table_offset = table_index * 8;
        pte &= MY_PG_FRAME;
        if (kernel_copyout(dmap_base + table_offset + pte, &pte, sizeof(pte))) return -1;
        if (!(pte & MY_X86_PG_V)) return -1;
        if ((pte & MY_X86_PG_PS) || bitpos == 12) {
            *paddr = pte;
            *paddr &= (1UL << 52) - (1UL << bitpos);
            *paddr |= vaddr & ((1UL << bitpos) - 1);
            *plen = (*paddr | ((1UL << bitpos) - 1)) + 1 - *paddr;
            return 0;
        }
    }
    return -1;
}

static int vm_load(pid_t pid) {
    if (pid == g_vm_pid && g_pml4u && g_cr3) return 0;
    unsigned long proc = (unsigned long)kernel_get_proc(pid);
    if (!proc) return -1;
    unsigned long vmspace = 0, pml4u = 0, cr3 = 0;
    if (kernel_copyout(proc + KERNEL_OFFSET_PROC_P_VMSPACE, &vmspace, sizeof(vmspace))) return -1;
    if (kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x20, &pml4u, sizeof(pml4u))) return -1;
    if (kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x28, &cr3, sizeof(cr3))) return -1;
    if (!pml4u || !cr3) return -1;
    g_pml4u = pml4u;
    g_cr3 = cr3;
    g_vm_pid = pid;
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

static int ssite_state(unsigned long base, const pdp_patch_t *p, int *state) {
    unsigned long addr = base + p->rva;
    uint8_t cur[8];
    int rc = -1;

    memset(cur, 0xCC, sizeof(cur));
    /*
     * Read through kernel_proc_copyout first (mdbg read path). Besides reading the
     * current bytes it faults in SceShellCore code pages that are still demand-paged
     * (non-present PTE after a fresh boot), so the page-table walker in
     * proc_write_phys() can find them. Fall back to the page-table read if that fails.
     */
    if (g_vm_pid > 0) {
        rc = kernel_proc_copyout(g_vm_pid, (intptr_t)addr, cur, (size_t)p->len);
    }
    if (rc != 0) {
        memset(cur, 0xCC, sizeof(cur));
        if (proc_read_phys(addr, cur, p->len) != 0) {
            printf("[S:%s] read failed @ %#lx\n", p->name, addr);
            return -1;
        }
    }
    if (memcmp(cur, p->newb, p->len) == 0) { *state = 1; return 0; }
    if (memcmp(cur, p->orig, p->len) == 0) { *state = 0; return 0; }
    printf("[S:%s] unexpected bytes @ %#lx (rva %#x)\n", p->name, addr, p->rva);
    show("  got:", cur, p->len);
    printf("  expected orig:");
    for (int i = 0; i < p->len; i++) printf(" %02x", p->orig[i]);
    printf("\n");
    return -1;
}

static int apply_shellcore_patches(unsigned long base, const pdp_fw_entry_t *e) {
    int fail = 0;
    for (uint32_t i = 0; i < e->spatch_count; i++) {
        int st = 0;
        const pdp_patch_t *p = &e->spatches[i];
        if (ssite_state(base, p, &st) != 0) fail++;
        else if (st == 1)
            printf("[S:%s] already patched\n", p->name);
    }
    if (fail) {
        printf("SceShellCore validation failed (%d site(s)); no ShellCore writes performed.\n", fail);
        return fail;
    }
    for (uint32_t i = 0; i < e->spatch_count; i++) {
        const pdp_patch_t *p = &e->spatches[i];
        int st = 0;
        if (ssite_state(base, p, &st) != 0) { fail++; continue; }
        if (st == 1) continue;
        unsigned long addr = base + p->rva;
        printf("[S:%s] writing @ %#lx (rva %#x)\n", p->name, addr, p->rva);
        show("  before:", p->orig, p->len);
        if (proc_write_phys(addr, p->newb, p->len) != 0) {
            printf("  ERROR: page-table write failed\n");
            fail++;
            continue;
        }
        uint8_t cur[8];
        memset(cur, 0xCC, sizeof(cur));
        if (proc_read_phys(addr, cur, p->len) != 0 || memcmp(cur, p->newb, p->len) != 0) {
            printf("  ERROR: verify failed\n");
            show("  after :", cur, p->len);
            fail++;
            continue;
        }
        show("  after :", cur, p->len);
        printf("  OK\n");
    }
    return fail;
}

/* ------------------------------------------------------------------ */
/*  main                                                               */
/* ------------------------------------------------------------------ */

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("=== ps4_ps5_disc_patch start ===\n");

    uint32_t fw = kernel_get_fw_version();
    intptr_t tb = KERNEL_ADDRESS_TEXT_BASE;
    uint16_t fwkey = (uint16_t)((fw >> 16) & 0xffffu);
    printf("fw=0x%08x fwkey=0x%04x text_base=0x%llx\n",
           fw, fwkey, (unsigned long long)tb);

    if (!tb) {
        printf("ERROR: kernel text base is zero\n");
        pdp_notify(0, "Kernel text base is zero");
        return 2;
    }

    /* ---- select firmware entry ---- */
    const pdp_fw_entry_t *entry = NULL;
    for (uint32_t i = 0; i < (uint32_t)PDP_FW_TABLE_SIZE; i++) {
        if (pdp_fw_table[i].fw == fwkey) { entry = &pdp_fw_table[i]; break; }
    }
    if (!entry) {
        printf("ERROR: firmware %u.%02u (key 0x%04x) is not in the offsets table.\n",
               (fwkey >> 8) & 0xff, fwkey & 0xff, fwkey);
        printf("Supported firmware keys:");
        for (uint32_t i = 0; i < (uint32_t)PDP_FW_TABLE_SIZE; i++)
            printf(" %s", pdp_fw_table[i].name);
        printf("\n");
        pdp_notify(0, "Unsupported firmware (not in offsets table)");
        return 1;
    }
    printf("Selected offsets entry: %s (fw key 0x%04x)\n", entry->name, entry->fw);

    /* ---- locate SceShellCore dynamically ---- */
    pid_t sc_pid = -1;
    if (find_proc_pid("SceShellCore", &sc_pid) != 0) {
        printf("ERROR: SceShellCore not found\n");
        pdp_notify(0, "SceShellCore not found");
        return 5;
    }
    intptr_t sc_base = kernel_dynlib_mapbase_addr(sc_pid, 0);
    intptr_t sc_entry = kernel_dynlib_entry_addr(sc_pid, 0);
    printf("SceShellCore pid=%d mapbase=0x%llx entry=0x%llx\n",
           (int)sc_pid, (unsigned long long)sc_base, (unsigned long long)sc_entry);
    if (sc_base <= 0 || sc_entry != sc_base + 0x80) {
        printf("ERROR: SceShellCore mapbase validation failed\n");
        pdp_notify(0, "SceShellCore mapbase validation failed");
        return 6;
    }
    if (vm_load(sc_pid) != 0) {
        printf("ERROR: cannot resolve SceShellCore vmspace\n");
        pdp_notify(0, "SceShellCore vmspace resolve failed");
        return 7;
    }

    /* ---- verify ShellCore signature for selected firmware ---- */
    uint8_t sig[16];
    if (proc_read_phys((unsigned long)sc_base + entry->sc_sig_rva, sig, sizeof(sig)) != 0 ||
        memcmp(sig, entry->sc_sig, sizeof(sig)) != 0) {
        printf("ERROR: SceShellCore signature mismatch for firmware %s at +0x%x\n",
               entry->name, entry->sc_sig_rva);
        show("got:", sig, sizeof(sig));
        pdp_notify(0, "SceShellCore signature mismatch");
        return 8;
    }
    printf("SceShellCore signature OK for firmware %s\n", entry->name);

    int kfail = 0, sfail = 0;

    printf("\n--- Kernel patches (needs XOM disabled / kernel text write) ---\n");
    kfail = apply_kernel_patches(tb, entry);

    printf("\n--- SceShellCore code patches (direct page-table write) ---\n");
    sfail = apply_shellcore_patches((unsigned long)sc_base, entry);

    printf("\n=== ps4_ps5_disc_patch done: firmware=%s kernel_fail=%d shellcore_fail=%d total=%d ===\n",
           entry->name, kfail, sfail, kfail + sfail);
    if (kfail || sfail) {
        if (kfail) printf("NOTE: kernel failures may mean the hypervisor/XOM-disable step is missing.\n");
        pdp_notify(0, kfail ? "Kernel patch failed (XOM/hypervisor?)"
                            : "SceShellCore patch failed");
        return 9;
    }
    printf("Ready. Insert/reinsert the PS4/PS5 disc to trigger AutoMounter.\n");
    pdp_notify(1, NULL);
    return 0;
}
