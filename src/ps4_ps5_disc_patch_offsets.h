/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 unofficial_rd (https://github.com/dn3305)
 *
 * ps4_ps5_disc_patch_offsets.h — per-firmware patch tables for ps4_ps5_disc_patch
 *
 * Add a new firmware by adding:
 *   - its pdp_patch_t arrays (kernel sites, SceShellCore sites), with the exact
 *     original bytes for that firmware and the replacement bytes; and
 *   - one pdp_fw_entry_t row in pdp_fw_table[] keyed by fw = (raw_fw >> 16) & 0xffff
 *     (e.g. 0x1360 for 13.60), including that firmware's SceShellCore signature RVA/bytes.
 *
 * Supported firmware must also have a working exploit + XOM-disable method on
 * that version (for kernel text writes). The payload refuses unknown firmwares
 * and refuses to write any site whose current bytes match neither orig nor new.
 */
#ifndef PS4_PS5_DISC_PATCH_OFFSETS_H
#define PS4_PS5_DISC_PATCH_OFFSETS_H

#include <stdint.h>

typedef struct {
    uint32_t rva;       /* offset from kernel text_base or SceShellCore mapbase */
    uint8_t  orig[8];   /* expected original bytes (only first len are compared) */
    uint8_t  newb[8];   /* replacement bytes (only first len are written) */
    uint8_t  len;       /* 1..8 */
    const char *name;   /* label for logs */
} pdp_patch_t;

typedef struct {
    uint16_t fw;          /* (kernel_get_fw_version() >> 16) & 0xffff, e.g. 0x1360 */
    const char *name;     /* human-readable, e.g. "13.60" */
    uint32_t sc_sig_rva;  /* SceShellCore signature RVA for this firmware */
    uint8_t  sc_sig[16];  /* expected SceShellCore signature bytes */
    const pdp_patch_t *kpatches;
    uint32_t kpatch_count;
    const pdp_patch_t *spatches;
    uint32_t spatch_count;
} pdp_fw_entry_t;

/* ------------------------------------------------------------------ */
/*  PS5 13.20                                                          */
/* ------------------------------------------------------------------ */

static const pdp_patch_t pdp_kpatches_1320[] = {
    { 0x74b6df, {0x0f,0x84,0x51,0x01,0x00,0x00,0,0},
                {0x90,0x90,0x90,0x90,0x90,0x90,0,0},
      6, "driveauth cap check NOP" },
    { 0x74b73e, {0x0f,0x85,0xf8,0x00,0x00,0x00,0,0},
                {0x90,0x90,0x90,0x90,0x90,0x90,0,0},
      6, "driveauth state check NOP" },
    { 0x4fe534, {0x4c,0x8d,0xb5,0x58,0xff,0xff,0xff,0},
                {0x4c,0x8d,0xb5,0x54,0xff,0xff,0xff,0},
      7, "DDD GetPairingStatus -> PAIRED" },
    { 0x74bd7b, {0x85,0xc0,0,0,0,0,0,0},
                {0x31,0xc0,0,0,0,0,0,0},
      2, "SmDriveData force success" },
};

static const pdp_patch_t pdp_spatches_1320[] = {
    { 0x17d8fb9, {0x0f,0x85,0xe7,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne after sendkey1" },
    { 0x17d9015, {0x0f,0x85,0x9a,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne after reportkey1" },
    { 0x17d9026, {0x0f,0x85,0xab,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne reportkey1 size" },
    { 0x17d914d, {0x45,0x85,0xff,0x75,0x75,0x48,0x8b,0x85},
                 {0x45,0x85,0xff,0x90,0x90,0x48,0x8b,0x85}, 8, "jne after sendkey1r" },
    { 0x17d9237, {0x0f,0x85,0xe7,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne after sendkey2" },
    { 0x17d9293, {0x0f,0x85,0x9d,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne after reportkey2" },
    { 0x17d92a4, {0x0f,0x85,0x9e,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne reportkey2 size" },
    { 0x17d93af, {0x45,0x85,0xff,0,0,0,0,0},
                 {0x45,0x31,0xff,0,0,0,0,0}, 3, "final a3 force success" },
    { 0x17d9560, {0x0f,0x85,0xa8,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne scsi e1" },
    { 0x17d95c6, {0x75,0x56,0,0,0,0,0,0},
                 {0x90,0x90,0,0,0,0,0,0}, 2, "jne scsi e0" },
    { 0x17d95db, {0x75,0x65,0,0,0,0,0,0},
                 {0x90,0x90,0,0,0,0,0,0}, 2, "jne pidi size" },
};

/* ------------------------------------------------------------------ */
/*  PS5 13.60                                                          */
/* ------------------------------------------------------------------ */

static const pdp_patch_t pdp_kpatches_1360[] = {
    { 0x74de9f, {0x0f,0x84,0x51,0x01,0x00,0x00,0,0},
                {0x90,0x90,0x90,0x90,0x90,0x90,0,0},
      6, "driveauth cap check NOP" },
    { 0x74defe, {0x0f,0x85,0xf8,0x00,0x00,0x00,0,0},
                {0x90,0x90,0x90,0x90,0x90,0x90,0,0},
      6, "driveauth state check NOP" },
    { 0x500764, {0x4c,0x8d,0xb5,0x58,0xff,0xff,0xff,0},
                {0x4c,0x8d,0xb5,0x54,0xff,0xff,0xff,0},
      7, "DDD GetPairingStatus -> PAIRED" },
    { 0x74e53b, {0x85,0xc0,0,0,0,0,0,0},
                {0x31,0xc0,0,0,0,0,0,0},
      2, "SmDriveData force success" },
};

static const pdp_patch_t pdp_spatches_1360[] = {
    { 0x17d9c79, {0x0f,0x85,0xe7,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne after sendkey1" },
    { 0x17d9cd5, {0x0f,0x85,0x9a,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne after reportkey1" },
    { 0x17d9ce6, {0x0f,0x85,0xab,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne reportkey1 size" },
    { 0x17d9e0d, {0x45,0x85,0xff,0x75,0x75,0x48,0x8b,0x85},
                 {0x45,0x85,0xff,0x90,0x90,0x48,0x8b,0x85}, 8, "jne after sendkey1r" },
    { 0x17d9ef7, {0x0f,0x85,0xe7,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne after sendkey2" },
    { 0x17d9f53, {0x0f,0x85,0x9d,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne after reportkey2" },
    { 0x17d9f64, {0x0f,0x85,0x9e,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne reportkey2 size" },
    { 0x17da06f, {0x45,0x85,0xff,0,0,0,0,0},
                 {0x45,0x31,0xff,0,0,0,0,0}, 3, "final a3 force success" },
    { 0x17da220, {0x0f,0x85,0xa8,0x00,0x00,0x00,0,0},
                 {0x90,0x90,0x90,0x90,0x90,0x90,0,0}, 6, "jne scsi e1" },
    { 0x17da286, {0x75,0x56,0,0,0,0,0,0},
                 {0x90,0x90,0,0,0,0,0,0}, 2, "jne scsi e0" },
    { 0x17da29b, {0x75,0x65,0,0,0,0,0,0},
                 {0x90,0x90,0,0,0,0,0,0}, 2, "jne pidi size" },
};

#define PDP_ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

static const pdp_fw_entry_t pdp_fw_table[] = {
    {
        0x1320, "13.20",
        0x1D61847,
        { '[', 'D', 'D', 'D', ']', ' ', 'T', 'h',
          'e', ' ', 'D', 'D', 'D', ' ', 's', 'h' },
        pdp_kpatches_1320, (uint32_t)PDP_ARRAY_SIZE(pdp_kpatches_1320),
        pdp_spatches_1320, (uint32_t)PDP_ARRAY_SIZE(pdp_spatches_1320),
    },
    {
        0x1360, "13.60",
        0x1D61930,
        { '[', 'D', 'D', 'D', ']', ' ', 'T', 'h',
          'e', ' ', 'D', 'D', 'D', ' ', 's', 'h' },
        pdp_kpatches_1360, (uint32_t)PDP_ARRAY_SIZE(pdp_kpatches_1360),
        pdp_spatches_1360, (uint32_t)PDP_ARRAY_SIZE(pdp_spatches_1360),
    },
    /* Add new firmware rows here (see comment at top of file). */
};

#define PDP_FW_TABLE_SIZE (sizeof(pdp_fw_table) / sizeof(pdp_fw_table[0]))

#endif /* PS4_PS5_DISC_PATCH_OFFSETS_H */
