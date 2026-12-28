# Discovery / Experiment Log

Chronological record of the work that got a PS4 disc recognized, mounted and copying on an
unpaired PS5 Slim/Pro DDD (firmware 13.60). The same patch was later confirmed by the
owner to work with PS5 discs as well.

## Earlier context (before 2026-12-28)

- PS5 13.60 Slim/Pro with a **detachable BD drive** in an unpaired state. The Gl0ttis
  `ps5-ddd-bypass` payload was already in use so the drive stays powered and the pairing
  dialog is emulated. `ps5-ddd-bypass` is still needed at boot and is not part of the
  consolidated payload.
- `logs/klog_2026-12-23_004510.txt` shows the original DDD state:
  `[DDD] sceSblDddGetPairingStatus() retuned 0. pairingStatus = DELETE_INCOMPLETE, value = 4.`
  and the pairing dialog at boot.
- Prior analysis mapped the PS4 disc registration path in `SceShellCore.elf`
  (`0x3be0e0` registerDisc, `0x17dac10`, `0x17d9ab0`, `0x17da0a0`, `0x17dc420`) and the
  kernel `driveauth_ioctl` at `0x74de30` / case `0x74e1f6` -> `0x956ee0` -> `0x5a4610` ->
  `0x7b0ca0`.
- Work before this log:
  - `rw_fix`: restored the corrupted 16-byte `driveauth_ioctl` prologue and NOPed its
    capability and state guards at `0x74de9f` / `0x74defe`.
  - `patch_status`: changed DDD `GetPairingStatus` at `0x500764` so the ioctl output is the
    SBL status word (0) instead of the real pairing state.
  - `diag_driveauth` (earlier, on 27 Dec): ran the `/dev/ddd` delete sequence including
    `DeleteForce` (`0xC0284407`); its 44-byte packed ioctl struct was misaligned for reading
    status/out values, but the ioctl commands themselves were dispatched. The DDD state is
    now `2 = NOT_PAIRED` (previously 4).

## 2026-12-28

### 01:15 – baseline disc insertion (`logs/klog_2026-12-28_011523.txt`)

- Inserted PS4 game disc detected as `media type:PS4 BD-ROM` (drive `SONY PS-SYSTEM 503R`,
  profile `0xff80`).
- Registration failed at the first `SmDriveData` subcommand:
  ```
  driveauth r1 error 800f0e3e
  [DRIVEAUTH] disc key registration failure
  sceSblDriveAuthRegisterPs4Disc(currentDiscId) returned 0x800f0e3e.
  ```
- `0x800f0e3e` = `SCE_SBL_ERROR_DRIVEAUTH_NOT_PAIRED`.
- Traced `0x17d9ab0` -> `0x17dc420` (ioctl `0xc0285301`, subcmd 1, in_len 0xe0, out_len 0x20)
  -> kernel `driveauth_ioctl` -> `0x956ee0` -> `0x5a4610` -> `0x7b0c70`/`0x7b0ca0` -> SBL
  reply status `-62` -> kernel `0x800f0e00 - (-62)` = `0x800f0e3e`.

### 01:42 – force `SmDriveData` success (test 1)

- Wrote diagnostic payload `diagnostics/force_smdd_success.c`.
  - First build attempt failed at its own endian check (`orig u16 = 0xc085`, expected
    `0x85c0`) - fixed the expected constant. (The kernel bytes had not been changed.)
  - Patched `text_base + 0x74e53b`: `85 c0` (`test eax,eax`) -> `31 c0` (`xor eax,eax`), so
    the following `je 0x74e5d6` is always taken after `call 0x956ee0`.
  - Verified live bytes `31 c0 0f 84 93 00 00 00`.

### 01:47:43 – reinsertion with forced success (`logs/klog_2026-12-28_014751.txt`)

- Registration advanced past subcmd 1 into the next SCSI step (`sendkey1r`, SEND KEY):
  ```
  (pass0:...): SEND KEY. CDB: a3 00 00 00 00 00 00 e0 00 24 21 00
  CAM status: SCSI Status Error
  SCSI status: Check Condition
  SCSI sense: ILLEGAL REQUEST asc:6f,0 (Copy protection key exchange failure - authentication failure)
  Error 5, Retries exhausted
  ccb status:140
  sendkey1r  error -2146495483 (... 0x800f1405), sence_code, 00056f00
  auth error-2146497019 (... 0x800f0e05)
  [DRIVEAUTH] disc key registration failure
  sceSblDriveAuthRegisterPs4Disc ... returned 0x800f0e05
  ```
- Meaning: the drive itself rejected the forged 32-byte AACS response with
  `ILLEGAL REQUEST, ASC 0x6f/0x00` ("Copy protection key exchange failure - authentication
  failure"). SBL had produced no real response (`-62`), and the forced-success path copied
  uninitialized kernel stack bytes into ShellCore's 0x20-byte output buffer.

### 01:50–02:00 – side investigations

- `diagnostics/devlist.c`: listed `/dev`; found `/dev/idata` (rdev 0x92).
- `diagnostics/aacs_probe.c`: on `/dev/idata`:
  - `0xC0205364` (`sceSblIdataGetAacs`) -> 5728 bytes high-entropy blob (entropy ~7.97)
  - `0xC0205365` (`sceSblIdataGetCprm`) -> 208 bytes high-entropy blob
  - `/dev/driveauth` returns ENOTTY for those two ioctls.
  - Blobs are opaque; no plaintext host key/auth material found.
- `diagnostics/sysdata_ls.c` + `diagnostics/dump_files.c`:
  - `/system_data` had no explicit pairing files.
  - `/system_data/settings/sysreg.000` (3072), `.001` (163840), `.002` (655360), `.003` (6144)
    and `.001.bup` (equal to `.001`), `.002.bup` (differs from `.002` in 87093 bytes / 418
    runs); `/system_data/eap/rodata/sysreg.009` (81920).
  - Obfuscated/compressed contents, no plaintext pairing markers. Read-only; nothing written.
- `diagnostics/read_ddd_status.c`:
  - First run used the misaligned packed 44-byte ioctl struct from `diag_driveauth`; output
    buffer stayed untouched (state showed as `0xdeadbeef`). Fixed to the natural 40-byte
    layout (`pad0, in_len, in_ptr, out_len, pad1, out_ptr, status, pad2`).
  - Temporarily reverted kernel byte `0x500767` `0x54`->`0x58` (original `lea [rbp-0xa8]`),
    queried `/dev/ddd` `0xC0284406`: `sbl_status=0x0, state=2 (NOT_PAIRED)`.
  - With a zero 0xe0-byte input: `sbl_status=0x800f1401`, no state.
  - Re-applied `0x54` and verified.
- `diagnostics/iccnvs4_read.c`:
  - `@0xc30` = `01 00 00 00 07 00 60 13 ...` (firmware/SDK version record, 0x1360 = 13.60;
    knutwurst's `05 00 60 11` was 11.60 — not a pairing state).
  - `@0x1000` = `00 00 30 01 01 00 31 00 70 01 0a 00 00 00 00 00 11 b6 ae 7c 01 ...`;
    byte 0 = 0 while real SBL state is 2, so byte 0 is not a reliable state field.
  - `/dev/icc_power` ioctl `0xC0099902` -> `00 00 02 00 00 00 01 00 00`; ioctl `0x40019907`
    -> `0x04` (same value as knutwurst's DELETE_INCOMPLETE case even though our state is 2).
  - `/dev/bdemuctl`: `ENOENT`.
  - No writes were performed to ICC NVS.

### 02:00–02:03 – bypass all ShellCore SCSI/auth checks (test 2)

- Wrote `diagnostics/sc_force_scsi.c` (hard-coded for the current boot: PID 59, base
  0x3a974000) to patch 11 SceShellCore sites with a direct page-table physical write
  (`kernel_get_proc` -> `vmspace` -> `pml4u/cr3` -> page-table walk -> `kernel_copyin` to
  `pml4u - cr3 + paddr`),.
- Applied and verified all 11 ShellCore code patches (see `TECHNICAL_DETAILS.md` §4).

### 02:03:54–02:04:15 – success: mount + install start

- User reinserted the disc. Klog (`logs/klog_2026-12-28_020418.txt`) and live kernel memory:

```
02:03:59  media type:PS4 BD-ROM
02:03:59  (pass0): SCSI sense: ILLEGAL REQUEST asc:6f,0 ... (x3)
02:03:59  (pass0): SCSI sense: ILLEGAL REQUEST asc:6f,2 (key not established) (x2)
02:03:59  [DRIVEAUTH] disc key registration success
02:03:59  sceSblDriveAuthRegisterPs4Disc() return 0.
02:03:59  /dev/cd0 is mounted to /mnt/disc with fsType=1.
02:03:59  device(/dev/cd0): cd9660(mediaType=0xff80) is mounted at /mnt/disc.
02:03:59  game disc_type(0xff80/PS4Disc)
02:03:59  [MediaEventListener] callbackMount() dtype=1
02:04:00  [PlayGoCore][Install] begin (EP9000-CUSA07319_00-HRZ0000000000000)
02:04:00  [PlayGoCore][Install] Staring Pre-allocation transfer
02:04:03  [NotificationDownload/Copy] sceNotificationSendById(NUC237) Succeeded
02:04:04  [PlayGoCore][RequestInstall] begin (#2, ...)
02:04:04  [PlayGoCore][Request #2] application data size (43086970880)
02:04:04  [PlayGoCore][Request #2] transfer started (65536/43086970880)
02:04:05  [PlayGoCore][Request #2] TransferChunk, chunk_id: 0
02:04:15  [PlayGoCore][Request #2] TransferChunk, chunk_id: 1
```

- Live install progress JSONs (`disc_status`, `downloaded_size`, `error_code:0`,
  `status:"transferring"`, `src_type:"disc"`, `total_size:43086970880`) climbed from
  `1182072832` through `1964376064` (about 1.96 GB / 43.09 GB).
- `/mnt/disc` listing (`diagnostics/disc_ls.c`):
  - `/mnt/disc/app/CUSA07319/app.pkg` — 43,086,970,880 bytes
  - `/mnt/disc/PS4/UPDATE/PS4UPDATE.PUP` — 1,073,741,824 bytes
  - `/mnt/disc/bd/param.sfo` — 2,504 bytes
  - `/mnt/disc/license/rif` — 1,024 bytes
- Internal storage (`diagnostics/find_install.c`, `diagnostics/find_recent.c`):
  - `/user/playgo/app/EP9000-CUSA07319_00-HRZ0000000000000/00/app.pkg` (preallocated full
    43,086,970,880 bytes; mtime 02:04:00)
  - `app.pbm` / `app.pbm.backup` 82,470 bytes each (mtime 02:04:15)
  - `d0.pdb` (1,262 B), `d1.pdb` (1,126 B); `/user/playgo/cache/...` files
  - `/user/appmeta/CUSA07319/` created (icon0/pic0/pic1/pronunciation/shareparam)
  - No `/user/app/CUSA07319` at time of check.
- Around 02:04:1x the `InstallProgressScreen.SingleDisc` was unloaded and the UI navigated
  away. After that, no further status JSONs, `app.pkg`/`app.pbm` mtimes did not change, and
  the latest `downloaded_size` remained 1,964,376,064 with `error_code:0`. Whether the
  background task paused, was stopped, or stalled is unknown (user to check/report).

### 02:05–02:10 – research and consolidation

- Read `knutwurst/ps5-ddd-research` docs and `bc160201983/Troubleshoot-PS5-disc-drive-pairing`.
  - Confirmed their state enum, iccnvs4 layout, dipsw 78 (`SCE_KERNEL_DIPSW_ENABLE_DDD_EMU`),
    ICC power behavior, and the lack of any offline pairing fix.
  - Cross-checked their `0xc30`/`0x1000` interpretations against our console (both rejected
    as reliable state indicators; see §6 of `TECHNICAL_DETAILS.md`).
  - Their findings are complementary: on their console the drive refused power in
    `DELETE_INCOMPLETE`; ours was powered by the Gl0ttis bypass and the remaining barrier was
    SBL/ShellCore driveauth + SCSI.
- Checked current boot state via diff:
  - Kernel text differs from the reference 13.60 dump in exactly the 4 patch runs listed in
    `TECHNICAL_DETAILS.md` §2.
  - ShellCore `.bss` Gl0ttis flags at current base: `+0x20F411F=1`, `+0x20F4120=1`,
    `+0x20F4126=1`, `+0x20F412B=0`, `+0x20A4494=1`; signature at `+0x1D61930` matches.
  - All 11 ShellCore code sites match the patched bytes.
- Wrote consolidated source `src/ps4_ps5_disc_patch.c` (no Gl0ttis flags, no ptrace trigger
  or dialog dismiss) with dynamic SceShellCore PID/base resolution via sysctl + SDK
  `kernel_dynlib_mapbase_addr`, signature check, kernel 4 patches, ShellCore 11 patches via
  page-table write.
- Built `ps4_ps5_disc_patch.elf` and ran it on the current boot (idempotent):
  - `SceShellCore pid=59 mapbase=0x3a974000 entry=0x3a974080`
  - `SceShellCore 13.60 signature OK`
  - all 4 kernel and 11 ShellCore sites reported `already patched`
  - `kernel_fail=0 shellcore_fail=0 total=0`
  - no writes occurred because everything was already patched.
- A fresh-boot run (actually applying patches) has not yet been tested; it requires the
  hypervisor/XOM-disable step (e.g., `byepervisor_reborn.elf`) as before.

### Later additions (after initial consolidation)

- Refactored the hardcoded 13.60 offsets into a per-firmware table
  (`src/ps4_ps5_disc_patch.c` + `src/ps4_ps5_disc_patch_offsets.h`), keyed by
  `(fw >> 16) & 0xffff`; per-site original/patched byte validation before any write;
  ShellCore signature checked per firmware entry. Initially only 13.60 was populated.
  Tested idempotently on the current boot (`Selected offsets entry: 13.60`,
  signature OK, all sites `already patched`, `total=0`).
- **13.20 support added via PR #1 (Gl0ttis):** per-firmware offsets for PS5 13.20
  (4 kernel + 11 SceShellCore sites, 13.20 ShellCore signature RVA `0x1D61847`), tested
  by Gl0ttis on a PS5 Pro on 13.20.
- Merged PR #1 and tested the multi-firmware build on 13.60 (fresh boot): first run wrote
  all 4 kernel + 11 ShellCore sites (`SUCCESS`); second run reported all sites
  `already patched` with `firmware=13.60 kernel_fail=0 shellcore_fail=0 total=0`.
- Renamed build output/source from `ps4_ps5_disc_patch_1360` to `ps4_ps5_disc_patch`
  (`ps4_ps5_disc_patch.elf` / `src/ps4_ps5_disc_patch.c`) now that it covers 13.60 + 13.20.
- **SonicIso (`soniciso1`) `fork-1360-offsets` merged — firmware 7.00–13.60 support:**
  statically derived kernel + ShellCore offsets for PS5 7.00–13.42 added to
  `src/ps4_ps5_disc_patch_offsets.h`, so the table now covers 7.00–13.60 (7.01.01 shares the
  7.01 row, 8.20.02 shares 8.20). 13.60 stays
  byte-for-byte the hardware-tested row; 13.20 keeps Gl0ttis's tested row. The derived
  13.40 ShellCore sites (11 sites + signature RVA `0x1D618A4`) were checked against the
  local 13.40 `SceShellCore.elf` and all matched. All rows other than 13.60/13.20 are
  still untested on real hardware.
- Tested the merged 7.00–13.60 build on the 13.60 console (fresh boot, Byepervisor-Reborn
  active): selected `13.60 (fw key 0x1360)`, wrote all 4 kernel + 11 ShellCore sites,
  `SUCCESS`; second run reported all sites `already patched` with `total=0`.
- Released **v1.2.0** with firmware support **7.00–13.60**, thanks to **SonicIso**.
- Added a PS5 toast notification on success/failure via
  `sceKernelSendNotificationRequest`:
  ```
  Welcome To DDD PS4/PS5 Disc Patch
  PlayStation 5 FW: 13.60 (Retail)
  By unofficial_rd

  DDD Patch for PS4/PS5 Disc: SUCCESS   (or FAILED + reason)
  ```
- User rebooted the console to test a fresh-boot run (status to be reported).
- User reported the patch also works for **PS5 discs**, so project names, payload names,
  docs and notification text were renamed from PS4-only to PS4/PS5.
- Added root `Makefile` and `.github/workflows/build.yml` so the ELF can be built on GitHub
  Actions (push / PR / manual dispatch, tagged releases).

### Owner-confirmed status / limitations

- **Working order:** Gl0ttis boot patch + `ps5-ddd-bypass.elf` -> once logged in run
  Byepervisor-Reborn -> Rest Mode -> resume -> `ps4_ps5_disc_patch.elf` -> remove and
  reinsert the disc.
- **Install from disc completes:** FIFA 22 (PS5, `PPSA03177`) installed 100% from the disc.
- **Games do not launch out of the box:** after the full install, launching shows
  "Can't connect to server to verify your license." (before the install finished it showed
  "Can't play or start this game."). Even with **kstuff** and **ShadowMount** running,
  license verification still blocks launch (with kstuff the failure may move to a data/PFS
  error because the retail package cannot be decrypted). The installed data is **not
  corrupted**; solving license verification requires **ECHO and other scene developers to
  get involved — there is no public fix for this yet.**
- **Not tested on Blu-ray movie discs** - only PS4/PS5 game discs have been tested.
- **Requires the HV exploit** (Byepervisor-Reborn) so kernel text writes succeed.
- **Other firmware versions** - 7.00–13.60 offsets are populated (13.60 tested here; 13.20
  tested by Gl0ttis; other rows statically derived thanks to SonicIso, untested on hardware).
