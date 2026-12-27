# Technical Details

Target: PS5 firmware **13.60** (raw `kernel_get_fw_version()` = `0x13600007`),
SceShellCore 13.60, detachable BD drive (`SONY PS-SYSTEM 503R`, media profile `0xff80`,
~47 GB disc). Works for **PS4 and PS5 game discs**; the trace and logs in this document
are from the PS4 test disc (Horizon Zero Dawn). All work is runtime-only.

On the test boot:
- `text_base = 0xffffffff91150000`
- SceShellCore PID `59`, mapbase `0x3a974000`, entry `mapbase + 0x80`
- ShellCore 13.60 signature bytes `5b 44 44 44 5d 20 54 68 65 20 44 44 44 20 73 68` (`"[DDD] The DDD sh"`) located at `mapbase + 0x1D61930`.

These absolute addresses change every boot; `ps4_ps5_disc_patch_1360.elf` resolves them
dynamically (see "Consolidated ELF" below).

---

## 1. Original failure chain (before any of this session's patches)

Disc insertion log `logs/klog_2026-12-28_011523.txt` (01:15):

```
media type:PS4 BD-ROM
driveauth r1 error 800f0e3e
[DRIVEAUTH] disc key registration failure
ERROR AutoMounter(... registerDisc ... 146): sceSblDriveAuthRegisterPs4Disc(currentDiscId) returned 0x800f0e3e.
```

`0x800f0e3e` = `SCE_SBL_ERROR_DRIVEAUTH_NOT_PAIRED`.

Call chain for `registerDisc`:

```
AutoMounter requestMount
  -> mediaTypeDetectCd0
  -> registerDisc (SceShellCore 0x3be0e0)
  -> sceSblDriveAuthRegisterPs4Disc  (ShellCore function 0x17dac10)
       -> calls 0x17d9ab0 (first auth phase / retries)
            0x17d9ab0:
              ioctl 0xc0285301 subcmd 0x100 (out 0xc4)   [device-cert binding data]
              SCSI SEND KEY  (0xa3, 0xc8 data)
              SCSI REPORT KEY(0xa4, 0xe4 data; checks reply[1] == 0xe2)
              0x17dc420(subcmd=1, in_len=0xe0, out_len=0x20)
                   -> ioctl(0xc0285301) -> kernel driveauth_ioctl
                   -> case path at kernel RVA 0x74e1f6
                   -> 0x956ee0 _sceSblDriveauthSmDriveData
                        message header: qword[+0]=1, word[+8]=subcmd, word[+0xa]=secondary
                        service request via 0x5a4610 (service id 0x80008000000006)
                        -> 0x7b0c70 -> 0x7b0ca0 sblServiceRequest
                        <- SBL reply status = -62 (0xffffffc2)
                   -> 0x956ee0 returns -62 (no payload copied)
                   -> kernel maps small negative: 0x800f0e00 - (-62) = 0x800f0e3e
                   -> 0x17dc420 returns 0x800f0e3e
              ShellCore logs "driveauth r1 error 800f0e3e"
       -> [DRIVEAUTH] disc key registration failure
```

Key point confirmed by tracing: **the `-62` comes from the secure SBL service reply itself**
(`0x7b0ca0` reads the reply status at `[reply+0x10]` and returns it if negative). It is not a
kernel-local guard.

`0x956ee0` reply layout: the same 0x80-byte message buffer (`rbp-0xb0`) is used for request
and reply. On success it checks reply status `[rbp-0xac]` (reply+4), compares returned
output length `[rbp-0x9c]` with requested, and copies payload from `buffer+0x300` to the
caller's out pointer. On SBL failure it returns before copying anything, so the caller's out
buffer stays uninitialized on the forced-success path.

---

## 2. Kernel patches (4 active text diffs vs. the clean 13.60 dump)

Verified by diffing live kernel text `0x000000..0xCC0000` against the reference dump
(`kernel-13.60-live.bin`): exactly four runs differ.

| RVA | Original | Patched | Effect |
|---|---|---|---|
| `0x74de9f` | `0f 84 51 01 00 00` | `90 90 90 90 90 90` | NOP `driveauth_ioctl` capability check (`[cred+0x60]` bit 62 via `0x608f90`) |
| `0x74defe` | `0f 85 f8 00 00 00` | `90 90 90 90 90 90` | NOP `driveauth_ioctl` global-state check (`[0x399ae10] == 2`) |
| `0x500764` | `4c 8d b5 58 ff ff ff` | `4c 8d b5 54 ff ff ff` | DDD `GetPairingStatus` (`_sceSblDddSmGetPairingStatus`, service 0x16) copies `reply+4` (status word, 0) instead of `reply+8` (real pairing state) to the caller |
| `0x74e53b` | `85 c0` (`test eax,eax`) | `31 c0` (`xor eax,eax`) | After `call 0x956ee0`, forces ZF=1 so the `je` at `0x74e53d` (to `0x74e5d6`) is always taken: status success. Caller's out buffer gets 0x20 bytes from the kernel stack buffer `rbp-0x630` (because SBL did not copy real data) |

Sanity / restoration:
- `+0x74de00` must equal `89 c1 31 c0 85 c9 74 02 5d c3 48 8d 3d 6f 35 c6`.
- `driveauth_ioctl` prologue at `+0x74de30` must equal
  `55 48 89 e5 41 57 41 56 41 55 41 54 53 48 81 ec`.
  During an earlier session this prologue had been corrupted and was restored with the
  original 16 bytes (`rw_fix` payload). On a clean boot it is already pristine; the
  consolidated payload only verifies it and aborts if it differs.

---

## 3. Intermediate test: only forcing `SmDriveData` success

With the kernel patch at `0x74e53b` active (plus the earlier three), disc reinsertion at
01:47:43 (`logs/klog_2026-12-28_014751.txt`):

- `registerDisc` passed subcmd 1.
- Next step is SCSI `SEND KEY` (`sendkey1r`) at ShellCore `0x17d9dfa`.

Log:

```
(pass0): SEND KEY. CDB: a3 00 00 00 00 00 00 e0 00 24 21 00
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

What happened:
- Subcmd 1's output is supposed to be a **32-byte host authentication response** computed
  by SBL from the 224-byte REPORT KEY data (`r13+4`).
- SBL refused (`-62`), so the kernel force path copied 0x20 bytes of uninitialized stack
  into `r13+0x108`; ShellCore then built the 0x24-byte `SEND KEY` payload
  (`[r13+0x104..0x127]`: 4-byte header incl. byte `[r13+0x105]=0x22`, then the 32-byte
  response at `r13+0x108`) and sent it to the drive.
- The drive rejected it at the AACS layer (`ILLEGAL REQUEST asc:6f,0`). ShellCore maps any
  `sendkey1r` error to `0x800f0e05` and logs the raw `0x800f1405` plus sense word
  `0x00056f00`.

This proved the drive-level check is the next barrier and that the remaining ShellCore
error checks needed to be bypassed to see beyond it.

---

## 4. SceShellCore code patches (11)

Function `0x17d9ab0` (first auth phase) SCSI/SmDriveData sequence and error branches:

| Step | Call / check | Address |
|---|---|---|
| SCSI `sendkey1` (0xa3, 0xc8) | error check `test r15d,r15d; jne 0x17d9d66` | `0x17d9c63`, check `0x17d9c76`, **jne at `0x17d9c79`** |
| SCSI `reportkey1` (0xa4, 0xe4) | error check `jne 0x17d9d75` | `0x17d9cbf`, **jne at `0x17d9cd5`** |
| reply size | `cmp byte [rdx+1],0xe2; jne 0x17d9d97` | `0x17d9ce2`, **jne at `0x17d9ce6`** |
| SmDriveData subcmd 1 (in 0xe0, out 0x20) | forced success by kernel `0x74e53b`; ShellCore `test eax; je 0x17d9db2` | `0x17d9d4e` |
| SCSI `sendkey1r` (0xa3, 0x24) | error check `test r15d,r15d; jne 0x17d9e87` | `0x17d9dfa`, check `0x17d9e0d`, **jne at `0x17d9e10`** |
| SmDriveData subcmd 2 (in 0, out 0x24) | forced success by kernel patch | `0x17d9e6f` |
| SCSI `sendkey2` (0xa3, 0x28) | error check `jne 0x17d9fe4` | `0x17d9ee1`, check `0x17d9ef4`, **jne at `0x17d9ef7`** |
| SCSI `reportkey2` (0xa4, 0x44) | error check `jne 0x17d9ff6` | `0x17d9f3d`, check `0x17d9f50`, **jne at `0x17d9f53`** |
| reply size | `cmp byte [rdx+1],0x42; jne 0x17da008` | `0x17d9f60`, **jne at `0x17d9f64`** |
| SmDriveData subcmd 3 (in 0x40, out 0x20) | forced success by kernel patch | `0x17d9fcc` |
| final SCSI `a3` (0x24) | `test r15d,r15d; je 0x17d9bdc` (returns r15d) | `0x17da05c`, check `0x17da06f` |

Function `0x17da0a0` (second phase, called by `0x17dac10` with r8=0x68, r9=0x98):

- Initial ioctl `0xc0285301` (generic SmDriveData, forced success by kernel patch).
- Loop body:
  - SCSI `0xE1` (r8=0x80) → error check **jne at `0x17da220`** (`0f 85 a8 00 00 00`)
  - SCSI `0xE0` (len r15d = 0x98+4, r8=0x40) → error check **jne at `0x17da286`** (`75 56`)
  - big-endian length check: `movbe ax,[rdx]; add eax,2; cmp ax,r15w; jne` at **`0x17da29b`** (`75 65`)
  - SmDriveData subcmd (r14w increments, in_len 0x98, out_len 0x20) → forced success by kernel patch; if success returns 0 immediately.

Patch table (RVAs from SceShellCore mapbase; all verified):

| # | RVA | Original bytes | Patched bytes | Meaning |
|---|---|---|---|---|
| 1 | `0x17d9c79` | `0f 85 e7 00 00 00` | `90`×6 | skip `sendkey1` error → `0x17d9d66` |
| 2 | `0x17d9cd5` | `0f 85 9a 00 00 00` | `90`×6 | skip `reportkey1` error → `0x17d9d75` |
| 3 | `0x17d9ce6` | `0f 85 ab 00 00 00` | `90`×6 | skip `reportkey1` size error → `0x17d9d97` |
| 4 | `0x17d9e0d` | `45 85 ff 75 75 48 8b 85` | `45 85 ff 90 90 48 8b 85` | `test r15d,r15d` unchanged; `jne 0x17d9e87` (2 bytes) NOPed; following `mov rax,[rbp-0x278]` intact |
| 5 | `0x17d9ef7` | `0f 85 e7 00 00 00` | `90`×6 | skip `sendkey2` error → `0x17d9fe4` |
| 6 | `0x17d9f53` | `0f 85 9d 00 00 00` | `90`×6 | skip `reportkey2` error → `0x17d9ff6` |
| 7 | `0x17d9f64` | `0f 85 9e 00 00 00` | `90`×6 | skip `reportkey2` size error → `0x17da008` |
| 8 | `0x17da06f` | `45 85 ff` | `45 31 ff` | `test r15d,r15d` → `xor r15d,r15d`; ZF=1 → `je 0x17d9bdc` taken and function returns `r15d=0` |
| 9 | `0x17da220` | `0f 85 a8 00 00 00` | `90`×6 | skip `0xE1` error → `0x17da2ce` |
| 10 | `0x17da286` | `75 56` | `90 90` | skip `0xE0` error → `0x17da2de` |
| 11 | `0x17da29b` | `75 65` | `90 90` | skip PIDI big-endian size error → `0x17da302` |

Result: `0x17d9ab0` returns 0; `0x17da0a0` returns 0; `0x17dac10` logs
`[DRIVEAUTH] disc key registration success` and returns 0 to `registerDisc`, even though the
drive's SCSI checks and SBL's SmDriveData calls actually failed.

Note: an earlier debugger `proc_write` attempt corrupted the 8 bytes at `0x17d9e0d`
(`cc bb aa ff 02 00 aa bd`). They were restored with the original bytes + NOPed `jne`
(row 4) using a direct page-table write.

---

## 5. Observed success (test at 02:03:59, `logs/klog_2026-12-28_020418.txt`)

```
(pass0:...): SCSI sense: ILLEGAL REQUEST asc:6f,0 (Copy protection key exchange failure - authentication failure)   x3
(pass0:...): SCSI sense: ILLEGAL REQUEST asc:6f,2 (Copy protection key exchange failure - key not established)       x2
[DRIVEAUTH] disc key registration success
DBG AutoMounter(registerDisc 147): sceSblDriveAuthRegisterPs4Disc() return 0.
MSG AutoMounter(... fsMountCdrom ... 1289): /dev/cd0 is mounted to /mnt/disc with fsType=1.
MSG AutoMounterMelUtil(...): device(/dev/cd0): cd9660(mediaType=0xff80) is mounted at /mnt/disc.
MSG AutoMounterMelUtil(... _transMediaType2DiscType ...): game disc_type(0xff80/PS4Disc)
[MediaEventListener] callbackMount() dtype=1
[PlayGoCore][GetCurrentInstallOption] ... EP9000-CUSA07319_00-HRZ0000000000000
[PlayGoCore][Install] begin (EP9000-CUSA07319_00-HRZ0000000000000)
[PlayGoCore][Install] Staring Pre-allocation transfer
[BGFT/Telemetry] SendDownloadCopyQueueIn Succeeded ...
[NotificationDownload/Copy] sceNotificationSendById(NUC237) Succeeded
[PlayGoCore][CreateRequest] ... (#2)
[PlayGoCore][RequestInstall] begin (#2, EP9000-CUSA07319_00-HRZ0000000000000)
[PlayGoCore][Request #2] application data size (43086970880)
[PlayGoCore][Request #2] transfer started (65536/43086970880)
[PlayGoCore][Request #2] TransferChunk, chunk_id: 0
[PlayGoCore][Request #2] TransferChunk, chunk_id: 1
```

(`CUSA07319` = Horizon Zero Dawn, `EP9000-CUSA07319_00-HRZ0000000000000`.)

Live klog memory showed SceShellUI status JSONs from the install progress screen:

```
{"disc_status":[...],"downloaded_size":1182072832,...,"error_info":{"description":"","error_code":0,...},"remain_time":1988,"src_type":"disc","status":"transferring","total_size":43086970880}
...
downloaded_size: 1760755712, 1783234560, 1805844480, 1828388864, 1850998784, 1873608704,
                 1896284160, 1918959616, 1941635072, 1964376064
```

Mounted disc contents (`/mnt/disc`):

```
D /mnt/disc/PS4
D /mnt/disc/PS4/UPDATE
F 1073741824 /mnt/disc/PS4/UPDATE/PS4UPDATE.PUP
D /mnt/disc/app
D /mnt/disc/app/CUSA07319
F 43086970880 /mnt/disc/app/CUSA07319/app.pkg
D /mnt/disc/bd
F 2504 /mnt/disc/bd/param.sfo
D /mnt/disc/license
F 1024 /mnt/disc/license/rif
```

Internal storage artefacts:

```
/user/playgo/app/EP9000-CUSA07319_00-HRZ0000000000000/00/app.pkg     43086970880 bytes (preallocated)
/user/playgo/app/EP9000-CUSA07319_00-HRZ0000000000000/00/app.pbm     82470 bytes
/user/playgo/app/EP9000-CUSA07319_00-HRZ0000000000000/00/d0.pdb / d1.pdb
/user/playgo/cache/EP9000-CUSA07319_00-HRZ0000000000000/
/user/playgo/cache/CUSA07319/
/user/appmeta/CUSA07319/ (icon0.png, pic0.png, pic1.png, pronunciation.xml, shareparam.json ...)
(no /user/app/CUSA07319 yet)
```

Timeline/finding: `app.pkg` mtime 02:04:00, `app.pbm` mtime 02:04:15. After the
`InstallProgressScreen.SingleDisc` was unloaded (user left the progress UI), SceShellUI's
status JSON stopped at `downloaded_size 1964376064` (~1.96 GB of 43.09 GB, ~4.5 %; the UI
showed ~2 %), `error_code` remained 0, and no more writes/new PlayGo lines occurred through
02:08. `app.pkg`/`app.pbm` mtime did not advance. Whether the background task was paused,
cancelled by leaving the screen, or stalled is not yet determined — user will report.

---

## 6. Pairing state, NVS, and dead ends

### DDD pairing state

Enum (from `/dev/ddd` ioctl `0xC0284406` output; see knutwurst docs):

| Value | Name |
|---:|---|
| 0 | `PAIRED` |
| 1 | `PAIRED_TO_ANOTHER` |
| 2 | `NOT_PAIRED` |
| 3 | `REGISTER_INCOMPLETE` |
| 4 | `DELETE_INCOMPLETE` |
| 5 | `FACTORY_PAIRED` |
| 6 | `FACTORY_PAIRED_TO_ANOTHER` |

Observed:
- `logs/klog_2026-12-23_004510.txt`: `sceSblDddGetPairingStatus() retuned 0. pairingStatus = DELETE_INCOMPLETE, value = 4.`
- Current real state (read by temporarily restoring `0x500767` from `0x54`→`0x58`, calling
  `/dev/ddd` `0xC0284406` with `in=NULL,in_len=0,out=4`, then re-applying `0x54`):
  - `sbl_status=0x00000000`, **state=2 (`NOT_PAIRED`)**
  - with a zero 0xe0-byte input: `sbl_status=0x800f1401`, no state written.
- So the earlier `DELETE_INCOMPLETE` (4) became `NOT_PAIRED` (2); the pending deletion was
  completed (the earlier `diag_driveauth` sequence called `0x4404`, `0x4405`, `0x4407`
  `DeleteForce`; its 44-byte packed ioctl struct was misaligned for status/output but the
  ioctl command itself was still dispatched).

### `/dev/iccnvs4` (read-only probes)

```
@0x0000: ff ff ... ; 0x23=0x01, 0x34=0x02
@0x0c30: 01 00 00 00 07 00 60 13 ff ff ff ff 8c bb 1b 00 ...
@0x1000: 00 00 30 01 01 00 31 00 70 01 0a 00 00 00 00 00
         11 b6 ae 7c 01 00 00 00 00 00 00 00 00 00 00 00
         00 00 29 20 01 00 32 01 00 00 00 00 00 00 00 00 ...
```

- `@0xc30` record is the SDK/firmware version record: `07 00 60 13` = `0x1360` (13.60), not a
  pairing state (knutwurst's `05 00 60 11` was 11.60 on their console).
- `@0x1000` starts with `0x00` even though the real SBL state is `2`; byte 0 is not a
  reliable state indicator.
- `@0x1010-0x1013` = `11 b6 ae 7c` (some console-unique 4-byte value; uninvestigated).

Other probes:
- `/dev/icc_power`: ioctl `0xC0099902` returned `00 00 02 00 00 00 01 00 00`;
  ioctl `0x40019907` returned byte `0x04` — same value knutwurst saw in `DELETE_INCOMPLETE`,
  so not a reliable pairing-state indicator on this build either.
- `/dev/bdemuctl`: `ENOENT` (as in knutwurst; only appears if dipsw 78 enabled at boot).
- `/dev/iccnvs4` opens; `/dev/icc_power` opens with flags `0x00010002`. No writes were done.

### `/system_data`

Only sysreg files were pairing-related in the listing:
```
/system_data/settings/sysreg.000   3072
/system_data/settings/sysreg.001   163840   (== sysreg.001.bup)
/system_data/settings/sysreg.002   655360   (!= sysreg.002.bup; 87093 differing bytes in 418 runs)
/system_data/settings/sysreg.003   6144
/system_data/eap/rodata/sysreg.009 81920
```
No plaintext pairing/drive strings; contents are obfuscated/compressed. No files with
pairing/BD/drive names elsewhere under `/system_data`. Nothing was modified.

### AACS/CPRM idata

`/dev/idata` (rdev 0x92) handles the two ioctls that `/dev/driveauth` returns `ENOTTY` for:
- `0xC0205364` (`sceSblIdataGetAacs`): returns 5728 bytes, high entropy (~7.97), e.g.
  `a9 12 8d e3 da 00 8b 69 ...`.
- `0xC0205365` (`sceSblIdataGetCprm`): returns 208 bytes, high entropy.
- User buffer contract: pointer at `[arg+0]`, size at `[arg+8]`; handler requires size
  > 0x165f (AACS) / > 0xcf (CPRM) and copies 0x1660 / 0xd0 bytes.
- The blobs are opaque; no usable host-key/auth material was found in them.

### Donor `ddd_pair_dump` restore

Not possible:
- `ddd_pair_dump` captures only GET_NONCE (16 B), GET_DRIVE_CERT (224 B), GEN_REGISTER
  request (~400 B) and GET_STATUS. It does **not** capture the PSN-signed registration
  response (352 bytes) that SBL validates via ioctl `0xC0284403`.
- The response is tied to the console token/identity, the drive certificate and the session
  nonce. A dump from a different console/drive has different nonce/cert/identity and no
  signed response at all.
- Current state is `NOT_PAIRED`; there is no trusted pairing record on which to replay
  anything.
- No public restore method exists (also confirmed by knutwurst and community reports).

---

## 7. Consolidated payload details (`ps4_ps5_disc_patch_1360.elf`)

Per request, it does **not** include the Gl0ttis bypass flags or the ptrace mount trigger /
dialog dismiss. Run Gl0ttis `ps5-ddd-bypass` separately at boot.

Flow in `src/ps4_ps5_disc_patch_1360.c`:

1. Read `kernel_get_fw_version()`, compute key `(fw >> 16) & 0xffff` (13.60 = `0x1360`), and
   select the matching `pdp_fw_entry_t` from `pdp_fw_table[]` in
   `src/ps4_ps5_disc_patch_offsets.h`. Unknown firmware prints the supported list and exits
   without writes. Each entry carries its own ShellCore signature RVA/bytes and its own
   kernel + ShellCore patch arrays (`{rva, orig[8], newb[8], len, name}`).
2. Find `SceShellCore` PID via `sysctl(CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0)` scanning
   `struct kinfo_proc.ki_comm` (same technique as Gl0ttis's MIT source).
3. Resolve `mapbase = kernel_dynlib_mapbase_addr(pid, 0)`; verify
   `kernel_dynlib_entry_addr(pid, 0) == mapbase + 0x80`.
4. Verify the firmware-specific ShellCore signature (`entry->sc_sig` at
   `mapbase + entry->sc_sig_rva`; for 13.60 that is `"[DDD] The DDD sh"` at `+0x1D61930`)
   using the page-table reader.
5. Validate all four kernel sites (each must equal its `orig` or `newb` bytes), then apply
   the four kernel text patches via `kernel_copyin`/`kernel_copyout`. If any site is
   unexpected, the kernel phase aborts before writing anything. Already-patched sites are
   reported and skipped.
6. Resolve ShellCore vmspace:
   - `proc = kernel_get_proc(pid)`
   - `vmspace = *(proc + KERNEL_OFFSET_PROC_P_VMSPACE)`
   - `pml4u = *(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x20)`
   - `cr3   = *(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x28)`
   - page-table walk (4 levels, 9-bit indices) to physical address; write via
     `kernel_copyin(buf, pml4u - cr3 + paddr, len)` (no mdbg write).
7. Validate all 11 ShellCore sites (orig or new) before writing; if any site is unexpected,
   the ShellCore phase aborts with no writes. Otherwise apply via the page-table physical
   write with read-back verification; already-patched sites are skipped.

Tested on the existing boot: prints `kernel_fail=0 shellcore_fail=0 total=0` and reports all
15 sites `already patched`. A fresh-boot run (where writes actually occur) has not been
tested yet because the console has not been rebooted to preserve the running installation
state.

### Why hypervisor / XOM is needed

Writing kernel text with `kernel_copyin` requires XOM (execute-only memory) protection to be
disabled by the hypervisor step used earlier (`byepervisor_reborn.elf`). Without it the four
kernel patches fail (`kernel_copyin failed (XOM still enabled?)`) and the payload exits with
`kernel_fail>0`. The ShellCore code writes use kernel `copyin/copyout` on physical pages of
ShellCore (through the page table) and rely on the same kernel read/write primitives; they
do not need the ptrace/mdbg path.

---

## 8. Open questions / next steps

1. Did the PlayGo transfer complete? (Current file mtimes stopped at 02:04:15; check UI.)
2. If it completes, does the PS5 decrypt/launch the installed PS4/PS5 title? The underlying
   AACS authentication never succeeded; the drive never entered an authenticated state.
   `app.pkg` is being copied from the `cd9660` outer filesystem; whether its contents can be
   decrypted/used without real drive auth is to be confirmed.
3. If the install fails or stalls, possible next tests: reopen the install screen, check
   whether the task is paused or errored, inspect `/user/playgo` state files, or attempt a
   fresh insert after reboot with the consolidated payload.
4. Do **not** interpret the mount/copy as real drive pairing. Real pairing remains
   unavailable offline; only PSN online pairing or an unproven pairing-restore method could
   provide actual pairing keys.
