# PS4/PS5 Disc Patch for PS5 7.00–13.60 (13.60 tested)

Runtime in-memory patch that makes an **unpaired** detachable disc drive (DDD) accept a
**PS4 or PS5 game disc** far enough for the PS5 to mount it and start the official PlayGo
installer.

Put together on 2026-12-28 for a PS5 Slim/Pro on system software **13.60** with an
unpaired BD drive (no PSN drive registration).

**Firmware support 7.00–13.60** was added thanks to **SonicIso** (`soniciso1`,
[`fork-1360-offsets`](https://github.com/soniciso1/ps4-ps5-disc-patch/tree/fork-1360-offsets)),
who statically derived the offsets for 7.00–13.42. **PS5 13.20 support** was added by
**Gl0ttis** (PR #1) and tested by him on a PS5 Pro on 13.20. Only 13.60 (and 13.20 by
Gl0ttis) has been tested on a real console; the same ELF (`ps4_ps5_disc_patch.elf`)
automatically detects the firmware and uses the matching offsets row.

> **Current release: v1.2.0** — adds PS5 firmware **7.00–13.60** offsets thanks to
> **SonicIso**. Download `ps4_ps5_disc_patch.elf` from
> [Releases v1.2.0](https://github.com/dn3305/ps4-ps5-disc-patch/releases/tag/v1.2.0).

> **Credit if you copy or re-upload this repo:** If you copy, fork, modify, or re-upload
> this repository or a build made from it, give proper credit to **unofficial_rd**
> (https://github.com/dn3305) and link back to
> https://github.com/dn3305/ps4-ps5-disc-patch. Keep the `LICENSE` and `NOTICE` files intact
> (GPL-3.0-or-later).

## Highlights / known limitations

- ✅ **PS5 firmware 7.00–13.60 supported** — offsets for 7.00–13.42 statically derived and
  contributed by **SonicIso** (`soniciso1`). Works with **PS4 and PS5 game discs** on an
  unpaired DDD (13.60 console-tested; 13.20 tested by Gl0ttis; other rows statically derived
  and untested on hardware).
- ✅ Game **installation from disc works and completes** (100% verified with PS5 disc
  **FIFA 22 / PPSA03177**; PS4 Horizon Zero Dawn also mounts and installs).
- ❌ **Games install but do not launch out of the box** — after the full install, launching
  shows **"Can't connect to server to verify your license."** (before the install finished
  it showed **"Can't play or start this game."**). Even with **kstuff** and **ShadowMount**
  running it still blocks on license verification; with kstuff the launch may instead fail
  with a data/PFS error because the retail package still cannot be decrypted. This is
  **not** data corruption — solving license verification requires **ECHO and other scene
  developers to get involved; no public fix exists yet.**
- ⚠️ **Not tested on Blu-ray movie discs** — only PS4/PS5 game discs have been tested.
- ⚠️ **Requires the HV exploit** (e.g. Byepervisor-Reborn) so kernel text becomes writable.
- ⚠️ **Firmware coverage** — offsets are populated for **7.00–13.60** (7.01.01 shares the
  7.01 row, 8.20.02 shares the 8.20 row). Only **13.60** is console-tested here; the other
  rows (including 13.20, tested separately by Gl0ttis) are statically derived and need their
  own working exploit chain on that firmware.
- 📩 **Want another firmware added?** Send me that firmware's `SceShellCore.elf` and kernel
  data/text dump, and I will add its offsets and release an official ELF for each firmware
  added.

---

## Files in this folder

```
PS4-PS5-Disc-Patch-13.60/
├─ README.md                     <- this file
├─ TECHNICAL_DETAILS.md          <- full patch tables, offsets, byte diffs, analysis
├─ DISCOVERY_LOG.md              <- chronological record of what was tried and learned
├─ ps4_ps5_disc_patch.elf       <- consolidated payload (kernel + SceShellCore patches)
├─ Makefile                      <- Linux / GitHub Actions build
├─ .github/workflows/build.yml   <- GitHub Actions: builds ELF on push/PR/manual; release on v* tags
├─ src/
│  ├─ ps4_ps5_disc_patch.c      <- source of the consolidated payload
│  ├─ ps4_ps5_disc_patch_offsets.h   <- per-firmware offsets table (7.00–13.60; add new fw entries here)
│  └─ build_elf.ps1              <- build helper used on this PC
├─ diagnostics/                  <- supporting probe payload sources used during research
└─ logs/                         <- klog captures (23 Dec + 28 Dec runs; LAN IPs redacted)
```

## Requirements

1. **PS5 firmware 7.00–13.60** — 13.60 is console-tested; 13.20 was tested by Gl0ttis;
   other rows are statically derived and need a matching exploit chain on that firmware.
2. **Blu-Point jailbreak** active (elfldr listening on TCP 9021).
3. **Gl0ttis `ps5-ddd-bypass`** already applied for this boot (separate payload).
   It keeps the DDD powered, emulates the DDD pairing prompt, and unblocks mounting.
   Per request it is **not** included in `ps4_ps5_disc_patch.elf`.
4. **HV exploit / XOM disabled** — Byepervisor-Reborn must be loaded (with the Rest Mode →
   resume cycle) before this payload so kernel text is writable. Without it, the kernel
   patches fail with `kernel_copyin failed (XOM still enabled?)`.
   (Yes — this ELF needs the hypervisor step because it writes kernel text.)

The payload itself only alters RAM:
- 4 kernel-text patches (via `kernel_copyin`)
- 11 SceShellCore code patches (via direct page-table physical writes)

It does not write to disk, does not touch `/system_data`, ICC NVS, or the drive.
A reboot reverts every change.

## Firmware support and boot payload chain

### Offsets-table architecture (7.00–13.60 populated)

The payload is driven by a per-firmware table in
[`src/ps4_ps5_disc_patch_offsets.h`](src/ps4_ps5_disc_patch_offsets.h), similar to how
kstuff/relapse keep per-firmware offset tables. Flow:

1. Read `fw = kernel_get_fw_version()`, compute the key `(fw >> 16) & 0xffff`
   (e.g. `0x1360` for 13.60).
2. Find the matching `pdp_fw_entry_t` in `pdp_fw_table[]`. If missing, print the supported
   firmware keys and exit without writing anything.
3. Verify the firmware-specific SceShellCore signature (`sc_sig_rva` + 16 bytes).
4. Validate **all** kernel patch sites (expected original or already-patched bytes) before
   writing any: if any site is unexpected, abort the kernel phase with no writes.
5. Write the kernel patches, verifying read-back.
6. Validate **all** 11 SceShellCore patch sites the same way; abort that phase with no writes
   if any mismatch.
7. Write the SceShellCore patches via the page-table physical path, verifying read-back.

Each `pdp_fw_entry_t` stores:
- firmware key + display name
- SceShellCore signature RVA + 16-byte signature
- kernel patch list: `{rva, orig[8], newb[8], len, name}`
- SceShellCore patch list: same structure (RVAs from ShellCore mapbase)

**Populated firmwares:** 7.00, 7.01, 7.20, 7.40, 7.60, 7.61, 8.00, 8.20, 8.40, 8.60, 9.00,
9.20, 9.40, 9.60, 10.00, 10.01, 10.20, 10.40, 10.60, 11.00, 11.20, 11.40, 11.60, 12.00,
12.02, 12.20, 12.40, 12.60, 12.70, 13.00, 13.20, 13.40, 13.42 and 13.60. Only **13.60** is
tested on a real console here; 13.20 was tested by Gl0ttis; all other rows were derived
statically by **SonicIso** (`soniciso1`) from decrypted retail dumps (see below) and are
**untested on hardware**. To add firmware X:

- Get that firmware's `SceShellCore.elf` and a kernel text dump (or derive the kernel sites
  from another trusted source).
- Locate the equivalent 4 kernel sites and 11 ShellCore sites, record exact original bytes,
  and add `pdp_kpatches_X[]`, `pdp_spatches_X[]`, and a `pdp_fw_table[]` row (with that
  firmware's ShellCore signature RVA/bytes).
- That firmware also needs a working exploit + XOM-disable method in the boot chain, and
  Gl0ttis's `ps5-ddd-bypass` support for it (Gl0ttis covers 7.00–13.60).

How the 7.00–13.42 rows were derived (by **SonicIso**, see
[`fork-1360-offsets`](https://github.com/soniciso1/ps4-ps5-disc-patch/tree/fork-1360-offsets)):

- Inputs: decrypted retail PUP extracts (one folder per firmware) containing
  `system_b/vsh/SceShellCore.elf` and `decrypted_modules/x86_kernel.elf`.
- ShellCore: the `[DRIVEAUTH] disc key registration failure` string reference locates the
  `sceSblDriveAuthRegisterPs4Disc` wrapper; its two auth-phase functions give sites S1–S11
  (AACS CDB opcodes `a3`/`a4`, size checks `0xe2`/`0x42`, SCSI `0xE1`/`0xE0`, and the
  `movbe ax,[rdx]` reply-size check). Jump encodings differ per firmware (short `75 xx` vs
  rel32 `0f 85 xx xx xx xx`), so each row stores that firmware's exact bytes and length.
- Kernel: export-name strings `_sceSblDddSmGetPairingStatus` and
  `_sceSblDriveauthSmDriveData` locate their functions; K1 is the capability `call; test eax,eax; je`,
  K2 the `cmp reg,2; jne` state check, K3 the `lea [rbp-N]` reply pointer in
  `_sceSblDddSmGetPairingStatus` (patched to `N-4`), and K4 the `test eax,eax` after the
  SmDriveData call.
- 13.60's row is byte-for-byte identical to the hardware-tested row; 13.20 keeps Gl0ttis's
  tested row; the derived 13.40 ShellCore sites were checked against a 13.40
  `SceShellCore.elf` and match. Other firmwares still need their own dump checks and exploit
  chain. The derivation scripts and table data are in the `fork-1360-offsets` branch.

No fixed kernel "sanity bytes" are used any more; validation is per-site exact original
bytes (orig or new) + algorithm/ShellCore signature, which is what makes adding firmware
entries practical.

Per-boot chain used with this project:

1. **Blu-Point** (13.60 jailbreak) → **elfldr** listening on TCP 9021 (accepts
   `ncat ... 9021 < file.elf` and supplies the SDK `payload_args_t` / R/W pipes/sockets).
2. **Gl0ttis `ps5-ddd-bypass.elf`** — sets the ShellCore `.bss` flags, keeps the drive
   powered, handles the pairing prompt. Not included in `ps4_ps5_disc_patch.elf`.
3. Once logged in: **Byepervisor-Reborn** (`byepervisor_reborn.elf`) → enter **Rest Mode** →
   resume. This disables XOM so kernel text writes succeed.
4. After resume: **`ps4_ps5_disc_patch.elf`** — this payload: kernel + SceShellCore
   code patches.
5. Remove and reinsert the PS4/PS5 disc — it will mount and start copying/installing.

**Not required:** `ps5debug-NG` / ps5dbg. It was only used during development to inspect
memory and the live klog from the PC. The consolidated payload uses the SDK APIs,
`sysctl` and `kernel_dynlib_mapbase_addr`. (Older Gl0ttis experiments talked to
ps5debug-NG; the current Gl0ttis payload and this ELF do not.)

**Kernel base and addresses are automatic.** `KERNEL_ADDRESS_TEXT_BASE` is filled in by
the SDK runtime from the loader-provided `kdata_base_addr` plus the firmware offset; no
`/data/kernel_base.txt` or manual KASLR leak is needed. SceShellCore's PID and base are
found at runtime with `sysctl(CTL_KERN, KERN_PROC, KERN_PROC_PROC)` and
`kernel_dynlib_mapbase_addr(pid, 0)` (then verified against `entry == base + 0x80` and the
13.60 signature). On the test boot it printed `text_base=0xffffffff91150000`,
`SceShellCore pid=59 mapbase=0x3a974000`.

**Current status:** game installation from disc completes (verified 100% with PS5 disc
FIFA 22 / PPSA03177). Launching the installed game now stops at license verification with
**"Can't connect to server to verify your license"** — no data-corruption message. Real
game launch still needs license verification work, which would require **ECHO and other
scene developers to get involved; there is no public fix for this yet.** Fresh-boot
execution of the pre-fault fix was verified with the multi-firmware build.

## Quick steps (working flow)

Owner-verified order:

1. Boot / exploit with **Blu-Point** so the ELF loader is listening on port 9021.
2. Set up the **Gl0ttis boot patch** and send `ps5-ddd-bypass.elf`.
3. Once logged in, run **Byepervisor-Reborn** (`byepervisor_reborn.elf`).
4. Enter **Rest Mode**, then wake the console (wait for the "hypervisor is defeated"
   notification).
5. After coming out of Rest Mode, run **`ps4_ps5_disc_patch.elf`** (this payload).
6. **Remove and reinsert** the disc — it will mount and start copying/installing.

## Usage

After the above (Blu-Point, Gl0ttis `ps5-ddd-bypass`, Byepervisor-Reborn + Rest Mode
resume), send this payload:

```powershell
# from Windows PowerShell (replace <PS5_IP> with your console IP)
cmd /c "ncat <PS5_IP> 9021 < C:\path\to\PS4-PS5-Disc-Patch-13.60\ps4_ps5_disc_patch.elf"
```

(or `ncat <PS5_IP> 9021 < ps4_ps5_disc_patch.elf` from a normal shell).

Substitute `<PS5_IP>` with your PS5's IP address and `<path\to\...>` with the folder
where you put this project.

Expected output ends with:

```
=== ps4_ps5_disc_patch done: firmware=13.60 kernel_fail=0 shellcore_fail=0 total=0 ===
Ready. Insert/reinsert the PS4/PS5 disc to trigger AutoMounter.
```

Then insert (or eject and reinsert) the PS4 or PS5 game disc. AutoMounter should detect
the disc (`media type:PS4 BD-ROM` for PS4 discs; PS5 discs also work), register it, mount
`/mnt/disc`, and the PS5 UI should move to the install/copy progress screen.

The payload is idempotent: running it again just reports `already patched` for every site.
If it finds unexpected bytes at any site it prints `ERROR: unexpected bytes (no write)` and
leaves that site alone.

## PS5 notification

The payload sends a PS5 toast notification on completion using
`sceKernelSendNotificationRequest` (the same "Debug:" toast style as kstuff).

Success:

```
Debug:
Welcome To DDD PS4/PS5 Disc Patch
PlayStation 5 FW: 13.60 (Retail)
By unofficial_rd

DDD Patch for PS4/PS5 Disc: SUCCESS
Ready. Insert / reinsert the disc.
```

Failure:

```
Debug:
Welcome To DDD PS4/PS5 Disc Patch
PlayStation 5 FW: 13.60 (Retail)
By unofficial_rd

DDD Patch for PS4/PS5 Disc: FAILED
<reason>
```

Possible failure reasons: `Kernel text base is zero`, `Unsupported firmware (not in offsets
table)`, `SceShellCore not found`, `SceShellCore mapbase validation failed`, `SceShellCore
vmspace resolve failed`, `SceShellCore signature mismatch`, `Kernel patch failed
(XOM/hypervisor?)`, `SceShellCore patch failed`.

## What it does (summary)

### Kernel (`text_base + RVA`)

| RVA | Change | Purpose |
|---|---|---|
| `0x74de9f` | `0f 84 51 01 00 00` → `90`×6 | NOP driveauth_ioctl capability check (bit 62) |
| `0x74defe` | `0f 85 f8 00 00 00` → `90`×6 | NOP driveauth_ioctl DDD state check |
| `0x500764` | `4c 8d b5 58 ff ff ff` → `4c 8d b5 54 ff ff ff` | DDD `GetPairingStatus` copies status `0` (`PAIRED`) instead of real state |
| `0x74e53b` | `85 c0` (`test eax,eax`) → `31 c0` (`xor eax,eax`) | Force `_sceSblDriveauthSmDriveData` (service `0x80008000000006`) to be treated as success |

Validation (offsets-table build): every kernel and ShellCore site is checked against the
firmware entry's exact original/patched bytes before anything is written; any unexpected
site aborts that phase with no writes. ShellCore is additionally identified by the
firmware-specific 16-byte signature at `mapbase + sc_sig_rva` (13.60: `"[DDD] The DDD sh"` at
`+0x1D61930`). See "Offsets-table architecture" below.

### SceShellCore (RVAs, dynamic base via `kernel_dynlib_mapbase_addr`)

All 11 patches are in the game-disc driveauth chain (`0x17d9ab0` and `0x17da0a0`, the
`sceSblDriveAuthRegisterPs4Disc` path) and bypass the
SCSI error / response-size branches around the AACS-style `SEND KEY` / `REPORT KEY`
exchange and the `SmDriveData` calls. Full table with before/after bytes is in
[`TECHNICAL_DETAILS.md`](TECHNICAL_DETAILS.md).

### Not included (run separately at boot, as before)

Gl0ttis `ps5-ddd-bypass` 13.60 `.bss` flags:

| Flag | Offset from SceShellCore mapbase |
|---|---|
| `shutdown_skip` | `+0x20F411F` |
| `pairing_emu` | `+0x20F4120` |
| `cancel_skip` | `+0x20F4126` |
| `emu_chk` | `+0x20F412B` |
| `mount_unblock` | `+0x20A4494` |

13.60 ShellCore signature for detection: `"[DDD] The DDD sh"` at `+0x1D61930`.
On the test console the first, second, third and fifth flags were already `1`; `emu_chk`
was `0` (an older/newer Gl0ttis build variant). The consolidated payload does not touch them.

## Important caveats

- **Runtime only.** Reboot removes all patches and the Gl0ttis flags. After every reboot the
  boot flow must be repeated: Blu-Point → Gl0ttis bypass → Byepervisor-Reborn + Rest Mode →
  `ps4_ps5_disc_patch.elf` → remove/reinsert disc.
- **Real drive pairing is still absent.** The drive rejected the real AACS `SEND KEY`
  response with `ILLEGAL REQUEST asc:6f,0 (Copy protection key exchange failure -
  authentication failure)` and later `asc:6f,2 (key not established)`. The current DDD state
  is `2 = NOT_PAIRED`. The mount and installer progress happen because ShellCore's failure
  checks were bypassed, not because the drive authenticated cryptographically.
- **Installs complete; launching is blocked by license verification.** Installation from
  disc reaches 100% (verified with PS5 disc FIFA 22 / PPSA03177). On launch the console
  shows **"Can't connect to server to verify your license."** (before the full install it
  showed **"Can't play or start this game."**). Even with **kstuff** and **ShadowMount**
  running, license verification still blocks launch (with kstuff the failure may move to a
  data/PFS error because the retail package key is still missing). The installed data is
  not corrupted; license handling would need **ECHO and other scene developers to get
  involved — there is no public fix for this yet.**
- **Not tested on Blu-ray movie discs** — only PS4/PS5 game discs have been tested.
- **HV exploit required** — kernel text writes need XOM disabled via Byepervisor-Reborn
  (Rest Mode → resume) before this payload runs.
- **Other firmware versions: offsets populated, hardware-untested** — 7.00–13.42 rows are
  statically derived by **SonicIso** from decrypted retail dumps; each still needs its own
  working exploit chain and a test on that firmware before it can be considered working.
- **No real pairing keys were obtained.** `/system_data`, `/dev/iccnvs4`, `/dev/idata` and
  `/dev/ddd` were examined read-only; nothing there provided usable pairing material.

## Rebuild

On Linux (PS5 payload SDK installed/extracted):

```bash
PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk make
```

This produces `ps4_ps5_disc_patch.elf` in the repo root.

On Windows, from `src/` (pass `-SdkPath` / `-ClangDir`, or set `PS5_PAYLOAD_SDK` / `PS5_CLANG_DIR`):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build_elf.ps1 `
    -Source .\ps4_ps5_disc_patch.c -OutElf ..\ps4_ps5_disc_patch.elf
```

### GitHub Actions build (for your repo and contributors)

This folder already contains `Makefile` and `.github/workflows/build.yml`.

1. Create a GitHub repository and push the contents of this folder so `Makefile` and
   `.github/workflows/build.yml` are at the repository root.
2. Actions are enabled by default on public repos. Check
   **Settings → Actions → General** and leave **Allow all actions and reusable workflows**
   selected. No secrets are needed.
3. The workflow runs automatically on:
   - pushes to `main`
   - any pull request
   - manual **Run workflow** (`workflow_dispatch` in the Actions tab)
   - tags starting with `v` (e.g. `git tag v1.0 && git push origin v1.0`)
4. Every run installs LLVM 18, downloads the PS5 payload SDK v0.45, runs `make`, and
   uploads the ELF as artifact **`ps4_ps5_disc_patch`** (download from the run's
   **Artifacts** section). On `v*` tags it also attaches the ELF to a GitHub Release.
5. For contributors to add firmware offsets:
   - They fork the repo (or you add them as a collaborator and they push a branch).
   - They edit `src/ps4_ps5_disc_patch_offsets.h` (add `pdp_kpatches_XXXX[]`,
     `pdp_spatches_XXXX[]`, and a `pdp_fw_table[]` entry) and commit.
   - Their fork's Actions builds the ELF; if they open a PR to your repo, your repo's
     Actions run also builds it. For first-time fork PRs GitHub may require approval:
     **Actions tab → select the run → Approve and run**. You can configure this under
     **Settings → Actions → General → Fork pull request workflows**.
   - Once merged to `main`, the main branch run builds the updated ELF; tag a release
     when ready.

Adding a firmware entry still requires that firmware's `SceShellCore.elf` and kernel text
dump to derive and verify its offset row.

## License

This project is licensed under the **GNU General Public License v3.0 or later**
(`GPL-3.0-or-later`). See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

Copyright (C) 2026 **unofficial_rd** (https://github.com/dn3305)

If you fork, modify, redistribute, or ship binaries built from this project, you must keep
the copyright/license notices and credit the original author **unofficial_rd**
(https://github.com/dn3305) with a link back to this repository. Removing the credit or
relicensing/closing the code violates the license.

## Changelog

- **v1.2.0** — **Firmware 7.00–13.60 support added thanks to SonicIso** (`soniciso1`,
  `fork-1360-offsets`), who statically derived offsets for PS5 7.00–13.42. 13.60 stays the
  hardware-tested row; 13.20 keeps Gl0ttis's tested row; all other rows are statically
  derived and untested on hardware. Verified on 13.60 with a fresh boot (all 25 sites wrote,
  second run `already patched`). New release: **v1.2.0**.
- **v1.1.0** — Add PS5 **13.20** support (kernel + SceShellCore offsets) contributed by
  **Gl0ttis** (PR #1). One ELF now auto-selects the 13.60 or 13.20 offsets row based on the
  console firmware. Verified on 13.60 with a fresh-boot test. Renamed the build/source from
  `ps4_ps5_disc_patch_1360` to `ps4_ps5_disc_patch` since it is multi-firmware now.
- **v1.0.1** — Fix fresh-boot ShellCore patch failure: pre-fault demand-paged
  SceShellCore code pages via `kernel_proc_copyout` before the page-table write. Previously
  the first run after a fresh boot could report `read failed` on all 11 ShellCore sites
  until those pages had been touched (e.g. by ps5dbg reading the code).
- **v1.0.0** — Initial PS4/PS5 disc patch for 13.60 (per-firmware offsets table, PS5
  notification, GPL-3.0-or-later license).

## References / credits

- Gl0ttis, `ps5-ddd-bypass` (MIT) — DDD bypass flags, 13.60 offsets and detection
  signature: https://github.com/Gl0ttis/ps5-ddd-bypass
- Gl0ttis, PS5 **13.20** kernel + SceShellCore offsets — PR #1:
  https://github.com/dn3305/ps4-ps5-disc-patch/pull/1
- **SonicIso** (`soniciso1`), PS5 **7.00–13.42** statically derived kernel + SceShellCore
  offsets — `fork-1360-offsets`:
  https://github.com/soniciso1/ps4-ps5-disc-patch/tree/fork-1360-offsets
- earthonion, `ddd_pair_dump` — pairing handshake dump tool:
  https://git.etawen.dev/earthonion/ddd_pair_dump
- knutwurst, `ps5-ddd-research` — DDD state enum, `iccnvs4`, ICC power analysis:
  https://github.com/knutwurst/ps5-ddd-research
- bc160201983, `Troubleshoot-PS5-disc-drive-pairing` — pairing protocol notes:
  https://github.com/bc160201983/Troubleshoot-PS5-disc-drive-pairing
- alex-free, "PS5 Drive Pairing Explained":
  https://alex-free.github.io/ps5-disc-drive-pairing-explained/
- PSDevWiki PS5 Kernel Functions / IOCTL pages for driveauth/DDD names.

For research/interoperability on the owner's own console only. No Sony binaries are
included here. Runtime patches only; no persistent modification.
