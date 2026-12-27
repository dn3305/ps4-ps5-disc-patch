# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 unofficial_rd (https://github.com/dn3305)
#
# Build a PS5 payload ELF for this project using local LLVM + PS5 payload SDK.
#
# Usage (from this src folder):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\build_elf.ps1 `
#       -Source .\ps4_ps5_disc_patch_1360.c -OutElf ..\ps4_ps5_disc_patch_1360.elf
#
# Local tool paths can be passed as -SdkPath / -ClangDir or via the
# PS5_PAYLOAD_SDK / PS5_CLANG_DIR environment variables.
#
# On Windows, clang's default sysroot breaks if its installed directory contains a space
# (e.g. "C:\Program Files\LLVM"). A directory junction such as C:\llvm -> C:\Program Files\LLVM
# avoids that; the script auto-detects C:\llvm\bin\clang.exe when present.
#
param(
    [Parameter(Mandatory=$true)][string]$Source,
    [Parameter(Mandatory=$true)][string]$OutElf,
    [string]$SdkPath = $(if ($env:PS5_PAYLOAD_SDK) { $env:PS5_PAYLOAD_SDK } else { "C:\ps5-payload-sdk\ps5-payload-sdk" }),
    [string]$ClangDir = $(if ($env:PS5_CLANG_DIR) { $env:PS5_CLANG_DIR } elseif (Test-Path "C:\llvm\bin\clang.exe") { "C:\llvm\bin" } else { "C:\Program Files\LLVM\bin" })
)
$ErrorActionPreference = "Stop"
$sdk = $SdkPath
if (-not (Test-Path "$ClangDir\clang.exe")) {
    throw "clang.exe not found in $ClangDir (pass -ClangDir or set PS5_CLANG_DIR)"
}
$env:PATH = "$ClangDir;$sdk\win;" + $env:PATH

# Resolve the output path relative to the current directory (not the output directory).
if (-not [System.IO.Path]::IsPathRooted($OutElf)) {
    $OutElf = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $OutElf))
}
$outDir = Split-Path -Parent $OutElf
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir | Out-Null }
$name = [System.IO.Path]::GetFileNameWithoutExtension($OutElf)
$obj = Join-Path $outDir "$name.o"

# Note: no -g here; debug info would embed local build paths in the ELF.
& "$ClangDir\clang.exe" -target x86_64-sie-ps5 -fvisibility-nodllstorageclass=default `
    -isysroot $sdk -isystem "$sdk\target\include" `
    -fno-stack-protector -fno-plt -femulated-tls -Wall `
    -c $Source -o $obj
if ($LASTEXITCODE -ne 0) { throw "compile failed ($LASTEXITCODE)" }

$args2 = @(
 "-m","elf_x86_64_fbsd","--sysroot=$sdk","-pie","--eh-frame-hdr","--hash-style=sysv","--build-id=uuid",
 "--unresolved-symbols=report-all","-z","now","-z","start-stop-visibility=hidden","-z","rodynamic",
 "-z","common-page-size=0x4000","-z","max-page-size=0x4000",
 "-z","dead-reloc-in-nonalloc=.debug_*=0xffffffffffffffff",
 "-z","dead-reloc-in-nonalloc=.debug_ranges=0xfffffffffffffffe",
 "-z","dead-reloc-in-nonalloc=.debug_loc=0xfffffffffffffffe",
 "--default-script","main.script","-o",$OutElf,"--lto=full",
 "-plugin-opt=-emit-jump-table-sizes-section","-plugin-opt=mcpu=znver2",
 "-L$sdk\target\lib","-L$sdk\target\user\homebrew\lib","-L.",
 "-l:crt1.o","-l:crti.o","-l:crtbegin.o","-lc","-lkernel_web",
 $obj,"-lSceLibcInternal","-lSceNet",
 "-lc_stub_weak","-lkernel_stub_weak","-l:crtend.o","-l:crtn.o"
)
Push-Location "$sdk\target\lib"
try {
    & "$sdk\win\prospero-lld.exe" @args2
    $rc = $LASTEXITCODE
} finally {
    Pop-Location
}
if ($rc -ne 0) { throw "link failed ($rc)" }
Write-Output "BUILT: $OutElf ($((Get-Item $OutElf).Length) bytes)"
