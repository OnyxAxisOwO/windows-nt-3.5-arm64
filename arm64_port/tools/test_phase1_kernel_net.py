#!/usr/bin/env python3
"""
Phase 1 Automated Gate Verification Harness for Windows NT 3.5 ARM64 Chromium Bringup.

Compiles `phase1_smoke_win32.c` into `arm64_port/build/phase1_test/phase1_smoke_win32.exe`,
stages a self-contained test GPT+FAT32 image (including all built Win32/net/compat DLLs,
with the smoke app auto-launched via WINLOGON as PROGMAN.EXE), starts an in-process
`HostTestServer` on host `127.0.0.1:<ephemeral>` (reachable from QEMU SLIRP as `10.0.2.2`),
boots QEMU/HVF (`qrun`) with VirtIO-Net + VirtIO-RNG, and asserts:
  1. Zero crashes / BugChecks in serial output
  2. Clean guest poweroff (`NtShutdownSystem`, QEMU exit code 0)
  3. `[PHASE1] SUMMARY: N/N PASSED (0 FAILED)` (all 12 kernel + network tests green)
  4. `HostTestServer` verified real guest HTTP requests to `/ping` and `/bulk`
"""

import argparse
import os
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import test_ui

CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLD = "/opt/homebrew/opt/lld@22/bin/lld-link"


def resolve_workspace(ws_override: str = None) -> str:
    if ws_override:
        return os.path.abspath(ws_override)
    return test_ui.WORKSPACE


def compile_phase1_smoke(ws: str, out_dir: str) -> str:
    nt_root = os.path.join(ws, "windows_nt_3_5_source_code/NT-782")
    port = os.path.join(ws, "arm64_port")
    rt_dir = os.path.join(ws, "arm64_port/build/win32_runtime")
    os.makedirs(out_dir, exist_ok=True)

    inc = [
        "-include", os.path.join(port, "gen/inc/arm64_compat.h"),
        "-I" + os.path.join(port, "gen/inc"),
        "-I" + os.path.join(nt_root, "PRIVATE/NTOS/INC"),
        "-I" + os.path.join(nt_root, "PRIVATE/INC"),
        "-I" + os.path.join(nt_root, "PUBLIC/OAK/INC"),
        "-I" + os.path.join(nt_root, "PUBLIC/SDK/INC"),
        "-I" + os.path.join(nt_root, "PUBLIC/SDK/INC/CRT"),
    ]
    defs = [
        "-D_ARM64_=1", "-D_M_ARM64=1", "-DNT_UP=1", "-DDEVL=1", "-DDBG=0",
        "-DCONDITION_HANDLING=1", "-DNT_INST=0", "-DWIN32=100",
        "-D_NT1X_=100", "-DWINNT=1", "-DUNICODE=1", "-D_UNICODE=1",
    ]
    base_cc = [
        CLANG, "--target=aarch64-windows-msvc", "-std=gnu99",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-mno-stack-arg-probe", "-fms-extensions", "-fms-compatibility",
        "-funwind-tables", "-fasync-exceptions", "-fcommon", "-O2",
        "-Wall", "-Wno-unused-function", "-Wno-unknown-pragmas",
        "-Wno-pragma-pack", "-Wno-nonportable-include-path",
        "-Wno-microsoft-anon-tag", "-Werror=implicit-function-declaration",
    ]

    crt_obj = os.path.join(out_dir, "wincrt_winmain.obj")
    smoke_obj = os.path.join(out_dir, "phase1_smoke_win32.obj")
    exe_path = os.path.join(out_dir, "phase1_smoke_win32.exe")

    crt_src = os.path.join(port, "user_shell/wincrt_entry.c")
    smoke_src = os.path.join(SCRIPT_DIR, "phase1_smoke_win32.c")

    for desc, cmd in [
        ("cc wincrt_entry.c", base_cc + ["-DBUILD_WINMAIN_STARTUP=1"] + defs + inc + ["-x", "c", "-c", crt_src, "-o", crt_obj]),
        ("cc phase1_smoke_win32.c", base_cc + defs + inc + ["-x", "c", "-c", smoke_src, "-o", smoke_obj]),
    ]:
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print(f"FAIL [{desc}]:\n{r.stderr[:4000]}", file=sys.stderr)
            raise RuntimeError(f"Compilation failed: {desc}")

    k32_lib = os.path.join(rt_dir, "kernel32.lib")
    nt_lib = os.path.join(rt_dir, "ntdll.lib")
    for lib in (k32_lib, nt_lib):
        if not os.path.exists(lib):
            raise FileNotFoundError(f"Missing import lib {lib}; build win32_runtime first")

    link_cmd = [
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x80000,0x10000",
        f"/out:{exe_path}", crt_obj, smoke_obj, k32_lib, nt_lib,
    ]
    r = subprocess.run(link_cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAIL [link phase1_smoke_win32.exe]:\n{r.stderr[:4000]}", file=sys.stderr)
        raise RuntimeError("Link failed for phase1_smoke_win32.exe")

    print(f"Built {exe_path} ({os.path.getsize(exe_path):,} bytes)")
    return exe_path


def stage_test_disk(ws: str, out_dir: str, smoke_exe: str, host_port: int, disk_mb: int) -> str:
    build = os.path.join(ws, "arm64_port/build")
    port = os.path.join(ws, "arm64_port")
    nt_root = os.path.join(ws, "windows_nt_3_5_source_code/NT-782")
    nls_dir = os.path.join(nt_root, "PRIVATE/WINDOWS/WINNLS/DATA")
    fnt_dir = os.path.join(build, "win32_gdi/fonts")

    cfg_path = os.path.join(out_dir, "P1_CFG.TXT")
    with open(cfg_path, "w", encoding="ascii") as f:
        f.write(f"HOST_PORT={host_port}\n")

    entries = [
        f"EFI/BOOT/BOOTAA64.EFI={build}/BOOTAA64.EFI",
        f"NT/SYSTEM32/NTOSKRNL.EXE={build}/NTOSKRNL.EXE",
        f"NT/SYSTEM32/HAL.DLL={build}/HAL.DLL",
        f"NT/SYSTEM32/CONFIG/SYSTEM={build}/SYSTEM",
        f"TEMP/P1_CFG.TXT={cfg_path}",
    ]

    seen = {"NTOSKRNL.EXE", "HAL.DLL", "PROGMAN.EXE"}
    # Auto-launch phase1_smoke_win32.exe directly from WINLOGON as PROGMAN.EXE
    entries.append(f"NT/SYSTEM32/PROGMAN.EXE={smoke_exe}")

    for sub in ("win32_runtime", "win32_gdi", "win32_user", "win32_net", "win32_compat"):
        d = os.path.join(build, sub)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            up = fn.upper()
            p = os.path.join(d, fn)
            if os.path.isfile(p) and up.endswith((".DLL", ".EXE", ".DRV", ".CPL")) and up not in seen:
                seen.add(up)
                entries.append(f"NT/SYSTEM32/{up}={p}")

    for fn in ("C_1252.NLS", "C_437.NLS", "L_INTL.NLS", "UNICODE.NLS",
               "LOCALE.NLS", "CTYPE.NLS", "SORTKEY.NLS", "SORTTBLS.NLS"):
        p = os.path.join(nls_dir, fn)
        if os.path.isfile(p):
            entries.append(f"NT/SYSTEM32/{fn}={p}")

    if os.path.isdir(fnt_dir):
        for fn in sorted(os.listdir(fnt_dir)):
            if fn.upper().endswith((".FON", ".TTF")):
                entries.append(f"NT/SYSTEM32/{fn.upper()}={os.path.join(fnt_dir, fn)}")
        for fn in ("VGASYS.FON", "VGAFIX.FON", "VGAOEM.FON", "SSERIFE.FON"):
            p = os.path.join(fnt_dir, fn)
            if os.path.isfile(p):
                entries.append(f"NT/SYSTEM/{fn}={p}")

    img_path = os.path.join(out_dir, "phase1_test.img")
    mkdisk = os.path.join(port, "tools/mkdisk.py")
    r = subprocess.run(["python3", mkdisk, img_path, str(disk_mb)] + entries, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAIL [mkdisk]:\n{r.stdout}\n{r.stderr}", file=sys.stderr)
        raise RuntimeError("mkdisk failed")
    print(r.stdout.strip())
    return img_path


def run_phase1_boot(img_path: str, mem_mb: int, timeout: float, pcap_path: str = None, serial_log: str = None) -> tuple:
    if not os.path.exists(test_ui.QRUN):
        raise FileNotFoundError(f"qrun not found: {test_ui.QRUN}")

    with tempfile.TemporaryDirectory(prefix="nt35_phase1_") as td:
        pflash0 = os.path.join(td, "edk2-code.fd")
        pflash1 = os.path.join(td, "edk2-vars.fd")
        shutil.copy2(test_ui.EDK2_CODE, pflash0)
        shutil.copy2(test_ui.EDK2_VARS, pflash1)

        cmd = [
            test_ui.QRUN,
            "-L", test_ui.QEMU_DATA_DIR,
            "-M", "virt,highmem=on",
            "-accel", "hvf",
            "-cpu", "host",
            "-smp", "1",
            "-m", str(mem_mb),
            "-drive", f"if=pflash,format=raw,readonly=on,file={pflash0}",
            "-drive", f"if=pflash,format=qcow2,file={pflash1}",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0",
            "-device", "virtio-ramfb",
            "-drive", f"file={img_path},if=none,id=hd0,format=raw",
            "-device", "virtio-blk-pci,drive=hd0",
            "-device", "virtio-rng-pci",
            "-device", "virtio-keyboard-pci",
            "-device", "virtio-tablet-pci",
            "-serial", "stdio",
            "-display", "none",
            "-monitor", "none",
            "-no-reboot",
        ]
        if pcap_path:
            os.makedirs(os.path.dirname(os.path.abspath(pcap_path)), exist_ok=True)
            cmd += ["-object", f"filter-dump,id=f0,netdev=net0,file={pcap_path}"]

        print(f"Booting Phase 1 Gate VM (mem={mem_mb}MB, net=user/virtio-net-pci, rng=virtio-rng-pci)...")
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = bytearray()
        t0 = time.time()
        while time.time() - t0 < timeout:
            r, _, _ = select.select([proc.stdout], [], [], 0.2)
            if r:
                chunk = os.read(proc.stdout.fileno(), 8192)
                if chunk:
                    out.extend(chunk)
                    sys.stdout.write(chunk.decode("utf-8", errors="replace"))
                    sys.stdout.flush()
                else:
                    break
            if proc.poll() is not None:
                rem = proc.stdout.read()
                if rem:
                    out.extend(rem)
                    sys.stdout.write(rem.decode("utf-8", errors="replace"))
                    sys.stdout.flush()
                break
            if b"BUGCHECK" in out or b"KeBugCheck" in out:
                time.sleep(0.5)
                break

        if proc.poll() is None:
            print(f"\nTIMEOUT: Phase 1 VM did not shut down within {timeout}s!", file=sys.stderr)
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

        txt = out.decode("utf-8", errors="replace")
        if serial_log:
            os.makedirs(os.path.dirname(os.path.abspath(serial_log)), exist_ok=True)
            with open(serial_log, "w", encoding="utf-8") as sf:
                sf.write(txt)
        return proc.returncode, txt


def main():
    ap = argparse.ArgumentParser(description="Phase 1 Gate: Kernel Primitives + VirtIO-Net + TCP/IP + TLS 1.3")
    ap.add_argument("--workspace", default=None, help="Override workspace root directory")
    ap.add_argument("--out-dir", default=None, help="Output dir for test artifacts (default: <ws>/arm64_port/build/phase1_test)")
    ap.add_argument("--compile-only", action="store_true", help="Only compile phase1_smoke_win32.exe")
    ap.add_argument("--mem", type=int, default=2048, help="Guest RAM in MB (default 2048)")
    ap.add_argument("--disk-mb", type=int, default=256, help="Test disk image size in MB (default 256)")
    ap.add_argument("--timeout", type=float, default=60.0, help="Boot + test execution timeout in seconds")
    ap.add_argument("--pcap", default=None, help="Save guest network capture to .pcap file")
    ap.add_argument("--serial-log", default=None, help="Save full serial output to file")
    args = ap.parse_args()

    ws = resolve_workspace(args.workspace)
    out_dir = args.out_dir or os.path.join(ws, "arm64_port/build/phase1_test")

    smoke_exe = compile_phase1_smoke(ws, out_dir)
    if args.compile_only:
        print("=== Phase 1 compile-only PASS ===")
        return 0

    with test_ui.HostTestServer(host="127.0.0.1", port=0) as srv:
        print(f"HostTestServer listening on 127.0.0.1:{srv.port} (guest URL: {srv.guest_url()})")
        img_path = stage_test_disk(ws, out_dir, smoke_exe, srv.port, args.disk_mb)
        rc, serial_txt = run_phase1_boot(img_path, args.mem, args.timeout, args.pcap, args.serial_log)

        m = re.search(r"\[PHASE1\] SUMMARY: (\d+)/(\d+) PASSED \((\d+) FAILED\)", serial_txt)
        crash_re = re.compile(r"BUGCHECK|KeBugCheck|STOP:|FATAL:|PANIC", re.IGNORECASE)
        has_crash = bool(crash_re.search(serial_txt))
        saw_ping = any(r["path"] == "/ping" for r in srv.requests)
        saw_bulk = any(r["path"] == "/bulk" for r in srv.requests)

        print("\n=== Phase 1 Gate Verdict ===")
        print(f"  QEMU exit code      : {rc} (expected 0 via NtShutdownSystem)")
        print(f"  Crash/BugCheck seen : {has_crash}")
        print(f"  Host server /ping   : {saw_ping}")
        print(f"  Host server /bulk   : {saw_bulk}")
        if m:
            passed, total, failed = int(m.group(1)), int(m.group(2)), int(m.group(3))
            print(f"  Guest test summary  : {passed}/{total} PASSED ({failed} FAILED)")
            ok = (rc == 0) and (not has_crash) and (failed == 0) and (passed == total) and (total >= 12) and saw_ping and saw_bulk
        else:
            print("  Guest test summary  : MISSING ([PHASE1] SUMMARY not found)")
            ok = False

        print(f"=== PHASE 1 GATE: {'PASS' if ok else 'FAIL'} ===")
        return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
