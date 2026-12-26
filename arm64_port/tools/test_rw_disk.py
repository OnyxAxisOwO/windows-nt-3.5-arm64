#!/usr/bin/env python3
"""
Cold-reboot persistent R/W FAT32 + VirtIO-blk + NtShutdownSystem test harness.
Builds a self-contained 128 MB test disk image in arm64_port/build/rw_test/,
runs Boot #1 (write/modify/rename/delete/mmap/NtShutdownSystem), then cold-boots
Boot #2 on the EXACT SAME disk image (testing BOTH highmem=on and highmem=off!)
and verifies 100% persistence across cold reboots!
"""
import os
import select
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath("windows_nt_3_5_source_code/NT-782")
PORT = os.path.abspath("arm64_port")
BUILD = os.path.join(PORT, "build")
OUT = os.path.join(BUILD, "rw_test")

CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLD   = "/opt/homebrew/opt/lld@22/bin/lld-link"
QRUN  = os.path.join(PORT, "tools/qrun")
QEMU_DATA = "/Applications/UTM.app/Contents/Resources/qemu"
EDK2_CODE = os.path.join(QEMU_DATA, "edk2-aarch64-code.fd")

COMMON_INC = [
    "-include", os.path.join(PORT, "gen/inc/arm64_compat.h"),
    "-I" + os.path.join(PORT, "gen/inc"),
    "-I" + os.path.join(ROOT, "PRIVATE/NTOS/INC"),
    "-I" + os.path.join(ROOT, "PRIVATE/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/OAK/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/SDK/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/SDK/INC/CRT"),
]

COMMON_DEFS = [
    "-D_ARM64_=1", "-D_M_ARM64=1", "-DNT_UP=1",
    "-DDEVL=1", "-DDBG=0", "-DCONDITION_HANDLING=1", "-DNT_INST=0",
    "-DWIN32=100", "-D_NT1X_=100", "-DWINNT=1",
]

def run(cmd, desc=""):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAIL [{desc}]: {r.stderr[:2000]}")
        sys.exit(1)

def build_test_image():
    os.makedirs(OUT, exist_ok=True)
    # Ensure NTDLL.lib & NTDLL.DLL exist (from legacy user build or build_nt35 --legacy)
    if not os.path.exists(os.path.join(BUILD, "NTDLL.lib")):
        run(["python3", os.path.join(PORT, "build_nt35.py"), "--legacy"], "build legacy NTDLL.lib")
    else:
        run(["python3", os.path.join(PORT, "build_nt35.py")], "ensure fresh BOOTAA64/HAL/NTOSKRNL")

    obj = os.path.join(OUT, "rw_disk_el0.obj")
    exe = os.path.join(OUT, "SMSS.EXE")
    run([
        CLANG, "--target=aarch64-windows-msvc", "-std=gnu99",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-mno-stack-arg-probe", "-fms-extensions", "-fms-compatibility",
        "-fcommon", "-O2", "-Wall", "-Wno-unused-function",
        "-Wno-unknown-pragmas", "-Wno-pragma-pack", "-Wno-nonportable-include-path",
        "-Wno-microsoft-anon-tag", "-Werror=implicit-function-declaration",
    ] + COMMON_DEFS + COMMON_INC + [
        "-x", "c", "-c", os.path.join(PORT, "tools/rw_disk_el0.c"), "-o", obj
    ], "cc rw_disk_el0.c")

    run([
        LLD, "/machine:arm64", "/subsystem:native", "/nodefaultlib",
        "/base:0x00400000", "/fixed:no", "/entry:NtProcessStartup",
        "/stack:0x40000,0x10000",
        f"/out:{exe}", obj, os.path.join(BUILD, "NTDLL.lib")
    ], "link rw SMSS.EXE")

    nls_dir = os.path.join(ROOT, "PRIVATE/WINDOWS/WINNLS/DATA")
    img = os.path.join(OUT, "rw_test.img")
    run([
        "python3", os.path.join(PORT, "tools/mkdisk.py"),
        img, "128",
        f"EFI/BOOT/BOOTAA64.EFI={BUILD}/BOOTAA64.EFI",
        f"NT/SYSTEM32/NTOSKRNL.EXE={BUILD}/NTOSKRNL.EXE",
        f"NT/SYSTEM32/HAL.DLL={BUILD}/HAL.DLL",
        f"NT/SYSTEM32/NTDLL.DLL={BUILD}/NTDLL.DLL",
        f"NT/SYSTEM32/SMSS.EXE={exe}",
        f"NT/SYSTEM32/C_1252.NLS={nls_dir}/C_1252.NLS",
        f"NT/SYSTEM32/C_437.NLS={nls_dir}/C_437.NLS",
        f"NT/SYSTEM32/L_INTL.NLS={nls_dir}/L_INTL.NLS",
        f"NT/SYSTEM32/CONFIG/SYSTEM={BUILD}/SYSTEM",
    ], "mkdisk 128MB rw_test.img")
    return img

def boot_once(img, machine, label, expect_marker):
    with tempfile.TemporaryDirectory() as td:
        code = os.path.join(td, "code.fd")
        vars_fd = os.path.join(td, "vars.fd")
        shutil.copy(EDK2_CODE, code)
        with open(vars_fd, "wb") as f:
            f.truncate(64 * 1024 * 1024)
        cmd = [
            QRUN, "-L", QEMU_DATA,
            "-M", machine, "-accel", "hvf", "-cpu", "host",
            "-smp", "1", "-m", "512",
            "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,file={vars_fd}",
            "-device", "virtio-ramfb",
            "-device", "virtio-keyboard-pci",
            "-device", "virtio-tablet-pci",
            "-drive", f"if=none,id=hd0,format=raw,file={img}",
            "-device", "virtio-blk-pci,drive=hd0",
            "-serial", "stdio", "-display", "none", "-monitor", "none",
        ]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = bytearray()
        t0 = time.time()
        while time.time() - t0 < 30:
            r, _, _ = select.select([p.stdout], [], [], 0.2)
            if r:
                chunk = os.read(p.stdout.fileno(), 4096)
                if chunk:
                    out.extend(chunk)
                else:
                    break
            if p.poll() is not None:
                rem = p.stdout.read()
                if rem: out.extend(rem)
                break
            if b"[ARM64 DbgBreakPoint" in out or b"BUGCHECK" in out:
                time.sleep(0.3)
                break
        if p.poll() is None:
            p.terminate()
            try: p.wait(timeout=3)
            except: p.kill()
        txt = out.decode("utf-8", errors="replace")
        print(f"\n================ {label} ({machine}) [rc={p.returncode}] ================")
        print(txt[-3000:])
        assert expect_marker in txt, f"FAILED {label}: missing '{expect_marker}'"
        assert p.returncode == 0, f"FAILED {label}: QEMU did not power off cleanly via NtShutdownSystem (rc={p.returncode})"

if __name__ == "__main__":
    img = build_test_image()
    boot_once(img, "virt,highmem=on",  "BOOT #1 (WRITE + SHUTDOWN)", "=== BOOT #1 SUMMARY: 8/8 PASSED ===")
    boot_once(img, "virt,highmem=on",  "BOOT #2 (COLD REBOOT READBACK highmem=on)", "=== BOOT #2 SUMMARY: 6/6 PASSED ===")
    boot_once(img, "virt,highmem=off", "BOOT #3 (COLD REBOOT READBACK highmem=off)", "=== BOOT #2 SUMMARY: 6/6 PASSED ===")
    print("\n=== ALL PERSISTENT R/W FAT32 + VIRTIO-BLK + SHUTDOWN TESTS PASSED (8/8 + 6/6 + 6/6)! ===")
