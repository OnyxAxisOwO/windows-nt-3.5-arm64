#!/usr/bin/env python3
"""
Self-contained build & live QEMU/HVF smoke test harness for @drivers deliverables.
Outputs strictly into arm64_port/build/drivers_test/ without touching arm64_port/build_nt35.py
or arm64_port/build/nt35-arm64.img.
"""
import concurrent.futures
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.abspath("windows_nt_3_5_source_code/NT-782")
PORT = os.path.abspath("arm64_port")
OUT  = os.path.join(PORT, "build/drivers_test")

CLANG   = "/opt/homebrew/opt/llvm/bin/clang"
LLD     = "/opt/homebrew/opt/lld@22/bin/lld-link"
LLVMLIB = "/opt/homebrew/opt/llvm/bin/llvm-lib"
QEMU_DATA = "/Applications/UTM.app/Contents/Resources/qemu"
QRUN    = os.path.join(PORT, "tools/qrun")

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
    "-D_ARM64_=1", "-D_M_ARM64=1", "-D_NTSYSTEM_=1", "-DNT_UP=1",
    "-DDEVL=1", "-DDBG=0", "-DCONDITION_HANDLING=1", "-DNT_INST=0",
    "-DWIN32=100", "-D_NT1X_=100", "-DWINNT=1",
]

CC_FLAGS = [
    CLANG, "--target=aarch64-windows-msvc",
    "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
    "-mno-stack-arg-probe", "-fms-extensions", "-fms-compatibility",
    "-funwind-tables", "-fcommon", "-O2", "-Wno-everything", "-ferror-limit=5",
]

PORT_WARN_FLAGS = [
    "-Wall", "-Wno-unused-function", "-Wno-unknown-pragmas", "-Wno-pragma-pack",
    "-Wno-nonportable-include-path", "-Wno-microsoft-anon-tag",
    "-Werror=implicit-function-declaration",
]

def run(cmd, desc=""):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAILED [{desc}]: {' '.join(cmd[:6])}")
        if r.stdout: print(r.stdout[:2000])
        if r.stderr: print(r.stderr[:4000])
        return False
    return True

def get_ntos_sources(comp):
    p = os.path.join(ROOT, "PRIVATE/NTOS", comp, "UP/SOURCES")
    if not os.path.exists(p): return []
    srcs = []
    in_src = False
    with open(p, errors="ignore") as f:
        for line in f:
            s = line.strip()
            if s.startswith("SOURCES=") or s.startswith("SOURCES ="):
                in_src = True
                s = s.split("=", 1)[1].strip()
            if in_src:
                cont = s.endswith("\\")
                s = s.rstrip("\\").strip()
                if s:
                    for item in s.split():
                        if item.lower().endswith(".c"):
                            full = os.path.normpath(os.path.join(os.path.dirname(p), item.replace("\\", "/")))
                            srcs.append(full)
                if not cont: in_src = False
    return srcs

def compile_jobs(jobs):
    def do_one(j):
        src, obj, extra, is_asm = j
        os.makedirs(os.path.dirname(obj), exist_ok=True)
        if is_asm:
            cmd = [CLANG, "--target=aarch64-windows-msvc", "-c", src, "-o", obj]
        else:
            opt = ["-O0"] if os.path.basename(src).lower() == "rtlexec.c" else ["-O2"]
            base_flags = [f for f in CC_FLAGS if f != "-O2"]
            if any(w in extra for w in PORT_WARN_FLAGS):
                base_flags = [f for f in base_flags if f != "-Wno-everything"]
            cmd = base_flags + opt + extra + ["-x", "c", "-c", src, "-o", obj]
        r = subprocess.run(cmd, capture_output=True, text=True)
        return src, r.returncode, r.stderr

    failed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for src, rc, err in ex.map(do_one, jobs):
            if rc != 0:
                failed += 1
                print(f"CC FAIL: {os.path.relpath(src)}\n{err[:1600]}")
            elif err.strip():
                print(f"CC WARN: {os.path.relpath(src)}\n{err[:800]}")
    return failed == 0

def build_all():
    os.makedirs(OUT, exist_ok=True)

    # 1. BOOTAA64.EFI
    boot_extra = ["-std=gnu99", f"-I{PORT}/boot"] + PORT_WARN_FLAGS + COMMON_DEFS + COMMON_INC
    assert compile_jobs([
        (f"{PORT}/boot/bootaa64.c", f"{OUT}/boot/bootaa64.obj", boot_extra, False),
        (f"{PORT}/boot/trampoline.S", f"{OUT}/boot/trampoline.obj", [], True),
    ])
    assert run([
        LLD, "/machine:arm64", "/subsystem:efi_application", "/nodefaultlib",
        "/entry:EfiMain", f"/out:{OUT}/BOOTAA64.EFI",
        f"{OUT}/boot/bootaa64.obj", f"{OUT}/boot/trampoline.obj"
    ], "link BOOTAA64.EFI")
    print(f"Built {OUT}/BOOTAA64.EFI ({os.path.getsize(OUT + '/BOOTAA64.EFI')} B)")

    # 2. HAL.DLL + libs
    os.makedirs(f"{OUT}/hal", exist_ok=True)
    os.makedirs(f"{OUT}/ntos", exist_ok=True)
    assert run([LLVMLIB, "/machine:arm64",
                f"/def:{ROOT}/PRIVATE/NTOS/NTHALS/HALARM64/halarm64.def",
                f"/out:{OUT}/hal/hal.lib"], "hal.lib")
    assert run([LLVMLIB, "/machine:arm64",
                f"/def:{PORT}/gen/ntoskrnl_arm64.def",
                f"/out:{OUT}/ntos/ntoskrnl.lib"], "ntoskrnl.lib")

    hal_defs = [d for d in COMMON_DEFS if d != "-D_NTSYSTEM_=1"] + ["-D_NTHAL_=1"]
    hal_extra = ["-std=gnu99", f"-I{ROOT}/PRIVATE/NTOS/NTHALS/HALARM64"] + PORT_WARN_FLAGS + hal_defs + COMMON_INC
    assert compile_jobs([(f"{ROOT}/PRIVATE/NTOS/NTHALS/HALARM64/halarm64.c", f"{OUT}/hal/halarm64.obj", hal_extra, False)])
    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/dll", "/nodefaultlib",
        "/base:0x80010000", "/fixed:no", "/entry:HalDllEntry",
        f"/def:{ROOT}/PRIVATE/NTOS/NTHALS/HALARM64/halarm64.def",
        f"/out:{OUT}/HAL.DLL",
        f"{OUT}/hal/halarm64.obj", f"{OUT}/ntos/ntoskrnl.lib"
    ], "link HAL.DLL")
    print(f"Built {OUT}/HAL.DLL ({os.path.getsize(OUT + '/HAL.DLL')} B)")

    # 3. NTOSKRNL.EXE (all 15 NT-782 subsystems + ARM64 arch + video_fb.c + virtio_input.c)
    ntos_comps = ["INIT", "KE", "EX", "RTL", "OB", "PS", "SE", "IO", "CONFIG", "CACHE", "LPC", "DBGK", "FSRTL", "RAW", "VDM"]
    jobs = []
    objs = []
    # Always force recompile of arm64_c + LPC + IO + EX; reuse rest
    for comp in ntos_comps:
        extra = ["-std=gnu89", f"-I{ROOT}/PRIVATE/NTOS/{comp}"] + COMMON_DEFS + COMMON_INC
        if comp in ("PS", "KD"):
            extra.append(f"-I{ROOT}/PRIVATE/NTOS/KE")
        for src in get_ntos_sources(comp):
            obj = os.path.join(OUT, "ntos", f"{comp}_{os.path.basename(src)}.obj")
            orig_obj = os.path.join(PORT, "build/ntos", f"{comp}_{os.path.basename(src)}.obj")
            if comp in ("LPC", "IO", "EX") or not os.path.exists(orig_obj):
                jobs.append((src, obj, extra, False))
                objs.append(obj)
            else:
                objs.append(orig_obj)

    arm64_c = [
        (f"{ROOT}/PRIVATE/NTOS/KE/ARM64/ke_arm64.c", [f"-I{ROOT}/PRIVATE/NTOS/KE"]),
        (f"{ROOT}/PRIVATE/NTOS/KE/ARM64/systable_arm64.c", []),
        (f"{ROOT}/PRIVATE/NTOS/EX/ARM64/ex_arm64.c", [f"-I{ROOT}/PRIVATE/NTOS/EX"]),
        (f"{ROOT}/PRIVATE/NTOS/MM/ARM64/mm_arm64.c", [f"-I{ROOT}/PRIVATE/NTOS/MM"]),
        (f"{ROOT}/PRIVATE/NTOS/PS/ARM64/ps_arm64.c", [f"-I{ROOT}/PRIVATE/NTOS/PS", f"-I{ROOT}/PRIVATE/NTOS/KE"]),
        (f"{ROOT}/PRIVATE/NTOS/RTL/ARM64/rtl_arm64.c", [f"-I{ROOT}/PRIVATE/NTOS/RTL"]),
        (f"{ROOT}/PRIVATE/NTOS/KD/ARM64/kd_arm64.c", [f"-I{ROOT}/PRIVATE/NTOS/KD", f"-I{ROOT}/PRIVATE/NTOS/KD/ARM64", f"-I{ROOT}/PRIVATE/NTOS/KE"]),
        (f"{ROOT}/PRIVATE/NTOS/LPC/ARM64/lpc_arm64.c", [f"-I{ROOT}/PRIVATE/NTOS/LPC"]),
        (f"{ROOT}/PRIVATE/NTOS/CONFIG/ARM64/cm_arm64.c", [f"-I{ROOT}/PRIVATE/NTOS/CONFIG"]),
        (f"{PORT}/kernel/arm64_crt.c", []),
        (f"{PORT}/kernel/virtio_blk.c", [f"-I{PORT}/kernel"]),
        (f"{PORT}/kernel/fat32_fs.c", [f"-I{PORT}/kernel"]),
        (f"{PORT}/kernel/bootvol_fs.c", [f"-I{PORT}/kernel"]),
        (f"{PORT}/kernel/video_fb.c", []),
        (f"{PORT}/kernel/virtio_input.c", [f"-I{PORT}/kernel"]),
    ]
    for src, inc_extra in arm64_c:
        extra = ["-std=gnu99"] + inc_extra + PORT_WARN_FLAGS + COMMON_DEFS + COMMON_INC
        obj = os.path.join(OUT, "ntos", "arm64_" + os.path.basename(src) + ".obj")
        jobs.append((src, obj, extra, False))
        objs.append(obj)

    for src in [
        f"{ROOT}/PRIVATE/NTOS/KE/ARM64/start.S",
        f"{ROOT}/PRIVATE/NTOS/KE/ARM64/trap.S",
        f"{ROOT}/PRIVATE/NTOS/KE/ARM64/ctxsw.S",
    ]:
        obj = os.path.join(OUT, "ntos", "arm64_" + os.path.basename(src) + ".obj")
        jobs.append((src, obj, [], True))
        objs.append(obj)

    assert compile_jobs(jobs)
    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/nodefaultlib",
        "/errorlimit:0", "/base:0x80100000", "/fixed:no", "/entry:KiSystemStartup",
        f"/def:{PORT}/gen/ntoskrnl_arm64.def",
        f"/out:{OUT}/NTOSKRNL.EXE",
        f"{PORT}/gen/res/ntoskrnl_msg.res",
        f"{OUT}/hal/hal.lib",
    ] + objs, "link NTOSKRNL.EXE")
    print(f"Built {OUT}/NTOSKRNL.EXE ({os.path.getsize(OUT + '/NTOSKRNL.EXE')} B)")

    # 4. NTDLL.DLL + Smoke SMSS.EXE + CHILD.EXE
    os.makedirs(f"{OUT}/user", exist_ok=True)
    ntdll_def = f"{OUT}/user/ntdll.def"
    with open(ntdll_def, "w") as f:
        f.write("LIBRARY NTDLL.DLL\nEXPORTS\n")
        f.write("    LdrInitializeThunk\n")
        f.write("    KiUserApcDispatcher\n")
        f.write("    KiUserExceptionDispatcher\n")
        f.write("    NtCurrentTeb\n")
        with open(os.path.join(PORT, "gen/src/ntdll_syscalls.def")) as sf:
            f.write(sf.read())

    ntdll_extra = ["-std=gnu99"] + PORT_WARN_FLAGS + COMMON_DEFS + COMMON_INC
    u_defs = [d for d in COMMON_DEFS if d != "-D_NTSYSTEM_=1"]
    u_extra = ["-std=gnu99"] + PORT_WARN_FLAGS + u_defs + COMMON_INC
    assert compile_jobs([
        (f"{PORT}/user/ntdll_arm64.c", f"{OUT}/user/ntdll_arm64.obj", ntdll_extra, False),
        (f"{PORT}/gen/src/usrstubs_arm64.S", f"{OUT}/user/usrstubs_arm64.obj", [], True),
        (f"{PORT}/tools/drivers_smoke_el0.c", f"{OUT}/user/smoke.obj", u_extra, False),
        (f"{PORT}/tools/drivers_child_el0.c", f"{OUT}/user/child.obj", u_extra, False),
    ])
    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/dll", "/nodefaultlib",
        "/base:0x77F00000", "/fixed:no", "/entry:NtDllEntry",
        f"/def:{ntdll_def}", f"/out:{OUT}/NTDLL.DLL",
        f"{OUT}/user/ntdll_arm64.obj", f"{OUT}/user/usrstubs_arm64.obj"
    ], "link NTDLL.DLL")
    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/nodefaultlib",
        "/base:0x00400000", "/fixed:no", "/entry:NtProcessStartup",
        "/stack:0x40000,0x10000", f"/out:{OUT}/SMSS.EXE",
        f"{OUT}/user/smoke.obj", f"{OUT}/NTDLL.lib"
    ], "link smoke SMSS.EXE")
    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/nodefaultlib",
        "/base:0x00500000", "/fixed:no", "/entry:NtProcessStartup",
        "/stack:0x40000,0x10000", f"/out:{OUT}/CHILD.EXE",
        f"{OUT}/user/child.obj", f"{OUT}/NTDLL.lib"
    ], "link CHILD.EXE")

    # 5. Build SYSTEM hive + test disk image
    assert run(["python3", f"{PORT}/tools/gen_hive.py", f"{OUT}/SYSTEM"], "gen SYSTEM hive")
    nls_dir = os.path.join(ROOT, "PRIVATE/WINDOWS/WINNLS/DATA")
    assert run([
        "python3", f"{PORT}/tools/mkdisk.py",
        f"{OUT}/drivers_test.img", "64",
        f"EFI/BOOT/BOOTAA64.EFI={OUT}/BOOTAA64.EFI",
        f"NT/SYSTEM32/NTOSKRNL.EXE={OUT}/NTOSKRNL.EXE",
        f"NT/SYSTEM32/HAL.DLL={OUT}/HAL.DLL",
        f"NT/SYSTEM32/NTDLL.DLL={OUT}/NTDLL.DLL",
        f"NT/SYSTEM32/SMSS.EXE={OUT}/SMSS.EXE",
        f"NT/SYSTEM32/CHILD.EXE={OUT}/CHILD.EXE",
        f"NT/SYSTEM32/C_1252.NLS={nls_dir}/C_1252.NLS",
        f"NT/SYSTEM32/C_437.NLS={nls_dir}/C_437.NLS",
        f"NT/SYSTEM32/L_INTL.NLS={nls_dir}/L_INTL.NLS",
        f"NT/SYSTEM32/CONFIG/SYSTEM={OUT}/SYSTEM",
    ], "mkdisk drivers_test.img")

def qmp_cmd(sock, obj):
    try:
        sock.sendall((json.dumps(obj) + "\n").encode())
        time.sleep(0.05)
        return sock.recv(4096).decode("utf-8", "ignore")
    except (socket.timeout, BrokenPipeError, ConnectionResetError):
        return ""

def run_live_test():
    tmp = tempfile.mkdtemp(prefix="nt35_drv_")
    try:
        pflash0 = os.path.join(tmp, "code.fd")
        pflash1 = os.path.join(tmp, "vars.fd")
        qmp_sock_path = os.path.join(tmp, "qmp.sock")
        shutil.copy2(os.path.join(QEMU_DATA, "edk2-aarch64-code.fd"), pflash0)
        with open(pflash1, "wb") as f:
            f.truncate(64 * 1024 * 1024)
        cmd = [
            QRUN,
            "-L", QEMU_DATA,
            "-machine", "virt,highmem=on",
            "-accel", "hvf",
            "-cpu", "host",
            "-m", "512",
            "-drive", f"if=pflash,format=raw,unit=0,file={pflash0},readonly=on",
            "-drive", f"if=pflash,format=raw,unit=1,file={pflash1}",
            "-drive", f"if=virtio,format=raw,file={OUT}/drivers_test.img",
            "-device", "virtio-ramfb",
            "-device", "virtio-keyboard-pci",
            "-device", "virtio-tablet-pci",
            "-display", "none",
            "-serial", "stdio",
            "-qmp", f"unix:{qmp_sock_path},server=on,wait=off",
            "-no-reboot",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        lines = []
        ready_ev = threading.Event()

        def reader():
            for line in proc.stdout:
                sys.stdout.write(line)
                sys.stdout.flush()
                lines.append(line)
                if "[READY_FOR_VIRTIO_INPUT]" in line:
                    ready_ev.set()

        t = threading.Thread(target=reader, daemon=True)
        t.start()

        if ready_ev.wait(timeout=25):
            time.sleep(0.3)
            # Connect to QMP and inject REAL VirtIO keyboard ('a') + tablet abs move & left click!
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(1.0)
            s.connect(qmp_sock_path)
            s.recv(4096) # greeting
            print("QMP cap:", qmp_cmd(s, {"execute": "qmp_capabilities"}).strip())
            # Send key 'a' press + release
            print("QMP key:", qmp_cmd(s, {
                "execute": "input-send-event",
                "arguments": {"events": [
                    {"type": "key", "data": {"down": True, "key": {"type": "qcode", "data": "a"}}},
                    {"type": "key", "data": {"down": False, "key": {"type": "qcode", "data": "a"}}},
                ]}
            }).strip())
            time.sleep(0.2)
            # Send tablet absolute move (x=16384, y=16384) + left button down/up
            print("QMP abs:", qmp_cmd(s, {
                "execute": "input-send-event",
                "arguments": {"events": [
                    {"type": "abs", "data": {"axis": "x", "value": 16384}},
                    {"type": "abs", "data": {"axis": "y", "value": 16384}},
                    {"type": "btn", "data": {"down": True, "button": "left"}},
                ]}
            }).strip())
            time.sleep(0.1)
            print("QMP up:", qmp_cmd(s, {
                "execute": "input-send-event",
                "arguments": {"events": [
                    {"type": "btn", "data": {"down": False, "button": "left"}},
                ]}
            }).strip())
            s.close()
        else:
            print("TIMEOUT waiting for [READY_FOR_VIRTIO_INPUT]!")

        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        t.join(timeout=2)
        err = proc.stderr.read()
        if err:
            print("QEMU STDERR:", err[:800])

        full = "".join(lines)
        ok = "DRIVERS SMOKE SUMMARY: 7/7 PASSED" in full
        print("\n=== LIVE TEST RESULT:", "ALL 7/7 PASSED!" if ok else "FAILED!", "===")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    build_all()
    if "--build-only" not in sys.argv:
        sys.exit(0 if run_live_test() else 1)
