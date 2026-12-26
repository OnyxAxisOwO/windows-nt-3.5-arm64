#!/usr/bin/env python3
"""
Phase 2 Automated Gate Verification Harness: Win32 Compat DLLs + Skia/GDI 32bpp DIBSection + Input/Fonts.

Steps:
  1. Static PE32+ closure & base-overlap audit across win32_runtime, win32_gdi,
     win32_user, win32_net, and win32_compat (+ optional --extra-pe targets).
  2. Compiles `phase2_win32_gui.c` into `arm64_port/build/phase2_test/phase2_win32_gui.exe`.
  3. Stages an isolated test disk image (`phase2_test.img`) auto-launching the
     GUI gate app via WINLOGON.
  4. Runs live QEMU/HVF via `test_ui.run_vm_test()` with multi-step script:
     - Waits for `[PHASE2] WINDOW_READY`
     - Captures `phase2_initial.png` and verifies rich 24-bit gradient (>100 unique colors)
       + Red/Green/Blue calibration probes on the 32bpp top-down CreateDIBSection
     - Injects QMP mouse wheel scroll (`clicks=-3`), waits for `[PHASE2] EVENT_WHEEL`,
       captures `phase2_after_wheel.png`, asserts visible pixel diff
     - Injects QMP left click, waits for `[PHASE2] EVENT_CLICK`,
       captures `phase2_after_click.png`, asserts visible pixel diff
     - Injects HMP keyboard typing `"NT35"`, waits for `[PHASE2] EVENT_KEY`,
       captures `phase2_after_key.png`, asserts visible pixel diff
  5. Verifies `[PHASE2] COMPAT SUMMARY: 7/7 PASSED (0 FAILED)` and 0 crashes.
"""

import argparse
import os
import re
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import test_ui

CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLD = "/opt/homebrew/opt/lld@22/bin/lld-link"


def compile_phase2_gui(ws: str, out_dir: str) -> str:
    nt_root = os.path.join(ws, "windows_nt_3_5_source_code/NT-782")
    port = os.path.join(ws, "arm64_port")
    rt_dir = os.path.join(ws, "arm64_port/build/win32_runtime")
    gdi_dir = os.path.join(ws, "arm64_port/build/win32_gdi")
    usr_dir = os.path.join(ws, "arm64_port/build/win32_user")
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
        "-funwind-tables", "-fcommon", "-O2",
        "-Wall", "-Wno-unused-function", "-Wno-unknown-pragmas",
        "-Wno-pragma-pack", "-Wno-nonportable-include-path",
        "-Wno-microsoft-anon-tag", "-Werror=implicit-function-declaration",
    ]

    crt_obj = os.path.join(out_dir, "wincrt_winmain.obj")
    gui_obj = os.path.join(out_dir, "phase2_win32_gui.obj")
    exe_path = os.path.join(out_dir, "phase2_win32_gui.exe")

    crt_src = os.path.join(port, "user_shell/wincrt_entry.c")
    gui_src = os.path.join(SCRIPT_DIR, "phase2_win32_gui.c")

    for desc, cmd in [
        ("cc wincrt_entry.c", base_cc + ["-DBUILD_WINMAIN_STARTUP=1"] + defs + inc + ["-x", "c", "-c", crt_src, "-o", crt_obj]),
        ("cc phase2_win32_gui.c", base_cc + defs + inc + ["-x", "c", "-c", gui_src, "-o", gui_obj]),
    ]:
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print(f"FAIL [{desc}]:\n{r.stderr[:4000]}", file=sys.stderr)
            raise RuntimeError(f"Compilation failed: {desc}")

    libs = [
        os.path.join(usr_dir, "user32.lib"),
        os.path.join(gdi_dir, "gdi32.lib"),
        os.path.join(rt_dir, "kernel32.lib"),
        os.path.join(rt_dir, "ntdll.lib"),
    ]
    for lib in libs:
        if not os.path.exists(lib):
            raise FileNotFoundError(f"Missing import lib {lib}")

    link_cmd = [
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x80000,0x10000",
        f"/out:{exe_path}", crt_obj, gui_obj,
    ] + libs
    r = subprocess.run(link_cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAIL [link phase2_win32_gui.exe]:\n{r.stderr[:4000]}", file=sys.stderr)
        raise RuntimeError("Link failed for phase2_win32_gui.exe")

    print(f"Built {exe_path} ({os.path.getsize(exe_path):,} bytes)")
    return exe_path


def stage_phase2_disk(ws: str, out_dir: str, gui_exe: str, disk_mb: int) -> str:
    build = os.path.join(ws, "arm64_port/build")
    port = os.path.join(ws, "arm64_port")
    nt_root = os.path.join(ws, "windows_nt_3_5_source_code/NT-782")
    nls_dir = os.path.join(nt_root, "PRIVATE/WINDOWS/WINNLS/DATA")
    fnt_dir = os.path.join(build, "win32_gdi/fonts")

    entries = [
        f"EFI/BOOT/BOOTAA64.EFI={build}/BOOTAA64.EFI",
        f"NT/SYSTEM32/NTOSKRNL.EXE={build}/NTOSKRNL.EXE",
        f"NT/SYSTEM32/HAL.DLL={build}/HAL.DLL",
        f"NT/SYSTEM32/CONFIG/SYSTEM={build}/SYSTEM",
        f"NT/SYSTEM32/PROGMAN.EXE={gui_exe}",
    ]
    seen = {"NTOSKRNL.EXE", "HAL.DLL", "PROGMAN.EXE"}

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

    img_path = os.path.join(out_dir, "phase2_test.img")
    mkdisk = os.path.join(port, "tools/mkdisk.py")
    r = subprocess.run(["python3", mkdisk, img_path, str(disk_mb)] + entries, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAIL [mkdisk]:\n{r.stdout}\n{r.stderr}", file=sys.stderr)
        raise RuntimeError("mkdisk failed")
    print(r.stdout.strip())
    return img_path


def main():
    ap = argparse.ArgumentParser(description="Phase 2 Gate: Win32 Compat DLLs + 32bpp DIBSection + Input/Fonts")
    ap.add_argument("--workspace", default=None, help="Override workspace root directory")
    ap.add_argument("--out-dir", default=None, help="Output directory for build/test artifacts")
    ap.add_argument("--artifacts-dir", default=None, help="Directory for output PNG screenshots & serial log")
    ap.add_argument("--compile-only", action="store_true", help="Only compile phase2_win32_gui.exe")
    ap.add_argument("--skip-pe-audit", action="store_true", help="Skip static PE32+ closure audit")
    ap.add_argument("--extra-pe", action="append", help="Extra PE32+ binaries to audit (repeatable)")
    ap.add_argument("--mem", type=int, default=1024, help="Guest RAM in MB (default 1024)")
    ap.add_argument("--disk-mb", type=int, default=256, help="Test disk image size in MB (default 256)")
    ap.add_argument("--timeout", type=float, default=30.0, help="Boot timeout in seconds")
    args = ap.parse_args()

    ws = os.path.abspath(args.workspace) if args.workspace else test_ui.WORKSPACE
    out_dir = args.out_dir or os.path.join(ws, "arm64_port/build/phase2_test")
    art_dir = args.artifacts_dir or out_dir
    os.makedirs(art_dir, exist_ok=True)

    pe_ok = True
    if not args.skip_pe_audit:
        pe_ok = test_ui.audit_pe_closure(extra_pes=args.extra_pe, workspace=ws)

    gui_exe = compile_phase2_gui(ws, out_dir)
    if args.compile_only:
        print(f"=== Phase 2 compile-only {'PASS' if pe_ok else 'FAIL'} ===")
        return 0 if pe_ok else 1

    img_path = stage_phase2_disk(ws, out_dir, gui_exe, args.disk_mb)

    png_init = os.path.join(art_dir, "phase2_initial.png")
    png_wheel = os.path.join(art_dir, "phase2_after_wheel.png")
    png_click = os.path.join(art_dir, "phase2_after_click.png")
    png_key = os.path.join(art_dir, "phase2_after_key.png")
    serial_log = os.path.join(art_dir, "phase2_serial.log")

    # Window is WS_POPUP|WS_BORDER at (48, 48), client origin ~(49, 49).
    # Calibration boxes in client coords:
    #   Red:   (40..180, 40..140)  -> screen center (159, 139)
    #   Green: (210..350, 40..140) -> screen center (329, 139)
    #   Blue:  (380..520, 40..140) -> screen center (499, 139)
    steps = [
        {"op": "screenshot", "tag": "initial", "path": png_init},
        {
            "op": "assert_viewport",
            "frame": "initial",
            "rect": [49, 49, 969, 689],
            "min_colors": 100,
            "probes": [
                {"label": "red_box",   "x": 159, "y": 139, "radius": 3, "r": [210, 255], "g": [0, 50],   "b": [0, 50]},
                {"label": "green_box", "x": 329, "y": 139, "radius": 3, "r": [0, 50],   "g": [195, 255], "b": [0, 60]},
                {"label": "blue_box",  "x": 499, "y": 139, "radius": 3, "r": [0, 55],   "g": [40, 95],   "b": [210, 255]},
            ],
        },
        {"op": "click", "x": 500, "y": 400, "settle": 0.6},
        {"op": "wait_serial", "pattern": r"\[PHASE2\] EVENT_CLICK", "timeout": 5.0, "from_start": True},
        {"op": "screenshot", "tag": "after_click", "path": png_click, "diff_from": "initial", "require_diff": True},
        {"op": "wheel", "x": 500, "y": 400, "clicks": -3, "settle": 0.6},
        {"op": "wait_serial", "pattern": r"\[PHASE2\] EVENT_WHEEL", "timeout": 5.0, "from_start": True},
        {"op": "screenshot", "tag": "after_wheel", "path": png_wheel, "diff_from": "after_click", "require_diff": True},
        {"op": "type", "text": "NT35", "delay": 0.1, "settle": 0.8},
        {"op": "wait_serial", "pattern": r"\[PHASE2\] EVENT_KEY", "timeout": 5.0, "from_start": True},
        {"op": "screenshot", "tag": "after_key", "path": png_key, "diff_from": "after_wheel", "require_diff": True},
    ]

    ui_parser = test_ui.build_arg_parser()
    ui_args = ui_parser.parse_args([
        "--image", img_path,
        "--mem", str(args.mem),
        "--wait-serial", r"\[PHASE2\] WINDOW_READY",
        "--timeout", str(args.timeout),
        "--settle", "0.8",
        "--serial-log", serial_log,
    ])
    ui_args.script_steps = steps

    vm_rc = test_ui.run_vm_test(ui_args)

    serial_txt = open(serial_log, "r", encoding="utf-8", errors="replace").read() if os.path.exists(serial_log) else ""
    m = re.search(r"\[PHASE2\] COMPAT SUMMARY: (\d+)/(\d+) PASSED \((\d+) FAILED\)", serial_txt)
    compat_ok = False
    if m:
        p_cnt, t_cnt, f_cnt = int(m.group(1)), int(m.group(2)), int(m.group(3))
        compat_ok = (f_cnt == 0 and p_cnt == t_cnt and t_cnt >= 7)
        print(f"Phase 2 Compat Summary: {p_cnt}/{t_cnt} PASSED ({f_cnt} FAILED)")
    else:
        print("Phase 2 Compat Summary: MISSING")

    if os.path.exists(png_key):
        print(f"Screenshot: {os.path.abspath(png_key)} | Phase 2 32bpp DIBSection + Alpha + TrueType + Click/Wheel/Key Verification")

    ok = pe_ok and (vm_rc == 0) and compat_ok
    print(f"=== PHASE 2 GATE: {'PASS' if ok else 'FAIL'} ===")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
