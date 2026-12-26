#!/usr/bin/env python3
"""
Master build script for Windows NT 3.5 (Build 782) ARM64 Port.
Builds:
  1. BOOTAA64.EFI  (ARM64 UEFI NT 3.5 OS Loader)
  2. HAL.DLL       (ARM64 QEMU virt / UTM Hardware Abstraction Layer)
  3. NTOSKRNL.EXE  (Real NT-782 Windows NT 3.5 Kernel compiled to ARM64 + embedded BUGCODES.MC .rsrc)
  4. NTDLL.DLL     (ARM64 EL0 Native NT System Call & RTL Library)
  5. SMSS.EXE      (ARM64 EL0 Native NT 3.5 Session Manager & Interactive Shell)
  6. SYSTEM        (NT 3.5 Registry SYSTEM Hive)
  7. nt35-arm64.img (Bootable GPT+FAT32 Disk Image)
"""
import concurrent.futures
import os
import subprocess
import sys

ROOT = os.path.abspath("windows_nt_3_5_source_code/NT-782")
PORT = os.path.abspath("arm64_port")
BUILD = os.path.join(PORT, "build")

CLANG   = "/opt/homebrew/opt/llvm/bin/clang"
LLD     = "/opt/homebrew/opt/lld@22/bin/lld-link"
LLVMLIB = "/opt/homebrew/opt/llvm/bin/llvm-lib"
LLVMRC  = "/opt/homebrew/opt/llvm/bin/llvm-rc"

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

FORCE_CLEAN = ("--clean" in sys.argv)

def newest_header_mtime():
    dirs = [
        os.path.join(PORT, "gen/inc"),
        os.path.join(PORT, "boot"),
        os.path.join(PORT, "kernel"),
        os.path.join(ROOT, "PUBLIC/SDK/INC"),
        os.path.join(ROOT, "PRIVATE/NTOS/INC"),
        os.path.join(ROOT, "PRIVATE/NTOS/MM/ARM64"),
        os.path.join(ROOT, "PRIVATE/NTOS/KD/ARM64"),
        os.path.join(ROOT, "PRIVATE/NTOS/NTHALS/HALARM64"),
    ]
    newest = os.path.getmtime(__file__)
    for d in dirs:
        if not os.path.isdir(d): continue
        for fn in os.listdir(d):
            if fn.lower().endswith(".h"):
                mt = os.path.getmtime(os.path.join(d, fn))
                if mt > newest: newest = mt
    return newest

MAX_HDR_MTIME = newest_header_mtime()

def run(cmd, desc=""):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAILED [{desc}]: {' '.join(cmd[:6])} ...")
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
        req_mtime = max(os.path.getmtime(src), MAX_HDR_MTIME)
        if not FORCE_CLEAN and os.path.exists(obj) and os.path.getmtime(obj) >= req_mtime:
            return src, 0, ""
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
                print(f"CC FAIL: {os.path.relpath(src)}\n{err[:1200]}")
            elif err.strip():
                print(f"CC WARN: {os.path.relpath(src)}\n{err[:800]}")
    return failed == 0

def build_boot():
    os.makedirs(os.path.join(BUILD, "boot"), exist_ok=True)
    extra = ["-std=gnu99", f"-I{PORT}/boot"] + PORT_WARN_FLAGS + COMMON_DEFS + COMMON_INC
    jobs = [
        (f"{PORT}/boot/bootaa64.c", f"{BUILD}/boot/bootaa64.obj", extra, False),
        (f"{PORT}/boot/trampoline.S", f"{BUILD}/boot/trampoline.obj", [], True),
    ]
    assert compile_jobs(jobs)
    assert run([
        LLD, "/machine:arm64", "/subsystem:efi_application", "/nodefaultlib",
        "/entry:EfiMain", f"/out:{BUILD}/BOOTAA64.EFI",
        f"{BUILD}/boot/bootaa64.obj", f"{BUILD}/boot/trampoline.obj"
    ], "link BOOTAA64.EFI")
    print(f"Built BOOTAA64.EFI ({os.path.getsize(BUILD + '/BOOTAA64.EFI')} bytes)")

def build_kernel_and_hal():
    os.makedirs(os.path.join(BUILD, "ntos"), exist_ok=True)
    os.makedirs(os.path.join(BUILD, "hal"), exist_ok=True)

    assert run([LLVMLIB, "/machine:arm64",
                f"/def:{ROOT}/PRIVATE/NTOS/NTHALS/HALARM64/halarm64.def",
                f"/out:{BUILD}/hal/hal.lib"], "hal.lib")
    assert run([LLVMLIB, "/machine:arm64",
                f"/def:{PORT}/gen/ntoskrnl_arm64.def",
                f"/out:{BUILD}/ntos/ntoskrnl.lib"], "ntoskrnl.lib")

    # HAL.DLL
    hal_obj = os.path.join(BUILD, "hal/halarm64.obj")
    hal_defs = [d for d in COMMON_DEFS if d != "-D_NTSYSTEM_=1"] + ["-D_NTHAL_=1"]
    hal_extra = ["-std=gnu99", f"-I{ROOT}/PRIVATE/NTOS/NTHALS/HALARM64"] + PORT_WARN_FLAGS + hal_defs + COMMON_INC
    assert compile_jobs([(os.path.join(ROOT, "PRIVATE/NTOS/NTHALS/HALARM64/halarm64.c"), hal_obj, hal_extra, False)])
    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/dll", "/nodefaultlib",
        "/base:0x80010000", "/fixed:no", "/entry:HalDllEntry",
        f"/def:{ROOT}/PRIVATE/NTOS/NTHALS/HALARM64/halarm64.def",
        f"/out:{BUILD}/HAL.DLL",
        hal_obj, os.path.join(BUILD, "ntos/ntoskrnl.lib")
    ], "link HAL.DLL")
    print(f"Built HAL.DLL ({os.path.getsize(BUILD + '/HAL.DLL')} bytes)")

    # NTOSKRNL.EXE (all 15 real NT 3.5 subsystems + ARM64 arch modules)
    ntos_comps = ["INIT", "KE", "EX", "RTL", "OB", "PS", "SE", "IO", "CONFIG", "CACHE", "LPC", "DBGK", "FSRTL", "RAW", "VDM"]
    jobs = []
    objs = []
    for comp in ntos_comps:
        extra = ["-std=gnu89", f"-I{ROOT}/PRIVATE/NTOS/{comp}"] + COMMON_DEFS + COMMON_INC
        if comp in ("PS", "KD"):
            extra.append(f"-I{ROOT}/PRIVATE/NTOS/KE")
        for src in get_ntos_sources(comp):
            obj = os.path.join(BUILD, "ntos", f"{comp}_{os.path.basename(src)}.obj")
            jobs.append((src, obj, extra, False))
            objs.append(obj)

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
        (f"{PORT}/kernel/virtio_bus.c", [f"-I{PORT}/kernel"]),
        (f"{PORT}/kernel/virtio_rng.c", [f"-I{PORT}/kernel"]),
        (f"{PORT}/kernel/virtio_net.c", [f"-I{PORT}/kernel"]),
        (f"{PORT}/kernel/npfs_lite.c", [f"-I{PORT}/kernel"]),
        (f"{PORT}/kernel/lwip/port/sys_arch.c", [f"-I{PORT}/kernel"]),
        (f"{PORT}/kernel/arm64_net_drv.c", [
            f"-I{PORT}/kernel",
            f"-I{PORT}/kernel/lwip/port",
            f"-I{PORT}/kernel/lwip/src/include",
        ]),
    ]
    for src, inc_extra in arm64_c:
        extra = ["-std=gnu99"] + inc_extra + PORT_WARN_FLAGS + COMMON_DEFS + COMMON_INC
        obj = os.path.join(BUILD, "ntos", "arm64_" + os.path.basename(src) + ".obj")
        jobs.append((src, obj, extra, False))
        objs.append(obj)

    # Embedded BSD lwIP 2.2.1 freestanding core/ipv4/ethernet C sources
    lwip_root = f"{PORT}/kernel/lwip"
    lwip_inc = [
        "-std=gnu99",
        f"-I{lwip_root}/port",
        f"-I{lwip_root}/src/include",
        f"-I{ROOT}/PUBLIC/SDK/INC/CRT",
        "-include", os.path.join(PORT, "gen/inc/arm64_compat.h"),
    ]
    lwip_srcs = [
        "src/core/def.c", "src/core/dns.c", "src/core/inet_chksum.c",
        "src/core/init.c", "src/core/ip.c", "src/core/mem.c", "src/core/memp.c",
        "src/core/netif.c", "src/core/pbuf.c", "src/core/raw.c", "src/core/stats.c",
        "src/core/sys.c", "src/core/tcp.c", "src/core/tcp_in.c", "src/core/tcp_out.c",
        "src/core/timeouts.c", "src/core/udp.c",
        "src/core/ipv4/acd.c", "src/core/ipv4/dhcp.c", "src/core/ipv4/etharp.c",
        "src/core/ipv4/icmp.c", "src/core/ipv4/ip4.c", "src/core/ipv4/ip4_addr.c",
        "src/core/ipv4/ip4_frag.c",
        "src/netif/ethernet.c",
    ]
    for rel in lwip_srcs:
        src = os.path.join(lwip_root, rel)
        obj = os.path.join(BUILD, "ntos", "lwip_" + rel.replace("/", "_") + ".obj")
        jobs.append((src, obj, lwip_inc, False))
        objs.append(obj)

    for src in [
        f"{ROOT}/PRIVATE/NTOS/KE/ARM64/start.S",
        f"{ROOT}/PRIVATE/NTOS/KE/ARM64/trap.S",
        f"{ROOT}/PRIVATE/NTOS/KE/ARM64/ctxsw.S",
    ]:
        obj = os.path.join(BUILD, "ntos", "arm64_" + os.path.basename(src) + ".obj")
        jobs.append((src, obj, [], True))
        objs.append(obj)

    assert compile_jobs(jobs)
    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/nodefaultlib",
        "/errorlimit:0", "/base:0x80100000", "/fixed:no", "/entry:KiSystemStartup",
        f"/def:{PORT}/gen/ntoskrnl_arm64.def",
        f"/out:{BUILD}/NTOSKRNL.EXE",
        f"{PORT}/gen/res/ntoskrnl_msg.res",
        os.path.join(BUILD, "hal/hal.lib"),
    ] + objs, "link NTOSKRNL.EXE")
    print(f"Built NTOSKRNL.EXE ({os.path.getsize(BUILD + '/NTOSKRNL.EXE')} bytes)")

def build_user():
    os.makedirs(os.path.join(BUILD, "user"), exist_ok=True)
    # Build ntdll_arm64.def combining Ldr/KiUser/NtCurrentTeb exports + all 187 generated Nt*/Zw* syscalls
    ntdll_def = os.path.join(BUILD, "user/ntdll.def")
    with open(ntdll_def, "w") as f:
        f.write("LIBRARY NTDLL.DLL\nEXPORTS\n")
        f.write("    LdrInitializeThunk\n")
        f.write("    KiUserApcDispatcher\n")
        f.write("    KiUserExceptionDispatcher\n")
        f.write("    NtCurrentTeb\n")
        with open(os.path.join(PORT, "gen/src/ntdll_syscalls.def")) as sf:
            f.write(sf.read())

    ntdll_extra = ["-std=gnu99"] + PORT_WARN_FLAGS + COMMON_DEFS + COMMON_INC
    smss_defs = [d for d in COMMON_DEFS if d != "-D_NTSYSTEM_=1"]
    smss_extra = ["-std=gnu99"] + PORT_WARN_FLAGS + smss_defs + COMMON_INC
    jobs = [
        (f"{PORT}/user/ntdll_arm64.c", f"{BUILD}/user/ntdll_arm64.obj", ntdll_extra, False),
        (f"{PORT}/gen/src/usrstubs_arm64.S", f"{BUILD}/user/usrstubs_arm64.obj", [], True),
        (f"{PORT}/user/smss_arm64.c", f"{BUILD}/user/smss_arm64.obj", smss_extra, False),
    ]
    assert compile_jobs(jobs)

    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/dll", "/nodefaultlib",
        "/base:0x77F00000", "/fixed:no", "/entry:NtDllEntry",
        f"/def:{ntdll_def}", f"/out:{BUILD}/NTDLL.DLL",
        f"{BUILD}/user/ntdll_arm64.obj", f"{BUILD}/user/usrstubs_arm64.obj"
    ], "link NTDLL.DLL")
    print(f"Built NTDLL.DLL ({os.path.getsize(BUILD + '/NTDLL.DLL')} bytes)")

    # Link SMSS.EXE dynamically against NTDLL.lib (real PE32+ IAT imports, no static syscall stubs!)
    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/nodefaultlib",
        "/base:0x00400000", "/fixed:no", "/entry:NtProcessStartup",
        "/stack:0x40000,0x10000",
        f"/out:{BUILD}/SMSS.EXE",
        f"{BUILD}/user/smss_arm64.obj", f"{BUILD}/NTDLL.lib"
    ], "link SMSS.EXE")
    print(f"Built SMSS.EXE ({os.path.getsize(BUILD + '/SMSS.EXE')} bytes)")

DEFAULT_CHROME_DIR   = "/Volumes/ZHITAI/Project/chromium_nt35/dist_chrome"
DEFAULT_CHROMIUM_DIR = "/Volumes/ZHITAI/Project/chromium_nt35/dist"
DEFAULT_FONTS_DIR    = "/Volumes/ZHITAI/Project/chromium_nt35/dist_fonts"

def collect_browser_entries(src_dir, dst_prefix, required_exe):
    exe_path = os.path.join(src_dir, required_exe)
    if not os.path.isfile(exe_path):
        return []
    allow_ext = (".exe", ".dll", ".dat", ".pak", ".bin", ".json", ".crt", ".pem", ".html", ".ico", ".manifest")
    staged = []
    for root, dirs, files in os.walk(src_dir):
        rel_root = os.path.relpath(root, src_dir)
        in_asset_subdir = False
        if rel_root != ".":
            top = rel_root.split(os.sep)[0].lower()
            if top not in ("locales", "resources", "fonts", "meipreload"):
                dirs[:] = []
                continue
            in_asset_subdir = True
        for fn in sorted(files):
            low = fn.lower()
            if low.endswith(".pdb") or low == ".ds_store":
                continue
            if in_asset_subdir or low.endswith(allow_ext):
                full = os.path.join(root, fn)
                rel = fn if rel_root == "." else os.path.join(rel_root, fn).replace("\\", "/")
                staged.append(f"{dst_prefix}/{rel}={full}")
    return staged

def collect_extra_font_files(fonts_dir):
    out = []
    if not fonts_dir or not os.path.isdir(fonts_dir):
        return out
    for fn in sorted(os.listdir(fonts_dir)):
        low = fn.lower()
        if low.endswith((".ttf", ".otf", ".ttc")):
            p = os.path.join(fonts_dir, fn)
            if os.path.isfile(p):
                out.append((fn, p))
    return out

def build_disk(legacy=False, chrome_dir=None, chromium_dir=None, fonts_dir=None):
    assert run(["python3", f"{PORT}/tools/gen_hive.py", f"{BUILD}/SYSTEM"], "gen SYSTEM hive")
    nls_dir = os.path.join(ROOT, "PRIVATE/WINDOWS/WINNLS/DATA")
    rt_dir  = os.path.join(BUILD, "win32_runtime")
    gdi_dir = os.path.join(BUILD, "win32_gdi")
    usr_dir = os.path.join(BUILD, "win32_user")
    fnt_dir = os.path.join(gdi_dir, "fonts")

    entries = [
        f"EFI/BOOT/BOOTAA64.EFI={BUILD}/BOOTAA64.EFI",
        f"NT/SYSTEM32/NTOSKRNL.EXE={BUILD}/NTOSKRNL.EXE",
        f"NT/SYSTEM32/HAL.DLL={BUILD}/HAL.DLL",
        f"NT/SYSTEM32/CONFIG/SYSTEM={BUILD}/SYSTEM",
    ]

    if legacy or not (os.path.exists(os.path.join(rt_dir, "NTDLL.DLL")) and
                      os.path.exists(os.path.join(gdi_dir, "FRAMEBUF.DLL")) and
                      os.path.exists(os.path.join(usr_dir, "WINSRV.DLL"))):
        entries += [
            f"NT/SYSTEM32/NTDLL.DLL={BUILD}/NTDLL.DLL",
            f"NT/SYSTEM32/SMSS.EXE={BUILD}/SMSS.EXE",
            f"NT/SYSTEM32/C_1252.NLS={nls_dir}/C_1252.NLS",
            f"NT/SYSTEM32/C_437.NLS={nls_dir}/C_437.NLS",
            f"NT/SYSTEM32/L_INTL.NLS={nls_dir}/L_INTL.NLS",
        ]
    else:
        required_rt = [
            "NTDLL.DLL", "SMSS.EXE", "CSRSS.EXE", "CSRSRV.DLL", "BASESRV.DLL",
            "KERNEL32.DLL", "ADVAPI32.DLL", "CRTDLL.DLL", "WINSPOOL.DRV", "RPCRT4.DLL",
        ]
        nls_files = [
            "C_1252.NLS", "C_437.NLS", "L_INTL.NLS", "UNICODE.NLS",
            "LOCALE.NLS", "CTYPE.NLS", "SORTKEY.NLS", "SORTTBLS.NLS",
        ]
        required_gdi = ["GDI32.DLL", "FRAMEBUF.DLL"]
        required_usr = [
            "WINSRV.DLL", "USER32.DLL", "KBDUS.DLL", "SHELL32.DLL",
            "WINLOGON.EXE", "WINVER.EXE", "PROGMAN.EXE",
        ]
        sys_fonts = ["VGASYS.FON", "VGAFIX.FON", "VGAOEM.FON", "SSERIFE.FON"]

        seen_sys32 = set(["NTOSKRNL.EXE", "HAL.DLL"])

        def stage_dir_bins(src_dir, required):
            for fn in required:
                p = os.path.join(src_dir, fn)
                assert os.path.exists(p), f"Missing required binary: {p}"
            for fn in sorted(os.listdir(src_dir)):
                up = fn.upper()
                if up.endswith((".DLL", ".EXE", ".DRV", ".CPL")) and up not in seen_sys32:
                    p = os.path.join(src_dir, fn)
                    if os.path.isfile(p):
                        seen_sys32.add(up)
                        entries.append(f"NT/SYSTEM32/{up}={p}")

        stage_dir_bins(rt_dir, required_rt)
        stage_dir_bins(gdi_dir, required_gdi)
        stage_dir_bins(usr_dir, required_usr)
        for opt_dir in (os.path.join(BUILD, "win32_net"), os.path.join(BUILD, "win32_compat")):
            if os.path.isdir(opt_dir):
                stage_dir_bins(opt_dir, [])

        for fn in nls_files:
            p = os.path.join(nls_dir, fn)
            assert os.path.exists(p), f"Missing NLS file: {p}"
            entries.append(f"NT/SYSTEM32/{fn}={p}")
        for fn in sorted(os.listdir(fnt_dir)):
            if fn.upper().endswith((".FON", ".TTF")):
                p = os.path.join(fnt_dir, fn)
                entries.append(f"NT/SYSTEM32/{fn.upper()}={p}")
                if fn.upper().endswith(".TTF"):
                    entries.append(f"Windows/Fonts/{fn.upper()}={p}")
        for fn in sys_fonts:
            p = os.path.join(fnt_dir, fn)
            assert os.path.exists(p), f"Missing system font: {p}"
            entries.append(f"NT/SYSTEM/{fn}={p}")

        # Stage open-source CJK TTF/OTF fonts into C:\NT\SYSTEM32\ and C:\Windows\Fonts\
        # so Chromium's FreeType SkFontMgr finds both Latin and CJK fonts automatically.
        extra_fonts = collect_extra_font_files(fonts_dir)
        for fn, p in extra_fonts:
            entries.append(f"NT/SYSTEM32/{fn}={p}")
            entries.append(f"Windows/Fonts/{fn}={p}")

        # Stage authentic NT 3.5 wallpapers (*.BMP) into C:\NT\ for Control Panel Desktop
        wp_dir = os.path.join(gdi_dir, "wallpapers")
        if os.path.isdir(wp_dir):
            for fn in sorted(os.listdir(wp_dir)):
                if fn.upper().endswith(".BMP"):
                    p = os.path.join(wp_dir, fn)
                    if os.path.isfile(p):
                        entries.append(f"NT/{fn.upper()}={p}")

        # Stage any Program Manager .GRP / .INI files into C:\NT\ if present
        for extra_dir in (usr_dir, os.path.join(usr_dir, "groups")):
            if os.path.isdir(extra_dir):
                for fn in sorted(os.listdir(extra_dir)):
                    if fn.upper().endswith((".GRP", ".INI")):
                        p = os.path.join(extra_dir, fn)
                        if os.path.isfile(p):
                            entries.append(f"NT/{fn}={p}")

    chrome_icon_dll = os.path.join(usr_dir, "CHROME_ICON.DLL")
    extra_fonts = collect_extra_font_files(fonts_dir) if not legacy else []

    chrome_entries = []
    if not legacy and chrome_dir and os.path.isdir(chrome_dir):
        chrome_entries = collect_browser_entries(chrome_dir, "CHROME", "chrome.exe")
        if chrome_entries:
            cmd_path = os.path.join(BUILD, "CHROME.CMD")
            with open(cmd_path, "wb") as f:
                f.write(b"@start C:\\CHROME\\chrome.exe %*\r\n")
            entries.append(f"NT/SYSTEM32/CHROME.CMD={cmd_path}")
            entries.append("DIR:CHROME/UserData")
            if os.path.isfile(chrome_icon_dll):
                entries.append(f"CHROME/CHROME_ICON.DLL={chrome_icon_dll}")
            for fn, p in extra_fonts:
                entries.append(f"CHROME/fonts/{fn}={p}")
            entries.extend(chrome_entries)

    chromium_entries = []
    if not legacy and not chrome_entries and chromium_dir and os.path.isdir(chromium_dir):
        chromium_entries = collect_browser_entries(chromium_dir, "CHROMIUM", "content_shell.exe")
        if chromium_entries:
            cmd_path = os.path.join(BUILD, "CHROMIUM.CMD")
            with open(cmd_path, "wb") as f:
                f.write(b"@start C:\\CHROMIUM\\content_shell.exe %*\r\n")
            entries.append(f"NT/SYSTEM32/CHROMIUM.CMD={cmd_path}")
            entries.append("DIR:CHROMIUM/UserData")
            if os.path.isfile(chrome_icon_dll):
                entries.append(f"CHROMIUM/CHROME_ICON.DLL={chrome_icon_dll}")
            for fn, p in extra_fonts:
                entries.append(f"CHROMIUM/fonts/{fn}={p}")
            entries.extend(chromium_entries)

    staged_bytes = 0
    for ent in entries:
        if "=" in ent and not ent.startswith("DIR:"):
            _, src_p = ent.split("=", 1)
            if os.path.isfile(src_p):
                staged_bytes += os.path.getsize(src_p)
    staged_mb = (staged_bytes + 1024 * 1024 - 1) // (1024 * 1024)

    if chrome_entries:
        # 1536 MB uses FAT32 spc=8 (4 KB clusters) with generous free space; bump to 2048 MB if payload > 1000 MB
        disk_mb = 2048 if staged_mb > 1000 else 1536
    elif chromium_entries:
        disk_mb = 1536 if staged_mb > 700 else 1024
    else:
        disk_mb = 128

    assert run(
        ["python3", f"{PORT}/tools/mkdisk.py", f"{BUILD}/nt35-arm64.img", str(disk_mb)] + entries,
        "mkdisk nt35-arm64.img"
    )
    nt_count = sum(1 for e in entries if e.startswith("NT/"))
    if chrome_entries:
        print(f"Staged {nt_count} boot-volume files + {len(chrome_entries)} Chrome files ({staged_mb} MB payload) into {BUILD}/nt35-arm64.img ({disk_mb} MB)")
        return "chrome"
    elif chromium_entries:
        print(f"Staged {nt_count} boot-volume files + {len(chromium_entries)} Chromium files ({staged_mb} MB payload) into {BUILD}/nt35-arm64.img ({disk_mb} MB)")
        return "chromium"
    else:
        print(f"Staged {nt_count} boot-volume files (+ BOOTAA64.EFI) into {BUILD}/nt35-arm64.img ({disk_mb} MB)")
        return None

if __name__ == "__main__":
    disk_only = ("--disk-only" in sys.argv)
    legacy = ("--legacy" in sys.argv)
    no_utm = ("--no-utm" in sys.argv)
    no_chromium = ("--no-chromium" in sys.argv)
    chrome_dir = None
    chromium_dir = None
    fonts_dir = None
    for i, arg in enumerate(sys.argv[1:], 1):
        if arg == "--chrome-dir" and i + 1 < len(sys.argv):
            chrome_dir = sys.argv[i + 1]
        elif arg.startswith("--chrome-dir="):
            chrome_dir = arg.split("=", 1)[1]
        elif arg == "--chromium-dir" and i + 1 < len(sys.argv):
            chromium_dir = sys.argv[i + 1]
        elif arg.startswith("--chromium-dir="):
            chromium_dir = arg.split("=", 1)[1]
        elif arg == "--fonts-dir" and i + 1 < len(sys.argv):
            fonts_dir = sys.argv[i + 1]
        elif arg.startswith("--fonts-dir="):
            fonts_dir = arg.split("=", 1)[1]
    if not no_chromium:
        if chrome_dir is None and chromium_dir is None:
            if os.path.isfile(os.path.join(DEFAULT_CHROME_DIR, "chrome.exe")):
                chrome_dir = DEFAULT_CHROME_DIR
            elif os.path.isfile(os.path.join(DEFAULT_CHROMIUM_DIR, "content_shell.exe")):
                chromium_dir = DEFAULT_CHROMIUM_DIR
        if fonts_dir is None and os.path.isdir(DEFAULT_FONTS_DIR):
            fonts_dir = DEFAULT_FONTS_DIR

    if not disk_only:
        build_boot()
        build_kernel_and_hal()
        if legacy or not os.path.exists(os.path.join(BUILD, "win32_runtime/NTDLL.DLL")):
            build_user()
    browser_mode = build_disk(legacy=legacy, chrome_dir=chrome_dir, chromium_dir=chromium_dir, fonts_dir=fonts_dir)
    if not no_utm:
        utm_cmd = ["python3", f"{PORT}/tools/mkutm.py"]
        if browser_mode == "chrome":
            utm_cmd += ["--mem", "3072"]
        elif browser_mode == "chromium":
            utm_cmd += ["--mem", "2048"]
        assert run(utm_cmd, "package UTM bundle on external drive")
    print("=== ALL WINDOWS NT 3.5 ARM64 ARTIFACTS BUILT SUCCESSFULLY! ===")
