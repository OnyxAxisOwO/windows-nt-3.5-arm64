#!/usr/bin/env python3
"""
Build script for Authentic Windows NT 3.5 (Build 782) ARM64 GDI Stack:
  Static server libraries (linked into WINSRV.DLL by @user-shell):
    - efloat.lib   (GDI/MATH/ALPHA IEEE floating-point engine)
    - bmfd.lib     (GDI/FONDRV/BMFD Bitmap .FON/.FNT font driver)
    - vtfd.lib     (GDI/FONDRV/VTFD Vector font driver)
    - fscaler.lib  (GDI/FONDRV/TT/SCALER TrueType scaler)
    - ttfd.lib     (GDI/FONDRV/TT/TTFD TrueType font driver)
    - halftone.lib (GDI/HALFTONE/HT C halftone engine)
    - gdisrvl.lib  (GDI/GRE Graphics Engine server library)
  Dynamic libraries (ARM64 PE32+):
    - FRAMEBUF.DLL (GDI/DISPLAYS/FRAMEBUF linear framebuffer display driver)
    - GDI32.DLL + gdi32.lib + gdi32p.lib (GDI/CLIENT Win32 GDI client library)
  System fonts:
    - arm64_port/build/win32_gdi/fonts/*.{FON,TTF}
"""
import concurrent.futures
import os
import shutil
import subprocess
import sys
from collections import Counter

WORKSPACE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.join(WORKSPACE, "windows_nt_3_5_source_code/NT-782")
PORT = os.path.join(WORKSPACE, "arm64_port")
OUT  = os.path.join(PORT, "build/win32_gdi")
OBJ  = os.path.join(OUT, "obj")
RT_LIBS   = os.path.join(PORT, "build/win32_runtime")
USER_LIBS = os.path.join(PORT, "build/win32_user")

CLANG   = "/opt/homebrew/opt/llvm/bin/clang"
CLANGXX = "/opt/homebrew/opt/llvm/bin/clang++"
LLD     = "/opt/homebrew/opt/lld@22/bin/lld-link"
LLVMLIB = "/opt/homebrew/opt/llvm/bin/llvm-lib"
LLVMRC  = "/opt/homebrew/opt/llvm/bin/llvm-rc"

BASE_INC = [
    "-include", os.path.join(PORT, "gen/inc/arm64_compat.h"),
    "-I" + os.path.join(PORT, "gen/inc"),
    "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/INC"),
    "-I" + os.path.join(ROOT, "PRIVATE/NTOS/INC"),
    "-I" + os.path.join(ROOT, "PRIVATE/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/OAK/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/SDK/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/SDK/INC/CRT"),
]

COMMON_DEFS = [
    "-D_ARM64_=1", "-D_M_ARM64=1", "-DNT_UP=1", "-DDEVL=1", "-DDBG=0",
    "-DCONDITION_HANDLING=1", "-DNT_INST=0",
    "-DWIN32=100", "-D_NT1X_=100", "-DWINNT=1",
    "-DWIN32_LEAN_AND_MEAN=1",
]

C_FLAGS = [
    CLANG, "--target=aarch64-windows-msvc",
    "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
    "-mno-stack-arg-probe", "-fms-extensions", "-fms-compatibility",
    "-fcommon", "-O2", "-Wno-everything", "-ferror-limit=10",
    "-std=gnu89", "-x", "c",
]

CXX_FLAGS = [
    CLANGXX, "--target=aarch64-windows-msvc",
    "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
    "-mno-stack-arg-probe", "-fms-extensions", "-fms-compatibility",
    "-fno-exceptions", "-fno-rtti", "-O2", "-Wno-everything", "-ferror-limit=10",
    "-std=gnu++98", "-x", "c++",
]

FORCE_CLEAN = "--clean" in sys.argv
AUDIT_MODE  = "--audit" in sys.argv
COMPILE_ONLY = "--compile-only" in sys.argv

def newest_header_mtime():
    dirs = [
        os.path.join(PORT, "gen/inc"),
        os.path.join(ROOT, "PUBLIC/SDK/INC"),
        os.path.join(ROOT, "PUBLIC/OAK/INC"),
        os.path.join(ROOT, "PRIVATE/WINDOWS/INC"),
        os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/INC"),
        os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/GRE"),
        os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/CLIENT"),
        os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/MATH/ALPHA"),
        os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/DISPLAYS/FRAMEBUF"),
        os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/FONDRV/BMFD"),
        os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/FONDRV/VTFD"),
        os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/FONDRV/TT/SCALER"),
        os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/FONDRV/TT/TTFD"),
        os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/HALFTONE/HT"),
    ]
    newest = os.path.getmtime(__file__)
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for fn in os.listdir(d):
            if fn.lower().endswith((".h", ".hxx")):
                mt = os.path.getmtime(os.path.join(d, fn))
                if mt > newest:
                    newest = mt
    return newest

MAX_HDR_MTIME = newest_header_mtime()

def resolve_ci(base_dir, rel_path):
    target = rel_path.replace("\\", "/")
    full = os.path.normpath(os.path.join(base_dir, target))
    if os.path.exists(full):
        return full
    parent = os.path.dirname(full)
    want = os.path.basename(full).lower()
    if os.path.isdir(parent):
        for fn in os.listdir(parent):
            if fn.lower() == want:
                return os.path.join(parent, fn)
    return full

def parse_sources(rel_dir):
    d = os.path.join(ROOT, rel_dir)
    p = os.path.join(d, "SOURCES")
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
                        if item.lower().endswith((".c", ".cxx", ".cpp")):
                            srcs.append(resolve_ci(d, item))
                if not cont:
                    in_src = False
    return srcs

def run_cmd(cmd, desc=""):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAILED [{desc}]: {' '.join(cmd[:8])} ...")
        if r.stdout:
            print(r.stdout[:3000])
        if r.stderr:
            print(r.stderr[:4000])
        return False
    return True

def compile_component(name, srcs, extra_flags):
    comp_obj_dir = os.path.join(OBJ, name.lower())
    os.makedirs(comp_obj_dir, exist_ok=True)
    jobs = []
    objs = []
    for src in srcs:
        base = os.path.basename(src)
        obj = os.path.join(comp_obj_dir, base + ".obj")
        objs.append(obj)
        jobs.append((src, obj))

    def do_one(job):
        src, obj = job
        req_mtime = max(os.path.getmtime(src), MAX_HDR_MTIME)
        if not FORCE_CLEAN and not AUDIT_MODE and os.path.exists(obj) and os.path.getmtime(obj) >= req_mtime:
            return src, 0, ""
        is_cxx = src.lower().endswith((".cxx", ".cpp"))
        flags = CXX_FLAGS if is_cxx else C_FLAGS
        cmd = flags + extra_flags + COMMON_DEFS + BASE_INC + ["-c", src, "-o", obj]
        r = subprocess.run(cmd, capture_output=True, text=True)
        return src, r.returncode, r.stderr

    failed = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for src, rc, err in ex.map(do_one, jobs):
            if rc != 0:
                failed.append((src, err))

    ok = len(jobs) - len(failed)
    print(f"[{name:8s}] {ok}/{len(jobs)} compiled ({len(failed)} failed)")
    if failed:
        if AUDIT_MODE:
            err_lines = Counter()
            samples = {}
            for src, err in failed:
                fn = os.path.basename(src)
                for line in err.splitlines():
                    if ": error:" in line or ": fatal error:" in line:
                        msg = line.split("error:", 1)[1].strip()
                        loc = line.split(": error:", 1)[0].split(": fatal error:", 1)[0]
                        loc = loc.replace(ROOT + "/", "")
                        err_lines[msg] += 1
                        samples.setdefault(msg, f"{fn} @ {loc}")
            for msg, cnt in err_lines.most_common(12):
                print(f"    [{cnt:3d}x] {msg}  ({samples[msg]})")
        else:
            for src, err in failed[:8]:
                print(f"  FAIL {os.path.relpath(src, ROOT)}:\n{err[:1500]}")
            if len(failed) > 8:
                print(f"  ... and {len(failed) - 8} more failed files")
    return len(failed) == 0, objs, failed

def archive_lib(lib_path, objs, desc):
    if os.path.exists(lib_path):
        os.remove(lib_path)
    ok = run_cmd([LLVMLIB, "/machine:arm64", f"/out:{lib_path}"] + objs, desc)
    if ok:
        print(f"  -> {os.path.basename(lib_path)} ({os.path.getsize(lib_path):,} bytes)")
    return ok

def compile_rc(rc_path, res_path, inc_dirs, desc):
    os.makedirs(os.path.dirname(res_path), exist_ok=True)
    cmd = [LLVMRC, "/c", "1252", "/D_ARM64_=1", "/DWIN32=100", "/DWINNT=1"]
    for d in inc_dirs:
        cmd.extend(["/I", d])
    cmd.extend(["/fo", res_path, "--", rc_path])
    return run_cmd(cmd, desc)

GDI32_COMPAT_EXPORTS = [
    "AddFontMemResourceEx", "AddFontResourceExA", "AddFontResourceExW",
    "EnumFontFamiliesExA", "EnumFontFamiliesExW", "GdiAlphaBlend",
    "GdiTransparentBlt", "GetDCBrushColor", "GetDCPenColor",
    "GetFontUnicodeRanges", "GetICMProfileW", "GetLayout",
    "RemoveFontMemResourceEx", "RemoveFontResourceExA", "RemoveFontResourceExW",
    "SetDCBrushColor", "SetDCPenColor", "SetLayout",
]

def gen_gdi32_defs_and_libs():
    os.makedirs(OUT, exist_ok=True)
    src_def = os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/CLIENT/GDI32.DEF")
    with open(src_def) as f:
        lines = f.read().splitlines()
    pub_lines, priv_lines = [], []
    for l in lines:
        s = l.strip()
        if s.startswith("DESCRIPTION") or s == "PROTMODE":
            continue
        if s.startswith("LIBRARY"):
            pub_lines.append("LIBRARY GDI32.DLL")
            priv_lines.append("LIBRARY GDI32.DLL")
            continue
        pub_lines.append(l)
        priv_lines.append(l.replace("PRIVATE", ""))
    for exp in GDI32_COMPAT_EXPORTS:
        pub_lines.append(f"    {exp}")
        priv_lines.append(f"    {exp}")
    pub_def = os.path.join(OUT, "gdi32.def")
    priv_def = os.path.join(OUT, "gdi32p.def")
    with open(pub_def, "w") as f:
        f.write("\n".join(pub_lines) + "\n")
    with open(priv_def, "w") as f:
        f.write("\n".join(priv_lines) + "\n")
    ok1 = run_cmd([LLVMLIB, "/machine:arm64", f"/def:{pub_def}", f"/out:{OUT}/gdi32.lib"], "gdi32.lib")
    ok2 = run_cmd([LLVMLIB, "/machine:arm64", f"/def:{priv_def}", f"/out:{OUT}/gdi32p.lib"], "gdi32p.lib")
    return ok1 and ok2

def stage_fonts():
    font_src = os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/FONTS")
    font_dst = os.path.join(OUT, "fonts")
    os.makedirs(font_dst, exist_ok=True)
    essential_fonts = [
        # Core GDI system/fixed/OEM raster fonts
        "VGASYS.FON", "VGAFIX.FON", "VGAOEM.FON", "VGA850.FON",
        # Classic UI raster fonts
        "SSERIFE.FON", "SERIFE.FON", "COURE.FON", "SMALLE.FON", "SYMBOLE.FON",
        # Console / Terminal OEM raster fonts (CONSRV / CMD.EXE)
        "DOSAPP.FON", "APP850.FON",
        "EGA80WOA.FON", "EGA40WOA.FON", "CGA80WOA.FON", "CGA40WOA.FON",
        "8514SYS.FON", "8514FIX.FON", "8514OEM.FON",
        # Vector fonts
        "MODERN.FON", "ROMAN.FON", "SCRIPT.FON",
        # Core TrueType fonts (Arial, Courier New, Times New Roman, Lucida Console, Symbol, Wingdings)
        "ARIAL.TTF", "ARIALBD.TTF", "ARIALI.TTF", "ARIALBI.TTF",
        "COUR.TTF", "COURBD.TTF", "COURI.TTF", "COURBI.TTF",
        "TIMES.TTF", "TIMESBD.TTF", "TIMESI.TTF", "TIMESBI.TTF",
        "LUCON.TTF", "SYMBOL.TTF", "WINGDING.TTF",
    ]
    copied = 0
    for fn in essential_fonts:
        sp = os.path.join(font_src, fn)
        if os.path.exists(sp):
            shutil.copy2(sp, os.path.join(font_dst, fn))
            copied += 1
    print(f"[FONTS   ] Staged {copied} authentic NT-782 font files to {font_dst}")
    return copied > 0

def stage_wallpapers():
    wp_src = os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/CONTROL/BITMAPS")
    wp_dst = os.path.join(OUT, "wallpapers")
    os.makedirs(wp_dst, exist_ok=True)
    classic_wallpapers = [
        "WINNT.BMP", "WINNT256.BMP", "LANMANNT.BMP", "WINLOGO.BMP",
        "CHESS.BMP", "ARGYLE.BMP", "ARCHES.BMP", "CARS.BMP",
        "CASTLE.BMP", "EGYPT.BMP", "LEAVES.BMP", "MARBLE.BMP",
        "REDBRICK.BMP", "RIBBONS.BMP", "RIVETS.BMP", "SQUARES.BMP",
        "TARTAN.BMP", "THATCH.BMP", "ZIGZAG.BMP", "256COLOR.BMP",
    ]
    copied = 0
    for fn in classic_wallpapers:
        sp = os.path.join(wp_src, fn)
        if os.path.exists(sp):
            shutil.copy2(sp, os.path.join(wp_dst, fn))
            copied += 1
    print(f"[WALLPAPR] Staged {copied} authentic NT-782 wallpaper .BMPs to {wp_dst}")
    return copied > 0

def main():
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(OBJ, exist_ok=True)
    assert gen_gdi32_defs_and_libs()

    specs = [
        ("EFLOAT",
         [os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/MATH/ALPHA/MATH.CXX"),
          os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/MATH/ALPHA/XFORMER.CXX")],
         ["-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/MATH/ALPHA"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/GRE"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/INC")],
         "efloat.lib"),
        ("BMFD",
         parse_sources("PRIVATE/WINDOWS/GDI/FONDRV/BMFD"),
         ["-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/FONDRV/BMFD"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/INC"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/GRE")],
         "bmfd.lib"),
        ("VTFD",
         parse_sources("PRIVATE/WINDOWS/GDI/FONDRV/VTFD"),
         ["-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/FONDRV/VTFD"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/INC"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/GRE")],
         "vtfd.lib"),
        ("FSCALER",
         parse_sources("PRIVATE/WINDOWS/GDI/FONDRV/TT/SCALER"),
         ["-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/FONDRV/TT/SCALER"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/INC")],
         "fscaler.lib"),
        ("TTFD",
         parse_sources("PRIVATE/WINDOWS/GDI/FONDRV/TT/TTFD"),
         ["-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/FONDRV/TT/TTFD"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/FONDRV/TT/SCALER"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/INC"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/GRE")],
         "ttfd.lib"),
        ("HALFTONE",
         parse_sources("PRIVATE/WINDOWS/GDI/HALFTONE/HT"),
         ["-DNO_ASM",
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/HALFTONE/HT"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/INC")],
         "halftone.lib"),
        ("GRE",
         parse_sources("PRIVATE/WINDOWS/GDI/GRE") +
         [os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/GRE/ALPHA/TILER.CXX")],
         ["-DPRECOMPILED_GRE",
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/GRE"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/INC")],
         "gdisrvl.lib"),
        ("FRAMEBUF",
         parse_sources("PRIVATE/WINDOWS/GDI/DISPLAYS/FRAMEBUF"),
         ["-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/DISPLAYS/FRAMEBUF"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/INC"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/DISPLAYS")],
         None),
        ("CLIENT",
         parse_sources("PRIVATE/WINDOWS/GDI/CLIENT"),
         ["-D_GDI32_",
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/CLIENT"),
          "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/INC")],
         None),
    ]

    all_ok = True
    comp_objs = {}
    for name, srcs, extra, libname in specs:
        ok, objs, _ = compile_component(name, srcs, extra)
        comp_objs[name] = objs
        if not ok:
            all_ok = False
        elif libname and not COMPILE_ONLY:
            if not archive_lib(os.path.join(OUT, libname), objs, libname):
                all_ok = False

    stage_fonts()
    stage_wallpapers()

    if COMPILE_ONLY or AUDIT_MODE or not all_ok:
        sys.exit(0 if all_ok else 1)

    # Link FRAMEBUF.DLL
    fb_res = os.path.join(OBJ, "framebuf/framebuf.res")
    rc_inc = [
        os.path.join(ROOT, "PUBLIC/SDK/INC"),
        os.path.join(ROOT, "PUBLIC/SDK/INC/CRT"),
        os.path.join(ROOT, "PUBLIC/OAK/INC"),
        os.path.join(ROOT, "PRIVATE/INC"),
        os.path.join(ROOT, "PRIVATE/WINDOWS/INC"),
        os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/INC"),
    ]
    assert compile_rc(
        os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/DISPLAYS/FRAMEBUF/FRAMEBUF.RC"),
        fb_res,
        rc_inc + [os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/DISPLAYS/FRAMEBUF")],
        "FRAMEBUF.RC",
    )
    fb_def = os.path.join(OUT, "framebuf.def")
    with open(fb_def, "w") as f:
        f.write("LIBRARY FRAMEBUF.DLL\nEXPORTS\n    DrvEnableDriver\n    DrvDisableDriver\n")
    assert run_cmd([
        LLD, "/machine:arm64", "/subsystem:native", "/dll", "/nodefaultlib",
        "/base:0x60100000", "/fixed:no", "/noentry",
        f"/def:{fb_def}",
        f"/out:{OUT}/FRAMEBUF.DLL",
        fb_res,
    ] + comp_objs["FRAMEBUF"] + [
        os.path.join(RT_LIBS, "kernel32.lib"),
        os.path.join(RT_LIBS, "ntdll.lib"),
        os.path.join(RT_LIBS, "crtdll.lib"),
        os.path.join(USER_LIBS, "winsrv.lib"),
    ], "link FRAMEBUF.DLL")
    print(f"  -> FRAMEBUF.DLL ({os.path.getsize(OUT + '/FRAMEBUF.DLL'):,} bytes)")

    # Link GDI32.DLL (+ modern Win32 compat layer)
    gdi_compat_src = os.path.join(PORT, "user/gdi32_compat.c")
    gdi_compat_obj = os.path.join(OBJ, "client/gdi32_compat.obj")
    c99_flags = [f if f != "-std=gnu89" else "-std=gnu99" for f in C_FLAGS]
    assert run_cmd(
        c99_flags + [
            "-D_GDI32_",
            "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/CLIENT"),
            "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/INC"),
        ] + COMMON_DEFS + BASE_INC + ["-c", gdi_compat_src, "-o", gdi_compat_obj],
        "compile gdi32_compat.c",
    )
    gdi_res = os.path.join(OBJ, "client/gdi.res")
    assert compile_rc(
        os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/CLIENT/GDI.RC"),
        gdi_res,
        rc_inc + [os.path.join(ROOT, "PRIVATE/WINDOWS/GDI/CLIENT")],
        "GDI.RC",
    )
    assert run_cmd([
        LLD, "/machine:arm64", "/subsystem:windows", "/dll", "/nodefaultlib",
        "/base:0x77E80000", "/fixed:no", "/entry:GdiDllInitialize",
        f"/def:{OUT}/gdi32p.def",
        f"/implib:{OUT}/gdi32p.lib",
        f"/out:{OUT}/GDI32.DLL",
        gdi_res, gdi_compat_obj,
    ] + comp_objs["CLIENT"] + [
        os.path.join(OUT, "efloat.lib"),
        os.path.join(RT_LIBS, "kernel32.lib"),
        os.path.join(RT_LIBS, "ntdll.lib"),
        os.path.join(RT_LIBS, "crtdll.lib"),
        os.path.join(RT_LIBS, "winspool.lib"),
        os.path.join(USER_LIBS, "user32p.lib"),
    ], "link GDI32.DLL")
    print(f"  -> GDI32.DLL ({os.path.getsize(OUT + '/GDI32.DLL'):,} bytes)")
    print("=== ALL WINDOWS NT 3.5 ARM64 GDI ARTIFACTS BUILT SUCCESSFULLY! ===")

if __name__ == "__main__":
    main()
