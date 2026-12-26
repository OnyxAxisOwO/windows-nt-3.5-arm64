#!/usr/bin/env python3
"""
Standalone build script for Windows NT 3.5 (Build 782) ARM64 Networking & CSPRNG DLLs.
Outputs all 6 DLLs + import libraries (.lib) into arm64_port/build/win32_net/:
  - BCRYPTPRIMITIVES.DLL (0x76780000)
  - BCRYPT.DLL           (0x76800000)
  - DNSAPI.DLL           (0x76900000)
  - IPHLPAPI.DLL         (0x76A00000)
  - WS2_32.DLL           (0x76C00000)
  - WSOCK32.DLL          (0x76B00000, forwards to WS2_32.DLL)
"""
import os
import subprocess
import sys

ROOT = os.path.abspath("windows_nt_3_5_source_code/NT-782")
PORT = os.path.abspath("arm64_port")
BUILD = os.path.join(PORT, "build")
RT_DIR = os.path.join(BUILD, "win32_runtime")
OUT = os.path.join(BUILD, "win32_net")
OBJ = os.path.join(OUT, "obj")

CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLD = "/opt/homebrew/opt/lld@22/bin/lld-link"
LLVMLIB = "/opt/homebrew/opt/llvm/bin/llvm-lib"

COMMON_INC = [
    "-include", os.path.join(PORT, "gen/inc/arm64_compat.h"),
    "-I" + os.path.join(PORT, "gen/inc"),
    "-I" + os.path.join(PORT, "kernel"),
    "-I" + os.path.join(ROOT, "PRIVATE/NTOS/INC"),
    "-I" + os.path.join(ROOT, "PRIVATE/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/OAK/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/SDK/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/SDK/INC/CRT"),
]

CC_FLAGS = [
    CLANG, "--target=aarch64-windows-msvc", "-std=gnu11",
    "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
    "-mno-stack-arg-probe", "-fms-extensions", "-fms-compatibility",
    "-funwind-tables", "-O2",
    "-D_ARM64_=1", "-D_M_ARM64=1", "-DWIN32=100", "-D_NT1X_=100", "-DWINNT=1",
    "-Wall", "-Wno-unused-function", "-Wno-unknown-pragmas", "-Wno-pragma-pack",
    "-Wno-nonportable-include-path", "-Wno-microsoft-anon-tag",
    "-Werror=implicit-function-declaration",
]


def run(cmd, desc=""):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAILED [{desc}]: {' '.join(cmd[:8])}")
        if r.stdout:
            print(r.stdout[:2000])
        if r.stderr:
            print(r.stderr[:4000])
        sys.exit(1)
    if r.stderr.strip():
        print(f"WARN [{desc}]:\n{r.stderr[:1200]}")


def build_dll(name, dll_name, base_addr, extra_libs=None):
    src = os.path.join(PORT, "user", f"{name}_arm64.c")
    def_file = os.path.join(PORT, "user", f"{name}_arm64.def")
    obj = os.path.join(OBJ, f"{name}_arm64.obj")
    dll = os.path.join(OUT, dll_name)
    lib = os.path.join(OUT, f"{name}.lib")

    run(CC_FLAGS + COMMON_INC + ["-x", "c", "-c", src, "-o", obj], f"cc {dll_name}")
    run([LLVMLIB, "/machine:arm64", f"/def:{def_file}", f"/out:{lib}"], f"lib {name}.lib")

    libs = [
        os.path.join(RT_DIR, "kernel32.lib"),
        os.path.join(RT_DIR, "ntdll.lib"),
    ]
    if extra_libs:
        libs.extend(extra_libs)

    run([
        LLD, "/machine:arm64", "/subsystem:console", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", f"/base:{base_addr}", "/fixed:no",
        "/entry:DllMain",
        f"/def:{def_file}",
        f"/out:{dll}",
        obj,
    ] + libs, f"link {dll_name}")
    print(f"Built {dll_name:22s} base={base_addr} ({os.path.getsize(dll):,} bytes)")


def main():
    os.makedirs(OBJ, exist_ok=True)
    for req in ("kernel32.lib", "ntdll.lib"):
        p = os.path.join(RT_DIR, req)
        if not os.path.exists(p):
            print(f"ERROR: Missing {p}. Run build_runtime.py --libs-only first.", file=sys.stderr)
            sys.exit(2)

    # 1. BCRYPTPRIMITIVES.DLL (must be built before BCRYPT.DLL which links bcryptprimitives.lib)
    build_dll("bcryptprimitives", "BCRYPTPRIMITIVES.DLL", "0x76780000")
    # 2. BCRYPT.DLL
    build_dll("bcrypt", "BCRYPT.DLL", "0x76800000", [os.path.join(OUT, "bcryptprimitives.lib")])
    # 3. DNSAPI.DLL
    build_dll("dnsapi", "DNSAPI.DLL", "0x76900000")
    # 4. IPHLPAPI.DLL
    build_dll("iphlpapi", "IPHLPAPI.DLL", "0x76A00000")
    # 5. WS2_32.DLL (must be built before WSOCK32.DLL forwarder)
    build_dll("ws2_32", "WS2_32.DLL", "0x76C00000")
    # 6. WSOCK32.DLL (forwarder to WS2_32.DLL)
    build_dll("wsock32", "WSOCK32.DLL", "0x76B00000", [os.path.join(OUT, "ws2_32.lib")])

    print(f"=== ALL 6 ARM64 NETWORKING & CSPRNG DLLS BUILT IN {OUT} ===")


if __name__ == "__main__":
    main()
