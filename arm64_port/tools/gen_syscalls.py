#!/usr/bin/env python3
"""
Parse NT-782/PRIVATE/NTOS/KE/SERVICES.TAB (187 NT 3.5 system calls) and generate:
  1. NT-782/PRIVATE/NTOS/KE/ARM64/systable_arm64.c  (KiServiceTable, KiArgumentTable, KiServiceLimit, Zw* wrappers)
  2. arm64_port/gen/src/usrstubs_arm64.S             (EL0 NTDLL Nt*/Zw* SVC #0 stubs)
  3. arm64_port/gen/src/ntdll_syscalls.def           (NTDLL export list for all Nt*/Zw* syscalls)
"""
import os
import sys

def parse_services(tab_path):
    svcs = []
    with open(tab_path, "r", encoding="ascii") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith(";"):
                continue
            name, nargs = s.split(",", 1)
            svcs.append((name.strip(), int(nargs.strip())))
    return svcs

def main():
    tab_path = sys.argv[1]
    out_kern_c = sys.argv[2]
    out_usr_s = sys.argv[3]
    out_def = sys.argv[4]

    svcs = parse_services(tab_path)
    os.makedirs(os.path.dirname(out_kern_c), exist_ok=True)
    os.makedirs(os.path.dirname(out_usr_s), exist_ok=True)
    os.makedirs(os.path.dirname(out_def), exist_ok=True)

    # 1. Generate kernel systable_arm64.c (no nt headers to avoid prototype conflicts; exact AAPCS64 ABI)
    with open(out_kern_c, "w", encoding="ascii") as f:
        f.write("/* Auto-generated from NT-782/PRIVATE/NTOS/KE/SERVICES.TAB */\n")
        f.write("typedef long NTSTATUS;\n")
        f.write("typedef unsigned long ULONG;\n")
        f.write("typedef unsigned char UCHAR;\n")
        f.write("typedef signed char CCHAR;\n")
        f.write("typedef unsigned long long ULONG_PTR;\n")
        f.write("#define KernelMode 0\n")
        f.write("extern CCHAR *KiArm64GetPreviousModePtr(void);\n\n")

        for name, nargs in svcs:
            params = ", ".join(f"ULONG_PTR a{i}" for i in range(nargs)) if nargs > 0 else "void"
            f.write(f"extern NTSTATUS Nt{name}({params});\n")

        f.write("\nULONG_PTR KiServiceTable[] = {\n")
        for idx, (name, nargs) in enumerate(svcs):
            f.write(f"    (ULONG_PTR)Nt{name}, /* 0x{idx:03X} */\n")
        f.write("};\n\n")

        f.write("UCHAR KiArgumentTable[] = {\n")
        for idx, (name, nargs) in enumerate(svcs):
            f.write(f"    {nargs}, /* Nt{name} ({nargs} args) */\n")
        f.write("};\n\n")

        f.write(f"ULONG KiServiceLimit = {len(svcs)};\n\n")

        for idx, (name, nargs) in enumerate(svcs):
            params = ", ".join(f"ULONG_PTR a{i}" for i in range(nargs)) if nargs > 0 else "void"
            args = ", ".join(f"a{i}" for i in range(nargs))
            f.write(f"NTSTATUS Zw{name}({params}) {{\n")
            f.write("    CCHAR *Pm = KiArm64GetPreviousModePtr();\n")
            f.write("    CCHAR Prev = KernelMode;\n")
            f.write("    NTSTATUS Status;\n")
            f.write("    if (Pm) { Prev = *Pm; *Pm = KernelMode; }\n")
            f.write(f"    Status = Nt{name}({args});\n")
            f.write("    if (Pm) { *Pm = Prev; }\n")
            f.write("    return Status;\n")
            f.write("}\n")

    # 2. Generate user-mode ARM64 SVC stubs for NTDLL.DLL
    with open(out_usr_s, "w", encoding="ascii") as f:
        f.write("/* Auto-generated ARM64 EL0 system call stubs from NT-782/PRIVATE/NTOS/KE/SERVICES.TAB */\n")
        f.write("    .text\n")
        for idx, (name, nargs) in enumerate(svcs):
            f.write(f"    .align 2\n")
            f.write(f"    .global Nt{name}\n")
            f.write(f"    .global Zw{name}\n")
            f.write(f"Nt{name}:\n")
            f.write(f"Zw{name}:\n")
            f.write(f"    mov x8, #{idx}\n")
            f.write(f"    svc #0\n")
            f.write(f"    ret\n")

    # 3. Generate NTDLL export snippet
    with open(out_def, "w", encoding="ascii") as f:
        for name, nargs in svcs:
            f.write(f"    Nt{name}\n")
            f.write(f"    Zw{name}\n")

    print(f"Generated {len(svcs)} ARM64 NT 3.5 system calls -> {out_kern_c}, {out_usr_s}")

if __name__ == "__main__":
    main()
