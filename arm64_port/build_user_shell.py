#!/usr/bin/env python3
"""
Build script for Windows NT 3.5 (Build 782) ARM64 USER Subsystem, WINSRV,
Keyboard Layout (KBDUS), SHELL32, and Win32 Shell Applications
(WIN32TST, WINVER, PROGMAN).

Outputs binaries, static libraries, and import libraries to:
    arm64_port/build/win32_user/
"""
import concurrent.futures
import os
import re
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
WS_ROOT    = os.path.dirname(SCRIPT_DIR)
NT_ROOT    = os.path.join(WS_ROOT, "windows_nt_3_5_source_code", "NT-782")
PORT       = SCRIPT_DIR
BUILD      = os.path.join(PORT, "build")
OUT        = os.path.join(BUILD, "win32_user")
GEN        = os.path.join(OUT, "gen")
DEFS       = os.path.join(OUT, "defs")
OBJS       = os.path.join(OUT, "obj")
RES_OUT    = os.path.join(OUT, "res")

RT_OUT     = os.path.join(BUILD, "win32_runtime")
GDI_OUT    = os.path.join(BUILD, "win32_gdi")

CLANG      = "/opt/homebrew/opt/llvm/bin/clang"
LLD        = "/opt/homebrew/opt/lld@22/bin/lld-link"
LLVMLIB    = "/opt/homebrew/opt/llvm/bin/llvm-lib"
LLVMRC     = "/opt/homebrew/opt/llvm/bin/llvm-rc"

FORCE_CLEAN = ("--clean" in sys.argv)

COMMON_INC = [
    "-include", os.path.join(PORT, "gen/inc/arm64_compat.h"),
    "-I" + os.path.join(PORT, "gen/inc"),
    "-I" + GEN,
    "-I" + os.path.join(NT_ROOT, "PRIVATE/WINDOWS/INC"),
    "-I" + os.path.join(NT_ROOT, "PRIVATE/INC"),
    "-I" + os.path.join(NT_ROOT, "PUBLIC/OAK/INC"),
    "-I" + os.path.join(NT_ROOT, "PUBLIC/SDK/INC"),
    "-I" + os.path.join(NT_ROOT, "PUBLIC/SDK/INC/CRT"),
]

COMMON_DEFS = [
    "-D_ARM64_=1", "-D_M_ARM64=1", "-DNT_UP=1", "-D_CTYPE_DISABLE_MACROS=1",
    "-DDEVL=1", "-DDBG=0", "-DCONDITION_HANDLING=1", "-DNT_INST=0",
    "-DWIN32=100", "-D_NT1X_=100", "-DWINNT=1", "-D_WIN32_WINNT=0x0350",
    "-DSTRICT=1",
]

CC_BASE = [
    CLANG, "--target=aarch64-windows-msvc",
    "-fno-builtin", "-fno-stack-protector", "-mno-stack-arg-probe",
    "-fms-extensions", "-fms-compatibility", "-fcommon", "-funwind-tables",
    "-O2", "-Wno-everything", "-ferror-limit=10",
]


def run(cmd, desc="", cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
    if r.returncode != 0:
        print(f"FAILED [{desc}]: {' '.join(cmd[:8])} ...")
        if r.stdout:
            print(r.stdout[-3000:])
        if r.stderr:
            print(r.stderr[-4000:])
        return False
    return True


def listmung(list_path, tpl_path, out_path):
    """Exact Python implementation of NT-782 PRIVATE/SDKTOOLS/LISTMUNG/LISTMUNG.C."""
    with open(list_path, "r", errors="ignore") as f:
        list_lines = [ln.rstrip("\r\n") for ln in f]
    with open(tpl_path, "r", errors="ignore") as f:
        tpl_lines = [ln.rstrip("\r\n") for ln in f]

    def fmt_line(tpl_fmt, item, idx):
        s = tpl_fmt
        if "%%INDEX%%" in s or "%d" in s:
            s = s.replace("%%INDEX%%", "%d")
            return s % (item, idx)
        return s % (item,)

    out_lines = []
    for raw in tpl_lines:
        if "%%FOR_ALL_UPPER%%" in raw:
            tpl_fmt = raw.replace("%%FOR_ALL_UPPER%%", "%-45s", 1)
            idx = 0
            for item in list_lines:
                if item.startswith(";"):
                    out_lines.append("// " + item)
                else:
                    up = item.upper()
                    if item.lower().startswith("endtranslate"):
                        out_lines.append(fmt_line(tpl_fmt, up, idx))
                    else:
                        out_lines.append(fmt_line(tpl_fmt, up, idx))
                        idx += 1
        elif "%%FOR_ALL%%" in raw:
            tpl_fmt = raw.replace("%%FOR_ALL%%", "%s", 1)
            idx = 0
            for item in list_lines:
                if not item.startswith(";"):
                    out_lines.append(fmt_line(tpl_fmt, item, idx))
                    idx += 1
        elif "%%FOR_ALL_QLPC%%" in raw:
            tpl_fmt = raw.replace("%%FOR_ALL_QLPC%%", "%s", 1)
            idx = 0
            for item in list_lines:
                if not item.startswith(";"):
                    if item.lower().startswith("endtranslateqlpc"):
                        break
                    out_lines.append(fmt_line(tpl_fmt, item, idx))
                    idx += 1
        elif "%%FOR_ALL_LPC%%" in raw:
            tpl_fmt = raw.replace("%%FOR_ALL_LPC%%", "%s", 1)
            idx = 0
            in_lpc = False
            for item in list_lines:
                if not item.startswith(";"):
                    if not in_lpc:
                        if item.lower().startswith("endtranslateqlpc"):
                            in_lpc = True
                        continue
                    out_lines.append(fmt_line(tpl_fmt, item, idx))
                    idx += 1
        elif "%%FOR_ALL_BUT_LAST%%" in raw:
            tpl_fmt = raw.replace("%%FOR_ALL_BUT_LAST%%", "%s", 1)
            items = [
                it for it in list_lines
                if not it.startswith(";") and not it.lower().startswith("endtranslate")
            ]
            for idx, item in enumerate(items[:-1]):
                out_lines.append(fmt_line(tpl_fmt, item, idx))
        elif "%%FOR_LAST%%" in raw:
            tpl_fmt = raw.replace("%%FOR_LAST%%", "%s", 1)
            items = [it for it in list_lines if not it.startswith(";")]
            if items:
                out_lines.append(fmt_line(tpl_fmt, items[-1], len(items) - 1))
        else:
            out_lines.append(raw)

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    content = "\n".join(out_lines) + "\n"
    if os.path.exists(out_path):
        with open(out_path, "r") as f:
            if f.read() == content:
                return
    with open(out_path, "w") as f:
        f.write(content)


def generate_user_stubs():
    os.makedirs(GEN, exist_ok=True)
    u = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER")
    pairs = [
        (f"{u}/INC/CF.LST",  f"{u}/INC/CSUSER.TPL",     f"{GEN}/csuser.h"),
        (f"{u}/INC/SCF.LST", f"{u}/INC/CSCALL.TPL",     f"{GEN}/cscall.h"),
        (f"{u}/INC/CB.LST",  f"{u}/INC/CALLBACK.TPL",   f"{GEN}/callback.h"),
        (f"{u}/INC/CF.LST",  f"{u}/SERVER/DISPCF.TPL",  f"{GEN}/dispcf.c"),
        (f"{u}/INC/SCF.LST", f"{u}/SERVER/CALLCF.TPL",  f"{GEN}/callcf.c"),
        (f"{u}/INC/CB.LST",  f"{u}/CLIENT/DISPCB.TPL",  f"{GEN}/dispcb.c"),
    ]
    for lst, tpl, dst in pairs:
        listmung(lst, tpl, dst)
    print(f"Generated 6 USER listmung files in {os.path.relpath(GEN, WS_ROOT)}")


USER32_COMPAT_EXPORTS = [
    "AddClipboardFormatListener", "AdjustWindowRectExForDpi",
    "AllowSetForegroundWindow", "AreDpiAwarenessContextsEqual",
    "ChangeWindowMessageFilter", "ChangeWindowMessageFilterEx",
    "CloseTouchInputHandle", "DefRawInputProc", "DisplayConfigGetDeviceInfo",
    "EnableNonClientDpiScaling", "EnumDisplayMonitors",
    "EnumDisplaySettingsA", "EnumDisplaySettingsExA", "EnumDisplaySettingsExW",
    "EnumDisplaySettingsW", "FlashWindowEx", "GetAncestor",
    "GetAutoRotationState", "GetAwarenessFromDpiAwarenessContext",
    "GetClassLongPtrA", "GetClassLongPtrW", "GetClipboardSequenceNumber",
    "GetDisplayConfigBufferSizes", "GetDpiForSystem", "GetDpiForWindow",
    "GetGUIThreadInfo", "GetGuiResources", "GetLastInputInfo",
    "GetLayeredWindowAttributes", "GetMenuInfo", "GetMonitorInfoA",
    "GetMonitorInfoW", "GetPointerDevice", "GetPointerDevices", "GetPointerInfo",
    "GetPointerPenInfo", "GetPointerType", "GetRawInputData",
    "GetRawInputDeviceInfoW", "GetRawInputDeviceList",
    "GetSystemMetricsForDpi", "GetThreadDpiAwarenessContext",
    "GetTouchInputInfo", "GetWindowDisplayAffinity",
    "GetWindowDpiAwarenessContext", "GetWindowLongPtrA", "GetWindowLongPtrW",
    "GetWindowRgn", "GetWindowRgnBox", "IsProcessDPIAware", "IsWindowArranged",
    "MapVirtualKeyExW", "MonitorFromPoint", "MonitorFromRect",
    "MonitorFromWindow", "MsgWaitForMultipleObjectsEx", "NotifyWinEvent",
    "PrintWindow", "QueryDisplayConfig", "RealGetWindowClassA",
    "RealGetWindowClassW", "RegisterDeviceNotificationW",
    "RegisterPointerDeviceNotifications",
    "RegisterPowerSettingNotification", "RegisterRawInputDevices",
    "RegisterSuspendResumeNotification", "RegisterTouchWindow",
    "RemoveClipboardFormatListener", "SendInput", "SetClassLongPtrA",
    "SetClassLongPtrW", "SetLayeredWindowAttributes", "SetMenuInfo",
    "SetProcessDPIAware", "SetProcessDpiAwarenessContext", "SetWinEventHook",
    "SetWindowDisplayAffinity", "SetWindowLongPtrA", "SetWindowLongPtrW",
    "SetWindowRgn", "SystemParametersInfoForDpi", "ToUnicodeEx",
    "TrackMouseEvent", "UnhookWinEvent", "UnregisterDeviceNotification",
    "UnregisterPowerSettingNotification", "UnregisterSuspendResumeNotification",
    "UnregisterTouchWindow", "UpdateLayeredWindow",
]

SHELL32_COMPAT_EXPORTS = [
    "ExtractIconExW",
    "SHChangeNotifyRegister @2",
    "SHChangeNotifyDeregister @4",
    "ILFree @155",
    "ILCreateFromPathW @190",
    "SHAppBarMessage", "SHChangeNotify",
    "SHCreateAssociationRegistration",
    "SHCreateItemFromParsingName", "SHFileOperationW", "SHGetDesktopFolder",
    "SHGetFileInfoW", "SHGetFolderPathA", "SHGetFolderPathW",
    "SHGetKnownFolderPath", "SHGetMalloc",
    "SHGetPathFromIDListA", "SHGetPathFromIDListW",
    "SHGetPropertyStoreForWindow",
    "SHGetSpecialFolderLocation", "SHGetSpecialFolderPathA",
    "SHGetSpecialFolderPathW", "SHGetStockIconInfo",
    "SHOpenFolderAndSelectItems", "SHQueryUserNotificationState",
    "SetCurrentProcessExplicitAppUserModelID", "ShellExecuteExW",
    "Shell_NotifyIconW",
    "IsUserAnAdmin @680",
]


def clean_def(src_path, dst_path, dll_name, keep_private=False, extra_exports=None, overrides=None):
    lines = []
    seen = set()
    overrides = overrides or {}
    in_exports = False
    with open(src_path, "r", errors="ignore") as f:
        for raw in f:
            line = raw.replace("\x1a", "").rstrip("\r\n")
            s = line.split(";", 1)[0].strip()
            if not s:
                continue
            u = s.upper()
            if u.startswith(("DESCRIPTION", "PROTMODE", "EXETYPE", "CODE", "DATA")):
                continue
            if u.startswith("LIBRARY"):
                lines.append(f"LIBRARY {dll_name}")
                continue
            if u == "EXPORTS":
                lines.append("EXPORTS")
                in_exports = True
                continue
            if keep_private:
                s = re.sub(r"\bPRIVATE\b", "", s).strip()
            if in_exports:
                sym_key = s.split()[0].split("=")[0]
                seen.add(sym_key)
                if sym_key in overrides:
                    lines.append(f"    {sym_key} = {overrides[sym_key]}")
                    continue
            lines.append("    " + s)
    if extra_exports:
        for exp in extra_exports:
            exp = exp.strip()
            if not exp:
                continue
            sym_key = exp.split()[0].split("=")[0]
            if sym_key not in seen:
                seen.add(sym_key)
                lines.append("    " + exp)
    os.makedirs(os.path.dirname(dst_path), exist_ok=True)
    with open(dst_path, "w") as f:
        f.write("\n".join(lines) + "\n")


def build_import_libs():
    os.makedirs(DEFS, exist_ok=True)
    os.makedirs(OUT, exist_ok=True)
    u32_overrides = {
        "MapVirtualKeyExA": "U32CompatMapVirtualKeyExA",
        "EnumDisplayDevicesA": "U32CompatEnumDisplayDevicesA",
        "EnumDisplayDevicesW": "U32CompatEnumDisplayDevicesW",
        "GetCursorInfo": "U32CompatGetCursorInfo",
        "SystemParametersInfoA": "U32CompatSystemParametersInfoA",
        "SystemParametersInfoW": "U32CompatSystemParametersInfoW",
    }
    specs = [
        ("winsrv",  f"{NT_ROOT}/PRIVATE/WINDOWS/WINSRV/DAYTONA/WINSRV.DEF",  "WINSRV.DLL",  True,  None, None),
        ("user32",  f"{NT_ROOT}/PRIVATE/WINDOWS/USER/CLIENT/USER32.DEF",     "USER32.DLL",  False, USER32_COMPAT_EXPORTS, u32_overrides),
        ("user32p", f"{NT_ROOT}/PRIVATE/WINDOWS/USER/CLIENT/USER32.DEF",     "USER32.DLL",  True,  USER32_COMPAT_EXPORTS, u32_overrides),
        ("shell32", f"{NT_ROOT}/PRIVATE/WINDOWS/SHELL/LIBRARY/SHELL32.DEF",  "SHELL32.DLL", True,  SHELL32_COMPAT_EXPORTS, None),
        ("kbdus",   f"{NT_ROOT}/PRIVATE/WINDOWS/USER/KBDLYOUT/US/KBDUS.DEF", "KBDUS.DLL",   True,  None, None),
    ]
    ok = True
    for name, src, dll, kp, extra, ov in specs:
        dp = os.path.join(DEFS, f"{name}.def")
        clean_def(src, dp, dll, keep_private=kp, extra_exports=extra, overrides=ov)
        lp = os.path.join(OUT, f"{name}.lib")
        if not run([LLVMLIB, "/machine:arm64", f"/def:{dp}", f"/out:{lp}"], f"llvm-lib {name}.lib"):
            ok = False
    assert ok
    print(f"Built ARM64 import libs in {os.path.relpath(OUT, WS_ROOT)}")


def parse_sources_list(sources_file):
    """Return list of .c files referenced by SOURCES= in an NT SOURCES file."""
    base_dir = os.path.dirname(sources_file)
    srcs = []
    in_src = False
    with open(sources_file, "r", errors="ignore") as f:
        for line in f:
            s = line.strip()
            if s.startswith("#"):
                continue
            if s.startswith("SOURCES=") or s.startswith("SOURCES ="):
                in_src = True
                s = s.split("=", 1)[1].strip()
            if in_src:
                cont = s.endswith("\\")
                s = s.rstrip("\\").strip()
                if s:
                    for item in s.split():
                        if item.lower().endswith(".c"):
                            p = os.path.normpath(os.path.join(base_dir, item.replace("\\", "/")))
                            # Resolve case-insensitively on macOS/APFS or uppercase NT tree
                            if not os.path.exists(p):
                                up = os.path.join(os.path.dirname(p), os.path.basename(p).upper())
                                if os.path.exists(up):
                                    p = up
                            srcs.append(p)
                if not cont:
                    in_src = False
    return srcs


def compile_jobs(jobs, label=""):
    def do_one(j):
        src, obj, extra = j
        os.makedirs(os.path.dirname(obj), exist_ok=True)
        if not FORCE_CLEAN and os.path.exists(obj) and os.path.getmtime(obj) >= os.path.getmtime(src):
            return src, 0, ""
        cmd = CC_BASE + extra + ["-x", "c", "-c", src, "-o", obj]
        r = subprocess.run(cmd, capture_output=True, text=True)
        return src, r.returncode, r.stderr

    failed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for src, rc, err in ex.map(do_one, jobs):
            if rc != 0:
                failed += 1
                print(f"CC FAIL [{label}]: {os.path.relpath(src, WS_ROOT)}\n{err[:2000]}")
    if failed:
        print(f"[{label}] {failed}/{len(jobs)} files FAILED")
        return False
    print(f"[{label}] Compiled {len(jobs)} C files OK")
    return True


def compile_rc(rc_path, res_path, inc_dirs, extra_defs=None, cwd=None):
    os.makedirs(os.path.dirname(res_path), exist_ok=True)
    cmd = [
        LLVMRC, "/nologo", "/c", "1252",
        "/DRC_INVOKED=1", "/D_ARM64_=1", "/D_M_ARM64=1",
        "/DWIN32=100", "/DWINNT=1",
    ]
    if extra_defs:
        cmd += extra_defs
    for d in inc_dirs:
        cmd += ["/I", d]
    cmd += ["/fo", res_path, "--", rc_path]
    return run(cmd, f"llvm-rc {os.path.basename(res_path)}", cwd=cwd)


def build_resources():
    os.makedirs(RES_OUT, exist_ok=True)
    base_incs = [
        os.path.join(PORT, "gen/inc"),
        GEN,
        os.path.join(NT_ROOT, "PRIVATE/WINDOWS/INC"),
        os.path.join(NT_ROOT, "PRIVATE/INC"),
        os.path.join(NT_ROOT, "PUBLIC/OAK/INC"),
        os.path.join(NT_ROOT, "PUBLIC/SDK/INC"),
        os.path.join(NT_ROOT, "PUBLIC/SDK/INC/CRT"),
    ]

    # Clean 1994 RC.EXE quirks in WINCON/SERVER/RES.RC into GEN/wincon_res.rc
    wincon_rc_src = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/WINCON/SERVER/RES.RC")
    wincon_rc_gen = os.path.join(GEN, "wincon_res.rc")
    with open(wincon_rc_src, "rb") as f:
        raw = f.read().decode("latin1").replace("\r\n", "\n")
    raw = raw.replace(".\n\\r\\r", ".\\n\\r\\r")
    raw = raw.replace("EDITTEXT,", "EDITTEXT")
    raw = re.sub(r'(RADIOBUTTON[^\n]+),\s*\n', r'\1\n', raw)
    with open(wincon_rc_gen, "w", encoding="latin1") as f:
        f.write(raw)

    # Normalize backslash asset paths in USER/SERVER/RES.RC into GEN/usersrv_res.rc
    user_srv_rc_src = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/SERVER/RES.RC")
    user_srv_rc_gen = os.path.join(GEN, "usersrv_res.rc")
    with open(user_srv_rc_src, "rb") as f:
        us_raw = f.read().decode("latin1").replace("\r\n", "\n")
    for sub in ("rcscale", "rc96dpi", "rc120dpi", "cursicon"):
        us_raw = us_raw.replace(f"{sub}\\\\", f"{sub}/")
    with open(user_srv_rc_gen, "w", encoding="latin1") as f:
        f.write(us_raw)

    # Normalize backslash asset paths in PROGMN.RC into GEN/progmn_clean.rc
    pm_rc_src = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/PROGMAN/PROGMN.RC")
    pm_rc_gen = os.path.join(GEN, "progmn_clean.rc")
    with open(pm_rc_src, "rb") as f:
        pm_raw = f.read().decode("latin1").replace("\r\n", "\n")
    pm_raw = re.sub(
        r'(?i)(ICON|BITMAP|CURSOR)\s+([A-Za-z0-9_]+\\[^\s\n]+)',
        lambda m: m.group(1) + ' "' + m.group(2).replace("\\", "/") + '"',
        pm_raw,
    )
    with open(pm_rc_gen, "w", encoding="latin1") as f:
        f.write(pm_raw)

    # Generate cleaned WINSRV wrapper .rc in GEN pointing to authentic NT-782 resources
    winsrv_rc_gen = os.path.join(GEN, "winsrv.rc")
    winsrv_fnt = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/WINSRV/VGASYS.FNT")
    with open(winsrv_rc_gen, "w") as f:
        f.write(
            '#define OEMRESOURCE 1\n'
            '#include <windows.h>\n'
            f'1001 FONT "{winsrv_fnt}"\n'
            '#include <ntverp.h>\n'
            f'#include "{wincon_rc_gen}"\n'
            f'#include "{user_srv_rc_gen}"\n'
            '#define VER_FILETYPE VFT_DLL\n'
            '#define VER_FILESUBTYPE VFT2_UNKNOWN\n'
            '#define VER_FILEDESCRIPTION_STR "Windows Server DLL"\n'
            '#define VER_INTERNALNAME_STR "winsrv"\n'
            '#define VER_ORIGINALFILENAME_STR "winsrv.dll"\n'
            '#include "common.ver"\n'
        )

    rc_jobs = [
        (
            "kbdus.res",
            os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/KBDLYOUT/US/US.RC"),
            [os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/KBDLYOUT/US"),
             os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/INC")] + base_incs,
            os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/KBDLYOUT/US"),
            None,
        ),
        (
            "user32.res",
            os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/CLIENT/RES.RC"),
            [os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/CLIENT"),
             os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/INC")] + base_incs,
            os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/CLIENT"),
            ["/DUNICODE=1", "/D_USER32_=1"],
        ),
        (
            "winsrv.res",
            winsrv_rc_gen,
            [os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/SERVER"),
             os.path.join(NT_ROOT, "PRIVATE/WINDOWS/WINCON/SERVER"),
             os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/INC"),
             os.path.join(NT_ROOT, "PRIVATE/WINDOWS/WINSRV")] + base_incs,
            os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/SERVER"),
            ["/DUNICODE=1", "/DOEMRESOURCE=1"],
        ),
        (
            "shell32.res",
            os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY/RES.RC"),
            [os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY")] + base_incs,
            os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY"),
            ["/DUNICODE=1"],
        ),
        (
            "winver.res",
            os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/WINVER/RES.RC"),
            [os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/WINVER"),
             os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY")] + base_incs,
            os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/WINVER"),
            None,
        ),
        (
            "progman.res",
            pm_rc_gen,
            [os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/PROGMAN"),
             os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY"),
             os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/USERPRI"),
             os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/INC")] + base_incs,
            os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/PROGMAN"),
            ["/DUNICODE=1"],
        ),
    ]

    ok = True
    for name, rc_p, incs, cwd, defs in rc_jobs:
        out_p = os.path.join(RES_OUT, name)
        if not compile_rc(rc_p, out_p, incs, extra_defs=defs, cwd=cwd):
            ok = False
        else:
            print(f"Built {name} ({os.path.getsize(out_p)} bytes)")
    return ok


def build_kbdus():
    u_inc = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/INC")
    kbd_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/KBDLYOUT/US")
    extra = ["-std=gnu89", f"-I{kbd_dir}", f"-I{u_inc}"] + COMMON_DEFS + COMMON_INC
    obj = os.path.join(OBJS, "kbdus/kbdus.obj")
    if not compile_jobs([(os.path.join(kbd_dir, "KBDUS.C"), obj, extra)], "KBDUS"):
        return False
    res = os.path.join(RES_OUT, "kbdus.res")
    dll = os.path.join(OUT, "KBDUS.DLL")
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/dll", "/nodefaultlib",
        "/noentry", "/base:0x5FFF0000", "/fixed:no",
        f"/def:{DEFS}/kbdus.def",
        f"/out:{dll}", obj, res,
    ], "link KBDUS.DLL")
    if ok:
        print(f"Built KBDUS.DLL ({os.path.getsize(dll)} bytes)")
    return ok


def build_user32(compile_only=False):
    cli_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/CLIENT")
    u_inc = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/INC")
    srcs = parse_sources_list(os.path.join(cli_dir, "SOURCES"))
    srcs = [s for s in srcs if os.path.basename(s).lower() != "dispcb.c"]
    srcs.append(os.path.join(GEN, "dispcb.c"))

    base_extra = ["-std=gnu89", f"-I{cli_dir}", f"-I{u_inc}", "-D_USER32_=1"] + COMMON_DEFS + COMMON_INC
    jobs = []
    objs = []
    for src in srcs:
        bn = os.path.basename(src).lower()
        if bn in ("clienta.c", "csenda.c"):
            extra = list(base_extra)  # ANSI builds (no -DUNICODE)
        else:
            extra = base_extra + ["-DUNICODE=1", "-D_UNICODE=1"]
        obj = os.path.join(OBJS, "user32", bn + ".obj")
        jobs.append((src, obj, extra))
        objs.append(obj)

    u32_compat_c = os.path.join(PORT, "user/user32_compat.c")
    u32_compat_o = os.path.join(OBJS, "user32/user32_compat.obj")
    u32_compat_extra = ["-std=gnu99", f"-I{cli_dir}", f"-I{u_inc}", "-D_USER32_=1", "-DUNICODE=1", "-D_UNICODE=1"] + COMMON_DEFS + COMMON_INC
    jobs.append((u32_compat_c, u32_compat_o, u32_compat_extra))
    objs.append(u32_compat_o)

    if not compile_jobs(jobs, "USER32"):
        return False
    if compile_only:
        return True

    dll = os.path.join(OUT, "USER32.DLL")
    res = os.path.join(RES_OUT, "user32.res")
    libs = [
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "ntdll.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
        os.path.join(GDI_OUT, "gdi32p.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/dll", "/nodefaultlib",
        "/errorlimit:0", "/base:0x77D00000", "/fixed:no",
        "/entry:UserClientDllInitialize",
        f"/def:{DEFS}/user32p.def",
        f"/implib:{OUT}/user32p_linked.lib",
        f"/out:{dll}", res,
    ] + objs + libs, "link USER32.DLL")
    if ok:
        print(f"Built USER32.DLL ({os.path.getsize(dll)} bytes)")
    return ok


def build_usersrv():
    srv_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/SERVER")
    cli_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/CLIENT")
    u_inc = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/INC")
    srcs = parse_sources_list(os.path.join(srv_dir, "SOURCES"))
    # Remove dispcf.c/callcf.c if resolved under srv_dir (we generate them in GEN)
    srcs = [s for s in srcs if os.path.basename(s).lower() not in ("dispcf.c", "callcf.c")]
    srcs.append(os.path.join(GEN, "dispcf.c"))
    srcs.append(os.path.join(GEN, "callcf.c"))

    extra = [
        "-std=gnu89",
        f"-I{srv_dir}", f"-I{u_inc}", f"-I{cli_dir}",
        "-DUNICODE=1", "-D_UNICODE=1",
    ] + COMMON_DEFS + COMMON_INC

    jobs = []
    objs = []
    for src in srcs:
        bn = os.path.basename(src).lower()
        obj = os.path.join(OBJS, "usersrv", bn + ".obj")
        jobs.append((src, obj, extra))
        objs.append(obj)

    if not compile_jobs(jobs, "USERSRV"):
        return False

    lib = os.path.join(OUT, "usersrvl.lib")
    ok = run([LLVMLIB, "/machine:arm64", f"/out:{lib}"] + objs, "llvm-lib usersrvl.lib")
    if ok:
        print(f"Built usersrvl.lib ({os.path.getsize(lib)} bytes)")
    return ok


def build_consrv():
    con_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/WINCON/SERVER")
    con_inc = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/WINCON/INC")
    srv_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/SERVER")
    u_inc = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/INC")
    srcs = [
        os.path.join(con_dir, f) for f in (
            "BITMAP.C", "CLIPBRD.C", "CMDLINE.C", "CURSOR.C", "DIRECTIO.C",
            "FONTDLG.C", "GETSET.C", "HANDLE.C", "INPUT.C", "MENU.C",
            "MISC.C", "OUTPUT.C", "PRIVATE.C", "RESIZE.C", "SHARE.C",
            "SRVINIT.C", "SRVVDM.C", "STREAM.C",
        )
    ]
    extra = [
        "-std=gnu89",
        f"-I{con_dir}", f"-I{con_inc}", f"-I{srv_dir}", f"-I{u_inc}",
        "-DUNICODE=1", "-D_UNICODE=1",
    ] + COMMON_DEFS + COMMON_INC

    jobs = [(s, os.path.join(OBJS, "consrv", os.path.basename(s).lower() + ".obj"), extra) for s in srcs]
    objs = [j[1] for j in jobs]
    if not compile_jobs(jobs, "CONSRV"):
        return False

    lib = os.path.join(OUT, "consrvl.lib")
    ok = run([LLVMLIB, "/machine:arm64", f"/out:{lib}"] + objs, "llvm-lib consrvl.lib")
    if ok:
        print(f"Built consrvl.lib ({os.path.getsize(lib)} bytes)")
    return ok


def build_winsrv(compile_only=False, skip_usersrv=False, skip_consrv=False):
    if not skip_usersrv:
        if not build_usersrv():
            return False
    if not skip_consrv:
        if not build_consrv():
            return False

    winsrv_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/WINSRV")
    srv_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/SERVER")
    u_inc = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/USER/INC")
    gl_extra = ["-std=gnu89", "-DOPENGL_STUBS=1", f"-I{srv_dir}", f"-I{u_inc}"] + COMMON_DEFS + COMMON_INC
    ent_extra = ["-std=gnu99", "-DUNICODE=1", f"-I{srv_dir}", f"-I{u_inc}"] + COMMON_DEFS + COMMON_INC

    gl_obj = os.path.join(OBJS, "winsrv/glstubs.obj")
    ent_obj = os.path.join(OBJS, "winsrv/winsrv_entry.obj")
    if not compile_jobs([
        (os.path.join(winsrv_dir, "GLSTUBS.C"), gl_obj, gl_extra),
        (os.path.join(PORT, "user_shell/winsrv_entry.c"), ent_obj, ent_extra),
    ], "WINSRV_GL_ENTRY"):
        return False

    if compile_only:
        return True

    gdi_libs_names = [
        "gdisrvl.lib", "fscaler.lib", "ttfd.lib", "bmfd.lib",
        "vtfd.lib", "efloat.lib", "halftone.lib",
    ]
    gdi_libs = [os.path.join(GDI_OUT, n) for n in gdi_libs_names]
    missing_gdi = [n for n, p in zip(gdi_libs_names, gdi_libs) if not os.path.exists(p)]
    if missing_gdi:
        print(f"SKIP link WINSRV.DLL: waiting on @gdi static libs: {missing_gdi}")
        return True

    rt_libs = [
        os.path.join(RT_OUT, "basesrv.lib"),
        os.path.join(RT_OUT, "csrsrv.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "advapi32.lib"),
        os.path.join(RT_OUT, "winspool.lib"),
        os.path.join(RT_OUT, "ntdll.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    dll = os.path.join(OUT, "WINSRV.DLL")
    res = os.path.join(RES_OUT, "winsrv.res")
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/dll", "/nodefaultlib",
        "/errorlimit:0", "/entry:WinSrvDllMain", "/base:0x5F000000", "/fixed:no",
        f"/def:{DEFS}/winsrv.def",
        f"/implib:{OUT}/winsrv_linked.lib",
        f"/out:{dll}",
        res, gl_obj, ent_obj,
        os.path.join(OUT, "usersrvl.lib"),
        os.path.join(OUT, "consrvl.lib"),
        os.path.join(OUT, "user32p.lib"),
    ] + gdi_libs + rt_libs, "link WINSRV.DLL")
    if ok:
        print(f"Built WINSRV.DLL ({os.path.getsize(dll)} bytes)")
    return ok


def build_pwin32():
    p32_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/PORT1632")
    extra = ["-std=gnu89", f"-I{p32_dir}"] + COMMON_DEFS + COMMON_INC
    obj = os.path.join(OBJS, "pwin32/pwin32.obj")
    if not compile_jobs([(os.path.join(p32_dir, "PWIN32.C"), obj, extra)], "PWIN32"):
        return False
    lib = os.path.join(OUT, "pwin32.lib")
    ok = run([LLVMLIB, "/machine:arm64", f"/out:{lib}", obj], "llvm-lib pwin32.lib")
    if ok:
        print(f"Built pwin32.lib ({os.path.getsize(lib)} bytes)")
    return ok


def build_shell32(compile_only=False):
    sh_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY")
    srcs = parse_sources_list(os.path.join(sh_dir, "SOURCES"))
    extra = [
        "-std=gnu89", f"-I{sh_dir}",
        "-DUNICODE=1", "-D_UNICODE=1",
    ] + COMMON_DEFS + COMMON_INC
    jobs = [(s, os.path.join(OBJS, "shell32", os.path.basename(s).lower() + ".obj"), extra) for s in srcs]
    sh_compat_c = os.path.join(PORT, "user/shell32_compat.c")
    sh_compat_o = os.path.join(OBJS, "shell32/shell32_compat.obj")
    sh_compat_extra = ["-std=gnu99", f"-I{sh_dir}", "-DUNICODE=1", "-D_UNICODE=1"] + COMMON_DEFS + COMMON_INC
    jobs.append((sh_compat_c, sh_compat_o, sh_compat_extra))
    objs = [j[1] for j in jobs]
    if not compile_jobs(jobs, "SHELL32"):
        return False
    if compile_only:
        return True

    dll = os.path.join(OUT, "SHELL32.DLL")
    res = os.path.join(RES_OUT, "shell32.res")
    libs = [
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "advapi32.lib"),
        os.path.join(RT_OUT, "ntdll.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/dll", "/nodefaultlib",
        "/errorlimit:0", "/base:0x77C00000", "/fixed:no",
        "/entry:LibMain",
        f"/def:{DEFS}/shell32.def",
        f"/implib:{OUT}/shell32_linked.lib",
        f"/out:{dll}", res,
    ] + objs + libs, "link SHELL32.DLL")
    if ok:
        print(f"Built SHELL32.DLL ({os.path.getsize(dll)} bytes)")
    return ok


def build_wincrt_objs():
    extra = ["-std=gnu99"] + COMMON_DEFS + COMMON_INC
    winmain_obj = os.path.join(OBJS, "crt/winmain_crt.obj")
    main_obj = os.path.join(OBJS, "crt/main_crt.obj")
    src = os.path.join(PORT, "user_shell/wincrt_entry.c")
    ok = compile_jobs([
        (src, winmain_obj, extra + ["-DBUILD_WINMAIN_STARTUP=1"]),
        (src, main_obj, extra + ["-DBUILD_MAIN_STARTUP=1"]),
    ], "WINCRT_ENTRY")
    return ok, winmain_obj, main_obj


def build_testapp(compile_only=False):
    ok, winmain_obj, _ = build_wincrt_objs()
    if not ok:
        return False
    src = os.path.join(PORT, "user_shell/win32_hello.c")
    obj = os.path.join(OBJS, "testapp/win32_hello.obj")
    extra = ["-std=gnu99", "-DUNICODE=1", "-D_UNICODE=1"] + COMMON_DEFS + COMMON_INC
    if not compile_jobs([(src, obj, extra)], "WIN32TST"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "WIN32TST.EXE")
    libs = [
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x40000,0x10000",
        f"/out:{exe}", winmain_obj, obj,
    ] + libs, "link WIN32TST.EXE")
    if ok:
        print(f"Built WIN32TST.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_winver(compile_only=False):
    ok, winmain_obj, _ = build_wincrt_objs()
    if not ok:
        return False
    wv_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/WINVER")
    sh_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY")
    extra = ["-std=gnu89", f"-I{wv_dir}", f"-I{sh_dir}"] + COMMON_DEFS + COMMON_INC
    obj = os.path.join(OBJS, "winver/winver.obj")
    if not compile_jobs([(os.path.join(wv_dir, "WINVER.C"), obj, extra)], "WINVER"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "WINVER.EXE")
    res = os.path.join(RES_OUT, "winver.res")
    libs = [
        os.path.join(OUT, "pwin32.lib"),
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x40000,0x10000",
        f"/out:{exe}", res, winmain_obj, obj,
    ] + libs, "link WINVER.EXE")
    if ok:
        print(f"Built WINVER.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_progman(compile_only=False):
    ok, _, main_obj = build_wincrt_objs()
    if not ok:
        return False
    pm_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/PROGMAN")
    sh_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY")
    up_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/USERPRI")
    sh_inc = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/INC")
    srcs = parse_sources_list(os.path.join(pm_dir, "SOURCES"))
    srcs.append(os.path.join(up_dir, "UNICRT.C"))
    srcs.append(os.path.join(up_dir, "UNIFILE.C"))

    extra = [
        "-std=gnu89",
        f"-I{pm_dir}", f"-I{sh_dir}", f"-I{up_dir}", f"-I{sh_inc}",
        "-DUNICODE=1", "-D_UNICODE=1", "-DW3=1",
    ] + COMMON_DEFS + COMMON_INC

    jobs = [(s, os.path.join(OBJS, "progman", os.path.basename(s).lower() + ".obj"), extra) for s in srcs]
    objs = [j[1] for j in jobs]
    if not compile_jobs(jobs, "PROGMAN"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "PROGMAN.EXE")
    res = os.path.join(RES_OUT, "progman.res")
    libs = [
        os.path.join(OUT, "pwin32.lib"),
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32p.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "advapi32.lib"),
        os.path.join(RT_OUT, "ntdll.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:mainCRTStartup", "/stack:0x80000,0x10000",
        f"/out:{exe}", res, main_obj,
    ] + objs + libs, "link PROGMAN.EXE")
    if ok:
        print(f"Built PROGMAN.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_winlogon(compile_only=False):
    ok, winmain_obj, _ = build_wincrt_objs()
    if not ok:
        return False
    src = os.path.join(PORT, "user_shell/winlogon_bringup.c")
    obj = os.path.join(OBJS, "winlogon/winlogon_bringup.obj")
    extra = ["-std=gnu99", "-DUNICODE=1", "-D_UNICODE=1"] + COMMON_DEFS + COMMON_INC
    if not compile_jobs([(src, obj, extra)], "WINLOGON"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "WINLOGON.EXE")
    libs = [
        os.path.join(OUT, "user32p.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "ntdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x40000,0x10000",
        f"/out:{exe}", winmain_obj, obj,
    ] + libs, "link WINLOGON.EXE")
    if ok:
        print(f"Built WINLOGON.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_taskman(compile_only=False):
    ok, _, main_obj = build_wincrt_objs()
    if not ok:
        return False
    tm_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/TASKMAN")
    sh_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY")
    res_p = os.path.join(RES_OUT, "taskman.res")
    base_incs = [
        tm_dir, sh_dir,
        os.path.join(PORT, "gen/inc"), GEN,
        os.path.join(NT_ROOT, "PRIVATE/WINDOWS/INC"),
        os.path.join(NT_ROOT, "PRIVATE/INC"),
        os.path.join(NT_ROOT, "PUBLIC/OAK/INC"),
        os.path.join(NT_ROOT, "PUBLIC/SDK/INC"),
        os.path.join(NT_ROOT, "PUBLIC/SDK/INC/CRT"),
    ]
    if not compile_rc(os.path.join(tm_dir, "TASKMN.RC"), res_p, base_incs, cwd=tm_dir):
        return False
    print(f"Built taskman.res ({os.path.getsize(res_p)} bytes)")
    extra = ["-std=gnu89", f"-I{tm_dir}", f"-I{sh_dir}"] + COMMON_DEFS + COMMON_INC
    obj = os.path.join(OBJS, "taskman/taskman.obj")
    if not compile_jobs([(os.path.join(tm_dir, "TASKMAN.C"), obj, extra)], "TASKMAN"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "TASKMAN.EXE")
    libs = [
        os.path.join(OUT, "user32p.lib"),
        os.path.join(OUT, "shell32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "advapi32.lib"),
        os.path.join(RT_OUT, "ntdll.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:mainCRTStartup", "/stack:0x40000,0x10000",
        f"/out:{exe}", res_p, main_obj, obj,
    ] + libs, "link TASKMAN.EXE")
    if ok:
        print(f"Built TASKMAN.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_calc(compile_only=False):
    ok, winmain_obj, _ = build_wincrt_objs()
    if not ok:
        return False
    calc_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/ACCESORY/CALC")
    up_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/USERPRI")
    sh_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY")
    sh_inc = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/INC")
    res_p = os.path.join(RES_OUT, "calc.res")
    base_incs = [
        calc_dir, up_dir, sh_dir, sh_inc,
        os.path.join(PORT, "gen/inc"), GEN,
        os.path.join(NT_ROOT, "PRIVATE/WINDOWS/INC"),
        os.path.join(NT_ROOT, "PRIVATE/INC"),
        os.path.join(NT_ROOT, "PUBLIC/OAK/INC"),
        os.path.join(NT_ROOT, "PUBLIC/SDK/INC"),
        os.path.join(NT_ROOT, "PUBLIC/SDK/INC/CRT"),
    ]
    if not compile_rc(os.path.join(calc_dir, "CALCRC.RC"), res_p, base_incs,
                      extra_defs=["/DUNICODE=1"], cwd=calc_dir):
        return False
    print(f"Built calc.res ({os.path.getsize(res_p)} bytes)")
    srcs = parse_sources_list(os.path.join(calc_dir, "SOURCES"))
    srcs.append(os.path.join(up_dir, "UNICRT.C"))
    srcs.append(os.path.join(up_dir, "UNIFILE.C"))
    extra = [
        "-std=gnu89",
        f"-I{calc_dir}", f"-I{up_dir}", f"-I{sh_dir}", f"-I{sh_inc}",
        "-DUNICODE=1", "-D_UNICODE=1", "-DW3=1",
    ] + COMMON_DEFS + COMMON_INC
    jobs = [(s, os.path.join(OBJS, "calc", os.path.basename(s).lower() + ".obj"), extra) for s in srcs]
    objs = [j[1] for j in jobs]
    if not compile_jobs(jobs, "CALC"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "CALC.EXE")
    libs = [
        os.path.join(OUT, "pwin32.lib"),
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x40000,0x10000",
        f"/out:{exe}", res_p, winmain_obj,
    ] + objs + libs, "link CALC.EXE")
    if ok:
        print(f"Built CALC.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def sanitize_rc_text(txt):
    """Normalize 1994 Microsoft RC.EXE syntax quirks for llvm-rc."""
    txt = txt.replace("\r\n", "\n")
    # Remove KLUDGE preprocessor marker used by SOL.RC
    txt = txt.replace("KLUDGE#", "#")
    # Convert `rcinclude foo` to `#include "foo"`
    txt = re.sub(r'(?im)^\s*rcinclude\s+([^\s\n]+)', lambda m: f'#include "{m.group(1).strip(chr(34))}"', txt)
    # Convert `;` comment lines to `//`
    txt = re.sub(r'(?m)^(\s*);', r'\1//', txt)
    # Fix multiline double-quoted strings (count unescaped quotes outside /* */ comments)
    lines = txt.split("\n")
    joined = []
    i = 0
    in_blk_comment = False
    while i < len(lines):
        line = lines[i]
        # Track /* ... */ simply
        s = line
        if in_blk_comment:
            end_c = s.find("*/")
            if end_c != -1:
                in_blk_comment = False
                s = s[end_c + 2:]
            else:
                joined.append(line)
                i += 1
                continue
        # Strip inline /* ... */ and // comments for quote counting
        s_clean = re.sub(r'/\*.*?\*/', '', s)
        if '/*' in s_clean:
            s_clean = s_clean[:s_clean.index('/*')]
            in_blk_comment = True
        if '//' in s_clean:
            # only outside quotes
            pass
        # Count quotes outside // comments
        q = 0
        in_q = False
        idx = 0
        while idx < len(s_clean):
            ch = s_clean[idx]
            if not in_q and s_clean[idx:idx+2] == '//':
                break
            if ch == '"':
                if in_q and idx + 1 < len(s_clean) and s_clean[idx+1] == '"':
                    idx += 2
                    continue
                in_q = not in_q
                q += 1
            idx += 1
        while (q % 2 == 1) and (i + 1 < len(lines)):
            i += 1
            nxt = lines[i].lstrip()
            line = line + nxt
            idx2 = 0
            while idx2 < len(nxt):
                ch = nxt[idx2]
                if not in_q and nxt[idx2:idx2+2] == '//':
                    break
                if ch == '"':
                    if in_q and idx2 + 1 < len(nxt) and nxt[idx2+1] == '"':
                        idx2 += 2
                        continue
                    in_q = not in_q
                    q += 1
                idx2 += 1
        joined.append(line)
        i += 1
    txt = "\n".join(joined)
    # Normalize asset backslash paths (BITMAP/ICON/CURSOR/FONT/RCDATA foo\bar.ext -> "foo/bar.ext")
    txt = re.sub(
        r'(?im)(^[^\n]*?\b(?:ICON|BITMAP|CURSOR)\b(?:\s+(?:PRELOAD|LOADONCALL|FIXED|MOVEABLE|DISCARDABLE|PURE|IMPURE))*\s+)([A-Za-z0-9_.\-]+\\[^\s,\n]+)',
        lambda m: m.group(1) + m.group(2).replace("\\", "/"),
        txt,
    )
    # Fix missing comma after FONT size: `FONT 8 "Helv"` -> `FONT 8, "Helv"`
    txt = re.sub(r'(?im)^(\s*FONT\s+\d+)\s+"', r'\1, "', txt)
    # Fix missing comma in MENUITEM "text" ID -> MENUITEM "text", ID
    txt = re.sub(r'(?im)^(\s*MENUITEM\s+"(?:[^"]|"")*")\s+([A-Za-z0-9_\(])', r'\1, \2', txt)
    # Fix missing comma in dialog controls: `CTEXT "..." -1,` / `DEFPUSHBUTTON "..." IDOK,` / `LTEXT "..." ID,`
    txt = re.sub(
        r'(?im)^(\s*(?:CTEXT|LTEXT|RTEXT|DEFPUSHBUTTON|PUSHBUTTON|CHECKBOX|AUTOCHECKBOX|RADIOBUTTON|AUTORADIOBUTTON|GROUPBOX)\s+"(?:[^"]|"")*")\s+([\-A-Za-z0-9_\(])',
        r'\1, \2',
        txt,
    )
    # Fix missing comma in STRINGTABLE entries: `IDS_FOO "bar"` or `MYFONT + 31 "bar"`
    txt = re.sub(r'(?im)^(\s*(?:IDS_[A-Za-z0-9_]+|ID_[A-Za-z0-9_]+|[A-Za-z_][A-Za-z0-9_]*\s*\+\s*\d+|\d+))\s+"', r'\1, "', txt)
    # Fix missing comma in ICON control statements: `ICON 32515 -1,` -> `ICON 32515, -1,`
    txt = re.sub(r'(?im)^(\s*ICON\s+(?:"(?:[^"]|"")*"|\d+))\s+([\-A-Za-z0-9_])', r'\1, \2', txt)
    # Fix missing comma after control ID in MAIN.RC: `RTEXT "Short", FOO 73,` -> `RTEXT "Short", FOO, 73,`
    txt = re.sub(r'(?im)^(\s*(?:RTEXT|LTEXT|CTEXT)\s+"(?:[^"]|"")*"\s*,\s*[A-Za-z_][A-Za-z0-9_]*)\s+(\d+,)', r'\1, \2', txt)
    # Fix missing | between BS_AUTOCHECKBOX and WS_CHILD in WINFILE.DLG
    txt = re.sub(r'\bBS_AUTOCHECKBOX\s+WS_CHILD\b', 'BS_AUTOCHECKBOX | WS_CHILD', txt)
    # Remove stray trailing commas on RADIOBUTTON/AUTORADIOBUTTON ONLY when next line is NOT a style continuation
    txt = re.sub(
        r'(?im)^(\s*(?:AUTO)?RADIOBUTTON[^\n]+),\s*\n(?=\s*(?:END|\}|CONTROL|LTEXT|RTEXT|CTEXT|DEFPUSHBUTTON|PUSHBUTTON|CHECKBOX|AUTOCHECKBOX|RADIOBUTTON|AUTORADIOBUTTON|GROUPBOX|EDITTEXT|LISTBOX|COMBOBOX|SCROLLBAR|ICON|MENUITEM|POPUP)\b)',
        r'\1\n',
        txt,
    )
    txt = re.sub(r'(?im)^(\s*MENUITEM\s+"(?:[^"]|"")*"\s*,\s*[^,\n]+),\s*$', r'\1', txt)
    # Remove stray trailing semicolons after closing quotes in STRINGTABLE entries
    txt = re.sub(r'(?m)"\s*;\s*$', '"', txt)
    txt = txt.replace("EDITTEXT,", "EDITTEXT")
    return txt


def sanitize_rc_tree(rc_path, app_name, src_dir, extra_dirs=None):
    """Recursively sanitize rc_path and local .dlg/.inc/.rch/.rc includes into GEN/rc_clean/<app_name>/."""
    out_dir = os.path.join(GEN, "rc_clean", app_name.lower())
    os.makedirs(out_dir, exist_ok=True)
    search_dirs = [src_dir] + (extra_dirs or [])
    visited = set()

    def process_file(src_file, out_name):
        if out_name.lower() in visited:
            return os.path.join(out_dir, out_name)
        visited.add(out_name.lower())
        with open(src_file, "rb") as f:
            raw = f.read().decode("cp1252", errors="replace")
        cleaned = sanitize_rc_text(raw)
        # Find local includes (.dlg, .inc, .rch, .rc, .rcv, .db, .s) and sanitize them too
        for inc_m in re.finditer(r'(?im)^\s*#\s*include\s+"([^"]+)"', cleaned):
            inc_name = inc_m.group(1)
            ext = os.path.splitext(inc_name)[1].lower()
            if ext in (".dlg", ".inc", ".rch", ".rc", ".rcv", ".db", ".s"):
                for sd in search_dirs:
                    cand = os.path.join(sd, inc_name)
                    if os.path.isfile(cand):
                        process_file(cand, os.path.basename(inc_name))
                        break
                    # case-insensitive match on disk
                    if os.path.isdir(sd):
                        for e in os.listdir(sd):
                            if e.lower() == os.path.basename(inc_name).lower():
                                process_file(os.path.join(sd, e), os.path.basename(inc_name))
                                break
        dst = os.path.join(out_dir, out_name)
        with open(dst, "w", encoding="cp1252", errors="replace") as f:
            f.write(cleaned)
        return dst

    root_out = process_file(rc_path, os.path.basename(rc_path))
    return root_out, out_dir


def base_rc_includes():
    return [
        os.path.join(PORT, "gen/inc"),
        GEN,
        os.path.join(NT_ROOT, "PRIVATE/WINDOWS/INC"),
        os.path.join(NT_ROOT, "PRIVATE/INC"),
        os.path.join(NT_ROOT, "PUBLIC/OAK/INC"),
        os.path.join(NT_ROOT, "PUBLIC/SDK/INC"),
        os.path.join(NT_ROOT, "PUBLIC/SDK/INC/CRT"),
    ]


def build_userpri():
    up_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/USERPRI")
    extra = ["-std=gnu89", f"-I{up_dir}", "-DUNICODE=1", "-D_UNICODE=1"] + COMMON_DEFS + COMMON_INC
    jobs = [
        (os.path.join(up_dir, "UNICRT.C"), os.path.join(OBJS, "userpri/unicrt.obj"), extra),
        (os.path.join(up_dir, "UNIFILE.C"), os.path.join(OBJS, "userpri/unifile.obj"), extra),
    ]
    if not compile_jobs(jobs, "USERPRI"):
        return False
    lib = os.path.join(OUT, "userpri.lib")
    ok = run([LLVMLIB, "/machine:arm64", f"/out:{lib}"] + [j[1] for j in jobs], "llvm-lib userpri.lib")
    if ok:
        print(f"Built userpri.lib ({os.path.getsize(lib)} bytes)")
    return ok


def build_prsinf():
    pi_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/PRSINF")
    extra = ["-std=gnu89", f"-I{pi_dir}", "-DUNICODE=1", "-D_UNICODE=1"] + COMMON_DEFS + COMMON_INC
    jobs = [
        (os.path.join(pi_dir, "PRSINF.C"), os.path.join(OBJS, "prsinf/prsinf.obj"), extra),
        (os.path.join(pi_dir, "SPINF.C"), os.path.join(OBJS, "prsinf/spinf.obj"), extra),
    ]
    if not compile_jobs(jobs, "PRSINF"):
        return False
    lib = os.path.join(OUT, "prsinf.lib")
    ok = run([LLVMLIB, "/machine:arm64", f"/out:{lib}"] + [j[1] for j in jobs], "llvm-lib prsinf.lib")
    if ok:
        print(f"Built prsinf.lib ({os.path.getsize(lib)} bytes)")
    return ok


def build_cards(compile_only=False):
    c_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/EP/CARDDLL")
    ep_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/EP")
    clean_rc, rc_dir = sanitize_rc_tree(os.path.join(c_dir, "RES.RC"), "cards", c_dir)
    res_p = os.path.join(RES_OUT, "cards.res")
    if not compile_rc(clean_rc, res_p, [rc_dir, c_dir, ep_dir] + base_rc_includes(), cwd=c_dir):
        return False
    print(f"Built cards.res ({os.path.getsize(res_p)} bytes)")

    extra = ["-std=gnu89", f"-I{c_dir}", f"-I{ep_dir}"] + COMMON_DEFS + COMMON_INC
    obj = os.path.join(OBJS, "cards/cards.obj")
    if not compile_jobs([(os.path.join(c_dir, "CARDS.C"), obj, extra)], "CARDS"):
        return False
    if compile_only:
        return True

    os.makedirs(DEFS, exist_ok=True)
    def_p = os.path.join(DEFS, "cards.def")
    clean_def(os.path.join(c_dir, "CARDS.DEF"), def_p, "CARDS.DLL")
    dll = os.path.join(OUT, "CARDS.DLL")
    libs = [
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/dll", "/nodefaultlib",
        "/errorlimit:0", "/base:0x60200000", "/fixed:no",
        "/entry:LibMain",
        f"/def:{def_p}",
        f"/implib:{OUT}/cards.lib",
        f"/out:{dll}", res_p, obj,
    ] + libs, "link CARDS.DLL")
    if ok:
        print(f"Built CARDS.DLL ({os.path.getsize(dll)} bytes)")
    return ok


def build_sol(compile_only=False):
    ok, winmain_obj, _ = build_wincrt_objs()
    if not ok:
        return False
    sol_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/GAMES/SOL")
    sol_gen = os.path.join(GEN, "sol")
    os.makedirs(sol_gen, exist_ok=True)
    # Build host solidpp tool from authentic NT-782 SOLIDPP.C
    solidpp = os.path.join(sol_gen, "solidpp")
    if not run(["cc", "-x", "c", "-std=gnu89", "-Wno-everything", os.path.join(sol_dir, "SOLIDPP.C"), "-o", solidpp], "host cc solidpp"):
        return False
    for args_pp in [
        [solidpp, os.path.join(sol_dir, "COL.TXT"), os.path.join(sol_gen, "col.msg")],
        [solidpp, os.path.join(sol_dir, "GAME.TXT"), os.path.join(sol_gen, "game.msg")],
        [solidpp, os.path.join(sol_dir, "SOL.TXT"), os.path.join(sol_gen, "solid.h"), os.path.join(sol_gen, "sol.s")],
    ]:
        if not run(args_pp, "solidpp"):
            return False

    # Normalize negative 16-bit Win16 Help menu IDs (-1, -33, -4) to 16-bit unsigned for llvm-rc
    solid_h = os.path.join(sol_gen, "solid.h")
    with open(solid_h, "r", encoding="cp1252", errors="replace") as f:
        sh_txt = f.read()
    sh_txt = re.sub(r'(#define\s+idsHelp\w+\s+)-(\d+)', lambda m: f"{m.group(1)}0x{(0x10000 - int(m.group(2))) & 0xFFFF:04X}", sh_txt)
    with open(solid_h, "w", encoding="cp1252", errors="replace") as f:
        f.write(sh_txt)

    # Build combined sol_new.rc (SOL.RCH + SOL.RC)
    sol_comb = os.path.join(sol_gen, "sol_comb.rc")
    with open(os.path.join(sol_dir, "SOL.RCH"), "rb") as f:
        rch = f.read().decode("cp1252", errors="replace")
    with open(os.path.join(sol_dir, "SOL.RC"), "rb") as f:
        src_rc = f.read().decode("cp1252", errors="replace")
    with open(sol_comb, "w", encoding="cp1252", errors="replace") as f:
        f.write(rch + "\n" + src_rc)
    clean_rc, rc_dir = sanitize_rc_tree(sol_comb, "sol", sol_dir, extra_dirs=[sol_gen])
    res_p = os.path.join(RES_OUT, "sol.res")
    if not compile_rc(clean_rc, res_p, [rc_dir, sol_gen, sol_dir] + base_rc_includes(),
                      extra_defs=["/DWINVER_3=1"], cwd=sol_dir):
        return False
    print(f"Built sol.res ({os.path.getsize(res_p)} bytes)")

    srcs = [os.path.join(sol_dir, f) for f in (
        "SOL.C", "UTIL.C", "GAME.C", "COL.C", "KLOND.C",
        "UNDO.C", "MARQ.C", "STAT.C", "CARDS.C", "DEBUG.C",
    )]
    extra = ["-std=gnu89", f"-I{sol_gen}", f"-I{sol_dir}", "-DWINVER_3=1"] + COMMON_DEFS + COMMON_INC
    jobs = [(s, os.path.join(OBJS, "sol", os.path.basename(s).lower() + ".obj"), extra) for s in srcs]
    if not compile_jobs(jobs, "SOL"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "SOL.EXE")
    libs = [
        os.path.join(OUT, "pwin32.lib"),
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "ntdll.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x40000,0x10000",
        f"/out:{exe}", res_p, winmain_obj,
    ] + [j[1] for j in jobs] + libs, "link SOL.EXE")
    if ok:
        print(f"Built SOL.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_winmine(compile_only=False):
    ok, winmain_obj, _ = build_wincrt_objs()
    if not ok:
        return False
    wm_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/EP/WINMINE")
    ep_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/EP")
    clean_rc, rc_dir = sanitize_rc_tree(os.path.join(wm_dir, "RES.RC"), "winmine", wm_dir)
    res_p = os.path.join(RES_OUT, "winmine.res")
    if not compile_rc(clean_rc, res_p, [rc_dir, wm_dir, ep_dir] + base_rc_includes(), cwd=wm_dir):
        return False
    print(f"Built winmine.res ({os.path.getsize(res_p)} bytes)")

    srcs = [os.path.join(wm_dir, f) for f in (
        "WINMINE.C", "GRAFIX.C", "PREF.C", "RTNS.C", "SOUND.C", "UTIL.C",
    )]
    extra = ["-std=gnu89", f"-I{wm_dir}", f"-I{ep_dir}"] + COMMON_DEFS + COMMON_INC
    jobs = [(s, os.path.join(OBJS, "winmine", os.path.basename(s).lower() + ".obj"), extra) for s in srcs]
    if not compile_jobs(jobs, "WINMINE"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "WINMINE.EXE")
    libs = [
        os.path.join(OUT, "pwin32.lib"),
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x40000,0x10000",
        f"/out:{exe}", res_p, winmain_obj,
    ] + [j[1] for j in jobs] + libs, "link WINMINE.EXE")
    if ok:
        print(f"Built WINMINE.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_freecell(compile_only=False):
    ok, winmain_obj, _ = build_wincrt_objs()
    if not ok:
        return False
    fc_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/EP/FREECELL")
    ep_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/EP")
    cd_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/EP/CARDDLL")
    clean_rc, rc_dir = sanitize_rc_tree(os.path.join(fc_dir, "FREECELL.RC"), "freecell", fc_dir)
    res_p = os.path.join(RES_OUT, "freecell.res")
    if not compile_rc(clean_rc, res_p, [rc_dir, fc_dir, ep_dir, cd_dir] + base_rc_includes(), cwd=fc_dir):
        return False
    print(f"Built freecell.res ({os.path.getsize(res_p)} bytes)")

    srcs = [os.path.join(fc_dir, f) for f in (
        "FREECELL.C", "DIALOG.C", "DISPLAY.C", "GAME.C", "GAME2.C", "GLIDE.C", "TRANSFER.C",
    )]
    extra = ["-std=gnu89", f"-I{fc_dir}", f"-I{ep_dir}", f"-I{cd_dir}", "-DNDEBUG=1"] + COMMON_DEFS + COMMON_INC
    jobs = [(s, os.path.join(OBJS, "freecell", os.path.basename(s).lower() + ".obj"), extra) for s in srcs]
    if not compile_jobs(jobs, "FREECELL"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "FREECELL.EXE")
    libs = [
        os.path.join(OUT, "cards.lib"),
        os.path.join(OUT, "pwin32.lib"),
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x40000,0x10000",
        f"/out:{exe}", res_p, winmain_obj,
    ] + [j[1] for j in jobs] + libs, "link FREECELL.EXE")
    if ok:
        print(f"Built FREECELL.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_control(compile_only=False):
    ok, _, main_obj = build_wincrt_objs()
    if not ok:
        return False
    cp_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/CONTROL/CPANEL")
    up_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/USERPRI")
    sh_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY")
    clean_rc, rc_dir = sanitize_rc_tree(os.path.join(cp_dir, "CONTROL.RC"), "control", cp_dir)
    res_p = os.path.join(RES_OUT, "control.res")
    if not compile_rc(clean_rc, res_p, [rc_dir, cp_dir, up_dir, sh_dir] + base_rc_includes(),
                      extra_defs=["/DUNICODE=1"], cwd=cp_dir):
        return False
    print(f"Built control.res ({os.path.getsize(res_p)} bytes)")

    srcs = [os.path.join(cp_dir, f) for f in ("CONTROL.C", "LB.C", "CACHE.C")]
    extra = ["-std=gnu89", f"-I{cp_dir}", f"-I{up_dir}", f"-I{sh_dir}", "-DW3=1", "-DUNICODE=1", "-D_UNICODE=1"] + COMMON_DEFS + COMMON_INC
    jobs = [(s, os.path.join(OBJS, "control", os.path.basename(s).lower() + ".obj"), extra) for s in srcs]
    if not compile_jobs(jobs, "CONTROL"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "CONTROL.EXE")
    libs = [
        os.path.join(OUT, "userpri.lib"),
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "advapi32.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:mainCRTStartup", "/stack:0x40000,0x10000",
        f"/out:{exe}", res_p, main_obj,
    ] + [j[1] for j in jobs] + libs, "link CONTROL.EXE")
    if ok:
        print(f"Built CONTROL.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_maincpl(compile_only=False):
    mc_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/CONTROL/MAIN")
    up_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/USERPRI")
    pi_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/PRSINF")
    t1_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/CONTROL/T1INSTAL")
    ch_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/CONTROL/H")
    sh_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY")
    clean_rc, rc_dir = sanitize_rc_tree(os.path.join(mc_dir, "MAIN.RC"), "maincpl", mc_dir)
    res_p = os.path.join(RES_OUT, "maincpl.res")
    if not compile_rc(clean_rc, res_p, [rc_dir, mc_dir, up_dir, ch_dir, sh_dir] + base_rc_includes(),
                      extra_defs=["/DUNICODE=1"], cwd=mc_dir):
        return False
    print(f"Built maincpl.res ({os.path.getsize(res_p)} bytes)")

    srcs = [os.path.join(mc_dir, f) for f in (
        "ARROW.C", "COLOR.C", "COLOR2.C", "CPL.C", "DATE.C", "DESKTOP.C",
        "FONT.C", "FONT2.C", "FONT3.C", "ICUR.C", "IDATE.C", "INTL.C",
        "ITIME.C", "INUM.C", "KEYBD.C", "MEMUTIL.C", "MOUSE.C", "PORTS.C",
        "PRICTL.C", "SYSTEM.C", "T2.C", "UTIL.C", "UTILTEXT.C", "VIRTUAL.C",
    )]
    extra = [
        "-std=gnu89",
        f"-I{mc_dir}", f"-I{up_dir}", f"-I{pi_dir}", f"-I{t1_dir}", f"-I{ch_dir}", f"-I{sh_dir}",
        "-DW3=1", "-DUNICODE=1", "-D_UNICODE=1",
    ] + COMMON_DEFS + COMMON_INC
    jobs = [(s, os.path.join(OBJS, "maincpl", os.path.basename(s).lower() + ".obj"), extra) for s in srcs]
    t1_stub_obj = os.path.join(OBJS, "maincpl/t1_stubs.obj")
    jobs.append((os.path.join(PORT, "user_shell/app_stubs.c"), t1_stub_obj,
                 ["-std=gnu99", "-DBUILD_MAINCPL_T1_STUBS=1"] + COMMON_DEFS + COMMON_INC))
    if not compile_jobs(jobs, "MAINCPL"):
        return False
    if compile_only:
        return True

    os.makedirs(DEFS, exist_ok=True)
    def_p = os.path.join(DEFS, "main.def")
    clean_def(os.path.join(mc_dir, "MAIN.DEF"), def_p, "MAIN.CPL")
    dll = os.path.join(OUT, "MAIN.CPL")
    libs = [
        os.path.join(OUT, "userpri.lib"),
        os.path.join(OUT, "prsinf.lib"),
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32p.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "comdlg32.lib"),
        os.path.join(RT_OUT, "lz32.lib"),
        os.path.join(RT_OUT, "version.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "advapi32.lib"),
        os.path.join(RT_OUT, "ntdll.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/dll", "/nodefaultlib",
        "/errorlimit:0", "/base:0x60300000", "/fixed:no",
        "/entry:DllInitialize",
        f"/def:{def_p}",
        f"/implib:{OUT}/maincpl.lib",
        f"/out:{dll}", res_p,
    ] + [j[1] for j in jobs] + libs, "link MAIN.CPL")
    if ok:
        print(f"Built MAIN.CPL ({os.path.getsize(dll)} bytes)")
    return ok


def build_winfile(compile_only=False):
    ok, winmain_obj, _ = build_wincrt_objs()
    if not ok:
        return False
    wf_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/WINFILE")
    sh_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY")
    w_inc = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/INC")
    clean_rc, rc_dir = sanitize_rc_tree(os.path.join(wf_dir, "RES.RC"), "winfile", wf_dir)
    res_p = os.path.join(RES_OUT, "winfile.res")
    if not compile_rc(clean_rc, res_p, [rc_dir, wf_dir, sh_dir, w_inc] + base_rc_includes(),
                      extra_defs=["/DUNICODE=1"], cwd=wf_dir):
        return False
    print(f"Built winfile.res ({os.path.getsize(res_p)} bytes)")

    srcs = parse_sources_list(os.path.join(wf_dir, "SOURCES"))
    extra = [
        "-std=gnu89", f"-I{wf_dir}", f"-I{sh_dir}", f"-I{w_inc}",
        "-DLFN=1", "-DSTRICT=1", "-DFASTMOVE=1", "-DLFNCLIPBOARD=1",
        "-DW3=1", "-DUNICODE=1", "-D_UNICODE=1", "-DUSELASTDOT=1", "-DMEMDOUBLE=1",
    ] + COMMON_DEFS + COMMON_INC
    jobs = [(s, os.path.join(OBJS, "winfile", os.path.basename(s).lower() + ".obj"), extra) for s in srcs]
    if not compile_jobs(jobs, "WINFILE"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "WINFILE.EXE")
    libs = [
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32p.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "comctl32.lib"),
        os.path.join(RT_OUT, "comdlg32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "advapi32.lib"),
        os.path.join(RT_OUT, "ntdll.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x80000,0x10000",
        f"/out:{exe}", res_p, winmain_obj,
    ] + [j[1] for j in jobs] + libs, "link WINFILE.EXE")
    if ok:
        print(f"Built WINFILE.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_notepad(compile_only=False):
    ok, winmain_obj, _ = build_wincrt_objs()
    if not ok:
        return False
    np_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/ACCESORY/NOTEPAD")
    sh_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY")
    up_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/USERPRI")
    sh_inc = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/INC")
    clean_rc, rc_dir = sanitize_rc_tree(os.path.join(np_dir, "NOTEPAD.RC"), "notepad", np_dir)
    res_p = os.path.join(RES_OUT, "notepad.res")
    if not compile_rc(clean_rc, res_p, [rc_dir, np_dir, sh_dir, up_dir, sh_inc] + base_rc_includes(),
                      extra_defs=["/DUNICODE=1"], cwd=np_dir):
        return False
    print(f"Built notepad.res ({os.path.getsize(res_p)} bytes)")

    srcs = [os.path.join(np_dir, f) for f in (
        "NOTEPAD.C", "NPINIT.C", "NPFILE.C", "NPMISC.C", "NPPRINT.C", "NPDATE.C", "UNIDLG.C",
    )]
    extra = [
        "-std=gnu89", f"-I{np_dir}", f"-I{sh_dir}", f"-I{up_dir}", f"-I{sh_inc}",
        "-DNT=1", "-DWIN32S=1", "-DW3=1", "-DUNICODE=1", "-D_UNICODE=1",
    ] + COMMON_DEFS + COMMON_INC
    jobs = [(s, os.path.join(OBJS, "notepad", os.path.basename(s).lower() + ".obj"), extra) for s in srcs]
    if not compile_jobs(jobs, "NOTEPAD"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "NOTEPAD.EXE")
    libs = [
        os.path.join(OUT, "userpri.lib"),
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "comdlg32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "advapi32.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x40000,0x10000",
        f"/out:{exe}", res_p, winmain_obj,
    ] + [j[1] for j in jobs] + libs, "link NOTEPAD.EXE")
    if ok:
        print(f"Built NOTEPAD.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_paintbrs(compile_only=False):
    ok, winmain_obj, _ = build_wincrt_objs()
    if not ok:
        return False
    pb_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/ACCESORY/PAINTBRS")
    sh_inc = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/INC")
    up_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/USERPRI")
    sh_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY")
    clean_rc, rc_dir = sanitize_rc_tree(os.path.join(pb_dir, "PBRUSH.RC"), "paintbrs", pb_dir)
    res_p = os.path.join(RES_OUT, "paintbrs.res")
    if not compile_rc(clean_rc, res_p, [rc_dir, pb_dir, sh_inc, up_dir, sh_dir] + base_rc_includes(),
                      extra_defs=["/DUNICODE=1"], cwd=pb_dir):
        return False
    print(f"Built paintbrs.res ({os.path.getsize(res_p)} bytes)")

    srcs = parse_sources_list(os.path.join(pb_dir, "SOURCES"))
    pbrush_c = os.path.join(pb_dir, "PBRUSH.C")
    if all(os.path.basename(s).lower() != "pbrush.c" for s in srcs):
        srcs.append(pbrush_c)
    extra = [
        "-std=gnu89", f"-I{pb_dir}", f"-I{sh_inc}", f"-I{up_dir}", f"-I{sh_dir}",
        "-DWIN32_LEAN_AND_MEAN=1", "-DNT=1", "-DW3=1", "-DUNICODE=1", "-D_UNICODE=1",
    ] + COMMON_DEFS + COMMON_INC
    jobs = [(s, os.path.join(OBJS, "paintbrs", os.path.basename(s).lower() + ".obj"), extra) for s in srcs]
    ole_obj = os.path.join(OBJS, "paintbrs/ole_stubs.obj")
    jobs.append((os.path.join(PORT, "user_shell/app_stubs.c"), ole_obj,
                 ["-std=gnu99", "-DBUILD_PAINTBRS_OLE_STUBS=1"] + COMMON_DEFS + COMMON_INC))
    if not compile_jobs(jobs, "PAINTBRS"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "PAINTBRS.EXE")
    libs = [
        os.path.join(OUT, "pwin32.lib"),
        os.path.join(OUT, "userpri.lib"),
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "comdlg32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "advapi32.lib"),
        os.path.join(RT_OUT, "ntdll.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x80000,0x10000",
        f"/out:{exe}", res_p, winmain_obj,
    ] + [j[1] for j in jobs] + libs, "link PAINTBRS.EXE")
    if ok:
        print(f"Built PAINTBRS.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_clock(compile_only=False):
    ok, winmain_obj, _ = build_wincrt_objs()
    if not ok:
        return False
    ck_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/ACCESORY/CLOCK")
    sh_inc = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/INC")
    clean_rc, rc_dir = sanitize_rc_tree(os.path.join(ck_dir, "CLOCKRES.RC"), "clock", ck_dir)
    res_p = os.path.join(RES_OUT, "clock.res")
    if not compile_rc(clean_rc, res_p, [rc_dir, ck_dir, sh_inc] + base_rc_includes(),
                      extra_defs=["/DUNICODE=1"], cwd=ck_dir):
        return False
    print(f"Built clock.res ({os.path.getsize(res_p)} bytes)")

    extra = [
        "-std=gnu89", f"-I{ck_dir}", f"-I{sh_inc}",
        "-DWIN32_LEAN_AND_MEAN=1", "-DW3=1", "-DUNICODE=1", "-D_UNICODE=1",
    ] + COMMON_DEFS + COMMON_INC
    obj = os.path.join(OBJS, "clock/clock.obj")
    if not compile_jobs([(os.path.join(ck_dir, "CLOCK.C"), obj, extra)], "CLOCK"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "CLOCK.EXE")
    libs = [
        os.path.join(OUT, "pwin32.lib"),
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "comdlg32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x40000,0x10000",
        f"/out:{exe}", res_p, winmain_obj, obj,
    ] + libs, "link CLOCK.EXE")
    if ok:
        print(f"Built CLOCK.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_clipbrd(compile_only=False):
    ok, winmain_obj, _ = build_wincrt_objs()
    if not ok:
        return False
    cb_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/ACCESORY/CLIPBRD")
    clean_rc, rc_dir = sanitize_rc_tree(os.path.join(cb_dir, "CLIPBRD.RC"), "clipbrd", cb_dir)
    res_p = os.path.join(RES_OUT, "clipbrd.res")
    if not compile_rc(clean_rc, res_p, [rc_dir, cb_dir] + base_rc_includes(), cwd=cb_dir):
        return False
    print(f"Built clipbrd.res ({os.path.getsize(res_p)} bytes)")

    srcs = [os.path.join(cb_dir, f) for f in ("CLIPBRD.C", "CLIPFILE.C", "CLIPINIT.C", "WNDPROC.C", "DIB.C")]
    extra = ["-std=gnu89", f"-I{cb_dir}"] + COMMON_DEFS + COMMON_INC
    jobs = [(s, os.path.join(OBJS, "clipbrd", os.path.basename(s).lower() + ".obj"), extra) for s in srcs]
    if not compile_jobs(jobs, "CLIPBRD"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "CLIPBRD.EXE")
    libs = [
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "comdlg32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x40000,0x10000",
        f"/out:{exe}", res_p, winmain_obj,
    ] + [j[1] for j in jobs] + libs, "link CLIPBRD.EXE")
    if ok:
        print(f"Built CLIPBRD.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def build_chrome_icon():
    rc_src = os.path.join(PORT, "user_shell/chrome_icon.rc")
    res_p = os.path.join(RES_OUT, "chrome_icon.res")
    os.makedirs(RES_OUT, exist_ok=True)
    if not compile_rc(rc_src, res_p, [os.path.join(PORT, "user_shell")], cwd=os.path.join(PORT, "user_shell")):
        return False
    dll = os.path.join(OUT, "CHROME_ICON.DLL")
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/dll", "/nodefaultlib",
        "/noentry", "/base:0x60400000", "/fixed:no",
        f"/out:{dll}", res_p,
    ], "link CHROME_ICON.DLL")
    if ok:
        print(f"Built CHROME_ICON.DLL ({os.path.getsize(dll)} bytes)")
    return ok


def build_ucharmap(compile_only=False):
    ok, winmain_obj, _ = build_wincrt_objs()
    if not ok:
        return False
    cm_dir = os.path.join(NT_ROOT, "PRIVATE/WINDOWS/SHELL/ACCESORY/UCHARMAP")
    clean_rc, rc_dir = sanitize_rc_tree(os.path.join(cm_dir, "CHARMAP.RC"), "ucharmap", cm_dir)
    res_p = os.path.join(RES_OUT, "ucharmap.res")
    if not compile_rc(clean_rc, res_p, [rc_dir, cm_dir] + base_rc_includes(),
                      extra_defs=["/DUNICODE=1"], cwd=cm_dir):
        return False
    print(f"Built ucharmap.res ({os.path.getsize(res_p)} bytes)")

    extra = ["-std=gnu89", f"-I{cm_dir}", "-DUNICODE=1", "-D_UNICODE=1"] + COMMON_DEFS + COMMON_INC
    obj = os.path.join(OBJS, "ucharmap/charmap.obj")
    if not compile_jobs([(os.path.join(cm_dir, "CHARMAP.C"), obj, extra)], "UCHARMAP"):
        return False
    if compile_only:
        return True

    exe = os.path.join(OUT, "UCHARMAP.EXE")
    libs = [
        os.path.join(OUT, "shell32.lib"),
        os.path.join(OUT, "user32.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(RT_OUT, "comctl32.lib"),
        os.path.join(RT_OUT, "kernel32.lib"),
        os.path.join(RT_OUT, "crtdll.lib"),
    ]
    ok = run([
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x40000,0x10000",
        f"/out:{exe}", res_p, winmain_obj, obj,
    ] + libs, "link UCHARMAP.EXE")
    if ok:
        print(f"Built UCHARMAP.EXE ({os.path.getsize(exe)} bytes)")
    return ok


def main():
    args = set(sys.argv[1:])
    compile_only = ("--compile-only" in args)
    targets = args - {"--clean", "--compile-only"}
    run_all = (not targets) or ("--all" in targets)

    os.makedirs(OUT, exist_ok=True)
    if run_all or "--gen" in targets:
        generate_user_stubs()
    if run_all or "--import-libs" in targets:
        build_import_libs()
    if run_all or "--rc" in targets:
        assert build_resources()

    ok = True
    if run_all or "--kbdus" in targets:
        ok = build_kbdus() and ok
    if run_all or "--pwin32" in targets or any(t in targets for t in ("--winver", "--progman", "--sol", "--winmine", "--freecell", "--paintbrs", "--clock")):
        ok = build_pwin32() and ok
    if run_all or "--userpri" in targets or any(t in targets for t in ("--control", "--maincpl", "--notepad", "--paintbrs")):
        ok = build_userpri() and ok
    if run_all or "--prsinf" in targets or "--maincpl" in targets:
        ok = build_prsinf() and ok
    if run_all or "--user32" in targets:
        ok = build_user32(compile_only=compile_only) and ok
    did_usersrv = False
    if run_all or "--usersrv" in targets:
        ok = build_usersrv() and ok
        did_usersrv = True
    did_consrv = False
    if run_all or "--consrv" in targets:
        ok = build_consrv() and ok
        did_consrv = True
    if run_all or "--winsrv" in targets:
        ok = build_winsrv(compile_only=compile_only, skip_usersrv=did_usersrv, skip_consrv=did_consrv) and ok
    if run_all or "--shell32" in targets:
        ok = build_shell32(compile_only=compile_only) and ok
    if run_all or "--winlogon" in targets:
        ok = build_winlogon(compile_only=compile_only) and ok
    if run_all or "--testapp" in targets:
        ok = build_testapp(compile_only=compile_only) and ok
    if run_all or "--winver" in targets:
        ok = build_winver(compile_only=compile_only) and ok
    if run_all or "--progman" in targets:
        ok = build_progman(compile_only=compile_only) and ok
    if run_all or "--taskman" in targets:
        ok = build_taskman(compile_only=compile_only) and ok
    if run_all or "--calc" in targets:
        ok = build_calc(compile_only=compile_only) and ok
    if run_all or "--cards" in targets or "--freecell" in targets:
        ok = build_cards(compile_only=compile_only) and ok
    if run_all or "--sol" in targets:
        ok = build_sol(compile_only=compile_only) and ok
    if run_all or "--winmine" in targets:
        ok = build_winmine(compile_only=compile_only) and ok
    if run_all or "--freecell" in targets:
        ok = build_freecell(compile_only=compile_only) and ok
    if run_all or "--control" in targets:
        ok = build_control(compile_only=compile_only) and ok
    if run_all or "--maincpl" in targets:
        ok = build_maincpl(compile_only=compile_only) and ok
    if run_all or "--winfile" in targets:
        ok = build_winfile(compile_only=compile_only) and ok
    if run_all or "--notepad" in targets:
        ok = build_notepad(compile_only=compile_only) and ok
    if run_all or "--paintbrs" in targets:
        ok = build_paintbrs(compile_only=compile_only) and ok
    if run_all or "--clock" in targets:
        ok = build_clock(compile_only=compile_only) and ok
    if run_all or "--clipbrd" in targets:
        ok = build_clipbrd(compile_only=compile_only) and ok
    if run_all or "--ucharmap" in targets:
        ok = build_ucharmap(compile_only=compile_only) and ok
    if run_all or "--chrome-icon" in targets:
        ok = build_chrome_icon() and ok

    if not ok:
        sys.exit(1)
    print("=== USER / WINSRV / SHELL ARM64 BUILD COMPLETE ===")


if __name__ == "__main__":
    main()
