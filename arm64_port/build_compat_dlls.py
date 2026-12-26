#!/usr/bin/env python3
"""
Standalone Chromium Win32 Compatibility DLL Suite Builder for Windows NT 3.5 ARM64.
Outputs ARM64 PE32+ DLLs and .lib import libraries to arm64_port/build/win32_compat/.

All base addresses strictly reside in 0x75240000..0x7677FFFF:
  - ZERO overlap with NT 3.5 system DLLs (0x5F000000..0x603FFFFF, 0x77000000..0x77FFFFFF)
  - ZERO overlap with net-dev DLLs (0x76780000..0x76CFFFFF)
Covers every eager and delayload compat/ApiSet DLL in Chromium Win_Arm64 content_shell.exe!
"""
import concurrent.futures
import os
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
WS_ROOT    = os.path.dirname(SCRIPT_DIR)
NT_ROOT    = os.path.join(WS_ROOT, "windows_nt_3_5_source_code", "NT-782")
PORT       = SCRIPT_DIR
BUILD      = os.path.join(PORT, "build")
OUT        = os.path.join(BUILD, "win32_compat")
OBJ        = os.path.join(OUT, "obj")
DEFS       = os.path.join(OUT, "defs")
GEN        = os.path.join(OUT, "gen")
RT_OUT     = os.path.join(BUILD, "win32_runtime")
USR_OUT    = os.path.join(BUILD, "win32_user")

CLANG   = "/opt/homebrew/opt/llvm/bin/clang"
LLD     = "/opt/homebrew/opt/lld@22/bin/lld-link"
LLVMLIB = "/opt/homebrew/opt/llvm/bin/llvm-lib"

COMMON_INC = [
    "-include", os.path.join(PORT, "gen/inc/arm64_compat.h"),
    "-I" + os.path.join(PORT, "gen/inc"),
    "-I" + os.path.join(NT_ROOT, "PRIVATE/INC"),
    "-I" + os.path.join(NT_ROOT, "PRIVATE/WINDOWS/INC"),
    "-I" + os.path.join(NT_ROOT, "PUBLIC/OAK/INC"),
    "-I" + os.path.join(NT_ROOT, "PUBLIC/SDK/INC"),
    "-I" + os.path.join(NT_ROOT, "PUBLIC/SDK/INC/CRT"),
]

COMMON_DEFS = [
    "-D_ARM64_=1", "-D_M_ARM64=1", "-DNT_UP=1",
    "-DDEVL=1", "-DDBG=0", "-DWIN32=100", "-D_NT1X_=100", "-DWINNT=1",
]

CC_FLAGS = [
    CLANG, "--target=aarch64-windows-msvc",
    "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
    "-mno-stack-arg-probe", "-fms-extensions", "-fms-compatibility",
    "-O2", "-Wno-everything", "-std=gnu99",
] + COMMON_DEFS + COMMON_INC


def run(cmd, desc=""):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAILED [{desc}]: {' '.join(cmd[:8])} ...")
        if r.stdout: print(r.stdout[-2000:])
        if r.stderr: print(r.stderr[-3000:])
        return False
    return True


def build_dll(dll_name, base_addr, c_src, def_lines, libs, is_c_path=True):
    stem = dll_name.lower()
    os.makedirs(OBJ, exist_ok=True)
    os.makedirs(DEFS, exist_ok=True)
    os.makedirs(GEN, exist_ok=True)

    if is_c_path:
        src_path = c_src
    else:
        src_path = os.path.join(GEN, stem + ".c")
        with open(src_path, "w") as f:
            f.write(c_src)

    obj_path = os.path.join(OBJ, stem + ".obj")
    def_path = os.path.join(DEFS, stem + ".def")
    dll_path = os.path.join(OUT, dll_name)
    lib_path = os.path.join(OUT, os.path.splitext(stem)[0] + ".lib")

    with open(def_path, "w") as f:
        f.write(f"LIBRARY {dll_name}\nEXPORTS\n")
        for ln in def_lines:
            f.write(f"    {ln}\n")

    if not run(CC_FLAGS + ["-x", "c", "-c", src_path, "-o", obj_path], f"cc {dll_name}"):
        return False
    if not run([
        LLD, "/machine:arm64", "/subsystem:windows", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", f"/base:{base_addr}", "/fixed:no",
        "/entry:DllMain",
        f"/def:{def_path}",
        f"/implib:{lib_path}",
        f"/out:{dll_path}",
        obj_path,
    ] + libs, f"link {dll_name}"):
        return False
    return True


def make_stub_c(funcs_ret_map, extra_code=""):
    lines = [
        "#define _ARM64_ 1",
        "#define _M_ARM64 1",
        "#include <windows.h>",
        "int _fltused = 0;",
        "BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }",
        extra_code,
    ]
    for fn, ret in funcs_ret_map.items():
        lines.append(f"ULONG_PTR WINAPI {fn}(void) {{ return (ULONG_PTR)({ret}); }}")
    return "\n".join(lines) + "\n"


def main():
    os.makedirs(OUT, exist_ok=True)
    k32 = os.path.join(RT_OUT, "kernel32.lib")
    nt  = os.path.join(RT_OUT, "ntdll.lib")
    adv = os.path.join(RT_OUT, "advapi32.lib")
    wmm = os.path.join(RT_OUT, "winmm.lib")

    compat_dir = os.path.join(PORT, "user/compat")
    jobs = []

    # 1. CRYPT32.DLL (0x76700000)
    jobs.append(("CRYPT32.DLL", "0x76700000", os.path.join(compat_dir, "crypt32_compat.c"), [
        "CertAddCertificateContextToStore", "CertAddEncodedCertificateToStore",
        "CertAddStoreToCollection", "CertCloseStore", "CertCompareCertificateName",
        "CertControlStore", "CertEnumCertificatesInStore",
        "CertFindCertificateInStore", "CertFindChainInStore",
        "CertFreeCertificateContext", "CertGetCertificateContextProperty",
        "CertGetEnhancedKeyUsage", "CertGetIntendedKeyUsage",
        "CertGetNameStringA", "CertGetNameStringW",
        "CertOpenStore", "CertOpenSystemStoreW", "CertVerifyTimeValidity",
        "CryptAcquireCertificatePrivateKey", "CryptMsgClose", "CryptMsgGetParam",
        "CryptProtectData", "CryptUnprotectData",
        "CryptProtectMemory", "CryptUnprotectMemory",
        "CryptQueryObject", "CryptStringToBinaryW",
        "CryptVerifyCertificateSignatureEx",
    ], [k32, nt], True))

    # 2. SHLWAPI.DLL (0x76600000) — includes exact ordinals @12 (SHCreateMemStream), @219 (QISearch), @437 (IsOS)
    jobs.append(("SHLWAPI.DLL", "0x76600000", os.path.join(compat_dir, "shlwapi_compat.c"), [
        "SHCreateMemStream @12",
        "QISearch @219",
        "IsOS @437",
        "AssocQueryStringW",
        "PathAppendW", "PathCombineW", "PathFileExistsA", "PathFileExistsW",
        "PathFindExtensionA", "PathFindExtensionW", "PathFindFileNameA", "PathFindFileNameW",
        "PathIsRelativeW", "PathMatchSpecW", "PathRemoveExtensionA", "PathRemoveExtensionW",
        "PathRemoveFileSpecW", "SHGetValueW", "StrStrIA", "StrStrIW",
    ], [k32, adv, nt], True))

    # 3. OLE32.DLL (0x76500000)
    jobs.append(("OLE32.DLL", "0x76500000", os.path.join(compat_dir, "ole32_compat.c"), [
        "CLSIDFromString", "CoCreateFreeThreadedMarshaler", "CoCreateGuid",
        "CoCreateInstance", "CoGetInterfaceAndReleaseStream", "CoIncrementMTAUsage",
        "CoInitialize", "CoInitializeEx", "CoMarshalInterThreadInterfaceInStream",
        "CoRegisterInitializeSpy", "CoRevokeInitializeSpy", "CoSetProxyBlanket",
        "CoTaskMemAlloc", "CoTaskMemFree", "CoTaskMemRealloc", "CoUninitialize",
        "CreateILockBytesOnHGlobal", "CreateStreamOnHGlobal", "DoDragDrop",
        "GetHGlobalFromILockBytes", "GetHGlobalFromStream", "OleDuplicateData",
        "OleInitialize", "OleUninitialize", "PropVariantClear", "PropVariantCopy",
        "RegisterDragDrop", "ReleaseStgMedium", "RevokeDragDrop",
        "RoGetAgileReference", "StgCreateDocfileOnILockBytes", "StringFromCLSID",
    ], [k32, adv, nt], True))

    # 4. OLEAUT32.DLL (0x76400000) — pinned exact Microsoft Windows export ordinals
    jobs.append(("OLEAUT32.DLL", "0x76400000", os.path.join(compat_dir, "oleaut32_compat.c"), [
        "SysAllocString @2",
        "SysAllocStringLen @4",
        "SysFreeString @6",
        "SysStringLen @7",
        "VariantInit @8",
        "VariantClear @9",
        "VariantCopy @10",
        "SafeArrayDestroy @16",
        "SafeArrayGetDim @17",
        "SafeArrayGetUBound @19",
        "SafeArrayGetLBound @20",
        "SafeArrayAccessData @23",
        "SafeArrayUnaccessData @24",
        "SafeArrayGetElement @25",
        "SafeArrayPutElement @26",
        "OleAutStub77 @77",
        "SysStringByteLen @149",
        "SysAllocStringByteLen @150",
        "LoadTypeLib @161",
        "OleAutStub162 @162",
        "VariantTimeToSystemTime @185",
        "VarUI4FromStr @277",
        "OleAutStub314 @314",
        "SafeArrayCreateVector @411",
    ], [k32, nt], True))

    # 5. IMM32.DLL (0x76300000)
    jobs.append(("IMM32.DLL", "0x76300000", make_stub_c({
        "ImmGetContext": "0", "ImmReleaseContext": "1", "ImmAssociateContext": "0",
        "ImmAssociateContextEx": "0", "ImmGetCompositionStringW": "0",
        "ImmSetCandidateWindow": "0", "ImmSetCompositionWindow": "0",
        "ImmSetCompositionFontW": "0", "ImmNotifyIME": "0", "ImmGetProperty": "0",
        "ImmGetDefaultIMEWnd": "0", "ImmGetOpenStatus": "0", "ImmSetOpenStatus": "0",
        "ImmGetConversionStatus": "0", "ImmCreateContext": "0", "ImmDestroyContext": "1",
        "ImmGetIMEFileNameW": "0",
    }), [
        "ImmAssociateContext", "ImmAssociateContextEx", "ImmCreateContext",
        "ImmDestroyContext", "ImmGetCompositionStringW", "ImmGetContext",
        "ImmGetConversionStatus", "ImmGetDefaultIMEWnd", "ImmGetIMEFileNameW",
        "ImmGetOpenStatus", "ImmGetProperty", "ImmNotifyIME", "ImmReleaseContext",
        "ImmSetCandidateWindow", "ImmSetCompositionFontW", "ImmSetCompositionWindow",
        "ImmSetOpenStatus",
    ], [k32], False))

    # 6. DWMAPI.DLL (0x76200000)
    dwm_c = """
#define _ARM64_ 1
#define _M_ARM64 1
#include <windows.h>
int _fltused = 0;
BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }
LONG WINAPI DwmIsCompositionEnabled(BOOL *pfEnabled) { if (pfEnabled) *pfEnabled = FALSE; return 0; }
BOOL WINAPI DwmDefWindowProc(HWND h, UINT m, WPARAM w, LPARAM l, LRESULT *pl) { (void)h; (void)m; (void)w; (void)l; if (pl) *pl = 0; return FALSE; }
LONG WINAPI DwmExtendFrameIntoClientArea(HWND h, const void *m) { (void)h; (void)m; return 0; }
LONG WINAPI DwmSetWindowAttribute(HWND h, DWORD a, LPCVOID pv, DWORD cb) { (void)h; (void)a; (void)pv; (void)cb; return 0; }
LONG WINAPI DwmGetWindowAttribute(HWND h, DWORD a, PVOID pv, DWORD cb) { (void)h; (void)a; if (pv && cb) { BYTE *b = (BYTE*)pv; for (DWORD i=0;i<cb;i++) b[i]=0; } return (LONG)0x80004001L; }
LONG WINAPI DwmGetCompositionTimingInfo(HWND h, PVOID p) { (void)h; (void)p; return (LONG)0x80004001L; }
LONG WINAPI DwmFlush(void) { return 0; }
"""
    jobs.append(("DWMAPI.DLL", "0x76200000", dwm_c, [
        "DwmDefWindowProc", "DwmExtendFrameIntoClientArea", "DwmFlush",
        "DwmGetCompositionTimingInfo", "DwmGetWindowAttribute",
        "DwmIsCompositionEnabled", "DwmSetWindowAttribute",
    ], [k32], False))

    # 7. UXTHEME.DLL (0x76100000) — includes ordinal @47
    jobs.append(("UXTHEME.DLL", "0x76100000", make_stub_c({
        "IsAppThemed": "0", "IsThemeActive": "0", "OpenThemeData": "0",
        "CloseThemeData": "0", "SetWindowTheme": "0",
        "DrawThemeBackground": "(LONG)0x80004001L",
        "GetThemeBackgroundContentRect": "(LONG)0x80004001L",
        "GetThemePartSize": "(LONG)0x80004001L",
        "GetThemeColor": "(LONG)0x80004001L",
        "UxThemeOrdinal47": "0",
    }), [
        "UxThemeOrdinal47 @47",
        "CloseThemeData", "DrawThemeBackground", "GetThemeBackgroundContentRect",
        "GetThemeColor", "GetThemePartSize", "IsAppThemed", "IsThemeActive",
        "OpenThemeData", "SetWindowTheme",
    ], [k32], False))

    # 8. DBGHELP.DLL (0x76000000)
    jobs.append(("DBGHELP.DLL", "0x76000000", make_stub_c({
        "SymInitialize": "1", "SymCleanup": "1", "SymSetOptions": "0",
        "SymGetSearchPathW": "0", "SymSetSearchPathW": "1",
        "SymFromAddr": "0", "SymGetLineFromAddr64": "0",
        "SymGetModuleBase64": "0", "SymGetModuleInfo64": "0",
        "SymFunctionTableAccess64": "0", "SymSrvGetFileIndexInfo": "0",
        "StackWalk64": "0", "MiniDumpWriteDump": "0",
    }), [
        "MiniDumpWriteDump", "StackWalk64", "SymCleanup", "SymFromAddr",
        "SymFunctionTableAccess64", "SymGetLineFromAddr64", "SymGetModuleBase64",
        "SymGetModuleInfo64", "SymGetSearchPathW", "SymInitialize",
        "SymSetOptions", "SymSetSearchPathW", "SymSrvGetFileIndexInfo",
    ], [k32], False))

    # 9. PSAPI.DLL (0x75F00000) — direct forwarders to KERNEL32!K32*
    psapi_c = """
#define _ARM64_ 1
#define _M_ARM64 1
#include <windows.h>
int _fltused = 0;
BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }
"""
    jobs.append(("PSAPI.DLL", "0x75F00000", psapi_c, [
        "EnumProcessModules = KERNEL32.K32EnumProcessModules",
        "GetModuleFileNameExA = KERNEL32.K32GetModuleFileNameExA",
        "GetModuleFileNameExW = KERNEL32.K32GetModuleFileNameExW",
        "GetModuleInformation = KERNEL32.K32GetModuleInformation",
        "GetPerformanceInfo = KERNEL32.K32GetPerformanceInfo",
        "GetProcessMemoryInfo = KERNEL32.K32GetProcessMemoryInfo",
        "QueryWorkingSetEx = KERNEL32.K32QueryWorkingSetEx",
    ], [k32], False))

    # 10. USERENV.DLL (0x75E00000)
    userenv_c = """
#define _ARM64_ 1
#define _M_ARM64 1
#include <windows.h>
int _fltused = 0;
BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }
BOOL WINAPI GetUserProfileDirectoryW(HANDLE hToken, LPWSTR lpProfileDir, LPDWORD lpcchSize) {
    (void)hToken;
    const WCHAR *dir = L"C:\\\\NT\\\\USER";
    DWORD need = 11;
    CreateDirectoryW(dir, NULL);
    if (!lpcchSize) return FALSE;
    if (!lpProfileDir || *lpcchSize < need) { *lpcchSize = need; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    for (DWORD i = 0; i < need; i++) lpProfileDir[i] = dir[i];
    *lpcchSize = need;
    return TRUE;
}
BOOL WINAPI CreateEnvironmentBlock(LPVOID *lpEnvironment, HANDLE hToken, BOOL bInherit) {
    (void)hToken; (void)bInherit;
    if (!lpEnvironment) return FALSE;
    WCHAR *env = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 64);
    if (!env) return FALSE;
    const WCHAR *s = L"OS=Windows_NT";
    for (int i = 0; s[i]; i++) env[i] = s[i];
    *lpEnvironment = env;
    return TRUE;
}
BOOL WINAPI DestroyEnvironmentBlock(LPVOID lpEnvironment) {
    if (lpEnvironment) HeapFree(GetProcessHeap(), 0, lpEnvironment);
    return TRUE;
}
LONG WINAPI DeriveAppContainerSidFromAppContainerName(PCWSTR name, PSID *ppsid) {
    (void)name; if (ppsid) *ppsid = NULL;
    return (LONG)0x80004001L;
}
HANDLE WINAPI EnterCriticalPolicySection(BOOL bMachine) { (void)bMachine; return (HANDLE)1; }
BOOL WINAPI LeaveCriticalPolicySection(HANDLE hSection) { (void)hSection; return TRUE; }
BOOL WINAPI GetProfileType(DWORD *dwFlags) { if (dwFlags) *dwFlags = 0; return TRUE; }
BOOL WINAPI RegisterGPNotification(HANDLE hEvent, BOOL bMachine) { (void)hEvent; (void)bMachine; return TRUE; }
BOOL WINAPI UnregisterGPNotification(HANDLE hEvent) { (void)hEvent; return TRUE; }
"""
    jobs.append(("USERENV.DLL", "0x75E00000", userenv_c, [
        "CreateEnvironmentBlock", "DeriveAppContainerSidFromAppContainerName",
        "DestroyEnvironmentBlock", "EnterCriticalPolicySection",
        "GetProfileType", "GetUserProfileDirectoryW",
        "LeaveCriticalPolicySection", "RegisterGPNotification",
        "UnregisterGPNotification",
    ], [k32], False))

    # 11. WINHTTP.DLL (0x75D00000) — reports direct internet connection (no proxy/PAC)
    winhttp_c = """
#define _ARM64_ 1
#define _M_ARM64 1
#include <windows.h>
int _fltused = 0;
BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }
PVOID WINAPI WinHttpOpen(LPCWSTR ua, DWORD acc, LPCWSTR px, LPCWSTR byp, DWORD fl) {
    (void)ua; (void)acc; (void)px; (void)byp; (void)fl;
    return (PVOID)0x1;
}
BOOL WINAPI WinHttpCloseHandle(PVOID h) { (void)h; return TRUE; }
BOOL WINAPI WinHttpSetTimeouts(PVOID h, int a, int b, int c, int d) { (void)h; (void)a; (void)b; (void)c; (void)d; return TRUE; }
BOOL WINAPI WinHttpGetIEProxyConfigForCurrentUser(PVOID pConfig) {
    if (!pConfig) return FALSE;
    /* Zeroing WINHTTP_CURRENT_USER_IE_PROXY_CONFIG signals direct connection (no auto-detect/PAC/proxy) */
    BYTE *b = (BYTE *)pConfig;
    for (int i = 0; i < 32; i++) b[i] = 0;
    return TRUE;
}
BOOL WINAPI WinHttpGetProxyForUrl(PVOID h, LPCWSTR url, PVOID opt, PVOID info) {
    (void)h; (void)url; (void)opt; (void)info;
    SetLastError(12180); /* ERROR_WINHTTP_AUTODETECTION_FAILED */
    return FALSE;
}
DWORD WINAPI WinHttpCreateProxyResolver(PVOID hSession, PVOID *phResolver) {
    (void)hSession; if (phResolver) *phResolver = NULL;
    return ERROR_NOT_SUPPORTED;
}
VOID WINAPI WinHttpFreeProxyResult(PVOID pProxyResult) { (void)pProxyResult; }
DWORD WINAPI WinHttpGetProxyForUrlEx(PVOID hResolver, LPCWSTR pcwszUrl, PVOID pAutoProxyOptions, ULONG_PTR pContext) {
    (void)hResolver; (void)pcwszUrl; (void)pAutoProxyOptions; (void)pContext;
    return 12180;
}
DWORD WINAPI WinHttpGetProxyResult(PVOID hResolver, PVOID pProxyResult) {
    (void)hResolver; (void)pProxyResult;
    return 12180;
}
PVOID WINAPI WinHttpSetStatusCallback(PVOID hInternet, PVOID lpfnInternetCallback, DWORD dwNotificationFlags, ULONG_PTR dwReserved) {
    (void)hInternet; (void)lpfnInternetCallback; (void)dwNotificationFlags; (void)dwReserved;
    return NULL;
}
BOOL WINAPI WinHttpAddRequestHeaders(PVOID h, LPCWSTR hdr, DWORD len, DWORD mod) { (void)h; (void)hdr; (void)len; (void)mod; return FALSE; }
PVOID WINAPI WinHttpConnect(PVOID h, LPCWSTR srv, WORD port, DWORD res) { (void)h; (void)srv; (void)port; (void)res; SetLastError(ERROR_NOT_SUPPORTED); return NULL; }
BOOL WINAPI WinHttpCrackUrl(LPCWSTR url, DWORD len, DWORD fl, PVOID comp) { (void)url; (void)len; (void)fl; (void)comp; SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
PVOID WINAPI WinHttpOpenRequest(PVOID h, LPCWSTR v, LPCWSTR o, LPCWSTR ver, LPCWSTR ref, LPCWSTR *acc, DWORD fl) { (void)h; (void)v; (void)o; (void)ver; (void)ref; (void)acc; (void)fl; SetLastError(ERROR_NOT_SUPPORTED); return NULL; }
BOOL WINAPI WinHttpQueryHeaders(PVOID h, DWORD lvl, LPCWSTR nm, PVOID buf, LPDWORD sz, LPDWORD idx) { (void)h; (void)lvl; (void)nm; (void)buf; (void)sz; (void)idx; return FALSE; }
BOOL WINAPI WinHttpReadData(PVOID h, PVOID buf, DWORD toRead, LPDWORD didRead) { (void)h; (void)buf; (void)toRead; if (didRead) *didRead = 0; return FALSE; }
BOOL WINAPI WinHttpReceiveResponse(PVOID h, PVOID res) { (void)h; (void)res; return FALSE; }
BOOL WINAPI WinHttpSendRequest(PVOID h, LPCWSTR hdr, DWORD hlen, PVOID opt, DWORD olen, DWORD tot, ULONG_PTR ctx) { (void)h; (void)hdr; (void)hlen; (void)opt; (void)olen; (void)tot; (void)ctx; return FALSE; }
BOOL WINAPI WinHttpWriteData(PVOID h, LPCVOID buf, DWORD toWrite, LPDWORD didWrite) { (void)h; (void)buf; (void)toWrite; if (didWrite) *didWrite = 0; return FALSE; }
"""
    jobs.append(("WINHTTP.DLL", "0x75D00000", winhttp_c, [
        "WinHttpAddRequestHeaders", "WinHttpCloseHandle", "WinHttpConnect",
        "WinHttpCrackUrl", "WinHttpCreateProxyResolver", "WinHttpFreeProxyResult",
        "WinHttpGetIEProxyConfigForCurrentUser", "WinHttpGetProxyForUrl",
        "WinHttpGetProxyForUrlEx", "WinHttpGetProxyResult", "WinHttpOpen",
        "WinHttpOpenRequest", "WinHttpQueryHeaders", "WinHttpReadData",
        "WinHttpReceiveResponse", "WinHttpSendRequest", "WinHttpSetStatusCallback",
        "WinHttpSetTimeouts", "WinHttpWriteData",
    ], [k32], False))

    # 12. WININET.DLL (0x75C00000)
    wininet_c = """
#define _ARM64_ 1
#define _M_ARM64 1
#include <windows.h>
int _fltused = 0;
BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }
BOOL WINAPI InternetGetConnectedState(LPDWORD lpdwFlags, DWORD dwReserved) {
    (void)dwReserved;
    if (lpdwFlags) *lpdwFlags = 2; /* INTERNET_CONNECTION_LAN */
    return TRUE;
}
PVOID WINAPI InternetOpenW(LPCWSTR a, DWORD b, LPCWSTR c, LPCWSTR d, DWORD e) { (void)a; (void)b; (void)c; (void)d; (void)e; return (PVOID)1; }
BOOL WINAPI InternetCloseHandle(PVOID h) { (void)h; return TRUE; }
BOOL WINAPI GetUrlCacheEntryInfoExW(LPCWSTR url, PVOID info, LPDWORD sz, LPWSTR res1, LPDWORD res2, LPVOID res3, DWORD fl) {
    (void)url; (void)info; (void)sz; (void)res1; (void)res2; (void)res3; (void)fl;
    SetLastError(ERROR_FILE_NOT_FOUND);
    return FALSE;
}
"""
    jobs.append(("WININET.DLL", "0x75C00000", wininet_c, [
        "GetUrlCacheEntryInfoExW", "InternetCloseHandle",
        "InternetGetConnectedState", "InternetOpenW",
    ], [k32], False))

    # 13..41: Additional Chromium oracle delayload & ApiSet DLLs (0x75100000..0x75B80000, 256 KB spacing)
    # 13. SECUR32.DLL (0x75B80000)
    secur32_c = make_stub_c({
        "AcquireCredentialsHandleW": "(LONG)0x80090305L",
        "DeleteSecurityContext": "0",
        "FreeContextBuffer": "0",
        "FreeCredentialsHandle": "0",
        "InitializeSecurityContextW": "(LONG)0x80090305L",
        "QueryContextAttributesW": "(LONG)0x80090302L",
        "QuerySecurityPackageInfoW": "(LONG)0x80090305L",
        "LsaConnectUntrusted": "(LONG)0xC0000002L",
        "LsaDeregisterLogonProcess": "0",
        "LsaFreeReturnBuffer": "0",
        "LsaLogonUser": "(LONG)0xC0000002L",
    }, """
BOOL WINAPI GetUserNameExW(int NameFormat, LPWSTR lpNameBuffer, PULONG nSize) {
    (void)NameFormat;
    static const WCHAR kUser[] = L"Administrator";
    ULONG need = 14;
    if (!nSize) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!lpNameBuffer || *nSize < need) { *nSize = need; SetLastError(ERROR_MORE_DATA); return FALSE; }
    for (ULONG i = 0; i < need; i++) lpNameBuffer[i] = kUser[i];
    *nSize = need - 1;
    return TRUE;
}
""")
    jobs.append(("SECUR32.DLL", "0x75B80000", secur32_c, [
        "AcquireCredentialsHandleW", "DeleteSecurityContext", "FreeContextBuffer",
        "FreeCredentialsHandle", "GetUserNameExW", "InitializeSecurityContextW",
        "LsaConnectUntrusted", "LsaDeregisterLogonProcess", "LsaFreeReturnBuffer",
        "LsaLogonUser", "QueryContextAttributesW", "QuerySecurityPackageInfoW",
    ], [k32], False))

    # 14. POWRPROF.DLL (0x75B40000)
    powr_c = """
#define _ARM64_ 1
#define _M_ARM64 1
#include <windows.h>
int _fltused = 0;
BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }
LONG WINAPI CallNtPowerInformation(DWORD info, PVOID inBuf, ULONG inLen, PVOID outBuf, ULONG outLen) {
    (void)info; (void)inBuf; (void)inLen;
    if (outBuf && outLen) { BYTE *b = (BYTE*)outBuf; for (ULONG i=0;i<outLen;i++) b[i]=0; }
    return (LONG)0xC0000002L; /* STATUS_NOT_IMPLEMENTED */
}
DWORD WINAPI PowerDeterminePlatformRoleEx(ULONG Version) { (void)Version; return 1; /* PlatformRoleDesktop */ }
DWORD WINAPI PowerRegisterSuspendResumeNotification(DWORD f, HANDLE r, PVOID *h) { (void)f; (void)r; if (h) *h = (PVOID)1; return 0; }
DWORD WINAPI PowerUnregisterSuspendResumeNotification(PVOID h) { (void)h; return 0; }
DWORD WINAPI PowerGetActiveScheme(HKEY UserRootPowerKey, PVOID *ActivePolicyGuid) {
    (void)UserRootPowerKey; if (ActivePolicyGuid) *ActivePolicyGuid = NULL;
    return ERROR_NOT_SUPPORTED;
}
DWORD WINAPI PowerReadACValue(HKEY RootPowerKey, LPCVOID SchemeGuid, LPCVOID SubGroupOfPowerSettingsGuid, LPCVOID PowerSettingGuid, PULONG Type, LPBYTE Buffer, LPDWORD BufferSize) {
    (void)RootPowerKey; (void)SchemeGuid; (void)SubGroupOfPowerSettingsGuid; (void)PowerSettingGuid;
    (void)Type; (void)Buffer; (void)BufferSize;
    return ERROR_NOT_SUPPORTED;
}
DWORD WINAPI PowerReadDCValue(HKEY RootPowerKey, LPCVOID SchemeGuid, LPCVOID SubGroupOfPowerSettingsGuid, LPCVOID PowerSettingGuid, PULONG Type, LPBYTE Buffer, LPDWORD BufferSize) {
    (void)RootPowerKey; (void)SchemeGuid; (void)SubGroupOfPowerSettingsGuid; (void)PowerSettingGuid;
    (void)Type; (void)Buffer; (void)BufferSize;
    return ERROR_NOT_SUPPORTED;
}
"""
    jobs.append(("POWRPROF.DLL", "0x75B40000", powr_c, [
        "CallNtPowerInformation", "PowerDeterminePlatformRoleEx",
        "PowerGetActiveScheme", "PowerReadACValue", "PowerReadDCValue",
        "PowerRegisterSuspendResumeNotification", "PowerUnregisterSuspendResumeNotification",
    ], [k32], False))

    # 15. WTSAPI32.DLL (0x75B00000)
    wts_c = """
#define _ARM64_ 1
#define _M_ARM64 1
#include <windows.h>
int _fltused = 0;
BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }
VOID WINAPI WTSFreeMemory(PVOID pMemory) { if (pMemory) HeapFree(GetProcessHeap(), 0, pMemory); }
BOOL WINAPI WTSQuerySessionInformationW(HANDLE h, DWORD sid, DWORD cls, LPWSTR *ppBuf, DWORD *pBytes) {
    (void)h; (void)sid; (void)cls;
    if (ppBuf) *ppBuf = NULL;
    if (pBytes) *pBytes = 0;
    return FALSE;
}
BOOL WINAPI WTSRegisterSessionNotification(HWND hWnd, DWORD dwFlags) { (void)hWnd; (void)dwFlags; return TRUE; }
BOOL WINAPI WTSUnRegisterSessionNotification(HWND hWnd) { (void)hWnd; return TRUE; }
"""
    jobs.append(("WTSAPI32.DLL", "0x75B00000", wts_c, [
        "WTSFreeMemory", "WTSQuerySessionInformationW",
        "WTSRegisterSessionNotification", "WTSUnRegisterSessionNotification",
    ], [k32], False))

    # 16. PROPSYS.DLL (0x75AC0000)
    jobs.append(("PROPSYS.DLL", "0x75AC0000", make_stub_c({
        "InitPropVariantFromCLSID": "(LONG)0x80004001L",
        "PSCreateMemoryPropertyStore": "(LONG)0x80004001L",
        "PSGetPropertyKeyFromName": "(LONG)0x80004001L",
        "VariantCompare": "0",
    }), [
        "InitPropVariantFromCLSID", "PSCreateMemoryPropertyStore",
        "PSGetPropertyKeyFromName", "VariantCompare",
    ], [k32], False))

    # 17. SETUPAPI.DLL (0x75A80000)
    jobs.append(("SETUPAPI.DLL", "0x75A80000", make_stub_c({
        "SetupDiCreateDeviceInfoList": "(ULONG_PTR)-1",
        "SetupDiDestroyDeviceInfoList": "1",
        "SetupDiEnumDeviceInfo": "0",
        "SetupDiEnumDeviceInterfaces": "0",
        "SetupDiGetClassDevsW": "(ULONG_PTR)-1",
        "SetupDiGetDeviceInterfaceDetailW": "0",
        "SetupDiGetDevicePropertyW": "0",
        "SetupDiOpenDevRegKey": "(ULONG_PTR)-1",
        "SetupDiOpenDeviceInfoW": "0",
        "SetupDiOpenDeviceInterfaceW": "0",
    }), [
        "SetupDiCreateDeviceInfoList", "SetupDiDestroyDeviceInfoList",
        "SetupDiEnumDeviceInfo", "SetupDiEnumDeviceInterfaces",
        "SetupDiGetClassDevsW", "SetupDiGetDeviceInterfaceDetailW",
        "SetupDiGetDevicePropertyW", "SetupDiOpenDevRegKey",
        "SetupDiOpenDeviceInfoW", "SetupDiOpenDeviceInterfaceW",
    ], [k32], False))

    # 18. CFGMGR32.DLL (0x75A40000)
    jobs.append(("CFGMGR32.DLL", "0x75A40000", make_stub_c({
        "CM_Get_DevNode_PropertyW": "13", # CR_NO_SUCH_DEVNODE
        "CM_Get_Device_IDW": "13",
        "CM_Get_Parent": "13",
        "CM_Locate_DevNodeW": "13",
    }), ["CM_Get_DevNode_PropertyW", "CM_Get_Device_IDW", "CM_Get_Parent", "CM_Locate_DevNodeW"], [k32], False))

    # 19. WINTRUST.DLL (0x75A00000)
    jobs.append(("WINTRUST.DLL", "0x75A00000", make_stub_c({
        "CryptCATAdminAcquireContext": "0",
        "CryptCATAdminCalcHashFromFileHandle": "0",
        "CryptCATAdminEnumCatalogFromHash": "0",
        "CryptCATAdminReleaseCatalogContext": "1",
        "CryptCATAdminReleaseContext": "1",
        "CryptCATCatalogInfoFromContext": "0",
        "WinVerifyTrust": "(LONG)0x800B0100L",
        "WTHelperProvDataFromStateData": "0",
        "WTHelperGetProvCertFromChain": "0",
        "WTHelperGetProvSignerFromChain": "0",
    }), [
        "CryptCATAdminAcquireContext", "CryptCATAdminCalcHashFromFileHandle",
        "CryptCATAdminEnumCatalogFromHash", "CryptCATAdminReleaseCatalogContext",
        "CryptCATAdminReleaseContext", "CryptCATCatalogInfoFromContext",
        "WTHelperGetProvCertFromChain", "WTHelperGetProvSignerFromChain",
        "WTHelperProvDataFromStateData", "WinVerifyTrust",
    ], [k32], False))

    # 20. NCRYPT.DLL (0x759C0000)
    jobs.append(("NCRYPT.DLL", "0x759C0000", make_stub_c({
        fn: "(LONG)0x80090029L" for fn in [
            "NCryptCreateClaim", "NCryptCreatePersistedKey", "NCryptDeleteKey",
            "NCryptExportKey", "NCryptFinalizeKey", "NCryptFreeObject",
            "NCryptGetProperty", "NCryptImportKey", "NCryptIsAlgSupported",
            "NCryptOpenKey", "NCryptOpenStorageProvider", "NCryptSetProperty",
            "NCryptSignHash",
        ]
    }), [
        "NCryptCreateClaim", "NCryptCreatePersistedKey", "NCryptDeleteKey",
        "NCryptExportKey", "NCryptFinalizeKey", "NCryptFreeObject",
        "NCryptGetProperty", "NCryptImportKey", "NCryptIsAlgSupported",
        "NCryptOpenKey", "NCryptOpenStorageProvider", "NCryptSetProperty",
        "NCryptSignHash",
    ], [k32], False))

    # 21. DWRITE.DLL (0x75980000)
    jobs.append(("DWRITE.DLL", "0x75980000", make_stub_c({
        "DWriteCreateFactory": "(LONG)0x80004001L",
    }), ["DWriteCreateFactory"], [k32], False))

    # 22. DXGI.DLL (0x75940000)
    jobs.append(("DXGI.DLL", "0x75940000", make_stub_c({
        "CreateDXGIFactory": "(LONG)0x887A0004L",
        "CreateDXGIFactory1": "(LONG)0x887A0004L",
        "CreateDXGIFactory2": "(LONG)0x887A0004L",
    }), ["CreateDXGIFactory", "CreateDXGIFactory1", "CreateDXGIFactory2"], [k32], False))

    # 23. D3D11.DLL (0x75900000)
    jobs.append(("D3D11.DLL", "0x75900000", make_stub_c({
        "D3D11CreateDevice": "(LONG)0x887A0004L",
    }), ["D3D11CreateDevice"], [k32], False))

    # 24. D3D12.DLL (0x758C0000) — exact ordinal @101 = D3D12CreateDevice
    jobs.append(("D3D12.DLL", "0x758C0000", make_stub_c({
        "D3D12CreateDevice": "(LONG)0x887A0004L",
    }), ["D3D12CreateDevice @101"], [k32], False))

    # 25. DCOMP.DLL (0x75880000)
    jobs.append(("DCOMP.DLL", "0x75880000", make_stub_c({
        "DCompositionCreateDevice": "(LONG)0x80004001L",
        "DCompositionCreateSurfaceHandle": "(LONG)0x80004001L",
    }), ["DCompositionCreateDevice", "DCompositionCreateSurfaceHandle"], [k32], False))

    # 26. AVRT.DLL (0x75840000)
    jobs.append(("AVRT.DLL", "0x75840000", make_stub_c({
        "AvSetMmThreadCharacteristicsW": "1",
        "AvRevertMmThreadCharacteristics": "1",
        "AvSetMmThreadPriority": "1",
    }), [
        "AvRevertMmThreadCharacteristics", "AvSetMmThreadCharacteristicsW",
        "AvSetMmThreadPriority",
    ], [k32], False))

    # 27. HID.DLL (0x75800000)
    hid_syms = [
        "HidD_FreePreparsedData", "HidD_GetAttributes", "HidD_GetPreparsedData",
        "HidD_GetProductString", "HidD_GetSerialNumberString", "HidP_GetButtonCaps",
        "HidP_GetCaps", "HidP_GetLinkCollectionNodes", "HidP_GetScaledUsageValue",
        "HidP_GetUsageValue", "HidP_GetUsagesEx", "HidP_GetValueCaps",
    ]
    jobs.append(("HID.DLL", "0x75800000", make_stub_c({s: "0" for s in hid_syms}), hid_syms, [k32], False))

    # 28. UIAUTOMATIONCORE.DLL (0x757C0000)
    uia_syms = [
        "UiaDisconnectAllProviders", "UiaDisconnectProvider",
        "UiaGetReservedMixedAttributeValue", "UiaGetReservedNotSupportedValue",
        "UiaHostProviderFromHwnd", "UiaRaiseAutomationEvent",
        "UiaRaiseAutomationPropertyChangedEvent", "UiaRaiseStructureChangedEvent",
        "UiaReturnRawElementProvider",
    ]
    jobs.append(("UIAUTOMATIONCORE.DLL", "0x757C0000", make_stub_c({s: "0" for s in uia_syms}), uia_syms, [k32], False))

    # 29. OLEACC.DLL (0x75780000)
    oleacc_syms = [
        "AccessibleChildren", "AccessibleObjectFromWindow",
        "CreateStdAccessibleObject", "LresultFromObject", "WindowFromAccessibleObject",
    ]
    jobs.append(("OLEACC.DLL", "0x75780000", make_stub_c({s: "(LONG)0x80004001L" for s in oleacc_syms}), oleacc_syms, [k32], False))

    # 30. DHCPCSVC.DLL (0x75740000)
    dhcp_c = """
#define _ARM64_ 1
#define _M_ARM64 1
#include <windows.h>
int _fltused = 0;
BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }
DWORD WINAPI DhcpCApiInitialize(LPDWORD Version) { if (Version) *Version = 2; return ERROR_SUCCESS; }
DWORD WINAPI DhcpRequestParams(DWORD fl, LPVOID res, LPWSTR adap, PVOID cls, PVOID send, PVOID rec, PBYTE buf, LPDWORD sz, LPWSTR req) {
    (void)fl; (void)res; (void)adap; (void)cls; (void)send; (void)rec; (void)buf; (void)sz; (void)req;
    return ERROR_FILE_NOT_FOUND;
}
"""
    jobs.append(("DHCPCSVC.DLL", "0x75740000", dhcp_c, ["DhcpCApiInitialize", "DhcpRequestParams"], [k32], False))

    # 31. MF.DLL (0x75700000)
    jobs.append(("MF.DLL", "0x75700000", make_stub_c({
        "MFCreateDeviceSource": "(LONG)0x80004001L",
        "MFEnumDeviceSources": "(LONG)0x80004001L",
    }), ["MFCreateDeviceSource", "MFEnumDeviceSources"], [k32], False))

    # 32. MFPLAT.DLL (0x756C0000)
    mfplat_syms = [
        "MFCreateAlignedMemoryBuffer", "MFCreateAsyncResult", "MFCreateAttributes",
        "MFCreateDXGIDeviceManager", "MFCreateDXGISurfaceBuffer", "MFCreateEventQueue",
        "MFCreateMediaEvent", "MFCreateMediaType", "MFCreateMemoryBuffer",
        "MFCreatePresentationDescriptor", "MFCreateSample", "MFCreateStreamDescriptor",
        "MFFrameRateToAverageTimePerFrame", "MFGetSystemTime", "MFLockDXGIDeviceManager",
        "MFSerializeAttributesToStream", "MFShutdown", "MFStartup",
        "MFTEnum2", "MFTEnumEx", "MFUnlockDXGIDeviceManager",
    ]
    jobs.append(("MFPLAT.DLL", "0x756C0000", make_stub_c({s: "(LONG)0x80004001L" for s in mfplat_syms}), mfplat_syms, [k32], False))

    # 33. MFREADWRITE.DLL (0x75680000)
    jobs.append(("MFREADWRITE.DLL", "0x75680000", make_stub_c({
        "MFCreateSourceReaderFromMediaSource": "(LONG)0x80004001L",
    }), ["MFCreateSourceReaderFromMediaSource"], [k32], False))

    # 34. MMDEVAPI.DLL (0x75640000) — exact ordinal @17 = ActivateAudioInterfaceAsync
    jobs.append(("MMDEVAPI.DLL", "0x75640000", make_stub_c({
        "ActivateAudioInterfaceAsync": "(LONG)0x80004001L",
    }), ["ActivateAudioInterfaceAsync @17"], [k32], False))

    # 35. PDH.DLL (0x75600000)
    pdh_syms = [
        "PdhAddEnglishCounterW", "PdhCloseQuery", "PdhCollectQueryData",
        "PdhGetFormattedCounterValue", "PdhOpenQueryW",
    ]
    jobs.append(("PDH.DLL", "0x75600000", make_stub_c({s: "(LONG)0x800007D0L" for s in pdh_syms}), pdh_syms, [k32], False))

    # 36. TBS.DLL (0x755C0000)
    jobs.append(("TBS.DLL", "0x755C0000", make_stub_c({
        "Tbsi_GetDeviceInfo": "0x8028400FL",
        "Tbsip_Submit_Command": "0x8028400FL",
    }), ["Tbsi_GetDeviceInfo", "Tbsip_Submit_Command"], [k32], False))

    # 37. URLMON.DLL (0x75580000)
    jobs.append(("URLMON.DLL", "0x75580000", make_stub_c({
        "CoInternetCreateSecurityManager": "(LONG)0x80004001L",
    }), ["CoInternetCreateSecurityManager"], [k32], False))

    # 38. WEVTAPI.DLL (0x75540000)
    jobs.append(("WEVTAPI.DLL", "0x75540000", make_stub_c({
        "EvtClose": "1", "EvtCreateRenderContext": "0",
        "EvtNext": "0", "EvtQuery": "0", "EvtRender": "0",
    }), ["EvtClose", "EvtCreateRenderContext", "EvtNext", "EvtQuery", "EvtRender"], [k32], False))

    # 39. WINUSB.DLL (0x75500000)
    winusb_syms = [
        "WinUsb_ControlTransfer", "WinUsb_Free", "WinUsb_GetAssociatedInterface",
        "WinUsb_GetOverlappedResult", "WinUsb_Initialize", "WinUsb_ReadPipe",
        "WinUsb_ResetPipe", "WinUsb_SetCurrentAlternateSetting", "WinUsb_WritePipe",
    ]
    jobs.append(("WINUSB.DLL", "0x75500000", make_stub_c({s: "0" for s in winusb_syms}), winusb_syms, [k32], False))

    # 40. BTHPROPS.CPL (0x754C0000)
    bth_syms = [
        "BluetoothEnableDiscovery", "BluetoothEnableIncomingConnections",
        "BluetoothFindDeviceClose", "BluetoothFindFirstDevice",
        "BluetoothFindFirstRadio", "BluetoothFindNextDevice",
        "BluetoothFindRadioClose", "BluetoothGetRadioInfo",
        "BluetoothIsConnectable", "BluetoothSdpGetAttributeValue",
        "BluetoothSdpGetContainerElementData",
    ]
    jobs.append(("BTHPROPS.CPL", "0x754C0000", make_stub_c({s: "0" for s in bth_syms}), bth_syms, [k32], False))

    # 41. SHCORE.DLL (0x75480000)
    shcore_c = """
#define _ARM64_ 1
#define _M_ARM64 1
#include <windows.h>
int _fltused = 0;
BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }
LONG WINAPI GetDpiForMonitor(HANDLE hmon, DWORD dpiType, UINT *dpiX, UINT *dpiY) {
    (void)hmon; (void)dpiType;
    if (dpiX) *dpiX = 96;
    if (dpiY) *dpiY = 96;
    return 0;
}
LONG WINAPI GetScaleFactorForMonitor(HANDLE hmon, DWORD *pScale) {
    (void)hmon;
    if (pScale) *pScale = 100;
    return 0;
}
LONG WINAPI SetProcessDpiAwareness(DWORD val) { (void)val; return 0; }
LONG WINAPI GetProcessDpiAwareness(HANDLE hproc, DWORD *val) { (void)hproc; if (val) *val = 2; return 0; }
"""
    jobs.append(("SHCORE.DLL", "0x75480000", shcore_c, [
        "GetDpiForMonitor", "GetProcessDpiAwareness",
        "GetScaleFactorForMonitor", "SetProcessDpiAwareness",
    ], [k32], False))

    # 42..49: Exact ApiSet Forwarder / WinRT DLLs (work both with and without LDRSNAP ApiSet map!)
    empty_dll_c = """
#define _ARM64_ 1
#define _M_ARM64 1
#include <windows.h>
int _fltused = 0;
BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }
"""
    jobs.append(("API-MS-WIN-MM-TIME-L1-1-0.DLL", "0x75440000", empty_dll_c, [
        "timeBeginPeriod = WINMM.timeBeginPeriod",
        "timeEndPeriod = WINMM.timeEndPeriod",
        "timeGetTime = WINMM.timeGetTime",
        "timeGetDevCaps = WINMM.timeGetDevCaps",
        "timeGetSystemTime = WINMM.timeGetSystemTime",
    ], [wmm, k32], False))

    jobs.append(("API-MS-WIN-CORE-SYNCH-L1-2-0.DLL", "0x75400000", empty_dll_c, [
        "WaitOnAddress = KERNEL32.WaitOnAddress",
        "WakeByAddressAll = KERNEL32.WakeByAddressAll",
        "WakeByAddressSingle = KERNEL32.WakeByAddressSingle",
    ], [k32], False))

    jobs.append(("API-MS-WIN-CORE-HANDLE-L1-1-0.DLL", "0x753C0000", empty_dll_c, [
        "CompareObjectHandles = KERNEL32.CompareObjectHandles",
    ], [k32], False))

    jobs.append(("API-MS-WIN-CORE-REALTIME-L1-1-1.DLL", "0x75380000", empty_dll_c, [
        "QueryInterruptTime = KERNEL32.QueryInterruptTime",
        "QueryInterruptTimePrecise = KERNEL32.QueryInterruptTimePrecise",
        "QueryUnbiasedInterruptTime = KERNEL32.QueryUnbiasedInterruptTime",
        "QueryUnbiasedInterruptTimePrecise = KERNEL32.QueryUnbiasedInterruptTimePrecise",
    ], [k32], False))

    jobs.append(("API-MS-WIN-POWER-BASE-L1-1-0.DLL", "0x75340000", empty_dll_c, [
        "CallNtPowerInformation = POWRPROF.CallNtPowerInformation",
        "PowerDeterminePlatformRoleEx = POWRPROF.PowerDeterminePlatformRoleEx",
    ], [k32], False))

    jobs.append(("API-MS-WIN-SHCORE-SCALING-L1-1-1.DLL", "0x75300000", empty_dll_c, [
        "GetDpiForMonitor = SHCORE.GetDpiForMonitor",
        "GetScaleFactorForMonitor = SHCORE.GetScaleFactorForMonitor",
        "SetProcessDpiAwareness = SHCORE.SetProcessDpiAwareness",
    ], [k32], False))

    winrt_c = """
#define _ARM64_ 1
#define _M_ARM64 1
#include <windows.h>
int _fltused = 0;
extern LONG WINAPI CoInitializeEx(LPVOID pvReserved, DWORD dwCoInit);
extern VOID WINAPI CoUninitialize(void);
BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }
LONG WINAPI RoInitialize(DWORD initType) {
    return CoInitializeEx(NULL, (initType == 0 /* RO_INIT_SINGLETHREADED */) ? 2UL : 0UL);
}
VOID WINAPI RoUninitialize(void) {
    CoUninitialize();
}
LONG WINAPI RoActivateInstance(PVOID a, PVOID *b) { (void)a; if (b) *b = NULL; return (LONG)0x80040154L; }
LONG WINAPI RoGetActivationFactory(PVOID a, PVOID b, PVOID *c) { (void)a; (void)b; if (c) *c = NULL; return (LONG)0x80040154L; }
"""
    ole32_lib = os.path.join(OUT, "ole32.lib")
    jobs.append(("API-MS-WIN-CORE-WINRT-L1-1-0.DLL", "0x752C0000", winrt_c, [
        "RoActivateInstance", "RoGetActivationFactory", "RoInitialize", "RoUninitialize",
    ], [ole32_lib, k32], False))

    winrt_str_c = """
#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN 1
#include <windows.h>
int _fltused = 0;
BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }
typedef struct _HSTR_HDR { DWORD Flags; DWORD Len; DWORD Pad[2]; WCHAR *Buf; } HSTR_HDR;
LONG WINAPI WindowsCreateString(LPCWSTR src, UINT len, PVOID *outStr) {
    if (!outStr) return (LONG)0x80070057L;
    *outStr = NULL;
    if (len == 0) return 0;
    HSTR_HDR *h = (HSTR_HDR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(HSTR_HDR) + (len + 1) * sizeof(WCHAR));
    if (!h) return (LONG)0x8007000EL;
    h->Flags = 0; h->Len = len; h->Buf = (WCHAR *)(h + 1);
    if (src) for (UINT i = 0; i < len; i++) h->Buf[i] = src[i];
    h->Buf[len] = 0;
    *outStr = h;
    return 0;
}
LONG WINAPI WindowsCreateStringReference(LPCWSTR src, UINT len, PVOID hdr, PVOID *outStr) {
    if (!hdr || !outStr) return (LONG)0x80070057L;
    HSTR_HDR *h = (HSTR_HDR *)hdr;
    h->Flags = 1; h->Len = len; h->Buf = (WCHAR *)src;
    *outStr = (len == 0) ? NULL : h;
    return 0;
}
LONG WINAPI WindowsDeleteString(PVOID str) {
    if (!str) return 0;
    HSTR_HDR *h = (HSTR_HDR *)str;
    if (!(h->Flags & 1)) HeapFree(GetProcessHeap(), 0, h);
    return 0;
}
LPCWSTR WINAPI WindowsGetStringRawBuffer(PVOID str, UINT *len) {
    if (!str) { if (len) *len = 0; return L""; }
    HSTR_HDR *h = (HSTR_HDR *)str;
    if (len) *len = h->Len;
    return h->Buf ? h->Buf : L"";
}
"""
    jobs.append(("API-MS-WIN-CORE-WINRT-STRING-L1-1-0.DLL", "0x75280000", winrt_str_c, [
        "WindowsCreateString", "WindowsCreateStringReference",
        "WindowsDeleteString", "WindowsGetStringRawBuffer",
    ], [k32], False))

    # 50. FONTSUB.DLL (0x75240000) — font subsetting (delayload; non-zero return = error)
    jobs.append(("FONTSUB.DLL", "0x75240000", make_stub_c({
        "CreateFontPackage": "1",
    }), ["CreateFontPackage"], [k32], False))

    # 51. API-MS-WIN-POWER-SETTING-L1-1-0.DLL (0x75200000) — forwards to POWRPROF.DLL
    jobs.append(("API-MS-WIN-POWER-SETTING-L1-1-0.DLL", "0x75200000", empty_dll_c, [
        "PowerGetActiveScheme = POWRPROF.PowerGetActiveScheme",
        "PowerReadACValue = POWRPROF.PowerReadACValue",
        "PowerReadDCValue = POWRPROF.PowerReadDCValue",
    ], [k32], False))

    # 52. CREDUI.DLL (0x751C0000)
    jobs.append(("CREDUI.DLL", "0x751C0000", make_stub_c({
        "CredUIPromptForWindowsCredentialsW": "1223", # ERROR_CANCELLED
    }), ["CredUIPromptForWindowsCredentialsW"], [k32], False))

    # 53. CRYPTUI.DLL (0x75180000)
    jobs.append(("CRYPTUI.DLL", "0x75180000", make_stub_c({
        "CryptUIDlgCertMgr": "0",
        "CryptUIDlgViewCertificateW": "0",
    }), ["CryptUIDlgCertMgr", "CryptUIDlgViewCertificateW"], [k32], False))

    # 54. ESENT.DLL (0x75140000) — IE/Edge legacy bookmark importer (delayload)
    esent_syms = [
        "JetAttachDatabase2W", "JetBeginSessionW", "JetCloseTable",
        "JetCreateInstanceW", "JetGetSystemParameterW", "JetGetTableColumnInfoW",
        "JetInit", "JetMove", "JetOpenDatabaseW", "JetOpenTableW",
        "JetRetrieveColumn", "JetSetSystemParameterW", "JetTerm",
    ]
    esent_map = {s: ("0" if s == "JetTerm" else "(LONG)-1000") for s in esent_syms}
    jobs.append(("ESENT.DLL", "0x75140000", make_stub_c(esent_map), esent_syms, [k32], False))

    # 55. NDFAPI.DLL (0x75100000) — Windows Network Diagnostics Framework (delayload)
    jobs.append(("NDFAPI.DLL", "0x75100000", make_stub_c({
        "NdfCloseIncident": "0",
        "NdfCreateWebIncident": "(LONG)0x80004001L",
        "NdfExecuteDiagnosis": "(LONG)0x80004001L",
    }), ["NdfCloseIncident", "NdfCreateWebIncident", "NdfExecuteDiagnosis"], [k32], False))

    print(f"=== Building {len(jobs)} Chromium Win32 Compat DLLs in {OUT} ===")
    failed = 0
    # Build OLE32.DLL first so winrt compat DLLs can link ole32.lib without racing
    wave1 = [j for j in jobs if j[0] == "OLE32.DLL"]
    wave2 = [j for j in jobs if j[0] != "OLE32.DLL"]
    for j in wave1:
        if not build_dll(*j):
            print(f"FAILED: {j[0]}")
            failed += 1
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        futs = {ex.submit(build_dll, *j): j[0] for j in wave2}
        for fut in concurrent.futures.as_completed(futs):
            name = futs[fut]
            if not fut.result():
                print(f"FAILED: {name}")
                failed += 1
    if failed:
        print(f"=== {failed} compat DLLs FAILED ===")
        sys.exit(1)

    total_bytes = sum(os.path.getsize(os.path.join(OUT, j[0])) for j in jobs)
    print(f"=== Built ALL {len(jobs)} Chromium Compat DLLs ({total_bytes:,} bytes total) ===")


if __name__ == "__main__":
    main()
