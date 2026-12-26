#!/usr/bin/env python3
"""
ARM64 Win32 Runtime Subsystem Builder for Windows NT 3.5 (Build 782).
Outputs ARM64 PE32+ binaries and import libraries to arm64_port/build/win32_runtime/:
  - NTDLL.DLL    / ntdll.lib
  - CSRSRV.DLL   / csrsrv.lib
  - CSRSS.EXE
  - BASESRV.DLL  / basesrv.lib
  - KERNEL32.DLL / kernel32.lib
  - ADVAPI32.DLL / advapi32.lib
  - CRTDLL.DLL   / crtdll.lib
  - WINSPOOL.DRV / winspool.lib
  - RPCRT4.DLL   / rpcrt4.lib

Usage:
  python3 arm64_port/build_runtime.py --libs-only   # Generate all .def & .lib import libs
  python3 arm64_port/build_runtime.py               # Build import libs + all runtime binaries
"""
import concurrent.futures
import os
import re
import struct
import subprocess
import sys

ROOT = os.path.abspath("windows_nt_3_5_source_code/NT-782")
PORT = os.path.abspath("arm64_port")
OUT  = os.path.join(PORT, "build/win32_runtime")
GDI_OUT = os.path.join(PORT, "build/win32_gdi")
USR_OUT = os.path.join(PORT, "build/win32_user")
OBJ  = os.path.join(OUT, "obj")
DEFS_DIR = os.path.join(OUT, "defs")

CLANG   = "/opt/homebrew/opt/llvm/bin/clang"
LLD     = "/opt/homebrew/opt/lld@22/bin/lld-link"
LLVMLIB = "/opt/homebrew/opt/llvm/bin/llvm-lib"
LLVMNM  = "/opt/homebrew/opt/llvm/bin/llvm-nm"
LLVMRC  = "/opt/homebrew/opt/llvm/bin/llvm-rc"

WIN32_INC = [
    "-include", os.path.join(PORT, "gen/inc/arm64_compat.h"),
    "-I" + os.path.join(PORT, "gen/inc"),
    "-I" + os.path.join(ROOT, "PRIVATE/INC"),
    "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/OAK/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/SDK/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/SDK/INC/CRT"),
]

COMMON_INC = [
    "-include", os.path.join(PORT, "gen/inc/arm64_compat.h"),
    "-I" + os.path.join(PORT, "gen/inc"),
    "-I" + os.path.join(ROOT, "PRIVATE/NTOS/INC"),
    "-I" + os.path.join(ROOT, "PRIVATE/INC"),
    "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/OAK/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/SDK/INC"),
    "-I" + os.path.join(ROOT, "PUBLIC/SDK/INC/CRT"),
]

COMMON_DEFS = [
    "-D_ARM64_=1", "-D_M_ARM64=1", "-DNT_UP=1",
    "-DDEVL=1", "-DDBG=0", "-DCONDITION_HANDLING=1", "-DNT_INST=0",
    "-DWIN32=100", "-D_NT1X_=100", "-DWINNT=1",
]

CC_BASE = [
    CLANG, "--target=aarch64-windows-msvc",
    "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
    "-mno-stack-arg-probe", "-fms-extensions", "-fms-compatibility",
    "-fcommon", "-O2", "-Wno-everything", "-ferror-limit=10",
]

FORCE_CLEAN = ("--clean" in sys.argv)


def run(cmd, desc="", cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
    if r.returncode != 0:
        print(f"FAILED [{desc}]: {' '.join(cmd[:8])} ...")
        if r.stdout:
            print(r.stdout[:2000])
        if r.stderr:
            print(r.stderr[-4000:])
        return False
    return True


def preprocess_def(src_path, extra_defs=None):
    """Run clang -E -P -xc to resolve #if/#ifdef in .src/.def files."""
    cmd = [CLANG, "-E", "-P", "-x", "c", "-D_ARM64_=1", "-D_M_ARM64=1", "-DDEVL=1", "-DDBG=0"]
    if extra_defs:
        cmd += extra_defs
    cmd.append(src_path)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"preprocess_def failed on {src_path}:\n{r.stderr}")
    return r.stdout


def clean_def_lines(raw_text, lib_name, extra_exports=None, overrides=None):
    """Normalize a 1994 NT .def/.src file for llvm-lib / lld-link on ARM64."""
    out = [f"LIBRARY {lib_name}", "EXPORTS"]
    seen = set()
    overrides = overrides or {}
    in_exports = False
    for raw_line in raw_text.replace("\x1a", "").splitlines():
        # Strip C++ // comments and ; comments
        line = re.sub(r"//.*$", "", raw_line)
        line = re.sub(r";.*$", "", line).strip()
        if not line:
            continue
        upper = line.upper()
        if upper == "EXPORTS":
            in_exports = True
            continue
        if not in_exports:
            continue
        if upper in ("SECTIONS", "SEGMENTS") or (("=" not in line) and upper.startswith(("SECTIONS ", "SEGMENTS ", "DATA ", "CODE "))):
            break
        # Convert legacy CONSTANT -> DATA and drop 16-bit RESIDENTNAME for COFF/llvm-lib
        tokens = line.split()
        if not tokens:
            continue
        sym_key = tokens[0].split("=")[0]
        if sym_key in seen:
            continue
        seen.add(sym_key)
        if sym_key in overrides:
            out.append(f"    {sym_key} = {overrides[sym_key]}")
            continue
        norm_tokens = []
        for t in tokens:
            if t.upper() == "CONSTANT":
                norm_tokens.append("DATA")
            elif t.upper() == "RESIDENTNAME":
                continue
            elif t.upper() in ("NONAME", "PRIVATE", "DATA"):
                norm_tokens.append(t.upper())
            else:
                norm_tokens.append(t)
        out.append("    " + " ".join(norm_tokens))
    if extra_exports:
        for exp in extra_exports:
            exp = exp.strip()
            if not exp:
                continue
            sym_key = exp.split()[0].split("=")[0]
            if sym_key not in seen:
                seen.add(sym_key)
                out.append("    " + exp)
    return "\n".join(out) + "\n"


KERNEL32_COMPAT_EXPORTS = [
    "AcquireSRWLockExclusive", "AcquireSRWLockShared", "AddDllDirectory",
    "AssignProcessToJobObject", "AttachConsole", "CallbackMayRunLong",
    "CancelIo", "CancelIoEx", "CancelWaitableTimer", "CheckRemoteDebuggerPresent",
    "CloseThreadpool", "CloseThreadpoolCleanupGroup", "CloseThreadpoolCleanupGroupMembers",
    "CloseThreadpoolTimer", "CloseThreadpoolWait", "CloseThreadpoolWork",
    "CompareObjectHandles", "CompareStringEx", "CompareStringOrdinal",
    "ConvertFiberToThread", "ConvertThreadToFiber", "ConvertThreadToFiberEx",
    "CreateEventExA", "CreateEventExW", "CreateFiber", "CreateFiberEx",
    "CreateFile2", "CreateJobObjectA", "CreateJobObjectW",
    "CreateMutexExA", "CreateMutexExW", "CreateSemaphoreExA", "CreateSemaphoreExW",
    "CreateThreadpool", "CreateThreadpoolCleanupGroup", "CreateThreadpoolTimer",
    "CreateThreadpoolWait", "CreateThreadpoolWork", "CreateToolhelp32Snapshot",
    "CreateWaitableTimerA", "CreateWaitableTimerExA", "CreateWaitableTimerExW",
    "CreateWaitableTimerW", "DecodePointer", "DecodeSystemPointer",
    "DeleteFiber", "DeleteProcThreadAttributeList", "DiscardVirtualMemory",
    "EncodePointer", "EncodeSystemPointer", "EnumSystemLocalesEx",
    "FindFirstFileExA", "FindFirstFileExW", "FlsAlloc", "FlsFree",
    "FlsGetValue", "FlsSetValue", "GetActiveProcessorCount",
    "GetActiveProcessorGroupCount", "GetComputerNameExW", "GetConsoleWindow",
    "GetCurrencyFormatEx", "GetCurrentFiber", "GetCurrentProcessorNumber",
    "GetCurrentProcessorNumberEx", "GetCurrentThreadStackLimits", "GetDateFormatEx",
    "GetDiskFreeSpaceExA", "GetDiskFreeSpaceExW", "GetDynamicTimeZoneInformation",
    "GetFiberData", "GetFileAttributesExA", "GetFileAttributesExW",
    "GetFileInformationByHandleEx", "GetFileSizeEx", "GetFinalPathNameByHandleA",
    "GetFinalPathNameByHandleW", "GetGeoInfoW", "GetLocaleInfoEx",
    "GetLogicalProcessorInformation", "GetLogicalProcessorInformationEx",
    "GetLongPathNameA", "GetLongPathNameW", "GetMaximumProcessorCount",
    "GetMaximumProcessorGroupCount", "GetModuleHandleExA", "GetModuleHandleExW",
    "GetNamedPipeClientProcessId", "GetNamedPipeServerProcessId", "GetNativeSystemInfo",
    "GetNumaHighestNodeNumber", "GetNumberFormatEx", "GetPackagePathByFullName",
    "GetPackagesByPackageFamily", "GetProcessHandleCount", "GetProcessId",
    "GetProcessIdOfThread", "GetProcessInformation", "GetProcessMitigationPolicy",
    "GetProductInfo", "GetQueuedCompletionStatusEx", "GetSystemDefaultLocaleName",
    "GetSystemPowerStatus", "GetSystemTimeAsFileTime", "GetSystemTimePreciseAsFileTime",
    "GetSystemTimes", "GetThreadDescription", "GetThreadGroupAffinity",
    "GetProcessPreferredUILanguages", "GetSystemPreferredUILanguages",
    "GetThreadId", "GetThreadInformation", "GetThreadPreferredUILanguages",
    "GetUserPreferredUILanguages",
    "GetThreadPriorityBoost", "GetTickCount64", "GetTimeFormatEx",
    "GetUserDefaultLocaleName", "GetUserDefaultUILanguage", "GetUserGeoID",
    "GetVolumeInformationByHandleW", "GetVolumePathNameW", "GlobalMemoryStatusEx",
    "HeapQueryInformation", "HeapSetInformation", "InitOnceBeginInitialize",
    "InitOnceComplete", "InitOnceExecuteOnce", "InitOnceInitialize",
    "InitializeConditionVariable", "InitializeCriticalSectionAndSpinCount",
    "InitializeCriticalSectionEx", "InitializeProcThreadAttributeList",
    "InitializeSListHead", "InitializeSRWLock", "InterlockedFlushSList",
    "InterlockedPopEntrySList", "InterlockedPushEntrySList", "IsDebuggerPresent",
    "IsProcessInJob", "IsProcessorFeaturePresent", "IsThreadAFiber",
    "IsThreadpoolTimerSet", "IsWow64Process", "K32EnumProcessModules",
    "K32GetModuleFileNameExA", "K32GetModuleFileNameExW", "K32GetModuleInformation",
    "K32GetPerformanceInfo", "K32GetProcessMemoryInfo", "K32QueryWorkingSetEx",
    "LCIDToLocaleName", "LCMapStringEx", "LocaleNameToLCID", "OpenThread",
    "PowerClearRequest", "PowerCreateRequest", "PowerSetRequest",
    "PrefetchVirtualMemory", "Process32FirstW", "Process32NextW",
    "ProcessIdToSessionId", "QueryDepthSList", "QueryFullProcessImageNameA",
    "QueryFullProcessImageNameW", "QueryInformationJobObject", "QueryInterruptTime",
    "QueryInterruptTimePrecise", "QueryUnbiasedInterruptTime",
    "QueryUnbiasedInterruptTimePrecise", "QueueUserAPC", "QueueUserWorkItem",
    "ReadDirectoryChangesW", "RegisterWaitForSingleObject",
    "ReleaseSRWLockExclusive", "ReleaseSRWLockShared", "RemoveDllDirectory",
    "ReplaceFileA", "ReplaceFileW", "ResolveLocaleName",
    "SetCriticalSectionSpinCount", "SetDefaultDllDirectories", "SetDllDirectoryA",
    "SetDllDirectoryW", "SetFileCompletionNotificationModes",
    "SetFileInformationByHandle", "SetFilePointerEx", "SetInformationJobObject",
    "SetProcessInformation", "SetProcessMitigationPolicy", "SetThreadDescription",
    "SetThreadErrorMode", "SetThreadGroupAffinity", "SetThreadInformation",
    "SetThreadPriorityBoost", "SetThreadStackGuarantee",
    "SetThreadpoolThreadMaximum", "SetThreadpoolThreadMinimum", "SetThreadpoolTimer",
    "SetThreadpoolWait", "SetWaitableTimer", "SetWaitableTimerEx",
    "SignalObjectAndWait", "SleepConditionVariableCS", "SleepConditionVariableSRW",
    "SubmitThreadpoolWork", "SwitchToFiber", "TerminateJobObject",
    "TryAcquireSRWLockExclusive", "TryAcquireSRWLockShared", "TryEnterCriticalSection",
    "TrySubmitThreadpoolCallback", "TzSpecificLocalTimeToSystemTime",
    "UnregisterWait", "UnregisterWaitEx", "UpdateProcThreadAttribute",
    "VerSetConditionMask", "VerifyVersionInfoA", "VerifyVersionInfoW",
    "VirtualAlloc2", "VirtualAllocEx", "VirtualFreeEx",
    "WTSGetActiveConsoleSessionId", "WaitForThreadpoolTimerCallbacks",
    "WaitForThreadpoolWaitCallbacks", "WaitForThreadpoolWorkCallbacks",
    "WaitOnAddress", "WakeAllConditionVariable", "WakeByAddressAll",
    "WakeByAddressSingle", "WakeConditionVariable",
    "WerRegisterRuntimeExceptionModule",
    "CreateHardLinkW", "FindFirstVolumeW", "FindNextVolumeW", "FindVolumeClose",
    "GetFirmwareType", "GetVolumeNameForVolumeMountPointW",
    "GetVolumePathNamesForVolumeNameW", "K32GetMappedFileNameW",
    "Module32FirstW", "Module32NextW", "SetProcessPriorityBoost",
    "SetThreadExecutionState", "Wow64GetThreadContext",
]

ADVAPI32_COMPAT_EXPORTS = [
    "AddConditionalAce", "AddMandatoryAce", "BuildExplicitAccessWithNameW",
    "BuildSecurityDescriptorW", "BuildTrusteeWithSidW", "CheckTokenMembership",
    "ConvertSidToStringSidA", "ConvertSidToStringSidW",
    "ConvertStringSecurityDescriptorToSecurityDescriptorW", "ConvertStringSidToSidW",
    "CreateProcessAsUserW", "CreateRestrictedToken", "CryptAcquireContextA",
    "CryptAcquireContextW", "CryptCreateHash", "CryptDestroyHash", "CryptGenRandom",
    "CryptGetHashParam", "CryptGetProvParam", "CryptReleaseContext",
    "CryptSetHashParam", "CryptSignHashW",
    "DuplicateTokenEx", "EventEnabled", "EventRegister", "EventSetInformation",
    "EventUnregister", "EventWrite", "EventWriteTransfer",
    "GetNamedSecurityInfoW", "GetSecurityInfo", "GetTraceEnableFlags",
    "GetTraceEnableLevel", "GetTraceLoggerHandle", "ImpersonateAnonymousToken",
    "LogonUserW", "LsaAddAccountRights", "LsaNtStatusToWinError",
    "RegDeleteKeyExA", "RegDeleteKeyExW", "RegDisablePredefinedCache",
    "RegGetValueA", "RegGetValueW", "RegisterTraceGuidsW", "SetEntriesInAclW",
    "SetNamedSecurityInfoW", "SetSecurityInfo", "SystemFunction036",
    "TraceEvent", "UnregisterTraceGuids",
]


def generate_import_libs():
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(DEFS_DIR, exist_ok=True)

    # 1. NTDLL.def (NTDLLDEF.SRC + ARM64 arch exports + 187 Nt*/Zw* syscalls)
    ntdll_pp = preprocess_def(os.path.join(ROOT, "PRIVATE/NTOS/DLL/NTDLLDEF.SRC"))
    syscalls = []
    with open(os.path.join(PORT, "gen/src/ntdll_syscalls.def")) as sf:
        for ln in sf:
            s = ln.strip()
            if s:
                syscalls.append(s)
    arm64_ntdll_extra = [
        "NtCurrentTeb",
        "__C_specific_handler",
        "RtlCaptureContext",
        "RtlLookupFunctionEntry",
        "RtlVirtualUnwind",
        "setjmp",
        "_setjmp",
        "_setjmpex",
        "longjmp",
        "__jump_unwind",
        "NtOpenKeyEx",
        "ZwOpenKeyEx",
    ] + syscalls
    ntdll_def_txt = clean_def_lines(ntdll_pp, "NTDLL.DLL", arm64_ntdll_extra)

    # 2. KERNEL32.def (KERNEL32.SRC + ARM64 forwarders + Win32 Modern Compat Layer)
    ntdll_sym_set = {ln.strip().split()[0].split("=")[0] for ln in ntdll_def_txt.splitlines() if ln.startswith("    ")}
    k32_pp = preprocess_def(os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/CLIENT/KERNEL32.SRC"))
    k32_overrides = {
        "CreateThread": "K32CompatCreateThread",
        "CreateRemoteThread": "K32CompatCreateRemoteThread",
        "TlsAlloc": "K32CompatTlsAlloc",
        "TlsFree": "K32CompatTlsFree",
        "TlsGetValue": "K32CompatTlsGetValue",
        "TlsSetValue": "K32CompatTlsSetValue",
        "GetVersionExW": "K32CompatGetVersionExW",
        "GetVersionExA": "K32CompatGetVersionExA",
        "LockFileEx": "K32CompatLockFileEx",
        "UnlockFileEx": "K32CompatUnlockFileEx",
        "GetTimeZoneInformation": "K32CompatGetTimeZoneInformation",
        "SystemTimeToTzSpecificLocalTime": "K32CompatSystemTimeToTzSpecificLocalTime",
    }
    k32_extra = [
        "RtlCaptureContext = NTDLL.RtlCaptureContext",
        "RtlLookupFunctionEntry = NTDLL.RtlLookupFunctionEntry",
        "RtlVirtualUnwind = NTDLL.RtlVirtualUnwind",
        "RtlCaptureStackBackTrace = NTDLL.RtlCaptureStackBackTrace",
        "RtlPcToFileHeader = NTDLL.RtlPcToFileHeader",
        "RtlUnwind = NTDLL.RtlUnwind",
        ("AddVectoredExceptionHandler = NTDLL.RtlAddVectoredExceptionHandler"
         if "RtlAddVectoredExceptionHandler" in ntdll_sym_set
         else "AddVectoredExceptionHandler = K32CompatAddVectoredExceptionHandler"),
        ("RemoveVectoredExceptionHandler = NTDLL.RtlRemoveVectoredExceptionHandler"
         if "RtlRemoveVectoredExceptionHandler" in ntdll_sym_set
         else "RemoveVectoredExceptionHandler = K32CompatRemoveVectoredExceptionHandler"),
        ("RtlUnwindEx = NTDLL.RtlUnwindEx"
         if "RtlUnwindEx" in ntdll_sym_set
         else "RtlUnwindEx = K32CompatRtlUnwindEx"),
        "PostQueuedCompletionStatus",
        "SwitchToThread",
    ] + KERNEL32_COMPAT_EXPORTS
    k32_def_txt = clean_def_lines(k32_pp, "KERNEL32.DLL", k32_extra, overrides=k32_overrides)

    # 3. CSRSRV.def
    with open(os.path.join(ROOT, "PRIVATE/CSR/SERVER/CSRSRV.DEF"), errors="ignore") as f:
        csrsrv_def_txt = clean_def_lines(f.read(), "CSRSRV.DLL")

    # 4. BASESRV.def
    with open(os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/SERVER/BASESRV.DEF"), errors="ignore") as f:
        basesrv_def_txt = clean_def_lines(f.read(), "BASESRV.DLL")

    # 5. ADVAPI32.def
    adv_pp = preprocess_def(os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/ADVAPI/ADVAPI32.DEF"))
    adv_overrides = {
        "LookupAccountNameW": "AdvCompatLookupAccountNameW",
        "LookupAccountNameA": "AdvCompatLookupAccountNameA",
        "LookupAccountSidW":  "AdvCompatLookupAccountSidW",
        "LookupAccountSidA":  "AdvCompatLookupAccountSidA",
    }
    adv_def_txt = clean_def_lines(adv_pp, "ADVAPI32.DLL", ADVAPI32_COMPAT_EXPORTS, overrides=adv_overrides)

    # 6. CRTDLL.def
    with open(os.path.join(ROOT, "PRIVATE/CRTLIB/LIB/CRTDLL.DEF"), errors="ignore") as f:
        crt_def_txt = clean_def_lines(f.read(), "CRTDLL.DLL")

    # 7. WINSPOOL.def (WINSPOOL.DRV + GetDefaultPrinterW @203)
    with open(os.path.join(ROOT, "PRIVATE/WINDOWS/SPOOLER/SPOOLSS/CLIENT/WINSPOOL.DEF"), errors="ignore") as f:
        spool_def_txt = clean_def_lines(f.read(), "WINSPOOL.DRV", ["GetDefaultPrinterW @203"])

    # 8. RPCRT4.def
    with open(os.path.join(ROOT, "PRIVATE/RPC/RUNTIME/MTRT/RPCRT4.DEF"), errors="ignore") as f:
        rpc_def_txt = clean_def_lines(f.read(), "RPCRT4.DLL")

    # 9. COMDLG32.def (authentic PRIVATE/WINDOWS/SHELL/COMDLG/COMDLG32.DEF + PrintDlgExW)
    with open(os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/COMDLG/COMDLG32.DEF"), errors="ignore") as f:
        comdlg_def_txt = clean_def_lines(f.read(), "COMDLG32.DLL", ["PrintDlgExW"])

    # 10. COMCTL32.def (authentic NT 3.5 PRIVATE/WINDOWS/SHELL/MSCTLS/COMCTL32.DEF + InitCommonControlsEx)
    with open(os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/MSCTLS/COMCTL32.DEF"), errors="ignore") as f:
        comctl_def_txt = clean_def_lines(f.read(), "COMCTL32.DLL", ["InitCommonControlsEx"])

    # 11. VERSION.def (authentic PRIVATE/WINDOWS/SHELL/VERSION/VERSION.DEF)
    with open(os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/VERSION/VERSION.DEF"), errors="ignore") as f:
        ver_def_txt = clean_def_lines(f.read(), "VERSION.DLL")

    # 12. LZ32.def (authentic PRIVATE/WINDOWS/SHELL/LZ/LZEXPAND/LZ32.DEF)
    with open(os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/LZ/LZEXPAND/LZ32.DEF"), errors="ignore") as f:
        lz32_def_txt = clean_def_lines(f.read(), "LZ32.DLL")

    # 13. WINMM.def
    with open(os.path.join(ROOT, "PRIVATE/WINDOWS/MEDIA/WINMM/WINMM.DEF"), errors="ignore") as f:
        winmm_def_txt = clean_def_lines(f.read(), "WINMM.DLL")

    # 14. MPR.def
    with open(os.path.join(ROOT, "PRIVATE/WINDOWS/MPR/MPR.DEF"), errors="ignore") as f:
        mpr_def_txt = clean_def_lines(f.read(), "MPR.DLL")

    # 15. NETAPI32.def
    netapi_pp = preprocess_def(os.path.join(ROOT, "PRIVATE/NET/API/NETAPI32.SRC"))
    netapi_def_txt = clean_def_lines(netapi_pp, "NETAPI32.DLL", [
        "DsRoleFreeMemory",
        "DsRoleGetPrimaryDomainInformation",
        "NetFreeAadJoinInformation",
        "NetGetAadJoinInformation",
        "NetGetJoinInformation",
    ])

    # 16. NDDEAPI.def
    with open(os.path.join(ROOT, "PRIVATE/WINDOWS/NETDDE/SRC/NDEAPI/CLIENT/NDDEAPI.DEF"), errors="ignore") as f:
        ndde_def_txt = clean_def_lines(f.read(), "NDDEAPI.DLL")

    specs = [
        ("ntdll", ntdll_def_txt),
        ("kernel32", k32_def_txt),
        ("csrsrv", csrsrv_def_txt),
        ("basesrv", basesrv_def_txt),
        ("advapi32", adv_def_txt),
        ("crtdll", crt_def_txt),
        ("winspool", spool_def_txt),
        ("rpcrt4", rpc_def_txt),
        ("comdlg32", comdlg_def_txt),
        ("comctl32", comctl_def_txt),
        ("version", ver_def_txt),
        ("lz32", lz32_def_txt),
        ("winmm", winmm_def_txt),
        ("mpr", mpr_def_txt),
        ("netapi32", netapi_def_txt),
        ("nddeapi", ndde_def_txt),
    ]

    for name, txt in specs:
        def_path = os.path.join(DEFS_DIR, f"{name}.def")
        lib_path = os.path.join(OUT, f"{name}.lib")
        with open(def_path, "w") as f:
            f.write(txt)
        assert run([LLVMLIB, "/machine:arm64", f"/def:{def_path}", f"/out:{lib_path}"], f"llvm-lib {name}.lib")
        n_exp = sum(1 for ln in txt.splitlines() if ln.startswith("    "))
        print(f"Generated {lib_path} ({os.path.getsize(lib_path)} bytes, {n_exp} exports)")


def parse_sources_file(sources_path, base_dir=None):
    srcs = []
    in_src = False
    root_dir = base_dir if base_dir else os.path.dirname(sources_path)
    with open(sources_path, errors="ignore") as f:
        for line in f:
            s = line.strip()
            if s.startswith("#") or s.startswith("!"):
                continue
            if re.match(r"^SOURCES\s*=", s):
                in_src = True
                s = s.split("=", 1)[1].strip()
            if in_src:
                cont = s.endswith("\\")
                s = s.rstrip("\\").strip()
                if s:
                    for item in s.split():
                        if item.startswith("$("):
                            continue
                        if item.lower().endswith(".c"):
                            full = os.path.normpath(os.path.join(root_dir, item.replace("\\", "/")))
                            # Match case-insensitively on disk
                            if not os.path.exists(full):
                                d, bn = os.path.dirname(full), os.path.basename(full).lower()
                                if os.path.isdir(d):
                                    for fn in os.listdir(d):
                                        if fn.lower() == bn:
                                            full = os.path.join(d, fn)
                                            break
                            srcs.append(full)
                if not cont:
                    in_src = False
    return srcs


def compile_jobs(jobs):
    def do_one(j):
        src, obj, extra, is_asm = j
        os.makedirs(os.path.dirname(obj), exist_ok=True)
        if not FORCE_CLEAN and os.path.exists(obj) and os.path.getmtime(obj) >= os.path.getmtime(src):
            return src, 0, ""
        if is_asm:
            cmd = [CLANG, "--target=aarch64-windows-msvc", "-c", src, "-o", obj]
        else:
            opt = ["-O0"] if os.path.basename(src).lower() == "rtlexec.c" else ["-O2"]
            base_flags = [f for f in CC_BASE if f != "-O2"]
            cmd = base_flags + opt + extra + ["-x", "c", "-c", src, "-o", obj]
        r = subprocess.run(cmd, capture_output=True, text=True)
        return src, r.returncode, r.stderr

    failed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for src, rc, err in ex.map(do_one, jobs):
            if rc != 0:
                failed += 1
                print(f"CC FAIL: {os.path.relpath(src)}\n{err[:1600]}")
    return failed == 0


def build_ntdll():
    print("\n--- Building Real ARM64 NTDLL.DLL ---")
    rtl_srcs = parse_sources_file(os.path.join(ROOT, "PRIVATE/NTOS/RTL/USER/SOURCES"))
    dll_srcs = parse_sources_file(os.path.join(ROOT, "PRIVATE/NTOS/DLL/DAYTONA/SOURCES"))

    # Note: DBGPRINT.C defines DbgPrint using varargs/DebugPrint, we provide DbgPrint in ntdll_arm64_rt.c
    rtl_srcs = [s for s in rtl_srcs if os.path.basename(s).lower() not in ("dbgprint.c",)]

    ntdll_defs = COMMON_DEFS + ["-D_NTSYSTEM_=1", "-D_NTDLL_USER_=1"]
    rtl_extra = ["-std=gnu89", "-I" + os.path.join(ROOT, "PRIVATE/NTOS/RTL")] + ntdll_defs + COMMON_INC
    dll_extra = ["-std=gnu89", "-I" + os.path.join(ROOT, "PRIVATE/NTOS/DLL"),
                 "-I" + os.path.join(ROOT, "PRIVATE/CSR/INC")] + ntdll_defs + COMMON_INC
    rt_extra  = ["-std=gnu99", "-I" + os.path.join(ROOT, "PRIVATE/NTOS/DLL"),
                 "-I" + os.path.join(ROOT, "PRIVATE/NTOS/RTL")] + ntdll_defs + COMMON_INC

    jobs = []
    objs = []
    for s in rtl_srcs:
        o = os.path.join(OBJ, "ntdll", "rtl_" + os.path.basename(s) + ".obj")
        jobs.append((s, o, rtl_extra, False))
        objs.append(o)
    for s in dll_srcs:
        o = os.path.join(OBJ, "ntdll", "dll_" + os.path.basename(s) + ".obj")
        jobs.append((s, o, dll_extra, False))
        objs.append(o)

    rt_c = os.path.join(PORT, "user/ntdll_arm64_rt.c")
    rt_o = os.path.join(OBJ, "ntdll/ntdll_arm64_rt.obj")
    jobs.append((rt_c, rt_o, rt_extra, False))
    objs.append(rt_o)

    for asm_src, oname in [
        (os.path.join(PORT, "gen/src/usrstubs_arm64.S"), "usrstubs_arm64.obj"),
        (os.path.join(PORT, "user/ntdll_arm64_asm.S"), "ntdll_arm64_asm.obj"),
    ]:
        o = os.path.join(OBJ, "ntdll", oname)
        jobs.append((asm_src, o, [], True))
        objs.append(o)

    assert compile_jobs(jobs), "NTDLL compile failed"

    ntdll_dll = os.path.join(OUT, "NTDLL.DLL")
    ntdll_def = os.path.join(DEFS_DIR, "ntdll.def")
    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x77F00000", "/fixed:no",
        "/entry:RtlpInitializeRtl",
        f"/def:{ntdll_def}", f"/out:{ntdll_dll}",
    ] + objs, "link NTDLL.DLL"), "NTDLL link failed"
    print(f"Built {ntdll_dll} ({os.path.getsize(ntdll_dll)} bytes)")


def build_csrss():
    print("\n--- Building Real ARM64 CSRSRV.DLL & CSRSS.EXE ---")
    sm_srcs = parse_sources_file(os.path.join(ROOT, "PRIVATE/SM/CLIENT/SOURCES"))
    csr_srcs = parse_sources_file(os.path.join(ROOT, "PRIVATE/CSR/SERVER/SOURCES"))

    sm_extra = ["-std=gnu89", "-I" + os.path.join(ROOT, "PRIVATE/SM/INC")] + COMMON_DEFS + COMMON_INC
    csr_defs = COMMON_DEFS + ["-D_CSRSRV_=1"]
    csr_extra = ["-std=gnu89", "-I" + os.path.join(ROOT, "PRIVATE/CSR/INC"),
                 "-I" + os.path.join(ROOT, "PRIVATE/CSR/SERVER")] + csr_defs + COMMON_INC
    exe_extra = ["-std=gnu89", "-I" + os.path.join(ROOT, "PRIVATE/CSR/INC"),
                 "-I" + os.path.join(ROOT, "PRIVATE/CSR/SERVER")] + COMMON_DEFS + COMMON_INC

    jobs = []
    sm_objs = []
    for s in sm_srcs:
        o = os.path.join(OBJ, "smdll", os.path.basename(s) + ".obj")
        jobs.append((s, o, sm_extra, False))
        sm_objs.append(o)

    csr_objs = []
    for s in csr_srcs:
        o = os.path.join(OBJ, "csrsrv", os.path.basename(s) + ".obj")
        jobs.append((s, o, csr_extra, False))
        csr_objs.append(o)

    csrss_c = os.path.join(ROOT, "PRIVATE/CSR/SERVER/CSRSS.C")
    csrss_o = os.path.join(OBJ, "csrss/csrss.obj")
    crt0_c  = os.path.join(PORT, "user/ntss_crt0.c")
    crt0_o  = os.path.join(OBJ, "csrss/ntss_crt0.obj")
    jobs.append((csrss_c, csrss_o, exe_extra, False))
    jobs.append((crt0_c, crt0_o, ["-std=gnu99"] + COMMON_DEFS + COMMON_INC, False))

    assert compile_jobs(jobs), "CSRSRV/CSRSS compile failed"

    # Link CSRSRV.DLL
    csrsrv_dll = os.path.join(OUT, "CSRSRV.DLL")
    csrsrv_def = os.path.join(DEFS_DIR, "csrsrv.def")
    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x5FBF0000", "/fixed:no",
        "/noentry",
        f"/def:{csrsrv_def}", f"/out:{csrsrv_dll}",
    ] + csr_objs + sm_objs + [os.path.join(OUT, "ntdll.lib")], "link CSRSRV.DLL"), "CSRSRV link failed"
    print(f"Built {csrsrv_dll} ({os.path.getsize(csrsrv_dll)} bytes)")

    # Link CSRSS.EXE
    csrss_exe = os.path.join(OUT, "CSRSS.EXE")
    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:NtProcessStartup", "/stack:0x40000,0x10000",
        f"/out:{csrss_exe}",
        csrss_o, crt0_o,
        os.path.join(OUT, "csrsrv.lib"),
        os.path.join(OUT, "ntdll.lib"),
    ], "link CSRSS.EXE"), "CSRSS link failed"
    print(f"Built {csrss_exe} ({os.path.getsize(csrss_exe)} bytes)")


def build_baselib():
    srcs = parse_sources_file(os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/RTL/SOURCES"))
    extra = ["-std=gnu89", "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/INC"),
             "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/INC")] + COMMON_DEFS + COMMON_INC
    jobs, objs = [], []
    for s in srcs:
        o = os.path.join(OBJ, "baselib", os.path.basename(s) + ".obj")
        jobs.append((s, o, extra, False))
        objs.append(o)
    assert compile_jobs(jobs), "baselib compile failed"
    return objs


def build_basesrv():
    print("\n--- Building Real ARM64 BASESRV.DLL ---")
    baselib_objs = build_baselib()
    srcs = parse_sources_file(os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/SERVER/SOURCES"))
    extra = ["-std=gnu89",
             "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/SERVER"),
             "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/INC"),
             "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/INC")] + COMMON_DEFS + COMMON_INC
    jobs, objs = [], []
    for s in srcs:
        o = os.path.join(OBJ, "basesrv", os.path.basename(s) + ".obj")
        jobs.append((s, o, extra, False))
        objs.append(o)
    assert compile_jobs(jobs), "BASESRV compile failed"

    basesrv_dll = os.path.join(OUT, "BASESRV.DLL")
    basesrv_def = os.path.join(DEFS_DIR, "basesrv.def")
    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x5FBD0000", "/fixed:no",
        "/noentry",
        f"/def:{basesrv_def}", f"/out:{basesrv_dll}",
    ] + objs + baselib_objs + [
        os.path.join(OUT, "csrsrv.lib"),
        os.path.join(OUT, "ntdll.lib"),
    ], "link BASESRV.DLL"), "BASESRV link failed"
    print(f"Built {basesrv_dll} ({os.path.getsize(basesrv_dll)} bytes)")


def build_kernel32():
    print("\n--- Building Real ARM64 KERNEL32.DLL ---")
    baselib_objs = build_baselib()

    k32_srcs = parse_sources_file(
        os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/CLIENT/SOURCES.INC"),
        base_dir=os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/CLIENT/DAYTONA"),
    )
    k32_srcs.append(os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/CLIENT/BACKOPS.C"))
    con_srcs = parse_sources_file(os.path.join(ROOT, "PRIVATE/WINDOWS/WINCON/CLIENT/SOURCES"))
    nls_srcs = parse_sources_file(os.path.join(ROOT, "PRIVATE/WINDOWS/WINNLS/SOURCES"))

    k32_defs = COMMON_DEFS + ["-D_KERNEL32_=1"]
    k32_extra = ["-std=gnu89",
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/CLIENT"),
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/INC"),
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/INC")] + k32_defs + WIN32_INC
    con_extra = ["-std=gnu89",
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/WINCON/CLIENT"),
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/WINCON/INC"),
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/INC"),
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/INC")] + k32_defs + WIN32_INC
    nls_extra = ["-std=gnu89", "-DUNICODE=1",
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/WINNLS"),
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/INC"),
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/INC")] + k32_defs + WIN32_INC
    arch_extra = ["-std=gnu99",
                  "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/CLIENT"),
                  "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/INC"),
                  "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/INC")] + k32_defs + WIN32_INC

    jobs, objs = [], []
    for s in k32_srcs:
        o = os.path.join(OBJ, "kernel32", "base_" + os.path.basename(s) + ".obj")
        jobs.append((s, o, k32_extra, False))
        objs.append(o)
    for s in con_srcs:
        o = os.path.join(OBJ, "kernel32", "con_" + os.path.basename(s) + ".obj")
        jobs.append((s, o, con_extra, False))
        objs.append(o)
    for s in nls_srcs:
        o = os.path.join(OBJ, "kernel32", "nls_" + os.path.basename(s) + ".obj")
        jobs.append((s, o, nls_extra, False))
        objs.append(o)

    arch_c = os.path.join(PORT, "user/kernel32_arm64.c")
    arch_o = os.path.join(OBJ, "kernel32/kernel32_arm64.obj")
    jobs.append((arch_c, arch_o, arch_extra, False))
    objs.append(arch_o)

    compat_c = os.path.join(PORT, "user/kernel32_compat.c")
    compat_o = os.path.join(OBJ, "kernel32/kernel32_compat.obj")
    jobs.append((compat_c, compat_o, arch_extra, False))
    objs.append(compat_o)

    fiber_s = os.path.join(PORT, "user/kernel32_fiber_asm.S")
    fiber_o = os.path.join(OBJ, "kernel32/kernel32_fiber_asm.obj")
    jobs.append((fiber_s, fiber_o, [], True))
    objs.append(fiber_o)

    assert compile_jobs(jobs), "KERNEL32 compile failed"

    # Compile authentic NT 3.5 WINERROR.MC + kernel32_version.rc (RT_MESSAGETABLE + WINNLS.RC + Win10 10.0.19045.0 VS_VERSIONINFO)
    k32_mc_dir = os.path.join(OBJ, "kernel32/mc")
    compile_mc(
        os.path.join(ROOT, "PRIVATE/WINDOWS/NLSMSG/WINERROR.MC"),
        k32_mc_dir, "winerror", emit_header=False, bin_name="msg00001.bin",
    )
    k32_res = os.path.join(OBJ, "kernel32/base.res")
    k32_base_dir = os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/CLIENT")
    assert compile_rc(
        os.path.join(PORT, "user/kernel32_version.rc"), k32_res,
        [k32_mc_dir, k32_base_dir, os.path.join(PORT, "user"),
         os.path.join(ROOT, "PRIVATE/WINDOWS/WINNLS"),
         os.path.join(ROOT, "PUBLIC/SDK/INC"), os.path.join(ROOT, "PRIVATE/INC")],
        cwd=k32_mc_dir,
    ), "KERNEL32 kernel32_version.rc failed"

    # Dynamically bind PostQueuedCompletionStatus/SwitchToThread to native ERROR.C if present (abi-dev),
    # otherwise alias to K32Compat* so KERNEL32 links cleanly both pre-merge and post-merge.
    base_defined = get_defined_symbols([o for o in objs if o not in (compat_o, fiber_o)])
    k32_def = os.path.join(DEFS_DIR, "kernel32.def")
    k32_link_def = os.path.join(DEFS_DIR, "kernel32_link.def")
    with open(k32_def) as f:
        k32_lines = f.read().splitlines()
    resolved_lines = []
    for ln in k32_lines:
        s = ln.strip()
        if s == "PostQueuedCompletionStatus" and "PostQueuedCompletionStatus" not in base_defined:
            resolved_lines.append("    PostQueuedCompletionStatus = K32CompatPostQueuedCompletionStatus")
        elif s == "SwitchToThread" and "SwitchToThread" not in base_defined:
            resolved_lines.append("    SwitchToThread = K32CompatSwitchToThread")
        else:
            resolved_lines.append(ln)
    with open(k32_link_def, "w") as f:
        f.write("\n".join(resolved_lines) + "\n")

    k32_dll = os.path.join(OUT, "KERNEL32.DLL")
    assert run([
        LLD, "/machine:arm64", "/subsystem:console", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x77E00000", "/fixed:no",
        "/entry:BaseDllInitialize",
        f"/def:{k32_link_def}", f"/out:{k32_dll}",
    ] + objs + baselib_objs + [k32_res, os.path.join(OUT, "ntdll.lib")], "link KERNEL32.DLL"), "KERNEL32 link failed"
    print(f"Built {k32_dll} ({os.path.getsize(k32_dll)} bytes)")


def get_defined_symbols(objs):
    """Return set of globally defined C symbols across COFF .obj files."""
    defined = set()
    for o in objs:
        r = subprocess.run([LLVMNM, "--defined-only", "--extern-only", o], capture_output=True, text=True)
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] in ("T", "D", "B", "R", "C"):
                defined.add(parts[2])
    return defined


def parse_def_exports(def_path):
    """Return list of (export_name, internal_name, is_data, is_forwarder) from a normalized .def file."""
    exps = []
    with open(def_path) as f:
        for line in f:
            s = line.strip()
            if not s or s.upper().startswith("LIBRARY ") or s.upper() == "EXPORTS":
                continue
            tokens = s.split()
            is_data = any(t.upper() == "DATA" for t in tokens[1:])
            if "=" in tokens[0]:
                exp_name, rhs = tokens[0].split("=", 1)
            elif len(tokens) >= 3 and tokens[1] == "=":
                exp_name, rhs = tokens[0], tokens[2]
            else:
                exp_name, rhs = tokens[0], tokens[0]
            is_fwd = ("." in rhs)
            exps.append((exp_name, rhs, is_data, is_fwd))
    return exps


def generate_stubs_c(stub_c_path, missing_funcs, missing_data, ret_expr="0", include_set_err=False):
    os.makedirs(os.path.dirname(stub_c_path), exist_ok=True)
    lines = [
        "/* Auto-generated ARM64 clean stubs for unimplemented legacy NT 3.5 exports */",
        "#define _ARM64_ 1",
        "#define _M_ARM64 1",
    ]
    if include_set_err:
        lines.append("extern void __declspec(dllimport) SetLastError(unsigned long);")
    for idx, sym in enumerate(sorted(missing_data)):
        lines.append(f'unsigned long long __stub_d_{idx} __asm__("{sym}") = 0;')
    for idx, sym in enumerate(sorted(missing_funcs)):
        sym_ret = "0xC0000002UL" if sym.startswith("Lsa") or sym.startswith("Elf") else ret_expr
        if include_set_err:
            lines.append(f'unsigned long __stub_f_{idx}(void) __asm__("{sym}");')
            lines.append(f'unsigned long __stub_f_{idx}(void) {{ SetLastError(50); return {sym_ret}; }}')
        else:
            lines.append(f'unsigned long __stub_f_{idx}(void) __asm__("{sym}");')
            lines.append(f'unsigned long __stub_f_{idx}(void) {{ return {sym_ret}; }}')
    with open(stub_c_path, "w") as f:
        f.write("\n".join(lines) + "\n")


def build_advapi32():
    print("\n--- Building Real ARM64 ADVAPI32.DLL ---")
    adv_defs = COMMON_DEFS + ["-D_ADVAPI32_=1"]
    adv_extra = ["-std=gnu89",
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/ADVAPI"),
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/INC"),
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/INC")] + adv_defs + WIN32_INC
    c99_extra = ["-std=gnu99",
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/ADVAPI"),
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/INC"),
                 "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/INC")] + adv_defs + WIN32_INC

    jobs = [
        (os.path.join(PORT, "user/advapi32_arm64.c"), os.path.join(OBJ, "advapi32/advapi32_arm64.obj"), c99_extra, False),
        (os.path.join(PORT, "user/advapi32_compat.c"), os.path.join(OBJ, "advapi32/advapi32_compat.obj"), c99_extra, False),
        (os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/ADVAPI/SECURITY.C"), os.path.join(OBJ, "advapi32/security.obj"), adv_extra, False),
        (os.path.join(ROOT, "PRIVATE/WINDOWS/BASE/ADVAPI/ISUNI.C"), os.path.join(OBJ, "advapi32/isuni.obj"), adv_extra, False),
    ]
    assert compile_jobs(jobs), "ADVAPI32 core compile failed"
    core_objs = [j[1] for j in jobs]
    defined = get_defined_symbols(core_objs)

    adv_def = os.path.join(DEFS_DIR, "advapi32.def")
    exps = parse_def_exports(adv_def)
    missing_funcs, missing_data = set(), set()
    for exp_name, rhs, is_data, is_fwd in exps:
        if is_fwd or rhs in defined:
            continue
        if is_data:
            missing_data.add(rhs)
        else:
            missing_funcs.add(rhs)

    # Note: SECURITY.C calls Lsa* / RPC helpers if LookupAccountName/LookupPrivilegeName called; stub any undefined externals
    stub_c = os.path.join(OBJ, "advapi32/advapi32_stubs.c")
    generate_stubs_c(stub_c, missing_funcs, missing_data, ret_expr="0", include_set_err=True)
    stub_o = os.path.join(OBJ, "advapi32/advapi32_stubs.obj")
    assert compile_jobs([(stub_c, stub_o, ["-std=gnu99"], False)]), "ADVAPI32 stubs compile failed"

    adv_dll = os.path.join(OUT, "ADVAPI32.DLL")
    assert run([
        LLD, "/machine:arm64", "/subsystem:console", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x77B00000", "/fixed:no",
        "/entry:DllInitialize",
        f"/def:{adv_def}", f"/out:{adv_dll}",
    ] + core_objs + [stub_o, os.path.join(OUT, "kernel32.lib"), os.path.join(OUT, "ntdll.lib"), os.path.join(OUT, "rpcrt4.lib")],
        "link ADVAPI32.DLL"), "ADVAPI32 link failed"
    print(f"Built {adv_dll} ({os.path.getsize(adv_dll)} bytes, {len(defined)} real + {len(missing_funcs)} stubs)")


def build_crtdll():
    print("\n--- Building ARM64 CRTDLL.DLL ---")
    crt_extra = ["-std=gnu99", "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/INC")] + COMMON_DEFS + WIN32_INC
    crt_c = os.path.join(PORT, "user/crtdll_arm64.c")
    crt_o = os.path.join(OBJ, "crtdll/crtdll_arm64.obj")
    assert compile_jobs([(crt_c, crt_o, crt_extra, False)]), "CRTDLL core compile failed"
    defined = get_defined_symbols([crt_o])

    # Forward standard string/wcs/mem/printf/math functions directly to NTDLL.DLL
    ntdll_exps = {e[0] for e in parse_def_exports(os.path.join(DEFS_DIR, "ntdll.def"))}
    orig_def = os.path.join(DEFS_DIR, "crtdll.def")
    exps = parse_def_exports(orig_def)

    new_def_lines = ["LIBRARY CRTDLL.DLL", "EXPORTS"]
    missing_funcs, missing_data = set(), set()
    fwd_count = 0
    for exp_name, rhs, is_data, is_fwd in exps:
        if exp_name == "??2@YAPAXI@Z":
            new_def_lines.append("    ??2@YAPAXI@Z = malloc")
            continue
        if exp_name == "??3@YAXPAX@Z":
            new_def_lines.append("    ??3@YAXPAX@Z = free")
            continue
        if is_fwd:
            new_def_lines.append(f"    {exp_name} = {rhs}")
        elif rhs in defined:
            suffix = " DATA" if is_data else ""
            new_def_lines.append(f"    {exp_name}{suffix}" if exp_name == rhs else f"    {exp_name} = {rhs}{suffix}")
        elif (not is_data) and (rhs in ntdll_exps):
            new_def_lines.append(f"    {exp_name} = NTDLL.{rhs}")
            fwd_count += 1
        else:
            suffix = " DATA" if is_data else ""
            new_def_lines.append(f"    {exp_name}{suffix}" if exp_name == rhs else f"    {exp_name} = {rhs}{suffix}")
            if is_data:
                missing_data.add(rhs)
            else:
                missing_funcs.add(rhs)

    crt_def = os.path.join(DEFS_DIR, "crtdll_link.def")
    with open(crt_def, "w") as f:
        f.write("\n".join(new_def_lines) + "\n")

    stub_c = os.path.join(OBJ, "crtdll/crtdll_stubs.c")
    generate_stubs_c(stub_c, missing_funcs, missing_data, ret_expr="0", include_set_err=False)
    stub_o = os.path.join(OBJ, "crtdll/crtdll_stubs.obj")
    assert compile_jobs([(stub_c, stub_o, ["-std=gnu99"], False)]), "CRTDLL stubs compile failed"

    crt_dll = os.path.join(OUT, "CRTDLL.DLL")
    assert run([
        LLD, "/machine:arm64", "/subsystem:console", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x77A00000", "/fixed:no",
        "/entry:_CRTDLL_INIT",
        f"/def:{crt_def}", f"/out:{crt_dll}",
    ] + [crt_o, stub_o, os.path.join(OUT, "kernel32.lib"), os.path.join(OUT, "ntdll.lib")],
        "link CRTDLL.DLL"), "CRTDLL link failed"
    print(f"Built {crt_dll} ({os.path.getsize(crt_dll)} bytes, {len(defined)} real + {fwd_count} NTDLL fwd + {len(missing_funcs)} stubs)")


def compile_mc(mc_path, out_dir, base_name, emit_header=True, bin_name="msg00001.bin"):
    """Authentic NT 3.5 Message Compiler (.MC -> .h, .rc, msg00001.bin Unicode RT_MESSAGETABLE)."""
    os.makedirs(out_dir, exist_ok=True)
    with open(mc_path, "r", encoding="latin-1", errors="ignore") as f:
        raw_lines = [ln.rstrip("\r\n") for ln in f]

    sev_map = {"success": 0, "informational": 1, "warning": 2, "error": 3}
    fac_map = {"application": 0, "system": 0}
    header_lines = []
    messages = {}  # full_id -> text

    def parse_int(s):
        s = s.strip()
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s, 10)

    i = 0
    n = len(raw_lines)
    last_id = -1
    cur_sev = 0
    cur_fac = 0
    cur_sym = None
    in_header = True

    while i < n:
        line = raw_lines[i]
        s = line.strip()
        i += 1
        if not s:
            continue
        if s.startswith(";"):
            if emit_header:
                header_lines.append(line[1:] if line.startswith(";") else s[1:])
            continue

        # Multi-line SeverityNames=(...) / FacilityNames=(...) / LanguageNames=(...)
        m_grp = re.match(r"^(SeverityNames|FacilityNames|LanguageNames)\s*=\s*\((.*)$", s, re.I)
        if m_grp:
            kind = m_grp.group(1).lower()
            block = m_grp.group(2)
            while ")" not in block and i < n:
                block += " " + raw_lines[i].strip()
                i += 1
            block = block.split(")", 1)[0]
            for item in re.findall(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(0x[0-9A-Fa-f]+|[0-9]+)(?::([A-Za-z_][A-Za-z0-9_]*))?", block):
                kname, kval, ksym = item
                v = parse_int(kval)
                if kind == "severitynames":
                    sev_map[kname.lower()] = v
                    if emit_header and ksym:
                        header_lines.append(f"#define {ksym} 0x{v:X}")
                elif kind == "facilitynames":
                    fac_map[kname.lower()] = v
                    if emit_header and ksym:
                        header_lines.append(f"#define {ksym} 0x{v:X}")
            continue

        if re.match(r"^(OutputBase|MessageIdTypedef)\s*=", s, re.I):
            continue

        # Message header line(s): MessageId=... [Severity=...] [Facility=...] [SymbolicName=...]
        if re.match(r"^(MessageId|Severity|Facility|SymbolicName)\s*=", s, re.I):
            in_header = False
            hdr = s
            # Consume continuation header lines until Language=
            while i < n and not raw_lines[i].strip().lower().startswith("language="):
                nxt = raw_lines[i].strip()
                if not nxt or nxt.startswith(";"):
                    i += 1
                    continue
                if re.match(r"^(Severity|Facility|SymbolicName)\s*=", nxt, re.I):
                    hdr += " " + nxt
                    i += 1
                else:
                    break
            # Strip trailing inline ; comment
            hdr = hdr.split(";", 1)[0]
            cur_sev = 0
            cur_fac = 0
            cur_sym = None
            id_spec = None
            for kv in re.finditer(r"(MessageId|Severity|Facility|SymbolicName)\s*=\s*([^\s;]*)", hdr, re.I):
                k = kv.group(1).lower()
                v = kv.group(2).strip()
                if k == "messageid":
                    id_spec = v
                elif k == "severity":
                    cur_sev = sev_map.get(v.lower(), parse_int(v) if re.match(r"^(0x)?[0-9A-Fa-f]+$", v) else 0)
                elif k == "facility":
                    cur_fac = fac_map.get(v.lower(), parse_int(v) if re.match(r"^(0x)?[0-9A-Fa-f]+$", v) else 0)
                elif k == "symbolicname":
                    cur_sym = v

            if id_spec is None or id_spec == "":
                msg_num = last_id + 1
            elif id_spec.startswith("+"):
                msg_num = last_id + parse_int(id_spec[1:])
            else:
                msg_num = parse_int(id_spec)
            last_id = msg_num
            full_id = ((cur_sev & 0x3) << 30) | ((cur_fac & 0xFFF) << 16) | (msg_num & 0xFFFF)

            if emit_header and cur_sym:
                header_lines.append(f"#define {cur_sym:<40} ((DWORD)0x{full_id:08X}L)")

            # Expect Language=... followed by message text ending with "."
            while i < n:
                ln_s = raw_lines[i].strip()
                if not ln_s:
                    i += 1
                    continue
                if ln_s.lower().startswith("language="):
                    lang = ln_s.split("=", 1)[1].strip().lower()
                    i += 1
                    body_parts = []
                    while i < n:
                        ml = raw_lines[i]
                        i += 1
                        if ml.strip() == ".":
                            break
                        if ml.endswith("%0"):
                            body_parts.append(ml[:-2])
                        else:
                            body_parts.append(ml + "\r\n")
                    if lang == "english":
                        messages[full_id] = "".join(body_parts)
                else:
                    break
            continue

    # Build authentic Unicode MESSAGE_RESOURCE_DATA binary
    sorted_ids = sorted(messages.keys())
    blocks = []  # (low_id, high_id, [entry_bytes, ...])
    for mid in sorted_ids:
        txt = messages[mid]
        utf16 = (txt + "\x00").encode("utf-16-le")
        raw_len = 4 + len(utf16)
        aligned_len = (raw_len + 3) & ~3
        entry = struct.pack("<HH", aligned_len, 1) + utf16 + b"\x00" * (aligned_len - raw_len)
        if blocks and blocks[-1][1] + 1 == mid:
            blocks[-1][1] = mid
            blocks[-1][2].append(entry)
        else:
            blocks.append([mid, mid, [entry]])

    header_size = 4 + 12 * len(blocks)
    offset = header_size
    block_hdrs = bytearray()
    entry_blobs = bytearray()
    for low_id, high_id, entries in blocks:
        block_hdrs += struct.pack("<III", low_id, high_id, offset)
        blob = b"".join(entries)
        entry_blobs += blob
        offset += len(blob)

    bin_data = struct.pack("<I", len(blocks)) + bytes(block_hdrs) + bytes(entry_blobs)
    bin_path = os.path.join(out_dir, bin_name)
    with open(bin_path, "wb") as f:
        f.write(bin_data)

    rc_path = os.path.join(out_dir, f"{base_name}.rc")
    with open(rc_path, "w") as f:
        f.write(f"LANGUAGE 0x9,0x1\n1 11 {bin_name}\n")

    if emit_header:
        h_path = os.path.join(out_dir, f"{base_name}.h")
        with open(h_path, "w") as f:
            f.write("\n".join(header_lines) + "\n")
    print(f"Compiled {os.path.basename(mc_path)} -> {len(messages)} messages in {len(blocks)} blocks ({len(bin_data)} bytes)")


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
    for d in [
        os.path.join(ROOT, "PRIVATE/WINDOWS/INC"),
        os.path.join(ROOT, "PUBLIC/OAK/INC"),
        os.path.join(ROOT, "PUBLIC/SDK/INC"),
        os.path.join(ROOT, "PUBLIC/SDK/INC/CRT"),
    ]:
        if d not in inc_dirs:
            cmd += ["/I", d]
    cmd += ["/fo", res_path, "--", rc_path]
    return run(cmd, f"llvm-rc {os.path.basename(res_path)}", cwd=cwd)


def build_lz32():
    print("\n--- Building Real ARM64 LZ32.DLL ---")
    lz_libs_dir = os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/LZ/LIBS")
    lz_exp_dir = os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/LZ/LZEXPAND")
    lib_srcs = parse_sources_file(os.path.join(lz_libs_dir, "SOURCES"))
    exp_srcs = parse_sources_file(os.path.join(lz_exp_dir, "SOURCES"))
    extra = [
        "-std=gnu89", "-DLZA_DLL=1",
        "-I" + lz_libs_dir,
        "-I" + lz_exp_dir,
        "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/LZ"),
    ] + COMMON_DEFS + WIN32_INC

    jobs, objs = [], []
    for s in lib_srcs:
        o = os.path.join(OBJ, "lz32", "lib_" + os.path.basename(s) + ".obj")
        jobs.append((s, o, extra, False))
        objs.append(o)
    for s in exp_srcs:
        o = os.path.join(OBJ, "lz32", "exp_" + os.path.basename(s) + ".obj")
        jobs.append((s, o, extra, False))
        objs.append(o)
    flt_c = os.path.join(OBJ, "lz32/fltused.c")
    os.makedirs(os.path.dirname(flt_c), exist_ok=True)
    with open(flt_c, "w") as f:
        f.write("""int _fltused = 0;
int __mb_cur_max = 1;
static const unsigned short _lz_ctype[257] = {
    0,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x28,0x28,0x28,0x28,0x28,0x20,0x20,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,
    0x48,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,
    0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x10,0x10,0x10,0x10,0x10,0x10,
    0x10,0x81,0x81,0x81,0x81,0x81,0x81,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
    0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x10,0x10,0x10,0x10,0x10,
    0x10,0x82,0x82,0x82,0x82,0x82,0x82,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
    0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x10,0x10,0x10,0x10,0x20
};
const unsigned short *_pctype = &_lz_ctype[1];
""")
    flt_o = os.path.join(OBJ, "lz32/fltused.obj")
    jobs.append((flt_c, flt_o, ["-std=gnu99"], False))
    objs.append(flt_o)

    assert compile_jobs(jobs), "LZ32 compile failed"
    res = os.path.join(OBJ, "lz32/lzexpand.res")
    assert compile_rc(
        os.path.join(lz_exp_dir, "LZEXPAND.RC"), res,
        [lz_exp_dir, lz_libs_dir, os.path.join(ROOT, "PUBLIC/SDK/INC"), os.path.join(ROOT, "PRIVATE/INC")],
        cwd=lz_exp_dir,
    ), "LZ32 rc failed"

    dll_out = os.path.join(OUT, "LZ32.DLL")
    assert run([
        LLD, "/machine:arm64", "/subsystem:windows", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x77400000", "/fixed:no",
        "/entry:LibMain",
        f"/def:{os.path.join(DEFS_DIR, 'lz32.def')}", f"/out:{dll_out}",
    ] + objs + [
        res,
        os.path.join(OUT, "kernel32.lib"),
        os.path.join(OUT, "ntdll.lib"),
        os.path.join(OUT, "crtdll.lib"),
        os.path.join(USR_OUT, "user32.lib"),
        os.path.join(USR_OUT, "pwin32.lib"),
    ], "link LZ32.DLL"), "LZ32 link failed"
    print(f"Built {dll_out} ({os.path.getsize(dll_out)} bytes)")


def build_version():
    print("\n--- Building Real ARM64 VERSION.DLL ---")
    ver_dir = os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/VERSION")
    srcs = [
        os.path.join(ver_dir, fn)
        for fn in ["ANSI.C", "FILEVER.C", "IFHELP.C", "INSTFILE.C", "VERSION.C"]
    ]
    extra = [
        "-std=gnu89", "-DUNICODE=1", "-D_UNICODE=1",
        "-I" + ver_dir,
        "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY"),
        "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/LZ/LIBS"),
    ] + COMMON_DEFS + WIN32_INC

    jobs, objs = [], []
    for s in srcs:
        o = os.path.join(OBJ, "version", os.path.basename(s) + ".obj")
        jobs.append((s, o, extra, False))
        objs.append(o)

    stub_c = os.path.join(OBJ, "version/diamond_stub.c")
    os.makedirs(os.path.dirname(stub_c), exist_ok=True)
    with open(stub_c, "w") as f:
        f.write("""
int _fltused = 0;
int InitDiamond(void) { return 1; }
void TermDiamond(void) {}
int IsDiamondFile(const char *p) { (void)p; return 0; }
long ExpandDiamondFile(const char *s, const char *t, int r, void *p) { (void)s; (void)t; (void)r; (void)p; return -3; }
""")
    stub_o = os.path.join(OBJ, "version/diamond_stub.obj")
    jobs.append((stub_c, stub_o, ["-std=gnu99"], False))
    objs.append(stub_o)

    assert compile_jobs(jobs), "VERSION compile failed"
    res = os.path.join(OBJ, "version/version.res")
    assert compile_rc(
        os.path.join(ver_dir, "VERSION.RC"), res,
        [ver_dir, os.path.join(ROOT, "PUBLIC/SDK/INC"), os.path.join(ROOT, "PRIVATE/INC")],
        cwd=ver_dir,
    ), "VERSION rc failed"

    dll_out = os.path.join(OUT, "VERSION.DLL")
    assert run([
        LLD, "/machine:arm64", "/subsystem:windows", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x77500000", "/fixed:no",
        "/entry:LibMain",
        f"/def:{os.path.join(DEFS_DIR, 'version.def')}", f"/out:{dll_out}",
    ] + objs + [
        res,
        os.path.join(OUT, "kernel32.lib"),
        os.path.join(OUT, "ntdll.lib"),
        os.path.join(OUT, "crtdll.lib"),
        os.path.join(OUT, "lz32.lib"),
        os.path.join(USR_OUT, "user32.lib"),
        os.path.join(USR_OUT, "shell32.lib"),
    ], "link VERSION.DLL"), "VERSION link failed"
    print(f"Built {dll_out} ({os.path.getsize(dll_out)} bytes)")


def build_comctl32():
    print("\n--- Building Real ARM64 COMCTL32.DLL (NT 3.5 MSCTLS) ---")
    ctl_dir = os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/MSCTLS")
    srcs = parse_sources_file(os.path.join(ctl_dir, "SOURCES"))
    extra = [
        "-std=gnu89", "-DUNICODE=1", "-D_UNICODE=1", "-DW3=1",
        "-I" + ctl_dir,
        "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY"),
    ] + COMMON_DEFS + WIN32_INC

    jobs, objs = [], []
    for s in srcs:
        o = os.path.join(OBJ, "comctl32", os.path.basename(s) + ".obj")
        jobs.append((s, o, extra, False))
        objs.append(o)
    flt_c = os.path.join(OBJ, "comctl32/fltused.c")
    os.makedirs(os.path.dirname(flt_c), exist_ok=True)
    with open(flt_c, "w") as f:
        f.write("""int _fltused = 0;
int __mb_cur_max = 1;
static const unsigned short _lz_ctype[257] = {
    0,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x28,0x28,0x28,0x28,0x28,0x20,0x20,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,
    0x48,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,
    0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x10,0x10,0x10,0x10,0x10,0x10,
    0x10,0x81,0x81,0x81,0x81,0x81,0x81,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
    0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x10,0x10,0x10,0x10,0x10,
    0x10,0x82,0x82,0x82,0x82,0x82,0x82,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
    0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x10,0x10,0x10,0x10,0x20
};
const unsigned short *_pctype = &_lz_ctype[1];
extern void InitCommonControls(void);
int InitCommonControlsEx(const void *picce) { (void)picce; InitCommonControls(); return 1; }
""")
    flt_o = os.path.join(OBJ, "comctl32/fltused.obj")
    jobs.append((flt_c, flt_o, ["-std=gnu99"], False))
    objs.append(flt_o)

    assert compile_jobs(jobs), "COMCTL32 compile failed"
    res = os.path.join(OBJ, "comctl32/commctrl.res")
    assert compile_rc(
        os.path.join(ctl_dir, "COMMCTRL.RC"), res,
        [ctl_dir, os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY"),
         os.path.join(ROOT, "PUBLIC/SDK/INC"), os.path.join(ROOT, "PRIVATE/INC")],
        cwd=ctl_dir,
    ), "COMCTL32 rc failed"

    dll_out = os.path.join(OUT, "COMCTL32.DLL")
    assert run([
        LLD, "/machine:arm64", "/subsystem:windows", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x77600000", "/fixed:no",
        "/entry:LibMain",
        f"/def:{os.path.join(DEFS_DIR, 'comctl32.def')}", f"/out:{dll_out}",
    ] + objs + [
        res,
        os.path.join(OUT, "kernel32.lib"),
        os.path.join(OUT, "ntdll.lib"),
        os.path.join(OUT, "crtdll.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(USR_OUT, "user32.lib"),
    ], "link COMCTL32.DLL"), "COMCTL32 link failed"
    print(f"Built {dll_out} ({os.path.getsize(dll_out)} bytes)")


def build_comdlg32():
    print("\n--- Building Real ARM64 COMDLG32.DLL ---")
    dlg_dir = os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/COMDLG")
    srcs = parse_sources_file(os.path.join(dlg_dir, "SOURCES"))
    extra = [
        "-std=gnu89", "-DNT=1", "-DNTBUG=1", "-DUNICODE=1", "-D_UNICODE=1", "-DSTRICT=1",
        "-I" + dlg_dir,
        "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY"),
        "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/USERPRI"),
    ] + COMMON_DEFS + WIN32_INC

    jobs, objs = [], []
    for s in srcs:
        o = os.path.join(OBJ, "comdlg32", os.path.basename(s) + ".obj")
        jobs.append((s, o, extra, False))
        objs.append(o)
    flt_c = os.path.join(OBJ, "comdlg32/fltused.c")
    os.makedirs(os.path.dirname(flt_c), exist_ok=True)
    with open(flt_c, "w") as f:
        f.write("""int _fltused = 0;
int __mb_cur_max = 1;
static const unsigned short _lz_ctype[257] = {
    0,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x28,0x28,0x28,0x28,0x28,0x20,0x20,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,
    0x48,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,
    0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x10,0x10,0x10,0x10,0x10,0x10,
    0x10,0x81,0x81,0x81,0x81,0x81,0x81,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
    0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x10,0x10,0x10,0x10,0x10,
    0x10,0x82,0x82,0x82,0x82,0x82,0x82,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
    0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x10,0x10,0x10,0x10,0x20
};
const unsigned short *_pctype = &_lz_ctype[1];
long __stdcall PrintDlgExW(void *p) { (void)p; return (long)0x80004001L; }
""")
    flt_o = os.path.join(OBJ, "comdlg32/fltused.obj")
    jobs.append((flt_c, flt_o, ["-std=gnu99"], False))
    objs.append(flt_o)

    assert compile_jobs(jobs), "COMDLG32 compile failed"
    res = os.path.join(OBJ, "comdlg32/comdlg32.res")
    assert compile_rc(
        os.path.join(dlg_dir, "COMDLG32.RC"), res,
        [dlg_dir, os.path.join(ROOT, "PRIVATE/WINDOWS/SHELL/LIBRARY"),
         os.path.join(ROOT, "PUBLIC/SDK/INC"), os.path.join(ROOT, "PRIVATE/INC")],
        cwd=dlg_dir,
    ), "COMDLG32 rc failed"

    dll_out = os.path.join(OUT, "COMDLG32.DLL")
    assert run([
        LLD, "/machine:arm64", "/subsystem:windows", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x77700000", "/fixed:no",
        "/entry:LibMain",
        f"/def:{os.path.join(DEFS_DIR, 'comdlg32.def')}", f"/out:{dll_out}",
    ] + objs + [
        res,
        os.path.join(OUT, "kernel32.lib"),
        os.path.join(OUT, "ntdll.lib"),
        os.path.join(OUT, "crtdll.lib"),
        os.path.join(OUT, "advapi32.lib"),
        os.path.join(OUT, "winspool.lib"),
        os.path.join(OUT, "mpr.lib"),
        os.path.join(GDI_OUT, "gdi32.lib"),
        os.path.join(USR_OUT, "user32.lib"),
        os.path.join(USR_OUT, "shell32.lib"),
    ], "link COMDLG32.DLL"), "COMDLG32 link failed"
    print(f"Built {dll_out} ({os.path.getsize(dll_out)} bytes)")


def build_winmm():
    print("\n--- Building ARM64 WINMM.DLL ---")
    def_path = os.path.join(DEFS_DIR, "winmm.def")
    exps = parse_def_exports(def_path)
    compat_c = os.path.join(PORT, "user/winmm_compat.c")
    compat_o = os.path.join(OBJ, "winmm/winmm_compat.obj")
    compat_extra = ["-std=gnu99"] + COMMON_DEFS + WIN32_INC
    assert compile_jobs([(compat_c, compat_o, compat_extra, False)]), "winmm_compat compile failed"
    real_syms = get_defined_symbols([compat_o])

    funcs = {rhs for _, rhs, is_data, is_fwd in exps if not is_data and not is_fwd and rhs not in real_syms}
    datas = {rhs for _, rhs, is_data, is_fwd in exps if is_data and not is_fwd and rhs not in real_syms}
    stub_c = os.path.join(OBJ, "winmm/winmm_stubs.c")
    generate_stubs_c(stub_c, funcs, datas, ret_expr="0", include_set_err=False)
    stub_o = os.path.join(OBJ, "winmm/winmm_stubs.obj")
    assert compile_jobs([(stub_c, stub_o, ["-std=gnu99"], False)]), "winmm stubs compile failed"
    dll_out = os.path.join(OUT, "WINMM.DLL")
    assert run([
        LLD, "/machine:arm64", "/subsystem:console", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x77300000", "/fixed:no",
        "/entry:DllMain",
        f"/def:{def_path}", f"/out:{dll_out}",
        compat_o, stub_o, os.path.join(OUT, "kernel32.lib"), os.path.join(OUT, "ntdll.lib"),
    ], "link WINMM.DLL"), "WINMM link failed"
    print(f"Built {dll_out} ({os.path.getsize(dll_out)} bytes, {len(real_syms)} real + {len(funcs)} stubs)")


def build_stub_dll(name, dll_filename, def_name, base_addr, ret_expr, include_set_err):
    print(f"\n--- Building ARM64 {dll_filename} ---")
    def_path = os.path.join(DEFS_DIR, f"{def_name}.def")
    exps = parse_def_exports(def_path)
    funcs = {rhs for _, rhs, is_data, is_fwd in exps if not is_data and not is_fwd}
    datas = {rhs for _, rhs, is_data, is_fwd in exps if is_data and not is_fwd}
    stub_c = os.path.join(OBJ, f"{name}/{name}_stubs.c")
    generate_stubs_c(stub_c, funcs, datas, ret_expr=ret_expr, include_set_err=include_set_err)
    with open(stub_c, "a") as f:
        f.write("\nint _fltused = 0;\nint DllMain(void *h, unsigned long r, void *p) { (void)h; (void)r; (void)p; return 1; }\n")
    stub_o = os.path.join(OBJ, f"{name}/{name}_stubs.obj")
    assert compile_jobs([(stub_c, stub_o, ["-std=gnu99"], False)]), f"{name} compile failed"

    dll_out = os.path.join(OUT, dll_filename)
    libs = [os.path.join(OUT, "kernel32.lib"), os.path.join(OUT, "ntdll.lib")]
    assert run([
        LLD, "/machine:arm64", "/subsystem:console", "/dll", "/nodefaultlib",
        "/release", "/errorlimit:0", f"/base:{base_addr}", "/fixed:no",
        "/entry:DllMain",
        f"/def:{def_path}", f"/out:{dll_out}",
    ] + [stub_o] + libs, f"link {dll_filename}"), f"{dll_filename} link failed"
    print(f"Built {dll_out} ({os.path.getsize(dll_out)} bytes, {len(funcs)} exports)")


def build_cmd():
    print("\n--- Building Real ARM64 CMD.EXE ---")
    cmd_dir = os.path.join(ROOT, "PRIVATE/WINDOWS/CMD")
    mc_dir = os.path.join(OBJ, "cmd/mc")
    compile_mc(
        os.path.join(cmd_dir, "CMDMSG.MC"),
        mc_dir, "cmdmsg", emit_header=True, bin_name="msg00001.bin",
    )

    srcs = parse_sources_file(os.path.join(cmd_dir, "SOURCES"))
    cmd_c = os.path.join(cmd_dir, "CMD.C")
    if cmd_c not in srcs:
        srcs.append(cmd_c)

    extra = [
        "-std=gnu89", "-DCOMMAND=1", "-DENABLE_NLS=0", "-DUNICODE=1", "-D_UNICODE=1",
        "-I" + mc_dir,
        "-I" + cmd_dir,
        "-I" + os.path.join(ROOT, "PRIVATE/WINDOWS/INC"),
    ] + COMMON_DEFS + WIN32_INC

    jobs, objs = [], []
    for s in srcs:
        o = os.path.join(OBJ, "cmd", os.path.basename(s) + ".obj")
        jobs.append((s, o, extra, False))
        objs.append(o)

    crt0_c = os.path.join(OBJ, "cmd/cmd_crt0.c")
    os.makedirs(os.path.dirname(crt0_c), exist_ok=True)
    with open(crt0_c, "w") as f:
        f.write("""#define _ARM64_ 1
#define _M_ARM64 1
#include <windows.h>

int _fltused = 0;
unsigned short __mb_cur_max = 1;
static unsigned short _cmd_ctype[257] = {
    0,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x28,0x28,0x28,0x28,0x28,0x20,0x20,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,
    0x48,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,
    0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x10,0x10,0x10,0x10,0x10,0x10,
    0x10,0x81,0x81,0x81,0x81,0x81,0x81,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
    0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x10,0x10,0x10,0x10,0x10,
    0x10,0x82,0x82,0x82,0x82,0x82,0x82,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
    0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x10,0x10,0x10,0x10,0x20
};
unsigned short *_pctype = &_cmd_ctype[1];

typedef struct _CMD_FILE {
    char *_ptr;
    int   _cnt;
    char *_base;
    int   _flag;
    int   _file;
    int   _charbuf;
    int   _bufsiz;
    char *_tmpfname;
} CMD_FILE;

CMD_FILE _iob[20] = {
    { NULL, 0, NULL, 1, 0, 0, 0, NULL },
    { NULL, 0, NULL, 2, 1, 0, 0, NULL },
    { NULL, 0, NULL, 2, 2, 0, 0, NULL },
};

extern int main(void);

void mainCRTStartup(void) {
    int rc = main();
    ExitProcess((UINT)rc);
}
""")
    crt0_o = os.path.join(OBJ, "cmd/cmd_crt0.obj")
    jobs.append((crt0_c, crt0_o, ["-std=gnu99"] + COMMON_DEFS + WIN32_INC, False))
    objs.append(crt0_o)

    assert compile_jobs(jobs), "CMD compile failed"
    res = os.path.join(OBJ, "cmd/cmd.res")
    assert compile_rc(
        os.path.join(cmd_dir, "CMD.RC"), res,
        [mc_dir, cmd_dir, os.path.join(ROOT, "PUBLIC/SDK/INC"), os.path.join(ROOT, "PRIVATE/INC")],
        cwd=mc_dir,
    ), "CMD.RC failed"

    cmd_exe = os.path.join(OUT, "CMD.EXE")
    assert run([
        LLD, "/machine:arm64", "/subsystem:console", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:mainCRTStartup", "/stack:0x100000,0x10000",
        f"/out:{cmd_exe}",
    ] + objs + [
        res,
        os.path.join(OUT, "kernel32.lib"),
        os.path.join(OUT, "ntdll.lib"),
        os.path.join(OUT, "crtdll.lib"),
        os.path.join(OUT, "advapi32.lib"),
        os.path.join(USR_OUT, "user32.lib"),
    ], "link CMD.EXE"), "CMD.EXE link failed"
    print(f"Built {cmd_exe} ({os.path.getsize(cmd_exe)} bytes)")


def build_smss_win32():
    print("\n--- Building Win32 ARM64 SMSS.EXE ---")
    extra = ["-std=gnu99", f"-I{ROOT}/PRIVATE/INC"] + COMMON_DEFS + COMMON_INC
    obj = os.path.join(OBJ, "smss/smss_win32.obj")
    assert compile_jobs([(f"{PORT}/user/smss_win32.c", obj, extra, False)]), "SMSS compile failed"
    smss_exe = os.path.join(OUT, "SMSS.EXE")
    assert run([
        LLD, "/machine:arm64", "/subsystem:native", "/nodefaultlib",
        "/release", "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:NtProcessStartup", "/stack:0x40000,0x10000",
        f"/out:{smss_exe}", obj, os.path.join(OUT, "ntdll.lib"),
    ], "link SMSS.EXE"), "SMSS link failed"
    print(f"Built {smss_exe} ({os.path.getsize(smss_exe)} bytes)")


if __name__ == "__main__":
    generate_import_libs()
    if "--libs-only" in sys.argv:
        sys.exit(0)
    only = []
    for a in sys.argv:
        if a.startswith("--only="):
            only.extend(a.split("=", 1)[1].split(","))
    if not only or "ntdll" in only:
        build_ntdll()
    if not only or "smss" in only:
        build_smss_win32()
    if not only or "csrss" in only:
        build_csrss()
    if not only or "basesrv" in only:
        build_basesrv()
    if not only or "kernel32" in only:
        build_kernel32()
    if not only or "advapi32" in only:
        build_advapi32()
    if not only or "crtdll" in only:
        build_crtdll()
    if not only or "winspool" in only:
        build_stub_dll("winspool", "WINSPOOL.DRV", "winspool", "0x77900000", "0", True)
    if not only or "rpcrt4" in only:
        build_stub_dll("rpcrt4", "RPCRT4.DLL", "rpcrt4", "0x77800000", "1722", False)
    if not only or "winmm" in only:
        build_winmm()
    if not only or "mpr" in only:
        build_stub_dll("mpr", "MPR.DLL", "mpr", "0x77200000", "1222", False)
    if not only or "netapi32" in only:
        build_stub_dll("netapi32", "NETAPI32.DLL", "netapi32", "0x77100000", "2102", False)
    if not only or "nddeapi" in only:
        build_stub_dll("nddeapi", "NDDEAPI.DLL", "nddeapi", "0x77000000", "30", False)
    if not only or "lz32" in only:
        build_lz32()
    if not only or "version" in only:
        build_version()
    if not only or "comctl32" in only:
        build_comctl32()
    if not only or "comdlg32" in only:
        build_comdlg32()
    if not only or "cmd" in only:
        build_cmd()
