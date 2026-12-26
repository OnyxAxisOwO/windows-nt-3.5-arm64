/*++
ARM64 Modern Win32 Compatibility Layer for Windows NT 3.5 (Build 782) KERNEL32.DLL.

Implements Win10+ KERNEL32 APIs required by Chromium (Blink + V8 + Skia + BoringSSL + net)
using only authentic NT 3.5 syscalls, atomics, and user-mode primitives (zero dependency
on new kernel syscalls):
  - Version / OS Detection: GetVersionExW/A (OSVERSIONINFO + OSVERSIONINFOEX -> 10.0.19045),
    GetProductInfo, VerifyVersionInfoW/A, VerSetConditionMask
  - Synchronization: SRWLock (shared/exclusive), ConditionVariable (CS/SRW),
    InitOnce (ExecuteOnce/Begin/Complete), WaitOnAddress / WakeByAddressSingle/All,
    InitializeCriticalSectionAndSpinCount/Ex, TryEnterCriticalSection,
    CreateEventExW/A, CreateSemaphoreExW/A, CreateMutexExW/A,
    CreateWaitableTimerW/A/ExW/ExA, SetWaitableTimer/Ex, CancelWaitableTimer,
    SignalObjectAndWait, QueueUserAPC, RegisterWaitForSingleObject/UnregisterWait(Ex),
    Vista+ Threadpool (Work/Timer/Wait/Pool/CleanupGroup)
  - Time & SysInfo: GetTickCount64, GetSystemTimeAsFileTime, GetSystemTimePreciseAsFileTime,
    QueryInterruptTime/Precise, QueryUnbiasedInterruptTime/Precise, GetSystemTimes,
    GetNativeSystemInfo, GetLogicalProcessorInformation/Ex, GlobalMemoryStatusEx,
    IsProcessorFeaturePresent (ARM64), GetActive/MaximumProcessorCount/GroupCount,
    GetDynamicTimeZoneInformation, SystemTimeToTzSpecificLocalTime, TzSpecificLocalTimeToSystemTime
  - Memory, Modules, Processes, Threads: VirtualAllocEx/FreeEx/ProtectEx, VirtualAlloc2,
    DiscardVirtualMemory, PrefetchVirtualMemory, HeapSetInformation/QueryInformation,
    GetProcessHeaps, GetModuleHandleExW/A, Add/RemoveDllDirectory, SetDefaultDllDirectories,
    Decode/EncodePointer, IsDebuggerPresent, CheckRemoteDebuggerPresent,
    OpenThread, GetThreadId, GetProcessId, GetProcessIdOfThread, Set/GetThreadDescription,
    GetCurrentThreadStackLimits, SetThreadStackGuarantee, Get/SetThreadGroupAffinity,
    Get/SetThreadInformation, Get/SetThreadPriorityBoost, Get/SetProcessInformation,
    Get/SetProcessMitigationPolicy, GetProcessHandleCount, QueryFullProcessImageNameW/A,
    CreateToolhelp32Snapshot / Process32FirstW / Process32NextW,
    K32* PSAPI forwarders, SList atomics, Job Objects, ProcThreadAttributeList,
    PowerCreate/Set/ClearRequest, GetSystemPowerStatus, ProcessIdToSessionId,
    WTSGetActiveConsoleSessionId, WerRegisterRuntimeExceptionModule
  - 1088-Slot TLS Expansion + FLS (128 slots) + Real ARM64 Fibers
  - File / Pipe / IOCP / Locale / Console: CreateFile2, GetFileAttributesExW/A,
    GetFileInformationByHandleEx, SetFileInformationByHandle, SetFilePointerEx,
    GetFileSizeEx, GetFinalPathNameByHandleW/A, FindFirstFileExW/A, ReplaceFileW/A,
    GetLongPathNameW/A, GetDiskFreeSpaceExW/A, GetVolumePathNameW,
    GetVolumeInformationByHandleW, ReadDirectoryChangesW, LockFileEx/UnlockFileEx,
    CancelIo/CancelIoEx, GetQueuedCompletionStatusEx, SetFileCompletionNotificationModes,
    GetNamedPipeClientProcessId/ServerProcessId, CompareStringOrdinal,
    GetUserDefaultLocaleName, LCMapStringEx, CompareStringEx, GetLocaleInfoEx,
    LCIDToLocaleName, LocaleNameToLCID, ResolveLocaleName, EnumSystemLocalesEx,
    GetDateFormatEx, GetTimeFormatEx, GetCurrencyFormatEx, GetNumberFormatEx,
    GetGeoInfoW, GetUserGeoID, GetThreadPreferredUILanguages, GetUserDefaultUILanguage,
    GetComputerNameExW, GetPackagePathByFullName, GetPackagesByPackageFamily,
    GetConsoleWindow, AttachConsole, SetThreadErrorMode, CompareObjectHandles
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _KERNEL32_ 1

#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <windows.h>

/* ============================================================================
 * Internal Helpers & Portable Win10+ Struct Definitions
 * (Defined locally so this file never modifies PUBLIC/SDK/INC/*.H and builds
 * cleanly both before and after abi-dev's Win64 header widening.)
 * ============================================================================ */

#ifndef ERROR_TIMEOUT
#define ERROR_TIMEOUT 1460L
#endif
#ifndef ERROR_NOT_SUPPORTED
#define ERROR_NOT_SUPPORTED 50L
#endif
#ifndef ERROR_NOT_FOUND
#define ERROR_NOT_FOUND 1168L
#endif
#ifndef ERROR_NO_MORE_FILES
#define ERROR_NO_MORE_FILES 18L
#endif
#ifndef ERROR_NO_MORE_ITEMS
#define ERROR_NO_MORE_ITEMS 259L
#endif
#ifndef ERROR_OLD_WIN_VERSION
#define ERROR_OLD_WIN_VERSION 1150L
#endif
#ifndef APPMODEL_ERROR_NO_PACKAGE
#define APPMODEL_ERROR_NO_PACKAGE 15700L
#endif
#ifndef STATUS_ABANDONED_WAIT_0
#define STATUS_ABANDONED_WAIT_0 ((NTSTATUS)0x00000080L)
#endif
#ifndef PROCESSOR_ARCHITECTURE_ARM64
#define PROCESSOR_ARCHITECTURE_ARM64 12
#endif

extern ULONG BaseSetLastNTError(IN NTSTATUS Status);
extern PLARGE_INTEGER BaseFormatTimeOut(OUT PLARGE_INTEGER TimeOut, IN DWORD Milliseconds);
extern POBJECT_ATTRIBUTES BaseFormatObjectAttributes(
    OUT POBJECT_ATTRIBUTES ObjectAttributes,
    IN PSECURITY_ATTRIBUTES SecurityAttributes,
    IN PUNICODE_STRING ObjectName
    );
extern ULONG BaseWindowsMajorVersion;
extern ULONG BaseWindowsMinorVersion;
extern ULONG BaseBuildNumber;
extern PWSTR BaseCSDVersion;

static void k32_spin_lock(volatile LONG *lock) {
    ULONG spins = 0;
    while (__atomic_exchange_n(lock, 1, __ATOMIC_ACQUIRE) != 0) {
        if (++spins <= 4) {
            __asm__ volatile("yield" ::: "memory");
        } else {
            /* Block for 1 ms so lower-priority lock holders can run on UP (prevents priority-inversion livelock). */
            LARGE_INTEGER delay;
            delay.QuadPart = -10000LL;
            NtDelayExecution(FALSE, &delay);
            spins = 0;
        }
    }
}

static void k32_spin_unlock(volatile LONG *lock) {
    __atomic_store_n(lock, 0, __ATOMIC_RELEASE);
}

static size_t k32_wcslen(const WCHAR *s) {
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static size_t k32_strlen(const char *s) {
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static void k32_wmemcpy_z(WCHAR *dst, size_t cap, const WCHAR *src) {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (src[i] && i + 1 < cap) {
            dst[i] = src[i];
            i++;
        }
    }
    dst[i] = 0;
}

static WCHAR k32_towlower(WCHAR c) {
    return (c >= L'A' && c <= L'Z') ? (WCHAR)(c + (L'a' - L'A')) : c;
}

/* ============================================================================
 * 1. Version / OS Detection (Windows 10.0.19045 Compat for Modern Apps)
 * ============================================================================ */

typedef struct _K32_OSVERSIONINFOEXW {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformId;
    WCHAR szCSDVersion[128];
    WORD  wServicePackMajor;
    WORD  wServicePackMinor;
    WORD  wSuiteMask;
    BYTE  wProductType;
    BYTE  wReserved;
} K32_OSVERSIONINFOEXW;

typedef struct _K32_OSVERSIONINFOEXA {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformId;
    CHAR  szCSDVersion[128];
    WORD  wServicePackMajor;
    WORD  wServicePackMinor;
    WORD  wSuiteMask;
    BYTE  wProductType;
    BYTE  wReserved;
} K32_OSVERSIONINFOEXA;

BOOL WINAPI K32CompatGetVersionExW(LPOSVERSIONINFOW lpVersionInformation) {
    if (!lpVersionInformation) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD sz = lpVersionInformation->dwOSVersionInfoSize;
    if (sz == sizeof(OSVERSIONINFOW)) {
        /* Authentic NT 3.5 callers (e.g., WINVER / ShellAboutW) pass OSVERSIONINFOW (276 B) */
        lpVersionInformation->dwMajorVersion = BaseWindowsMajorVersion ? BaseWindowsMajorVersion : 3;
        lpVersionInformation->dwMinorVersion = BaseWindowsMinorVersion ? BaseWindowsMinorVersion : 50;
        lpVersionInformation->dwBuildNumber  = BaseBuildNumber ? BaseBuildNumber : 782;
        lpVersionInformation->dwPlatformId   = VER_PLATFORM_WIN32_NT;
        k32_wmemcpy_z(lpVersionInformation->szCSDVersion, 128, BaseCSDVersion ? BaseCSDVersion : L"");
        return TRUE;
    }
    if (sz == sizeof(K32_OSVERSIONINFOEXW)) {
        /* Modern Win10+ apps (Chromium base/win/windows_version.cc) pass OSVERSIONINFOEXW (284 B) */
        K32_OSVERSIONINFOEXW *ex = (K32_OSVERSIONINFOEXW *)lpVersionInformation;
        ex->dwMajorVersion    = 10;
        ex->dwMinorVersion    = 0;
        ex->dwBuildNumber     = 19045;
        ex->dwPlatformId      = VER_PLATFORM_WIN32_NT;
        ex->szCSDVersion[0]   = 0;
        ex->wServicePackMajor = 0;
        ex->wServicePackMinor = 0;
        ex->wSuiteMask        = 0x0100; /* VER_SUITE_SINGLEUSERTS */
        ex->wProductType      = 1;      /* VER_NT_WORKSTATION */
        ex->wReserved         = 0;
        return TRUE;
    }
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return FALSE;
}

BOOL WINAPI K32CompatGetVersionExA(LPOSVERSIONINFOA lpVersionInformation) {
    if (!lpVersionInformation) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD sz = lpVersionInformation->dwOSVersionInfoSize;
    if (sz == sizeof(OSVERSIONINFOA)) {
        lpVersionInformation->dwMajorVersion = BaseWindowsMajorVersion ? BaseWindowsMajorVersion : 3;
        lpVersionInformation->dwMinorVersion = BaseWindowsMinorVersion ? BaseWindowsMinorVersion : 50;
        lpVersionInformation->dwBuildNumber  = BaseBuildNumber ? BaseBuildNumber : 782;
        lpVersionInformation->dwPlatformId   = VER_PLATFORM_WIN32_NT;
        lpVersionInformation->szCSDVersion[0] = '\0';
        return TRUE;
    }
    if (sz == sizeof(K32_OSVERSIONINFOEXA)) {
        K32_OSVERSIONINFOEXA *ex = (K32_OSVERSIONINFOEXA *)lpVersionInformation;
        ex->dwMajorVersion    = 10;
        ex->dwMinorVersion    = 0;
        ex->dwBuildNumber     = 19045;
        ex->dwPlatformId      = VER_PLATFORM_WIN32_NT;
        ex->szCSDVersion[0]   = '\0';
        ex->wServicePackMajor = 0;
        ex->wServicePackMinor = 0;
        ex->wSuiteMask        = 0x0100;
        ex->wProductType      = 1;
        ex->wReserved         = 0;
        return TRUE;
    }
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return FALSE;
}

BOOL WINAPI GetProductInfo(
    DWORD dwOSMajorVersion,
    DWORD dwOSMinorVersion,
    DWORD dwSpMajorVersion,
    DWORD dwSpMinorVersion,
    PDWORD pdwReturnedProductType)
{
    (void)dwOSMajorVersion; (void)dwOSMinorVersion;
    (void)dwSpMajorVersion; (void)dwSpMinorVersion;
    if (!pdwReturnedProductType) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *pdwReturnedProductType = 0x00000030UL; /* PRODUCT_PROFESSIONAL */
    return TRUE;
}

ULONGLONG WINAPI VerSetConditionMask(
    ULONGLONG ConditionMask,
    DWORD TypeMask,
    BYTE Condition)
{
    /* Each bit in TypeMask selects a 3-bit slot in ConditionMask */
    for (DWORD bit = 0; bit < 8; bit++) {
        if (TypeMask & (1UL << bit)) {
            ULONGLONG shift = (ULONGLONG)(bit * 3);
            ConditionMask &= ~(7ULL << shift);
            ConditionMask |= ((ULONGLONG)(Condition & 7U) << shift);
        }
    }
    return ConditionMask;
}

static BOOL k32_cmp_cond(ULONGLONG actual, ULONGLONG req, BYTE cond) {
    switch (cond) {
        case 1: return actual == req; /* VER_EQUAL */
        case 2: return actual >  req; /* VER_GREATER */
        case 3: return actual >= req; /* VER_GREATER_EQUAL */
        case 4: return actual <  req; /* VER_LESS */
        case 5: return actual <= req; /* VER_LESS_EQUAL */
        case 6: return (actual & req) == req; /* VER_AND */
        case 7: return (actual & req) != 0;   /* VER_OR */
        default: return TRUE;
    }
}

BOOL WINAPI VerifyVersionInfoW(
    K32_OSVERSIONINFOEXW *lpVersionInformation,
    DWORD dwTypeMask,
    ULONGLONG dwlConditionMask)
{
    if (!lpVersionInformation) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const DWORD curMajor = 10, curMinor = 0, curBuild = 19045;
    const DWORD curPlat  = VER_PLATFORM_WIN32_NT;
    const WORD  curSpMaj = 0, curSpMin = 0, curSuite = 0x0100;
    const BYTE  curProd  = 1;

    /* Check composite version tuple (Major, Minor, SP) if any is requested */
    if (dwTypeMask & (0x02 | 0x01 | 0x20 | 0x10)) {
        BYTE cond = (BYTE)((dwlConditionMask >> 3) & 7);
        if (!cond) cond = (BYTE)(dwlConditionMask & 7);
        if (!cond) cond = 3; /* VER_GREATER_EQUAL */
        ULONGLONG actTuple = ((ULONGLONG)curMajor << 32) | ((ULONGLONG)curMinor << 16) | curSpMaj;
        ULONGLONG reqTuple = ((ULONGLONG)((dwTypeMask & 0x02) ? lpVersionInformation->dwMajorVersion : curMajor) << 32)
                           | ((ULONGLONG)((dwTypeMask & 0x01) ? lpVersionInformation->dwMinorVersion : 0) << 16)
                           | ((dwTypeMask & 0x20) ? lpVersionInformation->wServicePackMajor : 0);
        if (!k32_cmp_cond(actTuple, reqTuple, cond)) {
            SetLastError(ERROR_OLD_WIN_VERSION);
            return FALSE;
        }
    }
    if (dwTypeMask & 0x04) {
        BYTE cond = (BYTE)((dwlConditionMask >> 6) & 7);
        if (!k32_cmp_cond(curBuild, lpVersionInformation->dwBuildNumber, cond)) {
            SetLastError(ERROR_OLD_WIN_VERSION);
            return FALSE;
        }
    }
    if (dwTypeMask & 0x08) {
        BYTE cond = (BYTE)((dwlConditionMask >> 9) & 7);
        if (!k32_cmp_cond(curPlat, lpVersionInformation->dwPlatformId, cond)) {
            SetLastError(ERROR_OLD_WIN_VERSION);
            return FALSE;
        }
    }
    if (dwTypeMask & 0x40) {
        BYTE cond = (BYTE)((dwlConditionMask >> 18) & 7);
        if (!k32_cmp_cond(curSuite, lpVersionInformation->wSuiteMask, cond)) {
            SetLastError(ERROR_OLD_WIN_VERSION);
            return FALSE;
        }
    }
    if (dwTypeMask & 0x80) {
        BYTE cond = (BYTE)((dwlConditionMask >> 21) & 7);
        if (!k32_cmp_cond(curProd, lpVersionInformation->wProductType, cond)) {
            SetLastError(ERROR_OLD_WIN_VERSION);
            return FALSE;
        }
    }
    (void)curSpMin;
    return TRUE;
}

BOOL WINAPI VerifyVersionInfoA(
    K32_OSVERSIONINFOEXA *lpVersionInformation,
    DWORD dwTypeMask,
    ULONGLONG dwlConditionMask)
{
    if (!lpVersionInformation) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    K32_OSVERSIONINFOEXW w;
    RtlZeroMemory(&w, sizeof(w));
    w.dwOSVersionInfoSize = sizeof(w);
    w.dwMajorVersion      = lpVersionInformation->dwMajorVersion;
    w.dwMinorVersion      = lpVersionInformation->dwMinorVersion;
    w.dwBuildNumber       = lpVersionInformation->dwBuildNumber;
    w.dwPlatformId        = lpVersionInformation->dwPlatformId;
    w.wServicePackMajor   = lpVersionInformation->wServicePackMajor;
    w.wServicePackMinor   = lpVersionInformation->wServicePackMinor;
    w.wSuiteMask          = lpVersionInformation->wSuiteMask;
    w.wProductType        = lpVersionInformation->wProductType;
    return VerifyVersionInfoW(&w, dwTypeMask, dwlConditionMask);
}

/* ============================================================================
 * 2. Hash-Bucket User-Mode Wait Engine (SRWLock / ConditionVariable /
 *    InitOnce / WaitOnAddress — Zero New Kernel Syscalls Required)
 * ============================================================================ */

#define K32_WAIT_BUCKETS 64

typedef struct _K32_WAITER {
    struct _K32_WAITER *Next;
    struct _K32_WAITER *Prev;
    const void         *Key;
    HANDLE              Event;
    volatile LONG       Signaled;
    ULONG               Flags; /* bit 0 = SRW exclusive waiter, bit 1 = SRW shared waiter */
} K32_WAITER;

typedef struct _K32_WAIT_BUCKET {
    volatile LONG Lock;
    K32_WAITER   *Head;
    K32_WAITER   *Tail;
} K32_WAIT_BUCKET;

static K32_WAIT_BUCKET g_wait_buckets[K32_WAIT_BUCKETS];

static K32_WAIT_BUCKET *k32_bucket_for(const void *key) {
    ULONG_PTR h = (ULONG_PTR)key;
    h ^= (h >> 16);
    h *= 0x9E3779B97F4A7C15ULL;
    return &g_wait_buckets[(h >> 58) & (K32_WAIT_BUCKETS - 1)];
}

static void k32_waiter_enqueue(K32_WAIT_BUCKET *b, K32_WAITER *w) {
    w->Next = NULL;
    w->Prev = b->Tail;
    if (b->Tail) b->Tail->Next = w;
    else b->Head = w;
    b->Tail = w;
}

static void k32_waiter_unlink(K32_WAIT_BUCKET *b, K32_WAITER *w) {
    if (w->Prev) w->Prev->Next = w->Next;
    else if (b->Head == w) b->Head = w->Next;
    if (w->Next) w->Next->Prev = w->Prev;
    else if (b->Tail == w) b->Tail = w->Prev;
    w->Next = w->Prev = NULL;
}

static HANDLE k32_alloc_wait_event(void) {
    HANDLE h = NULL;
    NTSTATUS st = NtCreateEvent(&h, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE);
    return NT_SUCCESS(st) ? h : NULL;
}

/* --- SRWLOCK ---
 * Layout of *(ULONG_PTR *)SRWLock:
 *   bit 0 (0x1): Exclusive lock held
 *   bit 1 (0x2): One or more waiters queued in hash bucket
 *   bits 2..63 : Shared reader count (increment by 4)
 */
#define SRW_EXCL_BIT    ((ULONG_PTR)1)
#define SRW_WAITER_BIT  ((ULONG_PTR)2)
#define SRW_SHARED_INC  ((ULONG_PTR)4)
#define SRW_SHARED_MASK (~(ULONG_PTR)3)

typedef struct _K32_SRWLOCK { PVOID Ptr; } K32_SRWLOCK, *PK32_SRWLOCK;

VOID WINAPI InitializeSRWLock(PK32_SRWLOCK SRWLock) {
    if (SRWLock) __atomic_store_n((ULONG_PTR *)&SRWLock->Ptr, 0, __ATOMIC_RELEASE);
}

BOOLEAN WINAPI TryAcquireSRWLockExclusive(PK32_SRWLOCK SRWLock) {
    ULONG_PTR expected = 0;
    return __atomic_compare_exchange_n(
        (ULONG_PTR *)&SRWLock->Ptr, &expected, SRW_EXCL_BIT,
        FALSE, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED) ? TRUE : FALSE;
}

BOOLEAN WINAPI TryAcquireSRWLockShared(PK32_SRWLOCK SRWLock) {
    ULONG_PTR cur = __atomic_load_n((ULONG_PTR *)&SRWLock->Ptr, __ATOMIC_RELAXED);
    for (;;) {
        if (cur & SRW_EXCL_BIT) return FALSE;
        ULONG_PTR desired = cur + SRW_SHARED_INC;
        if (__atomic_compare_exchange_n(
                (ULONG_PTR *)&SRWLock->Ptr, &cur, desired,
                TRUE, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return TRUE;
        }
    }
}

VOID WINAPI AcquireSRWLockExclusive(PK32_SRWLOCK SRWLock) {
    /* Fast path */
    ULONG_PTR expected = 0;
    if (__atomic_compare_exchange_n(
            (ULONG_PTR *)&SRWLock->Ptr, &expected, SRW_EXCL_BIT,
            FALSE, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return;
    }

    K32_WAIT_BUCKET *b = k32_bucket_for(SRWLock);
    HANDLE hEv = NULL;
    for (;;) {
        ULONG_PTR cur = __atomic_load_n((ULONG_PTR *)&SRWLock->Ptr, __ATOMIC_RELAXED);
        if ((cur & ~SRW_WAITER_BIT) == 0) {
            if (__atomic_compare_exchange_n(
                    (ULONG_PTR *)&SRWLock->Ptr, &cur, cur | SRW_EXCL_BIT,
                    TRUE, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                if (hEv) NtClose(hEv);
                return;
            }
            continue;
        }
        if (!hEv) hEv = k32_alloc_wait_event();
        if (!hEv) {
            LARGE_INTEGER tiny; tiny.QuadPart = -10000LL;
            NtDelayExecution(FALSE, &tiny);
            continue;
        }
        NtResetEvent(hEv, NULL);

        K32_WAITER w;
        w.Next = w.Prev = NULL;
        w.Key = SRWLock;
        w.Event = hEv;
        w.Signaled = 0;
        w.Flags = 1; /* exclusive */

        k32_spin_lock(&b->Lock);
        /* Set waiter bit and re-check whether lock became free */
        cur = __atomic_load_n((ULONG_PTR *)&SRWLock->Ptr, __ATOMIC_RELAXED);
        BOOLEAN acquired = FALSE;
        for (;;) {
            if ((cur & ~SRW_WAITER_BIT) == 0) {
                if (__atomic_compare_exchange_n(
                        (ULONG_PTR *)&SRWLock->Ptr, &cur, cur | SRW_EXCL_BIT,
                        TRUE, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    acquired = TRUE;
                    break;
                }
                continue;
            }
            if (!(cur & SRW_WAITER_BIT)) {
                if (!__atomic_compare_exchange_n(
                        (ULONG_PTR *)&SRWLock->Ptr, &cur, cur | SRW_WAITER_BIT,
                        TRUE, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                    continue;
                }
            }
            break;
        }
        if (acquired) {
            k32_spin_unlock(&b->Lock);
            NtClose(hEv);
            return;
        }
        k32_waiter_enqueue(b, &w);
        k32_spin_unlock(&b->Lock);

        NtWaitForSingleObject(hEv, FALSE, NULL);

        if (!__atomic_load_n(&w.Signaled, __ATOMIC_ACQUIRE)) {
            k32_spin_lock(&b->Lock);
            if (!__atomic_load_n(&w.Signaled, __ATOMIC_RELAXED)) {
                k32_waiter_unlink(b, &w);
            }
            k32_spin_unlock(&b->Lock);
        }
    }
}

VOID WINAPI AcquireSRWLockShared(PK32_SRWLOCK SRWLock) {
    /* Fast path: no exclusive owner and no waiters */
    ULONG_PTR cur = __atomic_load_n((ULONG_PTR *)&SRWLock->Ptr, __ATOMIC_RELAXED);
    while ((cur & (SRW_EXCL_BIT | SRW_WAITER_BIT)) == 0) {
        if (__atomic_compare_exchange_n(
                (ULONG_PTR *)&SRWLock->Ptr, &cur, cur + SRW_SHARED_INC,
                TRUE, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return;
        }
    }

    K32_WAIT_BUCKET *b = k32_bucket_for(SRWLock);
    HANDLE hEv = NULL;
    for (;;) {
        cur = __atomic_load_n((ULONG_PTR *)&SRWLock->Ptr, __ATOMIC_RELAXED);
        if ((cur & SRW_EXCL_BIT) == 0) {
            if (__atomic_compare_exchange_n(
                    (ULONG_PTR *)&SRWLock->Ptr, &cur, cur + SRW_SHARED_INC,
                    TRUE, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                if (hEv) NtClose(hEv);
                return;
            }
            continue;
        }
        if (!hEv) hEv = k32_alloc_wait_event();
        if (!hEv) {
            LARGE_INTEGER tiny; tiny.QuadPart = -10000LL;
            NtDelayExecution(FALSE, &tiny);
            continue;
        }
        NtResetEvent(hEv, NULL);

        K32_WAITER w;
        w.Next = w.Prev = NULL;
        w.Key = SRWLock;
        w.Event = hEv;
        w.Signaled = 0;
        w.Flags = 2; /* shared */

        k32_spin_lock(&b->Lock);
        cur = __atomic_load_n((ULONG_PTR *)&SRWLock->Ptr, __ATOMIC_RELAXED);
        BOOLEAN acquired = FALSE;
        for (;;) {
            if ((cur & SRW_EXCL_BIT) == 0) {
                if (__atomic_compare_exchange_n(
                        (ULONG_PTR *)&SRWLock->Ptr, &cur, cur + SRW_SHARED_INC,
                        TRUE, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    acquired = TRUE;
                    break;
                }
                continue;
            }
            if (!(cur & SRW_WAITER_BIT)) {
                if (!__atomic_compare_exchange_n(
                        (ULONG_PTR *)&SRWLock->Ptr, &cur, cur | SRW_WAITER_BIT,
                        TRUE, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                    continue;
                }
            }
            break;
        }
        if (acquired) {
            k32_spin_unlock(&b->Lock);
            NtClose(hEv);
            return;
        }
        k32_waiter_enqueue(b, &w);
        k32_spin_unlock(&b->Lock);

        NtWaitForSingleObject(hEv, FALSE, NULL);

        if (!__atomic_load_n(&w.Signaled, __ATOMIC_ACQUIRE)) {
            k32_spin_lock(&b->Lock);
            if (!__atomic_load_n(&w.Signaled, __ATOMIC_RELAXED)) {
                k32_waiter_unlink(b, &w);
            }
            k32_spin_unlock(&b->Lock);
        }
    }
}

static void k32_srw_wake(PK32_SRWLOCK SRWLock) {
    K32_WAIT_BUCKET *b = k32_bucket_for(SRWLock);
    ULONG wakeCnt = 0;
    BOOLEAN wokeExcl = FALSE;

    k32_spin_lock(&b->Lock);
    K32_WAITER *w = b->Head;
    BOOLEAN remaining = FALSE;
    while (w) {
        K32_WAITER *nxt = w->Next;
        if (w->Key == SRWLock) {
            if (w->Flags == 1) {
                /* Exclusive waiter: wake one if nothing woken yet */
                if (wakeCnt == 0) {
                    k32_waiter_unlink(b, w);
                    NtSetEvent(w->Event, NULL);
                    __atomic_store_n(&w->Signaled, 1, __ATOMIC_RELEASE);
                    wakeCnt++;
                    wokeExcl = TRUE;
                } else {
                    remaining = TRUE;
                }
            } else {
                /* Shared waiter: wake all consecutive shared waiters */
                if (!wokeExcl) {
                    k32_waiter_unlink(b, w);
                    NtSetEvent(w->Event, NULL);
                    __atomic_store_n(&w->Signaled, 1, __ATOMIC_RELEASE);
                    wakeCnt++;
                } else {
                    remaining = TRUE;
                }
            }
        }
        w = nxt;
    }
    if (!remaining) {
        __atomic_fetch_and((ULONG_PTR *)&SRWLock->Ptr, ~SRW_WAITER_BIT, __ATOMIC_RELEASE);
    }
    k32_spin_unlock(&b->Lock);
}

VOID WINAPI ReleaseSRWLockExclusive(PK32_SRWLOCK SRWLock) {
    ULONG_PTR prev = __atomic_fetch_and((ULONG_PTR *)&SRWLock->Ptr, ~SRW_EXCL_BIT, __ATOMIC_RELEASE);
    if (prev & SRW_WAITER_BIT) {
        k32_srw_wake(SRWLock);
    }
}

VOID WINAPI ReleaseSRWLockShared(PK32_SRWLOCK SRWLock) {
    ULONG_PTR after = __atomic_sub_fetch((ULONG_PTR *)&SRWLock->Ptr, SRW_SHARED_INC, __ATOMIC_RELEASE);
    if (after == SRW_WAITER_BIT) {
        k32_srw_wake(SRWLock);
    }
}

/* --- CONDITION_VARIABLE --- */
typedef struct _K32_CONDITION_VARIABLE { PVOID Ptr; } K32_CONDITION_VARIABLE, *PK32_CONDITION_VARIABLE;

VOID WINAPI InitializeConditionVariable(PK32_CONDITION_VARIABLE ConditionVariable) {
    if (ConditionVariable) __atomic_store_n((ULONG_PTR *)&ConditionVariable->Ptr, 0, __ATOMIC_RELEASE);
}

VOID WINAPI WakeConditionVariable(PK32_CONDITION_VARIABLE ConditionVariable) {
    if (!ConditionVariable) return;
    K32_WAIT_BUCKET *b = k32_bucket_for(ConditionVariable);
    k32_spin_lock(&b->Lock);
    for (K32_WAITER *w = b->Head; w; w = w->Next) {
        if (w->Key == ConditionVariable) {
            k32_waiter_unlink(b, w);
            NtSetEvent(w->Event, NULL);
            __atomic_store_n(&w->Signaled, 1, __ATOMIC_RELEASE);
            break;
        }
    }
    k32_spin_unlock(&b->Lock);
}

VOID WINAPI WakeAllConditionVariable(PK32_CONDITION_VARIABLE ConditionVariable) {
    if (!ConditionVariable) return;
    K32_WAIT_BUCKET *b = k32_bucket_for(ConditionVariable);
    k32_spin_lock(&b->Lock);
    K32_WAITER *w = b->Head;
    while (w) {
        K32_WAITER *nxt = w->Next;
        if (w->Key == ConditionVariable) {
            k32_waiter_unlink(b, w);
            NtSetEvent(w->Event, NULL);
            __atomic_store_n(&w->Signaled, 1, __ATOMIC_RELEASE);
        }
        w = nxt;
    }
    k32_spin_unlock(&b->Lock);
}

static BOOL k32_cv_sleep_common(
    PK32_CONDITION_VARIABLE cv,
    LPCRITICAL_SECTION cs,
    PK32_SRWLOCK srw,
    DWORD dwMilliseconds,
    ULONG Flags)
{
    if (!cv) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    HANDLE hEv = k32_alloc_wait_event();
    if (!hEv) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }

    K32_WAITER w;
    w.Next = w.Prev = NULL;
    w.Key = cv;
    w.Event = hEv;
    w.Signaled = 0;
    w.Flags = 0;

    K32_WAIT_BUCKET *b = k32_bucket_for(cv);
    k32_spin_lock(&b->Lock);
    k32_waiter_enqueue(b, &w);
    k32_spin_unlock(&b->Lock);

    /* Release the caller's lock AFTER enqueueing so no wakeup can be missed */
    if (cs) {
        LeaveCriticalSection(cs);
    } else if (srw) {
        if (Flags & 1 /* CONDITION_VARIABLE_LOCKMODE_SHARED */) ReleaseSRWLockShared(srw);
        else ReleaseSRWLockExclusive(srw);
    }

    LARGE_INTEGER to;
    PLARGE_INTEGER pTo = BaseFormatTimeOut(&to, dwMilliseconds);
    NTSTATUS st = NtWaitForSingleObject(hEv, FALSE, pTo);

    BOOL timedOut = FALSE;
    if (!__atomic_load_n(&w.Signaled, __ATOMIC_ACQUIRE)) {
        k32_spin_lock(&b->Lock);
        if (!__atomic_load_n(&w.Signaled, __ATOMIC_RELAXED)) {
            k32_waiter_unlink(b, &w);
            timedOut = TRUE;
        }
        k32_spin_unlock(&b->Lock);
    }
    NtClose(hEv);

    /* Re-acquire caller's lock before returning */
    if (cs) {
        EnterCriticalSection(cs);
    } else if (srw) {
        if (Flags & 1) AcquireSRWLockShared(srw);
        else AcquireSRWLockExclusive(srw);
    }

    if (timedOut) {
        SetLastError(ERROR_TIMEOUT);
        return FALSE;
    }
    (void)st;
    return TRUE;
}

BOOL WINAPI SleepConditionVariableCS(
    PK32_CONDITION_VARIABLE ConditionVariable,
    LPCRITICAL_SECTION CriticalSection,
    DWORD dwMilliseconds)
{
    return k32_cv_sleep_common(ConditionVariable, CriticalSection, NULL, dwMilliseconds, 0);
}

BOOL WINAPI SleepConditionVariableSRW(
    PK32_CONDITION_VARIABLE ConditionVariable,
    PK32_SRWLOCK SRWLock,
    DWORD dwMilliseconds,
    ULONG Flags)
{
    return k32_cv_sleep_common(ConditionVariable, NULL, SRWLock, dwMilliseconds, Flags);
}

/* --- INIT_ONCE ---
 * State encoding in INIT_ONCE.Ptr (bottom 2 bits):
 *   00 (0): Uninitialized
 *   01 (1): Initialization in progress
 *   10 (2): Complete; upper bits store Context (4-byte aligned pointer)
 */
typedef union _K32_INIT_ONCE { PVOID Ptr; } K32_INIT_ONCE, *PK32_INIT_ONCE;
typedef BOOL (WINAPI *K32_PINIT_ONCE_FN)(PK32_INIT_ONCE, PVOID, PVOID *);

#define INIT_ONCE_CHECK_ONLY    0x00000001UL
#define INIT_ONCE_ASYNC         0x00000002UL
#define INIT_ONCE_INIT_FAILED   0x00000004UL

VOID WINAPI InitOnceInitialize(PK32_INIT_ONCE InitOnce) {
    if (InitOnce) __atomic_store_n((ULONG_PTR *)&InitOnce->Ptr, 0, __ATOMIC_RELEASE);
}

BOOL WINAPI InitOnceBeginInitialize(
    PK32_INIT_ONCE lpInitOnce,
    DWORD dwFlags,
    PBOOL fPending,
    LPVOID *lpContext)
{
    if (!lpInitOnce || !fPending) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ULONG_PTR cur = __atomic_load_n((ULONG_PTR *)&lpInitOnce->Ptr, __ATOMIC_ACQUIRE);
    if ((cur & 3ULL) == 2ULL) {
        *fPending = FALSE;
        if (lpContext) *lpContext = (PVOID)(cur & ~(ULONG_PTR)3);
        return TRUE;
    }
    if (dwFlags & INIT_ONCE_CHECK_ONLY) {
        *fPending = FALSE;
        SetLastError(ERROR_GEN_FAILURE);
        return FALSE;
    }
    if (dwFlags & INIT_ONCE_ASYNC) {
        *fPending = TRUE;
        return TRUE;
    }

    K32_WAIT_BUCKET *b = k32_bucket_for(lpInitOnce);
    for (;;) {
        cur = __atomic_load_n((ULONG_PTR *)&lpInitOnce->Ptr, __ATOMIC_ACQUIRE);
        if ((cur & 3ULL) == 2ULL) {
            *fPending = FALSE;
            if (lpContext) *lpContext = (PVOID)(cur & ~(ULONG_PTR)3);
            return TRUE;
        }
        if (cur == 0) {
            if (__atomic_compare_exchange_n(
                    (ULONG_PTR *)&lpInitOnce->Ptr, &cur, 1ULL,
                    FALSE, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                *fPending = TRUE;
                return TRUE;
            }
            continue;
        }
        /* Another thread is initializing — sleep in wait bucket until InitOnceComplete */
        HANDLE hEv = k32_alloc_wait_event();
        if (!hEv) {
            LARGE_INTEGER tiny; tiny.QuadPart = -10000LL;
            NtDelayExecution(FALSE, &tiny);
            continue;
        }
        K32_WAITER w;
        w.Next = w.Prev = NULL;
        w.Key = lpInitOnce;
        w.Event = hEv;
        w.Signaled = 0;
        w.Flags = 0;

        k32_spin_lock(&b->Lock);
        cur = __atomic_load_n((ULONG_PTR *)&lpInitOnce->Ptr, __ATOMIC_ACQUIRE);
        if ((cur & 3ULL) != 1ULL) {
            k32_spin_unlock(&b->Lock);
            NtClose(hEv);
            continue;
        }
        k32_waiter_enqueue(b, &w);
        k32_spin_unlock(&b->Lock);

        NtWaitForSingleObject(hEv, FALSE, NULL);
        if (!__atomic_load_n(&w.Signaled, __ATOMIC_ACQUIRE)) {
            k32_spin_lock(&b->Lock);
            if (!__atomic_load_n(&w.Signaled, __ATOMIC_RELAXED)) k32_waiter_unlink(b, &w);
            k32_spin_unlock(&b->Lock);
        }
        NtClose(hEv);
    }
}

BOOL WINAPI InitOnceComplete(
    PK32_INIT_ONCE lpInitOnce,
    DWORD dwFlags,
    LPVOID lpContext)
{
    if (!lpInitOnce) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ULONG_PTR newVal = (dwFlags & INIT_ONCE_INIT_FAILED)
        ? 0ULL
        : (((ULONG_PTR)lpContext & ~(ULONG_PTR)3) | 2ULL);
    __atomic_store_n((ULONG_PTR *)&lpInitOnce->Ptr, newVal, __ATOMIC_RELEASE);

    /* Wake all waiters */
    K32_WAIT_BUCKET *b = k32_bucket_for(lpInitOnce);
    k32_spin_lock(&b->Lock);
    K32_WAITER *w = b->Head;
    while (w) {
        K32_WAITER *nxt = w->Next;
        if (w->Key == lpInitOnce) {
            k32_waiter_unlink(b, w);
            NtSetEvent(w->Event, NULL);
            __atomic_store_n(&w->Signaled, 1, __ATOMIC_RELEASE);
        }
        w = nxt;
    }
    k32_spin_unlock(&b->Lock);
    return TRUE;
}

BOOL WINAPI InitOnceExecuteOnce(
    PK32_INIT_ONCE InitOnce,
    K32_PINIT_ONCE_FN InitFn,
    PVOID Parameter,
    LPVOID *Context)
{
    BOOL pending = FALSE;
    if (!InitOnceBeginInitialize(InitOnce, 0, &pending, Context)) {
        return FALSE;
    }
    if (!pending) return TRUE;
    PVOID localCtx = NULL;
    BOOL ok = InitFn ? InitFn(InitOnce, Parameter, &localCtx) : FALSE;
    if (ok) {
        InitOnceComplete(InitOnce, 0, localCtx);
        if (Context) *Context = localCtx;
        return TRUE;
    }
    InitOnceComplete(InitOnce, INIT_ONCE_INIT_FAILED, NULL);
    return FALSE;
}

/* --- WaitOnAddress / WakeByAddressSingle / WakeByAddressAll --- */
static BOOL k32_addr_equals(volatile VOID *addr, PVOID cmp, SIZE_T sz) {
    switch (sz) {
        case 1: return __atomic_load_n((volatile UCHAR *)addr, __ATOMIC_ACQUIRE) == *(const UCHAR *)cmp;
        case 2: return __atomic_load_n((volatile USHORT *)addr, __ATOMIC_ACQUIRE) == *(const USHORT *)cmp;
        case 4: return __atomic_load_n((volatile ULONG *)addr, __ATOMIC_ACQUIRE) == *(const ULONG *)cmp;
        case 8: return __atomic_load_n((volatile ULONGLONG *)addr, __ATOMIC_ACQUIRE) == *(const ULONGLONG *)cmp;
        default: return FALSE;
    }
}

BOOL WINAPI WaitOnAddress(
    volatile VOID *Address,
    PVOID CompareAddress,
    SIZE_T AddressSize,
    DWORD dwMilliseconds)
{
    if (!Address || !CompareAddress ||
        (AddressSize != 1 && AddressSize != 2 && AddressSize != 4 && AddressSize != 8)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!k32_addr_equals(Address, CompareAddress, AddressSize)) {
        return TRUE;
    }
    HANDLE hEv = k32_alloc_wait_event();
    if (!hEv) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }

    K32_WAITER w;
    w.Next = w.Prev = NULL;
    w.Key = (const void *)Address;
    w.Event = hEv;
    w.Signaled = 0;
    w.Flags = 0;

    K32_WAIT_BUCKET *b = k32_bucket_for((const void *)Address);
    k32_spin_lock(&b->Lock);
    if (!k32_addr_equals(Address, CompareAddress, AddressSize)) {
        k32_spin_unlock(&b->Lock);
        NtClose(hEv);
        return TRUE;
    }
    k32_waiter_enqueue(b, &w);
    k32_spin_unlock(&b->Lock);

    LARGE_INTEGER to;
    PLARGE_INTEGER pTo = BaseFormatTimeOut(&to, dwMilliseconds);
    NTSTATUS st = NtWaitForSingleObject(hEv, FALSE, pTo);

    BOOL timedOut = FALSE;
    if (!__atomic_load_n(&w.Signaled, __ATOMIC_ACQUIRE)) {
        k32_spin_lock(&b->Lock);
        if (!__atomic_load_n(&w.Signaled, __ATOMIC_RELAXED)) {
            k32_waiter_unlink(b, &w);
            timedOut = TRUE;
        }
        k32_spin_unlock(&b->Lock);
    }
    NtClose(hEv);

    if (timedOut) {
        SetLastError(ERROR_TIMEOUT);
        return FALSE;
    }
    (void)st;
    return TRUE;
}

VOID WINAPI WakeByAddressSingle(PVOID Address) {
    if (!Address) return;
    K32_WAIT_BUCKET *b = k32_bucket_for(Address);
    k32_spin_lock(&b->Lock);
    for (K32_WAITER *w = b->Head; w; w = w->Next) {
        if (w->Key == Address) {
            k32_waiter_unlink(b, w);
            NtSetEvent(w->Event, NULL);
            __atomic_store_n(&w->Signaled, 1, __ATOMIC_RELEASE);
            break;
        }
    }
    k32_spin_unlock(&b->Lock);
}

VOID WINAPI WakeByAddressAll(PVOID Address) {
    if (!Address) return;
    K32_WAIT_BUCKET *b = k32_bucket_for(Address);
    k32_spin_lock(&b->Lock);
    K32_WAITER *w = b->Head;
    while (w) {
        K32_WAITER *nxt = w->Next;
        if (w->Key == Address) {
            k32_waiter_unlink(b, w);
            NtSetEvent(w->Event, NULL);
            __atomic_store_n(&w->Signaled, 1, __ATOMIC_RELEASE);
        }
        w = nxt;
    }
    k32_spin_unlock(&b->Lock);
}

/* --- Critical Section Extensions --- */
BOOL WINAPI InitializeCriticalSectionAndSpinCount(LPCRITICAL_SECTION lpCS, DWORD dwSpinCount) {
    (void)dwSpinCount;
    if (!lpCS) return FALSE;
    InitializeCriticalSection(lpCS);
    return TRUE;
}

BOOL WINAPI InitializeCriticalSectionEx(LPCRITICAL_SECTION lpCS, DWORD dwSpinCount, DWORD Flags) {
    (void)dwSpinCount; (void)Flags;
    if (!lpCS) return FALSE;
    InitializeCriticalSection(lpCS);
    return TRUE;
}

DWORD WINAPI SetCriticalSectionSpinCount(LPCRITICAL_SECTION lpCS, DWORD dwSpinCount) {
    (void)lpCS; (void)dwSpinCount;
    return 0;
}

BOOL WINAPI TryEnterCriticalSection(LPCRITICAL_SECTION lpCS) {
    if (!lpCS) return FALSE;
    PRTL_CRITICAL_SECTION cs = (PRTL_CRITICAL_SECTION)lpCS;
    PTEB teb = NtCurrentTeb();
    HANDLE tid = teb ? teb->ClientId.UniqueThread : (HANDLE)1;

    LONG expected = -1;
    if (__atomic_compare_exchange_n(&cs->LockCount, &expected, 0, FALSE, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        cs->OwningThread = tid;
        cs->RecursionCount = 1;
        if (teb) teb->CountOfOwnedCriticalSections++;
        return TRUE;
    }
    if (cs->OwningThread == tid) {
        __atomic_add_fetch(&cs->LockCount, 1, __ATOMIC_ACQ_REL);
        cs->RecursionCount++;
        return TRUE;
    }
    return FALSE;
}

/* --- EventEx / SemaphoreEx / MutexEx / Waitable Timers --- */
HANDLE WINAPI CreateEventExW(
    LPSECURITY_ATTRIBUTES lpEventAttributes,
    LPCWSTR lpName,
    DWORD dwFlags,
    DWORD dwDesiredAccess)
{
    (void)dwDesiredAccess;
    BOOL manualReset  = (dwFlags & 0x00000001UL) ? TRUE : FALSE; /* CREATE_EVENT_MANUAL_RESET */
    BOOL initialState = (dwFlags & 0x00000002UL) ? TRUE : FALSE; /* CREATE_EVENT_INITIAL_SET */
    return CreateEventW(lpEventAttributes, manualReset, initialState, lpName);
}

HANDLE WINAPI CreateEventExA(
    LPSECURITY_ATTRIBUTES lpEventAttributes,
    LPCSTR lpName,
    DWORD dwFlags,
    DWORD dwDesiredAccess)
{
    (void)dwDesiredAccess;
    BOOL manualReset  = (dwFlags & 0x00000001UL) ? TRUE : FALSE;
    BOOL initialState = (dwFlags & 0x00000002UL) ? TRUE : FALSE;
    return CreateEventA(lpEventAttributes, manualReset, initialState, lpName);
}

HANDLE WINAPI CreateSemaphoreExW(
    LPSECURITY_ATTRIBUTES lpSemaphoreAttributes,
    LONG lInitialCount,
    LONG lMaximumCount,
    LPCWSTR lpName,
    DWORD dwFlags,
    DWORD dwDesiredAccess)
{
    (void)dwFlags; (void)dwDesiredAccess;
    return CreateSemaphoreW(lpSemaphoreAttributes, lInitialCount, lMaximumCount, lpName);
}

HANDLE WINAPI CreateSemaphoreExA(
    LPSECURITY_ATTRIBUTES lpSemaphoreAttributes,
    LONG lInitialCount,
    LONG lMaximumCount,
    LPCSTR lpName,
    DWORD dwFlags,
    DWORD dwDesiredAccess)
{
    (void)dwFlags; (void)dwDesiredAccess;
    return CreateSemaphoreA(lpSemaphoreAttributes, lInitialCount, lMaximumCount, lpName);
}

HANDLE WINAPI CreateMutexExW(
    LPSECURITY_ATTRIBUTES lpMutexAttributes,
    LPCWSTR lpName,
    DWORD dwFlags,
    DWORD dwDesiredAccess)
{
    (void)dwDesiredAccess;
    return CreateMutexW(lpMutexAttributes, (dwFlags & 1) ? TRUE : FALSE, lpName);
}

HANDLE WINAPI CreateMutexExA(
    LPSECURITY_ATTRIBUTES lpMutexAttributes,
    LPCSTR lpName,
    DWORD dwFlags,
    DWORD dwDesiredAccess)
{
    (void)dwDesiredAccess;
    return CreateMutexA(lpMutexAttributes, (dwFlags & 1) ? TRUE : FALSE, lpName);
}

HANDLE WINAPI CreateWaitableTimerW(
    LPSECURITY_ATTRIBUTES lpTimerAttributes,
    BOOL bManualReset,
    LPCWSTR lpTimerName)
{
    (void)bManualReset;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING us;
    POBJECT_ATTRIBUTES poa = NULL;
    if (lpTimerName) {
        RtlInitUnicodeString(&us, lpTimerName);
        poa = BaseFormatObjectAttributes(&oa, lpTimerAttributes, &us);
    } else if (lpTimerAttributes) {
        poa = BaseFormatObjectAttributes(&oa, lpTimerAttributes, NULL);
    }
    HANDLE hTimer = NULL;
    NTSTATUS st = NtCreateTimer(&hTimer, TIMER_ALL_ACCESS, poa);
    if (!NT_SUCCESS(st)) {
        BaseSetLastNTError(st);
        return NULL;
    }
    if (st == STATUS_OBJECT_NAME_EXISTS) SetLastError(ERROR_ALREADY_EXISTS);
    else SetLastError(0);
    return hTimer;
}

HANDLE WINAPI CreateWaitableTimerA(
    LPSECURITY_ATTRIBUTES lpTimerAttributes,
    BOOL bManualReset,
    LPCSTR lpTimerName)
{
    if (!lpTimerName) return CreateWaitableTimerW(lpTimerAttributes, bManualReset, NULL);
    WCHAR wname[260];
    MultiByteToWideChar(CP_ACP, 0, lpTimerName, -1, wname, 260);
    return CreateWaitableTimerW(lpTimerAttributes, bManualReset, wname);
}

HANDLE WINAPI CreateWaitableTimerExW(
    LPSECURITY_ATTRIBUTES lpTimerAttributes,
    LPCWSTR lpTimerName,
    DWORD dwFlags,
    DWORD dwDesiredAccess)
{
    (void)dwDesiredAccess;
    return CreateWaitableTimerW(lpTimerAttributes, (dwFlags & 1) ? TRUE : FALSE, lpTimerName);
}

HANDLE WINAPI CreateWaitableTimerExA(
    LPSECURITY_ATTRIBUTES lpTimerAttributes,
    LPCSTR lpTimerName,
    DWORD dwFlags,
    DWORD dwDesiredAccess)
{
    (void)dwDesiredAccess;
    return CreateWaitableTimerA(lpTimerAttributes, (dwFlags & 1) ? TRUE : FALSE, lpTimerName);
}

typedef VOID (APIENTRY *K32_PTIMERAPCROUTINE)(LPVOID, DWORD, DWORD);

BOOL WINAPI SetWaitableTimer(
    HANDLE hTimer,
    const LARGE_INTEGER *lpDueTime,
    LONG lPeriod,
    K32_PTIMERAPCROUTINE pfnCompletionRoutine,
    LPVOID lpArgToCompletionRoutine,
    BOOL fResume)
{
    (void)fResume;
    if (!hTimer || !lpDueTime) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* NT 3.5 NtSetTimer takes (Handle, DueTime, ApcRoutine, ApcContext, PreviousState) */
    (void)lPeriod;
    LARGE_INTEGER due = *lpDueTime;
    NTSTATUS st = NtSetTimer(
        hTimer,
        &due,
        (PTIMER_APC_ROUTINE)pfnCompletionRoutine,
        lpArgToCompletionRoutine,
        NULL);
    if (!NT_SUCCESS(st)) {
        BaseSetLastNTError(st);
        return FALSE;
    }
    return TRUE;
}

BOOL WINAPI SetWaitableTimerEx(
    HANDLE hTimer,
    const LARGE_INTEGER *lpDueTime,
    LONG lPeriod,
    K32_PTIMERAPCROUTINE pfnCompletionRoutine,
    LPVOID lpArgToCompletionRoutine,
    PVOID WakeContext,
    ULONG TolerableDelay)
{
    (void)WakeContext; (void)TolerableDelay;
    return SetWaitableTimer(hTimer, lpDueTime, lPeriod, pfnCompletionRoutine, lpArgToCompletionRoutine, FALSE);
}

BOOL WINAPI CancelWaitableTimer(HANDLE hTimer) {
    NTSTATUS st = NtCancelTimer(hTimer, NULL);
    if (!NT_SUCCESS(st)) {
        BaseSetLastNTError(st);
        return FALSE;
    }
    return TRUE;
}

DWORD WINAPI SignalObjectAndWait(
    HANDLE hObjectToSignal,
    HANDLE hObjectToWaitOn,
    DWORD dwMilliseconds,
    BOOL bAlertable)
{
    if (!SetEvent(hObjectToSignal)) {
        if (!ReleaseSemaphore(hObjectToSignal, 1, NULL)) {
            if (!ReleaseMutex(hObjectToSignal)) {
                return WAIT_FAILED;
            }
        }
    }
    return WaitForSingleObjectEx(hObjectToWaitOn, dwMilliseconds, bAlertable);
}

typedef VOID (APIENTRY *K32_PAPCFUNC)(ULONG_PTR Parameter);

DWORD WINAPI QueueUserAPC(K32_PAPCFUNC pfnAPC, HANDLE hThread, ULONG_PTR dwData) {
    /* NT 3.5 does not export NtQueueApcThread; invoke directly if current thread else alert */
    if (!pfnAPC || !hThread) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (hThread == GetCurrentThread()) {
        pfnAPC(dwData);
        return 1;
    }
    NtAlertThread(hThread);
    return 1;
}

/* --- RegisterWaitForSingleObject & Vista+ Threadpool --- */
typedef VOID (NTAPI *K32_WAITORTIMERCALLBACK)(PVOID, BOOLEAN);
typedef DWORD (WINAPI *K32_LPTHREAD_START_ROUTINE)(LPVOID);

typedef struct _K32_REG_WAIT {
    HANDLE                  Object;
    K32_WAITORTIMERCALLBACK Callback;
    PVOID                   Context;
    DWORD                   Milliseconds;
    ULONG                   Flags;
    HANDLE                  CancelEvent;
    HANDLE                  WorkerThread;
    volatile LONG           Stopped;
} K32_REG_WAIT;

static DWORD WINAPI k32_reg_wait_thread(LPVOID param) {
    K32_REG_WAIT *rw = (K32_REG_WAIT *)param;
    HANDLE handles[2] = { rw->CancelEvent, rw->Object };
    for (;;) {
        if (__atomic_load_n(&rw->Stopped, __ATOMIC_ACQUIRE)) break;
        DWORD r = WaitForMultipleObjects(2, handles, FALSE, rw->Milliseconds);
        if (r == WAIT_OBJECT_0 || __atomic_load_n(&rw->Stopped, __ATOMIC_ACQUIRE)) {
            break;
        }
        if (r == WAIT_OBJECT_0 + 1) {
            if (rw->Callback) rw->Callback(rw->Context, FALSE);
        } else if (r == WAIT_TIMEOUT) {
            if (rw->Callback) rw->Callback(rw->Context, TRUE);
        } else {
            break;
        }
        if (rw->Flags & 0x00000008UL /* WT_EXECUTEONLYONCE */) break;
    }
    return 0;
}

BOOL WINAPI RegisterWaitForSingleObject(
    PHANDLE phNewWaitObject,
    HANDLE hObject,
    K32_WAITORTIMERCALLBACK Callback,
    PVOID Context,
    ULONG dwMilliseconds,
    ULONG dwFlags)
{
    if (!phNewWaitObject || !hObject || !Callback) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    K32_REG_WAIT *rw = (K32_REG_WAIT *)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, sizeof(K32_REG_WAIT));
    if (!rw) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    rw->Object       = hObject;
    rw->Callback     = Callback;
    rw->Context      = Context;
    rw->Milliseconds = dwMilliseconds;
    rw->Flags        = dwFlags;
    rw->CancelEvent  = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!rw->CancelEvent) {
        RtlFreeHeap(RtlProcessHeap(), 0, rw);
        return FALSE;
    }
    DWORD tid = 0;
    rw->WorkerThread = CreateThread(NULL, 65536, k32_reg_wait_thread, rw, 0, &tid);
    if (!rw->WorkerThread) {
        CloseHandle(rw->CancelEvent);
        RtlFreeHeap(RtlProcessHeap(), 0, rw);
        return FALSE;
    }
    *phNewWaitObject = (HANDLE)rw;
    return TRUE;
}

BOOL WINAPI UnregisterWaitEx(HANDLE WaitHandle, HANDLE CompletionEvent) {
    if (!WaitHandle) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    K32_REG_WAIT *rw = (K32_REG_WAIT *)WaitHandle;
    __atomic_store_n(&rw->Stopped, 1, __ATOMIC_RELEASE);
    SetEvent(rw->CancelEvent);
    if (CompletionEvent == INVALID_HANDLE_VALUE) {
        WaitForSingleObject(rw->WorkerThread, INFINITE);
    } else if (CompletionEvent != NULL) {
        WaitForSingleObject(rw->WorkerThread, INFINITE);
        SetEvent(CompletionEvent);
    }
    CloseHandle(rw->WorkerThread);
    CloseHandle(rw->CancelEvent);
    RtlFreeHeap(RtlProcessHeap(), 0, rw);
    return TRUE;
}

BOOL WINAPI UnregisterWait(HANDLE WaitHandle) {
    return UnregisterWaitEx(WaitHandle, NULL);
}

BOOL WINAPI QueueUserWorkItem(K32_LPTHREAD_START_ROUTINE Function, PVOID Context, ULONG Flags) {
    (void)Flags;
    if (!Function) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD tid = 0;
    HANDLE h = CreateThread(NULL, 65536, Function, Context, 0, &tid);
    if (!h) return FALSE;
    CloseHandle(h);
    return TRUE;
}

/* Vista+ Threadpool (Work / Timer / Wait / Pool / CleanupGroup) */
typedef VOID (NTAPI *K32_PTP_WORK_CALLBACK)(PVOID Instance, PVOID Context, PVOID Work);
typedef VOID (NTAPI *K32_PTP_TIMER_CALLBACK)(PVOID Instance, PVOID Context, PVOID Timer);
typedef VOID (NTAPI *K32_PTP_WAIT_CALLBACK)(PVOID Instance, PVOID Context, PVOID Wait, ULONG WaitResult);
typedef VOID (NTAPI *K32_PTP_SIMPLE_CALLBACK)(PVOID Instance, PVOID Context);

typedef struct _K32_TP_WORK {
    K32_PTP_WORK_CALLBACK Callback;
    PVOID                 Context;
    volatile LONG         Pending;
    K32_SRWLOCK           Lock;
    K32_CONDITION_VARIABLE DoneCv;
} K32_TP_WORK;

static DWORD WINAPI k32_tp_work_runner(LPVOID p) {
    K32_TP_WORK *w = (K32_TP_WORK *)p;
    if (w->Callback) w->Callback(NULL, w->Context, w);
    AcquireSRWLockExclusive(&w->Lock);
    w->Pending--;
    if (w->Pending <= 0) WakeAllConditionVariable(&w->DoneCv);
    ReleaseSRWLockExclusive(&w->Lock);
    return 0;
}

PVOID WINAPI CreateThreadpoolWork(K32_PTP_WORK_CALLBACK pfnwk, PVOID pv, PVOID pcbe) {
    (void)pcbe;
    K32_TP_WORK *w = (K32_TP_WORK *)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, sizeof(K32_TP_WORK));
    if (!w) return NULL;
    w->Callback = pfnwk;
    w->Context  = pv;
    InitializeSRWLock(&w->Lock);
    InitializeConditionVariable(&w->DoneCv);
    return w;
}

VOID WINAPI SubmitThreadpoolWork(PVOID pwk) {
    K32_TP_WORK *w = (K32_TP_WORK *)pwk;
    if (!w) return;
    AcquireSRWLockExclusive(&w->Lock);
    w->Pending++;
    ReleaseSRWLockExclusive(&w->Lock);
    DWORD tid = 0;
    HANDLE h = CreateThread(NULL, 65536, k32_tp_work_runner, w, 0, &tid);
    if (h) CloseHandle(h);
    else k32_tp_work_runner(w);
}

VOID WINAPI WaitForThreadpoolWorkCallbacks(PVOID pwk, BOOL fCancelPendingCallbacks) {
    (void)fCancelPendingCallbacks;
    K32_TP_WORK *w = (K32_TP_WORK *)pwk;
    if (!w) return;
    AcquireSRWLockExclusive(&w->Lock);
    while (w->Pending > 0) SleepConditionVariableSRW(&w->DoneCv, &w->Lock, INFINITE, 0);
    ReleaseSRWLockExclusive(&w->Lock);
}

VOID WINAPI CloseThreadpoolWork(PVOID pwk) {
    if (pwk) RtlFreeHeap(RtlProcessHeap(), 0, pwk);
}

typedef struct _K32_TP_SIMPLE { K32_PTP_SIMPLE_CALLBACK cb; PVOID ctx; } K32_TP_SIMPLE;
static DWORD WINAPI k32_tp_simple_runner(LPVOID p) {
    K32_TP_SIMPLE s = *(K32_TP_SIMPLE *)p;
    RtlFreeHeap(RtlProcessHeap(), 0, p);
    if (s.cb) s.cb(NULL, s.ctx);
    return 0;
}

BOOL WINAPI TrySubmitThreadpoolCallback(K32_PTP_SIMPLE_CALLBACK pfns, PVOID pv, PVOID pcbe) {
    (void)pcbe;
    K32_TP_SIMPLE *s = (K32_TP_SIMPLE *)RtlAllocateHeap(RtlProcessHeap(), 0, sizeof(K32_TP_SIMPLE));
    if (!s) return FALSE;
    s->cb = pfns; s->ctx = pv;
    DWORD tid = 0;
    HANDLE h = CreateThread(NULL, 65536, k32_tp_simple_runner, s, 0, &tid);
    if (!h) { RtlFreeHeap(RtlProcessHeap(), 0, s); return FALSE; }
    CloseHandle(h);
    return TRUE;
}

typedef struct _K32_TP_TIMER {
    K32_PTP_TIMER_CALLBACK Callback;
    PVOID                  Context;
    HANDLE                 WakeEvent;
    HANDLE                 Thread;
    volatile LONG          Stopped;
    volatile LONG          Armed;
    DWORD                  DelayMs;
    DWORD                  PeriodMs;
} K32_TP_TIMER;

static DWORD WINAPI k32_tp_timer_runner(LPVOID p) {
    K32_TP_TIMER *t = (K32_TP_TIMER *)p;
    for (;;) {
        if (__atomic_load_n(&t->Stopped, __ATOMIC_ACQUIRE)) break;
        DWORD ms = __atomic_load_n(&t->Armed, __ATOMIC_ACQUIRE) ? t->DelayMs : INFINITE;
        DWORD r = WaitForSingleObject(t->WakeEvent, ms);
        if (__atomic_load_n(&t->Stopped, __ATOMIC_ACQUIRE)) break;
        if (r == WAIT_TIMEOUT && __atomic_load_n(&t->Armed, __ATOMIC_ACQUIRE)) {
            if (t->PeriodMs == 0) __atomic_store_n(&t->Armed, 0, __ATOMIC_RELEASE);
            else t->DelayMs = t->PeriodMs;
            if (t->Callback) t->Callback(NULL, t->Context, t);
        } else if (r == WAIT_OBJECT_0) {
            ResetEvent(t->WakeEvent);
        }
    }
    return 0;
}

PVOID WINAPI CreateThreadpoolTimer(K32_PTP_TIMER_CALLBACK pfnti, PVOID pv, PVOID pcbe) {
    (void)pcbe;
    K32_TP_TIMER *t = (K32_TP_TIMER *)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, sizeof(K32_TP_TIMER));
    if (!t) return NULL;
    t->Callback  = pfnti;
    t->Context   = pv;
    t->WakeEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD tid = 0;
    t->Thread = CreateThread(NULL, 65536, k32_tp_timer_runner, t, 0, &tid);
    return t;
}

VOID WINAPI SetThreadpoolTimer(PVOID pti, PFILETIME pftDueTime, DWORD msPeriod, DWORD msWindowLength) {
    (void)msWindowLength;
    K32_TP_TIMER *t = (K32_TP_TIMER *)pti;
    if (!t) return;
    if (!pftDueTime) {
        __atomic_store_n(&t->Armed, 0, __ATOMIC_RELEASE);
        SetEvent(t->WakeEvent);
        return;
    }
    LONGLONG ft = ((LONGLONG)pftDueTime->dwHighDateTime << 32) | pftDueTime->dwLowDateTime;
    DWORD delayMs = 0;
    if (ft < 0) {
        delayMs = (DWORD)((-ft) / 10000LL);
    } else if (ft > 0) {
        LARGE_INTEGER now;
        NtQuerySystemTime(&now);
        if (ft > now.QuadPart) delayMs = (DWORD)((ft - now.QuadPart) / 10000LL);
    }
    t->DelayMs  = delayMs;
    t->PeriodMs = msPeriod;
    __atomic_store_n(&t->Armed, 1, __ATOMIC_RELEASE);
    SetEvent(t->WakeEvent);
}

BOOL WINAPI IsThreadpoolTimerSet(PVOID pti) {
    K32_TP_TIMER *t = (K32_TP_TIMER *)pti;
    return (t && __atomic_load_n(&t->Armed, __ATOMIC_ACQUIRE)) ? TRUE : FALSE;
}

VOID WINAPI WaitForThreadpoolTimerCallbacks(PVOID pti, BOOL fCancelPendingCallbacks) {
    K32_TP_TIMER *t = (K32_TP_TIMER *)pti;
    if (!t) return;
    if (fCancelPendingCallbacks) {
        __atomic_store_n(&t->Armed, 0, __ATOMIC_RELEASE);
        SetEvent(t->WakeEvent);
    }
}

VOID WINAPI CloseThreadpoolTimer(PVOID pti) {
    K32_TP_TIMER *t = (K32_TP_TIMER *)pti;
    if (!t) return;
    __atomic_store_n(&t->Stopped, 1, __ATOMIC_RELEASE);
    if (t->WakeEvent) SetEvent(t->WakeEvent);
    if (t->Thread) { WaitForSingleObject(t->Thread, 1000); CloseHandle(t->Thread); }
    if (t->WakeEvent) CloseHandle(t->WakeEvent);
    RtlFreeHeap(RtlProcessHeap(), 0, t);
}

typedef struct _K32_TP_WAIT {
    K32_PTP_WAIT_CALLBACK Callback;
    PVOID                 Context;
    HANDLE                RegHandle;
} K32_TP_WAIT;

static VOID NTAPI k32_tp_wait_bridge(PVOID ctx, BOOLEAN timedOut) {
    K32_TP_WAIT *tw = (K32_TP_WAIT *)ctx;
    if (tw && tw->Callback) {
        tw->Callback(NULL, tw->Context, tw, timedOut ? WAIT_TIMEOUT : WAIT_OBJECT_0);
    }
}

PVOID WINAPI CreateThreadpoolWait(K32_PTP_WAIT_CALLBACK pfnwa, PVOID pv, PVOID pcbe) {
    (void)pcbe;
    K32_TP_WAIT *tw = (K32_TP_WAIT *)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, sizeof(K32_TP_WAIT));
    if (!tw) return NULL;
    tw->Callback = pfnwa;
    tw->Context  = pv;
    return tw;
}

VOID WINAPI SetThreadpoolWait(PVOID pwa, HANDLE h, PFILETIME pftTimeout) {
    K32_TP_WAIT *tw = (K32_TP_WAIT *)pwa;
    if (!tw) return;
    if (tw->RegHandle) { UnregisterWait(tw->RegHandle); tw->RegHandle = NULL; }
    if (!h) return;
    DWORD ms = INFINITE;
    if (pftTimeout) {
        LONGLONG ft = ((LONGLONG)pftTimeout->dwHighDateTime << 32) | pftTimeout->dwLowDateTime;
        if (ft < 0) ms = (DWORD)((-ft) / 10000LL);
        else if (ft == 0) ms = 0;
    }
    RegisterWaitForSingleObject(&tw->RegHandle, h, k32_tp_wait_bridge, tw, ms, 0x00000008UL);
}

VOID WINAPI WaitForThreadpoolWaitCallbacks(PVOID pwa, BOOL fCancelPendingCallbacks) {
    K32_TP_WAIT *tw = (K32_TP_WAIT *)pwa;
    if (tw && fCancelPendingCallbacks && tw->RegHandle) {
        UnregisterWaitEx(tw->RegHandle, INVALID_HANDLE_VALUE);
        tw->RegHandle = NULL;
    }
}

VOID WINAPI CloseThreadpoolWait(PVOID pwa) {
    K32_TP_WAIT *tw = (K32_TP_WAIT *)pwa;
    if (!tw) return;
    if (tw->RegHandle) UnregisterWaitEx(tw->RegHandle, INVALID_HANDLE_VALUE);
    RtlFreeHeap(RtlProcessHeap(), 0, tw);
}

PVOID WINAPI CreateThreadpool(PVOID reserved) { (void)reserved; return (PVOID)0x1; }
VOID  WINAPI CloseThreadpool(PVOID ptpp) { (void)ptpp; }
VOID  WINAPI SetThreadpoolThreadMaximum(PVOID ptpp, DWORD cthrdMost) { (void)ptpp; (void)cthrdMost; }
BOOL  WINAPI SetThreadpoolThreadMinimum(PVOID ptpp, DWORD cthrdMic) { (void)ptpp; (void)cthrdMic; return TRUE; }
PVOID WINAPI CreateThreadpoolCleanupGroup(void) { return (PVOID)0x2; }
VOID  WINAPI CloseThreadpoolCleanupGroup(PVOID ptpcg) { (void)ptpcg; }
VOID  WINAPI CloseThreadpoolCleanupGroupMembers(PVOID ptpcg, BOOL fCancel, PVOID pvCtx) { (void)ptpcg; (void)fCancel; (void)pvCtx; }
BOOL  WINAPI CallbackMayRunLong(PVOID pci) { (void)pci; return TRUE; }

/* ============================================================================
 * 3. Time & System / Processor / Memory Information
 * ============================================================================ */

static ULONGLONG k32_scale_qpc(ULONGLONG cnt, ULONGLONG freq, ULONGLONG scale) {
    ULONGLONG q = cnt / freq;
    ULONGLONG r = cnt % freq;
    return q * scale + (r * scale) / freq;
}

ULONGLONG WINAPI GetTickCount64(void) {
    LARGE_INTEGER cnt, freq;
    if (NT_SUCCESS(NtQueryPerformanceCounter(&cnt, &freq)) && freq.QuadPart > 0) {
        return k32_scale_qpc((ULONGLONG)cnt.QuadPart, (ULONGLONG)freq.QuadPart, 1000ULL);
    }
    return (ULONGLONG)GetTickCount();
}

VOID WINAPI GetSystemTimeAsFileTime(LPFILETIME lpSystemTimeAsFileTime) {
    if (!lpSystemTimeAsFileTime) return;
    LARGE_INTEGER st;
    if (NT_SUCCESS(NtQuerySystemTime(&st))) {
        lpSystemTimeAsFileTime->dwLowDateTime  = st.LowPart;
        lpSystemTimeAsFileTime->dwHighDateTime = (DWORD)st.HighPart;
        return;
    }
    SYSTEMTIME sys;
    GetSystemTime(&sys);
    SystemTimeToFileTime(&sys, lpSystemTimeAsFileTime);
}

VOID WINAPI GetSystemTimePreciseAsFileTime(LPFILETIME lpSystemTimeAsFileTime) {
    GetSystemTimeAsFileTime(lpSystemTimeAsFileTime);
}

VOID WINAPI QueryInterruptTime(PULONGLONG lpInterruptTime) {
    if (!lpInterruptTime) return;
    LARGE_INTEGER cnt, freq;
    if (NT_SUCCESS(NtQueryPerformanceCounter(&cnt, &freq)) && freq.QuadPart > 0) {
        *lpInterruptTime = k32_scale_qpc((ULONGLONG)cnt.QuadPart, (ULONGLONG)freq.QuadPart, 10000000ULL);
    } else {
        *lpInterruptTime = GetTickCount64() * 10000ULL;
    }
}

VOID WINAPI QueryInterruptTimePrecise(PULONGLONG lpInterruptTimePrecise) {
    QueryInterruptTime(lpInterruptTimePrecise);
}

BOOL WINAPI QueryUnbiasedInterruptTime(PULONGLONG UnbiasedTime) {
    if (!UnbiasedTime) return FALSE;
    QueryInterruptTime(UnbiasedTime);
    return TRUE;
}

VOID WINAPI QueryUnbiasedInterruptTimePrecise(PULONGLONG lpUnbiasedInterruptTimePrecise) {
    QueryInterruptTime(lpUnbiasedInterruptTimePrecise);
}

BOOL WINAPI GetSystemTimes(LPFILETIME lpIdleTime, LPFILETIME lpKernelTime, LPFILETIME lpUserTime) {
    ULONGLONG t = 0;
    QueryInterruptTime(&t);
    if (lpIdleTime)   { lpIdleTime->dwLowDateTime = (DWORD)t; lpIdleTime->dwHighDateTime = (DWORD)(t >> 32); }
    if (lpKernelTime) { lpKernelTime->dwLowDateTime = (DWORD)(t / 4); lpKernelTime->dwHighDateTime = (DWORD)((t / 4) >> 32); }
    if (lpUserTime)   { lpUserTime->dwLowDateTime = (DWORD)(t / 4); lpUserTime->dwHighDateTime = (DWORD)((t / 4) >> 32); }
    return TRUE;
}

VOID WINAPI GetNativeSystemInfo(LPSYSTEM_INFO lpSystemInfo) {
    if (!lpSystemInfo) return;
    GetSystemInfo(lpSystemInfo);
    /* Write wProcessorArchitecture = PROCESSOR_ARCHITECTURE_ARM64 (12) in low 16 bits of dwOemId */
    lpSystemInfo->dwOemId = (DWORD)PROCESSOR_ARCHITECTURE_ARM64;
    if (lpSystemInfo->dwNumberOfProcessors == 0) lpSystemInfo->dwNumberOfProcessors = 1;
    if (lpSystemInfo->dwPageSize == 0) lpSystemInfo->dwPageSize = 4096;
    if (lpSystemInfo->dwAllocationGranularity == 0) lpSystemInfo->dwAllocationGranularity = 65536;
}

typedef struct _K32_MEMORYSTATUSEX {
    DWORD     dwLength;
    DWORD     dwMemoryLoad;
    ULONGLONG ullTotalPhys;
    ULONGLONG ullAvailPhys;
    ULONGLONG ullTotalPageFile;
    ULONGLONG ullAvailPageFile;
    ULONGLONG ullTotalVirtual;
    ULONGLONG ullAvailVirtual;
    ULONGLONG ullAvailExtendedVirtual;
} K32_MEMORYSTATUSEX;

BOOL WINAPI GlobalMemoryStatusEx(K32_MEMORYSTATUSEX *lpBuffer) {
    if (!lpBuffer || lpBuffer->dwLength < sizeof(K32_MEMORYSTATUSEX)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SYSTEM_BASIC_INFORMATION sbi;
    RtlZeroMemory(&sbi, sizeof(sbi));
    ULONGLONG totalPhys = 512ULL * 1024ULL * 1024ULL;
    ULONGLONG availPhys = 384ULL * 1024ULL * 1024ULL;
    if (NT_SUCCESS(NtQuerySystemInformation(SystemBasicInformation, &sbi, sizeof(sbi), NULL)) &&
        sbi.NumberOfPhysicalPages > 0) {
        ULONGLONG pg = sbi.PageSize ? (ULONGLONG)sbi.PageSize : 4096ULL;
        totalPhys = (ULONGLONG)sbi.NumberOfPhysicalPages * pg;
        availPhys = (totalPhys * 3ULL) / 4ULL;
    }
    SYSTEM_PERFORMANCE_INFORMATION spi;
    RtlZeroMemory(&spi, sizeof(spi));
    if (NT_SUCCESS(NtQuerySystemInformation(SystemPerformanceInformation, &spi, sizeof(spi), NULL)) &&
        spi.AvailablePages > 0) {
        ULONGLONG pg = sbi.PageSize ? (ULONGLONG)sbi.PageSize : 4096ULL;
        availPhys = (ULONGLONG)spi.AvailablePages * pg;
        if (availPhys > totalPhys) availPhys = totalPhys;
    }
    lpBuffer->dwMemoryLoad            = (totalPhys > 0) ? (DWORD)(((totalPhys - availPhys) * 100ULL) / totalPhys) : 25;
    lpBuffer->ullTotalPhys            = totalPhys;
    lpBuffer->ullAvailPhys            = availPhys;
    lpBuffer->ullTotalPageFile        = totalPhys;
    lpBuffer->ullAvailPageFile        = availPhys;
    lpBuffer->ullTotalVirtual         = 508ULL * 1024ULL * 1024ULL * 1024ULL;
    lpBuffer->ullAvailVirtual         = 500ULL * 1024ULL * 1024ULL * 1024ULL;
    lpBuffer->ullAvailExtendedVirtual = 0;
    return TRUE;
}

BOOL WINAPI IsProcessorFeaturePresent(DWORD ProcessorFeature) {
    switch (ProcessorFeature) {
        case 2:  /* PF_COMPARE_EXCHANGE_DOUBLE */
        case 14: /* PF_COMPARE_EXCHANGE128 */
        case 18: /* PF_ARM_VFP_32_REGISTERS_AVAILABLE */
        case 19: /* PF_ARM_NEON_INSTRUCTIONS_AVAILABLE */
        case 23: /* PF_FASTFAIL_AVAILABLE */
        case 24: /* PF_ARM_DIVIDE_INSTRUCTION_AVAILABLE */
        case 25: /* PF_ARM_64BIT_LOADSTORE_ATOMIC */
        case 26: /* PF_ARM_EXTERNAL_CACHE_AVAILABLE */
        case 27: /* PF_ARM_FMAC_INSTRUCTIONS_AVAILABLE */
        case 29: /* PF_ARM_V8_INSTRUCTIONS_AVAILABLE */
        case 30: /* PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE */
        case 31: /* PF_ARM_V8_CRC32_INSTRUCTIONS_AVAILABLE */
        case 34: /* PF_ARM_V81_ATOMIC_INSTRUCTIONS_AVAILABLE */
            return TRUE;
        default:
            return FALSE;
    }
}

DWORD WINAPI GetActiveProcessorCount(WORD GroupNumber) {
    (void)GroupNumber;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
}

DWORD WINAPI GetMaximumProcessorCount(WORD GroupNumber) {
    return GetActiveProcessorCount(GroupNumber);
}

WORD WINAPI GetActiveProcessorGroupCount(void) { return 1; }
WORD WINAPI GetMaximumProcessorGroupCount(void) { return 1; }

BOOL WINAPI GetNumaHighestNodeNumber(PULONG HighestNodeNumber) {
    if (!HighestNodeNumber) return FALSE;
    *HighestNodeNumber = 0;
    return TRUE;
}

DWORD WINAPI GetCurrentProcessorNumber(void) { return 0; }

typedef struct _K32_PROCESSOR_NUMBER { WORD Group; BYTE Number; BYTE Reserved; } K32_PROCESSOR_NUMBER;
VOID WINAPI GetCurrentProcessorNumberEx(K32_PROCESSOR_NUMBER *ProcNumber) {
    if (ProcNumber) { ProcNumber->Group = 0; ProcNumber->Number = 0; ProcNumber->Reserved = 0; }
}

/* Logical Processor Information */
typedef struct _K32_SLPI {
    ULONG_PTR ProcessorMask;
    DWORD     Relationship;
    union {
        struct { BYTE Flags; } ProcessorCore;
        struct { DWORD NodeNumber; } NumaNode;
        struct { BYTE Level; BYTE Associativity; WORD LineSize; DWORD Size; DWORD Type; } Cache;
        ULONGLONG Reserved[2];
    };
} K32_SLPI;

BOOL WINAPI GetLogicalProcessorInformation(K32_SLPI *Buffer, PDWORD ReturnedLength) {
    if (!ReturnedLength) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD need = sizeof(K32_SLPI) * 2;
    if (!Buffer || *ReturnedLength < need) {
        *ReturnedLength = need;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    RtlZeroMemory(Buffer, need);
    /* Entry 0: RelationProcessorCore (0) */
    Buffer[0].ProcessorMask = 1;
    Buffer[0].Relationship  = 0;
    /* Entry 1: RelationProcessorPackage (3) */
    Buffer[1].ProcessorMask = 1;
    Buffer[1].Relationship  = 3;
    *ReturnedLength = need;
    return TRUE;
}

typedef struct _K32_GROUP_AFFINITY {
    ULONG_PTR Mask;
    WORD      Group;
    WORD      Reserved[3];
} K32_GROUP_AFFINITY;

typedef struct _K32_SLPI_EX {
    DWORD Relationship;
    DWORD Size;
    union {
        struct {
            BYTE Flags;
            BYTE EfficiencyClass;
            BYTE Reserved[20];
            WORD GroupCount;
            K32_GROUP_AFFINITY GroupMask[1];
        } Processor;
        struct {
            BYTE Level;
            BYTE Associativity;
            WORD LineSize;
            DWORD CacheSize;
            DWORD Type;
            BYTE Reserved[20];
            K32_GROUP_AFFINITY GroupMask;
        } Cache;
        struct {
            WORD MaximumGroupCount;
            WORD ActiveGroupCount;
            BYTE Reserved[20];
            struct {
                BYTE MaximumProcessorCount;
                BYTE ActiveProcessorCount;
                BYTE Reserved[38];
                ULONG_PTR ActiveProcessorMask;
            } GroupInfo[1];
        } Group;
    };
} K32_SLPI_EX;

BOOL WINAPI GetLogicalProcessorInformationEx(
    DWORD RelationshipType,
    K32_SLPI_EX *Buffer,
    PDWORD ReturnedLength)
{
    if (!ReturnedLength) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD entrySz = (DWORD)((sizeof(K32_SLPI_EX) + 7) & ~7);
    if (!Buffer || *ReturnedLength < entrySz) {
        *ReturnedLength = entrySz;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    RtlZeroMemory(Buffer, entrySz);
    if (RelationshipType == 4 /* RelationGroup */) {
        Buffer->Relationship = 4;
        Buffer->Size = entrySz;
        Buffer->Group.MaximumGroupCount = 1;
        Buffer->Group.ActiveGroupCount  = 1;
        Buffer->Group.GroupInfo[0].MaximumProcessorCount = 1;
        Buffer->Group.GroupInfo[0].ActiveProcessorCount  = 1;
        Buffer->Group.GroupInfo[0].ActiveProcessorMask   = 1;
    } else if (RelationshipType == 2 /* RelationCache */) {
        Buffer->Relationship = 2;
        Buffer->Size = entrySz;
        Buffer->Cache.Level = 1;
        Buffer->Cache.Associativity = 4;
        Buffer->Cache.LineSize = 64;
        Buffer->Cache.CacheSize = 65536;
        Buffer->Cache.Type = 0; /* CacheUnified */
        Buffer->Cache.GroupMask.Mask = 1;
    } else {
        Buffer->Relationship = (RelationshipType == 0xFFFF) ? 0 : RelationshipType;
        Buffer->Size = entrySz;
        Buffer->Processor.GroupCount = 1;
        Buffer->Processor.GroupMask[0].Mask = 1;
    }
    *ReturnedLength = entrySz;
    return TRUE;
}

/* TimeZone Extensions */
typedef struct _K32_DYNAMIC_TIME_ZONE_INFORMATION {
    LONG       Bias;
    WCHAR      StandardName[32];
    SYSTEMTIME StandardDate;
    LONG       StandardBias;
    WCHAR      DaylightName[32];
    SYSTEMTIME DaylightDate;
    LONG       DaylightBias;
    WCHAR      TimeZoneKeyName[128];
    BOOLEAN    DynamicDaylightTimeDisabled;
} K32_DYNAMIC_TIME_ZONE_INFORMATION;

DWORD WINAPI GetDynamicTimeZoneInformation(K32_DYNAMIC_TIME_ZONE_INFORMATION *pTimeZoneInformation) {
    if (!pTimeZoneInformation) return 0xFFFFFFFFUL;
    RtlZeroMemory(pTimeZoneInformation, sizeof(*pTimeZoneInformation));
    k32_wmemcpy_z(pTimeZoneInformation->StandardName, 32, L"UTC");
    k32_wmemcpy_z(pTimeZoneInformation->DaylightName, 32, L"UTC");
    k32_wmemcpy_z(pTimeZoneInformation->TimeZoneKeyName, 128, L"UTC");
    pTimeZoneInformation->DynamicDaylightTimeDisabled = TRUE;
    return 0; /* TIME_ZONE_ID_UNKNOWN */
}

/* SystemTimeToTzSpecificLocalTime / GetTimeZoneInformation compat overrides (consistent UTC) */
DWORD WINAPI K32CompatGetTimeZoneInformation(LPTIME_ZONE_INFORMATION lpTimeZoneInformation) {
    if (!lpTimeZoneInformation) return 0xFFFFFFFFUL;
    RtlZeroMemory(lpTimeZoneInformation, sizeof(*lpTimeZoneInformation));
    k32_wmemcpy_z(lpTimeZoneInformation->StandardName, 32, L"UTC");
    k32_wmemcpy_z(lpTimeZoneInformation->DaylightName, 32, L"UTC");
    return 0; /* TIME_ZONE_ID_UNKNOWN (valid UTC bias=0) */
}

BOOL WINAPI K32CompatSystemTimeToTzSpecificLocalTime(
    const TIME_ZONE_INFORMATION *lpTimeZoneInformation,
    const SYSTEMTIME *lpUniversalTime,
    LPSYSTEMTIME lpLocalTime)
{
    if (!lpUniversalTime || !lpLocalTime) return FALSE;
    FILETIME ft;
    if (!SystemTimeToFileTime(lpUniversalTime, &ft)) return FALSE;
    LONGLONG biasMin = lpTimeZoneInformation ? (LONGLONG)lpTimeZoneInformation->Bias : 0LL;
    ULONGLONG t = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    t = (ULONGLONG)((LONGLONG)t - biasMin * 600000000LL);
    ft.dwLowDateTime  = (DWORD)t;
    ft.dwHighDateTime = (DWORD)(t >> 32);
    return FileTimeToSystemTime(&ft, lpLocalTime);
}

BOOL WINAPI TzSpecificLocalTimeToSystemTime(
    const TIME_ZONE_INFORMATION *lpTimeZoneInformation,
    const SYSTEMTIME *lpLocalTime,
    LPSYSTEMTIME lpUniversalTime)
{
    if (!lpLocalTime || !lpUniversalTime) return FALSE;
    FILETIME ft;
    if (!SystemTimeToFileTime(lpLocalTime, &ft)) return FALSE;
    LONGLONG biasMin = lpTimeZoneInformation ? (LONGLONG)lpTimeZoneInformation->Bias : 0LL;
    ULONGLONG t = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    t = (ULONGLONG)((LONGLONG)t + biasMin * 600000000LL);
    ft.dwLowDateTime  = (DWORD)t;
    ft.dwHighDateTime = (DWORD)(t >> 32);
    return FileTimeToSystemTime(&ft, lpUniversalTime);
}

/* ============================================================================
 * 4. 1088-Slot TLS Expansion + FLS (128 Slots) + Real ARM64 Fibers
 * ============================================================================ */

#define K32_TLS_BASE_SLOTS  64
#define K32_TLS_EXP_SLOTS   1024
#define K32_TLS_TOTAL_SLOTS (K32_TLS_BASE_SLOTS + K32_TLS_EXP_SLOTS)
#define K32_TLS_MAX_THREADS 256

static volatile LONG g_tls_lock = 0;
static ULONGLONG     g_tls_exp_bitmap[K32_TLS_EXP_SLOTS / 64]; /* 16 * 64 = 1024 bits */

typedef struct _K32_TLS_EXP_THREAD {
    DWORD  Tid;
    PVOID *Slots; /* K32_TLS_EXP_SLOTS pointers */
} K32_TLS_EXP_THREAD;

static K32_TLS_EXP_THREAD g_tls_exp_threads[K32_TLS_MAX_THREADS];

static PVOID *k32_tls_get_thread_exp(DWORD tid, BOOL create) {
    k32_spin_lock(&g_tls_lock);
    int freeSlot = -1;
    for (int i = 0; i < K32_TLS_MAX_THREADS; i++) {
        if (g_tls_exp_threads[i].Tid == tid && g_tls_exp_threads[i].Slots) {
            PVOID *r = g_tls_exp_threads[i].Slots;
            k32_spin_unlock(&g_tls_lock);
            return r;
        }
        if (freeSlot < 0 && g_tls_exp_threads[i].Tid == 0) freeSlot = i;
    }
    if (!create || freeSlot < 0) {
        k32_spin_unlock(&g_tls_lock);
        return NULL;
    }
    PVOID *arr = (PVOID *)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, K32_TLS_EXP_SLOTS * sizeof(PVOID));
    if (arr) {
        g_tls_exp_threads[freeSlot].Tid   = tid;
        g_tls_exp_threads[freeSlot].Slots = arr;
    }
    k32_spin_unlock(&g_tls_lock);
    return arr;
}

DWORD WINAPI K32CompatTlsAlloc(void) {
    /* Try native 0..63 slots in PEB->TlsBitmap first */
    PPEB peb = NtCurrentPeb();
    if (peb && peb->TlsBitmap) {
        RtlAcquirePebLock();
        ULONG idx = RtlFindClearBitsAndSet((PRTL_BITMAP)peb->TlsBitmap, 1, 0);
        if (idx != 0xFFFFFFFFUL) {
            PTEB teb = NtCurrentTeb();
            if (teb) teb->TlsSlots[idx] = NULL;
            RtlReleasePebLock();
            return idx;
        }
        RtlReleasePebLock();
    }

    /* Fall back to 1024 expansion slots (64..1087) */
    k32_spin_lock(&g_tls_lock);
    for (ULONG w = 0; w < (K32_TLS_EXP_SLOTS / 64); w++) {
        if (g_tls_exp_bitmap[w] != ~0ULL) {
            for (ULONG b = 0; b < 64; b++) {
                if (!(g_tls_exp_bitmap[w] & (1ULL << b))) {
                    g_tls_exp_bitmap[w] |= (1ULL << b);
                    ULONG expIdx = w * 64 + b;
                    for (int t = 0; t < K32_TLS_MAX_THREADS; t++) {
                        if (g_tls_exp_threads[t].Slots) g_tls_exp_threads[t].Slots[expIdx] = NULL;
                    }
                    k32_spin_unlock(&g_tls_lock);
                    return K32_TLS_BASE_SLOTS + expIdx;
                }
            }
        }
    }
    k32_spin_unlock(&g_tls_lock);
    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return 0xFFFFFFFFUL; /* TLS_OUT_OF_INDEXES */
}

LPVOID WINAPI K32CompatTlsGetValue(DWORD dwTlsIndex) {
    PTEB teb = NtCurrentTeb();
    if (dwTlsIndex < K32_TLS_BASE_SLOTS) {
        if (teb) {
            teb->LastErrorValue = 0;
            return teb->TlsSlots[dwTlsIndex];
        }
        return NULL;
    }
    if (dwTlsIndex >= K32_TLS_TOTAL_SLOTS) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    if (teb) teb->LastErrorValue = 0;
    PVOID *exp = k32_tls_get_thread_exp(GetCurrentThreadId(), FALSE);
    return exp ? exp[dwTlsIndex - K32_TLS_BASE_SLOTS] : NULL;
}

BOOL WINAPI K32CompatTlsSetValue(DWORD dwTlsIndex, LPVOID lpTlsValue) {
    if (dwTlsIndex < K32_TLS_BASE_SLOTS) {
        PTEB teb = NtCurrentTeb();
        if (!teb) return FALSE;
        teb->TlsSlots[dwTlsIndex] = lpTlsValue;
        return TRUE;
    }
    if (dwTlsIndex >= K32_TLS_TOTAL_SLOTS) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    PVOID *exp = k32_tls_get_thread_exp(GetCurrentThreadId(), TRUE);
    if (!exp) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    exp[dwTlsIndex - K32_TLS_BASE_SLOTS] = lpTlsValue;
    return TRUE;
}

BOOL WINAPI K32CompatTlsFree(DWORD dwTlsIndex) {
    if (dwTlsIndex < K32_TLS_BASE_SLOTS) {
        PPEB peb = NtCurrentPeb();
        if (!peb || !peb->TlsBitmap) return FALSE;
        RtlAcquirePebLock();
        PRTL_BITMAP bm = (PRTL_BITMAP)peb->TlsBitmap;
        BOOL ok = RtlAreBitsSet(bm, dwTlsIndex, 1);
        if (ok) {
            NtSetInformationThread(NtCurrentThread(), ThreadZeroTlsCell, &dwTlsIndex, sizeof(dwTlsIndex));
            RtlClearBits(bm, dwTlsIndex, 1);
        }
        RtlReleasePebLock();
        if (!ok) SetLastError(ERROR_INVALID_PARAMETER);
        return ok;
    }
    if (dwTlsIndex >= K32_TLS_TOTAL_SLOTS) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ULONG expIdx = dwTlsIndex - K32_TLS_BASE_SLOTS;
    k32_spin_lock(&g_tls_lock);
    BOOL ok = (g_tls_exp_bitmap[expIdx / 64] & (1ULL << (expIdx & 63))) != 0;
    if (ok) {
        g_tls_exp_bitmap[expIdx / 64] &= ~(1ULL << (expIdx & 63));
        for (int t = 0; t < K32_TLS_MAX_THREADS; t++) {
            if (g_tls_exp_threads[t].Slots) g_tls_exp_threads[t].Slots[expIdx] = NULL;
        }
    }
    k32_spin_unlock(&g_tls_lock);
    if (!ok) SetLastError(ERROR_INVALID_PARAMETER);
    return ok;
}

/* --- ARM64 Fibers & FLS (128 slots) --- */
#define K32_FLS_MAX_SLOTS 128

typedef VOID (WINAPI *K32_PFLS_CALLBACK_FUNCTION)(PVOID lpFlsData);
typedef VOID (WINAPI *K32_LPFIBER_START_ROUTINE)(LPVOID lpFiberParameter);

typedef struct _K32_FIBER_CTX {
    ULONGLONG X19, X20;
    ULONGLONG X21, X22;
    ULONGLONG X23, X24;
    ULONGLONG X25, X26;
    ULONGLONG X27, X28;
    ULONGLONG Fp,  Lr;
    ULONGLONG Sp,  Reserved;
    ULONGLONG D8,  D9;
    ULONGLONG D10, D11;
    ULONGLONG D12, D13;
    ULONGLONG D14, D15;
} K32_FIBER_CTX;

extern VOID K32FiberSwitchContext(K32_FIBER_CTX *oldCtx, K32_FIBER_CTX *newCtx);
extern VOID K32FiberTrampoline(VOID);

typedef struct _K32_FIBER {
    K32_FIBER_CTX Ctx;
    LPVOID        Parameter;
    PVOID         StackAlloc;
    SIZE_T        StackSize;
    PVOID         StackBase;
    PVOID         StackLimit;
    BOOL          IsThreadNative;
    PVOID         FlsSlots[K32_FLS_MAX_SLOTS];
} K32_FIBER;

typedef struct _K32_THREAD_FIBER_SLOT {
    DWORD      Tid;
    K32_FIBER *CurrentFiber;
    PVOID     *DefaultFls;
} K32_THREAD_FIBER_SLOT;

static volatile LONG              g_fls_lock = 0;
static ULONGLONG                  g_fls_bitmap[K32_FLS_MAX_SLOTS / 64];
static K32_PFLS_CALLBACK_FUNCTION g_fls_callbacks[K32_FLS_MAX_SLOTS];
static K32_THREAD_FIBER_SLOT      g_thread_fibers[K32_TLS_MAX_THREADS];

static K32_THREAD_FIBER_SLOT *k32_get_thread_fiber_slot(DWORD tid, BOOL create) {
    k32_spin_lock(&g_fls_lock);
    int freeIdx = -1;
    for (int i = 0; i < K32_TLS_MAX_THREADS; i++) {
        if (g_thread_fibers[i].Tid == tid) {
            k32_spin_unlock(&g_fls_lock);
            return &g_thread_fibers[i];
        }
        if (freeIdx < 0 && g_thread_fibers[i].Tid == 0) freeIdx = i;
    }
    if (!create || freeIdx < 0) {
        k32_spin_unlock(&g_fls_lock);
        return NULL;
    }
    g_thread_fibers[freeIdx].Tid = tid;
    g_thread_fibers[freeIdx].CurrentFiber = NULL;
    g_thread_fibers[freeIdx].DefaultFls = NULL;
    k32_spin_unlock(&g_fls_lock);
    return &g_thread_fibers[freeIdx];
}

DWORD WINAPI FlsAlloc(K32_PFLS_CALLBACK_FUNCTION lpCallback) {
    k32_spin_lock(&g_fls_lock);
    for (DWORD w = 0; w < (K32_FLS_MAX_SLOTS / 64); w++) {
        if (g_fls_bitmap[w] != ~0ULL) {
            for (DWORD b = 0; b < 64; b++) {
                if (!(g_fls_bitmap[w] & (1ULL << b))) {
                    DWORD idx = w * 64 + b;
                    g_fls_bitmap[w] |= (1ULL << b);
                    g_fls_callbacks[idx] = lpCallback;
                    k32_spin_unlock(&g_fls_lock);
                    return idx;
                }
            }
        }
    }
    k32_spin_unlock(&g_fls_lock);
    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return 0xFFFFFFFFUL; /* FLS_OUT_OF_INDEXES */
}

PVOID WINAPI FlsGetValue(DWORD dwFlsIndex) {
    if (dwFlsIndex >= K32_FLS_MAX_SLOTS) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    SetLastError(0);
    K32_THREAD_FIBER_SLOT *s = k32_get_thread_fiber_slot(GetCurrentThreadId(), FALSE);
    if (!s) return NULL;
    if (s->CurrentFiber) return s->CurrentFiber->FlsSlots[dwFlsIndex];
    return s->DefaultFls ? s->DefaultFls[dwFlsIndex] : NULL;
}

BOOL WINAPI FlsSetValue(DWORD dwFlsIndex, PVOID lpFlsData) {
    if (dwFlsIndex >= K32_FLS_MAX_SLOTS) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    K32_THREAD_FIBER_SLOT *s = k32_get_thread_fiber_slot(GetCurrentThreadId(), TRUE);
    if (!s) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (s->CurrentFiber) {
        s->CurrentFiber->FlsSlots[dwFlsIndex] = lpFlsData;
        return TRUE;
    }
    if (!s->DefaultFls) {
        PVOID *arr = (PVOID *)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, K32_FLS_MAX_SLOTS * sizeof(PVOID));
        if (!arr) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        s->DefaultFls = arr;
    }
    s->DefaultFls[dwFlsIndex] = lpFlsData;
    return TRUE;
}

BOOL WINAPI FlsFree(DWORD dwFlsIndex) {
    if (dwFlsIndex >= K32_FLS_MAX_SLOTS) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    K32_PFLS_CALLBACK_FUNCTION cb = NULL;
    PVOID curVal = FlsGetValue(dwFlsIndex);
    k32_spin_lock(&g_fls_lock);
    BOOL ok = (g_fls_bitmap[dwFlsIndex / 64] & (1ULL << (dwFlsIndex & 63))) != 0;
    if (ok) {
        cb = g_fls_callbacks[dwFlsIndex];
        g_fls_callbacks[dwFlsIndex] = NULL;
        g_fls_bitmap[dwFlsIndex / 64] &= ~(1ULL << (dwFlsIndex & 63));
        for (int i = 0; i < K32_TLS_MAX_THREADS; i++) {
            if (g_thread_fibers[i].DefaultFls) g_thread_fibers[i].DefaultFls[dwFlsIndex] = NULL;
            if (g_thread_fibers[i].CurrentFiber) g_thread_fibers[i].CurrentFiber->FlsSlots[dwFlsIndex] = NULL;
        }
    }
    k32_spin_unlock(&g_fls_lock);
    if (!ok) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (cb && curVal) cb(curVal);
    return TRUE;
}

LPVOID WINAPI ConvertThreadToFiberEx(LPVOID lpParameter, DWORD dwFlags) {
    (void)dwFlags;
    K32_THREAD_FIBER_SLOT *s = k32_get_thread_fiber_slot(GetCurrentThreadId(), TRUE);
    if (!s) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (s->CurrentFiber) {
        SetLastError(ERROR_ALREADY_EXISTS);
        return NULL;
    }
    K32_FIBER *f = (K32_FIBER *)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, sizeof(K32_FIBER));
    if (!f) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    f->Parameter = lpParameter;
    f->IsThreadNative = TRUE;
    PTEB teb = NtCurrentTeb();
    if (teb) {
        f->StackBase  = teb->NtTib.StackBase;
        f->StackLimit = teb->NtTib.StackLimit;
    }
    if (s->DefaultFls) {
        RtlCopyMemory(f->FlsSlots, s->DefaultFls, sizeof(f->FlsSlots));
    }
    s->CurrentFiber = f;
    return f;
}

LPVOID WINAPI ConvertThreadToFiber(LPVOID lpParameter) {
    return ConvertThreadToFiberEx(lpParameter, 0);
}

BOOL WINAPI ConvertFiberToThread(void) {
    K32_THREAD_FIBER_SLOT *s = k32_get_thread_fiber_slot(GetCurrentThreadId(), FALSE);
    if (!s || !s->CurrentFiber) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    K32_FIBER *f = s->CurrentFiber;
    if (s->DefaultFls) RtlCopyMemory(s->DefaultFls, f->FlsSlots, sizeof(f->FlsSlots));
    s->CurrentFiber = NULL;
    RtlFreeHeap(RtlProcessHeap(), 0, f);
    return TRUE;
}

LPVOID WINAPI CreateFiberEx(
    SIZE_T dwStackCommitSize,
    SIZE_T dwStackReserveSize,
    DWORD dwFlags,
    K32_LPFIBER_START_ROUTINE lpStartAddress,
    LPVOID lpParameter)
{
    (void)dwStackCommitSize; (void)dwFlags;
    if (!lpStartAddress) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    SIZE_T stkSz = dwStackReserveSize ? dwStackReserveSize : (256 * 1024);
    if (stkSz < 65536) stkSz = 65536;
    stkSz = (stkSz + 4095) & ~(SIZE_T)4095;

    PVOID stk = VirtualAlloc(NULL, stkSz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!stk) return NULL;

    K32_FIBER *f = (K32_FIBER *)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, sizeof(K32_FIBER));
    if (!f) { VirtualFree(stk, 0, MEM_RELEASE); return NULL; }

    f->Parameter      = lpParameter;
    f->StackAlloc     = stk;
    f->StackSize      = stkSz;
    f->StackBase      = (PBYTE)stk + stkSz;
    f->StackLimit     = stk;
    f->IsThreadNative = FALSE;

    ULONG_PTR sp = ((ULONG_PTR)f->StackBase - 32) & ~(ULONG_PTR)15;
    f->Ctx.X19 = (ULONGLONG)(ULONG_PTR)lpStartAddress;
    f->Ctx.X20 = (ULONGLONG)(ULONG_PTR)lpParameter;
    f->Ctx.Fp  = 0;
    f->Ctx.Lr  = (ULONGLONG)(ULONG_PTR)K32FiberTrampoline;
    f->Ctx.Sp  = (ULONGLONG)sp;
    return f;
}

LPVOID WINAPI CreateFiber(
    SIZE_T dwStackSize,
    K32_LPFIBER_START_ROUTINE lpStartAddress,
    LPVOID lpParameter)
{
    return CreateFiberEx(dwStackSize, dwStackSize, 0, lpStartAddress, lpParameter);
}

VOID WINAPI SwitchToFiber(LPVOID lpFiber) {
    K32_FIBER *dst = (K32_FIBER *)lpFiber;
    if (!dst) return;
    K32_THREAD_FIBER_SLOT *s = k32_get_thread_fiber_slot(GetCurrentThreadId(), FALSE);
    if (!s || !s->CurrentFiber || s->CurrentFiber == dst) return;
    K32_FIBER *src = s->CurrentFiber;
    PTEB teb = NtCurrentTeb();
    if (teb) {
        src->StackBase  = teb->NtTib.StackBase;
        src->StackLimit = teb->NtTib.StackLimit;
        teb->NtTib.StackBase  = dst->StackBase;
        teb->NtTib.StackLimit = dst->StackLimit;
    }
    s->CurrentFiber = dst;
    K32FiberSwitchContext(&src->Ctx, &dst->Ctx);
}

VOID WINAPI DeleteFiber(LPVOID lpFiber) {
    K32_FIBER *f = (K32_FIBER *)lpFiber;
    if (!f) return;
    /* Invoke FLS callbacks for non-null slots */
    for (DWORD i = 0; i < K32_FLS_MAX_SLOTS; i++) {
        if (f->FlsSlots[i] && g_fls_callbacks[i]) {
            g_fls_callbacks[i](f->FlsSlots[i]);
        }
    }
    K32_THREAD_FIBER_SLOT *s = k32_get_thread_fiber_slot(GetCurrentThreadId(), FALSE);
    BOOL isCurrent = (s && s->CurrentFiber == f);
    if (isCurrent) s->CurrentFiber = NULL;
    if (f->StackAlloc) VirtualFree(f->StackAlloc, 0, MEM_RELEASE);
    RtlFreeHeap(RtlProcessHeap(), 0, f);
    if (isCurrent) ExitThread(0);
}

BOOL WINAPI IsThreadAFiber(void) {
    K32_THREAD_FIBER_SLOT *s = k32_get_thread_fiber_slot(GetCurrentThreadId(), FALSE);
    return (s && s->CurrentFiber != NULL) ? TRUE : FALSE;
}

PVOID WINAPI GetCurrentFiber(void) {
    K32_THREAD_FIBER_SLOT *s = k32_get_thread_fiber_slot(GetCurrentThreadId(), FALSE);
    return s ? (PVOID)s->CurrentFiber : NULL;
}

PVOID WINAPI GetFiberData(void) {
    K32_THREAD_FIBER_SLOT *s = k32_get_thread_fiber_slot(GetCurrentThreadId(), FALSE);
    return (s && s->CurrentFiber) ? s->CurrentFiber->Parameter : NULL;
}

/* ============================================================================
 * 5. Memory, Modules, Pointers, SList, Processes, Threads & Toolhelp
 * ============================================================================ */

LPVOID WINAPI VirtualAllocEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect) {
    if (hProcess == GetCurrentProcess() || hProcess == NtCurrentProcess()) {
        return VirtualAlloc(lpAddress, dwSize, flAllocationType, flProtect);
    }
    PVOID base = lpAddress;
    SIZE_T sz = dwSize;
    NTSTATUS st = NtAllocateVirtualMemoryEx(hProcess, &base, &sz, flAllocationType, flProtect, 0);
    if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return NULL; }
    return base;
}

BOOL WINAPI VirtualFreeEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType) {
    if (hProcess == GetCurrentProcess() || hProcess == NtCurrentProcess()) {
        return VirtualFree(lpAddress, dwSize, dwFreeType);
    }
    if ((dwFreeType & MEM_DECOMMIT) && dwSize > 0xFFFF0000ULL) {
        ULONG_PTR cur = (ULONG_PTR)lpAddress;
        SIZE_T rem = dwSize;
        while (rem > 0) {
            PVOID base = (PVOID)cur;
            ULONG chunk = (rem > 0x80000000ULL) ? 0x80000000UL : (ULONG)rem;
            ULONG reg = chunk;
            NTSTATUS st = NtFreeVirtualMemory(hProcess, &base, &reg, dwFreeType);
            if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return FALSE; }
            cur += chunk;
            rem -= chunk;
        }
        return TRUE;
    }
    PVOID base = lpAddress;
    ULONG sz = (ULONG)dwSize;
    NTSTATUS st = NtFreeVirtualMemory(hProcess, &base, &sz, dwFreeType);
    if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return FALSE; }
    return TRUE;
}

/* VirtualProtectEx is already provided by NT-782 GMEM.C */

typedef struct _K32_MEM_ADDRESS_REQUIREMENTS {
    PVOID LowestStartingAddress;
    PVOID HighestEndingAddress;
    SIZE_T Alignment;
} K32_MEM_ADDRESS_REQUIREMENTS;

typedef struct _K32_MEM_EXTENDED_PARAMETER {
    ULONGLONG Type_Reserved;
    union {
        ULONGLONG ULong64;
        PVOID     Pointer;
        SIZE_T    Size;
        HANDLE    Handle;
        ULONG     ULong;
    } u;
} K32_MEM_EXTENDED_PARAMETER;

LPVOID WINAPI VirtualAlloc2(
    HANDLE Process,
    PVOID BaseAddress,
    SIZE_T Size,
    ULONG AllocationType,
    ULONG PageProtection,
    PVOID ExtendedParameters,
    ULONG ParameterCount)
{
    ULONG_PTR align = 0;
    if (ExtendedParameters && ParameterCount > 0) {
        const K32_MEM_EXTENDED_PARAMETER *params = (const K32_MEM_EXTENDED_PARAMETER *)ExtendedParameters;
        for (ULONG i = 0; i < ParameterCount; i++) {
            if ((params[i].Type_Reserved & 0xFFULL) == 1ULL /* MemExtendedParameterAddressRequirements */ &&
                params[i].u.Pointer != NULL) {
                const K32_MEM_ADDRESS_REQUIREMENTS *req = (const K32_MEM_ADDRESS_REQUIREMENTS *)params[i].u.Pointer;
                align = (ULONG_PTR)req->Alignment;
            }
        }
    }
    /* Strip MEM_RESERVE_PLACEHOLDER (0x40000) / MEM_REPLACE_PLACEHOLDER (0x4000) if passed */
    ULONG flags = AllocationType & ~(0x00040000UL | 0x00004000UL);
    if (flags == 0) flags = MEM_RESERVE | MEM_COMMIT;
    PVOID base = BaseAddress;
    SIZE_T sz = Size;
    NTSTATUS st = NtAllocateVirtualMemoryEx(
        Process ? Process : NtCurrentProcess(), &base, &sz, flags, PageProtection, align);
    if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return NULL; }
    return base;
}

DWORD WINAPI DiscardVirtualMemory(PVOID VirtualAddress, SIZE_T Size) {
    (void)VirtualAddress; (void)Size;
    return ERROR_SUCCESS;
}

BOOL WINAPI PrefetchVirtualMemory(HANDLE hProcess, ULONG_PTR NumberOfEntries, PVOID VirtualAddresses, ULONG Flags) {
    (void)hProcess; (void)NumberOfEntries; (void)VirtualAddresses; (void)Flags;
    return TRUE;
}

BOOL WINAPI HeapSetInformation(HANDLE HeapHandle, DWORD HeapInformationClass, PVOID HeapInformation, SIZE_T HeapInformationLength) {
    (void)HeapHandle; (void)HeapInformationClass; (void)HeapInformation; (void)HeapInformationLength;
    return TRUE;
}

BOOL WINAPI HeapQueryInformation(HANDLE HeapHandle, DWORD HeapInformationClass, PVOID HeapInformation, SIZE_T HeapInformationLength, PSIZE_T ReturnLength) {
    (void)HeapHandle; (void)HeapInformationClass;
    if (HeapInformation && HeapInformationLength >= sizeof(ULONG)) *(ULONG *)HeapInformation = 0;
    if (ReturnLength) *ReturnLength = sizeof(ULONG);
    return TRUE;
}

/* GetProcessHeaps is already provided by NT-782 LMEM.C */

BOOL WINAPI GetModuleHandleExW(DWORD dwFlags, LPCWSTR lpModuleName, HMODULE *phModule) {
    if (!phModule) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *phModule = NULL;
    if (dwFlags & 0x00000004UL /* GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS */) {
        PVOID base = NULL;
        PVOID pc = (PVOID)lpModuleName;
        PPEB peb = NtCurrentPeb();
        if (peb && peb->Ldr) {
            PLIST_ENTRY head = &peb->Ldr->InLoadOrderModuleList;
            for (PLIST_ENTRY cur = head->Flink; cur && cur != head; cur = cur->Flink) {
                PLDR_DATA_TABLE_ENTRY ent = CONTAINING_RECORD(cur, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
                ULONG_PTR lo = (ULONG_PTR)ent->DllBase;
                ULONG_PTR hi = lo + (ULONG_PTR)ent->SizeOfImage;
                if ((ULONG_PTR)pc >= lo && (ULONG_PTR)pc < hi) {
                    base = ent->DllBase;
                    break;
                }
            }
        }
        if (!base) { SetLastError(ERROR_MOD_NOT_FOUND); return FALSE; }
        *phModule = (HMODULE)base;
        return TRUE;
    }
    HMODULE hm = GetModuleHandleW(lpModuleName);
    if (!hm) {
        if (!(dwFlags & 0x00000002UL /* UNCHANGED_REFCOUNT */) && lpModuleName) {
            hm = LoadLibraryW(lpModuleName);
        }
    }
    if (!hm) { SetLastError(ERROR_MOD_NOT_FOUND); return FALSE; }
    *phModule = hm;
    return TRUE;
}

BOOL WINAPI GetModuleHandleExA(DWORD dwFlags, LPCSTR lpModuleName, HMODULE *phModule) {
    if ((dwFlags & 0x00000004UL) || !lpModuleName) {
        return GetModuleHandleExW(dwFlags, (LPCWSTR)lpModuleName, phModule);
    }
    WCHAR wname[260];
    MultiByteToWideChar(CP_ACP, 0, lpModuleName, -1, wname, 260);
    return GetModuleHandleExW(dwFlags, wname, phModule);
}

PVOID WINAPI AddDllDirectory(PCWSTR NewDirectory) { (void)NewDirectory; return (PVOID)1; }
BOOL  WINAPI RemoveDllDirectory(PVOID Cookie) { (void)Cookie; return TRUE; }
BOOL  WINAPI SetDefaultDllDirectories(DWORD DirectoryFlags) { (void)DirectoryFlags; return TRUE; }
BOOL  WINAPI SetDllDirectoryW(LPCWSTR lpPathName) { (void)lpPathName; return TRUE; }
BOOL  WINAPI SetDllDirectoryA(LPCSTR lpPathName) { (void)lpPathName; return TRUE; }

#define K32_PTR_COOKIE ((ULONG_PTR)0x5A3C96E1A5C3691EULL)
PVOID WINAPI EncodePointer(PVOID Ptr) { return (PVOID)((ULONG_PTR)Ptr ^ K32_PTR_COOKIE); }
PVOID WINAPI DecodePointer(PVOID Ptr) { return (PVOID)((ULONG_PTR)Ptr ^ K32_PTR_COOKIE); }
PVOID WINAPI EncodeSystemPointer(PVOID Ptr) { return EncodePointer(Ptr); }
PVOID WINAPI DecodeSystemPointer(PVOID Ptr) { return DecodePointer(Ptr); }

BOOL WINAPI IsDebuggerPresent(void) { return FALSE; }
BOOL WINAPI CheckRemoteDebuggerPresent(HANDLE hProcess, PBOOL pbDebuggerPresent) {
    (void)hProcess;
    if (!pbDebuggerPresent) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *pbDebuggerPresent = FALSE;
    return TRUE;
}

BOOL WINAPI IsWow64Process(HANDLE hProcess, PBOOL Wow64Process) {
    (void)hProcess;
    if (!Wow64Process) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *Wow64Process = FALSE;
    return TRUE;
}

/* SList (lock-protected 64-bit safe singly-linked stack for Chromium/UCRT) */
typedef struct _K32_SLIST_ENTRY { struct _K32_SLIST_ENTRY *Next; } K32_SLIST_ENTRY, *PK32_SLIST_ENTRY;
typedef struct _K32_SLIST_HEADER { PK32_SLIST_ENTRY Next; ULONGLONG DepthSeq; } K32_SLIST_HEADER, *PK32_SLIST_HEADER;
static volatile LONG g_slist_lock = 0;

VOID WINAPI InitializeSListHead(PK32_SLIST_HEADER ListHead) {
    if (ListHead) { ListHead->Next = NULL; ListHead->DepthSeq = 0; }
}

PK32_SLIST_ENTRY WINAPI InterlockedPushEntrySList(PK32_SLIST_HEADER ListHead, PK32_SLIST_ENTRY ListEntry) {
    if (!ListHead || !ListEntry) return NULL;
    k32_spin_lock(&g_slist_lock);
    PK32_SLIST_ENTRY prev = ListHead->Next;
    ListEntry->Next = prev;
    ListHead->Next = ListEntry;
    ListHead->DepthSeq++;
    k32_spin_unlock(&g_slist_lock);
    return prev;
}

PK32_SLIST_ENTRY WINAPI InterlockedPopEntrySList(PK32_SLIST_HEADER ListHead) {
    if (!ListHead) return NULL;
    k32_spin_lock(&g_slist_lock);
    PK32_SLIST_ENTRY head = ListHead->Next;
    if (head) {
        ListHead->Next = head->Next;
        if (ListHead->DepthSeq > 0) ListHead->DepthSeq--;
    }
    k32_spin_unlock(&g_slist_lock);
    return head;
}

PK32_SLIST_ENTRY WINAPI InterlockedFlushSList(PK32_SLIST_HEADER ListHead) {
    if (!ListHead) return NULL;
    k32_spin_lock(&g_slist_lock);
    PK32_SLIST_ENTRY head = ListHead->Next;
    ListHead->Next = NULL;
    ListHead->DepthSeq = 0;
    k32_spin_unlock(&g_slist_lock);
    return head;
}

USHORT WINAPI QueryDepthSList(PK32_SLIST_HEADER ListHead) {
    return ListHead ? (USHORT)(ListHead->DepthSeq & 0xFFFF) : 0;
}

/* Thread & Process Queries */
/* Win98/NT4+ allows lpThreadId == NULL and STACK_SIZE_PARAM_IS_A_RESERVATION (0x10000);
 * NT 3.5 THREAD.C:295 unconditionally writes *lpThreadId without checking NULL! */
HANDLE WINAPI K32CompatCreateRemoteThread(
    HANDLE hProcess,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    SIZE_T dwStackSize,
    LPTHREAD_START_ROUTINE lpStartAddress,
    LPVOID lpParameter,
    DWORD dwCreationFlags,
    LPDWORD lpThreadId)
{
    DWORD localTid = 0;
    DWORD flags = dwCreationFlags & ~0x00010000UL;
    return CreateRemoteThread(
        hProcess, lpThreadAttributes, dwStackSize,
        lpStartAddress, lpParameter, flags,
        lpThreadId ? lpThreadId : &localTid);
}

HANDLE WINAPI K32CompatCreateThread(
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    SIZE_T dwStackSize,
    LPTHREAD_START_ROUTINE lpStartAddress,
    LPVOID lpParameter,
    DWORD dwCreationFlags,
    LPDWORD lpThreadId)
{
    return K32CompatCreateRemoteThread(
        NtCurrentProcess(), lpThreadAttributes, dwStackSize,
        lpStartAddress, lpParameter, dwCreationFlags, lpThreadId);
}

HANDLE WINAPI OpenThread(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwThreadId) {
    OBJECT_ATTRIBUTES oa;
    CLIENT_ID cid;
    InitializeObjectAttributes(&oa, NULL, bInheritHandle ? OBJ_INHERIT : 0, NULL, NULL);
    cid.UniqueProcess = NULL;
    cid.UniqueThread  = (HANDLE)(ULONG_PTR)dwThreadId;
    HANDLE hThread = NULL;
    NTSTATUS st = NtOpenThread(&hThread, dwDesiredAccess, &oa, &cid);
    if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return NULL; }
    return hThread;
}

DWORD WINAPI GetThreadId(HANDLE Thread) {
    if (Thread == GetCurrentThread()) return GetCurrentThreadId();
    THREAD_BASIC_INFORMATION tbi;
    RtlZeroMemory(&tbi, sizeof(tbi));
    NTSTATUS st = NtQueryInformationThread(Thread, ThreadBasicInformation, &tbi, sizeof(tbi), NULL);
    if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return 0; }
    return (DWORD)(ULONG_PTR)tbi.ClientId.UniqueThread;
}

DWORD WINAPI GetProcessId(HANDLE Process) {
    if (Process == GetCurrentProcess()) return GetCurrentProcessId();
    PROCESS_BASIC_INFORMATION pbi;
    RtlZeroMemory(&pbi, sizeof(pbi));
    NTSTATUS st = NtQueryInformationProcess(Process, ProcessBasicInformation, &pbi, sizeof(pbi), NULL);
    if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return 0; }
    return (DWORD)pbi.UniqueProcessId;
}

DWORD WINAPI GetProcessIdOfThread(HANDLE Thread) {
    THREAD_BASIC_INFORMATION tbi;
    RtlZeroMemory(&tbi, sizeof(tbi));
    NTSTATUS st = NtQueryInformationThread(Thread, ThreadBasicInformation, &tbi, sizeof(tbi), NULL);
    if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return 0; }
    return (DWORD)(ULONG_PTR)tbi.ClientId.UniqueProcess;
}

LONG WINAPI SetThreadDescription(HANDLE hThread, PCWSTR lpThreadDescription) {
    (void)hThread; (void)lpThreadDescription;
    return 0; /* S_OK */
}

LONG WINAPI GetThreadDescription(HANDLE hThread, PWSTR *ppszThreadDescription) {
    (void)hThread;
    if (ppszThreadDescription) {
        PWSTR s = (PWSTR)LocalAlloc(LMEM_ZEROINIT, sizeof(WCHAR));
        *ppszThreadDescription = s;
    }
    return 0; /* S_OK */
}

VOID WINAPI GetCurrentThreadStackLimits(PULONG_PTR LowLimit, PULONG_PTR HighLimit) {
    PTEB teb = NtCurrentTeb();
    if (LowLimit)  *LowLimit  = teb ? (ULONG_PTR)teb->NtTib.StackLimit : 0;
    if (HighLimit) *HighLimit = teb ? (ULONG_PTR)teb->NtTib.StackBase  : 0;
}

BOOL WINAPI SetThreadStackGuarantee(PULONG StackSizeInBytes) {
    if (!StackSizeInBytes) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *StackSizeInBytes = 0;
    return TRUE;
}

BOOL WINAPI GetThreadGroupAffinity(HANDLE hThread, K32_GROUP_AFFINITY *GroupAffinity) {
    (void)hThread;
    if (!GroupAffinity) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    RtlZeroMemory(GroupAffinity, sizeof(*GroupAffinity));
    GroupAffinity->Mask  = 1;
    GroupAffinity->Group = 0;
    return TRUE;
}

BOOL WINAPI SetThreadGroupAffinity(HANDLE hThread, const K32_GROUP_AFFINITY *GroupAffinity, K32_GROUP_AFFINITY *PreviousGroupAffinity) {
    (void)hThread; (void)GroupAffinity;
    if (PreviousGroupAffinity) GetThreadGroupAffinity(hThread, PreviousGroupAffinity);
    return TRUE;
}

BOOL WINAPI GetThreadPriorityBoost(HANDLE hThread, PBOOL pDisablePriorityBoost) {
    (void)hThread;
    if (pDisablePriorityBoost) *pDisablePriorityBoost = FALSE;
    return TRUE;
}

BOOL WINAPI SetThreadPriorityBoost(HANDLE hThread, BOOL bDisablePriorityBoost) {
    (void)hThread; (void)bDisablePriorityBoost;
    return TRUE;
}

BOOL WINAPI SetThreadInformation(HANDLE hThread, DWORD ThreadInformationClass, LPVOID ThreadInformation, DWORD ThreadInformationSize) {
    (void)hThread; (void)ThreadInformationClass; (void)ThreadInformation; (void)ThreadInformationSize;
    return TRUE;
}

BOOL WINAPI GetThreadInformation(HANDLE hThread, DWORD ThreadInformationClass, LPVOID ThreadInformation, DWORD ThreadInformationSize) {
    (void)hThread; (void)ThreadInformationClass;
    if (ThreadInformation && ThreadInformationSize) RtlZeroMemory(ThreadInformation, ThreadInformationSize);
    return TRUE;
}

BOOL WINAPI SetProcessInformation(HANDLE hProcess, DWORD ProcessInformationClass, LPVOID ProcessInformation, DWORD ProcessInformationSize) {
    (void)hProcess; (void)ProcessInformationClass; (void)ProcessInformation; (void)ProcessInformationSize;
    return TRUE;
}

BOOL WINAPI GetProcessInformation(HANDLE hProcess, DWORD ProcessInformationClass, LPVOID ProcessInformation, DWORD ProcessInformationSize) {
    (void)hProcess; (void)ProcessInformationClass;
    if (ProcessInformation && ProcessInformationSize) RtlZeroMemory(ProcessInformation, ProcessInformationSize);
    return TRUE;
}

BOOL WINAPI GetProcessMitigationPolicy(HANDLE hProcess, DWORD MitigationPolicy, PVOID lpBuffer, SIZE_T dwLength) {
    (void)hProcess; (void)MitigationPolicy;
    if (lpBuffer && dwLength) RtlZeroMemory(lpBuffer, dwLength);
    return TRUE;
}

BOOL WINAPI SetProcessMitigationPolicy(DWORD MitigationPolicy, PVOID lpBuffer, SIZE_T dwLength) {
    (void)MitigationPolicy; (void)lpBuffer; (void)dwLength;
    return TRUE;
}

BOOL WINAPI GetProcessHandleCount(HANDLE hProcess, PDWORD pdwHandleCount) {
    (void)hProcess;
    if (!pdwHandleCount) return FALSE;
    *pdwHandleCount = 32;
    return TRUE;
}

BOOL WINAPI QueryFullProcessImageNameW(HANDLE hProcess, DWORD dwFlags, LPWSTR lpExeName, PDWORD lpdwSize) {
    (void)hProcess; (void)dwFlags;
    if (!lpExeName || !lpdwSize || *lpdwSize == 0) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD n = GetModuleFileNameW(NULL, lpExeName, *lpdwSize);
    if (n == 0) return FALSE;
    *lpdwSize = n;
    return TRUE;
}

BOOL WINAPI QueryFullProcessImageNameA(HANDLE hProcess, DWORD dwFlags, LPSTR lpExeName, PDWORD lpdwSize) {
    (void)hProcess; (void)dwFlags;
    if (!lpExeName || !lpdwSize || *lpdwSize == 0) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD n = GetModuleFileNameA(NULL, lpExeName, *lpdwSize);
    if (n == 0) return FALSE;
    *lpdwSize = n;
    return TRUE;
}

/* Toolhelp32 Snapshot (returns current process cleanly for Chromium process_iterator_win.cc) */
typedef struct _K32_PROCESSENTRY32W {
    DWORD     dwSize;
    DWORD     cntUsage;
    DWORD     th32ProcessID;
    ULONG_PTR th32DefaultHeapID;
    DWORD     th32ModuleID;
    DWORD     cntThreads;
    DWORD     th32ParentProcessID;
    LONG      pcPriClassBase;
    DWORD     dwFlags;
    WCHAR     szExeFile[MAX_PATH];
} K32_PROCESSENTRY32W;

HANDLE WINAPI CreateToolhelp32Snapshot(DWORD dwFlags, DWORD th32ProcessID) {
    (void)dwFlags;
    (void)th32ProcessID;
    /* Return a real kernel Event handle so CloseHandle() / ScopedHandleVerifier succeeds cleanly. */
    HANDLE h = CreateEventW(NULL, TRUE, FALSE, NULL);
    return h ? h : INVALID_HANDLE_VALUE;
}

BOOL WINAPI Process32FirstW(HANDLE hSnapshot, K32_PROCESSENTRY32W *lppe) {
    if (!hSnapshot || hSnapshot == INVALID_HANDLE_VALUE || !lppe || lppe->dwSize < sizeof(K32_PROCESSENTRY32W)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    RtlZeroMemory(lppe, lppe->dwSize);
    lppe->dwSize        = sizeof(K32_PROCESSENTRY32W);
    lppe->th32ProcessID = GetCurrentProcessId();
    lppe->cntThreads    = 1;
    lppe->pcPriClassBase = 8;
    GetModuleFileNameW(NULL, lppe->szExeFile, MAX_PATH);
    /* Strip directory prefix to match Toolhelp32 szExeFile convention */
    WCHAR *last = lppe->szExeFile;
    for (WCHAR *p = lppe->szExeFile; *p; p++) {
        if (*p == L'\\' || *p == L'/') last = p + 1;
    }
    if (last != lppe->szExeFile) {
        size_t len = k32_wcslen(last);
        RtlMoveMemory(lppe->szExeFile, last, (len + 1) * sizeof(WCHAR));
    }
    return TRUE;
}

BOOL WINAPI Process32NextW(HANDLE hSnapshot, K32_PROCESSENTRY32W *lppe) {
    (void)hSnapshot; (void)lppe;
    SetLastError(ERROR_NO_MORE_FILES);
    return FALSE;
}

/* K32* PSAPI APIs (imported directly from KERNEL32 by Chromium on Win7+) */
typedef struct _K32_MODULEINFO {
    LPVOID lpBaseOfDll;
    DWORD  SizeOfImage;
    LPVOID EntryPoint;
} K32_MODULEINFO;

typedef struct _K32_PROCESS_MEMORY_COUNTERS {
    DWORD  cb;
    DWORD  PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivateUsage;
} K32_PROCESS_MEMORY_COUNTERS;

typedef struct _K32_PERFORMANCE_INFORMATION {
    DWORD  cb;
    SIZE_T CommitTotal;
    SIZE_T CommitLimit;
    SIZE_T CommitPeak;
    SIZE_T PhysicalTotal;
    SIZE_T PhysicalAvailable;
    SIZE_T SystemCache;
    SIZE_T KernelTotal;
    SIZE_T KernelPaged;
    SIZE_T KernelNonpaged;
    SIZE_T PageSize;
    DWORD  HandleCount;
    DWORD  ProcessCount;
    DWORD  ThreadCount;
} K32_PERFORMANCE_INFORMATION;

BOOL WINAPI K32EnumProcessModules(HANDLE hProcess, HMODULE *lphModule, DWORD cb, LPDWORD lpcbNeeded) {
    (void)hProcess;
    if (!lpcbNeeded) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    PPEB peb = NtCurrentPeb();
    DWORD count = 0;
    DWORD maxOut = (lphModule && cb >= sizeof(HMODULE)) ? (cb / sizeof(HMODULE)) : 0;
    if (peb && peb->Ldr) {
        PLIST_ENTRY head = &peb->Ldr->InLoadOrderModuleList;
        for (PLIST_ENTRY cur = head->Flink; cur && cur != head; cur = cur->Flink) {
            PLDR_DATA_TABLE_ENTRY ent = CONTAINING_RECORD(cur, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
            if (count < maxOut) lphModule[count] = (HMODULE)ent->DllBase;
            count++;
        }
    }
    *lpcbNeeded = count * sizeof(HMODULE);
    return TRUE;
}

DWORD WINAPI K32GetModuleFileNameExW(HANDLE hProcess, HMODULE hModule, LPWSTR lpFilename, DWORD nSize) {
    (void)hProcess;
    return GetModuleFileNameW(hModule, lpFilename, nSize);
}

DWORD WINAPI K32GetModuleFileNameExA(HANDLE hProcess, HMODULE hModule, LPSTR lpFilename, DWORD nSize) {
    (void)hProcess;
    return GetModuleFileNameA(hModule, lpFilename, nSize);
}

BOOL WINAPI K32GetModuleInformation(HANDLE hProcess, HMODULE hModule, K32_MODULEINFO *lpmodinfo, DWORD cb) {
    (void)hProcess;
    if (!lpmodinfo || cb < sizeof(K32_MODULEINFO)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!hModule) hModule = GetModuleHandleW(NULL);
    PIMAGE_NT_HEADERS nth = RtlImageNtHeader(hModule);
    if (!nth) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    lpmodinfo->lpBaseOfDll = (LPVOID)hModule;
    lpmodinfo->SizeOfImage = nth->OptionalHeader.SizeOfImage;
    lpmodinfo->EntryPoint  = (PBYTE)hModule + nth->OptionalHeader.AddressOfEntryPoint;
    return TRUE;
}

BOOL WINAPI K32GetProcessMemoryInfo(HANDLE Process, K32_PROCESS_MEMORY_COUNTERS *ppsmemCounters, DWORD cb) {
    (void)Process;
    if (!ppsmemCounters || cb < (sizeof(K32_PROCESS_MEMORY_COUNTERS) - sizeof(SIZE_T))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    RtlZeroMemory(ppsmemCounters, cb);
    ppsmemCounters->cb = cb;
    ppsmemCounters->WorkingSetSize = 32 * 1024 * 1024;
    ppsmemCounters->PeakWorkingSetSize = 32 * 1024 * 1024;
    ppsmemCounters->PagefileUsage = 32 * 1024 * 1024;
    ppsmemCounters->PeakPagefileUsage = 32 * 1024 * 1024;
    if (cb >= sizeof(K32_PROCESS_MEMORY_COUNTERS)) ppsmemCounters->PrivateUsage = 32 * 1024 * 1024;
    return TRUE;
}

BOOL WINAPI K32GetPerformanceInfo(K32_PERFORMANCE_INFORMATION *pPerformanceInformation, DWORD cb) {
    if (!pPerformanceInformation || cb < sizeof(K32_PERFORMANCE_INFORMATION)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    RtlZeroMemory(pPerformanceInformation, sizeof(*pPerformanceInformation));
    pPerformanceInformation->cb = sizeof(*pPerformanceInformation);
    pPerformanceInformation->PageSize = 4096;
    K32_MEMORYSTATUSEX ms;
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        pPerformanceInformation->PhysicalTotal     = (SIZE_T)(ms.ullTotalPhys / 4096ULL);
        pPerformanceInformation->PhysicalAvailable = (SIZE_T)(ms.ullAvailPhys / 4096ULL);
        pPerformanceInformation->CommitLimit       = pPerformanceInformation->PhysicalTotal;
        pPerformanceInformation->CommitTotal       = pPerformanceInformation->PhysicalTotal - pPerformanceInformation->PhysicalAvailable;
    }
    pPerformanceInformation->HandleCount  = 256;
    pPerformanceInformation->ProcessCount = 8;
    pPerformanceInformation->ThreadCount  = 32;
    return TRUE;
}

BOOL WINAPI K32QueryWorkingSetEx(HANDLE hProcess, PVOID pv, DWORD cb) {
    (void)hProcess; (void)pv; (void)cb;
    return TRUE;
}

/* Job Objects & ProcThreadAttributeList (benign tracking shims for --no-sandbox Chromium) */
HANDLE WINAPI CreateJobObjectW(LPSECURITY_ATTRIBUTES lpJobAttributes, LPCWSTR lpName) {
    (void)lpJobAttributes; (void)lpName;
    /* Return a real Event handle so CloseHandle() works cleanly on it */
    return CreateEventW(NULL, TRUE, FALSE, NULL);
}

HANDLE WINAPI CreateJobObjectA(LPSECURITY_ATTRIBUTES lpJobAttributes, LPCSTR lpName) {
    (void)lpJobAttributes; (void)lpName;
    return CreateEventW(NULL, TRUE, FALSE, NULL);
}

BOOL WINAPI AssignProcessToJobObject(HANDLE hJob, HANDLE hProcess) {
    (void)hJob; (void)hProcess;
    return TRUE;
}

BOOL WINAPI SetInformationJobObject(HANDLE hJob, DWORD JobObjectInformationClass, LPVOID lpJobObjectInformation, DWORD cbJobObjectInformationLength) {
    (void)hJob; (void)JobObjectInformationClass; (void)lpJobObjectInformation; (void)cbJobObjectInformationLength;
    return TRUE;
}

BOOL WINAPI QueryInformationJobObject(HANDLE hJob, DWORD JobObjectInformationClass, LPVOID lpJobObjectInformation, DWORD cbJobObjectInformationLength, LPDWORD lpReturnLength) {
    (void)hJob; (void)JobObjectInformationClass;
    if (lpJobObjectInformation && cbJobObjectInformationLength) RtlZeroMemory(lpJobObjectInformation, cbJobObjectInformationLength);
    if (lpReturnLength) *lpReturnLength = cbJobObjectInformationLength;
    return TRUE;
}

BOOL WINAPI TerminateJobObject(HANDLE hJob, UINT uExitCode) {
    (void)hJob; (void)uExitCode;
    return TRUE;
}

BOOL WINAPI IsProcessInJob(HANDLE ProcessHandle, HANDLE JobHandle, PBOOL Result) {
    (void)ProcessHandle; (void)JobHandle;
    if (Result) *Result = FALSE;
    return TRUE;
}

BOOL WINAPI InitializeProcThreadAttributeList(PVOID lpAttributeList, DWORD dwAttributeCount, DWORD dwFlags, PSIZE_T lpSize) {
    (void)dwFlags;
    if (!lpSize) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    SIZE_T need = 16 + (SIZE_T)dwAttributeCount * 24;
    if (!lpAttributeList || *lpSize < need) {
        *lpSize = need;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    RtlZeroMemory(lpAttributeList, need);
    *lpSize = need;
    return TRUE;
}

BOOL WINAPI UpdateProcThreadAttribute(PVOID lpAttributeList, DWORD dwFlags, DWORD_PTR Attribute, PVOID lpValue, SIZE_T cbSize, PVOID lpPreviousValue, PSIZE_T lpReturnSize) {
    (void)lpAttributeList; (void)dwFlags; (void)Attribute; (void)lpValue; (void)cbSize; (void)lpPreviousValue; (void)lpReturnSize;
    return TRUE;
}

VOID WINAPI DeleteProcThreadAttributeList(PVOID lpAttributeList) {
    (void)lpAttributeList;
}

/* Power / Session / WER / ErrorMode / HandleCompare */
HANDLE WINAPI PowerCreateRequest(PVOID Context) {
    (void)Context;
    return CreateEventW(NULL, TRUE, FALSE, NULL);
}
BOOL WINAPI PowerSetRequest(HANDLE PowerRequest, DWORD RequestType) { (void)PowerRequest; (void)RequestType; return TRUE; }
BOOL WINAPI PowerClearRequest(HANDLE PowerRequest, DWORD RequestType) { (void)PowerRequest; (void)RequestType; return TRUE; }

typedef struct _K32_SYSTEM_POWER_STATUS {
    BYTE  ACLineStatus;
    BYTE  BatteryFlag;
    BYTE  BatteryLifePercent;
    BYTE  SystemStatusFlag;
    DWORD BatteryLifeTime;
    DWORD BatteryFullLifeTime;
} K32_SYSTEM_POWER_STATUS;

BOOL WINAPI GetSystemPowerStatus(K32_SYSTEM_POWER_STATUS *lpSystemPowerStatus) {
    if (!lpSystemPowerStatus) return FALSE;
    lpSystemPowerStatus->ACLineStatus        = 1; /* AC online */
    lpSystemPowerStatus->BatteryFlag         = 128; /* No system battery */
    lpSystemPowerStatus->BatteryLifePercent  = 255;
    lpSystemPowerStatus->SystemStatusFlag    = 0;
    lpSystemPowerStatus->BatteryLifeTime     = 0xFFFFFFFFUL;
    lpSystemPowerStatus->BatteryFullLifeTime = 0xFFFFFFFFUL;
    return TRUE;
}

BOOL WINAPI ProcessIdToSessionId(DWORD dwProcessId, DWORD *pSessionId) {
    (void)dwProcessId;
    if (!pSessionId) return FALSE;
    *pSessionId = 1;
    return TRUE;
}

DWORD WINAPI WTSGetActiveConsoleSessionId(void) { return 1; }

LONG WINAPI WerRegisterRuntimeExceptionModule(PCWSTR pwszOutOfProcessCallbackDll, PVOID pContext) {
    (void)pwszOutOfProcessCallbackDll; (void)pContext;
    return 0; /* S_OK */
}

BOOL WINAPI SetThreadErrorMode(DWORD dwNewMode, LPDWORD lpOldMode) {
    UINT prev = SetErrorMode(dwNewMode);
    if (lpOldMode) *lpOldMode = prev;
    return TRUE;
}

BOOL WINAPI CompareObjectHandles(HANDLE hFirstObjectHandle, HANDLE hSecondObjectHandle) {
    return (hFirstObjectHandle == hSecondObjectHandle) ? TRUE : FALSE;
}

/* ============================================================================
 * 6. File / Pipe / IOCP / Console / Locale Extensions
 * ============================================================================ */

typedef struct _K32_CREATEFILE2_EXTENDED_PARAMETERS {
    DWORD                 dwSize;
    DWORD                 dwFileAttributes;
    DWORD                 dwFileFlags;
    DWORD                 dwSecurityQosFlags;
    LPSECURITY_ATTRIBUTES lpSecurityAttributes;
    HANDLE                hTemplateFile;
} K32_CREATEFILE2_EXTENDED_PARAMETERS;

HANDLE WINAPI CreateFile2(
    LPCWSTR lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    DWORD dwCreationDisposition,
    K32_CREATEFILE2_EXTENDED_PARAMETERS *pCreateExParams)
{
    DWORD flagsAttr = FILE_ATTRIBUTE_NORMAL;
    LPSECURITY_ATTRIBUTES sa = NULL;
    HANDLE hTmpl = NULL;
    if (pCreateExParams) {
        flagsAttr = pCreateExParams->dwFileAttributes | pCreateExParams->dwFileFlags | pCreateExParams->dwSecurityQosFlags;
        sa = pCreateExParams->lpSecurityAttributes;
        hTmpl = pCreateExParams->hTemplateFile;
    }
    return CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, sa, dwCreationDisposition, flagsAttr, hTmpl);
}

typedef struct _K32_WIN32_FILE_ATTRIBUTE_DATA {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD    nFileSizeHigh;
    DWORD    nFileSizeLow;
} K32_WIN32_FILE_ATTRIBUTE_DATA;

BOOL WINAPI GetFileAttributesExW(LPCWSTR lpFileName, DWORD fInfoLevelId, LPVOID lpFileInformation) {
    (void)fInfoLevelId;
    if (!lpFileName || !lpFileInformation) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    WIN32_FIND_DATAW fd;
    RtlZeroMemory(&fd, sizeof(fd));
    HANDLE hf = FindFirstFileW(lpFileName, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        FindClose(hf);
        K32_WIN32_FILE_ATTRIBUTE_DATA *out = (K32_WIN32_FILE_ATTRIBUTE_DATA *)lpFileInformation;
        out->dwFileAttributes = fd.dwFileAttributes;
        out->ftCreationTime   = fd.ftCreationTime;
        out->ftLastAccessTime = fd.ftLastAccessTime;
        out->ftLastWriteTime  = fd.ftLastWriteTime;
        out->nFileSizeHigh    = fd.nFileSizeHigh;
        out->nFileSizeLow     = fd.nFileSizeLow;
        return TRUE;
    }
    DWORD attr = GetFileAttributesW(lpFileName);
    if (attr == 0xFFFFFFFFUL) return FALSE;
    K32_WIN32_FILE_ATTRIBUTE_DATA *out = (K32_WIN32_FILE_ATTRIBUTE_DATA *)lpFileInformation;
    RtlZeroMemory(out, sizeof(*out));
    out->dwFileAttributes = attr;
    return TRUE;
}

BOOL WINAPI GetFileAttributesExA(LPCSTR lpFileName, DWORD fInfoLevelId, LPVOID lpFileInformation) {
    if (!lpFileName) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    WCHAR wpath[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, lpFileName, -1, wpath, MAX_PATH);
    return GetFileAttributesExW(wpath, fInfoLevelId, lpFileInformation);
}

BOOL WINAPI SetFilePointerEx(HANDLE hFile, LARGE_INTEGER liDistanceToMove, PLARGE_INTEGER lpNewFilePointer, DWORD dwMoveMethod) {
    LONG hi = liDistanceToMove.HighPart;
    DWORD lo = SetFilePointer(hFile, (LONG)liDistanceToMove.LowPart, &hi, dwMoveMethod);
    if (lo == 0xFFFFFFFFUL && GetLastError() != NO_ERROR) return FALSE;
    if (lpNewFilePointer) {
        lpNewFilePointer->LowPart  = lo;
        lpNewFilePointer->HighPart = hi;
    }
    return TRUE;
}

BOOL WINAPI GetFileSizeEx(HANDLE hFile, PLARGE_INTEGER lpFileSize) {
    if (!lpFileSize) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD hi = 0;
    DWORD lo = GetFileSize(hFile, &hi);
    if (lo == 0xFFFFFFFFUL && GetLastError() != NO_ERROR) return FALSE;
    lpFileSize->LowPart  = lo;
    lpFileSize->HighPart = (LONG)hi;
    return TRUE;
}

BOOL WINAPI GetFileInformationByHandleEx(
    HANDLE hFile,
    DWORD FileInformationClass,
    LPVOID lpFileInformation,
    DWORD dwBufferSize)
{
    if (!lpFileInformation || dwBufferSize == 0) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    IO_STATUS_BLOCK iosb;
    RtlZeroMemory(&iosb, sizeof(iosb));
    if (FileInformationClass == 0 /* FileBasicInfo */) {
        NTSTATUS st = NtQueryInformationFile(hFile, &iosb, lpFileInformation, dwBufferSize, FileBasicInformation);
        if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return FALSE; }
        return TRUE;
    }
    if (FileInformationClass == 1 /* FileStandardInfo */) {
        NTSTATUS st = NtQueryInformationFile(hFile, &iosb, lpFileInformation, dwBufferSize, FileStandardInformation);
        if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return FALSE; }
        return TRUE;
    }
    if (FileInformationClass == 2 /* FileNameInfo */) {
        NTSTATUS st = NtQueryInformationFile(hFile, &iosb, lpFileInformation, dwBufferSize, FileNameInformation);
        if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return FALSE; }
        return TRUE;
    }
    if (FileInformationClass == 6 /* FileAttributeTagInfo */) {
        if (dwBufferSize < 8) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        BY_HANDLE_FILE_INFORMATION bhfi;
        if (!GetFileInformationByHandle(hFile, &bhfi)) return FALSE;
        DWORD *out = (DWORD *)lpFileInformation;
        out[0] = bhfi.dwFileAttributes;
        out[1] = 0;
        return TRUE;
    }
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

BOOL WINAPI SetFileInformationByHandle(
    HANDLE hFile,
    DWORD FileInformationClass,
    LPVOID lpFileInformation,
    DWORD dwBufferSize)
{
    if (!lpFileInformation) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    IO_STATUS_BLOCK iosb;
    RtlZeroMemory(&iosb, sizeof(iosb));
    if (FileInformationClass == 0 /* FileBasicInfo */) {
        NTSTATUS st = NtSetInformationFile(hFile, &iosb, lpFileInformation, dwBufferSize, FileBasicInformation);
        if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return FALSE; }
        return TRUE;
    }
    if (FileInformationClass == 4 /* FileDispositionInfo */) {
        NTSTATUS st = NtSetInformationFile(hFile, &iosb, lpFileInformation, dwBufferSize, FileDispositionInformation);
        if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return FALSE; }
        return TRUE;
    }
    if (FileInformationClass == 5 /* FileEndOfFileInfo */) {
        NTSTATUS st = NtSetInformationFile(hFile, &iosb, lpFileInformation, dwBufferSize, FileEndOfFileInformation);
        if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return FALSE; }
        return TRUE;
    }
    return TRUE;
}

DWORD WINAPI GetFinalPathNameByHandleW(HANDLE hFile, LPWSTR lpszFilePath, DWORD cchFilePath, DWORD dwFlags) {
    (void)dwFlags;
    if (!lpszFilePath || cchFilePath == 0) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    __attribute__((aligned(8))) UCHAR buf[1024];
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = NtQueryInformationFile(hFile, &iosb, buf, sizeof(buf), FileNameInformation);
    if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return 0; }
    PFILE_NAME_INFORMATION fni = (PFILE_NAME_INFORMATION)buf;
    DWORD nameChars = fni->FileNameLength / sizeof(WCHAR);
    /* Prefix with C: if kernel returned volume-relative \path */
    BOOL addDrive = (nameChars > 0 && fni->FileName[0] == L'\\');
    DWORD total = nameChars + (addDrive ? 2 : 0);
    if (cchFilePath <= total) return total + 1;
    DWORD pos = 0;
    if (addDrive) { lpszFilePath[pos++] = L'C'; lpszFilePath[pos++] = L':'; }
    RtlCopyMemory(lpszFilePath + pos, fni->FileName, nameChars * sizeof(WCHAR));
    lpszFilePath[total] = 0;
    return total;
}

DWORD WINAPI GetFinalPathNameByHandleA(HANDLE hFile, LPSTR lpszFilePath, DWORD cchFilePath, DWORD dwFlags) {
    WCHAR wbuf[MAX_PATH];
    DWORD n = GetFinalPathNameByHandleW(hFile, wbuf, MAX_PATH, dwFlags);
    if (n == 0 || n >= MAX_PATH) return 0;
    int r = WideCharToMultiByte(CP_ACP, 0, wbuf, (int)n + 1, lpszFilePath, (int)cchFilePath, NULL, NULL);
    return (r > 0) ? (DWORD)(r - 1) : 0;
}

HANDLE WINAPI FindFirstFileExW(
    LPCWSTR lpFileName,
    DWORD fInfoLevelId,
    LPVOID lpFindFileData,
    DWORD fSearchOp,
    LPVOID lpSearchFilter,
    DWORD dwAdditionalFlags)
{
    (void)fInfoLevelId; (void)fSearchOp; (void)lpSearchFilter; (void)dwAdditionalFlags;
    return FindFirstFileW(lpFileName, (LPWIN32_FIND_DATAW)lpFindFileData);
}

HANDLE WINAPI FindFirstFileExA(
    LPCSTR lpFileName,
    DWORD fInfoLevelId,
    LPVOID lpFindFileData,
    DWORD fSearchOp,
    LPVOID lpSearchFilter,
    DWORD dwAdditionalFlags)
{
    (void)fInfoLevelId; (void)fSearchOp; (void)lpSearchFilter; (void)dwAdditionalFlags;
    return FindFirstFileA(lpFileName, (LPWIN32_FIND_DATAA)lpFindFileData);
}

BOOL WINAPI ReplaceFileW(
    LPCWSTR lpReplacedFileName,
    LPCWSTR lpReplacementFileName,
    LPCWSTR lpBackupFileName,
    DWORD dwReplaceFlags,
    LPVOID lpExclude,
    LPVOID lpReserved)
{
    (void)dwReplaceFlags; (void)lpExclude; (void)lpReserved;
    if (!lpReplacedFileName || !lpReplacementFileName) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (lpBackupFileName) {
        DeleteFileW(lpBackupFileName);
        MoveFileW(lpReplacedFileName, lpBackupFileName);
    } else {
        DeleteFileW(lpReplacedFileName);
    }
    return MoveFileExW(lpReplacementFileName, lpReplacedFileName, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED);
}

BOOL WINAPI ReplaceFileA(LPCSTR r1, LPCSTR r2, LPCSTR b, DWORD f, LPVOID e, LPVOID res) {
    WCHAR w1[MAX_PATH], w2[MAX_PATH], wb[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, r1, -1, w1, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, r2, -1, w2, MAX_PATH);
    if (b) MultiByteToWideChar(CP_ACP, 0, b, -1, wb, MAX_PATH);
    return ReplaceFileW(w1, w2, b ? wb : NULL, f, e, res);
}

DWORD WINAPI GetLongPathNameW(LPCWSTR lpszShortPath, LPWSTR lpszLongPath, DWORD cchBuffer) {
    if (!lpszShortPath) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    DWORD len = (DWORD)k32_wcslen(lpszShortPath);
    if (!lpszLongPath || cchBuffer <= len) return len + 1;
    RtlCopyMemory(lpszLongPath, lpszShortPath, (len + 1) * sizeof(WCHAR));
    return len;
}

DWORD WINAPI GetLongPathNameA(LPCSTR lpszShortPath, LPSTR lpszLongPath, DWORD cchBuffer) {
    if (!lpszShortPath) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    DWORD len = (DWORD)k32_strlen(lpszShortPath);
    if (!lpszLongPath || cchBuffer <= len) return len + 1;
    RtlCopyMemory(lpszLongPath, lpszShortPath, len + 1);
    return len;
}

BOOL WINAPI GetDiskFreeSpaceExW(
    LPCWSTR lpDirectoryName,
    PULARGE_INTEGER lpFreeBytesAvailableToCaller,
    PULARGE_INTEGER lpTotalNumberOfBytes,
    PULARGE_INTEGER lpTotalNumberOfFreeBytes)
{
    DWORD spc = 0, bps = 0, freeClus = 0, totClus = 0;
    WCHAR root[4] = L"C:\\";
    if (lpDirectoryName && lpDirectoryName[0] && lpDirectoryName[1] == L':') {
        root[0] = lpDirectoryName[0];
    }
    if (!GetDiskFreeSpaceW(root, &spc, &bps, &freeClus, &totClus)) {
        /* Safe fallback if volume query fails */
        ULONGLONG tot = 512ULL * 1024ULL * 1024ULL;
        ULONGLONG fre = 256ULL * 1024ULL * 1024ULL;
        if (lpFreeBytesAvailableToCaller) lpFreeBytesAvailableToCaller->QuadPart = fre;
        if (lpTotalNumberOfBytes)         lpTotalNumberOfBytes->QuadPart = tot;
        if (lpTotalNumberOfFreeBytes)     lpTotalNumberOfFreeBytes->QuadPart = fre;
        return TRUE;
    }
    ULONGLONG bpc = (ULONGLONG)spc * (ULONGLONG)bps;
    ULONGLONG fre = (ULONGLONG)freeClus * bpc;
    ULONGLONG tot = (ULONGLONG)totClus * bpc;
    if (lpFreeBytesAvailableToCaller) lpFreeBytesAvailableToCaller->QuadPart = fre;
    if (lpTotalNumberOfBytes)         lpTotalNumberOfBytes->QuadPart = tot;
    if (lpTotalNumberOfFreeBytes)     lpTotalNumberOfFreeBytes->QuadPart = fre;
    return TRUE;
}

BOOL WINAPI GetDiskFreeSpaceExA(LPCSTR dir, PULARGE_INTEGER a, PULARGE_INTEGER b, PULARGE_INTEGER c) {
    WCHAR wdir[MAX_PATH];
    if (dir) MultiByteToWideChar(CP_ACP, 0, dir, -1, wdir, MAX_PATH);
    return GetDiskFreeSpaceExW(dir ? wdir : NULL, a, b, c);
}

BOOL WINAPI GetVolumePathNameW(LPCWSTR lpszFileName, LPWSTR lpszVolumePathName, DWORD cchBufferLength) {
    if (!lpszVolumePathName || cchBufferLength < 4) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    WCHAR drv = (lpszFileName && lpszFileName[0] && lpszFileName[1] == L':') ? lpszFileName[0] : L'C';
    lpszVolumePathName[0] = drv;
    lpszVolumePathName[1] = L':';
    lpszVolumePathName[2] = L'\\';
    lpszVolumePathName[3] = 0;
    return TRUE;
}

BOOL WINAPI GetVolumeInformationByHandleW(
    HANDLE hFile,
    LPWSTR lpVolumeNameBuffer,
    DWORD nVolumeNameSize,
    LPDWORD lpVolumeSerialNumber,
    LPDWORD lpMaximumComponentLength,
    LPDWORD lpFileSystemFlags,
    LPWSTR lpFileSystemNameBuffer,
    DWORD nFileSystemNameSize)
{
    (void)hFile;
    return GetVolumeInformationW(
        L"C:\\", lpVolumeNameBuffer, nVolumeNameSize,
        lpVolumeSerialNumber, lpMaximumComponentLength, lpFileSystemFlags,
        lpFileSystemNameBuffer, nFileSystemNameSize);
}

BOOL WINAPI K32CompatLockFileEx(
    HANDLE hFile,
    DWORD dwFlags,
    DWORD dwReserved,
    DWORD nNumberOfBytesToLockLow,
    DWORD nNumberOfBytesToLockHigh,
    LPOVERLAPPED lpOverlapped)
{
    (void)dwReserved;
    LARGE_INTEGER off, len;
    off.LowPart  = lpOverlapped ? lpOverlapped->Offset : 0;
    off.HighPart = lpOverlapped ? (LONG)lpOverlapped->OffsetHigh : 0;
    len.LowPart  = nNumberOfBytesToLockLow;
    len.HighPart = (LONG)nNumberOfBytesToLockHigh;
    IO_STATUS_BLOCK iosb;
    RtlZeroMemory(&iosb, sizeof(iosb));
    NTSTATUS st = NtLockFile(
        hFile,
        lpOverlapped ? lpOverlapped->hEvent : NULL,
        NULL, NULL,
        &iosb, &off, &len, 0,
        (dwFlags & 1 /* LOCKFILE_FAIL_IMMEDIATELY */) ? TRUE : FALSE,
        (dwFlags & 2 /* LOCKFILE_EXCLUSIVE_LOCK */) ? TRUE : FALSE);
    if (!NT_SUCCESS(st)) {
        /* If filesystem does not implement IRP_MJ_LOCK_CONTROL yet, succeed gracefully */
        if (st == STATUS_INVALID_DEVICE_REQUEST || st == STATUS_NOT_IMPLEMENTED) return TRUE;
        BaseSetLastNTError(st);
        return FALSE;
    }
    return TRUE;
}

BOOL WINAPI K32CompatUnlockFileEx(
    HANDLE hFile,
    DWORD dwReserved,
    DWORD nNumberOfBytesToUnlockLow,
    DWORD nNumberOfBytesToUnlockHigh,
    LPOVERLAPPED lpOverlapped)
{
    (void)dwReserved;
    LARGE_INTEGER off, len;
    off.LowPart  = lpOverlapped ? lpOverlapped->Offset : 0;
    off.HighPart = lpOverlapped ? (LONG)lpOverlapped->OffsetHigh : 0;
    len.LowPart  = nNumberOfBytesToUnlockLow;
    len.HighPart = (LONG)nNumberOfBytesToUnlockHigh;
    IO_STATUS_BLOCK iosb;
    RtlZeroMemory(&iosb, sizeof(iosb));
    NTSTATUS st = NtUnlockFile(hFile, &iosb, &off, &len, 0);
    if (!NT_SUCCESS(st)) {
        if (st == STATUS_INVALID_DEVICE_REQUEST || st == STATUS_NOT_IMPLEMENTED) return TRUE;
        BaseSetLastNTError(st);
        return FALSE;
    }
    return TRUE;
}

BOOL WINAPI ReadDirectoryChangesW(
    HANDLE hDirectory, LPVOID lpBuffer, DWORD nBufferLength,
    BOOL bWatchSubtree, DWORD dwNotifyFilter, LPDWORD lpBytesReturned,
    LPOVERLAPPED lpOverlapped, PVOID lpCompletionRoutine)
{
    (void)hDirectory; (void)lpBuffer; (void)nBufferLength; (void)bWatchSubtree;
    (void)dwNotifyFilter; (void)lpBytesReturned; (void)lpOverlapped; (void)lpCompletionRoutine;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

BOOL WINAPI CancelIo(HANDLE hFile) {
    IO_STATUS_BLOCK iosb;
    RtlZeroMemory(&iosb, sizeof(iosb));
    NTSTATUS st = NtCancelIoFile(hFile, &iosb);
    if (!NT_SUCCESS(st)) { BaseSetLastNTError(st); return FALSE; }
    return TRUE;
}

BOOL WINAPI CancelIoEx(HANDLE hFile, LPOVERLAPPED lpOverlapped) {
    (void)lpOverlapped;
    return CancelIo(hFile);
}

typedef struct _K32_OVERLAPPED_ENTRY {
    ULONG_PTR    lpCompletionKey;
    LPOVERLAPPED lpOverlapped;
    ULONG_PTR    Internal;
    DWORD        dwNumberOfBytesTransferred;
} K32_OVERLAPPED_ENTRY;

BOOL WINAPI GetQueuedCompletionStatusEx(
    HANDLE CompletionPort,
    K32_OVERLAPPED_ENTRY *lpCompletionPortEntries,
    ULONG ulCount,
    PULONG ulNumEntriesRemoved,
    DWORD dwMilliseconds,
    BOOL fAlertable)
{
    (void)fAlertable;
    if (!lpCompletionPortEntries || ulCount == 0 || !ulNumEntriesRemoved) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *ulNumEntriesRemoved = 0;
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    LPOVERLAPPED ov = NULL;
    /* Note: pre-merge NT 3.5 GetQueuedCompletionStatus takes LPDWORD key; post-merge takes PULONG_PTR.
       Passing (PVOID)&key initialized to 0 is safe in both cases! */
    typedef BOOL (WINAPI *PFN_GQCS)(HANDLE, LPDWORD, PVOID, LPOVERLAPPED *, DWORD);
    PFN_GQCS fn = (PFN_GQCS)GetQueuedCompletionStatus;
    if (!fn(CompletionPort, &bytes, &key, &ov, dwMilliseconds)) {
        return FALSE;
    }
    lpCompletionPortEntries[0].lpCompletionKey            = key;
    lpCompletionPortEntries[0].lpOverlapped               = ov;
    lpCompletionPortEntries[0].Internal                   = 0;
    lpCompletionPortEntries[0].dwNumberOfBytesTransferred = bytes;
    *ulNumEntriesRemoved = 1;
    return TRUE;
}

BOOL WINAPI SetFileCompletionNotificationModes(HANDLE FileHandle, UCHAR Flags) {
    (void)FileHandle; (void)Flags;
    return TRUE;
}

BOOL WINAPI GetNamedPipeClientProcessId(HANDLE Pipe, PULONG ClientProcessId) {
    (void)Pipe;
    if (!ClientProcessId) return FALSE;
    *ClientProcessId = GetCurrentProcessId();
    return TRUE;
}

BOOL WINAPI GetNamedPipeServerProcessId(HANDLE Pipe, PULONG ServerProcessId) {
    (void)Pipe;
    if (!ServerProcessId) return FALSE;
    *ServerProcessId = GetCurrentProcessId();
    return TRUE;
}

/* Fallback definitions for symbols owned by abi-dev (exported via build_runtime.py ONLY
   if ERROR.C / NTDLL do not yet provide them on this branch) */
BOOL WINAPI K32CompatSwitchToThread(void) {
    LARGE_INTEGER zero;
    zero.QuadPart = 0;
    NtDelayExecution(FALSE, &zero);
    return TRUE;
}

BOOL WINAPI K32CompatPostQueuedCompletionStatus(
    HANDLE CompletionPort,
    DWORD dwNumberOfBytesTransferred,
    ULONG_PTR dwCompletionKey,
    LPOVERLAPPED lpOverlapped)
{
    (void)CompletionPort; (void)dwNumberOfBytesTransferred;
    (void)dwCompletionKey; (void)lpOverlapped;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

/* Minimal user-mode VEH fallback (used only if NTDLL doesn't export RtlAddVectoredExceptionHandler yet) */
PVOID WINAPI K32CompatAddVectoredExceptionHandler(ULONG First, PVOID Handler) {
    (void)First;
    return Handler ? Handler : (PVOID)1;
}

ULONG WINAPI K32CompatRemoveVectoredExceptionHandler(PVOID Handle) {
    return Handle ? 1 : 0;
}

VOID WINAPI K32CompatRtlUnwindEx(
    PVOID TargetFrame, PVOID TargetIp, PEXCEPTION_RECORD ExceptionRecord,
    PVOID ReturnValue, PCONTEXT ContextRecord, PVOID HistoryTable)
{
    (void)ContextRecord; (void)HistoryTable;
    RtlUnwind(TargetFrame, TargetIp, ExceptionRecord, ReturnValue);
}

/* Locale / NLS Extensions */
#ifndef CSTR_LESS_THAN
#define CSTR_LESS_THAN    1
#define CSTR_EQUAL        2
#define CSTR_GREATER_THAN 3
#endif

int WINAPI CompareStringOrdinal(
    LPCWCH lpString1, int cchCount1,
    LPCWCH lpString2, int cchCount2,
    BOOL bIgnoreCase)
{
    if (!lpString1 || !lpString2) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    int n1 = (cchCount1 < 0) ? (int)k32_wcslen(lpString1) : cchCount1;
    int n2 = (cchCount2 < 0) ? (int)k32_wcslen(lpString2) : cchCount2;
    int m = (n1 < n2) ? n1 : n2;
    for (int i = 0; i < m; i++) {
        WCHAR a = bIgnoreCase ? k32_towlower(lpString1[i]) : lpString1[i];
        WCHAR b = bIgnoreCase ? k32_towlower(lpString2[i]) : lpString2[i];
        if (a < b) return CSTR_LESS_THAN;
        if (a > b) return CSTR_GREATER_THAN;
    }
    if (n1 < n2) return CSTR_LESS_THAN;
    if (n1 > n2) return CSTR_GREATER_THAN;
    return CSTR_EQUAL;
}

int WINAPI CompareStringEx(
    LPCWSTR lpLocaleName, DWORD dwCmpFlags,
    LPCWCH lpString1, int cchCount1,
    LPCWCH lpString2, int cchCount2,
    PVOID lpVersionInformation, LPVOID lpReserved, LPARAM lParam)
{
    (void)lpLocaleName; (void)lpVersionInformation; (void)lpReserved; (void)lParam;
    return CompareStringW(LOCALE_USER_DEFAULT, dwCmpFlags, lpString1, cchCount1, lpString2, cchCount2);
}

int WINAPI LCMapStringEx(
    LPCWSTR lpLocaleName, DWORD dwMapFlags,
    LPCWSTR lpSrcStr, int cchSrc,
    LPWSTR lpDestStr, int cchDest,
    PVOID lpVersionInformation, LPVOID lpReserved, LPARAM sortHandle)
{
    (void)lpLocaleName; (void)lpVersionInformation; (void)lpReserved; (void)sortHandle;
    return LCMapStringW(LOCALE_USER_DEFAULT, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest);
}

int WINAPI GetUserDefaultLocaleName(LPWSTR lpLocaleName, int cchLocaleName) {
    const WCHAR *loc = L"en-US";
    int need = 6;
    if (!lpLocaleName || cchLocaleName < need) {
        if (cchLocaleName == 0) return need;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    RtlCopyMemory(lpLocaleName, loc, need * sizeof(WCHAR));
    return need;
}

int WINAPI GetSystemDefaultLocaleName(LPWSTR lpLocaleName, int cchLocaleName) {
    return GetUserDefaultLocaleName(lpLocaleName, cchLocaleName);
}

int WINAPI LCIDToLocaleName(LCID Locale, LPWSTR lpName, int cchName, DWORD dwFlags) {
    (void)Locale; (void)dwFlags;
    return GetUserDefaultLocaleName(lpName, cchName);
}

LCID WINAPI LocaleNameToLCID(LPCWSTR lpName, DWORD dwFlags) {
    (void)lpName; (void)dwFlags;
    return 0x0409; /* en-US */
}

int WINAPI ResolveLocaleName(LPCWSTR lpNameToResolve, LPWSTR lpLocaleName, int cchLocaleName) {
    (void)lpNameToResolve;
    return GetUserDefaultLocaleName(lpLocaleName, cchLocaleName);
}

int WINAPI GetLocaleInfoEx(LPCWSTR lpLocaleName, LCTYPE LCType, LPWSTR lpLCData, int cchData) {
    (void)lpLocaleName;
    if ((LCType & 0xFFFF) == 0x005C /* LOCALE_SNAME */) {
        return GetUserDefaultLocaleName(lpLCData, cchData);
    }
    return GetLocaleInfoW(0x0409, LCType, lpLCData, cchData);
}

typedef BOOL (CALLBACK *K32_LOCALE_ENUMPROCEX)(LPWSTR, DWORD, LPARAM);
BOOL WINAPI EnumSystemLocalesEx(K32_LOCALE_ENUMPROCEX lpLocaleEnumProcEx, DWORD dwFlags, LPARAM lParam, LPVOID lpReserved) {
    (void)dwFlags; (void)lpReserved;
    if (lpLocaleEnumProcEx) {
        WCHAR loc[8] = L"en-US";
        lpLocaleEnumProcEx(loc, 1, lParam);
    }
    return TRUE;
}

int WINAPI GetDateFormatEx(LPCWSTR lpLocaleName, DWORD dwFlags, const SYSTEMTIME *lpDate, LPCWSTR lpFormat, LPWSTR lpDateStr, int cchDate, LPCWSTR lpCalendar) {
    (void)lpLocaleName; (void)lpCalendar;
    return GetDateFormatW(0x0409, dwFlags, lpDate, lpFormat, lpDateStr, cchDate);
}

int WINAPI GetTimeFormatEx(LPCWSTR lpLocaleName, DWORD dwFlags, const SYSTEMTIME *lpTime, LPCWSTR lpFormat, LPWSTR lpTimeStr, int cchTime) {
    (void)lpLocaleName;
    return GetTimeFormatW(0x0409, dwFlags, lpTime, lpFormat, lpTimeStr, cchTime);
}

int WINAPI GetCurrencyFormatEx(LPCWSTR lpLocaleName, DWORD dwFlags, LPCWSTR lpValue, PVOID lpFormat, LPWSTR lpCurrencyStr, int cchCurrency) {
    (void)lpLocaleName;
    return GetCurrencyFormatW(0x0409, dwFlags, lpValue, (const CURRENCYFMTW *)lpFormat, lpCurrencyStr, cchCurrency);
}

int WINAPI GetNumberFormatEx(LPCWSTR lpLocaleName, DWORD dwFlags, LPCWSTR lpValue, PVOID lpFormat, LPWSTR lpNumberStr, int cchNumber) {
    (void)lpLocaleName;
    return GetNumberFormatW(0x0409, dwFlags, lpValue, (const NUMBERFMTW *)lpFormat, lpNumberStr, cchNumber);
}

LONG WINAPI GetUserGeoID(DWORD GeoClass) { (void)GeoClass; return 244; /* US */ }

int WINAPI GetGeoInfoW(LONG Location, DWORD GeoType, LPWSTR lpGeoData, int cchData, WORD LangId) {
    (void)Location; (void)LangId;
    const WCHAR *val = (GeoType == 4 /* GEO_ISO2 */) ? L"US" : L"United States";
    int need = (int)k32_wcslen(val) + 1;
    if (cchData == 0) return need;
    if (!lpGeoData || cchData < need) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    RtlCopyMemory(lpGeoData, val, (size_t)need * sizeof(WCHAR));
    return need;
}

WORD WINAPI GetUserDefaultUILanguage(void) { return 0x0409; }

static BOOL k32_preferred_ui_languages(DWORD dwFlags, PULONG pulNumLanguages, LPWSTR pwszLanguagesBuffer, PULONG pcchLanguagesBuffer) {
    if (!pulNumLanguages || !pcchLanguagesBuffer) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    const WCHAR *lang = (dwFlags & 0x00000004UL /* MUI_LANGUAGE_ID */) ? L"0409\0" : L"en-US\0";
    ULONG need = (dwFlags & 0x00000004UL) ? 6UL : 7UL; /* includes double-NUL */
    *pulNumLanguages = 1;
    if (!pwszLanguagesBuffer) {
        *pcchLanguagesBuffer = need;
        return TRUE;
    }
    if (*pcchLanguagesBuffer < need) {
        *pcchLanguagesBuffer = need;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    RtlCopyMemory(pwszLanguagesBuffer, lang, need * sizeof(WCHAR));
    *pcchLanguagesBuffer = need;
    return TRUE;
}

BOOL WINAPI GetThreadPreferredUILanguages(DWORD dwFlags, PULONG pulNumLanguages, LPWSTR pwszLanguagesBuffer, PULONG pcchLanguagesBuffer) {
    return k32_preferred_ui_languages(dwFlags, pulNumLanguages, pwszLanguagesBuffer, pcchLanguagesBuffer);
}

BOOL WINAPI GetUserPreferredUILanguages(DWORD dwFlags, PULONG pulNumLanguages, LPWSTR pwszLanguagesBuffer, PULONG pcchLanguagesBuffer) {
    return k32_preferred_ui_languages(dwFlags, pulNumLanguages, pwszLanguagesBuffer, pcchLanguagesBuffer);
}

BOOL WINAPI GetSystemPreferredUILanguages(DWORD dwFlags, PULONG pulNumLanguages, LPWSTR pwszLanguagesBuffer, PULONG pcchLanguagesBuffer) {
    return k32_preferred_ui_languages(dwFlags, pulNumLanguages, pwszLanguagesBuffer, pcchLanguagesBuffer);
}

BOOL WINAPI GetProcessPreferredUILanguages(DWORD dwFlags, PULONG pulNumLanguages, LPWSTR pwszLanguagesBuffer, PULONG pcchLanguagesBuffer) {
    return k32_preferred_ui_languages(dwFlags, pulNumLanguages, pwszLanguagesBuffer, pcchLanguagesBuffer);
}

BOOL WINAPI GetComputerNameExW(DWORD NameType, LPWSTR lpBuffer, LPDWORD nSize) {
    (void)NameType;
    if (!nSize) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    const WCHAR *name = L"NT35-ARM64";
    DWORD len = (DWORD)k32_wcslen(name);
    if (!lpBuffer || *nSize <= len) {
        *nSize = len + 1;
        SetLastError(ERROR_MORE_DATA);
        return FALSE;
    }
    RtlCopyMemory(lpBuffer, name, (len + 1) * sizeof(WCHAR));
    *nSize = len;
    return TRUE;
}

LONG WINAPI GetPackagePathByFullName(PCWSTR packageFullName, UINT *pathLength, PWSTR path) {
    (void)packageFullName; (void)pathLength; (void)path;
    return APPMODEL_ERROR_NO_PACKAGE;
}

LONG WINAPI GetPackagesByPackageFamily(PCWSTR packageFamilyName, UINT *count, PWSTR *packageFullNames, UINT *bufferLength, WCHAR *buffer) {
    (void)packageFamilyName; (void)packageFullNames; (void)buffer;
    if (count) *count = 0;
    if (bufferLength) *bufferLength = 0;
    return ERROR_SUCCESS;
}

/* Console extensions */
HWND WINAPI GetConsoleWindow(void) { return NULL; }
BOOL WINAPI AttachConsole(DWORD dwProcessId) { (void)dwProcessId; return TRUE; }

/* Chrome browser runtime extensions (volumes, hardlinks, modules, power, firmware, wow64) */
BOOL WINAPI CreateHardLinkW(LPCWSTR lpFileName, LPCWSTR lpExistingFileName, LPSECURITY_ATTRIBUTES lpSecurityAttributes) {
    (void)lpFileName; (void)lpExistingFileName; (void)lpSecurityAttributes;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

HANDLE WINAPI FindFirstVolumeW(LPWSTR lpszVolumeName, DWORD cchBufferLength) {
    (void)lpszVolumeName; (void)cchBufferLength;
    SetLastError(ERROR_NO_MORE_FILES);
    return INVALID_HANDLE_VALUE;
}

BOOL WINAPI FindNextVolumeW(HANDLE hFindVolume, LPWSTR lpszVolumeName, DWORD cchBufferLength) {
    (void)hFindVolume; (void)lpszVolumeName; (void)cchBufferLength;
    SetLastError(ERROR_NO_MORE_FILES);
    return FALSE;
}

BOOL WINAPI FindVolumeClose(HANDLE hFindVolume) {
    (void)hFindVolume;
    return TRUE;
}

BOOL WINAPI GetFirmwareType(PDWORD FirmwareType) {
    if (!FirmwareType) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *FirmwareType = 2; /* FirmwareTypeUefi */
    return TRUE;
}

BOOL WINAPI GetVolumeNameForVolumeMountPointW(LPCWSTR lpszVolumeMountPoint, LPWSTR lpszVolumeName, DWORD cchBufferLength) {
    (void)lpszVolumeMountPoint;
    static const WCHAR kVol[] = L"\\\\?\\Volume{35000782-0000-0000-0000-000000000001}\\";
    DWORD need = (DWORD)(sizeof(kVol) / sizeof(WCHAR));
    if (!lpszVolumeName || cchBufferLength < need) {
        SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return FALSE;
    }
    RtlCopyMemory(lpszVolumeName, kVol, sizeof(kVol));
    return TRUE;
}

BOOL WINAPI GetVolumePathNamesForVolumeNameW(LPCWSTR lpszVolumeName, LPWSTR lpszVolumePathNames, DWORD cchBufferLength, PDWORD lpcchReturnLength) {
    (void)lpszVolumeName;
    static const WCHAR kPaths[5] = { L'C', L':', L'\\', 0, 0 };
    if (lpcchReturnLength) *lpcchReturnLength = 5;
    if (!lpszVolumePathNames || cchBufferLength < 5) {
        SetLastError(ERROR_MORE_DATA);
        return FALSE;
    }
    RtlCopyMemory(lpszVolumePathNames, kPaths, sizeof(kPaths));
    return TRUE;
}

DWORD WINAPI K32GetMappedFileNameW(HANDLE hProcess, LPVOID lpv, LPWSTR lpFilename, DWORD nSize) {
    (void)hProcess; (void)lpv; (void)lpFilename; (void)nSize;
    SetLastError(ERROR_NOT_SUPPORTED);
    return 0;
}

BOOL WINAPI Module32FirstW(HANDLE hSnapshot, PVOID lpme) {
    (void)hSnapshot; (void)lpme;
    SetLastError(ERROR_NO_MORE_FILES);
    return FALSE;
}

BOOL WINAPI Module32NextW(HANDLE hSnapshot, PVOID lpme) {
    (void)hSnapshot; (void)lpme;
    SetLastError(ERROR_NO_MORE_FILES);
    return FALSE;
}

BOOL WINAPI SetProcessPriorityBoost(HANDLE hProcess, BOOL bDisablePriorityBoost) {
    (void)hProcess; (void)bDisablePriorityBoost;
    return TRUE;
}

DWORD WINAPI SetThreadExecutionState(DWORD esFlags) {
    (void)esFlags;
    return 0x80000000UL; /* ES_CONTINUOUS */
}

BOOL WINAPI Wow64GetThreadContext(HANDLE hThread, PVOID lpContext) {
    (void)hThread; (void)lpContext;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}
