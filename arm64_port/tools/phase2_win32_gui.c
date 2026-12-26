/*++
 * Phase 2 Automated Gate Verification App (phase2_win32_gui.c)
 * Windows NT 3.5 (Build 782) ARM64 Chromium Bringup
 *
 * 1. Exercises modern Win32 compatibility surface:
 *    - C01: KERNEL32.DLL VS_VERSIONINFO (>= 10.0) via VERSION.DLL
 *    - C02: SRWLock + ConditionVariable producer/consumer sync
 *    - C03: InitOnceExecuteOnce concurrent 4-thread single execution
 *    - C04: WaitOnAddress / WakeByAddressSingle
 *    - C05: >64 TlsAlloc (80 slots) + FlsAlloc + ARM64 Fibers (SwitchToFiber)
 *    - C06: GetTickCount64 monotonic + SHELL32!SHGetFolderPathW
 *    - C07: Compat DLL loads (CRYPT32, OLE32, SHLWAPI, IMM32, DWMAPI, UXTHEME)
 *    Emits `[PHASE2] COMPAT SUMMARY: <pass>/<total> PASSED (<fail> FAILED)`.
 *
 * 2. Opens an interactive 960x700 Win32 window rendering a Skia-compatible
 *    32bpp top-down (BI_RGB / BGRA) CreateDIBSection blitted via BitBlt:
 *    - Full 24-bit multi-color RGB gradient background (>1000 unique colors)
 *    - Red / Green / Blue calibration boxes for automated RGB probe checks
 *    - Premultiplied alpha-blended translucent shapes (+ GdiAlphaBlend probe)
 *    - TrueType fonts (Arial + Courier New) rendered via TextOutW
 *    - Live WM_MOUSEWHEEL (0x020A), WM_LBUTTONDOWN, WM_CHAR handlers that
 *      visibly update the DIBSection and emit `[PHASE2] EVENT_*` over serial.
 --*/

#define UNICODE
#define _UNICODE
#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN

#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <windows.h>

#ifndef WM_MOUSEWHEEL
#define WM_MOUSEWHEEL 0x020A
#endif

/* ============================================================================
 * Dynamically Resolved Modern Win32 Signatures
 * ============================================================================ */

typedef struct _MY_SRWLOCK { PVOID Ptr; } MY_SRWLOCK;
typedef struct _MY_CONDVAR { PVOID Ptr; } MY_CONDVAR;
typedef struct _MY_INIT_ONCE { PVOID Ptr; } MY_INIT_ONCE;

typedef struct _MY_VS_FIXEDFILEINFO {
    DWORD dwSignature;
    DWORD dwStrucVersion;
    DWORD dwFileVersionMS;
    DWORD dwFileVersionLS;
    DWORD dwProductVersionMS;
    DWORD dwProductVersionLS;
    DWORD dwFileFlagsMask;
    DWORD dwFileFlags;
    DWORD dwFileOS;
    DWORD dwFileType;
    DWORD dwFileSubtype;
    DWORD dwFileDateMS;
    DWORD dwFileDateLS;
} MY_VS_FIXEDFILEINFO;

typedef struct _MY_BLENDFUNCTION {
    BYTE BlendOp;
    BYTE BlendFlags;
    BYTE SourceConstantAlpha;
    BYTE AlphaFormat;
} MY_BLENDFUNCTION;

typedef DWORD (WINAPI *PFN_GetFileVersionInfoSizeW)(LPCWSTR, LPDWORD);
typedef BOOL  (WINAPI *PFN_GetFileVersionInfoW)(LPCWSTR, DWORD, DWORD, LPVOID);
typedef BOOL  (WINAPI *PFN_VerQueryValueW)(LPCVOID, LPCWSTR, LPVOID *, PUINT);

typedef VOID  (WINAPI *PFN_InitializeSRWLock)(MY_SRWLOCK *);
typedef VOID  (WINAPI *PFN_AcquireSRWLockExclusive)(MY_SRWLOCK *);
typedef VOID  (WINAPI *PFN_ReleaseSRWLockExclusive)(MY_SRWLOCK *);
typedef VOID  (WINAPI *PFN_AcquireSRWLockShared)(MY_SRWLOCK *);
typedef VOID  (WINAPI *PFN_ReleaseSRWLockShared)(MY_SRWLOCK *);
typedef BOOLEAN (WINAPI *PFN_TryAcquireSRWLockExclusive)(MY_SRWLOCK *);
typedef VOID  (WINAPI *PFN_InitializeConditionVariable)(MY_CONDVAR *);
typedef BOOL  (WINAPI *PFN_SleepConditionVariableSRW)(MY_CONDVAR *, MY_SRWLOCK *, DWORD, ULONG);
typedef VOID  (WINAPI *PFN_WakeConditionVariable)(MY_CONDVAR *);

typedef BOOL  (WINAPI *PFN_INIT_ONCE_FN)(MY_INIT_ONCE *, PVOID, PVOID *);
typedef BOOL  (WINAPI *PFN_InitOnceExecuteOnce)(MY_INIT_ONCE *, PFN_INIT_ONCE_FN, PVOID, LPVOID *);

typedef BOOL  (WINAPI *PFN_WaitOnAddress)(volatile VOID *, PVOID, SIZE_T, DWORD);
typedef VOID  (WINAPI *PFN_WakeByAddressSingle)(PVOID);

typedef VOID  (WINAPI *PFN_FLS_CALLBACK)(PVOID);
typedef DWORD (WINAPI *PFN_FlsAlloc)(PFN_FLS_CALLBACK);
typedef BOOL  (WINAPI *PFN_FlsFree)(DWORD);
typedef BOOL  (WINAPI *PFN_FlsSetValue)(DWORD, PVOID);
typedef PVOID (WINAPI *PFN_FlsGetValue)(DWORD);

typedef VOID  (WINAPI *PFN_FIBER_START)(PVOID);
typedef PVOID (WINAPI *PFN_ConvertThreadToFiber)(PVOID);
typedef PVOID (WINAPI *PFN_CreateFiber)(SIZE_T, PFN_FIBER_START, PVOID);
typedef VOID  (WINAPI *PFN_SwitchToFiber)(PVOID);
typedef VOID  (WINAPI *PFN_DeleteFiber)(PVOID);

typedef ULONGLONG (WINAPI *PFN_GetTickCount64)(void);
typedef LONG  (WINAPI *PFN_SHGetFolderPathW)(HWND, int, HANDLE, DWORD, LPWSTR);
typedef LONG  (WINAPI *PFN_DwmIsCompositionEnabled)(BOOL *);
typedef BOOL  (WINAPI *PFN_IsAppThemed)(void);
typedef LONG  (WINAPI *PFN_CoInitializeEx)(LPVOID, DWORD);
typedef VOID  (WINAPI *PFN_CoUninitialize)(void);
typedef LPVOID (WINAPI *PFN_CoTaskMemAlloc)(SIZE_T);
typedef VOID  (WINAPI *PFN_CoTaskMemFree)(LPVOID);
typedef BOOL  (WINAPI *PFN_PathFileExistsW)(LPCWSTR);
typedef BOOL  (WINAPI *PFN_GdiAlphaBlend)(HDC, int, int, int, int, HDC, int, int, int, int, MY_BLENDFUNCTION);

/* ============================================================================
 * Compat Self-Tests (C01..C07)
 * ============================================================================ */

static int g_c_pass = 0;
static int g_c_fail = 0;

static void record_compat(const char *name, BOOL ok, const char *detail)
{
    if (ok) {
        g_c_pass++;
        DbgPrint("[PHASE2] [PASS] %s: %s\n", name, detail);
    } else {
        g_c_fail++;
        DbgPrint("[PHASE2] [FAIL] %s: %s\n", name, detail);
    }
}

static void test_c01_kernel32_version(void)
{
    HMODULE hVer = LoadLibraryA("VERSION.DLL");
    if (!hVer) {
        record_compat("C01_KERNEL32_VERSION", FALSE, "VERSION.DLL failed to load");
        return;
    }
    PFN_GetFileVersionInfoSizeW pSize = (PFN_GetFileVersionInfoSizeW)GetProcAddress(hVer, "GetFileVersionInfoSizeW");
    PFN_GetFileVersionInfoW pInfo = (PFN_GetFileVersionInfoW)GetProcAddress(hVer, "GetFileVersionInfoW");
    PFN_VerQueryValueW pQuery = (PFN_VerQueryValueW)GetProcAddress(hVer, "VerQueryValueW");
    if (!pSize || !pInfo || !pQuery) {
        record_compat("C01_KERNEL32_VERSION", FALSE, "VERSION.DLL exports missing");
        return;
    }
    DWORD dummy = 0;
    DWORD sz = pSize(L"C:\\NT\\SYSTEM32\\KERNEL32.DLL", &dummy);
    if (sz == 0 || sz > 65536) {
        DbgPrint("[PHASE2] C01 GetFileVersionInfoSizeW returned %lu (err=%lu)\n", sz, GetLastError());
        record_compat("C01_KERNEL32_VERSION", FALSE, "KERNEL32.DLL missing VS_VERSIONINFO");
        return;
    }
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BOOL ok = FALSE;
    if (buf && pInfo(L"C:\\NT\\SYSTEM32\\KERNEL32.DLL", 0, sz, buf)) {
        MY_VS_FIXEDFILEINFO *ffi = NULL;
        UINT flen = 0;
        if (pQuery(buf, L"\\", (LPVOID *)&ffi, &flen) && ffi && flen >= sizeof(MY_VS_FIXEDFILEINFO)) {
            DWORD maj = (ffi->dwFileVersionMS >> 16) & 0xFFFF;
            DWORD min = ffi->dwFileVersionMS & 0xFFFF;
            DWORD bld = (ffi->dwFileVersionLS >> 16) & 0xFFFF;
            DWORD rev = ffi->dwFileVersionLS & 0xFFFF;
            DbgPrint("[PHASE2] C01 KERNEL32 VS_VERSIONINFO sig=0x%08lx ver=%lu.%lu.%lu.%lu\n",
                     ffi->dwSignature, maj, min, bld, rev);
            ok = (ffi->dwSignature == 0xFEEF04BDU) && (maj >= 10);
        }
    }
    if (buf) VirtualFree(buf, 0, MEM_RELEASE);
    record_compat("C01_KERNEL32_VERSION", ok, ok ? "KERNEL32 VS_VERSIONINFO >= 10.0 OK" : "VS_VERSIONINFO invalid");
}

/* C02: SRWLock + ConditionVariable */
static MY_SRWLOCK g_srw;
static MY_CONDVAR g_cv;
static volatile int g_cv_ready = 0;
static PFN_AcquireSRWLockExclusive g_pAcqEx = NULL;
static PFN_ReleaseSRWLockExclusive g_pRelEx = NULL;
static PFN_WakeConditionVariable g_pWakeCv = NULL;

static DWORD WINAPI cv_producer_proc(LPVOID p)
{
    (void)p;
    Sleep(30);
    g_pAcqEx(&g_srw);
    g_cv_ready = 1;
    g_pRelEx(&g_srw);
    g_pWakeCv(&g_cv);
    return 0;
}

static void test_c02_srw_condvar(void)
{
    HMODULE hK32 = GetModuleHandleW(L"KERNEL32.DLL");
    PFN_InitializeSRWLock pInitSrw = (PFN_InitializeSRWLock)GetProcAddress(hK32, "InitializeSRWLock");
    g_pAcqEx = (PFN_AcquireSRWLockExclusive)GetProcAddress(hK32, "AcquireSRWLockExclusive");
    g_pRelEx = (PFN_ReleaseSRWLockExclusive)GetProcAddress(hK32, "ReleaseSRWLockExclusive");
    PFN_AcquireSRWLockShared pAcqSh = (PFN_AcquireSRWLockShared)GetProcAddress(hK32, "AcquireSRWLockShared");
    PFN_ReleaseSRWLockShared pRelSh = (PFN_ReleaseSRWLockShared)GetProcAddress(hK32, "ReleaseSRWLockShared");
    PFN_TryAcquireSRWLockExclusive pTryEx = (PFN_TryAcquireSRWLockExclusive)GetProcAddress(hK32, "TryAcquireSRWLockExclusive");
    PFN_InitializeConditionVariable pInitCv = (PFN_InitializeConditionVariable)GetProcAddress(hK32, "InitializeConditionVariable");
    PFN_SleepConditionVariableSRW pSleepCv = (PFN_SleepConditionVariableSRW)GetProcAddress(hK32, "SleepConditionVariableSRW");
    g_pWakeCv = (PFN_WakeConditionVariable)GetProcAddress(hK32, "WakeConditionVariable");

    if (!pInitSrw || !g_pAcqEx || !g_pRelEx || !pInitCv || !pSleepCv || !g_pWakeCv) {
        record_compat("C02_SRW_CONDVAR", FALSE, "SRWLock/ConditionVariable exports missing");
        return;
    }

    pInitSrw(&g_srw);
    pInitCv(&g_cv);
    g_cv_ready = 0;

    BOOL ok = TRUE;
    if (pAcqSh && pRelSh) {
        pAcqSh(&g_srw);
        if (pTryEx && pTryEx(&g_srw)) ok = FALSE; /* Exclusive must fail while shared held */
        pRelSh(&g_srw);
    }

    HANDLE th = CreateThread(NULL, 0, cv_producer_proc, NULL, 0, NULL);
    g_pAcqEx(&g_srw);
    while (!g_cv_ready) {
        if (!pSleepCv(&g_cv, &g_srw, 3000, 0)) {
            ok = FALSE;
            break;
        }
    }
    g_pRelEx(&g_srw);
    if (th) {
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
    }
    ok = ok && (g_cv_ready == 1);
    record_compat("C02_SRW_CONDVAR", ok, ok ? "SRWLock + SleepConditionVariableSRW handoff OK" : "SRW/CondVar failed");
}

/* C03: InitOnceExecuteOnce */
static MY_INIT_ONCE g_once = { NULL };
static volatile LONG g_once_calls = 0;
static PFN_InitOnceExecuteOnce g_pInitOnce = NULL;

static BOOL WINAPI init_once_cb(MY_INIT_ONCE *once, PVOID param, PVOID *ctx)
{
    (void)once; (void)param;
    InterlockedIncrement((PLONG)&g_once_calls);
    if (ctx) *ctx = (PVOID)(ULONG_PTR)0xCAFEBABEULL;
    Sleep(15);
    return TRUE;
}

static DWORD WINAPI init_once_worker(LPVOID param)
{
    PVOID ctx = NULL;
    BOOL r = g_pInitOnce(&g_once, init_once_cb, NULL, &ctx);
    *(BOOL *)param = (r && ctx == (PVOID)(ULONG_PTR)0xCAFEBABEULL);
    return 0;
}

static void test_c03_init_once(void)
{
    HMODULE hK32 = GetModuleHandleW(L"KERNEL32.DLL");
    g_pInitOnce = (PFN_InitOnceExecuteOnce)GetProcAddress(hK32, "InitOnceExecuteOnce");
    if (!g_pInitOnce) {
        record_compat("C03_INIT_ONCE", FALSE, "InitOnceExecuteOnce export missing");
        return;
    }
    g_once.Ptr = NULL;
    g_once_calls = 0;
    BOOL results[4] = { FALSE, FALSE, FALSE, FALSE };
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, init_once_worker, &results[i], 0, NULL);
    }
    BOOL ok = TRUE;
    for (int i = 0; i < 4; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 3000); CloseHandle(th[i]); }
        if (!results[i]) ok = FALSE;
    }
    ok = ok && (g_once_calls == 1);
    record_compat("C03_INIT_ONCE", ok, ok ? "InitOnceExecuteOnce ran exactly once across 4 threads" : "InitOnce failed");
}

/* C04: WaitOnAddress / WakeByAddressSingle */
static volatile ULONG g_woa_val = 0;
static PFN_WakeByAddressSingle g_pWakeAddr = NULL;

static DWORD WINAPI woa_worker(LPVOID p)
{
    (void)p;
    Sleep(30);
    g_woa_val = 0x42;
    g_pWakeAddr((PVOID)&g_woa_val);
    return 0;
}

static void test_c04_wait_on_address(void)
{
    HMODULE hK32 = GetModuleHandleW(L"KERNEL32.DLL");
    HMODULE hSynch = LoadLibraryA("api-ms-win-core-synch-l1-2-0.dll");
    PFN_WaitOnAddress pWait = (PFN_WaitOnAddress)GetProcAddress(hK32, "WaitOnAddress");
    g_pWakeAddr = (PFN_WakeByAddressSingle)GetProcAddress(hK32, "WakeByAddressSingle");
    if ((!pWait || !g_pWakeAddr) && hSynch) {
        if (!pWait) pWait = (PFN_WaitOnAddress)GetProcAddress(hSynch, "WaitOnAddress");
        if (!g_pWakeAddr) g_pWakeAddr = (PFN_WakeByAddressSingle)GetProcAddress(hSynch, "WakeByAddressSingle");
    }
    if (!pWait || !g_pWakeAddr) {
        record_compat("C04_WAIT_ON_ADDRESS", FALSE, "WaitOnAddress/WakeByAddressSingle missing");
        return;
    }
    g_woa_val = 0;
    HANDLE th = CreateThread(NULL, 0, woa_worker, NULL, 0, NULL);
    ULONG undesired = 0;
    BOOL ok = TRUE;
    while (g_woa_val == 0) {
        if (!pWait(&g_woa_val, &undesired, sizeof(ULONG), 3000)) {
            ok = FALSE;
            break;
        }
    }
    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
    ok = ok && (g_woa_val == 0x42);
    record_compat("C04_WAIT_ON_ADDRESS", ok, ok ? "WaitOnAddress woke cleanly on value change" : "WaitOnAddress failed");
}

/* C05: >64 TlsAlloc + FlsAlloc + ARM64 Fibers */
static PVOID g_main_fiber = NULL;
static volatile ULONG g_fiber_ran = 0;
static PFN_SwitchToFiber g_pSwitchFiber = NULL;

static VOID WINAPI test_fiber_proc(PVOID param)
{
    ULONG_PTR tag = (ULONG_PTR)param;
    if (tag == 0x123456789ABCULL) {
        g_fiber_ran = 1;
    }
    g_pSwitchFiber(g_main_fiber);
}

static void test_c05_tls_fls_fibers(void)
{
    HMODULE hK32 = GetModuleHandleW(L"KERNEL32.DLL");
    BOOL ok_tls = TRUE;
    DWORD slots[80];
    int n_alloc = 0;
    for (int i = 0; i < 80; i++) {
        DWORD s = TlsAlloc();
        if (s == 0xFFFFFFFFU) { ok_tls = FALSE; break; }
        slots[n_alloc++] = s;
        if (!TlsSetValue(s, (LPVOID)(ULONG_PTR)(0x77000000ULL + (ULONG_PTR)i))) ok_tls = FALSE;
    }
    for (int i = 0; i < n_alloc; i++) {
        if ((ULONG_PTR)TlsGetValue(slots[i]) != (0x77000000ULL + (ULONG_PTR)i)) ok_tls = FALSE;
        TlsFree(slots[i]);
    }
    if (n_alloc < 80) ok_tls = FALSE;

    PFN_FlsAlloc pFlsAlloc = (PFN_FlsAlloc)GetProcAddress(hK32, "FlsAlloc");
    PFN_FlsFree  pFlsFree  = (PFN_FlsFree)GetProcAddress(hK32, "FlsFree");
    PFN_FlsSetValue pFlsSet = (PFN_FlsSetValue)GetProcAddress(hK32, "FlsSetValue");
    PFN_FlsGetValue pFlsGet = (PFN_FlsGetValue)GetProcAddress(hK32, "FlsGetValue");
    BOOL ok_fls = FALSE;
    if (pFlsAlloc && pFlsFree && pFlsSet && pFlsGet) {
        DWORD fls = pFlsAlloc(NULL);
        if (fls != 0xFFFFFFFFU) {
            if (pFlsSet(fls, (PVOID)(ULONG_PTR)0xDEADBEEF1234ULL) &&
                pFlsGet(fls) == (PVOID)(ULONG_PTR)0xDEADBEEF1234ULL) {
                ok_fls = TRUE;
            }
            pFlsFree(fls);
        }
    }

    PFN_ConvertThreadToFiber pConv = (PFN_ConvertThreadToFiber)GetProcAddress(hK32, "ConvertThreadToFiber");
    PFN_CreateFiber pCreateFib = (PFN_CreateFiber)GetProcAddress(hK32, "CreateFiber");
    g_pSwitchFiber = (PFN_SwitchToFiber)GetProcAddress(hK32, "SwitchToFiber");
    PFN_DeleteFiber pDelFib = (PFN_DeleteFiber)GetProcAddress(hK32, "DeleteFiber");
    BOOL ok_fib = FALSE;
    if (pConv && pCreateFib && g_pSwitchFiber && pDelFib) {
        g_main_fiber = pConv((PVOID)(ULONG_PTR)0x1111);
        if (g_main_fiber) {
            PVOID wf = pCreateFib(65536, test_fiber_proc, (PVOID)(ULONG_PTR)0x123456789ABCULL);
            if (wf) {
                g_fiber_ran = 0;
                g_pSwitchFiber(wf);
                ok_fib = (g_fiber_ran == 1);
                pDelFib(wf);
            }
        }
    }

    DbgPrint("[PHASE2] C05 TLS80=%d(n=%d) FLS=%d Fiber=%d\n", (int)ok_tls, n_alloc, (int)ok_fls, (int)ok_fib);
    record_compat("C05_TLS80_FLS_FIBERS", ok_tls && ok_fls && ok_fib,
                  (ok_tls && ok_fls && ok_fib) ? "80 TLS slots + FLS + ARM64 Fiber switch OK" : "TLS80/FLS/Fiber failed");
}

/* C06: GetTickCount64 + SHGetFolderPathW */
static void test_c06_tick64_shell(void)
{
    HMODULE hK32 = GetModuleHandleW(L"KERNEL32.DLL");
    HMODULE hSh  = LoadLibraryA("SHELL32.DLL");
    PFN_GetTickCount64 pTick64 = (PFN_GetTickCount64)GetProcAddress(hK32, "GetTickCount64");
    PFN_SHGetFolderPathW pSHGet = hSh ? (PFN_SHGetFolderPathW)GetProcAddress(hSh, "SHGetFolderPathW") : NULL;

    BOOL ok_tick = FALSE;
    if (pTick64) {
        ULONGLONG t1 = pTick64();
        Sleep(50);
        ULONGLONG t2 = pTick64();
        DbgPrint("[PHASE2] C06 GetTickCount64 t1=%llu t2=%llu delta=%llu\n", t1, t2, t2 - t1);
        ok_tick = (t2 >= t1 + 30);
    }

    BOOL ok_sh = FALSE;
    if (pSHGet) {
        WCHAR path[MAX_PATH];
        RtlZeroMemory(path, sizeof(path));
        LONG hr = pSHGet(NULL, 0x001C /* CSIDL_LOCAL_APPDATA */, NULL, 0, path);
        ok_sh = (hr == 0 && path[0] != 0);
        DbgPrint("[PHASE2] C06 SHGetFolderPathW hr=0x%08lx len=%u\n", hr, (ULONG)lstrlenW(path));
    }

    record_compat("C06_TICK64_SHELL", ok_tick && ok_sh,
                  (ok_tick && ok_sh) ? "GetTickCount64 monotonic + SHGetFolderPathW OK" : "Tick64/SHGetFolderPathW failed");
}

/* C07: Compat DLL suite loads */
static void test_c07_compat_dlls(void)
{
    BOOL ok = TRUE;
    HMODULE hCrypt = LoadLibraryA("CRYPT32.DLL");
    if (!hCrypt || !GetProcAddress(hCrypt, "CertOpenStore") || !GetProcAddress(hCrypt, "CryptProtectData")) {
        DbgPrint("[PHASE2] C07 CRYPT32 fail (%p)\n", hCrypt);
        ok = FALSE;
    }

    HMODULE hOle = LoadLibraryA("OLE32.DLL");
    if (!hOle) {
        DbgPrint("[PHASE2] C07 OLE32 load fail\n");
        ok = FALSE;
    } else {
        PFN_CoInitializeEx pCoInit = (PFN_CoInitializeEx)GetProcAddress(hOle, "CoInitializeEx");
        PFN_CoUninitialize pCoUn = (PFN_CoUninitialize)GetProcAddress(hOle, "CoUninitialize");
        PFN_CoTaskMemAlloc pAlloc = (PFN_CoTaskMemAlloc)GetProcAddress(hOle, "CoTaskMemAlloc");
        PFN_CoTaskMemFree pFree = (PFN_CoTaskMemFree)GetProcAddress(hOle, "CoTaskMemFree");
        if (!pCoInit || !pCoUn || !pAlloc || !pFree) {
            DbgPrint("[PHASE2] C07 OLE32 exports missing\n");
            ok = FALSE;
        } else {
            pCoInit(NULL, 0);
            PVOID p = pAlloc(128);
            if (!p) ok = FALSE;
            else pFree(p);
            pCoUn();
        }
    }

    HMODULE hShlw = LoadLibraryA("SHLWAPI.DLL");
    PFN_PathFileExistsW pExists = hShlw ? (PFN_PathFileExistsW)GetProcAddress(hShlw, "PathFileExistsW") : NULL;
    if (!pExists || !pExists(L"C:\\NT\\SYSTEM32\\KERNEL32.DLL")) {
        DbgPrint("[PHASE2] C07 SHLWAPI fail (%p)\n", hShlw);
        ok = FALSE;
    }

    HMODULE hImm = LoadLibraryA("IMM32.DLL");
    if (!hImm || !GetProcAddress(hImm, "ImmGetContext")) {
        DbgPrint("[PHASE2] C07 IMM32 fail (%p)\n", hImm);
        ok = FALSE;
    }

    HMODULE hDwm = LoadLibraryA("DWMAPI.DLL");
    PFN_DwmIsCompositionEnabled pDwm = hDwm ? (PFN_DwmIsCompositionEnabled)GetProcAddress(hDwm, "DwmIsCompositionEnabled") : NULL;
    if (!pDwm) {
        DbgPrint("[PHASE2] C07 DWMAPI fail (%p)\n", hDwm);
        ok = FALSE;
    } else {
        BOOL en = TRUE;
        if (pDwm(&en) != 0 || en != FALSE) ok = FALSE;
    }

    HMODULE hUx = LoadLibraryA("UXTHEME.DLL");
    PFN_IsAppThemed pUx = hUx ? (PFN_IsAppThemed)GetProcAddress(hUx, "IsAppThemed") : NULL;
    if (!pUx || pUx() != FALSE) {
        DbgPrint("[PHASE2] C07 UXTHEME fail (%p)\n", hUx);
        ok = FALSE;
    }

    record_compat("C07_COMPAT_DLLS", ok,
                  ok ? "CRYPT32/OLE32/SHLWAPI/IMM32/DWMAPI/UXTHEME loaded & functional" : "Compat DLL check failed");
}

/* ============================================================================
 * Interactive 32bpp Top-Down DIBSection + Alpha + TrueType + Input Window
 * ============================================================================ */

#define DIB_W 920
#define DIB_H 640

static HDC     g_hdcMem = NULL;
static HBITMAP g_hDib = NULL;
static ULONG  *g_pixels = NULL; /* 32bpp BGRA top-down */
static HFONT   g_hFontTitle = NULL;
static HFONT   g_hFontMono = NULL;

static int     g_clicks = 0;
static int     g_wheel_total = 0;
static int     g_last_wheel = 0;
static WCHAR   g_typed[64] = L"";
static int     g_typed_len = 0;
static BOOL    g_ready_logged = FALSE;
static BOOL    g_gdi_alpha_ok = FALSE;

static void blend_pixel_bgra(int x, int y, BYTE r, BYTE g, BYTE b, BYTE a)
{
    if (x < 0 || x >= DIB_W || y < 0 || y >= DIB_H) return;
    ULONG dst = g_pixels[y * DIB_W + x];
    BYTE db = (BYTE)(dst & 0xFF);
    BYTE dg = (BYTE)((dst >> 8) & 0xFF);
    BYTE dr = (BYTE)((dst >> 16) & 0xFF);
    ULONG ia = 255 - a;
    BYTE ob = (BYTE)((b * a + db * ia) / 255);
    BYTE og = (BYTE)((g * a + dg * ia) / 255);
    BYTE or_ = (BYTE)((r * a + dr * ia) / 255);
    g_pixels[y * DIB_W + x] = ((ULONG)or_ << 16) | ((ULONG)og << 8) | (ULONG)ob;
}

static void fill_rect_solid(int x1, int y1, int x2, int y2, BYTE r, BYTE g, BYTE b)
{
    ULONG c = ((ULONG)r << 16) | ((ULONG)g << 8) | (ULONG)b;
    if (x1 < 0) x1 = 0; if (y1 < 0) y1 = 0;
    if (x2 > DIB_W) x2 = DIB_W; if (y2 > DIB_H) y2 = DIB_H;
    for (int y = y1; y < y2; y++) {
        ULONG *row = g_pixels + y * DIB_W;
        for (int x = x1; x < x2; x++) row[x] = c;
    }
}

static void fill_circle_alpha(int cx, int cy, int rad, BYTE r, BYTE g, BYTE b, BYTE a)
{
    int r2 = rad * rad;
    for (int dy = -rad; dy <= rad; dy++) {
        for (int dx = -rad; dx <= rad; dx++) {
            if (dx * dx + dy * dy <= r2) {
                blend_pixel_bgra(cx + dx, cy + dy, r, g, b, a);
            }
        }
    }
}

static void append_wstr(WCHAR *dst, const WCHAR *src)
{
    while (*dst) dst++;
    while (*src) *dst++ = *src++;
    *dst = 0;
}

static void append_int(WCHAR *dst, int val)
{
    WCHAR tmp[16];
    int n = 0;
    while (*dst) dst++;
    if (val < 0) { *dst++ = L'-'; val = -val; }
    if (val == 0) { *dst++ = L'0'; *dst = 0; return; }
    while (val > 0 && n < 15) { tmp[n++] = (WCHAR)(L'0' + (val % 10)); val /= 10; }
    while (n > 0) *dst++ = tmp[--n];
    *dst = 0;
}

static void render_dib_scene(void)
{
    if (!g_pixels || !g_hdcMem) return;

    /* 1. Rich 24-bit multi-color smooth RGB gradient across entire 32bpp DIBSection */
    for (int y = 0; y < DIB_H; y++) {
        ULONG *row = g_pixels + y * DIB_W;
        BYTE g = (BYTE)((y * 230) / DIB_H + 12);
        for (int x = 0; x < DIB_W; x++) {
            BYTE r = (BYTE)((x * 230) / DIB_W + 12);
            BYTE b = (BYTE)(((DIB_W - 1 - x) * 180) / DIB_W + ((DIB_H - 1 - y) * 60) / DIB_H);
            row[x] = ((ULONG)r << 16) | ((ULONG)g << 8) | (ULONG)b;
        }
    }

    /* 2. Calibration solid RGB boxes for automated viewport probe assertions */
    fill_rect_solid(40,  40, 180, 140, 235, 25,  25);   /* Red box */
    fill_rect_solid(210, 40, 350, 140, 25,  220, 35);   /* Green box */
    fill_rect_solid(380, 40, 520, 140, 25,  65,  235);  /* Blue box */

    /* 3. Premultiplied alpha-blended overlapping translucent circles */
    fill_circle_alpha(650, 110, 62, 255, 220, 0,   160);
    fill_circle_alpha(715, 110, 62, 0,   230, 255, 150);
    fill_circle_alpha(682, 165, 62, 255, 40,  200, 145);

    /* 4. Interactive status banner that changes color & content on wheel/click/key */
    BYTE bar_r = (BYTE)((40 + g_clicks * 75) & 0xFF);
    BYTE bar_g = (BYTE)((45 + (g_wheel_total < 0 ? -g_wheel_total : g_wheel_total) * 35) & 0xFF);
    BYTE bar_b = (BYTE)((120 + g_typed_len * 40) & 0xFF);
    fill_rect_solid(40, 250, 880, 580, bar_r, bar_g, bar_b);
    fill_rect_solid(52, 262, 868, 568, 248, 248, 252);

    /* 5. TrueType text rendering via GDI onto the 32bpp DIBSection */
    SetBkMode(g_hdcMem, TRANSPARENT);
    HFONT oldF = (HFONT)SelectObject(g_hdcMem, g_hFontTitle);
    SetTextColor(g_hdcMem, RGB(15, 25, 120));
    TextOutW(g_hdcMem, 72, 282, L"Windows NT 3.5 ARM64 - Phase 2 Skia/GDI 32bpp DIBSection Gate", 61);

    SelectObject(g_hdcMem, g_hFontMono);
    SetTextColor(g_hdcMem, RGB(20, 20, 20));

    WCHAR line1[160];
    line1[0] = 0;
    append_wstr(line1, L"Compat Tests: ");
    append_int(line1, g_c_pass);
    append_wstr(line1, L" PASSED, ");
    append_int(line1, g_c_fail);
    append_wstr(line1, L" FAILED   |   GdiAlphaBlend: ");
    append_wstr(line1, g_gdi_alpha_ok ? L"OK" : L"FALLBACK");
    TextOutW(g_hdcMem, 72, 336, line1, lstrlenW(line1));

    WCHAR line2[160];
    line2[0] = 0;
    append_wstr(line2, L"Clicks: ");
    append_int(line2, g_clicks);
    append_wstr(line2, L"    Wheel Total: ");
    append_int(line2, g_wheel_total);
    append_wstr(line2, L" (last=");
    append_int(line2, g_last_wheel);
    append_wstr(line2, L")");
    TextOutW(g_hdcMem, 72, 382, line2, lstrlenW(line2));

    WCHAR line3[160];
    line3[0] = 0;
    append_wstr(line3, L"Typed Text: [");
    append_wstr(line3, g_typed);
    append_wstr(line3, L"]");
    SetTextColor(g_hdcMem, RGB(140, 20, 20));
    TextOutW(g_hdcMem, 72, 430, line3, lstrlenW(line3));

    /* Visual progress bars for wheel & click feedback */
    int wheel_bar_w = 80 + ((g_wheel_total < 0 ? -g_wheel_total : g_wheel_total) % 400);
    fill_rect_solid(72, 486, 72 + wheel_bar_w, 514, 20, 160, 90);
    int click_bar_w = 80 + ((g_clicks * 90) % 500);
    fill_rect_solid(72, 524, 72 + click_bar_w, 552, 200, 70, 30);

    SelectObject(g_hdcMem, oldF);

    /* Optional GdiAlphaBlend probe if exported by GDI32.DLL */
    HMODULE hGdi = GetModuleHandleW(L"GDI32.DLL");
    PFN_GdiAlphaBlend pAlpha = hGdi ? (PFN_GdiAlphaBlend)GetProcAddress(hGdi, "GdiAlphaBlend") : NULL;
    if (pAlpha) {
        MY_BLENDFUNCTION bf;
        bf.BlendOp = 0; /* AC_SRC_OVER */
        bf.BlendFlags = 0;
        bf.SourceConstantAlpha = 128;
        bf.AlphaFormat = 0;
        if (pAlpha(g_hdcMem, 760, 480, 90, 70, g_hdcMem, 40, 40, 90, 70, bf)) {
            g_gdi_alpha_ok = TRUE;
        }
    }
}

static LRESULT CALLBACK Phase2WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg) {
    case WM_CREATE: {
        BITMAPINFO bmi;
        RtlZeroMemory(&bmi, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = DIB_W;
        bmi.bmiHeader.biHeight = -DIB_H; /* Top-down 32bpp BGRA */
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        g_hdcMem = CreateCompatibleDC(NULL);
        g_hDib = CreateDIBSection(g_hdcMem, &bmi, DIB_RGB_COLORS, (VOID **)&g_pixels, NULL, 0);
        DbgPrint("[PHASE2] CreateDIBSection(%dx%d 32bpp) hDib=0x%p pixels=0x%p err=%lu\n",
                 DIB_W, DIB_H, g_hDib, g_pixels, g_hDib ? 0UL : GetLastError());
        if (g_hdcMem && g_hDib) {
            SelectObject(g_hdcMem, g_hDib);
        }
        g_hFontTitle = CreateFontW(26, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                   ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                   DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Arial");
        g_hFontMono = CreateFontW(20, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                  ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  DEFAULT_QUALITY, FIXED_PITCH | FF_MODERN, L"Courier New");
        render_dib_scene();
        return 0;
    }

    case WM_MOUSEWHEEL: {
        short delta = (short)HIWORD(wParam);
        g_last_wheel = (int)delta;
        g_wheel_total += (int)delta;
        DbgPrint("[PHASE2] EVENT_WHEEL delta=%d total=%d\n", g_last_wheel, g_wheel_total);
        render_dib_scene();
        InvalidateRect(hwnd, NULL, FALSE);
        return 0;
    }

    case WM_LBUTTONDOWN: {
        int mx = (int)(short)LOWORD(lParam);
        int my = (int)(short)HIWORD(lParam);
        g_clicks++;
        DbgPrint("[PHASE2] EVENT_CLICK x=%d y=%d count=%d\n", mx, my, g_clicks);
        render_dib_scene();
        InvalidateRect(hwnd, NULL, FALSE);
        return 0;
    }

    case WM_CHAR: {
        WCHAR ch = (WCHAR)wParam;
        if (ch >= 32 && ch < 127 && g_typed_len < 60) {
            g_typed[g_typed_len++] = ch;
            g_typed[g_typed_len] = 0;
            DbgPrint("[PHASE2] EVENT_KEY ch=%c len=%d\n", (char)ch, g_typed_len);
            render_dib_scene();
            InvalidateRect(hwnd, NULL, FALSE);
        }
        return 0;
    }

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        if (g_hdcMem && g_hDib) {
            BitBlt(hdc, 0, 0, DIB_W, DIB_H, g_hdcMem, 0, 0, SRCCOPY);
        }
        EndPaint(hwnd, &ps);
        if (!g_ready_logged) {
            POINT pt = { 0, 0 };
            ClientToScreen(hwnd, &pt);
            g_ready_logged = TRUE;
            DbgPrint("[PHASE2] GDI_ALPHA_BLEND=%s\n", g_gdi_alpha_ok ? "OK" : "FALLBACK");
            DbgPrint("[PHASE2] CLIENT_ORIGIN x=%ld y=%ld w=%d h=%d\n", pt.x, pt.y, DIB_W, DIB_H);
            DbgPrint("[PHASE2] WINDOW_READY\n");
        }
        return 0;
    }

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmd, int nShow)
{
    (void)hPrev; (void)lpCmd; (void)nShow;

    DbgPrint("\n====================================================================\n");
    DbgPrint("[PHASE2] Windows NT 3.5 ARM64 Phase 2 Win32/Skia/GDI Gate Starting\n");
    DbgPrint("====================================================================\n");

    test_c01_kernel32_version();
    test_c02_srw_condvar();
    test_c03_init_once();
    test_c04_wait_on_address();
    test_c05_tls_fls_fibers();
    test_c06_tick64_shell();
    test_c07_compat_dlls();

    DbgPrint("[PHASE2] COMPAT SUMMARY: %d/%d PASSED (%d FAILED)\n",
             g_c_pass, g_c_pass + g_c_fail, g_c_fail);

    WNDCLASSW wc;
    RtlZeroMemory(&wc, sizeof(wc));
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = Phase2WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.lpszClassName = L"NT35Phase2GuiGateClass";
    RegisterClassW(&wc);

    /* Borderless/popup window at exact fixed coordinates (48, 48) so RGB calibration boxes
       land at deterministic screen coordinates (88..228, 88..188), etc. */
    HWND hwnd = CreateWindowExW(
        0,
        L"NT35Phase2GuiGateClass",
        L"Windows NT 3.5 ARM64 Phase 2 Gate",
        WS_POPUP | WS_VISIBLE | WS_BORDER,
        48, 48, DIB_W + 2, DIB_H + 2,
        NULL, NULL, hInst, NULL);
    if (!hwnd) {
        DbgPrint("[PHASE2] [FAIL] CreateWindowExW failed err=%lu\n", GetLastError());
        return 1;
    }

    ShowWindow(hwnd, SW_SHOWNORMAL);
    UpdateWindow(hwnd);
    SetForegroundWindow(hwnd);
    SetFocus(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
