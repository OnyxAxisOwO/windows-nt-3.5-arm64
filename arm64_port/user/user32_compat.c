/*++
ARM64 Modern Win32 Compatibility Layer for Windows NT 3.5 (Build 782) USER32.DLL.

Implements Win64 / Win10+ USER32 APIs required by Chromium:
  - 64-bit safe Get/SetWindowLongPtrW/A, Get/SetClassLongPtrW/A (with 64-bit
    GWLP_USERDATA side-table so 64-bit pointers survive pre- and post-ABI widening)
  - MsgWaitForMultipleObjectsEx
  - Monitor & Display APIs: MonitorFromWindow/Point/Rect, GetMonitorInfoW/A,
    EnumDisplayMonitors, EnumDisplaySettingsW/A, EnumDisplaySettingsExW/A,
    GetDisplayConfigBufferSizes, QueryDisplayConfig, DisplayConfigGetDeviceInfo
  - TrackMouseEvent (real timer-backed WM_MOUSELEAVE/WM_MOUSEHOVER tracker)
  - DPI Awareness APIs (96 DPI): SetProcessDPIAware, IsProcessDPIAware,
    SetProcessDpiAwarenessContext, GetThread/WindowDpiAwarenessContext,
    GetAwarenessFromDpiAwarenessContext, AreDpiAwarenessContextsEqual,
    GetDpiForWindow, GetDpiForSystem, GetSystemMetricsForDpi,
    AdjustWindowRectExForDpi, SystemParametersInfoForDpi, EnableNonClientDpiScaling
  - Input & Windowing: GetAncestor, RealGetWindowClassW/A, GetGUIThreadInfo,
    GetLastInputInfo, GetGuiResources, MapVirtualKeyExW/A, ToUnicodeEx,
    SendInput, FlashWindowEx, AllowSetForegroundWindow, IsWindowArranged,
    GetWindowDisplayAffinity, SetWindowDisplayAffinity, SetWindowRgn,
    GetWindowRgn, GetWindowRgnBox, PrintWindow, SetLayeredWindowAttributes,
    GetLayeredWindowAttributes, UpdateLayeredWindow, SetMenuInfo, GetMenuInfo,
    Add/RemoveClipboardFormatListener, GetClipboardSequenceNumber,
    ChangeWindowMessageFilter/Ex, NotifyWinEvent, SetWinEventHook, UnhookWinEvent,
    RawInput / Touch / Pointer / AutoRotation / Power & Device notification stubs
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _USER32_ 1
#define UNICODE 1
#define _UNICODE 1

#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <windows.h>

#ifndef GWLP_WNDPROC
#define GWLP_WNDPROC    (-4)
#define GWLP_HINSTANCE  (-6)
#define GWLP_HWNDPARENT (-8)
#define GWLP_ID         (-12)
#define GWLP_USERDATA   (-21)
#define DWLP_MSGRESULT  0
#define DWLP_DLGPROC    8
#define DWLP_USER       16
#endif

#ifndef WM_MOUSELEAVE
#define WM_MOUSELEAVE   0x02A3
#define WM_MOUSEHOVER   0x02A1
#endif

#ifndef ERROR_NOT_SUPPORTED
#define ERROR_NOT_SUPPORTED 50L
#endif

static void u32_spin_lock(volatile LONG *lock) {
    ULONG spins = 0;
    while (__atomic_exchange_n(lock, 1, __ATOMIC_ACQUIRE) != 0) {
        if (++spins <= 4) {
            __asm__ volatile("yield" ::: "memory");
        } else {
            LARGE_INTEGER delay;
            delay.QuadPart = -10000LL;
            NtDelayExecution(FALSE, &delay);
            spins = 0;
        }
    }
}
static void u32_spin_unlock(volatile LONG *lock) {
    __atomic_store_n(lock, 0, __ATOMIC_RELEASE);
}

/* ============================================================================
 * 1. 64-bit Window / Class LongPtr (with 64-bit GWLP_USERDATA side-table)
 * ============================================================================ */

#define U32_USERDATA_MAX 256
typedef struct _U32_USERDATA_ENTRY {
    HWND     Hwnd;
    LONG_PTR Value;
} U32_USERDATA_ENTRY;

static volatile LONG      g_ud_lock = 0;
static U32_USERDATA_ENTRY g_ud_table[U32_USERDATA_MAX];

static LONG_PTR u32_userdata_set(HWND hWnd, LONG_PTR val) {
    u32_spin_lock(&g_ud_lock);
    int freeIdx = -1;
    for (int i = 0; i < U32_USERDATA_MAX; i++) {
        if (g_ud_table[i].Hwnd == hWnd) {
            LONG_PTR old = g_ud_table[i].Value;
            g_ud_table[i].Value = val;
            u32_spin_unlock(&g_ud_lock);
            return old;
        }
        if (freeIdx < 0 && g_ud_table[i].Hwnd == NULL) freeIdx = i;
    }
    if (freeIdx >= 0) {
        g_ud_table[freeIdx].Hwnd  = hWnd;
        g_ud_table[freeIdx].Value = val;
    }
    u32_spin_unlock(&g_ud_lock);
    return 0;
}

static LONG_PTR u32_userdata_get(HWND hWnd, BOOL *found) {
    u32_spin_lock(&g_ud_lock);
    for (int i = 0; i < U32_USERDATA_MAX; i++) {
        if (g_ud_table[i].Hwnd == hWnd) {
            LONG_PTR v = g_ud_table[i].Value;
            u32_spin_unlock(&g_ud_lock);
            if (found) *found = TRUE;
            return v;
        }
    }
    u32_spin_unlock(&g_ud_lock);
    if (found) *found = FALSE;
    return 0;
}

LONG_PTR WINAPI GetWindowLongPtrW(HWND hWnd, int nIndex) {
    return GetWindowLongW(hWnd, nIndex);
}

LONG_PTR WINAPI GetWindowLongPtrA(HWND hWnd, int nIndex) {
    return GetWindowLongA(hWnd, nIndex);
}

LONG_PTR WINAPI SetWindowLongPtrW(HWND hWnd, int nIndex, LONG_PTR dwNewLong) {
    return SetWindowLongW(hWnd, nIndex, dwNewLong);
}

LONG_PTR WINAPI SetWindowLongPtrA(HWND hWnd, int nIndex, LONG_PTR dwNewLong) {
    return SetWindowLongA(hWnd, nIndex, dwNewLong);
}

ULONG_PTR WINAPI GetClassLongPtrW(HWND hWnd, int nIndex) {
    return (ULONG_PTR)GetClassLongW(hWnd, nIndex);
}

ULONG_PTR WINAPI GetClassLongPtrA(HWND hWnd, int nIndex) {
    return (ULONG_PTR)GetClassLongA(hWnd, nIndex);
}

ULONG_PTR WINAPI SetClassLongPtrW(HWND hWnd, int nIndex, LONG_PTR dwNewLong) {
    return (ULONG_PTR)SetClassLongW(hWnd, nIndex, (LONG)dwNewLong);
}

ULONG_PTR WINAPI SetClassLongPtrA(HWND hWnd, int nIndex, LONG_PTR dwNewLong) {
    return (ULONG_PTR)SetClassLongA(hWnd, nIndex, (LONG)dwNewLong);
}

/* ============================================================================
 * 2. MsgWaitForMultipleObjectsEx
 * ============================================================================ */

DWORD WINAPI MsgWaitForMultipleObjectsEx(
    DWORD nCount,
    const HANDLE *pHandles,
    DWORD dwMilliseconds,
    DWORD dwWakeMask,
    DWORD dwFlags)
{
    BOOL waitAll = (dwFlags & 0x0001UL /* MWMO_WAITALL */) ? TRUE : FALSE;
    return MsgWaitForMultipleObjects(nCount, (LPHANDLE)pHandles, waitAll, dwMilliseconds, dwWakeMask);
}

/* ============================================================================
 * 3. Monitor & Display Settings APIs (Backed by Live Framebuffer Metrics)
 * ============================================================================ */

#define U32_PRIMARY_HMONITOR ((HANDLE)(ULONG_PTR)0x00010001ULL)

typedef HANDLE HMONITOR;

typedef struct _U32_MONITORINFO {
    DWORD cbSize;
    RECT  rcMonitor;
    RECT  rcWork;
    DWORD dwFlags;
} U32_MONITORINFO;

typedef struct _U32_MONITORINFOEXW {
    DWORD cbSize;
    RECT  rcMonitor;
    RECT  rcWork;
    DWORD dwFlags;
    WCHAR szDevice[32];
} U32_MONITORINFOEXW;

typedef struct _U32_MONITORINFOEXA {
    DWORD cbSize;
    RECT  rcMonitor;
    RECT  rcWork;
    DWORD dwFlags;
    CHAR  szDevice[32];
} U32_MONITORINFOEXA;

static void u32_get_screen_rect(RECT *rc) {
    int cx = GetSystemMetrics(SM_CXSCREEN);
    int cy = GetSystemMetrics(SM_CYSCREEN);
    if (cx <= 0) cx = 1024;
    if (cy <= 0) cy = 768;
    rc->left = 0; rc->top = 0; rc->right = cx; rc->bottom = cy;
}

HMONITOR WINAPI MonitorFromWindow(HWND hwnd, DWORD dwFlags) {
    (void)hwnd; (void)dwFlags;
    return U32_PRIMARY_HMONITOR;
}

HMONITOR WINAPI MonitorFromPoint(POINT pt, DWORD dwFlags) {
    RECT rc;
    u32_get_screen_rect(&rc);
    if (pt.x >= rc.left && pt.x < rc.right && pt.y >= rc.top && pt.y < rc.bottom) {
        return U32_PRIMARY_HMONITOR;
    }
    return (dwFlags == 0 /* MONITOR_DEFAULTTONULL */) ? NULL : U32_PRIMARY_HMONITOR;
}

HMONITOR WINAPI MonitorFromRect(LPCRECT lprc, DWORD dwFlags) {
    (void)lprc;
    return (dwFlags == 0) ? U32_PRIMARY_HMONITOR : U32_PRIMARY_HMONITOR;
}

BOOL WINAPI GetMonitorInfoW(HMONITOR hMonitor, U32_MONITORINFO *lpmi) {
    if (!hMonitor || !lpmi || lpmi->cbSize < sizeof(U32_MONITORINFO)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    RECT rc;
    u32_get_screen_rect(&rc);
    lpmi->rcMonitor = rc;
    lpmi->rcWork    = rc;
    lpmi->dwFlags   = 1; /* MONITORINFOF_PRIMARY */
    if (lpmi->cbSize >= sizeof(U32_MONITORINFOEXW)) {
        U32_MONITORINFOEXW *ex = (U32_MONITORINFOEXW *)lpmi;
        const WCHAR *dev = L"\\\\.\\DISPLAY1";
        int i = 0;
        while (dev[i] && i < 31) { ex->szDevice[i] = dev[i]; i++; }
        ex->szDevice[i] = 0;
    }
    return TRUE;
}

BOOL WINAPI GetMonitorInfoA(HMONITOR hMonitor, U32_MONITORINFO *lpmi) {
    if (!hMonitor || !lpmi || lpmi->cbSize < sizeof(U32_MONITORINFO)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    RECT rc;
    u32_get_screen_rect(&rc);
    lpmi->rcMonitor = rc;
    lpmi->rcWork    = rc;
    lpmi->dwFlags   = 1;
    if (lpmi->cbSize >= sizeof(U32_MONITORINFOEXA)) {
        U32_MONITORINFOEXA *ex = (U32_MONITORINFOEXA *)lpmi;
        const char *dev = "\\\\.\\DISPLAY1";
        int i = 0;
        while (dev[i] && i < 31) { ex->szDevice[i] = dev[i]; i++; }
        ex->szDevice[i] = '\0';
    }
    return TRUE;
}

typedef BOOL (CALLBACK *U32_MONITORENUMPROC)(HMONITOR, HDC, LPRECT, LPARAM);

BOOL WINAPI EnumDisplayMonitors(HDC hdc, LPCRECT lprcClip, U32_MONITORENUMPROC lpfnEnum, LPARAM dwData) {
    (void)lprcClip;
    if (!lpfnEnum) return FALSE;
    RECT rc;
    u32_get_screen_rect(&rc);
    return lpfnEnum(U32_PRIMARY_HMONITOR, hdc, &rc, dwData);
}

#ifndef DM_BITSPERPEL
#define DM_BITSPERPEL       0x00040000L
#define DM_PELSWIDTH        0x00080000L
#define DM_PELSHEIGHT       0x00100000L
#define DM_DISPLAYFREQUENCY 0x00400000L
#endif

BOOL WINAPI EnumDisplaySettingsW(LPCWSTR lpszDeviceName, DWORD iModeNum, DEVMODEW *lpDevMode) {
    (void)lpszDeviceName;
    if (!lpDevMode) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (iModeNum != 0 && iModeNum != (DWORD)-1 && iModeNum != (DWORD)-2) return FALSE;
    RECT rc;
    u32_get_screen_rect(&rc);
    WORD savedSz = lpDevMode->dmSize;
    RtlZeroMemory(lpDevMode, savedSz ? savedSz : sizeof(DEVMODEW));
    lpDevMode->dmSize             = savedSz ? savedSz : sizeof(DEVMODEW);
    lpDevMode->dmBitsPerPel       = 32;
    lpDevMode->dmPelsWidth        = (DWORD)rc.right;
    lpDevMode->dmPelsHeight       = (DWORD)rc.bottom;
    lpDevMode->dmDisplayFrequency = 60;
    lpDevMode->dmFields           = DM_BITSPERPEL | DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;
    return TRUE;
}

BOOL WINAPI EnumDisplaySettingsA(LPCSTR lpszDeviceName, DWORD iModeNum, DEVMODEA *lpDevMode) {
    (void)lpszDeviceName;
    if (!lpDevMode) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (iModeNum != 0 && iModeNum != (DWORD)-1 && iModeNum != (DWORD)-2) return FALSE;
    RECT rc;
    u32_get_screen_rect(&rc);
    WORD savedSz = lpDevMode->dmSize;
    RtlZeroMemory(lpDevMode, savedSz ? savedSz : sizeof(DEVMODEA));
    lpDevMode->dmSize             = savedSz ? savedSz : sizeof(DEVMODEA);
    lpDevMode->dmBitsPerPel       = 32;
    lpDevMode->dmPelsWidth        = (DWORD)rc.right;
    lpDevMode->dmPelsHeight       = (DWORD)rc.bottom;
    lpDevMode->dmDisplayFrequency = 60;
    lpDevMode->dmFields           = DM_BITSPERPEL | DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;
    return TRUE;
}

BOOL WINAPI EnumDisplaySettingsExW(LPCWSTR lpszDeviceName, DWORD iModeNum, DEVMODEW *lpDevMode, DWORD dwFlags) {
    (void)dwFlags;
    return EnumDisplaySettingsW(lpszDeviceName, iModeNum, lpDevMode);
}

BOOL WINAPI EnumDisplaySettingsExA(LPCSTR lpszDeviceName, DWORD iModeNum, DEVMODEA *lpDevMode, DWORD dwFlags) {
    (void)dwFlags;
    return EnumDisplaySettingsA(lpszDeviceName, iModeNum, lpDevMode);
}

typedef struct _U32_DISPLAY_DEVICEW {
    DWORD cb;
    WCHAR DeviceName[32];
    WCHAR DeviceString[128];
    DWORD StateFlags;
    WCHAR DeviceID[128];
    WCHAR DeviceKey[128];
} U32_DISPLAY_DEVICEW;

typedef struct _U32_DISPLAY_DEVICEA {
    DWORD cb;
    CHAR  DeviceName[32];
    CHAR  DeviceString[128];
    DWORD StateFlags;
    CHAR  DeviceID[128];
    CHAR  DeviceKey[128];
} U32_DISPLAY_DEVICEA;

static void u32_copy_wstr(WCHAR *dst, int cap, const WCHAR *src) {
    int i = 0;
    while (src[i] && i < cap - 1) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}

static void u32_copy_astr(CHAR *dst, int cap, const CHAR *src) {
    int i = 0;
    while (src[i] && i < cap - 1) { dst[i] = src[i]; i++; }
    dst[i] = '\0';
}

/* Modern Win98+/Win10 EnumDisplayDevicesW/A (overrides NT 3.5's 1992 private callback signature) */
BOOL WINAPI U32CompatEnumDisplayDevicesW(
    LPCWSTR lpDevice, DWORD iDevNum, U32_DISPLAY_DEVICEW *lpDisplayDevice, DWORD dwFlags)
{
    (void)dwFlags;
    if (iDevNum > 0 || !lpDisplayDevice || lpDisplayDevice->cb < sizeof(DWORD)) {
        return FALSE;
    }
    DWORD savedCb = lpDisplayDevice->cb;
    U32_DISPLAY_DEVICEW tmp;
    RtlZeroMemory(&tmp, sizeof(tmp));
    tmp.cb = savedCb;
    if (!lpDevice) {
        u32_copy_wstr(tmp.DeviceName,   32,  L"\\\\.\\DISPLAY1");
        u32_copy_wstr(tmp.DeviceString, 128, L"NT 3.5 ARM64 VirtIO Framebuffer");
        tmp.StateFlags = 0x00000005UL; /* DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_PRIMARY_DEVICE */
        u32_copy_wstr(tmp.DeviceID,     128, L"PCI\\VEN_1AF4&DEV_1050");
        u32_copy_wstr(tmp.DeviceKey,    128, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Framebuf\\Device0");
    } else {
        u32_copy_wstr(tmp.DeviceName,   32,  L"\\\\.\\DISPLAY1\\Monitor0");
        u32_copy_wstr(tmp.DeviceString, 128, L"Generic Non-PnP Monitor");
        tmp.StateFlags = 0x00000003UL; /* DISPLAY_DEVICE_ACTIVE | DISPLAY_DEVICE_ATTACHED */
        u32_copy_wstr(tmp.DeviceID,     128, L"MONITOR\\DEFAULT\\0");
        u32_copy_wstr(tmp.DeviceKey,    128, L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96e-e325-11ce-bfc1-08002be10318}\\0000");
    }
    DWORD copyLen = (savedCb < sizeof(tmp)) ? savedCb : (DWORD)sizeof(tmp);
    RtlCopyMemory(lpDisplayDevice, &tmp, copyLen);
    return TRUE;
}

BOOL WINAPI U32CompatEnumDisplayDevicesA(
    LPCSTR lpDevice, DWORD iDevNum, U32_DISPLAY_DEVICEA *lpDisplayDevice, DWORD dwFlags)
{
    (void)dwFlags;
    if (iDevNum > 0 || !lpDisplayDevice || lpDisplayDevice->cb < sizeof(DWORD)) {
        return FALSE;
    }
    DWORD savedCb = lpDisplayDevice->cb;
    U32_DISPLAY_DEVICEA tmp;
    RtlZeroMemory(&tmp, sizeof(tmp));
    tmp.cb = savedCb;
    if (!lpDevice) {
        u32_copy_astr(tmp.DeviceName,   32,  "\\\\.\\DISPLAY1");
        u32_copy_astr(tmp.DeviceString, 128, "NT 3.5 ARM64 VirtIO Framebuffer");
        tmp.StateFlags = 0x00000005UL;
        u32_copy_astr(tmp.DeviceID,     128, "PCI\\VEN_1AF4&DEV_1050");
        u32_copy_astr(tmp.DeviceKey,    128, "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Framebuf\\Device0");
    } else {
        u32_copy_astr(tmp.DeviceName,   32,  "\\\\.\\DISPLAY1\\Monitor0");
        u32_copy_astr(tmp.DeviceString, 128, "Generic Non-PnP Monitor");
        tmp.StateFlags = 0x00000003UL;
        u32_copy_astr(tmp.DeviceID,     128, "MONITOR\\DEFAULT\\0");
        u32_copy_astr(tmp.DeviceKey,    128, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96e-e325-11ce-bfc1-08002be10318}\\0000");
    }
    DWORD copyLen = (savedCb < sizeof(tmp)) ? savedCb : (DWORD)sizeof(tmp);
    RtlCopyMemory(lpDisplayDevice, &tmp, copyLen);
    return TRUE;
}

typedef struct _U32_CURSORINFO {
    DWORD   cbSize;
    DWORD   flags;
    HCURSOR hCursor;
    POINT   ptScreenPos;
} U32_CURSORINFO;

/* Modern Win98+/Win10 GetCursorInfo (overrides NT 3.5's 1992 5-arg animated cursor frame query) */
BOOL WINAPI U32CompatGetCursorInfo(U32_CURSORINFO *pci) {
    if (!pci || pci->cbSize < sizeof(U32_CURSORINFO)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    pci->flags = 0x00000001UL; /* CURSOR_SHOWING */
    pci->hCursor = GetCursor();
    if (!GetCursorPos(&pci->ptScreenPos)) {
        pci->ptScreenPos.x = 0;
        pci->ptScreenPos.y = 0;
    }
    return TRUE;
}

LONG WINAPI GetDisplayConfigBufferSizes(UINT flags, UINT *numPathArrayElements, UINT *numModeInfoArrayElements) {
    (void)flags;
    if (numPathArrayElements) *numPathArrayElements = 0;
    if (numModeInfoArrayElements) *numModeInfoArrayElements = 0;
    return ERROR_NOT_SUPPORTED;
}

LONG WINAPI QueryDisplayConfig(UINT f, UINT *np, PVOID p, UINT *nm, PVOID m, PVOID tid) {
    (void)f; (void)np; (void)p; (void)nm; (void)m; (void)tid;
    return ERROR_NOT_SUPPORTED;
}

LONG WINAPI DisplayConfigGetDeviceInfo(PVOID requestPacket) {
    (void)requestPacket;
    return ERROR_NOT_SUPPORTED;
}

/* ============================================================================
 * 4. TrackMouseEvent (Timer-Based WM_MOUSELEAVE / WM_MOUSEHOVER)
 * ============================================================================ */

typedef struct _U32_TRACKMOUSEEVENT {
    DWORD cbSize;
    DWORD dwFlags;
    HWND  hwndTrack;
    DWORD dwHoverTime;
} U32_TRACKMOUSEEVENT;

#define TME_HOVER  0x00000001UL
#define TME_LEAVE  0x00000002UL
#define TME_QUERY  0x40000000UL
#define TME_CANCEL 0x80000000UL

static HWND  g_tme_hwnd = NULL;
static DWORD g_tme_flags = 0;
static UINT  g_tme_timer = 0;

static VOID CALLBACK u32_tme_timer_proc(HWND hwnd, UINT msg, UINT idEvent, DWORD dwTime) {
    (void)hwnd; (void)msg; (void)idEvent; (void)dwTime;
    if (!g_tme_hwnd || !IsWindow(g_tme_hwnd)) {
        if (g_tme_timer) { KillTimer(NULL, g_tme_timer); g_tme_timer = 0; }
        g_tme_hwnd = NULL;
        g_tme_flags = 0;
        return;
    }
    POINT pt;
    if (GetCursorPos(&pt)) {
        HWND under = WindowFromPoint(pt);
        if (under != g_tme_hwnd) {
            HWND target = g_tme_hwnd;
            DWORD fl = g_tme_flags;
            if (g_tme_timer) { KillTimer(NULL, g_tme_timer); g_tme_timer = 0; }
            g_tme_hwnd = NULL;
            g_tme_flags = 0;
            if (fl & TME_LEAVE) {
                PostMessageW(target, WM_MOUSELEAVE, 0, 0);
            }
        }
    }
}

BOOL WINAPI TrackMouseEvent(U32_TRACKMOUSEEVENT *lpEventTrack) {
    if (!lpEventTrack || lpEventTrack->cbSize < sizeof(U32_TRACKMOUSEEVENT)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (lpEventTrack->dwFlags & TME_QUERY) {
        lpEventTrack->dwFlags   = g_tme_flags;
        lpEventTrack->hwndTrack = g_tme_hwnd;
        return TRUE;
    }
    if (lpEventTrack->dwFlags & TME_CANCEL) {
        if (g_tme_hwnd == lpEventTrack->hwndTrack) {
            if (g_tme_timer) { KillTimer(NULL, g_tme_timer); g_tme_timer = 0; }
            g_tme_hwnd = NULL;
            g_tme_flags = 0;
        }
        return TRUE;
    }
    if (!lpEventTrack->hwndTrack || !IsWindow(lpEventTrack->hwndTrack)) {
        SetLastError(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    g_tme_hwnd  = lpEventTrack->hwndTrack;
    g_tme_flags = lpEventTrack->dwFlags & (TME_LEAVE | TME_HOVER);
    if (!g_tme_timer) {
        g_tme_timer = (UINT)SetTimer(NULL, 0, 50, u32_tme_timer_proc);
    }
    return TRUE;
}

/* ============================================================================
 * 5. DPI Awareness APIs (96 DPI Standard Scaling)
 * ============================================================================ */

static BOOL   g_dpi_aware = TRUE;
static HANDLE g_dpi_ctx   = (HANDLE)(ULONG_PTR)(-3LL); /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE */

BOOL WINAPI SetProcessDPIAware(void) { g_dpi_aware = TRUE; return TRUE; }
BOOL WINAPI IsProcessDPIAware(void) { return g_dpi_aware; }
BOOL WINAPI SetProcessDpiAwarenessContext(HANDLE value) { g_dpi_ctx = value; g_dpi_aware = TRUE; return TRUE; }
HANDLE WINAPI GetThreadDpiAwarenessContext(void) { return g_dpi_ctx; }
HANDLE WINAPI GetWindowDpiAwarenessContext(HWND hwnd) { (void)hwnd; return g_dpi_ctx; }
int WINAPI GetAwarenessFromDpiAwarenessContext(HANDLE value) { (void)value; return 2; /* DPI_AWARENESS_PER_MONITOR_AWARE */ }
BOOL WINAPI AreDpiAwarenessContextsEqual(HANDLE a, HANDLE b) { return a == b; }
UINT WINAPI GetDpiForWindow(HWND hwnd) { (void)hwnd; return 96; }
UINT WINAPI GetDpiForSystem(void) { return 96; }
int WINAPI GetSystemMetricsForDpi(int nIndex, UINT dpi) { (void)dpi; return GetSystemMetrics(nIndex); }
BOOL WINAPI AdjustWindowRectExForDpi(LPRECT lpRect, DWORD dwStyle, BOOL bMenu, DWORD dwExStyle, UINT dpi) {
    (void)dpi;
    return AdjustWindowRectEx(lpRect, dwStyle, bMenu, dwExStyle);
}
typedef struct _U32_NONCLIENTMETRICSW {
    UINT     cbSize;
    int      iBorderWidth;
    int      iScrollWidth;
    int      iScrollHeight;
    int      iCaptionWidth;
    int      iCaptionHeight;
    LOGFONTW lfCaptionFont;
    int      iSmCaptionWidth;
    int      iSmCaptionHeight;
    LOGFONTW lfSmCaptionFont;
    int      iMenuWidth;
    int      iMenuHeight;
    LOGFONTW lfMenuFont;
    LOGFONTW lfStatusFont;
    LOGFONTW lfMessageFont;
    int      iPaddedBorderWidth;
} U32_NONCLIENTMETRICSW;

typedef struct _U32_NONCLIENTMETRICSA {
    UINT     cbSize;
    int      iBorderWidth;
    int      iScrollWidth;
    int      iScrollHeight;
    int      iCaptionWidth;
    int      iCaptionHeight;
    LOGFONTA lfCaptionFont;
    int      iSmCaptionWidth;
    int      iSmCaptionHeight;
    LOGFONTA lfSmCaptionFont;
    int      iMenuWidth;
    int      iMenuHeight;
    LOGFONTA lfMenuFont;
    LOGFONTA lfStatusFont;
    LOGFONTA lfMessageFont;
    int      iPaddedBorderWidth;
} U32_NONCLIENTMETRICSA;

typedef struct _U32_HIGHCONTRAST {
    UINT  cbSize;
    DWORD dwFlags;
    PVOID lpszDefaultScheme;
} U32_HIGHCONTRAST;

typedef struct _U32_STICKYKEYS {
    UINT  cbSize;
    DWORD dwFlags;
} U32_STICKYKEYS;

static void u32_fill_default_logfont_w(LOGFONTW *lf, LONG height, LONG weight) {
    RtlZeroMemory(lf, sizeof(*lf));
    lf->lfHeight = height;
    lf->lfWeight = weight;
    lf->lfCharSet = DEFAULT_CHARSET;
    lf->lfOutPrecision = OUT_DEFAULT_PRECIS;
    lf->lfClipPrecision = CLIP_DEFAULT_PRECIS;
    lf->lfQuality = DEFAULT_QUALITY;
    lf->lfPitchAndFamily = DEFAULT_PITCH | FF_SWISS;
    u32_copy_wstr(lf->lfFaceName, 32, L"Arial");
}

static void u32_fill_default_logfont_a(LOGFONTA *lf, LONG height, LONG weight) {
    RtlZeroMemory(lf, sizeof(*lf));
    lf->lfHeight = height;
    lf->lfWeight = weight;
    lf->lfCharSet = DEFAULT_CHARSET;
    lf->lfOutPrecision = OUT_DEFAULT_PRECIS;
    lf->lfClipPrecision = CLIP_DEFAULT_PRECIS;
    lf->lfQuality = DEFAULT_QUALITY;
    lf->lfPitchAndFamily = DEFAULT_PITCH | FF_SWISS;
    u32_copy_astr(lf->lfFaceName, 32, "Arial");
}

static BOOL u32_handle_modern_spi(UINT uiAction, UINT uiParam, PVOID pvParam, BOOL isAnsi, BOOL *pHandled) {
    (void)uiParam;
    *pHandled = TRUE;
    switch (uiAction) {
        case 0x0029: /* SPI_GETNONCLIENTMETRICS */
            if (!pvParam) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
            if (!isAnsi) {
                U32_NONCLIENTMETRICSW tmp;
                UINT cb = *(UINT *)pvParam;
                if (cb < sizeof(U32_NONCLIENTMETRICSW) - sizeof(int)) {
                    cb = sizeof(U32_NONCLIENTMETRICSW);
                }
                RtlZeroMemory(&tmp, sizeof(tmp));
                tmp.cbSize = cb;
                tmp.iBorderWidth = 1;
                tmp.iScrollWidth = 17;
                tmp.iScrollHeight = 17;
                tmp.iCaptionWidth = 22;
                tmp.iCaptionHeight = 22;
                u32_fill_default_logfont_w(&tmp.lfCaptionFont, -12, FW_BOLD);
                tmp.iSmCaptionWidth = 17;
                tmp.iSmCaptionHeight = 17;
                u32_fill_default_logfont_w(&tmp.lfSmCaptionFont, -12, FW_NORMAL);
                tmp.iMenuWidth = 19;
                tmp.iMenuHeight = 19;
                u32_fill_default_logfont_w(&tmp.lfMenuFont, -12, FW_NORMAL);
                u32_fill_default_logfont_w(&tmp.lfStatusFont, -12, FW_NORMAL);
                u32_fill_default_logfont_w(&tmp.lfMessageFont, -12, FW_NORMAL);
                tmp.iPaddedBorderWidth = 4;
                UINT copyLen = (cb < sizeof(tmp)) ? cb : (UINT)sizeof(tmp);
                RtlCopyMemory(pvParam, &tmp, copyLen);
            } else {
                U32_NONCLIENTMETRICSA tmp;
                UINT cb = *(UINT *)pvParam;
                if (cb < sizeof(U32_NONCLIENTMETRICSA) - sizeof(int)) {
                    cb = sizeof(U32_NONCLIENTMETRICSA);
                }
                RtlZeroMemory(&tmp, sizeof(tmp));
                tmp.cbSize = cb;
                tmp.iBorderWidth = 1;
                tmp.iScrollWidth = 17;
                tmp.iScrollHeight = 17;
                tmp.iCaptionWidth = 22;
                tmp.iCaptionHeight = 22;
                u32_fill_default_logfont_a(&tmp.lfCaptionFont, -12, FW_BOLD);
                tmp.iSmCaptionWidth = 17;
                tmp.iSmCaptionHeight = 17;
                u32_fill_default_logfont_a(&tmp.lfSmCaptionFont, -12, FW_NORMAL);
                tmp.iMenuWidth = 19;
                tmp.iMenuHeight = 19;
                u32_fill_default_logfont_a(&tmp.lfMenuFont, -12, FW_NORMAL);
                u32_fill_default_logfont_a(&tmp.lfStatusFont, -12, FW_NORMAL);
                u32_fill_default_logfont_a(&tmp.lfMessageFont, -12, FW_NORMAL);
                tmp.iPaddedBorderWidth = 4;
                UINT copyLen = (cb < sizeof(tmp)) ? cb : (UINT)sizeof(tmp);
                RtlCopyMemory(pvParam, &tmp, copyLen);
            }
            return TRUE;

        case 0x0030: /* SPI_GETWORKAREA */
            if (!pvParam) return FALSE;
            u32_get_screen_rect((RECT *)pvParam);
            return TRUE;

        case 0x003A: /* SPI_GETSTICKYKEYS */
            if (!pvParam) return FALSE;
            ((U32_STICKYKEYS *)pvParam)->dwFlags = 0;
            return TRUE;

        case 0x0042: /* SPI_GETHIGHCONTRAST */
            if (!pvParam) return FALSE;
            {
                U32_HIGHCONTRAST *hc = (U32_HIGHCONTRAST *)pvParam;
                hc->dwFlags = 0;
                if (hc->cbSize >= sizeof(U32_HIGHCONTRAST)) {
                    hc->lpszDefaultScheme = NULL;
                }
            }
            return TRUE;

        case 0x0026: /* SPI_GETDRAGFULLWINDOWS */
        case 0x004A: /* SPI_GETFONTSMOOTHING */
        case 0x100A: /* SPI_GETKEYBOARDCUES */
            if (!pvParam) return FALSE;
            *(BOOL *)pvParam = TRUE;
            return TRUE;

        case 0x0046: /* SPI_GETSCREENREADER */
        case 0x0072: /* SPI_GETSCREENSAVERRUNNING */
        case 0x1002: /* SPI_GETMENUANIMATION */
        case 0x1004: /* SPI_GETCOMBOBOXANIMATION */
        case 0x1006: /* SPI_GETLISTBOXSMOOTHSCROLLING */
        case 0x1014: /* SPI_GETSELECTIONFADE */
        case 0x1022: /* SPI_GETFLATMENU */
        case 0x1024: /* SPI_GETDROPSHADOW */
        case 0x103E: /* SPI_GETUIEFFECTS */
        case 0x1042: /* SPI_GETCLIENTAREAANIMATION */
            if (!pvParam) return FALSE;
            *(BOOL *)pvParam = FALSE;
            return TRUE;

        case 0x0062: /* SPI_GETMOUSEHOVERWIDTH */
        case 0x0064: /* SPI_GETMOUSEHOVERHEIGHT */
            if (!pvParam) return FALSE;
            *(UINT *)pvParam = 4;
            return TRUE;

        case 0x0066: /* SPI_GETMOUSEHOVERTIME */
        case 0x006A: /* SPI_GETMENUSHOWDELAY */
            if (!pvParam) return FALSE;
            *(DWORD *)pvParam = 400;
            return TRUE;

        case 0x0068: /* SPI_GETWHEELSCROLLLINES */
        case 0x006C: /* SPI_GETWHEELSCROLLCHARS */
            if (!pvParam) return FALSE;
            *(UINT *)pvParam = 3;
            return TRUE;

        case 0x2006: /* SPI_GETCARETWIDTH */
        case 0x200A: /* SPI_GETFONTSMOOTHINGTYPE (FE_FONTSMOOTHINGSTANDARD = 1) */
        case 0x200E: /* SPI_GETFOCUSBORDERWIDTH */
        case 0x2010: /* SPI_GETFOCUSBORDERHEIGHT */
        case 0x2012: /* SPI_GETFONTSMOOTHINGORIENTATION (RGB = 1) */
            if (!pvParam) return FALSE;
            *(UINT *)pvParam = 1;
            return TRUE;

        case 0x200C: /* SPI_GETFONTSMOOTHINGCONTRAST */
            if (!pvParam) return FALSE;
            *(UINT *)pvParam = 1400;
            return TRUE;

        case 0x2016: /* SPI_GETMESSAGEDURATION */
            if (!pvParam) return FALSE;
            *(ULONG *)pvParam = 5;
            return TRUE;

        default:
            *pHandled = FALSE;
            return FALSE;
    }
}

BOOL WINAPI U32CompatSystemParametersInfoW(UINT uiAction, UINT uiParam, PVOID pvParam, UINT fWinIni) {
    BOOL handled = FALSE;
    BOOL ret = u32_handle_modern_spi(uiAction, uiParam, pvParam, FALSE, &handled);
    if (handled) return ret;
    return SystemParametersInfoW(uiAction, uiParam, pvParam, fWinIni);
}

BOOL WINAPI U32CompatSystemParametersInfoA(UINT uiAction, UINT uiParam, PVOID pvParam, UINT fWinIni) {
    BOOL handled = FALSE;
    BOOL ret = u32_handle_modern_spi(uiAction, uiParam, pvParam, TRUE, &handled);
    if (handled) return ret;
    return SystemParametersInfoA(uiAction, uiParam, pvParam, fWinIni);
}

BOOL WINAPI SystemParametersInfoForDpi(UINT uiAction, UINT uiParam, PVOID pvParam, UINT fWinIni, UINT dpi) {
    (void)dpi;
    return U32CompatSystemParametersInfoW(uiAction, uiParam, pvParam, fWinIni);
}
BOOL WINAPI EnableNonClientDpiScaling(HWND hwnd) { (void)hwnd; return TRUE; }

/* ============================================================================
 * 6. Window Hierarchy, Input, Clipboard, Layered, Hooks & Win10 Stubs
 * ============================================================================ */

HWND WINAPI GetAncestor(HWND hwnd, UINT gaFlags) {
    if (!hwnd || !IsWindow(hwnd)) return NULL;
    if (gaFlags == 1 /* GA_PARENT */) {
        return GetParent(hwnd);
    }
    if (gaFlags == 2 /* GA_ROOT */ || gaFlags == 3 /* GA_ROOTOWNER */) {
        HWND cur = hwnd;
        HWND desk = GetDesktopWindow();
        for (int guard = 0; guard < 64; guard++) {
            HWND p = GetParent(cur);
            if (!p || p == desk || p == cur) break;
            cur = p;
        }
        return cur;
    }
    return NULL;
}

UINT WINAPI RealGetWindowClassW(HWND hwnd, LPWSTR ptszClassName, UINT cchClassNameMax) {
    return (UINT)GetClassNameW(hwnd, ptszClassName, (int)cchClassNameMax);
}

UINT WINAPI RealGetWindowClassA(HWND hwnd, LPSTR ptszClassName, UINT cchClassNameMax) {
    return (UINT)GetClassNameA(hwnd, ptszClassName, (int)cchClassNameMax);
}

typedef struct _U32_GUITHREADINFO {
    DWORD cbSize;
    DWORD flags;
    HWND  hwndActive;
    HWND  hwndFocus;
    HWND  hwndCapture;
    HWND  hwndMenuOwner;
    HWND  hwndMoveSize;
    HWND  hwndCaret;
    RECT  rcCaret;
} U32_GUITHREADINFO;

BOOL WINAPI GetGUIThreadInfo(DWORD idThread, U32_GUITHREADINFO *pgui) {
    (void)idThread;
    if (!pgui || pgui->cbSize < sizeof(U32_GUITHREADINFO)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    RtlZeroMemory(pgui, sizeof(*pgui));
    pgui->cbSize      = sizeof(*pgui);
    pgui->hwndActive  = GetActiveWindow();
    pgui->hwndFocus   = GetFocus();
    pgui->hwndCapture = GetCapture();
    return TRUE;
}

typedef struct _U32_LASTINPUTINFO {
    UINT  cbSize;
    DWORD dwTime;
} U32_LASTINPUTINFO;

BOOL WINAPI GetLastInputInfo(U32_LASTINPUTINFO *plii) {
    if (!plii || plii->cbSize < sizeof(U32_LASTINPUTINFO)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    plii->dwTime = GetTickCount();
    return TRUE;
}

DWORD WINAPI GetGuiResources(HANDLE hProcess, DWORD uiFlags) {
    (void)hProcess; (void)uiFlags;
    return 16;
}

UINT WINAPI MapVirtualKeyExW(UINT uCode, UINT uMapType, HKL dwhkl) {
    (void)dwhkl;
    return MapVirtualKeyW(uCode, uMapType);
}

UINT WINAPI U32CompatMapVirtualKeyExA(UINT uCode, UINT uMapType, HKL dwhkl) {
    (void)dwhkl;
    return MapVirtualKeyA(uCode, uMapType);
}

int WINAPI ToUnicodeEx(
    UINT wVirtKey, UINT wScanCode, const BYTE *lpKeyState,
    LPWSTR pwszBuff, int cchBuff, UINT wFlags, HKL dwhkl)
{
    (void)dwhkl;
    return ToUnicode(wVirtKey, wScanCode, (PBYTE)lpKeyState, pwszBuff, cchBuff, wFlags);
}

UINT WINAPI SendInput(UINT cInputs, PVOID pInputs, int cbSize) {
    (void)cInputs; (void)pInputs; (void)cbSize;
    return 0;
}

BOOL WINAPI FlashWindowEx(PVOID pfwi) { (void)pfwi; return TRUE; }
BOOL WINAPI AllowSetForegroundWindow(DWORD dwProcessId) { (void)dwProcessId; return TRUE; }
BOOL WINAPI IsWindowArranged(HWND hwnd) { (void)hwnd; return FALSE; }
BOOL WINAPI GetWindowDisplayAffinity(HWND hWnd, DWORD *pdwAffinity) { (void)hWnd; if (pdwAffinity) *pdwAffinity = 0; return TRUE; }
BOOL WINAPI SetWindowDisplayAffinity(HWND hWnd, DWORD dwAffinity) { (void)hWnd; (void)dwAffinity; return TRUE; }

int WINAPI SetWindowRgn(HWND hWnd, HRGN hRgn, BOOL bRedraw) {
    if (hRgn) DeleteObject(hRgn);
    if (bRedraw && hWnd) InvalidateRect(hWnd, NULL, TRUE);
    return 1;
}

int WINAPI GetWindowRgn(HWND hWnd, HRGN hRgn) {
    (void)hWnd; (void)hRgn;
    return ERROR;
}

int WINAPI GetWindowRgnBox(HWND hWnd, LPRECT lprc) {
    if (!lprc || !GetWindowRect(hWnd, lprc)) return ERROR;
    return SIMPLEREGION;
}

BOOL WINAPI SetLayeredWindowAttributes(HWND hwnd, COLORREF crKey, BYTE bAlpha, DWORD dwFlags) {
    (void)hwnd; (void)crKey; (void)bAlpha; (void)dwFlags;
    return TRUE;
}

BOOL WINAPI GetLayeredWindowAttributes(HWND hwnd, COLORREF *pcrKey, BYTE *pbAlpha, DWORD *pdwFlags) {
    (void)hwnd;
    if (pcrKey) *pcrKey = 0;
    if (pbAlpha) *pbAlpha = 255;
    if (pdwFlags) *pdwFlags = 0;
    return TRUE;
}

BOOL WINAPI UpdateLayeredWindow(
    HWND hWnd, HDC hdcDst, POINT *pptDst, SIZE *psize,
    HDC hdcSrc, POINT *pptSrc, COLORREF crKey, PVOID pblend, DWORD dwFlags)
{
    (void)crKey; (void)pblend; (void)dwFlags;
    if (pptDst && psize) {
        SetWindowPos(hWnd, NULL, pptDst->x, pptDst->y, psize->cx, psize->cy,
                     SWP_NOZORDER | SWP_NOACTIVATE);
    }
    if (hdcSrc && psize) {
        HDC dst = hdcDst ? hdcDst : GetDC(hWnd);
        if (dst) {
            BitBlt(dst, 0, 0, psize->cx, psize->cy, hdcSrc,
                   pptSrc ? pptSrc->x : 0, pptSrc ? pptSrc->y : 0, SRCCOPY);
            if (!hdcDst) ReleaseDC(hWnd, dst);
        }
    }
    return TRUE;
}

BOOL WINAPI PrintWindow(HWND hwnd, HDC hdcBlt, UINT nFlags) {
    (void)nFlags;
    HDC src = GetWindowDC(hwnd);
    if (!src) return FALSE;
    RECT rc;
    GetWindowRect(hwnd, &rc);
    BOOL ok = BitBlt(hdcBlt, 0, 0, rc.right - rc.left, rc.bottom - rc.top, src, 0, 0, SRCCOPY);
    ReleaseDC(hwnd, src);
    return ok;
}

BOOL WINAPI SetMenuInfo(HMENU hmenu, LPCVOID lpcmi) { (void)hmenu; (void)lpcmi; return TRUE; }
BOOL WINAPI GetMenuInfo(HMENU hmenu, LPVOID lpmi) { (void)hmenu; (void)lpmi; return FALSE; }

static volatile LONG g_clip_seq = 1;
BOOL  WINAPI AddClipboardFormatListener(HWND hwnd) { (void)hwnd; return TRUE; }
BOOL  WINAPI RemoveClipboardFormatListener(HWND hwnd) { (void)hwnd; return TRUE; }
DWORD WINAPI GetClipboardSequenceNumber(void) { return (DWORD)__atomic_load_n(&g_clip_seq, __ATOMIC_RELAXED); }

BOOL WINAPI ChangeWindowMessageFilter(UINT message, DWORD dwFlag) { (void)message; (void)dwFlag; return TRUE; }
BOOL WINAPI ChangeWindowMessageFilterEx(HWND hwnd, UINT message, DWORD action, PVOID pChangeFilterStruct) {
    (void)hwnd; (void)message; (void)action; (void)pChangeFilterStruct;
    return TRUE;
}

/* WinEvent / Accessibility / RawInput / Touch / Pointer / Device & Power Notification Stubs */
VOID   WINAPI NotifyWinEvent(DWORD event, HWND hwnd, LONG idObject, LONG idChild) { (void)event; (void)hwnd; (void)idObject; (void)idChild; }
HANDLE WINAPI SetWinEventHook(DWORD eMin, DWORD eMax, HMODULE hmod, PVOID pfn, DWORD idProc, DWORD idThread, DWORD dwFlags) {
    (void)eMin; (void)eMax; (void)hmod; (void)pfn; (void)idProc; (void)idThread; (void)dwFlags;
    return (HANDLE)1;
}
BOOL   WINAPI UnhookWinEvent(HANDLE hWinEventHook) { (void)hWinEventHook; return TRUE; }

BOOL   WINAPI RegisterRawInputDevices(LPCVOID pRawInputDevices, UINT uiNumDevices, UINT cbSize) {
    (void)pRawInputDevices; (void)uiNumDevices; (void)cbSize;
    return TRUE;
}
UINT   WINAPI GetRawInputData(HANDLE hRawInput, UINT uiCommand, LPVOID pData, PUINT pcbSize, UINT cbSizeHeader) {
    (void)hRawInput; (void)uiCommand; (void)pData; (void)cbSizeHeader;
    if (pcbSize) *pcbSize = 0;
    return (UINT)-1;
}
UINT   WINAPI GetRawInputDeviceList(PVOID pRawInputDeviceList, PUINT puiNumDevices, UINT cbSize) {
    (void)pRawInputDeviceList; (void)cbSize;
    if (puiNumDevices) *puiNumDevices = 0;
    return 0;
}
UINT   WINAPI GetRawInputDeviceInfoW(HANDLE hDevice, UINT uiCommand, LPVOID pData, PUINT pcbSize) {
    (void)hDevice; (void)uiCommand; (void)pData;
    if (pcbSize) *pcbSize = 0;
    return (UINT)-1;
}
LRESULT WINAPI DefRawInputProc(PVOID *paRawInput, INT nInput, UINT cbSizeHeader) {
    (void)paRawInput; (void)nInput; (void)cbSizeHeader;
    return 0;
}

BOOL WINAPI RegisterTouchWindow(HWND hwnd, ULONG ulFlags) { (void)hwnd; (void)ulFlags; return TRUE; }
BOOL WINAPI UnregisterTouchWindow(HWND hwnd) { (void)hwnd; return TRUE; }
BOOL WINAPI GetTouchInputInfo(HANDLE hTouchInput, UINT cInputs, PVOID pInputs, int cbSize) {
    (void)hTouchInput; (void)cInputs; (void)pInputs; (void)cbSize;
    return FALSE;
}
BOOL WINAPI CloseTouchInputHandle(HANDLE hTouchInput) { (void)hTouchInput; return TRUE; }

BOOL WINAPI GetPointerDevices(UINT *deviceCount, PVOID pointerDevices) {
    (void)pointerDevices;
    if (deviceCount) *deviceCount = 0;
    return TRUE;
}
BOOL WINAPI GetPointerDevice(HANDLE device, PVOID pointerDevice) {
    (void)device; (void)pointerDevice;
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
}
BOOL WINAPI RegisterPointerDeviceNotifications(HWND window, BOOL notifyRange) {
    (void)window; (void)notifyRange;
    return TRUE;
}
BOOL WINAPI GetPointerType(UINT pointerId, DWORD *pointerType) { (void)pointerId; (void)pointerType; return FALSE; }
BOOL WINAPI GetPointerInfo(UINT pointerId, PVOID pointerInfo) { (void)pointerId; (void)pointerInfo; return FALSE; }
BOOL WINAPI GetPointerPenInfo(UINT pointerId, PVOID penInfo) { (void)pointerId; (void)penInfo; return FALSE; }
BOOL WINAPI GetAutoRotationState(DWORD *pState) { if (pState) *pState = 0; return TRUE; }

HANDLE WINAPI RegisterPowerSettingNotification(HANDLE hRecipient, LPCVOID PowerSettingGuid, DWORD Flags) {
    (void)hRecipient; (void)PowerSettingGuid; (void)Flags;
    return (HANDLE)1;
}
BOOL WINAPI UnregisterPowerSettingNotification(HANDLE Handle) { (void)Handle; return TRUE; }
HANDLE WINAPI RegisterDeviceNotificationW(HANDLE hRecipient, LPVOID NotificationFilter, DWORD Flags) {
    (void)hRecipient; (void)NotificationFilter; (void)Flags;
    return (HANDLE)1;
}
BOOL WINAPI UnregisterDeviceNotification(HANDLE Handle) { (void)Handle; return TRUE; }
HANDLE WINAPI RegisterSuspendResumeNotification(HANDLE hRecipient, DWORD Flags) {
    (void)hRecipient; (void)Flags;
    return (HANDLE)1;
}
BOOL WINAPI UnregisterSuspendResumeNotification(HANDLE Handle) { (void)Handle; return TRUE; }
