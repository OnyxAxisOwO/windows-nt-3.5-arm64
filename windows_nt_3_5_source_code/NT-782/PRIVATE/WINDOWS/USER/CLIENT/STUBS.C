/****************************** Module Header ******************************\
* Module Name: stubs.c
*
* Copyright (c) 1985-91, Microsoft Corporation
*
* This module contains the stubbed APIs
*
* History:
* 12-15-93  FritzS
\***************************************************************************/

#include "precomp.h"
#pragma hdrstop

HWND GetShellWindow(void)
{
    return(NULL);
}


BOOL SetShellWindow(HWND hwnd)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "GetShellWindow: NOT IMPLEMENTED");
    return(FALSE);
}


int SetScrollInfo(HWND hwnd, int nBar, LPSCROLLINFO pInfo, BOOL fRedraw) {

    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "SetScrollInfo: NOT IMPLEMENTED");
    return 0;
}

int GetScrollInfo(HWND hwnd, int nBar, LPSCROLLINFO pInfo) {
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "GetScrollInfo: NOT IMPLEMENTED");
    return 0;
}

WINUSERAPI
BOOL
WINAPI
InsertMenuItemA(
HMENU hMenu,
UINT wIndex,
BOOL fByPosition,
LPCMENUITEMINFOA pInfo) {

    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "InsertMenuItemA: NOT IMPLEMENTED");
    return FALSE;
}

WINUSERAPI
BOOL
WINAPI
InsertMenuItemW (HMENU hMenu, UINT wIndex, BOOL fByPosition, LPCMENUITEMINFOW pInfo) {

    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "InsertMenuItemW: NOT IMPLEMENTED");
    return FALSE;
}

WINUSERAPI
UINT
WINAPI GetMenuDefaultItem(HMENU hMenu, UINT fByPos, UINT gmdiFlags)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "GetMenuDefaultItem: NOT IMPLEMENTED");
    return 0;
}

BOOL SetMenuDefaultItem(HMENU hMenu, UINT wID, UINT flags) {
    (void)hMenu; (void)wID; (void)flags;
    return TRUE;
}

BOOL DrawIconEx(HDC hdc, int x, int y, HICON hIcon,
    int cx, int cy, UINT istepIfAniCur,
    HBRUSH hbrSrc, UINT diFlags) {
    (void)istepIfAniCur; (void)diFlags;
    if (hbrSrc && cx > 0 && cy > 0) {
        RECT rc;
        rc.left = x; rc.top = y; rc.right = x + cx; rc.bottom = y + cy;
        FillRect(hdc, &rc, hbrSrc);
    }
    if (hIcon) {
        return DrawIcon(hdc, x, y, hIcon);
    }
    return TRUE;
}

int DrawTextExA(
        HDC hDC,
        LPCSTR lpString,
        int nCount,
        LPRECT lpRect,
        UINT uFormat,
        LPDRAWTEXTPARAMS lpdtp) {
    (void)lpdtp;
    return DrawTextA(hDC, lpString, nCount, lpRect, uFormat);
}

int DrawTextExW(
        HDC hDC,
        LPCWSTR lpString,
        int nCount,
        LPRECT lpRect,
        UINT uFormat,
        LPDRAWTEXTPARAMS lpdtp) {
    (void)lpdtp;
    return DrawTextW(hDC, lpString, nCount, lpRect, uFormat);
}

BOOL CheckMenuRadioItem(HMENU hMenu, UINT wIDFirst, UINT wIDLast,
        UINT wIDCheck, UINT flags) {
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "CheckMenuRadioItem: NOT IMPLEMENTED");
    return FALSE;
}

BOOL GetMenuItemInfoA(HMENU hMenu, UINT uID, BOOL fByPosition,
    LPMENUITEMINFOA pInfo) {

    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "GetMenuItemInfoA: NOT IMPLEMENTED");
    return FALSE;
}

BOOL GetMenuItemInfoW(HMENU hMenu, UINT uID, BOOL fByPosition,
    LPMENUITEMINFOW pInfo) {

    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "GetMenuItemInfoW: NOT IMPLEMENTED");
    return FALSE;
}

BOOL SetMenuItemInfoA(HMENU hMenu, UINT uID, BOOL fByPosition,
    LPMENUITEMINFOA pInfo) {

    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "SetMenuItemInfoA: NOT IMPLEMENTED");
    return FALSE;
}

BOOL SetMenuItemInfoW(HMENU hMenu, UINT uID, BOOL fByPosition,
    LPMENUITEMINFOW pInfo) {

    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "SetMenuItemInfoW: NOT IMPLEMENTED");
    return FALSE;
}

WINUSERAPI WORD    WINAPI CascadeWindows(HWND hwndParent, UINT wHow, CONST RECT * lpRect, UINT cKids,  const HWND FAR * lpKids) {

    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "CascadeWindows: NOT IMPLEMENTED");
    return 0;
}

BOOL DrawStateA(HDC hDC, HBRUSH hBrush, DRAWSTATEPROC func,
    LPARAM lParam, WPARAM wParam, int x, int y, int cx, int cy, UINT wFlags) {

    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "DrawStateA: NOT IMPLEMENTED");
    return FALSE;
}

BOOL DrawStateW(HDC hDC, HBRUSH hBrush, DRAWSTATEPROC func,
    LPARAM lParam, WPARAM wParam, int x, int y, int cx, int cy, UINT wFlags) {

    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "DrawStateW: NOT IMPLEMENTED");
    return FALSE;
}

WINUSERAPI WORD    WINAPI TileWindows(HWND hwndParent, UINT wHow, CONST RECT * lpRect, UINT cKids, const HWND FAR * lpKids) {

    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "TileWindows: NOT IMPLEMENTED");
    return 0;
}


BOOL TrackPopupMenuEx(HMENU hMenu, UINT fuFlags, int x, int y, HWND hwnd, LPTPMPARAMS lpParams) {
    (void)lpParams;
    return TrackPopupMenu(hMenu, fuFlags, x, y, 0, hwnd, NULL);
}


BOOL WINAPI DrawEdge(HDC hdc, LPRECT qrc, UINT edgeType, UINT grfFlags)
{
    HBRUSH hbr;
    (void)edgeType;
    if (!hdc || !qrc) return FALSE;
    hbr = GetSysColorBrush(COLOR_BTNSHADOW);
    if (hbr) FrameRect(hdc, qrc, hbr);
    if (grfFlags & 0x2000 /* BF_ADJUST */) {
        if (qrc->right - qrc->left >= 2) { qrc->left += 1; qrc->right -= 1; }
        if (qrc->bottom - qrc->top >= 2) { qrc->top += 1; qrc->bottom -= 1; }
    }
    return TRUE;
}


BOOL WINAPI DrawFrameControl(HDC hdc, LPRECT prect, UINT wType, UINT wState)
{
    HBRUSH hbrFace, hbrEdge;
    (void)wType; (void)wState;
    if (!hdc || !prect) return FALSE;
    hbrFace = GetSysColorBrush(COLOR_BTNFACE);
    if (hbrFace) FillRect(hdc, prect, hbrFace);
    hbrEdge = GetSysColorBrush(COLOR_BTNSHADOW);
    if (hbrEdge) FrameRect(hdc, prect, hbrEdge);
    return TRUE;
}


long BroadcastSystemMessage(DWORD dwFlags, LPDWORD lpdwRecipients,
    UINT uiMessage, WPARAM wParam, LPARAM lParam)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "BroadcastSystemMessage: NOT IMPLEMENTED");
    return 0;
}


LPSTR CharNextExA( WORD CodePage, LPCSTR lpCurrentChar, DWORD dwFlags)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "CharNextExA: NOT IMPLEMENTED");
    return(NULL);
}


LPSTR CharNextExW( WORD CodePage, LPCWSTR lpCurrentChar, DWORD dwFlags)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "CharNextExW: NOT IMPLEMENTED");
    return(NULL);
}


LPSTR CharPrevExA( WORD CodePage, LPCSTR lpCurrentChar, DWORD dwFlags)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "CharPrevExA: NOT IMPLEMENTED");
    return(NULL);
}


LPSTR CharPrevExW( WORD CodePage, LPCWSTR lpCurrentChar, DWORD dwFlags)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "CharPrevExW: NOT IMPLEMENTED");
    return(NULL);
}


HWND ChildWindowFromPointEx(HWND hwnd, POINT pt, UINT uFlags)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "ChildWindowFromPointEx: NOT IMPLEMENTED");
    return(NULL);
}
WINUSERAPI
HICON
WINAPI
CopyImage(HANDLE hImage, UINT type,
    int cxNew, int cyNew, UINT flags)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "CopyImage: NOT IMPLEMENTED");
    return(NULL);
}

HICON CreateIconFromResourceEx(PBYTE lpv, DWORD cbSize, BOOL fIcon,
    DWORD dwVer, int cxDesired, int cyDesired, UINT lrDesired)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "CreateIconFromResourceEx: NOT IMPLEMENTED");
    return(NULL);
}

BOOL DrawAnimatedRects(int idAnimation, CONST RECT * lprcStart,
    CONST RECT * lprcEnd, CONST RECT * lprcClip)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "DrawAnimatedRects: NOT IMPLEMENTED");
    return(FALSE);
}


BOOL DrawCaption(HWND hwnd, HDC hdc, CONST RECT * lprc, UINT flags)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "DrawCaption: NOT IMPLEMENTED");
    return(FALSE);
}


HWND FindWindowExA(HWND hwndParent, HWND hwndChild,
    LPCSTR lpszClass, LPCSTR lpszName)
{
    HWND cur;
    if (hwndParent == (HWND)(LONG_PTR)-3 /* HWND_MESSAGE */) {
        hwndParent = NULL;
    }
    if (hwndParent == NULL && hwndChild == NULL) {
        return FindWindowA(lpszClass, lpszName);
    }
    cur = hwndChild ? GetWindow(hwndChild, GW_HWNDNEXT)
                    : (hwndParent ? GetWindow(hwndParent, GW_CHILD) : GetWindow(GetDesktopWindow(), GW_CHILD));
    while (cur != NULL) {
        BOOL match = TRUE;
        if (lpszClass != NULL) {
            if (((ULONG_PTR)lpszClass >> 16) != 0) {
                CHAR cls[256];
                cls[0] = 0;
                GetClassNameA(cur, cls, sizeof(cls));
                if (lstrcmpiA(cls, lpszClass) != 0) match = FALSE;
            }
        }
        if (match && lpszName != NULL) {
            CHAR txt[256];
            txt[0] = 0;
            GetWindowTextA(cur, txt, sizeof(txt));
            if (lstrcmpA(txt, lpszName) != 0) match = FALSE;
        }
        if (match) return cur;
        cur = GetWindow(cur, GW_HWNDNEXT);
    }
    return NULL;
}


HWND FindWindowExW(HWND hwndParent, HWND hwndChild,
    LPCWSTR lpszClass, LPCWSTR lpszName)
{
    HWND cur;
    if (hwndParent == (HWND)(LONG_PTR)-3 /* HWND_MESSAGE */) {
        hwndParent = NULL;
    }
    if (hwndParent == NULL && hwndChild == NULL) {
        return FindWindowW(lpszClass, lpszName);
    }
    cur = hwndChild ? GetWindow(hwndChild, GW_HWNDNEXT)
                    : (hwndParent ? GetWindow(hwndParent, GW_CHILD) : GetWindow(GetDesktopWindow(), GW_CHILD));
    while (cur != NULL) {
        BOOL match = TRUE;
        if (lpszClass != NULL) {
            if (((ULONG_PTR)lpszClass >> 16) != 0) {
                WCHAR cls[256];
                cls[0] = 0;
                GetClassNameW(cur, cls, 256);
                if (lstrcmpiW(cls, lpszClass) != 0) match = FALSE;
            }
        }
        if (match && lpszName != NULL) {
            WCHAR txt[256];
            txt[0] = 0;
            GetWindowTextW(cur, txt, 256);
            if (lstrcmpW(txt, lpszName) != 0) match = FALSE;
        }
        if (match) return cur;
        cur = GetWindow(cur, GW_HWNDNEXT);
    }
    return NULL;
}


BOOL GetClassInfoExA(HINSTANCE hInstance, LPSTR lpszClassName,
    LPWNDCLASSEXA lpwc)
{
    WNDCLASSA wc;
    if (!lpwc) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    RtlZeroMemory(&wc, sizeof(wc));
    if (!GetClassInfoA(hInstance, lpszClassName, &wc)) {
        return FALSE;
    }
    lpwc->cbSize        = sizeof(WNDCLASSEXA);
    lpwc->style         = wc.style;
    lpwc->lpfnWndProc   = wc.lpfnWndProc;
    lpwc->cbClsExtra    = wc.cbClsExtra;
    lpwc->cbWndExtra    = wc.cbWndExtra;
    lpwc->hInstance     = wc.hInstance;
    lpwc->hIcon         = wc.hIcon;
    lpwc->hCursor       = wc.hCursor;
    lpwc->hbrBackground = wc.hbrBackground;
    lpwc->lpszMenuName  = wc.lpszMenuName;
    lpwc->lpszClassName = wc.lpszClassName;
    lpwc->hIconSm       = wc.hIcon;
    return TRUE;
}


BOOL GetClassInfoExW(HINSTANCE hInstance, LPWSTR lpszClassName,
    LPWNDCLASSEXW lpwc)
{
    WNDCLASSW wc;
    if (!lpwc) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    RtlZeroMemory(&wc, sizeof(wc));
    if (!GetClassInfoW(hInstance, lpszClassName, &wc)) {
        return FALSE;
    }
    lpwc->cbSize        = sizeof(WNDCLASSEXW);
    lpwc->style         = wc.style;
    lpwc->lpfnWndProc   = wc.lpfnWndProc;
    lpwc->cbClsExtra    = wc.cbClsExtra;
    lpwc->cbWndExtra    = wc.cbWndExtra;
    lpwc->hInstance     = wc.hInstance;
    lpwc->hIcon         = wc.hIcon;
    lpwc->hCursor       = wc.hCursor;
    lpwc->hbrBackground = wc.hbrBackground;
    lpwc->lpszMenuName  = wc.lpszMenuName;
    lpwc->lpszClassName = wc.lpszClassName;
    lpwc->hIconSm       = wc.hIcon;
    return TRUE;
}

HKL GetKeyboardLayout(DWORD dw)
{
    (void)dw;
    return (HKL)(ULONG_PTR)0x04090409ULL;
}

WORD GetKeyboardLayoutList(UINT ui, HKL * phkl)
{
    if (ui >= 1 && phkl != NULL) {
        phkl[0] = (HKL)(ULONG_PTR)0x04090409ULL;
    }
    return 1;
}


DWORD GetMenuContextHelpId(HMENU hMenu)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "GetMenuContextHelpId: NOT IMPLEMENTED");
    return(0);
}


BOOL GetMenuItemRect(HWND hWnd, HMENU hMenu, UINT uItem, LPRECT lprcItem)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "GetMenuItemRect: NOT IMPLEMENTED");
    return(FALSE);
}


HBRUSH GetSysColorBrush(int nIndex)
{
    static HBRUSH s_brushes[32];
    static COLORREF s_colors[32];
    COLORREF c;
    if (nIndex < 0 || nIndex >= 32) {
        return NULL;
    }
    c = GetSysColor(nIndex);
    if (!s_brushes[nIndex] || s_colors[nIndex] != c) {
        HBRUSH hbr = CreateSolidBrush(c);
        if (hbr) {
            if (s_brushes[nIndex]) DeleteObject(s_brushes[nIndex]);
            s_brushes[nIndex] = hbr;
            s_colors[nIndex] = c;
        }
    }
    return s_brushes[nIndex];
}


DWORD GetWindowContextHelpId(HWND hwnd)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "GetWindowContextHelpId: NOT IMPLEMENTED");
    return(0);
}

// InitSharedTable ???

HANDLE LoadImageW(HINSTANCE hInstance, LPCWSTR lpwstr, UINT ui, int x,
        int y, UINT ui2)
{
    (void)x; (void)y; (void)ui2;
    if (ui == 1 /* IMAGE_ICON */) return (HANDLE)LoadIconW(hInstance, lpwstr);
    if (ui == 2 /* IMAGE_CURSOR */) return (HANDLE)LoadCursorW(hInstance, lpwstr);
    if (ui == 0 /* IMAGE_BITMAP */) return (HANDLE)LoadBitmapW(hInstance, lpwstr);
    return NULL;
}


HANDLE WINAPI LoadImageA(HINSTANCE hInstance, LPCSTR psz, UINT ui1, int x,
        int y, UINT ui2)
{
    (void)x; (void)y; (void)ui2;
    if (ui1 == 1 /* IMAGE_ICON */) return (HANDLE)LoadIconA(hInstance, psz);
    if (ui1 == 2 /* IMAGE_CURSOR */) return (HANDLE)LoadCursorA(hInstance, psz);
    if (ui1 == 0 /* IMAGE_BITMAP */) return (HANDLE)LoadBitmapA(hInstance, psz);
    return NULL;
}

WINUSERAPI
int
WINAPI
LookupIconIdFromDirectoryEx(
    PBYTE presbits,
    BOOL  fIcon,
    int   cxDesired,
    int   cyDesired,
    UINT  Flags)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "LookupIconIdFromDirectoryEx: NOT IMPLEMENTED");
    return(0);
}


UINT MapVirtualKeyExA(UINT uCode, UINT uMapType, DWORD dwhkl)
{
    (void)dwhkl;
    return MapVirtualKeyA(uCode, uMapType);
}


int MenuItemFromPoint(HWND hWnd, HMENU hMenu, POINT ptScreen)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "MenuItemFromPoint: NOT IMPLEMENTED");
    return(0);
}


int MessageBoxIndirectW(PMSGBOXPARAMSW lpmbp)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "MessageBoxIndirectW: NOT IMPLEMENTED");
    return 0;
}


int MessageBoxIndirectA(PMSGBOXPARAMSA lpmbp)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "MessageBoxIndirectA: NOT IMPLEMENTED");
    return 0;
}


// ModifyAccess ???

BOOL PaintDesktop(HDC hdc)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "PaintDesktop: NOT IMPLEMENTED");
    return(FALSE);
}


BOOL PlaySoundEvent(int idSound)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "PlaySoundEvent: NOT IMPLEMENTED");
    return(FALSE);
}


ATOM RegisterClassExW(const WNDCLASSEXW * pwcex)
{
    WNDCLASSW wc;
    if (!pwcex || pwcex->cbSize != sizeof(WNDCLASSEXW)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return (ATOM)0;
    }
    wc.style         = pwcex->style;
    wc.lpfnWndProc   = pwcex->lpfnWndProc;
    wc.cbClsExtra    = pwcex->cbClsExtra;
    wc.cbWndExtra    = pwcex->cbWndExtra;
    wc.hInstance     = pwcex->hInstance;
    wc.hIcon         = pwcex->hIcon ? pwcex->hIcon : pwcex->hIconSm;
    wc.hCursor       = pwcex->hCursor;
    wc.hbrBackground = pwcex->hbrBackground;
    wc.lpszMenuName  = pwcex->lpszMenuName;
    wc.lpszClassName = pwcex->lpszClassName;
    return RegisterClassW(&wc);
}


ATOM RegisterClassExA(const WNDCLASSEXA * pwcex)
{
    WNDCLASSA wc;
    if (!pwcex || pwcex->cbSize != sizeof(WNDCLASSEXA)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return (ATOM)0;
    }
    wc.style         = pwcex->style;
    wc.lpfnWndProc   = pwcex->lpfnWndProc;
    wc.cbClsExtra    = pwcex->cbClsExtra;
    wc.cbWndExtra    = pwcex->cbWndExtra;
    wc.hInstance     = pwcex->hInstance;
    wc.hIcon         = pwcex->hIcon ? pwcex->hIcon : pwcex->hIconSm;
    wc.hCursor       = pwcex->hCursor;
    wc.hbrBackground = pwcex->hbrBackground;
    wc.lpszMenuName  = pwcex->lpszMenuName;
    wc.lpszClassName = pwcex->lpszClassName;
    return RegisterClassA(&wc);
}


BOOL ResetDisplay(void)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "ResetDisplay: NOT IMPLEMENTED");
    return(FALSE);
}

// SetDesktopBitmap ???


BOOL SetMenuContextHelpId(HMENU hMenu, DWORD idMenu)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "SetMenuContextHelpId: NOT IMPLEMENTED");
    return(FALSE);
}


LPARAM SetMessageExtraInfo(LPARAM lParam)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "SetMessageExtraInfo: NOT IMPLEMENTED");
    return(lParam);
}


HANDLE SetSysColorsTemp(COLORREF * pColor, HBRUSH * phBrush, UINT wCnt)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "SetSysColorsTemp: NOT IMPLEMENTED");
    return(NULL);
}


BOOL SetWindowContextHelpId(HWND hwnd, DWORD dwId)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "SetWindowContextHelpId: NOT IMPLEMENTED");
    return(FALSE);
}


BOOL ShowWindowAsync(HWND hWnd, int nCmdShow)
{
    return ShowWindow(hWnd, nCmdShow);
}


int ToAsciiEx(UINT uVirtKey, UINT uScanCode, PBYTE lpKeyState, LPWORD lpChar,
    UINT uFlags, HKL dwHKL)
{
    (void)dwHKL;
    return ToAscii(uVirtKey, uScanCode, lpKeyState, lpChar, uFlags);
}


BOOL TranslateCharsetInfo( DWORD *lpSrc, PCHARSETINFO lpCs,
        DWORD dwFlags)
{
    SRIP0(ERROR_CALL_NOT_IMPLEMENTED, "TranslateCharsetInfo: NOT IMPLEMENTED");
    return(FALSE);
}

WINUSERAPI
SHORT
WINAPI VkKeyScanExA(
    CHAR  ch,
    DWORD   dwhkl)
{
    (void)dwhkl;
    return VkKeyScanA(ch);
}

WINUSERAPI
SHORT
WINAPI VkKeyScanExW(
    WCHAR  ch,
    DWORD   dwhkl)
{
    (void)dwhkl;
    return VkKeyScanW(ch);
}

// Wndproc_Callback ???
