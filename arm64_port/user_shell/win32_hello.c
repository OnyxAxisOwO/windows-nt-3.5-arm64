/*
 * Minimal Authentic Win32 Bringup Application (WIN32TST.EXE)
 * Windows NT 3.5 (Build 782) ARM64 Port
 *
 * Exercises real USER32.DLL + GDI32.DLL + WINSRV.DLL + KBDUS.DLL + FRAMEBUF.DLL:
 *  - Real top-level overlapped window with caption, border, sysmenu, min/max
 *  - Child PUSHBUTTON control ("Click Me" / "About NT 3.5")
 *  - Live mouse coordinate & click counter display
 *  - Live keyboard text echo (WM_CHAR / WM_KEYDOWN)
 *  - Full GDI text + colored rectangles + repaint on input
 */
#define UNICODE
#define _UNICODE
#include <windows.h>

#define ID_BTN_CLICK   101
#define ID_BTN_ABOUT   102

static int g_clickCount = 0;
static int g_mouseX = 0;
static int g_mouseY = 0;
static int g_mouseMoves = 0;
static int g_keyCount = 0;
static WCHAR g_typedBuf[128] = L"Type here or click the window...";
static int g_typedLen = 0;
static BOOL g_hasTyped = FALSE;

static void FormatUInt(WCHAR *dst, int val)
{
    WCHAR tmp[16];
    int n = 0, i = 0;
    if (val < 0) {
        *dst++ = L'-';
        val = -val;
    }
    if (val == 0) {
        dst[0] = L'0';
        dst[1] = 0;
        return;
    }
    while (val > 0 && n < 15) {
        tmp[n++] = (WCHAR)(L'0' + (val % 10));
        val /= 10;
    }
    while (n > 0) {
        dst[i++] = tmp[--n];
    }
    dst[i] = 0;
}

static void AppendStr(WCHAR *dst, const WCHAR *src)
{
    while (*dst) dst++;
    while (*src) *dst++ = *src++;
    *dst = 0;
}

static LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg) {
    case WM_CREATE:
        CreateWindowExW(
            0, L"BUTTON", L"Test Click",
            WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON,
            24, 210, 140, 34,
            hwnd, (HMENU)ID_BTN_CLICK,
            ((LPCREATESTRUCTW)lParam)->hInstance, NULL);
        CreateWindowExW(
            0, L"BUTTON", L"NT 3.5 Info",
            WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON,
            184, 210, 140, 34,
            hwnd, (HMENU)ID_BTN_ABOUT,
            ((LPCREATESTRUCTW)lParam)->hInstance, NULL);
        return 0;

    case WM_COMMAND:
        if (LOWORD(wParam) == ID_BTN_CLICK) {
            g_clickCount++;
            InvalidateRect(hwnd, NULL, TRUE);
            return 0;
        } else if (LOWORD(wParam) == ID_BTN_ABOUT) {
            MessageBoxW(hwnd,
                L"Microsoft Windows NT 3.5 (Build 782)\nARM64 Native Port (CSRSS + WINSRV + USER32 + GDI32 + FRAMEBUF)",
                L"About Windows NT 3.5 ARM64",
                MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        break;

    case WM_MOUSEMOVE:
        g_mouseX = (int)(short)LOWORD(lParam);
        g_mouseY = (int)(short)HIWORD(lParam);
        g_mouseMoves++;
        InvalidateRect(hwnd, NULL, FALSE);
        return 0;

    case WM_LBUTTONDOWN:
        g_clickCount++;
        g_mouseX = (int)(short)LOWORD(lParam);
        g_mouseY = (int)(short)HIWORD(lParam);
        InvalidateRect(hwnd, NULL, TRUE);
        return 0;

    case WM_CHAR:
        g_keyCount++;
        if (!g_hasTyped) {
            g_hasTyped = TRUE;
            g_typedLen = 0;
            g_typedBuf[0] = 0;
        }
        if (wParam == L'\b') {
            if (g_typedLen > 0) g_typedBuf[--g_typedLen] = 0;
        } else if (wParam >= 32 && wParam < 127 && g_typedLen < 120) {
            g_typedBuf[g_typedLen++] = (WCHAR)wParam;
            g_typedBuf[g_typedLen] = 0;
        }
        InvalidateRect(hwnd, NULL, TRUE);
        return 0;

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rcClient, rcBanner, rcBox;
        HBRUSH hbrBanner, hbrBg, hbrBox;
        WCHAR line[160], num[24];

        GetClientRect(hwnd, &rcClient);
        hbrBg = CreateSolidBrush(RGB(192, 192, 192));
        FillRect(hdc, &rcClient, hbrBg);
        DeleteObject(hbrBg);

        /* Classic NT 3.5 navy header banner */
        rcBanner.left = 16; rcBanner.top = 14;
        rcBanner.right = rcClient.right - 16; rcBanner.bottom = 62;
        hbrBanner = CreateSolidBrush(RGB(0, 0, 128));
        FillRect(hdc, &rcBanner, hbrBanner);
        DeleteObject(hbrBanner);

        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, RGB(255, 255, 255));
        TextOutW(hdc, 28, 28, L"Windows NT 3.5 (Build 782) - ARM64 Native Win32 Desktop", 55);

        /* Status lines */
        SetTextColor(hdc, RGB(0, 0, 0));
        line[0] = 0;
        AppendStr(line, L"Mouse: (");
        FormatUInt(num, g_mouseX); AppendStr(line, num);
        AppendStr(line, L", ");
        FormatUInt(num, g_mouseY); AppendStr(line, num);
        AppendStr(line, L")   Moves: ");
        FormatUInt(num, g_mouseMoves); AppendStr(line, num);
        AppendStr(line, L"   Clicks: ");
        FormatUInt(num, g_clickCount); AppendStr(line, num);
        TextOutW(hdc, 24, 82, line, lstrlenW(line));

        line[0] = 0;
        AppendStr(line, L"Keyboard Events: ");
        FormatUInt(num, g_keyCount); AppendStr(line, num);
        TextOutW(hdc, 24, 110, line, lstrlenW(line));

        /* White input display box */
        rcBox.left = 24; rcBox.top = 140;
        rcBox.right = rcClient.right - 24; rcBox.bottom = 186;
        hbrBox = CreateSolidBrush(RGB(255, 255, 255));
        FillRect(hdc, &rcBox, hbrBox);
        DeleteObject(hbrBox);
        FrameRect(hdc, &rcBox, (HBRUSH)GetStockObject(BLACK_BRUSH));
        SetTextColor(hdc, RGB(0, 0, 128));
        TextOutW(hdc, 34, 154, g_typedBuf, lstrlenW(g_typedBuf));

        EndPaint(hwnd, &ps);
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
    WNDCLASSW wc;
    HWND hwnd;
    MSG msg;

    (void)hPrev; (void)lpCmd;

    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainWndProc;
    wc.cbClsExtra = 0;
    wc.cbWndExtra = 0;
    wc.hInstance = hInst;
    wc.hIcon = LoadIconW(NULL, IDI_APPLICATION);
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszMenuName = NULL;
    wc.lpszClassName = L"NT35Arm64BringupClass";

    if (!RegisterClassW(&wc)) {
        return 1;
    }

    hwnd = CreateWindowExW(
        0,
        L"NT35Arm64BringupClass",
        L"Windows NT 3.5 ARM64",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        140, 110, 680, 320,
        NULL, NULL, hInst, NULL);

    if (!hwnd) {
        return 2;
    }

    ShowWindow(hwnd, nShow ? nShow : SW_SHOWNORMAL);
    UpdateWindow(hwnd);

    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return (int)msg.wParam;
}
