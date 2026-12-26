/*
 * Authentic Win32 Bringup WINLOGON.EXE for Windows NT 3.5 ARM64.
 *
 * Performs the authentic NT 3.5 WinStation / Desktop initialization sequence
 * (from NT-782/PRIVATE/WINDOWS/USER/WINLOGON/SECURITY.C):
 *   1. RegisterLogonProcess(pid, TRUE)
 *   2. CreateWindowStationW(L"WinSta0", 0, MAXIMUM_ALLOWED, NULL)
 *        -> triggers USER/SERVER InitWinStaDevices() (fonts, bitmaps, cursors,
 *           KBDUS.DLL, RawInputThread on \Device\KeyboardClass0 & PointerClass0)
 *   3. SetProcessWindowStation(hwinsta)
 *   4. CreateDesktopW(L"Default", NULL, NULL, 0, MAXIMUM_ALLOWED, NULL)
 *   5. SetThreadDesktop(hdesk) + SwitchDesktop(hdesk)
 *   6. Register hidden LogonNotify window via SetLogonNotifyWindow(hwinsta, hwnd)
 *      to handle WM_LOGONNOTIFY(LOGON_LOGOFF) -> NtShutdownSystem(PowerOff/Reboot)
 *      when Program Manager triggers File -> Shutdown / Logoff.
 *   7. Launches populated PROGMAN.EXE on WinSta0\Default (fallback WINVER / WIN32TST).
 */
#define UNICODE
#define _UNICODE
#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <windows.h>
#include <winuserp.h>

static BOOL LaunchAppOnDesktop(LPCWSTR appPath, LPCWSTR cmdLine)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR cmdBuf[260];
    int i = 0;

    RtlZeroMemory(&si, sizeof(si));
    RtlZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    si.lpDesktop = L"WinSta0\\Default";
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNORMAL;

    if (cmdLine) {
        while (cmdLine[i] && i < 259) {
            cmdBuf[i] = cmdLine[i];
            i++;
        }
    }
    cmdBuf[i] = 0;

    if (!CreateProcessW(
            appPath,
            cmdLine ? cmdBuf : NULL,
            NULL, NULL, FALSE,
            0, NULL, NULL,
            &si, &pi)) {
        return FALSE;
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return TRUE;
}

static LRESULT CALLBACK WinlogonNotifyWndProc(
    HWND hwnd,
    UINT msg,
    WPARAM wParam,
    LPARAM lParam)
{
    if (msg == WM_LOGONNOTIFY && wParam == LOGON_LOGOFF) {
        DWORD dwFlags = (DWORD)lParam;
        SHUTDOWN_ACTION action = (dwFlags & EWX_REBOOT) ? ShutdownReboot : ShutdownPowerOff;
        DbgPrint("WINLOGON(ARM64): WM_LOGONNOTIFY LOGON_LOGOFF flags=0x%lx -> NtShutdownSystem(%d)\n",
                 dwFlags, (int)action);
        if (dwFlags & (EWX_SHUTDOWN | EWX_POWEROFF | EWX_REBOOT)) {
            BOOLEAN wasEnabled = FALSE;
            NTSTATUS stPriv = RtlAdjustPrivilege(SE_SHUTDOWN_PRIVILEGE, TRUE, FALSE, &wasEnabled);
            NTSTATUS stShut = NtShutdownSystem(action);
            DbgPrint("WINLOGON(ARM64): RtlAdjustPrivilege=0x%08lx NtShutdownSystem=0x%08lx\n",
                     (ULONG)stPriv, (ULONG)stShut);
        } else {
            /* Plain Logoff on standalone desktop: cleanly relaunch Program Manager */
            LaunchAppOnDesktop(L"C:\\NT\\SYSTEM32\\PROGMAN.EXE", L"C:\\NT\\SYSTEM32\\PROGMAN.EXE");
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmd, int nShow)
{
    HWINSTA hwinsta;
    HDESK hdesk;
    DWORD pid;
    MSG msg;
    WNDCLASSW wc;
    HWND hwndNotify;
    BOOL launched = FALSE;

    (void)hPrev; (void)lpCmd; (void)nShow;

    pid = (DWORD)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueProcess;
    DbgPrint("WINLOGON(ARM64): RegisterLogonProcess(pid=%lu)\n", pid);
    RegisterLogonProcess(pid, TRUE);

    hwinsta = CreateWindowStationW(L"WinSta0", 0, MAXIMUM_ALLOWED, NULL);
    if (!hwinsta) {
        DbgPrint("WINLOGON(ARM64): CreateWindowStationW FAILED err=%lu\n", GetLastError());
        return 1;
    }

    if (!SetProcessWindowStation(hwinsta)) {
        DbgPrint("WINLOGON(ARM64): SetProcessWindowStation FAILED err=%lu\n", GetLastError());
        return 2;
    }

    hdesk = CreateDesktopW(L"Default", NULL, NULL, 0, MAXIMUM_ALLOWED, NULL);
    if (!hdesk) {
        DbgPrint("WINLOGON(ARM64): CreateDesktopW FAILED err=%lu\n", GetLastError());
        return 3;
    }

    if (!SetThreadDesktop(hdesk)) {
        DbgPrint("WINLOGON(ARM64): SetThreadDesktop FAILED err=%lu\n", GetLastError());
        return 4;
    }

    if (!SwitchDesktop(hdesk)) {
        DbgPrint("WINLOGON(ARM64): SwitchDesktop FAILED err=%lu\n", GetLastError());
        return 5;
    }

    UpdatePerUserSystemParameters(TRUE);

    /* Register LogonNotify window so Program Manager File->Shutdown triggers NtShutdownSystem */
    RtlZeroMemory(&wc, sizeof(wc));
    wc.lpfnWndProc = WinlogonNotifyWndProc;
    wc.hInstance = hInst;
    wc.lpszClassName = L"WinlogonNotifyWnd";
    RegisterClassW(&wc);
    hwndNotify = CreateWindowExW(0, L"WinlogonNotifyWnd", L"Winlogon",
                                 WS_OVERLAPPED, 0, 0, 0, 0,
                                 NULL, NULL, hInst, NULL);
    if (hwndNotify) {
        SetLogonNotifyWindow(hwinsta, hwndNotify);
    }

    DbgPrint("WINLOGON(ARM64): WinSta0\\Default active! Launching NT 3.5 Program Manager...\n");

    /* Boot cleanly into populated Program Manager (Main, Accessories, Games) */
    if (LaunchAppOnDesktop(L"C:\\NT\\SYSTEM32\\PROGMAN.EXE", L"C:\\NT\\SYSTEM32\\PROGMAN.EXE") ||
        LaunchAppOnDesktop(NULL, L"PROGMAN.EXE")) {
        DbgPrint("WINLOGON(ARM64): Launched PROGMAN.EXE\n");
        launched = TRUE;
    } else {
        DbgPrint("WINLOGON(ARM64): PROGMAN.EXE launch failed err=%lu\n", GetLastError());
    }
    if (!launched) {
        if (LaunchAppOnDesktop(L"C:\\NT\\SYSTEM32\\WINVER.EXE", L"C:\\NT\\SYSTEM32\\WINVER.EXE") ||
            LaunchAppOnDesktop(NULL, L"WINVER.EXE")) {
            DbgPrint("WINLOGON(ARM64): Launched WINVER.EXE fallback\n");
            launched = TRUE;
        }
    }
    if (!launched) {
        if (LaunchAppOnDesktop(L"C:\\NT\\SYSTEM32\\WIN32TST.EXE", L"C:\\NT\\SYSTEM32\\WIN32TST.EXE") ||
            LaunchAppOnDesktop(NULL, L"WIN32TST.EXE")) {
            DbgPrint("WINLOGON(ARM64): Launched WIN32TST.EXE fallback\n");
        }
    }

    /* Keep WinSta0 & Default desktop alive and service WM_LOGONNOTIFY */
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    return 0;
}
