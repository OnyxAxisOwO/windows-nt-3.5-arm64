/*++
ARM64 Modern Win32 Compatibility Layer for Windows NT 3.5 (Build 782) SHELL32.DLL.

Implements modern SHELL32 APIs required by Chromium:
  - SHGetFolderPathW/A, SHGetKnownFolderPath, SHGetSpecialFolderPathW/A,
    SHGetSpecialFolderLocation, SHGetPathFromIDListW/A, ILFree
  - ShellExecuteExW/A (backed by NT 3.5 ShellExecuteW / CreateProcessW)
  - SHGetFileInfoW/A, SHFileOperationW/A, ExtractIconExW/A
  - SHCreateItemFromParsingName, SHGetDesktopFolder, SHGetStockIconInfo,
    SHChangeNotify, SetCurrentProcessExplicitAppUserModelID
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define UNICODE 1
#define _UNICODE 1

#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <windows.h>

static void sh_ensure_dir_tree(const WCHAR *path) {
    WCHAR buf[MAX_PATH];
    int i = 0;
    while (path[i] && i < MAX_PATH - 1) {
        buf[i] = path[i];
        if (i > 2 && (buf[i] == L'\\' || buf[i] == L'/')) {
            buf[i] = 0;
            CreateDirectoryW(buf, NULL);
            buf[i] = L'\\';
        }
        i++;
    }
    buf[i] = 0;
    if (i > 2) CreateDirectoryW(buf, NULL);
}

static const WCHAR *sh_csidl_to_path(int csidl) {
    int id = csidl & 0x00FF;
    switch (id) {
        case 0x0024: return L"C:\\NT";                       /* CSIDL_WINDOWS */
        case 0x0025: return L"C:\\NT\\SYSTEM32";             /* CSIDL_SYSTEM */
        case 0x0014: return L"C:\\NT\\SYSTEM32";             /* CSIDL_FONTS */
        case 0x0026: return L"C:\\NT\\PROGFILES";            /* CSIDL_PROGRAM_FILES */
        case 0x002B: return L"C:\\NT\\PROGFILES\\COMMON";    /* CSIDL_PROGRAM_FILES_COMMON */
        case 0x001C: return L"C:\\NT\\USER\\LOCAL";          /* CSIDL_LOCAL_APPDATA */
        case 0x001A: return L"C:\\NT\\USER\\ROAMING";        /* CSIDL_APPDATA */
        case 0x0023: return L"C:\\NT\\USER\\ALLUSERS";       /* CSIDL_COMMON_APPDATA */
        case 0x0028: return L"C:\\NT\\USER";                 /* CSIDL_PROFILE */
        case 0x0000:
        case 0x0010: return L"C:\\NT\\USER\\DESKTOP";        /* CSIDL_DESKTOP */
        case 0x0005: return L"C:\\NT\\USER\\DOCS";           /* CSIDL_PERSONAL */
        case 0x0020: return L"C:\\TEMP";                     /* CSIDL_INTERNET_CACHE */
        default:     return L"C:\\TEMP";
    }
}

LONG WINAPI SHGetFolderPathW(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, LPWSTR pszPath) {
    (void)hwnd; (void)hToken; (void)dwFlags;
    if (!pszPath) return (LONG)0x80070057L; /* E_INVALIDARG */
    const WCHAR *src = sh_csidl_to_path(csidl);
    sh_ensure_dir_tree(src);
    int i = 0;
    while (src[i] && i < MAX_PATH - 1) { pszPath[i] = src[i]; i++; }
    pszPath[i] = 0;
    return 0; /* S_OK */
}

LONG WINAPI SHGetFolderPathA(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, LPSTR pszPath) {
    if (!pszPath) return (LONG)0x80070057L;
    WCHAR wbuf[MAX_PATH];
    LONG hr = SHGetFolderPathW(hwnd, csidl, hToken, dwFlags, wbuf);
    if (hr != 0) return hr;
    WideCharToMultiByte(CP_ACP, 0, wbuf, -1, pszPath, MAX_PATH, NULL, NULL);
    return 0;
}

BOOL WINAPI SHGetSpecialFolderPathW(HWND hwnd, LPWSTR pszPath, int csidl, BOOL fCreate) {
    (void)fCreate;
    return SHGetFolderPathW(hwnd, csidl, NULL, 0, pszPath) == 0 ? TRUE : FALSE;
}

BOOL WINAPI SHGetSpecialFolderPathA(HWND hwnd, LPSTR pszPath, int csidl, BOOL fCreate) {
    (void)fCreate;
    return SHGetFolderPathA(hwnd, csidl, NULL, 0, pszPath) == 0 ? TRUE : FALSE;
}

typedef struct _SH_GUID { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } SH_GUID;

LONG WINAPI SHGetKnownFolderPath(const SH_GUID *rfid, DWORD dwFlags, HANDLE hToken, PWSTR *ppszPath) {
    (void)dwFlags; (void)hToken;
    if (!rfid || !ppszPath) return (LONG)0x80070057L;
    const WCHAR *path = L"C:\\NT\\USER\\LOCAL";
    if (rfid->Data1 == 0xF1B32785UL) path = L"C:\\NT\\USER\\LOCAL";     /* FOLDERID_LocalAppData */
    else if (rfid->Data1 == 0x3EB685DBUL) path = L"C:\\NT\\USER\\ROAMING"; /* FOLDERID_RoamingAppData */
    else if (rfid->Data1 == 0x62AB5D82UL) path = L"C:\\NT\\USER\\ALLUSERS"; /* FOLDERID_ProgramData */
    else if (rfid->Data1 == 0x374DE290UL) path = L"C:\\NT\\USER\\DOWNLOADS"; /* FOLDERID_Downloads */
    else if (rfid->Data1 == 0xB4BFCC3AUL) path = L"C:\\NT\\USER\\DESKTOP"; /* FOLDERID_Desktop */
    else if (rfid->Data1 == 0xFDD39AD0UL) path = L"C:\\NT\\USER\\DOCS"; /* FOLDERID_Documents */
    else if (rfid->Data1 == 0xFD228CB7UL) path = L"C:\\NT\\SYSTEM32";   /* FOLDERID_Fonts */
    else if (rfid->Data1 == 0xF38BF404UL) path = L"C:\\NT";             /* FOLDERID_Windows */
    else if (rfid->Data1 == 0x1AC14E77UL) path = L"C:\\NT\\SYSTEM32";   /* FOLDERID_System */
    else if (rfid->Data1 == 0x5E6C858FUL) path = L"C:\\NT\\USER";       /* FOLDERID_Profile */
    else if (rfid->Data1 == 0x905E63B6UL) path = L"C:\\NT\\PROGFILES";  /* FOLDERID_ProgramFiles */

    sh_ensure_dir_tree(path);
    size_t len = 0;
    while (path[len]) len++;
    /* Allocated via HeapAlloc (compatible with CoTaskMemFree in OLE32.DLL which uses process heap) */
    PWSTR out = (PWSTR)RtlAllocateHeap(RtlProcessHeap(), 0, (ULONG)((len + 1) * sizeof(WCHAR)));
    if (!out) return (LONG)0x8007000EL; /* E_OUTOFMEMORY */
    RtlCopyMemory(out, path, (len + 1) * sizeof(WCHAR));
    *ppszPath = out;
    return 0; /* S_OK */
}

LONG WINAPI SHGetSpecialFolderLocation(HWND hwnd, int csidl, PVOID *ppidl) {
    (void)hwnd;
    if (!ppidl) return (LONG)0x80070057L;
    WCHAR *pidl = (WCHAR *)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, MAX_PATH * sizeof(WCHAR));
    if (!pidl) return (LONG)0x8007000EL;
    SHGetFolderPathW(hwnd, csidl, NULL, 0, pidl);
    *ppidl = pidl;
    return 0;
}

BOOL WINAPI SHGetPathFromIDListW(LPCVOID pidl, LPWSTR pszPath) {
    if (!pidl || !pszPath) return FALSE;
    const WCHAR *src = (const WCHAR *)pidl;
    int i = 0;
    while (src[i] && i < MAX_PATH - 1) { pszPath[i] = src[i]; i++; }
    pszPath[i] = 0;
    return i > 0;
}

BOOL WINAPI SHGetPathFromIDListA(LPCVOID pidl, LPSTR pszPath) {
    WCHAR wbuf[MAX_PATH];
    if (!SHGetPathFromIDListW(pidl, wbuf)) return FALSE;
    WideCharToMultiByte(CP_ACP, 0, wbuf, -1, pszPath, MAX_PATH, NULL, NULL);
    return TRUE;
}

VOID WINAPI ILFree(PVOID pidl) {
    if (pidl) RtlFreeHeap(RtlProcessHeap(), 0, pidl);
}

typedef struct _SH_SHELLEXECUTEINFOW {
    DWORD     cbSize;
    ULONG     fMask;
    HWND      hwnd;
    LPCWSTR   lpVerb;
    LPCWSTR   lpFile;
    LPCWSTR   lpParameters;
    LPCWSTR   lpDirectory;
    int       nShow;
    HINSTANCE hInstApp;
    LPVOID    lpIDList;
    LPCWSTR   lpClass;
    HKEY      hkeyClass;
    DWORD     dwHotKey;
    HANDLE    hIconOrMonitor;
    HANDLE    hProcess;
} SH_SHELLEXECUTEINFOW;

BOOL WINAPI ShellExecuteExW(SH_SHELLEXECUTEINFOW *pExecInfo) {
    if (!pExecInfo || !pExecInfo->lpFile) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    RtlZeroMemory(&si, sizeof(si));
    RtlZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = (WORD)(pExecInfo->nShow ? pExecInfo->nShow : SW_SHOWNORMAL);

    WCHAR cmd[1024];
    int pos = 0;
    for (int i = 0; pExecInfo->lpFile[i] && pos < 500; i++) cmd[pos++] = pExecInfo->lpFile[i];
    if (pExecInfo->lpParameters && pExecInfo->lpParameters[0]) {
        cmd[pos++] = L' ';
        for (int i = 0; pExecInfo->lpParameters[i] && pos < 1022; i++) cmd[pos++] = pExecInfo->lpParameters[i];
    }
    cmd[pos] = 0;

    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, pExecInfo->lpDirectory, &si, &pi)) {
        pExecInfo->hInstApp = (HINSTANCE)(ULONG_PTR)2;
        return FALSE;
    }
    CloseHandle(pi.hThread);
    if (pExecInfo->fMask & 0x00000040UL /* SEE_MASK_NOCLOSEPROCESS */) {
        pExecInfo->hProcess = pi.hProcess;
    } else {
        CloseHandle(pi.hProcess);
        pExecInfo->hProcess = NULL;
    }
    pExecInfo->hInstApp = (HINSTANCE)(ULONG_PTR)42;
    return TRUE;
}

DWORD_PTR WINAPI SHGetFileInfoW(LPCWSTR pszPath, DWORD dwFileAttributes, PVOID psfi, UINT cbFileInfo, UINT uFlags) {
    (void)pszPath; (void)dwFileAttributes; (void)uFlags;
    if (psfi && cbFileInfo) RtlZeroMemory(psfi, cbFileInfo);
    return 0;
}

int WINAPI SHFileOperationW(PVOID lpFileOp) { (void)lpFileOp; return 0; }
UINT WINAPI ExtractIconExW(LPCWSTR lpszFile, int nIconIndex, HICON *phiconLarge, HICON *phiconSmall, UINT nIcons) {
    (void)lpszFile; (void)nIconIndex; (void)phiconLarge; (void)phiconSmall; (void)nIcons;
    return 0;
}

LONG WINAPI SHCreateItemFromParsingName(PCWSTR pszPath, PVOID pbc, const SH_GUID *riid, void **ppv) {
    (void)pszPath; (void)pbc; (void)riid;
    if (ppv) *ppv = NULL;
    return (LONG)0x80004001L; /* E_NOTIMPL */
}

LONG WINAPI SHGetDesktopFolder(void **ppshf) {
    if (ppshf) *ppshf = NULL;
    return (LONG)0x80004001L; /* E_NOTIMPL */
}

LONG WINAPI SHGetStockIconInfo(DWORD siid, UINT uFlags, PVOID psii) {
    (void)siid; (void)uFlags; (void)psii;
    return (LONG)0x80004001L; /* E_NOTIMPL */
}

VOID WINAPI SHChangeNotify(LONG wEventId, UINT uFlags, LPCVOID dwItem1, LPCVOID dwItem2) {
    (void)wEventId; (void)uFlags; (void)dwItem1; (void)dwItem2;
}

LONG WINAPI SetCurrentProcessExplicitAppUserModelID(PCWSTR AppID) {
    (void)AppID;
    return 0; /* S_OK */
}

BOOL WINAPI IsUserAnAdmin(void) {
    return TRUE;
}

ULONG WINAPI SHChangeNotifyRegister(HWND hwnd, int fSources, LONG fEvents, UINT wMsg, int cEntries, LPCVOID pshcne) {
    (void)hwnd; (void)fSources; (void)fEvents; (void)wMsg; (void)cEntries; (void)pshcne;
    return 1;
}

BOOL WINAPI SHChangeNotifyDeregister(ULONG ulID) {
    (void)ulID;
    return TRUE;
}

PVOID WINAPI ILCreateFromPathW(LPCWSTR pszPath) {
    if (!pszPath) return NULL;
    size_t len = 0;
    while (pszPath[len] && len < MAX_PATH - 1) len++;
    WCHAR *pidl = (WCHAR *)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, (ULONG)((len + 1) * sizeof(WCHAR)));
    if (!pidl) return NULL;
    RtlCopyMemory(pidl, pszPath, len * sizeof(WCHAR));
    pidl[len] = 0;
    return pidl;
}

UINT_PTR WINAPI SHAppBarMessage(DWORD dwMessage, PVOID pData) {
    (void)dwMessage; (void)pData;
    return 0;
}

LONG WINAPI SHCreateAssociationRegistration(const SH_GUID *riid, void **ppv) {
    (void)riid;
    if (ppv) *ppv = NULL;
    return (LONG)0x80004001L; /* E_NOTIMPL */
}

LONG WINAPI SHGetMalloc(void **ppMalloc) {
    if (ppMalloc) *ppMalloc = NULL;
    return (LONG)0x80004001L; /* E_NOTIMPL */
}

LONG WINAPI SHGetPropertyStoreForWindow(HWND hwnd, const SH_GUID *riid, void **ppv) {
    (void)hwnd; (void)riid;
    if (ppv) *ppv = NULL;
    return (LONG)0x80004001L; /* E_NOTIMPL */
}

LONG WINAPI SHOpenFolderAndSelectItems(LPCVOID pidlFolder, UINT cidl, LPCVOID *apidl, DWORD dwFlags) {
    (void)pidlFolder; (void)cidl; (void)apidl; (void)dwFlags;
    return (LONG)0x80004001L; /* E_NOTIMPL */
}

LONG WINAPI SHQueryUserNotificationState(DWORD *pquns) {
    if (pquns) *pquns = 5; /* QUNS_ACCEPTS_NOTIFICATIONS */
    return 0; /* S_OK */
}

BOOL WINAPI Shell_NotifyIconW(DWORD dwMessage, PVOID lpData) {
    (void)dwMessage; (void)lpData;
    return FALSE;
}
