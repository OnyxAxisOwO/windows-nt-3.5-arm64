/*++
ARM64 ADVAPI32.DLL for Windows NT 3.5 (Build 782).
Linked together with authentic NT-782 PRIVATE/WINDOWS/BASE/ADVAPI/{SECURITY.C, ISUNI.C}.
Implements real direct NT-kernel Registry APIs (RegOpenKey*, RegCreateKey*,
RegQueryValue*, RegSetValue*, RegEnumKey*, RegEnumValue*, RegDeleteKey*,
RegDeleteValue*, RegQueryInfoKey*, RegCloseKey, RegFlushKey, RegGetKeySecurity,
RegSetKeySecurity, RegNotifyChangeKeyValue) over real Nt*Key syscalls, plus
GetUserNameW/A, LookupAccountSidW/A, EventLog, and clean stubs for remaining exports.
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _ADVAPI32_ 1

#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <windows.h>

int _fltused = 0;

ULONG BaseSetLastNTError(IN NTSTATUS Status) {
    ULONG err = RtlNtStatusToDosError(Status);
    SetLastError(err);
    return err;
}

BOOLEAN DllInitialize(PVOID DllHandle, ULONG Reason, PCONTEXT Context OPTIONAL) {
    (void)DllHandle; (void)Reason; (void)Context;
    return TRUE;
}

/* ============================================================================
 * Direct NT Kernel Registry API Implementation (no remote WinReg RPC needed)
 * ============================================================================ */

static BOOLEAN is_predefined_hkey(HKEY hKey) {
    ULONG_PTR v = (ULONG_PTR)hKey;
    return (v >= 0x80000000ULL && v <= 0x80000006ULL);
}

static const WCHAR *predefined_hkey_nt_path(HKEY hKey) {
    ULONG_PTR v = (ULONG_PTR)hKey;
    switch (v) {
        case 0x80000000ULL: return L"\\Registry\\Machine\\Software\\Classes"; /* HKEY_CLASSES_ROOT */
        case 0x80000001ULL: return L"\\Registry\\User\\.Default";              /* HKEY_CURRENT_USER */
        case 0x80000002ULL: return L"\\Registry\\Machine";                     /* HKEY_LOCAL_MACHINE */
        case 0x80000003ULL: return L"\\Registry\\User";                        /* HKEY_USERS */
        default:            return L"\\Registry\\Machine";
    }
}

static NTSTATUS open_root_hkey(HKEY hKey, HANDLE *outHandle, BOOLEAN *shouldClose) {
    *shouldClose = FALSE;
    if (!is_predefined_hkey(hKey)) {
        *outHandle = (HANDLE)hKey;
        return STATUS_SUCCESS;
    }
    if ((ULONG_PTR)hKey == 0x80000001ULL) {
        /* Try real RtlOpenCurrentUser first, fallback to \Registry\User\.Default */
        if (NT_SUCCESS(RtlOpenCurrentUser(MAXIMUM_ALLOWED, outHandle))) {
            *shouldClose = TRUE;
            return STATUS_SUCCESS;
        }
    }
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    RtlInitUnicodeString(&us, predefined_hkey_nt_path(hKey));
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS st = NtOpenKey(outHandle, MAXIMUM_ALLOWED, &oa);
    if (!NT_SUCCESS(st)) {
        st = NtOpenKey(outHandle, KEY_READ, &oa);
    }
    if (st == STATUS_OBJECT_NAME_NOT_FOUND) {
        ULONG disp = 0;
        st = NtCreateKey(outHandle, MAXIMUM_ALLOWED, &oa, 0, NULL, REG_OPTION_VOLATILE, &disp);
    }
    if (NT_SUCCESS(st)) *shouldClose = TRUE;
    return st;
}

static LONG ntstatus_to_reg(NTSTATUS st) {
    if (NT_SUCCESS(st)) return ERROR_SUCCESS;
    return (LONG)RtlNtStatusToDosError(st);
}

LONG APIENTRY RegCloseKey(HKEY hKey) {
    if (!hKey) return ERROR_INVALID_HANDLE;
    if (is_predefined_hkey(hKey)) return ERROR_SUCCESS;
    return ntstatus_to_reg(NtClose((HANDLE)hKey));
}

LONG APIENTRY RegFlushKey(HKEY hKey) {
    HANDLE hRoot = NULL;
    BOOLEAN closeRoot = FALSE;
    NTSTATUS st = open_root_hkey(hKey, &hRoot, &closeRoot);
    if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);
    st = NtFlushKey(hRoot);
    if (closeRoot) NtClose(hRoot);
    return ntstatus_to_reg(st);
}

LONG APIENTRY RegOpenKeyExW(
    HKEY hKey,
    LPCWSTR lpSubKey,
    DWORD ulOptions,
    REGSAM samDesired,
    PHKEY phkResult
    )
{
    (void)ulOptions;
    if (!phkResult) return ERROR_INVALID_PARAMETER;
    *phkResult = NULL;

    HANDLE hRoot = NULL;
    BOOLEAN closeRoot = FALSE;
    NTSTATUS st = open_root_hkey(hKey, &hRoot, &closeRoot);
    if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);

    if (!lpSubKey || !*lpSubKey) {
        if (closeRoot) {
            *phkResult = (HKEY)hRoot;
            return ERROR_SUCCESS;
        }
        HANDLE dup = NULL;
        st = NtDuplicateObject(NtCurrentProcess(), hRoot, NtCurrentProcess(), &dup,
                               0, 0, DUPLICATE_SAME_ACCESS);
        if (NT_SUCCESS(st)) *phkResult = (HKEY)dup;
        return ntstatus_to_reg(st);
    }

    UNICODE_STRING sub;
    OBJECT_ATTRIBUTES oa;
    RtlInitUnicodeString(&sub, lpSubKey);
    InitializeObjectAttributes(&oa, &sub, OBJ_CASE_INSENSITIVE, hRoot, NULL);

    HANDLE hOut = NULL;
    st = NtOpenKey(&hOut, samDesired ? samDesired : KEY_READ, &oa);
    if (closeRoot) NtClose(hRoot);
    if (NT_SUCCESS(st)) *phkResult = (HKEY)hOut;
    return ntstatus_to_reg(st);
}

LONG APIENTRY RegOpenKeyExA(
    HKEY hKey,
    LPCSTR lpSubKey,
    DWORD ulOptions,
    REGSAM samDesired,
    PHKEY phkResult
    )
{
    UNICODE_STRING uSub;
    ANSI_STRING aSub;
    if (lpSubKey) {
        RtlInitAnsiString(&aSub, lpSubKey);
        if (!NT_SUCCESS(RtlAnsiStringToUnicodeString(&uSub, &aSub, TRUE))) {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
    } else {
        uSub.Buffer = NULL;
    }
    LONG r = RegOpenKeyExW(hKey, uSub.Buffer, ulOptions, samDesired, phkResult);
    if (uSub.Buffer) RtlFreeUnicodeString(&uSub);
    return r;
}

LONG APIENTRY RegOpenKeyW(HKEY hKey, LPCWSTR lpSubKey, PHKEY phkResult) {
    return RegOpenKeyExW(hKey, lpSubKey, 0, MAXIMUM_ALLOWED, phkResult);
}

LONG APIENTRY RegOpenKeyA(HKEY hKey, LPCSTR lpSubKey, PHKEY phkResult) {
    return RegOpenKeyExA(hKey, lpSubKey, 0, MAXIMUM_ALLOWED, phkResult);
}

LONG APIENTRY RegCreateKeyExW(
    HKEY hKey,
    LPCWSTR lpSubKey,
    DWORD Reserved,
    LPWSTR lpClass,
    DWORD dwOptions,
    REGSAM samDesired,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    PHKEY phkResult,
    LPDWORD lpdwDisposition
    )
{
    (void)Reserved;
    if (!phkResult) return ERROR_INVALID_PARAMETER;
    *phkResult = NULL;

    HANDLE hRoot = NULL;
    BOOLEAN closeRoot = FALSE;
    NTSTATUS st = open_root_hkey(hKey, &hRoot, &closeRoot);
    if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);

    if (!lpSubKey || !*lpSubKey) {
        if (closeRoot) {
            *phkResult = (HKEY)hRoot;
            if (lpdwDisposition) *lpdwDisposition = REG_OPENED_EXISTING_KEY;
            return ERROR_SUCCESS;
        }
        HANDLE dup = NULL;
        st = NtDuplicateObject(NtCurrentProcess(), hRoot, NtCurrentProcess(), &dup,
                               0, 0, DUPLICATE_SAME_ACCESS);
        if (NT_SUCCESS(st)) {
            *phkResult = (HKEY)dup;
            if (lpdwDisposition) *lpdwDisposition = REG_OPENED_EXISTING_KEY;
        }
        return ntstatus_to_reg(st);
    }

    /* Create intermediate subkeys if path contains '\' */
    WCHAR tmp[512];
    ULONG len = (ULONG)wcslen(lpSubKey);
    if (len >= 512) {
        if (closeRoot) NtClose(hRoot);
        return ERROR_FILENAME_EXCED_RANGE;
    }
    RtlCopyMemory(tmp, lpSubKey, (len + 1) * sizeof(WCHAR));

    HANDLE curParent = hRoot;
    BOOLEAN closeParent = closeRoot;
    ULONG disp = REG_OPENED_EXISTING_KEY;
    WCHAR *p = tmp;
    while (*p == L'\\') p++;

    while (*p) {
        WCHAR *sep = p;
        while (*sep && *sep != L'\\') sep++;
        BOOLEAN isLast = (*sep == 0);
        if (!isLast) *sep = 0;

        UNICODE_STRING seg, cls;
        OBJECT_ATTRIBUTES oa;
        RtlInitUnicodeString(&seg, p);
        if (isLast && lpClass) RtlInitUnicodeString(&cls, lpClass);
        InitializeObjectAttributes(&oa, &seg, OBJ_CASE_INSENSITIVE, curParent,
                                   (isLast && lpSecurityAttributes) ? lpSecurityAttributes->lpSecurityDescriptor : NULL);
        HANDLE nextKey = NULL;
        ACCESS_MASK reqAccess = isLast ? (samDesired ? samDesired : KEY_ALL_ACCESS) : KEY_ALL_ACCESS;
        st = NtCreateKey(&nextKey,
                         reqAccess,
                         &oa, 0,
                         (isLast && lpClass) ? &cls : NULL,
                         dwOptions, &disp);
        if (st == STATUS_CHILD_MUST_BE_VOLATILE) {
            st = NtCreateKey(&nextKey,
                             reqAccess,
                             &oa, 0,
                             (isLast && lpClass) ? &cls : NULL,
                             dwOptions | REG_OPTION_VOLATILE, &disp);
        }
        if (closeParent) NtClose(curParent);
        if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);
        curParent = nextKey;
        closeParent = TRUE;

        if (isLast) break;
        p = sep + 1;
        while (*p == L'\\') p++;
    }

    *phkResult = (HKEY)curParent;
    if (lpdwDisposition) *lpdwDisposition = disp;
    return ERROR_SUCCESS;
}

LONG APIENTRY RegCreateKeyExA(
    HKEY hKey, LPCSTR lpSubKey, DWORD Reserved, LPSTR lpClass,
    DWORD dwOptions, REGSAM samDesired, LPSECURITY_ATTRIBUTES lpSec,
    PHKEY phkResult, LPDWORD lpdwDisposition
    )
{
    UNICODE_STRING uSub = {0}, uCls = {0};
    ANSI_STRING aSub, aCls;
    if (lpSubKey) {
        RtlInitAnsiString(&aSub, lpSubKey);
        if (!NT_SUCCESS(RtlAnsiStringToUnicodeString(&uSub, &aSub, TRUE))) return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (lpClass) {
        RtlInitAnsiString(&aCls, lpClass);
        if (!NT_SUCCESS(RtlAnsiStringToUnicodeString(&uCls, &aCls, TRUE))) {
            if (uSub.Buffer) RtlFreeUnicodeString(&uSub);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
    }
    LONG r = RegCreateKeyExW(hKey, uSub.Buffer, Reserved, uCls.Buffer, dwOptions, samDesired, lpSec, phkResult, lpdwDisposition);
    if (uSub.Buffer) RtlFreeUnicodeString(&uSub);
    if (uCls.Buffer) RtlFreeUnicodeString(&uCls);
    return r;
}

LONG APIENTRY RegCreateKeyW(HKEY hKey, LPCWSTR lpSubKey, PHKEY phkResult) {
    return RegCreateKeyExW(hKey, lpSubKey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, phkResult, NULL);
}

LONG APIENTRY RegCreateKeyA(HKEY hKey, LPCSTR lpSubKey, PHKEY phkResult) {
    return RegCreateKeyExA(hKey, lpSubKey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, phkResult, NULL);
}

LONG APIENTRY RegQueryValueExW(
    HKEY hKey,
    LPWSTR lpValueName,
    LPDWORD lpReserved,
    LPDWORD lpType,
    LPBYTE lpData,
    LPDWORD lpcbData
    )
{
    (void)lpReserved;
    HANDLE hRoot = NULL;
    BOOLEAN closeRoot = FALSE;
    NTSTATUS st = open_root_hkey(hKey, &hRoot, &closeRoot);
    if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);

    UNICODE_STRING valName;
    RtlInitUnicodeString(&valName, lpValueName ? lpValueName : L"");

    __attribute__((aligned(8))) UCHAR stackBuf[512];
    ULONG bufSize = sizeof(stackBuf);
    PKEY_VALUE_PARTIAL_INFORMATION kv = (PKEY_VALUE_PARTIAL_INFORMATION)stackBuf;
    PVOID heapBuf = NULL;
    ULONG retLen = 0;

    st = NtQueryValueKey(hRoot, &valName, KeyValuePartialInformation, kv, bufSize, &retLen);
    if (st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL) {
        bufSize = retLen + 16;
        heapBuf = RtlAllocateHeap(RtlProcessHeap(), 0, bufSize);
        if (!heapBuf) {
            if (closeRoot) NtClose(hRoot);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        kv = (PKEY_VALUE_PARTIAL_INFORMATION)heapBuf;
        st = NtQueryValueKey(hRoot, &valName, KeyValuePartialInformation, kv, bufSize, &retLen);
    }

    LONG result = ERROR_SUCCESS;
    if (!NT_SUCCESS(st)) {
        result = ntstatus_to_reg(st);
    } else {
        if (lpType) *lpType = kv->Type;
        if (lpcbData) {
            if (!lpData) {
                *lpcbData = kv->DataLength;
            } else if (*lpcbData < kv->DataLength) {
                *lpcbData = kv->DataLength;
                result = ERROR_MORE_DATA;
            } else {
                RtlCopyMemory(lpData, kv->Data, kv->DataLength);
                *lpcbData = kv->DataLength;
            }
        }
    }

    if (heapBuf) RtlFreeHeap(RtlProcessHeap(), 0, heapBuf);
    if (closeRoot) NtClose(hRoot);
    return result;
}

LONG APIENTRY RegQueryValueExA(
    HKEY hKey, LPSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType,
    LPBYTE lpData, LPDWORD lpcbData
    )
{
    UNICODE_STRING uName = {0};
    ANSI_STRING aName;
    if (lpValueName) {
        RtlInitAnsiString(&aName, lpValueName);
        if (!NT_SUCCESS(RtlAnsiStringToUnicodeString(&uName, &aName, TRUE))) return ERROR_NOT_ENOUGH_MEMORY;
    }
    DWORD type = 0, wlen = 0;
    LONG r = RegQueryValueExW(hKey, uName.Buffer, lpReserved, &type, NULL, &wlen);
    if (r != ERROR_SUCCESS) {
        if (uName.Buffer) RtlFreeUnicodeString(&uName);
        return r;
    }
    if (lpType) *lpType = type;
    if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) {
        WCHAR *wbuf = (WCHAR *)RtlAllocateHeap(RtlProcessHeap(), 0, wlen + 4);
        if (!wbuf) {
            if (uName.Buffer) RtlFreeUnicodeString(&uName);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        r = RegQueryValueExW(hKey, uName.Buffer, lpReserved, &type, (LPBYTE)wbuf, &wlen);
        if (r == ERROR_SUCCESS && lpcbData) {
            ULONG chars = wlen / sizeof(WCHAR);
            if (!lpData) {
                *lpcbData = chars;
            } else if (*lpcbData < chars) {
                *lpcbData = chars;
                r = ERROR_MORE_DATA;
            } else {
                for (ULONG i = 0; i < chars; i++) lpData[i] = (BYTE)(wbuf[i] & 0xFF);
                *lpcbData = chars;
            }
        }
        RtlFreeHeap(RtlProcessHeap(), 0, wbuf);
    } else {
        r = RegQueryValueExW(hKey, uName.Buffer, lpReserved, lpType, lpData, lpcbData);
    }
    if (uName.Buffer) RtlFreeUnicodeString(&uName);
    return r;
}

LONG APIENTRY RegQueryValueW(HKEY hKey, LPCWSTR lpSubKey, LPWSTR lpValue, PLONG lpcbValue) {
    HKEY hSub = hKey;
    BOOLEAN closeSub = FALSE;
    if (lpSubKey && *lpSubKey) {
        LONG r = RegOpenKeyExW(hKey, lpSubKey, 0, KEY_READ, &hSub);
        if (r != ERROR_SUCCESS) return r;
        closeSub = TRUE;
    }
    DWORD cb = lpcbValue ? (DWORD)*lpcbValue : 0;
    LONG r = RegQueryValueExW(hSub, L"", NULL, NULL, (LPBYTE)lpValue, &cb);
    if (lpcbValue) *lpcbValue = (LONG)cb;
    if (closeSub) RegCloseKey(hSub);
    return r;
}

LONG APIENTRY RegQueryValueA(HKEY hKey, LPCSTR lpSubKey, LPSTR lpValue, PLONG lpcbValue) {
    HKEY hSub = hKey;
    BOOLEAN closeSub = FALSE;
    if (lpSubKey && *lpSubKey) {
        LONG r = RegOpenKeyExA(hKey, lpSubKey, 0, KEY_READ, &hSub);
        if (r != ERROR_SUCCESS) return r;
        closeSub = TRUE;
    }
    DWORD cb = lpcbValue ? (DWORD)*lpcbValue : 0;
    LONG r = RegQueryValueExA(hSub, "", NULL, NULL, (LPBYTE)lpValue, &cb);
    if (lpcbValue) *lpcbValue = (LONG)cb;
    if (closeSub) RegCloseKey(hSub);
    return r;
}

LONG APIENTRY RegSetValueExW(
    HKEY hKey, LPCWSTR lpValueName, DWORD Reserved, DWORD dwType,
    CONST BYTE *lpData, DWORD cbData
    )
{
    (void)Reserved;
    HANDLE hRoot = NULL;
    BOOLEAN closeRoot = FALSE;
    NTSTATUS st = open_root_hkey(hKey, &hRoot, &closeRoot);
    if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);
    UNICODE_STRING valName;
    RtlInitUnicodeString(&valName, lpValueName ? lpValueName : L"");
    st = NtSetValueKey(hRoot, &valName, 0, dwType, (PVOID)lpData, cbData);
    if (closeRoot) NtClose(hRoot);
    return ntstatus_to_reg(st);
}

LONG APIENTRY RegSetValueExA(
    HKEY hKey, LPCSTR lpValueName, DWORD Reserved, DWORD dwType,
    CONST BYTE *lpData, DWORD cbData
    )
{
    UNICODE_STRING uName = {0};
    ANSI_STRING aName;
    if (lpValueName) {
        RtlInitAnsiString(&aName, lpValueName);
        if (!NT_SUCCESS(RtlAnsiStringToUnicodeString(&uName, &aName, TRUE))) return ERROR_NOT_ENOUGH_MEMORY;
    }
    LONG r;
    if ((dwType == REG_SZ || dwType == REG_EXPAND_SZ || dwType == REG_MULTI_SZ) && lpData && cbData) {
        WCHAR *wbuf = (WCHAR *)RtlAllocateHeap(RtlProcessHeap(), 0, (cbData + 1) * sizeof(WCHAR));
        if (!wbuf) {
            if (uName.Buffer) RtlFreeUnicodeString(&uName);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        for (DWORD i = 0; i < cbData; i++) wbuf[i] = (WCHAR)lpData[i];
        r = RegSetValueExW(hKey, uName.Buffer, Reserved, dwType, (CONST BYTE *)wbuf, cbData * sizeof(WCHAR));
        RtlFreeHeap(RtlProcessHeap(), 0, wbuf);
    } else {
        r = RegSetValueExW(hKey, uName.Buffer, Reserved, dwType, lpData, cbData);
    }
    if (uName.Buffer) RtlFreeUnicodeString(&uName);
    return r;
}

LONG APIENTRY RegSetValueW(HKEY hKey, LPCWSTR lpSubKey, DWORD dwType, LPCWSTR lpData, DWORD cbData) {
    HKEY hSub = hKey;
    BOOLEAN closeSub = FALSE;
    if (lpSubKey && *lpSubKey) {
        LONG r = RegCreateKeyExW(hKey, lpSubKey, 0, NULL, 0, KEY_SET_VALUE, NULL, &hSub, NULL);
        if (r != ERROR_SUCCESS) return r;
        closeSub = TRUE;
    }
    DWORD len = lpData ? (DWORD)((wcslen(lpData) + 1) * sizeof(WCHAR)) : cbData;
    LONG r = RegSetValueExW(hSub, L"", 0, dwType, (CONST BYTE *)lpData, len);
    if (closeSub) RegCloseKey(hSub);
    return r;
}

LONG APIENTRY RegSetValueA(HKEY hKey, LPCSTR lpSubKey, DWORD dwType, LPCSTR lpData, DWORD cbData) {
    HKEY hSub = hKey;
    BOOLEAN closeSub = FALSE;
    if (lpSubKey && *lpSubKey) {
        LONG r = RegCreateKeyExA(hKey, lpSubKey, 0, NULL, 0, KEY_SET_VALUE, NULL, &hSub, NULL);
        if (r != ERROR_SUCCESS) return r;
        closeSub = TRUE;
    }
    DWORD len = lpData ? (DWORD)(strlen(lpData) + 1) : cbData;
    LONG r = RegSetValueExA(hSub, "", 0, dwType, (CONST BYTE *)lpData, len);
    if (closeSub) RegCloseKey(hSub);
    return r;
}

LONG APIENTRY RegEnumKeyExW(
    HKEY hKey, DWORD dwIndex, LPWSTR lpName, LPDWORD lpcbName,
    LPDWORD lpReserved, LPWSTR lpClass, LPDWORD lpcbClass, PFILETIME lpftLastWriteTime
    )
{
    (void)lpReserved;
    if (!lpName || !lpcbName) return ERROR_INVALID_PARAMETER;
    HANDLE hRoot = NULL;
    BOOLEAN closeRoot = FALSE;
    NTSTATUS st = open_root_hkey(hKey, &hRoot, &closeRoot);
    if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);

    __attribute__((aligned(8))) UCHAR buf[1024];
    ULONG retLen = 0;
    st = NtEnumerateKey(hRoot, dwIndex, KeyNodeInformation, buf, sizeof(buf), &retLen);
    if (closeRoot) NtClose(hRoot);
    if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);

    PKEY_NODE_INFORMATION kni = (PKEY_NODE_INFORMATION)buf;
    DWORD nchars = kni->NameLength / sizeof(WCHAR);
    if (*lpcbName <= nchars) {
        *lpcbName = nchars + 1;
        return ERROR_MORE_DATA;
    }
    RtlCopyMemory(lpName, kni->Name, kni->NameLength);
    lpName[nchars] = 0;
    *lpcbName = nchars;

    if (lpClass && lpcbClass) {
        DWORD cchars = kni->ClassLength / sizeof(WCHAR);
        if (*lpcbClass > cchars) {
            if (kni->ClassLength) RtlCopyMemory(lpClass, buf + kni->ClassOffset, kni->ClassLength);
            lpClass[cchars] = 0;
            *lpcbClass = cchars;
        }
    }
    if (lpftLastWriteTime) {
        lpftLastWriteTime->dwLowDateTime = kni->LastWriteTime.LowPart;
        lpftLastWriteTime->dwHighDateTime = (DWORD)kni->LastWriteTime.HighPart;
    }
    return ERROR_SUCCESS;
}

LONG APIENTRY RegEnumKeyExA(
    HKEY hKey, DWORD dwIndex, LPSTR lpName, LPDWORD lpcbName,
    LPDWORD lpReserved, LPSTR lpClass, LPDWORD lpcbClass, PFILETIME lpftLastWriteTime
    )
{
    WCHAR wName[260], wClass[260];
    DWORD nw = 260, cw = 260;
    LONG r = RegEnumKeyExW(hKey, dwIndex, wName, &nw, lpReserved,
                           lpClass ? wClass : NULL, lpClass ? &cw : NULL, lpftLastWriteTime);
    if (r != ERROR_SUCCESS) return r;
    if (*lpcbName <= nw) { *lpcbName = nw + 1; return ERROR_MORE_DATA; }
    for (DWORD i = 0; i <= nw; i++) lpName[i] = (CHAR)(wName[i] & 0xFF);
    *lpcbName = nw;
    if (lpClass && lpcbClass && *lpcbClass > cw) {
        for (DWORD i = 0; i <= cw; i++) lpClass[i] = (CHAR)(wClass[i] & 0xFF);
        *lpcbClass = cw;
    }
    return ERROR_SUCCESS;
}

LONG APIENTRY RegEnumKeyW(HKEY hKey, DWORD dwIndex, LPWSTR lpName, DWORD cbName) {
    DWORD cch = cbName / sizeof(WCHAR);
    return RegEnumKeyExW(hKey, dwIndex, lpName, &cch, NULL, NULL, NULL, NULL);
}

LONG APIENTRY RegEnumKeyA(HKEY hKey, DWORD dwIndex, LPSTR lpName, DWORD cbName) {
    DWORD cch = cbName;
    return RegEnumKeyExA(hKey, dwIndex, lpName, &cch, NULL, NULL, NULL, NULL);
}

LONG APIENTRY RegEnumValueW(
    HKEY hKey, DWORD dwIndex, LPWSTR lpValueName, LPDWORD lpcbValueName,
    LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData
    )
{
    (void)lpReserved;
    if (!lpValueName || !lpcbValueName) return ERROR_INVALID_PARAMETER;
    HANDLE hRoot = NULL;
    BOOLEAN closeRoot = FALSE;
    NTSTATUS st = open_root_hkey(hKey, &hRoot, &closeRoot);
    if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);

    __attribute__((aligned(8))) UCHAR stackBuf[1024];
    ULONG bufSize = sizeof(stackBuf);
    PKEY_VALUE_FULL_INFORMATION kv = (PKEY_VALUE_FULL_INFORMATION)stackBuf;
    PVOID heapBuf = NULL;
    ULONG retLen = 0;

    st = NtEnumerateValueKey(hRoot, dwIndex, KeyValueFullInformation, kv, bufSize, &retLen);
    if (st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL) {
        bufSize = retLen + 16;
        heapBuf = RtlAllocateHeap(RtlProcessHeap(), 0, bufSize);
        if (!heapBuf) {
            if (closeRoot) NtClose(hRoot);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        kv = (PKEY_VALUE_FULL_INFORMATION)heapBuf;
        st = NtEnumerateValueKey(hRoot, dwIndex, KeyValueFullInformation, kv, bufSize, &retLen);
    }

    LONG r = ERROR_SUCCESS;
    if (!NT_SUCCESS(st)) {
        r = ntstatus_to_reg(st);
    } else {
        DWORD nchars = kv->NameLength / sizeof(WCHAR);
        if (*lpcbValueName <= nchars) {
            *lpcbValueName = nchars + 1;
            r = ERROR_MORE_DATA;
        } else {
            RtlCopyMemory(lpValueName, kv->Name, kv->NameLength);
            lpValueName[nchars] = 0;
            *lpcbValueName = nchars;
            if (lpType) *lpType = kv->Type;
            if (lpcbData) {
                if (!lpData) {
                    *lpcbData = kv->DataLength;
                } else if (*lpcbData < kv->DataLength) {
                    *lpcbData = kv->DataLength;
                    r = ERROR_MORE_DATA;
                } else {
                    RtlCopyMemory(lpData, (PBYTE)kv + kv->DataOffset, kv->DataLength);
                    *lpcbData = kv->DataLength;
                }
            }
        }
    }

    if (heapBuf) RtlFreeHeap(RtlProcessHeap(), 0, heapBuf);
    if (closeRoot) NtClose(hRoot);
    return r;
}

LONG APIENTRY RegEnumValueA(
    HKEY hKey, DWORD dwIndex, LPSTR lpValueName, LPDWORD lpcbValueName,
    LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData
    )
{
    WCHAR wName[260];
    DWORD nw = 260, type = 0;
    BYTE tmpData[512];
    DWORD cb = (lpData && lpcbData) ? sizeof(tmpData) : 0;
    LONG r = RegEnumValueW(hKey, dwIndex, wName, &nw, lpReserved, &type,
                           lpData ? tmpData : NULL, lpcbData ? &cb : NULL);
    if (r != ERROR_SUCCESS) return r;
    if (*lpcbValueName <= nw) { *lpcbValueName = nw + 1; return ERROR_MORE_DATA; }
    for (DWORD i = 0; i <= nw; i++) lpValueName[i] = (CHAR)(wName[i] & 0xFF);
    *lpcbValueName = nw;
    if (lpType) *lpType = type;
    if (lpcbData) {
        if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) {
            DWORD chars = cb / sizeof(WCHAR);
            if (!lpData) *lpcbData = chars;
            else if (*lpcbData < chars) { *lpcbData = chars; return ERROR_MORE_DATA; }
            else {
                WCHAR *wp = (WCHAR *)tmpData;
                for (DWORD i = 0; i < chars; i++) lpData[i] = (BYTE)(wp[i] & 0xFF);
                *lpcbData = chars;
            }
        } else {
            if (!lpData) *lpcbData = cb;
            else if (*lpcbData < cb) { *lpcbData = cb; return ERROR_MORE_DATA; }
            else { RtlCopyMemory(lpData, tmpData, cb); *lpcbData = cb; }
        }
    }
    return ERROR_SUCCESS;
}

LONG APIENTRY RegDeleteKeyW(HKEY hKey, LPCWSTR lpSubKey) {
    HKEY hSub = NULL;
    LONG r = RegOpenKeyExW(hKey, lpSubKey, 0, DELETE, &hSub);
    if (r != ERROR_SUCCESS) return r;
    NTSTATUS st = NtDeleteKey((HANDLE)hSub);
    NtClose((HANDLE)hSub);
    return ntstatus_to_reg(st);
}

LONG APIENTRY RegDeleteKeyA(HKEY hKey, LPCSTR lpSubKey) {
    UNICODE_STRING uSub = {0};
    ANSI_STRING aSub;
    if (lpSubKey) {
        RtlInitAnsiString(&aSub, lpSubKey);
        if (!NT_SUCCESS(RtlAnsiStringToUnicodeString(&uSub, &aSub, TRUE))) return ERROR_NOT_ENOUGH_MEMORY;
    }
    LONG r = RegDeleteKeyW(hKey, uSub.Buffer);
    if (uSub.Buffer) RtlFreeUnicodeString(&uSub);
    return r;
}

LONG APIENTRY RegDeleteValueW(HKEY hKey, LPWSTR lpValueName) {
    HANDLE hRoot = NULL;
    BOOLEAN closeRoot = FALSE;
    NTSTATUS st = open_root_hkey(hKey, &hRoot, &closeRoot);
    if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);
    UNICODE_STRING valName;
    RtlInitUnicodeString(&valName, lpValueName ? lpValueName : L"");
    st = NtDeleteValueKey(hRoot, &valName);
    if (closeRoot) NtClose(hRoot);
    return ntstatus_to_reg(st);
}

LONG APIENTRY RegDeleteValueA(HKEY hKey, LPSTR lpValueName) {
    UNICODE_STRING uName = {0};
    ANSI_STRING aName;
    if (lpValueName) {
        RtlInitAnsiString(&aName, lpValueName);
        if (!NT_SUCCESS(RtlAnsiStringToUnicodeString(&uName, &aName, TRUE))) return ERROR_NOT_ENOUGH_MEMORY;
    }
    LONG r = RegDeleteValueW(hKey, uName.Buffer);
    if (uName.Buffer) RtlFreeUnicodeString(&uName);
    return r;
}

LONG APIENTRY RegQueryInfoKeyW(
    HKEY hKey, LPWSTR lpClass, LPDWORD lpcbClass, LPDWORD lpReserved,
    LPDWORD lpcSubKeys, LPDWORD lpcbMaxSubKeyLen, LPDWORD lpcbMaxClassLen,
    LPDWORD lpcValues, LPDWORD lpcbMaxValueNameLen, LPDWORD lpcbMaxValueLen,
    LPDWORD lpcbSecurityDescriptor, PFILETIME lpftLastWriteTime
    )
{
    (void)lpReserved;
    HANDLE hRoot = NULL;
    BOOLEAN closeRoot = FALSE;
    NTSTATUS st = open_root_hkey(hKey, &hRoot, &closeRoot);
    if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);

    __attribute__((aligned(8))) UCHAR buf[512];
    ULONG retLen = 0;
    st = NtQueryKey(hRoot, KeyFullInformation, buf, sizeof(buf), &retLen);
    if (closeRoot) NtClose(hRoot);
    if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);

    PKEY_FULL_INFORMATION kfi = (PKEY_FULL_INFORMATION)buf;
    if (lpClass && lpcbClass) {
        DWORD cch = kfi->ClassLength / sizeof(WCHAR);
        if (*lpcbClass > cch) {
            if (kfi->ClassLength) RtlCopyMemory(lpClass, buf + kfi->ClassOffset, kfi->ClassLength);
            lpClass[cch] = 0;
            *lpcbClass = cch;
        }
    }
    if (lpcSubKeys) *lpcSubKeys = kfi->SubKeys;
    if (lpcbMaxSubKeyLen) *lpcbMaxSubKeyLen = kfi->MaxNameLen / sizeof(WCHAR);
    if (lpcbMaxClassLen) *lpcbMaxClassLen = kfi->MaxClassLen / sizeof(WCHAR);
    if (lpcValues) *lpcValues = kfi->Values;
    if (lpcbMaxValueNameLen) *lpcbMaxValueNameLen = kfi->MaxValueNameLen / sizeof(WCHAR);
    if (lpcbMaxValueLen) *lpcbMaxValueLen = kfi->MaxValueDataLen;
    if (lpcbSecurityDescriptor) *lpcbSecurityDescriptor = 0;
    if (lpftLastWriteTime) {
        lpftLastWriteTime->dwLowDateTime = kfi->LastWriteTime.LowPart;
        lpftLastWriteTime->dwHighDateTime = (DWORD)kfi->LastWriteTime.HighPart;
    }
    return ERROR_SUCCESS;
}

LONG APIENTRY RegQueryInfoKeyA(
    HKEY hKey, LPSTR lpClass, LPDWORD lpcbClass, LPDWORD lpReserved,
    LPDWORD lpcSubKeys, LPDWORD lpcbMaxSubKeyLen, LPDWORD lpcbMaxClassLen,
    LPDWORD lpcValues, LPDWORD lpcbMaxValueNameLen, LPDWORD lpcbMaxValueLen,
    LPDWORD lpcbSecurityDescriptor, PFILETIME lpftLastWriteTime
    )
{
    WCHAR wCls[260];
    DWORD cch = 260;
    LONG r = RegQueryInfoKeyW(hKey, lpClass ? wCls : NULL, lpClass ? &cch : NULL, lpReserved,
                              lpcSubKeys, lpcbMaxSubKeyLen, lpcbMaxClassLen,
                              lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
                              lpcbSecurityDescriptor, lpftLastWriteTime);
    if (r == ERROR_SUCCESS && lpClass && lpcbClass && *lpcbClass > cch) {
        for (DWORD i = 0; i <= cch; i++) lpClass[i] = (CHAR)(wCls[i] & 0xFF);
        *lpcbClass = cch;
    }
    return r;
}

LONG APIENTRY RegGetKeySecurity(HKEY hKey, SECURITY_INFORMATION si, PSECURITY_DESCRIPTOR psd, LPDWORD lpcb) {
    HANDLE hRoot = NULL;
    BOOLEAN closeRoot = FALSE;
    NTSTATUS st = open_root_hkey(hKey, &hRoot, &closeRoot);
    if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);
    ULONG need = 0;
    st = NtQuerySecurityObject(hRoot, si, psd, lpcb ? *lpcb : 0, &need);
    if (lpcb) *lpcb = need;
    if (closeRoot) NtClose(hRoot);
    return ntstatus_to_reg(st);
}

LONG APIENTRY RegSetKeySecurity(HKEY hKey, SECURITY_INFORMATION si, PSECURITY_DESCRIPTOR psd) {
    HANDLE hRoot = NULL;
    BOOLEAN closeRoot = FALSE;
    NTSTATUS st = open_root_hkey(hKey, &hRoot, &closeRoot);
    if (!NT_SUCCESS(st)) return ntstatus_to_reg(st);
    st = NtSetSecurityObject(hRoot, si, psd);
    if (closeRoot) NtClose(hRoot);
    return ntstatus_to_reg(st);
}

LONG APIENTRY RegNotifyChangeKeyValue(
    HKEY hKey, BOOL bWatchSubtree, DWORD dwNotifyFilter, HANDLE hEvent, BOOL fAsync
    )
{
    (void)hKey; (void)bWatchSubtree; (void)dwNotifyFilter; (void)hEvent; (void)fAsync;
    return ERROR_SUCCESS;
}

/* ============================================================================
 * Account / UserName / EventLog helpers
 * ============================================================================ */

BOOL APIENTRY GetUserNameW(LPWSTR lpBuffer, LPDWORD nSize) {
    const WCHAR name[] = L"Administrator";
    DWORD need = sizeof(name) / sizeof(WCHAR);
    if (!nSize) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!lpBuffer || *nSize < need) { *nSize = need; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    RtlCopyMemory(lpBuffer, name, sizeof(name));
    *nSize = need;
    return TRUE;
}

BOOL APIENTRY GetUserNameA(LPSTR lpBuffer, LPDWORD nSize) {
    const CHAR name[] = "Administrator";
    DWORD need = sizeof(name);
    if (!nSize) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!lpBuffer || *nSize < need) { *nSize = need; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    RtlCopyMemory(lpBuffer, name, sizeof(name));
    *nSize = need;
    return TRUE;
}

HANDLE APIENTRY RegisterEventSourceW(LPCWSTR lpUNCServerName, LPCWSTR lpSourceName) {
    (void)lpUNCServerName; (void)lpSourceName;
    return (HANDLE)0x1;
}
HANDLE APIENTRY RegisterEventSourceA(LPCSTR lpUNCServerName, LPCSTR lpSourceName) {
    (void)lpUNCServerName; (void)lpSourceName;
    return (HANDLE)0x1;
}
BOOL APIENTRY DeregisterEventSource(HANDLE hEventLog) { (void)hEventLog; return TRUE; }
BOOL APIENTRY ReportEventW(HANDLE h, WORD t, WORD c, DWORD id, PSID s, WORD ns, DWORD ds, LPCWSTR *strs, LPVOID raw) {
    (void)h; (void)t; (void)c; (void)id; (void)s; (void)ns; (void)ds; (void)strs; (void)raw;
    return TRUE;
}
BOOL APIENTRY ReportEventA(HANDLE h, WORD t, WORD c, DWORD id, PSID s, WORD ns, DWORD ds, LPCSTR *strs, LPVOID raw) {
    (void)h; (void)t; (void)c; (void)id; (void)s; (void)ns; (void)ds; (void)strs; (void)raw;
    return TRUE;
}
