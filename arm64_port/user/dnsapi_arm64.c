/*++
 * ARM64 DNSAPI.DLL for Windows NT 3.5 (Build 782)
 * Backed by \Device\Arm64Net (IOCTL_NET_DNS_RESOLVE & IOCTL_NET_GET_INFO).
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include "arm64_net_ioctl.h"

int _fltused = 0;

#define DNS_TYPE_A     0x0001
#define DNS_TYPE_AAAA  0x001C
#define DNS_ERROR_RCODE_NAME_ERROR 9003L
#define DNS_INFO_NO_RECORDS        9501L
#define DNS_CONFIG_DNS_SERVER_LIST 6

typedef struct _DNS_RECORD_SIMPLE {
    struct _DNS_RECORD_SIMPLE *pNext;
    PVOID  pName;
    WORD   wType;
    WORD   wDataLength;
    DWORD  Flags;
    DWORD  dwTtl;
    DWORD  dwReserved;
    union {
        DWORD IpAddress;
        BYTE  Raw[16];
    } Data;
} DNS_RECORD_SIMPLE;

typedef struct _DNS_QUERY_REQUEST_MIN {
    ULONG   Version;
    PCWSTR  QueryName;
    WORD    QueryType;
    unsigned long long QueryOptions;
    PVOID   pDnsServerList;
    ULONG   InterfaceIndex;
    PVOID   pQueryCompletionCallback;
    PVOID   pQueryContext;
} DNS_QUERY_REQUEST_MIN;

typedef struct _DNS_QUERY_RESULT_MIN {
    ULONG              Version;
    LONG               QueryStatus;
    unsigned long long QueryOptions;
    DNS_RECORD_SIMPLE *pQueryRecords;
    PVOID              Reserved;
} DNS_QUERY_RESULT_MIN;

static LONG dns_resolve_internal(const char *host, ANET_DNS_IO *out) {
    HANDLE h = CreateFileW(
        L"\\\\.\\Arm64Net",
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) return ERROR_NETWORK_UNREACHABLE;

    ZeroMemory(out, sizeof(*out));
    size_t i = 0;
    while (host[i] && i < 255) { out->Hostname[i] = host[i]; i++; }
    out->Hostname[i] = '\0';

    OVERLAPPED ov;
    ZeroMemory(&ov, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent) {
        CloseHandle(h);
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_NET_DNS_RESOLVE, out, sizeof(*out), out, sizeof(*out), &ret, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        WaitForSingleObject(ov.hEvent, 12000);
        ok = GetOverlappedResult(h, &ov, &ret, FALSE);
    }
    CloseHandle(ov.hEvent);
    CloseHandle(h);
    if (!ok) return ERROR_NETWORK_UNREACHABLE;
    if (out->WsaError != 0 || out->AddrCount == 0) return DNS_ERROR_RCODE_NAME_ERROR;
    return ERROR_SUCCESS;
}

LONG WINAPI DnsQuery_A(
    LPCSTR pszName,
    WORD   wType,
    DWORD  Options,
    PVOID  pExtra,
    PVOID *ppQueryResults,
    PVOID *pReserved
    )
{
    (void)Options; (void)pExtra; (void)pReserved;
    if (!pszName || !ppQueryResults) return ERROR_INVALID_PARAMETER;
    *ppQueryResults = NULL;

    if (wType != DNS_TYPE_A && wType != 0) {
        return DNS_INFO_NO_RECORDS;
    }

    ANET_DNS_IO dio;
    LONG err = dns_resolve_internal(pszName, &dio);
    if (err != ERROR_SUCCESS) return err;

    size_t nlen = 0;
    while (pszName[nlen]) nlen++;

    DNS_RECORD_SIMPLE *head = NULL;
    DNS_RECORD_SIMPLE *tail = NULL;
    for (DWORD i = 0; i < dio.AddrCount; i++) {
        DNS_RECORD_SIMPLE *rec = (DNS_RECORD_SIMPLE *)HeapAlloc(
            GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(DNS_RECORD_SIMPLE) + nlen + 2);
        if (!rec) break;
        char *nm = (char *)(rec + 1);
        for (size_t k = 0; k <= nlen; k++) nm[k] = pszName[k];
        rec->pName          = nm;
        rec->wType          = DNS_TYPE_A;
        rec->wDataLength    = 4;
        rec->Flags          = 1; /* Section=Answer */
        rec->dwTtl          = 60;
        rec->Data.IpAddress = dio.AddrsNetOrder[i];
        if (!head) head = rec; else tail->pNext = rec;
        tail = rec;
    }
    *ppQueryResults = head;
    return head ? ERROR_SUCCESS : ERROR_NOT_ENOUGH_MEMORY;
}

LONG WINAPI DnsQuery_UTF8(
    LPCSTR pszName, WORD wType, DWORD Options, PVOID pExtra, PVOID *ppQueryResults, PVOID *pReserved
    )
{
    return DnsQuery_A(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
}

LONG WINAPI DnsQuery_W(
    LPCWSTR pszName,
    WORD    wType,
    DWORD   Options,
    PVOID   pExtra,
    PVOID  *ppQueryResults,
    PVOID  *pReserved
    )
{
    (void)Options; (void)pExtra; (void)pReserved;
    if (!pszName || !ppQueryResults) return ERROR_INVALID_PARAMETER;
    *ppQueryResults = NULL;

    if (wType != DNS_TYPE_A && wType != 0) {
        return DNS_INFO_NO_RECORDS;
    }

    char ascii[256];
    size_t nlen = 0;
    while (pszName[nlen] && nlen < 255) {
        ascii[nlen] = (char)(pszName[nlen] & 0xFF);
        nlen++;
    }
    ascii[nlen] = '\0';

    ANET_DNS_IO dio;
    LONG err = dns_resolve_internal(ascii, &dio);
    if (err != ERROR_SUCCESS) return err;

    DNS_RECORD_SIMPLE *head = NULL;
    DNS_RECORD_SIMPLE *tail = NULL;
    for (DWORD i = 0; i < dio.AddrCount; i++) {
        DNS_RECORD_SIMPLE *rec = (DNS_RECORD_SIMPLE *)HeapAlloc(
            GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(DNS_RECORD_SIMPLE) + (nlen + 1) * sizeof(WCHAR));
        if (!rec) break;
        WCHAR *wnm = (WCHAR *)(rec + 1);
        for (size_t k = 0; k <= nlen; k++) wnm[k] = pszName[k];
        rec->pName          = wnm;
        rec->wType          = DNS_TYPE_A;
        rec->wDataLength    = 4;
        rec->Flags          = 1;
        rec->dwTtl          = 60;
        rec->Data.IpAddress = dio.AddrsNetOrder[i];
        if (!head) head = rec; else tail->pNext = rec;
        tail = rec;
    }
    *ppQueryResults = head;
    return head ? ERROR_SUCCESS : ERROR_NOT_ENOUGH_MEMORY;
}

LONG WINAPI DnsQueryEx(PVOID pQueryRequest, PVOID pQueryResults, PVOID pCancelHandle) {
    (void)pCancelHandle;
    DNS_QUERY_REQUEST_MIN *req = (DNS_QUERY_REQUEST_MIN *)pQueryRequest;
    DNS_QUERY_RESULT_MIN  *res = (DNS_QUERY_RESULT_MIN *)pQueryResults;
    if (!req || !res || !req->QueryName) return ERROR_INVALID_PARAMETER;
    PVOID recs = NULL;
    LONG st = DnsQuery_W(req->QueryName, req->QueryType, (DWORD)req->QueryOptions, NULL, &recs, NULL);
    res->QueryStatus   = st;
    res->pQueryRecords = (DNS_RECORD_SIMPLE *)recs;
    return st;
}

LONG WINAPI DnsCancelQuery(PVOID pCancelHandle) {
    (void)pCancelHandle;
    return ERROR_SUCCESS;
}

VOID WINAPI DnsRecordListFree(PVOID pRecordList, DWORD FreeType) {
    (void)FreeType;
    DNS_RECORD_SIMPLE *cur = (DNS_RECORD_SIMPLE *)pRecordList;
    while (cur) {
        DNS_RECORD_SIMPLE *next = cur->pNext;
        HeapFree(GetProcessHeap(), 0, cur);
        cur = next;
    }
}

VOID WINAPI DnsFree(PVOID pData, DWORD FreeType) {
    if (!pData) return;
    if (FreeType == 1) {
        DnsRecordListFree(pData, FreeType);
    } else {
        HeapFree(GetProcessHeap(), 0, pData);
    }
}

LONG WINAPI DnsValidateName_W(LPCWSTR pszName, DWORD Format) {
    (void)Format;
    if (!pszName || !*pszName) return ERROR_INVALID_NAME;
    return ERROR_SUCCESS;
}

LONG WINAPI DnsValidateName_A(LPCSTR pszName, DWORD Format) {
    (void)Format;
    if (!pszName || !*pszName) return ERROR_INVALID_NAME;
    return ERROR_SUCCESS;
}

LONG WINAPI DnsQueryConfig(
    DWORD   Config,
    DWORD   Flag,
    LPCWSTR pwsAdapterName,
    PVOID   pReserved,
    PVOID   pBuffer,
    PDWORD  pBufLen
    )
{
    (void)Flag; (void)pwsAdapterName; (void)pReserved;
    if (!pBufLen) return ERROR_INVALID_PARAMETER;
    if (Config == DNS_CONFIG_DNS_SERVER_LIST) {
        ANET_INFO_OUT info;
        ZeroMemory(&info, sizeof(info));
        HANDLE h = CreateFileW(L"\\\\.\\Arm64Net", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD ret = 0;
            DeviceIoControl(h, IOCTL_NET_GET_INFO, NULL, 0, &info, sizeof(info), &ret, NULL);
            CloseHandle(h);
        }
        DWORD cnt = info.DnsCount ? info.DnsCount : 1;
        DWORD need = sizeof(DWORD) * (1 + cnt);
        if (!pBuffer || *pBufLen < need) {
            *pBufLen = need;
            return ERROR_MORE_DATA;
        }
        DWORD *arr = (DWORD *)pBuffer;
        arr[0] = cnt;
        if (info.DnsCount > 0) {
            for (DWORD i = 0; i < cnt; i++) arr[1 + i] = info.DnsNetOrder[i];
        } else {
            arr[1] = 0x0302000AUL; /* 10.0.2.3 */
        }
        *pBufLen = need;
        return ERROR_SUCCESS;
    }
    return ERROR_NOT_SUPPORTED;
}

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reason; (void)reserved;
    return TRUE;
}
