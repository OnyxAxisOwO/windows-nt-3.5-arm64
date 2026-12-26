/*++
ARM64 Compatibility OLE32.DLL (Base 0x76500000) for Windows NT 3.5 ARM64.
Implements CoTaskMemAlloc/Free/Realloc (ProcessHeap), CoInitializeEx/CoUninitialize,
CoCreateGuid (via ADVAPI32!SystemFunction036), CLSIDFromString, PropVariantClear/Copy,
and clean REGDB_E_CLASSNOTREG / E_NOTIMPL for COM activation/drag-drop/storage.
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN 1
#include <windows.h>

typedef unsigned long long ULONGLONG;

int _fltused = 0;

extern BOOLEAN WINAPI SystemFunction036(PVOID RandomBuffer, ULONG RandomBufferLength);

#define S_OK_COM             ((LONG)0x00000000L)
#define S_FALSE_COM          ((LONG)0x00000001L)
#define E_NOTIMPL_COM        ((LONG)0x80004001L)
#define E_INVALIDARG_COM     ((LONG)0x80070057L)
#define E_OUTOFMEMORY_COM    ((LONG)0x8007000EL)
#define REGDB_E_CLASSNOTREG  ((LONG)0x80040154L)
#define RPC_E_CHANGED_MODE   ((LONG)0x80010106L)

#define COINIT_APARTMENTTHREADED_VAL 0x00000002UL
#define OLE_APT_FLAG_STA             0x00000080UL
#define OLE_APT_FLAG_MTA             0x00000140UL

/* Matches Chromium base/win/com_init_util.cc OleTlsData layout (at Win64 TEB+0x1758) */
typedef struct _OLE_TLS_DATA {
    ULONG_PTR thread_base;     /* +0x00 */
    ULONG_PTR sm_allocator;    /* +0x08 */
    DWORD     apartment_id;    /* +0x10 */
    DWORD     apartment_flags; /* +0x14 */
    LONG      refcount;        /* +0x18 */
} OLE_TLS_DATA;

typedef struct _OLE_GUID { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } OLE_GUID;

static __inline PVOID *ole_reserved_for_ole_slot(void) {
    ULONG_PTR teb = 0;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(teb));
    return teb ? (PVOID *)(teb + 0x1758ULL) : NULL;
}

BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) {
    (void)h; (void)p;
    if (r == 3 /* DLL_THREAD_DETACH */) {
        PVOID *slot = ole_reserved_for_ole_slot();
        if (slot && *slot) {
            OLE_TLS_DATA *tls = (OLE_TLS_DATA *)(*slot);
            *slot = NULL;
            HeapFree(GetProcessHeap(), 0, tls);
        }
    }
    return TRUE;
}

LPVOID WINAPI CoTaskMemAlloc(SIZE_T cb) {
    return HeapAlloc(GetProcessHeap(), 0, (DWORD)(cb ? cb : 1));
}

LPVOID WINAPI CoTaskMemRealloc(LPVOID pv, SIZE_T cb) {
    if (!pv) return CoTaskMemAlloc(cb);
    if (cb == 0) { HeapFree(GetProcessHeap(), 0, pv); return NULL; }
    return HeapReAlloc(GetProcessHeap(), 0, pv, (DWORD)cb);
}

VOID WINAPI CoTaskMemFree(LPVOID pv) {
    if (pv) HeapFree(GetProcessHeap(), 0, pv);
}

LONG WINAPI CoInitializeEx(LPVOID pvReserved, DWORD dwCoInit) {
    (void)pvReserved;
    PVOID *slot = ole_reserved_for_ole_slot();
    if (!slot) return S_OK_COM;
    BOOL want_sta = (dwCoInit & COINIT_APARTMENTTHREADED_VAL) != 0;
    OLE_TLS_DATA *tls = (OLE_TLS_DATA *)(*slot);
    if (!tls) {
        tls = (OLE_TLS_DATA *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(OLE_TLS_DATA));
        if (!tls) return E_OUTOFMEMORY_COM;
        tls->apartment_id = GetCurrentThreadId();
        tls->apartment_flags = want_sta ? OLE_APT_FLAG_STA : OLE_APT_FLAG_MTA;
        tls->refcount = 1;
        *slot = tls;
        return S_OK_COM;
    }
    BOOL is_sta = (tls->apartment_flags & OLE_APT_FLAG_STA) != 0;
    if (is_sta != want_sta) {
        return RPC_E_CHANGED_MODE;
    }
    tls->refcount++;
    return S_FALSE_COM;
}

LONG WINAPI CoInitialize(LPVOID pvReserved) {
    return CoInitializeEx(pvReserved, COINIT_APARTMENTTHREADED_VAL);
}

VOID WINAPI CoUninitialize(void) {
    PVOID *slot = ole_reserved_for_ole_slot();
    if (!slot || !*slot) return;
    OLE_TLS_DATA *tls = (OLE_TLS_DATA *)(*slot);
    if (--tls->refcount <= 0) {
        *slot = NULL;
        HeapFree(GetProcessHeap(), 0, tls);
    }
}

LONG WINAPI OleInitialize(LPVOID pvReserved) {
    return CoInitializeEx(pvReserved, COINIT_APARTMENTTHREADED_VAL);
}

VOID WINAPI OleUninitialize(void) {
    CoUninitialize();
}

LONG WINAPI CoCreateGuid(OLE_GUID *pguid) {
    if (!pguid) return E_INVALIDARG_COM;
    SystemFunction036(pguid, sizeof(*pguid));
    /* RFC 4122 Version 4 UUID bits */
    pguid->Data3 = (WORD)((pguid->Data3 & 0x0FFF) | 0x4000);
    pguid->Data4[0] = (BYTE)((pguid->Data4[0] & 0x3F) | 0x80);
    return S_OK_COM;
}

static int ole_hex(WCHAR c) {
    if (c >= L'0' && c <= L'9') return c - L'0';
    if (c >= L'a' && c <= L'f') return c - L'a' + 10;
    if (c >= L'A' && c <= L'F') return c - L'A' + 10;
    return -1;
}

static BOOL ole_parse_hex(LPCWSTR s, int digits, ULONGLONG *out) {
    ULONGLONG v = 0;
    for (int i = 0; i < digits; i++) {
        int d = ole_hex(s[i]);
        if (d < 0) return FALSE;
        v = (v << 4) | (ULONGLONG)d;
    }
    *out = v;
    return TRUE;
}

LONG WINAPI CLSIDFromString(LPCWSTR lpsz, OLE_GUID *pclsid) {
    if (!lpsz || !pclsid) return E_INVALIDARG_COM;
    if (*lpsz == L'{') lpsz++;
    ULONGLONG d1, d2, d3, d4a, d4b;
    if (!ole_parse_hex(lpsz, 8, &d1) || lpsz[8] != L'-' ||
        !ole_parse_hex(lpsz + 9, 4, &d2) || lpsz[13] != L'-' ||
        !ole_parse_hex(lpsz + 14, 4, &d3) || lpsz[18] != L'-' ||
        !ole_parse_hex(lpsz + 19, 4, &d4a) || lpsz[23] != L'-' ||
        !ole_parse_hex(lpsz + 24, 12, &d4b)) {
        return (LONG)0x800401F3L; /* CO_E_CLASSSTRING */
    }
    pclsid->Data1 = (DWORD)d1;
    pclsid->Data2 = (WORD)d2;
    pclsid->Data3 = (WORD)d3;
    pclsid->Data4[0] = (BYTE)(d4a >> 8);
    pclsid->Data4[1] = (BYTE)(d4a & 0xFF);
    for (int i = 0; i < 6; i++) pclsid->Data4[2 + i] = (BYTE)(d4b >> ((5 - i) * 8));
    return S_OK_COM;
}

LONG WINAPI CoCreateInstance(const OLE_GUID *rclsid, PVOID pUnkOuter, DWORD dwClsContext, const OLE_GUID *riid, LPVOID *ppv) {
    (void)rclsid; (void)pUnkOuter; (void)dwClsContext; (void)riid;
    if (ppv) *ppv = NULL;
    return REGDB_E_CLASSNOTREG;
}

LONG WINAPI CoIncrementMTAUsage(PVOID *pCookie) { if (pCookie) *pCookie = (PVOID)1; return S_OK_COM; }
LONG WINAPI CoRegisterInitializeSpy(PVOID pSpy, ULARGE_INTEGER *puliCookie) { (void)pSpy; if (puliCookie) puliCookie->QuadPart = 1; return S_OK_COM; }
LONG WINAPI CoRevokeInitializeSpy(ULARGE_INTEGER uliCookie) { (void)uliCookie; return S_OK_COM; }
LONG WINAPI CoCreateFreeThreadedMarshaler(PVOID punkOuter, PVOID *ppunkMarshal) { (void)punkOuter; if (ppunkMarshal) *ppunkMarshal = NULL; return E_NOTIMPL_COM; }
LONG WINAPI CoMarshalInterThreadInterfaceInStream(const OLE_GUID *riid, PVOID pUnk, PVOID *ppStm) { (void)riid; (void)pUnk; if (ppStm) *ppStm = NULL; return E_NOTIMPL_COM; }
LONG WINAPI CoGetInterfaceAndReleaseStream(PVOID pStm, const OLE_GUID *iid, LPVOID *ppv) { (void)pStm; (void)iid; if (ppv) *ppv = NULL; return E_NOTIMPL_COM; }
LONG WINAPI RoGetAgileReference(DWORD opt, const OLE_GUID *riid, PVOID pUnk, PVOID *ppAgile) { (void)opt; (void)riid; (void)pUnk; if (ppAgile) *ppAgile = NULL; return E_NOTIMPL_COM; }

LONG WINAPI RegisterDragDrop(HWND hwnd, PVOID pDropTarget) { (void)hwnd; (void)pDropTarget; return S_OK_COM; }
LONG WINAPI RevokeDragDrop(HWND hwnd) { (void)hwnd; return S_OK_COM; }
LONG WINAPI DoDragDrop(PVOID pDataObj, PVOID pDropSource, DWORD dwOKEffects, LPDWORD pdwEffect) {
    (void)pDataObj; (void)pDropSource; (void)dwOKEffects;
    if (pdwEffect) *pdwEffect = 0;
    return 0x00040101L; /* DRAGDROP_S_CANCEL */
}
HANDLE WINAPI OleDuplicateData(HANDLE hSrc, UINT cfFormat, UINT uiFlags) { (void)hSrc; (void)cfFormat; (void)uiFlags; return NULL; }
VOID WINAPI ReleaseStgMedium(PVOID pmedium) { (void)pmedium; }

LONG WINAPI CreateStreamOnHGlobal(HGLOBAL hGlobal, BOOL fDeleteOnRelease, PVOID *ppstm) {
    (void)hGlobal; (void)fDeleteOnRelease;
    if (ppstm) *ppstm = NULL;
    return E_NOTIMPL_COM;
}
LONG WINAPI GetHGlobalFromStream(PVOID pstm, HGLOBAL *phglobal) { (void)pstm; if (phglobal) *phglobal = NULL; return E_NOTIMPL_COM; }
LONG WINAPI CreateILockBytesOnHGlobal(HGLOBAL hGlobal, BOOL fDeleteOnRelease, PVOID *pplkbyt) { (void)hGlobal; (void)fDeleteOnRelease; if (pplkbyt) *pplkbyt = NULL; return E_NOTIMPL_COM; }
LONG WINAPI GetHGlobalFromILockBytes(PVOID plkbyt, HGLOBAL *phglobal) { (void)plkbyt; if (phglobal) *phglobal = NULL; return E_NOTIMPL_COM; }
LONG WINAPI StgCreateDocfileOnILockBytes(PVOID plkbyt, DWORD grfMode, DWORD reserved, PVOID *ppstgOpen) { (void)plkbyt; (void)grfMode; (void)reserved; if (ppstgOpen) *ppstgOpen = NULL; return E_NOTIMPL_COM; }

typedef struct _OLE_PROPVARIANT {
    WORD vt;
    WORD wReserved1;
    WORD wReserved2;
    WORD wReserved3;
    ULONGLONG val1;
    ULONGLONG val2;
} OLE_PROPVARIANT;

LONG WINAPI PropVariantClear(OLE_PROPVARIANT *pvar) {
    if (!pvar) return S_OK_COM;
    if ((pvar->vt == 31 /* VT_LPWSTR */ || pvar->vt == 30 /* VT_LPSTR */) && pvar->val1) {
        CoTaskMemFree((PVOID)(ULONG_PTR)pvar->val1);
    }
    pvar->vt = 0; pvar->val1 = 0; pvar->val2 = 0;
    return S_OK_COM;
}

LONG WINAPI PropVariantCopy(OLE_PROPVARIANT *pvarDest, const OLE_PROPVARIANT *pvarSrc) {
    if (!pvarDest || !pvarSrc) return E_INVALIDARG_COM;
    *pvarDest = *pvarSrc;
    return S_OK_COM;
}

LONG WINAPI CoSetProxyBlanket(
    PVOID pProxy, DWORD dwAuthnSvc, DWORD dwAuthzSvc, LPWSTR pServerPrincName,
    DWORD dwAuthnLevel, DWORD dwImpLevel, PVOID pAuthInfo, DWORD dwCapabilities)
{
    (void)pProxy; (void)dwAuthnSvc; (void)dwAuthzSvc; (void)pServerPrincName;
    (void)dwAuthnLevel; (void)dwImpLevel; (void)pAuthInfo; (void)dwCapabilities;
    return S_OK_COM;
}

static void ole_put_hex_w(WCHAR *dst, ULONGLONG val, int digits) {
    static const WCHAR kHex[] = L"0123456789ABCDEF";
    for (int i = digits - 1; i >= 0; i--) {
        dst[i] = kHex[val & 0xF];
        val >>= 4;
    }
}

LONG WINAPI StringFromCLSID(const OLE_GUID *rclsid, LPWSTR *lplpsz) {
    if (!rclsid || !lplpsz) return E_INVALIDARG_COM;
    WCHAR *s = (WCHAR *)CoTaskMemAlloc(39 * sizeof(WCHAR));
    if (!s) return E_OUTOFMEMORY_COM;
    s[0] = L'{';
    ole_put_hex_w(s + 1,  rclsid->Data1, 8); s[9]  = L'-';
    ole_put_hex_w(s + 10, rclsid->Data2, 4); s[14] = L'-';
    ole_put_hex_w(s + 15, rclsid->Data3, 4); s[19] = L'-';
    ole_put_hex_w(s + 20, ((ULONGLONG)rclsid->Data4[0] << 8) | rclsid->Data4[1], 4); s[24] = L'-';
    ULONGLONG tail = 0;
    for (int i = 0; i < 6; i++) tail = (tail << 8) | rclsid->Data4[2 + i];
    ole_put_hex_w(s + 25, tail, 12);
    s[37] = L'}';
    s[38] = 0;
    *lplpsz = s;
    return S_OK_COM;
}
