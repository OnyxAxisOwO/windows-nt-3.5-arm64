/*++
ARM64 Compatibility SHLWAPI.DLL (Base 0x76600000) for Windows NT 3.5 ARM64.
Implements real Path* utilities, StrStrIW/A, QISearch (@219), and SHCreateMemStream (@12).
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN 1
#include <windows.h>

typedef unsigned long long ULONGLONG;

int _fltused = 0;

BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }

static WCHAR sl_towlower(WCHAR c) { return (c >= L'A' && c <= L'Z') ? (WCHAR)(c + 32) : c; }
static char  sl_tolower(char c)   { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

static size_t sl_wcslen(const WCHAR *s) { size_t n = 0; while (s && s[n]) n++; return n; }

BOOL WINAPI PathFileExistsW(LPCWSTR pszPath) {
    if (!pszPath || !*pszPath) return FALSE;
    return GetFileAttributesW(pszPath) != 0xFFFFFFFFUL;
}

BOOL WINAPI PathFileExistsA(LPCSTR pszPath) {
    if (!pszPath || !*pszPath) return FALSE;
    return GetFileAttributesA(pszPath) != 0xFFFFFFFFUL;
}

LPWSTR WINAPI PathFindFileNameW(LPCWSTR pszPath) {
    if (!pszPath) return NULL;
    LPCWSTR last = pszPath;
    for (LPCWSTR p = pszPath; *p; p++) {
        if ((*p == L'\\' || *p == L'/' || *p == L':') && p[1] != 0) last = p + 1;
    }
    return (LPWSTR)last;
}

LPSTR WINAPI PathFindFileNameA(LPCSTR pszPath) {
    if (!pszPath) return NULL;
    LPCSTR last = pszPath;
    for (LPCSTR p = pszPath; *p; p++) {
        if ((*p == '\\' || *p == '/' || *p == ':') && p[1] != 0) last = p + 1;
    }
    return (LPSTR)last;
}

LPWSTR WINAPI PathFindExtensionW(LPCWSTR pszPath) {
    if (!pszPath) return NULL;
    LPCWSTR dot = NULL, p = pszPath;
    for (; *p; p++) {
        if (*p == L'.') dot = p;
        else if (*p == L'\\' || *p == L'/' || *p == L' ') dot = NULL;
    }
    return (LPWSTR)(dot ? dot : p);
}

LPSTR WINAPI PathFindExtensionA(LPCSTR pszPath) {
    if (!pszPath) return NULL;
    LPCSTR dot = NULL, p = pszPath;
    for (; *p; p++) {
        if (*p == '.') dot = p;
        else if (*p == '\\' || *p == '/' || *p == ' ') dot = NULL;
    }
    return (LPSTR)(dot ? dot : p);
}

VOID WINAPI PathRemoveExtensionW(LPWSTR pszPath) {
    LPWSTR ext = PathFindExtensionW(pszPath);
    if (ext && *ext) *ext = 0;
}

VOID WINAPI PathRemoveExtensionA(LPSTR pszPath) {
    LPSTR ext = PathFindExtensionA(pszPath);
    if (ext && *ext) *ext = '\0';
}

BOOL WINAPI PathRemoveFileSpecW(LPWSTR pszPath) {
    if (!pszPath || !*pszPath) return FALSE;
    LPWSTR last = NULL;
    for (LPWSTR p = pszPath; *p; p++) {
        if (*p == L'\\' || *p == L'/') last = p;
    }
    if (!last) return FALSE;
    if (last == pszPath || (last == pszPath + 2 && pszPath[1] == L':')) {
        last[1] = 0;
    } else {
        *last = 0;
    }
    return TRUE;
}

BOOL WINAPI PathIsRelativeW(LPCWSTR pszPath) {
    if (!pszPath || !*pszPath) return TRUE;
    if (pszPath[0] == L'\\' || pszPath[0] == L'/') return FALSE;
    if (pszPath[0] && pszPath[1] == L':') return FALSE;
    return TRUE;
}

BOOL WINAPI PathAppendW(LPWSTR pszPath, LPCWSTR pszMore) {
    if (!pszPath || !pszMore) return FALSE;
    size_t len = sl_wcslen(pszPath);
    while (*pszMore == L'\\' || *pszMore == L'/') pszMore++;
    if (len > 0 && pszPath[len - 1] != L'\\' && pszPath[len - 1] != L'/' && len + 1 < MAX_PATH) {
        pszPath[len++] = L'\\';
    }
    while (*pszMore && len + 1 < MAX_PATH) pszPath[len++] = *pszMore++;
    pszPath[len] = 0;
    return TRUE;
}

LPWSTR WINAPI PathCombineW(LPWSTR pszDest, LPCWSTR pszDir, LPCWSTR pszFile) {
    if (!pszDest) return NULL;
    if (!pszDir || !*pszDir || (pszFile && !PathIsRelativeW(pszFile))) {
        size_t i = 0;
        if (pszFile) while (pszFile[i] && i + 1 < MAX_PATH) { pszDest[i] = pszFile[i]; i++; }
        pszDest[i] = 0;
        return pszDest;
    }
    size_t i = 0;
    while (pszDir[i] && i + 1 < MAX_PATH) { pszDest[i] = pszDir[i]; i++; }
    pszDest[i] = 0;
    if (pszFile && *pszFile) PathAppendW(pszDest, pszFile);
    return pszDest;
}

static BOOL sl_match_one(LPCWSTR str, LPCWSTR pat) {
    while (*pat) {
        if (*pat == L'*') {
            while (*pat == L'*') pat++;
            if (!*pat) return TRUE;
            while (*str) {
                if (sl_match_one(str, pat)) return TRUE;
                str++;
            }
            return FALSE;
        }
        if (!*str) return FALSE;
        if (*pat != L'?' && sl_towlower(*pat) != sl_towlower(*str)) return FALSE;
        pat++; str++;
    }
    return (*str == 0);
}

BOOL WINAPI PathMatchSpecW(LPCWSTR pszFile, LPCWSTR pszSpec) {
    if (!pszFile || !pszSpec) return FALSE;
    LPCWSTR p = pszSpec;
    while (*p) {
        WCHAR sub[260];
        int n = 0;
        while (*p == L' ' || *p == L';') p++;
        while (*p && *p != L';' && n < 259) sub[n++] = *p++;
        sub[n] = 0;
        if (n > 0 && sl_match_one(pszFile, sub)) return TRUE;
    }
    return FALSE;
}

LPWSTR WINAPI StrStrIW(LPCWSTR pszFirst, LPCWSTR pszSrch) {
    if (!pszFirst || !pszSrch) return NULL;
    if (!*pszSrch) return (LPWSTR)pszFirst;
    for (LPCWSTR p = pszFirst; *p; p++) {
        LPCWSTR a = p, b = pszSrch;
        while (*a && *b && sl_towlower(*a) == sl_towlower(*b)) { a++; b++; }
        if (!*b) return (LPWSTR)p;
    }
    return NULL;
}

LPSTR WINAPI StrStrIA(LPCSTR pszFirst, LPCSTR pszSrch) {
    if (!pszFirst || !pszSrch) return NULL;
    if (!*pszSrch) return (LPSTR)pszFirst;
    for (LPCSTR p = pszFirst; *p; p++) {
        LPCSTR a = p, b = pszSrch;
        while (*a && *b && sl_tolower(*a) == sl_tolower(*b)) { a++; b++; }
        if (!*b) return (LPSTR)p;
    }
    return NULL;
}

LONG WINAPI SHGetValueW(HKEY hkey, LPCWSTR pszSubKey, LPCWSTR pszValue, DWORD *pdwType, PVOID pvData, DWORD *pcbData) {
    HKEY sub = hkey;
    BOOL closeSub = FALSE;
    if (pszSubKey && *pszSubKey) {
        LONG r = RegOpenKeyExW(hkey, pszSubKey, 0, KEY_READ, &sub);
        if (r != ERROR_SUCCESS) return r;
        closeSub = TRUE;
    }
    LONG r = RegQueryValueExW(sub, (LPWSTR)pszValue, NULL, pdwType, (LPBYTE)pvData, pcbData);
    if (closeSub) RegCloseKey(sub);
    return r;
}

/* Ordinal @219: QISearch */
typedef struct _SL_GUID { DWORD d1; WORD d2; WORD d3; BYTE d4[8]; } SL_GUID;
typedef struct _SL_QITAB { const SL_GUID *piid; DWORD dwOffset; } SL_QITAB;

static BOOL sl_guid_eq(const SL_GUID *a, const SL_GUID *b) {
    if (!a || !b) return FALSE;
    const BYTE *x = (const BYTE *)a, *y = (const BYTE *)b;
    for (int i = 0; i < 16; i++) if (x[i] != y[i]) return FALSE;
    return TRUE;
}

LONG WINAPI QISearch(void *that, const SL_QITAB *pqit, const SL_GUID *riid, void **ppv) {
    if (!ppv) return (LONG)0x80004003L; /* E_POINTER */
    *ppv = NULL;
    if (!that || !pqit || !riid) return (LONG)0x80070057L;
    /* Check IUnknown (00000000-0000-0000-C000-000000000046) */
    static const SL_GUID iid_iunk = { 0, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
    if (sl_guid_eq(riid, &iid_iunk)) {
        if (pqit[0].piid) {
            void *iface = (BYTE *)that + pqit[0].dwOffset;
            *ppv = iface;
            /* Call IUnknown::AddRef (vtable slot 1) */
            ULONG (WINAPI **vtbl)(void *) = *(ULONG (WINAPI ***)(void *))iface;
            vtbl[1](iface);
            return 0;
        }
    }
    for (; pqit->piid != NULL; pqit++) {
        if (sl_guid_eq(riid, pqit->piid)) {
            void *iface = (BYTE *)that + pqit->dwOffset;
            *ppv = iface;
            ULONG (WINAPI **vtbl)(void *) = *(ULONG (WINAPI ***)(void *))iface;
            vtbl[1](iface);
            return 0;
        }
    }
    return (LONG)0x80004002L; /* E_NOINTERFACE */
}

/* Ordinal @12: SHCreateMemStream (minimal real COM IStream over HeapAlloc buffer) */
typedef struct _SL_MEMSTREAM {
    const void *Vtbl;
    volatile LONG Ref;
    BYTE *Data;
    ULONG Size;
    ULONG Cap;
    ULONG Pos;
} SL_MEMSTREAM;

static LONG  WINAPI ms_qi(void *self, const SL_GUID *riid, void **ppv) {
    (void)riid;
    SL_MEMSTREAM *s = (SL_MEMSTREAM *)self;
    if (!ppv) return (LONG)0x80004003L;
    __atomic_add_fetch(&s->Ref, 1, __ATOMIC_RELAXED);
    *ppv = self;
    return 0;
}
static ULONG WINAPI ms_addref(void *self) { return (ULONG)__atomic_add_fetch(&((SL_MEMSTREAM *)self)->Ref, 1, __ATOMIC_RELAXED); }
static ULONG WINAPI ms_release(void *self) {
    SL_MEMSTREAM *s = (SL_MEMSTREAM *)self;
    LONG r = __atomic_sub_fetch(&s->Ref, 1, __ATOMIC_ACQ_REL);
    if (r == 0) {
        if (s->Data) HeapFree(GetProcessHeap(), 0, s->Data);
        HeapFree(GetProcessHeap(), 0, s);
    }
    return (ULONG)r;
}
static LONG WINAPI ms_read(void *self, void *pv, ULONG cb, ULONG *pcbRead) {
    SL_MEMSTREAM *s = (SL_MEMSTREAM *)self;
    ULONG avail = (s->Pos < s->Size) ? (s->Size - s->Pos) : 0;
    ULONG n = (cb < avail) ? cb : avail;
    if (n > 0 && pv) {
        for (ULONG i = 0; i < n; i++) ((BYTE *)pv)[i] = s->Data[s->Pos + i];
        s->Pos += n;
    }
    if (pcbRead) *pcbRead = n;
    return (n == cb) ? 0 : 1; /* S_OK / S_FALSE */
}
static LONG WINAPI ms_write(void *self, const void *pv, ULONG cb, ULONG *pcbWritten) {
    SL_MEMSTREAM *s = (SL_MEMSTREAM *)self;
    ULONG need = s->Pos + cb;
    if (need > s->Cap) {
        ULONG ncap = (need + 4095) & ~4095UL;
        BYTE *nb = s->Data
            ? (BYTE *)HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, s->Data, ncap)
            : (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, ncap);
        if (!nb) return (LONG)0x8007000EL;
        s->Data = nb; s->Cap = ncap;
    }
    if (cb > 0 && pv) {
        for (ULONG i = 0; i < cb; i++) s->Data[s->Pos + i] = ((const BYTE *)pv)[i];
        s->Pos += cb;
        if (s->Pos > s->Size) s->Size = s->Pos;
    }
    if (pcbWritten) *pcbWritten = cb;
    return 0;
}
static LONG WINAPI ms_seek(void *self, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newPos) {
    SL_MEMSTREAM *s = (SL_MEMSTREAM *)self;
    LONGLONG base = (origin == 0) ? 0 : ((origin == 1) ? (LONGLONG)s->Pos : (LONGLONG)s->Size);
    LONGLONG np = base + move.QuadPart;
    if (np < 0) np = 0;
    s->Pos = (ULONG)np;
    if (newPos) newPos->QuadPart = (ULONGLONG)s->Pos;
    return 0;
}
static LONG WINAPI ms_setsize(void *self, ULARGE_INTEGER sz) { ((SL_MEMSTREAM *)self)->Size = (ULONG)sz.QuadPart; return 0; }
static LONG WINAPI ms_copyto(void *self, void *dst, ULARGE_INTEGER cb, ULARGE_INTEGER *rd, ULARGE_INTEGER *wr) {
    (void)self; (void)dst; (void)cb; (void)rd; (void)wr; return (LONG)0x80004001L;
}
static LONG WINAPI ms_commit(void *self, DWORD f) { (void)self; (void)f; return 0; }
static LONG WINAPI ms_revert(void *self) { (void)self; return 0; }
static LONG WINAPI ms_lock(void *self, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)self; (void)a; (void)b; (void)c; return 0; }
static LONG WINAPI ms_unlock(void *self, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)self; (void)a; (void)b; (void)c; return 0; }
static LONG WINAPI ms_stat(void *self, void *pstat, DWORD f) {
    (void)f;
    SL_MEMSTREAM *s = (SL_MEMSTREAM *)self;
    if (!pstat) return (LONG)0x80004003L;
    BYTE *z = (BYTE *)pstat;
    for (int i = 0; i < 80; i++) z[i] = 0;
    /* STATSTG.cbSize at offset 16 (on Win64: pwcsName(8) + type(4) + pad(4)) */
    *(ULONGLONG *)(z + 16) = (ULONGLONG)s->Size;
    return 0;
}
static LONG WINAPI ms_clone(void *self, void **pp) { (void)self; if (pp) *pp = NULL; return (LONG)0x80004001L; }

static const void *g_ms_vtbl[14] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release,
    (void *)ms_read, (void *)ms_write, (void *)ms_seek, (void *)ms_setsize,
    (void *)ms_copyto, (void *)ms_commit, (void *)ms_revert,
    (void *)ms_lock, (void *)ms_unlock, (void *)ms_stat, (void *)ms_clone
};

PVOID WINAPI SHCreateMemStream(const BYTE *pInit, UINT cbInit) {
    SL_MEMSTREAM *s = (SL_MEMSTREAM *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(SL_MEMSTREAM));
    if (!s) return NULL;
    s->Vtbl = g_ms_vtbl;
    s->Ref  = 1;
    if (pInit && cbInit > 0) {
        s->Data = (BYTE *)HeapAlloc(GetProcessHeap(), 0, cbInit);
        if (!s->Data) { HeapFree(GetProcessHeap(), 0, s); return NULL; }
        for (UINT i = 0; i < cbInit; i++) s->Data[i] = pInit[i];
        s->Size = s->Cap = cbInit;
    }
    return s;
}

LONG WINAPI AssocQueryStringW(DWORD flags, DWORD str, LPCWSTR pszAssoc, LPCWSTR pszExtra, LPWSTR pszOut, DWORD *pcchOut) {
    (void)flags; (void)str; (void)pszAssoc; (void)pszExtra; (void)pszOut;
    if (pcchOut) *pcchOut = 0;
    return (LONG)0x80070483L; /* HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) */
}

/* Ordinal @437: IsOS */
BOOL WINAPI IsOS(DWORD dwOS) {
    switch (dwOS) {
        case 2:  /* OS_NT */
        case 5:  /* OS_NT4ORGREATER */
        case 19: /* OS_WIN2000ORGREATER */
        case 20: /* OS_WIN2000PRO */
        case 29: /* OS_ANYSERVER -> FALSE below; wait 29 is OS_ANYSERVER! */
            return (dwOS != 29) ? TRUE : FALSE;
        case 28: /* OS_DOMAINMEMBER */
            return FALSE;
        default:
            return FALSE;
    }
}
