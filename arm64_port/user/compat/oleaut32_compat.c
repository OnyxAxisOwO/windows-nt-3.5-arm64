/*++
ARM64 Compatibility OLEAUT32.DLL (Base 0x76400000) for Windows NT 3.5 ARM64.
Implements real BSTR (SysAllocString/Len/Free/StringLen), VARIANT (Init/Clear/Copy),
and SAFEARRAY helpers pinned to exact Microsoft Windows export ordinals
(@2, @4, @6, @7, @8, @9, @10, @16, @17, @19, @20, @23, @24, @25, @26, @77, @162, @314, @411).
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN 1
#include <windows.h>

typedef unsigned long long ULONGLONG;

int _fltused = 0;

BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }

/* Real length-prefixed BSTR layout: [DWORD byteLen][WCHAR chars[len]][WCHAR 0] */
WCHAR *WINAPI SysAllocStringLen(const WCHAR *strIn, UINT ui) {
    DWORD bytes = ui * sizeof(WCHAR);
    BYTE *raw = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(DWORD) + bytes + sizeof(WCHAR));
    if (!raw) return NULL;
    *(DWORD *)raw = bytes;
    WCHAR *bstr = (WCHAR *)(raw + sizeof(DWORD));
    if (strIn && ui > 0) {
        for (UINT i = 0; i < ui; i++) bstr[i] = strIn[i];
    }
    bstr[ui] = 0;
    return bstr;
}

WCHAR *WINAPI SysAllocString(const WCHAR *psz) {
    if (!psz) return NULL;
    UINT len = 0;
    while (psz[len]) len++;
    return SysAllocStringLen(psz, len);
}

VOID WINAPI SysFreeString(WCHAR *bstrString) {
    if (!bstrString) return;
    BYTE *raw = (BYTE *)bstrString - sizeof(DWORD);
    HeapFree(GetProcessHeap(), 0, raw);
}

UINT WINAPI SysStringLen(const WCHAR *pbstr) {
    if (!pbstr) return 0;
    const BYTE *raw = (const BYTE *)pbstr - sizeof(DWORD);
    return (*(const DWORD *)raw) / sizeof(WCHAR);
}

UINT WINAPI SysStringByteLen(const WCHAR *pbstr) {
    if (!pbstr) return 0;
    const BYTE *raw = (const BYTE *)pbstr - sizeof(DWORD);
    return *(const DWORD *)raw;
}

WCHAR *WINAPI SysAllocStringByteLen(LPCSTR psz, UINT len) {
    BYTE *raw = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(DWORD) + len + sizeof(WCHAR));
    if (!raw) return NULL;
    *(DWORD *)raw = len;
    BYTE *bstr = raw + sizeof(DWORD);
    if (psz && len > 0) {
        for (UINT i = 0; i < len; i++) bstr[i] = (BYTE)psz[i];
    }
    bstr[len] = 0;
    bstr[len + 1] = 0;
    return (WCHAR *)bstr;
}

INT WINAPI VariantTimeToSystemTime(double vtime, SYSTEMTIME *lpSystemTime) {
    if (!lpSystemTime) return 0;
    /* OLE Automation DATE epoch: 1899-12-30 00:00:00 */
    long long whole_days = (long long)vtime;
    double frac = vtime - (double)whole_days;
    if (frac < 0.0) frac = -frac;
    long long total_sec = (long long)(frac * 86400.0 + 0.5);
    if (total_sec >= 86400) total_sec = 86399;
    /* Days since 1970-01-01 (25569 days after 1899-12-30) */
    long long z = whole_days - 25569 + 719468;
    long long era = (z >= 0 ? z : z - 146096) / 146097;
    long long doe = z - era * 146097;
    long long yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    long long y = yoe + era * 400;
    long long doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    long long mp = (5 * doy + 2) / 153;
    long long d = doy - (153 * mp + 2) / 5 + 1;
    long long m = mp + (mp < 10 ? 3 : -9);
    y += (m <= 2);
    lpSystemTime->wYear = (WORD)y;
    lpSystemTime->wMonth = (WORD)m;
    lpSystemTime->wDay = (WORD)d;
    lpSystemTime->wDayOfWeek = (WORD)((whole_days + 6) % 7);
    lpSystemTime->wHour = (WORD)(total_sec / 3600);
    lpSystemTime->wMinute = (WORD)((total_sec % 3600) / 60);
    lpSystemTime->wSecond = (WORD)(total_sec % 60);
    lpSystemTime->wMilliseconds = 0;
    return 1;
}

typedef struct _OA_VARIANT {
    WORD vt;
    WORD r1, r2, r3;
    ULONGLONG data1;
    ULONGLONG data2;
} OA_VARIANT;

VOID WINAPI VariantInit(OA_VARIANT *pvarg) {
    if (pvarg) {
        pvarg->vt = 0;
        pvarg->r1 = pvarg->r2 = pvarg->r3 = 0;
        pvarg->data1 = pvarg->data2 = 0;
    }
}

LONG WINAPI VariantClear(OA_VARIANT *pvarg) {
    if (!pvarg) return 0;
    if (pvarg->vt == 8 /* VT_BSTR */ && pvarg->data1) {
        SysFreeString((WCHAR *)(ULONG_PTR)pvarg->data1);
    }
    pvarg->vt = 0;
    pvarg->data1 = pvarg->data2 = 0;
    return 0;
}

LONG WINAPI VariantCopy(OA_VARIANT *pvargDest, const OA_VARIANT *pvargSrc) {
    if (!pvargDest || !pvargSrc) return (LONG)0x80070057L;
    if (pvargDest == pvargSrc) return 0;
    VariantClear(pvargDest);
    *pvargDest = *pvargSrc;
    if (pvargSrc->vt == 8 && pvargSrc->data1) {
        WCHAR *src = (WCHAR *)(ULONG_PTR)pvargSrc->data1;
        pvargDest->data1 = (ULONGLONG)(ULONG_PTR)SysAllocStringLen(src, SysStringLen(src));
    }
    return 0;
}

typedef struct _OA_SAFEARRAYBOUND { ULONG cElements; LONG lLbound; } OA_SAFEARRAYBOUND;
typedef struct _OA_SAFEARRAY {
    USHORT cDims;
    USHORT fFeatures;
    ULONG  cbElements;
    ULONG  cLocks;
    PVOID  pvData;
    OA_SAFEARRAYBOUND rgsabound[1];
} OA_SAFEARRAY;

OA_SAFEARRAY *WINAPI SafeArrayCreateVector(WORD vt, LONG lLbound, ULONG cElements) {
    ULONG elemSz = 8;
    if (vt == 17 /* VT_UI1 */ || vt == 16) elemSz = 1;
    else if (vt == 2 || vt == 18 || vt == 11) elemSz = 2;
    else if (vt == 3 || vt == 19 || vt == 4) elemSz = 4;
    else if (vt == 12 /* VT_VARIANT */) elemSz = sizeof(OA_VARIANT);
    OA_SAFEARRAY *sa = (OA_SAFEARRAY *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(OA_SAFEARRAY));
    if (!sa) return NULL;
    sa->cDims = 1;
    sa->cbElements = elemSz;
    sa->rgsabound[0].cElements = cElements;
    sa->rgsabound[0].lLbound   = lLbound;
    if (cElements > 0) {
        sa->pvData = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cElements * elemSz);
        if (!sa->pvData) { HeapFree(GetProcessHeap(), 0, sa); return NULL; }
    }
    return sa;
}

LONG WINAPI SafeArrayDestroy(OA_SAFEARRAY *psa) {
    if (!psa) return 0;
    if (psa->pvData) HeapFree(GetProcessHeap(), 0, psa->pvData);
    HeapFree(GetProcessHeap(), 0, psa);
    return 0;
}

UINT WINAPI SafeArrayGetDim(OA_SAFEARRAY *psa) { return psa ? psa->cDims : 0; }

LONG WINAPI SafeArrayGetUBound(OA_SAFEARRAY *psa, UINT nDim, LONG *plUbound) {
    if (!psa || !plUbound || nDim < 1 || nDim > psa->cDims) return (LONG)0x80070057L;
    *plUbound = psa->rgsabound[nDim - 1].lLbound + (LONG)psa->rgsabound[nDim - 1].cElements - 1;
    return 0;
}

LONG WINAPI SafeArrayGetLBound(OA_SAFEARRAY *psa, UINT nDim, LONG *plLbound) {
    if (!psa || !plLbound || nDim < 1 || nDim > psa->cDims) return (LONG)0x80070057L;
    *plLbound = psa->rgsabound[nDim - 1].lLbound;
    return 0;
}

LONG WINAPI SafeArrayAccessData(OA_SAFEARRAY *psa, void **ppvData) {
    if (!psa || !ppvData) return (LONG)0x80070057L;
    psa->cLocks++;
    *ppvData = psa->pvData;
    return 0;
}

LONG WINAPI SafeArrayUnaccessData(OA_SAFEARRAY *psa) {
    if (!psa) return (LONG)0x80070057L;
    if (psa->cLocks > 0) psa->cLocks--;
    return 0;
}

LONG WINAPI SafeArrayGetElement(OA_SAFEARRAY *psa, LONG *rgIndices, void *pv) {
    if (!psa || !rgIndices || !pv || !psa->pvData) return (LONG)0x80070057L;
    LONG idx = rgIndices[0] - psa->rgsabound[0].lLbound;
    if (idx < 0 || (ULONG)idx >= psa->rgsabound[0].cElements) return (LONG)0x8002000BL;
    BYTE *src = (BYTE *)psa->pvData + (ULONG)idx * psa->cbElements;
    for (ULONG i = 0; i < psa->cbElements; i++) ((BYTE *)pv)[i] = src[i];
    return 0;
}

LONG WINAPI SafeArrayPutElement(OA_SAFEARRAY *psa, LONG *rgIndices, void *pv) {
    if (!psa || !rgIndices || !pv || !psa->pvData) return (LONG)0x80070057L;
    LONG idx = rgIndices[0] - psa->rgsabound[0].lLbound;
    if (idx < 0 || (ULONG)idx >= psa->rgsabound[0].cElements) return (LONG)0x8002000BL;
    BYTE *dst = (BYTE *)psa->pvData + (ULONG)idx * psa->cbElements;
    for (ULONG i = 0; i < psa->cbElements; i++) dst[i] = ((const BYTE *)pv)[i];
    return 0;
}

LONG WINAPI OleAutStub77(void)  { return (LONG)0x80004001L; }
LONG WINAPI LoadTypeLib(const WCHAR *szFile, void **pptlib) {
    (void)szFile;
    if (pptlib) *pptlib = NULL;
    return (LONG)0x80004001L; /* E_NOTIMPL */
}
LONG WINAPI OleAutStub162(void) { return 1; /* VARCMP_EQ */ }
LONG WINAPI VarUI4FromStr(const WCHAR *strIn, DWORD lcid, ULONG dwFlags, ULONG *pulOut) {
    (void)strIn; (void)lcid; (void)dwFlags;
    if (pulOut) *pulOut = 0;
    return (LONG)0x80004001L; /* E_NOTIMPL */
}
LONG WINAPI OleAutStub314(void) { return (LONG)0x80004001L; }
