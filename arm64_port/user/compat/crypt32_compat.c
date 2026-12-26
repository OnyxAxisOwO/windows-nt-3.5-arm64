/*++
ARM64 Compatibility CRYPT32.DLL (Base 0x76700000) for Windows NT 3.5 ARM64.
Chromium uses BoringSSL + Chrome Root Store for TLS validation; CRYPT32 provides:
  - Working CryptProtectMemory / CryptUnprotectMemory & CryptProtectData / CryptUnprotectData
  - Clean empty OS certificate store handles (CertOpenStore / CertCloseStore /
    CertControlStore / CertAddStoreToCollection / CertEnumCertificatesInStore /
    CertFindCertificateInStore / CertFreeCertificateContext / CertGetEnhancedKeyUsage)
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#include <windows.h>

int _fltused = 0;

#define CRYPT_E_NOT_FOUND 0x80092004UL

BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) { (void)h; (void)r; (void)p; return TRUE; }

static const BYTE g_mem_key[16] = {
    0x4E,0x54,0x33,0x35,0x41,0x52,0x4D,0x36,0x34,0x43,0x52,0x59,0x50,0x54,0x33,0x32
};

BOOL WINAPI CryptProtectMemory(LPVOID pDataIn, DWORD cbDataIn, DWORD dwFlags) {
    (void)dwFlags;
    if (!pDataIn) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *b = (BYTE *)pDataIn;
    for (DWORD i = 0; i < cbDataIn; i++) b[i] ^= g_mem_key[i & 15];
    return TRUE;
}

BOOL WINAPI CryptUnprotectMemory(LPVOID pDataIn, DWORD cbDataIn, DWORD dwFlags) {
    return CryptProtectMemory(pDataIn, cbDataIn, dwFlags);
}

typedef struct _CRYPT_BLOB { DWORD cbData; BYTE *pbData; } CRYPT_BLOB;

BOOL WINAPI CryptProtectData(
    CRYPT_BLOB *pDataIn, LPCWSTR szDataDescr, CRYPT_BLOB *pOptionalEntropy,
    PVOID pvReserved, PVOID pPromptStruct, DWORD dwFlags, CRYPT_BLOB *pDataOut)
{
    (void)szDataDescr; (void)pOptionalEntropy; (void)pvReserved; (void)pPromptStruct; (void)dwFlags;
    if (!pDataIn || !pDataOut) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *out = (BYTE *)LocalAlloc(LMEM_FIXED, pDataIn->cbData ? pDataIn->cbData : 1);
    if (!out) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (DWORD i = 0; i < pDataIn->cbData; i++) out[i] = pDataIn->pbData[i] ^ g_mem_key[i & 15];
    pDataOut->cbData = pDataIn->cbData;
    pDataOut->pbData = out;
    return TRUE;
}

BOOL WINAPI CryptUnprotectData(
    CRYPT_BLOB *pDataIn, LPWSTR *ppszDataDescr, CRYPT_BLOB *pOptionalEntropy,
    PVOID pvReserved, PVOID pPromptStruct, DWORD dwFlags, CRYPT_BLOB *pDataOut)
{
    if (ppszDataDescr) *ppszDataDescr = NULL;
    return CryptProtectData(pDataIn, NULL, pOptionalEntropy, pvReserved, pPromptStruct, dwFlags, pDataOut);
}

HANDLE WINAPI CertOpenStore(LPCSTR lpszStoreProvider, DWORD dwEncodingType, ULONG_PTR hCryptProv, DWORD dwFlags, const void *pvPara) {
    (void)lpszStoreProvider; (void)dwEncodingType; (void)hCryptProv; (void)dwFlags; (void)pvPara;
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 16);
}

HANDLE WINAPI CertOpenSystemStoreW(ULONG_PTR hProv, LPCWSTR szSubsystemProtocol) {
    (void)hProv; (void)szSubsystemProtocol;
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 16);
}

BOOL WINAPI CertCloseStore(HANDLE hCertStore, DWORD dwFlags) {
    (void)dwFlags;
    if (hCertStore) HeapFree(GetProcessHeap(), 0, hCertStore);
    return TRUE;
}

BOOL WINAPI CertControlStore(HANDLE hCertStore, DWORD dwFlags, DWORD dwCtrlType, const void *pvCtrlPara) {
    (void)hCertStore; (void)dwFlags; (void)dwCtrlType; (void)pvCtrlPara;
    return TRUE;
}

BOOL WINAPI CertAddStoreToCollection(HANDLE hCollectionStore, HANDLE hSiblingStore, DWORD dwUpdateFlags, DWORD dwPriority) {
    (void)hCollectionStore; (void)hSiblingStore; (void)dwUpdateFlags; (void)dwPriority;
    return TRUE;
}

PVOID WINAPI CertEnumCertificatesInStore(HANDLE hCertStore, PVOID pPrevCertContext) {
    (void)hCertStore; (void)pPrevCertContext;
    SetLastError(CRYPT_E_NOT_FOUND);
    return NULL;
}

PVOID WINAPI CertFindCertificateInStore(HANDLE hCertStore, DWORD dwCertEncodingType, DWORD dwFindFlags, DWORD dwFindType, const void *pvFindPara, PVOID pPrevCertContext) {
    (void)hCertStore; (void)dwCertEncodingType; (void)dwFindFlags; (void)dwFindType; (void)pvFindPara; (void)pPrevCertContext;
    SetLastError(CRYPT_E_NOT_FOUND);
    return NULL;
}

BOOL WINAPI CertFreeCertificateContext(PVOID pCertContext) {
    (void)pCertContext;
    return TRUE;
}

BOOL WINAPI CertGetEnhancedKeyUsage(PVOID pCertContext, DWORD dwFlags, PVOID pUsage, DWORD *pcbUsage) {
    (void)pCertContext; (void)dwFlags; (void)pUsage;
    if (pcbUsage) *pcbUsage = 0;
    SetLastError(CRYPT_E_NOT_FOUND);
    return FALSE;
}

BOOL WINAPI CryptStringToBinaryW(LPCWSTR pszString, DWORD cchString, DWORD dwFlags, BYTE *pbBinary, DWORD *pcbBinary, DWORD *pdwSkip, DWORD *pdwFlags) {
    (void)pszString; (void)cchString; (void)dwFlags; (void)pbBinary; (void)pcbBinary; (void)pdwSkip; (void)pdwFlags;
    SetLastError(ERROR_INVALID_DATA);
    return FALSE;
}
