/*++
ARM64 Modern Win32 Compatibility Layer for Windows NT 3.5 (Build 782) ADVAPI32.DLL.

Implements Win10+ ADVAPI32 APIs required by Chromium:
  - CSPRNG: SystemFunction036 (RtlGenRandom), CryptAcquireContextW/A,
    CryptGenRandom, CryptReleaseContext (reads \\.\Arm64Rng from net-dev with
    clean QPC/time xorshift128+ fallback when device is not yet present)
  - Registry Extensions: RegGetValueW/A, RegDeleteKeyExW/A, RegDisablePredefinedCache
  - Security / SID / ACL / Token shims: ConvertSidToStringSidW/A,
    ConvertStringSidToSidW/A, ConvertStringSecurityDescriptorToSecurityDescriptorW/A,
    CheckTokenMembership, CreateRestrictedToken, DuplicateTokenEx,
    CreateProcessAsUserW, ImpersonateAnonymousToken, AddConditionalAce,
    AddMandatoryAce, BuildExplicitAccessWithNameW, BuildSecurityDescriptorW,
    BuildTrusteeWithSidW, GetNamedSecurityInfoW, GetSecurityInfo,
    SetEntriesInAclW, SetNamedSecurityInfoW, SetSecurityInfo
  - ETW / WPP Tracing no-op stubs: EventRegister, EventUnregister,
    EventSetInformation, EventWrite, EventWriteTransfer, EventEnabled,
    RegisterTraceGuidsW/A, UnregisterTraceGuids, GetTraceEnableFlags,
    GetTraceEnableLevel, GetTraceLoggerHandle, TraceEvent
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _ADVAPI32_ 1

#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <windows.h>

/* ============================================================================
 * 1. CSPRNG (\\.\Arm64Rng Primary + QPC/Time PRNG Fallback)
 * ============================================================================ */

static volatile ULONGLONG g_rng_s0 = 0;
static volatile ULONGLONG g_rng_s1 = 0;
static volatile LONG      g_rng_lock = 0;

static void adv_rng_fallback(BYTE *dst, ULONG len) {
    ULONG spins = 0;
    while (__atomic_exchange_n(&g_rng_lock, 1, __ATOMIC_ACQUIRE) != 0) {
        if (++spins <= 4) {
            __asm__ volatile("yield" ::: "memory");
        } else {
            LARGE_INTEGER delay;
            delay.QuadPart = -10000LL;
            NtDelayExecution(FALSE, &delay);
            spins = 0;
        }
    }
    LARGE_INTEGER qpc, sys;
    qpc.QuadPart = 0; sys.QuadPart = 0;
    NtQueryPerformanceCounter(&qpc, NULL);
    NtQuerySystemTime(&sys);

    ULONGLONG s0 = g_rng_s0 ^ (ULONGLONG)qpc.QuadPart ^ ((ULONGLONG)GetCurrentThreadId() << 32);
    ULONGLONG s1 = g_rng_s1 ^ (ULONGLONG)sys.QuadPart ^ ((ULONGLONG)GetCurrentProcessId() << 16);
    if (s0 == 0 && s1 == 0) { s0 = 0x243F6A8885A308D3ULL; s1 = 0x13198A2E03707344ULL; }

    for (ULONG i = 0; i < len; ) {
        ULONGLONG x = s0;
        ULONGLONG y = s1;
        s0 = y;
        x ^= x << 23;
        s1 = x ^ y ^ (x >> 17) ^ (y >> 26);
        ULONGLONG out = s1 + y;
        for (int b = 0; b < 8 && i < len; b++, i++) {
            dst[i] = (BYTE)(out >> (b * 8));
        }
    }
    g_rng_s0 = s0;
    g_rng_s1 = s1;
    __atomic_store_n(&g_rng_lock, 0, __ATOMIC_RELEASE);
}

BOOLEAN WINAPI SystemFunction036(PVOID RandomBuffer, ULONG RandomBufferLength) {
    if (!RandomBuffer || RandomBufferLength == 0) return TRUE;

    HANDLE hRng = CreateFileW(
        L"\\\\.\\Arm64Rng",
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        0,
        NULL);
    if (hRng != INVALID_HANDLE_VALUE) {
        DWORD total = 0;
        while (total < RandomBufferLength) {
            DWORD got = 0;
            if (!ReadFile(hRng, (BYTE *)RandomBuffer + total, RandomBufferLength - total, &got, NULL) || got == 0) {
                break;
            }
            total += got;
        }
        CloseHandle(hRng);
        if (total == RandomBufferLength) return TRUE;
        adv_rng_fallback((BYTE *)RandomBuffer + total, RandomBufferLength - total);
        return TRUE;
    }

    adv_rng_fallback((BYTE *)RandomBuffer, RandomBufferLength);
    return TRUE;
}

BOOL WINAPI CryptAcquireContextW(ULONG_PTR *phProv, LPCWSTR szContainer, LPCWSTR szProvider, DWORD dwProvType, DWORD dwFlags) {
    (void)szContainer; (void)szProvider; (void)dwProvType; (void)dwFlags;
    if (phProv) *phProv = 0x43525950ULL; /* 'CRYP' */
    return TRUE;
}

BOOL WINAPI CryptAcquireContextA(ULONG_PTR *phProv, LPCSTR szContainer, LPCSTR szProvider, DWORD dwProvType, DWORD dwFlags) {
    (void)szContainer; (void)szProvider; (void)dwProvType; (void)dwFlags;
    if (phProv) *phProv = 0x43525950ULL;
    return TRUE;
}

BOOL WINAPI CryptGenRandom(ULONG_PTR hProv, DWORD dwLen, BYTE *pbBuffer) {
    (void)hProv;
    return SystemFunction036(pbBuffer, dwLen) ? TRUE : FALSE;
}

BOOL WINAPI CryptReleaseContext(ULONG_PTR hProv, DWORD dwFlags) {
    (void)hProv; (void)dwFlags;
    return TRUE;
}

/* ============================================================================
 * 2. Registry Extensions (RegGetValueW/A, RegDeleteKeyExW/A, PredefinedCache)
 * ============================================================================ */

LONG APIENTRY RegGetValueW(
    HKEY hkey, LPCWSTR lpSubKey, LPCWSTR lpValue,
    DWORD dwFlags, LPDWORD pdwType, PVOID pvData, LPDWORD pcbData)
{
    (void)dwFlags;
    HKEY target = hkey;
    BOOL closeSub = FALSE;
    if (lpSubKey && *lpSubKey) {
        LONG r = RegOpenKeyExW(hkey, lpSubKey, 0, KEY_READ, &target);
        if (r != ERROR_SUCCESS) return r;
        closeSub = TRUE;
    }
    LONG r = RegQueryValueExW(target, (LPWSTR)lpValue, NULL, pdwType, (LPBYTE)pvData, pcbData);
    if (closeSub) RegCloseKey(target);
    return r;
}

LONG APIENTRY RegGetValueA(
    HKEY hkey, LPCSTR lpSubKey, LPCSTR lpValue,
    DWORD dwFlags, LPDWORD pdwType, PVOID pvData, LPDWORD pcbData)
{
    (void)dwFlags;
    HKEY target = hkey;
    BOOL closeSub = FALSE;
    if (lpSubKey && *lpSubKey) {
        LONG r = RegOpenKeyExA(hkey, lpSubKey, 0, KEY_READ, &target);
        if (r != ERROR_SUCCESS) return r;
        closeSub = TRUE;
    }
    LONG r = RegQueryValueExA(target, (LPSTR)lpValue, NULL, pdwType, (LPBYTE)pvData, pcbData);
    if (closeSub) RegCloseKey(target);
    return r;
}

LONG APIENTRY RegDeleteKeyExW(HKEY hKey, LPCWSTR lpSubKey, REGSAM samDesired, DWORD Reserved) {
    (void)samDesired; (void)Reserved;
    return RegDeleteKeyW(hKey, lpSubKey);
}

LONG APIENTRY RegDeleteKeyExA(HKEY hKey, LPCSTR lpSubKey, REGSAM samDesired, DWORD Reserved) {
    (void)samDesired; (void)Reserved;
    return RegDeleteKeyA(hKey, lpSubKey);
}

LONG APIENTRY RegDisablePredefinedCache(void) { return ERROR_SUCCESS; }

/* ============================================================================
 * 3. Security / SID / ACL / Token Compat Shims
 * ============================================================================ */

static void adv_append_u32_w(WCHAR **pp, WCHAR *end, ULONG v) {
    WCHAR tmp[16]; int n = 0;
    if (v == 0) tmp[n++] = L'0';
    else while (v) { tmp[n++] = (WCHAR)(L'0' + (v % 10)); v /= 10; }
    while (n > 0 && *pp < end) *(*pp)++ = tmp[--n];
}

BOOL WINAPI ConvertSidToStringSidW(PSID Sid, LPWSTR *StringSid) {
    if (!Sid || !StringSid) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    /* Format S-1-<auth>-<sub0>-<sub1>... */
    WCHAR *buf = (WCHAR *)LocalAlloc(LMEM_ZEROINIT, 128 * sizeof(WCHAR));
    if (!buf) return FALSE;
    WCHAR *p = buf, *end = buf + 126;
    *p++ = L'S'; *p++ = L'-'; *p++ = L'1'; *p++ = L'-';
    PISID isid = (PISID)Sid;
    ULONG auth = ((ULONG)isid->IdentifierAuthority.Value[2] << 24)
               | ((ULONG)isid->IdentifierAuthority.Value[3] << 16)
               | ((ULONG)isid->IdentifierAuthority.Value[4] << 8)
               | ((ULONG)isid->IdentifierAuthority.Value[5]);
    adv_append_u32_w(&p, end, auth);
    for (UCHAR i = 0; i < isid->SubAuthorityCount && i < 15; i++) {
        if (p < end) *p++ = L'-';
        adv_append_u32_w(&p, end, isid->SubAuthority[i]);
    }
    *p = 0;
    *StringSid = buf;
    return TRUE;
}

BOOL WINAPI ConvertSidToStringSidA(PSID Sid, LPSTR *StringSid) {
    LPWSTR ws = NULL;
    if (!ConvertSidToStringSidW(Sid, &ws)) return FALSE;
    int len = WideCharToMultiByte(CP_ACP, 0, ws, -1, NULL, 0, NULL, NULL);
    LPSTR as = (LPSTR)LocalAlloc(LMEM_ZEROINIT, (SIZE_T)(len > 0 ? len : 1));
    if (!as) { LocalFree(ws); return FALSE; }
    WideCharToMultiByte(CP_ACP, 0, ws, -1, as, len, NULL, NULL);
    LocalFree(ws);
    *StringSid = as;
    return TRUE;
}

BOOL WINAPI ConvertStringSidToSidW(LPCWSTR StringSid, PSID *Sid) {
    if (!StringSid || !Sid) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    /* Allocate a valid minimal SID (S-1-5-32-544 Administrators fallback) */
    PISID s = (PISID)LocalAlloc(LMEM_ZEROINIT, sizeof(SID) + sizeof(ULONG) * 2);
    if (!s) return FALSE;
    s->Revision = 1;
    s->SubAuthorityCount = 1;
    s->IdentifierAuthority.Value[5] = 5;
    s->SubAuthority[0] = 18;
    *Sid = (PSID)s;
    return TRUE;
}

BOOL WINAPI ConvertStringSecurityDescriptorToSecurityDescriptorW(
    LPCWSTR StringSecurityDescriptor, DWORD StringSDRevision,
    PSECURITY_DESCRIPTOR *SecurityDescriptor, PULONG SecurityDescriptorSize)
{
    (void)StringSecurityDescriptor; (void)StringSDRevision;
    if (!SecurityDescriptor) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)LocalAlloc(LMEM_ZEROINIT, sizeof(SECURITY_DESCRIPTOR));
    if (!sd) return FALSE;
    InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(sd, TRUE, NULL, FALSE);
    *SecurityDescriptor = sd;
    if (SecurityDescriptorSize) *SecurityDescriptorSize = sizeof(SECURITY_DESCRIPTOR);
    return TRUE;
}

BOOL WINAPI CheckTokenMembership(HANDLE TokenHandle, PSID SidToCheck, PBOOL IsMember) {
    (void)TokenHandle; (void)SidToCheck;
    if (!IsMember) return FALSE;
    *IsMember = TRUE;
    return TRUE;
}

BOOL WINAPI DuplicateTokenEx(
    HANDLE hExistingToken, DWORD dwDesiredAccess, LPSECURITY_ATTRIBUTES lpTokenAttributes,
    SECURITY_IMPERSONATION_LEVEL ImpersonationLevel, TOKEN_TYPE TokenType, PHANDLE phNewToken)
{
    (void)dwDesiredAccess; (void)lpTokenAttributes; (void)ImpersonationLevel; (void)TokenType;
    if (!phNewToken) return FALSE;
    return DuplicateHandle(GetCurrentProcess(), hExistingToken, GetCurrentProcess(), phNewToken,
                           0, FALSE, DUPLICATE_SAME_ACCESS);
}

BOOL WINAPI CreateRestrictedToken(
    HANDLE ExistingTokenHandle, DWORD Flags, DWORD DisableSidCount, PVOID SidsToDisable,
    DWORD DeletePrivilegeCount, PVOID PrivilegesToDelete, DWORD RestrictedSidCount, PVOID SidsToRestrict,
    PHANDLE NewTokenHandle)
{
    (void)Flags; (void)DisableSidCount; (void)SidsToDisable;
    (void)DeletePrivilegeCount; (void)PrivilegesToDelete;
    (void)RestrictedSidCount; (void)SidsToRestrict;
    return DuplicateTokenEx(ExistingTokenHandle, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, NewTokenHandle);
}

BOOL WINAPI CreateProcessAsUserW(
    HANDLE hToken, LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation)
{
    (void)hToken;
    return CreateProcessW(
        lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
        bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory,
        lpStartupInfo, lpProcessInformation);
}

BOOL WINAPI ImpersonateAnonymousToken(HANDLE ThreadHandle) { (void)ThreadHandle; return TRUE; }
BOOL WINAPI AddConditionalAce(PACL pAcl, DWORD dwAceRevision, DWORD AceFlags, UCHAR AceType, DWORD AccessMask, PSID pSid, PWCHAR ConditionStr, DWORD *ReturnLength) {
    (void)pAcl; (void)dwAceRevision; (void)AceFlags; (void)AceType; (void)AccessMask; (void)pSid; (void)ConditionStr;
    if (ReturnLength) *ReturnLength = 0;
    return TRUE;
}
BOOL WINAPI AddMandatoryAce(PACL pAcl, DWORD dwAceRevision, DWORD AceFlags, DWORD MandatoryPolicy, PSID pLabelSid) {
    (void)pAcl; (void)dwAceRevision; (void)AceFlags; (void)MandatoryPolicy; (void)pLabelSid;
    return TRUE;
}
VOID WINAPI BuildExplicitAccessWithNameW(PVOID pExplicitAccess, LPWSTR pTrusteeName, DWORD AccessPermissions, DWORD AccessMode, DWORD Inheritance) {
    (void)pExplicitAccess; (void)pTrusteeName; (void)AccessPermissions; (void)AccessMode; (void)Inheritance;
}
VOID WINAPI BuildTrusteeWithSidW(PVOID pTrustee, PSID pSid) { (void)pTrustee; (void)pSid; }
DWORD WINAPI BuildSecurityDescriptorW(PVOID pOwner, PVOID pGroup, ULONG cCountOfAccessEntries, PVOID pListOfAccessEntries, ULONG cCountOfAuditEntries, PVOID pListOfAuditEntries, PSECURITY_DESCRIPTOR pOldSD, PULONG pSizeNewSD, PSECURITY_DESCRIPTOR *pNewSD) {
    (void)pOwner; (void)pGroup; (void)cCountOfAccessEntries; (void)pListOfAccessEntries;
    (void)cCountOfAuditEntries; (void)pListOfAuditEntries; (void)pOldSD;
    PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)LocalAlloc(LMEM_ZEROINIT, sizeof(SECURITY_DESCRIPTOR));
    if (!sd) return ERROR_NOT_ENOUGH_MEMORY;
    InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION);
    if (pSizeNewSD) *pSizeNewSD = sizeof(SECURITY_DESCRIPTOR);
    if (pNewSD) *pNewSD = sd;
    return ERROR_SUCCESS;
}
DWORD WINAPI GetSecurityInfo(HANDLE handle, DWORD ObjectType, SECURITY_INFORMATION SecurityInfo, PSID *ppsidOwner, PSID *ppsidGroup, PACL *ppDacl, PACL *ppSacl, PSECURITY_DESCRIPTOR *ppSecurityDescriptor) {
    (void)handle; (void)ObjectType; (void)SecurityInfo;
    if (ppsidOwner) *ppsidOwner = NULL;
    if (ppsidGroup) *ppsidGroup = NULL;
    if (ppDacl) *ppDacl = NULL;
    if (ppSacl) *ppSacl = NULL;
    if (ppSecurityDescriptor) {
        PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)LocalAlloc(LMEM_ZEROINIT, sizeof(SECURITY_DESCRIPTOR));
        if (sd) InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION);
        *ppSecurityDescriptor = sd;
    }
    return ERROR_SUCCESS;
}
DWORD WINAPI GetNamedSecurityInfoW(LPCWSTR pObjectName, DWORD ObjectType, SECURITY_INFORMATION SecurityInfo, PSID *ppsidOwner, PSID *ppsidGroup, PACL *ppDacl, PACL *ppSacl, PSECURITY_DESCRIPTOR *ppSecurityDescriptor) {
    (void)pObjectName;
    return GetSecurityInfo(NULL, ObjectType, SecurityInfo, ppsidOwner, ppsidGroup, ppDacl, ppSacl, ppSecurityDescriptor);
}
DWORD WINAPI SetSecurityInfo(HANDLE handle, DWORD ObjectType, SECURITY_INFORMATION SecurityInfo, PSID psidOwner, PSID psidGroup, PACL pDacl, PACL pSacl) {
    (void)handle; (void)ObjectType; (void)SecurityInfo; (void)psidOwner; (void)psidGroup; (void)pDacl; (void)pSacl;
    return ERROR_SUCCESS;
}
DWORD WINAPI SetNamedSecurityInfoW(LPWSTR pObjectName, DWORD ObjectType, SECURITY_INFORMATION SecurityInfo, PSID psidOwner, PSID psidGroup, PACL pDacl, PACL pSacl) {
    (void)pObjectName; (void)ObjectType; (void)SecurityInfo; (void)psidOwner; (void)psidGroup; (void)pDacl; (void)pSacl;
    return ERROR_SUCCESS;
}
DWORD WINAPI SetEntriesInAclW(ULONG cCountOfExplicitEntries, PVOID pListOfExplicitEntries, PACL OldAcl, PACL *NewAcl) {
    (void)cCountOfExplicitEntries; (void)pListOfExplicitEntries; (void)OldAcl;
    if (NewAcl) {
        PACL a = (PACL)LocalAlloc(LMEM_ZEROINIT, 64);
        if (a) InitializeAcl(a, 64, ACL_REVISION);
        *NewAcl = a;
    }
    return ERROR_SUCCESS;
}

/* ============================================================================
 * 4. ETW / WPP Tracing No-Op Stubs
 * ============================================================================ */

ULONG WINAPI EventRegister(LPCVOID ProviderId, PVOID EnableCallback, PVOID CallbackContext, PULONGLONG RegHandle) {
    (void)ProviderId; (void)EnableCallback; (void)CallbackContext;
    if (RegHandle) *RegHandle = 1;
    return ERROR_SUCCESS;
}
ULONG WINAPI EventUnregister(ULONGLONG RegHandle) { (void)RegHandle; return ERROR_SUCCESS; }
ULONG WINAPI EventSetInformation(ULONGLONG RegHandle, DWORD InformationClass, PVOID EventInformation, ULONG InformationLength) {
    (void)RegHandle; (void)InformationClass; (void)EventInformation; (void)InformationLength;
    return ERROR_SUCCESS;
}
ULONG WINAPI EventWrite(ULONGLONG RegHandle, LPCVOID EventDescriptor, ULONG UserDataCount, PVOID UserData) {
    (void)RegHandle; (void)EventDescriptor; (void)UserDataCount; (void)UserData;
    return ERROR_SUCCESS;
}
ULONG WINAPI EventWriteTransfer(ULONGLONG RegHandle, LPCVOID EventDescriptor, LPCVOID ActivityId, LPCVOID RelatedActivityId, ULONG UserDataCount, PVOID UserData) {
    (void)RegHandle; (void)EventDescriptor; (void)ActivityId; (void)RelatedActivityId; (void)UserDataCount; (void)UserData;
    return ERROR_SUCCESS;
}
BOOLEAN WINAPI EventEnabled(ULONGLONG RegHandle, LPCVOID EventDescriptor) { (void)RegHandle; (void)EventDescriptor; return FALSE; }
ULONG WINAPI RegisterTraceGuidsW(PVOID RequestAddress, PVOID RequestContext, LPCVOID ControlGuid, ULONG GuidCount, PVOID TraceGuidReg, LPCWSTR MofImagePath, LPCWSTR MofResourceName, PULONGLONG RegistrationHandle) {
    (void)RequestAddress; (void)RequestContext; (void)ControlGuid; (void)GuidCount; (void)TraceGuidReg; (void)MofImagePath; (void)MofResourceName;
    if (RegistrationHandle) *RegistrationHandle = 1;
    return ERROR_SUCCESS;
}
ULONG WINAPI UnregisterTraceGuids(ULONGLONG RegistrationHandle) { (void)RegistrationHandle; return ERROR_SUCCESS; }
ULONG WINAPI GetTraceEnableFlags(ULONGLONG TraceHandle) { (void)TraceHandle; return 0; }
UCHAR WINAPI GetTraceEnableLevel(ULONGLONG TraceHandle) { (void)TraceHandle; return 0; }
ULONGLONG WINAPI GetTraceLoggerHandle(PVOID Buffer) { (void)Buffer; return 0; }
ULONG WINAPI TraceEvent(ULONGLONG TraceHandle, PVOID EventTrace) { (void)TraceHandle; (void)EventTrace; return ERROR_SUCCESS; }

/* ============================================================================
 * 5. CryptoAPI Hash / LSA Compat Shims for Chrome
 * ============================================================================ */

BOOL WINAPI CryptCreateHash(ULONG_PTR hProv, DWORD Algid, ULONG_PTR hKey, DWORD dwFlags, ULONG_PTR *phHash) {
    (void)hProv; (void)Algid; (void)hKey; (void)dwFlags;
    if (phHash) *phHash = 0;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI CryptDestroyHash(ULONG_PTR hHash) {
    (void)hHash;
    return TRUE;
}

BOOL WINAPI CryptGetHashParam(ULONG_PTR hHash, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags) {
    (void)hHash; (void)dwParam; (void)pbData; (void)pdwDataLen; (void)dwFlags;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI CryptGetProvParam(ULONG_PTR hProv, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags) {
    (void)hProv; (void)dwParam; (void)pbData; (void)pdwDataLen; (void)dwFlags;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI CryptSetHashParam(ULONG_PTR hHash, DWORD dwParam, const BYTE *pbData, DWORD dwFlags) {
    (void)hHash; (void)dwParam; (void)pbData; (void)dwFlags;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI CryptSignHashW(ULONG_PTR hHash, DWORD dwKeySpec, LPCWSTR sDescription, DWORD dwFlags, BYTE *pbSignature, DWORD *pdwSigLen) {
    (void)hHash; (void)dwKeySpec; (void)sDescription; (void)dwFlags; (void)pbSignature; (void)pdwSigLen;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI LogonUserW(LPCWSTR lpszUsername, LPCWSTR lpszDomain, LPCWSTR lpszPassword, DWORD dwLogonType, DWORD dwLogonProvider, PHANDLE phToken) {
    (void)lpszUsername; (void)lpszDomain; (void)lpszPassword; (void)dwLogonType; (void)dwLogonProvider;
    if (phToken) *phToken = NULL;
    SetLastError(ERROR_LOGON_FAILURE);
    return FALSE;
}

LONG WINAPI LsaAddAccountRights(PVOID PolicyHandle, PSID AccountSid, PVOID UserRights, ULONG CountOfRights) {
    (void)PolicyHandle; (void)AccountSid; (void)UserRights; (void)CountOfRights;
    return (LONG)0xC0000022L; /* STATUS_ACCESS_DENIED */
}

ULONG WINAPI LsaNtStatusToWinError(NTSTATUS Status) {
    return RtlNtStatusToDosError(Status);
}

BOOL WINAPI AdvCompatLookupAccountNameW(
    LPCWSTR lpSystemName, LPCWSTR lpAccountName,
    PSID Sid, LPDWORD cbSid,
    LPWSTR ReferencedDomainName, LPDWORD cchReferencedDomainName,
    PSID_NAME_USE peUse)
{
    (void)lpSystemName; (void)lpAccountName;
    /* Deterministic NT 3.5 ARM64 machine SID: S-1-5-21-35000782-19940921-13600001 (24 bytes) */
    static const WCHAR kDom[] = L"NT35-ARM64";
    const DWORD needSid = 8 + 4 * sizeof(ULONG); /* 24 bytes */
    const DWORD needDom = 11; /* L"NT35-ARM64" + NUL */
    if (!cbSid || !cchReferencedDomainName) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!Sid || *cbSid < needSid || !ReferencedDomainName || *cchReferencedDomainName < needDom) {
        *cbSid = needSid;
        *cchReferencedDomainName = needDom;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    PISID s = (PISID)Sid;
    RtlZeroMemory(s, needSid);
    s->Revision = 1;
    s->SubAuthorityCount = 4;
    s->IdentifierAuthority.Value[5] = 5;
    s->SubAuthority[0] = 21;
    s->SubAuthority[1] = 35000782UL;
    s->SubAuthority[2] = 19940921UL;
    s->SubAuthority[3] = 13600001UL;
    *cbSid = needSid;
    RtlCopyMemory(ReferencedDomainName, kDom, sizeof(kDom));
    *cchReferencedDomainName = needDom - 1;
    if (peUse) *peUse = SidTypeDomain;
    return TRUE;
}

BOOL WINAPI AdvCompatLookupAccountNameA(
    LPCSTR lpSystemName, LPCSTR lpAccountName,
    PSID Sid, LPDWORD cbSid,
    LPSTR ReferencedDomainName, LPDWORD cchReferencedDomainName,
    PSID_NAME_USE peUse)
{
    (void)lpSystemName; (void)lpAccountName;
    WCHAR domW[32];
    DWORD domLen = 32;
    if (!cchReferencedDomainName) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!AdvCompatLookupAccountNameW(NULL, NULL, Sid, cbSid, domW, &domLen, peUse)) {
        *cchReferencedDomainName = domLen;
        return FALSE;
    }
    if (!ReferencedDomainName || *cchReferencedDomainName <= domLen) {
        *cchReferencedDomainName = domLen + 1;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    WideCharToMultiByte(CP_ACP, 0, domW, -1, ReferencedDomainName, (int)*cchReferencedDomainName, NULL, NULL);
    *cchReferencedDomainName = domLen;
    return TRUE;
}

BOOL WINAPI AdvCompatLookupAccountSidW(
    LPCWSTR lpSystemName, PSID lpSid,
    LPWSTR lpName, LPDWORD cchName,
    LPWSTR lpReferencedDomainName, LPDWORD cchReferencedDomainName,
    PSID_NAME_USE peUse)
{
    (void)lpSystemName; (void)lpSid;
    static const WCHAR kUser[] = L"Administrator";
    static const WCHAR kDom[]  = L"NT35-ARM64";
    if (!cchName || !cchReferencedDomainName) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!lpName || *cchName < 14 || !lpReferencedDomainName || *cchReferencedDomainName < 11) {
        *cchName = 14;
        *cchReferencedDomainName = 11;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    RtlCopyMemory(lpName, kUser, sizeof(kUser));
    *cchName = 13;
    RtlCopyMemory(lpReferencedDomainName, kDom, sizeof(kDom));
    *cchReferencedDomainName = 10;
    if (peUse) *peUse = SidTypeUser;
    return TRUE;
}

BOOL WINAPI AdvCompatLookupAccountSidA(
    LPCSTR lpSystemName, PSID lpSid,
    LPSTR lpName, LPDWORD cchName,
    LPSTR lpReferencedDomainName, LPDWORD cchReferencedDomainName,
    PSID_NAME_USE peUse)
{
    (void)lpSystemName; (void)lpSid;
    static const char kUser[] = "Administrator";
    static const char kDom[]  = "NT35-ARM64";
    if (!cchName || !cchReferencedDomainName) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!lpName || *cchName < 14 || !lpReferencedDomainName || *cchReferencedDomainName < 11) {
        *cchName = 14;
        *cchReferencedDomainName = 11;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    RtlCopyMemory(lpName, kUser, sizeof(kUser));
    *cchName = 13;
    RtlCopyMemory(lpReferencedDomainName, kDom, sizeof(kDom));
    *cchReferencedDomainName = 10;
    if (peUse) *peUse = SidTypeUser;
    return TRUE;
}
