/*++
 * ARM64 BCRYPT.DLL (CNG) for Windows NT 3.5 (Build 782)
 * Implements BCryptOpenAlgorithmProvider / BCryptCloseAlgorithmProvider /
 * BCryptGenRandom backed by BCRYPTPRIMITIVES!ProcessPrng (\Device\Arm64Rng),
 * plus clean SHA-256 / property support for Chromium & BoringSSL.
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN

#include <windows.h>

int _fltused = 0;

extern BOOL WINAPI ProcessPrng(PBYTE pbData, SIZE_T cbData);

typedef LONG  NTSTATUS_BC;
typedef PVOID BCRYPT_ALG_HANDLE;
typedef PVOID BCRYPT_HASH_HANDLE;

#define STATUS_BC_SUCCESS               ((NTSTATUS_BC)0x00000000L)
#define STATUS_BC_INVALID_HANDLE        ((NTSTATUS_BC)0xC0000008L)
#define STATUS_BC_INVALID_PARAMETER     ((NTSTATUS_BC)0xC000000DL)
#define STATUS_BC_NOT_SUPPORTED         ((NTSTATUS_BC)0xC00000BBL)
#define STATUS_BC_BUFFER_TOO_SMALL      ((NTSTATUS_BC)0xC0000023L)
#define STATUS_BC_NO_MEMORY             ((NTSTATUS_BC)0xC0000017L)

#define BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002UL

#define ALG_MAGIC 0x4243414CUL
#define ALG_KIND_RNG    1U
#define ALG_KIND_SHA256 2U

typedef struct _BC_ALG {
    DWORD Magic;
    DWORD Kind;
} BC_ALG;

typedef struct _BC_SHA256_CTX {
    DWORD Magic;
    DWORD State[8];
    unsigned long long TotalBits;
    BYTE Buf[64];
    DWORD BufLen;
} BC_SHA256_CTX;

#define HASH_MAGIC 0x42434853UL

static int wcs_ieq(LPCWSTR a, LPCWSTR b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        WCHAR ca = (*a >= L'a' && *a <= L'z') ? (WCHAR)(*a - 32) : *a;
        WCHAR cb = (*b >= L'a' && *b <= L'z') ? (WCHAR)(*b - 32) : *b;
        if (ca != cb) return 0;
        a++; b++;
    }
    return (*a == 0 && *b == 0);
}

/* Compact RFC 6234 SHA-256 */
static const DWORD gSha256K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static __inline DWORD ror32(DWORD x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_init(BC_SHA256_CTX *c) {
    c->Magic = HASH_MAGIC;
    c->State[0] = 0x6a09e667; c->State[1] = 0xbb67ae85;
    c->State[2] = 0x3c6ef372; c->State[3] = 0xa54ff53a;
    c->State[4] = 0x510e527f; c->State[5] = 0x9b05688c;
    c->State[6] = 0x1f83d9ab; c->State[7] = 0x5be0cd19;
    c->TotalBits = 0;
    c->BufLen = 0;
}

static void sha256_compress(BC_SHA256_CTX *c, const BYTE blk[64]) {
    DWORD w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((DWORD)blk[i*4] << 24) | ((DWORD)blk[i*4+1] << 16) |
               ((DWORD)blk[i*4+2] << 8) | (DWORD)blk[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        DWORD s0 = ror32(w[i-15], 7) ^ ror32(w[i-15], 18) ^ (w[i-15] >> 3);
        DWORD s1 = ror32(w[i-2], 17) ^ ror32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    DWORD a=c->State[0], b=c->State[1], cc=c->State[2], d=c->State[3];
    DWORD e=c->State[4], f=c->State[5], g=c->State[6], h=c->State[7];
    for (int i = 0; i < 64; i++) {
        DWORD S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        DWORD ch = (e & f) ^ ((~e) & g);
        DWORD t1 = h + S1 + ch + gSha256K[i] + w[i];
        DWORD S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        DWORD maj = (a & b) ^ (a & cc) ^ (b & cc);
        DWORD t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->State[0] += a; c->State[1] += b; c->State[2] += cc; c->State[3] += d;
    c->State[4] += e; c->State[5] += f; c->State[6] += g; c->State[7] += h;
}

static void sha256_update(BC_SHA256_CTX *c, const BYTE *data, DWORD len) {
    c->TotalBits += (unsigned long long)len * 8ULL;
    while (len > 0) {
        DWORD take = 64 - c->BufLen;
        if (take > len) take = len;
        for (DWORD i = 0; i < take; i++) c->Buf[c->BufLen + i] = data[i];
        c->BufLen += take;
        data += take;
        len -= take;
        if (c->BufLen == 64) {
            sha256_compress(c, c->Buf);
            c->BufLen = 0;
        }
    }
}

static void sha256_final(BC_SHA256_CTX *c, BYTE out[32]) {
    c->Buf[c->BufLen++] = 0x80;
    if (c->BufLen > 56) {
        while (c->BufLen < 64) c->Buf[c->BufLen++] = 0;
        sha256_compress(c, c->Buf);
        c->BufLen = 0;
    }
    while (c->BufLen < 56) c->Buf[c->BufLen++] = 0;
    for (int i = 0; i < 8; i++) {
        c->Buf[56 + i] = (BYTE)((c->TotalBits >> (56 - i * 8)) & 0xFF);
    }
    sha256_compress(c, c->Buf);
    for (int i = 0; i < 8; i++) {
        out[i*4+0] = (BYTE)(c->State[i] >> 24);
        out[i*4+1] = (BYTE)(c->State[i] >> 16);
        out[i*4+2] = (BYTE)(c->State[i] >> 8);
        out[i*4+3] = (BYTE)(c->State[i]);
    }
}

NTSTATUS_BC WINAPI BCryptOpenAlgorithmProvider(
    BCRYPT_ALG_HANDLE *phAlgorithm,
    LPCWSTR            pszAlgId,
    LPCWSTR            pszImplementation,
    ULONG              dwFlags
    )
{
    (void)pszImplementation; (void)dwFlags;
    if (!phAlgorithm || !pszAlgId) return STATUS_BC_INVALID_PARAMETER;

    DWORD kind = 0;
    if (wcs_ieq(pszAlgId, L"RNG") || wcs_ieq(pszAlgId, L"FIPS186DSARNG") || wcs_ieq(pszAlgId, L"DUALECRNG")) {
        kind = ALG_KIND_RNG;
    } else if (wcs_ieq(pszAlgId, L"SHA256")) {
        kind = ALG_KIND_SHA256;
    } else {
        return STATUS_BC_NOT_SUPPORTED;
    }

    BC_ALG *alg = (BC_ALG *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(BC_ALG));
    if (!alg) return STATUS_BC_NO_MEMORY;
    alg->Magic = ALG_MAGIC;
    alg->Kind  = kind;
    *phAlgorithm = alg;
    return STATUS_BC_SUCCESS;
}

NTSTATUS_BC WINAPI BCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE hAlgorithm, ULONG dwFlags) {
    (void)dwFlags;
    BC_ALG *alg = (BC_ALG *)hAlgorithm;
    if (!alg || alg->Magic != ALG_MAGIC) return STATUS_BC_INVALID_HANDLE;
    alg->Magic = 0;
    HeapFree(GetProcessHeap(), 0, alg);
    return STATUS_BC_SUCCESS;
}

NTSTATUS_BC WINAPI BCryptGenRandom(
    BCRYPT_ALG_HANDLE hAlgorithm,
    PUCHAR            pbBuffer,
    ULONG             cbBuffer,
    ULONG             dwFlags
    )
{
    if (cbBuffer == 0) return STATUS_BC_SUCCESS;
    if (!pbBuffer) return STATUS_BC_INVALID_PARAMETER;

    if (hAlgorithm == NULL) {
        if (!(dwFlags & BCRYPT_USE_SYSTEM_PREFERRED_RNG)) {
            return STATUS_BC_INVALID_HANDLE;
        }
    } else {
        BC_ALG *alg = (BC_ALG *)hAlgorithm;
        if (alg->Magic != ALG_MAGIC || alg->Kind != ALG_KIND_RNG) {
            return STATUS_BC_INVALID_HANDLE;
        }
    }

    return ProcessPrng(pbBuffer, cbBuffer) ? STATUS_BC_SUCCESS : STATUS_BC_INVALID_PARAMETER;
}

NTSTATUS_BC WINAPI BCryptGetProperty(
    PVOID   hObject,
    LPCWSTR pszProperty,
    PUCHAR  pbOutput,
    ULONG   cbOutput,
    ULONG  *pcbResult,
    ULONG   dwFlags
    )
{
    (void)dwFlags;
    if (!hObject || !pszProperty || !pcbResult) return STATUS_BC_INVALID_PARAMETER;
    DWORD val = 0;
    if (wcs_ieq(pszProperty, L"ObjectLength")) {
        val = sizeof(BC_SHA256_CTX);
    } else if (wcs_ieq(pszProperty, L"HashDigestLength")) {
        val = 32;
    } else {
        return STATUS_BC_NOT_SUPPORTED;
    }
    *pcbResult = sizeof(DWORD);
    if (!pbOutput) return STATUS_BC_SUCCESS;
    if (cbOutput < sizeof(DWORD)) return STATUS_BC_BUFFER_TOO_SMALL;
    *(DWORD *)pbOutput = val;
    return STATUS_BC_SUCCESS;
}

NTSTATUS_BC WINAPI BCryptSetProperty(
    PVOID hObject, LPCWSTR pszProperty, PUCHAR pbInput, ULONG cbInput, ULONG dwFlags
    )
{
    (void)hObject; (void)pszProperty; (void)pbInput; (void)cbInput; (void)dwFlags;
    return STATUS_BC_SUCCESS;
}

NTSTATUS_BC WINAPI BCryptCreateHash(
    BCRYPT_ALG_HANDLE   hAlgorithm,
    BCRYPT_HASH_HANDLE *phHash,
    PUCHAR              pbHashObject,
    ULONG               cbHashObject,
    PUCHAR              pbSecret,
    ULONG               cbSecret,
    ULONG               dwFlags
    )
{
    (void)pbSecret; (void)cbSecret; (void)dwFlags;
    BC_ALG *alg = (BC_ALG *)hAlgorithm;
    if (!alg || alg->Magic != ALG_MAGIC || alg->Kind != ALG_KIND_SHA256 || !phHash) {
        return STATUS_BC_INVALID_PARAMETER;
    }
    BC_SHA256_CTX *ctx = NULL;
    if (pbHashObject && cbHashObject >= sizeof(BC_SHA256_CTX)) {
        ctx = (BC_SHA256_CTX *)pbHashObject;
    } else {
        ctx = (BC_SHA256_CTX *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(BC_SHA256_CTX));
        if (!ctx) return STATUS_BC_NO_MEMORY;
    }
    sha256_init(ctx);
    *phHash = ctx;
    return STATUS_BC_SUCCESS;
}

NTSTATUS_BC WINAPI BCryptHashData(BCRYPT_HASH_HANDLE hHash, PUCHAR pbInput, ULONG cbInput, ULONG dwFlags) {
    (void)dwFlags;
    BC_SHA256_CTX *ctx = (BC_SHA256_CTX *)hHash;
    if (!ctx || ctx->Magic != HASH_MAGIC) return STATUS_BC_INVALID_HANDLE;
    if (cbInput > 0 && pbInput) sha256_update(ctx, pbInput, cbInput);
    return STATUS_BC_SUCCESS;
}

NTSTATUS_BC WINAPI BCryptFinishHash(BCRYPT_HASH_HANDLE hHash, PUCHAR pbOutput, ULONG cbOutput, ULONG dwFlags) {
    (void)dwFlags;
    BC_SHA256_CTX *ctx = (BC_SHA256_CTX *)hHash;
    if (!ctx || ctx->Magic != HASH_MAGIC) return STATUS_BC_INVALID_HANDLE;
    if (!pbOutput || cbOutput < 32) return STATUS_BC_BUFFER_TOO_SMALL;
    sha256_final(ctx, pbOutput);
    return STATUS_BC_SUCCESS;
}

NTSTATUS_BC WINAPI BCryptDestroyHash(BCRYPT_HASH_HANDLE hHash) {
    BC_SHA256_CTX *ctx = (BC_SHA256_CTX *)hHash;
    if (!ctx || ctx->Magic != HASH_MAGIC) return STATUS_BC_INVALID_HANDLE;
    ctx->Magic = 0;
    return STATUS_BC_SUCCESS;
}

NTSTATUS_BC WINAPI BCryptDuplicateHash(
    BCRYPT_HASH_HANDLE hHash, BCRYPT_HASH_HANDLE *phNewHash, PUCHAR pbHashObject, ULONG cbHashObject, ULONG dwFlags
    )
{
    (void)dwFlags;
    BC_SHA256_CTX *src = (BC_SHA256_CTX *)hHash;
    if (!src || src->Magic != HASH_MAGIC || !phNewHash) return STATUS_BC_INVALID_HANDLE;
    BC_SHA256_CTX *dst = (pbHashObject && cbHashObject >= sizeof(BC_SHA256_CTX))
        ? (BC_SHA256_CTX *)pbHashObject
        : (BC_SHA256_CTX *)HeapAlloc(GetProcessHeap(), 0, sizeof(BC_SHA256_CTX));
    if (!dst) return STATUS_BC_NO_MEMORY;
    *dst = *src;
    *phNewHash = dst;
    return STATUS_BC_SUCCESS;
}

NTSTATUS_BC WINAPI BCryptHash(
    BCRYPT_ALG_HANDLE hAlgorithm, PUCHAR pbSecret, ULONG cbSecret,
    PUCHAR pbInput, ULONG cbInput, PUCHAR pbOutput, ULONG cbOutput
    )
{
    (void)hAlgorithm; (void)pbSecret; (void)cbSecret;
    if (!pbOutput || cbOutput < 32) return STATUS_BC_BUFFER_TOO_SMALL;
    BC_SHA256_CTX ctx;
    sha256_init(&ctx);
    if (pbInput && cbInput > 0) sha256_update(&ctx, pbInput, cbInput);
    sha256_final(&ctx, pbOutput);
    return STATUS_BC_SUCCESS;
}

NTSTATUS_BC WINAPI BCryptGetFipsAlgorithmMode(BOOLEAN *pfEnabled) {
    if (pfEnabled) *pfEnabled = FALSE;
    return STATUS_BC_SUCCESS;
}

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reason; (void)reserved;
    return TRUE;
}
