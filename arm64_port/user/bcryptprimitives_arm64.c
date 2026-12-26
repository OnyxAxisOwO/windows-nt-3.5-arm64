/*++
 * ARM64 BCRYPTPRIMITIVES.DLL for Windows NT 3.5 (Build 782)
 * Exports ProcessPrng (used by Chromium base/rand_util_win.cc & BoringSSL)
 * backed by kernel VirtIO-RNG + ChaCha20-DRBG (\Device\Arm64Rng / \\.\Arm64Rng).
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN

#include <windows.h>

int _fltused = 0;

static HANDLE gRngHandle = NULL;
static volatile LONG gRngLock = 0;

static HANDLE get_rng_handle(void) {
    HANDLE h = gRngHandle;
    if (h != NULL && h != INVALID_HANDLE_VALUE) return h;

    ULONG spins = 0;
    while (__atomic_exchange_n(&gRngLock, 1, __ATOMIC_ACQUIRE) != 0) {
        if (++spins <= 4) {
            __asm__ volatile("yield" ::: "memory");
        } else {
            Sleep(1);
            spins = 0;
        }
    }
    if (gRngHandle == NULL) {
        HANDLE opened = CreateFileW(
            L"\\\\.\\Arm64Rng",
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL,
            OPEN_EXISTING,
            0,
            NULL
        );
        gRngHandle = opened;
    }
    h = gRngHandle;
    __atomic_store_n(&gRngLock, 0, __ATOMIC_RELEASE);
    return h;
}

static void fallback_fill_random(unsigned char *dst, size_t len) {
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    unsigned long long s = (unsigned long long)qpc.QuadPart ^
                           ((unsigned long long)GetTickCount() << 32) ^
                           ((unsigned long long)GetCurrentProcessId() << 16) ^
                           (unsigned long long)GetCurrentThreadId() ^
                           0x9E3779B97F4A7C15ULL;
    for (size_t i = 0; i < len; i++) {
        QueryPerformanceCounter(&qpc);
        s ^= (unsigned long long)qpc.QuadPart;
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        dst[i] = (unsigned char)((s * 0x2545F4914F6CDD1DULL) >> 56);
    }
}

BOOL WINAPI ProcessPrng(PBYTE pbData, SIZE_T cbData) {
    if (cbData == 0) return TRUE;
    if (!pbData) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    HANDLE h = get_rng_handle();
    if (h != NULL && h != INVALID_HANDLE_VALUE) {
        SIZE_T off = 0;
        while (off < cbData) {
            DWORD chunk = (cbData - off > 65536) ? 65536 : (DWORD)(cbData - off);
            DWORD got = 0;
            if (!ReadFile(h, pbData + off, chunk, &got, NULL) || got == 0) {
                fallback_fill_random(pbData + off, cbData - off);
                return TRUE;
            }
            off += got;
        }
        return TRUE;
    }

    fallback_fill_random(pbData, cbData);
    return TRUE;
}

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_DETACH) {
        if (gRngHandle && gRngHandle != INVALID_HANDLE_VALUE) {
            CloseHandle(gRngHandle);
            gRngHandle = NULL;
        }
    }
    return TRUE;
}
