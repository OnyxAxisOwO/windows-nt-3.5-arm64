/*++
 * Phase 1 Automated Gate Verification App (phase1_smoke_win32.c)
 * Windows NT 3.5 (Build 782) ARM64 Chromium Bringup
 *
 * Self-contained Win32 ARM64 test executable launched automatically by
 * WINLOGON inside QEMU/HVF (`test_phase1_kernel_net.py`).
 *
 * Tests:
 *   T01. Win64 ARM64 ABI struct sizes (MSG=48, OVERLAPPED=32, IO_STATUS_BLOCK=16,
 *        MEMORY_BASIC_INFORMATION=48, EXCEPTION_RECORD=152)
 *   T02. TEB X18 == TPIDR_EL0 == NtCurrentTeb() + 2-page TEB TlsSlots safety
 *        across concurrent threads (verifies PEB & neighbor TEB non-corruption)
 *   T03. User-mode SEH (__try/__except) + VEH (AddVectoredExceptionHandler)
 *   T04. Virtual Memory: 512 MB MEM_RESERVE + demand-zero MEM_COMMIT +
 *        PAGE_GUARD one-shot violation + MEM_DECOMMIT + MEM_RELEASE
 *   T05. RW -> RX + FlushInstructionCache ARM64 JIT code execution + re-patch
 *   T06. 64-bit IOCP (CreateIoCompletionPort(INVALID_HANDLE_VALUE) +
 *        PostQueuedCompletionStatus with 64-bit high-bit CompletionKey)
 *   T07. Named Pipe roundtrip (CreatePipe + cross-thread ReadFile/WriteFile)
 *   T08. CSPRNG entropy uniqueness (BCryptGenRandom + ProcessPrng)
 *   T09. DHCP lease + IPHLPAPI!GetAdaptersAddresses (IPv4 + DNS 10.0.2.3)
 *   T10. WS2_32!WSAStartup + GetAddrInfoW("example.com") DNS resolution
 *   T11. Non-blocking WSAEventSelect (/ping) + Overlapped WSASend/WSARecv
 *        bulk 64 KB CRC32 integrity transfer to host 10.0.2.2:<port>
 *   T12. Outbound internet TCP/HTTP (example.com:80) + TLS 1.3 ClientHello ->
 *        ServerHello handshake probe (example.com:443)
 *
 * Reports structured `[PHASE1] [PASS|FAIL]` lines over PL011 serial via
 * DbgPrint, emits `[PHASE1] SUMMARY: <pass>/<total> PASSED`, and cleanly
 * powers off QEMU via NtShutdownSystem(ShutdownPowerOff).
 --*/

#define UNICODE
#define _UNICODE
#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN

#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <windows.h>

/* ============================================================================
 * Win64 ARM64 ABI Definitions for Phase 1 Dynamically Resolved APIs
 * ============================================================================ */

typedef struct _WIN64_OVERLAPPED {
    ULONG_PTR Internal;
    ULONG_PTR InternalHigh;
    DWORD     Offset;
    DWORD     OffsetHigh;
    HANDLE    hEvent;
} WIN64_OVERLAPPED;

typedef struct _WIN64_MEM_BASIC_INFO {
    PVOID     BaseAddress;
    PVOID     AllocationBase;
    DWORD     AllocationProtect;
    DWORD     __pad1;
    SIZE_T    RegionSize;
    DWORD     State;
    DWORD     Protect;
    DWORD     Type;
    DWORD     __pad2;
} WIN64_MEM_BASIC_INFO;

/* Winsock 2.2 Win64 ABI structs */
typedef ULONG_PTR MY_SOCKET;
#define MY_INVALID_SOCKET   ((MY_SOCKET)(~0ULL))
#define MY_SOCKET_ERROR     (-1)
#define MY_AF_INET          2
#define MY_SOCK_STREAM      1
#define MY_IPPROTO_TCP      6
#define MY_WSA_FLAG_OVERLAPPED 0x01
#define MY_WSAEWOULDBLOCK   10035
#define MY_WSA_IO_PENDING   997
#define MY_FD_READ          0x01
#define MY_FD_WRITE         0x02
#define MY_FD_CONNECT       0x10
#define MY_FD_CLOSE         0x20
#define MY_FD_MAX_EVENTS    10

typedef struct _MY_WSADATA {
    WORD  wVersion;
    WORD  wHighVersion;
    unsigned short iMaxSockets;
    unsigned short iMaxUdpDg;
    char *lpVendorInfo;
    char  szDescription[257];
    char  szSystemStatus[129];
    BYTE  _pad[64];
} MY_WSADATA;

typedef struct _MY_SOCKADDR_IN {
    short          sin_family;
    unsigned short sin_port;
    ULONG          sin_addr;
    char           sin_zero[8];
} MY_SOCKADDR_IN;

typedef struct _MY_WSABUF {
    ULONG len;
    ULONG _pad;
    char *buf;
} MY_WSABUF;

typedef struct _MY_WSANETWORKEVENTS {
    long lNetworkEvents;
    int  iErrorCode[MY_FD_MAX_EVENTS];
} MY_WSANETWORKEVENTS;

typedef struct _MY_ADDRINFOW {
    int                   ai_flags;
    int                   ai_family;
    int                   ai_socktype;
    int                   ai_protocol;
    SIZE_T                ai_addrlen;
    PWSTR                 ai_canonname;
    struct _MY_SOCKADDR_IN *ai_addr;
    struct _MY_ADDRINFOW *ai_next;
} MY_ADDRINFOW;

/* IP Helper Win64 ABI structs (GetAdaptersAddresses) */
#define MY_GAA_FLAG_INCLUDE_GATEWAYS 0x0080
#define MY_ERROR_BUFFER_OVERFLOW     111

typedef struct _MY_SOCKET_ADDRESS {
    struct _MY_SOCKADDR_IN *lpSockaddr;
    int                     iSockaddrLength;
    int                     _pad;
} MY_SOCKET_ADDRESS;

typedef struct _MY_IP_ADAPTER_UNICAST_ADDRESS {
    ULONG Length;
    DWORD Flags;
    struct _MY_IP_ADAPTER_UNICAST_ADDRESS *Next;
    MY_SOCKET_ADDRESS Address;
} MY_IP_ADAPTER_UNICAST_ADDRESS;

typedef struct _MY_IP_ADAPTER_DNS_SERVER_ADDRESS {
    ULONG Length;
    DWORD Reserved;
    struct _MY_IP_ADAPTER_DNS_SERVER_ADDRESS *Next;
    MY_SOCKET_ADDRESS Address;
} MY_IP_ADAPTER_DNS_SERVER_ADDRESS;

typedef struct _MY_IP_ADAPTER_ADDRESSES {
    ULONG Length;
    DWORD IfIndex;
    struct _MY_IP_ADAPTER_ADDRESSES *Next;
    PCHAR AdapterName;
    MY_IP_ADAPTER_UNICAST_ADDRESS *FirstUnicastAddress;
    PVOID FirstAnycastAddress;
    PVOID FirstMulticastAddress;
    MY_IP_ADAPTER_DNS_SERVER_ADDRESS *FirstDnsServerAddress;
    PWCHAR DnsSuffix;
    PWCHAR Description;
    PWCHAR FriendlyName;
    BYTE   PhysicalAddress[8];
    DWORD  PhysicalAddressLength;
    DWORD  Flags;
    DWORD  Mtu;
    DWORD  IfType;
    ULONG  OperStatus;
} MY_IP_ADAPTER_ADDRESSES;

/* Dynamically resolved function pointer types */
typedef LONG (WINAPI *PFN_VEH)(PEXCEPTION_POINTERS);
typedef PVOID (WINAPI *PFN_AddVectoredExceptionHandler)(ULONG, PFN_VEH);
typedef ULONG (WINAPI *PFN_RemoveVectoredExceptionHandler)(PVOID);
typedef LPVOID (WINAPI *PFN_VirtualAlloc64)(LPVOID, SIZE_T, DWORD, DWORD);
typedef BOOL (WINAPI *PFN_VirtualFree64)(LPVOID, SIZE_T, DWORD);
typedef BOOL (WINAPI *PFN_VirtualProtect64)(LPVOID, SIZE_T, DWORD, PDWORD);
typedef SIZE_T (WINAPI *PFN_VirtualQuery64)(LPCVOID, PVOID, SIZE_T);
typedef HANDLE (WINAPI *PFN_CreateIoCompletionPort64)(HANDLE, HANDLE, ULONG_PTR, DWORD);
typedef BOOL (WINAPI *PFN_PostQueuedCompletionStatus64)(HANDLE, DWORD, ULONG_PTR, PVOID);
typedef BOOL (WINAPI *PFN_GetQueuedCompletionStatus64)(HANDLE, LPDWORD, PULONG_PTR, PVOID *, DWORD);
typedef LONG (WINAPI *PFN_BCryptGenRandom)(PVOID, PUCHAR, ULONG, ULONG);
typedef BOOL (WINAPI *PFN_ProcessPrng)(PUCHAR, SIZE_T);
typedef ULONG (WINAPI *PFN_GetAdaptersAddresses)(ULONG, ULONG, PVOID, PVOID, PULONG);
typedef int (WINAPI *PFN_WSAStartup)(WORD, MY_WSADATA *);
typedef int (WINAPI *PFN_WSACleanup)(void);
typedef int (WINAPI *PFN_WSAGetLastError)(void);
typedef int (WINAPI *PFN_GetAddrInfoW)(LPCWSTR, LPCWSTR, const MY_ADDRINFOW *, MY_ADDRINFOW **);
typedef void (WINAPI *PFN_FreeAddrInfoW)(MY_ADDRINFOW *);
typedef MY_SOCKET (WINAPI *PFN_WSASocketW)(int, int, int, PVOID, DWORD, DWORD);
typedef int (WINAPI *PFN_connect)(MY_SOCKET, const struct _MY_SOCKADDR_IN *, int);
typedef int (WINAPI *PFN_closesocket)(MY_SOCKET);
typedef int (WINAPI *PFN_send)(MY_SOCKET, const char *, int, int);
typedef int (WINAPI *PFN_recv)(MY_SOCKET, char *, int, int);
typedef HANDLE (WINAPI *PFN_WSACreateEvent)(void);
typedef BOOL (WINAPI *PFN_WSACloseEvent)(HANDLE);
typedef int (WINAPI *PFN_WSAEventSelect)(MY_SOCKET, HANDLE, long);
typedef DWORD (WINAPI *PFN_WSAWaitForMultipleEvents)(DWORD, const HANDLE *, BOOL, DWORD, BOOL);
typedef int (WINAPI *PFN_WSAEnumNetworkEvents)(MY_SOCKET, HANDLE, MY_WSANETWORKEVENTS *);
typedef int (WINAPI *PFN_WSASend)(MY_SOCKET, MY_WSABUF *, DWORD, LPDWORD, DWORD, WIN64_OVERLAPPED *, PVOID);
typedef int (WINAPI *PFN_WSARecv)(MY_SOCKET, MY_WSABUF *, DWORD, LPDWORD, LPDWORD, WIN64_OVERLAPPED *, PVOID);
typedef BOOL (WINAPI *PFN_WSAGetOverlappedResult)(MY_SOCKET, WIN64_OVERLAPPED *, LPDWORD, BOOL, LPDWORD);

/* ============================================================================
 * Helpers & Counters
 * ============================================================================ */

static int g_passed = 0;
static int g_failed = 0;
static ULONG g_example_ip = 0; /* network byte order */

static void record_result(const char *id, BOOL ok, const char *detail)
{
    if (ok) {
        g_passed++;
        DbgPrint("[PHASE1] [PASS] %s: %s\n", id, detail);
    } else {
        g_failed++;
        DbgPrint("[PHASE1] [FAIL] %s: %s\n", id, detail);
    }
}

static unsigned short my_htons(unsigned short v)
{
    return (unsigned short)(((v & 0xFF) << 8) | ((v >> 8) & 0xFF));
}

static ULONG make_ipv4(BYTE a, BYTE b, BYTE c, BYTE d)
{
    return ((ULONG)a) | ((ULONG)b << 8) | ((ULONG)c << 16) | ((ULONG)d << 24);
}

static int my_memcmp(const void *a, const void *b, SIZE_T n)
{
    const BYTE *pa = (const BYTE *)a;
    const BYTE *pb = (const BYTE *)b;
    for (SIZE_T i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

static const char *my_strstr(const char *hay, SIZE_T hay_len, const char *needle)
{
    SIZE_T nlen = 0;
    while (needle[nlen]) nlen++;
    if (nlen == 0 || nlen > hay_len) return NULL;
    for (SIZE_T i = 0; i + nlen <= hay_len; i++) {
        if (my_memcmp(hay + i, needle, nlen) == 0) return hay + i;
    }
    return NULL;
}

static ULONG calc_crc32(const BYTE *buf, SIZE_T len)
{
    ULONG crc = 0xFFFFFFFFU;
    for (SIZE_T i = 0; i < len; i++) {
        crc ^= buf[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc & 1) ? ((crc >> 1) ^ 0xEDB88320U) : (crc >> 1);
        }
    }
    return crc ^ 0xFFFFFFFFU;
}

static ULONG parse_hex32(const char *s)
{
    ULONG v = 0;
    while (*s == ' ' || *s == '\t') s++;
    for (int i = 0; i < 8; i++) {
        char c = s[i];
        ULONG d;
        if (c >= '0' && c <= '9') d = (ULONG)(c - '0');
        else if (c >= 'A' && c <= 'F') d = (ULONG)(c - 'A' + 10);
        else if (c >= 'a' && c <= 'f') d = (ULONG)(c - 'a' + 10);
        else break;
        v = (v << 4) | d;
    }
    return v;
}

static unsigned short read_host_port_cfg(void)
{
    HANDLE h = CreateFileW(L"C:\\TEMP\\P1_CFG.TXT", GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return 18080;
    }
    char buf[256];
    DWORD got = 0;
    RtlZeroMemory(buf, sizeof(buf));
    if (ReadFile(h, buf, sizeof(buf) - 1, &got, NULL) && got > 0) {
        const char *p = my_strstr(buf, got, "HOST_PORT=");
        if (p) {
            p += 10;
            ULONG val = 0;
            while (*p >= '0' && *p <= '9') {
                val = val * 10 + (ULONG)(*p - '0');
                p++;
            }
            if (val > 0 && val < 65536) {
                CloseHandle(h);
                return (unsigned short)val;
            }
        }
    }
    CloseHandle(h);
    return 18080;
}

/* ============================================================================
 * T01: Win64 ARM64 ABI Struct Sizes
 * ============================================================================ */

static void test_t01_abi_sizes(void)
{
    SIZE_T sz_msg = sizeof(MSG);
    SIZE_T sz_ov  = sizeof(OVERLAPPED);
    SIZE_T sz_ios = sizeof(IO_STATUS_BLOCK);
    SIZE_T sz_mbi = sizeof(MEMORY_BASIC_INFORMATION);
    SIZE_T sz_exc = sizeof(EXCEPTION_RECORD);

    DbgPrint("[PHASE1] T01 sizes: MSG=%u(48) OVERLAPPED=%u(32) IO_STATUS_BLOCK=%u(16) MBI=%u(48) EXCEPTION_RECORD=%u(152)\n",
             (ULONG)sz_msg, (ULONG)sz_ov, (ULONG)sz_ios, (ULONG)sz_mbi, (ULONG)sz_exc);

    BOOL ok = (sz_msg == 48) && (sz_ov == 32) && (sz_ios == 16) &&
              (sz_mbi == 48) && (sz_exc == 152);
    record_result("T01_ABI_SIZES", ok, ok ? "all 5 Win64 ARM64 struct sizes exact" : "struct size mismatch");
}

/* ============================================================================
 * T02: TEB X18 == TPIDR_EL0 == NtCurrentTeb() + 2-Page TEB TlsSlots Safety
 * ============================================================================ */

typedef struct _TLS_WORKER_ARG {
    ULONG     id;
    DWORD     slots[16];
    ULONG_PTR teb_addr;
    ULONG_PTR x18_addr;
    ULONG_PTR tpidr_addr;
    BOOL      ok;
} TLS_WORKER_ARG;

static DWORD WINAPI tls_worker_proc(LPVOID param)
{
    TLS_WORKER_ARG *arg = (TLS_WORKER_ARG *)param;
    ULONG_PTR x18_v = 0, tpidr_v = 0;
    __asm__ volatile("mov %0, x18" : "=r"(x18_v));
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tpidr_v));
    arg->teb_addr = (ULONG_PTR)NtCurrentTeb();
    arg->x18_addr = x18_v;
    arg->tpidr_addr = tpidr_v;

    BOOL ok = (arg->x18_addr == arg->teb_addr) && (arg->tpidr_addr == arg->teb_addr);

    /* Write unique values to 16 TLS slots (including high slots touching TEB page 2) */
    for (int i = 0; i < 16; i++) {
        ULONG_PTR val = ((ULONG_PTR)(arg->id + 1) << 32) | (ULONG_PTR)(0xA5000000U + i * 17U);
        if (!TlsSetValue(arg->slots[i], (LPVOID)val)) ok = FALSE;
    }
    Sleep(20);
    for (int i = 0; i < 16; i++) {
        ULONG_PTR expected = ((ULONG_PTR)(arg->id + 1) << 32) | (ULONG_PTR)(0xA5000000U + i * 17U);
        ULONG_PTR got = (ULONG_PTR)TlsGetValue(arg->slots[i]);
        if (got != expected) ok = FALSE;
    }
    arg->ok = ok;
    return ok ? 0 : 1;
}

static void test_t02_teb_x18_tls(void)
{
    ULONG_PTR x18_v = 0, tpidr_v = 0;
    PVOID teb = (PVOID)NtCurrentTeb();
    __asm__ volatile("mov %0, x18" : "=r"(x18_v));
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tpidr_v));

    PVOID self_ptr = *(PVOID *)((BYTE *)teb + 0x30);
    PVOID peb_ptr  = *(PVOID *)((BYTE *)teb + 0x60);
    BYTE peb_snap[64];
    RtlCopyMemory(peb_snap, peb_ptr, sizeof(peb_snap));

    DbgPrint("[PHASE1] T02 main: TEB=0x%p X18=0x%p TPIDR=0x%p Self=0x%p PEB=0x%p\n",
             teb, (PVOID)x18_v, (PVOID)tpidr_v, self_ptr, peb_ptr);

    BOOL ok = (x18_v == (ULONG_PTR)teb) && (tpidr_v == (ULONG_PTR)teb) && (self_ptr == teb);

    /* Allocate 48 TLS slots so we definitely reach high TlsSlots (+0x1980..+0x1B78, page 2) */
    DWORD all_slots[48];
    int alloc_cnt = 0;
    for (int i = 0; i < 48; i++) {
        DWORD idx = TlsAlloc();
        if (idx == 0xFFFFFFFFU) break;
        all_slots[alloc_cnt++] = idx;
    }
    if (alloc_cnt < 16) {
        ok = FALSE;
    } else {
        /* Write high slots on main thread */
        for (int i = 0; i < alloc_cnt; i++) {
            TlsSetValue(all_slots[i], (LPVOID)(ULONG_PTR)(0x55000000ULL + (ULONG_PTR)i));
        }

        TLS_WORKER_ARG args[4];
        HANDLE th[4];
        for (int w = 0; w < 4; w++) {
            RtlZeroMemory(&args[w], sizeof(args[w]));
            args[w].id = (ULONG)w;
            for (int i = 0; i < 16; i++) {
                args[w].slots[i] = all_slots[alloc_cnt - 16 + i];
            }
            th[w] = CreateThread(NULL, 0, tls_worker_proc, &args[w], 0, NULL);
            if (!th[w]) ok = FALSE;
        }
        for (int w = 0; w < 4; w++) {
            if (th[w]) {
                WaitForSingleObject(th[w], 5000);
                CloseHandle(th[w]);
            }
            if (!args[w].ok) ok = FALSE;
            /* Verify 2-page TEB stride (>= 8192 bytes) from main TEB and peers */
            ULONG_PTR diff_main = (args[w].teb_addr > (ULONG_PTR)teb)
                ? (args[w].teb_addr - (ULONG_PTR)teb)
                : ((ULONG_PTR)teb - args[w].teb_addr);
            if (diff_main < 8192) {
                DbgPrint("[PHASE1] T02 TEB stride too small: worker %d diff=%u\n", w, (ULONG)diff_main);
                ok = FALSE;
            }
        }
        /* Verify main thread TLS slots intact and PEB uncorrupted */
        for (int i = 0; i < alloc_cnt; i++) {
            if ((ULONG_PTR)TlsGetValue(all_slots[i]) != (0x55000000ULL + (ULONG_PTR)i)) {
                ok = FALSE;
            }
        }
        if (my_memcmp(peb_snap, peb_ptr, sizeof(peb_snap)) != 0) {
            DbgPrint("[PHASE1] T02 PEB CORRUPTED after TlsSetValue!\n");
            ok = FALSE;
        }
    }
    for (int i = 0; i < alloc_cnt; i++) TlsFree(all_slots[i]);

    record_result("T02_TEB_X18_TLS", ok, ok ? "X18==TEB, 2-page TEB stride, PEB & TLS intact" : "TEB/X18/TLS failure");
}

/* ============================================================================
 * T03: User-Mode SEH (__try/__except) + VEH (AddVectoredExceptionHandler)
 * ============================================================================ */

static volatile ULONG g_veh_hits = 0;
static volatile ULONG g_veh_code = 0;

static LONG WINAPI test_veh_handler(PEXCEPTION_POINTERS ep)
{
    if (ep && ep->ExceptionRecord) {
        g_veh_hits++;
        g_veh_code = (ULONG)ep->ExceptionRecord->ExceptionCode;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_t03_seh_veh(void)
{
    HMODULE hK32 = GetModuleHandleW(L"KERNEL32.DLL");
    HMODULE hNt  = GetModuleHandleW(L"NTDLL.DLL");
    PFN_AddVectoredExceptionHandler pAddVeh = NULL;
    PFN_RemoveVectoredExceptionHandler pRemVeh = NULL;

    if (hK32) {
        pAddVeh = (PFN_AddVectoredExceptionHandler)GetProcAddress(hK32, "AddVectoredExceptionHandler");
        pRemVeh = (PFN_RemoveVectoredExceptionHandler)GetProcAddress(hK32, "RemoveVectoredExceptionHandler");
    }
    if (!pAddVeh && hNt) {
        pAddVeh = (PFN_AddVectoredExceptionHandler)GetProcAddress(hNt, "RtlAddVectoredExceptionHandler");
        pRemVeh = (PFN_RemoveVectoredExceptionHandler)GetProcAddress(hNt, "RtlRemoveVectoredExceptionHandler");
    }

    if (!pAddVeh || !pRemVeh) {
        record_result("T03_SEH_VEH", FALSE, "AddVectoredExceptionHandler not exported");
        return;
    }

    g_veh_hits = 0;
    g_veh_code = 0;
    PVOID hVeh = pAddVeh(1, test_veh_handler);
    ULONG caught_code = 0;
    BOOL caught = FALSE;

    __try {
        volatile ULONG *bad_ptr = (volatile ULONG *)(ULONG_PTR)0x00001000ULL;
        (void)*bad_ptr;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        caught = TRUE;
        caught_code = (ULONG)GetExceptionCode();
    }

    if (hVeh) pRemVeh(hVeh);

    DbgPrint("[PHASE1] T03 VEH hits=%lu code=0x%08lx SEH caught=%d code=0x%08lx\n",
             g_veh_hits, g_veh_code, (int)caught, caught_code);

    BOOL ok = (hVeh != NULL) && (g_veh_hits >= 1) && (g_veh_code == 0xC0000005U) &&
              caught && (caught_code == 0xC0000005U);
    record_result("T03_SEH_VEH", ok, ok ? "VEH + SEH caught STATUS_ACCESS_VIOLATION cleanly" : "VEH/SEH failed");
}

/* ============================================================================
 * T04: Virtual Memory (512 MB MEM_RESERVE + Demand-Zero + PAGE_GUARD + DECOMMIT)
 * ============================================================================ */

static void test_t04_vmm(void)
{
    HMODULE hK32 = GetModuleHandleW(L"KERNEL32.DLL");
    PFN_VirtualAlloc64 pVA = (PFN_VirtualAlloc64)GetProcAddress(hK32, "VirtualAlloc");
    PFN_VirtualFree64  pVF = (PFN_VirtualFree64)GetProcAddress(hK32, "VirtualFree");
    PFN_VirtualQuery64 pVQ = (PFN_VirtualQuery64)GetProcAddress(hK32, "VirtualQuery");

    SIZE_T reserve_sz = (SIZE_T)512 * 1024 * 1024; /* 512 MB */
    BYTE *base = (BYTE *)pVA(NULL, reserve_sz, MEM_RESERVE, PAGE_NOACCESS);
    if (!base) {
        record_result("T04_VMM_VAD", FALSE, "512 MB MEM_RESERVE failed");
        return;
    }

    BOOL ok = TRUE;
    WIN64_MEM_BASIC_INFO mbi;
    RtlZeroMemory(&mbi, sizeof(mbi));
    SIZE_T qret = pVQ(base, &mbi, sizeof(mbi));
    DbgPrint("[PHASE1] T04 reserve base=0x%p qret=%u state=0x%lx regSize=0x%llx\n",
             base, (ULONG)qret, mbi.State, (unsigned long long)mbi.RegionSize);
    if (qret == 0 || mbi.State != MEM_RESERVE) {
        ok = FALSE;
    }

    /* Commit 4 MB slice at +256 MB offset and verify demand-zero */
    SIZE_T slice_sz = (SIZE_T)4 * 1024 * 1024;
    BYTE *slice = (BYTE *)pVA(base + ((SIZE_T)256 * 1024 * 1024), slice_sz, MEM_COMMIT, PAGE_READWRITE);
    if (!slice) {
        DbgPrint("[PHASE1] T04 4 MB MEM_COMMIT failed\n");
        ok = FALSE;
    } else {
        /* Demand-zero check across pages */
        for (SIZE_T off = 0; off < slice_sz; off += 4096) {
            if (*(volatile ULONG *)(slice + off) != 0) {
                DbgPrint("[PHASE1] T04 non-zero demand page at +0x%llx\n", (unsigned long long)off);
                ok = FALSE;
                break;
            }
            *(volatile ULONG *)(slice + off) = 0xCAFE0000U | (ULONG)(off >> 12);
        }
        /* Readback check */
        for (SIZE_T off = 0; off < slice_sz; off += 4096) {
            if (*(volatile ULONG *)(slice + off) != (0xCAFE0000U | (ULONG)(off >> 12))) {
                ok = FALSE;
                break;
            }
        }
        /* MEM_DECOMMIT and re-commit must return freshly zeroed pages */
        if (!pVF(slice, slice_sz, MEM_DECOMMIT)) {
            ok = FALSE;
        } else {
            BYTE *slice2 = (BYTE *)pVA(slice, 4096, MEM_COMMIT, PAGE_READWRITE);
            if (!slice2 || *(volatile ULONG *)slice2 != 0) {
                DbgPrint("[PHASE1] T04 re-committed page after MEM_DECOMMIT was not zeroed!\n");
                ok = FALSE;
            }
        }
    }

    /* PAGE_GUARD one-shot violation test */
    BYTE *guard_pg = (BYTE *)pVA(base + ((SIZE_T)128 * 1024 * 1024), 4096,
                                 MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
    if (!guard_pg) {
        DbgPrint("[PHASE1] T04 PAGE_GUARD commit failed\n");
        ok = FALSE;
    } else {
        ULONG guard_code = 0;
        __try {
            *(volatile ULONG *)guard_pg = 0x12345678U;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            guard_code = (ULONG)GetExceptionCode();
        }
        if (guard_code != 0x80000001U) {
            DbgPrint("[PHASE1] T04 expected STATUS_GUARD_PAGE_VIOLATION (0x80000001), got 0x%08lx\n", guard_code);
            ok = FALSE;
        } else {
            /* Second touch after one-shot guard cleared must succeed */
            ULONG second_fault = 0;
            __try {
                *(volatile ULONG *)guard_pg = 0x87654321U;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                second_fault = (ULONG)GetExceptionCode();
            }
            if (second_fault != 0 || *(volatile ULONG *)guard_pg != 0x87654321U) {
                ok = FALSE;
            }
        }
    }

    if (!pVF(base, 0, MEM_RELEASE)) ok = FALSE;
    record_result("T04_VMM_VAD", ok, ok ? "512MB reserve + demand-zero + PAGE_GUARD + decommit/release OK" : "VMM/VAD check failed");
}

/* ============================================================================
 * T05: RW -> RX + FlushInstructionCache ARM64 JIT Execution
 * ============================================================================ */

typedef int (*JIT_FN)(int, int);

static void test_t05_jit_icache(void)
{
    HMODULE hK32 = GetModuleHandleW(L"KERNEL32.DLL");
    PFN_VirtualAlloc64 pVA = (PFN_VirtualAlloc64)GetProcAddress(hK32, "VirtualAlloc");
    PFN_VirtualFree64  pVF = (PFN_VirtualFree64)GetProcAddress(hK32, "VirtualFree");
    PFN_VirtualProtect64 pVP = (PFN_VirtualProtect64)GetProcAddress(hK32, "VirtualProtect");

    ULONG *code = (ULONG *)pVA(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!code) {
        record_result("T05_JIT_RX_ICACHE", FALSE, "VirtualAlloc RW failed");
        return;
    }

    /* Emit: add w0, w0, w1; add w0, w0, #42; ret */
    code[0] = 0x0B010000U;
    code[1] = 0x1100A800U;
    code[2] = 0xD65F03C0U;

    DWORD oldp = 0;
    BOOL ok = pVP(code, 4096, PAGE_EXECUTE_READ, &oldp);
    FlushInstructionCache(GetCurrentProcess(), code, 4096);
    int r1 = ok ? ((JIT_FN)code)(100, 23) : -1;

    /* Re-patch in place to verify I-cache invalidation: sub w0, w0, w1; ret */
    if (ok) ok = pVP(code, 4096, PAGE_READWRITE, &oldp);
    if (ok) {
        code[0] = 0x4B010000U;
        code[1] = 0xD65F03C0U;
        ok = pVP(code, 4096, PAGE_EXECUTE_READ, &oldp);
        FlushInstructionCache(GetCurrentProcess(), code, 4096);
    }
    int r2 = ok ? ((JIT_FN)code)(100, 23) : -1;

    pVF(code, 0, MEM_RELEASE);
    DbgPrint("[PHASE1] T05 JIT r1=%d(165) r2=%d(77)\n", r1, r2);
    ok = ok && (r1 == 165) && (r2 == 77);
    record_result("T05_JIT_RX_ICACHE", ok, ok ? "RW->RX JIT emit + re-patch FlushInstructionCache OK" : "JIT/I-cache failed");
}

/* ============================================================================
 * T06: 64-bit IOCP (CreateIoCompletionPort(INVALID_HANDLE_VALUE) + Post)
 * ============================================================================ */

static void test_t06_iocp_64bit(void)
{
    HMODULE hK32 = GetModuleHandleW(L"KERNEL32.DLL");
    PFN_CreateIoCompletionPort64 pCreateIocp =
        (PFN_CreateIoCompletionPort64)GetProcAddress(hK32, "CreateIoCompletionPort");
    PFN_PostQueuedCompletionStatus64 pPost =
        (PFN_PostQueuedCompletionStatus64)GetProcAddress(hK32, "PostQueuedCompletionStatus");
    PFN_GetQueuedCompletionStatus64 pGet =
        (PFN_GetQueuedCompletionStatus64)GetProcAddress(hK32, "GetQueuedCompletionStatus");

    if (!pCreateIocp || !pPost || !pGet) {
        record_result("T06_IOCP_64BIT", FALSE, "IOCP exports missing (PostQueuedCompletionStatus)");
        return;
    }

    HANDLE hIocp = pCreateIocp(INVALID_HANDLE_VALUE, NULL, 0, 0);
    if (!hIocp) {
        record_result("T06_IOCP_64BIT", FALSE, "CreateIoCompletionPort(INVALID_HANDLE_VALUE) returned NULL");
        return;
    }

    WIN64_OVERLAPPED ov;
    RtlZeroMemory(&ov, sizeof(ov));
    ULONG_PTR sent_key = 0x0000123456789ABCuLL;
    DWORD sent_bytes = 0x12345;
    BOOL ok = pPost(hIocp, sent_bytes, sent_key, &ov);

    DWORD got_bytes = 0;
    ULONG_PTR got_key = 0;
    PVOID got_ov = NULL;
    if (ok) {
        ok = pGet(hIocp, &got_bytes, &got_key, &got_ov, 2000);
    }
    CloseHandle(hIocp);

    DbgPrint("[PHASE1] T06 IOCP bytes=0x%lx key=0x%016llx ov=0x%p (expect 0x%p)\n",
             got_bytes, (unsigned long long)got_key, got_ov, &ov);
    ok = ok && (got_bytes == sent_bytes) && (got_key == sent_key) && (got_ov == (PVOID)&ov);
    record_result("T06_IOCP_64BIT", ok, ok ? "64-bit CompletionKey & OVERLAPPED roundtrip OK" : "IOCP 64-bit failed");
}

/* ============================================================================
 * T07: Named Pipe Roundtrip (CreatePipe)
 * ============================================================================ */

static HANDLE g_pipe_wr = NULL;
static const char g_pipe_msg[] = "NT35_ARM64_NAMED_PIPE_PHASE1_ROUNDTRIP_PAYLOAD_0123456789ABCDEF";

static DWORD WINAPI pipe_writer_proc(LPVOID param)
{
    (void)param;
    DWORD written = 0;
    Sleep(20);
    WriteFile(g_pipe_wr, g_pipe_msg, (DWORD)(sizeof(g_pipe_msg) - 1), &written, NULL);
    return written;
}

static void test_t07_named_pipe(void)
{
    HANDLE hRd = NULL, hWr = NULL;
    if (!CreatePipe(&hRd, &hWr, NULL, 4096)) {
        record_result("T07_NAMED_PIPE", FALSE, "CreatePipe failed");
        return;
    }
    g_pipe_wr = hWr;
    HANDLE th = CreateThread(NULL, 0, pipe_writer_proc, NULL, 0, NULL);
    char buf[128];
    RtlZeroMemory(buf, sizeof(buf));
    DWORD got = 0;
    BOOL ok = ReadFile(hRd, buf, sizeof(buf) - 1, &got, NULL);
    if (th) {
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
    }
    CloseHandle(hRd);
    CloseHandle(hWr);

    SIZE_T expect_len = sizeof(g_pipe_msg) - 1;
    ok = ok && (got == (DWORD)expect_len) && (my_memcmp(buf, g_pipe_msg, expect_len) == 0);
    record_result("T07_NAMED_PIPE", ok, ok ? "CreatePipe cross-thread WriteFile/ReadFile exact match" : "Named pipe roundtrip failed");
}

/* ============================================================================
 * T08: CSPRNG Entropy (BCryptGenRandom + ProcessPrng)
 * ============================================================================ */

static BOOL check_entropy_buf(const BYTE *b, SIZE_T n)
{
    ULONG seen[8];
    RtlZeroMemory(seen, sizeof(seen));
    int distinct = 0;
    int nonzero = 0;
    for (SIZE_T i = 0; i < n; i++) {
        if (b[i] != 0) nonzero++;
        ULONG bit = 1U << (b[i] & 31);
        if ((seen[b[i] >> 5] & bit) == 0) {
            seen[b[i] >> 5] |= bit;
            distinct++;
        }
    }
    return (nonzero >= (int)(n / 2)) && (distinct >= 12);
}

static void test_t08_csprng(void)
{
    HMODULE hBcrypt = LoadLibraryA("BCRYPT.DLL");
    HMODULE hPrim   = LoadLibraryA("BCRYPTPRIMITIVES.DLL");
    PFN_BCryptGenRandom pGen = hBcrypt ? (PFN_BCryptGenRandom)GetProcAddress(hBcrypt, "BCryptGenRandom") : NULL;
    PFN_ProcessPrng pPrng    = hPrim ? (PFN_ProcessPrng)GetProcAddress(hPrim, "ProcessPrng") : NULL;

    if (!pGen || !pPrng) {
        DbgPrint("[PHASE1] T08 missing: BCRYPT=%p Gen=%p BCRYPTPRIMITIVES=%p ProcessPrng=%p\n",
                 hBcrypt, pGen, hPrim, pPrng);
        record_result("T08_CSPRNG", FALSE, "BCryptGenRandom or ProcessPrng export missing");
        return;
    }

    BYTE a[32], b[32], c[32], d[32];
    RtlZeroMemory(a, sizeof(a)); RtlZeroMemory(b, sizeof(b));
    RtlZeroMemory(c, sizeof(c)); RtlZeroMemory(d, sizeof(d));

    LONG st1 = pGen(NULL, a, sizeof(a), 0x00000002U); /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */
    LONG st2 = pGen(NULL, b, sizeof(b), 0x00000002U);
    BOOL pr1 = pPrng(c, sizeof(c));
    BOOL pr2 = pPrng(d, sizeof(d));

    BOOL ok = (st1 >= 0) && (st2 >= 0) && pr1 && pr2 &&
              check_entropy_buf(a, 32) && check_entropy_buf(b, 32) &&
              check_entropy_buf(c, 32) && check_entropy_buf(d, 32) &&
              (my_memcmp(a, b, 32) != 0) && (my_memcmp(c, d, 32) != 0) &&
              (my_memcmp(a, c, 32) != 0);
    record_result("T08_CSPRNG", ok, ok ? "BCryptGenRandom + ProcessPrng unique high-entropy OK" : "CSPRNG check failed");
}

/* ============================================================================
 * T09: DHCP Lease & GetAdaptersAddresses (IPHLPAPI.DLL)
 * ============================================================================ */

static void test_t09_dhcp_iphlpapi(void)
{
    HMODULE hIp = LoadLibraryA("IPHLPAPI.DLL");
    PFN_GetAdaptersAddresses pGAA = hIp ? (PFN_GetAdaptersAddresses)GetProcAddress(hIp, "GetAdaptersAddresses") : NULL;
    if (!pGAA) {
        record_result("T09_DHCP_IPHLPAPI", FALSE, "IPHLPAPI!GetAdaptersAddresses missing");
        return;
    }

    BYTE buf[16384];
    BOOL got_ip = FALSE;
    BOOL got_dns = FALSE;
    ULONG ip_val = 0, dns_val = 0;

    /* Poll up to 10s for DHCP lease completion after boot */
    for (int attempt = 0; attempt < 20; attempt++) {
        ULONG sz = sizeof(buf);
        RtlZeroMemory(buf, sizeof(buf));
        ULONG rc = pGAA(MY_AF_INET, MY_GAA_FLAG_INCLUDE_GATEWAYS, NULL, buf, &sz);
        if (rc == 0) {
            MY_IP_ADAPTER_ADDRESSES *ad = (MY_IP_ADAPTER_ADDRESSES *)buf;
            while (ad) {
                MY_IP_ADAPTER_UNICAST_ADDRESS *ua = ad->FirstUnicastAddress;
                while (ua) {
                    if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sin_family == MY_AF_INET) {
                        ULONG v = ua->Address.lpSockaddr->sin_addr;
                        if (v != 0 && (v & 0xFF) != 127) {
                            got_ip = TRUE;
                            ip_val = v;
                        }
                    }
                    ua = ua->Next;
                }
                MY_IP_ADAPTER_DNS_SERVER_ADDRESS *da = ad->FirstDnsServerAddress;
                while (da) {
                    if (da->Address.lpSockaddr && da->Address.lpSockaddr->sin_family == MY_AF_INET) {
                        ULONG v = da->Address.lpSockaddr->sin_addr;
                        if (v != 0) {
                            got_dns = TRUE;
                            dns_val = v;
                        }
                    }
                    da = da->Next;
                }
                ad = ad->Next;
            }
        }
        if (got_ip && got_dns) break;
        Sleep(500);
    }

    DbgPrint("[PHASE1] T09 IP=%lu.%lu.%lu.%lu DNS=%lu.%lu.%lu.%lu\n",
             ip_val & 0xFF, (ip_val >> 8) & 0xFF, (ip_val >> 16) & 0xFF, (ip_val >> 24) & 0xFF,
             dns_val & 0xFF, (dns_val >> 8) & 0xFF, (dns_val >> 16) & 0xFF, (dns_val >> 24) & 0xFF);

    BOOL ok = got_ip && got_dns;
    record_result("T09_DHCP_IPHLPAPI", ok, ok ? "DHCP IPv4 + DNS server reported via GetAdaptersAddresses" : "No DHCP IPv4/DNS");
}

/* ============================================================================
 * T10, T11, T12: Winsock2 DNS, Non-Blocking + Overlapped Host TCP, Outbound TLS
 * ============================================================================ */

static void test_t10_t11_t12_winsock(unsigned short host_port)
{
    HMODULE hWs = LoadLibraryA("WS2_32.DLL");
    if (!hWs) {
        record_result("T10_DNS_GETADDRINFOW", FALSE, "WS2_32.DLL failed to load");
        record_result("T11_HOST_TCP_OVERLAPPED", FALSE, "WS2_32.DLL failed to load");
        record_result("T12_OUTBOUND_HTTP_TLS13", FALSE, "WS2_32.DLL failed to load");
        return;
    }

    PFN_WSAStartup pWSAStartup = (PFN_WSAStartup)GetProcAddress(hWs, "WSAStartup");
    PFN_WSACleanup pWSACleanup = (PFN_WSACleanup)GetProcAddress(hWs, "WSACleanup");
    PFN_WSAGetLastError pWSAGetLastError = (PFN_WSAGetLastError)GetProcAddress(hWs, "WSAGetLastError");
    PFN_GetAddrInfoW pGetAddrInfoW = (PFN_GetAddrInfoW)GetProcAddress(hWs, "GetAddrInfoW");
    PFN_FreeAddrInfoW pFreeAddrInfoW = (PFN_FreeAddrInfoW)GetProcAddress(hWs, "FreeAddrInfoW");
    PFN_WSASocketW pWSASocketW = (PFN_WSASocketW)GetProcAddress(hWs, "WSASocketW");
    PFN_connect pConnect = (PFN_connect)GetProcAddress(hWs, "connect");
    PFN_closesocket pClose = (PFN_closesocket)GetProcAddress(hWs, "closesocket");
    PFN_send pSend = (PFN_send)GetProcAddress(hWs, "send");
    PFN_recv pRecv = (PFN_recv)GetProcAddress(hWs, "recv");
    PFN_WSACreateEvent pCreateEv = (PFN_WSACreateEvent)GetProcAddress(hWs, "WSACreateEvent");
    PFN_WSACloseEvent pCloseEv = (PFN_WSACloseEvent)GetProcAddress(hWs, "WSACloseEvent");
    PFN_WSAEventSelect pEvtSel = (PFN_WSAEventSelect)GetProcAddress(hWs, "WSAEventSelect");
    PFN_WSAWaitForMultipleEvents pWaitEv = (PFN_WSAWaitForMultipleEvents)GetProcAddress(hWs, "WSAWaitForMultipleEvents");
    PFN_WSAEnumNetworkEvents pEnumEv = (PFN_WSAEnumNetworkEvents)GetProcAddress(hWs, "WSAEnumNetworkEvents");
    PFN_WSASend pWSASend = (PFN_WSASend)GetProcAddress(hWs, "WSASend");
    PFN_WSARecv pWSARecv = (PFN_WSARecv)GetProcAddress(hWs, "WSARecv");
    PFN_WSAGetOverlappedResult pGetOv = (PFN_WSAGetOverlappedResult)GetProcAddress(hWs, "WSAGetOverlappedResult");

    if (!pWSAStartup || !pWSASocketW || !pConnect || !pClose || !pSend || !pRecv) {
        record_result("T10_DNS_GETADDRINFOW", FALSE, "Core WS2_32 exports missing");
        record_result("T11_HOST_TCP_OVERLAPPED", FALSE, "Core WS2_32 exports missing");
        record_result("T12_OUTBOUND_HTTP_TLS13", FALSE, "Core WS2_32 exports missing");
        return;
    }

    MY_WSADATA wsa;
    RtlZeroMemory(&wsa, sizeof(wsa));
    if (pWSAStartup(0x0202, &wsa) != 0) {
        record_result("T10_DNS_GETADDRINFOW", FALSE, "WSAStartup(2.2) failed");
        record_result("T11_HOST_TCP_OVERLAPPED", FALSE, "WSAStartup(2.2) failed");
        record_result("T12_OUTBOUND_HTTP_TLS13", FALSE, "WSAStartup(2.2) failed");
        return;
    }

    /* --- T10: GetAddrInfoW("example.com") --- */
    if (!pGetAddrInfoW || !pFreeAddrInfoW) {
        record_result("T10_DNS_GETADDRINFOW", FALSE, "GetAddrInfoW/FreeAddrInfoW missing");
    } else {
        MY_ADDRINFOW hints;
        MY_ADDRINFOW *res = NULL;
        RtlZeroMemory(&hints, sizeof(hints));
        hints.ai_family = MY_AF_INET;
        hints.ai_socktype = MY_SOCK_STREAM;
        int rc = pGetAddrInfoW(L"example.com", L"443", &hints, &res);
        if (rc == 0 && res && res->ai_addr && res->ai_addr->sin_addr != 0) {
            g_example_ip = res->ai_addr->sin_addr;
            DbgPrint("[PHASE1] T10 example.com -> %lu.%lu.%lu.%lu\n",
                     g_example_ip & 0xFF, (g_example_ip >> 8) & 0xFF,
                     (g_example_ip >> 16) & 0xFF, (g_example_ip >> 24) & 0xFF);
            pFreeAddrInfoW(res);
            record_result("T10_DNS_GETADDRINFOW", TRUE, "GetAddrInfoW(\"example.com\") resolved IPv4");
        } else {
            if (res) pFreeAddrInfoW(res);
            DbgPrint("[PHASE1] T10 GetAddrInfoW failed rc=%d\n", rc);
            record_result("T10_DNS_GETADDRINFOW", FALSE, "GetAddrInfoW(\"example.com\") failed");
        }
    }

    /* --- T11: Host 10.0.2.2:<host_port> WSAEventSelect (/ping) + Overlapped WSASend/WSARecv (/bulk) --- */
    {
        BOOL ok11a = FALSE;
        BOOL ok11b = FALSE;
        MY_SOCKADDR_IN host_addr;
        RtlZeroMemory(&host_addr, sizeof(host_addr));
        host_addr.sin_family = MY_AF_INET;
        host_addr.sin_port = my_htons(host_port);
        host_addr.sin_addr = make_ipv4(10, 0, 2, 2);

        /* T11a: Non-blocking WSAEventSelect -> GET /ping */
        if (pCreateEv && pCloseEv && pEvtSel && pWaitEv && pEnumEv) {
            MY_SOCKET s = pWSASocketW(MY_AF_INET, MY_SOCK_STREAM, MY_IPPROTO_TCP, NULL, 0, MY_WSA_FLAG_OVERLAPPED);
            HANDLE ev = pCreateEv();
            if (s != MY_INVALID_SOCKET && ev) {
                pEvtSel(s, ev, MY_FD_CONNECT | MY_FD_READ | MY_FD_CLOSE);
                int crc = pConnect(s, &host_addr, sizeof(host_addr));
                int err = (crc == MY_SOCKET_ERROR && pWSAGetLastError) ? pWSAGetLastError() : 0;
                if (crc == 0 || err == MY_WSAEWOULDBLOCK) {
                    BOOL connected = (crc == 0);
                    if (!connected) {
                        DWORD w = pWaitEv(1, &ev, FALSE, 5000, FALSE);
                        if (w == 0) {
                            MY_WSANETWORKEVENTS ne;
                            RtlZeroMemory(&ne, sizeof(ne));
                            pEnumEv(s, ev, &ne);
                            if ((ne.lNetworkEvents & MY_FD_CONNECT) && ne.iErrorCode[4] == 0) {
                                connected = TRUE;
                            }
                        }
                    }
                    if (connected) {
                        const char req[] = "GET /ping HTTP/1.1\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n";
                        pSend(s, req, (int)(sizeof(req) - 1), 0);
                        char resp[512];
                        SIZE_T total = 0;
                        for (int tries = 0; tries < 20 && total < sizeof(resp) - 1; tries++) {
                            int n = pRecv(s, resp + total, (int)(sizeof(resp) - 1 - total), 0);
                            if (n > 0) {
                                total += (SIZE_T)n;
                                if (my_strstr(resp, total, "PONG")) {
                                    ok11a = TRUE;
                                    break;
                                }
                            } else if (n == 0) {
                                break;
                            } else {
                                pWaitEv(1, &ev, FALSE, 500, FALSE);
                                MY_WSANETWORKEVENTS ne;
                                pEnumEv(s, ev, &ne);
                            }
                        }
                        if (!ok11a && my_strstr(resp, total, "PONG")) ok11a = TRUE;
                    }
                }
            }
            if (ev) pCloseEv(ev);
            if (s != MY_INVALID_SOCKET) pClose(s);
        }

        /* T11b: Overlapped WSASend + WSARecv -> GET /bulk?size=65536 + CRC32 verification */
        if (pWSASend && pWSARecv && pGetOv) {
            MY_SOCKET s = pWSASocketW(MY_AF_INET, MY_SOCK_STREAM, MY_IPPROTO_TCP, NULL, 0, MY_WSA_FLAG_OVERLAPPED);
            if (s != MY_INVALID_SOCKET) {
                if (pConnect(s, &host_addr, sizeof(host_addr)) == 0) {
                    const char req[] = "GET /bulk?size=65536 HTTP/1.1\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n";
                    MY_WSABUF sbuf;
                    sbuf.len = (ULONG)(sizeof(req) - 1);
                    sbuf._pad = 0;
                    sbuf.buf = (char *)req;

                    WIN64_OVERLAPPED ov;
                    RtlZeroMemory(&ov, sizeof(ov));
                    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                    DWORD sent = 0;
                    int src = pWSASend(s, &sbuf, 1, &sent, 0, &ov, NULL);
                    if (src == MY_SOCKET_ERROR && pWSAGetLastError && pWSAGetLastError() == MY_WSA_IO_PENDING) {
                        WaitForSingleObject(ov.hEvent, 5000);
                        pGetOv(s, &ov, &sent, TRUE, &sent);
                    }

                    /* Allocate 96 KB buffer for HTTP headers + 64 KB binary body */
                    BYTE *big = (BYTE *)VirtualAlloc(NULL, 96 * 1024, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (big) {
                        SIZE_T got_total = 0;
                        while (got_total < 96 * 1024) {
                            ResetEvent(ov.hEvent);
                            MY_WSABUF rbuf;
                            rbuf.len = (ULONG)(96 * 1024 - got_total);
                            rbuf._pad = 0;
                            rbuf.buf = (char *)(big + got_total);
                            DWORD got = 0, flags = 0;
                            int rrc = pWSARecv(s, &rbuf, 1, &got, &flags, &ov, NULL);
                            if (rrc == MY_SOCKET_ERROR) {
                                int e = pWSAGetLastError ? pWSAGetLastError() : 0;
                                if (e == MY_WSA_IO_PENDING) {
                                    if (WaitForSingleObject(ov.hEvent, 10000) != WAIT_OBJECT_0) break;
                                    if (!pGetOv(s, &ov, &got, TRUE, &flags)) break;
                                } else {
                                    break;
                                }
                            }
                            if (got == 0) break;
                            got_total += got;
                        }
                        const char *sep = my_strstr((const char *)big, got_total, "\r\n\r\n");
                        const char *crc_hdr = my_strstr((const char *)big, got_total, "X-CRC32:");
                        if (sep && crc_hdr) {
                            SIZE_T body_off = (SIZE_T)((const BYTE *)sep - big) + 4;
                            SIZE_T body_len = got_total - body_off;
                            ULONG expect_crc = parse_hex32(crc_hdr + 8);
                            ULONG actual_crc = calc_crc32(big + body_off, body_len);
                            DbgPrint("[PHASE1] T11b bulk body=%u(65536) crc=0x%08lx(expect 0x%08lx)\n",
                                     (ULONG)body_len, actual_crc, expect_crc);
                            if (body_len == 65536 && actual_crc == expect_crc) {
                                ok11b = TRUE;
                            }
                        }
                        VirtualFree(big, 0, MEM_RELEASE);
                    }
                    if (ov.hEvent) CloseHandle(ov.hEvent);
                }
                pClose(s);
            }
        }
        DbgPrint("[PHASE1] T11 host_port=%u WSAEventSelect=%d OverlappedBulk=%d\n",
                 (ULONG)host_port, (int)ok11a, (int)ok11b);
        record_result("T11_HOST_TCP_OVERLAPPED", ok11a && ok11b,
                      (ok11a && ok11b) ? "WSAEventSelect /ping + overlapped 64KB CRC32 OK" : "Host TCP/overlapped failed");
    }

    /* --- T12: Outbound example.com:80 HTTP + example.com:443 TLS 1.3 ServerHello --- */
    {
        BOOL ok_http = FALSE;
        BOOL ok_tls  = FALSE;
        if (g_example_ip != 0) {
            /* 12a: HTTP GET example.com:80 */
            MY_SOCKET s80 = pWSASocketW(MY_AF_INET, MY_SOCK_STREAM, MY_IPPROTO_TCP, NULL, 0, 0);
            if (s80 != MY_INVALID_SOCKET) {
                MY_SOCKADDR_IN a80;
                RtlZeroMemory(&a80, sizeof(a80));
                a80.sin_family = MY_AF_INET;
                a80.sin_port = my_htons(80);
                a80.sin_addr = g_example_ip;
                if (pConnect(s80, &a80, sizeof(a80)) == 0) {
                    const char req[] = "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: NT35-ARM64\r\nConnection: close\r\n\r\n";
                    pSend(s80, req, (int)(sizeof(req) - 1), 0);
                    char resp[4096];
                    SIZE_T tot = 0;
                    while (tot < sizeof(resp) - 1) {
                        int n = pRecv(s80, resp + tot, (int)(sizeof(resp) - 1 - tot), 0);
                        if (n <= 0) break;
                        tot += (SIZE_T)n;
                    }
                    if (my_strstr(resp, tot, "HTTP/1.") &&
                        (my_strstr(resp, tot, "Example Domain") || my_strstr(resp, tot, "200") || my_strstr(resp, tot, "301"))) {
                        ok_http = TRUE;
                    }
                }
                pClose(s80);
            }

            /* 12b: Outbound TLS 1.3 ClientHello -> ServerHello on example.com:443 */
            MY_SOCKET s443 = pWSASocketW(MY_AF_INET, MY_SOCK_STREAM, MY_IPPROTO_TCP, NULL, 0, 0);
            if (s443 != MY_INVALID_SOCKET) {
                MY_SOCKADDR_IN a443;
                RtlZeroMemory(&a443, sizeof(a443));
                a443.sin_family = MY_AF_INET;
                a443.sin_port = my_htons(443);
                a443.sin_addr = g_example_ip;
                if (pConnect(s443, &a443, sizeof(a443)) == 0) {
                    /* Minimal RFC 8446 TLS 1.3 ClientHello with SNI=example.com & X25519 key_share */
                    BYTE ch[256];
                    int p = 0;
                    /* Record header placeholder (5B) + Handshake header placeholder (4B) */
                    p = 9;
                    ch[p++] = 0x03; ch[p++] = 0x03; /* legacy_version TLS 1.2 */
                    for (int i = 0; i < 32; i++) ch[p++] = (BYTE)(0x41 + i); /* random */
                    ch[p++] = 32; /* legacy_session_id len */
                    for (int i = 0; i < 32; i++) ch[p++] = (BYTE)(0xA0 + i);
                    /* cipher suites: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256 */
                    ch[p++] = 0x00; ch[p++] = 0x06;
                    ch[p++] = 0x13; ch[p++] = 0x01;
                    ch[p++] = 0x13; ch[p++] = 0x02;
                    ch[p++] = 0x13; ch[p++] = 0x03;
                    /* legacy_compression_methods */
                    ch[p++] = 0x01; ch[p++] = 0x00;
                    int ext_len_pos = p;
                    p += 2;
                    /* Ext 1: server_name (0x0000) "example.com" (11 chars) */
                    ch[p++] = 0x00; ch[p++] = 0x00;
                    ch[p++] = 0x00; ch[p++] = 16; /* ext data len */
                    ch[p++] = 0x00; ch[p++] = 14; /* list len */
                    ch[p++] = 0x00;               /* host_name */
                    ch[p++] = 0x00; ch[p++] = 11; /* name len */
                    const char sni[] = "example.com";
                    for (int i = 0; i < 11; i++) ch[p++] = (BYTE)sni[i];
                    /* Ext 2: supported_groups (0x000A): x25519 (0x001D), secp256r1 (0x0017) */
                    ch[p++] = 0x00; ch[p++] = 0x0A;
                    ch[p++] = 0x00; ch[p++] = 0x06;
                    ch[p++] = 0x00; ch[p++] = 0x04;
                    ch[p++] = 0x00; ch[p++] = 0x1D;
                    ch[p++] = 0x00; ch[p++] = 0x17;
                    /* Ext 3: signature_algorithms (0x000D) */
                    ch[p++] = 0x00; ch[p++] = 0x0D;
                    ch[p++] = 0x00; ch[p++] = 0x08;
                    ch[p++] = 0x00; ch[p++] = 0x06;
                    ch[p++] = 0x04; ch[p++] = 0x03; /* ecdsa_secp256r1_sha256 */
                    ch[p++] = 0x08; ch[p++] = 0x04; /* rsa_pss_rsae_sha256 */
                    ch[p++] = 0x04; ch[p++] = 0x01; /* rsa_pkcs1_sha256 */
                    /* Ext 4: supported_versions (0x002B): TLS 1.3 (0x0304) */
                    ch[p++] = 0x00; ch[p++] = 0x2B;
                    ch[p++] = 0x00; ch[p++] = 0x03;
                    ch[p++] = 0x02; ch[p++] = 0x03; ch[p++] = 0x04;
                    /* Ext 5: key_share (0x0033): X25519 basepoint */
                    ch[p++] = 0x00; ch[p++] = 0x33;
                    ch[p++] = 0x00; ch[p++] = 38;
                    ch[p++] = 0x00; ch[p++] = 36;
                    ch[p++] = 0x00; ch[p++] = 0x1D;
                    ch[p++] = 0x00; ch[p++] = 32;
                    ch[p++] = 0x09;
                    for (int i = 1; i < 32; i++) ch[p++] = 0x00;

                    int ext_len = p - (ext_len_pos + 2);
                    ch[ext_len_pos]     = (BYTE)((ext_len >> 8) & 0xFF);
                    ch[ext_len_pos + 1] = (BYTE)(ext_len & 0xFF);

                    int hs_len = p - 9;
                    ch[5] = 0x01; /* ClientHello */
                    ch[6] = (BYTE)((hs_len >> 16) & 0xFF);
                    ch[7] = (BYTE)((hs_len >> 8) & 0xFF);
                    ch[8] = (BYTE)(hs_len & 0xFF);

                    int rec_len = p - 5;
                    ch[0] = 0x16; /* Handshake */
                    ch[1] = 0x03; ch[2] = 0x01;
                    ch[3] = (BYTE)((rec_len >> 8) & 0xFF);
                    ch[4] = (BYTE)(rec_len & 0xFF);

                    pSend(s443, (const char *)ch, p, 0);
                    BYTE srv[256];
                    RtlZeroMemory(srv, sizeof(srv));
                    int got = pRecv(s443, (char *)srv, sizeof(srv), 0);
                    DbgPrint("[PHASE1] T12b TLS443 got=%d hdr=%02x %02x %02x hs=%02x\n",
                             got, srv[0], srv[1], srv[2], srv[5]);
                    if (got >= 10 && srv[0] == 0x16 && srv[5] == 0x02) {
                        ok_tls = TRUE;
                    }
                }
                pClose(s443);
            }
        }
        DbgPrint("[PHASE1] T12 HTTP80=%d TLS443=%d\n", (int)ok_http, (int)ok_tls);
        record_result("T12_OUTBOUND_HTTP_TLS13", ok_http && ok_tls,
                      (ok_http && ok_tls) ? "example.com:80 HTTP + :443 TLS 1.3 ServerHello OK" : "Outbound HTTP/TLS failed");
    }

    if (pWSACleanup) pWSACleanup();
}

/* ============================================================================
 * Clean Shutdown & WinMain
 * ============================================================================ */

static void do_clean_poweroff(void)
{
    BOOLEAN was_enabled = FALSE;
    RtlAdjustPrivilege(SE_SHUTDOWN_PRIVILEGE, TRUE, FALSE, &was_enabled);
    NtShutdownSystem(ShutdownPowerOff);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmd, int nShow)
{
    (void)hInst; (void)hPrev; (void)lpCmd; (void)nShow;

    DbgPrint("\n====================================================================\n");
    DbgPrint("[PHASE1] Windows NT 3.5 ARM64 Phase 1 Gate Smoke Suite Starting\n");
    DbgPrint("====================================================================\n");

    unsigned short host_port = read_host_port_cfg();
    DbgPrint("[PHASE1] HostTestServer target: 10.0.2.2:%u\n", (ULONG)host_port);

    test_t01_abi_sizes();
    test_t02_teb_x18_tls();
    test_t03_seh_veh();
    test_t04_vmm();
    test_t05_jit_icache();
    test_t06_iocp_64bit();
    test_t07_named_pipe();
    test_t08_csprng();
    test_t09_dhcp_iphlpapi();
    test_t10_t11_t12_winsock(host_port);

    int total = g_passed + g_failed;
    DbgPrint("====================================================================\n");
    DbgPrint("[PHASE1] SUMMARY: %d/%d PASSED (%d FAILED)\n", g_passed, total, g_failed);
    DbgPrint("====================================================================\n");

    Sleep(300);
    do_clean_poweroff();
    return (g_failed == 0) ? 0 : 1;
}
