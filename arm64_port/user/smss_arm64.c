/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 Native Session Manager & Interactive Console (SMSS.EXE) for Windows NT 3.5 (Build 782)

Module Name:

    smss_arm64.c

Abstract:

    Native NT 3.5 Subsystem executable (IMAGE_SUBSYSTEM_NATIVE) launched by
    NTOSKRNL!Phase1Initialization via RtlCreateUserProcess("\SystemRoot\System32\smss.exe").
    Runs in TRUE UNPRIVILEGED ARM64 EL0 USER MODE and communicates with the
    real NT 3.5 ARM64 kernel strictly through SVC #0 NT system calls!

--*/

#define _ARM64_ 1
#define _M_ARM64 1

#include "nt.h"
#include "ntrtl.h"
#include "nturtl.h"

int _fltused = 0;

/* Minimal user-mode string / formatting helpers (freestanding EL0) */
static size_t u_strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int u_strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}
static int u_strncmp(const char *a, const char *b, size_t n) {
    while (n--) { if (*a != *b || !*a) return (int)(unsigned char)*a - (int)(unsigned char)*b; a++; b++; }
    return 0;
}
static void u_memset(void *d, int c, size_t n) { unsigned char *p = (unsigned char *)d; while (n--) *p++ = (unsigned char)c; }

static void u_init_us(PUNICODE_STRING us, WCHAR *buf, const char *ascii) {
    USHORT i = 0;
    while (ascii[i]) { buf[i] = (WCHAR)(unsigned char)ascii[i]; i++; }
    buf[i] = 0;
    us->Buffer = buf;
    us->Length = i * sizeof(WCHAR);
    us->MaximumLength = (i + 1) * sizeof(WCHAR);
}

static void u_puts(const char *s) {
    WCHAR wbuf[256];
    size_t len = u_strlen(s);
    size_t pos = 0;
    while (pos < len) {
        size_t chunk = (len - pos < 250) ? (len - pos) : 250;
        for (size_t i = 0; i < chunk; i++) wbuf[i] = (WCHAR)(unsigned char)s[pos + i];
        wbuf[chunk] = 0;
        UNICODE_STRING us;
        us.Buffer = wbuf;
        us.Length = (USHORT)(chunk * sizeof(WCHAR));
        us.MaximumLength = (USHORT)((chunk + 1) * sizeof(WCHAR));
        NtDisplayString(&us);
        pos += chunk;
    }
}

static void u_put_us(const WCHAR *w, USHORT byte_len) {
    char buf[256];
    USHORT n = byte_len / sizeof(WCHAR);
    if (n > 250) n = 250;
    for (USHORT i = 0; i < n; i++) buf[i] = (char)(w[i] & 0xFF);
    buf[n] = '\0';
    u_puts(buf);
}

static void u_put_dec(ULONGLONG v) {
    char tmp[32];
    int n = 0;
    if (v == 0) { u_puts("0"); return; }
    while (v > 0) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    char out[32];
    for (int i = 0; i < n; i++) out[i] = tmp[n - 1 - i];
    out[n] = '\0';
    u_puts(out);
}

static void u_put_hex(ULONGLONG v, int digits) {
    const char *hx = "0123456789ABCDEF";
    char out[20];
    for (int i = 0; i < digits; i++) {
        out[digits - 1 - i] = hx[(v >> (i * 4)) & 0xF];
    }
    out[digits] = '\0';
    u_puts(out);
}

/* Console handle (\Device\Arm64Console) */
static HANDLE gConHandle = NULL;

static void open_console(void) {
    WCHAR wpath[64];
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    u_init_us(&us, wpath, "\\Device\\Arm64Console");
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NtOpenFile(&gConHandle, FILE_GENERIC_READ | FILE_GENERIC_WRITE, &oa, &iosb,
               FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_SYNCHRONOUS_IO_NONALERT);
}

static char read_char(void) {
    if (!gConHandle) return 0;
    IO_STATUS_BLOCK iosb;
    UCHAR ch = 0;
    LARGE_INTEGER off;
    off.QuadPart = 0;
    NTSTATUS st = NtReadFile(gConHandle, NULL, NULL, NULL, &iosb, &ch, 1, &off, NULL);
    if (!NT_SUCCESS(st)) return 0;
    return (char)ch;
}

static void read_line(char *buf, int cap) {
    int n = 0;
    while (1) {
        char c = read_char();
        if (c == 0) continue;
        if (c == '\r' || c == '\n') {
            u_puts("\n");
            buf[n] = '\0';
            return;
        }
        if (c == '\b' || c == 0x7F) {
            if (n > 0) {
                n--;
                u_puts("\b \b");
            }
            continue;
        }
        if (c >= 0x20 && c < 0x7F && n + 1 < cap) {
            buf[n++] = c;
            char echo[2] = { c, 0 };
            u_puts(echo);
        }
    }
}

/* ============================================================================
 * Interactive Commands (all using real NT 3.5 SVC #0 system calls!)
 * ============================================================================ */

static void cmd_ver(void) {
    LARGE_INTEGER sysTime;
    NtQuerySystemTime(&sysTime);
    ULONG ticks = USER_SHARED_DATA->TickCountLow;
    ULONGLONG tpidr_el0 = 0;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tpidr_el0));

    PTEB teb = NtCurrentTeb();
    PVOID ntdll_base = (teb && teb->ProcessEnvironmentBlock) ? (PVOID)teb->ProcessEnvironmentBlock->Ldr : NULL;

    u_puts("Microsoft (R) Windows NT (TM) Version 3.5 (Build 782) - ARM64 Port\n");
    u_puts("  Architecture : AArch64 (IMAGE_FILE_MACHINE_ARM64 0xAA64)\n");
    u_puts("  Privilege    : EL0 User Mode (TPIDR_EL0=0x");
    u_put_hex(tpidr_el0, 8);
    u_puts(", NTDLL=0x"); u_put_hex((ULONGLONG)(ULONG_PTR)ntdll_base, 8); u_puts(")\n");
    u_puts("  Kernel Ticks : "); u_put_dec(ticks);
    u_puts(" ("); u_put_dec(ticks / 100); u_puts("."); u_put_dec((ticks % 100) / 10); u_puts("s uptime)\n");
    u_puts("  SystemTime   : 0x"); u_put_hex((ULONGLONG)sysTime.QuadPart, 16); u_puts("\n");
}

static void cmd_mem(void) {
    SYSTEM_BASIC_INFORMATION sbi;
    SYSTEM_PERFORMANCE_INFORMATION spi;
    ULONG retlen = 0;
    u_memset(&sbi, 0, sizeof(sbi));
    u_memset(&spi, 0, sizeof(spi));
    NTSTATUS st1 = NtQuerySystemInformation(SystemBasicInformation, &sbi, sizeof(sbi), &retlen);
    NTSTATUS st2 = NtQuerySystemInformation(SystemPerformanceInformation, &spi, sizeof(spi), &retlen);
    u_puts("Windows NT 3.5 ARM64 Memory & System Information:\n");
    if (NT_SUCCESS(st1)) {
        u_puts("  Page Size       : "); u_put_dec(sbi.PageSize); u_puts(" bytes\n");
        u_puts("  Physical Pages  : "); u_put_dec(sbi.NumberOfPhysicalPages);
        u_puts(" ("); u_put_dec(((ULONGLONG)sbi.NumberOfPhysicalPages * sbi.PageSize) / (1024 * 1024)); u_puts(" MB)\n");
        u_puts("  Processors      : "); u_put_dec(sbi.NumberOfProcessors); u_puts("\n");
        u_puts("  User Space      : 0x"); u_put_hex(sbi.MinimumUserModeAddress, 8);
        u_puts(" - 0x"); u_put_hex(sbi.MaximumUserModeAddress, 8); u_puts("\n");
    }
    if (NT_SUCCESS(st2)) {
        u_puts("  Available Pages : "); u_put_dec(spi.AvailablePages);
        u_puts(" ("); u_put_dec(((ULONGLONG)spi.AvailablePages * 4096ULL) / (1024 * 1024)); u_puts(" MB free)\n");
        u_puts("  Committed Pages : "); u_put_dec(spi.CommittedPages); u_puts("\n");
        u_puts("  System Calls    : "); u_put_dec(spi.SystemCalls); u_puts("\n");
        u_puts("  Context Switches: "); u_put_dec(spi.ContextSwitches); u_puts("\n");
    }
}

static void cmd_obj(const char *path) {
    if (!path || !*path) path = "\\";
    WCHAR wpath[128];
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    HANDLE hDir = NULL;
    u_init_us(&us, wpath, path);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS st = NtOpenDirectoryObject(&hDir, DIRECTORY_QUERY, &oa);
    if (!NT_SUCCESS(st)) {
        u_puts("NtOpenDirectoryObject(\""); u_puts(path); u_puts("\") failed: 0x");
        u_put_hex((ULONG)st, 8); u_puts("\n");
        return;
    }

    u_puts("Object Manager Directory ["); u_puts(path); u_puts("]:\n");
    UCHAR buf[1024];
    ULONG ctx = 0, retlen = 0;
    BOOLEAN restart = TRUE;
    while (1) {
        st = NtQueryDirectoryObject(hDir, buf, sizeof(buf), TRUE, restart, &ctx, &retlen);
        restart = FALSE;
        if (!NT_SUCCESS(st)) break;
        POBJECT_DIRECTORY_INFORMATION info = (POBJECT_DIRECTORY_INFORMATION)buf;
        u_puts("  ["); u_put_us(info->TypeName.Buffer, info->TypeName.Length); u_puts("] ");
        u_put_us(info->Name.Buffer, info->Name.Length);
        u_puts("\n");
    }
    NtClose(hDir);
}

static void cmd_reg(const char *path) {
    if (!path || !*path) path = "\\Registry\\Machine\\System";
    WCHAR wpath[192];
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    u_init_us(&us, wpath, path);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS st = NtOpenKey(&hKey, KEY_READ, &oa);
    if (!NT_SUCCESS(st)) {
        u_puts("NtOpenKey(\""); u_puts(path); u_puts("\") failed: 0x");
        u_put_hex((ULONG)st, 8); u_puts("\n");
        return;
    }

    u_puts("Registry Key ["); u_puts(path); u_puts("]:\n");
    UCHAR buf[512];
    ULONG retlen = 0;
    for (ULONG idx = 0; ; idx++) {
        st = NtEnumerateKey(hKey, idx, KeyBasicInformation, buf, sizeof(buf), &retlen);
        if (!NT_SUCCESS(st)) break;
        PKEY_BASIC_INFORMATION kbi = (PKEY_BASIC_INFORMATION)buf;
        u_puts("  <SUBKEY> "); u_put_us(kbi->Name, (USHORT)kbi->NameLength); u_puts("\n");
    }
    for (ULONG idx = 0; ; idx++) {
        st = NtEnumerateValueKey(hKey, idx, KeyValueFullInformation, buf, sizeof(buf), &retlen);
        if (!NT_SUCCESS(st)) break;
        PKEY_VALUE_FULL_INFORMATION kv = (PKEY_VALUE_FULL_INFORMATION)buf;
        u_puts("  "); u_put_us(kv->Name, (USHORT)kv->NameLength); u_puts(" = ");
        if (kv->Type == REG_DWORD && kv->DataLength >= 4) {
            ULONG dv = *(ULONG *)(buf + kv->DataOffset);
            u_puts("REG_DWORD 0x"); u_put_hex(dv, 8);
        } else if (kv->Type == REG_SZ || kv->Type == REG_MULTI_SZ) {
            u_puts("\""); u_put_us((WCHAR *)(buf + kv->DataOffset), (USHORT)kv->DataLength); u_puts("\"");
        } else {
            u_puts("(type "); u_put_dec(kv->Type); u_puts(", "); u_put_dec(kv->DataLength); u_puts(" bytes)");
        }
        u_puts("\n");
    }
    NtClose(hKey);
}

static void cmd_ls(void) {
    WCHAR wpath[128];
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE hDir = NULL;
    u_init_us(&us, wpath, "\\SystemRoot\\System32");
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS st = NtOpenFile(&hDir, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &iosb,
                             FILE_SHARE_READ, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(st)) {
        u_puts("NtOpenFile(\\SystemRoot\\System32) failed: 0x"); u_put_hex((ULONG)st, 8); u_puts("\n");
        return;
    }
    u_puts("Directory of \\SystemRoot\\System32:\n");
    UCHAR buf[512];
    BOOLEAN restart = TRUE;
    while (1) {
        st = NtQueryDirectoryFile(hDir, NULL, NULL, NULL, &iosb, buf, sizeof(buf),
                                  FileDirectoryInformation, TRUE, NULL, restart);
        restart = FALSE;
        if (!NT_SUCCESS(st)) break;
        PFILE_DIRECTORY_INFORMATION fdi = (PFILE_DIRECTORY_INFORMATION)buf;
        u_puts("  "); u_put_dec((ULONGLONG)fdi->EndOfFile.QuadPart); u_puts(" bytes\t");
        u_put_us(fdi->FileName, (USHORT)fdi->FileNameLength);
        u_puts("\n");
    }
    NtClose(hDir);
}

static void cmd_ps(void) {
    PVOID buf = NULL;
    ULONG sz = 65536;
    if (!NT_SUCCESS(NtAllocateVirtualMemory(NtCurrentProcess(), &buf, 0, &sz, MEM_COMMIT, PAGE_READWRITE))) {
        u_puts("Failed to allocate buffer\n");
        return;
    }
    ULONG retlen = 0;
    NTSTATUS st = NtQuerySystemInformation(SystemProcessInformation, buf, sz, &retlen);
    if (NT_SUCCESS(st)) {
        u_puts("PID\tThreads\tProcess Name\n");
        PSYSTEM_PROCESS_INFORMATION spi = (PSYSTEM_PROCESS_INFORMATION)buf;
        while (1) {
            u_put_dec((ULONGLONG)(ULONG_PTR)spi->UniqueProcessId);
            u_puts("\t");
            u_put_dec(spi->NumberOfThreads);
            u_puts("\t");
            if (spi->ImageName.Buffer && spi->ImageName.Length) {
                u_put_us(spi->ImageName.Buffer, spi->ImageName.Length);
            } else {
                u_puts((spi->UniqueProcessId == 0) ? "Idle" : "System");
            }
            u_puts("\n");
            if (spi->NextEntryOffset == 0) break;
            spi = (PSYSTEM_PROCESS_INFORMATION)((PUCHAR)spi + spi->NextEntryOffset);
        }
    } else {
        u_puts("NtQuerySystemInformation(SystemProcessInformation) failed: 0x");
        u_put_hex((ULONG)st, 8); u_puts("\n");
    }
    NtFreeVirtualMemory(NtCurrentProcess(), &buf, &sz, MEM_RELEASE);
}

/* ============================================================================
 * Deep End-to-End EL0 Self-Test Suite (verifies real NT 3.5 ARM64 functionality!)
 * ============================================================================ */

static volatile ULONG gWorkerRan = 0;
static HANDLE gWorkerDoneEvent = NULL;

static void worker_thread_entry(PVOID param) {
    gWorkerRan = (ULONG)(ULONG_PTR)param + 100;
    if (gWorkerDoneEvent) {
        NtSetEvent(gWorkerDoneEvent, NULL);
    }
    NtTerminateThread(NtCurrentThread(), STATUS_SUCCESS);
}

static volatile ULONG gApcResult = 0;
static void timer_apc_callback(PVOID TimerContext, ULONG TimerLowValue, LONG TimerHighValue) {
    (void)TimerLowValue;
    (void)TimerHighValue;
    gApcResult = (ULONG)(ULONG_PTR)TimerContext + 0x782;
}

static volatile ULONG gSimdHammerStop = 0;
static void simd_hammer_thread(PVOID param) {
    (void)param;
    /* Continuously overwrite all volatile & callee-saved NEON registers while main thread runs */
    while (!gSimdHammerStop) {
        __asm__ volatile(
            "movi v0.16b, #0xEE\n\t"
            "movi v1.16b, #0xDD\n\t"
            "movi v2.16b, #0xCC\n\t"
            "movi v3.16b, #0xBB\n\t"
            "movi v4.16b, #0xAA\n\t"
            "movi v5.16b, #0x99\n\t"
            "movi v6.16b, #0x88\n\t"
            "movi v7.16b, #0x77\n\t"
            "movi v16.16b, #0x66\n\t"
            "movi v17.16b, #0x55\n\t"
            "movi v18.16b, #0x44\n\t"
            "movi v19.16b, #0x33\n\t"
            ::: "v0","v1","v2","v3","v4","v5","v6","v7","v16","v17","v18","v19"
        );
    }
    NtTerminateThread(NtCurrentThread(), STATUS_SUCCESS);
}

static BOOLEAN verify_simd_across_irqs(void) {
    volatile ULONG *tick_ptr = (volatile ULONG *)&USER_SHARED_DATA->TickCountLow;
    ULONG t_start = *tick_ptr;
    ULONGLONG mismatch = 0;
    /* Load distinct 64-bit lanes into v0..v3 & v16..v19 and hold them across >=15 live 100Hz timer IRQs
     * while simd_hammer_thread preemptively runs on the same CPU clobbering all NEON registers! */
    __asm__ volatile(
        "movz x9,  #0x1111\n\tmovk x9,  #0x2222, lsl #16\n\tmovk x9,  #0x3333, lsl #32\n\tmovk x9,  #0x4444, lsl #48\n\t"
        "movz x10, #0x5555\n\tmovk x10, #0x6666, lsl #16\n\tmovk x10, #0x7777, lsl #32\n\tmovk x10, #0x8888, lsl #48\n\t"
        "movz x11, #0x9999\n\tmovk x11, #0xAAAA, lsl #16\n\tmovk x11, #0xBBBB, lsl #32\n\tmovk x11, #0xCCCC, lsl #48\n\t"
        "movz x12, #0x1994\n\tmovk x12, #0x0921, lsl #16\n\tmovk x12, #0xAA64, lsl #32\n\tmovk x12, #0x0782, lsl #48\n\t"
        "dup v0.2d, x9\n\t"
        "dup v1.2d, x10\n\t"
        "dup v2.2d, x11\n\t"
        "dup v3.2d, x12\n\t"
        "dup v16.2d, x9\n\t"
        "dup v17.2d, x10\n\t"
        "dup v18.2d, x11\n\t"
        "dup v19.2d, x12\n\t"
        "1:\n\t"
        "ldr w13, [%1]\n\t"
        "sub w13, w13, %w2\n\t"
        "cmp w13, #15\n\t"
        "b.lo 1b\n\t"
        "mov x13, #0\n\t"
        "umov x14, v0.d[0]\n\teor x14, x14, x9\n\torr x13, x13, x14\n\t"
        "umov x14, v0.d[1]\n\teor x14, x14, x9\n\torr x13, x13, x14\n\t"
        "umov x14, v1.d[0]\n\teor x14, x14, x10\n\torr x13, x13, x14\n\t"
        "umov x14, v2.d[1]\n\teor x14, x14, x11\n\torr x13, x13, x14\n\t"
        "umov x14, v3.d[0]\n\teor x14, x14, x12\n\torr x13, x13, x14\n\t"
        "umov x14, v16.d[1]\n\teor x14, x14, x9\n\torr x13, x13, x14\n\t"
        "umov x14, v17.d[0]\n\teor x14, x14, x10\n\torr x13, x13, x14\n\t"
        "umov x14, v18.d[1]\n\teor x14, x14, x11\n\torr x13, x13, x14\n\t"
        "umov x14, v19.d[0]\n\teor x14, x14, x12\n\torr x13, x13, x14\n\t"
        "mov %0, x13\n\t"
        : "=r"(mismatch)
        : "r"(tick_ptr), "r"(t_start)
        : "x9","x10","x11","x12","x13","x14",
          "v0","v1","v2","v3","v16","v17","v18","v19","cc","memory"
    );
    return (BOOLEAN)(mismatch == 0);
}

static void faulting_worker_entry(PVOID param) {
    (void)param;
    /* Intentionally dereference unmapped user VA 0x0000DEAD:
     * Kernel MUST terminate ONLY this thread cleanly (no BSOD!) */
    volatile ULONG *bad = (volatile ULONG *)(ULONG_PTR)0x0000DEADULL;
    (void)(*bad);
    NtTerminateThread(NtCurrentThread(), STATUS_SUCCESS);
}

static NTSTATUS probe_kernel_memory_from_el0(void) {
    /* Register fault recovery PC in TEB->ArbitraryUserPointer (offset 0x28 on 64-bit)
     * and attempt an illegal read of EL1 kernel address 0x80100000 from EL0! */
    ULONG_PTR teb = 0;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(teb));
    if (!teb) return STATUS_UNSUCCESSFUL;

    NTSTATUS result = STATUS_SUCCESS;
    __asm__ volatile(
        "adr x9, 1f\n\t"
        "str x9, [%1, #0x28]\n\t"
        "mov x10, #0x80100000\n\t"
        "ldr w0, [x10]\n\t"         /* MUST FAULT in ARM64 hardware (AP=00 EL1-only)! */
        "mov x0, #0\n\t"
        "str xzr, [%1, #0x28]\n\t"
        "1:\n\t"
        "mov %w0, w0\n\t"
        : "=r"(result)
        : "r"(teb)
        : "x0", "x9", "x10", "memory"
    );
    return result;
}

static void cmd_test(void) {
    int passed = 0, total = 0;
    u_puts("\n=== Windows NT 3.5 ARM64 Deep Verification Suite (EL0) ===\n");

    /* Test 1: Virtual Memory Allocation, Read/Write, MEM_RELEASE (RegionSize=0) Free */
    total++;
    {
        PVOID base = NULL;
        ULONG sz = 16384;
        NTSTATUS st = NtAllocateVirtualMemory(NtCurrentProcess(), &base, 0, &sz, MEM_COMMIT, PAGE_READWRITE);
        BOOLEAN ok = FALSE;
        if (NT_SUCCESS(st) && base && sz >= 16384) {
            volatile ULONG *p = (volatile ULONG *)base;
            p[0] = 0x19940921;
            p[4095] = 0xAA640782;
            ok = (p[0] == 0x19940921 && p[4095] == 0xAA640782);
            ULONG free_sz = 0; /* Real NT MEM_RELEASE contract: RegionSize == 0 frees full allocation */
            NTSTATUS fst = NtFreeVirtualMemory(NtCurrentProcess(), &base, &free_sz, MEM_RELEASE);
            ok = ok && NT_SUCCESS(fst) && (free_sz == 16384);
        }
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("1. NtAllocateVirtualMemory / RW / NtFreeVirtualMemory (MEM_RELEASE)\n");
        if (ok) passed++;
    }

    /* Test 2: Hardware EL0 -> EL1 Protection Enforcement */
    total++;
    {
        NTSTATUS st = probe_kernel_memory_from_el0();
        BOOLEAN ok = (st == STATUS_ACCESS_VIOLATION);
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("2. ARM64 Hardware EL0->EL1 Kernel Memory Isolation (status=0x");
        u_put_hex((ULONG)st, 8); u_puts(")\n");
        if (ok) passed++;
    }

    /* Test 3: Kernel Dispatcher Objects (Event + Mutant + Semaphore) */
    total++;
    {
        HANDLE hEvt = NULL, hMut = NULL, hSem = NULL;
        BOOLEAN ok = FALSE;
        if (NT_SUCCESS(NtCreateEvent(&hEvt, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE)) &&
            NT_SUCCESS(NtSetEvent(hEvt, NULL)) &&
            NtWaitForSingleObject(hEvt, FALSE, NULL) == STATUS_SUCCESS &&
            NT_SUCCESS(NtCreateMutant(&hMut, MUTANT_ALL_ACCESS, NULL, TRUE)) &&
            NT_SUCCESS(NtReleaseMutant(hMut, NULL)) &&
            NT_SUCCESS(NtCreateSemaphore(&hSem, SEMAPHORE_ALL_ACCESS, NULL, 1, 2)) &&
            NtWaitForSingleObject(hSem, FALSE, NULL) == STATUS_SUCCESS &&
            NT_SUCCESS(NtReleaseSemaphore(hSem, 1, NULL))) {
            ok = TRUE;
        }
        if (hEvt) NtClose(hEvt);
        if (hMut) NtClose(hMut);
        if (hSem) NtClose(hSem);
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("3. NT Dispatcher Objects (Event / Mutant / Semaphore / Wait)\n");
        if (ok) passed++;
    }

    /* Test 4: Real ARM64 Generic Timer + NtDelayExecution */
    total++;
    {
        ULONG t0 = USER_SHARED_DATA->TickCountLow;
        LARGE_INTEGER delay;
        delay.QuadPart = -1500000LL; /* 150ms = ~15 ticks at 100Hz */
        NTSTATUS st = NtDelayExecution(FALSE, &delay);
        ULONG t1 = USER_SHARED_DATA->TickCountLow;
        BOOLEAN ok = NT_SUCCESS(st) && (t1 > t0);
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("4. ARM64 100Hz Timer & NtDelayExecution (ticks ");
        u_put_dec(t0); u_puts(" -> "); u_put_dec(t1); u_puts(")\n");
        if (ok) passed++;
    }

    /* Test 5: Real NT Object Manager (\ and \SystemRoot symlink) */
    total++;
    {
        WCHAR w1[32], w2[32];
        UNICODE_STRING u1, u2;
        OBJECT_ATTRIBUTES oa;
        HANDLE hDir = NULL, hLink = NULL;
        u_init_us(&u1, w1, "\\");
        InitializeObjectAttributes(&oa, &u1, OBJ_CASE_INSENSITIVE, NULL, NULL);
        BOOLEAN ok1 = NT_SUCCESS(NtOpenDirectoryObject(&hDir, DIRECTORY_QUERY, &oa));
        if (hDir) NtClose(hDir);

        u_init_us(&u2, w2, "\\SystemRoot");
        InitializeObjectAttributes(&oa, &u2, OBJ_CASE_INSENSITIVE, NULL, NULL);
        BOOLEAN ok2 = NT_SUCCESS(NtOpenSymbolicLinkObject(&hLink, SYMBOLIC_LINK_QUERY, &oa));
        if (hLink) NtClose(hLink);

        BOOLEAN ok = ok1 && ok2;
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("5. NT Object Manager (\\ directory & \\SystemRoot symbolic link)\n");
        if (ok) passed++;
    }

    /* Test 6: Real NT Configuration Manager (Registry SYSTEM Hive) */
    total++;
    {
        WCHAR wpath[128], wval[32];
        UNICODE_STRING us, uv;
        OBJECT_ATTRIBUTES oa;
        HANDLE hKey = NULL;
        u_init_us(&us, wpath, "\\Registry\\Machine\\System\\Select");
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
        BOOLEAN ok = FALSE;
        if (NT_SUCCESS(NtOpenKey(&hKey, KEY_READ, &oa))) {
            UCHAR vbuf[128];
            ULONG rlen = 0;
            u_init_us(&uv, wval, "Current");
            if (NT_SUCCESS(NtQueryValueKey(hKey, &uv, KeyValuePartialInformation, vbuf, sizeof(vbuf), &rlen))) {
                PKEY_VALUE_PARTIAL_INFORMATION kv = (PKEY_VALUE_PARTIAL_INFORMATION)vbuf;
                if (kv->Type == REG_DWORD && kv->DataLength == 4 && *(ULONG *)kv->Data == 1) {
                    ok = TRUE;
                }
            }
            NtClose(hKey);
        }
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("6. NT Configuration Manager (Registry SYSTEM\\Select\\Current == 1)\n");
        if (ok) passed++;
    }

    /* Test 7: Real NT I/O Manager File Open + PE Header Read (\SystemRoot\System32\ntoskrnl.exe) */
    total++;
    {
        WCHAR wpath[128];
        UNICODE_STRING us;
        OBJECT_ATTRIBUTES oa;
        IO_STATUS_BLOCK iosb;
        HANDLE hFile = NULL;
        u_init_us(&us, wpath, "\\SystemRoot\\System32\\ntoskrnl.exe");
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
        BOOLEAN ok = FALSE;
        if (NT_SUCCESS(NtOpenFile(&hFile, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb,
                                  FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT))) {
            UCHAR hdr[64];
            LARGE_INTEGER off;
            off.QuadPart = 0;
            if (NT_SUCCESS(NtReadFile(hFile, NULL, NULL, NULL, &iosb, hdr, sizeof(hdr), &off, NULL))) {
                ok = (hdr[0] == 'M' && hdr[1] == 'Z' && iosb.Information == 64);
            }
            NtClose(hFile);
        }
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("7. NT I/O Manager (Open & Read MZ header of \\SystemRoot\\System32\\ntoskrnl.exe)\n");
        if (ok) passed++;
    }

    /* Test 8: Real Preemptive ARM64 EL0 Multithreading (NtCreateThread + Event Sync + Safe Thread Join) */
    total++;
    {
        gWorkerRan = 0;
        gWorkerDoneEvent = NULL;
        BOOLEAN ok = FALSE;
        if (NT_SUCCESS(NtCreateEvent(&gWorkerDoneEvent, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE))) {
            PVOID stack_base = NULL;
            ULONG stack_sz = 0x10000;
            if (NT_SUCCESS(NtAllocateVirtualMemory(NtCurrentProcess(), &stack_base, 0, &stack_sz, MEM_COMMIT, PAGE_READWRITE))) {
                CONTEXT ctx;
                INITIAL_TEB iteb;
                CLIENT_ID cid;
                HANDLE hThread = NULL;
                u_memset(&ctx, 0, sizeof(ctx));
                ctx.ContextFlags = CONTEXT_FULL;
                ctx.Pc = (ULONGLONG)(ULONG_PTR)worker_thread_entry;
                ctx.Sp = (ULONGLONG)((ULONG_PTR)stack_base + stack_sz - 64);
                ctx.X0 = 42;
                ctx.Cpsr = 0;
                u_memset(&iteb, 0, sizeof(iteb));
                iteb.StackBase  = (PVOID)((ULONG_PTR)stack_base + stack_sz);
                iteb.StackLimit = stack_base;
                if (NT_SUCCESS(NtCreateThread(&hThread, THREAD_ALL_ACCESS, NULL, NtCurrentProcess(),
                                              &cid, &ctx, &iteb, FALSE))) {
                    LARGE_INTEGER tout;
                    tout.QuadPart = -20000000LL; /* 2 seconds */
                    /* Wait for BOTH event AND thread termination before freeing worker stack! */
                    if (NtWaitForSingleObject(gWorkerDoneEvent, FALSE, &tout) == STATUS_SUCCESS &&
                        NtWaitForSingleObject(hThread, FALSE, &tout) == STATUS_SUCCESS &&
                        gWorkerRan == 142) {
                        ok = TRUE;
                    }
                    NtClose(hThread);
                }
                ULONG free_sz = 0;
                NtFreeVirtualMemory(NtCurrentProcess(), &stack_base, &free_sz, MEM_RELEASE);
            }
            NtClose(gWorkerDoneEvent);
            gWorkerDoneEvent = NULL;
        }
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("8. Preemptive ARM64 EL0 Multithreading (NtCreateThread + Join + TEB Reclaim)\n");
        if (ok) passed++;
    }

    /* Test 9: Real NT 3.5 Timer User-Mode APC (NtSetTimer -> ExpTimerDpc -> KiInitializeUserApc -> NTDLL -> NtContinue) */
    total++;
    {
        gApcResult = 0;
        HANDLE hTimer = NULL;
        BOOLEAN ok = FALSE;
        if (NT_SUCCESS(NtCreateTimer(&hTimer, TIMER_ALL_ACCESS, NULL))) {
            LARGE_INTEGER due, wait_max;
            due.QuadPart = -500000LL;      /* 50ms */
            wait_max.QuadPart = -10000000LL; /* 1s max alertable wait */
            if (NT_SUCCESS(NtSetTimer(hTimer, &due, timer_apc_callback, (PVOID)0x350, NULL))) {
                NTSTATUS dst = NtDelayExecution(TRUE, &wait_max);
                ok = (dst == STATUS_USER_APC) && (gApcResult == (0x350 + 0x782));
            }
            NtClose(hTimer);
        }
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("9. NT 3.5 Timer User-Mode APC & NtContinue (NtSetTimer -> NTDLL!KiUserApcDispatcher)\n");
        if (ok) passed++;
    }

    /* Test 10: ARM64 Full NEON/SIMD Preservation Across Preemptive 100Hz Timer IRQs */
    total++;
    {
        gSimdHammerStop = 0;
        BOOLEAN ok = FALSE;
        PVOID stack_base = NULL;
        ULONG stack_sz = 0x10000;
        if (NT_SUCCESS(NtAllocateVirtualMemory(NtCurrentProcess(), &stack_base, 0, &stack_sz, MEM_COMMIT, PAGE_READWRITE))) {
            CONTEXT ctx;
            INITIAL_TEB iteb;
            CLIENT_ID cid;
            HANDLE hHammer = NULL;
            u_memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_FULL;
            ctx.Pc = (ULONGLONG)(ULONG_PTR)simd_hammer_thread;
            ctx.Sp = (ULONGLONG)((ULONG_PTR)stack_base + stack_sz - 64);
            ctx.Cpsr = 0;
            u_memset(&iteb, 0, sizeof(iteb));
            iteb.StackBase  = (PVOID)((ULONG_PTR)stack_base + stack_sz);
            iteb.StackLimit = stack_base;
            if (NT_SUCCESS(NtCreateThread(&hHammer, THREAD_ALL_ACCESS, NULL, NtCurrentProcess(),
                                          &cid, &ctx, &iteb, FALSE))) {
                ok = verify_simd_across_irqs();
                gSimdHammerStop = 1;
                LARGE_INTEGER tout;
                tout.QuadPart = -20000000LL;
                NtWaitForSingleObject(hHammer, FALSE, &tout);
                NtClose(hHammer);
            }
            ULONG free_sz = 0;
            NtFreeVirtualMemory(NtCurrentProcess(), &stack_base, &free_sz, MEM_RELEASE);
        }
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("10. ARM64 NEON/SIMD Register Preservation Across Preemptive Timer IRQs\n");
        if (ok) passed++;
    }

    /* Test 11: Syscall Hardening (Kernel-VA Rejection, Bad User Pointer, EL0 Fault Containment) */
    total++;
    {
        /* (a) Reject kernel VA in NtAllocateVirtualMemory & NtFreeVirtualMemory */
        PVOID kva = (PVOID)(ULONG_PTR)0x80100000ULL;
        ULONG ksz = 4096;
        NTSTATUS st_alloc_k = NtAllocateVirtualMemory(NtCurrentProcess(), &kva, 0, &ksz, MEM_COMMIT, PAGE_READWRITE);
        NTSTATUS st_free_k  = NtFreeVirtualMemory(NtCurrentProcess(), &kva, &ksz, MEM_RELEASE);
        /* (b) Reject unmapped output pointer safely without crashing EL1 */
        NTSTATUS st_bad_ptr = NtAllocateVirtualMemory(NtCurrentProcess(), (PVOID *)0x00001000ULL, 0, &ksz, MEM_COMMIT, PAGE_READWRITE);
        /* (c) Unhandled EL0 fault in worker thread terminates ONLY that thread (no BSOD!) */
        BOOLEAN fault_contained = FALSE;
        PVOID stack_base = NULL;
        ULONG stack_sz = 0x10000;
        if (NT_SUCCESS(NtAllocateVirtualMemory(NtCurrentProcess(), &stack_base, 0, &stack_sz, MEM_COMMIT, PAGE_READWRITE))) {
            CONTEXT ctx;
            INITIAL_TEB iteb;
            CLIENT_ID cid;
            HANDLE hFault = NULL;
            u_memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_FULL;
            ctx.Pc = (ULONGLONG)(ULONG_PTR)faulting_worker_entry;
            ctx.Sp = (ULONGLONG)((ULONG_PTR)stack_base + stack_sz - 64);
            ctx.Cpsr = 0;
            u_memset(&iteb, 0, sizeof(iteb));
            iteb.StackBase  = (PVOID)((ULONG_PTR)stack_base + stack_sz);
            iteb.StackLimit = stack_base;
            if (NT_SUCCESS(NtCreateThread(&hFault, THREAD_ALL_ACCESS, NULL, NtCurrentProcess(),
                                          &cid, &ctx, &iteb, FALSE))) {
                LARGE_INTEGER tout;
                tout.QuadPart = -20000000LL;
                if (NtWaitForSingleObject(hFault, FALSE, &tout) == STATUS_SUCCESS) {
                    fault_contained = TRUE;
                }
                NtClose(hFault);
            }
            ULONG free_sz = 0;
            NtFreeVirtualMemory(NtCurrentProcess(), &stack_base, &free_sz, MEM_RELEASE);
        }
        BOOLEAN ok = (!NT_SUCCESS(st_alloc_k)) && (!NT_SUCCESS(st_free_k)) &&
                     (st_bad_ptr == STATUS_ACCESS_VIOLATION) && fault_contained;
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("11. Syscall Hardening & EL0 Fault Containment (No Kernel BSOD)\n");
        if (ok) passed++;
    }

    u_puts("=== Verification Summary: "); u_put_dec(passed); u_puts("/"); u_put_dec(total); u_puts(" PASSED ===\n\n");
}

static void cmd_help(void) {
    u_puts("Windows NT 3.5 ARM64 Native Session Manager Commands:\n");
    u_puts("  ver        - OS version, ARM64 EL0 status, uptime & system time\n");
    u_puts("  mem        - Live NT Memory Manager & performance counters\n");
    u_puts("  ps         - List running NT processes and threads\n");
    u_puts("  obj [path] - Inspect NT Object Manager namespace (default: \\)\n");
    u_puts("  reg [path] - Inspect NT Registry hive (default: \\Registry\\Machine\\System)\n");
    u_puts("  ls         - List files in \\SystemRoot\\System32\n");
    u_puts("  test       - Run 11-part deep EL0/EL1 kernel verification suite\n");
    u_puts("  reboot     - Reboot via NtShutdownSystem (PSCI SYSTEM_RESET)\n");
    u_puts("  shutdown   - Power off via NtShutdownSystem (PSCI SYSTEM_OFF)\n");
}

static void do_shutdown(SHUTDOWN_ACTION action) {
    HANDLE hToken = NULL;
    if (NT_SUCCESS(NtOpenProcessToken(NtCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid.LowPart = SE_SHUTDOWN_PRIVILEGE;
        tp.Privileges[0].Luid.HighPart = 0;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        NtAdjustPrivilegesToken(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
        NtClose(hToken);
    }
    NTSTATUS st = NtShutdownSystem(action);
    if (!NT_SUCCESS(st)) {
        u_puts("NtShutdownSystem failed: 0x"); u_put_hex((ULONG)st, 8); u_puts("\n");
    }
}

void NtProcessStartup(PVOID ProcessParameters) {
    (void)ProcessParameters;
    u_puts("\n====================================================================\n");
    u_puts("Windows NT 3.5 (Build 782) ARM64 Session Manager Subsystem (SMSS)\n");
    u_puts("Running natively in ARM64 EL0 User Mode via NTOSKRNL SVC #0 ABI\n");
    u_puts("====================================================================\n");

    open_console();

    /* Automatically run verification summary on boot so UTM graphical display proves full bring-up! */
    cmd_ver();
    cmd_test();
    u_puts("Type 'help' for interactive commands.\n");

    char line[128];
    while (1) {
        u_puts("NT35-ARM64> ");
        read_line(line, sizeof(line));
        if (line[0] == '\0') continue;

        if (u_strcmp(line, "help") == 0 || u_strcmp(line, "?") == 0) {
            cmd_help();
        } else if (u_strcmp(line, "ver") == 0) {
            cmd_ver();
        } else if (u_strcmp(line, "mem") == 0) {
            cmd_mem();
        } else if (u_strcmp(line, "ps") == 0) {
            cmd_ps();
        } else if (u_strcmp(line, "ls") == 0) {
            cmd_ls();
        } else if (u_strcmp(line, "test") == 0) {
            cmd_test();
        } else if (u_strcmp(line, "obj") == 0) {
            cmd_obj("\\");
        } else if (u_strncmp(line, "obj ", 4) == 0) {
            cmd_obj(line + 4);
        } else if (u_strcmp(line, "reg") == 0) {
            cmd_reg("\\Registry\\Machine\\System");
        } else if (u_strncmp(line, "reg ", 4) == 0) {
            cmd_reg(line + 4);
        } else if (u_strcmp(line, "reboot") == 0) {
            u_puts("Rebooting Windows NT 3.5 ARM64...\n");
            do_shutdown(ShutdownReboot);
        } else if (u_strcmp(line, "shutdown") == 0 || u_strcmp(line, "halt") == 0) {
            u_puts("Shutting down Windows NT 3.5 ARM64...\n");
            do_shutdown(ShutdownPowerOff);
        } else {
            u_puts("Unknown command: "); u_puts(line); u_puts(" (type 'help')\n");
        }
    }
}
