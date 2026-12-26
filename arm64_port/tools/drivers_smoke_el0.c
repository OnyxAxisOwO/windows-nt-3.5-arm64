/*++
Comprehensive EL0 Driver & Win32 Kernel Prerequisite Smoke Test (built into drivers_test/SMSS.EXE).
Tests:
  1. Dynamic BootVol staging + \DosDevices\C: + FileBothDirectoryInformation
  2. Real ARM64 Kernel SEH (ProbeForRead/Write bad user pointers return STATUS_ACCESS_VIOLATION, no BSOD!)
  3. \Device\Video0 + \DosDevices\DISPLAY1 + DeviceMap Registry + Video IOCTLs + EL0 FB mapping & drawing
  4. Multi-process EL0 (NtCreateProcess/NtCreateThread + NtDuplicateObject + Shared Section w/ offset)
  5. Cross-process LPC (440B CSR-sized messages + ClientView/ServerView shared memory)
  6. Quick LPC EventPair (NtCreateEventPair + ThreadEventPair + NtSetLowWaitHighThread / NtSetHighWaitLowThread)
  7. \Device\KeyboardClass0 IOCTLs + Async NtReadFile + Live VirtIO-PCI Keyboard IRQ (QEMU sendkey)
  8. \Device\PointerClass0 IOCTLs + Async NtReadFile + Live VirtIO-PCI Tablet IRQ (QEMU mouse_move/button)
--*/

#define _ARM64_ 1
#define _M_ARM64 1

#include "nt.h"
#include "ntrtl.h"
#include "nturtl.h"
#include "ntddvdeo.h"
#include "ntddkbd.h"
#include "ntddmou.h"

int _fltused = 0;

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
    ULONG pos = 0;
    while (s[pos]) {
        USHORT chunk = 0;
        while (s[pos + chunk] && chunk < 240) {
            wbuf[chunk] = (WCHAR)(unsigned char)s[pos + chunk];
            chunk++;
        }
        wbuf[chunk] = 0;
        UNICODE_STRING us;
        us.Buffer = wbuf;
        us.Length = chunk * sizeof(WCHAR);
        us.MaximumLength = (chunk + 1) * sizeof(WCHAR);
        NtDisplayString(&us);
        pos += chunk;
    }
}

static void u_put_hex(ULONGLONG v, int digits) {
    const char *hx = "0123456789ABCDEF";
    char out[20];
    for (int i = 0; i < digits; i++) out[digits - 1 - i] = hx[(v >> (i * 4)) & 0xF];
    out[digits] = '\0';
    u_puts(out);
}

static void u_put_dec(ULONGLONG v) {
    char tmp[32], out[32];
    int n = 0;
    if (v == 0) { u_puts("0"); return; }
    while (v > 0) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    for (int i = 0; i < n; i++) out[i] = tmp[n - 1 - i];
    out[n] = '\0';
    u_puts(out);
}

/* ============================================================================
 * Quick LPC EventPair Worker Thread
 * ============================================================================ */
static HANDLE gEpHandle = NULL;
static volatile ULONG gEpStage = 0;

static void ep_server_thread(PVOID param) {
    (void)param;
    NTSTATUS st = NtSetInformationThread(NtCurrentThread(), ThreadEventPair, &gEpHandle, sizeof(HANDLE));
    if (NT_SUCCESS(st)) {
        /* Wait for client to signal Low (WaitLow) */
        st = NtWaitLowEventPair(gEpHandle);
        if (NT_SUCCESS(st)) {
            gEpStage = 1;
            /* Signal High and wait for Low again via fast NtSetHighWaitLowThread! */
            st = NtSetHighWaitLowThread();
            if (NT_SUCCESS(st)) {
                gEpStage = 2;
                NtSetHighEventPair(gEpHandle);
            }
        }
    }
    NtTerminateThread(NtCurrentThread(), STATUS_SUCCESS);
}

/* 440-byte CSR_API_MSG-sized LPC message */
typedef struct _TEST_LPC_MSG {
    PORT_MESSAGE h;
    ULONG Magic;
    ULONG Seq;
    ULONG Payload[100];
} TEST_LPC_MSG;

static void do_shutdown(void) {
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
    NtShutdownSystem(ShutdownPowerOff);
}

void NtProcessStartup(PVOID ProcessParameters) {
    (void)ProcessParameters;
    int passed = 0, total = 0;

    u_puts("\n====================================================================\n");
    u_puts("ARM64 NT 3.5 DRIVERS & WIN32 PREREQUISITE SMOKE TEST (EL0)\n");
    u_puts("====================================================================\n");

    /* TEST 1: Dynamic BootVol + \DosDevices\C: + FileBothDirectoryInformation */
    total++;
    {
        WCHAR w1[128], w2[128];
        UNICODE_STRING u1, u2;
        OBJECT_ATTRIBUTES oa;
        IO_STATUS_BLOCK iosb;
        HANDLE hFile = NULL, hDir = NULL;
        BOOLEAN ok = FALSE;

        u_init_us(&u1, w1, "\\DosDevices\\C:\\NT\\SYSTEM32\\CHILD.EXE");
        InitializeObjectAttributes(&oa, &u1, OBJ_CASE_INSENSITIVE, NULL, NULL);
        if (NT_SUCCESS(NtOpenFile(&hFile, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb,
                                  FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT))) {
            UCHAR mz[4] = {0};
            LARGE_INTEGER off; off.QuadPart = 0;
            FILE_STANDARD_INFORMATION fsi;
            if (NT_SUCCESS(NtReadFile(hFile, NULL, NULL, NULL, &iosb, mz, 2, &off, NULL)) &&
                mz[0] == 'M' && mz[1] == 'Z' &&
                NT_SUCCESS(NtQueryInformationFile(hFile, &iosb, &fsi, sizeof(fsi), FileStandardInformation)) &&
                fsi.EndOfFile.LowPart > 512) {
                ok = TRUE;
            }
            NtClose(hFile);
        }

        ULONG dirCount = 0;
        u_init_us(&u2, w2, "\\SystemRoot\\System32");
        InitializeObjectAttributes(&oa, &u2, OBJ_CASE_INSENSITIVE, NULL, NULL);
        if (ok && NT_SUCCESS(NtOpenFile(&hDir, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &iosb,
                                        FILE_SHARE_READ, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT))) {
            UCHAR buf[512];
            BOOLEAN restart = TRUE;
            while (NT_SUCCESS(NtQueryDirectoryFile(hDir, NULL, NULL, NULL, &iosb, buf, sizeof(buf),
                                                   FileBothDirectoryInformation, TRUE, NULL, restart))) {
                restart = FALSE;
                dirCount++;
            }
            NtClose(hDir);
        }
        ok = ok && (dirCount >= 8);
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("1. BootVol dynamic staging + C: symlink + FileBothDir (files=");
        u_put_dec(dirCount); u_puts(")\n");
        if (ok) passed++;
    }

    /* TEST 2: Real ARM64 Kernel SEH (ProbeForRead/Write bad user pointers -> STATUS_ACCESS_VIOLATION, no BSOD!) */
    total++;
    {
        WCHAR w1[64];
        UNICODE_STRING u1;
        OBJECT_ATTRIBUTES oa;
        IO_STATUS_BLOCK iosb;
        HANDLE hFile = NULL;
        BOOLEAN ok = FALSE;
        u_init_us(&u1, w1, "\\SystemRoot\\System32\\CHILD.EXE");
        InitializeObjectAttributes(&oa, &u1, OBJ_CASE_INSENSITIVE, NULL, NULL);
        if (NT_SUCCESS(NtOpenFile(&hFile, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb,
                                  FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT))) {
            LARGE_INTEGER off; off.QuadPart = 0;
            /* Pass unmapped user Buffer 0x00001234 -> kernel ProbeForWrite MUST fault & unwind via SEH! */
            NTSTATUS st1 = NtReadFile(hFile, NULL, NULL, NULL, &iosb, (PVOID)0x00001234ULL, 64, &off, NULL);
            /* Pass kernel address 0x80100000 as output handle to NtCreatePort -> ProbeForWriteHandle raises AV! */
            NTSTATUS st2 = NtCreatePort((PHANDLE)0x80100000ULL, &oa, 64, 128, 4096);
            ok = (st1 == STATUS_ACCESS_VIOLATION) && (st2 == STATUS_ACCESS_VIOLATION);
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("2. ARM64 Kernel SEH ProbeForRead/Write (st1=0x");
            u_put_hex((ULONG)st1, 8); u_puts(" st2=0x"); u_put_hex((ULONG)st2, 8); u_puts(")\n");
            NtClose(hFile);
        } else {
            u_puts("  [FAIL] 2. ARM64 Kernel SEH (open failed)\n");
        }
        if (ok) passed++;
    }

    /* TEST 3: \Device\Video0 + \DosDevices\DISPLAY1 + DeviceMap Registry + EL0 FB Mapping */
    total++;
    {
        BOOLEAN ok = FALSE;
        WCHAR wreg[128], wval[64], wdev[64];
        UNICODE_STRING ureg, uval, udev;
        OBJECT_ATTRIBUTES oa;
        HANDLE hKey = NULL, hVid = NULL;
        IO_STATUS_BLOCK iosb;

        /* Verify DeviceMap\Video registry */
        BOOLEAN regOk = FALSE;
        u_init_us(&ureg, wreg, "\\Registry\\Machine\\Hardware\\DeviceMap\\Video");
        InitializeObjectAttributes(&oa, &ureg, OBJ_CASE_INSENSITIVE, NULL, NULL);
        if (NT_SUCCESS(NtOpenKey(&hKey, KEY_READ, &oa))) {
            UCHAR vbuf[256]; ULONG rlen = 0;
            u_init_us(&uval, wval, "\\Device\\Video0");
            if (NT_SUCCESS(NtQueryValueKey(hKey, &uval, KeyValuePartialInformation, vbuf, sizeof(vbuf), &rlen))) {
                regOk = TRUE;
            }
            NtClose(hKey);
        }

        u_init_us(&udev, wdev, "\\DosDevices\\DISPLAY1");
        InitializeObjectAttributes(&oa, &udev, OBJ_CASE_INSENSITIVE, NULL, NULL);
        if (regOk && NT_SUCCESS(NtCreateFile(&hVid, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb, NULL, 0,
                                             0, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0))) {
            VIDEO_NUM_MODES num;
            VIDEO_MODE_INFORMATION mode;
            VIDEO_MODE setMode;
            VIDEO_MEMORY vmem;
            VIDEO_MEMORY_INFORMATION vmi;
            VIDEO_POINTER_CAPABILITIES pcap;

            u_memset(&num, 0, sizeof(num));
            u_memset(&mode, 0, sizeof(mode));
            u_memset(&vmi, 0, sizeof(vmi));
            setMode.RequestedMode = 0;
            vmem.RequestedVirtualAddress = NULL;

            NTSTATUS s1 = NtDeviceIoControlFile(hVid, NULL, NULL, NULL, &iosb,
                                                IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES, NULL, 0, &num, sizeof(num));
            NTSTATUS s2 = NtDeviceIoControlFile(hVid, NULL, NULL, NULL, &iosb,
                                                IOCTL_VIDEO_QUERY_AVAIL_MODES, NULL, 0, &mode, sizeof(mode));
            NTSTATUS s3 = NtDeviceIoControlFile(hVid, NULL, NULL, NULL, &iosb,
                                                IOCTL_VIDEO_SET_CURRENT_MODE, &setMode, sizeof(setMode), NULL, 0);
            NTSTATUS s4 = NtDeviceIoControlFile(hVid, NULL, NULL, NULL, &iosb,
                                                IOCTL_VIDEO_MAP_VIDEO_MEMORY, &vmem, sizeof(vmem), &vmi, sizeof(vmi));
            NTSTATUS s5 = NtDeviceIoControlFile(hVid, NULL, NULL, NULL, &iosb,
                                                IOCTL_VIDEO_QUERY_POINTER_CAPABILITIES, &setMode, sizeof(setMode), &pcap, sizeof(pcap));

            if (NT_SUCCESS(s1) && num.NumModes == 1 && num.ModeInformationLength == sizeof(VIDEO_MODE_INFORMATION) &&
                NT_SUCCESS(s2) && mode.VisScreenWidth == 1024 && mode.VisScreenHeight == 768 &&
                mode.BitsPerPlane == 32 && mode.ScreenStride == 4096 &&
                NT_SUCCESS(s3) && NT_SUCCESS(s4) && vmi.FrameBufferBase != NULL &&
                vmi.FrameBufferLength == 1024 * 768 * 4 && !NT_SUCCESS(s5)) {
                /* Draw classic NT 3.5 teal desktop + gray window chrome directly from EL0! */
                volatile ULONG *fb = (volatile ULONG *)vmi.FrameBufferBase;
                for (ULONG y = 0; y < 768; y++) {
                    for (ULONG x = 0; x < 1024; x++) {
                        fb[y * 1024 + x] = 0x00008080UL; /* NT 3.5 Teal */
                    }
                }
                /* Draw a test window box (titlebar blue, body light gray) */
                for (ULONG y = 120; y < 440; y++) {
                    for (ULONG x = 200; x < 824; x++) {
                        ULONG col = (y < 148) ? 0x00000080UL : 0x00C0C0C0UL;
                        if (x < 204 || x >= 820 || y < 124 || y >= 436) col = 0x00FFFFFFUL;
                        fb[y * 1024 + x] = col;
                    }
                }
                if (fb[0] == 0x00008080UL && fb[130 * 1024 + 300] == 0x00000080UL && fb[250 * 1024 + 300] == 0x00C0C0C0UL) {
                    ok = TRUE;
                }
                /* Test UNMAP */
                vmem.RequestedVirtualAddress = vmi.FrameBufferBase;
                NtDeviceIoControlFile(hVid, NULL, NULL, NULL, &iosb,
                                      IOCTL_VIDEO_UNMAP_VIDEO_MEMORY, &vmem, sizeof(vmem), NULL, 0);
            }
            NtClose(hVid);
        }
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("3. \\Device\\Video0 (\\DosDevices\\DISPLAY1) IOCTLs + EL0 1024x768 FB draw\n");
        if (ok) passed++;
    }

    /* TEST 4 & 5: Multi-process (NtCreateProcess + NtCreateThread + NtDuplicateObject + Shared Section + Cross-process 440B LPC!) */
    total++;
    {
        BOOLEAN ok = FALSE;
        WCHAR wport[64], wsec[64], wchild[128];
        UNICODE_STRING uport, usec, uchild;
        OBJECT_ATTRIBUTES oa;
        HANDLE hListenPort = NULL, hSharedSec = NULL, hEvt = NULL;
        PVOID sharedBase = NULL;
        ULONG sharedVsz = 0x10000;
        LARGE_INTEGER secSz, secOff;

        /* Create server LPC port \Arm64TestPort */
        u_init_us(&uport, wport, "\\Arm64TestPort");
        InitializeObjectAttributes(&oa, &uport, OBJ_CASE_INSENSITIVE, NULL, NULL);
        NTSTATUS stPort = NtCreatePort(&hListenPort, &oa, 128, 512, 0);

        /* Create named shared section \Arm64TestSharedSec (128KB, SEC_BASED) */
        u_init_us(&usec, wsec, "\\Arm64TestSharedSec");
        InitializeObjectAttributes(&oa, &usec, OBJ_CASE_INSENSITIVE, NULL, NULL);
        secSz.QuadPart = 0x20000;
        NTSTATUS stSec = NtCreateSection(&hSharedSec, SECTION_ALL_ACCESS, &oa, &secSz,
                                         PAGE_READWRITE, SEC_COMMIT | SEC_BASED, NULL);
        secOff.QuadPart = 0x1000;
        if (NT_SUCCESS(stSec)) {
            stSec = NtMapViewOfSection(hSharedSec, NtCurrentProcess(), &sharedBase, 0, 0,
                                       &secOff, &sharedVsz, ViewUnmap, 0, PAGE_READWRITE);
            if (NT_SUCCESS(stSec) && sharedBase) {
                ((volatile ULONG *)sharedBase)[0] = 0xCAFEBABEUL;
                ((volatile ULONG *)sharedBase)[1] = 0;
            }
        }

        NtCreateEvent(&hEvt, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE);

        /* Open CHILD.EXE, create SEC_IMAGE section, NtCreateProcess, NtDuplicateObject, NtCreateThread */
        HANDLE hImgFile = NULL, hImgSec = NULL, hChildProc = NULL, hChildThread = NULL, hDupEvt = NULL;
        IO_STATUS_BLOCK iosb;
        u_init_us(&uchild, wchild, "\\SystemRoot\\System32\\CHILD.EXE");
        InitializeObjectAttributes(&oa, &uchild, OBJ_CASE_INSENSITIVE, NULL, NULL);
        if (NT_SUCCESS(stPort) && NT_SUCCESS(stSec) && hEvt &&
            NT_SUCCESS(NtOpenFile(&hImgFile, FILE_READ_DATA | FILE_EXECUTE | SYNCHRONIZE, &oa, &iosb,
                                  FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT)) &&
            NT_SUCCESS(NtCreateSection(&hImgSec, SECTION_ALL_ACCESS, NULL, NULL, PAGE_EXECUTE, SEC_IMAGE, hImgFile)) &&
            NT_SUCCESS(NtCreateProcess(&hChildProc, PROCESS_ALL_ACCESS, NULL, NtCurrentProcess(), FALSE, hImgSec, NULL, NULL))) {

            SECTION_IMAGE_INFORMATION sii;
            u_memset(&sii, 0, sizeof(sii));
            NtQuerySection(hImgSec, SectionImageInformation, &sii, sizeof(sii), NULL);

            /* Duplicate event handle into child process */
            NTSTATUS stDup = NtDuplicateObject(NtCurrentProcess(), hEvt, hChildProc, &hDupEvt, EVENT_ALL_ACCESS, 0, 0);

            /* Allocate user stack in child process */
            PVOID cStack = NULL;
            ULONG cStackSz = 0x20000;
            NTSTATUS stStk = NtAllocateVirtualMemory(hChildProc, &cStack, 0, &cStackSz, MEM_COMMIT, PAGE_READWRITE);

            if (NT_SUCCESS(stDup) && NT_SUCCESS(stStk) && sii.TransferAddress) {
                CONTEXT ctx;
                INITIAL_TEB iteb;
                CLIENT_ID cid;
                u_memset(&ctx, 0, sizeof(ctx));
                u_memset(&iteb, 0, sizeof(iteb));
                ctx.ContextFlags = CONTEXT_FULL;
                ctx.Pc   = (ULONGLONG)(ULONG_PTR)sii.TransferAddress;
                ctx.Sp   = (ULONGLONG)((ULONG_PTR)cStack + cStackSz - 64);
                ctx.X0   = (ULONGLONG)(ULONG_PTR)hDupEvt;
                ctx.Cpsr = 0;
                iteb.StackBase  = (PVOID)((ULONG_PTR)cStack + cStackSz);
                iteb.StackLimit = cStack;

                if (NT_SUCCESS(NtCreateThread(&hChildThread, THREAD_ALL_ACCESS, NULL, hChildProc, &cid, &ctx, &iteb, FALSE))) {
                    /* Receive LPC_CONNECTION_REQUEST from CHILD.EXE */
                    TEST_LPC_MSG rx;
                    PVOID pctx = NULL;
                    u_memset(&rx, 0, sizeof(rx));
                    NTSTATUS sr = NtReplyWaitReceivePort(hListenPort, &pctx, NULL, &rx.h);
                    if (NT_SUCCESS(sr) && rx.h.u2.s2.Type == LPC_CONNECTION_REQUEST) {
                        ULONG cinfo = *(ULONG *)(&rx.h + 1);
                        *(ULONG *)(&rx.h + 1) = 0x55667788UL;
                        rx.h.u1.s1.DataLength = sizeof(ULONG);

                        HANDLE hCommPort = NULL;
                        REMOTE_PORT_VIEW remClientView;
                        u_memset(&remClientView, 0, sizeof(remClientView));
                        remClientView.Length = sizeof(REMOTE_PORT_VIEW);

                        if (cinfo == 0x11223344UL &&
                            NT_SUCCESS(NtAcceptConnectPort(&hCommPort, (PVOID)0x4242ULL, &rx.h, TRUE, NULL, &remClientView)) &&
                            NT_SUCCESS(NtCompleteConnectPort(hCommPort))) {
                            /* Receive 440B LPC_REQUEST */
                            u_memset(&rx, 0, sizeof(rx));
                            sr = NtReplyWaitReceivePort(hListenPort, &pctx, NULL, &rx.h);
                            if (NT_SUCCESS(sr) && rx.h.u2.s2.Type == LPC_REQUEST &&
                                pctx == (PVOID)0x4242ULL &&
                                rx.Magic == 0x00000782UL && rx.Seq == 7 &&
                                rx.Payload[0] == 0xDEADBEEFUL && rx.Payload[99] == 0xAA64AA64UL &&
                                remClientView.ViewBase != NULL) {
                                volatile ULONG *cview = (volatile ULONG *)remClientView.ViewBase;
                                if (cview[0] == 0xA1B2C3D4UL && cview[1] == 0x5E6F7788UL) {
                                    cview[2] = 0x99887766UL;
                                    rx.Magic = 0x78200001UL;
                                    rx.Payload[99] = 0x12345678UL;
                                    NtReplyPort(hCommPort, &rx.h);

                                    /* Wait for child process exit and check duplicated event + shared section! */
                                    LARGE_INTEGER tout; tout.QuadPart = -30000000LL;
                                    NtWaitForSingleObject(hChildProc, FALSE, &tout);
                                    NTSTATUS evSt = NtWaitForSingleObject(hEvt, FALSE, &tout);
                                    PROCESS_BASIC_INFORMATION pbi;
                                    u_memset(&pbi, 0, sizeof(pbi));
                                    NtQueryInformationProcess(hChildProc, ProcessBasicInformation, &pbi, sizeof(pbi), NULL);
                                    if (evSt == STATUS_SUCCESS &&
                                        pbi.ExitStatus == STATUS_SUCCESS &&
                                        ((volatile ULONG *)sharedBase)[1] == 0x19940782UL) {
                                        ok = TRUE;
                                    }
                                }
                            }
                            NtClose(hCommPort);
                        }
                    }
                    NtClose(hChildThread);
                }
            }
        }
        if (hChildProc) NtClose(hChildProc);
        if (hImgSec) NtClose(hImgSec);
        if (hImgFile) NtClose(hImgFile);
        if (sharedBase) NtUnmapViewOfSection(NtCurrentProcess(), sharedBase);
        if (hSharedSec) NtClose(hSharedSec);
        if (hListenPort) NtClose(hListenPort);
        if (hEvt) NtClose(hEvt);

        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("4. Multi-process + NtDuplicateObject + Shared Section + 440B Cross-Process LPC\n");
        if (ok) passed++;
    }

    /* TEST 5: Quick LPC EventPair (NtSetLowWaitHighThread / NtSetHighWaitLowThread) */
    total++;
    {
        BOOLEAN ok = FALSE;
        gEpStage = 0;
        gEpHandle = NULL;
        if (NT_SUCCESS(NtCreateEventPair(&gEpHandle, EVENT_PAIR_ALL_ACCESS, NULL))) {
            NtSetInformationThread(NtCurrentThread(), ThreadEventPair, &gEpHandle, sizeof(HANDLE));
            PVOID stk = NULL; ULONG stksz = 0x10000;
            if (NT_SUCCESS(NtAllocateVirtualMemory(NtCurrentProcess(), &stk, 0, &stksz, MEM_COMMIT, PAGE_READWRITE))) {
                CONTEXT ctx; INITIAL_TEB iteb; CLIENT_ID cid; HANDLE hThr = NULL;
                u_memset(&ctx, 0, sizeof(ctx)); u_memset(&iteb, 0, sizeof(iteb));
                ctx.ContextFlags = CONTEXT_FULL;
                ctx.Pc = (ULONGLONG)(ULONG_PTR)ep_server_thread;
                ctx.Sp = (ULONGLONG)((ULONG_PTR)stk + stksz - 64);
                iteb.StackBase = (PVOID)((ULONG_PTR)stk + stksz);
                iteb.StackLimit = stk;
                if (NT_SUCCESS(NtCreateThread(&hThr, THREAD_ALL_ACCESS, NULL, NtCurrentProcess(), &cid, &ctx, &iteb, FALSE))) {
                    NTSTATUS s1 = NtSetLowWaitHighThread();
                    NTSTATUS s2 = NtSetLowWaitHighThread();
                    LARGE_INTEGER tout; tout.QuadPart = -20000000LL;
                    NtWaitForSingleObject(hThr, FALSE, &tout);
                    NtClose(hThr);
                    ok = NT_SUCCESS(s1) && NT_SUCCESS(s2) && (gEpStage == 2);
                }
                ULONG z = 0;
                NtFreeVirtualMemory(NtCurrentProcess(), &stk, &z, MEM_RELEASE);
            }
            NtClose(gEpHandle);
        }
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("5. Quick LPC EventPair (NtSetLowWaitHighThread <-> NtSetHighWaitLowThread)\n");
        if (ok) passed++;
    }

    /* TEST 6 & 7: \Device\KeyboardClass0 & \Device\PointerClass0 IOCTLs + Live VirtIO-PCI IRQs! */
    HANDLE hKbd = NULL, hMou = NULL;
    HANDLE hKbdEvt = NULL, hMouEvt = NULL;
    static KEYBOARD_INPUT_DATA kbuf[10];
    static MOUSE_INPUT_DATA mbuf[10];
    static IO_STATUS_BLOCK kIosb, mIosb;
    static LARGE_INTEGER zeroOff;
    zeroOff.QuadPart = 0;

    BOOLEAN kbdIoctlOk = FALSE, mouIoctlOk = FALSE;
    {
        WCHAR wk[64], wm[64];
        UNICODE_STRING uk, um;
        OBJECT_ATTRIBUTES oa;
        IO_STATUS_BLOCK iosb;

        u_init_us(&uk, wk, "\\Device\\KeyboardClass0");
        InitializeObjectAttributes(&oa, &uk, OBJ_CASE_INSENSITIVE, NULL, NULL);
        if (NT_SUCCESS(NtCreateFile(&hKbd, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb, NULL, 0, 0, FILE_OPEN_IF, 0, NULL, 0))) {
            KEYBOARD_UNIT_ID_PARAMETER kuid = { 0 };
            KEYBOARD_ATTRIBUTES kattr;
            KEYBOARD_INDICATOR_PARAMETERS kind;
            u_memset(&kattr, 0, sizeof(kattr));
            u_memset(&kind, 0, sizeof(kind));
            NTSTATUS s1 = NtDeviceIoControlFile(hKbd, NULL, NULL, NULL, &iosb, IOCTL_KEYBOARD_QUERY_ATTRIBUTES,
                                                &kuid, sizeof(kuid), &kattr, sizeof(kattr));
            NTSTATUS s2 = NtDeviceIoControlFile(hKbd, NULL, NULL, NULL, &iosb, IOCTL_KEYBOARD_QUERY_INDICATORS,
                                                &kuid, sizeof(kuid), &kind, sizeof(kind));
            kbdIoctlOk = NT_SUCCESS(s1) && NT_SUCCESS(s2) && kattr.KeyboardIdentifier.Type == 4 && kattr.KeyboardMode == 1;
        }

        u_init_us(&um, wm, "\\Device\\PointerClass0");
        InitializeObjectAttributes(&oa, &um, OBJ_CASE_INSENSITIVE, NULL, NULL);
        if (NT_SUCCESS(NtCreateFile(&hMou, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb, NULL, 0, 0, FILE_OPEN_IF, 0, NULL, 0))) {
            MOUSE_UNIT_ID_PARAMETER muid = { 0 };
            MOUSE_ATTRIBUTES mattr;
            u_memset(&mattr, 0, sizeof(mattr));
            NTSTATUS s1 = NtDeviceIoControlFile(hMou, NULL, NULL, NULL, &iosb, IOCTL_MOUSE_QUERY_ATTRIBUTES,
                                                &muid, sizeof(muid), &mattr, sizeof(mattr));
            mouIoctlOk = NT_SUCCESS(s1) && mattr.NumberOfButtons >= 3;
        }
    }

    /* Post ASYNC NtReadFile on BOTH Keyboard and Mouse, then signal harness to inject live QEMU events! */
    NtCreateEvent(&hKbdEvt, EVENT_ALL_ACCESS, NULL, SynchronizationEvent, FALSE);
    NtCreateEvent(&hMouEvt, EVENT_ALL_ACCESS, NULL, SynchronizationEvent, FALSE);

    NTSTATUS kReadSt = hKbd ? NtReadFile(hKbd, hKbdEvt, NULL, NULL, &kIosb, kbuf, sizeof(kbuf), &zeroOff, NULL) : STATUS_UNSUCCESSFUL;
    NTSTATUS mReadSt = hMou ? NtReadFile(hMou, hMouEvt, NULL, NULL, &mIosb, mbuf, sizeof(mbuf), &zeroOff, NULL) : STATUS_UNSUCCESSFUL;

    /* Signal test_drivers.py to inject live VirtIO keyboard + tablet events via QEMU monitor! */
    u_puts("[READY_FOR_VIRTIO_INPUT] kIoctl="); u_put_dec(kbdIoctlOk);
    u_puts(" mIoctl="); u_put_dec(mouIoctlOk);
    u_puts(" kSt=0x"); u_put_hex((ULONG)kReadSt, 8);
    u_puts(" mSt=0x"); u_put_hex((ULONG)mReadSt, 8); u_puts("\n");

    total++;
    {
        BOOLEAN gotKeyA = FALSE;
        LARGE_INTEGER tout; tout.QuadPart = -50000000LL; /* 5s */
        if (kbdIoctlOk && (kReadSt == STATUS_PENDING || kReadSt == STATUS_SUCCESS)) {
            for (int tries = 0; tries < 6 && !gotKeyA; tries++) {
                if (kReadSt == STATUS_PENDING) {
                    if (NtWaitForSingleObject(hKbdEvt, FALSE, &tout) != STATUS_SUCCESS) break;
                }
                ULONG cnt = kIosb.Information / sizeof(KEYBOARD_INPUT_DATA);
                for (ULONG i = 0; i < cnt; i++) {
                    if (kbuf[i].MakeCode == 0x1E) gotKeyA = TRUE; /* 'a' = PS/2 Set 1 0x1E */
                }
                if (!gotKeyA) {
                    kReadSt = NtReadFile(hKbd, hKbdEvt, NULL, NULL, &kIosb, kbuf, sizeof(kbuf), &zeroOff, NULL);
                }
            }
        }
        u_puts(gotKeyA ? "  [PASS] " : "  [FAIL] ");
        u_puts("6. \\Device\\KeyboardClass0 Async IRP + Live VirtIO-PCI Keyboard IRQ (MakeCode=0x1E)\n");
        if (gotKeyA) passed++;
    }

    total++;
    {
        BOOLEAN gotAbsMove = FALSE, gotBtnDown = FALSE;
        LARGE_INTEGER tout; tout.QuadPart = -50000000LL; /* 5s */
        if (mouIoctlOk && (mReadSt == STATUS_PENDING || mReadSt == STATUS_SUCCESS)) {
            for (int tries = 0; tries < 10 && !(gotAbsMove && gotBtnDown); tries++) {
                if (mReadSt == STATUS_PENDING) {
                    if (NtWaitForSingleObject(hMouEvt, FALSE, &tout) != STATUS_SUCCESS) break;
                }
                ULONG cnt = mIosb.Information / sizeof(MOUSE_INPUT_DATA);
                for (ULONG i = 0; i < cnt; i++) {
                    if ((mbuf[i].Flags & MOUSE_MOVE_ABSOLUTE) && (mbuf[i].LastX > 0 || mbuf[i].LastY > 0)) {
                        gotAbsMove = TRUE;
                    }
                    if (mbuf[i].Buttons & MOUSE_LEFT_BUTTON_DOWN) {
                        gotBtnDown = TRUE;
                    }
                }
                if (!(gotAbsMove && gotBtnDown)) {
                    mReadSt = NtReadFile(hMou, hMouEvt, NULL, NULL, &mIosb, mbuf, sizeof(mbuf), &zeroOff, NULL);
                }
            }
        }
        BOOLEAN ok = gotAbsMove && gotBtnDown;
        u_puts(ok ? "  [PASS] " : "  [FAIL] ");
        u_puts("7. \\Device\\PointerClass0 Async IRP + Live VirtIO-PCI Tablet IRQ (ABS move + LBTN)\n");
        if (ok) passed++;
    }

    if (hKbd) NtClose(hKbd);
    if (hMou) NtClose(hMou);
    if (hKbdEvt) NtClose(hKbdEvt);
    if (hMouEvt) NtClose(hMouEvt);

    u_puts("=== DRIVERS SMOKE SUMMARY: "); u_put_dec(passed); u_puts("/"); u_put_dec(total); u_puts(" PASSED ===\n");
    do_shutdown();
    while (1) {}
}
