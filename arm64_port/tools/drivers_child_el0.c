/*++
Child EL0 process (CHILD.EXE) spawned by drivers_smoke_el0.c via real NtCreateProcess + NtCreateThread
to test cross-process LPC (with ClientView/ServerView shared sections), NtDuplicateObject,
isolated SEC_IMAGE .data, and cross-process shared memory sections on ARM64 NT 3.5.
--*/

#define _ARM64_ 1
#define _M_ARM64 1

#include "nt.h"
#include "ntrtl.h"
#include "nturtl.h"

int _fltused = 0;

static void u_init_us(PUNICODE_STRING us, WCHAR *buf, const char *ascii) {
    USHORT i = 0;
    while (ascii[i]) { buf[i] = (WCHAR)(unsigned char)ascii[i]; i++; }
    buf[i] = 0;
    us->Buffer = buf;
    us->Length = i * sizeof(WCHAR);
    us->MaximumLength = (i + 1) * sizeof(WCHAR);
}

static void u_puts(const char *s) {
    WCHAR wbuf[200];
    USHORT i = 0;
    while (s[i] && i < 198) { wbuf[i] = (WCHAR)(unsigned char)s[i]; i++; }
    wbuf[i] = 0;
    UNICODE_STRING us;
    us.Buffer = wbuf;
    us.Length = i * sizeof(WCHAR);
    us.MaximumLength = (i + 1) * sizeof(WCHAR);
    NtDisplayString(&us);
}

/* 440-byte CSR_API_MSG-sized LPC test message */
typedef struct _TEST_LPC_MSG {
    PORT_MESSAGE h;
    ULONG Magic;
    ULONG Seq;
    ULONG Payload[100]; /* 32 + 8 + 400 = 440 bytes */
} TEST_LPC_MSG;

void NtProcessStartup(PVOID Parameter) {
    HANDLE hDupEvent = (HANDLE)Parameter;

    /* 1. Verify duplicated event handle works in child process */
    if (hDupEvent != NULL) {
        NtSetEvent(hDupEvent, NULL);
    }

    /* 2. Open named shared section \BaseNamedObjects_TestSec (or \Arm64TestSec) and write stamp */
    {
        WCHAR wsec[64];
        UNICODE_STRING us;
        OBJECT_ATTRIBUTES oa;
        HANDLE hSec = NULL;
        u_init_us(&us, wsec, "\\Arm64TestSharedSec");
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
        if (NT_SUCCESS(NtOpenSection(&hSec, SECTION_ALL_ACCESS, &oa))) {
            PVOID base = NULL;
            ULONG vsz = 0x10000;
            LARGE_INTEGER off;
            off.QuadPart = 0x1000; /* Test non-zero SectionOffset! */
            if (NT_SUCCESS(NtMapViewOfSection(hSec, NtCurrentProcess(), &base, 0, 0, &off, &vsz, ViewUnmap, 0, PAGE_READWRITE))) {
                volatile ULONG *p = (volatile ULONG *)base;
                if (p[0] == 0xCAFEBABEUL) {
                    p[1] = 0x19940782UL;
                }
                NtUnmapViewOfSection(NtCurrentProcess(), base);
            }
            NtClose(hSec);
        }
    }

    /* 3. Create client LPC shared section and connect to \Arm64TestPort */
    HANDLE hClientSec = NULL;
    LARGE_INTEGER secSz;
    secSz.QuadPart = 0x10000; /* 64KB */
    NTSTATUS st = NtCreateSection(&hClientSec, SECTION_ALL_ACCESS, NULL, &secSz, PAGE_READWRITE, SEC_COMMIT, NULL);
    if (!NT_SUCCESS(st)) {
        u_puts("[CHILD] NtCreateSection failed\n");
        NtTerminateProcess(NtCurrentProcess(), st);
    }

    PORT_VIEW clientView;
    REMOTE_PORT_VIEW serverView;
    SECURITY_QUALITY_OF_SERVICE qos;
    for (ULONG i = 0; i < sizeof(clientView); i++) ((PUCHAR)&clientView)[i] = 0;
    for (ULONG i = 0; i < sizeof(serverView); i++) ((PUCHAR)&serverView)[i] = 0;
    clientView.Length        = sizeof(PORT_VIEW);
    clientView.SectionHandle = hClientSec;
    clientView.SectionOffset = 0;
    clientView.ViewSize      = 0x10000;
    serverView.Length        = sizeof(REMOTE_PORT_VIEW);

    qos.Length              = sizeof(qos);
    qos.ImpersonationLevel  = SecurityImpersonation;
    qos.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING;
    qos.EffectiveOnly       = TRUE;

    WCHAR wport[64];
    UNICODE_STRING portName;
    u_init_us(&portName, wport, "\\Arm64TestPort");

    ULONG connInfo = 0x11223344UL;
    ULONG connLen  = sizeof(connInfo);
    ULONG maxMsg   = 0;
    HANDLE hPort   = NULL;

    st = NtConnectPort(&hPort, &portName, &qos, &clientView, &serverView, &maxMsg, &connInfo, &connLen);
    if (!NT_SUCCESS(st) || connInfo != 0x55667788UL || !clientView.ViewBase || !clientView.ViewRemoteBase) {
        u_puts("[CHILD] NtConnectPort failed\n");
        NtTerminateProcess(NtCurrentProcess(), STATUS_UNSUCCESSFUL);
    }

    /* Write pattern into ClientView shared memory before sending 440B LPC request */
    volatile ULONG *shared = (volatile ULONG *)clientView.ViewBase;
    shared[0] = 0xA1B2C3D4UL;
    shared[1] = 0x5E6F7788UL;

    TEST_LPC_MSG req, rep;
    for (ULONG i = 0; i < sizeof(req); i++) ((PUCHAR)&req)[i] = 0;
    for (ULONG i = 0; i < sizeof(rep); i++) ((PUCHAR)&rep)[i] = 0;
    req.h.u1.s1.DataLength  = sizeof(TEST_LPC_MSG) - sizeof(PORT_MESSAGE);
    req.h.u1.s1.TotalLength = sizeof(TEST_LPC_MSG);
    req.Magic = 0x00000782UL;
    req.Seq   = 7;
    req.Payload[0]  = 0xDEADBEEFUL;
    req.Payload[99] = 0xAA64AA64UL;

    st = NtRequestWaitReplyPort(hPort, &req.h, &rep.h);
    if (NT_SUCCESS(st) && rep.Magic == 0x78200001UL && rep.Payload[99] == 0x12345678UL && shared[2] == 0x99887766UL) {
        NtClose(hPort);
        NtClose(hClientSec);
        NtTerminateProcess(NtCurrentProcess(), STATUS_SUCCESS);
    }

    u_puts("[CHILD] LPC reply verification failed\n");
    NtClose(hPort);
    NtClose(hClientSec);
    NtTerminateProcess(NtCurrentProcess(), STATUS_UNSUCCESSFUL);
}
