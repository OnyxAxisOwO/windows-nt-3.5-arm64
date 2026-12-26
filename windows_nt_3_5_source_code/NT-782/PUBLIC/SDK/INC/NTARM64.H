/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 Port for Windows NT 3.5 (Build 782)

Module Name:

    ntarm64.h

Abstract:

    User-mode visible ARM64 (AArch64) specific structures and constants.

--*/

#ifndef _NTARM64_
#define _NTARM64_

#if defined(_ARM64_)

//
// Define system time structure (matches x86/MIPS/PPC 3-word torn-read-safe layout).
//

typedef struct _KSYSTEM_TIME {
    ULONG LowPart;
    LONG High1Time;
    LONG High2Time;
} KSYSTEM_TIME, *PKSYSTEM_TIME;

#ifdef _CFRONT
#define VOLATILE
#else
#define VOLATILE volatile
#endif

//
// Define ARM64 specific kernel debugger information.
//

#define DBGKD_MAXSTREAM 16

typedef struct _DBGKD_CONTROL_REPORT {
    ULONG InstructionCount;
    UCHAR InstructionStream[DBGKD_MAXSTREAM];
} DBGKD_CONTROL_REPORT, *PDBGKD_CONTROL_REPORT;

typedef ULONG DBGKD_CONTROL_SET, *PDBGKD_CONTROL_SET;

//
// Define breakpoint codes.
//

#define USER_BREAKPOINT 0
#define KERNEL_BREAKPOINT 1

#define DEBUG_PRINT_BREAKPOINT 20
#define DEBUG_PROMPT_BREAKPOINT 21
#define DEBUG_STOP_BREAKPOINT 22
#define DEBUG_LOAD_SYMBOLS_BREAKPOINT 23
#define DEBUG_UNLOAD_SYMBOLS_BREAKPOINT 24
#define BREAKIN_BREAKPOINT 25

//
// Define size of kernel mode stack (32KB for 64-bit ARM64 call frames).
//

#define KERNEL_STACK_SIZE 0x8000

//
// Define address of data shared between user and kernel mode.
//

#define MM_SHARED_USER_DATA_VA      0x7FFE0000

#define USER_SHARED_DATA ((KUSER_SHARED_DATA * const)MM_SHARED_USER_DATA_VA)

//
// Define function to return the current Thread Environment Block (TPIDR_EL0 / x18).
//

struct _TEB *
NtCurrentTeb(
    void
    );

#ifndef _ARM64_CONTEXT_DEFINED
#define _ARM64_CONTEXT_DEFINED

//
// Context flags for ARM64.
//

#define CONTEXT_ARM64               0x00400000L
#define CONTEXT_CONTROL             (CONTEXT_ARM64 | 0x00000001L)
#define CONTEXT_INTEGER             (CONTEXT_ARM64 | 0x00000002L)
#define CONTEXT_FLOATING_POINT      (CONTEXT_ARM64 | 0x00000004L)
#define CONTEXT_DEBUG_REGISTERS     (CONTEXT_ARM64 | 0x00000008L)
#define CONTEXT_FULL                (CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT)

//
// ARM64 128-bit NEON/FP register.
//

typedef union _ARM64_NT_NEON128 {
    struct {
        ULONGLONG Low;
        LONGLONG High;
    } DUMMYSTRUCTNAME;
    double D[2];
    float S[4];
    USHORT H[8];
    UCHAR B[16];
} ARM64_NT_NEON128, *PARM64_NT_NEON128;

//
// ARM64 Context Frame (16-byte aligned).
//

typedef struct _CONTEXT {
    ULONG ContextFlags;
    ULONG Cpsr;
    union {
        struct {
            ULONGLONG X0;
            ULONGLONG X1;
            ULONGLONG X2;
            ULONGLONG X3;
            ULONGLONG X4;
            ULONGLONG X5;
            ULONGLONG X6;
            ULONGLONG X7;
            ULONGLONG X8;
            ULONGLONG X9;
            ULONGLONG X10;
            ULONGLONG X11;
            ULONGLONG X12;
            ULONGLONG X13;
            ULONGLONG X14;
            ULONGLONG X15;
            ULONGLONG X16;
            ULONGLONG X17;
            ULONGLONG X18;
            ULONGLONG X19;
            ULONGLONG X20;
            ULONGLONG X21;
            ULONGLONG X22;
            ULONGLONG X23;
            ULONGLONG X24;
            ULONGLONG X25;
            ULONGLONG X26;
            ULONGLONG X27;
            ULONGLONG X28;
            ULONGLONG Fp;
            ULONGLONG Lr;
        };
        ULONGLONG X[31];
    };
    ULONGLONG Sp;
    ULONGLONG Pc;

    // Floating point / NEON registers
    ARM64_NT_NEON128 V[32];
    ULONG Fpcr;
    ULONG Fpsr;

    // Debug registers
    ULONG Bcr[8];
    ULONGLONG Bvr[8];
    ULONG Wcr[2];
    ULONGLONG Wvr[2];
} CONTEXT, *PCONTEXT;

#endif // _ARM64_CONTEXT_DEFINED

#define CONTEXT_TO_PROGRAM_COUNTER(Context) ((Context)->Pc)

#define CONTEXT_LENGTH  (sizeof(CONTEXT))
#define CONTEXT_ALIGN   (sizeof(ULONG))
#define CONTEXT_ROUND   (CONTEXT_ALIGN - 1)

//
// Nonvolatile context pointer record for ARM64 unwind.
//

typedef struct _KNONVOLATILE_CONTEXT_POINTERS {
    PULONGLONG X19;
    PULONGLONG X20;
    PULONGLONG X21;
    PULONGLONG X22;
    PULONGLONG X23;
    PULONGLONG X24;
    PULONGLONG X25;
    PULONGLONG X26;
    PULONGLONG X27;
    PULONGLONG X28;
    PULONGLONG Fp;
    PULONGLONG Lr;
    PULONGLONG D8;
    PULONGLONG D9;
    PULONGLONG D10;
    PULONGLONG D11;
    PULONGLONG D12;
    PULONGLONG D13;
    PULONGLONG D14;
    PULONGLONG D15;
} KNONVOLATILE_CONTEXT_POINTERS, *PKNONVOLATILE_CONTEXT_POINTERS;

//
// Define address space layout (32-bit NT VA layout inside AArch64 TTBR0_EL1).
//

#define KUSEG_BASE  0x00000000
#define KSEG0_BASE  0x80000000
#define KSEG2_BASE  0xC0000000

//
// ARM64 Runtime Function & SEH definitions.
//

#define UNW_FLAG_NHANDLER   0x0
#define UNW_FLAG_EHANDLER   0x1
#define UNW_FLAG_UHANDLER   0x2
#define UNW_FLAG_CHAININFO  0x4

typedef struct _RUNTIME_FUNCTION {
    ULONG BeginAddress;
    ULONG UnwindData;
} RUNTIME_FUNCTION, *PRUNTIME_FUNCTION;

typedef struct _DISPATCHER_CONTEXT {
    ULONG_PTR ControlPc;
    ULONG_PTR ImageBase;
    PRUNTIME_FUNCTION FunctionEntry;
    ULONG_PTR EstablisherFrame;
    ULONG_PTR TargetPc;
    PCONTEXT ContextRecord;
    PEXCEPTION_ROUTINE LanguageHandler;
    PVOID HandlerData;
    PVOID HistoryTable;
    ULONG ScopeIndex;
    BOOLEAN ControlPcIsUnwound;
    PUCHAR NonVolatileRegisters;
} DISPATCHER_CONTEXT, *PDISPATCHER_CONTEXT;

VOID
RtlCaptureContext (
    OUT PCONTEXT ContextRecord
    );

PRUNTIME_FUNCTION
RtlLookupFunctionEntry (
    IN ULONG_PTR ControlPc,
    OUT PULONG_PTR ImageBase,
    IN OUT PVOID HistoryTable OPTIONAL
    );

PEXCEPTION_ROUTINE
RtlVirtualUnwind (
    IN ULONG HandlerType,
    IN ULONG_PTR ImageBase,
    IN ULONG_PTR ControlPc,
    IN PRUNTIME_FUNCTION FunctionEntry,
    IN OUT PCONTEXT ContextRecord,
    OUT PVOID *HandlerData,
    OUT PULONG_PTR EstablisherFrame,
    IN OUT PKNONVOLATILE_CONTEXT_POINTERS ContextPointers OPTIONAL
    );

struct _EXCEPTION_RECORD;

VOID
RtlUnwindEx (
    IN PVOID TargetFrame OPTIONAL,
    IN PVOID TargetIp OPTIONAL,
    IN struct _EXCEPTION_RECORD *ExceptionRecord OPTIONAL,
    IN PVOID ReturnValue,
    IN PCONTEXT OriginalContext,
    IN PVOID HistoryTable OPTIONAL
    );

VOID
RtlRestoreContext (
    IN PCONTEXT ContextRecord,
    IN struct _EXCEPTION_RECORD *ExceptionRecord OPTIONAL
    );

BOOLEAN
RtlAddFunctionTable (
    IN PRUNTIME_FUNCTION FunctionTable,
    IN ULONG EntryCount,
    IN ULONG_PTR BaseAddress
    );

BOOLEAN
RtlDeleteFunctionTable (
    IN PRUNTIME_FUNCTION FunctionTable
    );

#endif // _ARM64_

#endif // _NTARM64_
