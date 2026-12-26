/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 Port for Windows NT 3.5 (Build 782)

Module Name:

    arm64.h

Abstract:

    The ARM64 (AArch64) kernel hardware specific header file.

--*/

#ifndef _ARM64H_
#define _ARM64H_

#if defined(_ARM64_)

#define ALLOC_PRAGMA 1

#ifndef FASTCALL
#define FASTCALL
#endif

//
// Processor identification.
//

#define PROCESSOR_ARM64_GENERIC (0xAA64)

//
// Function decoration depending on whether driver, HAL, or kernel is built.
//

#if defined(_NTDDK_) || defined(_NTIFS_) || defined(_NTHAL_)
#define NTKERNELAPI DECLSPEC_IMPORT
#else
#define NTKERNELAPI
#endif

#if !defined(_NTHAL_)
#define NTHALAPI DECLSPEC_IMPORT
#else
#define NTHALAPI
#endif

#define IMPORT_NAME(name) __imp_##name

//
// Maximum interrupt vector count (GIC supports 0..255+ IRQs).
//

#define MAXIMUM_VECTOR 256

//
// Forward declarations.
//

struct _EXCEPTION_RECORD;
struct _KEXCEPTION_FRAME;
struct _KTRAP_FRAME;
struct _KPRCB;
struct _KTHREAD;
struct _RESTART_BLOCK;

typedef
VOID
(*PKINTERRUPT_ROUTINE)(
    VOID
    );

//
// ARM64 Processor Control Region (KPCR).
// Addressed via TPIDR_EL1 (and mapped at fixed VA 0xFFDFF000).
//

#define PCR_MINOR_VERSION 1
#define PCR_MAJOR_VERSION 1

typedef struct _KPCR {
    ULONG MinorVersion;
    ULONG MajorVersion;

    //
    // Pointer to processor control block and self pointer.
    //

    struct _KPRCB *Prcb;
    struct _KPCR *SelfPcr;

    //
    // Current thread and idle thread pointers (fast path in TPIDR_EL1).
    //

    struct _KTHREAD *CurrentThread;
    struct _KTHREAD *IdleThread;

    //
    // Current IRQL and pending software interrupts mask (bits 1=APC, 2=DPC).
    //

    volatile ULONG CurrentIrql;
    volatile ULONG SoftwareInterruptPending;
    volatile ULONG DpcRoutineActive;
    volatile ULONG InterruptNestedCount;

    //
    // Stacks (KSEG0 virtual addresses).
    //

    ULONG_PTR InitialStack;
    ULONG_PTR PanicStack;
    ULONG_PTR DpcStack;

    //
    // Processor identification.
    //

    CCHAR Number;
    CCHAR Pad0[3];
    KAFFINITY SetMember;

    //
    // Hardware properties.
    //

    ULONG PageSize;
    ULONG FirstLevelDcacheSize;
    ULONG FirstLevelDcacheFillSize;
    ULONG FirstLevelIcacheSize;
    ULONG FirstLevelIcacheFillSize;
    ULONG SecondLevelCacheSize;
    ULONG SecondLevelCacheFillSize;
    ULONG ProcessorType;
    ULONG ProcessorRevision;
    ULONGLONG TimerFrequency;

    //
    // Interrupt Dispatch Table (IDT).
    //

    PKINTERRUPT_ROUTINE InterruptRoutine[MAXIMUM_VECTOR];
    ULONG ReservedVectors;

    //
    // Profiling data.
    //

    PLIST_ENTRY ProfileListHead;
    ULONG ProfileInterval;
    ULONG ProfileCount;

    //
    // HAL reserved storage.
    //

    ULONGLONG HalReserved[64];

    //
    // System service dispatch bounds.
    //

    ULONG_PTR SystemServiceDispatchStart;
    ULONG_PTR SystemServiceDispatchEnd;

    //
    // Saved user TEB pointer for current thread.
    //

    PVOID Teb;

} KPCR, *PKPCR;

//
// ARM64 Hardware Page Table Entry (64-bit AArch64 VMSAv8-64 descriptor).
//

typedef struct _HARDWARE_PTE {
    ULONGLONG Valid : 1;            // [0] Valid descriptor
    ULONGLONG TableOrPage : 1;      // [1] 1 = L3 Page or L1/L2 Table; 0 = Block
    ULONGLONG AttrIndx : 3;         // [4:2] MAIR_EL1 attribute index
    ULONGLONG NonSecure : 1;        // [5] NS
    ULONGLONG ApUser : 1;           // [6] AP[1]: 0=EL1 only, 1=EL0+EL1
    ULONGLONG ApReadOnly : 1;       // [7] AP[2]: 0=RW, 1=RO
    ULONGLONG Shareability : 2;     // [9:8] SH (3=Inner Shareable)
    ULONGLONG AccessFlag : 1;       // [10] AF (must be 1 to avoid access fault)
    ULONGLONG NotGlobal : 1;        // [11] nG
    ULONGLONG PageFrameNumber : 36; // [47:12] 4KB PFN
    ULONGLONG Reserved1 : 4;        // [51:48]
    ULONGLONG Contiguous : 1;       // [52]
    ULONGLONG Pxn : 1;              // [53] Privileged Execute Never
    ULONGLONG Uxn : 1;              // [54] Unprivileged Execute Never
    ULONGLONG Software : 9;         // [63:55] OS software bits (Dirty/COW/etc.)
} HARDWARE_PTE, *PHARDWARE_PTE;

#define INITIALIZE_DIRECTORY_TABLE_BASE(dirbase, pfn) \
    ((PULONG)(dirbase))[0] = (ULONG)(pfn); \
    ((PULONG)(dirbase))[1] = 0;

//
// Processor Control Region access via AArch64 TPIDR_EL1 system register.
//

static __inline PKPCR KeGetPcr(VOID) {
    PKPCR Pcr;
    __asm__ volatile("mrs %0, tpidr_el1" : "=r"(Pcr));
    return Pcr;
}

#define PCR (KeGetPcr())

//
// User/Kernel Shared Data page.
//

#define KI_USER_SHARED_DATA         0xFFDF0000
#define SharedUserData ((KUSER_SHARED_DATA * const)KI_USER_SHARED_DATA)

//
// Interrupt dispatch template length.
//

#define DISPATCH_LENGTH 4

//
// IRQL levels (standard NT 0..31 range).
//

#define PASSIVE_LEVEL       0
#define LOW_LEVEL           0
#define APC_LEVEL           1
#define DISPATCH_LEVEL      2
#define PROFILE_LEVEL       27
#define CLOCK1_LEVEL        28
#define CLOCK2_LEVEL        28
#define CLOCK_LEVEL         28
#define IPI_LEVEL           29
#define POWER_LEVEL         30
#define HIGH_LEVEL          31
#define SYNCH_LEVEL         DISPATCH_LEVEL

#define ILLEGAL_LEVEL       ((1 << 0) | (1 << APC_LEVEL) | (1 << DISPATCH_LEVEL))

//
// ARM64 Exception Frame (callee-saved registers saved on context switch / exception).
// Multiple of 16 bytes.
//

typedef struct _KEXCEPTION_FRAME {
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
    ULONGLONG Fp;       // X29
    ULONGLONG Lr;       // X30
    ULONGLONG D8;
    ULONGLONG D9;
    ULONGLONG D10;
    ULONGLONG D11;
    ULONGLONG D12;
    ULONGLONG D13;
    ULONGLONG D14;
    ULONGLONG D15;
    ULONGLONG SwapReturn;
    ULONGLONG Reserved;
} KEXCEPTION_FRAME, *PKEXCEPTION_FRAME;

//
// ARM64 Trap Frame (saved on synchronous exception, IRQ, SVC #0).
// Exact multiple of 16 bytes (848 bytes = 0x350), preserving full GP + NEON/FP state.
//

typedef struct _KTRAP_FRAME {
    ULONGLONG X[31];        // X0..X30 (offset 0x000..0x0F7)
    ULONGLONG Sp;           // SP_EL0 or interrupted SP_EL1 (offset 0x0F8)
    ULONGLONG Pc;           // ELR_EL1 (offset 0x100)
    ULONGLONG Spsr;         // SPSR_EL1 (offset 0x108)
    ULONGLONG Esr;          // ESR_EL1 (offset 0x110)
    ULONGLONG Far;          // FAR_EL1 (offset 0x118)
    ULONG PreviousMode;     // 0=KernelMode, 1=UserMode (offset 0x120)
    ULONG OldIrql;          // Saved IRQL (offset 0x124)
    ULONGLONG PreviousTrapFrame; // Chained KTRAP_FRAME* (offset 0x128)
    ULONGLONG Reserved1;    // (offset 0x130)
    ULONGLONG Reserved2;    // (offset 0x138)
    ULONGLONG Fpcr;         // FPCR (offset 0x140)
    ULONGLONG Fpsr;         // FPSR (offset 0x148)
    ARM64_NT_NEON128 V[32]; // Q0..Q31 (offset 0x150..0x34F)
} KTRAP_FRAME, *PKTRAP_FRAME;

#define KTRAP_FRAME_LENGTH  (sizeof(KTRAP_FRAME))
#define KTRAP_FRAME_ALIGN   (16)
#define KTRAP_FRAME_ROUND   (KTRAP_FRAME_ALIGN - 1)

//
// Processor State frame.
//

typedef struct _KPROCESSOR_STATE {
    struct _CONTEXT ContextFrame;
} KPROCESSOR_STATE, *PKPROCESSOR_STATE;

//
// Processor Control Block (KPRCB).
//

#define PRCB_MINOR_VERSION      1
#define PRCB_MAJOR_VERSION      2
#define PRCB_BUILD_DEBUG        0x0001
#define PRCB_BUILD_UNIPROCESSOR 0x0002

typedef struct _KPRCB {
    USHORT MinorVersion;
    USHORT MajorVersion;

    struct _KTHREAD *CurrentThread;
    struct _KTHREAD *NextThread;
    struct _KTHREAD *IdleThread;
    CCHAR Number;
    CCHAR Reserved;
    USHORT BuildType;
    KAFFINITY SetMember;
    struct _RESTART_BLOCK *RestartBlock;

    ULONG InterruptCount;
    ULONG DpcTime;
    ULONG InterruptTime;
    ULONG KernelTime;
    ULONG UserTime;
    KDPC QuantumEndDpc;

    PVOID Spare1;
    PVOID Spare2;
    PVOID Spare3;
    volatile ULONG IpiFrozen;
    volatile struct _KPROCESSOR_STATE ProcessorState;
    volatile PVOID RequestPacket[MAXIMUM_PROCESSORS];
    PKIPI_COUNTS IpiCounts;

    //
    // File system runtime variables.
    //

    SINGLE_LIST_ENTRY FsRtlFreeLockList;
    SINGLE_LIST_ENTRY FsRtlFreeWaitingLockList;

    //
    // Cache manager performance counters.
    //

    ULONG CcFastReadNoWait;
    ULONG CcFastReadWait;
    ULONG CcFastReadNotPossible;
    ULONG CcCopyReadNoWait;
    ULONG CcCopyReadWait;
    ULONG CcCopyReadNoWaitMiss;

    //
    // Kernel performance counters.
    //

    ULONG KeAlignmentFixupCount;
    ULONG KeContextSwitches;
    ULONG KeDcacheFlushCount;
    ULONG KeExceptionDispatchCount;
    ULONG KeFirstLevelTbFills;
    ULONG KeFloatingEmulationCount;
    ULONG KeIcacheFlushCount;
    ULONG KeSecondLevelTbFills;
    ULONG KeSystemCalls;

    ULONG ReservedCounter[10];

    volatile PVOID CurrentPacket[3];
    volatile PKIPI_WORKER WorkerRoutine;
    ULONG CachePad1[8];

    volatile ULONG RequestSummary;
    volatile struct _KPRCB *SignalDone;
    ULONG CachePad2[8];

    LIST_ENTRY DpcListHead;
    KSPIN_LOCK DpcLock;
    ULONG DpcCount;
    ULONG QuantumEnd;

    LARGE_INTEGER StartCount;
    BOOLEAN SkipTick;
} KPRCB, *PKPRCB;

//
// Memory-mapped I/O register access helpers for ARM64.
//

static __inline UCHAR READ_REGISTER_UCHAR(volatile UCHAR *Register) {
    UCHAR v = *Register;
    __asm__ volatile("dsb ld" ::: "memory");
    return v;
}

static __inline USHORT READ_REGISTER_USHORT(volatile USHORT *Register) {
    USHORT v = *Register;
    __asm__ volatile("dsb ld" ::: "memory");
    return v;
}

static __inline ULONG READ_REGISTER_ULONG(volatile ULONG *Register) {
    ULONG v = *Register;
    __asm__ volatile("dsb ld" ::: "memory");
    return v;
}

static __inline VOID WRITE_REGISTER_UCHAR(volatile UCHAR *Register, UCHAR Value) {
    __asm__ volatile("dsb st" ::: "memory");
    *Register = Value;
}

static __inline VOID WRITE_REGISTER_USHORT(volatile USHORT *Register, USHORT Value) {
    __asm__ volatile("dsb st" ::: "memory");
    *Register = Value;
}

static __inline VOID WRITE_REGISTER_ULONG(volatile ULONG *Register, ULONG Value) {
    __asm__ volatile("dsb st" ::: "memory");
    *Register = Value;
}

static __inline VOID READ_REGISTER_BUFFER_UCHAR(PUCHAR Register, PUCHAR Buffer, ULONG Count) {
    while (Count--) *Buffer++ = READ_REGISTER_UCHAR((volatile UCHAR *)Register);
}
static __inline VOID READ_REGISTER_BUFFER_USHORT(PUSHORT Register, PUSHORT Buffer, ULONG Count) {
    while (Count--) *Buffer++ = READ_REGISTER_USHORT((volatile USHORT *)Register);
}
static __inline VOID READ_REGISTER_BUFFER_ULONG(PULONG Register, PULONG Buffer, ULONG Count) {
    while (Count--) *Buffer++ = READ_REGISTER_ULONG((volatile ULONG *)Register);
}
static __inline VOID WRITE_REGISTER_BUFFER_UCHAR(PUCHAR Register, PUCHAR Buffer, ULONG Count) {
    while (Count--) WRITE_REGISTER_UCHAR((volatile UCHAR *)Register, *Buffer++);
}
static __inline VOID WRITE_REGISTER_BUFFER_USHORT(PUSHORT Register, PUSHORT Buffer, ULONG Count) {
    while (Count--) WRITE_REGISTER_USHORT((volatile USHORT *)Register, *Buffer++);
}
static __inline VOID WRITE_REGISTER_BUFFER_ULONG(PULONG Register, PULONG Buffer, ULONG Count) {
    while (Count--) WRITE_REGISTER_ULONG((volatile ULONG *)Register, *Buffer++);
}

#define READ_PORT_UCHAR(p)   READ_REGISTER_UCHAR((volatile UCHAR *)(p))
#define READ_PORT_USHORT(p)  READ_REGISTER_USHORT((volatile USHORT *)(p))
#define READ_PORT_ULONG(p)   READ_REGISTER_ULONG((volatile ULONG *)(p))
#define WRITE_PORT_UCHAR(p,v)  WRITE_REGISTER_UCHAR((volatile UCHAR *)(p), (v))
#define WRITE_PORT_USHORT(p,v) WRITE_REGISTER_USHORT((volatile USHORT *)(p), (v))
#define WRITE_PORT_ULONG(p,v)  WRITE_REGISTER_ULONG((volatile ULONG *)(p), (v))
#define READ_PORT_BUFFER_UCHAR(p,b,c)   READ_REGISTER_BUFFER_UCHAR((p),(b),(c))
#define READ_PORT_BUFFER_USHORT(p,b,c)  READ_REGISTER_BUFFER_USHORT((p),(b),(c))
#define READ_PORT_BUFFER_ULONG(p,b,c)   READ_REGISTER_BUFFER_ULONG((p),(b),(c))
#define WRITE_PORT_BUFFER_UCHAR(p,b,c)  WRITE_REGISTER_BUFFER_UCHAR((p),(b),(c))
#define WRITE_PORT_BUFFER_USHORT(p,b,c) WRITE_REGISTER_BUFFER_USHORT((p),(b),(c))
#define WRITE_PORT_BUFFER_ULONG(p,b,c)  WRITE_REGISTER_BUFFER_ULONG((p),(b),(c))

//
// Interlocked result definitions.
//

#define RESULT_ZERO     0
#define RESULT_NEGATIVE 1
#define RESULT_POSITIVE 2

typedef enum _INTERLOCKED_RESULT {
    ResultNegative = RESULT_NEGATIVE,
    ResultZero     = RESULT_ZERO,
    ResultPositive = RESULT_POSITIVE
} INTERLOCKED_RESULT;

NTKERNELAPI
INTERLOCKED_RESULT
ExArm64InterlockedIncrementLong (
    IN PLONG Addend
    );

NTKERNELAPI
INTERLOCKED_RESULT
ExArm64InterlockedDecrementLong (
    IN PLONG Addend
    );

NTKERNELAPI
ULONG
ExArm64InterlockedExchangeUlong (
    IN PULONG Target,
    IN ULONG Value
    );

#define ExInterlockedIncrementLong(Addend, Lock) \
    ExArm64InterlockedIncrementLong(Addend)

#define ExInterlockedDecrementLong(Addend, Lock) \
    ExArm64InterlockedDecrementLong(Addend)

#define ExInterlockedExchangeUlong(Target, Value, Lock) \
    ExArm64InterlockedExchangeUlong(Target, Value)

static __inline LONG InterlockedIncrement(PLONG Addend) {
    return __atomic_add_fetch(Addend, 1, __ATOMIC_SEQ_CST);
}

static __inline LONG InterlockedDecrement(PLONG Addend) {
    return __atomic_sub_fetch(Addend, 1, __ATOMIC_SEQ_CST);
}

static __inline LONG InterlockedExchange(PLONG Target, LONG Value) {
    return __atomic_exchange_n(Target, Value, __ATOMIC_SEQ_CST);
}

//
// Thread/process quantum and profile constants (matches NT 3.5 Alpha/MIPS/x86).
//

#define PROCESS_QUANTUM             2
#define THREAD_QUANTUM              2
#define CLOCK_QUANTUM_DECREMENT     1
#define WAIT_QUANTUM_DECREMENT      1
#define DEFAULT_PROFILE_INTERVAL    3906
#define MINIMUM_PROFILE_INTERVAL    1221
#define DEVICE_LEVEL                3
#define DEVICE_LOW_LEVEL            3
#define DEVICE_HIGH_LEVEL           4
#define PCI_DEVICE_LEVEL            3

//
// ARM64 4KB page constants.
//

#define PAGE_SIZE       ((ULONG)0x1000)
#define PAGE_SHIFT      12L

#define MM_HIGHEST_USER_ADDRESS     ((PVOID)0x7FFEFFFF)
#define MM_USER_PROBE_ADDRESS       0x7FFF0000
#define MM_LOWEST_USER_ADDRESS      ((PVOID)0x00010000)
#define MM_LOWEST_SYSTEM_ADDRESS    ((PVOID)0xC0800000)
#define SYSTEM_BASE                 0xC0800000

//
// Current IRQL, thread, PRCB, processor number.
//

KIRQL
KeGetCurrentIrql(
    VOID
    );

#define KeGetCurrentThread()    (PCR->CurrentThread)
#define KeGetPreviousMode()     (KeGetCurrentThread()->PreviousMode)
#define KeGetDcacheFillSize()   (PCR->FirstLevelDcacheFillSize)
#define KeGetCurrentPrcb()      (PCR->Prcb)
#define KeGetCurrentProcessorNumber() (KeGetCurrentPrcb()->Number)

BOOLEAN
KeIsExecutingDpc (
    VOID
    );

//
// Cache flush routines.
//

VOID KeSweepDcache(IN BOOLEAN AllProcessors);
#define KeSweepCurrentDcache() HalSweepDcache()

VOID KeSweepIcache(IN BOOLEAN AllProcessors);
#define KeSweepCurrentIcache() HalSweepIcache()

VOID KeFlushIcacheRange(IN BOOLEAN AllProcessors, IN PVOID BaseAddress, IN ULONG Length);
VOID KeFlushDcache(IN BOOLEAN AllProcessors, IN PVOID BaseAddress OPTIONAL, IN ULONG Length);
VOID KeFlushIoBuffers(IN PMDL Mdl, IN BOOLEAN ReadOperation, IN BOOLEAN DmaOperation);

//
// Spinlocks (UP optimization matches Alpha/MIPS).
//

#if defined(NT_UP)
#define KiAcquireSpinLock(SpinLock)
#define KiReleaseSpinLock(SpinLock)
#else
VOID KiAcquireSpinLock(IN PKSPIN_LOCK SpinLock);
VOID KiReleaseSpinLock(IN PKSPIN_LOCK SpinLock);
#endif

//
// Query system time / interrupt time / tick count.
//

#define KiQuerySystemTime(CurrentTime) \
    do { \
        (CurrentTime)->HighPart = SharedUserData->SystemTime.High1Time; \
        (CurrentTime)->LowPart  = SharedUserData->SystemTime.LowPart; \
    } while ((CurrentTime)->HighPart != SharedUserData->SystemTime.High2Time)

#define KiQueryInterruptTime(CurrentTime) \
    do { \
        (CurrentTime)->HighPart = SharedUserData->InterruptTime.High1Time; \
        (CurrentTime)->LowPart  = SharedUserData->InterruptTime.LowPart; \
    } while ((CurrentTime)->HighPart != SharedUserData->InterruptTime.High2Time)

#define KiQueryTickCount(CurrentCount) \
    do { \
        (CurrentCount)->HighPart = KeTickCount.High1Time; \
        (CurrentCount)->LowPart  = KeTickCount.LowPart; \
    } while ((CurrentCount)->HighPart != KeTickCount.High2Time)

#define KiQueryLowTickCount() ((ULONG)KeTickCount.LowPart)

#if defined(_NTDDK_) || defined(_NTIFS_)
#define KeQueryTickCount(CurrentCount) KiQueryTickCount(CurrentCount)
#else
VOID KeQueryTickCount(OUT PLARGE_INTEGER CurrentCount);
#endif

//
// Executive spinlock macros.
//

#if defined(NT_UP)
#define ExAcquireSpinLock(Lock, OldIrql) KeRaiseIrql(DISPATCH_LEVEL, (OldIrql))
#define ExReleaseSpinLock(Lock, OldIrql) KeLowerIrql((OldIrql))
#define ExAcquireSpinLockAtDpcLevel(Lock)
#define ExReleaseSpinLockFromDpcLevel(Lock)
#else
#define ExAcquireSpinLock(Lock, OldIrql) KeAcquireSpinLock((Lock), (OldIrql))
#define ExReleaseSpinLock(Lock, OldIrql) KeReleaseSpinLock((Lock), (OldIrql))
#define ExAcquireSpinLockAtDpcLevel(Lock) KeAcquireSpinLockAtDpcLevel(Lock)
#define ExReleaseSpinLockFromDpcLevel(Lock) KeReleaseSpinLockFromDpcLevel(Lock)
#endif

#define ExAcquireFastLock(Lock, OldIrql) ExAcquireSpinLock(Lock, OldIrql)
#define ExReleaseFastLock(Lock, OldIrql) ExReleaseSpinLock(Lock, OldIrql)

//
// Interrupt enable/disable intrinsics for AArch64.
//

static __inline VOID _disable(VOID) {
    __asm__ volatile("msr daifset, #2" ::: "memory");
}

static __inline VOID _enable(VOID) {
    __asm__ volatile("msr daifclr, #2" ::: "memory");
}

static __inline BOOLEAN KiDisableInterrupts(VOID) {
    ULONGLONG daif;
    __asm__ volatile("mrs %0, daif\n\tmsr daifset, #2" : "=r"(daif) :: "memory");
    return (BOOLEAN)((daif & (1ULL << 7)) == 0);
}

static __inline VOID KiRestoreInterrupts(IN BOOLEAN Enable) {
    if (Enable) {
        __asm__ volatile("msr daifclr, #2" ::: "memory");
    } else {
        __asm__ volatile("msr daifset, #2" ::: "memory");
    }
}

extern ULONG KiInterruptTemplate[];

#endif // _ARM64_

#endif // _ARM64H_
