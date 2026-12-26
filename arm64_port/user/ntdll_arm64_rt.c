/*++
ARM64 User-Mode Runtime Support for Real Windows NT 3.5 (Build 782) NTDLL.DLL.
Provides:
- NtCurrentTeb (TPIDR_EL0)
- LdrInitializeThunk / KiUserApcDispatcher / KiUserExceptionDispatcher
- Atomic ARM64 RtlEnterCriticalSection / RtlLeaveCriticalSection
- Memory, 64-bit LargeInteger, Debug, Context, SEH/Unwind routines
- Freestanding CRT string/wcs/mem/ctype/printf/sscanf/math helpers exported by NTDLL
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <ntimage.h>
#include <ntdbg.h>
#include <ctype.h>

int _fltused = 0;

/* External real NT-782 NTDLL functions */
extern VOID LdrpInitialize(IN PCONTEXT Context, IN PVOID SystemArgument1, IN PVOID SystemArgument2);
extern VOID RtlpWaitForCriticalSection(IN PRTL_CRITICAL_SECTION CriticalSection);
extern VOID RtlpUnWaitCriticalSection(IN PRTL_CRITICAL_SECTION CriticalSection);

/* ============================================================================
 * TEB & Kernel -> User Entry Points
 * ============================================================================ */

struct _TEB *NtCurrentTeb(void) {
    struct _TEB *teb;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(teb));
    return teb;
}

VOID LdrInitializeThunk(PVOID NormalContext, PVOID SystemArgument1, PVOID SystemArgument2) {
    LdrpInitialize((PCONTEXT)NormalContext, SystemArgument1, SystemArgument2);
    if (NormalContext) {
        NtContinue((PCONTEXT)NormalContext, FALSE);
    }
    NtTerminateThread(NtCurrentThread(), STATUS_UNSUCCESSFUL);
}

VOID KiUserApcDispatcher(
    PVOID NormalContext,
    PVOID SystemArgument1,
    PVOID SystemArgument2,
    PVOID NormalRoutine,
    PVOID ContextRecord
    )
{
    if (NormalRoutine == (PVOID)LdrInitializeThunk) {
        LdrInitializeThunk(ContextRecord, SystemArgument1, SystemArgument2);
        return;
    }
    if (NormalRoutine) {
        typedef VOID (*PFN_APC)(PVOID, PVOID, PVOID);
        ((PFN_APC)NormalRoutine)(NormalContext, SystemArgument1, SystemArgument2);
    }
    if (ContextRecord) {
        NtContinue((PCONTEXT)ContextRecord, TRUE);
    }
    NtTerminateThread(NtCurrentThread(), STATUS_SUCCESS);
}

/* Forward declaration — full VEH + SEH dispatcher implemented in SEH section below */
static BOOLEAN RtlpDispatchUserException(PEXCEPTION_RECORD ExceptionRecord, PCONTEXT ContextRecord);

VOID KiUserExceptionDispatcher(PEXCEPTION_RECORD ExceptionRecord, PCONTEXT ContextRecord) {
    if (ExceptionRecord && ContextRecord) {
        if (RtlpDispatchUserException(ExceptionRecord, ContextRecord)) {
            NtContinue(ContextRecord, FALSE);
        }
    }
    NtRaiseException(ExceptionRecord, ContextRecord, FALSE);
    NtTerminateThread(NtCurrentThread(), ExceptionRecord ? ExceptionRecord->ExceptionCode : STATUS_ACCESS_VIOLATION);
}

/* ============================================================================
 * Atomic ARM64 Critical Sections
 * ============================================================================ */

NTSTATUS RtlEnterCriticalSection(IN PRTL_CRITICAL_SECTION CriticalSection) {
    PTEB Teb = NtCurrentTeb();
    HANDLE Tid = Teb ? Teb->ClientId.UniqueThread : (HANDLE)1;

    if (__atomic_add_fetch(&CriticalSection->LockCount, 1, __ATOMIC_ACQ_REL) == 0) {
        CriticalSection->OwningThread = Tid;
        CriticalSection->RecursionCount = 1;
        if (Teb) Teb->CountOfOwnedCriticalSections++;
        return STATUS_SUCCESS;
    }
    if (CriticalSection->OwningThread == Tid) {
        CriticalSection->RecursionCount++;
        return STATUS_SUCCESS;
    }
    RtlpWaitForCriticalSection(CriticalSection);
    CriticalSection->OwningThread = Tid;
    CriticalSection->RecursionCount = 1;
    if (Teb) Teb->CountOfOwnedCriticalSections++;
    return STATUS_SUCCESS;
}

NTSTATUS RtlLeaveCriticalSection(IN PRTL_CRITICAL_SECTION CriticalSection) {
    PTEB Teb = NtCurrentTeb();
    if (--CriticalSection->RecursionCount != 0) {
        __atomic_sub_fetch(&CriticalSection->LockCount, 1, __ATOMIC_RELEASE);
        return STATUS_SUCCESS;
    }
    CriticalSection->OwningThread = NULL;
    if (Teb && Teb->CountOfOwnedCriticalSections > 0) {
        Teb->CountOfOwnedCriticalSections--;
    }
    if (__atomic_sub_fetch(&CriticalSection->LockCount, 1, __ATOMIC_ACQ_REL) >= 0) {
        RtlpUnWaitCriticalSection(CriticalSection);
    }
    return STATUS_SUCCESS;
}

/* ============================================================================
 * RTL Memory & 64-bit Large Integer Operations
 * ============================================================================ */

#undef RtlZeroMemory
#undef RtlFillMemory
#undef RtlMoveMemory
#undef RtlCopyMemory

VOID RtlZeroMemory(IN PVOID Destination, IN ULONG Length) {
    UCHAR *d = (UCHAR *)Destination;
    while (Length--) *d++ = 0;
}

VOID RtlFillMemory(IN PVOID Destination, IN ULONG Length, IN UCHAR Fill) {
    UCHAR *d = (UCHAR *)Destination;
    while (Length--) *d++ = Fill;
}

VOID RtlFillMemoryUlong(IN PVOID Destination, IN ULONG Length, IN ULONG Pattern) {
    ULONG *d = (ULONG *)Destination;
    ULONG count = Length >> 2;
    while (count--) *d++ = Pattern;
}

VOID RtlMoveMemory(IN PVOID Destination, IN CONST VOID *Source, IN ULONG Length) {
    UCHAR *d = (UCHAR *)Destination;
    const UCHAR *s = (const UCHAR *)Source;
    if (d == s || Length == 0) return;
    if (d < s || d >= s + Length) {
        while (Length--) *d++ = *s++;
    } else {
        d += Length; s += Length;
        while (Length--) *--d = *--s;
    }
}

VOID RtlCopyMemory(IN PVOID Destination, IN CONST VOID *Source, IN ULONG Length) {
    RtlMoveMemory(Destination, Source, Length);
}

ULONG RtlCompareMemory(IN PVOID Source1, IN PVOID Source2, IN ULONG Length) {
    const UCHAR *a = (const UCHAR *)Source1;
    const UCHAR *b = (const UCHAR *)Source2;
    ULONG i;
    for (i = 0; i < Length; i++) {
        if (a[i] != b[i]) break;
    }
    return i;
}

LARGE_INTEGER RtlLargeIntegerAdd(IN LARGE_INTEGER a, IN LARGE_INTEGER b) {
    LARGE_INTEGER r; r.QuadPart = a.QuadPart + b.QuadPart; return r;
}
LARGE_INTEGER RtlLargeIntegerSubtract(IN LARGE_INTEGER a, IN LARGE_INTEGER b) {
    LARGE_INTEGER r; r.QuadPart = a.QuadPart - b.QuadPart; return r;
}
LARGE_INTEGER RtlLargeIntegerNegate(IN LARGE_INTEGER a) {
    LARGE_INTEGER r; r.QuadPart = -a.QuadPart; return r;
}
LARGE_INTEGER RtlEnlargedIntegerMultiply(IN LONG a, IN LONG b) {
    LARGE_INTEGER r; r.QuadPart = (LONGLONG)a * (LONGLONG)b; return r;
}
LARGE_INTEGER RtlEnlargedUnsignedMultiply(IN ULONG a, IN ULONG b) {
    LARGE_INTEGER r; r.QuadPart = (LONGLONG)((ULONGLONG)a * (ULONGLONG)b); return r;
}
ULONG RtlEnlargedUnsignedDivide(IN ULARGE_INTEGER a, IN ULONG b, IN PULONG rem OPTIONAL) {
    if (rem) *rem = (ULONG)(a.QuadPart % b);
    return (ULONG)(a.QuadPart / b);
}
LARGE_INTEGER RtlExtendedIntegerMultiply(IN LARGE_INTEGER a, IN LONG b) {
    LARGE_INTEGER r; r.QuadPart = a.QuadPart * (LONGLONG)b; return r;
}
LARGE_INTEGER RtlExtendedLargeIntegerDivide(IN LARGE_INTEGER a, IN ULONG b, IN OUT PULONG rem OPTIONAL) {
    LARGE_INTEGER r;
    ULONGLONG u = (ULONGLONG)a.QuadPart;
    if (rem) *rem = (ULONG)(u % b);
    r.QuadPart = (LONGLONG)(u / b);
    return r;
}
LARGE_INTEGER RtlLargeIntegerDivide(IN LARGE_INTEGER a, IN LARGE_INTEGER b, OUT PLARGE_INTEGER rem OPTIONAL) {
    LARGE_INTEGER r;
    ULONGLONG u = (ULONGLONG)a.QuadPart, d = (ULONGLONG)b.QuadPart;
    if (rem) rem->QuadPart = (LONGLONG)(u % d);
    r.QuadPart = (LONGLONG)(u / d);
    return r;
}
LARGE_INTEGER RtlExtendedMagicDivide(IN LARGE_INTEGER a, IN LARGE_INTEGER magic, IN CCHAR shift) {
    LARGE_INTEGER r;
    BOOLEAN neg = FALSE;
    ULONGLONG ua = (ULONGLONG)a.QuadPart;
    if (a.QuadPart < 0) { neg = TRUE; ua = (ULONGLONG)(-a.QuadPart); }
    unsigned __int128 prod = (unsigned __int128)ua * (unsigned __int128)(ULONGLONG)magic.QuadPart;
    ULONGLONG q = ((ULONGLONG)(prod >> 64)) >> shift;
    r.QuadPart = neg ? -(LONGLONG)q : (LONGLONG)q;
    return r;
}
LARGE_INTEGER RtlLargeIntegerShiftLeft(IN LARGE_INTEGER a, IN CCHAR s) {
    LARGE_INTEGER r; r.QuadPart = a.QuadPart << (s & 63); return r;
}
LARGE_INTEGER RtlLargeIntegerShiftRight(IN LARGE_INTEGER a, IN CCHAR s) {
    LARGE_INTEGER r; r.QuadPart = (LONGLONG)((ULONGLONG)a.QuadPart >> (s & 63)); return r;
}
LARGE_INTEGER RtlLargeIntegerArithmeticShift(IN LARGE_INTEGER a, IN CCHAR s) {
    LARGE_INTEGER r; r.QuadPart = a.QuadPart >> (s & 63); return r;
}
LARGE_INTEGER RtlConvertLongToLargeInteger(IN LONG a) {
    LARGE_INTEGER r; r.QuadPart = (LONGLONG)a; return r;
}
LARGE_INTEGER RtlConvertUlongToLargeInteger(IN ULONG a) {
    LARGE_INTEGER r; r.QuadPart = (LONGLONG)(ULONGLONG)a; return r;
}

/* ============================================================================
 * Context, Thread Creation, SEH, Unwind & Debug Helpers
 * ============================================================================ */

VOID RtlInitializeContext(
    IN HANDLE Process,
    OUT PCONTEXT Context,
    IN PVOID Parameter OPTIONAL,
    IN PVOID InitialPc OPTIONAL,
    IN PVOID InitialSp OPTIONAL
    )
{
    (VOID)Process;
    RtlZeroMemory(Context, sizeof(CONTEXT));
    Context->ContextFlags = CONTEXT_FULL;
    Context->Pc   = (ULONGLONG)(ULONG_PTR)InitialPc;
    Context->Sp   = (ULONGLONG)(ULONG_PTR)InitialSp;
    Context->X0   = (ULONGLONG)(ULONG_PTR)Parameter;
    Context->Cpsr = 0;
}

NTSTATUS RtlRemoteCall(
    HANDLE Process,
    HANDLE Thread,
    PVOID CallSite,
    ULONG ArgumentCount,
    PULONG Arguments,
    BOOLEAN PassContext,
    BOOLEAN AlreadySuspended
    )
{
    NTSTATUS Status;
    CONTEXT Context;
    ULONG_PTR NewSp;
    ULONG i;

    if (!AlreadySuspended) {
        Status = NtSuspendThread(Thread, NULL);
        if (!NT_SUCCESS(Status)) return Status;
    }
    Context.ContextFlags = CONTEXT_FULL;
    Status = NtGetContextThread(Thread, &Context);
    if (!NT_SUCCESS(Status)) {
        if (!AlreadySuspended) NtResumeThread(Thread, NULL);
        return Status;
    }
    NewSp = (ULONG_PTR)Context.Sp - sizeof(CONTEXT) - 64;
    NewSp &= ~(ULONG_PTR)15;
    if (PassContext) {
        NtWriteVirtualMemory(Process, (PVOID)NewSp, &Context, sizeof(CONTEXT), NULL);
    }
    Context.Pc = (ULONGLONG)(ULONG_PTR)CallSite;
    Context.Sp = (ULONGLONG)NewSp;
    for (i = 0; i < ArgumentCount && i < 8; i++) {
        Context.X[i] = (ULONGLONG)Arguments[i];
    }
    Status = NtSetContextThread(Thread, &Context);
    if (!AlreadySuspended) NtResumeThread(Thread, NULL);
    return Status;
}

/* ============================================================================
 * Full Windows ARM64 User-Mode SEH / VEH / Dynamic .pdata Unwind + Version APIs
 * ============================================================================ */

static VOID RtlpSpinAcquire(volatile LONG *Lock) {
    ULONG spins = 0;
    while (__atomic_exchange_n(Lock, 1, __ATOMIC_ACQUIRE) != 0) {
        if (++spins <= 4) {
            __asm__ volatile("yield" ::: "memory");
        } else {
            LARGE_INTEGER delay;
            delay.QuadPart = -10000LL;
            NtDelayExecution(FALSE, &delay);
            spins = 0;
        }
    }
}

static VOID RtlpSpinRelease(volatile LONG *Lock) {
    __atomic_store_n(Lock, 0, __ATOMIC_RELEASE);
}

/* --- Dynamic Function Table Registry (V8 JIT / dynamic code) --- */

#define MAX_DYNAMIC_FUNC_TABLES 256

typedef struct _ARM64_DYN_FUNC_TABLE {
    PRUNTIME_FUNCTION FunctionTable;
    ULONG EntryCount;
    ULONG MaximumEntryCount;
    ULONG_PTR BaseAddress;
    ULONG_PTR RangeEnd;
    BOOLEAN InUse;
} ARM64_DYN_FUNC_TABLE;

static volatile LONG gDynFuncTableLock = 0;
static ARM64_DYN_FUNC_TABLE gDynFuncTables[MAX_DYNAMIC_FUNC_TABLES];

BOOLEAN RtlAddFunctionTable(
    IN PRUNTIME_FUNCTION FunctionTable,
    IN ULONG EntryCount,
    IN ULONG_PTR BaseAddress
    )
{
    if (!FunctionTable || EntryCount == 0) return FALSE;
    RtlpSpinAcquire(&gDynFuncTableLock);
    for (ULONG i = 0; i < MAX_DYNAMIC_FUNC_TABLES; i++) {
        if (!gDynFuncTables[i].InUse) {
            gDynFuncTables[i].FunctionTable = FunctionTable;
            gDynFuncTables[i].EntryCount = EntryCount;
            gDynFuncTables[i].MaximumEntryCount = EntryCount;
            gDynFuncTables[i].BaseAddress = BaseAddress;
            gDynFuncTables[i].RangeEnd = 0;
            gDynFuncTables[i].InUse = TRUE;
            RtlpSpinRelease(&gDynFuncTableLock);
            return TRUE;
        }
    }
    RtlpSpinRelease(&gDynFuncTableLock);
    return FALSE;
}

BOOLEAN RtlDeleteFunctionTable(
    IN PRUNTIME_FUNCTION FunctionTable
    )
{
    if (!FunctionTable) return FALSE;
    RtlpSpinAcquire(&gDynFuncTableLock);
    for (ULONG i = 0; i < MAX_DYNAMIC_FUNC_TABLES; i++) {
        if (gDynFuncTables[i].InUse && gDynFuncTables[i].FunctionTable == FunctionTable) {
            gDynFuncTables[i].InUse = FALSE;
            gDynFuncTables[i].FunctionTable = NULL;
            gDynFuncTables[i].EntryCount = 0;
            gDynFuncTables[i].MaximumEntryCount = 0;
            gDynFuncTables[i].BaseAddress = 0;
            gDynFuncTables[i].RangeEnd = 0;
            RtlpSpinRelease(&gDynFuncTableLock);
            return TRUE;
        }
    }
    RtlpSpinRelease(&gDynFuncTableLock);
    return FALSE;
}

NTSTATUS RtlAddGrowableFunctionTable(
    OUT PVOID *DynamicTable,
    IN PRUNTIME_FUNCTION FunctionTable,
    IN ULONG EntryCount,
    IN ULONG MaximumEntryCount,
    IN ULONG_PTR RangeBase,
    IN ULONG_PTR RangeEnd
    )
{
    if (!DynamicTable || !FunctionTable) return STATUS_INVALID_PARAMETER;
    *DynamicTable = NULL;
    RtlpSpinAcquire(&gDynFuncTableLock);
    for (ULONG i = 0; i < MAX_DYNAMIC_FUNC_TABLES; i++) {
        if (!gDynFuncTables[i].InUse) {
            gDynFuncTables[i].FunctionTable = FunctionTable;
            gDynFuncTables[i].EntryCount = EntryCount;
            gDynFuncTables[i].MaximumEntryCount = MaximumEntryCount;
            gDynFuncTables[i].BaseAddress = RangeBase;
            gDynFuncTables[i].RangeEnd = RangeEnd;
            gDynFuncTables[i].InUse = TRUE;
            *DynamicTable = (PVOID)&gDynFuncTables[i];
            RtlpSpinRelease(&gDynFuncTableLock);
            return STATUS_SUCCESS;
        }
    }
    RtlpSpinRelease(&gDynFuncTableLock);
    return STATUS_NO_MEMORY;
}

VOID RtlGrowFunctionTable(
    IN OUT PVOID DynamicTable,
    IN ULONG NewEntryCount
    )
{
    if (!DynamicTable) return;
    RtlpSpinAcquire(&gDynFuncTableLock);
    ARM64_DYN_FUNC_TABLE *t = (ARM64_DYN_FUNC_TABLE *)DynamicTable;
    if (t >= &gDynFuncTables[0] && t < &gDynFuncTables[MAX_DYNAMIC_FUNC_TABLES] && t->InUse) {
        t->EntryCount = NewEntryCount;
    }
    RtlpSpinRelease(&gDynFuncTableLock);
}

VOID RtlDeleteGrowableFunctionTable(
    IN PVOID DynamicTable
    )
{
    if (!DynamicTable) return;
    RtlpSpinAcquire(&gDynFuncTableLock);
    ARM64_DYN_FUNC_TABLE *t = (ARM64_DYN_FUNC_TABLE *)DynamicTable;
    if (t >= &gDynFuncTables[0] && t < &gDynFuncTables[MAX_DYNAMIC_FUNC_TABLES] && t->InUse) {
        t->InUse = FALSE;
        t->FunctionTable = NULL;
        t->EntryCount = 0;
        t->MaximumEntryCount = 0;
        t->BaseAddress = 0;
        t->RangeEnd = 0;
    }
    RtlpSpinRelease(&gDynFuncTableLock);
}

/* --- Vectored Exception Handler (VEH) Registry --- */

#define MAX_VEH_HANDLERS 64

typedef struct _ARM64_VEH_NODE {
    LIST_ENTRY Links;
    PVECTORED_EXCEPTION_HANDLER Handler;
    BOOLEAN InUse;
} ARM64_VEH_NODE;

static volatile LONG gVehLock = 0;
static BOOLEAN gVehInit = FALSE;
static LIST_ENTRY gVehHead;
static ARM64_VEH_NODE gVehPool[MAX_VEH_HANDLERS];

static VOID RtlpEnsureVehInit(VOID) {
    if (!gVehInit) {
        InitializeListHead(&gVehHead);
        gVehInit = TRUE;
    }
}

PVOID RtlAddVectoredExceptionHandler(
    IN ULONG FirstHandler,
    IN PVECTORED_EXCEPTION_HANDLER VectoredHandler
    )
{
    if (!VectoredHandler) return NULL;
    RtlpSpinAcquire(&gVehLock);
    RtlpEnsureVehInit();
    ARM64_VEH_NODE *node = NULL;
    for (ULONG i = 0; i < MAX_VEH_HANDLERS; i++) {
        if (!gVehPool[i].InUse) {
            node = &gVehPool[i];
            node->InUse = TRUE;
            node->Handler = VectoredHandler;
            if (FirstHandler) {
                InsertHeadList(&gVehHead, &node->Links);
            } else {
                InsertTailList(&gVehHead, &node->Links);
            }
            break;
        }
    }
    RtlpSpinRelease(&gVehLock);
    return (PVOID)node;
}

ULONG RtlRemoveVectoredExceptionHandler(
    IN PVOID VectoredHandlerHandle
    )
{
    if (!VectoredHandlerHandle) return 0;
    ULONG removed = 0;
    RtlpSpinAcquire(&gVehLock);
    RtlpEnsureVehInit();
    for (PLIST_ENTRY cur = gVehHead.Flink; cur != &gVehHead; cur = cur->Flink) {
        ARM64_VEH_NODE *node = CONTAINING_RECORD(cur, ARM64_VEH_NODE, Links);
        if ((PVOID)node == VectoredHandlerHandle && node->InUse) {
            RemoveEntryList(&node->Links);
            node->InUse = FALSE;
            node->Handler = NULL;
            removed = 1;
            break;
        }
    }
    RtlpSpinRelease(&gVehLock);
    return removed;
}

/* --- ARM64 .pdata / .xdata Lookup & Virtual Unwind --- */

typedef struct _ARM64_SCOPE_RECORD {
    ULONG BeginAddress;
    ULONG EndAddress;
    ULONG HandlerAddress;
    ULONG JumpTarget;
} ARM64_SCOPE_RECORD, *PARM64_SCOPE_RECORD;

typedef struct _ARM64_SCOPE_TABLE {
    ULONG Count;
    ARM64_SCOPE_RECORD ScopeRecord[1];
} ARM64_SCOPE_TABLE, *PARM64_SCOPE_TABLE;

typedef struct _ARM64_UNWIND_OP {
    UCHAR Kind; /* 1=alloc, 2=save_gp, 3=save_gp_pair, 4=save_fp_pair, 5=save_fp, 6=set_fp, 7=add_fp, 8=save_lrpair, 9=save_q_pair, 10=save_q */
    UCHAR Reg;
    USHORT PreDec;
    ULONG Offset;
} ARM64_UNWIND_OP;

static ULONG RtlpGetFunctionLengthUser(IN ULONG_PTR ImageBase, IN PRUNTIME_FUNCTION Rf) {
    if ((Rf->UnwindData & 3UL) != 0) {
        return ((Rf->UnwindData >> 2) & 0x7FFUL) * 4UL;
    }
    const ULONG *xdata = (const ULONG *)(ImageBase + Rf->UnwindData);
    return (xdata[0] & 0x3FFFFUL) * 4UL;
}

static PRUNTIME_FUNCTION RtlpSearchPdataTable(
    IN ULONG_PTR Base,
    IN PRUNTIME_FUNCTION Table,
    IN ULONG Count,
    IN ULONG_PTR ControlPc
    )
{
    if (!Table || Count == 0 || ControlPc < Base) return NULL;
    ULONG_PTR diff = ControlPc - Base;
    if (diff > 0xFFFFFFFFULL) return NULL;
    ULONG rva = (ULONG)diff;
    ULONG lo = 0, hi = Count;
    while (lo < hi) {
        ULONG mid = lo + ((hi - lo) >> 1);
        ULONG start = Table[mid].BeginAddress;
        if (rva < start) {
            hi = mid;
        } else {
            ULONG flen = RtlpGetFunctionLengthUser(Base, &Table[mid]);
            if (rva < start + flen) {
                return &Table[mid];
            }
            lo = mid + 1;
        }
    }
    return NULL;
}

PRUNTIME_FUNCTION RtlLookupFunctionEntry(
    IN ULONG_PTR ControlPc,
    OUT PULONG_PTR ImageBase,
    IN OUT PVOID HistoryTable OPTIONAL
    )
{
    (VOID)HistoryTable;
    if (ImageBase) *ImageBase = 0;
    if (ControlPc < 0x10000ULL) return NULL;

    /* 1. Search dynamic JIT function tables first */
    RtlpSpinAcquire(&gDynFuncTableLock);
    for (ULONG i = 0; i < MAX_DYNAMIC_FUNC_TABLES; i++) {
        if (gDynFuncTables[i].InUse) {
            PRUNTIME_FUNCTION rf = RtlpSearchPdataTable(
                gDynFuncTables[i].BaseAddress,
                gDynFuncTables[i].FunctionTable,
                gDynFuncTables[i].EntryCount,
                ControlPc
            );
            if (rf) {
                ULONG_PTR base = gDynFuncTables[i].BaseAddress;
                RtlpSpinRelease(&gDynFuncTableLock);
                if (ImageBase) *ImageBase = base;
                return rf;
            }
        }
    }
    RtlpSpinRelease(&gDynFuncTableLock);

    /* 2. Walk loaded PE32+ modules in PEB->Ldr->InLoadOrderModuleList */
    PPEB Peb = NtCurrentPeb();
    if (!Peb || !Peb->Ldr) return NULL;

    PLIST_ENTRY Head = &Peb->Ldr->InLoadOrderModuleList;
    for (PLIST_ENTRY Cur = Head->Flink; Cur && Cur != Head; Cur = Cur->Flink) {
        PLDR_DATA_TABLE_ENTRY Entry = CONTAINING_RECORD(Cur, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
        ULONG_PTR Base = (ULONG_PTR)Entry->DllBase;
        ULONG Size = Entry->SizeOfImage;
        if (!Base || !Size) continue;
        if (ControlPc >= Base && ControlPc < Base + (ULONG_PTR)Size) {
            PIMAGE_DOS_HEADER Dos = (PIMAGE_DOS_HEADER)Base;
            if (Dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
            PIMAGE_NT_HEADERS Nt = (PIMAGE_NT_HEADERS)(Base + (ULONG)Dos->e_lfanew);
            if (Nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
            IMAGE_DATA_DIRECTORY Exc = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            if (!Exc.VirtualAddress || Exc.Size < sizeof(RUNTIME_FUNCTION)) return NULL;
            PRUNTIME_FUNCTION Table = (PRUNTIME_FUNCTION)(Base + Exc.VirtualAddress);
            ULONG Count = Exc.Size / sizeof(RUNTIME_FUNCTION);
            PRUNTIME_FUNCTION Rf = RtlpSearchPdataTable(Base, Table, Count, ControlPc);
            if (Rf) {
                if (ImageBase) *ImageBase = Base;
                return Rf;
            }
            return NULL;
        }
    }
    return NULL;
}

static VOID RtlpRecordGpPointer(PKNONVOLATILE_CONTEXT_POINTERS Ptrs, UCHAR Reg, PULONGLONG Addr) {
    if (!Ptrs) return;
    switch (Reg) {
        case 19: Ptrs->X19 = Addr; break;
        case 20: Ptrs->X20 = Addr; break;
        case 21: Ptrs->X21 = Addr; break;
        case 22: Ptrs->X22 = Addr; break;
        case 23: Ptrs->X23 = Addr; break;
        case 24: Ptrs->X24 = Addr; break;
        case 25: Ptrs->X25 = Addr; break;
        case 26: Ptrs->X26 = Addr; break;
        case 27: Ptrs->X27 = Addr; break;
        case 28: Ptrs->X28 = Addr; break;
        case 29: Ptrs->Fp  = Addr; break;
        case 30: Ptrs->Lr  = Addr; break;
        default: break;
    }
}

static VOID RtlpRecordFpPointer(PKNONVOLATILE_CONTEXT_POINTERS Ptrs, UCHAR Reg, PULONGLONG Addr) {
    if (!Ptrs) return;
    switch (Reg) {
        case 8:  Ptrs->D8  = Addr; break;
        case 9:  Ptrs->D9  = Addr; break;
        case 10: Ptrs->D10 = Addr; break;
        case 11: Ptrs->D11 = Addr; break;
        case 12: Ptrs->D12 = Addr; break;
        case 13: Ptrs->D13 = Addr; break;
        case 14: Ptrs->D14 = Addr; break;
        case 15: Ptrs->D15 = Addr; break;
        default: break;
    }
}

PEXCEPTION_ROUTINE RtlVirtualUnwind(
    IN ULONG HandlerType,
    IN ULONG_PTR ImageBase,
    IN ULONG_PTR ControlPc,
    IN PRUNTIME_FUNCTION FunctionEntry,
    IN OUT PCONTEXT ContextRecord,
    OUT PVOID *HandlerData,
    OUT PULONG_PTR EstablisherFrame,
    IN OUT PKNONVOLATILE_CONTEXT_POINTERS ContextPointers OPTIONAL
    )
{
    (VOID)ControlPc;
    if (HandlerData) *HandlerData = NULL;
    if (EstablisherFrame) *EstablisherFrame = ContextRecord ? (ULONG_PTR)ContextRecord->Sp : 0;
    if (!FunctionEntry || !ContextRecord) return NULL;

    ULONG uw = FunctionEntry->UnwindData;
    ULONG flag = uw & 3UL;
    BOOLEAN used_fp = FALSE;

    if (flag != 0) {
        /* Packed ARM64 unwind data */
        ULONG regf = (uw >> 13) & 7UL;
        ULONG regi = (uw >> 16) & 0xFUL;
        ULONG h    = (uw >> 20) & 1UL;
        ULONG cr   = (uw >> 21) & 3UL;
        ULONG fsz  = ((uw >> 23) & 0x1FFUL) * 16UL;
        ULONG int_size = regi * 8UL;
        if (cr == 1 || cr == 2) int_size += 8UL;
        ULONG fp_size = regf ? ((regf + 1UL) * 8UL) : 0UL;
        ULONG reg_save_size = (int_size + fp_size + 15UL) & ~15UL;
        ULONG_PTR sp = (ULONG_PTR)ContextRecord->Sp;

        if (cr == 3) {
            sp = (ULONG_PTR)ContextRecord->Fp;
            used_fp = TRUE;
        }
        if (EstablisherFrame) {
            *EstablisherFrame = used_fp ? (ULONG_PTR)ContextRecord->Fp : (ULONG_PTR)ContextRecord->Sp;
        }

        ULONG_PTR save_base = sp + fsz - reg_save_size - (h ? 64UL : 0UL);
        if (cr == 3) {
            ContextRecord->Fp = *(ULONGLONG *)sp;
            ContextRecord->Lr = *(ULONGLONG *)(sp + 8);
            RtlpRecordGpPointer(ContextPointers, 29, (PULONGLONG)sp);
            RtlpRecordGpPointer(ContextPointers, 30, (PULONGLONG)(sp + 8));
        }
        ULONG_PTR p = save_base;
        for (ULONG r = 0; r < regi && r < 10; r++) {
            ContextRecord->X[19 + r] = *(ULONGLONG *)p;
            RtlpRecordGpPointer(ContextPointers, (UCHAR)(19 + r), (PULONGLONG)p);
            p += 8;
        }
        if (cr == 1 || cr == 2) {
            ContextRecord->Lr = *(ULONGLONG *)p;
            RtlpRecordGpPointer(ContextPointers, 30, (PULONGLONG)p);
            p += 8;
        }
        if (regf) {
            for (ULONG r = 0; r <= regf && r < 8; r++) {
                *(ULONGLONG *)&ContextRecord->V[8 + r] = *(ULONGLONG *)p;
                RtlpRecordFpPointer(ContextPointers, (UCHAR)(8 + r), (PULONGLONG)p);
                p += 8;
            }
        }
        ContextRecord->Sp = sp + fsz;
        ContextRecord->Pc = ContextRecord->Lr;
        return NULL;
    }

    /* Unpacked .xdata record */
    const ULONG *xdata = (const ULONG *)(ImageBase + uw);
    ULONG hdr = xdata[0];
    ULONG x_bit = (hdr >> 20) & 1UL;
    ULONG e_bit = (hdr >> 21) & 1UL;
    ULONG epilog_cnt = (hdr >> 22) & 0x1FUL;
    ULONG code_words = (hdr >> 27) & 0x1FUL;
    ULONG woff = 1;
    if (epilog_cnt == 0 && code_words == 0) {
        ULONG ext = xdata[woff++];
        epilog_cnt = ext & 0xFFFFUL;
        code_words = (ext >> 16) & 0xFFUL;
    }
    if (e_bit == 0) {
        woff += epilog_cnt;
    }
    const UCHAR *codes = (const UCHAR *)&xdata[woff];
    ULONG code_bytes = code_words * 4UL;
    woff += code_words;

    PEXCEPTION_ROUTINE Handler = NULL;
    if (x_bit) {
        ULONG handler_rva = xdata[woff++];
        if ((HandlerType & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) != 0 && handler_rva) {
            Handler = (PEXCEPTION_ROUTINE)(ImageBase + handler_rva);
            if (HandlerData) *HandlerData = (PVOID)&xdata[woff];
        }
    }

    ARM64_UNWIND_OP ops[64];
    UCHAR is_save_next[64];
    ULONG nops = 0;
    ULONG i = 0;
    while (i < code_bytes && nops < 64) {
        UCHAR b0 = codes[i++];
        if (b0 == 0xE4 || b0 == 0xE5) break; /* end / end_c */
        if (b0 == 0xE3 || b0 == 0xEC || b0 == 0xFC) continue; /* nop / clear_unwound / pac_sign_lr */
        is_save_next[nops] = 0;
        RtlZeroMemory(&ops[nops], sizeof(ARM64_UNWIND_OP));
        if (b0 < 0x20) {
            ops[nops].Kind = 1; ops[nops].Offset = (ULONG)(b0 & 0x1F) * 16UL; nops++;
        } else if (b0 < 0x40) {
            ops[nops].Kind = 3; ops[nops].Reg = 19; ops[nops].Offset = 0; ops[nops].PreDec = (USHORT)((b0 & 0x1F) * 8); nops++;
        } else if (b0 < 0x80) {
            ops[nops].Kind = 3; ops[nops].Reg = 29; ops[nops].Offset = (ULONG)(b0 & 0x3F) * 8UL; nops++;
        } else if (b0 < 0xC0) {
            ops[nops].Kind = 3; ops[nops].Reg = 29; ops[nops].Offset = 0; ops[nops].PreDec = (USHORT)(((b0 & 0x3F) + 1) * 8); nops++;
        } else if (b0 < 0xC8 && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 1; ops[nops].Offset = ((((ULONG)(b0 & 7) << 8) | b1) * 16UL); nops++;
        } else if (b0 < 0xCC && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 3; ops[nops].Reg = (UCHAR)(19 + (((b0 & 3) << 2) | (b1 >> 6)));
            ops[nops].Offset = (ULONG)(b1 & 0x3F) * 8UL; nops++;
        } else if (b0 < 0xD0 && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 3; ops[nops].Reg = (UCHAR)(19 + (((b0 & 3) << 2) | (b1 >> 6)));
            ops[nops].Offset = 0; ops[nops].PreDec = (USHORT)(((b1 & 0x3F) + 1) * 8); nops++;
        } else if (b0 < 0xD4 && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 2; ops[nops].Reg = (UCHAR)(19 + (((b0 & 3) << 2) | (b1 >> 6)));
            ops[nops].Offset = (ULONG)(b1 & 0x3F) * 8UL; nops++;
        } else if (b0 < 0xD6 && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 2; ops[nops].Reg = (UCHAR)(19 + (((b0 & 1) << 3) | (b1 >> 5)));
            ops[nops].Offset = 0; ops[nops].PreDec = (USHORT)(((b1 & 0x1F) + 1) * 8); nops++;
        } else if (b0 < 0xD8 && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 8; ops[nops].Reg = (UCHAR)(19 + 2 * (((b0 & 1) << 2) | (b1 >> 6)));
            ops[nops].Offset = (ULONG)(b1 & 0x3F) * 8UL; nops++;
        } else if (b0 < 0xDA && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 4; ops[nops].Reg = (UCHAR)(8 + (((b0 & 1) << 2) | (b1 >> 6)));
            ops[nops].Offset = (ULONG)(b1 & 0x3F) * 8UL; nops++;
        } else if (b0 < 0xDC && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 4; ops[nops].Reg = (UCHAR)(8 + (((b0 & 1) << 2) | (b1 >> 6)));
            ops[nops].Offset = 0; ops[nops].PreDec = (USHORT)(((b1 & 0x3F) + 1) * 8); nops++;
        } else if (b0 < 0xDE && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 5; ops[nops].Reg = (UCHAR)(8 + (((b0 & 1) << 2) | (b1 >> 6)));
            ops[nops].Offset = (ULONG)(b1 & 0x3F) * 8UL; nops++;
        } else if (b0 == 0xDE && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 5; ops[nops].Reg = (UCHAR)(8 + ((b1 >> 5) & 7));
            ops[nops].Offset = 0; ops[nops].PreDec = (USHORT)(((b1 & 0x1F) + 1) * 8); nops++;
        } else if (b0 == 0xE0 && i + 2 < code_bytes) {
            ULONG x = ((ULONG)codes[i] << 16) | ((ULONG)codes[i + 1] << 8) | codes[i + 2];
            i += 3;
            ops[nops].Kind = 1; ops[nops].Offset = x * 16UL; nops++;
        } else if (b0 == 0xE1) {
            ops[nops].Kind = 6; used_fp = TRUE; nops++;
        } else if (b0 == 0xE2 && i < code_bytes) {
            ops[nops].Kind = 7; ops[nops].Offset = (ULONG)codes[i++] * 8UL; used_fp = TRUE; nops++;
        } else if (b0 == 0xE6) {
            is_save_next[nops] = 1; nops++;
        } else if (b0 == 0xE7 && i + 1 < code_bytes) {
            /* save_any_reg: 11100111 0pcr_rrrr oooooooo (Windows ARM64 ABI) */
            UCHAR b1 = codes[i++];
            UCHAR b2 = codes[i++];
            UCHAR is_pair = (b1 >> 6) & 1;
            UCHAR is_neg  = (b1 >> 5) & 1;
            UCHAR reg_cls = (b2 >> 6) & 3; /* 0=X, 1=D, 2=Q */
            UCHAR reg_num = (b1 & 0x1F);
            ULONG raw_off = (ULONG)(b2 & 0x3F);
            ULONG scale   = (reg_cls == 2) ? 16UL : 8UL;
            if (is_neg) {
                ops[nops].PreDec = (USHORT)((raw_off + 1UL) * scale);
                ops[nops].Offset = 0;
            } else {
                ops[nops].Offset = raw_off * scale;
            }
            ops[nops].Reg = reg_num;
            if (reg_cls == 0) ops[nops].Kind = is_pair ? 3 : 2;
            else if (reg_cls == 1) ops[nops].Kind = is_pair ? 4 : 5;
            else if (reg_cls == 2) ops[nops].Kind = is_pair ? 9 : 10;
            nops++;
        }
    }

    if (EstablisherFrame) {
        *EstablisherFrame = used_fp ? (ULONG_PTR)ContextRecord->Fp : (ULONG_PTR)ContextRecord->Sp;
    }

    /* Resolve save_next (0xE6) in forward prolog order */
    for (LONG k = (LONG)nops - 1; k >= 0; k--) {
        if (is_save_next[k] && k + 1 < (LONG)nops) {
            ARM64_UNWIND_OP *prev = &ops[k + 1];
            ops[k].Kind   = prev->Kind;
            ops[k].Reg    = (UCHAR)(prev->Reg + 2);
            ops[k].PreDec = 0;
            ops[k].Offset = prev->Offset + ((prev->Kind == 9) ? 32 : 16);
        }
    }

    ULONG_PTR sp = (ULONG_PTR)ContextRecord->Sp;
    for (ULONG k = 0; k < nops; k++) {
        ARM64_UNWIND_OP *op = &ops[k];
        switch (op->Kind) {
            case 1:
                sp += op->Offset;
                break;
            case 2:
                if (op->Reg < 31) {
                    ContextRecord->X[op->Reg] = *(ULONGLONG *)(sp + op->Offset);
                    RtlpRecordGpPointer(ContextPointers, op->Reg, (PULONGLONG)(sp + op->Offset));
                }
                if (op->PreDec) sp += op->PreDec;
                break;
            case 3:
                if (op->Reg + 1 < 31) {
                    ContextRecord->X[op->Reg]     = *(ULONGLONG *)(sp + op->Offset);
                    ContextRecord->X[op->Reg + 1] = *(ULONGLONG *)(sp + op->Offset + 8);
                    RtlpRecordGpPointer(ContextPointers, op->Reg, (PULONGLONG)(sp + op->Offset));
                    RtlpRecordGpPointer(ContextPointers, (UCHAR)(op->Reg + 1), (PULONGLONG)(sp + op->Offset + 8));
                }
                if (op->PreDec) sp += op->PreDec;
                break;
            case 4:
                if (op->Reg + 1 < 32) {
                    *(ULONGLONG *)&ContextRecord->V[op->Reg]     = *(ULONGLONG *)(sp + op->Offset);
                    *(ULONGLONG *)&ContextRecord->V[op->Reg + 1] = *(ULONGLONG *)(sp + op->Offset + 8);
                    RtlpRecordFpPointer(ContextPointers, op->Reg, (PULONGLONG)(sp + op->Offset));
                    RtlpRecordFpPointer(ContextPointers, (UCHAR)(op->Reg + 1), (PULONGLONG)(sp + op->Offset + 8));
                }
                if (op->PreDec) sp += op->PreDec;
                break;
            case 5:
                if (op->Reg < 32) {
                    *(ULONGLONG *)&ContextRecord->V[op->Reg] = *(ULONGLONG *)(sp + op->Offset);
                    RtlpRecordFpPointer(ContextPointers, op->Reg, (PULONGLONG)(sp + op->Offset));
                }
                if (op->PreDec) sp += op->PreDec;
                break;
            case 6:
                sp = (ULONG_PTR)ContextRecord->Fp;
                break;
            case 7:
                sp = (ULONG_PTR)ContextRecord->Fp - op->Offset;
                break;
            case 8:
                if (op->Reg < 31) {
                    ContextRecord->X[op->Reg] = *(ULONGLONG *)(sp + op->Offset);
                    ContextRecord->Lr         = *(ULONGLONG *)(sp + op->Offset + 8);
                    RtlpRecordGpPointer(ContextPointers, op->Reg, (PULONGLONG)(sp + op->Offset));
                    RtlpRecordGpPointer(ContextPointers, 30, (PULONGLONG)(sp + op->Offset + 8));
                }
                break;
            case 9:
                if (op->Reg + 1 < 32) {
                    RtlCopyMemory(&ContextRecord->V[op->Reg], (PVOID)(sp + op->Offset), 16);
                    RtlCopyMemory(&ContextRecord->V[op->Reg + 1], (PVOID)(sp + op->Offset + 16), 16);
                }
                if (op->PreDec) sp += op->PreDec;
                break;
            case 10:
                if (op->Reg < 32) {
                    RtlCopyMemory(&ContextRecord->V[op->Reg], (PVOID)(sp + op->Offset), 16);
                }
                if (op->PreDec) sp += op->PreDec;
                break;
            default:
                break;
        }
    }

    ContextRecord->Sp = sp;
    ContextRecord->Pc = ContextRecord->Lr;
    return Handler;
}

/* --- SEH Language Handler (__C_specific_handler) & RtlUnwindEx --- */

EXCEPTION_DISPOSITION
__C_specific_handler(
    IN PEXCEPTION_RECORD ExceptionRecord,
    IN PVOID EstablisherFrame,
    IN OUT PCONTEXT ContextRecord,
    IN OUT PDISPATCHER_CONTEXT DispatcherContext
    )
{
    if (!ExceptionRecord || !DispatcherContext || !DispatcherContext->HandlerData) {
        return ExceptionContinueSearch;
    }

    ULONG_PTR ImageBase = DispatcherContext->ImageBase;
    ULONG_PTR ControlPc = DispatcherContext->ControlPc;
    if (DispatcherContext->ControlPcIsUnwound && ControlPc >= 4) {
        ControlPc -= 4;
    }
    ULONG Rva = (ULONG)(ControlPc - ImageBase);
    PARM64_SCOPE_TABLE ScopeTable = (PARM64_SCOPE_TABLE)DispatcherContext->HandlerData;

    typedef LONG (*PFN_SEH_FILTER)(PEXCEPTION_POINTERS, PVOID);
    typedef VOID (*PFN_SEH_FINALLY)(BOOLEAN, PVOID);

    if (IS_DISPATCHING(ExceptionRecord->ExceptionFlags)) {
        EXCEPTION_POINTERS Ep;
        Ep.ExceptionRecord = ExceptionRecord;
        Ep.ContextRecord   = ContextRecord;

        for (ULONG idx = DispatcherContext->ScopeIndex; idx < ScopeTable->Count && idx < 128; idx++) {
            PARM64_SCOPE_RECORD rec = &ScopeTable->ScopeRecord[idx];
            if (Rva >= rec->BeginAddress && Rva < rec->EndAddress && rec->JumpTarget != 0) {
                LONG disp = 0;
                if (rec->HandlerAddress == 1UL) {
                    disp = 1; /* EXCEPTION_EXECUTE_HANDLER */
                } else if (rec->HandlerAddress != 0) {
                    PFN_SEH_FILTER flt = (PFN_SEH_FILTER)(ImageBase + rec->HandlerAddress);
                    disp = flt(&Ep, EstablisherFrame);
                }
                if (disp < 0) {
                    return ExceptionContinueExecution;
                }
                if (disp > 0) {
                    RtlUnwindEx(
                        EstablisherFrame,
                        (PVOID)(ImageBase + rec->JumpTarget),
                        ExceptionRecord,
                        (PVOID)(ULONG_PTR)ExceptionRecord->ExceptionCode,
                        ContextRecord,
                        DispatcherContext->HistoryTable
                    );
                }
            }
        }
    } else {
        ULONG TargetRva = (ULONG)(DispatcherContext->TargetPc - ImageBase);
        for (ULONG idx = DispatcherContext->ScopeIndex; idx < ScopeTable->Count && idx < 128; idx++) {
            PARM64_SCOPE_RECORD rec = &ScopeTable->ScopeRecord[idx];
            if (Rva >= rec->BeginAddress && Rva < rec->EndAddress) {
                if (IS_TARGET_UNWIND(ExceptionRecord->ExceptionFlags) &&
                    TargetRva >= rec->BeginAddress && TargetRva < rec->EndAddress) {
                    break;
                }
                if (rec->JumpTarget == 0 && rec->HandlerAddress != 0) {
                    DispatcherContext->ScopeIndex = idx + 1;
                    PFN_SEH_FINALLY fin = (PFN_SEH_FINALLY)(ImageBase + rec->HandlerAddress);
                    fin(TRUE, EstablisherFrame);
                }
            }
        }
    }

    return ExceptionContinueSearch;
}

/* Per-thread active exception dispatch frame linked via TEB->NtTib.ExceptionList
 * (unused by ARM64 table-based SEH) so RtlUnwindEx seamlessly bridges across
 * KiUserExceptionDispatcher back into the trapped user context, including nested
 * and collided unwinds. */
typedef struct _ARM64_ACTIVE_EXCEPTION {
    struct _ARM64_ACTIVE_EXCEPTION *Prev;
    PEXCEPTION_RECORD ExceptionRecord;
    PCONTEXT ContextRecord;
} ARM64_ACTIVE_EXCEPTION;

VOID RtlpUnwindExC(
    IN PVOID TargetFrame OPTIONAL,
    IN PVOID TargetIp OPTIONAL,
    IN PEXCEPTION_RECORD ExceptionRecord OPTIONAL,
    IN PVOID ReturnValue,
    IN PCONTEXT OriginalContext,
    IN PVOID HistoryTable OPTIONAL,
    IN PCONTEXT CallerContext
    )
{
    EXCEPTION_RECORD LocalEr;
    CONTEXT CurrentCtx;
    CONTEXT FrameCtx;
    PTEB Teb = NtCurrentTeb();
    ARM64_ACTIVE_EXCEPTION *Active = NULL;
    BOOLEAN FromException = FALSE;

    if (!ExceptionRecord) {
        RtlZeroMemory(&LocalEr, sizeof(LocalEr));
        LocalEr.ExceptionCode = STATUS_UNWIND;
        LocalEr.ExceptionFlags = 0;
        ExceptionRecord = &LocalEr;
    } else if (Teb) {
        for (ARM64_ACTIVE_EXCEPTION *cur = (ARM64_ACTIVE_EXCEPTION *)Teb->NtTib.ExceptionList;
             cur != NULL; cur = cur->Prev) {
            if (cur->ExceptionRecord == ExceptionRecord && cur->ContextRecord != NULL) {
                Active = cur;
                break;
            }
        }
    }

    ULONG Flags = (TargetFrame == NULL) ? EXCEPTION_EXIT_UNWIND : EXCEPTION_UNWINDING;
    ExceptionRecord->ExceptionFlags |= Flags;

    if (Active != NULL) {
        CurrentCtx = *(Active->ContextRecord);
        FromException = TRUE;
    } else if (CallerContext != NULL) {
        CurrentCtx = *CallerContext;
    } else {
        RtlCaptureContext(&CurrentCtx);
    }

    for (ULONG depth = 0; depth < 128; depth++) {
        ULONG_PTR ControlPc = (ULONG_PTR)CurrentCtx.Pc;
        BOOLEAN IsUnwoundPc = (BOOLEAN)((!FromException) || (depth > 0));
        ULONG_PTR LookupPc = (IsUnwoundPc && ControlPc >= 4) ? (ControlPc - 4) : ControlPc;
        ULONG_PTR ImageBase = 0;
        PRUNTIME_FUNCTION Rf = RtlLookupFunctionEntry(LookupPc, &ImageBase, HistoryTable);

        if (!Rf || !ImageBase) {
            if (depth == 0 && FromException && CurrentCtx.Lr != 0 && CurrentCtx.Lr != CurrentCtx.Pc) {
                CurrentCtx.Pc = CurrentCtx.Lr;
                continue;
            }
            break;
        }

        FrameCtx = CurrentCtx;
        PVOID HandlerData = NULL;
        ULONG_PTR EstablisherFrame = 0;
        PEXCEPTION_ROUTINE Handler = RtlVirtualUnwind(
            UNW_FLAG_UHANDLER,
            ImageBase,
            LookupPc,
            Rf,
            &CurrentCtx,
            &HandlerData,
            &EstablisherFrame,
            NULL
        );

        BOOLEAN IsTarget = (TargetFrame != NULL && EstablisherFrame == (ULONG_PTR)TargetFrame);
        if (IsTarget) {
            ExceptionRecord->ExceptionFlags |= EXCEPTION_TARGET_UNWIND;
        }

        if (Handler != NULL) {
            ULONGLONG nonvol[19];
            for (int r = 0; r < 10; r++) nonvol[r] = FrameCtx.X[19 + r];
            nonvol[10] = FrameCtx.Fp;
            for (int r = 0; r < 8; r++) nonvol[11 + r] = FrameCtx.V[8 + r].DUMMYSTRUCTNAME.Low;

            DISPATCHER_CONTEXT dc;
            RtlZeroMemory(&dc, sizeof(dc));
            dc.ControlPc = ControlPc;
            dc.ImageBase = ImageBase;
            dc.FunctionEntry = Rf;
            dc.EstablisherFrame = EstablisherFrame;
            dc.TargetPc = (ULONG_PTR)TargetIp;
            dc.ContextRecord = &FrameCtx;
            dc.LanguageHandler = Handler;
            dc.HandlerData = HandlerData;
            dc.HistoryTable = HistoryTable;
            dc.ScopeIndex = 0;
            dc.ControlPcIsUnwound = IsUnwoundPc;
            dc.NonVolatileRegisters = (PUCHAR)nonvol;

            Handler(ExceptionRecord, (PVOID)EstablisherFrame, &FrameCtx, &dc);
        }

        if (IsTarget) {
            if (Teb) {
                ARM64_ACTIVE_EXCEPTION *top = (ARM64_ACTIVE_EXCEPTION *)Teb->NtTib.ExceptionList;
                while (top != NULL && (top == Active || (ULONG_PTR)top < (ULONG_PTR)FrameCtx.Sp)) {
                    top = top->Prev;
                }
                Teb->NtTib.ExceptionList = (struct _EXCEPTION_REGISTRATION_RECORD *)top;
            }
            FrameCtx.Pc = (ULONGLONG)(ULONG_PTR)TargetIp;
            FrameCtx.X0 = (ULONGLONG)(ULONG_PTR)ReturnValue;
            if (OriginalContext) {
                *OriginalContext = FrameCtx;
            }
            RtlRestoreContext(&FrameCtx, ExceptionRecord);
        }

        if (CurrentCtx.Pc == 0 || (CurrentCtx.Sp == FrameCtx.Sp && CurrentCtx.Pc == FrameCtx.Pc)) {
            break;
        }
    }

    if (Teb && Active) {
        Teb->NtTib.ExceptionList = (struct _EXCEPTION_REGISTRATION_RECORD *)Active->Prev;
    }

    if (TargetIp) {
        CurrentCtx.Pc = (ULONGLONG)(ULONG_PTR)TargetIp;
        CurrentCtx.X0 = (ULONGLONG)(ULONG_PTR)ReturnValue;
        if (OriginalContext) {
            *OriginalContext = CurrentCtx;
        }
        RtlRestoreContext(&CurrentCtx, ExceptionRecord);
    }
}

VOID RtlUnwind(
    IN PVOID TargetFrame OPTIONAL,
    IN PVOID TargetIp OPTIONAL,
    IN PEXCEPTION_RECORD ExceptionRecord OPTIONAL,
    IN PVOID ReturnValue
    )
{
    CONTEXT Ctx;
    RtlUnwindEx(TargetFrame, TargetIp, ExceptionRecord, ReturnValue, &Ctx, NULL);
}

VOID __jump_unwind(PVOID Fp, PVOID TargetPc) {
    RtlUnwind(Fp, TargetPc, NULL, NULL);
}

static BOOLEAN RtlpDispatchUserException(PEXCEPTION_RECORD ExceptionRecord, PCONTEXT ContextRecord) {
    EXCEPTION_POINTERS Ep;
    Ep.ExceptionRecord = ExceptionRecord;
    Ep.ContextRecord   = ContextRecord;

    /* 1. Run Vectored Exception Handlers (VEH) in registration order */
    PVECTORED_EXCEPTION_HANDLER Snapshot[MAX_VEH_HANDLERS];
    ULONG VehCount = 0;
    RtlpSpinAcquire(&gVehLock);
    RtlpEnsureVehInit();
    for (PLIST_ENTRY cur = gVehHead.Flink; cur != &gVehHead && VehCount < MAX_VEH_HANDLERS; cur = cur->Flink) {
        ARM64_VEH_NODE *node = CONTAINING_RECORD(cur, ARM64_VEH_NODE, Links);
        if (node->InUse && node->Handler) {
            Snapshot[VehCount++] = node->Handler;
        }
    }
    RtlpSpinRelease(&gVehLock);

    for (ULONG i = 0; i < VehCount; i++) {
        LONG disp = Snapshot[i](&Ep);
        if (disp < 0) { /* EXCEPTION_CONTINUE_EXECUTION (-1) */
            return TRUE;
        }
    }

    /* 2. Walk SEH/C++ EH call frames via ARM64 .pdata/.xdata */
    PTEB Teb = NtCurrentTeb();
    ARM64_ACTIVE_EXCEPTION Active;
    Active.Prev = Teb ? (ARM64_ACTIVE_EXCEPTION *)Teb->NtTib.ExceptionList : NULL;
    Active.ExceptionRecord = ExceptionRecord;
    Active.ContextRecord = ContextRecord;
    if (Teb) {
        Teb->NtTib.ExceptionList = (struct _EXCEPTION_REGISTRATION_RECORD *)&Active;
    }

    CONTEXT WalkCtx = *ContextRecord;
    BOOLEAN Handled = FALSE;
    for (ULONG depth = 0; depth < 128; depth++) {
        ULONG_PTR ControlPc = (ULONG_PTR)WalkCtx.Pc;
        ULONG_PTR LookupPc = (depth > 0 && ControlPc >= 4) ? (ControlPc - 4) : ControlPc;
        ULONG_PTR ImageBase = 0;
        PRUNTIME_FUNCTION Rf = RtlLookupFunctionEntry(LookupPc, &ImageBase, NULL);
        if (!Rf || !ImageBase) {
            if (depth == 0 && WalkCtx.Lr != 0 && WalkCtx.Lr != WalkCtx.Pc) {
                WalkCtx.Pc = WalkCtx.Lr;
                continue;
            }
            break;
        }

        CONTEXT FrameCtx = WalkCtx;
        PVOID HandlerData = NULL;
        ULONG_PTR EstablisherFrame = 0;
        PEXCEPTION_ROUTINE Handler = RtlVirtualUnwind(
            UNW_FLAG_EHANDLER,
            ImageBase,
            LookupPc,
            Rf,
            &WalkCtx,
            &HandlerData,
            &EstablisherFrame,
            NULL
        );

        if (Handler != NULL) {
            ULONGLONG nonvol[19];
            for (int r = 0; r < 10; r++) nonvol[r] = FrameCtx.X[19 + r];
            nonvol[10] = FrameCtx.Fp;
            for (int r = 0; r < 8; r++) nonvol[11 + r] = FrameCtx.V[8 + r].DUMMYSTRUCTNAME.Low;

            DISPATCHER_CONTEXT dc;
            RtlZeroMemory(&dc, sizeof(dc));
            dc.ControlPc = ControlPc;
            dc.ImageBase = ImageBase;
            dc.FunctionEntry = Rf;
            dc.EstablisherFrame = EstablisherFrame;
            dc.TargetPc = 0;
            dc.ContextRecord = ContextRecord;
            dc.LanguageHandler = Handler;
            dc.HandlerData = HandlerData;
            dc.HistoryTable = NULL;
            dc.ScopeIndex = 0;
            dc.ControlPcIsUnwound = (BOOLEAN)(depth > 0);
            dc.NonVolatileRegisters = (PUCHAR)nonvol;

            EXCEPTION_DISPOSITION disp = Handler(ExceptionRecord, (PVOID)EstablisherFrame, ContextRecord, &dc);
            if (disp == ExceptionContinueExecution) {
                Handled = TRUE;
                break;
            }
        }

        if (WalkCtx.Pc == 0 || (WalkCtx.Sp == FrameCtx.Sp && WalkCtx.Pc == FrameCtx.Pc)) {
            break;
        }
    }

    if (Teb) {
        Teb->NtTib.ExceptionList = (struct _EXCEPTION_REGISTRATION_RECORD *)Active.Prev;
    }
    return Handled;
}

VOID RtlpRaiseExceptionC(IN PEXCEPTION_RECORD ExceptionRecord, IN PCONTEXT CallerContext) {
    if (ExceptionRecord && ExceptionRecord->ExceptionCode == 0x40010006UL /* DBG_PRINTEXCEPTION_C */) {
        if (ExceptionRecord->NumberParameters >= 2 && ExceptionRecord->ExceptionInformation[1]) {
            DbgPrint("%s", (const char *)(ULONG_PTR)ExceptionRecord->ExceptionInformation[1]);
        }
        return;
    }

    CONTEXT ctx;
    if (CallerContext) {
        ctx = *CallerContext;
    } else {
        RtlCaptureContext(&ctx);
    }

    if (ExceptionRecord && !ExceptionRecord->ExceptionAddress) {
        ExceptionRecord->ExceptionAddress = (PVOID)(ULONG_PTR)ctx.Pc;
    }

    if (ExceptionRecord && RtlpDispatchUserException(ExceptionRecord, &ctx)) {
        RtlRestoreContext(&ctx, ExceptionRecord);
    }

    NtRaiseException(ExceptionRecord, &ctx, FALSE);
    NtTerminateThread(NtCurrentThread(), ExceptionRecord ? ExceptionRecord->ExceptionCode : STATUS_UNSUCCESSFUL);
}

VOID RtlRaiseStatus(IN NTSTATUS Status) {
    EXCEPTION_RECORD rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.ExceptionCode = Status;
    rec.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
    RtlRaiseException(&rec);
}

VOID RtlGetCallersAddress(OUT PVOID *CallersAddress, OUT PVOID *CallersCaller) {
    PVOID frames[4] = {0};
    USHORT n = RtlCaptureStackBackTrace(1, 2, frames, NULL);
    if (CallersAddress) *CallersAddress = (n >= 1) ? frames[0] : NULL;
    if (CallersCaller)  *CallersCaller  = (n >= 2) ? frames[1] : NULL;
}

VOID RtlpGetStackLimits(OUT PULONG_PTR LowLimit, OUT PULONG_PTR HighLimit);

USHORT RtlpCaptureStackBackTraceC(
    IN ULONG FramesToSkip,
    IN ULONG FramesToCapture,
    OUT PVOID *BackTrace,
    OUT PULONG BackTraceHash OPTIONAL,
    IN PCONTEXT CallerContext
    )
{
    if (!BackTrace || FramesToCapture == 0 || !CallerContext) {
        if (BackTraceHash) *BackTraceHash = 0;
        return 0;
    }

    CONTEXT ctx = *CallerContext;

    ULONG_PTR lowLimit = 0, highLimit = 0;
    RtlpGetStackLimits(&lowLimit, &highLimit);

    ULONG skipped = 0;
    ULONG captured = 0;
    ULONG hash = 0;

    for (ULONG depth = 0; depth < 128 && captured < FramesToCapture; depth++) {
        ULONG_PTR pc = (ULONG_PTR)ctx.Pc;
        if (pc < 0x10000ULL) break;

        if (skipped < FramesToSkip) {
            skipped++;
        } else {
            BackTrace[captured++] = (PVOID)pc;
            hash += (ULONG)(pc ^ (pc >> 32));
            if (captured >= FramesToCapture) break;
        }

        ULONG_PTR lookupPc = (pc >= 4) ? (pc - 4) : pc;
        ULONG_PTR imgBase = 0;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(lookupPc, &imgBase, NULL);
        ULONG_PTR prevSp = (ULONG_PTR)ctx.Sp;
        ULONG_PTR prevPc = pc;

        if (rf && imgBase) {
            PVOID hd = NULL;
            ULONG_PTR ef = 0;
            RtlVirtualUnwind(UNW_FLAG_NHANDLER, imgBase, lookupPc, rf, &ctx, &hd, &ef, NULL);
        } else {
            /* Safe FP chain fallback if frame lacks .pdata */
            ULONG_PTR fp = (ULONG_PTR)ctx.Fp;
            if (fp < 0x10000ULL || (fp & 7ULL) != 0) break;
            if (highLimit && lowLimit && (fp < lowLimit || fp + 16 > highLimit)) break;
            ULONG_PTR nextFp = ((ULONG_PTR *)fp)[0];
            ULONG_PTR retLr  = ((ULONG_PTR *)fp)[1];
            if (retLr < 0x10000ULL) break;
            if (nextFp != 0 && (nextFp <= fp || nextFp - fp > 0x100000ULL)) break;
            ctx.Fp = nextFp;
            ctx.Pc = retLr;
            ctx.Sp = fp + 16;
        }

        if (ctx.Pc == 0 || (ctx.Sp == prevSp && ctx.Pc == prevPc)) break;
    }

    if (BackTraceHash) *BackTraceHash = hash;
    return (USHORT)captured;
}

/* --- Windows 10 Version Reporting (RtlGetVersion / RtlVerifyVersionInfo) --- */

NTSTATUS NTAPI RtlGetVersion(IN OUT PRTL_OSVERSIONINFOW lpVersionInformation) {
    if (!lpVersionInformation) return STATUS_INVALID_PARAMETER;

    lpVersionInformation->dwMajorVersion = 10;
    lpVersionInformation->dwMinorVersion = 0;
    lpVersionInformation->dwBuildNumber  = 19045;
    lpVersionInformation->dwPlatformId   = 2; /* VER_PLATFORM_WIN32_NT */
    lpVersionInformation->szCSDVersion[0] = 0;

    if (lpVersionInformation->dwOSVersionInfoSize >= sizeof(RTL_OSVERSIONINFOEXW)) {
        PRTL_OSVERSIONINFOEXW ex = (PRTL_OSVERSIONINFOEXW)lpVersionInformation;
        ex->wServicePackMajor = 0;
        ex->wServicePackMinor = 0;
        ex->wSuiteMask        = 0x0100; /* VER_SUITE_SINGLEUSERTS */
        ex->wProductType      = VER_NT_WORKSTATION;
        ex->wReserved         = 0;
    }

    return STATUS_SUCCESS;
}

static BOOLEAN RtlpCompareVersionField(ULONG CurVal, ULONG ReqVal, ULONG Cond) {
    switch (Cond) {
        case VER_EQUAL:         return (BOOLEAN)(CurVal == ReqVal);
        case VER_GREATER:       return (BOOLEAN)(CurVal >  ReqVal);
        case VER_GREATER_EQUAL: return (BOOLEAN)(CurVal >= ReqVal);
        case VER_LESS:          return (BOOLEAN)(CurVal <  ReqVal);
        case VER_LESS_EQUAL:    return (BOOLEAN)(CurVal <= ReqVal);
        case VER_AND:           return (BOOLEAN)((CurVal & ReqVal) == ReqVal);
        case VER_OR:            return (BOOLEAN)((CurVal & ReqVal) != 0);
        default:                return TRUE;
    }
}

NTSTATUS NTAPI RtlVerifyVersionInfo(
    IN PRTL_OSVERSIONINFOEXW VersionInfo,
    IN ULONG TypeMask,
    IN ULONGLONG ConditionMask
    )
{
    if (!VersionInfo) return STATUS_INVALID_PARAMETER;

    RTL_OSVERSIONINFOEXW cur;
    RtlZeroMemory(&cur, sizeof(cur));
    cur.dwOSVersionInfoSize = sizeof(cur);
    RtlGetVersion((PRTL_OSVERSIONINFOW)&cur);

    /* Helper: VerSetConditionMask packs 3 bits per type index (0..7):
     * bit 0=MINOR(0x01), 1=MAJOR(0x02), 2=BUILD(0x04), 3=PLATFORM(0x08),
     * 4=SPMINOR(0x10), 5=SPMAJOR(0x20), 6=SUITE(0x40), 7=PRODUCT_TYPE(0x80) */
    ULONG cMajor   = (ULONG)((ConditionMask >> (1 * 3)) & 7ULL);
    ULONG cMinor   = (ULONG)((ConditionMask >> (0 * 3)) & 7ULL);
    ULONG cBuild   = (ULONG)((ConditionMask >> (2 * 3)) & 7ULL);
    ULONG cPlat    = (ULONG)((ConditionMask >> (3 * 3)) & 7ULL);
    ULONG cSpMinor = (ULONG)((ConditionMask >> (4 * 3)) & 7ULL);
    ULONG cSpMajor = (ULONG)((ConditionMask >> (5 * 3)) & 7ULL);
    ULONG cSuite   = (ULONG)((ConditionMask >> (6 * 3)) & 7ULL);
    ULONG cProd    = (ULONG)((ConditionMask >> (7 * 3)) & 7ULL);

    /* Hierarchical check for Major -> Minor -> SP Major -> SP Minor (matching Windows NT rules) */
    if (TypeMask & (VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR | VER_SERVICEPACKMINOR)) {
        BOOLEAN decided = FALSE;
        if (TypeMask & VER_MAJORVERSION) {
            if (!RtlpCompareVersionField(cur.dwMajorVersion, VersionInfo->dwMajorVersion, cMajor))
                return STATUS_REVISION_MISMATCH;
            if (cur.dwMajorVersion != VersionInfo->dwMajorVersion &&
                (cMajor == VER_GREATER || cMajor == VER_GREATER_EQUAL || cMajor == VER_LESS || cMajor == VER_LESS_EQUAL))
                decided = TRUE;
        }
        if (!decided && (TypeMask & VER_MINORVERSION)) {
            if (!RtlpCompareVersionField(cur.dwMinorVersion, VersionInfo->dwMinorVersion, cMinor))
                return STATUS_REVISION_MISMATCH;
            if (cur.dwMinorVersion != VersionInfo->dwMinorVersion &&
                (cMinor == VER_GREATER || cMinor == VER_GREATER_EQUAL || cMinor == VER_LESS || cMinor == VER_LESS_EQUAL))
                decided = TRUE;
        }
        if (!decided && (TypeMask & VER_SERVICEPACKMAJOR)) {
            if (!RtlpCompareVersionField(cur.wServicePackMajor, VersionInfo->wServicePackMajor, cSpMajor))
                return STATUS_REVISION_MISMATCH;
            if (cur.wServicePackMajor != VersionInfo->wServicePackMajor &&
                (cSpMajor == VER_GREATER || cSpMajor == VER_GREATER_EQUAL || cSpMajor == VER_LESS || cSpMajor == VER_LESS_EQUAL))
                decided = TRUE;
        }
        if (!decided && (TypeMask & VER_SERVICEPACKMINOR)) {
            if (!RtlpCompareVersionField(cur.wServicePackMinor, VersionInfo->wServicePackMinor, cSpMinor))
                return STATUS_REVISION_MISMATCH;
        }
    }

    if ((TypeMask & VER_BUILDNUMBER) &&
        !RtlpCompareVersionField(cur.dwBuildNumber, VersionInfo->dwBuildNumber, cBuild)) {
        return STATUS_REVISION_MISMATCH;
    }
    if ((TypeMask & VER_PLATFORMID) &&
        !RtlpCompareVersionField(cur.dwPlatformId, VersionInfo->dwPlatformId, cPlat)) {
        return STATUS_REVISION_MISMATCH;
    }
    if ((TypeMask & VER_SUITENAME) &&
        !RtlpCompareVersionField(cur.wSuiteMask, VersionInfo->wSuiteMask, cSuite)) {
        return STATUS_REVISION_MISMATCH;
    }
    if ((TypeMask & VER_PRODUCT_TYPE) &&
        !RtlpCompareVersionField(cur.wProductType, VersionInfo->wProductType, cProd)) {
        return STATUS_REVISION_MISMATCH;
    }

    return STATUS_SUCCESS;
}

_Static_assert(__builtin_offsetof(TEB, TlsSlots) == 0x1480, "Win64 TEB.TlsSlots must be at 0x1480");
_Static_assert(__builtin_offsetof(TEB, ReservedForOle) == 0x1758, "Win64 TEB.ReservedForOle must be at 0x1758");
_Static_assert(sizeof(TEB) <= 8192, "TEB must fit inside 2-page (8 KB) allocation");

NTSTATUS NTAPI RtlGetLastNtStatus(VOID) {
    PTEB Teb = NtCurrentTeb();
    return Teb ? Teb->LastStatusValue : STATUS_SUCCESS;
}

NTSTATUS NTAPI NtOpenKeyEx(
    OUT PHANDLE KeyHandle,
    IN ACCESS_MASK DesiredAccess,
    IN POBJECT_ATTRIBUTES ObjectAttributes,
    IN ULONG OpenOptions)
{
    (VOID)OpenOptions;
    return NtOpenKey(KeyHandle, DesiredAccess, ObjectAttributes);
}

NTSTATUS NTAPI ZwOpenKeyEx(
    OUT PHANDLE KeyHandle,
    IN ACCESS_MASK DesiredAccess,
    IN POBJECT_ATTRIBUTES ObjectAttributes,
    IN ULONG OpenOptions)
{
    (VOID)OpenOptions;
    return NtOpenKey(KeyHandle, DesiredAccess, ObjectAttributes);
}

VOID RtlpGetStackLimits(OUT PULONG_PTR LowLimit, OUT PULONG_PTR HighLimit) {
    PTEB Teb = NtCurrentTeb();
    if (LowLimit)  *LowLimit  = Teb ? (ULONG_PTR)Teb->NtTib.StackLimit : 0;
    if (HighLimit) *HighLimit = Teb ? (ULONG_PTR)Teb->NtTib.StackBase  : 0;
}

static VOID nt_display_ascii(const char *s, ULONG len) {
    WCHAR wbuf[256];
    ULONG pos = 0;
    while (pos < len) {
        ULONG chunk = (len - pos < 250) ? (len - pos) : 250;
        for (ULONG i = 0; i < chunk; i++) wbuf[i] = (WCHAR)(unsigned char)s[pos + i];
        wbuf[chunk] = 0;
        UNICODE_STRING us;
        us.Buffer = wbuf;
        us.Length = (USHORT)(chunk * sizeof(WCHAR));
        us.MaximumLength = (USHORT)((chunk + 1) * sizeof(WCHAR));
        NtDisplayString(&us);
        pos += chunk;
    }
}

NTSTATUS DebugPrint(IN PSTRING Output) {
    if (Output && Output->Buffer && Output->Length) {
        nt_display_ascii(Output->Buffer, Output->Length);
    }
    return STATUS_SUCCESS;
}

ULONG DebugPrompt(IN PSTRING Output, IN PSTRING Input) {
    DebugPrint(Output);
    if (Input && Input->Buffer && Input->MaximumLength > 0) {
        Input->Buffer[0] = 'i';
        Input->Length = 1;
        return 1;
    }
    return 0;
}

ULONG DbgPrompt(IN PCH PromptString, OUT PCH ResponseString, IN ULONG MaximumResponseLength) {
    STRING Out, In;
    Out.Buffer = PromptString;
    Out.Length = PromptString ? (USHORT)strlen(PromptString) : 0;
    Out.MaximumLength = Out.Length;
    In.Buffer = ResponseString;
    In.Length = 0;
    In.MaximumLength = (USHORT)MaximumResponseLength;
    return DebugPrompt(&Out, &In);
}

VOID DbgBreakPoint(VOID) {
    const char msg[] = "[NTDLL ARM64 DbgBreakPoint]\n";
    nt_display_ascii(msg, sizeof(msg) - 1);
}

VOID DbgUserBreakPoint(VOID) {
    DbgBreakPoint();
}

VOID DebugLoadImageSymbols(IN PSTRING Name, IN PVOID Info) {
    (VOID)Name; (VOID)Info;
}

VOID DebugUnLoadImageSymbols(IN PSTRING Name, IN PVOID Info) {
    (VOID)Name; (VOID)Info;
}

VOID DbgLoadImageSymbols(IN PSTRING Name, IN PVOID Base, IN ULONG Pid) {
    (VOID)Name; (VOID)Base; (VOID)Pid;
}

VOID DbgUnLoadImageSymbols(IN PSTRING Name, IN PVOID Base, IN ULONG Pid) {
    (VOID)Name; (VOID)Base; (VOID)Pid;
}

ULONG DbgPrint(IN PCH Format, ...) {
    CHAR buf[512];
    va_list ap;
    va_start(ap, Format);
    int n = _vsnprintf(buf, sizeof(buf) - 1, Format, ap);
    va_end(ap);
    if (n > 0) {
        buf[n] = '\0';
        nt_display_ascii(buf, (ULONG)n);
    }
    return 0;
}

/* ============================================================================
 * Freestanding User-Mode CRT Exported by NTDLL.DLL
 * ============================================================================ */

unsigned short _ctype[257] = {
    0,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x28,0x28,0x28,0x28,0x28,0x20,0x20,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,
    0x48,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,
    0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x10,0x10,0x10,0x10,0x10,0x10,
    0x10,0x81,0x81,0x81,0x81,0x81,0x81,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
    0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x10,0x10,0x10,0x10,0x10,
    0x10,0x82,0x82,0x82,0x82,0x82,0x82,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
    0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x10,0x10,0x10,0x10,0x20
};
unsigned short *_pctype = &_ctype[1];

#undef toupper
#undef tolower
#undef towupper
#undef towlower
#undef isdigit
#undef isspace
#undef isalpha
#undef isalnum
#undef isxdigit
#undef isprint
#undef islower
#undef isupper
#undef iswalpha
#undef iswctype

int toupper(int c) { return (c >= 'a' && c <= 'z') ? (c - 32) : c; }
int tolower(int c) { return (c >= 'A' && c <= 'Z') ? (c + 32) : c; }
wchar_t towupper(wchar_t c) { return (c >= 'a' && c <= 'z') ? (wchar_t)(c - 32) : c; }
wchar_t towlower(wchar_t c) { return (c >= 'A' && c <= 'Z') ? (wchar_t)(c + 32) : c; }
int isdigit(int c) { return (c >= '0' && c <= '9'); }
int isspace(int c) { return (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'); }
int isupper(int c) { return (c >= 'A' && c <= 'Z'); }
int islower(int c) { return (c >= 'a' && c <= 'z'); }
int isalpha(int c) { return isupper(c) || islower(c); }
int isalnum(int c) { return isalpha(c) || isdigit(c); }
int isxdigit(int c) { return isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
int isprint(int c) { return (c >= 0x20 && c <= 0x7E); }
int iswalpha(wchar_t c) { return (c < 128) ? isalpha((int)c) : 0; }
int iswdigit(wchar_t c) { return (c >= '0' && c <= '9'); }
int iswctype(wchar_t c, unsigned short desc) { return (c < 256) ? ((_pctype[c] & desc) != 0) : 0; }

void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    if (d == s || n == 0) return dst;
    if (d < s || d >= s + n) {
        while (n--) *d++ = *s++;
    } else {
        d += n; s += n;
        while (n--) *--d = *--s;
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    while (n--) *d++ = (unsigned char)c;
    return dst;
}

void *memchr(const void *s, int c, size_t n) {
    const unsigned char *p = (const unsigned char *)s;
    while (n--) {
        if (*p == (unsigned char)c) return (void *)p;
        p++;
    }
    return NULL;
}

void *_memccpy(void *dst, const void *src, int c, unsigned int n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) {
        unsigned char ch = *s++;
        *d++ = ch;
        if (ch == (unsigned char)c) return d;
    }
    return NULL;
}

int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    while (n--) {
        if (*x != *y) return (int)*x - (int)*y;
        x++; y++;
    }
    return 0;
}

int _memicmp(const void *a, const void *b, unsigned int n) {
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    while (n--) {
        int ca = tolower(*x++), cb = tolower(*y++);
        if (ca != cb) return ca - cb;
    }
    return 0;
}

size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
char *strcpy(char *d, const char *s) { char *r = d; while ((*d++ = *s++) != 0) {} return r; }
char *strncpy(char *d, const char *s, size_t n) { char *r = d; while (n && *s) { *d++ = *s++; n--; } while (n--) *d++ = 0; return r; }
char *strcat(char *d, const char *s) { char *r = d; while (*d) d++; while ((*d++ = *s++) != 0) {} return r; }
char *strncat(char *d, const char *s, size_t n) { char *r = d; while (*d) d++; while (n-- && *s) *d++ = *s++; *d = 0; return r; }
int strcmp(const char *a, const char *b) { while (*a && (*a == *b)) { a++; b++; } return (int)(unsigned char)*a - (int)(unsigned char)*b; }
int strncmp(const char *a, const char *b, size_t n) { while (n--) { if (*a != *b || !*a) return (int)(unsigned char)*a - (int)(unsigned char)*b; a++; b++; } return 0; }
int _stricmp(const char *a, const char *b) { while (*a && *b) { int ca = tolower((unsigned char)*a), cb = tolower((unsigned char)*b); if (ca != cb) return ca - cb; a++; b++; } return tolower((unsigned char)*a) - tolower((unsigned char)*b); }
int _strcmpi(const char *a, const char *b) { return _stricmp(a, b); }
int _strnicmp(const char *a, const char *b, size_t n) { while (n--) { int ca = tolower((unsigned char)*a), cb = tolower((unsigned char)*b); if (ca != cb || !ca) return ca - cb; a++; b++; } return 0; }
char *strchr(const char *s, int c) { while (*s) { if (*s == (char)c) return (char *)s; s++; } return (c == 0) ? (char *)s : NULL; }
char *strrchr(const char *s, int c) { const char *l = NULL; do { if (*s == (char)c) l = s; } while (*s++); return (char *)l; }
char *strstr(const char *h, const char *n) { if (!*n) return (char *)h; size_t nl = strlen(n); while (*h) { if (strncmp(h, n, nl) == 0) return (char *)h; h++; } return NULL; }
size_t strspn(const char *s, const char *acc) { size_t n = 0; while (s[n] && strchr(acc, s[n])) n++; return n; }
size_t strcspn(const char *s, const char *rej) { size_t n = 0; while (s[n] && !strchr(rej, s[n])) n++; return n; }
char *strpbrk(const char *s, const char *acc) { while (*s) { if (strchr(acc, *s)) return (char *)s; s++; } return NULL; }
char *_strupr(char *s) { char *p = s; while (*p) { *p = (char)toupper((unsigned char)*p); p++; } return s; }
char *_strlwr(char *s) { char *p = s; while (*p) { *p = (char)tolower((unsigned char)*p); p++; } return s; }

size_t wcslen(const wchar_t *s) { size_t n = 0; while (s[n]) n++; return n; }
wchar_t *wcscpy(wchar_t *d, const wchar_t *s) { wchar_t *r = d; while ((*d++ = *s++) != 0) {} return r; }
wchar_t *wcsncpy(wchar_t *d, const wchar_t *s, size_t n) { wchar_t *r = d; while (n && *s) { *d++ = *s++; n--; } while (n--) *d++ = 0; return r; }
wchar_t *wcscat(wchar_t *d, const wchar_t *s) { wchar_t *r = d; while (*d) d++; while ((*d++ = *s++) != 0) {} return r; }
wchar_t *wcsncat(wchar_t *d, const wchar_t *s, size_t n) { wchar_t *r = d; while (*d) d++; while (n-- && *s) *d++ = *s++; *d = 0; return r; }
int wcscmp(const wchar_t *a, const wchar_t *b) { while (*a && (*a == *b)) { a++; b++; } return (int)*a - (int)*b; }
int wcsncmp(const wchar_t *a, const wchar_t *b, size_t n) { while (n--) { if (*a != *b || !*a) return (int)*a - (int)*b; a++; b++; } return 0; }
int _wcsicmp(const wchar_t *a, const wchar_t *b) { while (*a && *b) { int ca = towlower(*a), cb = towlower(*b); if (ca != cb) return ca - cb; a++; b++; } return (int)towlower(*a) - (int)towlower(*b); }
int _wcsnicmp(const wchar_t *a, const wchar_t *b, size_t n) { while (n--) { int ca = towlower(*a), cb = towlower(*b); if (ca != cb || !ca) return ca - cb; a++; b++; } return 0; }
wchar_t *wcschr(const wchar_t *s, wchar_t c) { while (*s) { if (*s == c) return (wchar_t *)s; s++; } return (c == 0) ? (wchar_t *)s : NULL; }
wchar_t *wcsrchr(const wchar_t *s, wchar_t c) { const wchar_t *l = NULL; do { if (*s == c) l = s; } while (*s++); return (wchar_t *)l; }
wchar_t *wcsstr(const wchar_t *h, const wchar_t *n) { if (!*n) return (wchar_t *)h; size_t nl = wcslen(n); while (*h) { if (wcsncmp(h, n, nl) == 0) return (wchar_t *)h; h++; } return NULL; }
size_t wcsspn(const wchar_t *s, const wchar_t *acc) { size_t n = 0; while (s[n] && wcschr(acc, s[n])) n++; return n; }
size_t wcscspn(const wchar_t *s, const wchar_t *rej) { size_t n = 0; while (s[n] && !wcschr(rej, s[n])) n++; return n; }
wchar_t *wcspbrk(const wchar_t *s, const wchar_t *acc) { while (*s) { if (wcschr(acc, *s)) return (wchar_t *)s; s++; } return NULL; }
wchar_t *_wcsupr(wchar_t *s) { wchar_t *p = s; while (*p) { *p = towupper(*p); p++; } return s; }
wchar_t *_wcslwr(wchar_t *s) { wchar_t *p = s; while (*p) { *p = towlower(*p); p++; } return s; }

static wchar_t *g_wcstok_state = NULL;
wchar_t *wcstok(wchar_t *s, const wchar_t *delim) {
    if (!s) s = g_wcstok_state;
    if (!s) return NULL;
    s += wcsspn(s, delim);
    if (!*s) { g_wcstok_state = NULL; return NULL; }
    wchar_t *tok = s;
    s = wcspbrk(tok, delim);
    if (s) { *s++ = 0; g_wcstok_state = s; } else { g_wcstok_state = NULL; }
    return tok;
}

unsigned long wcstoul(const wchar_t *nptr, wchar_t **endptr, int base) {
    const wchar_t *s = nptr;
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') s++;
    int neg = 0;
    if (*s == '-') { neg = 1; s++; } else if (*s == '+') s++;
    if ((base == 0 || base == 16) && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
    else if (base == 0 && s[0] == '0') { base = 8; s++; }
    else if (base == 0) base = 10;
    unsigned long acc = 0;
    while (*s) {
        int d = -1;
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (*s >= 'a' && *s <= 'z') d = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'Z') d = *s - 'A' + 10;
        if (d < 0 || d >= base) break;
        acc = acc * (unsigned long)base + (unsigned long)d;
        s++;
    }
    if (endptr) *endptr = (wchar_t *)s;
    return neg ? (unsigned long)(-(long)acc) : acc;
}
long wcstol(const wchar_t *nptr, wchar_t **endptr, int base) { return (long)wcstoul(nptr, endptr, base); }

size_t mbstowcs(wchar_t *dst, const char *src, size_t max) {
    size_t i = 0;
    while (i < max && src[i]) {
        if (dst) dst[i] = (wchar_t)(unsigned char)src[i];
        i++;
    }
    if (dst && i < max) dst[i] = 0;
    return i;
}

size_t wcstombs(char *dst, const wchar_t *src, size_t max) {
    size_t i = 0;
    while (i < max && src[i]) {
        if (dst) dst[i] = (char)(src[i] & 0xFF);
        i++;
    }
    if (dst && i < max) dst[i] = 0;
    return i;
}

long atol(const char *s) {
    long v = 0; int neg = 0;
    while (isspace((unsigned char)*s)) s++;
    if (*s == '-') { neg = 1; s++; } else if (*s == '+') s++;
    while (isdigit((unsigned char)*s)) { v = v * 10 + (*s - '0'); s++; }
    return neg ? -v : v;
}
int atoi(const char *s) { return (int)atol(s); }

char *_ultoa(unsigned long val, char *buf, int radix) {
    const char *dg = "0123456789abcdefghijklmnopqrstuvwxyz";
    char tmp[36]; int i = 0;
    if (radix < 2 || radix > 36) radix = 10;
    if (val == 0) tmp[i++] = '0';
    else while (val) { tmp[i++] = dg[val % (unsigned long)radix]; val /= (unsigned long)radix; }
    int j = 0; while (i > 0) buf[j++] = tmp[--i]; buf[j] = '\0';
    return buf;
}
char *_ltoa(long val, char *buf, int radix) {
    if (radix == 10 && val < 0) { buf[0] = '-'; _ultoa((unsigned long)(-val), buf + 1, 10); return buf; }
    return _ultoa((unsigned long)val, buf, radix);
}
char *_itoa(int val, char *buf, int radix) { return _ltoa((long)val, buf, radix); }

void _splitpath(const char *path, char *drive, char *dir, char *fname, char *ext) {
    if (drive) drive[0] = 0;
    if (dir) dir[0] = 0;
    if (fname) fname[0] = 0;
    if (ext) ext[0] = 0;
    if (!path) return;
    if (path[0] && path[1] == ':') {
        if (drive) { drive[0] = path[0]; drive[1] = ':'; drive[2] = 0; }
        path += 2;
    }
    const char *last_slash = NULL, *last_dot = NULL;
    for (const char *p = path; *p; p++) {
        if (*p == '\\' || *p == '/') last_slash = p + 1;
        else if (*p == '.') last_dot = p;
    }
    if (last_slash) {
        size_t n = (size_t)(last_slash - path);
        if (dir) { memcpy(dir, path, n); dir[n] = 0; }
        path = last_slash;
    }
    if (last_dot && last_dot >= path) {
        size_t n = (size_t)(last_dot - path);
        if (fname) { memcpy(fname, path, n); fname[n] = 0; }
        if (ext) strcpy(ext, last_dot);
    } else {
        if (fname) strcpy(fname, path);
    }
}

void qsort(void *base, size_t num, size_t size, int (*cmp)(const void *, const void *)) {
    unsigned char *b = (unsigned char *)base;
    for (size_t i = 1; i < num; i++) {
        size_t j = i;
        while (j > 0 && cmp(b + (j - 1) * size, b + j * size) > 0) {
            for (size_t k = 0; k < size; k++) {
                unsigned char t = b[(j - 1) * size + k];
                b[(j - 1) * size + k] = b[j * size + k];
                b[j * size + k] = t;
            }
            j--;
        }
    }
}

/* Format engine supporting NT %Z, %wZ, %ws, %s, %d, %u, %x, %X, %p, %c */
static void put_ch(char *buf, size_t cap, size_t *pos, char ch) {
    if (*pos + 1 < cap) buf[*pos] = ch;
    (*pos)++;
}

int _vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
    size_t pos = 0;
    if (cap == 0) return 0;
    while (*fmt) {
        if (*fmt != '%') { put_ch(buf, cap, &pos, *fmt++); continue; }
        fmt++;
        int zero_pad = 0, left = 0, width = 0, prec = -1;
        while (*fmt == '-' || *fmt == '0' || *fmt == '+' || *fmt == ' ') {
            if (*fmt == '0') zero_pad = 1;
            if (*fmt == '-') left = 1;
            fmt++;
        }
        if (*fmt == '*') { width = va_arg(ap, int); fmt++; }
        else while (*fmt >= '0' && *fmt <= '9') { width = width * 10 + (*fmt++ - '0'); }
        if (*fmt == '.') {
            fmt++; prec = 0;
            if (*fmt == '*') { prec = va_arg(ap, int); fmt++; }
            else while (*fmt >= '0' && *fmt <= '9') { prec = prec * 10 + (*fmt++ - '0'); }
        }
        int is_long = 0, is_wide = 0, is_ll = 0;
        if (*fmt == 'l') { is_long = 1; fmt++; if (*fmt == 'l') { is_ll = 1; fmt++; } }
        else if (*fmt == 'w') { is_wide = 1; fmt++; }
        else if (*fmt == 'h') { fmt++; }
        else if (*fmt == 'I' && fmt[1] == '6' && fmt[2] == '4') { is_ll = 1; fmt += 3; }

        char spec = *fmt ? *fmt++ : '\0';
        if (spec == '%') { put_ch(buf, cap, &pos, '%'); continue; }
        if (spec == 'c' || spec == 'C') {
            char c = (char)va_arg(ap, int);
            put_ch(buf, cap, &pos, c);
            continue;
        }
        if (spec == 'Z') {
            if (is_wide) {
                PUNICODE_STRING us = va_arg(ap, PUNICODE_STRING);
                if (us && us->Buffer) {
                    for (USHORT i = 0; i < us->Length / 2; i++) put_ch(buf, cap, &pos, (char)(us->Buffer[i] & 0xFF));
                }
            } else {
                PANSI_STRING as = va_arg(ap, PANSI_STRING);
                if (as && as->Buffer) {
                    for (USHORT i = 0; i < as->Length; i++) put_ch(buf, cap, &pos, as->Buffer[i]);
                }
            }
            continue;
        }
        if (spec == 's' || spec == 'S') {
            if (is_wide || spec == 'S') {
                const WCHAR *ws = va_arg(ap, const WCHAR *);
                if (!ws) ws = L"(null)";
                int n = 0;
                while (ws[n] && (prec < 0 || n < prec)) n++;
                if (!left) for (int k = n; k < width; k++) put_ch(buf, cap, &pos, ' ');
                for (int k = 0; k < n; k++) put_ch(buf, cap, &pos, (char)(ws[k] & 0xFF));
                if (left) for (int k = n; k < width; k++) put_ch(buf, cap, &pos, ' ');
            } else {
                const char *s = va_arg(ap, const char *);
                if (!s) s = "(null)";
                int n = 0;
                while (s[n] && (prec < 0 || n < prec)) n++;
                if (!left) for (int k = n; k < width; k++) put_ch(buf, cap, &pos, ' ');
                for (int k = 0; k < n; k++) put_ch(buf, cap, &pos, s[k]);
                if (left) for (int k = n; k < width; k++) put_ch(buf, cap, &pos, ' ');
            }
            continue;
        }
        if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'x' || spec == 'X' || spec == 'p' || spec == 'o') {
            unsigned long long uval;
            int neg = 0;
            if (spec == 'p') { uval = (unsigned long long)(ULONG_PTR)va_arg(ap, void *); }
            else if (spec == 'd' || spec == 'i') {
                long long sv = is_ll ? va_arg(ap, long long) : (is_long ? (long long)va_arg(ap, long) : (long long)va_arg(ap, int));
                if (sv < 0) { neg = 1; uval = (unsigned long long)(-sv); } else uval = (unsigned long long)sv;
            } else {
                uval = is_ll ? va_arg(ap, unsigned long long) : (is_long ? (unsigned long long)va_arg(ap, unsigned long) : (unsigned long long)va_arg(ap, unsigned int));
            }
            int base = (spec == 'x' || spec == 'X' || spec == 'p') ? 16 : (spec == 'o' ? 8 : 10);
            const char *dg = (spec == 'X') ? "0123456789ABCDEF" : "0123456789abcdef";
            char tmp[32]; int n = 0;
            if (uval == 0) tmp[n++] = '0';
            else while (uval) { tmp[n++] = dg[uval % (unsigned long long)base]; uval /= (unsigned long long)base; }
            int total = n + (neg ? 1 : 0);
            if (!left && !zero_pad) for (int k = total; k < width; k++) put_ch(buf, cap, &pos, ' ');
            if (neg) put_ch(buf, cap, &pos, '-');
            if (!left && zero_pad) for (int k = total; k < width; k++) put_ch(buf, cap, &pos, '0');
            for (int k = n - 1; k >= 0; k--) put_ch(buf, cap, &pos, tmp[k]);
            if (left) for (int k = total; k < width; k++) put_ch(buf, cap, &pos, ' ');
            continue;
        }
    }
    buf[pos < cap ? pos : cap - 1] = '\0';
    return (int)pos;
}

int vsprintf(char *buf, const char *fmt, va_list ap) { return _vsnprintf(buf, 0x7FFFFFFF, fmt, ap); }
int _snprintf(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = _vsnprintf(buf, cap, fmt, ap); va_end(ap); return r;
}
int sprintf(char *buf, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = _vsnprintf(buf, 0x7FFFFFFF, fmt, ap); va_end(ap); return r;
}
static void put_wch(wchar_t *buf, size_t cap, size_t *pos, wchar_t c) {
    if (*pos + 1 < cap) buf[*pos] = c;
    (*pos)++;
}

static int ntdll_vsnwprintf(wchar_t *buf, size_t cap, const wchar_t *fmt, va_list ap) {
    if (!buf || cap == 0) return 0;
    size_t pos = 0;
    while (*fmt) {
        if (*fmt != L'%') { put_wch(buf, cap, &pos, *fmt++); continue; }
        fmt++;
        if (*fmt == L'%') { put_wch(buf, cap, &pos, *fmt++); continue; }
        int left = 0, zero_pad = 0, width = 0, prec = -1;
        while (*fmt == L'-' || *fmt == L'0' || *fmt == L'+' || *fmt == L' ' || *fmt == L'#') {
            if (*fmt == L'-') left = 1;
            else if (*fmt == L'0') zero_pad = 1;
            fmt++;
        }
        if (*fmt == L'*') { width = va_arg(ap, int); fmt++; }
        else while (*fmt >= L'0' && *fmt <= L'9') width = width * 10 + (*fmt++ - L'0');
        if (*fmt == L'.') {
            fmt++; prec = 0;
            if (*fmt == L'*') { prec = va_arg(ap, int); fmt++; }
            else while (*fmt >= L'0' && *fmt <= L'9') prec = prec * 10 + (*fmt++ - L'0');
        }
        int is_long = 0, is_ll = 0, is_short = 0, is_wide = 0;
        if (*fmt == L'h') { is_short = 1; fmt++; }
        else if (*fmt == L'w') { is_wide = 1; fmt++; }
        else if (*fmt == L'l') { is_long = 1; fmt++; if (*fmt == L'l') { is_ll = 1; fmt++; } }
        else if (*fmt == L'I') {
            fmt++;
            if (*fmt == L'6' && fmt[1] == L'4') { is_ll = 1; fmt += 2; }
            else if (*fmt == L'3' && fmt[1] == L'2') { fmt += 2; }
        }
        wchar_t spec = *fmt ? *fmt++ : 0;
        if (spec == L'c' || spec == L'C') {
            wchar_t ch = (wchar_t)va_arg(ap, int);
            if (!left) for (int k = 1; k < width; k++) put_wch(buf, cap, &pos, L' ');
            put_wch(buf, cap, &pos, ch);
            if (left) for (int k = 1; k < width; k++) put_wch(buf, cap, &pos, L' ');
            continue;
        }
        if (spec == L's' || spec == L'S') {
            int narrow = (spec == L'S') ? (!is_long && !is_wide) : is_short;
            if (narrow) {
                const char *s = va_arg(ap, const char *);
                if (!s) s = "(null)";
                int n = 0;
                while (s[n] && (prec < 0 || n < prec)) n++;
                if (!left) for (int k = n; k < width; k++) put_wch(buf, cap, &pos, L' ');
                for (int k = 0; k < n; k++) put_wch(buf, cap, &pos, (wchar_t)(unsigned char)s[k]);
                if (left) for (int k = n; k < width; k++) put_wch(buf, cap, &pos, L' ');
            } else {
                const wchar_t *ws = va_arg(ap, const wchar_t *);
                if (!ws) ws = L"(null)";
                int n = 0;
                while (ws[n] && (prec < 0 || n < prec)) n++;
                if (!left) for (int k = n; k < width; k++) put_wch(buf, cap, &pos, L' ');
                for (int k = 0; k < n; k++) put_wch(buf, cap, &pos, ws[k]);
                if (left) for (int k = n; k < width; k++) put_wch(buf, cap, &pos, L' ');
            }
            continue;
        }
        if (spec == L'd' || spec == L'i' || spec == L'u' || spec == L'x' || spec == L'X' || spec == L'p' || spec == L'o') {
            unsigned long long uval;
            int neg = 0;
            if (spec == L'p') { uval = (unsigned long long)(ULONG_PTR)va_arg(ap, void *); }
            else if (spec == L'd' || spec == L'i') {
                long long sv = is_ll ? va_arg(ap, long long) : (is_long ? (long long)va_arg(ap, long) : (long long)va_arg(ap, int));
                if (sv < 0) { neg = 1; uval = (unsigned long long)(-sv); } else uval = (unsigned long long)sv;
            } else {
                uval = is_ll ? va_arg(ap, unsigned long long) : (is_long ? (unsigned long long)va_arg(ap, unsigned long) : (unsigned long long)va_arg(ap, unsigned int));
            }
            int base = (spec == L'x' || spec == L'X' || spec == L'p') ? 16 : (spec == L'o' ? 8 : 10);
            const wchar_t *dg = (spec == L'X') ? L"0123456789ABCDEF" : L"0123456789abcdef";
            wchar_t tmp[32]; int n = 0;
            if (uval == 0) tmp[n++] = L'0';
            else while (uval) { tmp[n++] = dg[uval % (unsigned long long)base]; uval /= (unsigned long long)base; }
            int total = n + (neg ? 1 : 0);
            if (!left && !zero_pad) for (int k = total; k < width; k++) put_wch(buf, cap, &pos, L' ');
            if (neg) put_wch(buf, cap, &pos, L'-');
            if (!left && zero_pad) for (int k = total; k < width; k++) put_wch(buf, cap, &pos, L'0');
            for (int k = n - 1; k >= 0; k--) put_wch(buf, cap, &pos, tmp[k]);
            if (left) for (int k = total; k < width; k++) put_wch(buf, cap, &pos, L' ');
            continue;
        }
    }
    buf[pos < cap ? pos : cap - 1] = 0;
    return (int)pos;
}

int _snwprintf(wchar_t *buf, size_t cap, const wchar_t *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int n = ntdll_vsnwprintf(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}
int swprintf(wchar_t *buf, const wchar_t *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int n = ntdll_vsnwprintf(buf, 0x7FFFFFFF, fmt, ap);
    va_end(ap);
    return n;
}

int sscanf(const char *str, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int count = 0;
    while (*fmt && *str) {
        if (isspace((unsigned char)*fmt)) { while (isspace((unsigned char)*str)) str++; fmt++; continue; }
        if (*fmt != '%') { if (*str != *fmt) break; str++; fmt++; continue; }
        fmt++;
        int is_long = 0;
        if (*fmt == 'l') { is_long = 1; fmt++; }
        char spec = *fmt++;
        while (isspace((unsigned char)*str)) str++;
        if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'x' || spec == 'X') {
            int base = (spec == 'x' || spec == 'X') ? 16 : 10;
            int neg = 0;
            if (*str == '-') { neg = 1; str++; } else if (*str == '+') str++;
            if (base == 16 && str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) str += 2;
            unsigned long v = 0; int any = 0;
            while (*str) {
                int d = -1;
                if (*str >= '0' && *str <= '9') d = *str - '0';
                else if (base == 16 && *str >= 'a' && *str <= 'f') d = *str - 'a' + 10;
                else if (base == 16 && *str >= 'A' && *str <= 'F') d = *str - 'A' + 10;
                if (d < 0 || d >= base) break;
                v = v * (unsigned long)base + (unsigned long)d; str++; any = 1;
            }
            if (!any) break;
            if (is_long) *va_arg(ap, long *) = neg ? -(long)v : (long)v;
            else *va_arg(ap, int *) = neg ? -(int)v : (int)v;
            count++;
        } else if (spec == 's') {
            char *dst = va_arg(ap, char *);
            while (*str && !isspace((unsigned char)*str)) *dst++ = *str++;
            *dst = 0; count++;
        }
    }
    va_end(ap);
    return count;
}

/* Basic math routines exported by NTDLL */
int abs(int x) { return x < 0 ? -x : x; }
long labs(long x) { return x < 0 ? -x : x; }
double fabs(double x) { return x < 0.0 ? -x : x; }
double floor(double x) {
    long long i = (long long)x;
    return (x < (double)i) ? (double)(i - 1) : (double)i;
}
double ceil(double x) {
    long long i = (long long)x;
    return (x > (double)i) ? (double)(i + 1) : (double)i;
}
double sqrt(double x) {
    if (x <= 0.0) return 0.0;
    double r;
    __asm__ volatile("fsqrt %d0, %d1" : "=w"(r) : "w"(x));
    return r;
}
double sin(double x) {
    const double PI = 3.14159265358979323846;
    while (x > PI) x -= 2.0 * PI;
    while (x < -PI) x += 2.0 * PI;
    double x2 = x * x, term = x, sum = x;
    for (int i = 1; i <= 9; i++) {
        term = -term * x2 / ((2 * i) * (2 * i + 1));
        sum += term;
    }
    return sum;
}
double cos(double x) { return sin(x + 1.57079632679489661923); }
double tan(double x) { double c = cos(x); return c == 0.0 ? 0.0 : sin(x) / c; }
double atan(double x) {
    int neg = 0, inv = 0;
    if (x < 0.0) { neg = 1; x = -x; }
    if (x > 1.0) { inv = 1; x = 1.0 / x; }
    double x2 = x * x, term = x, sum = x;
    for (int i = 1; i <= 15; i++) {
        term = -term * x2;
        sum += term / (2 * i + 1);
    }
    if (inv) sum = 1.57079632679489661923 - sum;
    return neg ? -sum : sum;
}
double log(double x) {
    if (x <= 0.0) return -1e300;
    int k = 0;
    while (x > 1.5) { x *= 0.5; k++; }
    while (x < 0.75) { x *= 2.0; k--; }
    double y = (x - 1.0) / (x + 1.0), y2 = y * y, term = y, sum = y;
    for (int i = 1; i <= 15; i++) { term *= y2; sum += term / (2 * i + 1); }
    return 2.0 * sum + (double)k * 0.69314718055994530942;
}
static double exp_internal(double x) {
    if (x > 700.0) return 1e300;
    if (x < -700.0) return 0.0;
    int k = (int)(x / 0.69314718055994530942);
    double r = x - (double)k * 0.69314718055994530942;
    double term = 1.0, sum = 1.0;
    for (int i = 1; i <= 18; i++) { term = term * r / (double)i; sum += term; }
    while (k > 0) { sum *= 2.0; k--; }
    while (k < 0) { sum *= 0.5; k++; }
    return sum;
}
double pow(double x, double y) {
    if (y == 0.0) return 1.0;
    if (x == 0.0) return 0.0;
    if (x < 0.0) {
        long long iy = (long long)y;
        double r = exp_internal(y * log(-x));
        return (iy & 1) ? -r : r;
    }
    return exp_internal(y * log(x));
}
