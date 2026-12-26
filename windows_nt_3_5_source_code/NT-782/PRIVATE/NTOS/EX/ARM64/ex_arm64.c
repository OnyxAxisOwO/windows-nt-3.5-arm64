/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 Port for Windows NT 3.5 (Build 782)

Module Name:

    ex_arm64.c

Abstract:

    ARM64 Executive architecture-specific routines:
    - Interlocked operations (atomic fetch/add/exchange + list/slist ops)
    - Fast mutexes (ExAcquireFastMutex, ExReleaseFastMutex, ExTryToAcquireFastMutex, Unsafe)
    - User buffer probing (ProbeForRead, ProbeForWrite)
    - Status / exception raising (ExRaiseStatus, ExRaiseAccessViolation, ExRaiseDatatypeMisalignment)
    - Event pair fast syscalls and NtGetTickCount

--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "exp.h"

int _fltused = 0;

/* Global spinlocks used across Executive / IO / CC / LPC / PS */
KSPIN_LOCK ExpResourceSpinLock = 0;
KSPIN_LOCK ExpEnvironmentLock = 0;
KSPIN_LOCK ExpEventPairLock = 0;
KSPIN_LOCK ExpLuidLock = 0;
KSPIN_LOCK NonPagedPoolLock = 0;
KSPIN_LOCK PoolTraceLock = 0;
KSPIN_LOCK CcDeferredWriteSpinLock = 0;
KSPIN_LOCK CcMasterSpinLock = 0;
KSPIN_LOCK CcWorkQueueSpinlock = 0;
KSPIN_LOCK CcVacbSpinLock = 0;
KSPIN_LOCK IopErrorLogAllocationLock = 0;
KSPIN_LOCK IopMdlLock = 0;
KSPIN_LOCK IopDatabaseLock = 0;
KSPIN_LOCK IopSmallIrpLock = 0;
KSPIN_LOCK IopLargeIrpLock = 0;
KSPIN_LOCK IopCancelSpinLock = 0;
KSPIN_LOCK IopVpbSpinLock = 0;
KSPIN_LOCK IoStatisticsLock = 0;
KSPIN_LOCK IopFastLockSpinLock = 0;
KSPIN_LOCK IopCompletionLock = 0;
KSPIN_LOCK IopErrorLogLock = 0;
KSPIN_LOCK IopTimerLock = 0;
KSPIN_LOCK LpcpLock = 0;
KSPIN_LOCK PsLoadedModuleSpinLock = 0;
KSPIN_LOCK PspEventPairLock = 0;

INTERLOCKED_RESULT ExArm64InterlockedIncrementLong(IN PLONG Addend) {
    LONG v = __atomic_add_fetch(Addend, 1, __ATOMIC_SEQ_CST);
    return (v == 0) ? ResultZero : ((v < 0) ? ResultNegative : ResultPositive);
}

INTERLOCKED_RESULT ExArm64InterlockedDecrementLong(IN PLONG Addend) {
    LONG v = __atomic_sub_fetch(Addend, 1, __ATOMIC_SEQ_CST);
    return (v == 0) ? ResultZero : ((v < 0) ? ResultNegative : ResultPositive);
}

ULONG ExArm64InterlockedExchangeUlong(IN PULONG Target, IN ULONG Value) {
    return __atomic_exchange_n(Target, Value, __ATOMIC_SEQ_CST);
}

ULONG ExInterlockedAddUlong(IN PULONG Addend, IN ULONG Increment, IN PKSPIN_LOCK Lock) {
    (VOID)Lock;
    return __atomic_fetch_add(Addend, Increment, __ATOMIC_SEQ_CST);
}

LARGE_INTEGER ExInterlockedAddLargeInteger(IN PLARGE_INTEGER Addend, IN LARGE_INTEGER Increment, IN PKSPIN_LOCK Lock) {
    KIRQL OldIrql;
    LARGE_INTEGER Old;
    KeAcquireSpinLock(Lock, &OldIrql);
    Old = *Addend;
    Addend->QuadPart += Increment.QuadPart;
    KeReleaseSpinLock(Lock, OldIrql);
    return Old;
}

VOID ExInterlockedAddLargeStatistic(IN PLARGE_INTEGER Addend, IN ULONG Increment) {
    __atomic_add_fetch(&Addend->QuadPart, (LONGLONG)Increment, __ATOMIC_SEQ_CST);
}

PLIST_ENTRY ExInterlockedInsertHeadList(IN PLIST_ENTRY ListHead, IN PLIST_ENTRY ListEntry, IN PKSPIN_LOCK Lock) {
    KIRQL OldIrql;
    PLIST_ENTRY First;
    KeAcquireSpinLock(Lock, &OldIrql);
    First = IsListEmpty(ListHead) ? NULL : ListHead->Flink;
    InsertHeadList(ListHead, ListEntry);
    KeReleaseSpinLock(Lock, OldIrql);
    return First;
}

PLIST_ENTRY ExInterlockedInsertTailList(IN PLIST_ENTRY ListHead, IN PLIST_ENTRY ListEntry, IN PKSPIN_LOCK Lock) {
    KIRQL OldIrql;
    PLIST_ENTRY Last;
    KeAcquireSpinLock(Lock, &OldIrql);
    Last = IsListEmpty(ListHead) ? NULL : ListHead->Blink;
    InsertTailList(ListHead, ListEntry);
    KeReleaseSpinLock(Lock, OldIrql);
    return Last;
}

PLIST_ENTRY ExInterlockedRemoveHeadList(IN PLIST_ENTRY ListHead, IN PKSPIN_LOCK Lock) {
    KIRQL OldIrql;
    PLIST_ENTRY Entry = NULL;
    KeAcquireSpinLock(Lock, &OldIrql);
    if (!IsListEmpty(ListHead)) {
        Entry = RemoveHeadList(ListHead);
    }
    KeReleaseSpinLock(Lock, OldIrql);
    return Entry;
}

PSINGLE_LIST_ENTRY ExInterlockedPushEntryList(IN PSINGLE_LIST_ENTRY ListHead, IN PSINGLE_LIST_ENTRY ListEntry, IN PKSPIN_LOCK Lock) {
    KIRQL OldIrql;
    PSINGLE_LIST_ENTRY First;
    KeAcquireSpinLock(Lock, &OldIrql);
    First = ListHead->Next;
    ListEntry->Next = First;
    ListHead->Next = ListEntry;
    KeReleaseSpinLock(Lock, OldIrql);
    return First;
}

PSINGLE_LIST_ENTRY ExInterlockedPopEntryList(IN PSINGLE_LIST_ENTRY ListHead, IN PKSPIN_LOCK Lock) {
    KIRQL OldIrql;
    PSINGLE_LIST_ENTRY First;
    KeAcquireSpinLock(Lock, &OldIrql);
    First = ListHead->Next;
    if (First) {
        ListHead->Next = First->Next;
    }
    KeReleaseSpinLock(Lock, OldIrql);
    return First;
}

PSINGLE_LIST_ENTRY Exfi386InterlockedPushEntryList(IN PSINGLE_LIST_ENTRY ListHead, IN PSINGLE_LIST_ENTRY ListEntry, IN PKSPIN_LOCK Lock) {
    return ExInterlockedPushEntryList(ListHead, ListEntry, Lock);
}

PSINGLE_LIST_ENTRY Exfi386InterlockedPopEntryList(IN PSINGLE_LIST_ENTRY ListHead, IN PKSPIN_LOCK Lock) {
    return ExInterlockedPopEntryList(ListHead, Lock);
}

/* Fast Mutexes */
VOID FASTCALL ExAcquireFastMutex(IN PFAST_MUTEX FastMutex) {
    KIRQL OldIrql;
    KeRaiseIrql(APC_LEVEL, &OldIrql);
    if (__atomic_sub_fetch(&FastMutex->Count, 1, __ATOMIC_SEQ_CST) != 0) {
        FastMutex->Contention++;
        KeWaitForSingleObject(&FastMutex->Event, Executive, KernelMode, FALSE, NULL);
    }
    FastMutex->Owner = KeGetCurrentThread();
    FastMutex->OldIrql = OldIrql;
}

VOID FASTCALL ExReleaseFastMutex(IN PFAST_MUTEX FastMutex) {
    KIRQL OldIrql = (KIRQL)FastMutex->OldIrql;
    FastMutex->Owner = NULL;
    if (__atomic_add_fetch(&FastMutex->Count, 1, __ATOMIC_SEQ_CST) <= 0) {
        KeSetEventBoostPriority(&FastMutex->Event, NULL);
    }
    KeLowerIrql(OldIrql);
}

BOOLEAN FASTCALL ExTryToAcquireFastMutex(IN PFAST_MUTEX FastMutex) {
    KIRQL OldIrql;
    LONG Expected = 1;
    KeRaiseIrql(APC_LEVEL, &OldIrql);
    if (__atomic_compare_exchange_n(&FastMutex->Count, &Expected, 0, FALSE, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
        FastMutex->Owner = KeGetCurrentThread();
        FastMutex->OldIrql = OldIrql;
        return TRUE;
    }
    KeLowerIrql(OldIrql);
    return FALSE;
}

VOID FASTCALL ExAcquireFastMutexUnsafe(IN PFAST_MUTEX FastMutex) {
    if (__atomic_sub_fetch(&FastMutex->Count, 1, __ATOMIC_SEQ_CST) != 0) {
        FastMutex->Contention++;
        KeWaitForSingleObject(&FastMutex->Event, Executive, KernelMode, FALSE, NULL);
    }
    FastMutex->Owner = KeGetCurrentThread();
}

VOID FASTCALL ExReleaseFastMutexUnsafe(IN PFAST_MUTEX FastMutex) {
    FastMutex->Owner = NULL;
    if (__atomic_add_fetch(&FastMutex->Count, 1, __ATOMIC_SEQ_CST) <= 0) {
        KeSetEventBoostPriority(&FastMutex->Event, NULL);
    }
}

/* Exception Raising & Probing */
VOID ExRaiseStatus(IN NTSTATUS Status) {
    EXCEPTION_RECORD ExceptionRecord;
    RtlZeroMemory(&ExceptionRecord, sizeof(ExceptionRecord));
    ExceptionRecord.ExceptionCode = Status;
    RtlRaiseException(&ExceptionRecord);
}

VOID ExRaiseAccessViolation(VOID) {
    ExRaiseStatus(STATUS_ACCESS_VIOLATION);
}

VOID ExRaiseDatatypeMisalignment(VOID) {
    ExRaiseStatus(STATUS_DATATYPE_MISALIGNMENT);
}

static BOOLEAN ExpIsValidUserRange(ULONG_PTR Start, ULONG Length) {
    ULONG_PTR End = Start + (ULONG_PTR)Length;
    if (End < Start) return FALSE;
    if (End <= (ULONG_PTR)MM_USER_PROBE_ADDRESS) return TRUE;
    /* High 64-bit User VA window [4 GB, 512 GB - 64 KB) per mm-storage-dev layout */
    if (Start >= 0x100000000ULL && End <= 0x7FFFFF0000ULL) return TRUE;
    return FALSE;
}

#undef ProbeForRead
VOID ProbeForRead(IN PVOID Address, IN ULONG Length, IN ULONG Alignment) {
    if (Length == 0) return;
    ULONG eff_align = Alignment;
    if (eff_align > sizeof(ULONG)) eff_align = sizeof(ULONG);
    if (eff_align > 1 && (((ULONG_PTR)Address & (eff_align - 1)) != 0)) {
        ExRaiseDatatypeMisalignment();
    }
    if (!ExpIsValidUserRange((ULONG_PTR)Address, Length)) {
        ExRaiseAccessViolation();
    }
}

#undef ProbeForWrite
VOID ProbeForWrite(IN PVOID Address, IN ULONG Length, IN ULONG Alignment) {
    if (Length == 0) return;
    ULONG eff_align = Alignment;
    if (eff_align > sizeof(ULONG)) eff_align = sizeof(ULONG);
    if (eff_align > 1 && (((ULONG_PTR)Address & (eff_align - 1)) != 0)) {
        ExRaiseDatatypeMisalignment();
    }
    if (!ExpIsValidUserRange((ULONG_PTR)Address, Length)) {
        ExRaiseAccessViolation();
    }
    /* Touch every page across [Address, Address+Length) so RO/unmapped pages raise AV cleanly */
    volatile UCHAR *p = (volatile UCHAR *)Address;
    ULONG_PTR end = (ULONG_PTR)Address + Length - 1;
    ULONG_PTR cur = (ULONG_PTR)Address;
    while (cur < end) {
        *(volatile UCHAR *)cur = *(volatile UCHAR *)cur;
        cur = (cur & ~(ULONG_PTR)(PAGE_SIZE - 1)) + PAGE_SIZE;
    }
    p[Length - 1] = p[Length - 1];
}

#undef ProbeForWriteHandle
#undef ProbeAndWriteHandle
#undef ProbeForWriteUlong
#undef ProbeForWriteLong
#undef ProbeForWriteUshort
#undef ProbeForWriteBoolean
#undef ProbeForWriteIoStatus

VOID ProbeForWriteHandle(IN PHANDLE Address) { ProbeForWrite(Address, sizeof(HANDLE), sizeof(ULONG)); }
VOID ProbeAndWriteHandle(IN PHANDLE Address, IN HANDLE Value) { ProbeForWriteHandle(Address); *Address = Value; }
VOID ProbeForWriteUlong(IN PULONG Address) { ProbeForWrite(Address, sizeof(ULONG), sizeof(ULONG)); }
VOID ProbeForWriteLong(IN PLONG Address) { ProbeForWrite(Address, sizeof(LONG), sizeof(LONG)); }
VOID ProbeForWriteUshort(IN PUSHORT Address) { ProbeForWrite(Address, sizeof(USHORT), sizeof(USHORT)); }
VOID ProbeForWriteBoolean(IN PBOOLEAN Address) { ProbeForWrite(Address, sizeof(BOOLEAN), 1); }
VOID ProbeForWriteIoStatus(IN PIO_STATUS_BLOCK Address) { ProbeForWrite(Address, sizeof(IO_STATUS_BLOCK), sizeof(ULONG)); }

#undef NtGetTickCount
ULONG NtGetTickCount(VOID) {
    return SharedUserData->TickCountLow;
}

NTSTATUS NtSetHighWaitLowThread(VOID) {
    PETHREAD Thread = PsGetCurrentThread();
    PEEVENT_PAIR EventPair;
    KIRQL OldIrql;
    if (!Thread) return STATUS_NO_EVENT_PAIR;
    ExAcquireSpinLock(&PspEventPairLock, &OldIrql);
    EventPair = Thread->EventPair;
    if (EventPair) {
        ObReferenceObjectByPointer(EventPair, 0, ExEventPairObjectType, KernelMode);
    }
    ExReleaseSpinLock(&PspEventPairLock, OldIrql);
    if (!EventPair) return STATUS_NO_EVENT_PAIR;
    NTSTATUS Status = KeSetHighWaitLowEventPair(&EventPair->KernelEventPair, KeGetPreviousMode());
    ObDereferenceObject(EventPair);
    return Status;
}

NTSTATUS NtSetLowWaitHighThread(VOID) {
    PETHREAD Thread = PsGetCurrentThread();
    PEEVENT_PAIR EventPair;
    KIRQL OldIrql;
    if (!Thread) return STATUS_NO_EVENT_PAIR;
    ExAcquireSpinLock(&PspEventPairLock, &OldIrql);
    EventPair = Thread->EventPair;
    if (EventPair) {
        ObReferenceObjectByPointer(EventPair, 0, ExEventPairObjectType, KernelMode);
    }
    ExReleaseSpinLock(&PspEventPairLock, OldIrql);
    if (!EventPair) return STATUS_NO_EVENT_PAIR;
    NTSTATUS Status = KeSetLowWaitHighEventPair(&EventPair->KernelEventPair, KeGetPreviousMode());
    ObDereferenceObject(EventPair);
    return Status;
}
