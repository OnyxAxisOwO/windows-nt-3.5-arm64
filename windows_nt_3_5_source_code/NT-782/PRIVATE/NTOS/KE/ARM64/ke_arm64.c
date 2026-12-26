/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 Port for Windows NT 3.5 (Build 782)

Module Name:

    ke_arm64.c

Abstract:

    ARM64 (AArch64) architecture-specific NT 3.5 kernel implementation:
    - KiArm64StartupC, KiInitializeKernel, KiArm64IdleLoopC
    - IRQL & software interrupt delivery (PASSIVE, APC, DISPATCH, CLOCK, HIGH)
    - Spinlocks & Dispatcher Database lock/unlock
    - Context switch wrapper (KiSwapThread, KiSwapContextInternal, KiDispatchInterrupt)
    - Thread initialization (KiInitializeContextThread, KiArm64ThreadStartupC)
    - Clock tick update (KeUpdateSystemTime, KeUpdateRunTime)
    - Exception, IRQ, and EL0 SVC #0 System Call dispatch (KiArm64SyncHandler, KiArm64IrqHandler)
    - Interrupt objects, TB/cache flush, context conversion

--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ki.h"
#include "zwapi.h"
#include "stdio.h"

/* External assembly & HAL hooks */
extern VOID KiArm64SwitchStack(PVOID *OldKernelStackPtr, PVOID NewKernelStack);
extern VOID KiArm64ThreadStartup(VOID);
extern VOID KiArm64EnterUserMode(PKTRAP_FRAME UserTrapFrame);
extern VOID HalArm64HandleIrq(PKTRAP_FRAME TrapFrame);
extern VOID ExpInitializeExecutive(IN ULONG Number, IN PLOADER_PARAMETER_BLOCK LoaderBlock);
extern VOID PspUserThreadStartup(IN PKSTART_ROUTINE StartRoutine, IN PVOID StartContext);
extern BOOLEAN MmArm64AccessFault(IN BOOLEAN StoreInstruction, IN PVOID VirtualAddress, IN KPROCESSOR_MODE PreviousMode);
extern NTSTATUS MmArm64GetLastFaultStatus(VOID);
extern BOOLEAN MmArm64ValidateUserBuffer(IN PVOID Address, IN ULONG Length, IN BOOLEAN WriteAccess);
extern BOOLEAN RtlArm64DispatchKernelException(IN PEXCEPTION_RECORD ExceptionRecord, IN PCONTEXT InitialContext, OUT PCONTEXT OutTargetContext);
extern VOID RtlArm64RestoreContext(IN PCONTEXT ContextRecord);

/* Syscall table generated from PRIVATE/NTOS/KE/SERVICES.TAB */
extern ULONG_PTR KiServiceTable[];
extern UCHAR KiArgumentTable[];
extern ULONG KiServiceLimit;
extern POBJECT_TYPE ExEventObjectType;

/* Exported globals expected by NTOS */
ULONG KeNumberProcessIds = 256;
ULONG KeNumberTbEntries = 64;
ULONG KeUserApcDispatcher = 0;
ULONG KeUserExceptionDispatcher = 0;
ULONG KiInterruptTemplate[DISPATCH_LENGTH] = { 0, 0, 0, 0 };
ULONG KiHardwareTrigger = 0;
BOOLEAN KdDebuggerEnabled = FALSE;
BOOLEAN KdDebuggerNotPresent = TRUE;
BOOLEAN KdPitchDebugger = TRUE;
ULONG KiBugCheckData[5];

/* Helper used by systable_arm64.c Zw* wrappers */
CCHAR *KiArm64GetPreviousModePtr(VOID) {
    PKTHREAD Thread = KeGetCurrentThread();
    return Thread ? &Thread->PreviousMode : NULL;
}

/* ============================================================================
 * IRQL, Software Interrupts, and Spinlocks
 * ============================================================================ */

KIRQL KeGetCurrentIrql(VOID) {
    return (KIRQL)PCR->CurrentIrql;
}

BOOLEAN KeIsExecutingDpc(VOID) {
    return (BOOLEAN)(PCR->DpcRoutineActive != 0);
}

VOID KiRequestSoftwareInterrupt(IN KIRQL RequestIrql) {
    if (RequestIrql == APC_LEVEL || RequestIrql == DISPATCH_LEVEL) {
        __atomic_or_fetch(&PCR->SoftwareInterruptPending, (1UL << RequestIrql), __ATOMIC_SEQ_CST);
    }
}

/* Forward declaration */
VOID KiDispatchInterrupt(VOID);

VOID KiApcInterrupt(VOID) {
    PKPCR Pcr = PCR;
    KIRQL OldIrql = (KIRQL)Pcr->CurrentIrql;
    Pcr->CurrentIrql = APC_LEVEL;
    __atomic_and_fetch(&Pcr->SoftwareInterruptPending, ~(1UL << APC_LEVEL), __ATOMIC_SEQ_CST);
    _enable();
    KiDeliverApc(KernelMode, NULL, NULL);
    _disable();
    Pcr->CurrentIrql = OldIrql;
}

VOID KiPassiveRelease(VOID) {
}

VOID KeRaiseIrql(IN KIRQL NewIrql, OUT PKIRQL OldIrql) {
    PKPCR Pcr = PCR;
    KIRQL Prev = (KIRQL)Pcr->CurrentIrql;
    if (OldIrql) *OldIrql = Prev;
    if (NewIrql >= CLOCK_LEVEL) {
        _disable();
    }
    Pcr->CurrentIrql = NewIrql;
}

static BOOLEAN gPhase0Done = FALSE;

VOID KeLowerIrql(IN KIRQL NewIrql) {
    PKPCR Pcr = PCR;
    Pcr->CurrentIrql = NewIrql;

    if (NewIrql < CLOCK_LEVEL) {
        if (gPhase0Done && Pcr->InterruptNestedCount == 0) {
            _enable();
        }

        /* Deliver pending DISPATCH_LEVEL software interrupt if dropping below DISPATCH_LEVEL */
        if (NewIrql < DISPATCH_LEVEL &&
            ((Pcr->SoftwareInterruptPending & (1UL << DISPATCH_LEVEL)) ||
             Pcr->Prcb->NextThread != NULL ||
             !IsListEmpty(&Pcr->Prcb->DpcListHead) ||
             Pcr->Prcb->QuantumEnd)) {
            if (!Pcr->DpcRoutineActive) {
                Pcr->CurrentIrql = DISPATCH_LEVEL;
                __atomic_and_fetch(&Pcr->SoftwareInterruptPending, ~(1UL << DISPATCH_LEVEL), __ATOMIC_SEQ_CST);
                KiDispatchInterrupt();
                Pcr->CurrentIrql = NewIrql;
            }
        }

        /* Deliver pending APC_LEVEL software interrupt if dropping to PASSIVE_LEVEL.
         * KernelApcDisable only suppresses normal kernel APCs (enforced inside KiDeliverApc),
         * NOT special kernel APCs (IopCompleteRequest, PspGetSetContextSpecialApc). */
        if (NewIrql < APC_LEVEL && (Pcr->SoftwareInterruptPending & (1UL << APC_LEVEL))) {
            PKTHREAD Thread = Pcr->CurrentThread;
            if (Thread) {
                KiApcInterrupt();
                Pcr->CurrentIrql = NewIrql;
                if (gPhase0Done && Pcr->InterruptNestedCount == 0) {
                    _enable();
                }
            }
        }
    }
}

VOID KeInitializeSpinLock(IN PKSPIN_LOCK SpinLock) {
    if (SpinLock) *SpinLock = 0;
}

VOID KeAcquireSpinLock(IN PKSPIN_LOCK SpinLock, OUT PKIRQL OldIrql) {
    (VOID)SpinLock;
    KeRaiseIrql(DISPATCH_LEVEL, OldIrql);
}

VOID KeReleaseSpinLock(IN PKSPIN_LOCK SpinLock, IN KIRQL NewIrql) {
    (VOID)SpinLock;
    KeLowerIrql(NewIrql);
}

VOID KeAcquireSpinLockAtDpcLevel(IN PKSPIN_LOCK SpinLock) {
    (VOID)SpinLock;
}

VOID KeReleaseSpinLockFromDpcLevel(IN PKSPIN_LOCK SpinLock) {
    (VOID)SpinLock;
}

BOOLEAN KeTryToAcquireSpinLock(IN PKSPIN_LOCK SpinLock, OUT PKIRQL OldIrql) {
    (VOID)SpinLock;
    KeRaiseIrql(DISPATCH_LEVEL, OldIrql);
    return TRUE;
}

/* ============================================================================
 * Context Switch & Dispatcher Core
 * ============================================================================ */

static VOID KiArm64SwitchAddressSpace(IN PKPROCESS NewProcess) {
    if (!NewProcess) return;
    ULONG dtb = NewProcess->DirectoryTableBase[0];
    if (dtb == 0) return;

    ULONGLONG cur_ttbr0 = 0;
    __asm__ volatile("mrs %0, ttbr0_el1" : "=r"(cur_ttbr0));
    ULONGLONG new_ttbr0 = (ULONGLONG)dtb;
    if (cur_ttbr0 != new_ttbr0) {
        __asm__ volatile(
            "dsb sy\n\t"
            "msr ttbr0_el1, %0\n\t"
            "isb\n\t"
            "tlbi vmalle1\n\t"
            "dsb sy\n\t"
            "isb\n\t"
            :: "r"(new_ttbr0) : "memory"
        );
    }
}

BOOLEAN KiSwapProcess(IN PKPROCESS NewProcess, IN PKPROCESS OldProcess) {
    (VOID)OldProcess;
    KiArm64SwitchAddressSpace(NewProcess);
    return TRUE;
}

static BOOLEAN KiSwapContextInternal(IN PKTHREAD OldThread, IN PKTHREAD NewThread) {
    PKPCR Pcr = PCR;
    PKPRCB Prcb = Pcr->Prcb;
    BOOLEAN IrqWasEnabled;

    if (OldThread == NewThread) {
        return FALSE;
    }

    IrqWasEnabled = KiDisableInterrupts();

    NewThread->State = Running;
    Pcr->CurrentThread = NewThread;
    Prcb->CurrentThread = NewThread;
    Pcr->InitialStack = (ULONG_PTR)NewThread->InitialStack;
    Pcr->Teb = NewThread->Teb;

    if (NewThread->ApcState.Process != OldThread->ApcState.Process) {
        KiArm64SwitchAddressSpace(NewThread->ApcState.Process);
    }

    /* Set TPIDR_EL0 to new thread's TEB for user-mode NtCurrentTeb() */
    __asm__ volatile("msr tpidr_el0, %0" :: "r"((ULONGLONG)(ULONG_PTR)NewThread->Teb));

    Prcb->KeContextSwitches++;
    NewThread->ContextSwitches++;

    /* Perform actual ARM64 stack & callee-saved register switch */
    KiArm64SwitchStack(&OldThread->KernelStack, NewThread->KernelStack);

    /* We are now executing back inside OldThread after being scheduled again! */
    KiRestoreInterrupts(IrqWasEnabled);

    /* Return KernelApcPending directly so special kernel APCs (NormalRoutine==NULL)
     * still fire when KernelApcDisable != 0; KiDeliverApc gates normal kernel APCs. */
    return (BOOLEAN)(OldThread->ApcState.KernelApcPending != 0);
}

NTSTATUS FASTCALL KiSwapContext(IN PKTHREAD NewThread, IN BOOLEAN Ready) {
    PKPRCB Prcb = KeGetCurrentPrcb();
    PKTHREAD OldThread = Prcb->CurrentThread;
    KIRQL WaitIrql = OldThread->WaitIrql;
    BOOLEAN PendingApc;
    NTSTATUS WaitStatus;

    if (NewThread == NULL) {
        NewThread = Prcb->IdleThread;
    }
    if (Ready && OldThread != Prcb->IdleThread) {
        OldThread->State = Ready;
        KiReadyThread(OldThread);
    }

    PendingApc = KiSwapContextInternal(OldThread, NewThread);
    if (PendingApc && WaitIrql == PASSIVE_LEVEL) {
        KiRequestSoftwareInterrupt(APC_LEVEL);
    }
    WaitStatus = OldThread->WaitStatus;
    KeLowerIrql(WaitIrql);
    return WaitStatus;
}

/* Called at DISPATCH_LEVEL with dispatcher database locked */
LONG FASTCALL KiSwapThread(VOID) {
    PKPCR Pcr = PCR;
    PKPRCB Prcb = Pcr->Prcb;
    PKTHREAD OldThread = Prcb->CurrentThread;
    PKTHREAD NewThread = Prcb->NextThread;
    BOOLEAN PendingApc;
    LONG WaitStatus;
    KIRQL WaitIrql;

    if (NewThread != NULL) {
        Prcb->NextThread = NULL;
    } else {
        NewThread = KiFindReadyThread(0, HIGH_PRIORITY, 0);
        if (NewThread == NULL) {
            NewThread = Prcb->IdleThread;
        }
    }

    WaitIrql = OldThread->WaitIrql;
    PendingApc = KiSwapContextInternal(OldThread, NewThread);

    if (PendingApc && WaitIrql == PASSIVE_LEVEL) {
        KiRequestSoftwareInterrupt(APC_LEVEL);
    }

    WaitStatus = OldThread->WaitStatus;
    KeLowerIrql(WaitIrql);
    return WaitStatus;
}

VOID FASTCALL KiUnlockDispatcherDatabase(IN KIRQL OldIrql) {
    PKPRCB Prcb = KeGetCurrentPrcb();
    if (Prcb->NextThread != NULL) {
        if (OldIrql < DISPATCH_LEVEL) {
            PKTHREAD OldThread = Prcb->CurrentThread;
            PKTHREAD NewThread = Prcb->NextThread;
            Prcb->NextThread = NULL;
            if (OldThread != Prcb->IdleThread) {
                OldThread->State = Ready;
                KiReadyThread(OldThread);
            }
            if (KiSwapContextInternal(OldThread, NewThread) && OldIrql == PASSIVE_LEVEL) {
                KiRequestSoftwareInterrupt(APC_LEVEL);
            }
        } else {
            KiRequestSoftwareInterrupt(DISPATCH_LEVEL);
        }
    }
    KeLowerIrql(OldIrql);
}

VOID KiDispatchInterrupt(VOID) {
    PKPCR Pcr = PCR;
    PKPRCB Prcb = Pcr->Prcb;

    if (Pcr->DpcRoutineActive) return;
    Pcr->DpcRoutineActive = 1;

    /* Drain DPC queue */
    while (!IsListEmpty(&Prcb->DpcListHead)) {
        BOOLEAN Irq = KiDisableInterrupts();
        if (IsListEmpty(&Prcb->DpcListHead)) {
            KiRestoreInterrupts(Irq);
            break;
        }
        PLIST_ENTRY Entry = RemoveHeadList(&Prcb->DpcListHead);
        PKDPC Dpc = CONTAINING_RECORD(Entry, KDPC, DpcListEntry);
        PKDEFERRED_ROUTINE Routine = Dpc->DeferredRoutine;
        PVOID Context = Dpc->DeferredContext;
        PVOID Arg1 = Dpc->SystemArgument1;
        PVOID Arg2 = Dpc->SystemArgument2;
        Dpc->Lock = NULL;
        Prcb->DpcCount++;
        KiRestoreInterrupts(Irq);

        if (Routine) {
            Routine(Dpc, Context, Arg1, Arg2);
        }
    }

    Pcr->DpcRoutineActive = 0;

    /* Handle quantum expiration */
    if (Prcb->QuantumEnd) {
        Prcb->QuantumEnd = 0;
        KiQuantumEnd();
    }

    /* Switch to NextThread if one was selected */
    if (Prcb->NextThread != NULL) {
        PKTHREAD OldThread = Prcb->CurrentThread;
        PKTHREAD NewThread = Prcb->NextThread;
        Prcb->NextThread = NULL;
        if (OldThread != Prcb->IdleThread) {
            OldThread->State = Ready;
            KiReadyThread(OldThread);
        }
        if (KiSwapContextInternal(OldThread, NewThread)) {
            KiRequestSoftwareInterrupt(APC_LEVEL);
        }
    }
}

/* ============================================================================
 * Thread Initialization & Startup
 * ============================================================================ */

VOID
KiInitializeContextThread (
    IN PKTHREAD Thread,
    IN PKSYSTEM_ROUTINE SystemRoutine,
    IN PKSTART_ROUTINE StartRoutine OPTIONAL,
    IN PVOID StartContext OPTIONAL,
    IN PCONTEXT ContextFrame OPTIONAL
    )
{
    ULONG_PTR Sp = (ULONG_PTR)Thread->InitialStack & ~15ULL;
    PKTRAP_FRAME TrapFrame = NULL;
    PKEXCEPTION_FRAME ExcFrame;

    /* Idle thread is already executing on IdleStack with SystemRoutine == NULL — do NOT clobber its active stack! */
    if (SystemRoutine == NULL) {
        return;
    }

    if (ContextFrame != NULL) {
        /* User-mode thread: reserve a KTRAP_FRAME on top of the kernel stack */
        Sp -= sizeof(KTRAP_FRAME);
        TrapFrame = (PKTRAP_FRAME)Sp;
        RtlZeroMemory(TrapFrame, sizeof(KTRAP_FRAME));
        KeContextToKframes(TrapFrame, NULL, ContextFrame, ContextFrame->ContextFlags, UserMode);
        TrapFrame->PreviousMode = UserMode;
        TrapFrame->Spsr = 0x0ULL; /* EL0t, DAIF=0 (IRQs enabled in EL0) */
        if (Thread->Teb != NULL) {
            TrapFrame->X[18] = (ULONGLONG)(ULONG_PTR)Thread->Teb;
        }
        Thread->TrapFrame = TrapFrame;
        Thread->PreviousMode = UserMode;
    } else {
        Thread->PreviousMode = KernelMode;
    }

    /* Build initial KEXCEPTION_FRAME for KiArm64SwitchStack to pop */
    Sp -= sizeof(KEXCEPTION_FRAME);
    ExcFrame = (PKEXCEPTION_FRAME)Sp;
    RtlZeroMemory(ExcFrame, sizeof(KEXCEPTION_FRAME));
    ExcFrame->Lr  = (ULONGLONG)(ULONG_PTR)KiArm64ThreadStartup;
    ExcFrame->X19 = (ULONGLONG)(ULONG_PTR)SystemRoutine;
    ExcFrame->X20 = (ULONGLONG)(ULONG_PTR)StartRoutine;
    ExcFrame->X21 = (ULONGLONG)(ULONG_PTR)StartContext;
    ExcFrame->X22 = (ULONGLONG)(ULONG_PTR)TrapFrame;
    ExcFrame->SwapReturn = ExcFrame->Lr;

    Thread->KernelStack = (PVOID)Sp;
}

VOID
KiArm64ThreadStartupC (
    IN PKSYSTEM_ROUTINE SystemRoutine,
    IN PKSTART_ROUTINE StartRoutine,
    IN PVOID StartContext,
    IN PKTRAP_FRAME InitialUserTrapFrame
    )
{
    /* New thread starts at APC_LEVEL with hardware interrupts enabled */
    PCR->CurrentIrql = APC_LEVEL;
    _enable();
    KeLowerIrql(PASSIVE_LEVEL);

    if (SystemRoutine) {
        SystemRoutine(StartRoutine, StartContext);
    }

    /* If this was a user-mode thread and SystemRoutine (PspUserThreadStartup) returned,
     * deliver initial startup User APC (LdrInitializeThunk) via KiInitializeUserApc, then ERET to EL0! */
    if (InitialUserTrapFrame != NULL) {
        PKTHREAD Thread = KeGetCurrentThread();
        Thread->TrapFrame = InitialUserTrapFrame;
        if (Thread->ApcState.UserApcPending) {
            KIRQL OldIrql;
            KeRaiseIrql(APC_LEVEL, &OldIrql);
            KiDeliverApc(UserMode, NULL, InitialUserTrapFrame);
            KeLowerIrql(OldIrql);
        }
        Thread->PreviousMode = UserMode;
        if (Thread->Teb) {
            InitialUserTrapFrame->X[18] = (ULONGLONG)(ULONG_PTR)Thread->Teb;
            __asm__ volatile("msr tpidr_el0, %0" :: "r"((ULONGLONG)(ULONG_PTR)Thread->Teb));
        }
        KiArm64EnterUserMode(InitialUserTrapFrame);
    }

    /* Kernel thread returned without terminating — halt cleanly */
    while (1) {
        __asm__ volatile("wfi");
    }
}

/* ============================================================================
 * Kernel Startup & Idle Loop
 * ============================================================================ */

VOID
KiInitializeKernel (
    IN PKPROCESS Process,
    IN PKTHREAD Thread,
    IN PVOID IdleStack,
    IN PKPRCB Prcb,
    IN CCHAR Number,
    IN PLOADER_PARAMETER_BLOCK LoaderBlock
    )
{
    ULONG Index;
    KIRQL OldIrql;

    KeLoaderBlock = LoaderBlock;
    SetMember(Number, KeActiveProcessors);
    if ((Number + 1) > KeNumberProcessors) {
        KeNumberProcessors = Number + 1;
    }

    PCR->InterruptRoutine[0] = KiPassiveRelease;
    PCR->InterruptRoutine[APC_LEVEL] = KiApcInterrupt;
    PCR->InterruptRoutine[DISPATCH_LEVEL] = KiDispatchInterrupt;
    PCR->ReservedVectors = (1 << PASSIVE_LEVEL) | (1 << APC_LEVEL) | (1 << DISPATCH_LEVEL);
    PCR->Number = Number;
    PCR->SetMember = 1 << Number;
    PCR->Prcb = Prcb;
    PCR->CurrentThread = Thread;
    PCR->IdleThread = Thread;

    Prcb->MinorVersion = PRCB_MINOR_VERSION;
    Prcb->MajorVersion = PRCB_MAJOR_VERSION;
    Prcb->BuildType = PRCB_BUILD_UNIPROCESSOR;
    Prcb->CurrentThread = Thread;
    Prcb->NextThread = NULL;
    Prcb->IdleThread = Thread;
    Prcb->Number = Number;
    Prcb->SetMember = 1 << Number;

    KeInitializeDpc(&Prcb->QuantumEndDpc, (PKDEFERRED_ROUTINE)KiQuantumEnd, NIL);
    InitializeListHead(&Prcb->DpcListHead);
    KeInitializeSpinLock(&Prcb->DpcLock);

    KiProcessorBlock[(ULONG)(UCHAR)Number] = Prcb;
    Thread->ApcState.Process = Process;

    for (Index = 0; Index < MAXIMUM_VECTOR; Index++) {
        if (PCR->InterruptRoutine[Index] == NULL) {
            PCR->InterruptRoutine[Index] = KiPassiveRelease;
        }
    }

    if (Number == 0) {
        KeProcessorType = PROCESSOR_ARM64_GENERIC;
        KeFeatureBits = 0;

        /* Initialize architecture-independent kernel data structures (KIINIT.C) */
        KiInitSystem();

        /* Initialize Idle Process */
        KeInitializeProcess(Process, (KPRIORITY)0, (KAFFINITY)0xFFFFFFFF,
                            (PULONG)&LoaderBlock->u.Arm64.PageTableRootPhysLow, FALSE);
        Process->ThreadQuantum = MAXCHAR;
    }

    /* Initialize Idle Thread */
    KeInitializeThread(Thread, IdleStack, NULL, NULL, NULL, NULL, NULL, Process);
    Thread->NextProcessor = Number;
    Thread->Priority = HIGH_PRIORITY;
    Thread->State = Running;
    Thread->Affinity = (KAFFINITY)(1 << Number);
    Thread->WaitIrql = DISPATCH_LEVEL;
    SetMember(Number, Process->ActiveProcessors);

    /* Raise IRQL to DISPATCH_LEVEL and invoke real NT 3.5 Phase 0 Executive Initialization! */
    KeRaiseIrql(DISPATCH_LEVEL, &OldIrql);
    ExpInitializeExecutive(Number, LoaderBlock);

    if (Number == 0) {
        KiTimeIncrementReciprocal = KiComputeReciprocal((LONG)KeMaximumIncrement,
                                                        &KiTimeIncrementShiftCount);
        Prcb->DpcListHead.Flink = Prcb->DpcListHead.Flink; /* keep */
    }

    /* Drop idle thread priority to 0 so Phase1Initialization thread is immediately scheduled! */
    Thread->Priority = 0;
    gPhase0Done = TRUE;
}

VOID KiArm64StartupC(IN PLOADER_PARAMETER_BLOCK LoaderBlock) {
    PKPROCESS IdleProcess = (PKPROCESS)(ULONG_PTR)LoaderBlock->Process;
    PKTHREAD  IdleThread  = (PKTHREAD)(ULONG_PTR)LoaderBlock->Thread;
    PKPRCB    Prcb        = (PKPRCB)(ULONG_PTR)LoaderBlock->Prcb;
    PVOID     IdleStack   = (PVOID)(ULONG_PTR)LoaderBlock->KernelStack;

    /* Set default time increment before HAL init */
    KeMaximumIncrement = 100000;
    KeMinimumIncrement = 100000;
    KeTimeIncrement = 100000;

    KiInitializeKernel(IdleProcess, IdleThread, IdleStack, Prcb, 0, LoaderBlock);
}

VOID KiArm64IdleLoopC(VOID) {
    PKPRCB Prcb = KeGetCurrentPrcb();
    PKTHREAD IdleThread = Prcb->IdleThread;

    /* Lower IRQL to DISPATCH_LEVEL and unmask ARM64 hardware IRQs! */
    PCR->CurrentIrql = DISPATCH_LEVEL;
    _enable();

    while (1) {
        /* 1. Drain any pending DPCs (timers, quantum end, etc.) */
        if (!IsListEmpty(&Prcb->DpcListHead) || Prcb->QuantumEnd) {
            KiDispatchInterrupt();
        }

        /* 2. Check for NextThread or any ready thread in KiDispatcherReadyListHead */
        PKTHREAD Next = Prcb->NextThread;
        if (Next == NULL && KiReadySummary != 0) {
            Next = KiFindReadyThread(0, HIGH_PRIORITY, 0);
        } else if (Next != NULL) {
            Prcb->NextThread = NULL;
        }

        if (Next != NULL && Next != IdleThread) {
            KiSwapContextInternal(IdleThread, Next);
            continue;
        }

        /* 3. Sleep efficiently until next hardware interrupt (10ms timer or UART RX) */
        __asm__ volatile("wfi");
    }
}

/* ============================================================================
 * System Clock Update (called at 100Hz from HAL Virtual Timer IRQ 27)
 * ============================================================================ */

ULONG KiComputeTimerTableIndex(IN LARGE_INTEGER Interval, IN LARGE_INTEGER CurrentTime, IN PKTIMER Timer) {
    LARGE_INTEGER DueTime;
    DueTime.QuadPart = CurrentTime.QuadPart - Interval.QuadPart;
    Timer->DueTime.QuadPart = DueTime.QuadPart;
    ULONG inc = KeMaximumIncrement ? KeMaximumIncrement : 100000;
    ULONG Index = (ULONG)(((ULONGLONG)DueTime.QuadPart / (ULONGLONG)inc) & (TIMER_TABLE_SIZE - 1));
    return Index;
}

VOID KiSetSystemTime(IN PLARGE_INTEGER NewTime, OUT PLARGE_INTEGER OldTime) {
    if (OldTime) {
        KiQuerySystemTime(OldTime);
    }
    SharedUserData->SystemTime.High2Time = NewTime->HighPart;
    SharedUserData->SystemTime.LowPart   = NewTime->LowPart;
    SharedUserData->SystemTime.High1Time = NewTime->HighPart;
}

VOID KeUpdateRunTime(IN PKTRAP_FRAME TrapFrame) {
    PKPRCB Prcb = KeGetCurrentPrcb();
    PKTHREAD Thread = Prcb->CurrentThread;
    if (!Thread) return;

    if (TrapFrame && TrapFrame->PreviousMode == UserMode) {
        Thread->UserTime++;
        Prcb->UserTime++;
    } else {
        Thread->KernelTime++;
        Prcb->KernelTime++;
    }

    if (Thread != Prcb->IdleThread) {
        Thread->Quantum -= CLOCK_QUANTUM_DECREMENT;
        if (Thread->Quantum <= 0) {
            Prcb->QuantumEnd = 1;
            KiRequestSoftwareInterrupt(DISPATCH_LEVEL);
        }
    }
}

VOID KeUpdateSystemTime(IN PKTRAP_FRAME TrapFrame, IN ULONG Increment) {
    LARGE_INTEGER IntTime, SysTime, Tick;

    /* 1. Advance InterruptTime */
    KiQueryInterruptTime(&IntTime);
    IntTime.QuadPart += Increment;
    SharedUserData->InterruptTime.High2Time = IntTime.HighPart;
    SharedUserData->InterruptTime.LowPart   = IntTime.LowPart;
    SharedUserData->InterruptTime.High1Time = IntTime.HighPart;

    /* 2. Advance SystemTime */
    KiQuerySystemTime(&SysTime);
    SysTime.QuadPart += Increment;
    SharedUserData->SystemTime.High2Time = SysTime.HighPart;
    SharedUserData->SystemTime.LowPart   = SysTime.LowPart;
    SharedUserData->SystemTime.High1Time = SysTime.HighPart;

    /* 3. Advance KeTickCount, SharedUserData->TickCountLow/TickCountQuad, and thread quantum
     *    only on KeMaximumIncrement boundaries so sub-10ms timer resolution (1..10ms via
     *    HalSetTimeIncrement) keeps GetTickCount() and thread quantums accurate! */
    KiQueryTickCount(&Tick);
    KiTickOffset -= (LONG)Increment;
    BOOLEAN TickRolled = FALSE;
    while (KiTickOffset <= 0) {
        KiTickOffset += (LONG)(KeMaximumIncrement ? KeMaximumIncrement : 100000);
        Tick.QuadPart += 1;
        TickRolled = TRUE;
    }
    if (TickRolled) {
        KeTickCount.High2Time = Tick.HighPart;
        KeTickCount.LowPart   = Tick.LowPart;
        KeTickCount.High1Time = Tick.HighPart;
        SharedUserData->TickCountLow  = Tick.LowPart;
        SharedUserData->TickCountQuad = (ULONGLONG)Tick.QuadPart;
    }

    /* 4. Check timer wheel buckets for expired timers on EVERY interrupt (1..10ms precision!) */
    for (ULONG b = 0; b < TIMER_TABLE_SIZE; b++) {
        PLIST_ENTRY Head = &KiTimerTableListHead[b];
        if (!IsListEmpty(Head)) {
            PKTIMER Timer = CONTAINING_RECORD(Head->Flink, KTIMER, TimerListEntry);
            if ((ULONGLONG)Timer->DueTime.QuadPart <= (ULONGLONG)IntTime.QuadPart) {
                /* Force full-table expiration scan in KiTimerExpiration so no bucket is ever missed */
                KeInsertQueueDpc(&KiTimerExpireDpc, (PVOID)(ULONG_PTR)(Tick.LowPart - TIMER_TABLE_SIZE), NULL);
                break;
            }
        }
    }

    /* 5. Update thread runtime & quantum on tick boundary */
    if (TickRolled) {
        KeUpdateRunTime(TrapFrame);
    }
}

/* ============================================================================
 * Exception, IRQ, and EL0 SVC #0 System Call Handlers
 * ============================================================================ */

typedef NTSTATUS (*PFN_NT_SYSCALL)(
    ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
    ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
    ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
    ULONG_PTR, ULONG_PTR
);

VOID KiArm64IrqHandler(IN PKTRAP_FRAME TrapFrame) {
    PKPCR Pcr = PCR;
    KIRQL OldIrql = (KIRQL)Pcr->CurrentIrql;
    PKTHREAD Thread = Pcr->CurrentThread;
    PKTRAP_FRAME SavedTf = NULL;
    BOOLEAN ExposedUserTf = FALSE;

    /* Expose live EL0 TrapFrame so SuspendThread / GetThreadContext / SetThreadContext
     * (PspGetSetContextSpecialApc) operate on the real preempted user context. */
    if (Thread && TrapFrame->PreviousMode == UserMode) {
        SavedTf = Thread->TrapFrame;
        Thread->TrapFrame = TrapFrame;
        ExposedUserTf = TRUE;
    }

    TrapFrame->OldIrql = OldIrql;
    Pcr->InterruptNestedCount++;
    Pcr->CurrentIrql = CLOCK_LEVEL;

    HalArm64HandleIrq(TrapFrame);

    Pcr->InterruptNestedCount--;
    Pcr->CurrentIrql = OldIrql;

    /* If interrupted at < DISPATCH_LEVEL, deliver pending DPC / preemptive reschedule! */
    if (OldIrql < DISPATCH_LEVEL && Pcr->InterruptNestedCount == 0 && !Pcr->DpcRoutineActive) {
        if ((Pcr->SoftwareInterruptPending & (1UL << DISPATCH_LEVEL)) ||
            !IsListEmpty(&Pcr->Prcb->DpcListHead) ||
            Pcr->Prcb->QuantumEnd ||
            Pcr->Prcb->NextThread != NULL) {
            Pcr->CurrentIrql = DISPATCH_LEVEL;
            __atomic_and_fetch(&Pcr->SoftwareInterruptPending, ~(1UL << DISPATCH_LEVEL), __ATOMIC_SEQ_CST);
            _enable();
            KiDispatchInterrupt();
            _disable();
            Pcr->CurrentIrql = OldIrql;
        }
    }

    /* If returning to PASSIVE_LEVEL, deliver pending Kernel APCs (e.g. SuspendApc,
     * PspGetSetContextSpecialApc) and, for EL0 returns, pending User APCs while
     * Thread->TrapFrame still exposes the live preempted EL0 TrapFrame. */
    if (OldIrql < APC_LEVEL && Pcr->InterruptNestedCount == 0) {
        Thread = Pcr->CurrentThread;
        if (Thread) {
            if ((Pcr->SoftwareInterruptPending & (1UL << APC_LEVEL)) ||
                Thread->ApcState.KernelApcPending) {
                KiApcInterrupt();
                Pcr->CurrentIrql = OldIrql;
            }
            if (TrapFrame->PreviousMode == UserMode && Thread->ApcState.UserApcPending) {
                Pcr->CurrentIrql = APC_LEVEL;
                _enable();
                KiDeliverApc(UserMode, NULL, TrapFrame);
                _disable();
                Pcr->CurrentIrql = OldIrql;
            }
        }
    }

    if (ExposedUserTf && Thread) {
        Thread->TrapFrame = SavedTf;
    }
}

static BOOLEAN KiArm64DispatchUserException(
    IN PKTRAP_FRAME TrapFrame,
    IN PEXCEPTION_RECORD ExceptionRecord,
    IN PCONTEXT ContextRecord
    )
{
    PKTHREAD Thread = KeGetCurrentThread();
    if (!TrapFrame || !ExceptionRecord || !ContextRecord || KeUserExceptionDispatcher == 0) {
        return FALSE;
    }

    ULONG_PTR ErSize  = (sizeof(EXCEPTION_RECORD) + 15ULL) & ~15ULL;
    ULONG_PTR CtxSize = (sizeof(CONTEXT) + 15ULL) & ~15ULL;
    ULONG_PTR Total   = ErSize + CtxSize;
    ULONG_PTR UserSp  = (TrapFrame->Sp & ~15ULL) - Total;

    if (!MmArm64ValidateUserBuffer((PVOID)UserSp, (ULONG)Total, TRUE)) {
        return FALSE;
    }

    PEXCEPTION_RECORD UserEr  = (PEXCEPTION_RECORD)UserSp;
    PCONTEXT          UserCtx = (PCONTEXT)(UserSp + ErSize);

    RtlMoveMemory(UserEr, ExceptionRecord, sizeof(EXCEPTION_RECORD));
    RtlMoveMemory(UserCtx, ContextRecord, sizeof(CONTEXT));

    TrapFrame->Sp   = UserSp;
    TrapFrame->X[0] = (ULONGLONG)(ULONG_PTR)UserEr;
    TrapFrame->X[1] = (ULONGLONG)(ULONG_PTR)UserCtx;
    if (Thread && Thread->Teb) {
        TrapFrame->X[18] = (ULONGLONG)(ULONG_PTR)Thread->Teb;
    }
    TrapFrame->Pc   = (ULONGLONG)(ULONG_PTR)KeUserExceptionDispatcher;
    TrapFrame->Spsr = 0ULL;
    return TRUE;
}

static BOOLEAN KiArm64IsCriticalProcess(IN PKTHREAD Thread) {
    if (!Thread || !Thread->ApcState.Process) return TRUE;
    PEPROCESS Proc = (PEPROCESS)Thread->ApcState.Process;
    const char *n = (const char *)Proc->ImageFileName;
    if (!n[0]) return TRUE;
    char low[16];
    int i;
    for (i = 0; i < 15 && n[i]; i++) {
        char c = n[i];
        low[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
    low[i] = 0;
    if (strncmp(low, "smss", 4) == 0 ||
        strncmp(low, "csrss", 5) == 0 ||
        strncmp(low, "winlogon", 8) == 0) {
        return TRUE;
    }
    return FALSE;
}

static VOID KiArm64LogUnhandledUserException(
    IN PKTHREAD Thread,
    IN PEXCEPTION_RECORD Er,
    IN PCONTEXT Ctx
    )
{
    CHAR buf[256];
    PETHREAD eth = (PETHREAD)Thread;
    ULONG pid = eth ? (ULONG)(ULONG_PTR)eth->Cid.UniqueProcess : 0;
    ULONG tid = eth ? (ULONG)(ULONG_PTR)eth->Cid.UniqueThread : 0;
    ULONG_PTR far_val = (Er && Er->NumberParameters >= 2) ? Er->ExceptionInformation[1] : 0;
    sprintf(buf, "\n[ARM64 Unhandled EL0 Exception] Code=0x%08lx PC=%016llx FAR=%016llx LR=%016llx SP=%016llx FP=%016llx PID=%lu TID=%lu\n",
            Er ? (ULONG)Er->ExceptionCode : 0UL,
            Ctx ? (unsigned long long)Ctx->Pc : 0ULL,
            (unsigned long long)far_val,
            Ctx ? (unsigned long long)Ctx->Lr : 0ULL,
            Ctx ? (unsigned long long)Ctx->Sp : 0ULL,
            Ctx ? (unsigned long long)Ctx->Fp : 0ULL,
            pid, tid);
    HalDisplayString((PUCHAR)buf);

    if (Ctx) {
        ULONG_PTR fp = (ULONG_PTR)Ctx->Fp;
        CHAR bt[224];
        ULONG pos = (ULONG)sprintf(bt, "  [EL0 BT]");
        for (ULONG d = 0; d < 8 && fp >= 0x10000ULL && (fp & 7ULL) == 0 &&
                          MmArm64ValidateUserBuffer((PVOID)fp, 16, FALSE); d++) {
            ULONG_PTR next_fp = ((ULONG_PTR *)fp)[0];
            ULONG_PTR ret_lr  = ((ULONG_PTR *)fp)[1];
            pos += (ULONG)sprintf(bt + pos, " %08llx", (unsigned long long)ret_lr);
            if (next_fp <= fp || next_fp - fp > 0x100000ULL) break;
            fp = next_fp;
        }
        sprintf(bt + pos, "\n");
        HalDisplayString((PUCHAR)bt);
    }
}

VOID KiArm64SyncHandler(IN PKTRAP_FRAME TrapFrame) {
    ULONG Ec = (ULONG)((TrapFrame->Esr >> 26) & 0x3F);
    PKTHREAD Thread = KeGetCurrentThread();

    /* 1. SVC #0 from EL0 User Mode -> Dispatch real NT 3.5 System Call! */
    if (Ec == 0x15) {
        ULONG SvcNum = (ULONG)TrapFrame->X[8];
        PKPRCB Prcb = KeGetCurrentPrcb();
        KPROCESSOR_MODE SavedPrev = Thread ? Thread->PreviousMode : KernelMode;
        PKTRAP_FRAME SavedTf = Thread ? Thread->TrapFrame : NULL;

        if (Prcb) Prcb->KeSystemCalls++;
        if (Thread) {
            Thread->PreviousMode = (KPROCESSOR_MODE)TrapFrame->PreviousMode;
            Thread->TrapFrame = TrapFrame;
        }

        _enable();

        NTSTATUS Status = STATUS_INVALID_SYSTEM_SERVICE;
        BOOLEAN IsContinueSuccess = FALSE;
        if (SvcNum < KiServiceLimit) {
            ULONG_PTR a[14] = {0};
            for (int i = 0; i < 8; i++) a[i] = TrapFrame->X[i];
            ULONG nargs = KiArgumentTable[SvcNum];
            BOOLEAN args_ok = TRUE;
            if (nargs > 8 && nargs <= 14) {
                ULONG_PTR user_sp = TrapFrame->Sp;
                ULONG stack_bytes = (nargs - 8) * (ULONG)sizeof(ULONG_PTR);
                if (TrapFrame->PreviousMode == UserMode &&
                    !MmArm64ValidateUserBuffer((PVOID)user_sp, stack_bytes, FALSE)) {
                    Status = STATUS_ACCESS_VIOLATION;
                    args_ok = FALSE;
                } else {
                    ULONG_PTR *sp_args = (ULONG_PTR *)user_sp;
                    for (ULONG i = 8; i < nargs; i++) {
                        a[i] = sp_args[i - 8];
                    }
                }
            }
            if (args_ok) {
                PFN_NT_SYSCALL fn = (PFN_NT_SYSCALL)KiServiceTable[SvcNum];
                if (fn) {
                    Status = fn(a[0], a[1], a[2], a[3], a[4], a[5], a[6],
                                a[7], a[8], a[9], a[10], a[11], a[12], a[13]);
                    if ((fn == (PFN_NT_SYSCALL)NtContinue || fn == (PFN_NT_SYSCALL)NtRaiseException) &&
                        NT_SUCCESS(Status)) {
                        IsContinueSuccess = TRUE;
                    }
                }
            }
        }

        /* Store syscall return value BEFORE delivering pending User APCs so
         * KiInitializeUserApc captures the real syscall Status in ContextRecord.X0
         * and does not have its APC NormalContext (X0) clobbered! */
        if (!IsContinueSuccess) {
            TrapFrame->X[0] = (ULONGLONG)(LONGLONG)Status;
        }

        if (Thread && Thread->ApcState.UserApcPending && TrapFrame->PreviousMode == UserMode) {
            KIRQL OldIrql;
            KeRaiseIrql(APC_LEVEL, &OldIrql);
            KiDeliverApc(UserMode, NULL, TrapFrame);
            KeLowerIrql(OldIrql);
        }

        _disable();
        if (Thread) {
            Thread->PreviousMode = SavedPrev;
            Thread->TrapFrame = SavedTf;
        }
        return;
    }

    /* 2. Data / Instruction Abort (Page Fault / Protection Fault) */
    if (Ec == 0x20 || Ec == 0x21 || Ec == 0x24 || Ec == 0x25) {
        BOOLEAN IsWrite = (BOOLEAN)((Ec == 0x24 || Ec == 0x25) && ((TrapFrame->Esr & (1UL << 6)) != 0));
        PVOID FaultVa = (PVOID)(ULONG_PTR)TrapFrame->Far;
        if (MmArm64AccessFault(IsWrite, FaultVa, (KPROCESSOR_MODE)TrapFrame->PreviousMode)) {
            return;
        }
        NTSTATUS FaultStatus = MmArm64GetLastFaultStatus();
        if (TrapFrame->PreviousMode == UserMode) {
            /* Legacy smss_arm64 kernel-protection probe recovery (only when FaultVa is in kernel
             * space and ArbitraryUserPointer points within 64 bytes ahead of Pc so LDRSNAP.C's
             * FullDllName string pointer is never mistaken for a recovery PC). */
            if ((ULONG_PTR)FaultVa >= 0x80000000ULL && (ULONG_PTR)FaultVa < 0x100000000ULL &&
                Thread && Thread->Teb && MmArm64ValidateUserBuffer(Thread->Teb, PAGE_SIZE, TRUE)) {
                ULONG_PTR *teb_u = (ULONG_PTR *)Thread->Teb;
                if (teb_u[5] > TrapFrame->Pc && (teb_u[5] - TrapFrame->Pc) <= 64ULL) {
                    TrapFrame->Pc = teb_u[5];
                    TrapFrame->X[0] = (ULONGLONG)(ULONG)STATUS_ACCESS_VIOLATION;
                    teb_u[5] = 0;
                    return;
                }
            }

            /* Dispatch first-chance exception to user-mode NTDLL!KiUserExceptionDispatcher (VEH + SEH) */
            EXCEPTION_RECORD er;
            CONTEXT ctx;
            RtlZeroMemory(&er, sizeof(er));
            er.ExceptionCode = FaultStatus;
            er.ExceptionFlags = 0;
            er.ExceptionAddress = (PVOID)(ULONG_PTR)TrapFrame->Pc;
            er.NumberParameters = 2;
            er.ExceptionInformation[0] = IsWrite ? 1 : 0;
            er.ExceptionInformation[1] = (ULONG_PTR)FaultVa;
            RtlZeroMemory(&ctx, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_FULL;
            KeContextFromKframes(TrapFrame, NULL, &ctx);

            if (KiArm64DispatchUserException(TrapFrame, &er, &ctx)) {
                return;
            }

            /* Fallback if user stack is invalid or NTDLL not yet loaded */
            KiArm64LogUnhandledUserException(Thread, &er, &ctx);
            _enable();
            if (Thread) {
                Thread->PreviousMode = KernelMode;
            }
            if (!KiArm64IsCriticalProcess(Thread)) {
                ZwTerminateProcess(NtCurrentProcess(), FaultStatus);
            }
            ZwTerminateThread(NtCurrentThread(), FaultStatus);
            KeBugCheckEx(UNEXPECTED_KERNEL_MODE_TRAP, Ec, (ULONG)TrapFrame->Pc, (ULONG)TrapFrame->Far, (ULONG)TrapFrame->Esr);
        } else if ((ULONG_PTR)FaultVa < (ULONG_PTR)MM_USER_PROBE_ADDRESS + 0x10000ULL ||
                   ((ULONG_PTR)FaultVa >= 0x100000000ULL && (ULONG_PTR)FaultVa < 0x7FFFFF0000ULL)) {
            /* EL1 Data Abort while probing/copying a user-mode VA (low <2GB, guard probe page
             * 0x7FFF0000..0x7FFFFFFF, or high 64-bit User VA [4GB, 512GB-64KB)) inside a kernel
             * try/except block: unwind cleanly via real ARM64 kernel SEH! */
            EXCEPTION_RECORD er;
            CONTEXT ctx, target_ctx;
            RtlZeroMemory(&er, sizeof(er));
            er.ExceptionCode = FaultStatus;
            er.ExceptionAddress = (PVOID)(ULONG_PTR)TrapFrame->Pc;
            er.NumberParameters = 2;
            er.ExceptionInformation[0] = IsWrite ? 1 : 0;
            er.ExceptionInformation[1] = (ULONG_PTR)FaultVa;
            RtlZeroMemory(&ctx, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_FULL;
            KeContextFromKframes(TrapFrame, NULL, &ctx);
            if (RtlArm64DispatchKernelException(&er, &ctx, &target_ctx)) {
                /* Restore previous IRQ mask state from interrupted EL1 SPSR, then directly jump
                 * into the unwound handler frame with its exact SP/FP/callee-saved registers! */
                if ((TrapFrame->Spsr & (1ULL << 7)) == 0) {
                    _enable();
                }
                RtlArm64RestoreContext(&target_ctx);
            }
        }
    }

    /* 2a. Emulate trapped EL0 MRS reads of CurrentEL & CPU ID registers (Windows ARM64 ABI).
     * Handle both EC=0x18 (standard AArch64 MRS trap) and EC=0x00 (Apple Silicon HVF unknown trap). */
    if (TrapFrame->PreviousMode == UserMode && (Ec == 0x18 || Ec == 0x00)) {
        BOOLEAN is_mrs = FALSE;
        ULONG op0 = 0, op1 = 0, crn = 0, crm = 0, op2 = 0, rt = 31;

        if (Ec == 0x18 && (TrapFrame->Esr & 1UL)) {
            ULONG esr = (ULONG)TrapFrame->Esr;
            op0 = (esr >> 20) & 3UL;
            op2 = (esr >> 17) & 7UL;
            op1 = (esr >> 14) & 7UL;
            crn = (esr >> 10) & 15UL;
            rt  = (esr >> 5)  & 31UL;
            crm = (esr >> 1)  & 15UL;
            is_mrs = TRUE;
        } else if (Ec == 0x00 &&
                   MmArm64ValidateUserBuffer((PVOID)(ULONG_PTR)TrapFrame->Pc, 4, FALSE)) {
            ULONG insn = *(volatile ULONG *)(ULONG_PTR)TrapFrame->Pc;
            if ((insn & 0xFFF00000UL) == 0xD5300000UL) {
                op0 = 2UL + ((insn >> 19) & 1UL);
                op1 = (insn >> 16) & 7UL;
                crn = (insn >> 12) & 15UL;
                crm = (insn >> 8)  & 15UL;
                op2 = (insn >> 5)  & 7UL;
                rt  = insn & 31UL;
                is_mrs = TRUE;
            }
        }

        if (is_mrs) {
            BOOLEAN handled = FALSE;
            ULONGLONG val = 0;

            if (op0 == 3 && op1 == 0 && crn == 4 && crm == 2 && op2 == 2) {
                /* MRS xRt, CurrentEL -> report EL0 (0) like Windows ARM64 */
                val = 0;
                handled = TRUE;
            } else if (op0 == 3 && op1 == 0 && crn == 0) {
                if (crm == 0 && op2 == 0) {
                    __asm__ volatile("mrs %0, midr_el1" : "=r"(val));
                    handled = TRUE;
                } else if (crm == 0 && op2 == 6) {
                    __asm__ volatile("mrs %0, revidr_el1" : "=r"(val));
                    handled = TRUE;
                } else if (crm == 4) {
                    if (op2 == 0)      __asm__ volatile("mrs %0, id_aa64pfr0_el1" : "=r"(val));
                    else if (op2 == 1) __asm__ volatile("mrs %0, id_aa64pfr1_el1" : "=r"(val));
                    else               val = 0;
                    handled = TRUE;
                } else if (crm == 5) {
                    if (op2 == 0)      __asm__ volatile("mrs %0, id_aa64dfr0_el1" : "=r"(val));
                    else               val = 0;
                    handled = TRUE;
                } else if (crm == 6) {
                    if (op2 == 0)      __asm__ volatile("mrs %0, id_aa64isar0_el1" : "=r"(val));
                    else if (op2 == 1) __asm__ volatile("mrs %0, id_aa64isar1_el1" : "=r"(val));
                    else               val = 0;
                    handled = TRUE;
                } else if (crm == 7) {
                    if (op2 == 0)      __asm__ volatile("mrs %0, id_aa64mmfr0_el1" : "=r"(val));
                    else if (op2 == 1) __asm__ volatile("mrs %0, id_aa64mmfr1_el1" : "=r"(val));
                    else if (op2 == 2) __asm__ volatile("mrs %0, s3_0_c0_c7_2" : "=r"(val));
                    else               val = 0;
                    handled = TRUE;
                }
            }
            if (handled) {
                if (rt < 31) TrapFrame->X[rt] = val;
                TrapFrame->Pc += 4ULL;
                return;
            }
        }
    }

    /* 2b. Any other EL0 synchronous exception (BRK, misalignment, illegal instruction, etc.):
     * dispatch to user-mode VEH/SEH first; fall back to terminating ONLY the offending thread! */
    if (TrapFrame->PreviousMode == UserMode) {
        NTSTATUS excCode = STATUS_ILLEGAL_INSTRUCTION;
        if (Ec == 0x3C) {
            excCode = STATUS_BREAKPOINT;
        } else if (Ec == 0x22 || Ec == 0x26) {
            excCode = STATUS_DATATYPE_MISALIGNMENT;
        } else if (Ec == 0x2C) {
            excCode = STATUS_FLOAT_INVALID_OPERATION;
        } else if (Ec == 0x18 || Ec == 0x00) {
            ULONG insn = 0;
            if (MmArm64ValidateUserBuffer((PVOID)(ULONG_PTR)TrapFrame->Pc, 4, FALSE)) {
                insn = *(volatile ULONG *)(ULONG_PTR)TrapFrame->Pc;
            }
            DbgPrint("[EL0 ILL] PC=%llx EC=%lx ESR=%lx insn=%08lx\n",
                     (unsigned long long)TrapFrame->Pc, Ec, (ULONG)TrapFrame->Esr, insn);
        }

        EXCEPTION_RECORD er;
        CONTEXT ctx;
        RtlZeroMemory(&er, sizeof(er));
        er.ExceptionCode = excCode;
        er.ExceptionFlags = 0;
        er.ExceptionAddress = (PVOID)(ULONG_PTR)TrapFrame->Pc;
        er.NumberParameters = 0;
        RtlZeroMemory(&ctx, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_FULL;
        KeContextFromKframes(TrapFrame, NULL, &ctx);

        if (KiArm64DispatchUserException(TrapFrame, &er, &ctx)) {
            return;
        }

        KiArm64LogUnhandledUserException(Thread, &er, &ctx);
        _enable();
        if (Thread) {
            Thread->PreviousMode = KernelMode;
        }
        if (!KiArm64IsCriticalProcess(Thread)) {
            ZwTerminateProcess(NtCurrentProcess(), excCode);
        }
        ZwTerminateThread(NtCurrentThread(), excCode);
    }

    /* 3. Fatal Kernel Synchronous Exception */
    {
        CHAR buf[256];
        sprintf(buf,
                "\n*** STOP: ARM64 Synchronous Exception EC=0x%02lx PC=0x%016llx LR=0x%016llx FAR=0x%016llx ESR=0x%08lx SP=0x%016llx Mode=%lu\n",
                Ec, (unsigned long long)TrapFrame->Pc, (unsigned long long)TrapFrame->X[30],
                (unsigned long long)TrapFrame->Far, (ULONG)TrapFrame->Esr, (unsigned long long)TrapFrame->Sp,
                TrapFrame->PreviousMode);
        HalDisplayString((PUCHAR)buf);
        KeBugCheckEx(UNEXPECTED_KERNEL_MODE_TRAP, Ec, (ULONG)TrapFrame->Pc, (ULONG)TrapFrame->Far, (ULONG)TrapFrame->Esr);
    }
}

VOID KiArm64FiqSerrorHandler(IN PKTRAP_FRAME TrapFrame) {
    CHAR buf[160];
    sprintf(buf, "\n*** STOP: ARM64 FIQ/SError PC=0x%08lx ESR=0x%08lx FAR=0x%08lx\n",
            (ULONG)TrapFrame->Pc, (ULONG)TrapFrame->Esr, (ULONG)TrapFrame->Far);
    HalDisplayString((PUCHAR)buf);
    KeBugCheckEx(NMI_HARDWARE_FAILURE, (ULONG)TrapFrame->Pc, (ULONG)TrapFrame->Esr, (ULONG)TrapFrame->Far, 0);
}

/* ============================================================================
 * Context Conversion, Interrupt Objects, Cache/TB Flush, Misc Kernel Helpers
 * ============================================================================ */

VOID KeContextFromKframes(IN PKTRAP_FRAME TrapFrame, IN PKEXCEPTION_FRAME ExceptionFrame, IN OUT PCONTEXT ContextFrame) {
    if (!ContextFrame || !TrapFrame) return;
    if (ContextFrame->ContextFlags & CONTEXT_INTEGER) {
        for (int i = 0; i < 31; i++) ContextFrame->X[i] = TrapFrame->X[i];
    }
    if (ContextFrame->ContextFlags & CONTEXT_CONTROL) {
        ContextFrame->Sp   = TrapFrame->Sp;
        ContextFrame->Pc   = TrapFrame->Pc;
        ContextFrame->Cpsr = (ULONG)TrapFrame->Spsr;
        ContextFrame->Fp   = TrapFrame->X[29];
        ContextFrame->Lr   = TrapFrame->X[30];
    }
    if (ContextFrame->ContextFlags & CONTEXT_FLOATING_POINT) {
        ContextFrame->Fpcr = (ULONG)TrapFrame->Fpcr;
        ContextFrame->Fpsr = (ULONG)TrapFrame->Fpsr;
        RtlMoveMemory(ContextFrame->V, TrapFrame->V, sizeof(TrapFrame->V));
    }
    (VOID)ExceptionFrame;
}

VOID KeContextToKframes(IN OUT PKTRAP_FRAME TrapFrame, IN OUT PKEXCEPTION_FRAME ExceptionFrame, IN PCONTEXT ContextFrame, IN ULONG ContextFlags, IN KPROCESSOR_MODE PreviousMode) {
    if (!ContextFrame || !TrapFrame) return;
    if (ContextFlags & CONTEXT_INTEGER) {
        for (int i = 0; i < 29; i++) TrapFrame->X[i] = ContextFrame->X[i];
    }
    if (ContextFlags & CONTEXT_CONTROL) {
        TrapFrame->Sp   = ContextFrame->Sp;
        TrapFrame->Pc   = ContextFrame->Pc;
        TrapFrame->X[29]= ContextFrame->Fp;
        TrapFrame->X[30]= ContextFrame->Lr;
        TrapFrame->Spsr = (PreviousMode == UserMode) ? (ContextFrame->Cpsr & 0xF0000000ULL) : (ContextFrame->Cpsr & 0xFFFFFFFFULL);
    }
    if (ContextFlags & CONTEXT_FLOATING_POINT) {
        TrapFrame->Fpcr = ContextFrame->Fpcr;
        TrapFrame->Fpsr = ContextFrame->Fpsr;
        RtlMoveMemory(TrapFrame->V, ContextFrame->V, sizeof(TrapFrame->V));
    }
    (VOID)ExceptionFrame;
}

VOID KeInitializeInterrupt(
    IN PKINTERRUPT Interrupt, IN PKSERVICE_ROUTINE ServiceRoutine, IN PVOID ServiceContext,
    IN PKSPIN_LOCK SpinLock OPTIONAL, IN ULONG Vector, IN KIRQL Irql, IN KIRQL SynchronizeIrql,
    IN KINTERRUPT_MODE InterruptMode, IN BOOLEAN ShareVector, IN CCHAR ProcessorNumber, IN BOOLEAN FloatingSave)
{
    RtlZeroMemory(Interrupt, sizeof(KINTERRUPT));
    Interrupt->Type = InterruptObject;
    Interrupt->Size = sizeof(KINTERRUPT);
    Interrupt->ServiceRoutine = ServiceRoutine;
    Interrupt->ServiceContext = ServiceContext;
    Interrupt->ActualLock = SpinLock ? SpinLock : &Interrupt->SpinLock;
    Interrupt->Vector = Vector;
    Interrupt->Irql = Irql;
    Interrupt->SynchronizeIrql = SynchronizeIrql;
    Interrupt->Mode = InterruptMode;
    Interrupt->ShareVector = ShareVector;
    Interrupt->Number = ProcessorNumber;
    Interrupt->FloatingSave = FloatingSave;
    Interrupt->Connected = FALSE;
}

/* Shared-IRQ dispatch table for external GIC SPI interrupts (vectors 32..255) */
static LIST_ENTRY KiArm64InterruptLists[MAXIMUM_VECTOR];
static BOOLEAN KiArm64InterruptListsInit = FALSE;
static KSPIN_LOCK KiArm64InterruptLock = 0;

static VOID KiArm64DispatchExternalIrq(IN ULONG Vector) {
    if (!KiArm64InterruptListsInit || Vector >= MAXIMUM_VECTOR) return;
    PLIST_ENTRY head = &KiArm64InterruptLists[Vector];
    PLIST_ENTRY cur = head->Flink;
    while (cur != head) {
        PKINTERRUPT intr = CONTAINING_RECORD(cur, KINTERRUPT, InterruptListEntry);
        cur = cur->Flink;
        if (intr->Connected && intr->ServiceRoutine) {
            intr->ServiceRoutine(intr, intr->ServiceContext);
        }
    }
}

#define DEF_IRQ_THUNK(n) static VOID KiArm64IrqThunk_##n(VOID) { KiArm64DispatchExternalIrq(n); }
DEF_IRQ_THUNK(32) DEF_IRQ_THUNK(33) DEF_IRQ_THUNK(34) DEF_IRQ_THUNK(35)
DEF_IRQ_THUNK(36) DEF_IRQ_THUNK(37) DEF_IRQ_THUNK(38) DEF_IRQ_THUNK(39)
DEF_IRQ_THUNK(40) DEF_IRQ_THUNK(41) DEF_IRQ_THUNK(42) DEF_IRQ_THUNK(43)
DEF_IRQ_THUNK(44) DEF_IRQ_THUNK(45) DEF_IRQ_THUNK(46) DEF_IRQ_THUNK(47)
DEF_IRQ_THUNK(48) DEF_IRQ_THUNK(49) DEF_IRQ_THUNK(50) DEF_IRQ_THUNK(51)
DEF_IRQ_THUNK(52) DEF_IRQ_THUNK(53) DEF_IRQ_THUNK(54) DEF_IRQ_THUNK(55)
DEF_IRQ_THUNK(56) DEF_IRQ_THUNK(57) DEF_IRQ_THUNK(58) DEF_IRQ_THUNK(59)
DEF_IRQ_THUNK(60) DEF_IRQ_THUNK(61) DEF_IRQ_THUNK(62) DEF_IRQ_THUNK(63)
DEF_IRQ_THUNK(64) DEF_IRQ_THUNK(65) DEF_IRQ_THUNK(66) DEF_IRQ_THUNK(67)
DEF_IRQ_THUNK(68) DEF_IRQ_THUNK(69) DEF_IRQ_THUNK(70) DEF_IRQ_THUNK(71)
DEF_IRQ_THUNK(72) DEF_IRQ_THUNK(73) DEF_IRQ_THUNK(74) DEF_IRQ_THUNK(75)
DEF_IRQ_THUNK(76) DEF_IRQ_THUNK(77) DEF_IRQ_THUNK(78) DEF_IRQ_THUNK(79)
#undef DEF_IRQ_THUNK

static const PKINTERRUPT_ROUTINE KiArm64IrqThunks[48] = {
    KiArm64IrqThunk_32, KiArm64IrqThunk_33, KiArm64IrqThunk_34, KiArm64IrqThunk_35,
    KiArm64IrqThunk_36, KiArm64IrqThunk_37, KiArm64IrqThunk_38, KiArm64IrqThunk_39,
    KiArm64IrqThunk_40, KiArm64IrqThunk_41, KiArm64IrqThunk_42, KiArm64IrqThunk_43,
    KiArm64IrqThunk_44, KiArm64IrqThunk_45, KiArm64IrqThunk_46, KiArm64IrqThunk_47,
    KiArm64IrqThunk_48, KiArm64IrqThunk_49, KiArm64IrqThunk_50, KiArm64IrqThunk_51,
    KiArm64IrqThunk_52, KiArm64IrqThunk_53, KiArm64IrqThunk_54, KiArm64IrqThunk_55,
    KiArm64IrqThunk_56, KiArm64IrqThunk_57, KiArm64IrqThunk_58, KiArm64IrqThunk_59,
    KiArm64IrqThunk_60, KiArm64IrqThunk_61, KiArm64IrqThunk_62, KiArm64IrqThunk_63,
    KiArm64IrqThunk_64, KiArm64IrqThunk_65, KiArm64IrqThunk_66, KiArm64IrqThunk_67,
    KiArm64IrqThunk_68, KiArm64IrqThunk_69, KiArm64IrqThunk_70, KiArm64IrqThunk_71,
    KiArm64IrqThunk_72, KiArm64IrqThunk_73, KiArm64IrqThunk_74, KiArm64IrqThunk_75,
    KiArm64IrqThunk_76, KiArm64IrqThunk_77, KiArm64IrqThunk_78, KiArm64IrqThunk_79,
};

BOOLEAN KeConnectInterrupt(IN PKINTERRUPT Interrupt) {
    if (!Interrupt || Interrupt->Vector < 32 || Interrupt->Vector >= 80) return FALSE;
    KIRQL OldIrql;
    KeRaiseIrql(HIGH_LEVEL, &OldIrql);
    if (!KiArm64InterruptListsInit) {
        for (ULONG i = 0; i < MAXIMUM_VECTOR; i++) {
            InitializeListHead(&KiArm64InterruptLists[i]);
        }
        KiArm64InterruptListsInit = TRUE;
    }
    if (!Interrupt->Connected) {
        InsertTailList(&KiArm64InterruptLists[Interrupt->Vector], &Interrupt->InterruptListEntry);
        Interrupt->Connected = TRUE;
        PCR->InterruptRoutine[Interrupt->Vector] = KiArm64IrqThunks[Interrupt->Vector - 32];
        HalEnableSystemInterrupt(Interrupt->Vector, Interrupt->Irql, Interrupt->Mode);
    }
    KeLowerIrql(OldIrql);
    (VOID)KiArm64InterruptLock;
    return TRUE;
}

BOOLEAN KeDisconnectInterrupt(IN PKINTERRUPT Interrupt) {
    if (!Interrupt || Interrupt->Vector < 32 || Interrupt->Vector >= 80) return FALSE;
    KIRQL OldIrql;
    BOOLEAN was_connected = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &OldIrql);
    if (Interrupt->Connected) {
        RemoveEntryList(&Interrupt->InterruptListEntry);
        Interrupt->Connected = FALSE;
        was_connected = TRUE;
        if (IsListEmpty(&KiArm64InterruptLists[Interrupt->Vector])) {
            HalDisableSystemInterrupt(Interrupt->Vector, Interrupt->Irql);
            PCR->InterruptRoutine[Interrupt->Vector] = KiPassiveRelease;
        }
    }
    KeLowerIrql(OldIrql);
    return was_connected;
}

BOOLEAN KeSynchronizeExecution(IN PKINTERRUPT Interrupt, IN PKSYNCHRONIZE_ROUTINE SynchronizeRoutine, IN PVOID SynchronizeContext) {
    KIRQL OldIrql;
    BOOLEAN Result;
    KeRaiseIrql(Interrupt ? Interrupt->SynchronizeIrql : HIGH_LEVEL, &OldIrql);
    Result = SynchronizeRoutine(SynchronizeContext);
    KeLowerIrql(OldIrql);
    return Result;
}

VOID KeSweepDcache(IN BOOLEAN AllProcessors) { (VOID)AllProcessors; HalSweepDcache(); }
VOID KeSweepIcache(IN BOOLEAN AllProcessors) { (VOID)AllProcessors; HalSweepIcache(); }
VOID KeFlushIcacheRange(IN BOOLEAN AllProcessors, IN PVOID BaseAddress, IN ULONG Length) {
    (VOID)AllProcessors; HalSweepIcacheRange(BaseAddress, Length);
}
VOID KeFlushDcache(IN BOOLEAN AllProcessors, IN PVOID BaseAddress OPTIONAL, IN ULONG Length) {
    (VOID)AllProcessors;
    if (BaseAddress && Length) HalSweepDcacheRange(BaseAddress, Length);
    else HalSweepDcache();
}
VOID KeFlushIoBuffers(IN PMDL Mdl, IN BOOLEAN ReadOperation, IN BOOLEAN DmaOperation) {
    HalFlushIoBuffers(Mdl, ReadOperation, DmaOperation);
}
VOID KeFlushCurrentTb(VOID) {
    __asm__ volatile("dsb sy\n\ttlbi vmalle1\n\tdsb sy\n\tisb" ::: "memory");
}
VOID KeFlushEntireTb(IN BOOLEAN Invalid, IN BOOLEAN AllProcessors) {
    (VOID)Invalid; (VOID)AllProcessors; KeFlushCurrentTb();
}
HARDWARE_PTE KeFlushSingleTb(IN PVOID Virtual, IN BOOLEAN Invalid, IN BOOLEAN AllProcessors, IN PHARDWARE_PTE PtePointer, IN HARDWARE_PTE PteValue) {
    HARDWARE_PTE Old = {0};
    (VOID)Virtual; (VOID)Invalid; (VOID)AllProcessors;
    if (PtePointer) { Old = *PtePointer; *PtePointer = PteValue; }
    KeFlushCurrentTb();
    return Old;
}
VOID KeFlushMultipleTb(IN ULONG Number, IN PVOID *Virtual, IN BOOLEAN Invalid, IN BOOLEAN AllProcessors, IN PHARDWARE_PTE *PtePointer OPTIONAL, IN HARDWARE_PTE PteValue) {
    (VOID)Virtual; (VOID)Invalid; (VOID)AllProcessors;
    if (PtePointer) {
        for (ULONG i = 0; i < Number; i++) {
            if (PtePointer[i]) *PtePointer[i] = PteValue;
        }
    }
    KeFlushCurrentTb();
}

VOID KeDumpMachineState(IN PKPROCESSOR_STATE ProcessorState, IN PCHAR Buffer, IN PULONG BugCheckParameters, IN ULONG NumberOfParameters, IN PKE_BUGCHECK_UNICODE_TO_ANSI UnicodeToAnsiRoutine) {
    (VOID)ProcessorState; (VOID)Buffer; (VOID)BugCheckParameters; (VOID)NumberOfParameters; (VOID)UnicodeToAnsiRoutine;
}
VOID KeStartAllProcessors(VOID) {}
VOID KeCopyTrapDispatcher(VOID) {}
VOID KeGetNonVolatileContextPointers(IN PKNONVOLATILE_CONTEXT_POINTERS NonVolatileContext) {
    if (NonVolatileContext) RtlZeroMemory(NonVolatileContext, sizeof(KNONVOLATILE_CONTEXT_POINTERS));
}
VOID KiSaveProcessorControlState(IN PKPROCESSOR_STATE ProcessorState) { (VOID)ProcessorState; }
VOID KiRestoreProcessorControlState(IN PKPROCESSOR_STATE ProcessorState) { (VOID)ProcessorState; }
VOID KiDispatchException(IN PEXCEPTION_RECORD ExceptionRecord, IN PKEXCEPTION_FRAME ExceptionFrame, IN PKTRAP_FRAME TrapFrame, IN KPROCESSOR_MODE PreviousMode, IN BOOLEAN FirstChance) {
    (VOID)ExceptionFrame; (VOID)TrapFrame; (VOID)PreviousMode; (VOID)FirstChance;
    KeBugCheckEx(KMODE_EXCEPTION_NOT_HANDLED,
                 ExceptionRecord ? (ULONG)ExceptionRecord->ExceptionCode : 0,
                 ExceptionRecord ? (ULONG)(ULONG_PTR)ExceptionRecord->ExceptionAddress : 0, 0, 0);
}
VOID KiInitializeUserApc(IN PKEXCEPTION_FRAME ExceptionFrame, IN PKTRAP_FRAME TrapFrame, IN PKNORMAL_ROUTINE NormalRoutine, IN PVOID NormalContext, IN PVOID SystemArgument1, IN PVOID SystemArgument2) {
    PKTHREAD Thread = KeGetCurrentThread();
    if (!TrapFrame || KeUserApcDispatcher == 0) return;

    CONTEXT ContextRecord;
    RtlZeroMemory(&ContextRecord, sizeof(ContextRecord));
    ContextRecord.ContextFlags = CONTEXT_FULL;
    KeContextFromKframes(TrapFrame, ExceptionFrame, &ContextRecord);
    if (Thread && Thread->Teb != NULL) {
        ContextRecord.X18 = (ULONGLONG)(ULONG_PTR)Thread->Teb;
    }

    ULONG_PTR Length = (sizeof(CONTEXT) + 15ULL) & ~15ULL;
    ULONG_PTR UserSp = (TrapFrame->Sp & ~15ULL) - Length;
    if (!MmArm64ValidateUserBuffer((PVOID)UserSp, (ULONG)Length, TRUE)) {
        return;
    }
    RtlMoveMemory((PVOID)UserSp, &ContextRecord, sizeof(CONTEXT));

    TrapFrame->Sp   = UserSp;
    TrapFrame->X[0] = (ULONGLONG)(ULONG_PTR)NormalContext;
    TrapFrame->X[1] = (ULONGLONG)(ULONG_PTR)SystemArgument1;
    TrapFrame->X[2] = (ULONGLONG)(ULONG_PTR)SystemArgument2;
    TrapFrame->X[3] = (ULONGLONG)(ULONG_PTR)NormalRoutine;
    TrapFrame->X[4] = UserSp;
    if (Thread && Thread->Teb != NULL) {
        TrapFrame->X[18] = (ULONGLONG)(ULONG_PTR)Thread->Teb;
    }
    TrapFrame->Pc   = (ULONGLONG)KeUserApcDispatcher;
    TrapFrame->Spsr = 0ULL;
}

NTSTATUS NtContinue(IN PCONTEXT ContextRecord, IN BOOLEAN TestAlert) {
    PKTHREAD Thread = KeGetCurrentThread();
    if (!Thread || !Thread->TrapFrame || !ContextRecord) {
        return STATUS_INVALID_PARAMETER;
    }
    if (KeGetPreviousMode() == UserMode) {
        if (!MmArm64ValidateUserBuffer(ContextRecord, sizeof(CONTEXT), FALSE)) {
            return STATUS_ACCESS_VIOLATION;
        }
    }
    CONTEXT LocalCtx;
    RtlMoveMemory(&LocalCtx, ContextRecord, sizeof(CONTEXT));
    KeContextToKframes(Thread->TrapFrame, NULL, &LocalCtx, LocalCtx.ContextFlags, UserMode);
    if (Thread->Teb != NULL) {
        Thread->TrapFrame->X[18] = (ULONGLONG)(ULONG_PTR)Thread->Teb;
    }
    Thread->TrapFrame->Spsr = 0ULL;
    if (TestAlert) {
        KeTestAlertThread(UserMode);
    }
    return STATUS_SUCCESS;
}

NTSTATUS NtRaiseException(IN PEXCEPTION_RECORD ExceptionRecord, IN PCONTEXT ContextRecord, IN BOOLEAN FirstChance) {
    PKTHREAD Thread = KeGetCurrentThread();
    EXCEPTION_RECORD LocalEr;
    CONTEXT LocalCtx;

    if (!Thread || !ExceptionRecord || !ContextRecord) {
        return STATUS_INVALID_PARAMETER;
    }
    if (KeGetPreviousMode() == UserMode) {
        if (!MmArm64ValidateUserBuffer(ExceptionRecord, sizeof(EXCEPTION_RECORD), FALSE) ||
            !MmArm64ValidateUserBuffer(ContextRecord, sizeof(CONTEXT), FALSE)) {
            return STATUS_ACCESS_VIOLATION;
        }
    }

    RtlMoveMemory(&LocalEr, ExceptionRecord, sizeof(EXCEPTION_RECORD));
    RtlMoveMemory(&LocalCtx, ContextRecord, sizeof(CONTEXT));
    if (LocalEr.NumberParameters > EXCEPTION_MAXIMUM_PARAMETERS) {
        LocalEr.NumberParameters = EXCEPTION_MAXIMUM_PARAMETERS;
    }

    if (FirstChance && Thread->TrapFrame != NULL && KeUserExceptionDispatcher != 0) {
        /* Update trap frame with caller-supplied context before dispatching to KiUserExceptionDispatcher */
        KeContextToKframes(Thread->TrapFrame, NULL, &LocalCtx, LocalCtx.ContextFlags, UserMode);
        if (KiArm64DispatchUserException(Thread->TrapFrame, &LocalEr, &LocalCtx)) {
            return STATUS_SUCCESS;
        }
    }

    /* Second-chance / unhandled user exception: log concisely and terminate user process (or thread for critical procs) */
    KiArm64LogUnhandledUserException(Thread, &LocalEr, &LocalCtx);
    Thread->PreviousMode = KernelMode;
    if (!KiArm64IsCriticalProcess(Thread)) {
        ZwTerminateProcess(NtCurrentProcess(), LocalEr.ExceptionCode);
    }
    ZwTerminateThread(NtCurrentThread(), LocalEr.ExceptionCode);
    return LocalEr.ExceptionCode;
}

NTSTATUS NtYieldExecution(VOID) {
    KIRQL OldIrql;
    PKPRCB Prcb = KeGetCurrentPrcb();
    PKTHREAD OldThread = Prcb->CurrentThread;
    PKTHREAD Next;

    KeRaiseIrql(DISPATCH_LEVEL, &OldIrql);
    Next = Prcb->NextThread;
    if (Next != NULL) {
        Prcb->NextThread = NULL;
    } else if (KiReadySummary != 0) {
        Next = KiFindReadyThread(0, HIGH_PRIORITY, 0);
    }

    if (Next == NULL || Next == OldThread || Next == Prcb->IdleThread) {
        KeLowerIrql(OldIrql);
        return STATUS_NO_YIELD_PERFORMED;
    }

    if (OldThread != Prcb->IdleThread) {
        OldThread->State = Ready;
        OldThread->Quantum = OldThread->ApcState.Process->ThreadQuantum;
        KiReadyThread(OldThread);
    }
    KiSwapContextInternal(OldThread, Next);
    KeLowerIrql(OldIrql);
    return STATUS_SUCCESS;
}

/* ============================================================================
 * Keyed Event Synchronization Primitives (WinXP+ / Chromium SRWLock/CV support)
 * ============================================================================ */

#define KEYED_EVENT_BUCKETS 64

typedef struct _ARM64_KEYED_WAIT_ENTRY {
    LIST_ENTRY Link;
    PVOID EventObj;
    PVOID KeyValue;
    KEVENT Event;
    BOOLEAN Paired;
} ARM64_KEYED_WAIT_ENTRY, *PARM64_KEYED_WAIT_ENTRY;

static KSPIN_LOCK KiKeyedEventLock = 0;
static BOOLEAN KiKeyedEventInit = FALSE;
static LIST_ENTRY KiKeyedWaiters[KEYED_EVENT_BUCKETS];
static LIST_ENTRY KiKeyedReleasers[KEYED_EVENT_BUCKETS];

static VOID KiEnsureKeyedEventInit(VOID) {
    if (!KiKeyedEventInit) {
        for (ULONG i = 0; i < KEYED_EVENT_BUCKETS; i++) {
            InitializeListHead(&KiKeyedWaiters[i]);
            InitializeListHead(&KiKeyedReleasers[i]);
        }
        KiKeyedEventInit = TRUE;
    }
}

static ULONG KiKeyedHash(PVOID EventObj, PVOID KeyValue) {
    ULONG_PTR h = ((ULONG_PTR)EventObj >> 4) ^ ((ULONG_PTR)KeyValue >> 2);
    h ^= (h >> 11);
    return (ULONG)(h & (KEYED_EVENT_BUCKETS - 1));
}

NTSTATUS NtCreateKeyedEvent(
    OUT PHANDLE KeyedEventHandle,
    IN ACCESS_MASK DesiredAccess,
    IN POBJECT_ATTRIBUTES ObjectAttributes OPTIONAL,
    IN ULONG Flags
    )
{
    (VOID)DesiredAccess;
    (VOID)Flags;
    /* Back keyed event handles with a standard NT Event object so Ob handle management,
     * duplication, naming, security, and NtClose all work identically to native objects. */
    return NtCreateEvent(KeyedEventHandle, EVENT_ALL_ACCESS, ObjectAttributes, NotificationEvent, FALSE);
}

static NTSTATUS KiKeyedEventRendezvous(
    IN HANDLE KeyedEventHandle OPTIONAL,
    IN PVOID KeyValue,
    IN BOOLEAN Alertable,
    IN PLARGE_INTEGER Timeout OPTIONAL,
    IN BOOLEAN IsWait
    )
{
    KPROCESSOR_MODE PreviousMode = KeGetPreviousMode();
    LARGE_INTEGER TimeoutVal;
    PLARGE_INTEGER CapturedTimeout = NULL;
    PVOID EventObj = NULL;
    BOOLEAN RefObj = FALSE;
    NTSTATUS Status;

    if (((ULONG_PTR)KeyValue & 1ULL) != 0) {
        return STATUS_INVALID_PARAMETER_1;
    }

    if (ARGUMENT_PRESENT(Timeout)) {
        if (PreviousMode != KernelMode) {
            try {
                TimeoutVal = ProbeAndReadLargeInteger(Timeout);
                CapturedTimeout = &TimeoutVal;
            } except(ExSystemExceptionFilter()) {
                return GetExceptionCode();
            }
        } else {
            CapturedTimeout = Timeout;
        }
    }

    if (KeyedEventHandle != NULL) {
        Status = ObReferenceObjectByHandle(KeyedEventHandle, 0, ExEventObjectType,
                                           PreviousMode, &EventObj, NULL);
        if (!NT_SUCCESS(Status)) {
            return Status;
        }
        RefObj = TRUE;
    } else {
        EventObj = (PVOID)PsGetCurrentProcess();
    }

    ULONG Bucket = KiKeyedHash(EventObj, KeyValue);
    ARM64_KEYED_WAIT_ENTRY LocalEntry;
    KIRQL OldIrql;

    ExAcquireSpinLock(&KiKeyedEventLock, &OldIrql);
    (VOID)KiKeyedEventLock;
    KiEnsureKeyedEventInit();

    PLIST_ENTRY MatchList = IsWait ? &KiKeyedReleasers[Bucket] : &KiKeyedWaiters[Bucket];
    PLIST_ENTRY MyList    = IsWait ? &KiKeyedWaiters[Bucket]   : &KiKeyedReleasers[Bucket];

    /* Check if a counterpart is already waiting on (EventObj, KeyValue) */
    for (PLIST_ENTRY cur = MatchList->Flink; cur != MatchList; cur = cur->Flink) {
        PARM64_KEYED_WAIT_ENTRY peer = CONTAINING_RECORD(cur, ARM64_KEYED_WAIT_ENTRY, Link);
        if (peer->EventObj == EventObj && peer->KeyValue == KeyValue) {
            RemoveEntryList(&peer->Link);
            peer->Paired = TRUE;
            KeSetEvent(&peer->Event, 0, FALSE);
            ExReleaseSpinLock(&KiKeyedEventLock, OldIrql);
            if (RefObj) ObDereferenceObject(EventObj);
            return STATUS_SUCCESS;
        }
    }

    /* No counterpart yet: enqueue our stack-local waiter and block */
    LocalEntry.EventObj = EventObj;
    LocalEntry.KeyValue = KeyValue;
    LocalEntry.Paired   = FALSE;
    KeInitializeEvent(&LocalEntry.Event, NotificationEvent, FALSE);
    InsertTailList(MyList, &LocalEntry.Link);
    ExReleaseSpinLock(&KiKeyedEventLock, OldIrql);

    Status = KeWaitForSingleObject(&LocalEntry.Event, Executive, PreviousMode, Alertable, CapturedTimeout);

    ExAcquireSpinLock(&KiKeyedEventLock, &OldIrql);
    if (!LocalEntry.Paired) {
        RemoveEntryList(&LocalEntry.Link);
    } else {
        Status = STATUS_SUCCESS;
    }
    ExReleaseSpinLock(&KiKeyedEventLock, OldIrql);

    if (RefObj) ObDereferenceObject(EventObj);
    return Status;
}

NTSTATUS NtWaitForKeyedEvent(
    IN HANDLE KeyedEventHandle OPTIONAL,
    IN PVOID KeyValue,
    IN BOOLEAN Alertable,
    IN PLARGE_INTEGER Timeout OPTIONAL
    )
{
    return KiKeyedEventRendezvous(KeyedEventHandle, KeyValue, Alertable, Timeout, TRUE);
}

NTSTATUS NtReleaseKeyedEvent(
    IN HANDLE KeyedEventHandle OPTIONAL,
    IN PVOID KeyValue,
    IN BOOLEAN Alertable,
    IN PLARGE_INTEGER Timeout OPTIONAL
    )
{
    return KiKeyedEventRendezvous(KeyedEventHandle, KeyValue, Alertable, Timeout, FALSE);
}
NTSTATUS NtFlushWriteBuffer(VOID) { KeFlushWriteBuffer(); return STATUS_SUCCESS; }
NTSTATUS NtFlushInstructionCache(IN HANDLE ProcessHandle, IN PVOID BaseAddress OPTIONAL, IN ULONG Length) {
    (VOID)ProcessHandle;
    if (BaseAddress && Length) HalSweepIcacheRange(BaseAddress, Length);
    else HalSweepIcache();
    return STATUS_SUCCESS;
}
NTSTATUS NtCallbackReturn(IN PVOID OutputBuffer, IN ULONG OutputLength, IN NTSTATUS Status) { (VOID)OutputBuffer; (VOID)OutputLength; (VOID)Status; return STATUS_NOT_IMPLEMENTED; }
VOID KiChainedDispatch(VOID) {}
VOID KiInterruptDispatch(VOID) {}
VOID KiInterruptDispatchRaise(IN PKINTERRUPT Interrupt) { (VOID)Interrupt; }
VOID KiInterruptDispatchSame(IN PKINTERRUPT Interrupt) { (VOID)Interrupt; }
VOID KiFloatingDispatch(VOID) {}
VOID KiUnexpectedInterrupt(VOID) {}
VOID KiIpiSend(KAFFINITY TargetProcessors, KIPI_REQUEST IpiRequest) { (VOID)TargetProcessors; (VOID)IpiRequest; }
VOID KiIpiSendPacket(IN KAFFINITY TargetProcessors, IN PKIPI_WORKER WorkerFunction, IN PVOID P1, IN PVOID P2, IN PVOID P3) { (VOID)TargetProcessors; (VOID)WorkerFunction; (VOID)P1; (VOID)P2; (VOID)P3; }
ULONG KiIpiProcessRequests(VOID) { return 0; }
VOID KiIpiStallOnPacketTargets(IN KAFFINITY TargetProcessors) { (VOID)TargetProcessors; }
ULONG KiIpiGenericCall(IN PKIPI_BROADCAST_WORKER BroadcastFunction, IN ULONG Context) {
    return BroadcastFunction ? BroadcastFunction(Context) : 0;
}
VOID KiRundownThread(IN PKTHREAD Thread) { (VOID)Thread; }
BOOLEAN KiIsThreadNumericStateSaved(IN PKTHREAD Thread) { (VOID)Thread; return TRUE; }
BOOLEAN KeSetAutoAlignmentProcess(IN PKPROCESS Process, IN BOOLEAN Enable) {
    BOOLEAN Old = Process->AutoAlignment;
    Process->AutoAlignment = Enable;
    return Old;
}
BOOLEAN KeSetAutoAlignmentThread(IN PKTHREAD Thread, IN BOOLEAN Enable) {
    BOOLEAN Old = Thread->AutoAlignment;
    Thread->AutoAlignment = Enable;
    return Old;
}
VOID KiRestoreProcessorState(IN PKTRAP_FRAME TrapFrame, IN PKEXCEPTION_FRAME ExceptionFrame) { (VOID)TrapFrame; (VOID)ExceptionFrame; }
VOID KiSaveProcessorState(IN PKTRAP_FRAME TrapFrame, IN PKEXCEPTION_FRAME ExceptionFrame) { (VOID)TrapFrame; (VOID)ExceptionFrame; }
