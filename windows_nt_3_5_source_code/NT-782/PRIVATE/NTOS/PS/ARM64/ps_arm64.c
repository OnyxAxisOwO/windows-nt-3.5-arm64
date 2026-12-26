/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 Port for Windows NT 3.5 (Build 782)

Module Name:

    ps_arm64.c

Abstract:

    ARM64 Process/Thread Manager architecture-specific routines.

--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "psp.h"

extern VOID KiArm64EnterUserMode(PKTRAP_FRAME UserTrapFrame);

NTSTATUS
PspLookupKernelUserEntryPoints (
    VOID
    )
{
    NTSTATUS Status;
    PVOID Addr = NULL;

    Status = PspLookupSystemDllEntryPoint("KiUserExceptionDispatcher", &Addr);
    if (!NT_SUCCESS(Status)) {
        return Status;
    }
    KeUserExceptionDispatcher = (ULONG)(ULONG_PTR)Addr;

    Addr = NULL;
    Status = PspLookupSystemDllEntryPoint("KiUserApcDispatcher", &Addr);
    if (!NT_SUCCESS(Status)) {
        return Status;
    }
    KeUserApcDispatcher = (ULONG)(ULONG_PTR)Addr;

    return STATUS_SUCCESS;
}

VOID
PspGetContext (
    IN PKTRAP_FRAME TrapFrame,
    IN PKNONVOLATILE_CONTEXT_POINTERS ContextPointers,
    IN OUT PCONTEXT Context
    )
{
    (VOID)ContextPointers;
    KeContextFromKframes(TrapFrame, NULL, Context);
}

VOID
PspSetContext (
    OUT PKTRAP_FRAME TrapFrame,
    OUT PKNONVOLATILE_CONTEXT_POINTERS ContextPointers,
    IN PCONTEXT Context,
    IN KPROCESSOR_MODE Mode
    )
{
    (VOID)ContextPointers;
    KeContextToKframes(TrapFrame, NULL, Context, Context->ContextFlags, Mode);
}

NTSTATUS
NtSetLdtEntries (
    IN ULONG Selector0,
    IN ULONG Entry0Low,
    IN ULONG Entry0Hi,
    IN ULONG Selector1,
    IN ULONG Entry1Low,
    IN ULONG Entry1Hi
    )
{
    (VOID)Selector0; (VOID)Entry0Low; (VOID)Entry0Hi;
    (VOID)Selector1; (VOID)Entry1Low; (VOID)Entry1Hi;
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
PspQueryLdtInformation (
    IN PEPROCESS Process,
    OUT PVOID LdtInformation,
    IN ULONG LdtInformationLength,
    OUT PULONG ReturnLength
    )
{
    (VOID)Process; (VOID)LdtInformation; (VOID)LdtInformationLength; (VOID)ReturnLength;
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
PspSetLdtSize (
    IN PEPROCESS Process,
    IN PVOID LdtSize,
    IN ULONG LdtSizeLength
    )
{
    (VOID)Process; (VOID)LdtSize; (VOID)LdtSizeLength;
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
PspSetLdtInformation (
    IN PEPROCESS Process,
    IN PVOID LdtInformation,
    IN ULONG LdtInformationLength
    )
{
    (VOID)Process; (VOID)LdtInformation; (VOID)LdtInformationLength;
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
PspQueryDescriptorThread (
    IN PETHREAD Thread,
    OUT PVOID ThreadInformation,
    IN ULONG ThreadInformationLength,
    OUT PULONG ReturnLength
    )
{
    (VOID)Thread; (VOID)ThreadInformation; (VOID)ThreadInformationLength; (VOID)ReturnLength;
    return STATUS_NOT_IMPLEMENTED;
}

VOID
PspDeleteLdt (
    IN PEPROCESS Process
    )
{
    (VOID)Process;
}

VOID
PspDeleteVdmObjects (
    IN PEPROCESS Process
    )
{
    (VOID)Process;
}

NTSTATUS
PspCreateProcessNotifyRoutine (
    VOID
    )
{
    return STATUS_SUCCESS;
}

VOID
PspGetSetContextSpecialApc (
    IN PKAPC Apc,
    IN PKNORMAL_ROUTINE *NormalRoutine,
    IN PVOID *NormalContext,
    IN PVOID *SystemArgument1,
    IN PVOID *SystemArgument2
    )
{
    PGETSETCONTEXT ContextBlock;
    PKTRAP_FRAME TrapFrame;
    PETHREAD Thread;

    (VOID)NormalRoutine;
    (VOID)NormalContext;

    ContextBlock = CONTAINING_RECORD(Apc, GETSETCONTEXT, Apc);
    Thread = (PETHREAD)(*SystemArgument2);
    TrapFrame = Thread ? Thread->Tcb.TrapFrame : NULL;

    /* Fallback for a newly created user thread that has not yet taken a syscall trap */
    if (TrapFrame == NULL && Thread && Thread->Tcb.InitialStack != NULL && !IS_SYSTEM_THREAD(Thread)) {
        TrapFrame = (PKTRAP_FRAME)(((ULONG_PTR)Thread->Tcb.InitialStack & ~15ULL) - sizeof(KTRAP_FRAME));
    }

    if (TrapFrame != NULL) {
        if (*SystemArgument1 != NULL) {
            /* NtSetContextThread */
            KeContextToKframes(TrapFrame, NULL, &ContextBlock->Context,
                               ContextBlock->Context.ContextFlags, ContextBlock->Mode);
            if (ContextBlock->Mode == UserMode) {
                TrapFrame->Spsr &= 0xF0000000ULL;
                if (Thread->Tcb.Teb != NULL) {
                    TrapFrame->X[18] = (ULONGLONG)(ULONG_PTR)Thread->Tcb.Teb;
                }
            }
        } else {
            /* NtGetContextThread */
            KeContextFromKframes(TrapFrame, NULL, &ContextBlock->Context);
        }
    }

    KeSetEvent(&ContextBlock->OperationComplete, 0, FALSE);
}

NTSTATUS
PspSetProcessIoHandlers (
    IN PEPROCESS Process,
    IN PVOID IoHandlerInformation,
    IN ULONG IoHandlerLength
    )
{
    (VOID)Process; (VOID)IoHandlerInformation; (VOID)IoHandlerLength;
    return STATUS_SUCCESS;
}
