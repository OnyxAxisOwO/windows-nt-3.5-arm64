/*++

Copyright (c) 1990  Microsoft Corporation

Module Name:

    eballoc.c

Abstract:

    Process/Thread Environment Block allocation functions

Author:

    Steve Wood (stevewo) 10-May-1990

Revision History:

--*/

#include "ntrtlp.h"
#include <nturtl.h>

#if defined(ALLOC_PRAGMA) && defined(NTOS_KERNEL_RUNTIME)
#pragma alloc_text(PAGE,RtlAcquirePebLock)
#pragma alloc_text(PAGE,RtlReleasePebLock)
#endif

typedef VOID (*PEB_LOCK_ROUTINE)(PVOID FastLock);

VOID
RtlAcquirePebLock( VOID )
{
    PPEB Peb;

    RTL_PAGED_CODE();

    Peb = NtCurrentPeb();

#ifdef _NTDLL_USER_
    RtlEnterCriticalSection((PRTL_CRITICAL_SECTION)Peb->FastPebLock);
#else
    if (Peb && Peb->FastPebLockRoutine) {
        ((PEB_LOCK_ROUTINE)Peb->FastPebLockRoutine)(Peb->FastPebLock);
    }
#endif
}

VOID
RtlReleasePebLock( VOID )
{
    PPEB Peb;

    RTL_PAGED_CODE();

    Peb = NtCurrentPeb();

#ifdef _NTDLL_USER_
    RtlLeaveCriticalSection((PRTL_CRITICAL_SECTION)Peb->FastPebLock);
#else
    if (Peb && Peb->FastPebUnlockRoutine) {
        ((PEB_LOCK_ROUTINE)Peb->FastPebUnlockRoutine)(Peb->FastPebLock);
    }
#endif
}
