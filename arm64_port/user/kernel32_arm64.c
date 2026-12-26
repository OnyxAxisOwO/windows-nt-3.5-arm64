/*++
ARM64 Architecture Support for Real Windows NT 3.5 (Build 782) KERNEL32.DLL.
Provides BaseInitializeContext, Interlocked*, Enter/LeaveCriticalSection,
BaseGetTickCount, BaseSwitchStackThenTerminate, and BaseAttachCompleteThunk.
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _KERNEL32_ 1

#include "basedll.h"

int _fltused = 0;

extern VOID BaseThreadStart(LPTHREAD_START_ROUTINE lpStartAddress, LPVOID lpParameter);
extern VOID BaseFreeStackAndTerminate(PVOID OldStack, DWORD ExitCode);
extern VOID BaseAttachComplete(PCONTEXT Context);

VOID
BaseInitializeContext(
    OUT PCONTEXT Context,
    IN PVOID Parameter OPTIONAL,
    IN PVOID InitialPc OPTIONAL,
    IN PVOID InitialSp OPTIONAL,
    IN BOOLEAN NewThread
    )
{
    RtlZeroMemory(Context, sizeof(CONTEXT));
    Context->ContextFlags = CONTEXT_FULL;
    Context->Sp = (ULONGLONG)((ULONG_PTR)InitialSp & ~(ULONG_PTR)15);
    Context->Cpsr = 0;
    if (NewThread) {
        Context->Pc = (ULONGLONG)(ULONG_PTR)BaseThreadStart;
        Context->X0 = (ULONGLONG)(ULONG_PTR)InitialPc;
        Context->X1 = (ULONGLONG)(ULONG_PTR)Parameter;
    } else {
        Context->Pc = (ULONGLONG)(ULONG_PTR)InitialPc;
        Context->X0 = (ULONGLONG)(ULONG_PTR)Parameter;
    }
}

LONG WINAPI InterlockedIncrement(LPLONG lpAddend) {
    return __atomic_add_fetch(lpAddend, 1, __ATOMIC_SEQ_CST);
}

LONG WINAPI InterlockedDecrement(LPLONG lpAddend) {
    return __atomic_sub_fetch(lpAddend, 1, __ATOMIC_SEQ_CST);
}

LONG WINAPI InterlockedExchange(LPLONG Target, LONG Value) {
    return __atomic_exchange_n(Target, Value, __ATOMIC_SEQ_CST);
}

VOID WINAPI EnterCriticalSection(LPCRITICAL_SECTION lpCriticalSection) {
    RtlEnterCriticalSection((PRTL_CRITICAL_SECTION)lpCriticalSection);
}

VOID WINAPI LeaveCriticalSection(LPCRITICAL_SECTION lpCriticalSection) {
    RtlLeaveCriticalSection((PRTL_CRITICAL_SECTION)lpCriticalSection);
}

ULONG BaseGetTickCount(IN LARGE_INTEGER CurrentTime, IN LARGE_INTEGER BootTime) {
    LONGLONG diff = CurrentTime.QuadPart - BootTime.QuadPart;
    if (diff < 0) diff = CurrentTime.QuadPart;
    return (ULONG)((ULONGLONG)diff / 10000ULL);
}

__attribute__((naked))
VOID BaseSwitchStackThenTerminate(
    IN PVOID StackLimit,
    IN PVOID NewStack,
    IN DWORD ExitCode
    )
{
    __asm__ volatile(
        "and x1, x1, #~15\n\t"
        "mov sp, x1\n\t"
        "mov x1, x2\n\t"
        "b BaseFreeStackAndTerminate\n\t"
    );
}

VOID BaseAttachCompleteThunk(VOID) {
    CONTEXT ctx;
    RtlCaptureContext(&ctx);
    BaseAttachComplete(&ctx);
}
