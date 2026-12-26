/*++
ARM64 Kernel Debugger (KD) stub hooks for Windows NT 3.5 (Build 782).
--*/
#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "kdp.h"

BOOLEAN KdInitSystem(IN PLOADER_PARAMETER_BLOCK LoaderBlock OPTIONAL, IN BOOLEAN StopInDebugger) {
    (VOID)LoaderBlock; (VOID)StopInDebugger;
    KdDebuggerEnabled = FALSE;
    KdDebuggerNotPresent = TRUE;
    return TRUE;
}

BOOLEAN KdPollBreakIn(VOID) { return FALSE; }

BOOLEAN KdpTrap(IN PKTRAP_FRAME TrapFrame, IN PKEXCEPTION_FRAME ExceptionFrame, IN PEXCEPTION_RECORD ExceptionRecord, IN PCONTEXT ContextRecord, IN KPROCESSOR_MODE PreviousMode, IN BOOLEAN SecondChance) {
    (VOID)TrapFrame; (VOID)ExceptionFrame; (VOID)ExceptionRecord;
    (VOID)ContextRecord; (VOID)PreviousMode; (VOID)SecondChance;
    return FALSE;
}

BOOLEAN KdpStub(IN PKTRAP_FRAME TrapFrame, IN PKEXCEPTION_FRAME ExceptionFrame, IN PEXCEPTION_RECORD ExceptionRecord, IN PCONTEXT ContextRecord, IN KPROCESSOR_MODE PreviousMode, IN BOOLEAN SecondChance) {
    (VOID)TrapFrame; (VOID)ExceptionFrame; (VOID)ExceptionRecord;
    (VOID)ContextRecord; (VOID)PreviousMode; (VOID)SecondChance;
    return FALSE;
}

VOID KdpSetLoadState(IN PDBGKD_WAIT_STATE_CHANGE WaitStateChange, IN PCONTEXT ContextRecord) {
    (VOID)WaitStateChange; (VOID)ContextRecord;
}

VOID KdpSetStateChange(IN PDBGKD_WAIT_STATE_CHANGE WaitStateChange, IN PEXCEPTION_RECORD ExceptionRecord, IN PCONTEXT ContextRecord, IN BOOLEAN SecondChance) {
    (VOID)WaitStateChange; (VOID)ExceptionRecord; (VOID)ContextRecord; (VOID)SecondChance;
}

VOID KdpGetStateChange(IN PDBGKD_MANIPULATE_STATE ManipulateState, IN PCONTEXT ContextRecord) {
    (VOID)ManipulateState; (VOID)ContextRecord;
}

VOID KdpReadControlSpace(IN PDBGKD_MANIPULATE_STATE m, IN PSTRING AdditionalData, IN PCONTEXT Context) {
    (VOID)m; (VOID)AdditionalData; (VOID)Context;
}

VOID KdpWriteControlSpace(IN PDBGKD_MANIPULATE_STATE m, IN PSTRING AdditionalData, IN PCONTEXT Context) {
    (VOID)m; (VOID)AdditionalData; (VOID)Context;
}

VOID KdpReadIoSpace(IN PDBGKD_MANIPULATE_STATE m, IN PSTRING AdditionalData, IN PCONTEXT Context) {
    (VOID)m; (VOID)AdditionalData; (VOID)Context;
}

VOID KdpWriteIoSpace(IN PDBGKD_MANIPULATE_STATE m, IN PSTRING AdditionalData, IN PCONTEXT Context) {
    (VOID)m; (VOID)AdditionalData; (VOID)Context;
}

VOID KdpReboot(VOID) {
    HalReturnToFirmware(HalRebootRoutine);
}

BOOLEAN KdPortInitialize(IN PDEBUG_PARAMETERS DebugParameters, IN PLOADER_PARAMETER_BLOCK LoaderBlock, IN BOOLEAN Initialize) {
    (VOID)DebugParameters; (VOID)LoaderBlock; (VOID)Initialize;
    return FALSE;
}

ULONG KdPortGetByte(OUT PUCHAR Input) { (VOID)Input; return CP_GET_NODATA; }
ULONG KdPortPollByte(OUT PUCHAR Input) { (VOID)Input; return CP_GET_NODATA; }
VOID  KdPortPutByte(IN UCHAR Output) { (VOID)Output; }
VOID  KdPortSave(VOID) {}
VOID  KdPortRestore(VOID) {}
BOOLEAN KdpSwitchProcessor(IN PEXCEPTION_RECORD ExceptionRecord, IN OUT PCONTEXT ContextRecord, IN BOOLEAN SecondChance) {
    (VOID)ExceptionRecord; (VOID)ContextRecord; (VOID)SecondChance;
    return FALSE;
}
BOOLEAN KdpReportExceptionStateChange(IN PEXCEPTION_RECORD ExceptionRecord, IN OUT PCONTEXT ContextRecord, IN BOOLEAN SecondChance) {
    (VOID)ExceptionRecord; (VOID)ContextRecord; (VOID)SecondChance;
    return FALSE;
}
BOOLEAN KdpReportLoadSymbolsStateChange(IN PSTRING PathName, IN PKD_SYMBOLS_INFO SymbolInfo, IN BOOLEAN UnloadSymbols, IN OUT PCONTEXT ContextRecord) {
    (VOID)PathName; (VOID)SymbolInfo; (VOID)UnloadSymbols; (VOID)ContextRecord;
    return FALSE;
}
NTSTATUS KdSystemDebugControl(IN SYSDBG_COMMAND Command, IN PVOID InputBuffer, IN ULONG InputBufferLength, OUT PVOID OutputBuffer, IN ULONG OutputBufferLength, OUT PULONG ReturnLength, IN KPROCESSOR_MODE PreviousMode) {
    (VOID)Command; (VOID)InputBuffer; (VOID)InputBufferLength; (VOID)OutputBuffer;
    (VOID)OutputBufferLength; (VOID)ReturnLength; (VOID)PreviousMode;
    return STATUS_UNSUCCESSFUL;
}
