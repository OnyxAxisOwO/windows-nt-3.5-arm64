/* Auto-generated from NT-782/PRIVATE/NTOS/KE/SERVICES.TAB */
typedef long NTSTATUS;
typedef unsigned long ULONG;
typedef unsigned char UCHAR;
typedef signed char CCHAR;
typedef unsigned long long ULONG_PTR;
#define KernelMode 0
extern CCHAR *KiArm64GetPreviousModePtr(void);

extern NTSTATUS NtAcceptConnectPort(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtAccessCheck(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7);
extern NTSTATUS NtAccessCheckAndAuditAlarm(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10);
extern NTSTATUS NtAdjustGroupsToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtAdjustPrivilegesToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtAlertResumeThread(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtAlertThread(ULONG_PTR a0);
extern NTSTATUS NtAllocateLocallyUniqueId(ULONG_PTR a0);
extern NTSTATUS NtAllocateVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtCancelIoFile(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtCancelTimer(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtClearEvent(ULONG_PTR a0);
extern NTSTATUS NtClose(ULONG_PTR a0);
extern NTSTATUS NtCloseObjectAuditAlarm(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtCompleteConnectPort(ULONG_PTR a0);
extern NTSTATUS NtConnectPort(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7);
extern NTSTATUS NtContinue(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtCreateDirectoryObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtCreateEvent(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtCreateEventPair(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtCreateFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10);
extern NTSTATUS NtCreateIoCompletion(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtCreateKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6);
extern NTSTATUS NtCreateMailslotFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7);
extern NTSTATUS NtCreateMutant(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtCreateNamedPipeFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10, ULONG_PTR a11, ULONG_PTR a12, ULONG_PTR a13);
extern NTSTATUS NtCreatePagingFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtCreatePort(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtCreateProcess(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7);
extern NTSTATUS NtCreateProfile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6);
extern NTSTATUS NtCreateSection(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6);
extern NTSTATUS NtCreateSemaphore(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtCreateSymbolicLinkObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtCreateThread(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7);
extern NTSTATUS NtCreateTimer(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtCreateToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10, ULONG_PTR a11, ULONG_PTR a12);
extern NTSTATUS NtDelayExecution(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtDeleteFile(ULONG_PTR a0);
extern NTSTATUS NtDeleteKey(ULONG_PTR a0);
extern NTSTATUS NtDeleteValueKey(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtDeviceIoControlFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9);
extern NTSTATUS NtDisplayString(ULONG_PTR a0);
extern NTSTATUS NtDuplicateObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6);
extern NTSTATUS NtDuplicateToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtEnumerateKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtEnumerateValueKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtExtendSection(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtFlushBuffersFile(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtFlushInstructionCache(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtFlushKey(ULONG_PTR a0);
extern NTSTATUS NtFlushVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtFlushWriteBuffer(void);
extern NTSTATUS NtFreeVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtFsControlFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9);
extern NTSTATUS NtGetContextThread(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtGetTickCount(void);
extern NTSTATUS NtImpersonateClientOfPort(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtImpersonateThread(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtInitializeRegistry(ULONG_PTR a0);
extern NTSTATUS NtListenPort(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtLoadDriver(ULONG_PTR a0);
extern NTSTATUS NtLoadKey(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtLockFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9);
extern NTSTATUS NtLockVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtMakeTemporaryObject(ULONG_PTR a0);
extern NTSTATUS NtMapViewOfSection(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9);
extern NTSTATUS NtNotifyChangeDirectoryFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8);
extern NTSTATUS NtNotifyChangeKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9);
extern NTSTATUS NtOpenDirectoryObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtOpenEvent(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtOpenEventPair(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtOpenFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtOpenIoCompletion(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtOpenKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtOpenMutant(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtOpenObjectAuditAlarm(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10, ULONG_PTR a11);
extern NTSTATUS NtOpenProcess(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtOpenProcessToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtOpenSection(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtOpenSemaphore(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtOpenSymbolicLinkObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtOpenThread(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtOpenThreadToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtOpenTimer(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtPrivilegeCheck(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtPrivilegedServiceAuditAlarm(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtPrivilegeObjectAuditAlarm(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtProtectVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtPulseEvent(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtQueryAttributesFile(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtQueryDefaultLocale(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtQueryDirectoryFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10);
extern NTSTATUS NtQueryDirectoryObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6);
extern NTSTATUS NtQueryEaFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8);
extern NTSTATUS NtQueryEvent(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQueryInformationFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQueryIoCompletion(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQueryInformationPort(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQueryInformationProcess(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQueryInformationThread(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQueryInformationToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQueryIntervalProfile(ULONG_PTR a0);
extern NTSTATUS NtQueryKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQueryMutant(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQueryObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQueryPerformanceCounter(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtQuerySection(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQuerySecurityObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQuerySemaphore(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQuerySymbolicLinkObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtQuerySystemEnvironmentValue(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtQuerySystemInformation(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtQuerySystemTime(ULONG_PTR a0);
extern NTSTATUS NtQueryTimer(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtQueryTimerResolution(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtQueryValueKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtQueryVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtQueryVolumeInformationFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtRaiseException(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtRaiseHardError(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtReadFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8);
extern NTSTATUS NtReadRequestData(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtReadVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtRegisterThreadTerminatePort(ULONG_PTR a0);
extern NTSTATUS NtReleaseMutant(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtReleaseProcessMutant(void);
extern NTSTATUS NtReleaseSemaphore(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtRemoveIoCompletion(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtReplaceKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtReplyPort(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtReplyWaitReceivePort(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtReplyWaitReplyPort(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtRequestPort(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtRequestWaitReplyPort(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtResetEvent(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtRestoreKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtResumeThread(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtSaveKey(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtSetContextThread(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtSetDefaultHardErrorPort(ULONG_PTR a0);
extern NTSTATUS NtSetDefaultLocale(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtSetEaFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtSetEvent(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtSetHighEventPair(ULONG_PTR a0);
extern NTSTATUS NtSetHighWaitLowEventPair(ULONG_PTR a0);
extern NTSTATUS NtSetHighWaitLowThread(void);
extern NTSTATUS NtSetInformationFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtSetInformationKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtSetInformationObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtSetInformationProcess(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtSetInformationThread(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtSetInformationToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtSetIntervalProfile(ULONG_PTR a0);
extern NTSTATUS NtSetLdtEntries(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtSetLowEventPair(ULONG_PTR a0);
extern NTSTATUS NtSetLowWaitHighEventPair(ULONG_PTR a0);
extern NTSTATUS NtSetLowWaitHighThread(void);
extern NTSTATUS NtSetSecurityObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtSetSystemEnvironmentValue(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtSetSystemInformation(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtSetSystemTime(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtSetTimer(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtSetTimerResolution(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtSetValueKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtSetVolumeInformationFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtShutdownSystem(ULONG_PTR a0);
extern NTSTATUS NtStartProfile(ULONG_PTR a0);
extern NTSTATUS NtStopProfile(ULONG_PTR a0);
extern NTSTATUS NtSuspendThread(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtSystemDebugControl(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtTerminateProcess(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtTerminateThread(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtTestAlert(void);
extern NTSTATUS NtUnloadDriver(ULONG_PTR a0);
extern NTSTATUS NtUnloadKey(ULONG_PTR a0);
extern NTSTATUS NtUnlockFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtUnlockVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtUnmapViewOfSection(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtVdmControl(ULONG_PTR a0, ULONG_PTR a1);
extern NTSTATUS NtWaitForMultipleObjects(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtWaitForSingleObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2);
extern NTSTATUS NtWaitForProcessMutant(void);
extern NTSTATUS NtWaitHighEventPair(ULONG_PTR a0);
extern NTSTATUS NtWaitLowEventPair(ULONG_PTR a0);
extern NTSTATUS NtWriteFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8);
extern NTSTATUS NtWriteRequestData(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);
extern NTSTATUS NtWriteVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtSetIoCompletion(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);
extern NTSTATUS NtYieldExecution(void);
extern NTSTATUS NtCreateKeyedEvent(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtWaitForKeyedEvent(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtReleaseKeyedEvent(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3);
extern NTSTATUS NtAllocateVirtualMemoryEx(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5);

ULONG_PTR KiServiceTable[] = {
    (ULONG_PTR)NtAcceptConnectPort, /* 0x000 */
    (ULONG_PTR)NtAccessCheck, /* 0x001 */
    (ULONG_PTR)NtAccessCheckAndAuditAlarm, /* 0x002 */
    (ULONG_PTR)NtAdjustGroupsToken, /* 0x003 */
    (ULONG_PTR)NtAdjustPrivilegesToken, /* 0x004 */
    (ULONG_PTR)NtAlertResumeThread, /* 0x005 */
    (ULONG_PTR)NtAlertThread, /* 0x006 */
    (ULONG_PTR)NtAllocateLocallyUniqueId, /* 0x007 */
    (ULONG_PTR)NtAllocateVirtualMemory, /* 0x008 */
    (ULONG_PTR)NtCancelIoFile, /* 0x009 */
    (ULONG_PTR)NtCancelTimer, /* 0x00A */
    (ULONG_PTR)NtClearEvent, /* 0x00B */
    (ULONG_PTR)NtClose, /* 0x00C */
    (ULONG_PTR)NtCloseObjectAuditAlarm, /* 0x00D */
    (ULONG_PTR)NtCompleteConnectPort, /* 0x00E */
    (ULONG_PTR)NtConnectPort, /* 0x00F */
    (ULONG_PTR)NtContinue, /* 0x010 */
    (ULONG_PTR)NtCreateDirectoryObject, /* 0x011 */
    (ULONG_PTR)NtCreateEvent, /* 0x012 */
    (ULONG_PTR)NtCreateEventPair, /* 0x013 */
    (ULONG_PTR)NtCreateFile, /* 0x014 */
    (ULONG_PTR)NtCreateIoCompletion, /* 0x015 */
    (ULONG_PTR)NtCreateKey, /* 0x016 */
    (ULONG_PTR)NtCreateMailslotFile, /* 0x017 */
    (ULONG_PTR)NtCreateMutant, /* 0x018 */
    (ULONG_PTR)NtCreateNamedPipeFile, /* 0x019 */
    (ULONG_PTR)NtCreatePagingFile, /* 0x01A */
    (ULONG_PTR)NtCreatePort, /* 0x01B */
    (ULONG_PTR)NtCreateProcess, /* 0x01C */
    (ULONG_PTR)NtCreateProfile, /* 0x01D */
    (ULONG_PTR)NtCreateSection, /* 0x01E */
    (ULONG_PTR)NtCreateSemaphore, /* 0x01F */
    (ULONG_PTR)NtCreateSymbolicLinkObject, /* 0x020 */
    (ULONG_PTR)NtCreateThread, /* 0x021 */
    (ULONG_PTR)NtCreateTimer, /* 0x022 */
    (ULONG_PTR)NtCreateToken, /* 0x023 */
    (ULONG_PTR)NtDelayExecution, /* 0x024 */
    (ULONG_PTR)NtDeleteFile, /* 0x025 */
    (ULONG_PTR)NtDeleteKey, /* 0x026 */
    (ULONG_PTR)NtDeleteValueKey, /* 0x027 */
    (ULONG_PTR)NtDeviceIoControlFile, /* 0x028 */
    (ULONG_PTR)NtDisplayString, /* 0x029 */
    (ULONG_PTR)NtDuplicateObject, /* 0x02A */
    (ULONG_PTR)NtDuplicateToken, /* 0x02B */
    (ULONG_PTR)NtEnumerateKey, /* 0x02C */
    (ULONG_PTR)NtEnumerateValueKey, /* 0x02D */
    (ULONG_PTR)NtExtendSection, /* 0x02E */
    (ULONG_PTR)NtFlushBuffersFile, /* 0x02F */
    (ULONG_PTR)NtFlushInstructionCache, /* 0x030 */
    (ULONG_PTR)NtFlushKey, /* 0x031 */
    (ULONG_PTR)NtFlushVirtualMemory, /* 0x032 */
    (ULONG_PTR)NtFlushWriteBuffer, /* 0x033 */
    (ULONG_PTR)NtFreeVirtualMemory, /* 0x034 */
    (ULONG_PTR)NtFsControlFile, /* 0x035 */
    (ULONG_PTR)NtGetContextThread, /* 0x036 */
    (ULONG_PTR)NtGetTickCount, /* 0x037 */
    (ULONG_PTR)NtImpersonateClientOfPort, /* 0x038 */
    (ULONG_PTR)NtImpersonateThread, /* 0x039 */
    (ULONG_PTR)NtInitializeRegistry, /* 0x03A */
    (ULONG_PTR)NtListenPort, /* 0x03B */
    (ULONG_PTR)NtLoadDriver, /* 0x03C */
    (ULONG_PTR)NtLoadKey, /* 0x03D */
    (ULONG_PTR)NtLockFile, /* 0x03E */
    (ULONG_PTR)NtLockVirtualMemory, /* 0x03F */
    (ULONG_PTR)NtMakeTemporaryObject, /* 0x040 */
    (ULONG_PTR)NtMapViewOfSection, /* 0x041 */
    (ULONG_PTR)NtNotifyChangeDirectoryFile, /* 0x042 */
    (ULONG_PTR)NtNotifyChangeKey, /* 0x043 */
    (ULONG_PTR)NtOpenDirectoryObject, /* 0x044 */
    (ULONG_PTR)NtOpenEvent, /* 0x045 */
    (ULONG_PTR)NtOpenEventPair, /* 0x046 */
    (ULONG_PTR)NtOpenFile, /* 0x047 */
    (ULONG_PTR)NtOpenIoCompletion, /* 0x048 */
    (ULONG_PTR)NtOpenKey, /* 0x049 */
    (ULONG_PTR)NtOpenMutant, /* 0x04A */
    (ULONG_PTR)NtOpenObjectAuditAlarm, /* 0x04B */
    (ULONG_PTR)NtOpenProcess, /* 0x04C */
    (ULONG_PTR)NtOpenProcessToken, /* 0x04D */
    (ULONG_PTR)NtOpenSection, /* 0x04E */
    (ULONG_PTR)NtOpenSemaphore, /* 0x04F */
    (ULONG_PTR)NtOpenSymbolicLinkObject, /* 0x050 */
    (ULONG_PTR)NtOpenThread, /* 0x051 */
    (ULONG_PTR)NtOpenThreadToken, /* 0x052 */
    (ULONG_PTR)NtOpenTimer, /* 0x053 */
    (ULONG_PTR)NtPrivilegeCheck, /* 0x054 */
    (ULONG_PTR)NtPrivilegedServiceAuditAlarm, /* 0x055 */
    (ULONG_PTR)NtPrivilegeObjectAuditAlarm, /* 0x056 */
    (ULONG_PTR)NtProtectVirtualMemory, /* 0x057 */
    (ULONG_PTR)NtPulseEvent, /* 0x058 */
    (ULONG_PTR)NtQueryAttributesFile, /* 0x059 */
    (ULONG_PTR)NtQueryDefaultLocale, /* 0x05A */
    (ULONG_PTR)NtQueryDirectoryFile, /* 0x05B */
    (ULONG_PTR)NtQueryDirectoryObject, /* 0x05C */
    (ULONG_PTR)NtQueryEaFile, /* 0x05D */
    (ULONG_PTR)NtQueryEvent, /* 0x05E */
    (ULONG_PTR)NtQueryInformationFile, /* 0x05F */
    (ULONG_PTR)NtQueryIoCompletion, /* 0x060 */
    (ULONG_PTR)NtQueryInformationPort, /* 0x061 */
    (ULONG_PTR)NtQueryInformationProcess, /* 0x062 */
    (ULONG_PTR)NtQueryInformationThread, /* 0x063 */
    (ULONG_PTR)NtQueryInformationToken, /* 0x064 */
    (ULONG_PTR)NtQueryIntervalProfile, /* 0x065 */
    (ULONG_PTR)NtQueryKey, /* 0x066 */
    (ULONG_PTR)NtQueryMutant, /* 0x067 */
    (ULONG_PTR)NtQueryObject, /* 0x068 */
    (ULONG_PTR)NtQueryPerformanceCounter, /* 0x069 */
    (ULONG_PTR)NtQuerySection, /* 0x06A */
    (ULONG_PTR)NtQuerySecurityObject, /* 0x06B */
    (ULONG_PTR)NtQuerySemaphore, /* 0x06C */
    (ULONG_PTR)NtQuerySymbolicLinkObject, /* 0x06D */
    (ULONG_PTR)NtQuerySystemEnvironmentValue, /* 0x06E */
    (ULONG_PTR)NtQuerySystemInformation, /* 0x06F */
    (ULONG_PTR)NtQuerySystemTime, /* 0x070 */
    (ULONG_PTR)NtQueryTimer, /* 0x071 */
    (ULONG_PTR)NtQueryTimerResolution, /* 0x072 */
    (ULONG_PTR)NtQueryValueKey, /* 0x073 */
    (ULONG_PTR)NtQueryVirtualMemory, /* 0x074 */
    (ULONG_PTR)NtQueryVolumeInformationFile, /* 0x075 */
    (ULONG_PTR)NtRaiseException, /* 0x076 */
    (ULONG_PTR)NtRaiseHardError, /* 0x077 */
    (ULONG_PTR)NtReadFile, /* 0x078 */
    (ULONG_PTR)NtReadRequestData, /* 0x079 */
    (ULONG_PTR)NtReadVirtualMemory, /* 0x07A */
    (ULONG_PTR)NtRegisterThreadTerminatePort, /* 0x07B */
    (ULONG_PTR)NtReleaseMutant, /* 0x07C */
    (ULONG_PTR)NtReleaseProcessMutant, /* 0x07D */
    (ULONG_PTR)NtReleaseSemaphore, /* 0x07E */
    (ULONG_PTR)NtRemoveIoCompletion, /* 0x07F */
    (ULONG_PTR)NtReplaceKey, /* 0x080 */
    (ULONG_PTR)NtReplyPort, /* 0x081 */
    (ULONG_PTR)NtReplyWaitReceivePort, /* 0x082 */
    (ULONG_PTR)NtReplyWaitReplyPort, /* 0x083 */
    (ULONG_PTR)NtRequestPort, /* 0x084 */
    (ULONG_PTR)NtRequestWaitReplyPort, /* 0x085 */
    (ULONG_PTR)NtResetEvent, /* 0x086 */
    (ULONG_PTR)NtRestoreKey, /* 0x087 */
    (ULONG_PTR)NtResumeThread, /* 0x088 */
    (ULONG_PTR)NtSaveKey, /* 0x089 */
    (ULONG_PTR)NtSetContextThread, /* 0x08A */
    (ULONG_PTR)NtSetDefaultHardErrorPort, /* 0x08B */
    (ULONG_PTR)NtSetDefaultLocale, /* 0x08C */
    (ULONG_PTR)NtSetEaFile, /* 0x08D */
    (ULONG_PTR)NtSetEvent, /* 0x08E */
    (ULONG_PTR)NtSetHighEventPair, /* 0x08F */
    (ULONG_PTR)NtSetHighWaitLowEventPair, /* 0x090 */
    (ULONG_PTR)NtSetHighWaitLowThread, /* 0x091 */
    (ULONG_PTR)NtSetInformationFile, /* 0x092 */
    (ULONG_PTR)NtSetInformationKey, /* 0x093 */
    (ULONG_PTR)NtSetInformationObject, /* 0x094 */
    (ULONG_PTR)NtSetInformationProcess, /* 0x095 */
    (ULONG_PTR)NtSetInformationThread, /* 0x096 */
    (ULONG_PTR)NtSetInformationToken, /* 0x097 */
    (ULONG_PTR)NtSetIntervalProfile, /* 0x098 */
    (ULONG_PTR)NtSetLdtEntries, /* 0x099 */
    (ULONG_PTR)NtSetLowEventPair, /* 0x09A */
    (ULONG_PTR)NtSetLowWaitHighEventPair, /* 0x09B */
    (ULONG_PTR)NtSetLowWaitHighThread, /* 0x09C */
    (ULONG_PTR)NtSetSecurityObject, /* 0x09D */
    (ULONG_PTR)NtSetSystemEnvironmentValue, /* 0x09E */
    (ULONG_PTR)NtSetSystemInformation, /* 0x09F */
    (ULONG_PTR)NtSetSystemTime, /* 0x0A0 */
    (ULONG_PTR)NtSetTimer, /* 0x0A1 */
    (ULONG_PTR)NtSetTimerResolution, /* 0x0A2 */
    (ULONG_PTR)NtSetValueKey, /* 0x0A3 */
    (ULONG_PTR)NtSetVolumeInformationFile, /* 0x0A4 */
    (ULONG_PTR)NtShutdownSystem, /* 0x0A5 */
    (ULONG_PTR)NtStartProfile, /* 0x0A6 */
    (ULONG_PTR)NtStopProfile, /* 0x0A7 */
    (ULONG_PTR)NtSuspendThread, /* 0x0A8 */
    (ULONG_PTR)NtSystemDebugControl, /* 0x0A9 */
    (ULONG_PTR)NtTerminateProcess, /* 0x0AA */
    (ULONG_PTR)NtTerminateThread, /* 0x0AB */
    (ULONG_PTR)NtTestAlert, /* 0x0AC */
    (ULONG_PTR)NtUnloadDriver, /* 0x0AD */
    (ULONG_PTR)NtUnloadKey, /* 0x0AE */
    (ULONG_PTR)NtUnlockFile, /* 0x0AF */
    (ULONG_PTR)NtUnlockVirtualMemory, /* 0x0B0 */
    (ULONG_PTR)NtUnmapViewOfSection, /* 0x0B1 */
    (ULONG_PTR)NtVdmControl, /* 0x0B2 */
    (ULONG_PTR)NtWaitForMultipleObjects, /* 0x0B3 */
    (ULONG_PTR)NtWaitForSingleObject, /* 0x0B4 */
    (ULONG_PTR)NtWaitForProcessMutant, /* 0x0B5 */
    (ULONG_PTR)NtWaitHighEventPair, /* 0x0B6 */
    (ULONG_PTR)NtWaitLowEventPair, /* 0x0B7 */
    (ULONG_PTR)NtWriteFile, /* 0x0B8 */
    (ULONG_PTR)NtWriteRequestData, /* 0x0B9 */
    (ULONG_PTR)NtWriteVirtualMemory, /* 0x0BA */
    (ULONG_PTR)NtSetIoCompletion, /* 0x0BB */
    (ULONG_PTR)NtYieldExecution, /* 0x0BC */
    (ULONG_PTR)NtCreateKeyedEvent, /* 0x0BD */
    (ULONG_PTR)NtWaitForKeyedEvent, /* 0x0BE */
    (ULONG_PTR)NtReleaseKeyedEvent, /* 0x0BF */
    (ULONG_PTR)NtAllocateVirtualMemoryEx, /* 0x0C0 */
};

UCHAR KiArgumentTable[] = {
    6, /* NtAcceptConnectPort (6 args) */
    8, /* NtAccessCheck (8 args) */
    11, /* NtAccessCheckAndAuditAlarm (11 args) */
    6, /* NtAdjustGroupsToken (6 args) */
    6, /* NtAdjustPrivilegesToken (6 args) */
    2, /* NtAlertResumeThread (2 args) */
    1, /* NtAlertThread (1 args) */
    1, /* NtAllocateLocallyUniqueId (1 args) */
    6, /* NtAllocateVirtualMemory (6 args) */
    2, /* NtCancelIoFile (2 args) */
    2, /* NtCancelTimer (2 args) */
    1, /* NtClearEvent (1 args) */
    1, /* NtClose (1 args) */
    3, /* NtCloseObjectAuditAlarm (3 args) */
    1, /* NtCompleteConnectPort (1 args) */
    8, /* NtConnectPort (8 args) */
    2, /* NtContinue (2 args) */
    3, /* NtCreateDirectoryObject (3 args) */
    5, /* NtCreateEvent (5 args) */
    3, /* NtCreateEventPair (3 args) */
    11, /* NtCreateFile (11 args) */
    4, /* NtCreateIoCompletion (4 args) */
    7, /* NtCreateKey (7 args) */
    8, /* NtCreateMailslotFile (8 args) */
    4, /* NtCreateMutant (4 args) */
    14, /* NtCreateNamedPipeFile (14 args) */
    4, /* NtCreatePagingFile (4 args) */
    5, /* NtCreatePort (5 args) */
    8, /* NtCreateProcess (8 args) */
    7, /* NtCreateProfile (7 args) */
    7, /* NtCreateSection (7 args) */
    5, /* NtCreateSemaphore (5 args) */
    4, /* NtCreateSymbolicLinkObject (4 args) */
    8, /* NtCreateThread (8 args) */
    3, /* NtCreateTimer (3 args) */
    13, /* NtCreateToken (13 args) */
    2, /* NtDelayExecution (2 args) */
    1, /* NtDeleteFile (1 args) */
    1, /* NtDeleteKey (1 args) */
    2, /* NtDeleteValueKey (2 args) */
    10, /* NtDeviceIoControlFile (10 args) */
    1, /* NtDisplayString (1 args) */
    7, /* NtDuplicateObject (7 args) */
    6, /* NtDuplicateToken (6 args) */
    6, /* NtEnumerateKey (6 args) */
    6, /* NtEnumerateValueKey (6 args) */
    2, /* NtExtendSection (2 args) */
    2, /* NtFlushBuffersFile (2 args) */
    3, /* NtFlushInstructionCache (3 args) */
    1, /* NtFlushKey (1 args) */
    4, /* NtFlushVirtualMemory (4 args) */
    0, /* NtFlushWriteBuffer (0 args) */
    4, /* NtFreeVirtualMemory (4 args) */
    10, /* NtFsControlFile (10 args) */
    2, /* NtGetContextThread (2 args) */
    0, /* NtGetTickCount (0 args) */
    2, /* NtImpersonateClientOfPort (2 args) */
    3, /* NtImpersonateThread (3 args) */
    1, /* NtInitializeRegistry (1 args) */
    2, /* NtListenPort (2 args) */
    1, /* NtLoadDriver (1 args) */
    2, /* NtLoadKey (2 args) */
    10, /* NtLockFile (10 args) */
    4, /* NtLockVirtualMemory (4 args) */
    1, /* NtMakeTemporaryObject (1 args) */
    10, /* NtMapViewOfSection (10 args) */
    9, /* NtNotifyChangeDirectoryFile (9 args) */
    10, /* NtNotifyChangeKey (10 args) */
    3, /* NtOpenDirectoryObject (3 args) */
    3, /* NtOpenEvent (3 args) */
    3, /* NtOpenEventPair (3 args) */
    6, /* NtOpenFile (6 args) */
    3, /* NtOpenIoCompletion (3 args) */
    3, /* NtOpenKey (3 args) */
    3, /* NtOpenMutant (3 args) */
    12, /* NtOpenObjectAuditAlarm (12 args) */
    4, /* NtOpenProcess (4 args) */
    3, /* NtOpenProcessToken (3 args) */
    3, /* NtOpenSection (3 args) */
    3, /* NtOpenSemaphore (3 args) */
    3, /* NtOpenSymbolicLinkObject (3 args) */
    4, /* NtOpenThread (4 args) */
    4, /* NtOpenThreadToken (4 args) */
    3, /* NtOpenTimer (3 args) */
    3, /* NtPrivilegeCheck (3 args) */
    5, /* NtPrivilegedServiceAuditAlarm (5 args) */
    6, /* NtPrivilegeObjectAuditAlarm (6 args) */
    5, /* NtProtectVirtualMemory (5 args) */
    2, /* NtPulseEvent (2 args) */
    2, /* NtQueryAttributesFile (2 args) */
    2, /* NtQueryDefaultLocale (2 args) */
    11, /* NtQueryDirectoryFile (11 args) */
    7, /* NtQueryDirectoryObject (7 args) */
    9, /* NtQueryEaFile (9 args) */
    5, /* NtQueryEvent (5 args) */
    5, /* NtQueryInformationFile (5 args) */
    5, /* NtQueryIoCompletion (5 args) */
    5, /* NtQueryInformationPort (5 args) */
    5, /* NtQueryInformationProcess (5 args) */
    5, /* NtQueryInformationThread (5 args) */
    5, /* NtQueryInformationToken (5 args) */
    1, /* NtQueryIntervalProfile (1 args) */
    5, /* NtQueryKey (5 args) */
    5, /* NtQueryMutant (5 args) */
    5, /* NtQueryObject (5 args) */
    2, /* NtQueryPerformanceCounter (2 args) */
    5, /* NtQuerySection (5 args) */
    5, /* NtQuerySecurityObject (5 args) */
    5, /* NtQuerySemaphore (5 args) */
    3, /* NtQuerySymbolicLinkObject (3 args) */
    4, /* NtQuerySystemEnvironmentValue (4 args) */
    4, /* NtQuerySystemInformation (4 args) */
    1, /* NtQuerySystemTime (1 args) */
    5, /* NtQueryTimer (5 args) */
    3, /* NtQueryTimerResolution (3 args) */
    6, /* NtQueryValueKey (6 args) */
    6, /* NtQueryVirtualMemory (6 args) */
    5, /* NtQueryVolumeInformationFile (5 args) */
    3, /* NtRaiseException (3 args) */
    6, /* NtRaiseHardError (6 args) */
    9, /* NtReadFile (9 args) */
    6, /* NtReadRequestData (6 args) */
    5, /* NtReadVirtualMemory (5 args) */
    1, /* NtRegisterThreadTerminatePort (1 args) */
    2, /* NtReleaseMutant (2 args) */
    0, /* NtReleaseProcessMutant (0 args) */
    3, /* NtReleaseSemaphore (3 args) */
    5, /* NtRemoveIoCompletion (5 args) */
    3, /* NtReplaceKey (3 args) */
    2, /* NtReplyPort (2 args) */
    4, /* NtReplyWaitReceivePort (4 args) */
    2, /* NtReplyWaitReplyPort (2 args) */
    2, /* NtRequestPort (2 args) */
    3, /* NtRequestWaitReplyPort (3 args) */
    2, /* NtResetEvent (2 args) */
    3, /* NtRestoreKey (3 args) */
    2, /* NtResumeThread (2 args) */
    2, /* NtSaveKey (2 args) */
    2, /* NtSetContextThread (2 args) */
    1, /* NtSetDefaultHardErrorPort (1 args) */
    2, /* NtSetDefaultLocale (2 args) */
    4, /* NtSetEaFile (4 args) */
    2, /* NtSetEvent (2 args) */
    1, /* NtSetHighEventPair (1 args) */
    1, /* NtSetHighWaitLowEventPair (1 args) */
    0, /* NtSetHighWaitLowThread (0 args) */
    5, /* NtSetInformationFile (5 args) */
    4, /* NtSetInformationKey (4 args) */
    4, /* NtSetInformationObject (4 args) */
    4, /* NtSetInformationProcess (4 args) */
    4, /* NtSetInformationThread (4 args) */
    4, /* NtSetInformationToken (4 args) */
    1, /* NtSetIntervalProfile (1 args) */
    6, /* NtSetLdtEntries (6 args) */
    1, /* NtSetLowEventPair (1 args) */
    1, /* NtSetLowWaitHighEventPair (1 args) */
    0, /* NtSetLowWaitHighThread (0 args) */
    3, /* NtSetSecurityObject (3 args) */
    2, /* NtSetSystemEnvironmentValue (2 args) */
    3, /* NtSetSystemInformation (3 args) */
    2, /* NtSetSystemTime (2 args) */
    5, /* NtSetTimer (5 args) */
    3, /* NtSetTimerResolution (3 args) */
    6, /* NtSetValueKey (6 args) */
    5, /* NtSetVolumeInformationFile (5 args) */
    1, /* NtShutdownSystem (1 args) */
    1, /* NtStartProfile (1 args) */
    1, /* NtStopProfile (1 args) */
    2, /* NtSuspendThread (2 args) */
    6, /* NtSystemDebugControl (6 args) */
    2, /* NtTerminateProcess (2 args) */
    2, /* NtTerminateThread (2 args) */
    0, /* NtTestAlert (0 args) */
    1, /* NtUnloadDriver (1 args) */
    1, /* NtUnloadKey (1 args) */
    5, /* NtUnlockFile (5 args) */
    4, /* NtUnlockVirtualMemory (4 args) */
    2, /* NtUnmapViewOfSection (2 args) */
    2, /* NtVdmControl (2 args) */
    5, /* NtWaitForMultipleObjects (5 args) */
    3, /* NtWaitForSingleObject (3 args) */
    0, /* NtWaitForProcessMutant (0 args) */
    1, /* NtWaitHighEventPair (1 args) */
    1, /* NtWaitLowEventPair (1 args) */
    9, /* NtWriteFile (9 args) */
    6, /* NtWriteRequestData (6 args) */
    5, /* NtWriteVirtualMemory (5 args) */
    5, /* NtSetIoCompletion (5 args) */
    0, /* NtYieldExecution (0 args) */
    4, /* NtCreateKeyedEvent (4 args) */
    4, /* NtWaitForKeyedEvent (4 args) */
    4, /* NtReleaseKeyedEvent (4 args) */
    6, /* NtAllocateVirtualMemoryEx (6 args) */
};

ULONG KiServiceLimit = 193;

NTSTATUS ZwAcceptConnectPort(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtAcceptConnectPort(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwAccessCheck(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtAccessCheck(a0, a1, a2, a3, a4, a5, a6, a7);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwAccessCheckAndAuditAlarm(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtAccessCheckAndAuditAlarm(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwAdjustGroupsToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtAdjustGroupsToken(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwAdjustPrivilegesToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtAdjustPrivilegesToken(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwAlertResumeThread(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtAlertResumeThread(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwAlertThread(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtAlertThread(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwAllocateLocallyUniqueId(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtAllocateLocallyUniqueId(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwAllocateVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtAllocateVirtualMemory(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCancelIoFile(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCancelIoFile(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCancelTimer(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCancelTimer(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwClearEvent(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtClearEvent(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwClose(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtClose(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCloseObjectAuditAlarm(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCloseObjectAuditAlarm(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCompleteConnectPort(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCompleteConnectPort(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwConnectPort(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtConnectPort(a0, a1, a2, a3, a4, a5, a6, a7);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwContinue(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtContinue(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateDirectoryObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateDirectoryObject(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateEvent(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateEvent(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateEventPair(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateEventPair(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateFile(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateIoCompletion(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateIoCompletion(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateKey(a0, a1, a2, a3, a4, a5, a6);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateMailslotFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateMailslotFile(a0, a1, a2, a3, a4, a5, a6, a7);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateMutant(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateMutant(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateNamedPipeFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10, ULONG_PTR a11, ULONG_PTR a12, ULONG_PTR a13) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateNamedPipeFile(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreatePagingFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreatePagingFile(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreatePort(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreatePort(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateProcess(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateProcess(a0, a1, a2, a3, a4, a5, a6, a7);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateProfile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateProfile(a0, a1, a2, a3, a4, a5, a6);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateSection(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateSection(a0, a1, a2, a3, a4, a5, a6);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateSemaphore(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateSemaphore(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateSymbolicLinkObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateSymbolicLinkObject(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateThread(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateThread(a0, a1, a2, a3, a4, a5, a6, a7);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateTimer(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateTimer(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10, ULONG_PTR a11, ULONG_PTR a12) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateToken(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwDelayExecution(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtDelayExecution(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwDeleteFile(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtDeleteFile(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwDeleteKey(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtDeleteKey(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwDeleteValueKey(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtDeleteValueKey(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwDeviceIoControlFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtDeviceIoControlFile(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwDisplayString(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtDisplayString(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwDuplicateObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtDuplicateObject(a0, a1, a2, a3, a4, a5, a6);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwDuplicateToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtDuplicateToken(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwEnumerateKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtEnumerateKey(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwEnumerateValueKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtEnumerateValueKey(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwExtendSection(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtExtendSection(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwFlushBuffersFile(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtFlushBuffersFile(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwFlushInstructionCache(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtFlushInstructionCache(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwFlushKey(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtFlushKey(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwFlushVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtFlushVirtualMemory(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwFlushWriteBuffer(void) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtFlushWriteBuffer();
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwFreeVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtFreeVirtualMemory(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwFsControlFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtFsControlFile(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwGetContextThread(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtGetContextThread(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwGetTickCount(void) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtGetTickCount();
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwImpersonateClientOfPort(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtImpersonateClientOfPort(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwImpersonateThread(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtImpersonateThread(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwInitializeRegistry(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtInitializeRegistry(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwListenPort(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtListenPort(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwLoadDriver(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtLoadDriver(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwLoadKey(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtLoadKey(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwLockFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtLockFile(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwLockVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtLockVirtualMemory(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwMakeTemporaryObject(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtMakeTemporaryObject(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwMapViewOfSection(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtMapViewOfSection(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwNotifyChangeDirectoryFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtNotifyChangeDirectoryFile(a0, a1, a2, a3, a4, a5, a6, a7, a8);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwNotifyChangeKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtNotifyChangeKey(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenDirectoryObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenDirectoryObject(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenEvent(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenEvent(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenEventPair(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenEventPair(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenFile(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenIoCompletion(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenIoCompletion(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenKey(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenMutant(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenMutant(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenObjectAuditAlarm(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10, ULONG_PTR a11) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenObjectAuditAlarm(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenProcess(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenProcess(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenProcessToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenProcessToken(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenSection(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenSection(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenSemaphore(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenSemaphore(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenSymbolicLinkObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenSymbolicLinkObject(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenThread(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenThread(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenThreadToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenThreadToken(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwOpenTimer(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtOpenTimer(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwPrivilegeCheck(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtPrivilegeCheck(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwPrivilegedServiceAuditAlarm(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtPrivilegedServiceAuditAlarm(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwPrivilegeObjectAuditAlarm(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtPrivilegeObjectAuditAlarm(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwProtectVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtProtectVirtualMemory(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwPulseEvent(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtPulseEvent(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryAttributesFile(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryAttributesFile(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryDefaultLocale(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryDefaultLocale(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryDirectoryFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryDirectoryFile(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryDirectoryObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryDirectoryObject(a0, a1, a2, a3, a4, a5, a6);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryEaFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryEaFile(a0, a1, a2, a3, a4, a5, a6, a7, a8);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryEvent(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryEvent(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryInformationFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryInformationFile(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryIoCompletion(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryIoCompletion(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryInformationPort(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryInformationPort(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryInformationProcess(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryInformationProcess(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryInformationThread(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryInformationThread(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryInformationToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryInformationToken(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryIntervalProfile(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryIntervalProfile(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryKey(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryMutant(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryMutant(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryObject(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryPerformanceCounter(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryPerformanceCounter(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQuerySection(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQuerySection(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQuerySecurityObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQuerySecurityObject(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQuerySemaphore(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQuerySemaphore(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQuerySymbolicLinkObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQuerySymbolicLinkObject(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQuerySystemEnvironmentValue(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQuerySystemEnvironmentValue(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQuerySystemInformation(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQuerySystemInformation(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQuerySystemTime(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQuerySystemTime(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryTimer(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryTimer(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryTimerResolution(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryTimerResolution(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryValueKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryValueKey(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryVirtualMemory(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwQueryVolumeInformationFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtQueryVolumeInformationFile(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwRaiseException(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtRaiseException(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwRaiseHardError(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtRaiseHardError(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwReadFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtReadFile(a0, a1, a2, a3, a4, a5, a6, a7, a8);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwReadRequestData(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtReadRequestData(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwReadVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtReadVirtualMemory(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwRegisterThreadTerminatePort(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtRegisterThreadTerminatePort(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwReleaseMutant(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtReleaseMutant(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwReleaseProcessMutant(void) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtReleaseProcessMutant();
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwReleaseSemaphore(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtReleaseSemaphore(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwRemoveIoCompletion(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtRemoveIoCompletion(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwReplaceKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtReplaceKey(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwReplyPort(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtReplyPort(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwReplyWaitReceivePort(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtReplyWaitReceivePort(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwReplyWaitReplyPort(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtReplyWaitReplyPort(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwRequestPort(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtRequestPort(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwRequestWaitReplyPort(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtRequestWaitReplyPort(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwResetEvent(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtResetEvent(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwRestoreKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtRestoreKey(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwResumeThread(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtResumeThread(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSaveKey(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSaveKey(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetContextThread(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetContextThread(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetDefaultHardErrorPort(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetDefaultHardErrorPort(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetDefaultLocale(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetDefaultLocale(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetEaFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetEaFile(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetEvent(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetEvent(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetHighEventPair(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetHighEventPair(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetHighWaitLowEventPair(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetHighWaitLowEventPair(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetHighWaitLowThread(void) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetHighWaitLowThread();
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetInformationFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetInformationFile(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetInformationKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetInformationKey(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetInformationObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetInformationObject(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetInformationProcess(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetInformationProcess(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetInformationThread(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetInformationThread(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetInformationToken(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetInformationToken(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetIntervalProfile(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetIntervalProfile(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetLdtEntries(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetLdtEntries(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetLowEventPair(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetLowEventPair(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetLowWaitHighEventPair(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetLowWaitHighEventPair(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetLowWaitHighThread(void) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetLowWaitHighThread();
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetSecurityObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetSecurityObject(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetSystemEnvironmentValue(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetSystemEnvironmentValue(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetSystemInformation(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetSystemInformation(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetSystemTime(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetSystemTime(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetTimer(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetTimer(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetTimerResolution(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetTimerResolution(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetValueKey(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetValueKey(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetVolumeInformationFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetVolumeInformationFile(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwShutdownSystem(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtShutdownSystem(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwStartProfile(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtStartProfile(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwStopProfile(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtStopProfile(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSuspendThread(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSuspendThread(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSystemDebugControl(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSystemDebugControl(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwTerminateProcess(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtTerminateProcess(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwTerminateThread(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtTerminateThread(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwTestAlert(void) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtTestAlert();
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwUnloadDriver(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtUnloadDriver(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwUnloadKey(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtUnloadKey(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwUnlockFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtUnlockFile(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwUnlockVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtUnlockVirtualMemory(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwUnmapViewOfSection(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtUnmapViewOfSection(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwVdmControl(ULONG_PTR a0, ULONG_PTR a1) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtVdmControl(a0, a1);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwWaitForMultipleObjects(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtWaitForMultipleObjects(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwWaitForSingleObject(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtWaitForSingleObject(a0, a1, a2);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwWaitForProcessMutant(void) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtWaitForProcessMutant();
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwWaitHighEventPair(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtWaitHighEventPair(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwWaitLowEventPair(ULONG_PTR a0) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtWaitLowEventPair(a0);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwWriteFile(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtWriteFile(a0, a1, a2, a3, a4, a5, a6, a7, a8);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwWriteRequestData(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtWriteRequestData(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwWriteVirtualMemory(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtWriteVirtualMemory(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwSetIoCompletion(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtSetIoCompletion(a0, a1, a2, a3, a4);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwYieldExecution(void) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtYieldExecution();
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwCreateKeyedEvent(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtCreateKeyedEvent(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwWaitForKeyedEvent(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtWaitForKeyedEvent(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwReleaseKeyedEvent(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtReleaseKeyedEvent(a0, a1, a2, a3);
    if (Pm) { *Pm = Prev; }
    return Status;
}
NTSTATUS ZwAllocateVirtualMemoryEx(ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) {
    CCHAR *Pm = KiArm64GetPreviousModePtr();
    CCHAR Prev = KernelMode;
    NTSTATUS Status;
    if (Pm) { Prev = *Pm; *Pm = KernelMode; }
    Status = NtAllocateVirtualMemoryEx(a0, a1, a2, a3, a4, a5);
    if (Pm) { *Pm = Prev; }
    return Status;
}
