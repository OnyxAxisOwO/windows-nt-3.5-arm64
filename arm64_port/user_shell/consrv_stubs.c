/*
 * Minimal CONSRV stubs for WINSRV.DLL initial GUI bringup on ARM64.
 * Replaced or augmented by real NT-782 WINCON/SERVER (consrvl.lib) once
 * graphical Win32 UI (USER/GDI/FRAMEBUF) is live.
 */
#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <ntcsrsrv.h>
#include <windows.h>

BOOL
WINAPI
WinSrvDllMain(
    PVOID hModule,
    DWORD dwReason,
    PVOID pReserved
    )
{
    (void)hModule;
    (void)dwReason;
    (void)pReserved;
    return TRUE;
}

static PCSR_API_ROUTINE ConServerApiDispatchTable[1] = { NULL };

NTSTATUS
ConServerDllInitialization(
    PCSR_SERVER_DLL LoadedServerDll
    )
{
    LoadedServerDll->ApiNumberBase = 512;
    LoadedServerDll->MaxApiNumber = 512;
    LoadedServerDll->ApiDispatchTable = ConServerApiDispatchTable;
    LoadedServerDll->ApiServerValidTable = NULL;
    LoadedServerDll->ApiNameTable = NULL;
    LoadedServerDll->PerProcessDataLength = 0;
    LoadedServerDll->PerThreadDataLength = 0;
    LoadedServerDll->ConnectRoutine = NULL;
    LoadedServerDll->DisconnectRoutine = NULL;
    LoadedServerDll->AddProcessRoutine = NULL;
    LoadedServerDll->AddThreadRoutine = NULL;
    LoadedServerDll->DeleteThreadRoutine = NULL;
    LoadedServerDll->HardErrorRoutine = NULL;
    LoadedServerDll->ShutdownProcessRoutine = NULL;
    return STATUS_SUCCESS;
}

VOID
InitializeConsoleAttributes(
    VOID
    )
{
}

HBRUSH
GetConsoleWindowBrush(
    PVOID pwnd
    )
{
    (void)pwnd;
    return NULL;
}
