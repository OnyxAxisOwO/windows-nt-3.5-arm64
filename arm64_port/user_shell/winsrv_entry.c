/*
 * Minimal WINSRV.DLL entry point (replaces consrv_stubs.c now that authentic
 * NT-782 WINCON/SERVER consrvl.lib is compiled and linked into WINSRV.DLL).
 */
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
