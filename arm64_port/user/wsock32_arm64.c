/*++
 * ARM64 WSOCK32.DLL Forwarder Stub for Windows NT 3.5 (Build 782)
 * All Winsock 1.1 exports forward directly to WS2_32.DLL via wsock32_arm64.def.
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN

#include <windows.h>

int _fltused = 0;

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reason; (void)reserved;
    return TRUE;
}
