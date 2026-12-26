/*++
 * lwIP System Clock & RNG Glue for Windows NT 3.5 ARM64 Kernel
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ntos.h"
#include "virtio_rng.h"

unsigned int sys_now(void) {
    LARGE_INTEGER freq;
    LARGE_INTEGER cnt = KeQueryPerformanceCounter(&freq);
    if (freq.QuadPart > 0) {
        return (unsigned int)(((ULONGLONG)cnt.QuadPart * 1000ULL) / (ULONGLONG)freq.QuadPart);
    }
    LARGE_INTEGER tick;
    KeQueryTickCount(&tick);
    return (unsigned int)((ULONGLONG)tick.QuadPart * 10ULL);
}

unsigned int Arm64NetLwipRand(void) {
    return (unsigned int)Arm64RngGetU32();
}

void Arm64LwipLog(const char *msg) {
    DbgPrint("LWIP: %s\n", msg ? msg : "(null)");
}
