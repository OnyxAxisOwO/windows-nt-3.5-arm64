/*++
 * ARM64 VirtIO-RNG + Kernel ChaCha20-DRBG CSPRNG Driver (\Device\Arm64Rng)
 * Windows NT 3.5 (Build 782) ARM64 Port
 --*/

#ifndef _ARM64_VIRTIO_RNG_H_
#define _ARM64_VIRTIO_RNG_H_

#include "ntos.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Built-in driver entry registered from IO/IOINIT.C */
NTSTATUS Arm64RngDriverEntry(
    IN PDRIVER_OBJECT  DriverObject,
    IN PUNICODE_STRING RegistryPath
    );

/* Kernel-callable CSPRNG (fills Buffer with Length cryptographically strong bytes) */
VOID Arm64RngGetBytes(OUT PVOID Buffer, IN ULONG Length);

/* Convenience 32-bit random word for lwIP / TCP ISN / DNS txid */
ULONG Arm64RngGetU32(VOID);

/* IOCTL for explicit entropy fetch (plain IRP_MJ_READ is also supported) */
#define IOCTL_ARM64_RNG_GET_BYTES  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

#ifdef __cplusplus
}
#endif

#endif /* _ARM64_VIRTIO_RNG_H_ */
