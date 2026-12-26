#ifndef _ARM64_VIRTIO_BLK_H_
#define _ARM64_VIRTIO_BLK_H_

#include "ntos.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Initialize and probe VirtIO-PCI / VirtIO-MMIO block device (called in Phase 1). */
BOOLEAN Arm64VirtioBlkInitialize(VOID);

/* Returns TRUE if a VirtIO block device is online and ready for sector I/O. */
BOOLEAN Arm64VirtioBlkIsReady(VOID);

/* Returns TRUE if the underlying VirtIO block device is read-only. */
BOOLEAN Arm64VirtioBlkIsReadOnly(VOID);

/* Returns total capacity in 512-byte sectors. */
ULONGLONG Arm64VirtioBlkGetSectorCount(VOID);

/* Synchronous 512-byte sector read/write/flush (supports arbitrary multi-sector counts). */
NTSTATUS Arm64VirtioBlkReadSectors(IN ULONGLONG Lba, IN ULONG Count, OUT PVOID Buffer);
NTSTATUS Arm64VirtioBlkWriteSectors(IN ULONGLONG Lba, IN ULONG Count, IN const VOID *Buffer);
NTSTATUS Arm64VirtioBlkFlush(VOID);

#ifdef __cplusplus
}
#endif

#endif /* _ARM64_VIRTIO_BLK_H_ */
