#ifndef _ARM64_FAT32_FS_H_
#define _ARM64_FAT32_FS_H_

#include "ntos.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Mount FAT32 partition (GPT partition 1 or raw superfloppy) over Arm64VirtioBlk. */
BOOLEAN Arm64Fat32Mount(VOID);
BOOLEAN Arm64Fat32IsMounted(VOID);

/* Flush dirty FAT sectors, FSInfo, and send VIRTIO_BLK_T_FLUSH. */
NTSTATUS Arm64Fat32FlushVolume(VOID);

/* NT IRP dispatch handlers for \Device\Harddisk0\Partition1 when FAT32 is mounted. */
NTSTATUS Arm64Fat32Create(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp);
NTSTATUS Arm64Fat32Cleanup(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp);
NTSTATUS Arm64Fat32Close(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp);
NTSTATUS Arm64Fat32Read(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp);
NTSTATUS Arm64Fat32Write(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp);
NTSTATUS Arm64Fat32QueryInfo(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp);
NTSTATUS Arm64Fat32SetInfo(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp);
NTSTATUS Arm64Fat32QueryVolInfo(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp);
NTSTATUS Arm64Fat32DirControl(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp);
NTSTATUS Arm64Fat32FlushBuffers(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp);
NTSTATUS Arm64Fat32LockControl(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp);

/* Direct section-mapping helpers for mm_arm64.c (NtCreateSection / writable section writeback). */
BOOLEAN  Arm64Fat32GetFileSizeByFileObject(IN PFILE_OBJECT FileObject, OUT PULONG OutSize);
NTSTATUS Arm64Fat32ReadFileByFileObject(IN PFILE_OBJECT FileObject, IN ULONG Offset, OUT PVOID Buffer, IN ULONG Length, OUT PULONG BytesRead OPTIONAL);
NTSTATUS Arm64Fat32WriteFileByFileObject(IN PFILE_OBJECT FileObject, IN ULONG Offset, IN const VOID *Buffer, IN ULONG Length, OUT PULONG BytesWritten OPTIONAL);

#ifdef __cplusplus
}
#endif

#endif /* _ARM64_FAT32_FS_H_ */
