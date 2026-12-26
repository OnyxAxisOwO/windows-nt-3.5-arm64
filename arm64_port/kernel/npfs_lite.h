/*++
 * Lean Built-in Named Pipe File System Driver (\Device\NamedPipe)
 * Windows NT 3.5 (Build 782) ARM64 Port
 --*/

#ifndef _ARM64_NPFS_LITE_H_
#define _ARM64_NPFS_LITE_H_

#include "ntos.h"

#ifdef __cplusplus
extern "C" {
#endif

NTSTATUS Arm64NpfsDriverEntry(
    IN PDRIVER_OBJECT  DriverObject,
    IN PUNICODE_STRING RegistryPath
    );

#ifdef __cplusplus
}
#endif

#endif /* _ARM64_NPFS_LITE_H_ */
