/*++
ARM64 Configuration Manager hardware description initialization for Windows NT 3.5 (Build 782).
--*/
#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "cmp.h"

NTSTATUS
CmpInitializeMachineDependentConfiguration (
    IN PLOADER_PARAMETER_BLOCK LoaderBlock
    )
{
    (VOID)LoaderBlock;
    return STATUS_SUCCESS;
}
