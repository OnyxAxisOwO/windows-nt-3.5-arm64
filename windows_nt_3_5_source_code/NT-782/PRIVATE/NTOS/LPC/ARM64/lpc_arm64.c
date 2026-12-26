/*++
ARM64 LPC message copy helper for Windows NT 3.5 (Build 782).
--*/
#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "lpcp.h"

VOID
LpcpMoveMessage (
    OUT PPORT_MESSAGE DstMsg,
    IN PPORT_MESSAGE SrcMsg,
    IN PVOID SrcMsgData,
    IN ULONG MsgType OPTIONAL,
    IN PCLIENT_ID ClientId OPTIONAL
    )
{
    ULONG DataLen = SrcMsg->u1.s1.DataLength;
    *DstMsg = *SrcMsg;
    if (MsgType != 0) {
        DstMsg->u2.s2.Type = (CSHORT)MsgType;
    }
    if (ClientId != NULL) {
        DstMsg->ClientId = *ClientId;
    }
    if (DataLen > 0 && SrcMsgData != NULL) {
        RtlMoveMemory(DstMsg + 1, SrcMsgData, DataLen);
    }
}
