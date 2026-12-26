/*++
 * ARM64 VirtIO-Net NIC Driver (virtio-net-pci / virtio-net-device MMIO)
 * Windows NT 3.5 (Build 782) ARM64 Port
 --*/

#ifndef _ARM64_VIRTIO_NET_H_
#define _ARM64_VIRTIO_NET_H_

#include "ntos.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef VOID (*PARM64_VNET_NOTIFY_CB)(VOID);

/* Discover and bring up VirtIO-Net PCI/MMIO device */
BOOLEAN Arm64VirtioNetInitialize(IN PARM64_VNET_NOTIFY_CB NotifyCallback OPTIONAL);

/* Status queries */
BOOLEAN Arm64VirtioNetIsReady(VOID);
BOOLEAN Arm64VirtioNetIsLinkUp(VOID);
VOID    Arm64VirtioNetGetMac(OUT UCHAR Mac[6]);

/* Poll one received Ethernet frame (without 12-byte virtio_net_hdr_v1).
 * Returns TRUE if a frame was copied into FrameBuf, FALSE if RX ring empty. */
BOOLEAN Arm64VirtioNetPollRx(OUT UCHAR *FrameBuf, IN ULONG MaxLen, OUT ULONG *OutLen);

/* Transmit one Ethernet frame (prepends 12-byte zeroed virtio_net_hdr_v1). */
BOOLEAN Arm64VirtioNetSendFrame(IN const UCHAR *FrameBuf, IN ULONG Len);

/* Diagnostics */
VOID    Arm64VirtioNetGetStats(OUT ULONG *RxPkts, OUT ULONG *TxPkts, OUT ULONG *Irqs);

#ifdef __cplusplus
}
#endif

#endif /* _ARM64_VIRTIO_NET_H_ */
