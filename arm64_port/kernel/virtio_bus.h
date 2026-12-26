/*++
 * Shared VirtIO 1.0 PCIe ECAM & VirtIO-MMIO Bus Discovery Helper
 * Windows NT 3.5 (Build 782) ARM64 Port
 *
 * Reuses a single MmMapIoSpace mapping for PCIe Bus 0 ECAM and a single
 * mapping for the 32 VirtIO-MMIO slots so multiple VirtIO drivers
 * (blk, input, rng, net) do not leak the limited 0xFF000000..0xFFDF0000
 * kernel I/O VA space.
 --*/

#ifndef _ARM64_VIRTIO_BUS_H_
#define _ARM64_VIRTIO_BUS_H_

#include "ntos.h"

#ifdef __cplusplus
extern "C" {
#endif

/* QEMU ARM64 'virt' physical addresses & GIC SPI layout */
#define VIRTIO_PCIE_ECAM_LOW_PA       0x3F000000ULL
#define VIRTIO_PCIE_ECAM_HIGH_PA      0x4010000000ULL
#define VIRTIO_PCIE_BUS0_SIZE         0x00100000UL
#define VIRTIO_PCIE_SPI_BASE          35UL

#define VIRTIO_MMIO_BASE_PA           0x0A000000ULL
#define VIRTIO_MMIO_STRIDE            0x00000200UL
#define VIRTIO_MMIO_SLOTS             32UL
#define VIRTIO_MMIO_IRQ_BASE          48UL

/* PCI Vendor & VirtIO 1.0 Device IDs */
#define VIRTIO_PCI_VENDOR_ID          0x1AF4U
#define VIRTIO_PCI_CAP_ID_VNDR        0x09U

#define VIRTIO_PCI_CAP_COMMON_CFG     1U
#define VIRTIO_PCI_CAP_NOTIFY_CFG     2U
#define VIRTIO_PCI_CAP_ISR_CFG        3U
#define VIRTIO_PCI_CAP_DEVICE_CFG     4U

#define VIRTIO_DEV_NET_TRANS          0x1000U
#define VIRTIO_DEV_NET_MODERN         0x1041U
#define VIRTIO_DEV_BLK_TRANS          0x1001U
#define VIRTIO_DEV_BLK_MODERN         0x1042U
#define VIRTIO_DEV_RNG_TRANS          0x1005U
#define VIRTIO_DEV_RNG_MODERN         0x1044U
#define VIRTIO_DEV_INPUT_MODERN       0x1052U

#define VIRTIO_MMIO_ID_NET            1UL
#define VIRTIO_MMIO_ID_BLK            2UL
#define VIRTIO_MMIO_ID_RNG            4UL
#define VIRTIO_MMIO_ID_INPUT          18UL

/* VirtIO device status bits */
#define VIRTIO_STAT_ACKNOWLEDGE       0x01U
#define VIRTIO_STAT_DRIVER            0x02U
#define VIRTIO_STAT_DRIVER_OK         0x04U
#define VIRTIO_STAT_FEATURES_OK       0x08U
#define VIRTIO_STAT_FAILED            0x80U

/* VirtIO feature bit 32 (VIRTIO_F_VERSION_1) -> bit 0 of feature word 1 */
#define VIRTIO_F_VERSION_1_WORD1      (1UL << 0)

/* Split virtqueue descriptor & available-ring flags */
#define VIRTIO_DESC_F_NEXT            1U
#define VIRTIO_DESC_F_WRITE           2U
#define VIRTIO_DESC_F_INDIRECT        4U
#define VIRTIO_AVAIL_F_NO_INTERRUPT   1U

#pragma pack(push, 1)
typedef struct _VIRTIO_VRING_DESC {
    ULONGLONG Addr;
    ULONG     Len;
    USHORT    Flags;
    USHORT    Next;
} VIRTIO_VRING_DESC;

typedef struct _VIRTIO_VRING_USED_ELEM {
    ULONG Id;
    ULONG Len;
} VIRTIO_VRING_USED_ELEM;
#pragma pack(pop)

/* Transport-neutral VirtIO 1.0 handle (PCI modern or MMIO v2) */
typedef struct _VIRTIO_TRANSPORT {
    BOOLEAN         Valid;
    BOOLEAN         IsMmio;
    ULONG           SlotOrDev;   /* PCI device number (0..31) or MMIO slot (0..31) */
    ULONG           Func;        /* PCI function (0..7) */
    ULONG           Irq;         /* GIC SPI vector (35..38 PCI, 48..79 MMIO) */

    /* PCI modern mapped registers */
    volatile UCHAR *PciCfg;
    volatile UCHAR *CommonCfg;
    volatile UCHAR *NotifyBase;
    ULONG           NotifyMul;
    volatile UCHAR *IsrCfg;
    volatile UCHAR *DeviceCfg;   /* Optional (NULL for devices without dev cfg like RNG) */

    /* MMIO v2 mapped registers */
    volatile ULONG *MmioBase;
} VIRTIO_TRANSPORT;

/* Shared cached ECAM / MMIO mappings (allocated at most once) */
volatile UCHAR *VirtioBusGetPciEcam(VOID);
volatile UCHAR *VirtioBusGetMmioBase(VOID);

/* Discover a VirtIO device on PCI Bus 0 or VirtIO-MMIO */
BOOLEAN VirtioBusFindPci(
    IN  USHORT            DeviceIdTrans,
    IN  USHORT            DeviceIdModern,
    IN  ULONG             StartDev,
    IN  BOOLEAN           RequireDeviceCfg,
    OUT VIRTIO_TRANSPORT *Out
    );

BOOLEAN VirtioBusFindMmio(
    IN  ULONG             VirtioDeviceId,
    IN  ULONG             StartSlot,
    OUT VIRTIO_TRANSPORT *Out
    );

/* Transport-neutral VirtIO 1.0 operations */
VOID   VirtioSetIntxEnabled(IN VIRTIO_TRANSPORT *T, IN BOOLEAN Enable);
VOID   VirtioReset(IN VIRTIO_TRANSPORT *T);
UCHAR  VirtioGetStatus(IN VIRTIO_TRANSPORT *T);
VOID   VirtioSetStatus(IN VIRTIO_TRANSPORT *T, IN UCHAR Status);
ULONG  VirtioReadFeatures(IN VIRTIO_TRANSPORT *T, IN ULONG WordIndex);
VOID   VirtioWriteFeatures(IN VIRTIO_TRANSPORT *T, IN ULONG WordIndex, IN ULONG Bits);
BOOLEAN VirtioNegotiateFeatures(
    IN  VIRTIO_TRANSPORT *T,
    IN  ULONG             WantWord0,
    IN  ULONG             WantWord1,
    OUT ULONG            *OutAcceptedWord0 OPTIONAL,
    OUT ULONG            *OutAcceptedWord1 OPTIONAL
    );

BOOLEAN VirtioSetupQueue(
    IN  VIRTIO_TRANSPORT *T,
    IN  USHORT            QueueIdx,
    IN  USHORT            QueueSize,
    IN  ULONGLONG         DescPa,
    IN  ULONGLONG         AvailPa,
    IN  ULONGLONG         UsedPa,
    OUT USHORT           *OutNotifyOff OPTIONAL
    );

VOID   VirtioNotifyQueue(IN VIRTIO_TRANSPORT *T, IN USHORT QueueIdx, IN USHORT NotifyOff);
ULONG  VirtioReadAndAckIsr(IN VIRTIO_TRANSPORT *T);

#ifdef __cplusplus
}
#endif

#endif /* _ARM64_VIRTIO_BUS_H_ */
