/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 VirtIO Input Driver Private Header for Windows NT 3.5 (Build 782)

Module Name:

    virtio_input.h

Abstract:

    VirtIO 1.0 PCI / MMIO transport and virtio-input protocol definitions
    used by arm64_port/kernel/virtio_input.c to expose authentic NT 3.5
    \Device\KeyboardClass0 and \Device\PointerClass0 devices.

--*/

#ifndef _ARM64_VIRTIO_INPUT_H_
#define _ARM64_VIRTIO_INPUT_H_

/* QEMU ARM64 'virt' PCIe ECAM & VirtIO-MMIO base physical addresses (verified via DTB) */
#define QEMU_VIRT_PCIE_ECAM_HIGH_PA   0x4010000000ULL
#define QEMU_VIRT_PCIE_ECAM_LOW_PA    0x3F000000ULL
#define QEMU_VIRT_PCIE_BUS0_SIZE      0x00100000UL  /* 32 devices * 8 funcs * 4KB */
#define QEMU_VIRT_PCIE_SPI_BASE       35UL          /* GIC IRQ 35..38 (SPI 3..6) */

#define QEMU_VIRT_MMIO_BASE_PA        0x0A000000ULL
#define QEMU_VIRT_MMIO_STRIDE         0x00000200UL
#define QEMU_VIRT_MMIO_SLOTS          32UL
#define QEMU_VIRT_MMIO_IRQ_BASE       48UL          /* GIC SPI 16..47 = IRQ 48..79 */

/* PCI Vendor/Device IDs for VirtIO Input */
#define PCI_VENDOR_VIRTIO             0x1AF4U
#define PCI_DEVICE_VIRTIO_INPUT       0x1052U       /* 0x1040 + VIRTIO_ID_INPUT(18) */
#define VIRTIO_ID_INPUT               18UL

/* PCI Config offsets & VirtIO PCI Capability types */
#define PCI_CAP_ID_VNDR               0x09U
#define VIRTIO_PCI_CAP_COMMON_CFG     1U
#define VIRTIO_PCI_CAP_NOTIFY_CFG     2U
#define VIRTIO_PCI_CAP_ISR_CFG        3U
#define VIRTIO_PCI_CAP_DEVICE_CFG     4U

/* VirtIO status register bits */
#define VIRTIO_STATUS_ACKNOWLEDGE     0x01U
#define VIRTIO_STATUS_DRIVER          0x02U
#define VIRTIO_STATUS_DRIVER_OK       0x04U
#define VIRTIO_STATUS_FEATURES_OK     0x08U
#define VIRTIO_STATUS_FAILED          0x80U

/* VirtIO feature bit 32 (VIRTIO_F_VERSION_1) -> bit 0 of feature word 1 */
#define VIRTIO_F_VERSION_1_HI         (1UL << 0)

/* Split Virtqueue descriptor flags */
#define VRING_DESC_F_NEXT             1U
#define VRING_DESC_F_WRITE            2U

#define VIRTIO_INPUT_QSIZE            64U

#pragma pack(push, 1)

typedef struct _VRING_DESC {
    ULONGLONG Addr;
    ULONG     Len;
    USHORT    Flags;
    USHORT    Next;
} VRING_DESC, *PVRING_DESC;

typedef struct _VRING_AVAIL {
    USHORT Flags;
    USHORT Idx;
    USHORT Ring[VIRTIO_INPUT_QSIZE];
    USHORT UsedEvent;
} VRING_AVAIL, *PVRING_AVAIL;

typedef struct _VRING_USED_ELEM {
    ULONG Id;
    ULONG Len;
} VRING_USED_ELEM, *PVRING_USED_ELEM;

typedef struct _VRING_USED {
    USHORT          Flags;
    USHORT          Idx;
    VRING_USED_ELEM Ring[VIRTIO_INPUT_QSIZE];
    USHORT          AvailEvent;
} VRING_USED, *PVRING_USED;

/* VirtIO Input 8-byte wire event packet (Linux input_event subset) */
typedef struct _VIRTIO_INPUT_EVENT {
    USHORT Type;
    USHORT Code;
    ULONG  Value;
} VIRTIO_INPUT_EVENT, *PVIRTIO_INPUT_EVENT;

/* VirtIO Input config selectors */
#define VIRTIO_INPUT_CFG_UNSET        0x00U
#define VIRTIO_INPUT_CFG_ID_NAME      0x01U
#define VIRTIO_INPUT_CFG_ID_SERIAL    0x02U
#define VIRTIO_INPUT_CFG_ID_DEVIDS    0x03U
#define VIRTIO_INPUT_CFG_PROP_BITS    0x10U
#define VIRTIO_INPUT_CFG_EV_BITS      0x11U
#define VIRTIO_INPUT_CFG_ABS_INFO     0x12U

typedef struct _VIRTIO_INPUT_ABSINFO {
    ULONG Min;
    ULONG Max;
    ULONG Fuzz;
    ULONG Flat;
    ULONG Res;
} VIRTIO_INPUT_ABSINFO, *PVIRTIO_INPUT_ABSINFO;

#pragma pack(pop)

/* Linux evdev event types */
#define EV_SYN                        0x00U
#define EV_KEY                        0x01U
#define EV_REL                        0x02U
#define EV_ABS                        0x03U

#define SYN_REPORT                    0x00U

#define REL_X                         0x00U
#define REL_Y                         0x01U
#define REL_HWHEEL                    0x06U
#define REL_WHEEL                     0x08U
#define REL_WHEEL_HI_RES              0x0BU
#define REL_HWHEEL_HI_RES             0x0CU

/* NT4+ MOUSE_INPUT_DATA.Buttons wheel flags (low 16b flags, high 16b signed delta) */
#ifndef MOUSE_WHEEL
#define MOUSE_WHEEL                   0x0400U
#endif
#ifndef MOUSE_HWHEEL
#define MOUSE_HWHEEL                  0x0800U
#endif
#ifndef WHEEL_DELTA_NT
#define WHEEL_DELTA_NT                120
#endif

#define ABS_X                         0x00U
#define ABS_Y                         0x01U

#define BTN_LEFT                      0x110U
#define BTN_RIGHT                     0x111U
#define BTN_MIDDLE                    0x112U

/* Built-in driver entry called from IO/IOINIT.C */
NTSTATUS Arm64VirtioInputDriverInitialize(
    IN PDRIVER_OBJECT DriverObject,
    IN PUNICODE_STRING RegistryPath
    );

#endif /* _ARM64_VIRTIO_INPUT_H_ */
