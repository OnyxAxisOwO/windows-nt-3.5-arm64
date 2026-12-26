/*++
 * Shared VirtIO 1.0 PCIe ECAM & VirtIO-MMIO Bus Discovery Helper
 * Windows NT 3.5 (Build 782) ARM64 Port
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ntos.h"
#include "virtio_bus.h"

static volatile UCHAR *gSharedEcam = NULL;
static BOOLEAN         gEcamProbed = FALSE;

static volatile UCHAR *gSharedMmio = NULL;
static BOOLEAN         gMmioProbed = FALSE;

static UCHAR vbus_pci_r8(volatile UCHAR *cfg, ULONG off) {
    return READ_REGISTER_UCHAR(&cfg[off]);
}
static USHORT vbus_pci_r16(volatile UCHAR *cfg, ULONG off) {
    return READ_REGISTER_USHORT((volatile USHORT *)&cfg[off]);
}
static ULONG vbus_pci_r32(volatile UCHAR *cfg, ULONG off) {
    return READ_REGISTER_ULONG((volatile ULONG *)&cfg[off]);
}
static VOID vbus_pci_w16(volatile UCHAR *cfg, ULONG off, USHORT v) {
    WRITE_REGISTER_USHORT((volatile USHORT *)&cfg[off], v);
}

static ULONGLONG vbus_pci_read_bar_pa(volatile UCHAR *cfg, UCHAR barIdx) {
    if (barIdx >= 6) return 0;
    ULONG lo = vbus_pci_r32(cfg, 0x10 + (ULONG)barIdx * 4);
    if (lo & 1UL) return 0; /* I/O space BAR not used */
    if ((lo & 0x6UL) == 0x4UL && barIdx < 5) {
        ULONG hi = vbus_pci_r32(cfg, 0x10 + (ULONG)(barIdx + 1) * 4);
        return ((ULONGLONG)hi << 32) | (ULONGLONG)(lo & ~0xFULL);
    }
    return (ULONGLONG)(lo & ~0xFULL);
}

volatile UCHAR *VirtioBusGetPciEcam(VOID) {
    if (gEcamProbed) return gSharedEcam;
    gEcamProbed = TRUE;

    PHYSICAL_ADDRESS pa;
    volatile UCHAR *ecam = NULL;
    USHORT vid0 = 0xFFFFU;

    /* Probe 1 page of low 32-bit ECAM (highmem=off) FIRST so >36-bit PA is never touched
     * unnecessarily and highmem=on does not waste 1 MB of I/O VA space on an empty range. */
    pa.QuadPart = (LONGLONG)VIRTIO_PCIE_ECAM_LOW_PA;
    ecam = (volatile UCHAR *)MmMapIoSpace(pa, PAGE_SIZE, FALSE);
    if (ecam) {
        vid0 = vbus_pci_r16(ecam, 0);
        if (vid0 != 0xFFFFU && vid0 != 0x0000U) {
            ecam = (volatile UCHAR *)MmMapIoSpace(pa, VIRTIO_PCIE_BUS0_SIZE, FALSE);
            if (ecam) {
                gSharedEcam = ecam;
                return gSharedEcam;
            }
        }
    }

    /* Fall back to high ECAM (0x4010000000, highmem=on) */
    pa.QuadPart = (LONGLONG)VIRTIO_PCIE_ECAM_HIGH_PA;
    ecam = (volatile UCHAR *)MmMapIoSpace(pa, VIRTIO_PCIE_BUS0_SIZE, FALSE);
    if (ecam) {
        vid0 = vbus_pci_r16(ecam, 0);
        if (vid0 != 0xFFFFU && vid0 != 0x0000U) {
            gSharedEcam = ecam;
            return gSharedEcam;
        }
    }

    return NULL;
}

volatile UCHAR *VirtioBusGetMmioBase(VOID) {
    if (gMmioProbed) return gSharedMmio;
    gMmioProbed = TRUE;

    PHYSICAL_ADDRESS pa;
    pa.QuadPart = (LONGLONG)VIRTIO_MMIO_BASE_PA;
    gSharedMmio = (volatile UCHAR *)MmMapIoSpace(pa, VIRTIO_MMIO_SLOTS * VIRTIO_MMIO_STRIDE, FALSE);
    return gSharedMmio;
}

BOOLEAN VirtioBusFindPci(
    IN  USHORT            DeviceIdTrans,
    IN  USHORT            DeviceIdModern,
    IN  ULONG             StartDev,
    IN  BOOLEAN           RequireDeviceCfg,
    OUT VIRTIO_TRANSPORT *Out
    )
{
    if (!Out) return FALSE;
    RtlZeroMemory(Out, sizeof(*Out));

    volatile UCHAR *ecam = VirtioBusGetPciEcam();
    if (!ecam) return FALSE;

    for (ULONG dev = StartDev; dev < 32; dev++) {
        for (ULONG func = 0; func < 8; func++) {
            volatile UCHAR *cfg = ecam + (dev << 15) + (func << 12);
            USHORT vid = vbus_pci_r16(cfg, 0x00);
            if (vid == 0xFFFFU) {
                if (func == 0) break;
                continue;
            }
            USHORT did = vbus_pci_r16(cfg, 0x02);
            BOOLEAN match = (vid == VIRTIO_PCI_VENDOR_ID) &&
                            ((DeviceIdTrans != 0 && did == DeviceIdTrans) ||
                             (DeviceIdModern != 0 && did == DeviceIdModern));
            if (match) {
                USHORT status = vbus_pci_r16(cfg, 0x06);
                if (status & 0x0010U) {
                    /* Enable Memory Space + Bus Master; keep INTx masked until driver
                     * explicitly enables interrupts via VirtioSetIntxEnabled(T, TRUE)
                     * so polled-only devices (e.g. VirtIO-RNG) never storm a shared SPI! */
                    USHORT cmd = vbus_pci_r16(cfg, 0x04);
                    cmd |= 0x0006U;
                    cmd |= (1U << 10);
                    vbus_pci_w16(cfg, 0x04, cmd);

                    UCHAR capPtr = vbus_pci_r8(cfg, 0x34) & ~3U;
                    ULONGLONG commonPa = 0, notifyPa = 0, isrPa = 0, devPa = 0;
                    ULONG commonLen = 0, notifyLen = 0, isrLen = 0, devLen = 0;
                    ULONG notifyMul = 0;

                    ULONG guard = 0;
                    while (capPtr != 0 && guard++ < 64) {
                        UCHAR capId = vbus_pci_r8(cfg, capPtr);
                        UCHAR nextPtr = vbus_pci_r8(cfg, capPtr + 1) & ~3U;
                        if (capId == VIRTIO_PCI_CAP_ID_VNDR) {
                            UCHAR cfgType = vbus_pci_r8(cfg, capPtr + 3);
                            UCHAR barIdx  = vbus_pci_r8(cfg, capPtr + 4);
                            ULONG barOff  = vbus_pci_r32(cfg, capPtr + 8);
                            ULONG barLen  = vbus_pci_r32(cfg, capPtr + 12);
                            ULONGLONG barPa = vbus_pci_read_bar_pa(cfg, barIdx);
                            if (barPa != 0) {
                                if (cfgType == VIRTIO_PCI_CAP_COMMON_CFG && !commonPa) {
                                    commonPa = barPa + barOff; commonLen = barLen;
                                } else if (cfgType == VIRTIO_PCI_CAP_NOTIFY_CFG && !notifyPa) {
                                    notifyPa = barPa + barOff; notifyLen = barLen;
                                    notifyMul = vbus_pci_r32(cfg, capPtr + 16);
                                } else if (cfgType == VIRTIO_PCI_CAP_ISR_CFG && !isrPa) {
                                    isrPa = barPa + barOff; isrLen = barLen;
                                } else if (cfgType == VIRTIO_PCI_CAP_DEVICE_CFG && !devPa) {
                                    devPa = barPa + barOff; devLen = barLen;
                                }
                            }
                        }
                        capPtr = nextPtr;
                    }

                    if (commonPa && notifyPa && isrPa && (!RequireDeviceCfg || devPa)) {
                        PHYSICAL_ADDRESS pa;
                        pa.QuadPart = (LONGLONG)commonPa;
                        Out->CommonCfg  = (volatile UCHAR *)MmMapIoSpace(pa, commonLen < 64 ? 64 : commonLen, FALSE);
                        pa.QuadPart = (LONGLONG)notifyPa;
                        Out->NotifyBase = (volatile UCHAR *)MmMapIoSpace(pa, notifyLen < 4096 ? 4096 : notifyLen, FALSE);
                        pa.QuadPart = (LONGLONG)isrPa;
                        Out->IsrCfg     = (volatile UCHAR *)MmMapIoSpace(pa, isrLen < 4 ? 4 : isrLen, FALSE);
                        if (devPa) {
                            pa.QuadPart = (LONGLONG)devPa;
                            Out->DeviceCfg = (volatile UCHAR *)MmMapIoSpace(pa, devLen < 64 ? 64 : devLen, FALSE);
                        }
                        Out->NotifyMul = notifyMul;

                        if (Out->CommonCfg && Out->NotifyBase && Out->IsrCfg &&
                            (!RequireDeviceCfg || Out->DeviceCfg)) {
                            UCHAR intPin = vbus_pci_r8(cfg, 0x3D);
                            if (intPin < 1 || intPin > 4) intPin = 1;
                            Out->Irq = VIRTIO_PCIE_SPI_BASE + (((dev & 3UL) + (ULONG)(intPin - 1)) & 3UL);
                            Out->IsMmio = FALSE;
                            Out->PciCfg = cfg;
                            Out->SlotOrDev = dev;
                            Out->Func = func;
                            Out->Valid = TRUE;
                            return TRUE;
                        }
                        RtlZeroMemory(Out, sizeof(*Out));
                    }
                }
            }
            if (func == 0 && !(vbus_pci_r8(cfg, 0x0E) & 0x80U)) {
                break;
            }
        }
    }
    return FALSE;
}

BOOLEAN VirtioBusFindMmio(
    IN  ULONG             VirtioDeviceId,
    IN  ULONG             StartSlot,
    OUT VIRTIO_TRANSPORT *Out
    )
{
    if (!Out) return FALSE;
    RtlZeroMemory(Out, sizeof(*Out));

    volatile UCHAR *base = VirtioBusGetMmioBase();
    if (!base) return FALSE;

    for (ULONG slot = StartSlot; slot < VIRTIO_MMIO_SLOTS; slot++) {
        volatile ULONG *regs = (volatile ULONG *)(base + slot * VIRTIO_MMIO_STRIDE);
        if (READ_REGISTER_ULONG(&regs[0x000 / 4]) != 0x74726976UL) continue; /* "virt" */
        if (READ_REGISTER_ULONG(&regs[0x004 / 4]) != 2UL) continue;          /* v2 modern */
        if (READ_REGISTER_ULONG(&regs[0x008 / 4]) != VirtioDeviceId) continue;

        Out->Valid     = TRUE;
        Out->IsMmio    = TRUE;
        Out->SlotOrDev = slot;
        Out->Func      = 0;
        Out->Irq       = VIRTIO_MMIO_IRQ_BASE + slot;
        Out->MmioBase  = regs;
        Out->DeviceCfg = (volatile UCHAR *)regs + 0x100;
        return TRUE;
    }
    return FALSE;
}

VOID VirtioSetIntxEnabled(IN VIRTIO_TRANSPORT *T, IN BOOLEAN Enable) {
    if (!T || !T->Valid || T->IsMmio || !T->PciCfg) return;
    USHORT cmd = vbus_pci_r16(T->PciCfg, 0x04);
    if (Enable) {
        cmd &= ~(1U << 10);
    } else {
        cmd |= (1U << 10);
    }
    vbus_pci_w16(T->PciCfg, 0x04, cmd);
}

VOID VirtioReset(IN VIRTIO_TRANSPORT *T) {
    if (!T || !T->Valid) return;
    if (T->IsMmio) {
        WRITE_REGISTER_ULONG(&T->MmioBase[0x070 / 4], 0);
        for (ULONG spin = 0; spin < 10000 && READ_REGISTER_ULONG(&T->MmioBase[0x070 / 4]) != 0; spin++) {}
    } else {
        WRITE_REGISTER_UCHAR(&T->CommonCfg[0x14], 0);
        for (ULONG spin = 0; spin < 10000 && READ_REGISTER_UCHAR(&T->CommonCfg[0x14]) != 0; spin++) {}
    }
}

UCHAR VirtioGetStatus(IN VIRTIO_TRANSPORT *T) {
    if (!T || !T->Valid) return 0;
    if (T->IsMmio) return (UCHAR)READ_REGISTER_ULONG(&T->MmioBase[0x070 / 4]);
    return READ_REGISTER_UCHAR(&T->CommonCfg[0x14]);
}

VOID VirtioSetStatus(IN VIRTIO_TRANSPORT *T, IN UCHAR Status) {
    if (!T || !T->Valid) return;
    if (T->IsMmio) {
        WRITE_REGISTER_ULONG(&T->MmioBase[0x070 / 4], (ULONG)Status);
    } else {
        WRITE_REGISTER_UCHAR(&T->CommonCfg[0x14], Status);
    }
}

ULONG VirtioReadFeatures(IN VIRTIO_TRANSPORT *T, IN ULONG WordIndex) {
    if (!T || !T->Valid) return 0;
    if (T->IsMmio) {
        WRITE_REGISTER_ULONG(&T->MmioBase[0x014 / 4], WordIndex);
        return READ_REGISTER_ULONG(&T->MmioBase[0x010 / 4]);
    } else {
        WRITE_REGISTER_ULONG((volatile ULONG *)&T->CommonCfg[0x00], WordIndex);
        return READ_REGISTER_ULONG((volatile ULONG *)&T->CommonCfg[0x04]);
    }
}

VOID VirtioWriteFeatures(IN VIRTIO_TRANSPORT *T, IN ULONG WordIndex, IN ULONG Bits) {
    if (!T || !T->Valid) return;
    if (T->IsMmio) {
        WRITE_REGISTER_ULONG(&T->MmioBase[0x024 / 4], WordIndex);
        WRITE_REGISTER_ULONG(&T->MmioBase[0x020 / 4], Bits);
    } else {
        WRITE_REGISTER_ULONG((volatile ULONG *)&T->CommonCfg[0x08], WordIndex);
        WRITE_REGISTER_ULONG((volatile ULONG *)&T->CommonCfg[0x0C], Bits);
    }
}

BOOLEAN VirtioNegotiateFeatures(
    IN  VIRTIO_TRANSPORT *T,
    IN  ULONG             WantWord0,
    IN  ULONG             WantWord1,
    OUT ULONG            *OutAcceptedWord0 OPTIONAL,
    OUT ULONG            *OutAcceptedWord1 OPTIONAL
    )
{
    if (!T || !T->Valid) return FALSE;

    VirtioReset(T);
    VirtioSetStatus(T, VIRTIO_STAT_ACKNOWLEDGE);
    VirtioSetStatus(T, VIRTIO_STAT_ACKNOWLEDGE | VIRTIO_STAT_DRIVER);

    ULONG dev0 = VirtioReadFeatures(T, 0);
    ULONG dev1 = VirtioReadFeatures(T, 1);

    ULONG acc0 = dev0 & WantWord0;
    ULONG acc1 = dev1 & (WantWord1 | VIRTIO_F_VERSION_1_WORD1);

    VirtioWriteFeatures(T, 0, acc0);
    VirtioWriteFeatures(T, 1, acc1);

    VirtioSetStatus(T, VIRTIO_STAT_ACKNOWLEDGE | VIRTIO_STAT_DRIVER | VIRTIO_STAT_FEATURES_OK);
    if (!(VirtioGetStatus(T) & VIRTIO_STAT_FEATURES_OK)) {
        VirtioSetStatus(T, VIRTIO_STAT_FAILED);
        return FALSE;
    }

    if (OutAcceptedWord0) *OutAcceptedWord0 = acc0;
    if (OutAcceptedWord1) *OutAcceptedWord1 = acc1;
    return TRUE;
}

BOOLEAN VirtioSetupQueue(
    IN  VIRTIO_TRANSPORT *T,
    IN  USHORT            QueueIdx,
    IN  USHORT            QueueSize,
    IN  ULONGLONG         DescPa,
    IN  ULONGLONG         AvailPa,
    IN  ULONGLONG         UsedPa,
    OUT USHORT           *OutNotifyOff OPTIONAL
    )
{
    if (!T || !T->Valid) return FALSE;

    if (T->IsMmio) {
        WRITE_REGISTER_ULONG(&T->MmioBase[0x030 / 4], (ULONG)QueueIdx);
        ULONG maxQ = READ_REGISTER_ULONG(&T->MmioBase[0x034 / 4]);
        if (maxQ < QueueSize) return FALSE;
        WRITE_REGISTER_ULONG(&T->MmioBase[0x038 / 4], (ULONG)QueueSize);
        WRITE_REGISTER_ULONG(&T->MmioBase[0x080 / 4], (ULONG)(DescPa & 0xFFFFFFFFULL));
        WRITE_REGISTER_ULONG(&T->MmioBase[0x084 / 4], (ULONG)(DescPa >> 32));
        WRITE_REGISTER_ULONG(&T->MmioBase[0x090 / 4], (ULONG)(AvailPa & 0xFFFFFFFFULL));
        WRITE_REGISTER_ULONG(&T->MmioBase[0x094 / 4], (ULONG)(AvailPa >> 32));
        WRITE_REGISTER_ULONG(&T->MmioBase[0x0A0 / 4], (ULONG)(UsedPa & 0xFFFFFFFFULL));
        WRITE_REGISTER_ULONG(&T->MmioBase[0x0A4 / 4], (ULONG)(UsedPa >> 32));
        WRITE_REGISTER_ULONG(&T->MmioBase[0x044 / 4], 1UL);
        if (OutNotifyOff) *OutNotifyOff = 0;
        return TRUE;
    } else {
        WRITE_REGISTER_USHORT((volatile USHORT *)&T->CommonCfg[0x16], QueueIdx);
        USHORT maxQ = READ_REGISTER_USHORT((volatile USHORT *)&T->CommonCfg[0x18]);
        if (maxQ < QueueSize) return FALSE;
        WRITE_REGISTER_USHORT((volatile USHORT *)&T->CommonCfg[0x18], QueueSize);
        USHORT noff = READ_REGISTER_USHORT((volatile USHORT *)&T->CommonCfg[0x1E]);
        WRITE_REGISTER_ULONG((volatile ULONG *)&T->CommonCfg[0x20], (ULONG)(DescPa & 0xFFFFFFFFULL));
        WRITE_REGISTER_ULONG((volatile ULONG *)&T->CommonCfg[0x24], (ULONG)(DescPa >> 32));
        WRITE_REGISTER_ULONG((volatile ULONG *)&T->CommonCfg[0x28], (ULONG)(AvailPa & 0xFFFFFFFFULL));
        WRITE_REGISTER_ULONG((volatile ULONG *)&T->CommonCfg[0x2C], (ULONG)(AvailPa >> 32));
        WRITE_REGISTER_ULONG((volatile ULONG *)&T->CommonCfg[0x30], (ULONG)(UsedPa & 0xFFFFFFFFULL));
        WRITE_REGISTER_ULONG((volatile ULONG *)&T->CommonCfg[0x34], (ULONG)(UsedPa >> 32));
        WRITE_REGISTER_USHORT((volatile USHORT *)&T->CommonCfg[0x1C], 1U);
        if (OutNotifyOff) *OutNotifyOff = noff;
        return TRUE;
    }
}

VOID VirtioNotifyQueue(IN VIRTIO_TRANSPORT *T, IN USHORT QueueIdx, IN USHORT NotifyOff) {
    if (!T || !T->Valid) return;
    __asm__ volatile("dsb sy" ::: "memory");
    if (T->IsMmio) {
        WRITE_REGISTER_ULONG(&T->MmioBase[0x050 / 4], (ULONG)QueueIdx);
    } else if (T->NotifyBase) {
        volatile USHORT *reg = (volatile USHORT *)(T->NotifyBase + (ULONG)NotifyOff * T->NotifyMul);
        WRITE_REGISTER_USHORT(reg, QueueIdx);
    }
}

ULONG VirtioReadAndAckIsr(IN VIRTIO_TRANSPORT *T) {
    if (!T || !T->Valid) return 0;
    if (T->IsMmio) {
        ULONG st = READ_REGISTER_ULONG(&T->MmioBase[0x060 / 4]);
        if (st != 0) {
            WRITE_REGISTER_ULONG(&T->MmioBase[0x064 / 4], st);
        }
        return st;
    } else if (T->IsrCfg) {
        return (ULONG)READ_REGISTER_UCHAR(T->IsrCfg);
    }
    return 0;
}
