/*++
 * Windows NT 3.5 (Build 782) ARM64 VirtIO Block Device Driver (virtio-blk-pci / virtio-mmio)
 *
 * Exposes persistent read/write/flush 512-byte sector I/O to the FAT32 filesystem
 * driver (fat32_fs.c -> bootvol_fs.c -> \Device\Harddisk0\Partition1 & \DosDevices\C:).
 *
 * Supports:
 *   - QEMU ARM64 'virt' PCIe ECAM under BOTH highmem=off (0x3F000000) and highmem=on (0x4010000000)
 *   - Both transitional (1AF4:1001) and modern-only (1AF4:1042) VirtIO 1.0 PCI block devices
 *   - VirtIO-MMIO v2 fallback (0x0A000000, DeviceID=2)
 *   - Shared GICv3 SPI interrupt wakeup + safe polled fallback (works at any IRQL / shutdown)
 *   - 32KB (64-sector) contiguous DMA bounce buffer + VIRTIO_BLK_T_FLUSH
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ntos.h"
#include "virtio_blk.h"

/* PCIe ECAM & VirtIO constants (QEMU ARM64 'virt') */
#define VBLK_PCIE_ECAM_LOW_PA       0x3F000000ULL
#define VBLK_PCIE_ECAM_HIGH_PA      0x4010000000ULL
#define VBLK_PCIE_BUS0_SIZE         0x00100000UL
#define VBLK_PCIE_SPI_BASE          35UL

#define VBLK_MMIO_BASE_PA           0x0A000000ULL
#define VBLK_MMIO_STRIDE            0x200UL
#define VBLK_MMIO_SLOTS             32UL
#define VBLK_MMIO_IRQ_BASE          48UL

#define PCI_VENDOR_VIRTIO           0x1AF4U
#define PCI_DEVICE_VIRTIO_BLK_TRANS 0x1001U
#define PCI_DEVICE_VIRTIO_BLK_MOD   0x1042U
#define PCI_CAP_ID_VNDR             0x09U

#define VIRTIO_PCI_CAP_COMMON_CFG   1
#define VIRTIO_PCI_CAP_NOTIFY_CFG   2
#define VIRTIO_PCI_CAP_ISR_CFG      3
#define VIRTIO_PCI_CAP_DEVICE_CFG   4

#define VIRTIO_ID_BLOCK             2UL

#define VIRTIO_STATUS_ACKNOWLEDGE   0x01
#define VIRTIO_STATUS_DRIVER        0x02
#define VIRTIO_STATUS_DRIVER_OK     0x04
#define VIRTIO_STATUS_FEATURES_OK   0x08
#define VIRTIO_STATUS_FAILED        0x80

#define VIRTIO_BLK_F_RO             (1UL << 5)
#define VIRTIO_BLK_F_FLUSH          (1UL << 9)
#define VIRTIO_F_VERSION_1_HI       (1UL << 0)

#define VIRTIO_BLK_T_IN             0UL
#define VIRTIO_BLK_T_OUT            1UL
#define VIRTIO_BLK_T_FLUSH          4UL

#define VIRTIO_BLK_S_OK             0U
#define VIRTIO_BLK_S_IOERR          1U
#define VIRTIO_BLK_S_UNSUPP         2U

#define VRING_DESC_F_NEXT           1U
#define VRING_DESC_F_WRITE          2U

#define VBLK_QSIZE                  16U
#define VBLK_SECTOR_SIZE            512UL
#define VBLK_BOUNCE_SECTORS         64UL
#define VBLK_BOUNCE_BYTES           (VBLK_BOUNCE_SECTORS * VBLK_SECTOR_SIZE) /* 32 KB */
#define VBLK_DMA_PAGES              10UL /* 2 ring/hdr pages + 8 bounce pages = 40 KB */

#pragma pack(push, 1)
typedef struct _VBLK_VRING_DESC {
    ULONGLONG Addr;
    ULONG     Len;
    USHORT    Flags;
    USHORT    Next;
} VBLK_VRING_DESC;

typedef struct _VBLK_VRING_AVAIL {
    USHORT Flags;
    USHORT Idx;
    USHORT Ring[VBLK_QSIZE];
} VBLK_VRING_AVAIL;

typedef struct _VBLK_VRING_USED_ELEM {
    ULONG Id;
    ULONG Len;
} VBLK_VRING_USED_ELEM;

typedef struct _VBLK_VRING_USED {
    USHORT Flags;
    USHORT Idx;
    VBLK_VRING_USED_ELEM Ring[VBLK_QSIZE];
} VBLK_VRING_USED;

typedef struct _VIRTIO_BLK_REQ_HDR {
    ULONG     Type;
    ULONG     Reserved;
    ULONGLONG Sector;
} VIRTIO_BLK_REQ_HDR;
#pragma pack(pop)

typedef struct _VIRTIO_BLK_DEV {
    BOOLEAN         Ready;
    BOOLEAN         IsMmio;
    BOOLEAN         ReadOnly;
    BOOLEAN         HasFlush;

    /* PCI modern registers */
    volatile UCHAR *CommonCfg;
    volatile UCHAR *NotifyBase;
    ULONG           NotifyMul;
    USHORT          QueueNotifyOff;
    volatile UCHAR *IsrCfg;
    volatile UCHAR *DeviceCfg;

    /* VirtIO-MMIO v2 registers */
    volatile ULONG *MmioBase;

    /* Geometry */
    ULONGLONG       CapacitySectors;

    /* Contiguous DMA memory (40 KB) */
    PUCHAR                  DmaVirt;
    ULONGLONG               DmaPhys;
    volatile VBLK_VRING_DESC  *Desc;
    volatile VBLK_VRING_AVAIL *Avail;
    volatile VBLK_VRING_USED  *Used;
    volatile VIRTIO_BLK_REQ_HDR *ReqHdr;
    volatile UCHAR            *ReqStatus;
    PUCHAR                     BounceVirt;
    ULONGLONG                  BouncePhys;
    USHORT                     LastUsedIdx;

    /* Interrupt & Synchronization */
    ULONG           Irq;
    KINTERRUPT      InterruptObj;
    KDPC            Dpc;
    KEVENT          DoneEvent;
    KMUTEX          IoMutex;
    ULONG           IrqCount;
} VIRTIO_BLK_DEV;

static VIRTIO_BLK_DEV gBlk;
static BOOLEAN gBlkInitTried = FALSE;

static UCHAR vblk_pci_read8(volatile UCHAR *cfg, ULONG off) {
    return READ_REGISTER_UCHAR(&cfg[off]);
}
static USHORT vblk_pci_read16(volatile UCHAR *cfg, ULONG off) {
    return READ_REGISTER_USHORT((volatile USHORT *)&cfg[off]);
}
static ULONG vblk_pci_read32(volatile UCHAR *cfg, ULONG off) {
    return READ_REGISTER_ULONG((volatile ULONG *)&cfg[off]);
}
static VOID vblk_pci_write16(volatile UCHAR *cfg, ULONG off, USHORT v) {
    WRITE_REGISTER_USHORT((volatile USHORT *)&cfg[off], v);
}

static ULONGLONG vblk_pci_read_bar_pa(volatile UCHAR *cfg, UCHAR barIdx) {
    if (barIdx >= 6) return 0;
    ULONG lo = vblk_pci_read32(cfg, 0x10 + barIdx * 4);
    if (lo & 1UL) return 0;
    if ((lo & 0x6UL) == 0x4UL && barIdx < 5) {
        ULONG hi = vblk_pci_read32(cfg, 0x10 + (barIdx + 1) * 4);
        return ((ULONGLONG)hi << 32) | (ULONGLONG)(lo & ~0xFULL);
    }
    return (ULONGLONG)(lo & ~0xFULL);
}

static VOID VirtioBlkNotify(VOID) {
    __asm__ volatile("dsb sy" ::: "memory");
    if (gBlk.IsMmio) {
        WRITE_REGISTER_ULONG(&gBlk.MmioBase[0x050 / 4], 0);
    } else if (gBlk.NotifyBase) {
        volatile USHORT *nreg = (volatile USHORT *)(gBlk.NotifyBase + (ULONG)gBlk.QueueNotifyOff * gBlk.NotifyMul);
        WRITE_REGISTER_USHORT(nreg, 0);
    }
}

static VOID VirtioBlkDpc(
    IN PKDPC Dpc,
    IN PVOID DeferredContext,
    IN PVOID SystemArgument1,
    IN PVOID SystemArgument2
    )
{
    (VOID)Dpc; (VOID)DeferredContext; (VOID)SystemArgument1; (VOID)SystemArgument2;
    KeSetEvent(&gBlk.DoneEvent, IO_NO_INCREMENT, FALSE);
}

static BOOLEAN VirtioBlkIsr(IN PKINTERRUPT Interrupt, IN PVOID ServiceContext) {
    (VOID)Interrupt; (VOID)ServiceContext;
    if (!gBlk.Ready) return FALSE;
    if (gBlk.IsMmio) {
        ULONG st = READ_REGISTER_ULONG(&gBlk.MmioBase[0x060 / 4]);
        if (st == 0) return FALSE;
        WRITE_REGISTER_ULONG(&gBlk.MmioBase[0x064 / 4], st);
        gBlk.IrqCount++;
        KeInsertQueueDpc(&gBlk.Dpc, NULL, NULL);
        return TRUE;
    } else if (gBlk.IsrCfg) {
        UCHAR isr = READ_REGISTER_UCHAR(gBlk.IsrCfg);
        if (isr == 0) return FALSE;
        gBlk.IrqCount++;
        KeInsertQueueDpc(&gBlk.Dpc, NULL, NULL);
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN VirtioBlkAllocDma(VOID) {
    PHYSICAL_ADDRESS hi;
    hi.QuadPart = 0xFFFFFFFFLL;
    PUCHAR mem = (PUCHAR)MmAllocateContiguousMemory(VBLK_DMA_PAGES * PAGE_SIZE, hi);
    if (!mem) return FALSE;
    RtlZeroMemory(mem, VBLK_DMA_PAGES * PAGE_SIZE);

    gBlk.DmaVirt    = mem;
    gBlk.DmaPhys    = (ULONGLONG)MmGetPhysicalAddress(mem).QuadPart;
    gBlk.Desc       = (volatile VBLK_VRING_DESC  *)(mem + 0x0000);
    gBlk.Avail      = (volatile VBLK_VRING_AVAIL *)(mem + 0x0400);
    gBlk.ReqHdr     = (volatile VIRTIO_BLK_REQ_HDR *)(mem + 0x0800);
    gBlk.ReqStatus  = (volatile UCHAR *)(mem + 0x0900);
    gBlk.Used       = (volatile VBLK_VRING_USED  *)(mem + 0x1000);
    gBlk.BounceVirt = mem + 0x2000;
    gBlk.BouncePhys = gBlk.DmaPhys + 0x2000ULL;
    gBlk.LastUsedIdx = 0;

    gBlk.Avail->Flags = 0;
    gBlk.Avail->Idx   = 0;
    gBlk.Used->Flags  = 0;
    gBlk.Used->Idx    = 0;
    __asm__ volatile("dsb sy" ::: "memory");
    return TRUE;
}

static BOOLEAN VirtioBlkInitPciDevice(volatile UCHAR *cfg, ULONG devNum) {
    USHORT status = vblk_pci_read16(cfg, 0x06);
    if (!(status & 0x0010U)) return FALSE;

    /* Enable Memory Space + Bus Master, unmask INTx */
    USHORT cmd = vblk_pci_read16(cfg, 0x04);
    cmd |= 0x0006U;
    cmd &= ~(1U << 10);
    vblk_pci_write16(cfg, 0x04, cmd);

    UCHAR capPtr = vblk_pci_read8(cfg, 0x34) & ~3U;
    ULONGLONG commonPa = 0, notifyPa = 0, isrPa = 0, devPa = 0;
    ULONG commonLen = 0, notifyLen = 0, isrLen = 0, devLen = 0;
    ULONG notifyMul = 0;

    ULONG guard = 0;
    while (capPtr != 0 && guard++ < 64) {
        UCHAR capId = vblk_pci_read8(cfg, capPtr);
        UCHAR nextPtr = vblk_pci_read8(cfg, capPtr + 1) & ~3U;
        if (capId == PCI_CAP_ID_VNDR) {
            UCHAR cfgType = vblk_pci_read8(cfg, capPtr + 3);
            UCHAR barIdx  = vblk_pci_read8(cfg, capPtr + 4);
            ULONG barOff  = vblk_pci_read32(cfg, capPtr + 8);
            ULONG barLen  = vblk_pci_read32(cfg, capPtr + 12);
            ULONGLONG barPa = vblk_pci_read_bar_pa(cfg, barIdx);
            if (barPa != 0) {
                if (cfgType == VIRTIO_PCI_CAP_COMMON_CFG) {
                    commonPa = barPa + barOff; commonLen = barLen;
                } else if (cfgType == VIRTIO_PCI_CAP_NOTIFY_CFG) {
                    notifyPa = barPa + barOff; notifyLen = barLen;
                    notifyMul = vblk_pci_read32(cfg, capPtr + 16);
                } else if (cfgType == VIRTIO_PCI_CAP_ISR_CFG) {
                    isrPa = barPa + barOff; isrLen = barLen;
                } else if (cfgType == VIRTIO_PCI_CAP_DEVICE_CFG) {
                    devPa = barPa + barOff; devLen = barLen;
                }
            }
        }
        capPtr = nextPtr;
    }

    if (!commonPa || !notifyPa || !isrPa || !devPa) return FALSE;

    PHYSICAL_ADDRESS pa;
    RtlZeroMemory(&gBlk, sizeof(gBlk));
    gBlk.IsMmio = FALSE;
    pa.QuadPart = (LONGLONG)commonPa; gBlk.CommonCfg  = (volatile UCHAR *)MmMapIoSpace(pa, commonLen < 64 ? 64 : commonLen, FALSE);
    pa.QuadPart = (LONGLONG)notifyPa; gBlk.NotifyBase = (volatile UCHAR *)MmMapIoSpace(pa, notifyLen < 4096 ? 4096 : notifyLen, FALSE);
    pa.QuadPart = (LONGLONG)isrPa;    gBlk.IsrCfg     = (volatile UCHAR *)MmMapIoSpace(pa, isrLen < 4 ? 4 : isrLen, FALSE);
    pa.QuadPart = (LONGLONG)devPa;    gBlk.DeviceCfg  = (volatile UCHAR *)MmMapIoSpace(pa, devLen < 64 ? 64 : devLen, FALSE);
    gBlk.NotifyMul = notifyMul;

    if (!gBlk.CommonCfg || !gBlk.NotifyBase || !gBlk.IsrCfg || !gBlk.DeviceCfg) return FALSE;

    /* Reset -> ACKNOWLEDGE -> DRIVER */
    WRITE_REGISTER_UCHAR(&gBlk.CommonCfg[0x14], 0);
    for (ULONG spin = 0; spin < 10000 && READ_REGISTER_UCHAR(&gBlk.CommonCfg[0x14]) != 0; spin++) {}

    WRITE_REGISTER_UCHAR(&gBlk.CommonCfg[0x14], VIRTIO_STATUS_ACKNOWLEDGE);
    WRITE_REGISTER_UCHAR(&gBlk.CommonCfg[0x14], VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER);

    /* Feature negotiation: VIRTIO_F_VERSION_1 + VIRTIO_BLK_F_FLUSH (check RO) */
    WRITE_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x00], 0);
    ULONG featLo = READ_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x04]);
    WRITE_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x00], 1);
    ULONG featHi = READ_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x04]);

    gBlk.ReadOnly = (BOOLEAN)((featLo & VIRTIO_BLK_F_RO) != 0);
    gBlk.HasFlush = (BOOLEAN)((featLo & VIRTIO_BLK_F_FLUSH) != 0);

    WRITE_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x08], 0);
    WRITE_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x0C], featLo & VIRTIO_BLK_F_FLUSH);
    WRITE_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x08], 1);
    WRITE_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x0C], featHi & VIRTIO_F_VERSION_1_HI);

    WRITE_REGISTER_UCHAR(&gBlk.CommonCfg[0x14],
                         VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK);
    if (!(READ_REGISTER_UCHAR(&gBlk.CommonCfg[0x14]) & VIRTIO_STATUS_FEATURES_OK)) {
        WRITE_REGISTER_UCHAR(&gBlk.CommonCfg[0x14], VIRTIO_STATUS_FAILED);
        return FALSE;
    }

    /* Read 64-bit sector capacity from DeviceCfg[0..7] */
    ULONG capLo = READ_REGISTER_ULONG((volatile ULONG *)&gBlk.DeviceCfg[0]);
    ULONG capHi = READ_REGISTER_ULONG((volatile ULONG *)&gBlk.DeviceCfg[4]);
    gBlk.CapacitySectors = ((ULONGLONG)capHi << 32) | (ULONGLONG)capLo;
    if (gBlk.CapacitySectors == 0) return FALSE;

    /* Configure requestq (queue 0) */
    WRITE_REGISTER_USHORT((volatile USHORT *)&gBlk.CommonCfg[0x16], 0);
    USHORT maxQ = READ_REGISTER_USHORT((volatile USHORT *)&gBlk.CommonCfg[0x18]);
    if (maxQ < VBLK_QSIZE) return FALSE;
    if (!VirtioBlkAllocDma()) return FALSE;

    WRITE_REGISTER_USHORT((volatile USHORT *)&gBlk.CommonCfg[0x18], VBLK_QSIZE);
    gBlk.QueueNotifyOff = READ_REGISTER_USHORT((volatile USHORT *)&gBlk.CommonCfg[0x1E]);

    ULONGLONG descPa  = gBlk.DmaPhys + 0x0000ULL;
    ULONGLONG availPa = gBlk.DmaPhys + 0x0400ULL;
    ULONGLONG usedPa  = gBlk.DmaPhys + 0x1000ULL;
    WRITE_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x20], (ULONG)(descPa & 0xFFFFFFFFULL));
    WRITE_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x24], (ULONG)(descPa >> 32));
    WRITE_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x28], (ULONG)(availPa & 0xFFFFFFFFULL));
    WRITE_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x2C], (ULONG)(availPa >> 32));
    WRITE_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x30], (ULONG)(usedPa & 0xFFFFFFFFULL));
    WRITE_REGISTER_ULONG((volatile ULONG *)&gBlk.CommonCfg[0x34], (ULONG)(usedPa >> 32));
    WRITE_REGISTER_USHORT((volatile USHORT *)&gBlk.CommonCfg[0x1C], 1);

    KeInitializeEvent(&gBlk.DoneEvent, SynchronizationEvent, FALSE);
    KeInitializeMutex(&gBlk.IoMutex, 0);
    KeInitializeDpc(&gBlk.Dpc, VirtioBlkDpc, NULL);

    UCHAR intPin = vblk_pci_read8(cfg, 0x3D);
    if (intPin < 1 || intPin > 4) intPin = 1;
    gBlk.Irq = VBLK_PCIE_SPI_BASE + (((devNum & 3UL) + (ULONG)(intPin - 1)) & 3UL);
    gBlk.Ready = TRUE;

    KeInitializeInterrupt(
        &gBlk.InterruptObj,
        VirtioBlkIsr,
        &gBlk,
        NULL,
        gBlk.Irq,
        DEVICE_LEVEL,
        DEVICE_LEVEL,
        LevelSensitive,
        TRUE,
        0,
        FALSE
    );
    KeConnectInterrupt(&gBlk.InterruptObj);

    WRITE_REGISTER_UCHAR(&gBlk.CommonCfg[0x14],
                         VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER |
                         VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK);
    __asm__ volatile("dsb sy" ::: "memory");

    DbgPrint("VIRTIO_BLK: PCI 00:%02u.0 online: %llu sectors (%lu MB), IRQ=%u, RO=%u, Flush=%u\n",
             devNum,
             (unsigned long long)gBlk.CapacitySectors,
             (ULONG)((gBlk.CapacitySectors * 512ULL) / (1024ULL * 1024ULL)),
             gBlk.Irq, gBlk.ReadOnly ? 1U : 0U, gBlk.HasFlush ? 1U : 0U);
    return TRUE;
}

static BOOLEAN VirtioBlkScanPciBus0(VOID) {
    /* Probe 32-bit low PCIe ECAM (0x3F000000, highmem=off) FIRST, then high ECAM (0x4010000000, highmem=on). */
    PHYSICAL_ADDRESS ecamPa;
    volatile UCHAR *ecam = NULL;
    USHORT vid0 = 0xFFFFU;

    ecamPa.QuadPart = (LONGLONG)VBLK_PCIE_ECAM_LOW_PA;
    ecam = (volatile UCHAR *)MmMapIoSpace(ecamPa, PAGE_SIZE, FALSE);
    if (ecam) {
        vid0 = vblk_pci_read16(ecam, 0);
        if (vid0 != 0xFFFFU && vid0 != 0x0000U) {
            ecam = (volatile UCHAR *)MmMapIoSpace(ecamPa, VBLK_PCIE_BUS0_SIZE, FALSE);
        }
    }
    if (!ecam || vid0 == 0xFFFFU || vid0 == 0x0000U) {
        ecamPa.QuadPart = (LONGLONG)VBLK_PCIE_ECAM_HIGH_PA;
        ecam = (volatile UCHAR *)MmMapIoSpace(ecamPa, VBLK_PCIE_BUS0_SIZE, FALSE);
        if (!ecam) return FALSE;
        vid0 = vblk_pci_read16(ecam, 0);
        if (vid0 == 0xFFFFU || vid0 == 0x0000U) return FALSE;
    }

    for (ULONG dev = 0; dev < 32; dev++) {
        for (ULONG func = 0; func < 8; func++) {
            volatile UCHAR *cfg = ecam + (dev << 15) + (func << 12);
            USHORT vid = vblk_pci_read16(cfg, 0x00);
            if (vid == 0xFFFFU) {
                if (func == 0) break;
                continue;
            }
            USHORT did = vblk_pci_read16(cfg, 0x02);
            if (vid == PCI_VENDOR_VIRTIO &&
                (did == PCI_DEVICE_VIRTIO_BLK_TRANS || did == PCI_DEVICE_VIRTIO_BLK_MOD)) {
                if (VirtioBlkInitPciDevice(cfg, dev)) {
                    return TRUE;
                }
            }
            if (func == 0 && !(vblk_pci_read8(cfg, 0x0E) & 0x80U)) {
                break;
            }
        }
    }
    return FALSE;
}

static BOOLEAN VirtioBlkScanMmio(VOID) {
    PHYSICAL_ADDRESS pa;
    pa.QuadPart = (LONGLONG)VBLK_MMIO_BASE_PA;
    volatile UCHAR *base = (volatile UCHAR *)MmMapIoSpace(pa, VBLK_MMIO_SLOTS * VBLK_MMIO_STRIDE, FALSE);
    if (!base) return FALSE;

    for (ULONG slot = 0; slot < VBLK_MMIO_SLOTS; slot++) {
        volatile ULONG *regs = (volatile ULONG *)(base + slot * VBLK_MMIO_STRIDE);
        if (READ_REGISTER_ULONG(&regs[0x000 / 4]) != 0x74726976UL) continue;
        if (READ_REGISTER_ULONG(&regs[0x004 / 4]) != 2UL) continue;
        if (READ_REGISTER_ULONG(&regs[0x008 / 4]) != VIRTIO_ID_BLOCK) continue;

        RtlZeroMemory(&gBlk, sizeof(gBlk));
        gBlk.IsMmio = TRUE;
        gBlk.MmioBase = regs;
        gBlk.DeviceCfg = (volatile UCHAR *)regs + 0x100;

        WRITE_REGISTER_ULONG(&regs[0x070 / 4], 0);
        WRITE_REGISTER_ULONG(&regs[0x070 / 4], VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER);
        WRITE_REGISTER_ULONG(&regs[0x014 / 4], 0);
        ULONG flo = READ_REGISTER_ULONG(&regs[0x010 / 4]);
        WRITE_REGISTER_ULONG(&regs[0x014 / 4], 1);
        ULONG fhi = READ_REGISTER_ULONG(&regs[0x010 / 4]);
        gBlk.ReadOnly = (BOOLEAN)((flo & VIRTIO_BLK_F_RO) != 0);
        gBlk.HasFlush = (BOOLEAN)((flo & VIRTIO_BLK_F_FLUSH) != 0);

        WRITE_REGISTER_ULONG(&regs[0x024 / 4], 0);
        WRITE_REGISTER_ULONG(&regs[0x020 / 4], flo & VIRTIO_BLK_F_FLUSH);
        WRITE_REGISTER_ULONG(&regs[0x024 / 4], 1);
        WRITE_REGISTER_ULONG(&regs[0x020 / 4], fhi & VIRTIO_F_VERSION_1_HI);
        WRITE_REGISTER_ULONG(&regs[0x070 / 4],
                             VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK);
        if (!(READ_REGISTER_ULONG(&regs[0x070 / 4]) & VIRTIO_STATUS_FEATURES_OK)) continue;

        ULONG capLo = READ_REGISTER_ULONG((volatile ULONG *)&gBlk.DeviceCfg[0]);
        ULONG capHi = READ_REGISTER_ULONG((volatile ULONG *)&gBlk.DeviceCfg[4]);
        gBlk.CapacitySectors = ((ULONGLONG)capHi << 32) | (ULONGLONG)capLo;
        if (gBlk.CapacitySectors == 0) continue;

        WRITE_REGISTER_ULONG(&regs[0x030 / 4], 0);
        if (READ_REGISTER_ULONG(&regs[0x034 / 4]) < VBLK_QSIZE) continue;
        if (!VirtioBlkAllocDma()) continue;

        WRITE_REGISTER_ULONG(&regs[0x038 / 4], VBLK_QSIZE);
        ULONGLONG descPa  = gBlk.DmaPhys + 0x0000ULL;
        ULONGLONG availPa = gBlk.DmaPhys + 0x0400ULL;
        ULONGLONG usedPa  = gBlk.DmaPhys + 0x1000ULL;
        WRITE_REGISTER_ULONG(&regs[0x080 / 4], (ULONG)(descPa & 0xFFFFFFFFULL));
        WRITE_REGISTER_ULONG(&regs[0x084 / 4], (ULONG)(descPa >> 32));
        WRITE_REGISTER_ULONG(&regs[0x090 / 4], (ULONG)(availPa & 0xFFFFFFFFULL));
        WRITE_REGISTER_ULONG(&regs[0x094 / 4], (ULONG)(availPa >> 32));
        WRITE_REGISTER_ULONG(&regs[0x0A0 / 4], (ULONG)(usedPa & 0xFFFFFFFFULL));
        WRITE_REGISTER_ULONG(&regs[0x0A4 / 4], (ULONG)(usedPa >> 32));
        WRITE_REGISTER_ULONG(&regs[0x044 / 4], 1);

        KeInitializeEvent(&gBlk.DoneEvent, SynchronizationEvent, FALSE);
        KeInitializeMutex(&gBlk.IoMutex, 0);
        KeInitializeDpc(&gBlk.Dpc, VirtioBlkDpc, NULL);
        gBlk.Irq = VBLK_MMIO_IRQ_BASE + slot;
        gBlk.Ready = TRUE;

        KeInitializeInterrupt(&gBlk.InterruptObj, VirtioBlkIsr, &gBlk, NULL,
                              gBlk.Irq, DEVICE_LEVEL, DEVICE_LEVEL, LevelSensitive, TRUE, 0, FALSE);
        KeConnectInterrupt(&gBlk.InterruptObj);

        WRITE_REGISTER_ULONG(&regs[0x070 / 4],
                             VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER |
                             VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK);
        DbgPrint("VIRTIO_BLK: MMIO slot %u online: %llu sectors (%lu MB), IRQ=%u\n",
                 slot, (unsigned long long)gBlk.CapacitySectors,
                 (ULONG)((gBlk.CapacitySectors * 512ULL) / (1024ULL * 1024ULL)), gBlk.Irq);
        return TRUE;
    }
    return FALSE;
}

BOOLEAN Arm64VirtioBlkInitialize(VOID) {
    if (gBlkInitTried) return gBlk.Ready;
    gBlkInitTried = TRUE;

    if (!VirtioBlkScanPciBus0()) {
        VirtioBlkScanMmio();
    }
    if (!gBlk.Ready) {
        DbgPrint("VIRTIO_BLK: no VirtIO block device found (falling back to RAM boot volume)\n");
    }
    return gBlk.Ready;
}

BOOLEAN Arm64VirtioBlkIsReady(VOID) {
    return gBlk.Ready;
}

BOOLEAN Arm64VirtioBlkIsReadOnly(VOID) {
    return gBlk.ReadOnly;
}

ULONGLONG Arm64VirtioBlkGetSectorCount(VOID) {
    return gBlk.Ready ? gBlk.CapacitySectors : 0ULL;
}

/* Execute a single synchronous VirtIO-blk request (Count <= VBLK_BOUNCE_SECTORS; Count==0 for FLUSH). */
static NTSTATUS VirtioBlkDoRequest(IN ULONG Type, IN ULONGLONG Lba, IN ULONG Count, IN OUT PVOID Buf) {
    if (!gBlk.Ready) return STATUS_DEVICE_NOT_READY;
    if (Type == VIRTIO_BLK_T_OUT && gBlk.ReadOnly) return STATUS_MEDIA_WRITE_PROTECTED;
    if (Type != VIRTIO_BLK_T_FLUSH) {
        if (Count == 0 || Count > VBLK_BOUNCE_SECTORS) return STATUS_INVALID_PARAMETER;
        if (Lba >= gBlk.CapacitySectors || Lba + Count > gBlk.CapacitySectors) return STATUS_INVALID_PARAMETER;
    }

    BOOLEAN locked = FALSE;
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
        KeWaitForSingleObject(&gBlk.IoMutex, Executive, KernelMode, FALSE, NULL);
        locked = TRUE;
    }

    gBlk.ReqHdr->Type     = Type;
    gBlk.ReqHdr->Reserved = 0;
    gBlk.ReqHdr->Sector   = (Type == VIRTIO_BLK_T_FLUSH) ? 0ULL : Lba;
    *(gBlk.ReqStatus)     = 0xFFU;

    if (Type == VIRTIO_BLK_T_OUT && Count > 0) {
        RtlMoveMemory(gBlk.BounceVirt, Buf, Count * VBLK_SECTOR_SIZE);
    }

    /* Build VirtIO-blk descriptor chain:
     *   FLUSH:      desc 0 (hdr) -> desc 1 (status)
     *   READ/WRITE: desc 0 (hdr) -> desc 1 (bounce) -> desc 2 (status) */
    gBlk.Desc[0].Addr  = gBlk.DmaPhys + 0x0800ULL;
    gBlk.Desc[0].Len   = sizeof(VIRTIO_BLK_REQ_HDR);
    gBlk.Desc[0].Flags = VRING_DESC_F_NEXT;
    gBlk.Desc[0].Next  = 1;

    if (Type == VIRTIO_BLK_T_FLUSH) {
        gBlk.Desc[1].Addr  = gBlk.DmaPhys + 0x0900ULL;
        gBlk.Desc[1].Len   = 1;
        gBlk.Desc[1].Flags = VRING_DESC_F_WRITE;
        gBlk.Desc[1].Next  = 0;
    } else {
        gBlk.Desc[1].Addr  = gBlk.BouncePhys;
        gBlk.Desc[1].Len   = Count * VBLK_SECTOR_SIZE;
        gBlk.Desc[1].Flags = VRING_DESC_F_NEXT | ((Type == VIRTIO_BLK_T_IN) ? VRING_DESC_F_WRITE : 0U);
        gBlk.Desc[1].Next  = 2;

        gBlk.Desc[2].Addr  = gBlk.DmaPhys + 0x0900ULL;
        gBlk.Desc[2].Len   = 1;
        gBlk.Desc[2].Flags = VRING_DESC_F_WRITE;
        gBlk.Desc[2].Next  = 0;
    }

    KeResetEvent(&gBlk.DoneEvent);
    USHORT availIdx = gBlk.Avail->Idx;
    gBlk.Avail->Ring[availIdx % VBLK_QSIZE] = 0;
    __asm__ volatile("dsb sy" ::: "memory");
    gBlk.Avail->Idx = (USHORT)(availIdx + 1);
    VirtioBlkNotify();

    /* Fast spin poll first (HVF completes in microseconds & also works at elevated IRQL/shutdown) */
    BOOLEAN done = FALSE;
    for (ULONG spin = 0; spin < 50000UL; spin++) {
        __asm__ volatile("dsb sy" ::: "memory");
        if (gBlk.Used->Idx != gBlk.LastUsedIdx) {
            done = TRUE;
            break;
        }
    }

    /* Fall back to IRQ-driven wait if device is still busy at PASSIVE_LEVEL */
    if (!done && KeGetCurrentIrql() == PASSIVE_LEVEL) {
        for (ULONG retry = 0; retry < 100UL; retry++) {
            LARGE_INTEGER tmo;
            tmo.QuadPart = -500000LL; /* 50 ms */
            KeWaitForSingleObject(&gBlk.DoneEvent, Executive, KernelMode, FALSE, &tmo);
            __asm__ volatile("dsb sy" ::: "memory");
            if (gBlk.Used->Idx != gBlk.LastUsedIdx) {
                done = TRUE;
                break;
            }
        }
    } else if (!done) {
        /* Elevated IRQL / shutdown fallback: extended poll */
        for (ULONG spin = 0; spin < 5000000UL; spin++) {
            __asm__ volatile("dsb sy" ::: "memory");
            if (gBlk.Used->Idx != gBlk.LastUsedIdx) {
                done = TRUE;
                break;
            }
        }
    }

    NTSTATUS st = STATUS_IO_TIMEOUT;
    if (done) {
        gBlk.LastUsedIdx = gBlk.Used->Idx;
        __asm__ volatile("dsb sy" ::: "memory");
        UCHAR bstat = *(gBlk.ReqStatus);
        if (bstat == VIRTIO_BLK_S_OK) {
            if (Type == VIRTIO_BLK_T_IN && Count > 0) {
                RtlMoveMemory(Buf, gBlk.BounceVirt, Count * VBLK_SECTOR_SIZE);
            }
            st = STATUS_SUCCESS;
        } else {
            st = STATUS_IO_DEVICE_ERROR;
        }
    }

    if (locked) {
        KeReleaseMutex(&gBlk.IoMutex, FALSE);
    }
    return st;
}

NTSTATUS Arm64VirtioBlkReadSectors(IN ULONGLONG Lba, IN ULONG Count, OUT PVOID Buffer) {
    if (!Buffer) return STATUS_INVALID_PARAMETER;
    if (Count == 0) return STATUS_SUCCESS;
    PUCHAR p = (PUCHAR)Buffer;
    ULONG rem = Count;
    ULONGLONG cur = Lba;
    while (rem > 0) {
        ULONG chunk = (rem > VBLK_BOUNCE_SECTORS) ? VBLK_BOUNCE_SECTORS : rem;
        NTSTATUS st = VirtioBlkDoRequest(VIRTIO_BLK_T_IN, cur, chunk, p);
        if (!NT_SUCCESS(st)) return st;
        cur += chunk;
        p += chunk * VBLK_SECTOR_SIZE;
        rem -= chunk;
    }
    return STATUS_SUCCESS;
}

NTSTATUS Arm64VirtioBlkWriteSectors(IN ULONGLONG Lba, IN ULONG Count, IN const VOID *Buffer) {
    if (!Buffer) return STATUS_INVALID_PARAMETER;
    if (Count == 0) return STATUS_SUCCESS;
    const UCHAR *p = (const UCHAR *)Buffer;
    ULONG rem = Count;
    ULONGLONG cur = Lba;
    while (rem > 0) {
        ULONG chunk = (rem > VBLK_BOUNCE_SECTORS) ? VBLK_BOUNCE_SECTORS : rem;
        NTSTATUS st = VirtioBlkDoRequest(VIRTIO_BLK_T_OUT, cur, chunk, (PVOID)p);
        if (!NT_SUCCESS(st)) return st;
        cur += chunk;
        p += chunk * VBLK_SECTOR_SIZE;
        rem -= chunk;
    }
    return STATUS_SUCCESS;
}

NTSTATUS Arm64VirtioBlkFlush(VOID) {
    if (!gBlk.Ready) return STATUS_SUCCESS;
    if (!gBlk.HasFlush) return STATUS_SUCCESS;
    return VirtioBlkDoRequest(VIRTIO_BLK_T_FLUSH, 0ULL, 0, NULL);
}
