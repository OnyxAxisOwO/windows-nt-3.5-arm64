/*++
 * ARM64 VirtIO-Net NIC Driver (virtio-net-pci 1AF4:1000/1041 + MMIO DeviceID=1)
 * Windows NT 3.5 (Build 782) ARM64 Port
 *
 * Uses VirtIO 1.0 modern mode with:
 *   - RX queue 0 (128 descriptors, 2048B DMA buffers)
 *   - TX queue 1 (128 descriptors, 2048B DMA buffers)
 *   - Fixed 12-byte virtio_net_hdr_v1 (no offload / MRG_RXBUF complexity)
 *   - Shared GIC SPI ISR -> KDPC -> wakes Arm64NetWorkerThread
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ntos.h"
#include "virtio_bus.h"
#include "virtio_net.h"

#define VIRTIO_NET_F_MAC        (1UL << 5)
#define VIRTIO_NET_F_STATUS     (1UL << 16)
#define VIRTIO_NET_S_LINK_UP    1U

#define VNET_QSIZE              128U
#define VNET_HDR_SIZE           12UL
#define VNET_BUF_STRIDE         2048UL
#define VNET_MAX_FRAME_LEN      (VNET_BUF_STRIDE - VNET_HDR_SIZE)

/* Per-queue contiguous DMA layout:
 *   0x0000: Desc[128]   = 2048 B
 *   0x0800: Avail       = 262 B
 *   0x1000: Used        = 1030 B
 *   0x2000: Buffers[128 * 2048] = 262144 B (256 KB)
 *   Total = 264 KB + 8 KB = 272 KB = 68 pages per queue */
#define VNET_RING_BUF_OFF       0x2000UL
#define VNET_QUEUE_DMA_BYTES    (VNET_RING_BUF_OFF + VNET_QSIZE * VNET_BUF_STRIDE)

#pragma pack(push, 1)
typedef struct _VNET_AVAIL {
    USHORT Flags;
    USHORT Idx;
    USHORT Ring[VNET_QSIZE];
    USHORT UsedEvent;
} VNET_AVAIL;

typedef struct _VNET_USED {
    USHORT                 Flags;
    USHORT                 Idx;
    VIRTIO_VRING_USED_ELEM Ring[VNET_QSIZE];
    USHORT                 AvailEvent;
} VNET_USED;

typedef struct _VIRTIO_NET_HDR_V1 {
    UCHAR  Flags;
    UCHAR  GsoType;
    USHORT HdrLen;
    USHORT GsoSize;
    USHORT CsumStart;
    USHORT CsumOffset;
    USHORT NumBuffers;
} VIRTIO_NET_HDR_V1;
#pragma pack(pop)

typedef struct _VNET_QUEUE {
    PUCHAR                      DmaVirt;
    ULONGLONG                   DmaPhys;
    volatile VIRTIO_VRING_DESC *Desc;
    volatile VNET_AVAIL        *Avail;
    volatile VNET_USED         *Used;
    PUCHAR                      BufBaseVirt;
    ULONGLONG                   BufBasePhys;
    USHORT                      NotifyOff;
    USHORT                      LastUsedIdx;
    USHORT                      TxFreeHead;
    USHORT                      TxInFlight;
    UCHAR                       TxSlotBusy[VNET_QSIZE];
} VNET_QUEUE;

typedef struct _VIRTIO_NET_DEV {
    BOOLEAN               Ready;
    BOOLEAN               HasStatus;
    VIRTIO_TRANSPORT      Trans;
    UCHAR                 Mac[6];

    VNET_QUEUE            RxQ;
    VNET_QUEUE            TxQ;

    KINTERRUPT            InterruptObj;
    KDPC                  Dpc;
    PARM64_VNET_NOTIFY_CB NotifyCb;

    ULONG                 RxPackets;
    ULONG                 TxPackets;
    ULONG                 IrqCount;
} VIRTIO_NET_DEV;

static VIRTIO_NET_DEV gVnet;

static VOID VirtioNetDpc(
    IN PKDPC Dpc,
    IN PVOID DeferredContext,
    IN PVOID SystemArgument1,
    IN PVOID SystemArgument2
    )
{
    (VOID)Dpc; (VOID)DeferredContext; (VOID)SystemArgument1; (VOID)SystemArgument2;
    if (gVnet.NotifyCb) {
        gVnet.NotifyCb();
    }
}

static BOOLEAN VirtioNetIsr(IN PKINTERRUPT Interrupt, IN PVOID ServiceContext) {
    (VOID)Interrupt; (VOID)ServiceContext;
    if (!gVnet.Ready) return FALSE;
    ULONG isr = VirtioReadAndAckIsr(&gVnet.Trans);
    if (isr == 0) return FALSE;
    gVnet.IrqCount++;
    KeInsertQueueDpc(&gVnet.Dpc, NULL, NULL);
    return TRUE;
}

static BOOLEAN VirtioNetAllocQueue(IN OUT VNET_QUEUE *Q) {
    PHYSICAL_ADDRESS hi;
    hi.QuadPart = 0xFFFFFFFFLL;
    PUCHAR mem = (PUCHAR)MmAllocateContiguousMemory(VNET_QUEUE_DMA_BYTES, hi);
    if (!mem) return FALSE;
    RtlZeroMemory(mem, VNET_QUEUE_DMA_BYTES);

    Q->DmaVirt     = mem;
    Q->DmaPhys     = (ULONGLONG)MmGetPhysicalAddress(mem).QuadPart;
    Q->Desc        = (volatile VIRTIO_VRING_DESC *)(mem + 0x0000);
    Q->Avail       = (volatile VNET_AVAIL *)(mem + 0x0800);
    Q->Used        = (volatile VNET_USED *)(mem + 0x1000);
    Q->BufBaseVirt = mem + VNET_RING_BUF_OFF;
    Q->BufBasePhys = Q->DmaPhys + VNET_RING_BUF_OFF;
    Q->LastUsedIdx = 0;
    Q->TxFreeHead  = 0;
    Q->TxInFlight  = 0;
    RtlZeroMemory(Q->TxSlotBusy, sizeof(Q->TxSlotBusy));
    return TRUE;
}

BOOLEAN Arm64VirtioNetInitialize(IN PARM64_VNET_NOTIFY_CB NotifyCallback OPTIONAL) {
    if (gVnet.Ready) return TRUE;
    RtlZeroMemory(&gVnet, sizeof(gVnet));
    gVnet.NotifyCb = NotifyCallback;

    if (!VirtioBusFindPci(VIRTIO_DEV_NET_TRANS, VIRTIO_DEV_NET_MODERN, 0, TRUE, &gVnet.Trans)) {
        if (!VirtioBusFindMmio(VIRTIO_MMIO_ID_NET, 0, &gVnet.Trans)) {
            DbgPrint("VIRTIO_NET: no VirtIO network device found\n");
            return FALSE;
        }
    }

    ULONG acc0 = 0, acc1 = 0;
    if (!VirtioNegotiateFeatures(&gVnet.Trans, VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS, 0, &acc0, &acc1)) {
        DbgPrint("VIRTIO_NET: feature negotiation failed\n");
        return FALSE;
    }

    gVnet.HasStatus = (BOOLEAN)((acc0 & VIRTIO_NET_F_STATUS) != 0);
    if ((acc0 & VIRTIO_NET_F_MAC) && gVnet.Trans.DeviceCfg) {
        for (ULONG i = 0; i < 6; i++) {
            gVnet.Mac[i] = READ_REGISTER_UCHAR(&gVnet.Trans.DeviceCfg[i]);
        }
    } else {
        gVnet.Mac[0] = 0x52; gVnet.Mac[1] = 0x54; gVnet.Mac[2] = 0x00;
        gVnet.Mac[3] = 0x12; gVnet.Mac[4] = 0x35; gVnet.Mac[5] = 0x64;
    }

    if (!VirtioNetAllocQueue(&gVnet.RxQ) || !VirtioNetAllocQueue(&gVnet.TxQ)) {
        DbgPrint("VIRTIO_NET: failed to allocate DMA queues\n");
        return FALSE;
    }

    /* Pre-populate all 128 RX descriptors */
    for (USHORT i = 0; i < VNET_QSIZE; i++) {
        gVnet.RxQ.Desc[i].Addr  = gVnet.RxQ.BufBasePhys + (ULONGLONG)i * VNET_BUF_STRIDE;
        gVnet.RxQ.Desc[i].Len   = VNET_BUF_STRIDE;
        gVnet.RxQ.Desc[i].Flags = VIRTIO_DESC_F_WRITE;
        gVnet.RxQ.Desc[i].Next  = 0;
        gVnet.RxQ.Avail->Ring[i] = i;
    }
    gVnet.RxQ.Avail->Flags = 0;
    gVnet.RxQ.Avail->Idx   = VNET_QSIZE;

    gVnet.TxQ.Avail->Flags = 0;
    gVnet.TxQ.Avail->Idx   = 0;
    __asm__ volatile("dsb sy" ::: "memory");

    if (!VirtioSetupQueue(&gVnet.Trans, 0, VNET_QSIZE,
                          gVnet.RxQ.DmaPhys + 0x0000ULL,
                          gVnet.RxQ.DmaPhys + 0x0800ULL,
                          gVnet.RxQ.DmaPhys + 0x1000ULL,
                          &gVnet.RxQ.NotifyOff)) {
        DbgPrint("VIRTIO_NET: failed to setup RX queue 0\n");
        return FALSE;
    }

    if (!VirtioSetupQueue(&gVnet.Trans, 1, VNET_QSIZE,
                          gVnet.TxQ.DmaPhys + 0x0000ULL,
                          gVnet.TxQ.DmaPhys + 0x0800ULL,
                          gVnet.TxQ.DmaPhys + 0x1000ULL,
                          &gVnet.TxQ.NotifyOff)) {
        DbgPrint("VIRTIO_NET: failed to setup TX queue 1\n");
        return FALSE;
    }

    KeInitializeDpc(&gVnet.Dpc, VirtioNetDpc, &gVnet);
    gVnet.Ready = TRUE;

    /* Unmask PCI INTx now that queues are configured and ISR is ready */
    (VOID)VirtioReadAndAckIsr(&gVnet.Trans);
    VirtioSetIntxEnabled(&gVnet.Trans, TRUE);

    KeInitializeInterrupt(
        &gVnet.InterruptObj,
        VirtioNetIsr,
        &gVnet,
        NULL,
        gVnet.Trans.Irq,
        DEVICE_LEVEL,
        DEVICE_LEVEL,
        LevelSensitive,
        TRUE,
        0,
        FALSE
    );
    KeConnectInterrupt(&gVnet.InterruptObj);

    VirtioSetStatus(&gVnet.Trans,
                    VIRTIO_STAT_ACKNOWLEDGE | VIRTIO_STAT_DRIVER |
                    VIRTIO_STAT_FEATURES_OK | VIRTIO_STAT_DRIVER_OK);

    /* Kick RX queue so device begins filling receive buffers */
    VirtioNotifyQueue(&gVnet.Trans, 0, gVnet.RxQ.NotifyOff);

    DbgPrint("VIRTIO_NET: %s %02u online MAC=%02x:%02x:%02x:%02x:%02x:%02x IRQ=%u link=%u\n",
             gVnet.Trans.IsMmio ? "MMIO slot" : "PCI 00:",
             gVnet.Trans.SlotOrDev,
             gVnet.Mac[0], gVnet.Mac[1], gVnet.Mac[2],
             gVnet.Mac[3], gVnet.Mac[4], gVnet.Mac[5],
             gVnet.Trans.Irq, Arm64VirtioNetIsLinkUp() ? 1U : 0U);
    return TRUE;
}

BOOLEAN Arm64VirtioNetIsReady(VOID) {
    return gVnet.Ready;
}

BOOLEAN Arm64VirtioNetIsLinkUp(VOID) {
    if (!gVnet.Ready) return FALSE;
    if (!gVnet.HasStatus || !gVnet.Trans.DeviceCfg) return TRUE;
    USHORT st = READ_REGISTER_USHORT((volatile USHORT *)&gVnet.Trans.DeviceCfg[6]);
    return (BOOLEAN)((st & VIRTIO_NET_S_LINK_UP) != 0);
}

VOID Arm64VirtioNetGetMac(OUT UCHAR Mac[6]) {
    if (!Mac) return;
    RtlMoveMemory(Mac, gVnet.Mac, 6);
}

BOOLEAN Arm64VirtioNetPollRx(OUT UCHAR *FrameBuf, IN ULONG MaxLen, OUT ULONG *OutLen) {
    if (!gVnet.Ready || !FrameBuf || !OutLen) return FALSE;
    *OutLen = 0;

    USHORT usedIdx = gVnet.RxQ.Used->Idx;
    if (gVnet.RxQ.LastUsedIdx == usedIdx) {
        return FALSE;
    }
    __asm__ volatile("dmb ishld" ::: "memory");

    USHORT slot = gVnet.RxQ.LastUsedIdx % VNET_QSIZE;
    ULONG descId = gVnet.RxQ.Used->Ring[slot].Id;
    ULONG totalLen = gVnet.RxQ.Used->Ring[slot].Len;
    gVnet.RxQ.LastUsedIdx++;

    BOOLEAN gotFrame = FALSE;
    if (descId < VNET_QSIZE) {
        if (totalLen > VNET_HDR_SIZE) {
            ULONG payloadLen = totalLen - VNET_HDR_SIZE;
            if (payloadLen <= MaxLen) {
                PUCHAR src = gVnet.RxQ.BufBaseVirt + (ULONG)descId * VNET_BUF_STRIDE + VNET_HDR_SIZE;
                RtlMoveMemory(FrameBuf, src, payloadLen);
                *OutLen = payloadLen;
                gVnet.RxPackets++;
                gotFrame = TRUE;
            }
        }

        /* Repost descriptor to RX available ring immediately */
        gVnet.RxQ.Desc[descId].Addr  = gVnet.RxQ.BufBasePhys + (ULONGLONG)descId * VNET_BUF_STRIDE;
        gVnet.RxQ.Desc[descId].Len   = VNET_BUF_STRIDE;
        gVnet.RxQ.Desc[descId].Flags = VIRTIO_DESC_F_WRITE;
        gVnet.RxQ.Desc[descId].Next  = 0;

        USHORT aidx = gVnet.RxQ.Avail->Idx;
        gVnet.RxQ.Avail->Ring[aidx % VNET_QSIZE] = (USHORT)descId;
        __asm__ volatile("dmb ishst" ::: "memory");
        gVnet.RxQ.Avail->Idx = (USHORT)(aidx + 1);
        VirtioNotifyQueue(&gVnet.Trans, 0, gVnet.RxQ.NotifyOff);
    }

    return gotFrame;
}

static VOID VirtioNetReclaimTx(VOID) {
    USHORT usedIdx = gVnet.TxQ.Used->Idx;
    if (gVnet.TxQ.LastUsedIdx == usedIdx) return;
    __asm__ volatile("dmb ishld" ::: "memory");

    while (gVnet.TxQ.LastUsedIdx != usedIdx) {
        USHORT slot = gVnet.TxQ.LastUsedIdx % VNET_QSIZE;
        ULONG descId = gVnet.TxQ.Used->Ring[slot].Id;
        if (descId < VNET_QSIZE && gVnet.TxQ.TxSlotBusy[descId]) {
            gVnet.TxQ.TxSlotBusy[descId] = 0;
            if (gVnet.TxQ.TxInFlight > 0) gVnet.TxQ.TxInFlight--;
        }
        gVnet.TxQ.LastUsedIdx++;
    }
}

BOOLEAN Arm64VirtioNetSendFrame(IN const UCHAR *FrameBuf, IN ULONG Len) {
    if (!gVnet.Ready || !FrameBuf || Len == 0 || Len > VNET_MAX_FRAME_LEN) return FALSE;

    VirtioNetReclaimTx();
    if (gVnet.TxQ.TxInFlight >= VNET_QSIZE) {
        /* Spin briefly for host to complete an in-flight TX slot */
        for (ULONG spin = 0; spin < 50000UL && gVnet.TxQ.TxInFlight >= VNET_QSIZE; spin++) {
            VirtioNetReclaimTx();
        }
        if (gVnet.TxQ.TxInFlight >= VNET_QSIZE) {
            return FALSE;
        }
    }

    USHORT descId = VNET_QSIZE;
    for (USHORT i = 0; i < VNET_QSIZE; i++) {
        USHORT cand = (USHORT)((gVnet.TxQ.TxFreeHead + i) % VNET_QSIZE);
        if (!gVnet.TxQ.TxSlotBusy[cand]) {
            descId = cand;
            gVnet.TxQ.TxFreeHead = (USHORT)((cand + 1) % VNET_QSIZE);
            break;
        }
    }
    if (descId >= VNET_QSIZE) return FALSE;

    PUCHAR dst = gVnet.TxQ.BufBaseVirt + (ULONG)descId * VNET_BUF_STRIDE;
    RtlZeroMemory(dst, VNET_HDR_SIZE);
    RtlMoveMemory(dst + VNET_HDR_SIZE, FrameBuf, Len);

    gVnet.TxQ.Desc[descId].Addr  = gVnet.TxQ.BufBasePhys + (ULONGLONG)descId * VNET_BUF_STRIDE;
    gVnet.TxQ.Desc[descId].Len   = VNET_HDR_SIZE + Len;
    gVnet.TxQ.Desc[descId].Flags = 0;
    gVnet.TxQ.Desc[descId].Next  = 0;

    gVnet.TxQ.TxSlotBusy[descId] = 1;
    gVnet.TxQ.TxInFlight++;

    USHORT aidx = gVnet.TxQ.Avail->Idx;
    gVnet.TxQ.Avail->Ring[aidx % VNET_QSIZE] = descId;
    __asm__ volatile("dmb ishst" ::: "memory");
    gVnet.TxQ.Avail->Idx = (USHORT)(aidx + 1);
    VirtioNotifyQueue(&gVnet.Trans, 1, gVnet.TxQ.NotifyOff);
    gVnet.TxPackets++;
    return TRUE;
}

VOID Arm64VirtioNetGetStats(OUT ULONG *RxPkts, OUT ULONG *TxPkts, OUT ULONG *Irqs) {
    if (RxPkts) *RxPkts = gVnet.RxPackets;
    if (TxPkts) *TxPkts = gVnet.TxPackets;
    if (Irqs)   *Irqs   = gVnet.IrqCount;
}
