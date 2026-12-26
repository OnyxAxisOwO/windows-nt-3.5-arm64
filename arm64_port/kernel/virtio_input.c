/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 VirtIO-PCI / VirtIO-MMIO Input Driver for Windows NT 3.5 (Build 782)

Module Name:

    virtio_input.c

Abstract:

    Built-in NT 3.5 Input Driver discovering QEMU/UTM VirtIO keyboard and
    tablet/mouse devices (PCI 1AF4:1052 modern VirtIO 1.0 + VirtIO-MMIO fallback)
    and exposing authentic NT 3.5 input class devices for CSRSS/USER RIT:
      - \Device\KeyboardClass0 (FILE_DEVICE_KEYBOARD, KEYBOARD_INPUT_DATA)
      - \Device\PointerClass0  (FILE_DEVICE_MOUSE,    MOUSE_INPUT_DATA)

    Supports asynchronous NtReadFile IRPs (STATUS_PENDING + cancel routine +
    GIC SPI interrupt -> KDPC completion) and all NTDDKBD.H / NTDDMOU.H IOCTLs
    called by NT-782 PRIVATE/WINDOWS/USER/SERVER/NTINPUT.C.

--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ntos.h"
#include "zwapi.h"
#include "ntddkbd.h"
#include "ntddmou.h"
#include "virtio_input.h"

/* ============================================================================
 * Linux Evdev Keycode -> PS/2 Scan Code Set 1 Translation Table
 * Encoded as: low byte = MakeCode, bit 8 (0x100) = KEY_E0 prefix
 * ============================================================================ */
#define SC_E0 0x0100U

static const USHORT gEvdevToSet1[256] = {
    /*   0..  7 */ 0,      0x01,   0x02,   0x03,   0x04,   0x05,   0x06,   0x07,
    /*   8.. 15 */ 0x08,   0x09,   0x0A,   0x0B,   0x0C,   0x0D,   0x0E,   0x0F,
    /*  16.. 23 */ 0x10,   0x11,   0x12,   0x13,   0x14,   0x15,   0x16,   0x17,
    /*  24.. 31 */ 0x18,   0x19,   0x1A,   0x1B,   0x1C,   0x1D,   0x1E,   0x1F,
    /*  32.. 39 */ 0x20,   0x21,   0x22,   0x23,   0x24,   0x25,   0x26,   0x27,
    /*  40.. 47 */ 0x28,   0x29,   0x2A,   0x2B,   0x2C,   0x2D,   0x2E,   0x2F,
    /*  48.. 55 */ 0x30,   0x31,   0x32,   0x33,   0x34,   0x35,   0x36,   0x37,
    /*  56.. 63 */ 0x38,   0x39,   0x3A,   0x3B,   0x3C,   0x3D,   0x3E,   0x3F,
    /*  64.. 71 */ 0x40,   0x41,   0x42,   0x43,   0x44,   0x45,   0x46,   0x47,
    /*  72.. 79 */ 0x48,   0x49,   0x4A,   0x4B,   0x4C,   0x4D,   0x4E,   0x4F,
    /*  80.. 87 */ 0x50,   0x51,   0x52,   0x53,   0x54,   0,      0x56,   0x57,
    /*  88.. 95 */ 0x58,   0,      0,      0,      0,      0,      0,      0,
    /*  96..103 */ SC_E0|0x1C, SC_E0|0x1D, SC_E0|0x35, SC_E0|0x37, SC_E0|0x38, 0, SC_E0|0x47, SC_E0|0x48,
    /* 104..111 */ SC_E0|0x49, SC_E0|0x4B, SC_E0|0x4D, SC_E0|0x4F, SC_E0|0x50, SC_E0|0x51, SC_E0|0x52, SC_E0|0x53,
    /* 112..119 */ 0,      0,      0,      0,      0,      0,      0,      0x45,
    /* 120..127 */ 0,      0,      0,      0,      0,      SC_E0|0x5B, SC_E0|0x5C, SC_E0|0x5D,
};

/* ============================================================================
 * Input Class Queues (\Device\KeyboardClass0 & \Device\PointerClass0)
 * ============================================================================ */
#define INPUT_RING_CAP 256

typedef struct _KBD_CLASS_STATE {
    PDEVICE_OBJECT DeviceObject;
    KSPIN_LOCK     Lock;
    KEYBOARD_INPUT_DATA Ring[INPUT_RING_CAP];
    ULONG          Head;
    ULONG          Tail;
    ULONG          Count;
    LIST_ENTRY     PendingIrps;
    USHORT         LedFlags;
    KEYBOARD_TYPEMATIC_PARAMETERS Typematic;
} KBD_CLASS_STATE;

typedef struct _MOU_CLASS_STATE {
    PDEVICE_OBJECT DeviceObject;
    KSPIN_LOCK     Lock;
    MOUSE_INPUT_DATA Ring[INPUT_RING_CAP];
    ULONG          Head;
    ULONG          Tail;
    ULONG          Count;
    LIST_ENTRY     PendingIrps;
} MOU_CLASS_STATE;

static KBD_CLASS_STATE gKbdState;
static MOU_CLASS_STATE gMouState;

/* VirtIO Hardware Device Instance */
#define MAX_VIRTIO_INPUT_DEVS 4

typedef enum _VIRTIO_DEV_ROLE {
    RoleUnknown = 0,
    RoleKeyboard = 1,
    RolePointer = 2
} VIRTIO_DEV_ROLE;

typedef struct _VIRTIO_INPUT_HW {
    BOOLEAN         Active;
    BOOLEAN         IsMmio;
    VIRTIO_DEV_ROLE Role;
    BOOLEAN         HasAbs;
    ULONG           Irq;
    ULONG           IrqCount;

    /* PCI modern MMIO regions */
    volatile UCHAR *CommonCfg;
    volatile UCHAR *NotifyBase;
    ULONG           NotifyMul;
    USHORT          QueueNotifyOff;
    volatile UCHAR *IsrCfg;
    volatile UCHAR *DeviceCfg;

    /* VirtIO-MMIO base (fallback transport) */
    volatile ULONG *MmioBase;

    /* Split virtqueue 0 (eventq) in 2 contiguous 4KB pages */
    PUCHAR                        RingVirt;
    ULONGLONG                     RingPhys;
    volatile VRING_DESC          *Desc;
    volatile VRING_AVAIL         *Avail;
    volatile VRING_USED          *Used;
    volatile VIRTIO_INPUT_EVENT  *Events;
    USHORT                        LastUsedIdx;

    /* Tablet absolute range + coalesced packet state before EV_SYN */
    ULONG           AbsMinX, AbsMaxX;
    ULONG           AbsMinY, AbsMaxY;
    LONG            CurAbsX, CurAbsY;
    BOOLEAN         PendingAbsMove;
    LONG            AccumRelX, AccumRelY;
    BOOLEAN         PendingRelMove;
    LONG            AccumWheel, AccumHWheel;
    ULONG           CurButtons;
    ULONG           PendingButtonFlags;

    KINTERRUPT      InterruptObj;
    KDPC            Dpc;
    CHAR            Name[64];
} VIRTIO_INPUT_HW, *PVIRTIO_INPUT_HW;

static VIRTIO_INPUT_HW gVirtioDevs[MAX_VIRTIO_INPUT_DEVS];
static ULONG gVirtioDevCount = 0;

/* ============================================================================
 * Pending IRP Cancellation & Completion Helpers
 * ============================================================================ */

static VOID VirtioKbdCancelRead(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    KIRQL OldIrql;
    IoReleaseCancelSpinLock(Irp->CancelIrql);

    KeAcquireSpinLock(&gKbdState.Lock, &OldIrql);
    RemoveEntryList(&Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    InitializeListHead(&Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    KeReleaseSpinLock(&gKbdState.Lock, OldIrql);

    Irp->IoStatus.Status = STATUS_CANCELLED;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

static VOID VirtioMouCancelRead(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    KIRQL OldIrql;
    IoReleaseCancelSpinLock(Irp->CancelIrql);

    KeAcquireSpinLock(&gMouState.Lock, &OldIrql);
    RemoveEntryList(&Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    InitializeListHead(&Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    KeReleaseSpinLock(&gMouState.Lock, OldIrql);

    Irp->IoStatus.Status = STATUS_CANCELLED;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

static VOID KbdDrainPendingIrps(VOID) {
    PIRP done[16];
    ULONG doneCnt = 0;
    KIRQL OldIrql;

    KeAcquireSpinLock(&gKbdState.Lock, &OldIrql);
    while (gKbdState.Count > 0 && !IsListEmpty(&gKbdState.PendingIrps) && doneCnt < 16) {
        PLIST_ENTRY ent = RemoveHeadList(&gKbdState.PendingIrps);
        InitializeListHead(ent);
        PIRP irp = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
        if (__atomic_exchange_n(&irp->CancelRoutine, NULL, __ATOMIC_SEQ_CST) == NULL) {
            continue;
        }
        PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
        ULONG maxPkts = sp->Parameters.Read.Length / sizeof(KEYBOARD_INPUT_DATA);
        PKEYBOARD_INPUT_DATA dst = (PKEYBOARD_INPUT_DATA)irp->AssociatedIrp.SystemBuffer;
        ULONG n = 0;
        while (n < maxPkts && gKbdState.Count > 0) {
            dst[n++] = gKbdState.Ring[gKbdState.Tail];
            gKbdState.Tail = (gKbdState.Tail + 1) % INPUT_RING_CAP;
            gKbdState.Count--;
        }
        irp->IoStatus.Status = STATUS_SUCCESS;
        irp->IoStatus.Information = n * sizeof(KEYBOARD_INPUT_DATA);
        done[doneCnt++] = irp;
    }
    KeReleaseSpinLock(&gKbdState.Lock, OldIrql);

    for (ULONG i = 0; i < doneCnt; i++) {
        IoCompleteRequest(done[i], IO_KEYBOARD_INCREMENT);
    }
}

static VOID MouDrainPendingIrps(VOID) {
    PIRP done[16];
    ULONG doneCnt = 0;
    KIRQL OldIrql;

    KeAcquireSpinLock(&gMouState.Lock, &OldIrql);
    while (gMouState.Count > 0 && !IsListEmpty(&gMouState.PendingIrps) && doneCnt < 16) {
        PLIST_ENTRY ent = RemoveHeadList(&gMouState.PendingIrps);
        InitializeListHead(ent);
        PIRP irp = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
        if (__atomic_exchange_n(&irp->CancelRoutine, NULL, __ATOMIC_SEQ_CST) == NULL) {
            continue;
        }
        PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
        ULONG maxPkts = sp->Parameters.Read.Length / sizeof(MOUSE_INPUT_DATA);
        PMOUSE_INPUT_DATA dst = (PMOUSE_INPUT_DATA)irp->AssociatedIrp.SystemBuffer;
        ULONG n = 0;
        while (n < maxPkts && gMouState.Count > 0) {
            dst[n++] = gMouState.Ring[gMouState.Tail];
            gMouState.Tail = (gMouState.Tail + 1) % INPUT_RING_CAP;
            gMouState.Count--;
        }
        irp->IoStatus.Status = STATUS_SUCCESS;
        irp->IoStatus.Information = n * sizeof(MOUSE_INPUT_DATA);
        done[doneCnt++] = irp;
    }
    KeReleaseSpinLock(&gMouState.Lock, OldIrql);

    for (ULONG i = 0; i < doneCnt; i++) {
        IoCompleteRequest(done[i], IO_MOUSE_INCREMENT);
    }
}

static VOID KbdEnqueuePacket(IN const KEYBOARD_INPUT_DATA *Pkt) {
    KIRQL OldIrql;
    KeAcquireSpinLock(&gKbdState.Lock, &OldIrql);
    if (gKbdState.Count < INPUT_RING_CAP) {
        gKbdState.Ring[gKbdState.Head] = *Pkt;
        gKbdState.Head = (gKbdState.Head + 1) % INPUT_RING_CAP;
        gKbdState.Count++;
    }
    KeReleaseSpinLock(&gKbdState.Lock, OldIrql);
    KbdDrainPendingIrps();
}

static VOID MouEnqueuePacket(IN const MOUSE_INPUT_DATA *Pkt) {
    KIRQL OldIrql;
    KeAcquireSpinLock(&gMouState.Lock, &OldIrql);

    /* Coalesce consecutive move-only packets so 120Hz trackpad drag bursts
     * never overflow INPUT_RING_CAP or delay/drop a button transition. */
    if (Pkt->Buttons == 0 && gMouState.Count > 0) {
        ULONG prevIdx = (gMouState.Head + INPUT_RING_CAP - 1) % INPUT_RING_CAP;
        MOUSE_INPUT_DATA *prev = &gMouState.Ring[prevIdx];
        if (prev->Buttons == 0 && prev->Flags == Pkt->Flags) {
            if (Pkt->Flags & MOUSE_MOVE_ABSOLUTE) {
                prev->LastX = Pkt->LastX;
                prev->LastY = Pkt->LastY;
            } else {
                prev->LastX += Pkt->LastX;
                prev->LastY += Pkt->LastY;
            }
            prev->RawButtons = Pkt->RawButtons;
            KeReleaseSpinLock(&gMouState.Lock, OldIrql);
            MouDrainPendingIrps();
            return;
        }
    }

    if (gMouState.Count < INPUT_RING_CAP) {
        gMouState.Ring[gMouState.Head] = *Pkt;
        gMouState.Head = (gMouState.Head + 1) % INPUT_RING_CAP;
        gMouState.Count++;
    } else if (Pkt->Buttons != 0) {
        /* Never drop a button press/release (especially BTN_LEFT UP during drag):
         * overwrite the newest queued packet if it is move-only. */
        ULONG prevIdx = (gMouState.Head + INPUT_RING_CAP - 1) % INPUT_RING_CAP;
        if (gMouState.Ring[prevIdx].Buttons == 0) {
            gMouState.Ring[prevIdx] = *Pkt;
        }
    }

    KeReleaseSpinLock(&gMouState.Lock, OldIrql);
    MouDrainPendingIrps();
}

/* ============================================================================
 * VirtIO Event Translation -> NT KEYBOARD_INPUT_DATA / MOUSE_INPUT_DATA
 * ============================================================================ */

static LONG ScaleAbsToNt(IN LONG Val, IN ULONG MinV, IN ULONG MaxV) {
    if (MaxV <= MinV) return 0;
    if (Val < (LONG)MinV) Val = (LONG)MinV;
    if (Val > (LONG)MaxV) Val = (LONG)MaxV;
    ULONGLONG num = (ULONGLONG)(Val - (LONG)MinV) * 65535ULL;
    ULONGLONG den = (ULONGLONG)(MaxV - MinV);
    return (LONG)(num / den);
}

static VOID VirtioProcessEvent(IN PVIRTIO_INPUT_HW Dev, IN const VIRTIO_INPUT_EVENT *Ev) {
    if (Dev->Role == RoleKeyboard) {
        if (Ev->Type == EV_KEY && Ev->Code < 256) {
            USHORT sc = gEvdevToSet1[Ev->Code];
            if (sc == 0) return;
            KEYBOARD_INPUT_DATA k;
            RtlZeroMemory(&k, sizeof(k));
            k.UnitId   = 0;
            k.MakeCode = (USHORT)(sc & 0xFF);
            k.Flags    = (Ev->Value == 0) ? KEY_BREAK : KEY_MAKE;
            if (sc & SC_E0) k.Flags |= KEY_E0;
            KbdEnqueuePacket(&k);
        }
        return;
    }

    if (Dev->Role == RolePointer) {
        if (Ev->Type == EV_ABS) {
            if (Ev->Code == ABS_X) {
                Dev->CurAbsX = ScaleAbsToNt((LONG)Ev->Value, Dev->AbsMinX, Dev->AbsMaxX);
                Dev->PendingAbsMove = TRUE;
            } else if (Ev->Code == ABS_Y) {
                Dev->CurAbsY = ScaleAbsToNt((LONG)Ev->Value, Dev->AbsMinY, Dev->AbsMaxY);
                Dev->PendingAbsMove = TRUE;
            }
        } else if (Ev->Type == EV_REL) {
            if (Ev->Code == REL_X) {
                Dev->AccumRelX += (LONG)Ev->Value;
                Dev->PendingRelMove = TRUE;
            } else if (Ev->Code == REL_Y) {
                Dev->AccumRelY += (LONG)Ev->Value;
                Dev->PendingRelMove = TRUE;
            } else if (Ev->Code == REL_WHEEL) {
                Dev->AccumWheel += (LONG)Ev->Value;
            } else if (Ev->Code == REL_HWHEEL) {
                Dev->AccumHWheel += (LONG)Ev->Value;
            }
        } else if (Ev->Type == EV_KEY) {
            BOOLEAN down = (Ev->Value != 0);
            if (Ev->Code == BTN_LEFT) {
                Dev->PendingButtonFlags |= down ? MOUSE_LEFT_BUTTON_DOWN : MOUSE_LEFT_BUTTON_UP;
                if (down) Dev->CurButtons |= 1; else Dev->CurButtons &= ~1UL;
            } else if (Ev->Code == BTN_RIGHT) {
                Dev->PendingButtonFlags |= down ? MOUSE_RIGHT_BUTTON_DOWN : MOUSE_RIGHT_BUTTON_UP;
                if (down) Dev->CurButtons |= 2; else Dev->CurButtons &= ~2UL;
            } else if (Ev->Code == BTN_MIDDLE) {
                Dev->PendingButtonFlags |= down ? MOUSE_MIDDLE_BUTTON_DOWN : MOUSE_MIDDLE_BUTTON_UP;
                if (down) Dev->CurButtons |= 4; else Dev->CurButtons &= ~4UL;
            }
        } else if (Ev->Type == EV_SYN && Ev->Code == SYN_REPORT) {
            if (Dev->PendingAbsMove || Dev->PendingRelMove || Dev->PendingButtonFlags != 0) {
                MOUSE_INPUT_DATA m;
                RtlZeroMemory(&m, sizeof(m));
                m.UnitId     = 0;
                m.Buttons    = Dev->PendingButtonFlags;
                m.RawButtons = Dev->CurButtons;
                if (Dev->PendingAbsMove || (Dev->HasAbs && !Dev->PendingRelMove)) {
                    m.Flags = MOUSE_MOVE_ABSOLUTE;
                    m.LastX = Dev->CurAbsX;
                    m.LastY = Dev->CurAbsY;
                } else {
                    m.Flags = MOUSE_MOVE_RELATIVE;
                    m.LastX = Dev->AccumRelX;
                    m.LastY = Dev->AccumRelY;
                }
                Dev->PendingAbsMove = FALSE;
                Dev->PendingRelMove = FALSE;
                Dev->AccumRelX = 0;
                Dev->AccumRelY = 0;
                Dev->PendingButtonFlags = 0;
                MouEnqueuePacket(&m);
            }
            if (Dev->AccumWheel != 0) {
                LONG scaled = Dev->AccumWheel * WHEEL_DELTA_NT;
                if (scaled > 32767) scaled = 32767;
                if (scaled < -32768) scaled = -32768;
                MOUSE_INPUT_DATA mw;
                RtlZeroMemory(&mw, sizeof(mw));
                mw.UnitId     = 0;
                mw.Flags      = MOUSE_MOVE_RELATIVE;
                mw.Buttons    = MOUSE_WHEEL | (((ULONG)(USHORT)(SHORT)scaled) << 16);
                mw.RawButtons = Dev->CurButtons;
                Dev->AccumWheel = 0;
                MouEnqueuePacket(&mw);
            }
            if (Dev->AccumHWheel != 0) {
                LONG scaled = Dev->AccumHWheel * WHEEL_DELTA_NT;
                if (scaled > 32767) scaled = 32767;
                if (scaled < -32768) scaled = -32768;
                MOUSE_INPUT_DATA mhw;
                RtlZeroMemory(&mhw, sizeof(mhw));
                mhw.UnitId     = 0;
                mhw.Flags      = MOUSE_MOVE_RELATIVE;
                mhw.Buttons    = MOUSE_HWHEEL | (((ULONG)(USHORT)(SHORT)scaled) << 16);
                mhw.RawButtons = Dev->CurButtons;
                Dev->AccumHWheel = 0;
                MouEnqueuePacket(&mhw);
            }
        }
    }
}

/* ============================================================================
 * VirtIO Queue Notification, ISR, and DPC
 * ============================================================================ */

static VOID VirtioNotifyEventQ(IN PVIRTIO_INPUT_HW Dev) {
    __asm__ volatile("dsb sy" ::: "memory");
    if (Dev->IsMmio) {
        WRITE_REGISTER_ULONG(&Dev->MmioBase[0x050 / 4], 0);
    } else if (Dev->NotifyBase) {
        volatile USHORT *doorbell = (volatile USHORT *)(Dev->NotifyBase + (ULONG)Dev->QueueNotifyOff * Dev->NotifyMul);
        WRITE_REGISTER_USHORT(doorbell, 0);
    }
}

static VOID VirtioInputDpc(
    IN PKDPC Dpc,
    IN PVOID DeferredContext,
    IN PVOID SystemArgument1,
    IN PVOID SystemArgument2
    )
{
    (VOID)Dpc; (VOID)SystemArgument1; (VOID)SystemArgument2;
    PVIRTIO_INPUT_HW Dev = (PVIRTIO_INPUT_HW)DeferredContext;
    if (!Dev || !Dev->Active) return;

    /* Loop until Used->Idx stops advancing so concurrent HVF host-thread
     * writes during DPC draining can never leave events stranded. */
    for (;;) {
        BOOLEAN reposted = FALSE;
        USHORT usedIdx = Dev->Used->Idx;
        if (Dev->LastUsedIdx == usedIdx) {
            break;
        }
        /* Acquire barrier: order Used->Ring[] and Events[] reads after Used->Idx */
        __asm__ volatile("dmb ishld" ::: "memory");

        while (Dev->LastUsedIdx != usedIdx) {
            USHORT slot = Dev->LastUsedIdx % VIRTIO_INPUT_QSIZE;
            ULONG descId = Dev->Used->Ring[slot].Id;
            if (descId < VIRTIO_INPUT_QSIZE) {
                VIRTIO_INPUT_EVENT ev;
                ev.Type  = Dev->Events[descId].Type;
                ev.Code  = Dev->Events[descId].Code;
                ev.Value = Dev->Events[descId].Value;
                VirtioProcessEvent(Dev, &ev);

                /* Repost buffer descriptor to available ring */
                USHORT aidx = Dev->Avail->Idx;
                Dev->Avail->Ring[aidx % VIRTIO_INPUT_QSIZE] = (USHORT)descId;
                __asm__ volatile("dmb ishst" ::: "memory");
                Dev->Avail->Idx = (USHORT)(aidx + 1);
                reposted = TRUE;
            }
            Dev->LastUsedIdx++;
        }

        if (reposted) {
            VirtioNotifyEventQ(Dev);
        }
    }
}

static BOOLEAN VirtioInputIsr(IN PKINTERRUPT Interrupt, IN PVOID ServiceContext) {
    (VOID)Interrupt;
    PVIRTIO_INPUT_HW Dev = (PVIRTIO_INPUT_HW)ServiceContext;
    if (!Dev || !Dev->Active) return FALSE;

    if (Dev->IsMmio) {
        ULONG st = READ_REGISTER_ULONG(&Dev->MmioBase[0x060 / 4]);
        if (st == 0) return FALSE;
        WRITE_REGISTER_ULONG(&Dev->MmioBase[0x064 / 4], st);
        Dev->IrqCount++;
        KeInsertQueueDpc(&Dev->Dpc, NULL, NULL);
        return TRUE;
    } else if (Dev->IsrCfg) {
        UCHAR isr = READ_REGISTER_UCHAR(Dev->IsrCfg);
        if (isr == 0) return FALSE;
        Dev->IrqCount++;
        KeInsertQueueDpc(&Dev->Dpc, NULL, NULL);
        return TRUE;
    }
    return FALSE;
}

/* ============================================================================
 * VirtIO-Input Config Probing & Ring Allocation
 * ============================================================================ */

static UCHAR VirtioInputQueryCfg(IN volatile UCHAR *Cfg, IN UCHAR Select, IN UCHAR Subsel, OUT UCHAR *Buf, IN ULONG BufCap) {
    WRITE_REGISTER_UCHAR(&Cfg[0], Select);
    WRITE_REGISTER_UCHAR(&Cfg[1], Subsel);
    __asm__ volatile("dsb sy" ::: "memory");
    UCHAR sz = READ_REGISTER_UCHAR(&Cfg[2]);
    if (Buf && BufCap > 0) {
        ULONG n = sz < BufCap ? sz : BufCap;
        for (ULONG i = 0; i < n; i++) {
            Buf[i] = READ_REGISTER_UCHAR(&Cfg[8 + i]);
        }
    }
    return sz;
}

static BOOLEAN VirtioSetupEventRing(IN PVIRTIO_INPUT_HW Dev) {
    PHYSICAL_ADDRESS hi;
    hi.QuadPart = 0xFFFFFFFFLL;
    PUCHAR mem = (PUCHAR)MmAllocateContiguousMemory(2 * PAGE_SIZE, hi);
    if (!mem) return FALSE;
    RtlZeroMemory(mem, 2 * PAGE_SIZE);

    Dev->RingVirt = mem;
    Dev->RingPhys = (ULONGLONG)MmGetPhysicalAddress(mem).QuadPart;
    Dev->Desc     = (volatile VRING_DESC *)(mem + 0x0000);
    Dev->Avail    = (volatile VRING_AVAIL *)(mem + 0x0400);
    Dev->Used     = (volatile VRING_USED *)(mem + 0x1000);
    Dev->Events   = (volatile VIRTIO_INPUT_EVENT *)(mem + 0x1800);
    Dev->LastUsedIdx = 0;

    for (USHORT i = 0; i < VIRTIO_INPUT_QSIZE; i++) {
        Dev->Desc[i].Addr  = Dev->RingPhys + 0x1800ULL + (ULONGLONG)i * sizeof(VIRTIO_INPUT_EVENT);
        Dev->Desc[i].Len   = sizeof(VIRTIO_INPUT_EVENT);
        Dev->Desc[i].Flags = VRING_DESC_F_WRITE;
        Dev->Desc[i].Next  = 0;
        Dev->Avail->Ring[i] = i;
    }
    Dev->Avail->Flags = 0;
    Dev->Avail->Idx   = VIRTIO_INPUT_QSIZE;
    __asm__ volatile("dsb sy" ::: "memory");
    return TRUE;
}

static VOID VirtioIdentifyRole(IN PVIRTIO_INPUT_HW Dev, IN volatile UCHAR *DevCfg) {
    UCHAR tmp[128];
    RtlZeroMemory(tmp, sizeof(tmp));
    UCHAR nameLen = VirtioInputQueryCfg(DevCfg, VIRTIO_INPUT_CFG_ID_NAME, 0, tmp, sizeof(Dev->Name) - 1);
    if (nameLen >= sizeof(Dev->Name)) nameLen = sizeof(Dev->Name) - 1;
    RtlMoveMemory(Dev->Name, tmp, nameLen);
    Dev->Name[nameLen] = '\0';

    UCHAR absSz = VirtioInputQueryCfg(DevCfg, VIRTIO_INPUT_CFG_EV_BITS, EV_ABS, tmp, sizeof(tmp));
    UCHAR relSz = VirtioInputQueryCfg(DevCfg, VIRTIO_INPUT_CFG_EV_BITS, EV_REL, tmp, sizeof(tmp));
    UCHAR keySz = VirtioInputQueryCfg(DevCfg, VIRTIO_INPUT_CFG_EV_BITS, EV_KEY, tmp, sizeof(tmp));

    if (absSz > 0) {
        Dev->Role = RolePointer;
        Dev->HasAbs = TRUE;
        VIRTIO_INPUT_ABSINFO ai;
        RtlZeroMemory(&ai, sizeof(ai));
        if (VirtioInputQueryCfg(DevCfg, VIRTIO_INPUT_CFG_ABS_INFO, ABS_X, (UCHAR *)&ai, sizeof(ai)) >= 8) {
            Dev->AbsMinX = ai.Min;
            Dev->AbsMaxX = ai.Max;
        } else {
            Dev->AbsMinX = 0;
            Dev->AbsMaxX = 32767;
        }
        RtlZeroMemory(&ai, sizeof(ai));
        if (VirtioInputQueryCfg(DevCfg, VIRTIO_INPUT_CFG_ABS_INFO, ABS_Y, (UCHAR *)&ai, sizeof(ai)) >= 8) {
            Dev->AbsMinY = ai.Min;
            Dev->AbsMaxY = ai.Max;
        } else {
            Dev->AbsMinY = 0;
            Dev->AbsMaxY = 32767;
        }
    } else if (relSz > 0) {
        Dev->Role = RolePointer;
        Dev->HasAbs = FALSE;
    } else if (keySz > 0) {
        Dev->Role = RoleKeyboard;
    } else {
        Dev->Role = RoleUnknown;
    }
}

/* ============================================================================
 * VirtIO-PCI Modern 1.0 Enumeration (QEMU ARM64 'virt' PCIe ECAM)
 * ============================================================================ */

static UCHAR pci_read8(volatile UCHAR *cfg, ULONG off) { return READ_REGISTER_UCHAR(&cfg[off]); }
static USHORT pci_read16(volatile UCHAR *cfg, ULONG off) { return READ_REGISTER_USHORT((volatile USHORT *)&cfg[off]); }
static ULONG pci_read32(volatile UCHAR *cfg, ULONG off) { return READ_REGISTER_ULONG((volatile ULONG *)&cfg[off]); }
static VOID pci_write16(volatile UCHAR *cfg, ULONG off, USHORT v) { WRITE_REGISTER_USHORT((volatile USHORT *)&cfg[off], v); }

static ULONGLONG pci_read_bar_pa(volatile UCHAR *cfg, UCHAR barIdx) {
    if (barIdx >= 6) return 0;
    ULONG lo = pci_read32(cfg, 0x10 + barIdx * 4);
    if (lo & 1UL) return 0; /* I/O space bar not used */
    if ((lo & 0x6UL) == 0x4UL && barIdx < 5) {
        ULONG hi = pci_read32(cfg, 0x10 + (barIdx + 1) * 4);
        return ((ULONGLONG)hi << 32) | (ULONGLONG)(lo & ~0xFULL);
    }
    return (ULONGLONG)(lo & ~0xFULL);
}

static VOID VirtioInitPciDevice(volatile UCHAR *cfg, ULONG devNum) {
    if (gVirtioDevCount >= MAX_VIRTIO_INPUT_DEVS) return;

    USHORT status = pci_read16(cfg, 0x06);
    if (!(status & 0x0010U)) return; /* No capabilities list */

    /* Enable Memory Space + Bus Master, ensure INTx is unmasked */
    USHORT cmd = pci_read16(cfg, 0x04);
    cmd |= 0x0006U;
    cmd &= ~(1U << 10);
    pci_write16(cfg, 0x04, cmd);

    UCHAR capPtr = pci_read8(cfg, 0x34) & ~3U;
    ULONGLONG commonPa = 0, notifyPa = 0, isrPa = 0, devPa = 0;
    ULONG commonLen = 0, notifyLen = 0, isrLen = 0, devLen = 0;
    ULONG notifyMul = 0;

    ULONG guard = 0;
    while (capPtr != 0 && guard++ < 64) {
        UCHAR capId = pci_read8(cfg, capPtr);
        UCHAR nextPtr = pci_read8(cfg, capPtr + 1) & ~3U;
        if (capId == PCI_CAP_ID_VNDR) {
            UCHAR cfgType = pci_read8(cfg, capPtr + 3);
            UCHAR barIdx  = pci_read8(cfg, capPtr + 4);
            ULONG barOff  = pci_read32(cfg, capPtr + 8);
            ULONG barLen  = pci_read32(cfg, capPtr + 12);
            ULONGLONG barPa = pci_read_bar_pa(cfg, barIdx);
            if (barPa != 0) {
                if (cfgType == VIRTIO_PCI_CAP_COMMON_CFG) {
                    commonPa = barPa + barOff; commonLen = barLen;
                } else if (cfgType == VIRTIO_PCI_CAP_NOTIFY_CFG) {
                    notifyPa = barPa + barOff; notifyLen = barLen;
                    notifyMul = pci_read32(cfg, capPtr + 16);
                } else if (cfgType == VIRTIO_PCI_CAP_ISR_CFG) {
                    isrPa = barPa + barOff; isrLen = barLen;
                } else if (cfgType == VIRTIO_PCI_CAP_DEVICE_CFG) {
                    devPa = barPa + barOff; devLen = barLen;
                }
            }
        }
        capPtr = nextPtr;
    }

    if (!commonPa || !notifyPa || !isrPa || !devPa) return;

    PHYSICAL_ADDRESS pa;
    PVIRTIO_INPUT_HW hw = &gVirtioDevs[gVirtioDevCount];
    RtlZeroMemory(hw, sizeof(*hw));
    hw->IsMmio = FALSE;

    pa.QuadPart = (LONGLONG)commonPa; hw->CommonCfg  = (volatile UCHAR *)MmMapIoSpace(pa, commonLen < 64 ? 64 : commonLen, FALSE);
    pa.QuadPart = (LONGLONG)notifyPa; hw->NotifyBase = (volatile UCHAR *)MmMapIoSpace(pa, notifyLen < 4096 ? 4096 : notifyLen, FALSE);
    pa.QuadPart = (LONGLONG)isrPa;    hw->IsrCfg     = (volatile UCHAR *)MmMapIoSpace(pa, isrLen < 4 ? 4 : isrLen, FALSE);
    pa.QuadPart = (LONGLONG)devPa;    hw->DeviceCfg  = (volatile UCHAR *)MmMapIoSpace(pa, devLen < 256 ? 256 : devLen, FALSE);
    hw->NotifyMul = notifyMul;

    if (!hw->CommonCfg || !hw->NotifyBase || !hw->IsrCfg || !hw->DeviceCfg) return;

    /* VirtIO 1.0 Reset -> ACKNOWLEDGE -> DRIVER -> Feature Negotiation -> FEATURES_OK */
    WRITE_REGISTER_UCHAR(&hw->CommonCfg[0x14], 0);
    for (ULONG spin = 0; spin < 10000 && READ_REGISTER_UCHAR(&hw->CommonCfg[0x14]) != 0; spin++) {}

    WRITE_REGISTER_UCHAR(&hw->CommonCfg[0x14], VIRTIO_STATUS_ACKNOWLEDGE);
    WRITE_REGISTER_UCHAR(&hw->CommonCfg[0x14], VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER);

    WRITE_REGISTER_ULONG((volatile ULONG *)&hw->CommonCfg[0x00], 1);
    ULONG featHi = READ_REGISTER_ULONG((volatile ULONG *)&hw->CommonCfg[0x04]);
    WRITE_REGISTER_ULONG((volatile ULONG *)&hw->CommonCfg[0x08], 0);
    WRITE_REGISTER_ULONG((volatile ULONG *)&hw->CommonCfg[0x0C], 0);
    WRITE_REGISTER_ULONG((volatile ULONG *)&hw->CommonCfg[0x08], 1);
    WRITE_REGISTER_ULONG((volatile ULONG *)&hw->CommonCfg[0x0C], featHi & VIRTIO_F_VERSION_1_HI);

    WRITE_REGISTER_UCHAR(&hw->CommonCfg[0x14],
                         VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK);
    if (!(READ_REGISTER_UCHAR(&hw->CommonCfg[0x14]) & VIRTIO_STATUS_FEATURES_OK)) {
        WRITE_REGISTER_UCHAR(&hw->CommonCfg[0x14], VIRTIO_STATUS_FAILED);
        return;
    }

    VirtioIdentifyRole(hw, hw->DeviceCfg);
    if (hw->Role == RoleUnknown) return;

    /* Setup eventq (queue 0) */
    WRITE_REGISTER_USHORT((volatile USHORT *)&hw->CommonCfg[0x16], 0);
    USHORT maxQ = READ_REGISTER_USHORT((volatile USHORT *)&hw->CommonCfg[0x18]);
    if (maxQ < VIRTIO_INPUT_QSIZE) return;
    if (!VirtioSetupEventRing(hw)) return;

    WRITE_REGISTER_USHORT((volatile USHORT *)&hw->CommonCfg[0x18], VIRTIO_INPUT_QSIZE);
    hw->QueueNotifyOff = READ_REGISTER_USHORT((volatile USHORT *)&hw->CommonCfg[0x1E]);

    ULONGLONG descPa  = hw->RingPhys;
    ULONGLONG availPa = hw->RingPhys + 0x0400ULL;
    ULONGLONG usedPa  = hw->RingPhys + 0x1000ULL;
    WRITE_REGISTER_ULONG((volatile ULONG *)&hw->CommonCfg[0x20], (ULONG)(descPa & 0xFFFFFFFFULL));
    WRITE_REGISTER_ULONG((volatile ULONG *)&hw->CommonCfg[0x24], (ULONG)(descPa >> 32));
    WRITE_REGISTER_ULONG((volatile ULONG *)&hw->CommonCfg[0x28], (ULONG)(availPa & 0xFFFFFFFFULL));
    WRITE_REGISTER_ULONG((volatile ULONG *)&hw->CommonCfg[0x2C], (ULONG)(availPa >> 32));
    WRITE_REGISTER_ULONG((volatile ULONG *)&hw->CommonCfg[0x30], (ULONG)(usedPa & 0xFFFFFFFFULL));
    WRITE_REGISTER_ULONG((volatile ULONG *)&hw->CommonCfg[0x34], (ULONG)(usedPa >> 32));
    WRITE_REGISTER_USHORT((volatile USHORT *)&hw->CommonCfg[0x1C], 1); /* queue_enable */

    /* QEMU ARM64 'virt' PCIe INTx swizzle (verified from DTB interrupt-map) */
    UCHAR intPin = pci_read8(cfg, 0x3D);
    if (intPin < 1 || intPin > 4) intPin = 1;
    hw->Irq = QEMU_VIRT_PCIE_SPI_BASE + (((devNum & 3UL) + (ULONG)(intPin - 1)) & 3UL);

    KeInitializeDpc(&hw->Dpc, VirtioInputDpc, hw);
    hw->Active = TRUE;

    KeInitializeInterrupt(
        &hw->InterruptObj,
        VirtioInputIsr,
        hw,
        NULL,
        hw->Irq,
        DEVICE_LEVEL,
        DEVICE_LEVEL,
        LevelSensitive,
        TRUE,
        0,
        FALSE
    );
    KeConnectInterrupt(&hw->InterruptObj);

    /* Mark DRIVER_OK and kick eventq so device can post incoming events */
    WRITE_REGISTER_UCHAR(&hw->CommonCfg[0x14],
                         VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER |
                         VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK);
    VirtioNotifyEventQ(hw);

    gVirtioDevCount++;
    DbgPrint("VIRTIO_INPUT: PCI 00:%02u.0 [%s] role=%s IRQ=%u abs=(%u..%u,%u..%u)\n",
             devNum, hw->Name,
             (hw->Role == RoleKeyboard) ? "Keyboard" : (hw->HasAbs ? "Tablet(ABS)" : "Mouse(REL)"),
             hw->Irq, hw->AbsMinX, hw->AbsMaxX, hw->AbsMinY, hw->AbsMaxY);
}

static VOID VirtioScanPciBus0(VOID) {
    /* Probe 32-bit low PCIe ECAM (0x3F000000, used under -M virt,highmem=off) FIRST
     * so we never touch >36-bit physical addresses when highmem is disabled.
     * Fall back to high PCIe ECAM (0x4010000000, -M virt,highmem=on) only if low
     * ECAM does not contain a valid PCI host bridge (vendor != 0x0000 && != 0xFFFF). */
    PHYSICAL_ADDRESS ecamPa;
    volatile UCHAR *ecam = NULL;
    USHORT vid0 = 0xFFFFU;

    ecamPa.QuadPart = (LONGLONG)QEMU_VIRT_PCIE_ECAM_LOW_PA;
    ecam = (volatile UCHAR *)MmMapIoSpace(ecamPa, PAGE_SIZE, FALSE);
    if (ecam) {
        vid0 = pci_read16(ecam, 0);
        if (vid0 != 0xFFFFU && vid0 != 0x0000U) {
            ecam = (volatile UCHAR *)MmMapIoSpace(ecamPa, QEMU_VIRT_PCIE_BUS0_SIZE, FALSE);
        }
    }
    if (!ecam || vid0 == 0xFFFFU || vid0 == 0x0000U) {
        ecamPa.QuadPart = (LONGLONG)QEMU_VIRT_PCIE_ECAM_HIGH_PA;
        ecam = (volatile UCHAR *)MmMapIoSpace(ecamPa, QEMU_VIRT_PCIE_BUS0_SIZE, FALSE);
        if (!ecam) {
            return;
        }
        vid0 = pci_read16(ecam, 0);
        if (vid0 == 0xFFFFU || vid0 == 0x0000U) {
            return;
        }
    }

    for (ULONG dev = 0; dev < 32; dev++) {
        for (ULONG func = 0; func < 8; func++) {
            volatile UCHAR *cfg = ecam + (dev << 15) + (func << 12);
            USHORT vid = pci_read16(cfg, 0x00);
            if (vid == 0xFFFFU) {
                if (func == 0) break;
                continue;
            }
            USHORT did = pci_read16(cfg, 0x02);
            if (vid == PCI_VENDOR_VIRTIO && did == PCI_DEVICE_VIRTIO_INPUT) {
                VirtioInitPciDevice(cfg, dev);
            }
            if (func == 0 && !(pci_read8(cfg, 0x0E) & 0x80U)) {
                break; /* Single-function device */
            }
        }
    }
}

/* Fallback scan for virtio-keyboard-device / virtio-tablet-device over VirtIO-MMIO */
static VOID VirtioScanMmioSlots(VOID) {
    PHYSICAL_ADDRESS pa;
    pa.QuadPart = (LONGLONG)QEMU_VIRT_MMIO_BASE_PA;
    volatile UCHAR *base = (volatile UCHAR *)MmMapIoSpace(pa, QEMU_VIRT_MMIO_SLOTS * QEMU_VIRT_MMIO_STRIDE, FALSE);
    if (!base) return;

    for (ULONG slot = 0; slot < QEMU_VIRT_MMIO_SLOTS && gVirtioDevCount < MAX_VIRTIO_INPUT_DEVS; slot++) {
        volatile ULONG *regs = (volatile ULONG *)(base + slot * QEMU_VIRT_MMIO_STRIDE);
        if (READ_REGISTER_ULONG(&regs[0x000 / 4]) != 0x74726976UL) continue; /* "virt" */
        if (READ_REGISTER_ULONG(&regs[0x004 / 4]) != 2UL) continue;          /* VirtIO-MMIO v2 */
        if (READ_REGISTER_ULONG(&regs[0x008 / 4]) != VIRTIO_ID_INPUT) continue;

        PVIRTIO_INPUT_HW hw = &gVirtioDevs[gVirtioDevCount];
        RtlZeroMemory(hw, sizeof(*hw));
        hw->IsMmio   = TRUE;
        hw->MmioBase = regs;
        hw->DeviceCfg = (volatile UCHAR *)regs + 0x100;

        WRITE_REGISTER_ULONG(&regs[0x070 / 4], 0);
        WRITE_REGISTER_ULONG(&regs[0x070 / 4], VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER);
        WRITE_REGISTER_ULONG(&regs[0x014 / 4], 1);
        ULONG fhi = READ_REGISTER_ULONG(&regs[0x010 / 4]);
        WRITE_REGISTER_ULONG(&regs[0x024 / 4], 0);
        WRITE_REGISTER_ULONG(&regs[0x020 / 4], 0);
        WRITE_REGISTER_ULONG(&regs[0x024 / 4], 1);
        WRITE_REGISTER_ULONG(&regs[0x020 / 4], fhi & VIRTIO_F_VERSION_1_HI);
        WRITE_REGISTER_ULONG(&regs[0x070 / 4], VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK);
        if (!(READ_REGISTER_ULONG(&regs[0x070 / 4]) & VIRTIO_STATUS_FEATURES_OK)) continue;

        VirtioIdentifyRole(hw, hw->DeviceCfg);
        if (hw->Role == RoleUnknown) continue;

        WRITE_REGISTER_ULONG(&regs[0x030 / 4], 0);
        if (READ_REGISTER_ULONG(&regs[0x034 / 4]) < VIRTIO_INPUT_QSIZE) continue;
        if (!VirtioSetupEventRing(hw)) continue;

        WRITE_REGISTER_ULONG(&regs[0x038 / 4], VIRTIO_INPUT_QSIZE);
        ULONGLONG descPa  = hw->RingPhys;
        ULONGLONG availPa = hw->RingPhys + 0x0400ULL;
        ULONGLONG usedPa  = hw->RingPhys + 0x1000ULL;
        WRITE_REGISTER_ULONG(&regs[0x080 / 4], (ULONG)(descPa & 0xFFFFFFFFULL));
        WRITE_REGISTER_ULONG(&regs[0x084 / 4], (ULONG)(descPa >> 32));
        WRITE_REGISTER_ULONG(&regs[0x090 / 4], (ULONG)(availPa & 0xFFFFFFFFULL));
        WRITE_REGISTER_ULONG(&regs[0x094 / 4], (ULONG)(availPa >> 32));
        WRITE_REGISTER_ULONG(&regs[0x0A0 / 4], (ULONG)(usedPa & 0xFFFFFFFFULL));
        WRITE_REGISTER_ULONG(&regs[0x0A4 / 4], (ULONG)(usedPa >> 32));
        WRITE_REGISTER_ULONG(&regs[0x044 / 4], 1);

        hw->Irq = QEMU_VIRT_MMIO_IRQ_BASE + slot;
        KeInitializeDpc(&hw->Dpc, VirtioInputDpc, hw);
        hw->Active = TRUE;
        KeInitializeInterrupt(&hw->InterruptObj, VirtioInputIsr, hw, NULL,
                              hw->Irq, DEVICE_LEVEL, DEVICE_LEVEL, LevelSensitive, TRUE, 0, FALSE);
        KeConnectInterrupt(&hw->InterruptObj);

        WRITE_REGISTER_ULONG(&regs[0x070 / 4],
                             VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER |
                             VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK);
        VirtioNotifyEventQ(hw);
        gVirtioDevCount++;
        DbgPrint("VIRTIO_INPUT: MMIO slot %u [%s] role=%s IRQ=%u\n",
                 slot, hw->Name, (hw->Role == RoleKeyboard) ? "Keyboard" : "Pointer", hw->Irq);
    }
}

/* ============================================================================
 * NT Device Dispatch Handlers (\Device\KeyboardClass0 & \Device\PointerClass0)
 * ============================================================================ */

static NTSTATUS InputDispatchCreateClose(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = FILE_OPENED;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS InputDispatchCleanup(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    LIST_ENTRY cancelList;
    InitializeListHead(&cancelList);
    KIRQL OldIrql;

        if (DeviceObject == gKbdState.DeviceObject) {
        KeAcquireSpinLock(&gKbdState.Lock, &OldIrql);
        while (!IsListEmpty(&gKbdState.PendingIrps)) {
            PLIST_ENTRY ent = RemoveHeadList(&gKbdState.PendingIrps);
            InitializeListHead(ent);
            PIRP p = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
            if (__atomic_exchange_n(&p->CancelRoutine, NULL, __ATOMIC_SEQ_CST) != NULL) {
                InsertTailList(&cancelList, &p->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
            }
        }
        KeReleaseSpinLock(&gKbdState.Lock, OldIrql);
    } else if (DeviceObject == gMouState.DeviceObject) {
        KeAcquireSpinLock(&gMouState.Lock, &OldIrql);
        while (!IsListEmpty(&gMouState.PendingIrps)) {
            PLIST_ENTRY ent = RemoveHeadList(&gMouState.PendingIrps);
            InitializeListHead(ent);
            PIRP p = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
            if (__atomic_exchange_n(&p->CancelRoutine, NULL, __ATOMIC_SEQ_CST) != NULL) {
                InsertTailList(&cancelList, &p->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
            }
        }
        KeReleaseSpinLock(&gMouState.Lock, OldIrql);
    }

    while (!IsListEmpty(&cancelList)) {
        PLIST_ENTRY ent = RemoveHeadList(&cancelList);
        PIRP p = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
        p->IoStatus.Status = STATUS_CANCELLED;
        p->IoStatus.Information = 0;
        IoCompleteRequest(p, IO_NO_INCREMENT);
    }

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS InputDispatchRead(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG len = sp->Parameters.Read.Length;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    KIRQL OldIrql;

    if (DeviceObject == gKbdState.DeviceObject) {
        if (!buf || len < sizeof(KEYBOARD_INPUT_DATA)) {
            Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_BUFFER_TOO_SMALL;
        }
        KeAcquireSpinLock(&gKbdState.Lock, &OldIrql);
        if (gKbdState.Count > 0) {
            ULONG maxPkts = len / sizeof(KEYBOARD_INPUT_DATA);
            PKEYBOARD_INPUT_DATA dst = (PKEYBOARD_INPUT_DATA)buf;
            ULONG n = 0;
            while (n < maxPkts && gKbdState.Count > 0) {
                dst[n++] = gKbdState.Ring[gKbdState.Tail];
                gKbdState.Tail = (gKbdState.Tail + 1) % INPUT_RING_CAP;
                gKbdState.Count--;
            }
            KeReleaseSpinLock(&gKbdState.Lock, OldIrql);
            Irp->IoStatus.Status = STATUS_SUCCESS;
            Irp->IoStatus.Information = n * sizeof(KEYBOARD_INPUT_DATA);
            IoCompleteRequest(Irp, IO_KEYBOARD_INCREMENT);
            return STATUS_SUCCESS;
        }
        IoMarkIrpPending(Irp);
        IoSetCancelRoutine(Irp, VirtioKbdCancelRead);
        InsertTailList(&gKbdState.PendingIrps, &Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
        KeReleaseSpinLock(&gKbdState.Lock, OldIrql);
        return STATUS_PENDING;
    }

    if (DeviceObject == gMouState.DeviceObject) {
        if (!buf || len < sizeof(MOUSE_INPUT_DATA)) {
            Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_BUFFER_TOO_SMALL;
        }
        KeAcquireSpinLock(&gMouState.Lock, &OldIrql);
        if (gMouState.Count > 0) {
            ULONG maxPkts = len / sizeof(MOUSE_INPUT_DATA);
            PMOUSE_INPUT_DATA dst = (PMOUSE_INPUT_DATA)buf;
            ULONG n = 0;
            while (n < maxPkts && gMouState.Count > 0) {
                dst[n++] = gMouState.Ring[gMouState.Tail];
                gMouState.Tail = (gMouState.Tail + 1) % INPUT_RING_CAP;
                gMouState.Count--;
            }
            KeReleaseSpinLock(&gMouState.Lock, OldIrql);
            Irp->IoStatus.Status = STATUS_SUCCESS;
            Irp->IoStatus.Information = n * sizeof(MOUSE_INPUT_DATA);
            IoCompleteRequest(Irp, IO_MOUSE_INCREMENT);
            return STATUS_SUCCESS;
        }
        IoMarkIrpPending(Irp);
        IoSetCancelRoutine(Irp, VirtioMouCancelRead);
        InsertTailList(&gMouState.PendingIrps, &Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
        KeReleaseSpinLock(&gMouState.Lock, OldIrql);
        return STATUS_PENDING;
    }

    Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_INVALID_DEVICE_REQUEST;
}

static NTSTATUS InputDispatchDeviceControl(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG code   = sp->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen  = sp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = sp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf    = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG info = 0;

    if (DeviceObject == gKbdState.DeviceObject) {
        switch (code) {
            case IOCTL_KEYBOARD_QUERY_ATTRIBUTES: {
                if (!buf || outLen < sizeof(KEYBOARD_ATTRIBUTES)) {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }
                PKEYBOARD_ATTRIBUTES ka = (PKEYBOARD_ATTRIBUTES)buf;
                RtlZeroMemory(ka, sizeof(*ka));
                ka->KeyboardIdentifier.Type    = 4; /* Enhanced 101-key (ENHANCED_KEYBOARD == TRUE) */
                ka->KeyboardIdentifier.Subtype = 0;
                ka->KeyboardMode               = 1; /* PS/2 Scan Code Set 1 */
                ka->NumberOfFunctionKeys       = 12;
                ka->NumberOfIndicators         = 3;
                ka->NumberOfKeysTotal          = 101;
                ka->InputDataQueueLength       = INPUT_RING_CAP * sizeof(KEYBOARD_INPUT_DATA);
                ka->KeyRepeatMinimum.UnitId    = 0;
                ka->KeyRepeatMinimum.Rate      = 2;
                ka->KeyRepeatMinimum.Delay     = 250;
                ka->KeyRepeatMaximum.UnitId    = 0;
                ka->KeyRepeatMaximum.Rate      = 30;
                ka->KeyRepeatMaximum.Delay     = 1000;
                info = sizeof(*ka);
                break;
            }
            case IOCTL_KEYBOARD_QUERY_INDICATORS: {
                if (!buf || outLen < sizeof(KEYBOARD_INDICATOR_PARAMETERS)) {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }
                PKEYBOARD_INDICATOR_PARAMETERS ip = (PKEYBOARD_INDICATOR_PARAMETERS)buf;
                ip->UnitId   = 0;
                ip->LedFlags = gKbdState.LedFlags;
                info = sizeof(*ip);
                break;
            }
            case IOCTL_KEYBOARD_SET_INDICATORS: {
                if (!buf || inLen < sizeof(KEYBOARD_INDICATOR_PARAMETERS)) {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }
                gKbdState.LedFlags = ((PKEYBOARD_INDICATOR_PARAMETERS)buf)->LedFlags;
                info = 0;
                break;
            }
            case IOCTL_KEYBOARD_QUERY_TYPEMATIC: {
                if (!buf || outLen < sizeof(KEYBOARD_TYPEMATIC_PARAMETERS)) {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }
                *(PKEYBOARD_TYPEMATIC_PARAMETERS)buf = gKbdState.Typematic;
                info = sizeof(KEYBOARD_TYPEMATIC_PARAMETERS);
                break;
            }
            case IOCTL_KEYBOARD_SET_TYPEMATIC: {
                if (!buf || inLen < sizeof(KEYBOARD_TYPEMATIC_PARAMETERS)) {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }
                gKbdState.Typematic = *(PKEYBOARD_TYPEMATIC_PARAMETERS)buf;
                info = 0;
                break;
            }
            case IOCTL_KEYBOARD_QUERY_INDICATOR_TRANSLATION: {
                ULONG need = FIELD_OFFSET(KEYBOARD_INDICATOR_TRANSLATION, IndicatorList) + 3 * sizeof(INDICATOR_LIST);
                if (!buf || outLen < need) {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }
                PKEYBOARD_INDICATOR_TRANSLATION tr = (PKEYBOARD_INDICATOR_TRANSLATION)buf;
                tr->NumberOfIndicatorKeys = 3;
                tr->IndicatorList[0].MakeCode = 0x3A; tr->IndicatorList[0].IndicatorFlags = KEYBOARD_CAPS_LOCK_ON;
                tr->IndicatorList[1].MakeCode = 0x45; tr->IndicatorList[1].IndicatorFlags = KEYBOARD_NUM_LOCK_ON;
                tr->IndicatorList[2].MakeCode = 0x46; tr->IndicatorList[2].IndicatorFlags = KEYBOARD_SCROLL_LOCK_ON;
                info = need;
                break;
            }
            case IOCTL_KEYBOARD_INSERT_DATA: {
                if (!buf || inLen < sizeof(KEYBOARD_INPUT_DATA)) {
                    status = STATUS_INVALID_PARAMETER;
                    break;
                }
                ULONG cnt = inLen / sizeof(KEYBOARD_INPUT_DATA);
                PKEYBOARD_INPUT_DATA pkts = (PKEYBOARD_INPUT_DATA)buf;
                for (ULONG i = 0; i < cnt; i++) {
                    KbdEnqueuePacket(&pkts[i]);
                }
                info = 0;
                break;
            }
            default:
                status = STATUS_INVALID_DEVICE_REQUEST;
                break;
        }
    } else if (DeviceObject == gMouState.DeviceObject) {
        switch (code) {
            case IOCTL_MOUSE_QUERY_ATTRIBUTES: {
                if (!buf || outLen < sizeof(MOUSE_ATTRIBUTES)) {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }
                PMOUSE_ATTRIBUTES ma = (PMOUSE_ATTRIBUTES)buf;
                RtlZeroMemory(ma, sizeof(*ma));
                ma->MouseIdentifier      = MOUSE_I8042_HARDWARE;
                ma->NumberOfButtons      = 3;
                ma->SampleRate           = 100;
                ma->InputDataQueueLength = INPUT_RING_CAP * sizeof(MOUSE_INPUT_DATA);
                info = sizeof(*ma);
                break;
            }
            case IOCTL_MOUSE_INSERT_DATA: {
                if (!buf || inLen < sizeof(MOUSE_INPUT_DATA)) {
                    status = STATUS_INVALID_PARAMETER;
                    break;
                }
                ULONG cnt = inLen / sizeof(MOUSE_INPUT_DATA);
                PMOUSE_INPUT_DATA pkts = (PMOUSE_INPUT_DATA)buf;
                for (ULONG i = 0; i < cnt; i++) {
                    MouEnqueuePacket(&pkts[i]);
                }
                info = 0;
                break;
            }
            default:
                status = STATUS_INVALID_DEVICE_REQUEST;
                break;
        }
    } else {
        status = STATUS_INVALID_DEVICE_REQUEST;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

NTSTATUS Arm64VirtioInputDriverInitialize(IN PDRIVER_OBJECT DriverObject, IN PUNICODE_STRING RegistryPath) {
    (VOID)RegistryPath;
    UNICODE_STRING kbdName, mouName;
    NTSTATUS st;

    RtlZeroMemory(&gKbdState, sizeof(gKbdState));
    RtlZeroMemory(&gMouState, sizeof(gMouState));
    KeInitializeSpinLock(&gKbdState.Lock);
    KeInitializeSpinLock(&gMouState.Lock);
    InitializeListHead(&gKbdState.PendingIrps);
    InitializeListHead(&gMouState.PendingIrps);
    gKbdState.Typematic.UnitId = 0;
    gKbdState.Typematic.Rate   = 30;
    gKbdState.Typematic.Delay  = 250;

    DriverObject->MajorFunction[IRP_MJ_CREATE]         = InputDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = InputDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP]        = InputDispatchCleanup;
    DriverObject->MajorFunction[IRP_MJ_READ]           = InputDispatchRead;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = InputDispatchDeviceControl;

    RtlInitUnicodeString(&kbdName, L"\\Device\\KeyboardClass0");
    st = IoCreateDevice(DriverObject, 0, &kbdName, FILE_DEVICE_KEYBOARD, 0, FALSE, &gKbdState.DeviceObject);
    if (NT_SUCCESS(st)) {
        gKbdState.DeviceObject->Flags |= DO_BUFFERED_IO;
        gKbdState.DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;
    }

    RtlInitUnicodeString(&mouName, L"\\Device\\PointerClass0");
    st = IoCreateDevice(DriverObject, 0, &mouName, FILE_DEVICE_MOUSE, 0, FALSE, &gMouState.DeviceObject);
    if (NT_SUCCESS(st)) {
        gMouState.DeviceObject->Flags |= DO_BUFFERED_IO;
        gMouState.DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;
    }

    /* Discover VirtIO-PCI modern input devices, plus VirtIO-MMIO fallback */
    VirtioScanPciBus0();
    VirtioScanMmioSlots();

    DbgPrint("VIRTIO_INPUT: \\Device\\KeyboardClass0 & \\Device\\PointerClass0 online (%u VirtIO devices)\n",
             gVirtioDevCount);

    return STATUS_SUCCESS;
}
