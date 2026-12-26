/*++
 * ARM64 VirtIO-RNG + Kernel ChaCha20-DRBG CSPRNG Driver
 * Exposes \Device\Arm64Rng and \DosDevices\Arm64Rng (\\.\Arm64Rng).
 *
 * Entropy sources (in priority order, all mixed together):
 *   1. QEMU / UTM virtio-rng-pci (1AF4:1005 / 1044) or VirtIO-MMIO DeviceID=4
 *   2. ARM64 FEAT_RNG (RNDR) if advertised in ID_AA64ISAR0_EL1[63:60]
 *   3. High-resolution timer jitter (CNTVCT_EL0) + PL031 RTC wall clock
 *
 * Output generator:
 *   - RFC 8439 ChaCha20-DRBG with backtracking resistance (key+nonce ratcheted
 *     after every request) and automatic reseed from VirtIO-RNG every 64 KB.
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ntos.h"
#include "virtio_bus.h"
#include "virtio_rng.h"

#define VRNG_QSIZE             8U
#define VRNG_RESEED_THRESHOLD  (64UL * 1024UL)

#pragma pack(push, 1)
typedef struct _VRNG_AVAIL {
    USHORT Flags;
    USHORT Idx;
    USHORT Ring[VRNG_QSIZE];
} VRNG_AVAIL;

typedef struct _VRNG_USED {
    USHORT                Flags;
    USHORT                Idx;
    VIRTIO_VRING_USED_ELEM Ring[VRNG_QSIZE];
} VRNG_USED;
#pragma pack(pop)

typedef struct _ARM64_RNG_STATE {
    BOOLEAN          DrbgInit;
    BOOLEAN          HwReady;
    BOOLEAN          HasFeatRng;
    KSPIN_LOCK       Lock;

    /* VirtIO-RNG transport + 1-page DMA ring/buffer */
    VIRTIO_TRANSPORT Trans;
    USHORT           NotifyOff;
    PUCHAR           DmaVirt;
    ULONGLONG        DmaPhys;
    volatile VIRTIO_VRING_DESC *Desc;
    volatile VRNG_AVAIL        *Avail;
    volatile VRNG_USED         *Used;
    volatile UCHAR             *BounceVirt;
    ULONGLONG                   BouncePhys;
    USHORT                      LastUsedIdx;

    /* ChaCha20-DRBG state */
    ULONG            Key[8];
    ULONG            Nonce[3];
    ULONG            Counter;
    ULONG            BytesSinceReseed;
    ULONG            HwPulls;
} ARM64_RNG_STATE;

static ARM64_RNG_STATE gRng;
static PDEVICE_OBJECT  gRngDevice = NULL;

/* ============================================================================
 * RFC 8439 ChaCha20 Core
 * ============================================================================ */

static __inline ULONG rotl32(ULONG v, int c) {
    return (v << c) | (v >> (32 - c));
}

#define QR(a, b, c, d) do { \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d, 8);  \
    c += d; b ^= c; b = rotl32(b, 7);  \
} while (0)

static VOID chacha20_block(const ULONG key[8], const ULONG nonce[3], ULONG counter, UCHAR out[64]) {
    ULONG st[16];
    ULONG x[16];

    st[0]  = 0x61707865UL; /* "expa" */
    st[1]  = 0x3320646EUL; /* "nd 3" */
    st[2]  = 0x79622D32UL; /* "2-by" */
    st[3]  = 0x6B206574UL; /* "te k" */
    for (int i = 0; i < 8; i++) st[4 + i] = key[i];
    st[12] = counter;
    st[13] = nonce[0];
    st[14] = nonce[1];
    st[15] = nonce[2];

    for (int i = 0; i < 16; i++) x[i] = st[i];

    for (int r = 0; r < 10; r++) {
        QR(x[0], x[4], x[8],  x[12]);
        QR(x[1], x[5], x[9],  x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8],  x[13]);
        QR(x[3], x[4], x[9],  x[14]);
    }

    for (int i = 0; i < 16; i++) {
        ULONG v = x[i] + st[i];
        out[i * 4 + 0] = (UCHAR)(v & 0xFF);
        out[i * 4 + 1] = (UCHAR)((v >> 8) & 0xFF);
        out[i * 4 + 2] = (UCHAR)((v >> 16) & 0xFF);
        out[i * 4 + 3] = (UCHAR)((v >> 24) & 0xFF);
    }
}

/* ============================================================================
 * Hardware Entropy Harvesting (VirtIO-RNG + optional FEAT_RNG + CNTVCT jitter)
 * ============================================================================ */

static BOOLEAN VirtioRngPullHw(OUT UCHAR *Dst, IN ULONG Len) {
    if (!gRng.HwReady || Len == 0 || Len > 256) return FALSE;

    gRng.Desc[0].Addr  = gRng.BouncePhys;
    gRng.Desc[0].Len   = Len;
    gRng.Desc[0].Flags = VIRTIO_DESC_F_WRITE;
    gRng.Desc[0].Next  = 0;

    gRng.Avail->Flags = VIRTIO_AVAIL_F_NO_INTERRUPT;
    USHORT aidx = gRng.Avail->Idx;
    gRng.Avail->Ring[aidx % VRNG_QSIZE] = 0;
    __asm__ volatile("dsb sy" ::: "memory");
    gRng.Avail->Idx = (USHORT)(aidx + 1);
    VirtioNotifyQueue(&gRng.Trans, 0, gRng.NotifyOff);

    /* Host /dev/urandom responds in microseconds under HVF */
    BOOLEAN got = FALSE;
    for (ULONG spin = 0; spin < 200000UL; spin++) {
        __asm__ volatile("dsb sy" ::: "memory");
        if (gRng.Used->Idx != gRng.LastUsedIdx) {
            got = TRUE;
            break;
        }
    }
    /* Defensively ack/clear any VirtIO ISR latch (PCI or MMIO) so polled RNG never holds a shared IRQ line */
    (VOID)VirtioReadAndAckIsr(&gRng.Trans);
    if (!got) return FALSE;

    USHORT slot = gRng.LastUsedIdx % VRNG_QSIZE;
    ULONG n = gRng.Used->Ring[slot].Len;
    gRng.LastUsedIdx = gRng.Used->Idx;
    __asm__ volatile("dsb sy" ::: "memory");

    if (n == 0) return FALSE;
    if (n > Len) n = Len;
    for (ULONG i = 0; i < n; i++) {
        Dst[i] = gRng.BounceVirt[i];
    }
    gRng.HwPulls++;
    return TRUE;
}

static ULONGLONG ReadCntvct(VOID) {
    ULONGLONG v = 0;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

/* Mix fresh entropy into ChaCha20 key+nonce (caller holds gRng.Lock) */
static VOID RngReseedLocked(VOID) {
    UCHAR seed[64];
    RtlZeroMemory(seed, sizeof(seed));

    /* 1. Pull 64 bytes from VirtIO-RNG if available */
    VirtioRngPullHw(seed, sizeof(seed));

    /* 2. Mix ARM64 FEAT_RNG (RNDR) if CPU actually supports it */
    if (gRng.HasFeatRng) {
        for (int i = 0; i < 8; i++) {
            ULONGLONG r = 0;
            ULONG ok = 0;
            __asm__ volatile(
                "mrs %0, S3_3_C2_C4_0\n\t"
                "cset %w1, ne\n\t"
                : "=r"(r), "=r"(ok) :: "cc"
            );
            if (ok) {
                for (int b = 0; b < 8; b++) {
                    seed[i * 8 + b] ^= (UCHAR)((r >> (b * 8)) & 0xFF);
                }
            }
        }
    }

    /* 3. Always mix timer/RTC/interrupt-time jitter so fallback is still high-entropy */
    LARGE_INTEGER sysTime;
    KeQuerySystemTime(&sysTime);
    ULONGLONG t0 = ReadCntvct();
    ULONGLONG t1 = (ULONGLONG)sysTime.QuadPart;
    for (int i = 0; i < 64; i++) {
        ULONGLONG c = ReadCntvct();
        t0 = (t0 * 6364136223846793005ULL + 1442695040888963407ULL) ^ c ^ (t1 >> (i & 31));
        seed[i] ^= (UCHAR)((t0 >> 24) ^ (t0 >> 56));
    }

    /* Fold seed into Key[0..7] and Nonce[0..2] */
    for (int i = 0; i < 8; i++) {
        ULONG w = ((ULONG)seed[i * 4 + 0]) |
                  ((ULONG)seed[i * 4 + 1] << 8) |
                  ((ULONG)seed[i * 4 + 2] << 16) |
                  ((ULONG)seed[i * 4 + 3] << 24);
        gRng.Key[i] ^= w;
    }
    for (int i = 0; i < 3; i++) {
        ULONG off = 32 + i * 4;
        ULONG w = ((ULONG)seed[off + 0]) |
                  ((ULONG)seed[off + 1] << 8) |
                  ((ULONG)seed[off + 2] << 16) |
                  ((ULONG)seed[off + 3] << 24);
        gRng.Nonce[i] ^= w;
    }

    /* Run one ChaCha20 mixing block to diffuse all bits across key & nonce */
    UCHAR mix[64];
    chacha20_block(gRng.Key, gRng.Nonce, gRng.Counter++, mix);
    for (int i = 0; i < 8; i++) {
        gRng.Key[i] = ((ULONG)mix[i * 4 + 0]) |
                      ((ULONG)mix[i * 4 + 1] << 8) |
                      ((ULONG)mix[i * 4 + 2] << 16) |
                      ((ULONG)mix[i * 4 + 3] << 24);
    }
    for (int i = 0; i < 3; i++) {
        ULONG off = 32 + i * 4;
        gRng.Nonce[i] = ((ULONG)mix[off + 0]) |
                        ((ULONG)mix[off + 1] << 8) |
                        ((ULONG)mix[off + 2] << 16) |
                        ((ULONG)mix[off + 3] << 24);
    }
    gRng.BytesSinceReseed = 0;
    gRng.DrbgInit = TRUE;
}

static BOOLEAN VirtioRngInitHw(VOID) {
    /* Check ID_AA64ISAR0_EL1.RNDR (bits 63:60) safely */
    ULONGLONG isar0 = 0;
    __asm__ volatile("mrs %0, id_aa64isar0_el1" : "=r"(isar0));
    gRng.HasFeatRng = (BOOLEAN)(((isar0 >> 60) & 0xFULL) != 0);

    if (!VirtioBusFindPci(VIRTIO_DEV_RNG_TRANS, VIRTIO_DEV_RNG_MODERN, 0, FALSE, &gRng.Trans)) {
        if (!VirtioBusFindMmio(VIRTIO_MMIO_ID_RNG, 0, &gRng.Trans)) {
            return FALSE;
        }
    }

    /* Polled-only RNG: keep PCI INTx masked so it can never storm a shared GIC SPI */
    VirtioSetIntxEnabled(&gRng.Trans, FALSE);

    if (!VirtioNegotiateFeatures(&gRng.Trans, 0, 0, NULL, NULL)) {
        return FALSE;
    }

    /* Allocate 1 contiguous 4KB DMA page for ring + 256B entropy bounce buffer */
    PHYSICAL_ADDRESS hi;
    hi.QuadPart = 0xFFFFFFFFLL;
    PUCHAR mem = (PUCHAR)MmAllocateContiguousMemory(PAGE_SIZE, hi);
    if (!mem) return FALSE;
    RtlZeroMemory(mem, PAGE_SIZE);

    gRng.DmaVirt    = mem;
    gRng.DmaPhys    = (ULONGLONG)MmGetPhysicalAddress(mem).QuadPart;
    gRng.Desc       = (volatile VIRTIO_VRING_DESC *)(mem + 0x000);
    gRng.Avail      = (volatile VRNG_AVAIL *)(mem + 0x200);
    gRng.Used       = (volatile VRNG_USED *)(mem + 0x400);
    gRng.BounceVirt = mem + 0x800;
    gRng.BouncePhys = gRng.DmaPhys + 0x800ULL;
    gRng.LastUsedIdx = 0;
    gRng.Avail->Flags = VIRTIO_AVAIL_F_NO_INTERRUPT;
    __asm__ volatile("dsb sy" ::: "memory");

    if (!VirtioSetupQueue(&gRng.Trans, 0, VRNG_QSIZE,
                          gRng.DmaPhys + 0x000ULL,
                          gRng.DmaPhys + 0x200ULL,
                          gRng.DmaPhys + 0x400ULL,
                          &gRng.NotifyOff)) {
        return FALSE;
    }

    VirtioSetStatus(&gRng.Trans,
                    VIRTIO_STAT_ACKNOWLEDGE | VIRTIO_STAT_DRIVER |
                    VIRTIO_STAT_FEATURES_OK | VIRTIO_STAT_DRIVER_OK);
    (VOID)VirtioReadAndAckIsr(&gRng.Trans);
    __asm__ volatile("dsb sy" ::: "memory");
    gRng.HwReady = TRUE;
    return TRUE;
}

VOID Arm64RngGetBytes(OUT PVOID Buffer, IN ULONG Length) {
    if (!Buffer || Length == 0) return;

    KIRQL OldIrql;
    KeAcquireSpinLock(&gRng.Lock, &OldIrql);

    if (!gRng.DrbgInit || gRng.BytesSinceReseed >= VRNG_RESEED_THRESHOLD) {
        RngReseedLocked();
    }

    PUCHAR dst = (PUCHAR)Buffer;
    ULONG rem = Length;
    UCHAR block[64];

    while (rem > 0) {
        chacha20_block(gRng.Key, gRng.Nonce, gRng.Counter++, block);
        ULONG chunk = (rem < 64) ? rem : 64;
        RtlMoveMemory(dst, block, chunk);
        dst += chunk;
        rem -= chunk;
        gRng.BytesSinceReseed += chunk;
        if (gRng.Counter == 0) {
            gRng.Nonce[0]++;
        }
    }

    /* Backtracking resistance: ratchet key after every request */
    chacha20_block(gRng.Key, gRng.Nonce, gRng.Counter++, block);
    for (int i = 0; i < 8; i++) {
        gRng.Key[i] = ((ULONG)block[i * 4 + 0]) |
                      ((ULONG)block[i * 4 + 1] << 8) |
                      ((ULONG)block[i * 4 + 2] << 16) |
                      ((ULONG)block[i * 4 + 3] << 24);
    }
    RtlZeroMemory(block, sizeof(block));

    KeReleaseSpinLock(&gRng.Lock, OldIrql);
}

ULONG Arm64RngGetU32(VOID) {
    ULONG v = 0;
    Arm64RngGetBytes(&v, sizeof(v));
    return v;
}

/* ============================================================================
 * NT Device Dispatch (\Device\Arm64Rng -> \DosDevices\Arm64Rng)
 * ============================================================================ */

static NTSTATUS RngDispatchCreateClose(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = FILE_OPENED;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS RngDispatchRead(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG len = sp->Parameters.Read.Length;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;

    if (len > 0 && !buf) {
        Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_PARAMETER;
    }

    if (len > 0) {
        Arm64RngGetBytes(buf, len);
    }

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = len;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS RngDispatchDeviceControl(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
    ULONG outLen = sp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS st = STATUS_INVALID_DEVICE_REQUEST;
    ULONG info = 0;

    if (code == IOCTL_ARM64_RNG_GET_BYTES) {
        if (outLen > 0 && !buf) {
            st = STATUS_INVALID_PARAMETER;
        } else {
            if (outLen > 0) Arm64RngGetBytes(buf, outLen);
            st = STATUS_SUCCESS;
            info = outLen;
        }
    }

    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}

NTSTATUS Arm64RngDriverEntry(IN PDRIVER_OBJECT DriverObject, IN PUNICODE_STRING RegistryPath) {
    (VOID)RegistryPath;
    UNICODE_STRING devName, linkName;
    NTSTATUS st;

    RtlZeroMemory(&gRng, sizeof(gRng));
    KeInitializeSpinLock(&gRng.Lock);

    VirtioRngInitHw();
    {
        KIRQL OldIrql;
        KeAcquireSpinLock(&gRng.Lock, &OldIrql);
        RngReseedLocked();
        KeReleaseSpinLock(&gRng.Lock, OldIrql);
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE]         = RngDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = RngDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP]        = RngDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_READ]           = RngDispatchRead;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = RngDispatchDeviceControl;

    RtlInitUnicodeString(&devName, L"\\Device\\Arm64Rng");
    st = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN, 0, FALSE, &gRngDevice);
    if (NT_SUCCESS(st)) {
        gRngDevice->Flags |= DO_BUFFERED_IO;
        gRngDevice->Flags &= ~DO_DEVICE_INITIALIZING;

        RtlInitUnicodeString(&linkName, L"\\DosDevices\\Arm64Rng");
        IoCreateSymbolicLink(&linkName, &devName);
    }

    DbgPrint("VIRTIO_RNG: \\Device\\Arm64Rng online (hw=%s%u, FEAT_RNG=%u, pulls=%u)\n",
             gRng.HwReady ? (gRng.Trans.IsMmio ? "MMIO-slot-" : "PCI-dev-") : "jitter-only-",
             gRng.HwReady ? gRng.Trans.SlotOrDev : 0U,
             gRng.HasFeatRng ? 1U : 0U,
             gRng.HwPulls);

    return STATUS_SUCCESS;
}
