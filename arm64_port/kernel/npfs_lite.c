/*++
 * Lean Built-in Named Pipe File System Driver (\Device\NamedPipe -> \DosDevices\PIPE)
 * Windows NT 3.5 (Build 782) ARM64 Port
 *
 * Implements the authentic NT 3.5 NPFS kernel contract required by:
 *   - KERNEL32!CreatePipe (anonymous pipes via \Device\NamedPipe\Win32Pipes.*)
 *   - KERNEL32!CreateNamedPipeW/A, CreateFileW("\\.\pipe\..."), ConnectNamedPipe,
 *     DisconnectNamedPipe, PeekNamedPipe, WaitNamedPipe, ReadFile, WriteFile,
 *     GetNamedPipeInfo, GetNamedPipeHandleState, SetNamedPipeHandleState
 *   - Asynchronous STATUS_PENDING IRPs + cancel routines + IoCompleteRequest
 *     (works cleanly with blocking I/O, OVERLAPPED events, AND IOCP for Chromium Mojo!)
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ntos.h"
#include "npfs_lite.h"

#define NP_MAX_NAME          128
#define NP_DEFAULT_BUF_SIZE  65536UL
#define NP_MIN_BUF_SIZE      4096UL
#define NP_MAX_BUF_SIZE      (256UL * 1024UL)

typedef struct _NP_RING {
    PUCHAR Data;
    ULONG  Cap;
    ULONG  Head;
    ULONG  Tail;
    ULONG  Count;
} NP_RING;

typedef enum _NP_STATE {
    NpStateDisconnected = 0,
    NpStateListening    = 1,
    NpStateConnected    = 2,
    NpStateClosing      = 3
} NP_STATE;

typedef struct _NP_INSTANCE {
    LIST_ENTRY ListEntry;
    WCHAR      Name[NP_MAX_NAME];
    ULONG      NameChars;
    ULONG      State;
    ULONG      PipeType;      /* FILE_PIPE_BYTE_STREAM_TYPE / FILE_PIPE_MESSAGE_TYPE */
    ULONG      ReadMode;      /* FILE_PIPE_BYTE_STREAM_MODE / FILE_PIPE_MESSAGE_MODE */
    ULONG      CompletionMode;/* FILE_PIPE_QUEUE_OPERATION / FILE_PIPE_COMPLETE_OPERATION */
    ULONG      MaxInstances;
    ULONG      InQuota;
    ULONG      OutQuota;

    BOOLEAN    ServerOpen;
    BOOLEAN    ClientOpen;
    LONG       RefCount;

    NP_RING    S2C; /* Server writes -> Client reads */
    NP_RING    C2S; /* Client writes -> Server reads */

    LIST_ENTRY PendingListenIrps;
    LIST_ENTRY PendingServerReads;
    LIST_ENTRY PendingServerWrites;
    LIST_ENTRY PendingClientReads;
    LIST_ENTRY PendingClientWrites;
} NP_INSTANCE, *PNP_INSTANCE;

typedef struct _NP_END_CTX {
    ULONG        Magic;
    BOOLEAN      IsServer;
    PNP_INSTANCE Inst;
} NP_END_CTX, *PNP_END_CTX;

#define NP_END_MAGIC 0x4E504653UL /* 'NPFS' */

static PDEVICE_OBJECT gNpDevice = NULL;
static KSPIN_LOCK     gNpLock;
static LIST_ENTRY     gNpInstList;

/* ============================================================================
 * Helpers
 * ============================================================================ */

static BOOLEAN NpRingInit(NP_RING *R, ULONG Cap) {
    if (Cap < NP_MIN_BUF_SIZE) Cap = NP_DEFAULT_BUF_SIZE;
    if (Cap > NP_MAX_BUF_SIZE) Cap = NP_MAX_BUF_SIZE;
    R->Data = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, Cap, 'bFpN');
    if (!R->Data) return FALSE;
    R->Cap   = Cap;
    R->Head  = 0;
    R->Tail  = 0;
    R->Count = 0;
    return TRUE;
}

static VOID NpRingFree(NP_RING *R) {
    if (R->Data) {
        ExFreePool(R->Data);
        R->Data = NULL;
    }
    R->Cap = R->Head = R->Tail = R->Count = 0;
}

static ULONG NpRingWrite(NP_RING *R, const UCHAR *Src, ULONG Len) {
    ULONG space = R->Cap - R->Count;
    ULONG n = (Len < space) ? Len : space;
    if (n == 0) return 0;
    ULONG first = R->Cap - R->Head;
    if (first > n) first = n;
    RtlMoveMemory(R->Data + R->Head, Src, first);
    if (n > first) {
        RtlMoveMemory(R->Data, Src + first, n - first);
    }
    R->Head = (R->Head + n) % R->Cap;
    R->Count += n;
    return n;
}

static ULONG NpRingRead(NP_RING *R, UCHAR *Dst, ULONG Len, BOOLEAN Consume) {
    ULONG n = (Len < R->Count) ? Len : R->Count;
    if (n == 0) return 0;
    ULONG first = R->Cap - R->Tail;
    if (first > n) first = n;
    if (Dst) {
        RtlMoveMemory(Dst, R->Data + R->Tail, first);
        if (n > first) {
            RtlMoveMemory(Dst + first, R->Data, n - first);
        }
    }
    if (Consume) {
        R->Tail = (R->Tail + n) % R->Cap;
        R->Count -= n;
    }
    return n;
}

static VOID NpNormalizeName(IN PUNICODE_STRING Raw, OUT WCHAR *Out, OUT ULONG *OutChars) {
    ULONG n = Raw ? (Raw->Length / sizeof(WCHAR)) : 0;
    ULONG start = 0;
    while (start < n && (Raw->Buffer[start] == L'\\' || Raw->Buffer[start] == L'/')) {
        start++;
    }
    ULONG o = 0;
    for (ULONG i = start; i < n && o + 1 < NP_MAX_NAME; i++) {
        WCHAR c = Raw->Buffer[i];
        if (c == L'/') c = L'\\';
        if (c >= L'a' && c <= L'z') c = (WCHAR)(c - 32);
        Out[o++] = c;
    }
    Out[o] = 0;
    *OutChars = o;
}

static BOOLEAN NpNamesEqual(const WCHAR *A, ULONG ALen, const WCHAR *B, ULONG BLen) {
    if (ALen != BLen) return FALSE;
    for (ULONG i = 0; i < ALen; i++) {
        if (A[i] != B[i]) return FALSE;
    }
    return TRUE;
}

static VOID NpInstRef(PNP_INSTANCE Inst) {
    __atomic_add_fetch(&Inst->RefCount, 1, __ATOMIC_SEQ_CST);
}

static VOID NpInstDeref(PNP_INSTANCE Inst) {
    if (__atomic_sub_fetch(&Inst->RefCount, 1, __ATOMIC_SEQ_CST) == 0) {
        NpRingFree(&Inst->S2C);
        NpRingFree(&Inst->C2S);
        ExFreePool(Inst);
    }
}

static VOID NpCompleteList(PLIST_ENTRY DoneList) {
    while (!IsListEmpty(DoneList)) {
        PLIST_ENTRY ent = RemoveHeadList(DoneList);
        InitializeListHead(ent);
        PIRP irp = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
        IoCompleteRequest(irp, IO_NO_INCREMENT);
    }
}

static VOID NpCancelIrp(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    KIRQL OldIrql;
    IoReleaseCancelSpinLock(Irp->CancelIrql);

    KeAcquireSpinLock(&gNpLock, &OldIrql);
    RemoveEntryList(&Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    InitializeListHead(&Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    KeReleaseSpinLock(&gNpLock, OldIrql);

    Irp->IoStatus.Status = STATUS_CANCELLED;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

static VOID NpFailQueueLocked(PLIST_ENTRY Queue, NTSTATUS Status, PLIST_ENTRY DoneList) {
    while (!IsListEmpty(Queue)) {
        PLIST_ENTRY ent = RemoveHeadList(Queue);
        InitializeListHead(ent);
        PIRP irp = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
        if (__atomic_exchange_n(&irp->CancelRoutine, NULL, __ATOMIC_SEQ_CST) != NULL) {
            irp->IoStatus.Status = Status;
            irp->IoStatus.Information = 0;
            InsertTailList(DoneList, &irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
        }
    }
}

/* Drain pending reads/writes on a direction (caller holds gNpLock) */
static VOID NpPumpDirectionLocked(
    PNP_INSTANCE Inst,
    NP_RING     *Ring,
    BOOLEAN      WriterOpen,
    BOOLEAN      ReaderOpen,
    PLIST_ENTRY  PendingReads,
    PLIST_ENTRY  PendingWrites,
    PLIST_ENTRY  DoneList
    )
{
    (VOID)Inst;
    /* 1. Satisfy pending reads from Ring */
    while (!IsListEmpty(PendingReads)) {
        if (Ring->Count == 0) {
            if (!WriterOpen) {
                NpFailQueueLocked(PendingReads, STATUS_PIPE_BROKEN, DoneList);
            }
            break;
        }
        PLIST_ENTRY ent = RemoveHeadList(PendingReads);
        InitializeListHead(ent);
        PIRP irp = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
        if (__atomic_exchange_n(&irp->CancelRoutine, NULL, __ATOMIC_SEQ_CST) == NULL) {
            continue;
        }
        PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
        ULONG len = sp->Parameters.Read.Length;
        PUCHAR dst = (PUCHAR)(irp->AssociatedIrp.SystemBuffer ? irp->AssociatedIrp.SystemBuffer : irp->UserBuffer);
        ULONG n = NpRingRead(Ring, dst, len, TRUE);
        irp->IoStatus.Status = STATUS_SUCCESS;
        irp->IoStatus.Information = n;
        InsertTailList(DoneList, &irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    }

    /* 2. Satisfy pending writes into Ring (and loop back to readers if data written) */
    while (!IsListEmpty(PendingWrites)) {
        if (!ReaderOpen) {
            NpFailQueueLocked(PendingWrites, STATUS_PIPE_BROKEN, DoneList);
            break;
        }
        if (Ring->Count >= Ring->Cap) break;
        PLIST_ENTRY ent = RemoveHeadList(PendingWrites);
        InitializeListHead(ent);
        PIRP irp = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
        if (__atomic_exchange_n(&irp->CancelRoutine, NULL, __ATOMIC_SEQ_CST) == NULL) {
            continue;
        }
        PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
        ULONG len = sp->Parameters.Write.Length;
        const UCHAR *src = (const UCHAR *)(irp->AssociatedIrp.SystemBuffer ? irp->AssociatedIrp.SystemBuffer : irp->UserBuffer);
        ULONG n = NpRingWrite(Ring, src, len);
        irp->IoStatus.Status = STATUS_SUCCESS;
        irp->IoStatus.Information = n;
        InsertTailList(DoneList, &irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);

        /* Immediately wake any queued reader that can now consume what we just wrote */
        while (Ring->Count > 0 && !IsListEmpty(PendingReads)) {
            PLIST_ENTRY rent = RemoveHeadList(PendingReads);
            InitializeListHead(rent);
            PIRP rirp = CONTAINING_RECORD(rent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
            if (__atomic_exchange_n(&rirp->CancelRoutine, NULL, __ATOMIC_SEQ_CST) == NULL) {
                continue;
            }
            PIO_STACK_LOCATION rsp = IoGetCurrentIrpStackLocation(rirp);
            PUCHAR rdst = (PUCHAR)(rirp->AssociatedIrp.SystemBuffer ? rirp->AssociatedIrp.SystemBuffer : rirp->UserBuffer);
            ULONG rn = NpRingRead(Ring, rdst, rsp->Parameters.Read.Length, TRUE);
            rirp->IoStatus.Status = STATUS_SUCCESS;
            rirp->IoStatus.Information = rn;
            InsertTailList(DoneList, &rirp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
        }
    }
}

/* ============================================================================
 * IRP Dispatch Handlers
 * ============================================================================ */

static NTSTATUS NpDispatchCreateNamedPipe(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sp->FileObject;
    PNAMED_PIPE_CREATE_PARAMETERS params = sp->Parameters.CreatePipe.Parameters;

    WCHAR norm[NP_MAX_NAME];
    ULONG normLen = 0;
    NpNormalizeName(fo ? &fo->FileName : NULL, norm, &normLen);
    if (normLen == 0) {
        Irp->IoStatus.Status = STATUS_OBJECT_NAME_INVALID;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_OBJECT_NAME_INVALID;
    }

    PNP_INSTANCE inst = (PNP_INSTANCE)ExAllocatePoolWithTag(NonPagedPool, sizeof(NP_INSTANCE), 'iFpN');
    PNP_END_CTX  ctx  = (PNP_END_CTX)ExAllocatePoolWithTag(NonPagedPool, sizeof(NP_END_CTX), 'eFpN');
    if (!inst || !ctx) {
        if (inst) ExFreePool(inst);
        if (ctx) ExFreePool(ctx);
        Irp->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(inst, sizeof(*inst));
    RtlMoveMemory(inst->Name, norm, (normLen + 1) * sizeof(WCHAR));
    inst->NameChars      = normLen;
    inst->State          = NpStateListening;
    inst->PipeType       = params ? params->NamedPipeType : FILE_PIPE_BYTE_STREAM_TYPE;
    inst->ReadMode       = params ? params->ReadMode : FILE_PIPE_BYTE_STREAM_MODE;
    inst->CompletionMode = params ? params->CompletionMode : FILE_PIPE_QUEUE_OPERATION;
    inst->MaxInstances   = (params && params->MaximumInstances) ? params->MaximumInstances : 0xFFFFFFFFUL;
    inst->InQuota        = (params && params->InboundQuota) ? params->InboundQuota : NP_DEFAULT_BUF_SIZE;
    inst->OutQuota       = (params && params->OutboundQuota) ? params->OutboundQuota : NP_DEFAULT_BUF_SIZE;
    inst->ServerOpen     = TRUE;
    inst->ClientOpen     = FALSE;
    inst->RefCount       = 1;

    InitializeListHead(&inst->PendingListenIrps);
    InitializeListHead(&inst->PendingServerReads);
    InitializeListHead(&inst->PendingServerWrites);
    InitializeListHead(&inst->PendingClientReads);
    InitializeListHead(&inst->PendingClientWrites);

    if (!NpRingInit(&inst->S2C, inst->OutQuota) || !NpRingInit(&inst->C2S, inst->InQuota)) {
        NpRingFree(&inst->S2C);
        NpRingFree(&inst->C2S);
        ExFreePool(inst);
        ExFreePool(ctx);
        Irp->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    ctx->Magic    = NP_END_MAGIC;
    ctx->IsServer = TRUE;
    ctx->Inst     = inst;
    fo->FsContext = ctx;

    KIRQL OldIrql;
    KeAcquireSpinLock(&gNpLock, &OldIrql);
    InsertTailList(&gNpInstList, &inst->ListEntry);
    KeReleaseSpinLock(&gNpLock, OldIrql);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = FILE_CREATED;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS NpDispatchCreateClient(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sp->FileObject;

    WCHAR norm[NP_MAX_NAME];
    ULONG normLen = 0;
    NpNormalizeName(fo ? &fo->FileName : NULL, norm, &normLen);

    /* Opening root \Device\NamedPipe itself (e.g., WaitNamedPipeW opens root for FSCTL_PIPE_WAIT) */
    if (normLen == 0) {
        fo->FsContext = NULL;
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = FILE_OPENED;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    PNP_END_CTX ctx = (PNP_END_CTX)ExAllocatePoolWithTag(NonPagedPool, sizeof(NP_END_CTX), 'eFpN');
    if (!ctx) {
        Irp->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    LIST_ENTRY doneList;
    InitializeListHead(&doneList);
    PNP_INSTANCE found = NULL;
    BOOLEAN nameExists = FALSE;

    KIRQL OldIrql;
    KeAcquireSpinLock(&gNpLock, &OldIrql);
    for (PLIST_ENTRY e = gNpInstList.Flink; e != &gNpInstList; e = e->Flink) {
        PNP_INSTANCE cand = CONTAINING_RECORD(e, NP_INSTANCE, ListEntry);
        if (NpNamesEqual(cand->Name, cand->NameChars, norm, normLen)) {
            nameExists = TRUE;
            if (cand->ServerOpen && !cand->ClientOpen && cand->State == NpStateListening) {
                found = cand;
                found->ClientOpen = TRUE;
                found->State = NpStateConnected;
                NpInstRef(found);
                /* Wake any pending ConnectNamedPipe (FSCTL_PIPE_LISTEN) IRPs */
                NpFailQueueLocked(&found->PendingListenIrps, STATUS_SUCCESS, &doneList);
                break;
            }
        }
    }
    KeReleaseSpinLock(&gNpLock, OldIrql);

    NpCompleteList(&doneList);

    if (!found) {
        ExFreePool(ctx);
        NTSTATUS st = nameExists ? STATUS_PIPE_BUSY : STATUS_OBJECT_NAME_NOT_FOUND;
        Irp->IoStatus.Status = st;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return st;
    }

    ctx->Magic    = NP_END_MAGIC;
    ctx->IsServer = FALSE;
    ctx->Inst     = found;
    fo->FsContext = ctx;

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = FILE_OPENED;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS NpDispatchCleanup(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sp->FileObject;
    PNP_END_CTX ctx = fo ? (PNP_END_CTX)fo->FsContext : NULL;

    LIST_ENTRY doneList;
    InitializeListHead(&doneList);

    if (ctx && ctx->Magic == NP_END_MAGIC && ctx->Inst) {
        PNP_INSTANCE inst = ctx->Inst;
        KIRQL OldIrql;
        KeAcquireSpinLock(&gNpLock, &OldIrql);
        if (ctx->IsServer) {
            inst->ServerOpen = FALSE;
            inst->State = NpStateClosing;
            NpFailQueueLocked(&inst->PendingListenIrps, STATUS_CANCELLED, &doneList);
            NpFailQueueLocked(&inst->PendingServerReads, STATUS_CANCELLED, &doneList);
            NpFailQueueLocked(&inst->PendingServerWrites, STATUS_CANCELLED, &doneList);
            /* Wake peer client if blocked waiting for data or write space */
            NpPumpDirectionLocked(inst, &inst->S2C, FALSE, inst->ClientOpen,
                                  &inst->PendingClientReads, &inst->PendingServerWrites, &doneList);
            NpFailQueueLocked(&inst->PendingClientWrites, STATUS_PIPE_BROKEN, &doneList);
        } else {
            inst->ClientOpen = FALSE;
            if (inst->State == NpStateConnected) inst->State = NpStateClosing;
            NpFailQueueLocked(&inst->PendingClientReads, STATUS_CANCELLED, &doneList);
            NpFailQueueLocked(&inst->PendingClientWrites, STATUS_CANCELLED, &doneList);
            NpPumpDirectionLocked(inst, &inst->C2S, FALSE, inst->ServerOpen,
                                  &inst->PendingServerReads, &inst->PendingClientWrites, &doneList);
            NpFailQueueLocked(&inst->PendingServerWrites, STATUS_PIPE_BROKEN, &doneList);
        }
        if (!inst->ServerOpen && !inst->ClientOpen && inst->ListEntry.Flink != NULL) {
            RemoveEntryList(&inst->ListEntry);
            inst->ListEntry.Flink = NULL;
            inst->ListEntry.Blink = NULL;
        }
        KeReleaseSpinLock(&gNpLock, OldIrql);
    }

    NpCompleteList(&doneList);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS NpDispatchClose(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sp->FileObject;
    PNP_END_CTX ctx = fo ? (PNP_END_CTX)fo->FsContext : NULL;

    if (ctx && ctx->Magic == NP_END_MAGIC) {
        PNP_INSTANCE inst = ctx->Inst;
        fo->FsContext = NULL;
        ExFreePool(ctx);
        if (inst) NpInstDeref(inst);
    }

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS NpDispatchRead(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sp->FileObject;
    PNP_END_CTX ctx = fo ? (PNP_END_CTX)fo->FsContext : NULL;
    ULONG len = sp->Parameters.Read.Length;
    PUCHAR dst = (PUCHAR)(Irp->AssociatedIrp.SystemBuffer ? Irp->AssociatedIrp.SystemBuffer : Irp->UserBuffer);

    if (!ctx || ctx->Magic != NP_END_MAGIC || !ctx->Inst) {
        Irp->IoStatus.Status = STATUS_INVALID_HANDLE;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_HANDLE;
    }
    if (len == 0) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    PNP_INSTANCE inst = ctx->Inst;
    NP_RING     *ring = ctx->IsServer ? &inst->C2S : &inst->S2C;
    PLIST_ENTRY  myReads   = ctx->IsServer ? &inst->PendingServerReads  : &inst->PendingClientReads;
    PLIST_ENTRY  peerWrites = ctx->IsServer ? &inst->PendingClientWrites : &inst->PendingServerWrites;

    LIST_ENTRY doneList;
    InitializeListHead(&doneList);

    KIRQL OldIrql;
    KeAcquireSpinLock(&gNpLock, &OldIrql);

    if (ring->Count > 0) {
        ULONG n = NpRingRead(ring, dst, len, TRUE);
        BOOLEAN writerOpen = ctx->IsServer ? inst->ClientOpen : inst->ServerOpen;
        BOOLEAN readerOpen = ctx->IsServer ? inst->ServerOpen : inst->ClientOpen;
        /* Space opened up in ring: wake any waiting writers */
        NpPumpDirectionLocked(inst, ring, writerOpen, readerOpen, myReads, peerWrites, &doneList);
        KeReleaseSpinLock(&gNpLock, OldIrql);

        NpCompleteList(&doneList);
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = n;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    BOOLEAN writerOpen = ctx->IsServer ? inst->ClientOpen : inst->ServerOpen;
    if (!writerOpen || inst->State == NpStateDisconnected || inst->State == NpStateClosing) {
        KeReleaseSpinLock(&gNpLock, OldIrql);
        Irp->IoStatus.Status = STATUS_PIPE_BROKEN;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_PIPE_BROKEN;
    }

    if (inst->CompletionMode == FILE_PIPE_COMPLETE_OPERATION) {
        KeReleaseSpinLock(&gNpLock, OldIrql);
        Irp->IoStatus.Status = STATUS_PIPE_EMPTY;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_PIPE_EMPTY;
    }

    IoMarkIrpPending(Irp);
    IoSetCancelRoutine(Irp, NpCancelIrp);
    InsertTailList(myReads, &Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    KeReleaseSpinLock(&gNpLock, OldIrql);
    return STATUS_PENDING;
}

static NTSTATUS NpDispatchWrite(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sp->FileObject;
    PNP_END_CTX ctx = fo ? (PNP_END_CTX)fo->FsContext : NULL;
    ULONG len = sp->Parameters.Write.Length;
    const UCHAR *src = (const UCHAR *)(Irp->AssociatedIrp.SystemBuffer ? Irp->AssociatedIrp.SystemBuffer : Irp->UserBuffer);

    if (!ctx || ctx->Magic != NP_END_MAGIC || !ctx->Inst) {
        Irp->IoStatus.Status = STATUS_INVALID_HANDLE;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_HANDLE;
    }
    if (len == 0) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    PNP_INSTANCE inst = ctx->Inst;
    NP_RING     *ring = ctx->IsServer ? &inst->S2C : &inst->C2S;
    PLIST_ENTRY  peerReads = ctx->IsServer ? &inst->PendingClientReads  : &inst->PendingServerReads;
    PLIST_ENTRY  myWrites  = ctx->IsServer ? &inst->PendingServerWrites : &inst->PendingClientWrites;

    LIST_ENTRY doneList;
    InitializeListHead(&doneList);

    KIRQL OldIrql;
    KeAcquireSpinLock(&gNpLock, &OldIrql);

    BOOLEAN readerOpen = ctx->IsServer ? inst->ClientOpen : inst->ServerOpen;
    if (!readerOpen || inst->State == NpStateDisconnected || inst->State == NpStateClosing) {
        KeReleaseSpinLock(&gNpLock, OldIrql);
        Irp->IoStatus.Status = STATUS_PIPE_BROKEN;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_PIPE_BROKEN;
    }

    if (ring->Count < ring->Cap) {
        ULONG n = NpRingWrite(ring, src, len);
        BOOLEAN writerOpen = ctx->IsServer ? inst->ServerOpen : inst->ClientOpen;
        NpPumpDirectionLocked(inst, ring, writerOpen, readerOpen, peerReads, myWrites, &doneList);
        KeReleaseSpinLock(&gNpLock, OldIrql);

        NpCompleteList(&doneList);
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = n;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    if (inst->CompletionMode == FILE_PIPE_COMPLETE_OPERATION) {
        KeReleaseSpinLock(&gNpLock, OldIrql);
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    IoMarkIrpPending(Irp);
    IoSetCancelRoutine(Irp, NpCancelIrp);
    InsertTailList(myWrites, &Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    KeReleaseSpinLock(&gNpLock, OldIrql);
    return STATUS_PENDING;
}

static NTSTATUS NpDispatchFsControl(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sp->FileObject;
    PNP_END_CTX ctx = fo ? (PNP_END_CTX)fo->FsContext : NULL;
    ULONG code   = sp->Parameters.FileSystemControl.FsControlCode;
    ULONG outLen = sp->Parameters.FileSystemControl.OutputBufferLength;
    PVOID buf    = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS st  = STATUS_SUCCESS;
    ULONG info   = 0;

    if (code == FSCTL_PIPE_WAIT) {
        PFILE_PIPE_WAIT_FOR_BUFFER wbuf = (PFILE_PIPE_WAIT_FOR_BUFFER)buf;
        if (!wbuf || sp->Parameters.FileSystemControl.InputBufferLength < FIELD_OFFSET(FILE_PIPE_WAIT_FOR_BUFFER, Name)) {
            st = STATUS_INVALID_PARAMETER;
        } else {
            UNICODE_STRING us;
            us.Buffer = wbuf->Name;
            us.Length = (USHORT)wbuf->NameLength;
            us.MaximumLength = us.Length;
            WCHAR norm[NP_MAX_NAME];
            ULONG normLen = 0;
            NpNormalizeName(&us, norm, &normLen);

            BOOLEAN ready = FALSE;
            BOOLEAN exists = FALSE;
            KIRQL OldIrql;
            KeAcquireSpinLock(&gNpLock, &OldIrql);
            for (PLIST_ENTRY e = gNpInstList.Flink; e != &gNpInstList; e = e->Flink) {
                PNP_INSTANCE cand = CONTAINING_RECORD(e, NP_INSTANCE, ListEntry);
                if (NpNamesEqual(cand->Name, cand->NameChars, norm, normLen)) {
                    exists = TRUE;
                    if (cand->ServerOpen && !cand->ClientOpen && cand->State == NpStateListening) {
                        ready = TRUE;
                        break;
                    }
                }
            }
            KeReleaseSpinLock(&gNpLock, OldIrql);
            st = ready ? STATUS_SUCCESS : (exists ? STATUS_IO_TIMEOUT : STATUS_OBJECT_NAME_NOT_FOUND);
        }
        Irp->IoStatus.Status = st;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return st;
    }

    if (!ctx || ctx->Magic != NP_END_MAGIC || !ctx->Inst) {
        Irp->IoStatus.Status = STATUS_INVALID_HANDLE;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_HANDLE;
    }

    PNP_INSTANCE inst = ctx->Inst;
    KIRQL OldIrql;

    switch (code) {
        case FSCTL_PIPE_LISTEN: {
            KeAcquireSpinLock(&gNpLock, &OldIrql);
            if (!ctx->IsServer) {
                st = STATUS_ILLEGAL_FUNCTION;
            } else if (inst->State == NpStateConnected && inst->ClientOpen) {
                st = STATUS_PIPE_CONNECTED;
            } else if (inst->State == NpStateClosing) {
                st = STATUS_PIPE_CLOSING;
            } else {
                inst->State = NpStateListening;
                if (inst->CompletionMode == FILE_PIPE_COMPLETE_OPERATION) {
                    st = STATUS_PIPE_LISTENING;
                } else {
                    IoMarkIrpPending(Irp);
                    IoSetCancelRoutine(Irp, NpCancelIrp);
                    InsertTailList(&inst->PendingListenIrps, &Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
                    KeReleaseSpinLock(&gNpLock, OldIrql);
                    return STATUS_PENDING;
                }
            }
            KeReleaseSpinLock(&gNpLock, OldIrql);
            break;
        }

        case FSCTL_PIPE_DISCONNECT: {
            LIST_ENTRY doneList;
            InitializeListHead(&doneList);
            KeAcquireSpinLock(&gNpLock, &OldIrql);
            if (!ctx->IsServer) {
                st = STATUS_ILLEGAL_FUNCTION;
            } else {
                inst->State = NpStateDisconnected;
                inst->ClientOpen = FALSE;
                inst->S2C.Head = inst->S2C.Tail = inst->S2C.Count = 0;
                inst->C2S.Head = inst->C2S.Tail = inst->C2S.Count = 0;
                NpFailQueueLocked(&inst->PendingClientReads, STATUS_PIPE_BROKEN, &doneList);
                NpFailQueueLocked(&inst->PendingClientWrites, STATUS_PIPE_BROKEN, &doneList);
                NpFailQueueLocked(&inst->PendingServerReads, STATUS_PIPE_BROKEN, &doneList);
                NpFailQueueLocked(&inst->PendingServerWrites, STATUS_PIPE_BROKEN, &doneList);
                st = STATUS_SUCCESS;
            }
            KeReleaseSpinLock(&gNpLock, OldIrql);
            NpCompleteList(&doneList);
            break;
        }

        case FSCTL_PIPE_PEEK: {
            ULONG hdrSz = FIELD_OFFSET(FILE_PIPE_PEEK_BUFFER, Data);
            if (!buf || outLen < hdrSz) {
                st = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            PFILE_PIPE_PEEK_BUFFER pb = (PFILE_PIPE_PEEK_BUFFER)buf;
            NP_RING *ring = ctx->IsServer ? &inst->C2S : &inst->S2C;

            KeAcquireSpinLock(&gNpLock, &OldIrql);
            ULONG stNt = FILE_PIPE_CONNECTED_STATE;
            if (inst->State == NpStateDisconnected) stNt = FILE_PIPE_DISCONNECTED_STATE;
            else if (inst->State == NpStateListening) stNt = FILE_PIPE_LISTENING_STATE;
            else if (inst->State == NpStateClosing) stNt = FILE_PIPE_CLOSING_STATE;

            pb->NamedPipeState    = stNt;
            pb->ReadDataAvailable = ring->Count;
            pb->NumberOfMessages  = (ring->Count > 0) ? 1 : 0;
            pb->MessageLength     = ring->Count;

            ULONG copyMax = outLen - hdrSz;
            ULONG copied = 0;
            if (copyMax > 0 && ring->Count > 0) {
                copied = NpRingRead(ring, (PUCHAR)pb->Data, copyMax, FALSE);
            }
            KeReleaseSpinLock(&gNpLock, OldIrql);

            info = hdrSz + copied;
            st = (copied < pb->ReadDataAvailable && copyMax > 0) ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
            break;
        }

        case FSCTL_PIPE_IMPERSONATE:
            st = STATUS_SUCCESS;
            break;

        default:
            st = STATUS_INVALID_DEVICE_REQUEST;
            break;
    }

    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}

static NTSTATUS NpDispatchQueryInfo(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sp->FileObject;
    PNP_END_CTX ctx = fo ? (PNP_END_CTX)fo->FsContext : NULL;
    FILE_INFORMATION_CLASS cls = sp->Parameters.QueryFile.FileInformationClass;
    ULONG len = sp->Parameters.QueryFile.Length;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS st = STATUS_SUCCESS;
    ULONG info = 0;

    if (!ctx || ctx->Magic != NP_END_MAGIC || !ctx->Inst || !buf) {
        Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_PARAMETER;
    }

    PNP_INSTANCE inst = ctx->Inst;
    KIRQL OldIrql;
    KeAcquireSpinLock(&gNpLock, &OldIrql);

    if (cls == FilePipeInformation && len >= sizeof(FILE_PIPE_INFORMATION)) {
        PFILE_PIPE_INFORMATION pi = (PFILE_PIPE_INFORMATION)buf;
        pi->ReadMode       = inst->ReadMode;
        pi->CompletionMode = inst->CompletionMode;
        info = sizeof(*pi);
    } else if (cls == FilePipeLocalInformation && len >= sizeof(FILE_PIPE_LOCAL_INFORMATION)) {
        PFILE_PIPE_LOCAL_INFORMATION pli = (PFILE_PIPE_LOCAL_INFORMATION)buf;
        RtlZeroMemory(pli, sizeof(*pli));
        NP_RING *inR  = ctx->IsServer ? &inst->C2S : &inst->S2C;
        NP_RING *outR = ctx->IsServer ? &inst->S2C : &inst->C2S;
        pli->NamedPipeType          = inst->PipeType;
        pli->NamedPipeConfiguration = FILE_PIPE_FULL_DUPLEX;
        pli->MaximumInstances       = inst->MaxInstances;
        pli->CurrentInstances       = 1;
        pli->InboundQuota           = inR->Cap;
        pli->ReadDataAvailable      = inR->Count;
        pli->OutboundQuota          = outR->Cap;
        pli->WriteQuotaAvailable    = outR->Cap - outR->Count;
        pli->NamedPipeState         = (inst->State == NpStateConnected) ? FILE_PIPE_CONNECTED_STATE :
                                      (inst->State == NpStateListening) ? FILE_PIPE_LISTENING_STATE :
                                      (inst->State == NpStateClosing)   ? FILE_PIPE_CLOSING_STATE :
                                                                          FILE_PIPE_DISCONNECTED_STATE;
        pli->NamedPipeEnd           = ctx->IsServer ? FILE_PIPE_SERVER_END : FILE_PIPE_CLIENT_END;
        info = sizeof(*pli);
    } else if (cls == FileStandardInformation && len >= sizeof(FILE_STANDARD_INFORMATION)) {
        PFILE_STANDARD_INFORMATION si = (PFILE_STANDARD_INFORMATION)buf;
        RtlZeroMemory(si, sizeof(*si));
        NP_RING *inR = ctx->IsServer ? &inst->C2S : &inst->S2C;
        si->EndOfFile.QuadPart      = inR->Count;
        si->AllocationSize.QuadPart = inR->Cap;
        si->NumberOfLinks           = 1;
        info = sizeof(*si);
    } else {
        st = STATUS_INVALID_INFO_CLASS;
    }

    KeReleaseSpinLock(&gNpLock, OldIrql);

    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}

static NTSTATUS NpDispatchSetInfo(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sp->FileObject;
    PNP_END_CTX ctx = fo ? (PNP_END_CTX)fo->FsContext : NULL;
    FILE_INFORMATION_CLASS cls = sp->Parameters.SetFile.FileInformationClass;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS st = STATUS_SUCCESS;

    if (ctx && ctx->Magic == NP_END_MAGIC && ctx->Inst &&
        cls == FilePipeInformation && buf &&
        sp->Parameters.SetFile.Length >= sizeof(FILE_PIPE_INFORMATION)) {
        PFILE_PIPE_INFORMATION pi = (PFILE_PIPE_INFORMATION)buf;
        KIRQL OldIrql;
        KeAcquireSpinLock(&gNpLock, &OldIrql);
        ctx->Inst->ReadMode       = pi->ReadMode;
        ctx->Inst->CompletionMode = pi->CompletionMode;
        KeReleaseSpinLock(&gNpLock, OldIrql);
    }

    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}

static NTSTATUS NpDispatchFlush(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS Arm64NpfsDriverEntry(IN PDRIVER_OBJECT DriverObject, IN PUNICODE_STRING RegistryPath) {
    (VOID)RegistryPath;
    UNICODE_STRING devName, linkName;
    NTSTATUS st;

    KeInitializeSpinLock(&gNpLock);
    InitializeListHead(&gNpInstList);

    DriverObject->MajorFunction[IRP_MJ_CREATE]              = NpDispatchCreateClient;
    DriverObject->MajorFunction[IRP_MJ_CREATE_NAMED_PIPE]   = NpDispatchCreateNamedPipe;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]               = NpDispatchClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP]             = NpDispatchCleanup;
    DriverObject->MajorFunction[IRP_MJ_READ]                = NpDispatchRead;
    DriverObject->MajorFunction[IRP_MJ_WRITE]               = NpDispatchWrite;
    DriverObject->MajorFunction[IRP_MJ_FILE_SYSTEM_CONTROL] = NpDispatchFsControl;
    DriverObject->MajorFunction[IRP_MJ_QUERY_INFORMATION]   = NpDispatchQueryInfo;
    DriverObject->MajorFunction[IRP_MJ_SET_INFORMATION]     = NpDispatchSetInfo;
    DriverObject->MajorFunction[IRP_MJ_FLUSH_BUFFERS]       = NpDispatchFlush;

    RtlInitUnicodeString(&devName, L"\\Device\\NamedPipe");
    st = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_NAMED_PIPE, 0, FALSE, &gNpDevice);
    if (!NT_SUCCESS(st)) {
        DbgPrint("NPFS_LITE: IoCreateDevice failed 0x%08X\n", st);
        return st;
    }

    gNpDevice->Flags |= DO_BUFFERED_IO | DO_LONG_TERM_REQUESTS;
    gNpDevice->Flags &= ~DO_DEVICE_INITIALIZING;

    /* Create \DosDevices\PIPE -> \Device\NamedPipe for Win32 \\.\pipe\<name> */
    RtlInitUnicodeString(&linkName, L"\\DosDevices\\PIPE");
    IoCreateSymbolicLink(&linkName, &devName);

    DbgPrint("NPFS_LITE: \\Device\\NamedPipe (\\DosDevices\\PIPE) online\n");
    return STATUS_SUCCESS;
}
