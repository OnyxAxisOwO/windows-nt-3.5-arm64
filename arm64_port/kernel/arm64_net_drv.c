/*++
 * ARM64 Kernel TCP/IP Network Driver (\Device\Arm64Net -> \DosDevices\Arm64Net)
 * Backed by VirtIO-Net (virtio_net.c) + Official Embedded lwIP 2.2.1 (BSD)
 * Windows NT 3.5 (Build 782) ARM64 Port
 *
 * Architecture:
 *   - Single kernel Arm64NetWorkerThread exclusively owns all lwIP raw-API state
 *     (NO_SYS=1 -> zero lwIP lock contention, deterministic TCP/DHCP/ARP/DNS).
 *   - Every Win32 SOCKET is a real NT FILE_OBJECT on \Device\Arm64Net (supports
 *     IRP_MJ_READ/WRITE, async STATUS_PENDING IRPs, cancel routines, IOCP via
 *     IoCompleteRequest, and direct kernel-to-user KeSetEvent for WSAEventSelect!).
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ntos.h"
#include "zwapi.h"
#include "virtio_net.h"
#include "virtio_rng.h"
#include "arm64_net_ioctl.h"

#include "lwip/init.h"
#include "lwip/sys.h"
#include "lwip/netif.h"
#include "lwip/etharp.h"
#include "lwip/dhcp.h"
#include "lwip/dns.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"
#include "lwip/pbuf.h"
#include "lwip/timeouts.h"
#include "lwip/ip4_addr.h"
#include "netif/ethernet.h"

extern BOOLEAN MmArm64ValidateUserBuffer(IN PVOID Address, IN ULONG Length, IN BOOLEAN WriteAccess);
extern POBJECT_TYPE ExEventObjectType;
extern POBJECT_TYPE IoFileObjectType;

#define ANET_SOCK_MAGIC        0x4E455453UL /* 'NETS' */
#define ANET_IRP_CTX(irp)      (IoGetCurrentIrpStackLocation(irp)->Parameters.DeviceIoControl.Type3InputBuffer)
#define ANET_TCP_RXBUF_CAP     (256UL * 1024UL)
#define ANET_ACCEPT_Q_MAX      32U
#define ANET_UDP_Q_MAX         64U
#define ANET_DNS_TIMEOUT_MS    8000UL

typedef enum _ANET_SOCK_STATE {
    SockStateUnbound    = 0,
    SockStateBound      = 1,
    SockStateListening  = 2,
    SockStateConnecting = 3,
    SockStateConnected  = 4,
    SockStateClosed     = 5
} ANET_SOCK_STATE;

typedef struct _ANET_UDP_PKT {
    ULONG  SrcIpNet;
    USHORT SrcPortHost;
    USHORT Len;
    UCHAR  Data[1];
} ANET_UDP_PKT;

typedef struct _ANET_SOCKET {
    ULONG           Magic;
    LONG            RefCount;
    BOOLEAN         Closing;

    ULONG           Family;      /* ANET_AF_INET / ANET_AF_INET6 */
    ULONG           Type;        /* ANET_SOCK_STREAM / ANET_SOCK_DGRAM */
    ULONG           Protocol;
    ANET_SOCK_STATE State;

    /* Options */
    BOOLEAN         NonBlocking;
    BOOLEAN         ReuseAddr;
    BOOLEAN         TcpNoDelay;
    BOOLEAN         KeepAlive;
    BOOLEAN         Broadcast;
    BOOLEAN         Ipv6Only;
    ULONG           RcvBufHint;
    ULONG           SndBufHint;
    ULONG           Ttl;
    ULONG           LingerVal;
    ULONG           RcvTimeoMs;
    ULONG           SndTimeoMs;

    /* lwIP PCBs (owned strictly by Arm64NetWorkerThread) */
    struct tcp_pcb *TcpPcb;
    struct udp_pcb *UdpPcb;

    /* Cached endpoints */
    ULONG           LocalIpNet;
    USHORT          LocalPortHost;
    ULONG           PeerIpNet;
    USHORT          PeerPortHost;
    BOOLEAN         HasPeer;

    /* TCP stream receive ring buffer */
    PUCHAR          RxBuf;
    ULONG           RxCap;
    ULONG           RxHead;
    ULONG           RxTail;
    ULONG           RxCount;
    BOOLEAN         PeerFin;
    BOOLEAN         ShutRead;
    BOOLEAN         ShutWrite;
    ULONG           LastError; /* WinSock error code (SO_ERROR) */

    /* Pending accepted PCBs (for listening TCP sockets) */
    struct tcp_pcb *AcceptQ[ANET_ACCEPT_Q_MAX];
    ULONG           AcceptHead;
    ULONG           AcceptTail;
    ULONG           AcceptCount;

    /* Incoming UDP datagram queue */
    ANET_UDP_PKT   *UdpQ[ANET_UDP_Q_MAX];
    ULONG           UdpHead;
    ULONG           UdpTail;
    ULONG           UdpCount;

    /* WSAEventSelect state */
    PKEVENT         WsaEventObj;
    ULONG           WsaEventMask;
    ULONG           WsaPendingEvents;
    ULONG           WsaErrorCodes[ANET_FD_MAX_EVENTS];

    /* Pending async IRPs waiting on this socket */
    PIRP            PendingConnectIrp;
    PUCHAR          ConnectInitialData;
    ULONG           ConnectInitialLen;
    LIST_ENTRY      PendingAcceptIrps;
    LIST_ENTRY      PendingReadIrps;
    LIST_ENTRY      PendingWriteIrps;
    LIST_ENTRY      PendingRecvFromIrps;
} ANET_SOCKET, *PANET_SOCKET;

typedef struct _ANET_POLL_WAITER {
    LIST_ENTRY    ListEntry;
    PIRP          Irp;
    ULONG         Count;
    ULONG         DeadlineMs;
    BOOLEAN       Infinite;
    PFILE_OBJECT  Files[ANET_POLL_MAX_FDS];
    PANET_SOCKET  Socks[ANET_POLL_MAX_FDS];
} ANET_POLL_WAITER;

typedef struct _ANET_DNS_WAITER {
    LIST_ENTRY ListEntry;
    PIRP       Irp;
    CHAR       Hostname[256];
    ULONG      StartMs;
    BOOLEAN    QueryIssued;
} ANET_DNS_WAITER;

typedef struct _ANET_CLEANUP_ITEM {
    LIST_ENTRY   ListEntry;
    PANET_SOCKET Sock;
    KEVENT       DoneEvent;
} ANET_CLEANUP_ITEM;

/* Driver global state */
static PDEVICE_OBJECT gNetDevice = NULL;
static KSPIN_LOCK     gNetIrpLock;
static KSPIN_LOCK     gNetInfoLock;
static KEVENT         gNetWakeEvent;
static LIST_ENTRY     gNetCmdIrps;
static LIST_ENTRY     gNetCleanupItems;
static LIST_ENTRY     gNetPendingPolls;
static LIST_ENTRY     gNetPendingDns;

static struct netif   gVnetIf;
static BOOLEAN        gNetifUp = FALSE;
static BOOLEAN        gDhcpLogged = FALSE;
static ANET_INFO_OUT  gNetInfoSnap;

/* Forward declarations */
static VOID NetEvalPollWaiters(VOID);
static VOID NetSignalWsaEvent(PANET_SOCKET S, ULONG Bit, ULONG WsaErr);
static VOID NetSockDrainPendingReads(PANET_SOCKET S);
static VOID NetSockDrainPendingWrites(PANET_SOCKET S);
static VOID NetSockDrainPendingAccepts(PANET_SOCKET S);
static VOID NetSockDrainPendingRecvFrom(PANET_SOCKET S);

/* ============================================================================
 * Utilities & lwIP Error Translation
 * ============================================================================ */

static ULONG NetLwipErrToWsa(err_t err) {
    switch (err) {
        case ERR_OK:         return ANET_WSA_OK;
        case ERR_MEM:        return ANET_WSAENOBUFS;
        case ERR_BUF:        return ANET_WSAENOBUFS;
        case ERR_TIMEOUT:    return ANET_WSAETIMEDOUT;
        case ERR_RTE:        return ANET_WSAENETUNREACH;
        case ERR_INPROGRESS: return ANET_WSAEWOULDBLOCK;
        case ERR_VAL:        return ANET_WSAEINVAL;
        case ERR_WOULDBLOCK: return ANET_WSAEWOULDBLOCK;
        case ERR_USE:        return ANET_WSAEADDRINUSE;
        case ERR_ALREADY:    return ANET_WSAEALREADY;
        case ERR_ISCONN:     return ANET_WSAEISCONN;
        case ERR_CONN:       return ANET_WSAENOTCONN;
        case ERR_ABRT:       return ANET_WSAECONNABORTED;
        case ERR_RST:        return ANET_WSAECONNRESET;
        case ERR_CLSD:       return ANET_WSAECONNRESET;
        case ERR_ARG:        return ANET_WSAEINVAL;
        default:             return ANET_WSAECONNREFUSED;
    }
}

static NTSTATUS NetWsaToNtStatus(ULONG wsa) {
    switch (wsa) {
        case ANET_WSA_OK:          return STATUS_SUCCESS;
        case ANET_WSAECONNRESET:   return STATUS_CONNECTION_RESET;
        case ANET_WSAECONNABORTED: return STATUS_CONNECTION_ABORTED;
        case ANET_WSAECONNREFUSED: return STATUS_CONNECTION_REFUSED;
        case ANET_WSAETIMEDOUT:    return STATUS_IO_TIMEOUT;
        case ANET_WSAENOTCONN:     return STATUS_INVALID_CONNECTION;
        case ANET_WSAEINVAL:       return STATUS_INVALID_PARAMETER;
        case ANET_WSAENOBUFS:      return STATUS_INSUFFICIENT_RESOURCES;
        case ANET_WSAENETUNREACH:  return STATUS_NETWORK_UNREACHABLE;
        case ANET_WSAEADDRINUSE:   return STATUS_ADDRESS_ALREADY_EXISTS;
        default:                   return STATUS_UNSUCCESSFUL;
    }
}

static VOID NetSockRef(PANET_SOCKET S) {
    __atomic_add_fetch(&S->RefCount, 1, __ATOMIC_SEQ_CST);
}

static VOID NetSockDeref(PANET_SOCKET S) {
    if (__atomic_sub_fetch(&S->RefCount, 1, __ATOMIC_SEQ_CST) == 0) {
        if (S->RxBuf) ExFreePool(S->RxBuf);
        if (S->ConnectInitialData) ExFreePool(S->ConnectInitialData);
        ExFreePool(S);
    }
}

static VOID NetWakeWorker(VOID) {
    KeSetEvent(&gNetWakeEvent, IO_NETWORK_INCREMENT, FALSE);
}

static BOOLEAN NetTryClaimIrp(PIRP Irp) {
    KIRQL OldIrql;
    KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
    BOOLEAN claimed = (__atomic_exchange_n(&Irp->CancelRoutine, NULL, __ATOMIC_SEQ_CST) != NULL);
    if (claimed) {
        RemoveEntryList(&Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
        InitializeListHead(&Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    }
    KeReleaseSpinLock(&gNetIrpLock, OldIrql);
    return claimed;
}

static VOID NetCancelQueuedIrp(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    KIRQL OldIrql;
    IoReleaseCancelSpinLock(Irp->CancelIrql);

    KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
    RemoveEntryList(&Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    InitializeListHead(&Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    KeReleaseSpinLock(&gNetIrpLock, OldIrql);

    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL && ANET_IRP_CTX(Irp)) {
        ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
        PVOID ctx = ANET_IRP_CTX(Irp);
        ANET_IRP_CTX(Irp) = NULL;
        if (code == IOCTL_NET_ACCEPT || code == IOCTL_NET_EVENT_SELECT ||
            code == IOCTL_NET_ENUM_EVENTS || code == IOCTL_NET_RECVFROM_OVERLAPPED) {
            ObDereferenceObject(ctx);
        } else if (code == IOCTL_NET_POLL) {
            ANET_POLL_WAITER *w = (ANET_POLL_WAITER *)ctx;
            for (ULONG i = 0; i < w->Count; i++) {
                if (w->Files[i]) ObDereferenceObject(w->Files[i]);
            }
            ExFreePool(w);
        }
    }

    Irp->IoStatus.Status = STATUS_CANCELLED;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    NetWakeWorker();
}

static VOID NetCompleteIrp(PIRP Irp, NTSTATUS Status, ULONG Info) {
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Info;
    IoCompleteRequest(Irp, IO_NETWORK_INCREMENT);
}

/* ============================================================================
 * TCP Ring Buffer & WSAEventSelect Helpers (Worker Thread Only)
 * ============================================================================ */

static BOOLEAN NetSockEnsureRxBuf(PANET_SOCKET S) {
    if (S->RxBuf) return TRUE;
    S->RxBuf = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, ANET_TCP_RXBUF_CAP, 'rTeN');
    if (!S->RxBuf) return FALSE;
    S->RxCap   = ANET_TCP_RXBUF_CAP;
    S->RxHead  = 0;
    S->RxTail  = 0;
    S->RxCount = 0;
    return TRUE;
}

static ULONG NetRxWrite(PANET_SOCKET S, const UCHAR *Data, ULONG Len) {
    if (!NetSockEnsureRxBuf(S)) return 0;
    ULONG space = S->RxCap - S->RxCount;
    ULONG n = (Len < space) ? Len : space;
    if (n == 0) return 0;
    ULONG first = S->RxCap - S->RxHead;
    if (first > n) first = n;
    RtlMoveMemory(S->RxBuf + S->RxHead, Data, first);
    if (n > first) {
        RtlMoveMemory(S->RxBuf, Data + first, n - first);
    }
    S->RxHead = (S->RxHead + n) % S->RxCap;
    S->RxCount += n;
    return n;
}

static ULONG NetRxRead(PANET_SOCKET S, UCHAR *Dst, ULONG Len, BOOLEAN Consume) {
    if (!S->RxBuf || S->RxCount == 0) return 0;
    ULONG n = (Len < S->RxCount) ? Len : S->RxCount;
    ULONG first = S->RxCap - S->RxTail;
    if (first > n) first = n;
    if (Dst) {
        RtlMoveMemory(Dst, S->RxBuf + S->RxTail, first);
        if (n > first) {
            RtlMoveMemory(Dst + first, S->RxBuf, n - first);
        }
    }
    if (Consume) {
        S->RxTail = (S->RxTail + n) % S->RxCap;
        S->RxCount -= n;
        if (S->TcpPcb && n > 0) {
            tcp_recved(S->TcpPcb, (u16_t)(n > 65535 ? 65535 : n));
            if (n > 65535) {
                ULONG rem = n - 65535;
                while (rem > 0) {
                    u16_t step = (u16_t)(rem > 65535 ? 65535 : rem);
                    tcp_recved(S->TcpPcb, step);
                    rem -= step;
                }
            }
        }
    }
    return n;
}

static VOID NetSignalWsaEvent(PANET_SOCKET S, ULONG Bit, ULONG WsaErr) {
    if (!S || Bit >= ANET_FD_MAX_EVENTS) return;
    ULONG mask = (1UL << Bit);
    S->WsaPendingEvents |= mask;
    if (WsaErr != 0) {
        S->WsaErrorCodes[Bit] = WsaErr;
    }
    if (S->WsaEventObj && (S->WsaEventMask & mask)) {
        KeSetEvent(S->WsaEventObj, IO_NETWORK_INCREMENT, FALSE);
    }
}

static VOID NetEvaluateInitialWsaEvents(PANET_SOCKET S) {
    if (!S || !S->WsaEventObj || S->WsaEventMask == 0) return;
    BOOLEAN trigger = FALSE;
    if ((S->WsaEventMask & ANET_FD_READ) &&
        ((S->Type == ANET_SOCK_STREAM && S->RxCount > 0) ||
         (S->Type == ANET_SOCK_DGRAM && S->UdpCount > 0))) {
        S->WsaPendingEvents |= ANET_FD_READ;
        trigger = TRUE;
    }
    if ((S->WsaEventMask & ANET_FD_WRITE) &&
        ((S->Type == ANET_SOCK_STREAM && S->State == SockStateConnected && S->TcpPcb && tcp_sndbuf(S->TcpPcb) > 0) ||
         (S->Type == ANET_SOCK_DGRAM))) {
        S->WsaPendingEvents |= ANET_FD_WRITE;
        trigger = TRUE;
    }
    if ((S->WsaEventMask & ANET_FD_ACCEPT) && S->AcceptCount > 0) {
        S->WsaPendingEvents |= ANET_FD_ACCEPT;
        trigger = TRUE;
    }
    if ((S->WsaEventMask & ANET_FD_CLOSE) && (S->PeerFin || S->LastError != 0)) {
        S->WsaPendingEvents |= ANET_FD_CLOSE;
        if (S->LastError != 0) S->WsaErrorCodes[ANET_FD_CLOSE_BIT] = S->LastError;
        trigger = TRUE;
    }
    if ((S->WsaEventMask & S->WsaPendingEvents) != 0) {
        trigger = TRUE;
    }
    if (trigger) {
        KeSetEvent(S->WsaEventObj, IO_NETWORK_INCREMENT, FALSE);
    }
}

/* ============================================================================
 * lwIP Raw Callbacks (Always Invoked Inside Arm64NetWorkerThread)
 * ============================================================================ */

static err_t NetTcpRecvCb(void *arg, struct tcp_pcb *tpcb, struct pbuf *p, err_t err) {
    PANET_SOCKET S = (PANET_SOCKET)arg;
    if (!S || S->Closing) {
        if (p) {
            tcp_recved(tpcb, p->tot_len);
            pbuf_free(p);
        }
        return ERR_OK;
    }

    if (p == NULL) {
        /* Remote peer sent FIN (graceful close) */
        S->PeerFin = TRUE;
        NetSignalWsaEvent(S, ANET_FD_CLOSE_BIT, 0);
        NetSockDrainPendingReads(S);
        NetEvalPollWaiters();
        return ERR_OK;
    }

    if (err != ERR_OK) {
        pbuf_free(p);
        return err;
    }

    if (!NetSockEnsureRxBuf(S) || (S->RxCap - S->RxCount) < p->tot_len) {
        /* Backpressure: tell lwIP to hold the pbuf until app drains RxBuf */
        return ERR_MEM;
    }

    for (struct pbuf *q = p; q != NULL; q = q->next) {
        if (q->len > 0) {
            NetRxWrite(S, (const UCHAR *)q->payload, q->len);
        }
    }
    pbuf_free(p);

    NetSignalWsaEvent(S, ANET_FD_READ_BIT, 0);
    NetSockDrainPendingReads(S);
    NetEvalPollWaiters();
    return ERR_OK;
}

static err_t NetTcpSentCb(void *arg, struct tcp_pcb *tpcb, u16_t len) {
    (VOID)tpcb; (VOID)len;
    PANET_SOCKET S = (PANET_SOCKET)arg;
    if (!S || S->Closing) return ERR_OK;

    NetSignalWsaEvent(S, ANET_FD_WRITE_BIT, 0);
    NetSockDrainPendingWrites(S);
    NetEvalPollWaiters();
    return ERR_OK;
}

static void NetTcpErrCb(void *arg, err_t err) {
    PANET_SOCKET S = (PANET_SOCKET)arg;
    if (!S) return;

    /* lwIP has ALREADY freed TcpPcb before calling err callback! */
    S->TcpPcb = NULL;
    ULONG wsa = NetLwipErrToWsa(err);
    if (S->State == SockStateConnecting && err == ERR_RST) {
        wsa = ANET_WSAECONNREFUSED;
    }
    S->LastError = wsa;

    BOOLEAN wasConnecting = (S->State == SockStateConnecting);
    S->State = SockStateClosed;

    if (wasConnecting) {
        NetSignalWsaEvent(S, ANET_FD_CONNECT_BIT, wsa);
    }
    NetSignalWsaEvent(S, ANET_FD_CLOSE_BIT, wsa);

    if (S->PendingConnectIrp) {
        PIRP cirp = S->PendingConnectIrp;
        S->PendingConnectIrp = NULL;
        if (NetTryClaimIrp(cirp)) {
            ANET_ADDR_IO *out = (ANET_ADDR_IO *)cirp->AssociatedIrp.SystemBuffer;
            PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(cirp);
            ULONG outLen = sp->Parameters.DeviceIoControl.OutputBufferLength;
            if (out && outLen >= sizeof(ANET_ADDR_IO)) {
                out->WsaError = wsa;
                NetCompleteIrp(cirp, NetWsaToNtStatus(wsa), sizeof(ANET_ADDR_IO));
            } else {
                NetCompleteIrp(cirp, NetWsaToNtStatus(wsa), 0);
            }
        }
    }

    NetSockDrainPendingReads(S);
    NetSockDrainPendingWrites(S);
    NetEvalPollWaiters();
}

static err_t NetTcpConnectedCb(void *arg, struct tcp_pcb *tpcb, err_t err) {
    PANET_SOCKET S = (PANET_SOCKET)arg;
    if (!S || S->Closing) {
        tcp_abort(tpcb);
        return ERR_ABRT;
    }

    ULONG wsa = NetLwipErrToWsa(err);
    if (err == ERR_OK) {
        S->State         = SockStateConnected;
        S->LocalIpNet    = ip4_addr_get_u32(&tpcb->local_ip);
        S->LocalPortHost = tpcb->local_port;
        S->PeerIpNet     = ip4_addr_get_u32(&tpcb->remote_ip);
        S->PeerPortHost  = tpcb->remote_port;
        S->HasPeer       = TRUE;
        S->LastError     = 0;

        ULONG sentInit = 0;
        if (S->ConnectInitialData && S->ConnectInitialLen > 0) {
            u16_t space = tcp_sndbuf(tpcb);
            ULONG n = (S->ConnectInitialLen < space) ? S->ConnectInitialLen : space;
            if (n > 0 && tcp_write(tpcb, S->ConnectInitialData, (u16_t)n, TCP_WRITE_FLAG_COPY) == ERR_OK) {
                tcp_output(tpcb);
                sentInit = n;
            }
            ExFreePool(S->ConnectInitialData);
            S->ConnectInitialData = NULL;
            S->ConnectInitialLen = 0;
        }

        NetSignalWsaEvent(S, ANET_FD_CONNECT_BIT, 0);
        NetSignalWsaEvent(S, ANET_FD_WRITE_BIT, 0);

        if (S->PendingConnectIrp) {
            PIRP cirp = S->PendingConnectIrp;
            S->PendingConnectIrp = NULL;
            if (NetTryClaimIrp(cirp)) {
                ANET_ADDR_IO *out = (ANET_ADDR_IO *)cirp->AssociatedIrp.SystemBuffer;
                PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(cirp);
                ULONG outLen = sp->Parameters.DeviceIoControl.OutputBufferLength;
                if (out && outLen >= sizeof(ANET_ADDR_IO)) {
                    out->Ip4NetOrder   = S->LocalIpNet;
                    out->PortHostOrder = S->LocalPortHost;
                    out->WsaError      = 0;
                    out->SendLen       = sentInit;
                    NetCompleteIrp(cirp, STATUS_SUCCESS, sizeof(ANET_ADDR_IO));
                } else {
                    NetCompleteIrp(cirp, STATUS_SUCCESS, sentInit);
                }
            }
        }
    } else {
        S->LastError = wsa;
        S->State = SockStateClosed;
        NetSignalWsaEvent(S, ANET_FD_CONNECT_BIT, wsa);
        if (S->PendingConnectIrp) {
            PIRP cirp = S->PendingConnectIrp;
            S->PendingConnectIrp = NULL;
            if (NetTryClaimIrp(cirp)) {
                ANET_ADDR_IO *out = (ANET_ADDR_IO *)cirp->AssociatedIrp.SystemBuffer;
                PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(cirp);
                if (out && sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ANET_ADDR_IO)) {
                    out->WsaError = wsa;
                    NetCompleteIrp(cirp, NetWsaToNtStatus(wsa), sizeof(ANET_ADDR_IO));
                } else {
                    NetCompleteIrp(cirp, NetWsaToNtStatus(wsa), 0);
                }
            }
        }
    }

    NetEvalPollWaiters();
    return ERR_OK;
}

static err_t NetTcpAcceptCb(void *arg, struct tcp_pcb *newpcb, err_t err) {
    PANET_SOCKET S = (PANET_SOCKET)arg;
    if (!S || S->Closing || err != ERR_OK || !newpcb) {
        if (newpcb) tcp_abort(newpcb);
        return ERR_ABRT;
    }

    if (S->AcceptCount >= ANET_ACCEPT_Q_MAX) {
        tcp_abort(newpcb);
        return ERR_ABRT;
    }

    /* Hold accepted PCB until user calls IOCTL_NET_ACCEPT */
    tcp_arg(newpcb, NULL);
    S->AcceptQ[S->AcceptHead] = newpcb;
    S->AcceptHead = (S->AcceptHead + 1) % ANET_ACCEPT_Q_MAX;
    S->AcceptCount++;

    NetSignalWsaEvent(S, ANET_FD_ACCEPT_BIT, 0);
    NetSockDrainPendingAccepts(S);
    NetEvalPollWaiters();
    return ERR_OK;
}

static void NetUdpRecvCb(
    void *arg,
    struct udp_pcb *upcb,
    struct pbuf *p,
    const ip_addr_t *addr,
    u16_t port
    )
{
    (VOID)upcb;
    PANET_SOCKET S = (PANET_SOCKET)arg;
    if (!p) return;

    if (!S || S->Closing || S->UdpCount >= ANET_UDP_Q_MAX) {
        pbuf_free(p);
        return;
    }

    ULONG dlen = p->tot_len;
    ANET_UDP_PKT *pkt = (ANET_UDP_PKT *)ExAllocatePoolWithTag(
        NonPagedPool, FIELD_OFFSET(ANET_UDP_PKT, Data) + dlen, 'uTeN');
    if (!pkt) {
        pbuf_free(p);
        return;
    }
    pkt->SrcIpNet    = addr ? ip4_addr_get_u32(addr) : 0;
    pkt->SrcPortHost = port;
    pkt->Len         = (USHORT)(dlen > 65535 ? 65535 : dlen);
    pbuf_copy_partial(p, pkt->Data, pkt->Len, 0);
    pbuf_free(p);

    S->UdpQ[S->UdpHead] = pkt;
    S->UdpHead = (S->UdpHead + 1) % ANET_UDP_Q_MAX;
    S->UdpCount++;

    NetSignalWsaEvent(S, ANET_FD_READ_BIT, 0);
    NetSockDrainPendingRecvFrom(S);
    NetSockDrainPendingReads(S);
    NetEvalPollWaiters();
}

/* ============================================================================
 * Pending Socket IRP Drainers (Worker Thread Only)
 * ============================================================================ */

static VOID NetSockDrainPendingAccepts(PANET_SOCKET S) {
    while (S->AcceptCount > 0 || S->Closing) {
        PIRP irp = NULL;
        KIRQL OldIrql;
        KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
        while (!IsListEmpty(&S->PendingAcceptIrps)) {
            PLIST_ENTRY ent = RemoveHeadList(&S->PendingAcceptIrps);
            InitializeListHead(ent);
            PIRP cand = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
            if (__atomic_exchange_n(&cand->CancelRoutine, NULL, __ATOMIC_SEQ_CST) != NULL) {
                irp = cand;
                break;
            }
        }
        KeReleaseSpinLock(&gNetIrpLock, OldIrql);
        if (!irp) break;

        PFILE_OBJECT childFo = (PFILE_OBJECT)ANET_IRP_CTX(irp);
        ANET_IRP_CTX(irp) = NULL;
        ANET_ACCEPT_IO *io = (ANET_ACCEPT_IO *)irp->AssociatedIrp.SystemBuffer;

        if (S->Closing || S->AcceptCount == 0 || !childFo || !childFo->FsContext) {
            if (childFo) ObDereferenceObject(childFo);
            if (io) io->WsaError = ANET_WSAEINTR;
            NetCompleteIrp(irp, STATUS_CANCELLED, 0);
            continue;
        }

        struct tcp_pcb *newpcb = S->AcceptQ[S->AcceptTail];
        S->AcceptQ[S->AcceptTail] = NULL;
        S->AcceptTail = (S->AcceptTail + 1) % ANET_ACCEPT_Q_MAX;
        S->AcceptCount--;

        PANET_SOCKET child = (PANET_SOCKET)childFo->FsContext;
        if (child->TcpPcb) {
            tcp_arg(child->TcpPcb, NULL);
            tcp_close(child->TcpPcb);
        }
        child->Family        = S->Family;
        child->Type          = ANET_SOCK_STREAM;
        child->Protocol      = ANET_IPPROTO_TCP;
        child->State         = SockStateConnected;
        child->TcpPcb        = newpcb;
        child->LocalIpNet    = ip4_addr_get_u32(&newpcb->local_ip);
        child->LocalPortHost = newpcb->local_port;
        child->PeerIpNet     = ip4_addr_get_u32(&newpcb->remote_ip);
        child->PeerPortHost  = newpcb->remote_port;
        child->HasPeer       = TRUE;

        tcp_arg(newpcb, child);
        tcp_recv(newpcb, NetTcpRecvCb);
        tcp_sent(newpcb, NetTcpSentCb);
        tcp_err(newpcb, NetTcpErrCb);
        if (S->TcpPcb) {
            tcp_accepted(S->TcpPcb);
        }

        if (io && IoGetCurrentIrpStackLocation(irp)->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ANET_ACCEPT_IO)) {
            io->WsaError           = 0;
            io->PeerIp4NetOrder    = child->PeerIpNet;
            io->PeerPortHostOrder  = child->PeerPortHost;
            io->LocalIp4NetOrder   = child->LocalIpNet;
            io->LocalPortHostOrder = child->LocalPortHost;
            ObDereferenceObject(childFo);
            NetCompleteIrp(irp, STATUS_SUCCESS, sizeof(ANET_ACCEPT_IO));
        } else {
            ObDereferenceObject(childFo);
            NetCompleteIrp(irp, STATUS_SUCCESS, 0);
        }
    }
}

static VOID NetSockDrainPendingReads(PANET_SOCKET S) {
    for (;;) {
        BOOLEAN hasData = (S->Type == ANET_SOCK_STREAM) ? (S->RxCount > 0) : (S->UdpCount > 0);
        BOOLEAN isDone  = S->Closing || S->PeerFin || S->ShutRead || (S->LastError != 0) ||
                          (S->Type == ANET_SOCK_STREAM && S->State == SockStateClosed);
        if (!hasData && !isDone) break;

        PIRP irp = NULL;
        KIRQL OldIrql;
        KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
        while (!IsListEmpty(&S->PendingReadIrps)) {
            PLIST_ENTRY ent = RemoveHeadList(&S->PendingReadIrps);
            InitializeListHead(ent);
            PIRP cand = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
            if (__atomic_exchange_n(&cand->CancelRoutine, NULL, __ATOMIC_SEQ_CST) != NULL) {
                irp = cand;
                break;
            }
        }
        KeReleaseSpinLock(&gNetIrpLock, OldIrql);
        if (!irp) break;

        PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
        if (sp->MajorFunction == IRP_MJ_READ) {
            ULONG maxLen = sp->Parameters.Read.Length;
            PUCHAR dst = (PUCHAR)irp->AssociatedIrp.SystemBuffer;
            if (S->Type == ANET_SOCK_STREAM) {
                if (S->RxCount > 0) {
                    ULONG n = NetRxRead(S, dst, maxLen, TRUE);
                    NetCompleteIrp(irp, STATUS_SUCCESS, n);
                } else if (S->PeerFin || S->ShutRead) {
                    NetCompleteIrp(irp, STATUS_SUCCESS, 0);
                } else {
                    NetCompleteIrp(irp, NetWsaToNtStatus(S->LastError ? S->LastError : ANET_WSAECONNRESET), 0);
                }
            } else {
                /* Connected UDP read */
                if (S->UdpCount > 0) {
                    ANET_UDP_PKT *pkt = S->UdpQ[S->UdpTail];
                    S->UdpQ[S->UdpTail] = NULL;
                    S->UdpTail = (S->UdpTail + 1) % ANET_UDP_Q_MAX;
                    S->UdpCount--;
                    ULONG n = (pkt->Len < maxLen) ? pkt->Len : maxLen;
                    if (dst && n > 0) RtlMoveMemory(dst, pkt->Data, n);
                    ExFreePool(pkt);
                    NetCompleteIrp(irp, STATUS_SUCCESS, n);
                } else {
                    NetCompleteIrp(irp, STATUS_CANCELLED, 0);
                }
            }
        } else {
            /* IOCTL_NET_RECV */
            ULONG outLen = sp->Parameters.DeviceIoControl.OutputBufferLength;
            ANET_RECV_HDR *hdr = (ANET_RECV_HDR *)irp->AssociatedIrp.SystemBuffer;
            ULONG flags = (ULONG)(ULONG_PTR)ANET_IRP_CTX(irp);
            ULONG maxPayload = (outLen > sizeof(ANET_RECV_HDR)) ? (outLen - sizeof(ANET_RECV_HDR)) : 0;
            BOOLEAN peek = (BOOLEAN)((flags & ANET_MSG_PEEK) != 0);

            if (S->Type == ANET_SOCK_STREAM) {
                if (S->RxCount > 0) {
                    ULONG n = NetRxRead(S, (PUCHAR)(hdr + 1), maxPayload, !peek);
                    hdr->WsaError = 0;
                    hdr->BytesRead = n;
                    NetCompleteIrp(irp, STATUS_SUCCESS, sizeof(ANET_RECV_HDR) + n);
                } else if (S->PeerFin || S->ShutRead) {
                    hdr->WsaError = 0;
                    hdr->BytesRead = 0;
                    NetCompleteIrp(irp, STATUS_SUCCESS, sizeof(ANET_RECV_HDR));
                } else {
                    hdr->WsaError = S->LastError ? S->LastError : ANET_WSAECONNRESET;
                    hdr->BytesRead = 0;
                    NetCompleteIrp(irp, STATUS_SUCCESS, sizeof(ANET_RECV_HDR));
                }
            } else if (S->UdpCount > 0) {
                ANET_UDP_PKT *pkt = S->UdpQ[S->UdpTail];
                ULONG n = (pkt->Len < maxPayload) ? pkt->Len : maxPayload;
                if (n > 0) RtlMoveMemory((PUCHAR)(hdr + 1), pkt->Data, n);
                if (!peek) {
                    S->UdpQ[S->UdpTail] = NULL;
                    S->UdpTail = (S->UdpTail + 1) % ANET_UDP_Q_MAX;
                    S->UdpCount--;
                    ExFreePool(pkt);
                }
                hdr->WsaError = 0;
                hdr->BytesRead = n;
                NetCompleteIrp(irp, STATUS_SUCCESS, sizeof(ANET_RECV_HDR) + n);
            } else {
                hdr->WsaError = ANET_WSAEINTR;
                hdr->BytesRead = 0;
                NetCompleteIrp(irp, STATUS_SUCCESS, sizeof(ANET_RECV_HDR));
            }
        }
    }
}

static VOID NetSockDrainPendingWrites(PANET_SOCKET S) {
    for (;;) {
        BOOLEAN canWrite = (S->TcpPcb != NULL && S->State == SockStateConnected && tcp_sndbuf(S->TcpPcb) > 0);
        BOOLEAN isError  = S->Closing || S->ShutWrite || (S->LastError != 0) || (S->TcpPcb == NULL);
        if (!canWrite && !isError) break;

        PIRP irp = NULL;
        KIRQL OldIrql;
        KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
        while (!IsListEmpty(&S->PendingWriteIrps)) {
            PLIST_ENTRY ent = RemoveHeadList(&S->PendingWriteIrps);
            InitializeListHead(ent);
            PIRP cand = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
            if (__atomic_exchange_n(&cand->CancelRoutine, NULL, __ATOMIC_SEQ_CST) != NULL) {
                irp = cand;
                break;
            }
        }
        KeReleaseSpinLock(&gNetIrpLock, OldIrql);
        if (!irp) break;

        PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
        if (sp->MajorFunction == IRP_MJ_WRITE) {
            if (!canWrite) {
                NetCompleteIrp(irp, NetWsaToNtStatus(S->LastError ? S->LastError : ANET_WSAECONNRESET), 0);
                continue;
            }
            ULONG reqLen = sp->Parameters.Write.Length;
            const UCHAR *src = (const UCHAR *)irp->AssociatedIrp.SystemBuffer;
            u16_t avail = tcp_sndbuf(S->TcpPcb);
            ULONG chunk = (reqLen < (ULONG)avail) ? reqLen : (ULONG)avail;
            if (chunk > 32768UL) chunk = 32768UL;
            err_t e = tcp_write(S->TcpPcb, src, (u16_t)chunk, TCP_WRITE_FLAG_COPY);
            if (e == ERR_OK) {
                tcp_output(S->TcpPcb);
                NetCompleteIrp(irp, STATUS_SUCCESS, chunk);
            } else {
                NetCompleteIrp(irp, NetWsaToNtStatus(NetLwipErrToWsa(e)), 0);
            }
        } else {
            /* IOCTL_NET_SEND */
            ANET_SEND_HDR *in = (ANET_SEND_HDR *)irp->AssociatedIrp.SystemBuffer;
            ANET_SEND_OUT *out = (ANET_SEND_OUT *)irp->AssociatedIrp.SystemBuffer;
            if (!canWrite) {
                out->WsaError = S->LastError ? S->LastError : ANET_WSAECONNRESET;
                out->BytesSent = 0;
                NetCompleteIrp(irp, STATUS_SUCCESS, sizeof(ANET_SEND_OUT));
                continue;
            }
            ULONG reqLen = in->DataLen;
            const UCHAR *src = (const UCHAR *)(in + 1);
            u16_t avail = tcp_sndbuf(S->TcpPcb);
            ULONG chunk = (reqLen < (ULONG)avail) ? reqLen : (ULONG)avail;
            if (chunk > 32768UL) chunk = 32768UL;
            err_t e = tcp_write(S->TcpPcb, src, (u16_t)chunk, TCP_WRITE_FLAG_COPY);
            if (e == ERR_OK) {
                tcp_output(S->TcpPcb);
                out->WsaError = 0;
                out->BytesSent = chunk;
            } else {
                out->WsaError = NetLwipErrToWsa(e);
                out->BytesSent = 0;
            }
            NetCompleteIrp(irp, STATUS_SUCCESS, sizeof(ANET_SEND_OUT));
        }
    }
}

static VOID NetSockDrainPendingRecvFrom(PANET_SOCKET S) {
    while (S->UdpCount > 0 || S->Closing) {
        PIRP irp = NULL;
        KIRQL OldIrql;
        KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
        while (!IsListEmpty(&S->PendingRecvFromIrps)) {
            PLIST_ENTRY ent = RemoveHeadList(&S->PendingRecvFromIrps);
            InitializeListHead(ent);
            PIRP cand = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
            if (__atomic_exchange_n(&cand->CancelRoutine, NULL, __ATOMIC_SEQ_CST) != NULL) {
                irp = cand;
                break;
            }
        }
        KeReleaseSpinLock(&gNetIrpLock, OldIrql);
        if (!irp) break;

        PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
        ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;

        if (code == IOCTL_NET_RECVFROM_OVERLAPPED) {
            PEPROCESS proc = (PEPROCESS)ANET_IRP_CTX(irp);
            ANET_IRP_CTX(irp) = NULL;
            ANET_RECVFROM_OV_IN *req = (ANET_RECVFROM_OV_IN *)irp->AssociatedIrp.SystemBuffer;

            if (S->Closing || S->UdpCount == 0 || !proc || !req) {
                if (proc) ObDereferenceObject(proc);
                NetCompleteIrp(irp, STATUS_CANCELLED, 0);
                continue;
            }

            ANET_UDP_PKT *pkt = S->UdpQ[S->UdpTail];
            BOOLEAN peek = (BOOLEAN)((req->Flags & ANET_MSG_PEEK) != 0);
            ULONG n = (pkt->Len < req->BufLen) ? pkt->Len : req->BufLen;

            KeAttachProcess(&proc->Pcb);
            NTSTATUS cstatus = STATUS_SUCCESS;
            if (n > 0) {
                if (MmArm64ValidateUserBuffer((PVOID)(ULONG_PTR)req->UserBufVa, n, TRUE)) {
                    RtlMoveMemory((PVOID)(ULONG_PTR)req->UserBufVa, pkt->Data, n);
                } else {
                    cstatus = STATUS_ACCESS_VIOLATION;
                }
            }
            if (NT_SUCCESS(cstatus) && req->UserSrcIpVa) {
                if (MmArm64ValidateUserBuffer((PVOID)(ULONG_PTR)req->UserSrcIpVa, sizeof(ULONG), TRUE)) {
                    *(ULONG *)(ULONG_PTR)req->UserSrcIpVa = pkt->SrcIpNet;
                }
            }
            if (NT_SUCCESS(cstatus) && req->UserSrcPortVa) {
                if (MmArm64ValidateUserBuffer((PVOID)(ULONG_PTR)req->UserSrcPortVa, sizeof(USHORT), TRUE)) {
                    *(USHORT *)(ULONG_PTR)req->UserSrcPortVa = PP_HTONS(pkt->SrcPortHost);
                }
            }
            KeDetachProcess();
            ObDereferenceObject(proc);

            if (!peek) {
                S->UdpQ[S->UdpTail] = NULL;
                S->UdpTail = (S->UdpTail + 1) % ANET_UDP_Q_MAX;
                S->UdpCount--;
                ExFreePool(pkt);
            }
            NetCompleteIrp(irp, cstatus, NT_SUCCESS(cstatus) ? n : 0);
        } else {
            /* Buffered IOCTL_NET_RECVFROM */
            ULONG outLen = sp->Parameters.DeviceIoControl.OutputBufferLength;
            ANET_RECVFROM_HDR *hdr = (ANET_RECVFROM_HDR *)irp->AssociatedIrp.SystemBuffer;
            ULONG flags = (ULONG)(ULONG_PTR)ANET_IRP_CTX(irp);
            BOOLEAN peek = (BOOLEAN)((flags & ANET_MSG_PEEK) != 0);

            if (S->Closing || S->UdpCount == 0) {
                hdr->WsaError = ANET_WSAEINTR;
                hdr->BytesRead = 0;
                NetCompleteIrp(irp, STATUS_SUCCESS, sizeof(ANET_RECVFROM_HDR));
                continue;
            }
            ANET_UDP_PKT *pkt = S->UdpQ[S->UdpTail];
            ULONG maxPayload = (outLen > sizeof(ANET_RECVFROM_HDR)) ? (outLen - sizeof(ANET_RECVFROM_HDR)) : 0;
            ULONG n = (pkt->Len < maxPayload) ? pkt->Len : maxPayload;
            hdr->WsaError         = (pkt->Len > maxPayload) ? ANET_WSAEMSGSIZE : 0;
            hdr->BytesRead        = n;
            hdr->SrcIp4NetOrder   = pkt->SrcIpNet;
            hdr->SrcPortHostOrder = pkt->SrcPortHost;
            if (n > 0) RtlMoveMemory((PUCHAR)(hdr + 1), pkt->Data, n);
            if (!peek) {
                S->UdpQ[S->UdpTail] = NULL;
                S->UdpTail = (S->UdpTail + 1) % ANET_UDP_Q_MAX;
                S->UdpCount--;
                ExFreePool(pkt);
            }
            NetCompleteIrp(irp, STATUS_SUCCESS, sizeof(ANET_RECVFROM_HDR) + n);
        }
    }
}

/* ============================================================================
 * Poll / Select & Async DNS Waiters (Worker Thread Only)
 * ============================================================================ */

static ULONG NetComputePollRevents(PANET_SOCKET S, ULONG ReqEvents) {
    if (!S || S->Closing) return ANET_POLLNVAL;
    ULONG rev = 0;

    if (S->Type == ANET_SOCK_STREAM) {
        if (S->State == SockStateListening) {
            if ((ReqEvents & ANET_POLLIN) && S->AcceptCount > 0) rev |= ANET_POLLIN;
        } else if (S->State == SockStateConnecting) {
            /* Waiting for connect to complete */
        } else if (S->State == SockStateConnected) {
            if ((ReqEvents & ANET_POLLIN) && (S->RxCount > 0 || S->PeerFin)) rev |= ANET_POLLIN;
            if ((ReqEvents & ANET_POLLOUT) && S->TcpPcb && tcp_sndbuf(S->TcpPcb) > 0 && !S->ShutWrite) rev |= ANET_POLLOUT;
            if (S->PeerFin) rev |= ANET_POLLHUP;
            if (S->LastError != 0) rev |= ANET_POLLERR;
        } else if (S->State == SockStateClosed) {
            if (S->LastError != 0) rev |= ANET_POLLERR;
            if (S->PeerFin || S->RxCount > 0) {
                if (ReqEvents & ANET_POLLIN) rev |= ANET_POLLIN;
                rev |= ANET_POLLHUP;
            }
        }
    } else if (S->Type == ANET_SOCK_DGRAM) {
        if ((ReqEvents & ANET_POLLIN) && S->UdpCount > 0) rev |= ANET_POLLIN;
        if (ReqEvents & ANET_POLLOUT) rev |= ANET_POLLOUT;
        if (S->LastError != 0) rev |= ANET_POLLERR;
    }

    return rev;
}

static VOID NetFreePollWaiter(ANET_POLL_WAITER *W) {
    for (ULONG i = 0; i < W->Count; i++) {
        if (W->Files[i]) ObDereferenceObject(W->Files[i]);
    }
    ExFreePool(W);
}

static VOID NetEvalPollWaiters(VOID) {
    ULONG now = sys_now();
    PLIST_ENTRY cur = gNetPendingPolls.Flink;
    while (cur != &gNetPendingPolls) {
        ANET_POLL_WAITER *w = CONTAINING_RECORD(cur, ANET_POLL_WAITER, ListEntry);
        cur = cur->Flink;

        /* Check if IRP was already cancelled */
        if (w->Irp->Cancel) {
            RemoveEntryList(&w->ListEntry);
            if (NetTryClaimIrp(w->Irp)) {
                NetCompleteIrp(w->Irp, STATUS_CANCELLED, 0);
            }
            NetFreePollWaiter(w);
            continue;
        }

        ANET_POLL_IO *io = (ANET_POLL_IO *)w->Irp->AssociatedIrp.SystemBuffer;
        ULONG ready = 0;
        for (ULONG i = 0; i < w->Count; i++) {
            ULONG rev = NetComputePollRevents(w->Socks[i], io->Entries[i].Events);
            io->Entries[i].REvents = rev;
            if (rev != 0) ready++;
        }

        BOOLEAN expired = (!w->Infinite && (LONG)(now - w->DeadlineMs) >= 0);
        if (ready > 0 || expired) {
            RemoveEntryList(&w->ListEntry);
            if (NetTryClaimIrp(w->Irp)) {
                io->ReadyCount = ready;
                io->WsaError = 0;
                NetCompleteIrp(w->Irp, STATUS_SUCCESS, sizeof(ANET_POLL_IO));
            }
            NetFreePollWaiter(w);
        }
    }
}

static void NetDnsFoundCb(const char *name, const ip_addr_t *ipaddr, void *callback_arg) {
    (VOID)name;
    ANET_DNS_WAITER *dw = (ANET_DNS_WAITER *)callback_arg;
    if (!dw) return;

    /* Find dw on gNetPendingDns (it may have timed out or been cancelled already) */
    BOOLEAN found = FALSE;
    for (PLIST_ENTRY e = gNetPendingDns.Flink; e != &gNetPendingDns; e = e->Flink) {
        if (CONTAINING_RECORD(e, ANET_DNS_WAITER, ListEntry) == dw) {
            found = TRUE;
            break;
        }
    }
    if (!found) return;

    RemoveEntryList(&dw->ListEntry);
    if (NetTryClaimIrp(dw->Irp)) {
        ANET_DNS_IO *io = (ANET_DNS_IO *)dw->Irp->AssociatedIrp.SystemBuffer;
        if (ipaddr != NULL) {
            io->WsaError = 0;
            io->AddrCount = 1;
            io->AddrsNetOrder[0] = ip4_addr_get_u32(ipaddr);
        } else {
            io->WsaError = ANET_WSAHOST_NOT_FOUND;
            io->AddrCount = 0;
        }
        NetCompleteIrp(dw->Irp, STATUS_SUCCESS, sizeof(ANET_DNS_IO));
    }
    ExFreePool(dw);
}

static VOID NetPumpPendingDns(VOID) {
    ULONG now = sys_now();
    PLIST_ENTRY cur = gNetPendingDns.Flink;
    while (cur != &gNetPendingDns) {
        ANET_DNS_WAITER *dw = CONTAINING_RECORD(cur, ANET_DNS_WAITER, ListEntry);
        cur = cur->Flink;

        if (dw->Irp->Cancel) {
            RemoveEntryList(&dw->ListEntry);
            if (NetTryClaimIrp(dw->Irp)) {
                NetCompleteIrp(dw->Irp, STATUS_CANCELLED, 0);
            }
            ExFreePool(dw);
            continue;
        }

        if (!dw->QueryIssued) {
            /* Wait briefly for DHCP to bind DNS server, up to 3 seconds */
            BOOLEAN hasDns = !ip_addr_isany(dns_getserver(0));
            if (hasDns || (now - dw->StartMs) >= 3000UL) {
                if (!hasDns) {
                    /* Fallback to QEMU SLIRP DNS 10.0.2.3 if DHCP didn't provide one yet */
                    ip_addr_t fallback;
                    IP4_ADDR(&fallback, 10, 0, 2, 3);
                    dns_setserver(0, &fallback);
                }
                dw->QueryIssued = TRUE;
                ip_addr_t resolved;
                err_t e = dns_gethostbyname(dw->Hostname, &resolved, NetDnsFoundCb, dw);
                if (e == ERR_OK) {
                    RemoveEntryList(&dw->ListEntry);
                    if (NetTryClaimIrp(dw->Irp)) {
                        ANET_DNS_IO *io = (ANET_DNS_IO *)dw->Irp->AssociatedIrp.SystemBuffer;
                        io->WsaError = 0;
                        io->AddrCount = 1;
                        io->AddrsNetOrder[0] = ip4_addr_get_u32(&resolved);
                        NetCompleteIrp(dw->Irp, STATUS_SUCCESS, sizeof(ANET_DNS_IO));
                    }
                    ExFreePool(dw);
                    continue;
                } else if (e != ERR_INPROGRESS) {
                    RemoveEntryList(&dw->ListEntry);
                    if (NetTryClaimIrp(dw->Irp)) {
                        ANET_DNS_IO *io = (ANET_DNS_IO *)dw->Irp->AssociatedIrp.SystemBuffer;
                        io->WsaError = ANET_WSAHOST_NOT_FOUND;
                        io->AddrCount = 0;
                        NetCompleteIrp(dw->Irp, STATUS_SUCCESS, sizeof(ANET_DNS_IO));
                    }
                    ExFreePool(dw);
                    continue;
                }
            }
        }

        if ((now - dw->StartMs) >= ANET_DNS_TIMEOUT_MS) {
            RemoveEntryList(&dw->ListEntry);
            if (NetTryClaimIrp(dw->Irp)) {
                ANET_DNS_IO *io = (ANET_DNS_IO *)dw->Irp->AssociatedIrp.SystemBuffer;
                io->WsaError = ANET_WSATRY_AGAIN;
                io->AddrCount = 0;
                NetCompleteIrp(dw->Irp, STATUS_SUCCESS, sizeof(ANET_DNS_IO));
            }
            ExFreePool(dw);
        }
    }
}

/* ============================================================================
 * Socket Command Execution (Worker Thread Only)
 * ============================================================================ */

static VOID NetTeardownSocket(PANET_SOCKET S) {
    if (!S) return;
    S->Closing = TRUE;
    S->State = SockStateClosed;

    if (S->TcpPcb) {
        struct tcp_pcb *pcb = S->TcpPcb;
        S->TcpPcb = NULL;
        tcp_arg(pcb, NULL);
        tcp_recv(pcb, NULL);
        tcp_sent(pcb, NULL);
        tcp_err(pcb, NULL);
        tcp_accept(pcb, NULL);
        if (S->RxCount > 0) {
            tcp_abort(pcb);
        } else if (tcp_close(pcb) != ERR_OK) {
            tcp_abort(pcb);
        }
    }
    if (S->UdpPcb) {
        struct udp_pcb *upcb = S->UdpPcb;
        S->UdpPcb = NULL;
        udp_recv(upcb, NULL, NULL);
        udp_remove(upcb);
    }

    while (S->AcceptCount > 0) {
        struct tcp_pcb *apcb = S->AcceptQ[S->AcceptTail];
        S->AcceptQ[S->AcceptTail] = NULL;
        S->AcceptTail = (S->AcceptTail + 1) % ANET_ACCEPT_Q_MAX;
        S->AcceptCount--;
        if (apcb) {
            tcp_arg(apcb, NULL);
            tcp_abort(apcb);
        }
    }

    while (S->UdpCount > 0) {
        ANET_UDP_PKT *pkt = S->UdpQ[S->UdpTail];
        S->UdpQ[S->UdpTail] = NULL;
        S->UdpTail = (S->UdpTail + 1) % ANET_UDP_Q_MAX;
        S->UdpCount--;
        if (pkt) ExFreePool(pkt);
    }

    if (S->PendingConnectIrp) {
        PIRP cirp = S->PendingConnectIrp;
        S->PendingConnectIrp = NULL;
        if (NetTryClaimIrp(cirp)) {
            NetCompleteIrp(cirp, STATUS_CANCELLED, 0);
        }
    }

    NetSockDrainPendingAccepts(S);
    NetSockDrainPendingReads(S);
    NetSockDrainPendingWrites(S);
    NetSockDrainPendingRecvFrom(S);

    if (S->WsaEventObj) {
        ObDereferenceObject(S->WsaEventObj);
        S->WsaEventObj = NULL;
    }
    NetEvalPollWaiters();
}

static BOOLEAN NetEnsurePcb(PANET_SOCKET S) {
    if (S->Type == ANET_SOCK_STREAM) {
        if (!S->TcpPcb) {
            S->TcpPcb = tcp_new();
            if (!S->TcpPcb) return FALSE;
            tcp_arg(S->TcpPcb, S);
            tcp_recv(S->TcpPcb, NetTcpRecvCb);
            tcp_sent(S->TcpPcb, NetTcpSentCb);
            tcp_err(S->TcpPcb, NetTcpErrCb);
            if (S->TcpNoDelay) tcp_nagle_disable(S->TcpPcb);
            if (S->ReuseAddr) ip_set_option(S->TcpPcb, SOF_REUSEADDR);
            if (S->KeepAlive) ip_set_option(S->TcpPcb, SOF_KEEPALIVE);
            if (S->Ttl > 0) S->TcpPcb->ttl = (u8_t)S->Ttl;
        }
        return TRUE;
    } else if (S->Type == ANET_SOCK_DGRAM) {
        if (!S->UdpPcb) {
            S->UdpPcb = udp_new();
            if (!S->UdpPcb) return FALSE;
            udp_recv(S->UdpPcb, NetUdpRecvCb, S);
            if (S->ReuseAddr) ip_set_option(S->UdpPcb, SOF_REUSEADDR);
            if (S->Broadcast) ip_set_option(S->UdpPcb, SOF_BROADCAST);
            if (S->Ttl > 0) S->UdpPcb->ttl = (u8_t)S->Ttl;
        }
        return TRUE;
    }
    return FALSE;
}

static VOID NetQueueSocketIrp(PLIST_ENTRY ListHead, PIRP Irp) {
    KIRQL OldIrql;
    KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
    if (Irp->Cancel) {
        KeReleaseSpinLock(&gNetIrpLock, OldIrql);
        NetCompleteIrp(Irp, STATUS_CANCELLED, 0);
        return;
    }
    IoSetCancelRoutine(Irp, NetCancelQueuedIrp);
    InsertTailList(ListHead, &Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    KeReleaseSpinLock(&gNetIrpLock, OldIrql);
}

static VOID NetHandleWorkerIrp(PIRP Irp) {
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sp->FileObject;
    PANET_SOCKET S = fo ? (PANET_SOCKET)fo->FsContext : NULL;

    if (!S || S->Magic != ANET_SOCK_MAGIC) {
        NetCompleteIrp(Irp, STATUS_INVALID_HANDLE, 0);
        return;
    }

    /* 1. Direct IRP_MJ_READ (overlapped WSARecv / ReadFile) */
    if (sp->MajorFunction == IRP_MJ_READ) {
        ULONG reqLen = sp->Parameters.Read.Length;
        PUCHAR dst = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
        if (reqLen == 0) {
            NetCompleteIrp(Irp, STATUS_SUCCESS, 0);
            return;
        }
        if (S->Type == ANET_SOCK_STREAM) {
            if (S->RxCount > 0) {
                ULONG n = NetRxRead(S, dst, reqLen, TRUE);
                NetCompleteIrp(Irp, STATUS_SUCCESS, n);
                return;
            }
            if (S->PeerFin || S->ShutRead) {
                NetCompleteIrp(Irp, STATUS_SUCCESS, 0);
                return;
            }
            if (S->LastError != 0 || S->State == SockStateClosed) {
                NetCompleteIrp(Irp, NetWsaToNtStatus(S->LastError ? S->LastError : ANET_WSAECONNRESET), 0);
                return;
            }
            NetQueueSocketIrp(&S->PendingReadIrps, Irp);
            return;
        } else {
            if (S->UdpCount > 0) {
                ANET_UDP_PKT *pkt = S->UdpQ[S->UdpTail];
                S->UdpQ[S->UdpTail] = NULL;
                S->UdpTail = (S->UdpTail + 1) % ANET_UDP_Q_MAX;
                S->UdpCount--;
                ULONG n = (pkt->Len < reqLen) ? pkt->Len : reqLen;
                if (dst && n > 0) RtlMoveMemory(dst, pkt->Data, n);
                ExFreePool(pkt);
                NetCompleteIrp(Irp, STATUS_SUCCESS, n);
                return;
            }
            NetQueueSocketIrp(&S->PendingReadIrps, Irp);
            return;
        }
    }

    /* 2. Direct IRP_MJ_WRITE (overlapped WSASend / WriteFile) */
    if (sp->MajorFunction == IRP_MJ_WRITE) {
        ULONG reqLen = sp->Parameters.Write.Length;
        const UCHAR *src = (const UCHAR *)Irp->AssociatedIrp.SystemBuffer;
        if (reqLen == 0) {
            NetCompleteIrp(Irp, STATUS_SUCCESS, 0);
            return;
        }
        if (S->Type == ANET_SOCK_STREAM) {
            if (S->ShutWrite || S->LastError != 0 || !S->TcpPcb || S->State != SockStateConnected) {
                NetCompleteIrp(Irp, NetWsaToNtStatus(S->LastError ? S->LastError : ANET_WSAENOTCONN), 0);
                return;
            }
            u16_t avail = tcp_sndbuf(S->TcpPcb);
            if (avail == 0) {
                NetQueueSocketIrp(&S->PendingWriteIrps, Irp);
                return;
            }
            ULONG chunk = (reqLen < (ULONG)avail) ? reqLen : (ULONG)avail;
            if (chunk > 32768UL) chunk = 32768UL;
            err_t e = tcp_write(S->TcpPcb, src, (u16_t)chunk, TCP_WRITE_FLAG_COPY);
            if (e == ERR_OK) {
                tcp_output(S->TcpPcb);
                NetCompleteIrp(Irp, STATUS_SUCCESS, chunk);
            } else {
                NetCompleteIrp(Irp, NetWsaToNtStatus(NetLwipErrToWsa(e)), 0);
            }
            return;
        } else {
            if (!S->HasPeer || !NetEnsurePcb(S)) {
                NetCompleteIrp(Irp, STATUS_INVALID_CONNECTION, 0);
                return;
            }
            struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)reqLen, PBUF_RAM);
            if (!p) {
                NetCompleteIrp(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
                return;
            }
            pbuf_take(p, src, (u16_t)reqLen);
            ip_addr_t dstIp;
            ip4_addr_set_u32(&dstIp, S->PeerIpNet);
            err_t e = udp_sendto(S->UdpPcb, p, &dstIp, S->PeerPortHost);
            pbuf_free(p);
            if (e == ERR_OK) {
                S->LocalIpNet = ip4_addr_get_u32(&S->UdpPcb->local_ip);
                S->LocalPortHost = S->UdpPcb->local_port;
                NetCompleteIrp(Irp, STATUS_SUCCESS, reqLen);
            } else {
                NetCompleteIrp(Irp, NetWsaToNtStatus(NetLwipErrToWsa(e)), 0);
            }
            return;
        }
    }

    /* 3. IRP_MJ_DEVICE_CONTROL */
    ULONG code   = sp->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen  = sp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = sp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf    = Irp->AssociatedIrp.SystemBuffer;

    switch (code) {
        case IOCTL_NET_SOCKET_INIT: {
            if (!buf || inLen < sizeof(ANET_SOCKET_INIT_IN)) {
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_SOCKET_INIT_IN in = *(ANET_SOCKET_INIT_IN *)buf;
            S->Family   = (in.Family == ANET_AF_INET6) ? ANET_AF_INET6 : ANET_AF_INET;
            S->Type     = (in.Type == ANET_SOCK_DGRAM) ? ANET_SOCK_DGRAM : ANET_SOCK_STREAM;
            S->Protocol = in.Protocol ? in.Protocol : ((S->Type == ANET_SOCK_DGRAM) ? ANET_IPPROTO_UDP : ANET_IPPROTO_TCP);
            ULONG wsa = NetEnsurePcb(S) ? 0 : ANET_WSAENOBUFS;
            if (outLen >= sizeof(ANET_STATUS_OUT)) {
                ANET_STATUS_OUT *out = (ANET_STATUS_OUT *)buf;
                out->WsaError = wsa;
                out->Extra = 0;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_STATUS_OUT));
            } else {
                NetCompleteIrp(Irp, STATUS_SUCCESS, 0);
            }
            return;
        }

        case IOCTL_NET_BIND: {
            if (!buf || inLen < sizeof(ANET_ADDR_IO) || outLen < sizeof(ANET_ADDR_IO)) {
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_ADDR_IO *io = (ANET_ADDR_IO *)buf;
            if (!NetEnsurePcb(S)) {
                io->WsaError = ANET_WSAENOBUFS;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_ADDR_IO));
                return;
            }
            ip_addr_t bindIp;
            ip4_addr_set_u32(&bindIp, io->Ip4NetOrder);
            err_t e;
            if (S->Type == ANET_SOCK_STREAM) {
                e = tcp_bind(S->TcpPcb, &bindIp, io->PortHostOrder);
                if (e == ERR_OK) {
                    S->LocalIpNet    = ip4_addr_get_u32(&S->TcpPcb->local_ip);
                    S->LocalPortHost = S->TcpPcb->local_port;
                    S->State         = SockStateBound;
                }
            } else {
                e = udp_bind(S->UdpPcb, &bindIp, io->PortHostOrder);
                if (e == ERR_OK) {
                    S->LocalIpNet    = ip4_addr_get_u32(&S->UdpPcb->local_ip);
                    S->LocalPortHost = S->UdpPcb->local_port;
                    S->State         = SockStateBound;
                }
            }
            io->WsaError      = NetLwipErrToWsa(e);
            io->Ip4NetOrder   = S->LocalIpNet;
            io->PortHostOrder = S->LocalPortHost;
            NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_ADDR_IO));
            return;
        }

        case IOCTL_NET_CONNECT: {
            if (!buf || inLen < sizeof(ANET_ADDR_IO)) {
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            BOOLEAN hasOut = (BOOLEAN)(outLen >= sizeof(ANET_ADDR_IO));
            ANET_ADDR_IO *io = (ANET_ADDR_IO *)buf;
            if (!NetEnsurePcb(S)) {
                if (hasOut) {
                    io->WsaError = ANET_WSAENOBUFS;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_ADDR_IO));
                } else {
                    NetCompleteIrp(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
                }
                return;
            }
            ip_addr_t dstIp;
            ip4_addr_set_u32(&dstIp, io->Ip4NetOrder);
            USHORT dstPort = io->PortHostOrder;

            if (S->Type == ANET_SOCK_DGRAM) {
                err_t e = udp_connect(S->UdpPcb, &dstIp, dstPort);
                if (e == ERR_OK) {
                    S->PeerIpNet     = io->Ip4NetOrder;
                    S->PeerPortHost  = dstPort;
                    S->HasPeer       = TRUE;
                    S->LocalIpNet    = ip4_addr_get_u32(&S->UdpPcb->local_ip);
                    S->LocalPortHost = S->UdpPcb->local_port;
                    S->State         = SockStateConnected;
                }
                ULONG wsa = NetLwipErrToWsa(e);
                if (hasOut) {
                    io->WsaError = wsa;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_ADDR_IO));
                } else {
                    NetCompleteIrp(Irp, NetWsaToNtStatus(wsa), 0);
                }
                return;
            }

            /* TCP connect */
            if (S->State == SockStateConnected) {
                if (hasOut) {
                    io->WsaError = ANET_WSAEISCONN;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_ADDR_IO));
                } else {
                    NetCompleteIrp(Irp, STATUS_CONNECTION_ACTIVE, 0);
                }
                return;
            }
            if (S->State == SockStateConnecting) {
                if (hasOut) {
                    io->WsaError = ANET_WSAEALREADY;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_ADDR_IO));
                } else {
                    NetCompleteIrp(Irp, STATUS_CONNECTION_IN_USE, 0);
                }
                return;
            }

            /* Capture optional ConnectEx initial send payload */
            if (io->SendLen > 0 && inLen >= sizeof(ANET_ADDR_IO) + io->SendLen) {
                if (S->ConnectInitialData) ExFreePool(S->ConnectInitialData);
                S->ConnectInitialData = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, io->SendLen, 'cTeN');
                if (S->ConnectInitialData) {
                    RtlMoveMemory(S->ConnectInitialData, (PUCHAR)(io + 1), io->SendLen);
                    S->ConnectInitialLen = io->SendLen;
                }
            }

            S->PeerIpNet    = io->Ip4NetOrder;
            S->PeerPortHost = dstPort;
            S->HasPeer      = TRUE;
            S->LastError    = 0;

            err_t e = tcp_connect(S->TcpPcb, &dstIp, dstPort, NetTcpConnectedCb);
            if (e != ERR_OK) {
                ULONG wsa = NetLwipErrToWsa(e);
                if (hasOut) {
                    io->WsaError = wsa;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_ADDR_IO));
                } else {
                    NetCompleteIrp(Irp, NetWsaToNtStatus(wsa), 0);
                }
                return;
            }

            S->LocalIpNet    = ip4_addr_get_u32(&S->TcpPcb->local_ip);
            S->LocalPortHost = S->TcpPcb->local_port;
            S->State         = SockStateConnecting;

            if ((io->Flags & ANET_CONNECT_NOWAIT) && S->NonBlocking) {
                if (hasOut) {
                    io->WsaError = ANET_WSAEWOULDBLOCK;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_ADDR_IO));
                } else {
                    NetCompleteIrp(Irp, STATUS_PENDING, 0);
                }
                return;
            }

            /* Wait until NetTcpConnectedCb / NetTcpErrCb fires */
            KIRQL OldIrql;
            KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
            if (Irp->Cancel) {
                KeReleaseSpinLock(&gNetIrpLock, OldIrql);
                NetCompleteIrp(Irp, STATUS_CANCELLED, 0);
                return;
            }
            IoSetCancelRoutine(Irp, NetCancelQueuedIrp);
            S->PendingConnectIrp = Irp;
            KeReleaseSpinLock(&gNetIrpLock, OldIrql);
            return;
        }

        case IOCTL_NET_LISTEN: {
            if (!buf || inLen < sizeof(ANET_LISTEN_IN)) {
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_LISTEN_IN in = *(ANET_LISTEN_IN *)buf;
            ULONG wsa = 0;
            if (S->Type != ANET_SOCK_STREAM || !S->TcpPcb) {
                wsa = ANET_WSAEOPNOTSUPP;
            } else {
                u8_t bl = (in.Backlog == 0 || in.Backlog > 64) ? 32 : (u8_t)in.Backlog;
                err_t lerr = ERR_OK;
                struct tcp_pcb *lpcb = tcp_listen_with_backlog_and_err(S->TcpPcb, bl, &lerr);
                if (!lpcb) {
                    wsa = NetLwipErrToWsa(lerr);
                } else {
                    S->TcpPcb = lpcb;
                    S->State  = SockStateListening;
                    tcp_arg(lpcb, S);
                    tcp_accept(lpcb, NetTcpAcceptCb);
                }
            }
            if (outLen >= sizeof(ANET_STATUS_OUT)) {
                ANET_STATUS_OUT *out = (ANET_STATUS_OUT *)buf;
                out->WsaError = wsa;
                out->Extra = 0;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_STATUS_OUT));
            } else {
                NetCompleteIrp(Irp, STATUS_SUCCESS, 0);
            }
            return;
        }

        case IOCTL_NET_ACCEPT: {
            if (!buf || inLen < sizeof(ANET_ACCEPT_IO)) {
                PFILE_OBJECT cf = (PFILE_OBJECT)ANET_IRP_CTX(Irp);
                if (cf) ObDereferenceObject(cf);
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            BOOLEAN hasOut = (BOOLEAN)(outLen >= sizeof(ANET_ACCEPT_IO));
            ANET_ACCEPT_IO *io = (ANET_ACCEPT_IO *)buf;
            if (S->State != SockStateListening) {
                PFILE_OBJECT cf = (PFILE_OBJECT)ANET_IRP_CTX(Irp);
                if (cf) ObDereferenceObject(cf);
                if (hasOut) {
                    io->WsaError = ANET_WSAEINVAL;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_ACCEPT_IO));
                } else {
                    NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                }
                return;
            }
            if (S->AcceptCount == 0 && S->NonBlocking && (io->Flags & ANET_IO_NONBLOCK_REQ)) {
                PFILE_OBJECT cf = (PFILE_OBJECT)ANET_IRP_CTX(Irp);
                if (cf) ObDereferenceObject(cf);
                if (hasOut) {
                    io->WsaError = ANET_WSAEWOULDBLOCK;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_ACCEPT_IO));
                } else {
                    NetCompleteIrp(Irp, STATUS_DEVICE_NOT_READY, 0);
                }
                return;
            }
            NetQueueSocketIrp(&S->PendingAcceptIrps, Irp);
            if (S->AcceptCount > 0) {
                NetSockDrainPendingAccepts(S);
            }
            return;
        }

        case IOCTL_NET_SEND: {
            if (!buf || inLen < sizeof(ANET_SEND_HDR) || outLen < sizeof(ANET_SEND_OUT)) {
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_SEND_HDR *in = (ANET_SEND_HDR *)buf;
            ANET_SEND_OUT *out = (ANET_SEND_OUT *)buf;
            ULONG flags = in->Flags;
            ULONG dlen  = in->DataLen;
            if (inLen < sizeof(ANET_SEND_HDR) + dlen) {
                dlen = inLen - sizeof(ANET_SEND_HDR);
                in->DataLen = dlen;
            }
            if (dlen == 0) {
                out->WsaError = 0;
                out->BytesSent = 0;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_SEND_OUT));
                return;
            }
            if (S->Type == ANET_SOCK_DGRAM) {
                if (!S->HasPeer || !NetEnsurePcb(S)) {
                    out->WsaError = ANET_WSAENOTCONN;
                    out->BytesSent = 0;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_SEND_OUT));
                    return;
                }
                struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)dlen, PBUF_RAM);
                if (!p) {
                    out->WsaError = ANET_WSAENOBUFS;
                    out->BytesSent = 0;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_SEND_OUT));
                    return;
                }
                pbuf_take(p, (const UCHAR *)(in + 1), (u16_t)dlen);
                ip_addr_t dstIp;
                ip4_addr_set_u32(&dstIp, S->PeerIpNet);
                err_t e = udp_sendto(S->UdpPcb, p, &dstIp, S->PeerPortHost);
                pbuf_free(p);
                out->WsaError = NetLwipErrToWsa(e);
                out->BytesSent = (e == ERR_OK) ? dlen : 0;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_SEND_OUT));
                return;
            }
            /* TCP send */
            if (S->ShutWrite) {
                out->WsaError = ANET_WSAESHUTDOWN;
                out->BytesSent = 0;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_SEND_OUT));
                return;
            }
            if (!S->TcpPcb || S->State != SockStateConnected) {
                out->WsaError = S->LastError ? S->LastError : ANET_WSAENOTCONN;
                out->BytesSent = 0;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_SEND_OUT));
                return;
            }
            u16_t avail = tcp_sndbuf(S->TcpPcb);
            if (avail == 0) {
                if (S->NonBlocking && (flags & ANET_IO_NONBLOCK_REQ)) {
                    out->WsaError = ANET_WSAEWOULDBLOCK;
                    out->BytesSent = 0;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_SEND_OUT));
                    return;
                }
                NetQueueSocketIrp(&S->PendingWriteIrps, Irp);
                return;
            }
            ULONG chunk = (dlen < (ULONG)avail) ? dlen : (ULONG)avail;
            if (chunk > 32768UL) chunk = 32768UL;
            err_t e = tcp_write(S->TcpPcb, (const UCHAR *)(in + 1), (u16_t)chunk, TCP_WRITE_FLAG_COPY);
            if (e == ERR_OK) {
                tcp_output(S->TcpPcb);
                out->WsaError = 0;
                out->BytesSent = chunk;
            } else {
                out->WsaError = NetLwipErrToWsa(e);
                out->BytesSent = 0;
            }
            NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_SEND_OUT));
            return;
        }

        case IOCTL_NET_RECV: {
            if (!buf || inLen < sizeof(ANET_RECV_IN) || outLen < sizeof(ANET_RECV_HDR)) {
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_RECV_IN in = *(ANET_RECV_IN *)buf;
            ANET_RECV_HDR *hdr = (ANET_RECV_HDR *)buf;
            ULONG maxPayload = outLen - sizeof(ANET_RECV_HDR);
            if (in.MaxLen < maxPayload) maxPayload = in.MaxLen;
            BOOLEAN peek = (BOOLEAN)((in.Flags & ANET_MSG_PEEK) != 0);

            if (S->Type == ANET_SOCK_STREAM) {
                if (S->RxCount > 0) {
                    ULONG n = NetRxRead(S, (PUCHAR)(hdr + 1), maxPayload, !peek);
                    hdr->WsaError = 0;
                    hdr->BytesRead = n;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_RECV_HDR) + n);
                    return;
                }
                if (S->PeerFin || S->ShutRead) {
                    hdr->WsaError = 0;
                    hdr->BytesRead = 0;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_RECV_HDR));
                    return;
                }
                if (S->LastError != 0 || S->State == SockStateClosed) {
                    hdr->WsaError = S->LastError ? S->LastError : ANET_WSAECONNRESET;
                    hdr->BytesRead = 0;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_RECV_HDR));
                    return;
                }
                if (S->NonBlocking && (in.Flags & ANET_IO_NONBLOCK_REQ)) {
                    hdr->WsaError = ANET_WSAEWOULDBLOCK;
                    hdr->BytesRead = 0;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_RECV_HDR));
                    return;
                }
                ANET_IRP_CTX(Irp) = (PVOID)(ULONG_PTR)in.Flags;
                NetQueueSocketIrp(&S->PendingReadIrps, Irp);
                return;
            } else {
                if (S->UdpCount > 0) {
                    ANET_UDP_PKT *pkt = S->UdpQ[S->UdpTail];
                    ULONG n = (pkt->Len < maxPayload) ? pkt->Len : maxPayload;
                    if (n > 0) RtlMoveMemory((PUCHAR)(hdr + 1), pkt->Data, n);
                    if (!peek) {
                        S->UdpQ[S->UdpTail] = NULL;
                        S->UdpTail = (S->UdpTail + 1) % ANET_UDP_Q_MAX;
                        S->UdpCount--;
                        ExFreePool(pkt);
                    }
                    hdr->WsaError = 0;
                    hdr->BytesRead = n;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_RECV_HDR) + n);
                    return;
                }
                if (S->NonBlocking && (in.Flags & ANET_IO_NONBLOCK_REQ)) {
                    hdr->WsaError = ANET_WSAEWOULDBLOCK;
                    hdr->BytesRead = 0;
                    NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_RECV_HDR));
                    return;
                }
                ANET_IRP_CTX(Irp) = (PVOID)(ULONG_PTR)in.Flags;
                NetQueueSocketIrp(&S->PendingReadIrps, Irp);
                return;
            }
        }

        case IOCTL_NET_SENDTO: {
            if (!buf || inLen < sizeof(ANET_SENDTO_HDR) || outLen < sizeof(ANET_SEND_OUT)) {
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_SENDTO_HDR *in = (ANET_SENDTO_HDR *)buf;
            ANET_SEND_OUT *out = (ANET_SEND_OUT *)buf;
            ULONG dlen = in->DataLen;
            if (inLen < sizeof(ANET_SENDTO_HDR) + dlen) dlen = inLen - sizeof(ANET_SENDTO_HDR);
            if (!NetEnsurePcb(S) || S->Type != ANET_SOCK_DGRAM) {
                out->WsaError = ANET_WSAEOPNOTSUPP;
                out->BytesSent = 0;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_SEND_OUT));
                return;
            }
            struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)dlen, PBUF_RAM);
            if (!p) {
                out->WsaError = ANET_WSAENOBUFS;
                out->BytesSent = 0;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_SEND_OUT));
                return;
            }
            if (dlen > 0) pbuf_take(p, (const UCHAR *)(in + 1), (u16_t)dlen);
            ip_addr_t dstIp;
            ip4_addr_set_u32(&dstIp, in->DestIp4NetOrder);
            err_t e = udp_sendto(S->UdpPcb, p, &dstIp, in->DestPortHostOrder);
            pbuf_free(p);
            if (e == ERR_OK) {
                S->LocalIpNet    = ip4_addr_get_u32(&S->UdpPcb->local_ip);
                S->LocalPortHost = S->UdpPcb->local_port;
            }
            out->WsaError = NetLwipErrToWsa(e);
            out->BytesSent = (e == ERR_OK) ? dlen : 0;
            NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_SEND_OUT));
            return;
        }

        case IOCTL_NET_RECVFROM: {
            if (!buf || inLen < sizeof(ANET_RECV_IN) || outLen < sizeof(ANET_RECVFROM_HDR)) {
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_RECV_IN in = *(ANET_RECV_IN *)buf;
            ANET_RECVFROM_HDR *hdr = (ANET_RECVFROM_HDR *)buf;
            if (S->UdpCount == 0 && S->NonBlocking && (in.Flags & ANET_IO_NONBLOCK_REQ)) {
                hdr->WsaError = ANET_WSAEWOULDBLOCK;
                hdr->BytesRead = 0;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_RECVFROM_HDR));
                return;
            }
            ANET_IRP_CTX(Irp) = (PVOID)(ULONG_PTR)in.Flags;
            NetQueueSocketIrp(&S->PendingRecvFromIrps, Irp);
            if (S->UdpCount > 0) {
                NetSockDrainPendingRecvFrom(S);
            }
            return;
        }

        case IOCTL_NET_RECVFROM_OVERLAPPED: {
            NetQueueSocketIrp(&S->PendingRecvFromIrps, Irp);
            if (S->UdpCount > 0) {
                NetSockDrainPendingRecvFrom(S);
            }
            return;
        }

        case IOCTL_NET_SHUTDOWN: {
            if (!buf || inLen < sizeof(ANET_SHUTDOWN_IN)) {
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_SHUTDOWN_IN in = *(ANET_SHUTDOWN_IN *)buf;
            int shutRx = (in.How == 0 || in.How == 2) ? 1 : 0;
            int shutTx = (in.How == 1 || in.How == 2) ? 1 : 0;
            if (shutRx) S->ShutRead = TRUE;
            if (shutTx) S->ShutWrite = TRUE;
            ULONG wsa = 0;
            if (S->TcpPcb && S->State == SockStateConnected) {
                err_t e = tcp_shutdown(S->TcpPcb, shutRx, shutTx);
                wsa = NetLwipErrToWsa(e);
            }
            if (shutRx) NetSockDrainPendingReads(S);
            if (shutTx) NetSockDrainPendingWrites(S);
            if (outLen >= sizeof(ANET_STATUS_OUT)) {
                ANET_STATUS_OUT *out = (ANET_STATUS_OUT *)buf;
                out->WsaError = wsa;
                out->Extra = 0;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_STATUS_OUT));
            } else {
                NetCompleteIrp(Irp, STATUS_SUCCESS, 0);
            }
            return;
        }

        case IOCTL_NET_EVENT_SELECT: {
            if (!buf || inLen < sizeof(ANET_EVENT_SELECT_IN)) {
                PKEVENT ev = (PKEVENT)ANET_IRP_CTX(Irp);
                if (ev) ObDereferenceObject(ev);
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_EVENT_SELECT_IN in = *(ANET_EVENT_SELECT_IN *)buf;
            PKEVENT newEv = (PKEVENT)ANET_IRP_CTX(Irp);
            ANET_IRP_CTX(Irp) = NULL;

            if (S->WsaEventObj) {
                ObDereferenceObject(S->WsaEventObj);
                S->WsaEventObj = NULL;
            }
            S->WsaEventObj  = newEv;
            S->WsaEventMask = newEv ? in.EventMask : 0;
            if (newEv && in.EventMask != 0) {
                /* Per WinSock2 spec, WSAEventSelect automatically sets non-blocking mode */
                S->NonBlocking = TRUE;
                NetEvaluateInitialWsaEvents(S);
            }
            if (outLen >= sizeof(ANET_STATUS_OUT)) {
                ANET_STATUS_OUT *out = (ANET_STATUS_OUT *)buf;
                out->WsaError = 0;
                out->Extra = 0;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_STATUS_OUT));
            } else {
                NetCompleteIrp(Irp, STATUS_SUCCESS, 0);
            }
            return;
        }

        case IOCTL_NET_ENUM_EVENTS: {
            if (!buf || outLen < sizeof(ANET_ENUM_EVENTS_IO)) {
                PKEVENT rev = (PKEVENT)ANET_IRP_CTX(Irp);
                if (rev) ObDereferenceObject(rev);
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_ENUM_EVENTS_IO *io = (ANET_ENUM_EVENTS_IO *)buf;
            PKEVENT resetEv = (PKEVENT)ANET_IRP_CTX(Irp);
            ANET_IRP_CTX(Irp) = NULL;

            io->NetworkEvents = S->WsaPendingEvents & S->WsaEventMask;
            io->WsaError = 0;
            for (ULONG i = 0; i < ANET_FD_MAX_EVENTS; i++) {
                io->ErrorCode[i] = S->WsaErrorCodes[i];
                S->WsaErrorCodes[i] = 0;
            }
            S->WsaPendingEvents = 0;

            if (resetEv) {
                KeResetEvent(resetEv);
                ObDereferenceObject(resetEv);
            }
            NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_ENUM_EVENTS_IO));
            return;
        }

        case IOCTL_NET_POLL: {
            ANET_POLL_WAITER *w = (ANET_POLL_WAITER *)ANET_IRP_CTX(Irp);
            ANET_IRP_CTX(Irp) = NULL;
            if (!w) {
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_POLL_IO *io = (ANET_POLL_IO *)buf;
            ULONG ready = 0;
            for (ULONG i = 0; i < w->Count; i++) {
                ULONG rev = NetComputePollRevents(w->Socks[i], io->Entries[i].Events);
                io->Entries[i].REvents = rev;
                if (rev != 0) ready++;
            }
            if (ready > 0 || io->TimeoutMs == 0) {
                io->ReadyCount = ready;
                io->WsaError = 0;
                NetFreePollWaiter(w);
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_POLL_IO));
                return;
            }
            w->Infinite = (BOOLEAN)(io->TimeoutMs == 0xFFFFFFFFUL);
            w->DeadlineMs = sys_now() + io->TimeoutMs;

            KIRQL OldIrql;
            KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
            if (Irp->Cancel) {
                KeReleaseSpinLock(&gNetIrpLock, OldIrql);
                NetFreePollWaiter(w);
                NetCompleteIrp(Irp, STATUS_CANCELLED, 0);
                return;
            }
            IoSetCancelRoutine(Irp, NetCancelQueuedIrp);
            KeReleaseSpinLock(&gNetIrpLock, OldIrql);
            InsertTailList(&gNetPendingPolls, &w->ListEntry);
            return;
        }

        case IOCTL_NET_SOCKOPT: {
            if (!buf || inLen < sizeof(ANET_SOCKOPT_IO) || outLen < sizeof(ANET_SOCKOPT_IO)) {
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_SOCKOPT_IO *io = (ANET_SOCKOPT_IO *)buf;
            io->WsaError = 0;
            if (io->IsSet) {
                switch (io->Option) {
                    case ANET_OPT_NONBLOCK:
                        S->NonBlocking = (BOOLEAN)(io->Value != 0);
                        break;
                    case ANET_OPT_TCP_NODELAY:
                        S->TcpNoDelay = (BOOLEAN)(io->Value != 0);
                        if (S->TcpPcb) {
                            if (S->TcpNoDelay) tcp_nagle_disable(S->TcpPcb);
                            else tcp_nagle_enable(S->TcpPcb);
                        }
                        break;
                    case ANET_OPT_REUSEADDR:
                        S->ReuseAddr = (BOOLEAN)(io->Value != 0);
                        if (S->TcpPcb) {
                            if (S->ReuseAddr) ip_set_option(S->TcpPcb, SOF_REUSEADDR);
                            else ip_reset_option(S->TcpPcb, SOF_REUSEADDR);
                        }
                        if (S->UdpPcb) {
                            if (S->ReuseAddr) ip_set_option(S->UdpPcb, SOF_REUSEADDR);
                            else ip_reset_option(S->UdpPcb, SOF_REUSEADDR);
                        }
                        break;
                    case ANET_OPT_KEEPALIVE:
                        S->KeepAlive = (BOOLEAN)(io->Value != 0);
                        if (S->TcpPcb) {
                            if (S->KeepAlive) ip_set_option(S->TcpPcb, SOF_KEEPALIVE);
                            else ip_reset_option(S->TcpPcb, SOF_KEEPALIVE);
                        }
                        break;
                    case ANET_OPT_RCVBUF:    S->RcvBufHint = io->Value; break;
                    case ANET_OPT_SNDBUF:    S->SndBufHint = io->Value; break;
                    case ANET_OPT_BROADCAST:
                        S->Broadcast = (BOOLEAN)(io->Value != 0);
                        if (S->UdpPcb) {
                            if (S->Broadcast) ip_set_option(S->UdpPcb, SOF_BROADCAST);
                            else ip_reset_option(S->UdpPcb, SOF_BROADCAST);
                        }
                        break;
                    case ANET_OPT_TTL:
                        S->Ttl = io->Value;
                        if (S->TcpPcb) S->TcpPcb->ttl = (u8_t)io->Value;
                        if (S->UdpPcb) S->UdpPcb->ttl = (u8_t)io->Value;
                        break;
                    case ANET_OPT_IPV6_V6ONLY: S->Ipv6Only = (BOOLEAN)(io->Value != 0); break;
                    case ANET_OPT_LINGER:      S->LingerVal = io->Value; break;
                    case ANET_OPT_RCVTIMEO:    S->RcvTimeoMs = io->Value; break;
                    case ANET_OPT_SNDTIMEO:    S->SndTimeoMs = io->Value; break;
                    default: break;
                }
            } else {
                switch (io->Option) {
                    case ANET_OPT_NONBLOCK:    io->Value = S->NonBlocking ? 1U : 0U; break;
                    case ANET_OPT_FIONREAD:
                        if (S->Type == ANET_SOCK_STREAM) io->Value = S->RxCount;
                        else io->Value = (S->UdpCount > 0 && S->UdpQ[S->UdpTail]) ? S->UdpQ[S->UdpTail]->Len : 0;
                        break;
                    case ANET_OPT_TCP_NODELAY: io->Value = S->TcpNoDelay ? 1U : 0U; break;
                    case ANET_OPT_REUSEADDR:   io->Value = S->ReuseAddr ? 1U : 0U; break;
                    case ANET_OPT_KEEPALIVE:   io->Value = S->KeepAlive ? 1U : 0U; break;
                    case ANET_OPT_RCVBUF:      io->Value = S->RcvBufHint ? S->RcvBufHint : ANET_TCP_RXBUF_CAP; break;
                    case ANET_OPT_SNDBUF:      io->Value = S->SndBufHint ? S->SndBufHint : TCP_SND_BUF; break;
                    case ANET_OPT_ERROR:       io->Value = S->LastError; S->LastError = 0; break;
                    case ANET_OPT_TYPE:        io->Value = S->Type; break;
                    case ANET_OPT_BROADCAST:   io->Value = S->Broadcast ? 1U : 0U; break;
                    case ANET_OPT_TTL:         io->Value = S->Ttl ? S->Ttl : 64U; break;
                    case ANET_OPT_IPV6_V6ONLY: io->Value = S->Ipv6Only ? 1U : 0U; break;
                    case ANET_OPT_LINGER:      io->Value = S->LingerVal; break;
                    case ANET_OPT_RCVTIMEO:    io->Value = S->RcvTimeoMs; break;
                    case ANET_OPT_SNDTIMEO:    io->Value = S->SndTimeoMs; break;
                    case ANET_OPT_ACCEPTCONN:  io->Value = (S->State == SockStateListening) ? 1U : 0U; break;
                    default: io->WsaError = ANET_WSAENOPROTOOPT; break;
                }
            }
            NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_SOCKOPT_IO));
            return;
        }

        case IOCTL_NET_GETNAME: {
            if (!buf || inLen < sizeof(ANET_GETNAME_IO) || outLen < sizeof(ANET_GETNAME_IO)) {
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_GETNAME_IO *io = (ANET_GETNAME_IO *)buf;
            io->Family = (USHORT)S->Family;
            if (io->Peer) {
                if (!S->HasPeer) {
                    io->WsaError = ANET_WSAENOTCONN;
                } else {
                    io->WsaError      = 0;
                    io->Ip4NetOrder   = S->PeerIpNet;
                    io->PortHostOrder = S->PeerPortHost;
                }
            } else {
                io->WsaError      = 0;
                io->Ip4NetOrder   = S->LocalIpNet;
                io->PortHostOrder = S->LocalPortHost;
                if (io->Ip4NetOrder == 0 && S->State == SockStateConnected) {
                    io->Ip4NetOrder = ip4_addr_get_u32(netif_ip4_addr(&gVnetIf));
                }
            }
            NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_GETNAME_IO));
            return;
        }

        case IOCTL_NET_DNS_RESOLVE: {
            if (!buf || inLen < sizeof(ANET_DNS_IO) || outLen < sizeof(ANET_DNS_IO)) {
                NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
                return;
            }
            ANET_DNS_IO *io = (ANET_DNS_IO *)buf;
            io->Hostname[255] = '\0';

            /* Fast path: localhost / numeric IPv4 */
            if (_stricmp(io->Hostname, "localhost") == 0) {
                io->WsaError = 0;
                io->AddrCount = 1;
                io->AddrsNetOrder[0] = PP_HTONL(0x7F000001UL);
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_DNS_IO));
                return;
            }
            ip4_addr_t parsed;
            if (ip4addr_aton(io->Hostname, &parsed)) {
                io->WsaError = 0;
                io->AddrCount = 1;
                io->AddrsNetOrder[0] = ip4_addr_get_u32(&parsed);
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_DNS_IO));
                return;
            }

            ANET_DNS_WAITER *dw = (ANET_DNS_WAITER *)ExAllocatePoolWithTag(NonPagedPool, sizeof(ANET_DNS_WAITER), 'dTeN');
            if (!dw) {
                io->WsaError = ANET_WSAENOBUFS;
                io->AddrCount = 0;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_DNS_IO));
                return;
            }
            RtlZeroMemory(dw, sizeof(*dw));
            dw->Irp     = Irp;
            dw->StartMs = sys_now();
            RtlMoveMemory(dw->Hostname, io->Hostname, 256);

            KIRQL OldIrql;
            KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
            if (Irp->Cancel) {
                KeReleaseSpinLock(&gNetIrpLock, OldIrql);
                ExFreePool(dw);
                NetCompleteIrp(Irp, STATUS_CANCELLED, 0);
                return;
            }
            IoSetCancelRoutine(Irp, NetCancelQueuedIrp);
            KeReleaseSpinLock(&gNetIrpLock, OldIrql);

            InsertTailList(&gNetPendingDns, &dw->ListEntry);
            NetPumpPendingDns();
            return;
        }

        default:
            NetCompleteIrp(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
            return;
    }
}

/* ============================================================================
 * lwIP VirtIO-Net Netif Glue & Worker Thread
 * ============================================================================ */

static err_t NetVirtioLinkOutput(struct netif *netif, struct pbuf *p) {
    (VOID)netif;
    UCHAR frame[1600];
    if (!p || p->tot_len == 0 || p->tot_len > sizeof(frame)) {
        return ERR_BUF;
    }
    pbuf_copy_partial(p, frame, p->tot_len, 0);
    return Arm64VirtioNetSendFrame(frame, p->tot_len) ? ERR_OK : ERR_IF;
}

static err_t NetVirtioNetifInit(struct netif *netif) {
    netif->name[0]    = 'e';
    netif->name[1]    = 'n';
    netif->hostname   = "nt35-arm64";
    netif->output     = etharp_output;
    netif->linkoutput = NetVirtioLinkOutput;
    netif->mtu        = 1500;
    netif->hwaddr_len = 6;
    Arm64VirtioNetGetMac(netif->hwaddr);
    netif->flags      = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

static VOID NetRefreshInfoSnapshot(VOID) {
    ANET_INFO_OUT snap;
    RtlZeroMemory(&snap, sizeof(snap));
    snap.Ready   = Arm64VirtioNetIsReady() ? 1U : 0U;
    snap.LinkUp  = Arm64VirtioNetIsLinkUp() ? 1U : 0U;
    snap.Mtu     = 1500U;
    Arm64VirtioNetGetMac(snap.Mac);
    ULONG rxP = 0, txP = 0, irqC = 0;
    Arm64VirtioNetGetStats(&rxP, &txP, &irqC);
    snap.RxPackets = (unsigned int)rxP;
    snap.TxPackets = (unsigned int)txP;
    snap.IrqCount  = (unsigned int)irqC;

    if (gNetifUp) {
        snap.Ip4NetOrder     = ip4_addr_get_u32(netif_ip4_addr(&gVnetIf));
        snap.NetmaskNetOrder = ip4_addr_get_u32(netif_ip4_netmask(&gVnetIf));
        snap.GatewayNetOrder = ip4_addr_get_u32(netif_ip4_gw(&gVnetIf));
        snap.DhcpBound       = (snap.Ip4NetOrder != 0) ? 1U : 0U;

        ULONG dcnt = 0;
        for (u8_t i = 0; i < DNS_MAX_SERVERS && dcnt < 4; i++) {
            const ip_addr_t *ds = dns_getserver(i);
            if (ds && !ip_addr_isany(ds)) {
                snap.DnsNetOrder[dcnt++] = ip4_addr_get_u32(ds);
            }
        }
        snap.DnsCount = dcnt;

        if (snap.DhcpBound && !gDhcpLogged) {
            gDhcpLogged = TRUE;
            ULONG ip = snap.Ip4NetOrder;
            ULONG gw = snap.GatewayNetOrder;
            ULONG dn = snap.DnsCount > 0 ? snap.DnsNetOrder[0] : 0;
            DbgPrint("ARM64NET: DHCP bound IP=%u.%u.%u.%u GW=%u.%u.%u.%u DNS=%u.%u.%u.%u\n",
                     ip & 0xFF, (ip >> 8) & 0xFF, (ip >> 16) & 0xFF, (ip >> 24) & 0xFF,
                     gw & 0xFF, (gw >> 8) & 0xFF, (gw >> 16) & 0xFF, (gw >> 24) & 0xFF,
                     dn & 0xFF, (dn >> 8) & 0xFF, (dn >> 16) & 0xFF, (dn >> 24) & 0xFF);
        }
    }

    KIRQL OldIrql;
    KeAcquireSpinLock(&gNetInfoLock, &OldIrql);
    gNetInfoSnap = snap;
    KeReleaseSpinLock(&gNetInfoLock, OldIrql);
}

static VOID Arm64NetWorkerThread(IN PVOID Context) {
    (VOID)Context;
    /* Keep lwIP/VirtIO-Net above normal/high Chromium user threads (8..10) so sockets never starve on UP. */
    KeSetPriorityThread(KeGetCurrentThread(), 13);
    lwip_init();

    if (Arm64VirtioNetIsReady()) {
        ip4_addr_t zero;
        ip4_addr_set_zero(&zero);
        if (netif_add(&gVnetIf, &zero, &zero, &zero, NULL, NetVirtioNetifInit, ethernet_input) != NULL) {
            netif_set_default(&gVnetIf);
            netif_set_up(&gVnetIf);
            netif_set_link_up(&gVnetIf);
            gNetifUp = TRUE;
            dhcp_start(&gVnetIf);
            DbgPrint("ARM64NET: lwIP 2.2.1 initialized, DHCP started on VirtIO-Net\n");
        }
    } else {
        DbgPrint("ARM64NET: lwIP 2.2.1 initialized (loopback-only, no VirtIO-Net NIC)\n");
    }

    NetRefreshInfoSnapshot();

    static UCHAR rxFrame[2048];
    for (;;) {
        /* 1. Drain incoming VirtIO-Net frames into lwIP */
        if (gNetifUp) {
            for (ULONG i = 0; i < 64; i++) {
                ULONG flen = 0;
                if (!Arm64VirtioNetPollRx(rxFrame, sizeof(rxFrame), &flen)) break;
                if (flen > 0) {
                    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)flen, PBUF_POOL);
                    if (p) {
                        pbuf_take(p, rxFrame, (u16_t)flen);
                        if (gVnetIf.input(p, &gVnetIf) != ERR_OK) {
                            pbuf_free(p);
                        }
                    }
                }
            }
        }

        /* 2. Pump loopback netif (127.0.0.1) & lwIP timers (DHCP/ARP/TCP/DNS) */
        netif_poll_all();
        sys_check_timeouts();
        NetRefreshInfoSnapshot();

        /* 3. Process socket cleanup requests */
        for (;;) {
            ANET_CLEANUP_ITEM *ci = NULL;
            KIRQL OldIrql;
            KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
            if (!IsListEmpty(&gNetCleanupItems)) {
                PLIST_ENTRY ent = RemoveHeadList(&gNetCleanupItems);
                ci = CONTAINING_RECORD(ent, ANET_CLEANUP_ITEM, ListEntry);
            }
            KeReleaseSpinLock(&gNetIrpLock, OldIrql);
            if (!ci) break;
            NetTeardownSocket(ci->Sock);
            KeSetEvent(&ci->DoneEvent, IO_NO_INCREMENT, FALSE);
        }

        /* 4. Process queued command IRPs */
        for (;;) {
            PIRP irp = NULL;
            KIRQL OldIrql;
            KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
            while (!IsListEmpty(&gNetCmdIrps)) {
                PLIST_ENTRY ent = RemoveHeadList(&gNetCmdIrps);
                InitializeListHead(ent);
                PIRP cand = CONTAINING_RECORD(ent, IRP, Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
                if (__atomic_exchange_n(&cand->CancelRoutine, NULL, __ATOMIC_SEQ_CST) != NULL) {
                    irp = cand;
                    break;
                }
            }
            KeReleaseSpinLock(&gNetIrpLock, OldIrql);
            if (!irp) break;
            NetHandleWorkerIrp(irp);
        }

        /* 5. Re-pump loopback (local connect/send immediately produces local RX!) & timers */
        netif_poll_all();
        NetPumpPendingDns();
        NetEvalPollWaiters();

        LARGE_INTEGER tmo;
        tmo.QuadPart = -100000LL; /* 10 ms */
        KeWaitForSingleObject(&gNetWakeEvent, Executive, KernelMode, FALSE, &tmo);
    }
}

/* ============================================================================
 * NT Device Dispatch Handlers (\Device\Arm64Net)
 * ============================================================================ */

static NTSTATUS NetEnqueueCmdIrp(PIRP Irp) {
    KIRQL OldIrql;
    KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
    if (Irp->Cancel) {
        KeReleaseSpinLock(&gNetIrpLock, OldIrql);
        NetCompleteIrp(Irp, STATUS_CANCELLED, 0);
        return STATUS_CANCELLED;
    }
    IoMarkIrpPending(Irp);
    IoSetCancelRoutine(Irp, NetCancelQueuedIrp);
    InsertTailList(&gNetCmdIrps, &Irp->Tail.Overlay.DeviceQueueEntry.DeviceListEntry);
    KeReleaseSpinLock(&gNetIrpLock, OldIrql);
    NetWakeWorker();
    return STATUS_PENDING;
}

static NTSTATUS NetDispatchCreate(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sp->FileObject;

    PANET_SOCKET s = (PANET_SOCKET)ExAllocatePoolWithTag(NonPagedPool, sizeof(ANET_SOCKET), 'sTeN');
    if (!s) {
        NetCompleteIrp(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(s, sizeof(*s));
    s->Magic    = ANET_SOCK_MAGIC;
    s->RefCount = 1;
    s->Family   = ANET_AF_INET;
    s->Type     = ANET_SOCK_STREAM;
    s->Protocol = ANET_IPPROTO_TCP;
    s->State    = SockStateUnbound;
    s->Ttl      = 64;

    InitializeListHead(&s->PendingAcceptIrps);
    InitializeListHead(&s->PendingReadIrps);
    InitializeListHead(&s->PendingWriteIrps);
    InitializeListHead(&s->PendingRecvFromIrps);

    fo->FsContext = s;
    NetCompleteIrp(Irp, STATUS_SUCCESS, FILE_OPENED);
    return STATUS_SUCCESS;
}

static NTSTATUS NetDispatchCleanup(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sp->FileObject;
    PANET_SOCKET s = fo ? (PANET_SOCKET)fo->FsContext : NULL;

    if (s && s->Magic == ANET_SOCK_MAGIC) {
        ANET_CLEANUP_ITEM ci;
        ci.Sock = s;
        KeInitializeEvent(&ci.DoneEvent, NotificationEvent, FALSE);

        KIRQL OldIrql;
        KeAcquireSpinLock(&gNetIrpLock, &OldIrql);
        InsertTailList(&gNetCleanupItems, &ci.ListEntry);
        KeReleaseSpinLock(&gNetIrpLock, OldIrql);
        NetWakeWorker();

        if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
            KeWaitForSingleObject(&ci.DoneEvent, Executive, KernelMode, FALSE, NULL);
        }
    }

    NetCompleteIrp(Irp, STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

static NTSTATUS NetDispatchClose(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = sp->FileObject;
    PANET_SOCKET s = fo ? (PANET_SOCKET)fo->FsContext : NULL;

    if (s && s->Magic == ANET_SOCK_MAGIC) {
        fo->FsContext = NULL;
        NetSockDeref(s);
    }

    NetCompleteIrp(Irp, STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

static NTSTATUS NetDispatchReadWrite(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    return NetEnqueueCmdIrp(Irp);
}

static NTSTATUS NetDispatchDeviceControl(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG code   = sp->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen  = sp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = sp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf    = Irp->AssociatedIrp.SystemBuffer;

    /* Fast-path read-only network info snapshot (no worker roundtrip needed) */
    if (code == IOCTL_NET_GET_INFO) {
        if (!buf || outLen < sizeof(ANET_INFO_OUT)) {
            NetCompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        KIRQL OldIrql;
        KeAcquireSpinLock(&gNetInfoLock, &OldIrql);
        *(ANET_INFO_OUT *)buf = gNetInfoSnap;
        KeReleaseSpinLock(&gNetInfoLock, OldIrql);
        NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_INFO_OUT));
        return STATUS_SUCCESS;
    }

    /* Resolve user-process handles HERE in caller process context before queuing to NetWorkerThread! */
    ANET_IRP_CTX(Irp) = NULL;

    if (code == IOCTL_NET_ACCEPT) {
        if (!buf || inLen < sizeof(ANET_ACCEPT_IO)) {
            NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
            return STATUS_INVALID_PARAMETER;
        }
        ANET_ACCEPT_IO *io = (ANET_ACCEPT_IO *)buf;
        PFILE_OBJECT childFo = NULL;
        NTSTATUS st = ObReferenceObjectByHandle(
            (HANDLE)(ULONG_PTR)io->AcceptSocketHandle,
            0,
            IoFileObjectType,
            Irp->RequestorMode,
            (PVOID *)&childFo,
            NULL
        );
        if (!NT_SUCCESS(st) || !childFo || childFo->DeviceObject != gNetDevice) {
            if (childFo) ObDereferenceObject(childFo);
            if (outLen >= sizeof(ANET_ACCEPT_IO)) {
                io->WsaError = ANET_WSAENOTSOCK;
                NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_ACCEPT_IO));
                return STATUS_SUCCESS;
            }
            NetCompleteIrp(Irp, STATUS_INVALID_HANDLE, 0);
            return STATUS_INVALID_HANDLE;
        }
        ANET_IRP_CTX(Irp) = childFo;
    } else if (code == IOCTL_NET_EVENT_SELECT) {
        if (!buf || inLen < sizeof(ANET_EVENT_SELECT_IN)) {
            NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
            return STATUS_INVALID_PARAMETER;
        }
        ANET_EVENT_SELECT_IN *in = (ANET_EVENT_SELECT_IN *)buf;
        if (in->EventHandle != 0 && in->EventMask != 0) {
            PKEVENT evObj = NULL;
            NTSTATUS st = ObReferenceObjectByHandle(
                (HANDLE)(ULONG_PTR)in->EventHandle,
                EVENT_MODIFY_STATE,
                ExEventObjectType,
                Irp->RequestorMode,
                (PVOID *)&evObj,
                NULL
            );
            if (!NT_SUCCESS(st)) {
                NetCompleteIrp(Irp, st, 0);
                return st;
            }
            ANET_IRP_CTX(Irp) = evObj;
        }
    } else if (code == IOCTL_NET_ENUM_EVENTS) {
        if (!buf || inLen < sizeof(ANET_ENUM_EVENTS_IO) || outLen < sizeof(ANET_ENUM_EVENTS_IO)) {
            NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
            return STATUS_INVALID_PARAMETER;
        }
        ANET_ENUM_EVENTS_IO *io = (ANET_ENUM_EVENTS_IO *)buf;
        if (io->ResetEventHandle != 0) {
            PKEVENT evObj = NULL;
            if (NT_SUCCESS(ObReferenceObjectByHandle(
                    (HANDLE)(ULONG_PTR)io->ResetEventHandle,
                    EVENT_MODIFY_STATE,
                    ExEventObjectType,
                    Irp->RequestorMode,
                    (PVOID *)&evObj,
                    NULL))) {
                ANET_IRP_CTX(Irp) = evObj;
            }
        }
    } else if (code == IOCTL_NET_POLL) {
        if (!buf || inLen < sizeof(ANET_POLL_IO) || outLen < sizeof(ANET_POLL_IO)) {
            NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
            return STATUS_INVALID_PARAMETER;
        }
        ANET_POLL_IO *io = (ANET_POLL_IO *)buf;
        if (io->Count > ANET_POLL_MAX_FDS) {
            io->WsaError = ANET_WSAEINVAL;
            NetCompleteIrp(Irp, STATUS_SUCCESS, sizeof(ANET_POLL_IO));
            return STATUS_SUCCESS;
        }
        ANET_POLL_WAITER *w = (ANET_POLL_WAITER *)ExAllocatePoolWithTag(NonPagedPool, sizeof(ANET_POLL_WAITER), 'pTeN');
        if (!w) {
            NetCompleteIrp(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        RtlZeroMemory(w, sizeof(*w));
        w->Irp   = Irp;
        w->Count = io->Count;
        for (ULONG i = 0; i < io->Count; i++) {
            PFILE_OBJECT sfo = NULL;
            if (NT_SUCCESS(ObReferenceObjectByHandle(
                    (HANDLE)(ULONG_PTR)io->Entries[i].SocketHandle,
                    0,
                    IoFileObjectType,
                    Irp->RequestorMode,
                    (PVOID *)&sfo,
                    NULL)) && sfo && sfo->DeviceObject == gNetDevice) {
                w->Files[i] = sfo;
                w->Socks[i] = (PANET_SOCKET)sfo->FsContext;
            } else {
                if (sfo) ObDereferenceObject(sfo);
                w->Files[i] = NULL;
                w->Socks[i] = NULL;
            }
        }
        ANET_IRP_CTX(Irp) = w;
    } else if (code == IOCTL_NET_RECVFROM_OVERLAPPED) {
        if (!buf || inLen < sizeof(ANET_RECVFROM_OV_IN)) {
            NetCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
            return STATUS_INVALID_PARAMETER;
        }
        PEPROCESS proc = PsGetCurrentProcess();
        ObReferenceObjectByPointer(proc, 0, NULL, KernelMode);
        ANET_IRP_CTX(Irp) = proc;
    }

    return NetEnqueueCmdIrp(Irp);
}

NTSTATUS Arm64NetDriverEntry(IN PDRIVER_OBJECT DriverObject, IN PUNICODE_STRING RegistryPath) {
    (VOID)RegistryPath;
    UNICODE_STRING devName, linkName;
    NTSTATUS st;

    KeInitializeSpinLock(&gNetIrpLock);
    KeInitializeSpinLock(&gNetInfoLock);
    KeInitializeEvent(&gNetWakeEvent, SynchronizationEvent, FALSE);
    InitializeListHead(&gNetCmdIrps);
    InitializeListHead(&gNetCleanupItems);
    InitializeListHead(&gNetPendingPolls);
    InitializeListHead(&gNetPendingDns);
    RtlZeroMemory(&gNetInfoSnap, sizeof(gNetInfoSnap));

    DriverObject->MajorFunction[IRP_MJ_CREATE]         = NetDispatchCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = NetDispatchClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP]        = NetDispatchCleanup;
    DriverObject->MajorFunction[IRP_MJ_READ]           = NetDispatchReadWrite;
    DriverObject->MajorFunction[IRP_MJ_WRITE]          = NetDispatchReadWrite;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = NetDispatchDeviceControl;

    RtlInitUnicodeString(&devName, L"\\Device\\Arm64Net");
    st = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_NETWORK, 0, FALSE, &gNetDevice);
    if (!NT_SUCCESS(st)) {
        DbgPrint("ARM64NET: IoCreateDevice failed 0x%08X\n", st);
        return st;
    }
    gNetDevice->Flags |= DO_BUFFERED_IO;
    gNetDevice->Flags &= ~DO_DEVICE_INITIALIZING;

    RtlInitUnicodeString(&linkName, L"\\DosDevices\\Arm64Net");
    IoCreateSymbolicLink(&linkName, &devName);

    Arm64VirtioNetInitialize(NetWakeWorker);

    HANDLE hThread = NULL;
    st = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, NULL, NULL, NULL, Arm64NetWorkerThread, NULL);
    if (NT_SUCCESS(st) && hThread) {
        ZwClose(hThread);
    } else {
        DbgPrint("ARM64NET: PsCreateSystemThread failed 0x%08X\n", st);
    }

    DbgPrint("ARM64NET: \\Device\\Arm64Net (\\DosDevices\\Arm64Net) online\n");
    return STATUS_SUCCESS;
}
