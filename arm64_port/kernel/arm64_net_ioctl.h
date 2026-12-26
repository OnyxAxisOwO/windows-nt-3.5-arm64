/*++
 * Shared Kernel <-> User IOCTL Contract for \Device\Arm64Net (\DosDevices\Arm64Net)
 * Windows NT 3.5 (Build 782) ARM64 Port
 *
 * All structures use explicit fixed-width integer types (unsigned int / unsigned long long)
 * so kernel and user-mode layouts remain 100% ABI-identical across header upgrades.
 --*/

#ifndef _ARM64_NET_IOCTL_H_
#define _ARM64_NET_IOCTL_H_

#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#endif

#ifndef FILE_DEVICE_NETWORK
#define FILE_DEVICE_NETWORK 0x00000012
#endif
#ifndef METHOD_BUFFERED
#define METHOD_BUFFERED 0
#endif
#ifndef FILE_ANY_ACCESS
#define FILE_ANY_ACCESS 0
#endif

#define ARM64_NET_CTL(fn) CTL_CODE(FILE_DEVICE_NETWORK, (0x800 + (fn)), METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_NET_SOCKET_INIT         ARM64_NET_CTL(1)
#define IOCTL_NET_BIND                ARM64_NET_CTL(2)
#define IOCTL_NET_CONNECT             ARM64_NET_CTL(3)
#define IOCTL_NET_LISTEN              ARM64_NET_CTL(4)
#define IOCTL_NET_ACCEPT              ARM64_NET_CTL(5)
#define IOCTL_NET_SEND                ARM64_NET_CTL(6)
#define IOCTL_NET_RECV                ARM64_NET_CTL(7)
#define IOCTL_NET_SENDTO              ARM64_NET_CTL(8)
#define IOCTL_NET_RECVFROM            ARM64_NET_CTL(9)
#define IOCTL_NET_RECVFROM_OVERLAPPED ARM64_NET_CTL(10)
#define IOCTL_NET_SHUTDOWN            ARM64_NET_CTL(11)
#define IOCTL_NET_POLL                ARM64_NET_CTL(12)
#define IOCTL_NET_EVENT_SELECT        ARM64_NET_CTL(13)
#define IOCTL_NET_ENUM_EVENTS         ARM64_NET_CTL(14)
#define IOCTL_NET_SOCKOPT             ARM64_NET_CTL(15)
#define IOCTL_NET_GETNAME             ARM64_NET_CTL(16)
#define IOCTL_NET_GET_INFO            ARM64_NET_CTL(17)
#define IOCTL_NET_DNS_RESOLVE         ARM64_NET_CTL(18)

/* Socket address families / types / protocols (standard WinSock2 values) */
#define ANET_AF_INET          2U
#define ANET_AF_INET6         23U
#define ANET_SOCK_STREAM      1U
#define ANET_SOCK_DGRAM       2U
#define ANET_SOCK_RAW         3U
#define ANET_IPPROTO_IP       0U
#define ANET_IPPROTO_ICMP     1U
#define ANET_IPPROTO_TCP      6U
#define ANET_IPPROTO_UDP      17U
#define ANET_IPPROTO_IPV6     41U

/* Connect flags */
#define ANET_CONNECT_NOWAIT   0x0001U /* Non-blocking connect(): return WSAEWOULDBLOCK if pending */
#define ANET_CONNECT_WAIT     0x0002U /* Blocking connect() or ConnectEx(): pend IRP until complete */

/* Send/Recv flags */
#define ANET_MSG_OOB          0x0001U
#define ANET_MSG_PEEK         0x0002U
#define ANET_MSG_DONTROUTE    0x0004U
#define ANET_IO_NONBLOCK_REQ  0x10000000U /* Return WSAEWOULDBLOCK if socket is non-blocking and not ready */

/* Poll event bits (match WinSock2 POLL* / select) */
#define ANET_POLLIN           0x0001U
#define ANET_POLLOUT          0x0002U
#define ANET_POLLERR          0x0004U
#define ANET_POLLHUP          0x0008U
#define ANET_POLLNVAL         0x0010U
#define ANET_POLLPRI          0x0020U

/* WSAEventSelect FD_* bits & indices (exact WinSock2 values) */
#define ANET_FD_READ_BIT      0U
#define ANET_FD_WRITE_BIT     1U
#define ANET_FD_OOB_BIT       2U
#define ANET_FD_ACCEPT_BIT    3U
#define ANET_FD_CONNECT_BIT   4U
#define ANET_FD_CLOSE_BIT     5U
#define ANET_FD_MAX_EVENTS    10U

#define ANET_FD_READ          (1U << ANET_FD_READ_BIT)
#define ANET_FD_WRITE         (1U << ANET_FD_WRITE_BIT)
#define ANET_FD_OOB           (1U << ANET_FD_OOB_BIT)
#define ANET_FD_ACCEPT        (1U << ANET_FD_ACCEPT_BIT)
#define ANET_FD_CONNECT       (1U << ANET_FD_CONNECT_BIT)
#define ANET_FD_CLOSE         (1U << ANET_FD_CLOSE_BIT)

/* Sockopt op codes */
#define ANET_OPT_NONBLOCK     1U  /* FIONBIO */
#define ANET_OPT_FIONREAD     2U  /* FIONREAD (get) */
#define ANET_OPT_TCP_NODELAY  3U
#define ANET_OPT_REUSEADDR    4U
#define ANET_OPT_KEEPALIVE    5U
#define ANET_OPT_RCVBUF       6U
#define ANET_OPT_SNDBUF       7U
#define ANET_OPT_ERROR        8U  /* SO_ERROR (get & clear) */
#define ANET_OPT_TYPE         9U  /* SO_TYPE (get) */
#define ANET_OPT_BROADCAST    10U
#define ANET_OPT_TTL          11U
#define ANET_OPT_IPV6_V6ONLY  12U
#define ANET_OPT_LINGER       13U /* Low16=onoff, High16=linger_sec */
#define ANET_OPT_RCVTIMEO     14U /* ms */
#define ANET_OPT_SNDTIMEO     15U /* ms */
#define ANET_OPT_ACCEPTCONN   16U /* SO_ACCEPTCONN (get) */

/* Fixed-width WinSock error codes used across kernel/user boundary */
#define ANET_WSA_OK             0U
#define ANET_WSAEINTR           10004U
#define ANET_WSAEBADF           10009U
#define ANET_WSAEACCES          10013U
#define ANET_WSAEFAULT          10014U
#define ANET_WSAEINVAL          10022U
#define ANET_WSAEMFILE          10024U
#define ANET_WSAEWOULDBLOCK     10035U
#define ANET_WSAEINPROGRESS     10036U
#define ANET_WSAEALREADY        10037U
#define ANET_WSAENOTSOCK        10038U
#define ANET_WSAEDESTADDRREQ    10039U
#define ANET_WSAEMSGSIZE        10040U
#define ANET_WSAEPROTOTYPE      10041U
#define ANET_WSAENOPROTOOPT     10042U
#define ANET_WSAEPROTONOSUPPORT 10043U
#define ANET_WSAEOPNOTSUPP      10045U
#define ANET_WSAEAFNOSUPPORT    10047U
#define ANET_WSAEADDRINUSE      10048U
#define ANET_WSAEADDRNOTAVAIL   10049U
#define ANET_WSAENETDOWN        10050U
#define ANET_WSAENETUNREACH     10051U
#define ANET_WSAECONNABORTED    10053U
#define ANET_WSAECONNRESET      10054U
#define ANET_WSAENOBUFS         10055U
#define ANET_WSAEISCONN         10056U
#define ANET_WSAENOTCONN        10057U
#define ANET_WSAESHUTDOWN       10058U
#define ANET_WSAETIMEDOUT       10060U
#define ANET_WSAECONNREFUSED    10061U
#define ANET_WSAEHOSTUNREACH    10065U
#define ANET_WSAHOST_NOT_FOUND  11001U
#define ANET_WSATRY_AGAIN       11002U
#define ANET_WSANO_DATA         11004U

#pragma pack(push, 8)

typedef struct _ANET_SOCKET_INIT_IN {
    unsigned int Family;
    unsigned int Type;
    unsigned int Protocol;
    unsigned int Flags;
} ANET_SOCKET_INIT_IN;

typedef struct _ANET_STATUS_OUT {
    unsigned int WsaError;
    unsigned int Extra;
} ANET_STATUS_OUT;

typedef struct _ANET_ADDR_IO {
    unsigned int   Ip4NetOrder;     /* Network byte order IPv4 (0 = INADDR_ANY) */
    unsigned short PortHostOrder;   /* Host byte order TCP/UDP port */
    unsigned short Family;          /* ANET_AF_INET or ANET_AF_INET6 */
    unsigned int   Flags;           /* Operation-specific flags */
    unsigned int   WsaError;        /* Out: WinSock error code */
    unsigned int   SendLen;         /* Optional initial ConnectEx send payload length following struct */
    unsigned int   Reserved;
} ANET_ADDR_IO;

typedef struct _ANET_LISTEN_IN {
    unsigned int Backlog;
    unsigned int Reserved;
} ANET_LISTEN_IN;

typedef struct _ANET_ACCEPT_IO {
    unsigned long long AcceptSocketHandle; /* In: freshly opened \Device\Arm64Net handle */
    unsigned int       Flags;              /* In: ANET_IO_NONBLOCK_REQ if non-blocking */
    unsigned int       WsaError;           /* Out */
    unsigned int       PeerIp4NetOrder;    /* Out */
    unsigned short     PeerPortHostOrder;  /* Out */
    unsigned short     LocalPortHostOrder; /* Out */
    unsigned int       LocalIp4NetOrder;   /* Out */
    unsigned int       Reserved;
} ANET_ACCEPT_IO;

/* IOCTL_NET_SEND: input = [ANET_SEND_HDR + payload], output = ANET_SEND_OUT */
typedef struct _ANET_SEND_HDR {
    unsigned int Flags;
    unsigned int DataLen;
} ANET_SEND_HDR;

typedef struct _ANET_SEND_OUT {
    unsigned int WsaError;
    unsigned int BytesSent;
} ANET_SEND_OUT;

/* IOCTL_NET_RECV: input = ANET_RECV_IN, output = [ANET_RECV_HDR + payload] */
typedef struct _ANET_RECV_IN {
    unsigned int Flags;
    unsigned int MaxLen;
} ANET_RECV_IN;

typedef struct _ANET_RECV_HDR {
    unsigned int WsaError;
    unsigned int BytesRead;
} ANET_RECV_HDR;

/* IOCTL_NET_SENDTO: input = [ANET_SENDTO_HDR + payload], output = ANET_SEND_OUT */
typedef struct _ANET_SENDTO_HDR {
    unsigned int   DestIp4NetOrder;
    unsigned short DestPortHostOrder;
    unsigned short Reserved;
    unsigned int   Flags;
    unsigned int   DataLen;
} ANET_SENDTO_HDR;

/* IOCTL_NET_RECVFROM: input = ANET_RECV_IN, output = [ANET_RECVFROM_HDR + payload] */
typedef struct _ANET_RECVFROM_HDR {
    unsigned int   WsaError;
    unsigned int   BytesRead;
    unsigned int   SrcIp4NetOrder;
    unsigned short SrcPortHostOrder;
    unsigned short Reserved;
} ANET_RECVFROM_HDR;

/* IOCTL_NET_RECVFROM_OVERLAPPED: writes directly to user pointers and returns Information = payloadLen */
typedef struct _ANET_RECVFROM_OV_IN {
    unsigned long long UserBufVa;
    unsigned long long UserSrcIpVa;   /* Optional: points to u32 net-order IPv4 */
    unsigned long long UserSrcPortVa; /* Optional: points to u16 host-order port */
    unsigned int       BufLen;
    unsigned int       Flags;
} ANET_RECVFROM_OV_IN;

typedef struct _ANET_SHUTDOWN_IN {
    unsigned int How; /* 0=SD_RECEIVE, 1=SD_SEND, 2=SD_BOTH */
    unsigned int Reserved;
} ANET_SHUTDOWN_IN;

#define ANET_POLL_MAX_FDS 64U

typedef struct _ANET_POLL_ENTRY {
    unsigned long long SocketHandle;
    unsigned int       Events;
    unsigned int       REvents;
} ANET_POLL_ENTRY;

typedef struct _ANET_POLL_IO {
    unsigned int    Count;
    unsigned int    TimeoutMs;      /* 0xFFFFFFFF = infinite */
    unsigned int    ReadyCount;     /* Out */
    unsigned int    WsaError;       /* Out */
    ANET_POLL_ENTRY Entries[ANET_POLL_MAX_FDS];
} ANET_POLL_IO;

typedef struct _ANET_EVENT_SELECT_IN {
    unsigned long long EventHandle; /* 0 = disassociate */
    unsigned int       EventMask;
    unsigned int       Reserved;
} ANET_EVENT_SELECT_IN;

typedef struct _ANET_ENUM_EVENTS_IO {
    unsigned long long ResetEventHandle; /* Optional: reset after reading */
    unsigned int       NetworkEvents;    /* Out: bitmask of ANET_FD_* */
    unsigned int       WsaError;         /* Out */
    unsigned int       ErrorCode[ANET_FD_MAX_EVENTS]; /* Out */
} ANET_ENUM_EVENTS_IO;

typedef struct _ANET_SOCKOPT_IO {
    unsigned int Option;   /* ANET_OPT_* */
    unsigned int IsSet;    /* 1=set, 0=get */
    unsigned int Value;    /* In/Out */
    unsigned int WsaError; /* Out */
} ANET_SOCKOPT_IO;

typedef struct _ANET_GETNAME_IO {
    unsigned int   Peer;          /* 0=getsockname, 1=getpeername */
    unsigned int   WsaError;      /* Out */
    unsigned int   Ip4NetOrder;   /* Out */
    unsigned short PortHostOrder; /* Out */
    unsigned short Family;        /* Out */
} ANET_GETNAME_IO;

typedef struct _ANET_INFO_OUT {
    unsigned int  Ready;
    unsigned int  LinkUp;
    unsigned int  DhcpBound;
    unsigned int  Mtu;
    unsigned int  Ip4NetOrder;
    unsigned int  NetmaskNetOrder;
    unsigned int  GatewayNetOrder;
    unsigned int  DnsCount;
    unsigned int  DnsNetOrder[4];
    unsigned char Mac[6];
    unsigned char Pad[2];
    unsigned int  RxPackets;
    unsigned int  TxPackets;
    unsigned int  IrqCount;
    unsigned int  Reserved;
} ANET_INFO_OUT;

typedef struct _ANET_DNS_IO {
    char         Hostname[256]; /* In */
    unsigned int WsaError;      /* Out */
    unsigned int AddrCount;     /* Out */
    unsigned int AddrsNetOrder[8]; /* Out */
} ANET_DNS_IO;

#pragma pack(pop)

#endif /* _ARM64_NET_IOCTL_H_ */
