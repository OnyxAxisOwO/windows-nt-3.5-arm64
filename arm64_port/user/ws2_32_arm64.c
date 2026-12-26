/*++
 * ARM64 WS2_32.DLL (Winsock 2.2) for Windows NT 3.5 (Build 782)
 *
 * Every SOCKET is a real NT kernel HANDLE to \Device\Arm64Net opened with
 * FILE_FLAG_OVERLAPPED, enabling native CreateIoCompletionPort((HANDLE)s, ...),
 * overlapped WSARecv/WSASend/WSARecvFrom/ConnectEx/AcceptEx -> IOCP/hEvent,
 * kernel-driven WSAEventSelect/WSAEnumNetworkEvents, select/WSAPoll,
 * getaddrinfo/GetAddrInfoW/GetAddrInfoExW, and IPv4 + AF_INET6 dual-stack.
 *
 * Uses standard OVERLAPPED / IO_STATUS_BLOCK from headers with zero hardcoded
 * 32-bit offsets so it stays 100% ABI-compatible across header widening.
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN

#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <windows.h>
#include "arm64_net_ioctl.h"

int _fltused = 0;

/* ============================================================================
 * Standard Win64 ARM64 Winsock 2.2 Types & Constants (Exact MS SDK ABI)
 * ============================================================================ */

typedef UINT_PTR WS2_SOCKET;
#define WS2_INVALID_SOCKET  ((WS2_SOCKET)(~0ULL))
#define WS2_SOCKET_ERROR    (-1)

#ifndef GUID_DEFINED
#define GUID_DEFINED
typedef struct _GUID {
    unsigned int   Data1;
    unsigned short Data2;
    unsigned short Data3;
    unsigned char  Data4[8];
} GUID;
#endif

#define WS2_AF_UNSPEC       0
#define WS2_AF_INET         2
#define WS2_AF_INET6        23

#define WS2_SOCK_STREAM     1
#define WS2_SOCK_DGRAM      2
#define WS2_SOCK_RAW        3

#define WS2_IPPROTO_IP      0
#define WS2_IPPROTO_ICMP    1
#define WS2_IPPROTO_TCP     6
#define WS2_IPPROTO_UDP     17
#define WS2_IPPROTO_IPV6    41

#define WS2_SOL_SOCKET      0xFFFF

#define WS2_SO_DEBUG        0x0001
#define WS2_SO_ACCEPTCONN   0x0002
#define WS2_SO_REUSEADDR    0x0004
#define WS2_SO_KEEPALIVE    0x0008
#define WS2_SO_DONTROUTE    0x0010
#define WS2_SO_BROADCAST    0x0020
#define WS2_SO_LINGER       0x0080
#define WS2_SO_OOBINLINE    0x0100
#define WS2_SO_SNDBUF       0x1001
#define WS2_SO_RCVBUF       0x1002
#define WS2_SO_SNDTIMEO     0x1005
#define WS2_SO_RCVTIMEO     0x1006
#define WS2_SO_ERROR        0x1007
#define WS2_SO_TYPE         0x1008
#define WS2_SO_UPDATE_ACCEPT_CONTEXT  0x700B
#define WS2_SO_UPDATE_CONNECT_CONTEXT 0x7010

#define WS2_TCP_NODELAY     0x0001
#define WS2_IP_TTL          4
#define WS2_IP_TOS          3
#define WS2_IPV6_V6ONLY     27

#define WS2_FIONREAD        0x4004667FUL
#define WS2_FIONBIO         0x8004667EUL

#define WS2_SIO_GET_EXTENSION_FUNCTION_POINTER 0xC8000006UL
#define WS2_SIO_KEEPALIVE_VALS                 0x98000004UL
#define WS2_SIO_UDP_CONNRESET                  0x9800000CUL
#define WS2_SIO_ROUTING_INTERFACE_QUERY        0xC8000014UL
#define WS2_SIO_ADDRESS_LIST_QUERY             0x48000016UL
#define WS2_SIO_BASE_HANDLE                    0x48000022UL

#define WS2_WSA_IO_PENDING         997
#define WS2_WSA_IO_INCOMPLETE      996
#define WS2_WSA_INVALID_HANDLE     6
#define WS2_WSA_INVALID_PARAMETER  87
#define WS2_WSA_NOT_ENOUGH_MEMORY  8

#define WS2_POLLRDNORM      0x0100
#define WS2_POLLRDBAND      0x0200
#define WS2_POLLIN          (WS2_POLLRDNORM | WS2_POLLRDBAND)
#define WS2_POLLPRI         0x0400
#define WS2_POLLWRNORM      0x0010
#define WS2_POLLOUT         (WS2_POLLWRNORM)
#define WS2_POLLWRBAND      0x0020
#define WS2_POLLERR         0x0001
#define WS2_POLLHUP         0x0002
#define WS2_POLLNVAL        0x0004

#define WS2_AI_PASSIVE      0x0001
#define WS2_AI_CANONNAME    0x0002
#define WS2_AI_NUMERICHOST  0x0004
#define WS2_AI_NUMERICSERV  0x0008

#define WS2_NI_NUMERICHOST  0x02
#define WS2_NI_NUMERICSERV  0x08

typedef struct _WS2_SOCKADDR {
    USHORT sa_family;
    CHAR   sa_data[14];
} WS2_SOCKADDR;

typedef struct _WS2_SOCKADDR_IN {
    USHORT sin_family;
    USHORT sin_port;
    ULONG  sin_addr;
    CHAR   sin_zero[8];
} WS2_SOCKADDR_IN;

typedef struct _WS2_SOCKADDR_IN6 {
    USHORT sin6_family;
    USHORT sin6_port;
    ULONG  sin6_flowinfo;
    UCHAR  sin6_addr[16];
    ULONG  sin6_scope_id;
} WS2_SOCKADDR_IN6;

typedef struct _WS2_SOCKADDR_STORAGE {
    USHORT    ss_family;
    CHAR      __ss_pad1[6];
    LONGLONG  __ss_align;
    CHAR      __ss_pad2[112];
} WS2_SOCKADDR_STORAGE;

/* Exact Win64 WSADATA (408 bytes) */
typedef struct _WS2_WSADATA {
    WORD           wVersion;
    WORD           wHighVersion;
    unsigned short iMaxSockets;
    unsigned short iMaxUdpDg;
    char          *lpVendorInfo;
    char           szDescription[257];
    char           szSystemStatus[129];
} WS2_WSADATA;

typedef struct _WS2_WSABUF {
    ULONG  len;
    CHAR  *buf;
} WS2_WSABUF;

typedef struct _WS2_WSANETWORKEVENTS {
    LONG lNetworkEvents;
    INT  iErrorCode[10];
} WS2_WSANETWORKEVENTS;

typedef struct _WS2_POLLFD {
    WS2_SOCKET fd;
    SHORT      events;
    SHORT      revents;
} WS2_POLLFD;

typedef struct _WS2_FD_SET {
    UINT       fd_count;
    WS2_SOCKET fd_array[64];
} WS2_FD_SET;

typedef struct _WS2_TIMEVAL {
    LONG tv_sec;
    LONG tv_usec;
} WS2_TIMEVAL;

typedef struct _WS2_LINGER {
    USHORT l_onoff;
    USHORT l_linger;
} WS2_LINGER;

typedef struct _WS2_ADDRINFOA {
    INT                    ai_flags;
    INT                    ai_family;
    INT                    ai_socktype;
    INT                    ai_protocol;
    SIZE_T                 ai_addrlen;
    CHAR                  *ai_canonname;
    WS2_SOCKADDR          *ai_addr;
    struct _WS2_ADDRINFOA *ai_next;
} WS2_ADDRINFOA;

typedef struct _WS2_ADDRINFOW {
    INT                    ai_flags;
    INT                    ai_family;
    INT                    ai_socktype;
    INT                    ai_protocol;
    SIZE_T                 ai_addrlen;
    WCHAR                 *ai_canonname;
    WS2_SOCKADDR          *ai_addr;
    struct _WS2_ADDRINFOW *ai_next;
} WS2_ADDRINFOW;

typedef struct _WS2_ADDRINFOEXW {
    INT                      ai_flags;
    INT                      ai_family;
    INT                      ai_socktype;
    INT                      ai_protocol;
    SIZE_T                   ai_addrlen;
    WCHAR                   *ai_canonname;
    WS2_SOCKADDR            *ai_addr;
    PVOID                    ai_blob;
    SIZE_T                   ai_bloblen;
    GUID                    *ai_provider;
    struct _WS2_ADDRINFOEXW *ai_next;
} WS2_ADDRINFOEXW;

typedef struct _WS2_HOSTENT {
    CHAR  *h_name;
    CHAR **h_aliases;
    SHORT  h_addrtype;
    SHORT  h_length;
    CHAR **h_addr_list;
} WS2_HOSTENT;

typedef struct _WS2_SERVENT {
    CHAR  *s_name;
    CHAR **s_aliases;
    SHORT  s_port;
    CHAR  *s_proto;
} WS2_SERVENT;

typedef struct _WS2_PROTOENT {
    CHAR  *p_name;
    CHAR **p_aliases;
    SHORT  p_proto;
} WS2_PROTOENT;

typedef struct _WS2_WSAPROTOCOLCHAIN {
    INT   ChainLen;
    DWORD ChainEntries[7];
} WS2_WSAPROTOCOLCHAIN;

typedef struct _WS2_WSAPROTOCOL_INFOW {
    DWORD                dwServiceFlags1;
    DWORD                dwServiceFlags2;
    DWORD                dwServiceFlags3;
    DWORD                dwServiceFlags4;
    DWORD                dwProviderFlags;
    GUID                 ProviderId;
    DWORD                dwCatalogEntryId;
    WS2_WSAPROTOCOLCHAIN ProtocolChain;
    INT                  iVersion;
    INT                  iAddressFamily;
    INT                  iMaxSockAddr;
    INT                  iMinSockAddr;
    INT                  iSocketType;
    INT                  iProtocol;
    INT                  iProtocolMaxOffset;
    INT                  iNetworkByteOrder;
    INT                  iSecurityScheme;
    DWORD                dwMessageSize;
    DWORD                dwProviderReserved;
    WCHAR                szProtocol[256];
} WS2_WSAPROTOCOL_INFOW;

typedef struct _WS2_WSAPROTOCOL_INFOA {
    DWORD                dwServiceFlags1;
    DWORD                dwServiceFlags2;
    DWORD                dwServiceFlags3;
    DWORD                dwServiceFlags4;
    DWORD                dwProviderFlags;
    GUID                 ProviderId;
    DWORD                dwCatalogEntryId;
    WS2_WSAPROTOCOLCHAIN ProtocolChain;
    INT                  iVersion;
    INT                  iAddressFamily;
    INT                  iMaxSockAddr;
    INT                  iMinSockAddr;
    INT                  iSocketType;
    INT                  iProtocol;
    INT                  iProtocolMaxOffset;
    INT                  iNetworkByteOrder;
    INT                  iSecurityScheme;
    DWORD                dwMessageSize;
    DWORD                dwProviderReserved;
    CHAR                 szProtocol[256];
} WS2_WSAPROTOCOL_INFOA;

typedef struct _WS2_WSAMSG {
    WS2_SOCKADDR *name;
    INT           namelen;
    WS2_WSABUF   *lpBuffers;
    ULONG         dwBufferCount;
    WS2_WSABUF    Control;
    ULONG         dwFlags;
} WS2_WSAMSG;

typedef VOID (CALLBACK *LPWSAOVERLAPPED_COMPLETION_ROUTINE)(
    DWORD dwError, DWORD cbTransferred, LPOVERLAPPED lpOverlapped, DWORD dwFlags
);

/* Compile-time Win64 ARM64 ABI layout assertions */
_Static_assert(sizeof(WS2_WSADATA) == 408, "Win64 WSADATA must be 408 bytes");
_Static_assert(sizeof(WS2_WSABUF) == 16, "Win64 WSABUF must be 16 bytes");
_Static_assert(sizeof(WS2_SOCKADDR_IN) == 16, "SOCKADDR_IN must be 16 bytes");
_Static_assert(sizeof(WS2_SOCKADDR_IN6) == 28, "SOCKADDR_IN6 must be 28 bytes");
_Static_assert(sizeof(WS2_WSANETWORKEVENTS) == 44, "WSANETWORKEVENTS must be 44 bytes");
_Static_assert(sizeof(WS2_POLLFD) == 16, "Win64 WSAPOLLFD must be 16 bytes");
_Static_assert(sizeof(WS2_ADDRINFOA) == 48, "Win64 ADDRINFOA must be 48 bytes");
_Static_assert(sizeof(WS2_ADDRINFOW) == 48, "Win64 ADDRINFOW must be 48 bytes");
_Static_assert(sizeof(WS2_ADDRINFOEXW) == 72, "Win64 ADDRINFOEXW must be 72 bytes");

/* ============================================================================
 * Small Freestanding Helpers & Kernel Sync IOCTL Wrapper
 * ============================================================================ */

static void ws_zero(void *p, size_t n) {
    unsigned char *b = (unsigned char *)p;
    while (n--) *b++ = 0;
}

static void ws_copy(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
}

static size_t ws_strlen(const char *s) {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

static size_t ws_wcslen(const WCHAR *s) {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

static int ws_stricmp(const char *a, const char *b) {
    while (*a && *b) {
        char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a + 32) : *a;
        char cb = (*b >= 'A' && *b <= 'Z') ? (char)(*b + 32) : *b;
        if (ca != cb) return (unsigned char)ca - (unsigned char)cb;
        a++; b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}

static int ws_atoi(const char *s) {
    int v = 0;
    if (!s) return 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return v;
}

static int ws_wtoi(const WCHAR *s) {
    int v = 0;
    if (!s) return 0;
    while (*s >= L'0' && *s <= L'9') { v = v * 10 + (*s - L'0'); s++; }
    return v;
}

static void ws_set_err(INT err) {
    SetLastError((DWORD)err);
}

static INT ws_ntstatus_to_wsa(NTSTATUS st) {
    switch (st) {
        case STATUS_SUCCESS:                return 0;
        case STATUS_PENDING:                return WS2_WSA_IO_PENDING;
        case STATUS_CANCELLED:              return ANET_WSAEINTR;
        case STATUS_INVALID_HANDLE:         return ANET_WSAENOTSOCK;
        case STATUS_INVALID_PARAMETER:      return ANET_WSAEINVAL;
        case STATUS_CONNECTION_RESET:       return ANET_WSAECONNRESET;
        case STATUS_CONNECTION_ABORTED:     return ANET_WSAECONNABORTED;
        case STATUS_CONNECTION_REFUSED:     return ANET_WSAECONNREFUSED;
        case STATUS_IO_TIMEOUT:             return ANET_WSAETIMEDOUT;
        case STATUS_INVALID_CONNECTION:     return ANET_WSAENOTCONN;
        case STATUS_NETWORK_UNREACHABLE:    return ANET_WSAENETUNREACH;
        case STATUS_ADDRESS_ALREADY_EXISTS: return ANET_WSAEADDRINUSE;
        case STATUS_INSUFFICIENT_RESOURCES: return ANET_WSAENOBUFS;
        default:                            return ANET_WSAECONNRESET;
    }
}

/* Synchronous DeviceIoControl on an OVERLAPPED socket handle WITHOUT disturbing any attached IOCP:
 * passes ApcContext = NULL and a dedicated local SynchronizationEvent! */
static NTSTATUS ws_sync_ioctl(
    HANDLE hSock,
    ULONG  ioctlCode,
    PVOID  inBuf,
    ULONG  inLen,
    PVOID  outBuf,
    ULONG  outLen,
    ULONG *outBytes
    )
{
    HANDLE hEv = NULL;
    NTSTATUS st = NtCreateEvent(&hEv, EVENT_ALL_ACCESS, NULL, SynchronizationEvent, FALSE);
    if (!NT_SUCCESS(st)) return st;

    IO_STATUS_BLOCK iosb;
    ws_zero(&iosb, sizeof(iosb));
    st = NtDeviceIoControlFile(
        hSock,
        hEv,
        NULL,
        NULL, /* ApcContext=NULL => NEVER queues onto an associated IOCP! */
        &iosb,
        ioctlCode,
        inBuf,
        inLen,
        outBuf,
        outLen
    );
    if (st == STATUS_PENDING) {
        NtWaitForSingleObject(hEv, FALSE, NULL);
        st = iosb.Status;
    }
    NtClose(hEv);
    if (outBytes) *outBytes = (ULONG)iosb.Information;
    return st;
}

static HANDLE ws_open_device_handle(BOOL overlapped) {
    return CreateFileW(
        L"\\\\.\\Arm64Net",
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        overlapped ? FILE_FLAG_OVERLAPPED : 0,
        NULL
    );
}

/* ============================================================================
 * Byte Order & IPv4/IPv6 Address Conversion Helpers
 * ============================================================================ */

ULONG WINAPI htonl(ULONG hostlong) {
    return ((hostlong & 0x000000FFUL) << 24) |
           ((hostlong & 0x0000FF00UL) << 8)  |
           ((hostlong & 0x00FF0000UL) >> 8)  |
           ((hostlong & 0xFF000000UL) >> 24);
}

USHORT WINAPI htons(USHORT hostshort) {
    return (USHORT)(((hostshort & 0x00FFU) << 8) | ((hostshort & 0xFF00U) >> 8));
}

ULONG WINAPI ntohl(ULONG netlong) { return htonl(netlong); }
USHORT WINAPI ntohs(USHORT netshort) { return htons(netshort); }

INT WINAPI WSAHtonl(WS2_SOCKET s, ULONG hostlong, ULONG *lpnetlong) {
    (void)s;
    if (!lpnetlong) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    *lpnetlong = htonl(hostlong);
    return 0;
}
INT WINAPI WSAHtons(WS2_SOCKET s, USHORT hostshort, USHORT *lpnetshort) {
    (void)s;
    if (!lpnetshort) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    *lpnetshort = htons(hostshort);
    return 0;
}
INT WINAPI WSANtohl(WS2_SOCKET s, ULONG netlong, ULONG *lphostlong) {
    (void)s;
    if (!lphostlong) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    *lphostlong = ntohl(netlong);
    return 0;
}
INT WINAPI WSANtohs(WS2_SOCKET s, USHORT netshort, USHORT *lphostshort) {
    (void)s;
    if (!lphostshort) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    *lphostshort = ntohs(netshort);
    return 0;
}

static int parse_ipv4(const char *s, ULONG *outNet) {
    if (!s || !*s) return 0;
    ULONG parts[4] = {0, 0, 0, 0};
    int idx = 0;
    const char *p = s;
    while (*p && idx < 4) {
        if (*p < '0' || *p > '9') return 0;
        ULONG v = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            v = v * 10 + (ULONG)(*p - '0');
            if (v > 255) return 0;
            digits++;
            p++;
        }
        if (digits == 0) return 0;
        parts[idx++] = v;
        if (*p == '.') {
            if (idx == 4) return 0;
            p++;
        } else if (*p != '\0') {
            return 0;
        }
    }
    if (idx != 4) return 0;
    *outNet = parts[0] | (parts[1] << 8) | (parts[2] << 16) | (parts[3] << 24);
    return 1;
}

static void format_ipv4(ULONG ipNet, char *dst, size_t cap) {
    ULONG parts[4] = {
        ipNet & 0xFF, (ipNet >> 8) & 0xFF, (ipNet >> 16) & 0xFF, (ipNet >> 24) & 0xFF
    };
    size_t pos = 0;
    for (int i = 0; i < 4; i++) {
        char tmp[4];
        int n = 0;
        ULONG v = parts[i];
        if (v == 0) tmp[n++] = '0';
        else while (v > 0) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
        while (n > 0 && pos + 1 < cap) dst[pos++] = tmp[--n];
        if (i < 3 && pos + 1 < cap) dst[pos++] = '.';
    }
    if (cap > 0) dst[pos] = '\0';
}

static int parse_ipv6(const char *s, UCHAR out[16]) {
    if (!s || !*s) return 0;
    ws_zero(out, 16);
    if (s[0] == ':' && s[1] == ':' && s[2] == '\0') return 1; /* :: */
    if (s[0] == ':' && s[1] == ':' && s[2] == '1' && s[3] == '\0') { out[15] = 1; return 1; } /* ::1 */

    USHORT words[8];
    ws_zero(words, sizeof(words));
    int count = 0;
    int compressPos = -1;
    const char *p = s;

    if (p[0] == ':' && p[1] == ':') {
        compressPos = 0;
        p += 2;
    }

    while (*p && count < 8) {
        /* Check IPv4-mapped tail like ::ffff:1.2.3.4 */
        const char *dot = p;
        int hasDot = 0;
        while (*dot && *dot != ':') { if (*dot == '.') hasDot = 1; dot++; }
        if (hasDot && count <= 6) {
            ULONG ip4 = 0;
            if (!parse_ipv4(p, &ip4)) return 0;
            words[count++] = (USHORT)(((ip4 & 0xFF) << 8) | ((ip4 >> 8) & 0xFF));
            words[count++] = (USHORT)((((ip4 >> 16) & 0xFF) << 8) | ((ip4 >> 24) & 0xFF));
            while (*p) p++;
            break;
        }
        ULONG v = 0;
        int digits = 0;
        while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F')) {
            ULONG d = (*p <= '9') ? (ULONG)(*p - '0') :
                      (*p <= 'F') ? (ULONG)(*p - 'A' + 10) : (ULONG)(*p - 'a' + 10);
            v = (v << 4) | d;
            if (v > 0xFFFF) return 0;
            digits++;
            p++;
        }
        if (digits == 0) return 0;
        words[count++] = (USHORT)v;
        if (*p == ':') {
            p++;
            if (*p == ':') {
                if (compressPos >= 0) return 0;
                compressPos = count;
                p++;
                if (*p == '\0') break;
            } else if (*p == '\0') {
                return 0;
            }
        } else if (*p != '\0') {
            return 0;
        }
    }

    if (compressPos >= 0) {
        int zeros = 8 - count;
        if (zeros < 0) return 0;
        USHORT fin[8];
        ws_zero(fin, sizeof(fin));
        for (int i = 0; i < compressPos; i++) fin[i] = words[i];
        for (int i = compressPos; i < count; i++) fin[i + zeros] = words[i];
        for (int i = 0; i < 8; i++) {
            out[i * 2] = (UCHAR)(fin[i] >> 8);
            out[i * 2 + 1] = (UCHAR)(fin[i] & 0xFF);
        }
        return 1;
    }
    if (count != 8) return 0;
    for (int i = 0; i < 8; i++) {
        out[i * 2] = (UCHAR)(words[i] >> 8);
        out[i * 2 + 1] = (UCHAR)(words[i] & 0xFF);
    }
    return 1;
}

static void format_ipv6(const UCHAR in[16], char *dst, size_t cap) {
    /* Check :: and ::1 and ::ffff:a.b.c.d */
    int allZero = 1;
    for (int i = 0; i < 16; i++) if (in[i] != 0) allZero = 0;
    if (allZero) {
        if (cap >= 3) { dst[0] = ':'; dst[1] = ':'; dst[2] = '\0'; }
        return;
    }
    int isLoop = 1;
    for (int i = 0; i < 15; i++) if (in[i] != 0) isLoop = 0;
    if (isLoop && in[15] == 1) {
        if (cap >= 4) { dst[0] = ':'; dst[1] = ':'; dst[2] = '1'; dst[3] = '\0'; }
        return;
    }
    static const char hex[] = "0123456789abcdef";
    size_t pos = 0;
    for (int i = 0; i < 8; i++) {
        USHORT w = (USHORT)(((USHORT)in[i * 2] << 8) | in[i * 2 + 1]);
        char tmp[5];
        int n = 0;
        if (w == 0) tmp[n++] = '0';
        else while (w > 0) { tmp[n++] = hex[w & 0xF]; w >>= 4; }
        while (n > 0 && pos + 1 < cap) dst[pos++] = tmp[--n];
        if (i < 7 && pos + 1 < cap) dst[pos++] = ':';
    }
    if (cap > 0) dst[pos] = '\0';
}

ULONG WINAPI inet_addr(const char *cp) {
    ULONG ip = 0;
    if (!parse_ipv4(cp, &ip)) return 0xFFFFFFFFUL;
    return ip;
}

static CHAR gInetNtoaBuf[32];
CHAR *WINAPI inet_ntoa(ULONG inAddr) {
    format_ipv4(inAddr, gInetNtoaBuf, sizeof(gInetNtoaBuf));
    return gInetNtoaBuf;
}

INT WINAPI inet_pton(INT Family, const CHAR *pszAddrString, PVOID pAddrBuf) {
    if (!pszAddrString || !pAddrBuf) { ws_set_err(ANET_WSAEFAULT); return -1; }
    if (Family == WS2_AF_INET) {
        return parse_ipv4(pszAddrString, (ULONG *)pAddrBuf) ? 1 : 0;
    } else if (Family == WS2_AF_INET6) {
        return parse_ipv6(pszAddrString, (UCHAR *)pAddrBuf) ? 1 : 0;
    }
    ws_set_err(ANET_WSAEAFNOSUPPORT);
    return -1;
}

INT WINAPI InetPtonW(INT Family, const WCHAR *pszAddrString, PVOID pAddrBuf) {
    if (!pszAddrString) { ws_set_err(ANET_WSAEFAULT); return -1; }
    char tmp[128];
    size_t i = 0;
    while (pszAddrString[i] && i < 127) { tmp[i] = (char)(pszAddrString[i] & 0xFF); i++; }
    tmp[i] = '\0';
    return inet_pton(Family, tmp, pAddrBuf);
}

const CHAR *WINAPI inet_ntop(INT Family, const VOID *pAddr, CHAR *pStringBuf, SIZE_T StringBufSize) {
    if (!pAddr || !pStringBuf || StringBufSize == 0) {
        ws_set_err(ANET_WSAEINVAL);
        return NULL;
    }
    if (Family == WS2_AF_INET) {
        if (StringBufSize < 16) { ws_set_err(ANET_WSAEINVAL); return NULL; }
        format_ipv4(*(const ULONG *)pAddr, pStringBuf, StringBufSize);
        return pStringBuf;
    } else if (Family == WS2_AF_INET6) {
        if (StringBufSize < 40) { ws_set_err(ANET_WSAEINVAL); return NULL; }
        format_ipv6((const UCHAR *)pAddr, pStringBuf, StringBufSize);
        return pStringBuf;
    }
    ws_set_err(ANET_WSAEAFNOSUPPORT);
    return NULL;
}

const WCHAR *WINAPI InetNtopW(INT Family, const VOID *pAddr, WCHAR *pStringBuf, SIZE_T StringBufSize) {
    char tmp[64];
    if (!inet_ntop(Family, pAddr, tmp, sizeof(tmp))) return NULL;
    size_t n = ws_strlen(tmp);
    if (n + 1 > StringBufSize) { ws_set_err(ANET_WSAEINVAL); return NULL; }
    for (size_t i = 0; i <= n; i++) pStringBuf[i] = (WCHAR)(UCHAR)tmp[i];
    return pStringBuf;
}

/* Translate AF_INET or AF_INET6 (::, ::1, ::ffff:a.b.c.d) sockaddr -> kernel IPv4+port */
static INT ws_sockaddr_to_ip4(
    const WS2_SOCKADDR *sa,
    INT                 namelen,
    unsigned int       *outIpNet,
    USHORT             *outPortHost,
    USHORT             *outFam
    )
{
    if (!sa || namelen < (INT)sizeof(WS2_SOCKADDR_IN)) return ANET_WSAEINVAL;
    if (sa->sa_family == WS2_AF_INET) {
        const WS2_SOCKADDR_IN *sin = (const WS2_SOCKADDR_IN *)sa;
        *outIpNet    = sin->sin_addr;
        *outPortHost = ntohs(sin->sin_port);
        if (outFam) *outFam = WS2_AF_INET;
        return 0;
    }
    if (sa->sa_family == WS2_AF_INET6 && namelen >= (INT)sizeof(WS2_SOCKADDR_IN6)) {
        const WS2_SOCKADDR_IN6 *sin6 = (const WS2_SOCKADDR_IN6 *)sa;
        *outPortHost = ntohs(sin6->sin6_port);
        if (outFam) *outFam = WS2_AF_INET6;
        /* :: (IN6ADDR_ANY) -> 0.0.0.0 */
        int all0 = 1;
        for (int i = 0; i < 16; i++) if (sin6->sin6_addr[i] != 0) all0 = 0;
        if (all0) { *outIpNet = 0; return 0; }
        /* ::1 (IN6ADDR_LOOPBACK) -> 127.0.0.1 */
        int loop = 1;
        for (int i = 0; i < 15; i++) if (sin6->sin6_addr[i] != 0) loop = 0;
        if (loop && sin6->sin6_addr[15] == 1) { *outIpNet = 0x0100007FUL; return 0; }
        /* ::ffff:a.b.c.d (IPv4-mapped IPv6) -> a.b.c.d */
        int v4map = 1;
        for (int i = 0; i < 10; i++) if (sin6->sin6_addr[i] != 0) v4map = 0;
        if (v4map && sin6->sin6_addr[10] == 0xFF && sin6->sin6_addr[11] == 0xFF) {
            *outIpNet = ((ULONG)sin6->sin6_addr[12]) |
                        ((ULONG)sin6->sin6_addr[13] << 8) |
                        ((ULONG)sin6->sin6_addr[14] << 16) |
                        ((ULONG)sin6->sin6_addr[15] << 24);
            return 0;
        }
        return ANET_WSAENETUNREACH;
    }
    return ANET_WSAEAFNOSUPPORT;
}

static VOID ws_ip4_to_sockaddr(
    ULONG          ipNet,
    USHORT         portHost,
    USHORT         fam,
    WS2_SOCKADDR  *outSa,
    INT           *inOutLen
    )
{
    if (!outSa || !inOutLen) return;
    if (fam == WS2_AF_INET6 && *inOutLen >= (INT)sizeof(WS2_SOCKADDR_IN6)) {
        WS2_SOCKADDR_IN6 *sin6 = (WS2_SOCKADDR_IN6 *)outSa;
        ws_zero(sin6, sizeof(*sin6));
        sin6->sin6_family = WS2_AF_INET6;
        sin6->sin6_port   = htons(portHost);
        if (ipNet == 0x0100007FUL) {
            sin6->sin6_addr[15] = 1;
        } else if (ipNet != 0) {
            sin6->sin6_addr[10] = 0xFF;
            sin6->sin6_addr[11] = 0xFF;
            sin6->sin6_addr[12] = (UCHAR)(ipNet & 0xFF);
            sin6->sin6_addr[13] = (UCHAR)((ipNet >> 8) & 0xFF);
            sin6->sin6_addr[14] = (UCHAR)((ipNet >> 16) & 0xFF);
            sin6->sin6_addr[15] = (UCHAR)((ipNet >> 24) & 0xFF);
        }
        *inOutLen = (INT)sizeof(WS2_SOCKADDR_IN6);
    } else if (*inOutLen >= (INT)sizeof(WS2_SOCKADDR_IN)) {
        WS2_SOCKADDR_IN *sin = (WS2_SOCKADDR_IN *)outSa;
        ws_zero(sin, sizeof(*sin));
        sin->sin_family = WS2_AF_INET;
        sin->sin_port   = htons(portHost);
        sin->sin_addr   = ipNet;
        *inOutLen = (INT)sizeof(WS2_SOCKADDR_IN);
    }
}

/* ============================================================================
 * Startup / Cleanup / Error
 * ============================================================================ */

INT WINAPI WSAStartup(WORD wVersionRequested, WS2_WSADATA *lpWSAData) {
    if (lpWSAData) {
        ws_zero(lpWSAData, sizeof(*lpWSAData));
        lpWSAData->wVersion     = wVersionRequested ? wVersionRequested : 0x0202;
        lpWSAData->wHighVersion = 0x0202;
        lpWSAData->iMaxSockets  = 32767;
        lpWSAData->iMaxUdpDg    = 65467;
        const char *desc = "WinSock 2.0 (NT 3.5 ARM64 lwIP)";
        const char *stat = "Running";
        ws_copy(lpWSAData->szDescription, desc, ws_strlen(desc) + 1);
        ws_copy(lpWSAData->szSystemStatus, stat, ws_strlen(stat) + 1);
    }
    return 0;
}

INT WINAPI WSACleanup(VOID) { return 0; }
INT WINAPI WSAGetLastError(VOID) { return (INT)GetLastError(); }
VOID WINAPI WSASetLastError(INT iError) { SetLastError((DWORD)iError); }
INT WINAPI WEP(VOID) { return 1; }
BOOL WINAPI WSAIsBlocking(VOID) { return FALSE; }
INT WINAPI WSACancelBlockingCall(VOID) { return 0; }
PVOID WINAPI WSASetBlockingHook(PVOID lpBlockFunc) { (void)lpBlockFunc; return NULL; }
INT WINAPI WSAUnhookBlockingHook(VOID) { return 0; }
INT WINAPI WSACancelAsyncRequest(HANDLE hAsyncTaskHandle) { (void)hAsyncTaskHandle; return 0; }

/* ============================================================================
 * Core Socket Lifecycle (socket / WSASocketW / closesocket / bind / connect / listen / accept)
 * ============================================================================ */

WS2_SOCKET WINAPI WSASocketW(
    INT af, INT type, INT protocol, WS2_WSAPROTOCOL_INFOW *lpProtocolInfo, DWORD g, DWORD dwFlags
    )
{
    (void)g; (void)dwFlags;
    if (lpProtocolInfo) {
        if (af == 0) af = lpProtocolInfo->iAddressFamily;
        if (type == 0) type = lpProtocolInfo->iSocketType;
        if (protocol == 0) protocol = lpProtocolInfo->iProtocol;
    }
    if (af != WS2_AF_INET && af != WS2_AF_INET6) {
        ws_set_err(ANET_WSAEAFNOSUPPORT);
        return WS2_INVALID_SOCKET;
    }
    if (type != WS2_SOCK_STREAM && type != WS2_SOCK_DGRAM && type != WS2_SOCK_RAW) {
        ws_set_err(ANET_WSAEPROTOTYPE);
        return WS2_INVALID_SOCKET;
    }

    /* Always open overlapped so CreateIoCompletionPort & async WSARecv/WSASend work natively */
    HANDLE h = ws_open_device_handle(TRUE);
    if (h == INVALID_HANDLE_VALUE) {
        ws_set_err(ANET_WSAENETDOWN);
        return WS2_INVALID_SOCKET;
    }

    ANET_SOCKET_INIT_IN in;
    ANET_STATUS_OUT out;
    ws_zero(&in, sizeof(in));
    ws_zero(&out, sizeof(out));
    in.Family   = (unsigned int)af;
    in.Type     = (unsigned int)type;
    in.Protocol = (unsigned int)protocol;
    in.Flags    = dwFlags;

    NTSTATUS st = ws_sync_ioctl(h, IOCTL_NET_SOCKET_INIT, &in, sizeof(in), &out, sizeof(out), NULL);
    if (!NT_SUCCESS(st) || out.WsaError != 0) {
        CloseHandle(h);
        ws_set_err(out.WsaError ? (INT)out.WsaError : ws_ntstatus_to_wsa(st));
        return WS2_INVALID_SOCKET;
    }

    return (WS2_SOCKET)h;
}

WS2_SOCKET WINAPI WSASocketA(
    INT af, INT type, INT protocol, WS2_WSAPROTOCOL_INFOA *lpProtocolInfo, DWORD g, DWORD dwFlags
    )
{
    if (lpProtocolInfo) {
        if (af == 0) af = lpProtocolInfo->iAddressFamily;
        if (type == 0) type = lpProtocolInfo->iSocketType;
        if (protocol == 0) protocol = lpProtocolInfo->iProtocol;
    }
    return WSASocketW(af, type, protocol, NULL, g, dwFlags);
}

WS2_SOCKET WINAPI socket(INT af, INT type, INT protocol) {
    return WSASocketW(af, type, protocol, NULL, 0, 1 /* WSA_FLAG_OVERLAPPED */);
}

INT WINAPI closesocket(WS2_SOCKET s) {
    if (s == WS2_INVALID_SOCKET || s == 0) {
        ws_set_err(ANET_WSAENOTSOCK);
        return WS2_SOCKET_ERROR;
    }
    if (!CloseHandle((HANDLE)s)) {
        ws_set_err(ANET_WSAENOTSOCK);
        return WS2_SOCKET_ERROR;
    }
    return 0;
}

INT WINAPI bind(WS2_SOCKET s, const WS2_SOCKADDR *name, INT namelen) {
    ANET_ADDR_IO io;
    ws_zero(&io, sizeof(io));
    INT err = ws_sockaddr_to_ip4(name, namelen, &io.Ip4NetOrder, &io.PortHostOrder, &io.Family);
    if (err != 0) { ws_set_err(err); return WS2_SOCKET_ERROR; }

    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_BIND, &io, sizeof(io), &io, sizeof(io), NULL);
    if (!NT_SUCCESS(st)) { ws_set_err(ws_ntstatus_to_wsa(st)); return WS2_SOCKET_ERROR; }
    if (io.WsaError != 0) { ws_set_err((INT)io.WsaError); return WS2_SOCKET_ERROR; }
    return 0;
}

INT WINAPI connect(WS2_SOCKET s, const WS2_SOCKADDR *name, INT namelen) {
    ANET_ADDR_IO io;
    ws_zero(&io, sizeof(io));
    INT err = ws_sockaddr_to_ip4(name, namelen, &io.Ip4NetOrder, &io.PortHostOrder, &io.Family);
    if (err != 0) { ws_set_err(err); return WS2_SOCKET_ERROR; }
    io.Flags = ANET_CONNECT_NOWAIT;

    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_CONNECT, &io, sizeof(io), &io, sizeof(io), NULL);
    if (!NT_SUCCESS(st)) {
        ws_set_err(io.WsaError ? (INT)io.WsaError : ws_ntstatus_to_wsa(st));
        return WS2_SOCKET_ERROR;
    }
    if (io.WsaError != 0) { ws_set_err((INT)io.WsaError); return WS2_SOCKET_ERROR; }
    return 0;
}

INT WINAPI WSAConnect(
    WS2_SOCKET s, const WS2_SOCKADDR *name, INT namelen,
    WS2_WSABUF *lpCallerData, WS2_WSABUF *lpCalleeData, PVOID lpSQOS, PVOID lpGQOS
    )
{
    (void)lpCallerData; (void)lpCalleeData; (void)lpSQOS; (void)lpGQOS;
    return connect(s, name, namelen);
}

INT WINAPI listen(WS2_SOCKET s, INT backlog) {
    ANET_LISTEN_IN in;
    ANET_STATUS_OUT out;
    in.Backlog = (unsigned int)(backlog > 0 ? backlog : 32);
    in.Reserved = 0;
    ws_zero(&out, sizeof(out));

    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_LISTEN, &in, sizeof(in), &out, sizeof(out), NULL);
    if (!NT_SUCCESS(st)) { ws_set_err(ws_ntstatus_to_wsa(st)); return WS2_SOCKET_ERROR; }
    if (out.WsaError != 0) { ws_set_err((INT)out.WsaError); return WS2_SOCKET_ERROR; }
    return 0;
}

WS2_SOCKET WINAPI accept(WS2_SOCKET s, WS2_SOCKADDR *addr, INT *addrlen) {
    HANDLE hChild = ws_open_device_handle(TRUE);
    if (hChild == INVALID_HANDLE_VALUE) {
        ws_set_err(ANET_WSAENOBUFS);
        return WS2_INVALID_SOCKET;
    }

    ANET_ACCEPT_IO io;
    ws_zero(&io, sizeof(io));
    io.AcceptSocketHandle = (unsigned long long)(ULONG_PTR)hChild;
    io.Flags = ANET_IO_NONBLOCK_REQ;

    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_ACCEPT, &io, sizeof(io), &io, sizeof(io), NULL);
    if (!NT_SUCCESS(st) || io.WsaError != 0) {
        CloseHandle(hChild);
        ws_set_err(io.WsaError ? (INT)io.WsaError : ws_ntstatus_to_wsa(st));
        return WS2_INVALID_SOCKET;
    }

    if (addr && addrlen) {
        ws_ip4_to_sockaddr(io.PeerIp4NetOrder, io.PeerPortHostOrder, WS2_AF_INET, addr, addrlen);
    }
    return (WS2_SOCKET)hChild;
}

WS2_SOCKET WINAPI WSAAccept(
    WS2_SOCKET s, WS2_SOCKADDR *addr, INT *addrlen, PVOID lpfnCondition, DWORD_PTR dwCallbackData
    )
{
    (void)lpfnCondition; (void)dwCallbackData;
    return accept(s, addr, addrlen);
}

INT WINAPI shutdown(WS2_SOCKET s, INT how) {
    ANET_SHUTDOWN_IN in;
    ANET_STATUS_OUT out;
    in.How = (unsigned int)how;
    in.Reserved = 0;
    ws_zero(&out, sizeof(out));

    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_SHUTDOWN, &in, sizeof(in), &out, sizeof(out), NULL);
    if (!NT_SUCCESS(st)) { ws_set_err(ws_ntstatus_to_wsa(st)); return WS2_SOCKET_ERROR; }
    if (out.WsaError != 0) { ws_set_err((INT)out.WsaError); return WS2_SOCKET_ERROR; }
    return 0;
}

INT WINAPI WSARecvDisconnect(WS2_SOCKET s, WS2_WSABUF *lpInboundDisconnectData) {
    (void)lpInboundDisconnectData;
    return shutdown(s, 0);
}
INT WINAPI WSASendDisconnect(WS2_SOCKET s, WS2_WSABUF *lpOutboundDisconnectData) {
    (void)lpOutboundDisconnectData;
    return shutdown(s, 1);
}

/* ============================================================================
 * Send / Recv / SendTo / RecvFrom (Sync + Overlapped + IOCP)
 * ============================================================================ */

INT WINAPI send(WS2_SOCKET s, const CHAR *buf, INT len, INT flags) {
    if (len < 0) { ws_set_err(ANET_WSAEINVAL); return WS2_SOCKET_ERROR; }
    if (len == 0) return 0;
    if (!buf) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }

    ULONG chunk = (ULONG)len;
    if (chunk > 32768UL) chunk = 32768UL;
    ULONG allocSz = sizeof(ANET_SEND_HDR) + chunk;
    BYTE stackBuf[2048];
    BYTE *pkt = (allocSz <= sizeof(stackBuf)) ? stackBuf : (BYTE *)HeapAlloc(GetProcessHeap(), 0, allocSz);
    if (!pkt) { ws_set_err(ANET_WSAENOBUFS); return WS2_SOCKET_ERROR; }

    ANET_SEND_HDR *hdr = (ANET_SEND_HDR *)pkt;
    hdr->Flags   = (unsigned int)flags | ANET_IO_NONBLOCK_REQ;
    hdr->DataLen = chunk;
    ws_copy(pkt + sizeof(ANET_SEND_HDR), buf, chunk);

    ANET_SEND_OUT out;
    ws_zero(&out, sizeof(out));
    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_SEND, pkt, allocSz, &out, sizeof(out), NULL);
    if (pkt != stackBuf) HeapFree(GetProcessHeap(), 0, pkt);

    if (!NT_SUCCESS(st)) { ws_set_err(ws_ntstatus_to_wsa(st)); return WS2_SOCKET_ERROR; }
    if (out.WsaError != 0) { ws_set_err((INT)out.WsaError); return WS2_SOCKET_ERROR; }
    return (INT)out.BytesSent;
}

INT WINAPI recv(WS2_SOCKET s, CHAR *buf, INT len, INT flags) {
    if (len < 0) { ws_set_err(ANET_WSAEINVAL); return WS2_SOCKET_ERROR; }
    if (len == 0) return 0;
    if (!buf) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }

    ULONG req = (ULONG)len;
    if (req > 65536UL) req = 65536UL;
    ULONG outSz = sizeof(ANET_RECV_HDR) + req;
    BYTE stackBuf[2048];
    BYTE *outBuf = (outSz <= sizeof(stackBuf)) ? stackBuf : (BYTE *)HeapAlloc(GetProcessHeap(), 0, outSz);
    if (!outBuf) { ws_set_err(ANET_WSAENOBUFS); return WS2_SOCKET_ERROR; }

    ANET_RECV_IN in;
    in.Flags  = (unsigned int)flags | ANET_IO_NONBLOCK_REQ;
    in.MaxLen = req;

    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_RECV, &in, sizeof(in), outBuf, outSz, NULL);
    ANET_RECV_HDR hdr = *(ANET_RECV_HDR *)outBuf;
    if (NT_SUCCESS(st) && hdr.WsaError == 0 && hdr.BytesRead > 0) {
        ULONG n = (hdr.BytesRead < req) ? hdr.BytesRead : req;
        ws_copy(buf, outBuf + sizeof(ANET_RECV_HDR), n);
        hdr.BytesRead = n;
    }
    if (outBuf != stackBuf) HeapFree(GetProcessHeap(), 0, outBuf);

    if (!NT_SUCCESS(st)) { ws_set_err(ws_ntstatus_to_wsa(st)); return WS2_SOCKET_ERROR; }
    if (hdr.WsaError != 0) { ws_set_err((INT)hdr.WsaError); return WS2_SOCKET_ERROR; }
    return (INT)hdr.BytesRead;
}

INT WINAPI sendto(WS2_SOCKET s, const CHAR *buf, INT len, INT flags, const WS2_SOCKADDR *to, INT tolen) {
    if (!to) return send(s, buf, len, flags);
    if (len < 0) { ws_set_err(ANET_WSAEINVAL); return WS2_SOCKET_ERROR; }

    unsigned int ipNet = 0;
    USHORT portHost = 0;
    INT aerr = ws_sockaddr_to_ip4(to, tolen, &ipNet, &portHost, NULL);
    if (aerr != 0) { ws_set_err(aerr); return WS2_SOCKET_ERROR; }

    ULONG allocSz = sizeof(ANET_SENDTO_HDR) + (ULONG)len;
    BYTE stackBuf[2048];
    BYTE *pkt = (allocSz <= sizeof(stackBuf)) ? stackBuf : (BYTE *)HeapAlloc(GetProcessHeap(), 0, allocSz);
    if (!pkt) { ws_set_err(ANET_WSAENOBUFS); return WS2_SOCKET_ERROR; }

    ANET_SENDTO_HDR *hdr = (ANET_SENDTO_HDR *)pkt;
    hdr->DestIp4NetOrder   = ipNet;
    hdr->DestPortHostOrder = portHost;
    hdr->Reserved          = 0;
    hdr->Flags             = (unsigned int)flags;
    hdr->DataLen           = (unsigned int)len;
    if (len > 0 && buf) ws_copy(pkt + sizeof(ANET_SENDTO_HDR), buf, (size_t)len);

    ANET_SEND_OUT out;
    ws_zero(&out, sizeof(out));
    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_SENDTO, pkt, allocSz, &out, sizeof(out), NULL);
    if (pkt != stackBuf) HeapFree(GetProcessHeap(), 0, pkt);

    if (!NT_SUCCESS(st)) { ws_set_err(ws_ntstatus_to_wsa(st)); return WS2_SOCKET_ERROR; }
    if (out.WsaError != 0) { ws_set_err((INT)out.WsaError); return WS2_SOCKET_ERROR; }
    return (INT)out.BytesSent;
}

INT WINAPI recvfrom(WS2_SOCKET s, CHAR *buf, INT len, INT flags, WS2_SOCKADDR *from, INT *fromlen) {
    if (len < 0) { ws_set_err(ANET_WSAEINVAL); return WS2_SOCKET_ERROR; }
    ULONG req = (ULONG)len;
    if (req > 65536UL) req = 65536UL;
    ULONG outSz = sizeof(ANET_RECVFROM_HDR) + req;
    BYTE stackBuf[2048];
    BYTE *outBuf = (outSz <= sizeof(stackBuf)) ? stackBuf : (BYTE *)HeapAlloc(GetProcessHeap(), 0, outSz);
    if (!outBuf) { ws_set_err(ANET_WSAENOBUFS); return WS2_SOCKET_ERROR; }

    ANET_RECV_IN in;
    in.Flags  = (unsigned int)flags | ANET_IO_NONBLOCK_REQ;
    in.MaxLen = req;

    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_RECVFROM, &in, sizeof(in), outBuf, outSz, NULL);
    ANET_RECVFROM_HDR hdr = *(ANET_RECVFROM_HDR *)outBuf;
    if (NT_SUCCESS(st) && (hdr.WsaError == 0 || hdr.WsaError == ANET_WSAEMSGSIZE)) {
        ULONG n = (hdr.BytesRead < req) ? hdr.BytesRead : req;
        if (n > 0 && buf) ws_copy(buf, outBuf + sizeof(ANET_RECVFROM_HDR), n);
        if (from && fromlen) {
            USHORT fam = (*fromlen >= (INT)sizeof(WS2_SOCKADDR_IN6) && from->sa_family == WS2_AF_INET6)
                         ? WS2_AF_INET6 : WS2_AF_INET;
            ws_ip4_to_sockaddr(hdr.SrcIp4NetOrder, hdr.SrcPortHostOrder, fam, from, fromlen);
        }
    }
    if (outBuf != stackBuf) HeapFree(GetProcessHeap(), 0, outBuf);

    if (!NT_SUCCESS(st)) { ws_set_err(ws_ntstatus_to_wsa(st)); return WS2_SOCKET_ERROR; }
    if (hdr.WsaError != 0) { ws_set_err((INT)hdr.WsaError); return WS2_SOCKET_ERROR; }
    return (INT)hdr.BytesRead;
}

INT WINAPI WSASend(
    WS2_SOCKET                         s,
    WS2_WSABUF                        *lpBuffers,
    DWORD                              dwBufferCount,
    LPDWORD                            lpNumberOfBytesSent,
    DWORD                              dwFlags,
    LPOVERLAPPED                       lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
    )
{
    (void)lpCompletionRoutine;
    if (!lpBuffers || dwBufferCount == 0) {
        ws_set_err(ANET_WSAEINVAL);
        return WS2_SOCKET_ERROR;
    }

    if (lpOverlapped != NULL) {
        /* Overlapped native NtWriteFile -> writes straight to IOCP / OVERLAPPED.hEvent! */
        HANDLE hEv = lpOverlapped->hEvent;
        PVOID apcCtx = (((ULONG_PTR)hEv & 1ULL) != 0) ? NULL : (PVOID)lpOverlapped;
        HANDLE realEv = (HANDLE)((ULONG_PTR)hEv & ~1ULL);
        lpOverlapped->Internal = STATUS_PENDING;
        lpOverlapped->InternalHigh = 0;

        LARGE_INTEGER off;
        off.QuadPart = 0;
        NTSTATUS st = NtWriteFile(
            (HANDLE)s,
            realEv,
            NULL,
            apcCtx,
            (PIO_STATUS_BLOCK)lpOverlapped,
            lpBuffers[0].buf,
            lpBuffers[0].len,
            &off,
            NULL
        );
        if (st == STATUS_PENDING) {
            ws_set_err(WS2_WSA_IO_PENDING);
            return WS2_SOCKET_ERROR;
        }
        if (!NT_SUCCESS(st)) {
            ws_set_err(ws_ntstatus_to_wsa(st));
            return WS2_SOCKET_ERROR;
        }
        if (lpNumberOfBytesSent) *lpNumberOfBytesSent = (DWORD)lpOverlapped->InternalHigh;
        return 0;
    }

    DWORD totalSent = 0;
    for (DWORD i = 0; i < dwBufferCount; i++) {
        if (lpBuffers[i].len == 0) continue;
        INT r = send(s, lpBuffers[i].buf, (INT)lpBuffers[i].len, (INT)dwFlags);
        if (r == WS2_SOCKET_ERROR) {
            if (totalSent > 0) break;
            return WS2_SOCKET_ERROR;
        }
        totalSent += (DWORD)r;
        if ((DWORD)r < lpBuffers[i].len) break;
    }
    if (lpNumberOfBytesSent) *lpNumberOfBytesSent = totalSent;
    return 0;
}

INT WINAPI WSARecv(
    WS2_SOCKET                         s,
    WS2_WSABUF                        *lpBuffers,
    DWORD                              dwBufferCount,
    LPDWORD                            lpNumberOfBytesRecvd,
    LPDWORD                            lpFlags,
    LPOVERLAPPED                       lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
    )
{
    (void)lpCompletionRoutine;
    if (!lpBuffers || dwBufferCount == 0) {
        ws_set_err(ANET_WSAEINVAL);
        return WS2_SOCKET_ERROR;
    }
    DWORD flags = lpFlags ? *lpFlags : 0;

    if (lpOverlapped != NULL && flags == 0) {
        /* Overlapped native NtReadFile -> completes directly to IOCP / OVERLAPPED.hEvent! */
        HANDLE hEv = lpOverlapped->hEvent;
        PVOID apcCtx = (((ULONG_PTR)hEv & 1ULL) != 0) ? NULL : (PVOID)lpOverlapped;
        HANDLE realEv = (HANDLE)((ULONG_PTR)hEv & ~1ULL);
        lpOverlapped->Internal = STATUS_PENDING;
        lpOverlapped->InternalHigh = 0;

        LARGE_INTEGER off;
        off.QuadPart = 0;
        NTSTATUS st = NtReadFile(
            (HANDLE)s,
            realEv,
            NULL,
            apcCtx,
            (PIO_STATUS_BLOCK)lpOverlapped,
            lpBuffers[0].buf,
            lpBuffers[0].len,
            &off,
            NULL
        );
        if (st == STATUS_PENDING) {
            ws_set_err(WS2_WSA_IO_PENDING);
            return WS2_SOCKET_ERROR;
        }
        if (!NT_SUCCESS(st)) {
            ws_set_err(ws_ntstatus_to_wsa(st));
            return WS2_SOCKET_ERROR;
        }
        if (lpNumberOfBytesRecvd) *lpNumberOfBytesRecvd = (DWORD)lpOverlapped->InternalHigh;
        return 0;
    }

    INT r = recv(s, lpBuffers[0].buf, (INT)lpBuffers[0].len, (INT)flags);
    if (r == WS2_SOCKET_ERROR) return WS2_SOCKET_ERROR;
    if (lpNumberOfBytesRecvd) *lpNumberOfBytesRecvd = (DWORD)r;
    if (lpFlags) *lpFlags = 0;
    return 0;
}

INT WINAPI WSASendTo(
    WS2_SOCKET                         s,
    WS2_WSABUF                        *lpBuffers,
    DWORD                              dwBufferCount,
    LPDWORD                            lpNumberOfBytesSent,
    DWORD                              dwFlags,
    const WS2_SOCKADDR                *lpTo,
    INT                                iToLen,
    LPOVERLAPPED                       lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
    )
{
    (void)lpCompletionRoutine;
    if (!lpBuffers || dwBufferCount == 0) {
        ws_set_err(ANET_WSAEINVAL);
        return WS2_SOCKET_ERROR;
    }
    /* UDP send is non-blocking / immediate in lwIP; complete overlapped synchronously if requested */
    INT r = sendto(s, lpBuffers[0].buf, (INT)lpBuffers[0].len, (INT)dwFlags, lpTo, iToLen);
    if (r == WS2_SOCKET_ERROR) return WS2_SOCKET_ERROR;
    if (lpNumberOfBytesSent) *lpNumberOfBytesSent = (DWORD)r;
    if (lpOverlapped) {
        lpOverlapped->Internal = STATUS_SUCCESS;
        lpOverlapped->InternalHigh = (DWORD)r;
        HANDLE realEv = (HANDLE)((ULONG_PTR)lpOverlapped->hEvent & ~1ULL);
        if (realEv) SetEvent(realEv);
    }
    return 0;
}

INT WINAPI WSARecvFrom(
    WS2_SOCKET                         s,
    WS2_WSABUF                        *lpBuffers,
    DWORD                              dwBufferCount,
    LPDWORD                            lpNumberOfBytesRecvd,
    LPDWORD                            lpFlags,
    WS2_SOCKADDR                      *lpFrom,
    INT                               *lpFromlen,
    LPOVERLAPPED                       lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
    )
{
    (void)lpCompletionRoutine;
    if (!lpBuffers || dwBufferCount == 0) {
        ws_set_err(ANET_WSAEINVAL);
        return WS2_SOCKET_ERROR;
    }
    DWORD flags = lpFlags ? *lpFlags : 0;

    if (lpOverlapped != NULL) {
        /* Use IOCTL_NET_RECVFROM_OVERLAPPED so kernel copies payload directly to lpBuffers[0].buf
         * and sets Information = payloadLen for IOCP / GetQueuedCompletionStatus! */
        ANET_RECVFROM_OV_IN req;
        ws_zero(&req, sizeof(req));
        req.UserBufVa = (unsigned long long)(ULONG_PTR)lpBuffers[0].buf;
        req.BufLen    = lpBuffers[0].len;
        req.Flags     = flags;
        if (lpFrom && lpFromlen && *lpFromlen >= (INT)sizeof(WS2_SOCKADDR_IN)) {
            WS2_SOCKADDR_IN *sin = (WS2_SOCKADDR_IN *)lpFrom;
            ws_zero(sin, sizeof(*sin));
            sin->sin_family = WS2_AF_INET;
            *lpFromlen = (INT)sizeof(WS2_SOCKADDR_IN);
            req.UserSrcIpVa = (unsigned long long)(ULONG_PTR)&sin->sin_addr;
            req.UserSrcPortVa = (unsigned long long)(ULONG_PTR)&sin->sin_port;
        }

        HANDLE hEv = lpOverlapped->hEvent;
        PVOID apcCtx = (((ULONG_PTR)hEv & 1ULL) != 0) ? NULL : (PVOID)lpOverlapped;
        HANDLE realEv = (HANDLE)((ULONG_PTR)hEv & ~1ULL);
        lpOverlapped->Internal = STATUS_PENDING;
        lpOverlapped->InternalHigh = 0;

        NTSTATUS st = NtDeviceIoControlFile(
            (HANDLE)s,
            realEv,
            NULL,
            apcCtx,
            (PIO_STATUS_BLOCK)lpOverlapped,
            IOCTL_NET_RECVFROM_OVERLAPPED,
            &req,
            sizeof(req),
            NULL,
            0
        );
        if (st == STATUS_PENDING) {
            ws_set_err(WS2_WSA_IO_PENDING);
            return WS2_SOCKET_ERROR;
        }
        if (!NT_SUCCESS(st)) {
            ws_set_err(ws_ntstatus_to_wsa(st));
            return WS2_SOCKET_ERROR;
        }
        if (lpNumberOfBytesRecvd) *lpNumberOfBytesRecvd = (DWORD)lpOverlapped->InternalHigh;
        return 0;
    }

    INT r = recvfrom(s, lpBuffers[0].buf, (INT)lpBuffers[0].len, (INT)flags, lpFrom, lpFromlen);
    if (r == WS2_SOCKET_ERROR) return WS2_SOCKET_ERROR;
    if (lpNumberOfBytesRecvd) *lpNumberOfBytesRecvd = (DWORD)r;
    if (lpFlags) *lpFlags = 0;
    return 0;
}

BOOL WINAPI WSAGetOverlappedResult(
    WS2_SOCKET   s,
    LPOVERLAPPED lpOverlapped,
    LPDWORD      lpcbTransfer,
    BOOL         fWait,
    LPDWORD      lpdwFlags
    )
{
    if (!lpOverlapped || !lpcbTransfer) {
        ws_set_err(ANET_WSAEFAULT);
        return FALSE;
    }
    if (lpdwFlags) *lpdwFlags = 0;

    if ((NTSTATUS)lpOverlapped->Internal == STATUS_PENDING) {
        if (!fWait) {
            ws_set_err(WS2_WSA_IO_INCOMPLETE);
            return FALSE;
        }
        HANDLE realEv = (HANDLE)((ULONG_PTR)lpOverlapped->hEvent & ~1ULL);
        WaitForSingleObject(realEv ? realEv : (HANDLE)s, INFINITE);
    }

    NTSTATUS st = (NTSTATUS)lpOverlapped->Internal;
    *lpcbTransfer = (DWORD)lpOverlapped->InternalHigh;
    if (!NT_SUCCESS(st)) {
        ws_set_err(ws_ntstatus_to_wsa(st));
        return FALSE;
    }
    return TRUE;
}

/* ============================================================================
 * Extension Functions (ConnectEx, AcceptEx, GetAcceptExSockaddrs, DisconnectEx, WSARecvMsg, WSASendMsg)
 * ============================================================================ */

static BOOL WINAPI Arm64ConnectEx(
    WS2_SOCKET          s,
    const WS2_SOCKADDR *name,
    INT                 namelen,
    PVOID               lpSendBuffer,
    DWORD               dwSendDataLength,
    LPDWORD             lpdwBytesSent,
    LPOVERLAPPED        lpOverlapped
    )
{
    if (!lpOverlapped) { ws_set_err(ANET_WSAEINVAL); return FALSE; }
    unsigned int ipNet = 0;
    USHORT portHost = 0, fam = WS2_AF_INET;
    INT err = ws_sockaddr_to_ip4(name, namelen, &ipNet, &portHost, &fam);
    if (err != 0) { ws_set_err(err); return FALSE; }

    ULONG inSz = sizeof(ANET_ADDR_IO) + (lpSendBuffer ? dwSendDataLength : 0);
    BYTE stackBuf[512];
    BYTE *inBuf = (inSz <= sizeof(stackBuf)) ? stackBuf : (BYTE *)HeapAlloc(GetProcessHeap(), 0, inSz);
    if (!inBuf) { ws_set_err(ANET_WSAENOBUFS); return FALSE; }

    ANET_ADDR_IO *io = (ANET_ADDR_IO *)inBuf;
    ws_zero(io, sizeof(*io));
    io->Ip4NetOrder   = ipNet;
    io->PortHostOrder = portHost;
    io->Family        = fam;
    io->Flags         = ANET_CONNECT_WAIT;
    io->SendLen       = (lpSendBuffer && dwSendDataLength) ? dwSendDataLength : 0;
    if (io->SendLen > 0) ws_copy(inBuf + sizeof(ANET_ADDR_IO), lpSendBuffer, io->SendLen);

    HANDLE hEv = lpOverlapped->hEvent;
    PVOID apcCtx = (((ULONG_PTR)hEv & 1ULL) != 0) ? NULL : (PVOID)lpOverlapped;
    HANDLE realEv = (HANDLE)((ULONG_PTR)hEv & ~1ULL);
    lpOverlapped->Internal = STATUS_PENDING;
    lpOverlapped->InternalHigh = 0;

    NTSTATUS st = NtDeviceIoControlFile(
        (HANDLE)s,
        realEv,
        NULL,
        apcCtx,
        (PIO_STATUS_BLOCK)lpOverlapped,
        IOCTL_NET_CONNECT,
        inBuf,
        inSz,
        NULL,
        0
    );
    if (inBuf != stackBuf) HeapFree(GetProcessHeap(), 0, inBuf);

    if (st == STATUS_PENDING) {
        ws_set_err(WS2_WSA_IO_PENDING);
        return FALSE;
    }
    if (!NT_SUCCESS(st)) {
        ws_set_err(ws_ntstatus_to_wsa(st));
        return FALSE;
    }
    if (lpdwBytesSent) *lpdwBytesSent = (DWORD)lpOverlapped->InternalHigh;
    return TRUE;
}

static BOOL WINAPI Arm64AcceptEx(
    WS2_SOCKET   sListenSocket,
    WS2_SOCKET   sAcceptSocket,
    PVOID        lpOutputBuffer,
    DWORD        dwReceiveDataLength,
    DWORD        dwLocalAddressLength,
    DWORD        dwRemoteAddressLength,
    LPDWORD      lpdwBytesReceived,
    LPOVERLAPPED lpOverlapped
    )
{
    (void)dwReceiveDataLength;
    if (!lpOverlapped) { ws_set_err(ANET_WSAEINVAL); return FALSE; }
    ANET_ACCEPT_IO io;
    ws_zero(&io, sizeof(io));
    io.AcceptSocketHandle = (unsigned long long)(ULONG_PTR)sAcceptSocket;
    io.Flags = 0; /* Blocking/pending until client connects */

    HANDLE hEv = lpOverlapped->hEvent;
    PVOID apcCtx = (((ULONG_PTR)hEv & 1ULL) != 0) ? NULL : (PVOID)lpOverlapped;
    HANDLE realEv = (HANDLE)((ULONG_PTR)hEv & ~1ULL);
    lpOverlapped->Internal = STATUS_PENDING;
    lpOverlapped->InternalHigh = 0;

    NTSTATUS st = NtDeviceIoControlFile(
        (HANDLE)sListenSocket,
        realEv,
        NULL,
        apcCtx,
        (PIO_STATUS_BLOCK)lpOverlapped,
        IOCTL_NET_ACCEPT,
        &io,
        sizeof(io),
        lpOutputBuffer,
        (dwLocalAddressLength + dwRemoteAddressLength >= sizeof(ANET_ACCEPT_IO)) ? sizeof(ANET_ACCEPT_IO) : 0
    );
    if (st == STATUS_PENDING) {
        ws_set_err(WS2_WSA_IO_PENDING);
        return FALSE;
    }
    if (!NT_SUCCESS(st)) {
        ws_set_err(ws_ntstatus_to_wsa(st));
        return FALSE;
    }
    if (lpdwBytesReceived) *lpdwBytesReceived = 0;
    return TRUE;
}

static VOID WINAPI Arm64GetAcceptExSockaddrs(
    PVOID          lpOutputBuffer,
    DWORD          dwReceiveDataLength,
    DWORD          dwLocalAddressLength,
    DWORD          dwRemoteAddressLength,
    WS2_SOCKADDR **LocalSockaddr,
    INT           *LocalSockaddrLength,
    WS2_SOCKADDR **RemoteSockaddr,
    INT           *RemoteSockaddrLength
    )
{
    (void)dwReceiveDataLength; (void)dwLocalAddressLength; (void)dwRemoteAddressLength;
    static WS2_SOCKADDR_IN localSa, remoteSa;
    ws_zero(&localSa, sizeof(localSa));
    ws_zero(&remoteSa, sizeof(remoteSa));
    localSa.sin_family = WS2_AF_INET;
    remoteSa.sin_family = WS2_AF_INET;
    if (lpOutputBuffer) {
        ANET_ACCEPT_IO *io = (ANET_ACCEPT_IO *)lpOutputBuffer;
        localSa.sin_addr  = io->LocalIp4NetOrder;
        localSa.sin_port  = htons(io->LocalPortHostOrder);
        remoteSa.sin_addr = io->PeerIp4NetOrder;
        remoteSa.sin_port = htons(io->PeerPortHostOrder);
    }
    if (LocalSockaddr) *LocalSockaddr = (WS2_SOCKADDR *)&localSa;
    if (LocalSockaddrLength) *LocalSockaddrLength = (INT)sizeof(localSa);
    if (RemoteSockaddr) *RemoteSockaddr = (WS2_SOCKADDR *)&remoteSa;
    if (RemoteSockaddrLength) *RemoteSockaddrLength = (INT)sizeof(remoteSa);
}

static BOOL WINAPI Arm64DisconnectEx(WS2_SOCKET s, LPOVERLAPPED lpOverlapped, DWORD dwFlags, DWORD dwReserved) {
    (void)dwFlags; (void)dwReserved;
    shutdown(s, 2);
    if (lpOverlapped) {
        lpOverlapped->Internal = STATUS_SUCCESS;
        lpOverlapped->InternalHigh = 0;
        HANDLE realEv = (HANDLE)((ULONG_PTR)lpOverlapped->hEvent & ~1ULL);
        if (realEv) SetEvent(realEv);
    }
    return TRUE;
}

INT WINAPI WSARecvMsg(
    WS2_SOCKET                         s,
    WS2_WSAMSG                        *lpMsg,
    LPDWORD                            lpdwNumberOfBytesRecvd,
    LPOVERLAPPED                       lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
    )
{
    if (!lpMsg || !lpMsg->lpBuffers || lpMsg->dwBufferCount == 0) {
        ws_set_err(ANET_WSAEINVAL);
        return WS2_SOCKET_ERROR;
    }
    DWORD flags = lpMsg->dwFlags;
    INT namelen = lpMsg->namelen;
    INT r = WSARecvFrom(s, lpMsg->lpBuffers, lpMsg->dwBufferCount, lpdwNumberOfBytesRecvd,
                        &flags, lpMsg->name, lpMsg->name ? &namelen : NULL, lpOverlapped, lpCompletionRoutine);
    lpMsg->namelen = namelen;
    lpMsg->Control.len = 0;
    return r;
}

INT WINAPI WSASendMsg(
    WS2_SOCKET                         s,
    WS2_WSAMSG                        *lpMsg,
    DWORD                              dwFlags,
    LPDWORD                            lpNumberOfBytesSent,
    LPOVERLAPPED                       lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
    )
{
    if (!lpMsg || !lpMsg->lpBuffers || lpMsg->dwBufferCount == 0) {
        ws_set_err(ANET_WSAEINVAL);
        return WS2_SOCKET_ERROR;
    }
    return WSASendTo(s, lpMsg->lpBuffers, lpMsg->dwBufferCount, lpNumberOfBytesSent,
                     dwFlags, lpMsg->name, lpMsg->namelen, lpOverlapped, lpCompletionRoutine);
}

/* Extension GUIDs */
static const GUID kGuidConnectEx            = {0x25a207b9, 0xddf3, 0x4660, {0x8e,0xe9,0x76,0xe5,0x8c,0x74,0x06,0x3e}};
static const GUID kGuidAcceptEx             = {0xb5367df1, 0xcbac, 0x11cf, {0x95,0xca,0x00,0x80,0x5f,0x48,0xa1,0x92}};
static const GUID kGuidGetAcceptExSockaddrs = {0xb5367df2, 0xcbac, 0x11cf, {0x95,0xca,0x00,0x80,0x5f,0x48,0xa1,0x92}};
static const GUID kGuidDisconnectEx         = {0x7fda2e11, 0x8630, 0x436f, {0xa0,0x31,0xf5,0x36,0xa6,0xee,0xc1,0x57}};
static const GUID kGuidWSARecvMsg           = {0xf689d7c8, 0x6f1f, 0x436b, {0x8a,0x53,0xe5,0x4f,0xe3,0x51,0xc3,0x22}};
static const GUID kGuidWSASendMsg           = {0xa441e712, 0x754f, 0x43ca, {0x84,0xa7,0x0d,0xee,0x44,0xcf,0x60,0x6d}};

static int guid_eq(const GUID *a, const GUID *b) {
    const BYTE *x = (const BYTE *)a;
    const BYTE *y = (const BYTE *)b;
    for (int i = 0; i < 16; i++) if (x[i] != y[i]) return 0;
    return 1;
}

INT WINAPI ioctlsocket(WS2_SOCKET s, LONG cmd, ULONG *argp) {
    if (!argp) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    ANET_SOCKOPT_IO io;
    ws_zero(&io, sizeof(io));
    if ((ULONG)cmd == WS2_FIONBIO) {
        io.Option = ANET_OPT_NONBLOCK;
        io.IsSet  = 1;
        io.Value  = (*argp != 0) ? 1U : 0U;
    } else if ((ULONG)cmd == WS2_FIONREAD) {
        io.Option = ANET_OPT_FIONREAD;
        io.IsSet  = 0;
    } else {
        ws_set_err(ANET_WSAEINVAL);
        return WS2_SOCKET_ERROR;
    }
    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_SOCKOPT, &io, sizeof(io), &io, sizeof(io), NULL);
    if (!NT_SUCCESS(st) || io.WsaError != 0) {
        ws_set_err(io.WsaError ? (INT)io.WsaError : ws_ntstatus_to_wsa(st));
        return WS2_SOCKET_ERROR;
    }
    if ((ULONG)cmd == WS2_FIONREAD) *argp = io.Value;
    return 0;
}

INT WINAPI WSAIoctl(
    WS2_SOCKET                         s,
    DWORD                              dwIoControlCode,
    LPVOID                             lpvInBuffer,
    DWORD                              cbInBuffer,
    LPVOID                             lpvOutBuffer,
    DWORD                              cbOutBuffer,
    LPDWORD                            lpcbBytesReturned,
    LPOVERLAPPED                       lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
    )
{
    (void)lpOverlapped; (void)lpCompletionRoutine;
    if (lpcbBytesReturned) *lpcbBytesReturned = 0;

    if (dwIoControlCode == WS2_SIO_GET_EXTENSION_FUNCTION_POINTER) {
        if (!lpvInBuffer || cbInBuffer < sizeof(GUID) || !lpvOutBuffer || cbOutBuffer < sizeof(PVOID)) {
            ws_set_err(ANET_WSAEFAULT);
            return WS2_SOCKET_ERROR;
        }
        const GUID *g = (const GUID *)lpvInBuffer;
        PVOID fn = NULL;
        if (guid_eq(g, &kGuidConnectEx))            fn = (PVOID)Arm64ConnectEx;
        else if (guid_eq(g, &kGuidAcceptEx))        fn = (PVOID)Arm64AcceptEx;
        else if (guid_eq(g, &kGuidGetAcceptExSockaddrs)) fn = (PVOID)Arm64GetAcceptExSockaddrs;
        else if (guid_eq(g, &kGuidDisconnectEx))    fn = (PVOID)Arm64DisconnectEx;
        else if (guid_eq(g, &kGuidWSARecvMsg))      fn = (PVOID)WSARecvMsg;
        else if (guid_eq(g, &kGuidWSASendMsg))      fn = (PVOID)WSASendMsg;
        else {
            ws_set_err(ANET_WSAEOPNOTSUPP);
            return WS2_SOCKET_ERROR;
        }
        *(PVOID *)lpvOutBuffer = fn;
        if (lpcbBytesReturned) *lpcbBytesReturned = sizeof(PVOID);
        return 0;
    }

    if (dwIoControlCode == WS2_FIONBIO && lpvInBuffer && cbInBuffer >= sizeof(ULONG)) {
        return ioctlsocket(s, (LONG)WS2_FIONBIO, (ULONG *)lpvInBuffer);
    }
    if (dwIoControlCode == WS2_FIONREAD && lpvOutBuffer && cbOutBuffer >= sizeof(ULONG)) {
        if (lpcbBytesReturned) *lpcbBytesReturned = sizeof(ULONG);
        return ioctlsocket(s, (LONG)WS2_FIONREAD, (ULONG *)lpvOutBuffer);
    }
    if (dwIoControlCode == WS2_SIO_BASE_HANDLE && lpvOutBuffer && cbOutBuffer >= sizeof(WS2_SOCKET)) {
        *(WS2_SOCKET *)lpvOutBuffer = s;
        if (lpcbBytesReturned) *lpcbBytesReturned = sizeof(WS2_SOCKET);
        return 0;
    }
    if (dwIoControlCode == WS2_SIO_KEEPALIVE_VALS || dwIoControlCode == WS2_SIO_UDP_CONNRESET) {
        return 0;
    }
    if (dwIoControlCode == WS2_SIO_ROUTING_INTERFACE_QUERY && lpvOutBuffer && cbOutBuffer >= sizeof(WS2_SOCKADDR_IN)) {
        ANET_INFO_OUT info;
        ws_zero(&info, sizeof(info));
        ws_sync_ioctl((HANDLE)s, IOCTL_NET_GET_INFO, NULL, 0, &info, sizeof(info), NULL);
        WS2_SOCKADDR_IN *sin = (WS2_SOCKADDR_IN *)lpvOutBuffer;
        ws_zero(sin, sizeof(*sin));
        sin->sin_family = WS2_AF_INET;
        sin->sin_addr   = info.Ip4NetOrder ? info.Ip4NetOrder : 0x0F02000AUL;
        if (lpcbBytesReturned) *lpcbBytesReturned = sizeof(WS2_SOCKADDR_IN);
        return 0;
    }
    return 0;
}

/* ============================================================================
 * Socket Options & Endpoints (setsockopt / getsockopt / getsockname / getpeername)
 * ============================================================================ */

static unsigned int map_sockopt(INT level, INT optname) {
    if (level == WS2_SOL_SOCKET) {
        switch (optname) {
            case WS2_SO_REUSEADDR:  return ANET_OPT_REUSEADDR;
            case WS2_SO_KEEPALIVE:  return ANET_OPT_KEEPALIVE;
            case WS2_SO_RCVBUF:     return ANET_OPT_RCVBUF;
            case WS2_SO_SNDBUF:     return ANET_OPT_SNDBUF;
            case WS2_SO_ERROR:      return ANET_OPT_ERROR;
            case WS2_SO_TYPE:       return ANET_OPT_TYPE;
            case WS2_SO_BROADCAST:  return ANET_OPT_BROADCAST;
            case WS2_SO_LINGER:     return ANET_OPT_LINGER;
            case WS2_SO_RCVTIMEO:   return ANET_OPT_RCVTIMEO;
            case WS2_SO_SNDTIMEO:   return ANET_OPT_SNDTIMEO;
            case WS2_SO_ACCEPTCONN: return ANET_OPT_ACCEPTCONN;
            default: return 0;
        }
    }
    if (level == WS2_IPPROTO_TCP && optname == WS2_TCP_NODELAY) return ANET_OPT_TCP_NODELAY;
    if (level == WS2_IPPROTO_IP && optname == WS2_IP_TTL) return ANET_OPT_TTL;
    if (level == WS2_IPPROTO_IPV6 && optname == WS2_IPV6_V6ONLY) return ANET_OPT_IPV6_V6ONLY;
    return 0;
}

INT WINAPI setsockopt(WS2_SOCKET s, INT level, INT optname, const CHAR *optval, INT optlen) {
    if (level == WS2_SOL_SOCKET &&
        (optname == WS2_SO_UPDATE_CONNECT_CONTEXT || optname == WS2_SO_UPDATE_ACCEPT_CONTEXT ||
         optname == WS2_SO_DONTROUTE || optname == WS2_SO_OOBINLINE || optname == WS2_SO_DEBUG)) {
        return 0;
    }
    unsigned int opt = map_sockopt(level, optname);
    if (opt == 0) return 0; /* Accept benign modern socket options without breaking Chromium */

    ANET_SOCKOPT_IO io;
    ws_zero(&io, sizeof(io));
    io.Option = opt;
    io.IsSet  = 1;
    if (opt == ANET_OPT_LINGER && optval && optlen >= (INT)sizeof(WS2_LINGER)) {
        const WS2_LINGER *lg = (const WS2_LINGER *)optval;
        io.Value = ((unsigned int)lg->l_onoff) | ((unsigned int)lg->l_linger << 16);
    } else if (optval && optlen >= 4) {
        io.Value = *(const unsigned int *)optval;
    } else if (optval && optlen >= 1) {
        io.Value = (unsigned int)(unsigned char)optval[0];
    }

    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_SOCKOPT, &io, sizeof(io), &io, sizeof(io), NULL);
    if (!NT_SUCCESS(st) || io.WsaError != 0) {
        ws_set_err(io.WsaError ? (INT)io.WsaError : ws_ntstatus_to_wsa(st));
        return WS2_SOCKET_ERROR;
    }
    return 0;
}

INT WINAPI getsockopt(WS2_SOCKET s, INT level, INT optname, CHAR *optval, INT *optlen) {
    if (!optval || !optlen) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    unsigned int opt = map_sockopt(level, optname);
    if (opt == 0) {
        if (*optlen >= 4) { *(unsigned int *)optval = 0; *optlen = 4; }
        return 0;
    }

    ANET_SOCKOPT_IO io;
    ws_zero(&io, sizeof(io));
    io.Option = opt;
    io.IsSet  = 0;

    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_SOCKOPT, &io, sizeof(io), &io, sizeof(io), NULL);
    if (!NT_SUCCESS(st) || io.WsaError != 0) {
        ws_set_err(io.WsaError ? (INT)io.WsaError : ws_ntstatus_to_wsa(st));
        return WS2_SOCKET_ERROR;
    }

    if (opt == ANET_OPT_LINGER && *optlen >= (INT)sizeof(WS2_LINGER)) {
        WS2_LINGER *lg = (WS2_LINGER *)optval;
        lg->l_onoff  = (USHORT)(io.Value & 0xFFFF);
        lg->l_linger = (USHORT)(io.Value >> 16);
        *optlen = (INT)sizeof(WS2_LINGER);
    } else if (*optlen >= 4) {
        *(unsigned int *)optval = io.Value;
        *optlen = 4;
    } else if (*optlen >= 1) {
        optval[0] = (CHAR)(io.Value & 0xFF);
        *optlen = 1;
    }
    return 0;
}

static INT ws_getname_common(WS2_SOCKET s, WS2_SOCKADDR *name, INT *namelen, unsigned int peer) {
    if (!name || !namelen) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    ANET_GETNAME_IO io;
    ws_zero(&io, sizeof(io));
    io.Peer = peer;

    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_GETNAME, &io, sizeof(io), &io, sizeof(io), NULL);
    if (!NT_SUCCESS(st) || io.WsaError != 0) {
        ws_set_err(io.WsaError ? (INT)io.WsaError : ws_ntstatus_to_wsa(st));
        return WS2_SOCKET_ERROR;
    }
    ws_ip4_to_sockaddr(io.Ip4NetOrder, io.PortHostOrder, io.Family, name, namelen);
    return 0;
}

INT WINAPI getsockname(WS2_SOCKET s, WS2_SOCKADDR *name, INT *namelen) {
    return ws_getname_common(s, name, namelen, 0);
}
INT WINAPI getpeername(WS2_SOCKET s, WS2_SOCKADDR *name, INT *namelen) {
    return ws_getname_common(s, name, namelen, 1);
}

/* ============================================================================
 * Event Select, EnumNetworkEvents, select(), and WSAPoll()
 * ============================================================================ */

HANDLE WINAPI WSACreateEvent(VOID) {
    return CreateEventW(NULL, TRUE, FALSE, NULL);
}

BOOL WINAPI WSACloseEvent(HANDLE hEvent) {
    return CloseHandle(hEvent);
}

BOOL WINAPI WSASetEvent(HANDLE hEvent) {
    return SetEvent(hEvent);
}

BOOL WINAPI WSAResetEvent(HANDLE hEvent) {
    return ResetEvent(hEvent);
}

DWORD WINAPI WSAWaitForMultipleEvents(
    DWORD cEvents, const HANDLE *lphEvents, BOOL fWaitAll, DWORD dwTimeout, BOOL fAlertable
    )
{
    return WaitForMultipleObjectsEx(cEvents, lphEvents, fWaitAll, dwTimeout, fAlertable);
}

INT WINAPI WSAEventSelect(WS2_SOCKET s, HANDLE hEventObject, LONG lNetworkEvents) {
    ANET_EVENT_SELECT_IN in;
    ANET_STATUS_OUT out;
    in.EventHandle = (unsigned long long)(ULONG_PTR)hEventObject;
    in.EventMask   = (unsigned int)lNetworkEvents;
    in.Reserved    = 0;
    ws_zero(&out, sizeof(out));

    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_EVENT_SELECT, &in, sizeof(in), &out, sizeof(out), NULL);
    if (!NT_SUCCESS(st) || out.WsaError != 0) {
        ws_set_err(out.WsaError ? (INT)out.WsaError : ws_ntstatus_to_wsa(st));
        return WS2_SOCKET_ERROR;
    }
    return 0;
}

INT WINAPI WSAEnumNetworkEvents(WS2_SOCKET s, HANDLE hEventObject, WS2_WSANETWORKEVENTS *lpNetworkEvents) {
    if (!lpNetworkEvents) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    ANET_ENUM_EVENTS_IO io;
    ws_zero(&io, sizeof(io));
    io.ResetEventHandle = (unsigned long long)(ULONG_PTR)hEventObject;

    NTSTATUS st = ws_sync_ioctl((HANDLE)s, IOCTL_NET_ENUM_EVENTS, &io, sizeof(io), &io, sizeof(io), NULL);
    if (!NT_SUCCESS(st) || io.WsaError != 0) {
        ws_set_err(io.WsaError ? (INT)io.WsaError : ws_ntstatus_to_wsa(st));
        return WS2_SOCKET_ERROR;
    }

    lpNetworkEvents->lNetworkEvents = (LONG)io.NetworkEvents;
    for (int i = 0; i < 10; i++) {
        lpNetworkEvents->iErrorCode[i] = (INT)io.ErrorCode[i];
    }
    return 0;
}

INT WINAPI __WSAFDIsSet(WS2_SOCKET fd, WS2_FD_SET *set) {
    if (!set) return 0;
    for (UINT i = 0; i < set->fd_count; i++) {
        if (set->fd_array[i] == fd) return 1;
    }
    return 0;
}

INT WINAPI WSAPoll(WS2_POLLFD *fdarray, ULONG nfds, INT timeout) {
    if (nfds == 0) {
        if (timeout > 0) Sleep((DWORD)timeout);
        return 0;
    }
    if (!fdarray || nfds > ANET_POLL_MAX_FDS) {
        ws_set_err(ANET_WSAEINVAL);
        return WS2_SOCKET_ERROR;
    }

    ANET_POLL_IO io;
    ws_zero(&io, sizeof(io));
    io.Count     = nfds;
    io.TimeoutMs = (timeout < 0) ? 0xFFFFFFFFU : (unsigned int)timeout;
    HANDLE firstValid = INVALID_HANDLE_VALUE;

    for (ULONG i = 0; i < nfds; i++) {
        io.Entries[i].SocketHandle = (unsigned long long)fdarray[i].fd;
        unsigned int ev = 0;
        if (fdarray[i].events & WS2_POLLIN)  ev |= ANET_POLLIN;
        if (fdarray[i].events & WS2_POLLOUT) ev |= ANET_POLLOUT;
        if (fdarray[i].events & WS2_POLLPRI) ev |= ANET_POLLPRI;
        io.Entries[i].Events = ev;
        if (firstValid == INVALID_HANDLE_VALUE && fdarray[i].fd != WS2_INVALID_SOCKET) {
            firstValid = (HANDLE)fdarray[i].fd;
        }
    }

    HANDLE ctl = (firstValid != INVALID_HANDLE_VALUE) ? firstValid : ws_open_device_handle(TRUE);
    BOOL closeCtl = (ctl != firstValid);
    if (ctl == INVALID_HANDLE_VALUE) { ws_set_err(ANET_WSAENETDOWN); return WS2_SOCKET_ERROR; }

    NTSTATUS st = ws_sync_ioctl(ctl, IOCTL_NET_POLL, &io, sizeof(io), &io, sizeof(io), NULL);
    if (closeCtl) CloseHandle(ctl);

    if (!NT_SUCCESS(st) || io.WsaError != 0) {
        ws_set_err(io.WsaError ? (INT)io.WsaError : ws_ntstatus_to_wsa(st));
        return WS2_SOCKET_ERROR;
    }

    INT ready = 0;
    for (ULONG i = 0; i < nfds; i++) {
        SHORT rev = 0;
        unsigned int r = io.Entries[i].REvents;
        if (r & ANET_POLLIN)   rev |= (fdarray[i].events & WS2_POLLIN) ? (SHORT)(fdarray[i].events & WS2_POLLIN) : WS2_POLLRDNORM;
        if (r & ANET_POLLOUT)  rev |= WS2_POLLWRNORM;
        if (r & ANET_POLLERR)  rev |= WS2_POLLERR;
        if (r & ANET_POLLHUP)  rev |= WS2_POLLHUP;
        if (r & ANET_POLLNVAL) rev |= WS2_POLLNVAL;
        fdarray[i].revents = rev;
        if (rev != 0) ready++;
    }
    return ready;
}

INT WINAPI select(INT nfds, WS2_FD_SET *readfds, WS2_FD_SET *writefds, WS2_FD_SET *exceptfds, const WS2_TIMEVAL *timeout) {
    (void)nfds;
    WS2_POLLFD fds[ANET_POLL_MAX_FDS];
    ULONG count = 0;

    WS2_FD_SET *sets[3] = { readfds, writefds, exceptfds };
    SHORT evBits[3]     = { WS2_POLLIN, WS2_POLLOUT, WS2_POLLPRI };

    for (int sidx = 0; sidx < 3; sidx++) {
        if (!sets[sidx]) continue;
        for (UINT i = 0; i < sets[sidx]->fd_count; i++) {
            WS2_SOCKET s = sets[sidx]->fd_array[i];
            ULONG k = 0;
            for (; k < count; k++) {
                if (fds[k].fd == s) break;
            }
            if (k == count) {
                if (count >= ANET_POLL_MAX_FDS) continue;
                fds[count].fd = s;
                fds[count].events = 0;
                fds[count].revents = 0;
                count++;
            }
            fds[k].events |= evBits[sidx];
        }
    }

    INT tmoMs = -1;
    if (timeout) {
        tmoMs = (INT)(timeout->tv_sec * 1000 + (timeout->tv_usec + 999) / 1000);
        if (tmoMs < 0) tmoMs = 0;
    }

    if (count == 0) {
        if (tmoMs > 0) Sleep((DWORD)tmoMs);
        return 0;
    }

    INT r = WSAPoll(fds, count, tmoMs);
    if (r == WS2_SOCKET_ERROR) return WS2_SOCKET_ERROR;

    if (readfds)   readfds->fd_count = 0;
    if (writefds)  writefds->fd_count = 0;
    if (exceptfds) exceptfds->fd_count = 0;

    INT total = 0;
    for (ULONG i = 0; i < count; i++) {
        if (readfds && (fds[i].revents & (WS2_POLLIN | WS2_POLLHUP | WS2_POLLERR))) {
            if (readfds->fd_count < 64) { readfds->fd_array[readfds->fd_count++] = fds[i].fd; total++; }
        }
        if (writefds && (fds[i].revents & (WS2_POLLOUT | WS2_POLLERR))) {
            if (writefds->fd_count < 64) { writefds->fd_array[writefds->fd_count++] = fds[i].fd; total++; }
        }
        if (exceptfds && (fds[i].revents & (WS2_POLLPRI | WS2_POLLERR | WS2_POLLNVAL))) {
            if (exceptfds->fd_count < 64) { exceptfds->fd_array[exceptfds->fd_count++] = fds[i].fd; total++; }
        }
    }
    return total;
}

/* ============================================================================
 * DNS & Name Resolution (getaddrinfo / GetAddrInfoW / GetAddrInfoExW / getnameinfo / gethostbyname)
 * ============================================================================ */

static USHORT resolve_service_port(const char *serv) {
    if (!serv || !*serv) return 0;
    if (serv[0] >= '0' && serv[0] <= '9') return (USHORT)ws_atoi(serv);
    if (ws_stricmp(serv, "http") == 0)  return 80;
    if (ws_stricmp(serv, "https") == 0) return 443;
    if (ws_stricmp(serv, "dns") == 0 || ws_stricmp(serv, "domain") == 0) return 53;
    if (ws_stricmp(serv, "ftp") == 0)   return 21;
    if (ws_stricmp(serv, "ssh") == 0)   return 22;
    if (ws_stricmp(serv, "smtp") == 0)  return 25;
    return 0;
}

static INT ws_kernel_dns_resolve(const char *node, ULONG outAddrs[8], ULONG *outCount) {
    *outCount = 0;
    if (!node || !*node) {
        outAddrs[0] = 0x0100007FUL;
        *outCount = 1;
        return 0;
    }
    ULONG direct = 0;
    if (parse_ipv4(node, &direct)) {
        outAddrs[0] = direct;
        *outCount = 1;
        return 0;
    }
    if (ws_stricmp(node, "localhost") == 0) {
        outAddrs[0] = 0x0100007FUL;
        *outCount = 1;
        return 0;
    }

    HANDLE h = ws_open_device_handle(TRUE);
    if (h == INVALID_HANDLE_VALUE) return ANET_WSATRY_AGAIN;

    ANET_DNS_IO io;
    ws_zero(&io, sizeof(io));
    size_t n = ws_strlen(node);
    if (n > 255) n = 255;
    ws_copy(io.Hostname, node, n);
    io.Hostname[n] = '\0';

    NTSTATUS st = ws_sync_ioctl(h, IOCTL_NET_DNS_RESOLVE, &io, sizeof(io), &io, sizeof(io), NULL);
    CloseHandle(h);
    if (!NT_SUCCESS(st)) return ANET_WSATRY_AGAIN;
    if (io.WsaError != 0 || io.AddrCount == 0) return io.WsaError ? (INT)io.WsaError : ANET_WSAHOST_NOT_FOUND;

    for (ULONG i = 0; i < io.AddrCount && i < 8; i++) {
        outAddrs[i] = io.AddrsNetOrder[i];
    }
    *outCount = (io.AddrCount > 8) ? 8 : io.AddrCount;
    return 0;
}

INT WINAPI getaddrinfo(const CHAR *pNodeName, const CHAR *pServiceName, const WS2_ADDRINFOA *pHints, WS2_ADDRINFOA **ppResult) {
    if (!ppResult) return ANET_WSAEINVAL;
    *ppResult = NULL;

    INT reqFam   = pHints ? pHints->ai_family : WS2_AF_UNSPEC;
    INT reqType  = pHints ? pHints->ai_socktype : WS2_SOCK_STREAM;
    INT reqProto = pHints ? pHints->ai_protocol : (reqType == WS2_SOCK_DGRAM ? WS2_IPPROTO_UDP : WS2_IPPROTO_TCP);
    INT reqFlags = pHints ? pHints->ai_flags : 0;

    if (reqFam == WS2_AF_INET6) {
        /* Handle IPv6 numeric literals cleanly; fail external IPv6 names cleanly so Chromium uses IPv4 */
        UCHAR ip6[16];
        if (!pNodeName || !*pNodeName) {
            ws_zero(ip6, 16);
            if (!(reqFlags & WS2_AI_PASSIVE)) ip6[15] = 1;
        } else if (!parse_ipv6(pNodeName, ip6)) {
            ws_set_err(ANET_WSAHOST_NOT_FOUND);
            return ANET_WSAHOST_NOT_FOUND;
        }
        WS2_ADDRINFOA *ai = (WS2_ADDRINFOA *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                       sizeof(WS2_ADDRINFOA) + sizeof(WS2_SOCKADDR_IN6));
        if (!ai) return ANET_WSAENOBUFS;
        WS2_SOCKADDR_IN6 *s6 = (WS2_SOCKADDR_IN6 *)(ai + 1);
        s6->sin6_family = WS2_AF_INET6;
        s6->sin6_port   = htons(resolve_service_port(pServiceName));
        ws_copy(s6->sin6_addr, ip6, 16);
        ai->ai_family   = WS2_AF_INET6;
        ai->ai_socktype = reqType ? reqType : WS2_SOCK_STREAM;
        ai->ai_protocol = reqProto ? reqProto : WS2_IPPROTO_TCP;
        ai->ai_addrlen  = sizeof(WS2_SOCKADDR_IN6);
        ai->ai_addr     = (WS2_SOCKADDR *)s6;
        *ppResult = ai;
        return 0;
    }

    ULONG addrs[8];
    ULONG count = 0;
    if (!pNodeName || !*pNodeName) {
        addrs[0] = (reqFlags & WS2_AI_PASSIVE) ? 0 : 0x0100007FUL;
        count = 1;
    } else if (reqFlags & WS2_AI_NUMERICHOST) {
        UCHAR ip6[16];
        if (parse_ipv4(pNodeName, &addrs[0])) {
            count = 1;
        } else if (reqFam == WS2_AF_UNSPEC && parse_ipv6(pNodeName, ip6)) {
            WS2_ADDRINFOA *ai = (WS2_ADDRINFOA *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                           sizeof(WS2_ADDRINFOA) + sizeof(WS2_SOCKADDR_IN6));
            if (!ai) return ANET_WSAENOBUFS;
            WS2_SOCKADDR_IN6 *s6 = (WS2_SOCKADDR_IN6 *)(ai + 1);
            s6->sin6_family = WS2_AF_INET6;
            s6->sin6_port   = htons(resolve_service_port(pServiceName));
            ws_copy(s6->sin6_addr, ip6, 16);
            ai->ai_family   = WS2_AF_INET6;
            ai->ai_socktype = reqType ? reqType : WS2_SOCK_STREAM;
            ai->ai_protocol = reqProto ? reqProto : WS2_IPPROTO_TCP;
            ai->ai_addrlen  = sizeof(WS2_SOCKADDR_IN6);
            ai->ai_addr     = (WS2_SOCKADDR *)s6;
            *ppResult = ai;
            return 0;
        } else {
            ws_set_err(ANET_WSAHOST_NOT_FOUND);
            return ANET_WSAHOST_NOT_FOUND;
        }
    } else {
        INT derr = ws_kernel_dns_resolve(pNodeName, addrs, &count);
        if (derr != 0) { ws_set_err(derr); return derr; }
    }

    USHORT port = resolve_service_port(pServiceName);
    size_t canonLen = (pNodeName && (reqFlags & WS2_AI_CANONNAME)) ? (ws_strlen(pNodeName) + 1) : 0;

    WS2_ADDRINFOA *head = NULL, *tail = NULL;
    for (ULONG i = 0; i < count; i++) {
        size_t sz = sizeof(WS2_ADDRINFOA) + sizeof(WS2_SOCKADDR_IN) + (i == 0 ? canonLen : 0);
        WS2_ADDRINFOA *ai = (WS2_ADDRINFOA *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
        if (!ai) break;
        WS2_SOCKADDR_IN *sin = (WS2_SOCKADDR_IN *)(ai + 1);
        sin->sin_family = WS2_AF_INET;
        sin->sin_port   = htons(port);
        sin->sin_addr   = addrs[i];
        ai->ai_family   = WS2_AF_INET;
        ai->ai_socktype = reqType ? reqType : WS2_SOCK_STREAM;
        ai->ai_protocol = reqProto ? reqProto : WS2_IPPROTO_TCP;
        ai->ai_addrlen  = sizeof(WS2_SOCKADDR_IN);
        ai->ai_addr     = (WS2_SOCKADDR *)sin;
        if (i == 0 && canonLen > 0) {
            CHAR *cn = (CHAR *)(sin + 1);
            ws_copy(cn, pNodeName, canonLen);
            ai->ai_canonname = cn;
        }
        if (!head) head = ai; else tail->ai_next = ai;
        tail = ai;
    }
    *ppResult = head;
    return head ? 0 : ANET_WSAENOBUFS;
}

VOID WINAPI freeaddrinfo(WS2_ADDRINFOA *pAddrInfo) {
    while (pAddrInfo) {
        WS2_ADDRINFOA *next = pAddrInfo->ai_next;
        HeapFree(GetProcessHeap(), 0, pAddrInfo);
        pAddrInfo = next;
    }
}

INT WINAPI GetAddrInfoW(const WCHAR *pNodeName, const WCHAR *pServiceName, const WS2_ADDRINFOW *pHints, WS2_ADDRINFOW **ppResult) {
    if (!ppResult) return ANET_WSAEINVAL;
    *ppResult = NULL;

    char nodeA[256], servA[64];
    const char *pNodeA = NULL, *pServA = NULL;
    if (pNodeName) {
        size_t i = 0;
        while (pNodeName[i] && i < 255) { nodeA[i] = (char)(pNodeName[i] & 0xFF); i++; }
        nodeA[i] = '\0';
        pNodeA = nodeA;
    }
    if (pServiceName) {
        size_t i = 0;
        while (pServiceName[i] && i < 63) { servA[i] = (char)(pServiceName[i] & 0xFF); i++; }
        servA[i] = '\0';
        pServA = servA;
    }

    WS2_ADDRINFOA hintsA;
    ws_zero(&hintsA, sizeof(hintsA));
    if (pHints) {
        hintsA.ai_flags    = pHints->ai_flags;
        hintsA.ai_family   = pHints->ai_family;
        hintsA.ai_socktype = pHints->ai_socktype;
        hintsA.ai_protocol = pHints->ai_protocol;
    }

    WS2_ADDRINFOA *resA = NULL;
    INT r = getaddrinfo(pNodeA, pServA, pHints ? &hintsA : NULL, &resA);
    if (r != 0) return r;

    WS2_ADDRINFOW *head = NULL, *tail = NULL;
    for (WS2_ADDRINFOA *cur = resA; cur; cur = cur->ai_next) {
        size_t clen = cur->ai_canonname ? (ws_strlen(cur->ai_canonname) + 1) : 0;
        size_t sz = sizeof(WS2_ADDRINFOW) + cur->ai_addrlen + clen * sizeof(WCHAR);
        WS2_ADDRINFOW *w = (WS2_ADDRINFOW *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
        if (!w) break;
        BYTE *addrDst = (BYTE *)(w + 1);
        ws_copy(addrDst, cur->ai_addr, cur->ai_addrlen);
        w->ai_flags    = cur->ai_flags;
        w->ai_family   = cur->ai_family;
        w->ai_socktype = cur->ai_socktype;
        w->ai_protocol = cur->ai_protocol;
        w->ai_addrlen  = cur->ai_addrlen;
        w->ai_addr     = (WS2_SOCKADDR *)addrDst;
        if (clen > 0) {
            WCHAR *cn = (WCHAR *)(addrDst + cur->ai_addrlen);
            for (size_t k = 0; k < clen; k++) cn[k] = (WCHAR)(UCHAR)cur->ai_canonname[k];
            w->ai_canonname = cn;
        }
        if (!head) head = w; else tail->ai_next = w;
        tail = w;
    }
    freeaddrinfo(resA);
    *ppResult = head;
    return head ? 0 : ANET_WSAENOBUFS;
}

VOID WINAPI FreeAddrInfoW(WS2_ADDRINFOW *pAddrInfo) {
    while (pAddrInfo) {
        WS2_ADDRINFOW *next = pAddrInfo->ai_next;
        HeapFree(GetProcessHeap(), 0, pAddrInfo);
        pAddrInfo = next;
    }
}

INT WINAPI GetAddrInfoExW(
    const WCHAR     *pName,
    const WCHAR     *pServiceName,
    DWORD            dwNameSpace,
    GUID            *lpNspId,
    WS2_ADDRINFOEXW *hints,
    WS2_ADDRINFOEXW **ppResult,
    PVOID            timeout,
    LPOVERLAPPED     lpOverlapped,
    PVOID            lpCompletionRoutine,
    LPHANDLE         lpHandle
    )
{
    (void)dwNameSpace; (void)lpNspId; (void)timeout;
    if (lpHandle) *lpHandle = NULL;
    if (!ppResult) return ANET_WSAEINVAL;
    *ppResult = NULL;

    WS2_ADDRINFOW hw;
    ws_zero(&hw, sizeof(hw));
    if (hints) {
        hw.ai_flags    = hints->ai_flags;
        hw.ai_family   = hints->ai_family;
        hw.ai_socktype = hints->ai_socktype;
        hw.ai_protocol = hints->ai_protocol;
    }
    WS2_ADDRINFOW *resW = NULL;
    INT r = GetAddrInfoW(pName, pServiceName, hints ? &hw : NULL, &resW);
    if (r == 0) {
        WS2_ADDRINFOEXW *head = NULL, *tail = NULL;
        for (WS2_ADDRINFOW *cur = resW; cur; cur = cur->ai_next) {
            size_t clen = cur->ai_canonname ? (ws_wcslen(cur->ai_canonname) + 1) : 0;
            size_t sz = sizeof(WS2_ADDRINFOEXW) + cur->ai_addrlen + clen * sizeof(WCHAR);
            WS2_ADDRINFOEXW *ex = (WS2_ADDRINFOEXW *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
            if (!ex) break;
            BYTE *addrDst = (BYTE *)(ex + 1);
            ws_copy(addrDst, cur->ai_addr, cur->ai_addrlen);
            ex->ai_flags    = cur->ai_flags;
            ex->ai_family   = cur->ai_family;
            ex->ai_socktype = cur->ai_socktype;
            ex->ai_protocol = cur->ai_protocol;
            ex->ai_addrlen  = cur->ai_addrlen;
            ex->ai_addr     = (WS2_SOCKADDR *)addrDst;
            if (clen > 0) {
                WCHAR *cn = (WCHAR *)(addrDst + cur->ai_addrlen);
                ws_copy(cn, cur->ai_canonname, clen * sizeof(WCHAR));
                ex->ai_canonname = cn;
            }
            if (!head) head = ex; else tail->ai_next = ex;
            tail = ex;
        }
        FreeAddrInfoW(resW);
        *ppResult = head;
    }

    if (lpOverlapped) {
        lpOverlapped->Internal = (DWORD)r;
        lpOverlapped->InternalHigh = 0;
        if (lpOverlapped->hEvent) SetEvent(lpOverlapped->hEvent);
    }
    if (lpCompletionRoutine) {
        typedef VOID (CALLBACK *PADDR_CB)(DWORD, DWORD, LPOVERLAPPED);
        ((PADDR_CB)lpCompletionRoutine)((DWORD)r, 0, lpOverlapped);
    }
    return r;
}

VOID WINAPI FreeAddrInfoExW(WS2_ADDRINFOEXW *pAddrInfoEx) {
    while (pAddrInfoEx) {
        WS2_ADDRINFOEXW *next = pAddrInfoEx->ai_next;
        HeapFree(GetProcessHeap(), 0, pAddrInfoEx);
        pAddrInfoEx = next;
    }
}

VOID WINAPI FreeAddrInfoEx(WS2_ADDRINFOEXW *pAddrInfoEx) {
    FreeAddrInfoExW(pAddrInfoEx);
}

INT WINAPI GetAddrInfoExCancel(LPHANDLE lpHandle) {
    (void)lpHandle;
    return 0;
}

INT WINAPI GetAddrInfoExOverlappedResult(LPOVERLAPPED lpOverlapped) {
    if (!lpOverlapped) return ANET_WSAEINVAL;
    return (INT)lpOverlapped->Internal;
}

INT WINAPI getnameinfo(
    const WS2_SOCKADDR *pSockaddr, INT SockaddrLength,
    CHAR *pNodeBuffer, DWORD NodeBufferSize,
    CHAR *pServiceBuffer, DWORD ServiceBufferSize, INT Flags
    )
{
    (void)Flags;
    if (!pSockaddr || SockaddrLength < (INT)sizeof(WS2_SOCKADDR_IN)) return ANET_WSAEINVAL;
    USHORT port = 0;
    if (pSockaddr->sa_family == WS2_AF_INET) {
        const WS2_SOCKADDR_IN *sin = (const WS2_SOCKADDR_IN *)pSockaddr;
        if (pNodeBuffer && NodeBufferSize > 0) format_ipv4(sin->sin_addr, pNodeBuffer, NodeBufferSize);
        port = ntohs(sin->sin_port);
    } else if (pSockaddr->sa_family == WS2_AF_INET6 && SockaddrLength >= (INT)sizeof(WS2_SOCKADDR_IN6)) {
        const WS2_SOCKADDR_IN6 *s6 = (const WS2_SOCKADDR_IN6 *)pSockaddr;
        if (pNodeBuffer && NodeBufferSize > 0) format_ipv6(s6->sin6_addr, pNodeBuffer, NodeBufferSize);
        port = ntohs(s6->sin6_port);
    } else {
        return ANET_WSAEAFNOSUPPORT;
    }
    if (pServiceBuffer && ServiceBufferSize > 0) {
        char tmp[8];
        int n = 0;
        ULONG v = port;
        if (v == 0) tmp[n++] = '0';
        else while (v > 0) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
        DWORD pos = 0;
        while (n > 0 && pos + 1 < ServiceBufferSize) pServiceBuffer[pos++] = tmp[--n];
        pServiceBuffer[pos] = '\0';
    }
    return 0;
}

INT WINAPI GetNameInfoW(
    const WS2_SOCKADDR *pSockaddr, INT SockaddrLength,
    WCHAR *pNodeBuffer, DWORD NodeBufferSize,
    WCHAR *pServiceBuffer, DWORD ServiceBufferSize, INT Flags
    )
{
    char nb[128], sb[32];
    INT r = getnameinfo(pSockaddr, SockaddrLength, nb, sizeof(nb), sb, sizeof(sb), Flags);
    if (r != 0) return r;
    if (pNodeBuffer && NodeBufferSize > 0) {
        size_t i = 0;
        while (nb[i] && i + 1 < NodeBufferSize) { pNodeBuffer[i] = (WCHAR)(UCHAR)nb[i]; i++; }
        pNodeBuffer[i] = 0;
    }
    if (pServiceBuffer && ServiceBufferSize > 0) {
        size_t i = 0;
        while (sb[i] && i + 1 < ServiceBufferSize) { pServiceBuffer[i] = (WCHAR)(UCHAR)sb[i]; i++; }
        pServiceBuffer[i] = 0;
    }
    return 0;
}

/* Legacy gethostbyname / gethostname / getservbyname / getprotobyname */
static WS2_HOSTENT gHostEnt;
static CHAR  gHostNameBuf[256];
static ULONG gHostAddrs[8];
static CHAR *gHostAddrPtrs[9];
static CHAR *gHostAliases[1] = { NULL };

WS2_HOSTENT *WINAPI gethostbyname(const CHAR *name) {
    ULONG count = 0;
    INT err = ws_kernel_dns_resolve(name ? name : "nt35-arm64", gHostAddrs, &count);
    if (err != 0 || count == 0) {
        ws_set_err(err ? err : ANET_WSAHOST_NOT_FOUND);
        return NULL;
    }
    size_t n = ws_strlen(name ? name : "nt35-arm64");
    if (n > 255) n = 255;
    ws_copy(gHostNameBuf, name ? name : "nt35-arm64", n);
    gHostNameBuf[n] = '\0';
    for (ULONG i = 0; i < count; i++) gHostAddrPtrs[i] = (CHAR *)&gHostAddrs[i];
    gHostAddrPtrs[count] = NULL;
    gHostEnt.h_name      = gHostNameBuf;
    gHostEnt.h_aliases   = gHostAliases;
    gHostEnt.h_addrtype  = WS2_AF_INET;
    gHostEnt.h_length    = 4;
    gHostEnt.h_addr_list = gHostAddrPtrs;
    return &gHostEnt;
}

WS2_HOSTENT *WINAPI gethostbyaddr(const CHAR *addr, INT len, INT type) {
    (void)addr; (void)len; (void)type;
    ws_set_err(ANET_WSAHOST_NOT_FOUND);
    return NULL;
}

INT WINAPI gethostname(CHAR *name, INT namelen) {
    const char *hn = "nt35-arm64";
    size_t n = ws_strlen(hn) + 1;
    if (!name || namelen < (INT)n) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    ws_copy(name, hn, n);
    return 0;
}

INT WINAPI GetHostNameW(WCHAR *name, INT namelen) {
    const WCHAR *hn = L"nt35-arm64";
    size_t n = ws_wcslen(hn) + 1;
    if (!name || namelen < (INT)n) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    ws_copy(name, hn, n * sizeof(WCHAR));
    return 0;
}

static WS2_PROTOENT gProtoEnt;
static CHAR *gProtoAliases[1] = { NULL };
WS2_PROTOENT *WINAPI getprotobyname(const CHAR *name) {
    if (!name) return NULL;
    gProtoEnt.p_aliases = gProtoAliases;
    if (ws_stricmp(name, "tcp") == 0) { gProtoEnt.p_name = "tcp"; gProtoEnt.p_proto = 6; return &gProtoEnt; }
    if (ws_stricmp(name, "udp") == 0) { gProtoEnt.p_name = "udp"; gProtoEnt.p_proto = 17; return &gProtoEnt; }
    if (ws_stricmp(name, "icmp") == 0) { gProtoEnt.p_name = "icmp"; gProtoEnt.p_proto = 1; return &gProtoEnt; }
    return NULL;
}
WS2_PROTOENT *WINAPI getprotobynumber(INT proto) {
    gProtoEnt.p_aliases = gProtoAliases;
    if (proto == 6) { gProtoEnt.p_name = "tcp"; gProtoEnt.p_proto = 6; return &gProtoEnt; }
    if (proto == 17) { gProtoEnt.p_name = "udp"; gProtoEnt.p_proto = 17; return &gProtoEnt; }
    if (proto == 1) { gProtoEnt.p_name = "icmp"; gProtoEnt.p_proto = 1; return &gProtoEnt; }
    return NULL;
}

static WS2_SERVENT gServEnt;
static CHAR *gServAliases[1] = { NULL };
WS2_SERVENT *WINAPI getservbyname(const CHAR *name, const CHAR *proto) {
    USHORT p = resolve_service_port(name);
    if (!p) return NULL;
    gServEnt.s_name    = (CHAR *)name;
    gServEnt.s_aliases = gServAliases;
    gServEnt.s_port    = (SHORT)htons(p);
    gServEnt.s_proto   = (CHAR *)(proto ? proto : "tcp");
    return &gServEnt;
}
WS2_SERVENT *WINAPI getservbyport(INT port, const CHAR *proto) {
    (void)port; (void)proto;
    return NULL;
}

/* ============================================================================
 * Address<->String, Protocol Enumeration, DuplicateSocket, Namespace Stubs
 * ============================================================================ */

INT WINAPI WSAAddressToStringA(
    WS2_SOCKADDR *lpsaAddress, DWORD dwAddressLength, PVOID lpProtocolInfo,
    CHAR *lpszAddressString, LPDWORD lpdwAddressStringLength
    )
{
    (void)lpProtocolInfo;
    if (!lpsaAddress || !lpdwAddressStringLength) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    char buf[96];
    ws_zero(buf, sizeof(buf));
    if (lpsaAddress->sa_family == WS2_AF_INET && dwAddressLength >= sizeof(WS2_SOCKADDR_IN)) {
        WS2_SOCKADDR_IN *sin = (WS2_SOCKADDR_IN *)lpsaAddress;
        format_ipv4(sin->sin_addr, buf, sizeof(buf));
        if (sin->sin_port != 0) {
            size_t l = ws_strlen(buf);
            buf[l++] = ':';
            USHORT p = ntohs(sin->sin_port);
            char tmp[8]; int n = 0;
            while (p > 0) { tmp[n++] = (char)('0' + (p % 10)); p /= 10; }
            while (n > 0) buf[l++] = tmp[--n];
            buf[l] = '\0';
        }
    } else if (lpsaAddress->sa_family == WS2_AF_INET6 && dwAddressLength >= sizeof(WS2_SOCKADDR_IN6)) {
        WS2_SOCKADDR_IN6 *s6 = (WS2_SOCKADDR_IN6 *)lpsaAddress;
        format_ipv6(s6->sin6_addr, buf, sizeof(buf));
    } else {
        ws_set_err(ANET_WSAEAFNOSUPPORT);
        return WS2_SOCKET_ERROR;
    }
    DWORD need = (DWORD)ws_strlen(buf) + 1;
    if (!lpszAddressString || *lpdwAddressStringLength < need) {
        *lpdwAddressStringLength = need;
        ws_set_err(ANET_WSAEFAULT);
        return WS2_SOCKET_ERROR;
    }
    ws_copy(lpszAddressString, buf, need);
    *lpdwAddressStringLength = need;
    return 0;
}

INT WINAPI WSAAddressToStringW(
    WS2_SOCKADDR *lpsaAddress, DWORD dwAddressLength, PVOID lpProtocolInfo,
    WCHAR *lpszAddressString, LPDWORD lpdwAddressStringLength
    )
{
    char tmp[96];
    DWORD len = sizeof(tmp);
    if (WSAAddressToStringA(lpsaAddress, dwAddressLength, lpProtocolInfo, tmp, &len) != 0) {
        return WS2_SOCKET_ERROR;
    }
    if (!lpszAddressString || !lpdwAddressStringLength || *lpdwAddressStringLength < len) {
        if (lpdwAddressStringLength) *lpdwAddressStringLength = len;
        ws_set_err(ANET_WSAEFAULT);
        return WS2_SOCKET_ERROR;
    }
    for (DWORD i = 0; i < len; i++) lpszAddressString[i] = (WCHAR)(UCHAR)tmp[i];
    *lpdwAddressStringLength = len;
    return 0;
}

INT WINAPI WSAStringToAddressA(
    CHAR *AddressString, INT AddressFamily, PVOID lpProtocolInfo,
    WS2_SOCKADDR *lpAddress, INT *lpAddressLength
    )
{
    (void)lpProtocolInfo;
    if (!AddressString || !lpAddress || !lpAddressLength) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    if (AddressFamily == WS2_AF_INET) {
        if (*lpAddressLength < (INT)sizeof(WS2_SOCKADDR_IN)) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
        ULONG ip = 0;
        if (!parse_ipv4(AddressString, &ip)) { ws_set_err(ANET_WSAEINVAL); return WS2_SOCKET_ERROR; }
        WS2_SOCKADDR_IN *sin = (WS2_SOCKADDR_IN *)lpAddress;
        ws_zero(sin, sizeof(*sin));
        sin->sin_family = WS2_AF_INET;
        sin->sin_addr   = ip;
        *lpAddressLength = (INT)sizeof(WS2_SOCKADDR_IN);
        return 0;
    } else if (AddressFamily == WS2_AF_INET6) {
        if (*lpAddressLength < (INT)sizeof(WS2_SOCKADDR_IN6)) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
        UCHAR ip6[16];
        if (!parse_ipv6(AddressString, ip6)) { ws_set_err(ANET_WSAEINVAL); return WS2_SOCKET_ERROR; }
        WS2_SOCKADDR_IN6 *s6 = (WS2_SOCKADDR_IN6 *)lpAddress;
        ws_zero(s6, sizeof(*s6));
        s6->sin6_family = WS2_AF_INET6;
        ws_copy(s6->sin6_addr, ip6, 16);
        *lpAddressLength = (INT)sizeof(WS2_SOCKADDR_IN6);
        return 0;
    }
    ws_set_err(ANET_WSAEINVAL);
    return WS2_SOCKET_ERROR;
}

INT WINAPI WSAStringToAddressW(
    WCHAR *AddressString, INT AddressFamily, PVOID lpProtocolInfo,
    WS2_SOCKADDR *lpAddress, INT *lpAddressLength
    )
{
    if (!AddressString) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    char tmp[128];
    size_t i = 0;
    while (AddressString[i] && i < 127) { tmp[i] = (char)(AddressString[i] & 0xFF); i++; }
    tmp[i] = '\0';
    return WSAStringToAddressA(tmp, AddressFamily, lpProtocolInfo, lpAddress, lpAddressLength);
}

INT WINAPI WSAEnumProtocolsW(INT *lpiProtocols, WS2_WSAPROTOCOL_INFOW *lpProtocolBuffer, LPDWORD lpdwBufferLength) {
    (void)lpiProtocols;
    if (!lpdwBufferLength) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    DWORD need = 2 * sizeof(WS2_WSAPROTOCOL_INFOW);
    if (!lpProtocolBuffer || *lpdwBufferLength < need) {
        *lpdwBufferLength = need;
        ws_set_err(ANET_WSAENOBUFS);
        return WS2_SOCKET_ERROR;
    }
    ws_zero(lpProtocolBuffer, need);
    /* Entry 0: TCP/IPv4 */
    lpProtocolBuffer[0].dwServiceFlags1   = 0x00020066UL; /* XP1_GUARANTEED_DELIVERY | ORDER | IFS_HANDLES */
    lpProtocolBuffer[0].iVersion          = 2;
    lpProtocolBuffer[0].iAddressFamily    = WS2_AF_INET;
    lpProtocolBuffer[0].iMaxSockAddr      = 16;
    lpProtocolBuffer[0].iMinSockAddr      = 16;
    lpProtocolBuffer[0].iSocketType       = WS2_SOCK_STREAM;
    lpProtocolBuffer[0].iProtocol         = WS2_IPPROTO_TCP;
    lpProtocolBuffer[0].dwCatalogEntryId  = 1001;
    ws_copy(lpProtocolBuffer[0].szProtocol, L"MSAFD Tcpip [TCP/IP]", 21 * sizeof(WCHAR));
    /* Entry 1: UDP/IPv4 */
    lpProtocolBuffer[1].dwServiceFlags1   = 0x00020209UL;
    lpProtocolBuffer[1].iVersion          = 2;
    lpProtocolBuffer[1].iAddressFamily    = WS2_AF_INET;
    lpProtocolBuffer[1].iMaxSockAddr      = 16;
    lpProtocolBuffer[1].iMinSockAddr      = 16;
    lpProtocolBuffer[1].iSocketType       = WS2_SOCK_DGRAM;
    lpProtocolBuffer[1].iProtocol         = WS2_IPPROTO_UDP;
    lpProtocolBuffer[1].dwCatalogEntryId  = 1002;
    ws_copy(lpProtocolBuffer[1].szProtocol, L"MSAFD Tcpip [UDP/IP]", 21 * sizeof(WCHAR));
    *lpdwBufferLength = need;
    return 2;
}

INT WINAPI WSAEnumProtocolsA(INT *lpiProtocols, WS2_WSAPROTOCOL_INFOA *lpProtocolBuffer, LPDWORD lpdwBufferLength) {
    (void)lpiProtocols;
    if (!lpdwBufferLength) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    DWORD need = 2 * sizeof(WS2_WSAPROTOCOL_INFOA);
    if (!lpProtocolBuffer || *lpdwBufferLength < need) {
        *lpdwBufferLength = need;
        ws_set_err(ANET_WSAENOBUFS);
        return WS2_SOCKET_ERROR;
    }
    ws_zero(lpProtocolBuffer, need);
    lpProtocolBuffer[0].iVersion = 2; lpProtocolBuffer[0].iAddressFamily = WS2_AF_INET;
    lpProtocolBuffer[0].iSocketType = WS2_SOCK_STREAM; lpProtocolBuffer[0].iProtocol = WS2_IPPROTO_TCP;
    lpProtocolBuffer[1].iVersion = 2; lpProtocolBuffer[1].iAddressFamily = WS2_AF_INET;
    lpProtocolBuffer[1].iSocketType = WS2_SOCK_DGRAM; lpProtocolBuffer[1].iProtocol = WS2_IPPROTO_UDP;
    *lpdwBufferLength = need;
    return 2;
}

INT WINAPI WSADuplicateSocketW(WS2_SOCKET s, DWORD dwProcessId, WS2_WSAPROTOCOL_INFOW *lpProtocolInfo) {
    (void)s; (void)dwProcessId;
    if (!lpProtocolInfo) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    ws_zero(lpProtocolInfo, sizeof(*lpProtocolInfo));
    lpProtocolInfo->iVersion       = 2;
    lpProtocolInfo->iAddressFamily = WS2_AF_INET;
    lpProtocolInfo->iSocketType    = WS2_SOCK_STREAM;
    lpProtocolInfo->iProtocol      = WS2_IPPROTO_TCP;
    return 0;
}

INT WINAPI WSADuplicateSocketA(WS2_SOCKET s, DWORD dwProcessId, WS2_WSAPROTOCOL_INFOA *lpProtocolInfo) {
    (void)s; (void)dwProcessId;
    if (!lpProtocolInfo) { ws_set_err(ANET_WSAEFAULT); return WS2_SOCKET_ERROR; }
    ws_zero(lpProtocolInfo, sizeof(*lpProtocolInfo));
    lpProtocolInfo->iVersion       = 2;
    lpProtocolInfo->iAddressFamily = WS2_AF_INET;
    lpProtocolInfo->iSocketType    = WS2_SOCK_STREAM;
    lpProtocolInfo->iProtocol      = WS2_IPPROTO_TCP;
    return 0;
}

INT WINAPI WSAEnumNameSpaceProvidersW(LPDWORD lpdwBufferLength, PVOID lpnspBuffer) {
    (void)lpnspBuffer;
    if (lpdwBufferLength) *lpdwBufferLength = 0;
    return 0;
}
INT WINAPI WSAEnumNameSpaceProvidersA(LPDWORD lpdwBufferLength, PVOID lpnspBuffer) {
    (void)lpnspBuffer;
    if (lpdwBufferLength) *lpdwBufferLength = 0;
    return 0;
}

INT WINAPI WSALookupServiceBeginW(PVOID lpqsRestrictions, DWORD dwControlFlags, LPHANDLE lphLookup) {
    (void)lpqsRestrictions; (void)dwControlFlags; (void)lphLookup;
    ws_set_err(ANET_WSANO_DATA);
    return WS2_SOCKET_ERROR;
}
INT WINAPI WSALookupServiceBeginA(PVOID lpqsRestrictions, DWORD dwControlFlags, LPHANDLE lphLookup) {
    return WSALookupServiceBeginW(lpqsRestrictions, dwControlFlags, lphLookup);
}
INT WINAPI WSALookupServiceNextW(HANDLE hLookup, DWORD dwControlFlags, LPDWORD lpdwBufferLength, PVOID lpqsResults) {
    (void)hLookup; (void)dwControlFlags; (void)lpdwBufferLength; (void)lpqsResults;
    ws_set_err(ANET_WSANO_DATA);
    return WS2_SOCKET_ERROR;
}
INT WINAPI WSALookupServiceNextA(HANDLE hLookup, DWORD dwControlFlags, LPDWORD lpdwBufferLength, PVOID lpqsResults) {
    return WSALookupServiceNextW(hLookup, dwControlFlags, lpdwBufferLength, lpqsResults);
}
INT WINAPI WSALookupServiceEnd(HANDLE hLookup) { (void)hLookup; return 0; }
INT WINAPI WSASetServiceW(PVOID lpqsRegInfo, DWORD essoperation, DWORD dwControlFlags) {
    (void)lpqsRegInfo; (void)essoperation; (void)dwControlFlags;
    return 0;
}
INT WINAPI WSASetServiceA(PVOID lpqsRegInfo, DWORD essoperation, DWORD dwControlFlags) {
    (void)lpqsRegInfo; (void)essoperation; (void)dwControlFlags;
    return 0;
}

INT WINAPI WSAAsyncSelect(WS2_SOCKET s, HWND hWnd, UINT wMsg, LONG lEvent) {
    (void)s; (void)hWnd; (void)wMsg; (void)lEvent;
    return 0;
}
HANDLE WINAPI WSAAsyncGetHostByAddr(HWND hWnd, UINT wMsg, const CHAR *addr, INT len, INT type, CHAR *buf, INT buflen) {
    (void)hWnd; (void)wMsg; (void)addr; (void)len; (void)type; (void)buf; (void)buflen;
    return NULL;
}
HANDLE WINAPI WSAAsyncGetHostByName(HWND hWnd, UINT wMsg, const CHAR *name, CHAR *buf, INT buflen) {
    (void)hWnd; (void)wMsg; (void)name; (void)buf; (void)buflen;
    return NULL;
}
HANDLE WINAPI WSAAsyncGetProtoByNumber(HWND hWnd, UINT wMsg, INT number, CHAR *buf, INT buflen) {
    (void)hWnd; (void)wMsg; (void)number; (void)buf; (void)buflen;
    return NULL;
}
HANDLE WINAPI WSAAsyncGetProtoByName(HWND hWnd, UINT wMsg, const CHAR *name, CHAR *buf, INT buflen) {
    (void)hWnd; (void)wMsg; (void)name; (void)buf; (void)buflen;
    return NULL;
}
HANDLE WINAPI WSAAsyncGetServByPort(HWND hWnd, UINT wMsg, INT port, const CHAR *proto, CHAR *buf, INT buflen) {
    (void)hWnd; (void)wMsg; (void)port; (void)proto; (void)buf; (void)buflen;
    return NULL;
}
HANDLE WINAPI WSAAsyncGetServByName(HWND hWnd, UINT wMsg, const CHAR *name, const CHAR *proto, CHAR *buf, INT buflen) {
    (void)hWnd; (void)wMsg; (void)name; (void)proto; (void)buf; (void)buflen;
    return NULL;
}

INT WINAPI WSCEnumProtocols(LPINT lpiProtocols, PVOID lpProtocolBuffer, LPDWORD lpdwBufferLength, LPINT lpErrno) {
    (void)lpiProtocols; (void)lpProtocolBuffer; (void)lpdwBufferLength;
    if (lpErrno) *lpErrno = 0;
    return 0;
}

INT WINAPI WSCGetProviderPath(PVOID lpProviderId, LPWSTR lpszProviderDllPath, LPINT lpProviderDllPathLen, LPINT lpErrno) {
    (void)lpProviderId; (void)lpszProviderDllPath; (void)lpProviderDllPathLen;
    if (lpErrno) *lpErrno = 10022; /* WSAEINVAL */
    return WS2_SOCKET_ERROR;
}

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reason; (void)reserved;
    return TRUE;
}
