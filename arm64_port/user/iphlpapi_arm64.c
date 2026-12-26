/*++
 * ARM64 IPHLPAPI.DLL for Windows NT 3.5 (Build 782)
 * Exposes live VirtIO-Net DHCP IPv4/Netmask/Gateway/DNS/MAC info from
 * \Device\Arm64Net (IOCTL_NET_GET_INFO) with exact 64-bit Win64 ABI layouts
 * for IP_ADAPTER_ADDRESSES_LH, FIXED_INFO, IP_ADAPTER_INFO, and MIB tables
 * required by Chromium net/base/network_interfaces_win.cc & dns_config_service_win.cc.
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include "arm64_net_ioctl.h"

typedef unsigned long long ULONGLONG;

int _fltused = 0;

/* Standard WinSock / IP Helper constants & 64-bit ABI structs */
#define AF_UNSPEC_IP            0
#define AF_INET_IP              2
#define IF_TYPE_ETHERNET_CSMACD 6
#define IF_TYPE_SOFTWARE_LOOPBACK 24
#define IfOperStatusUp          1
#define IfOperStatusDown        2
#define MAX_ADAPTER_ADDRESS_LEN 8
#define MAX_DHCPV6_DUID_LEN     130

typedef struct _SOCKADDR_IN_IP {
    WORD  sin_family;
    WORD  sin_port;
    DWORD sin_addr;
    BYTE  sin_zero[8];
} SOCKADDR_IN_IP;

typedef struct _SOCKET_ADDRESS_IP {
    PVOID lpSockaddr;
    INT   iSockaddrLength;
} SOCKET_ADDRESS_IP;

typedef struct _IP_ADAPTER_UNICAST_ADDRESS_LH_IP {
    union {
        ULONGLONG Alignment;
        struct {
            ULONG Length;
            DWORD Flags;
        };
    };
    struct _IP_ADAPTER_UNICAST_ADDRESS_LH_IP *Next;
    SOCKET_ADDRESS_IP Address;
    DWORD PrefixOrigin;
    DWORD SuffixOrigin;
    DWORD DadState;
    ULONG ValidLifetime;
    ULONG PreferredLifetime;
    ULONG LeaseLifetime;
    BYTE  OnLinkPrefixLength;
} IP_ADAPTER_UNICAST_ADDRESS_LH_IP;

typedef struct _IP_ADAPTER_DNS_SERVER_ADDRESS_XP_IP {
    union {
        ULONGLONG Alignment;
        struct {
            ULONG Length;
            DWORD Reserved;
        };
    };
    struct _IP_ADAPTER_DNS_SERVER_ADDRESS_XP_IP *Next;
    SOCKET_ADDRESS_IP Address;
} IP_ADAPTER_DNS_SERVER_ADDRESS_XP_IP;

typedef struct _IP_ADAPTER_GATEWAY_ADDRESS_LH_IP {
    union {
        ULONGLONG Alignment;
        struct {
            ULONG Length;
            DWORD Reserved;
        };
    };
    struct _IP_ADAPTER_GATEWAY_ADDRESS_LH_IP *Next;
    SOCKET_ADDRESS_IP Address;
} IP_ADAPTER_GATEWAY_ADDRESS_LH_IP;

typedef struct _IP_ADAPTER_ADDRESSES_LH_IP {
    union {
        ULONGLONG Alignment;
        struct {
            ULONG Length;
            DWORD IfIndex;
        };
    };
    struct _IP_ADAPTER_ADDRESSES_LH_IP      *Next;
    PCHAR                                    AdapterName;
    IP_ADAPTER_UNICAST_ADDRESS_LH_IP        *FirstUnicastAddress;
    PVOID                                    FirstAnycastAddress;
    PVOID                                    FirstMulticastAddress;
    IP_ADAPTER_DNS_SERVER_ADDRESS_XP_IP     *FirstDnsServerAddress;
    PWCHAR                                   DnsSuffix;
    PWCHAR                                   Description;
    PWCHAR                                   FriendlyName;
    BYTE                                     PhysicalAddress[MAX_ADAPTER_ADDRESS_LEN];
    DWORD                                    PhysicalAddressLength;
    DWORD                                    Flags;
    DWORD                                    Mtu;
    DWORD                                    IfType;
    DWORD                                    OperStatus;
    DWORD                                    Ipv6IfIndex;
    DWORD                                    ZoneIndices[16];
    PVOID                                    FirstPrefix;
    ULONGLONG                                TransmitLinkSpeed;
    ULONGLONG                                ReceiveLinkSpeed;
    PVOID                                    FirstWinsServerAddress;
    IP_ADAPTER_GATEWAY_ADDRESS_LH_IP        *FirstGatewayAddress;
    ULONG                                    Ipv4Metric;
    ULONG                                    Ipv6Metric;
    ULONGLONG                                Luid;
    SOCKET_ADDRESS_IP                        Dhcpv4Server;
    ULONG                                    CompartmentId;
    BYTE                                     NetworkGuid[16];
    DWORD                                    ConnectionType;
    DWORD                                    TunnelType;
    SOCKET_ADDRESS_IP                        Dhcpv6Server;
    BYTE                                     Dhcpv6ClientDuid[MAX_DHCPV6_DUID_LEN];
    ULONG                                    Dhcpv6ClientDuidLength;
    ULONG                                    Dhcpv6Iaid;
    PVOID                                    FirstDnsSuffix;
} IP_ADAPTER_ADDRESSES_LH_IP;

typedef struct _IP_ADDR_STRING_IP {
    struct _IP_ADDR_STRING_IP *Next;
    char  IpAddress[16];
    char  IpMask[16];
    DWORD Context;
} IP_ADDR_STRING_IP;

typedef struct _FIXED_INFO_IP {
    char               HostName[132];
    char               DomainName[132];
    IP_ADDR_STRING_IP *CurrentDnsServer;
    IP_ADDR_STRING_IP  DnsServerList;
    UINT               NodeType;
    char               ScopeId[260];
    UINT               EnableRouting;
    UINT               EnableProxy;
    UINT               EnableDns;
} FIXED_INFO_IP;

typedef struct _IP_ADAPTER_INFO_IP {
    struct _IP_ADAPTER_INFO_IP *Next;
    DWORD             ComboIndex;
    char              AdapterName[260];
    char              Description[132];
    UINT              AddressLength;
    BYTE              Address[8];
    DWORD             Index;
    UINT              Type;
    UINT              DhcpEnabled;
    IP_ADDR_STRING_IP *CurrentIpAddress;
    IP_ADDR_STRING_IP IpAddressList;
    IP_ADDR_STRING_IP GatewayList;
    IP_ADDR_STRING_IP DhcpServer;
    BOOL              HaveWins;
    IP_ADDR_STRING_IP PrimaryWinsServer;
    IP_ADDR_STRING_IP SecondaryWinsServer;
    LONGLONG          LeaseObtained;
    LONGLONG          LeaseExpires;
} IP_ADAPTER_INFO_IP;

typedef struct _MIB_IPFORWARDROW_IP {
    DWORD dwForwardDest;
    DWORD dwForwardMask;
    DWORD dwForwardPolicy;
    DWORD dwForwardNextHop;
    DWORD dwForwardIfIndex;
    DWORD dwForwardType;
    DWORD dwForwardProto;
    DWORD dwForwardAge;
    DWORD dwForwardNextHopAS;
    DWORD dwForwardMetric1;
    DWORD dwForwardMetric2;
    DWORD dwForwardMetric3;
    DWORD dwForwardMetric4;
    DWORD dwForwardMetric5;
} MIB_IPFORWARDROW_IP;

typedef struct _MIB_IPFORWARDTABLE_IP {
    DWORD               dwNumEntries;
    MIB_IPFORWARDROW_IP table[1];
} MIB_IPFORWARDTABLE_IP;

static void ip4_to_str(DWORD ipNet, char out[16]) {
    unsigned int b0 = ipNet & 0xFF;
    unsigned int b1 = (ipNet >> 8) & 0xFF;
    unsigned int b2 = (ipNet >> 16) & 0xFF;
    unsigned int b3 = (ipNet >> 24) & 0xFF;
    unsigned int parts[4] = { b0, b1, b2, b3 };
    int pos = 0;
    for (int i = 0; i < 4; i++) {
        unsigned int v = parts[i];
        char tmp[4];
        int n = 0;
        if (v == 0) tmp[n++] = '0';
        else while (v > 0) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
        while (n > 0) out[pos++] = tmp[--n];
        if (i < 3) out[pos++] = '.';
    }
    out[pos] = '\0';
}

static BYTE mask_to_prefix_len(DWORD maskNet) {
    DWORD h = ((maskNet & 0xFF) << 24) | ((maskNet & 0xFF00) << 8) |
              ((maskNet >> 8) & 0xFF00) | ((maskNet >> 24) & 0xFF);
    BYTE bits = 0;
    while (h & 0x80000000UL) { bits++; h <<= 1; }
    return bits ? bits : 24;
}

static BOOL query_kernel_net_info(ANET_INFO_OUT *out) {
    ZeroMemory(out, sizeof(*out));
    HANDLE h = CreateFileW(L"\\\\.\\Arm64Net", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_NET_GET_INFO, NULL, 0, out, sizeof(*out), &ret, NULL);
    CloseHandle(h);
    return ok;
}

static void *arena_alloc(BYTE **cur, BYTE *end, SIZE_T sz) {
    SIZE_T a = (SIZE_T)(*cur);
    a = (a + 7) & ~(SIZE_T)7;
    if ((BYTE *)a + sz > end) return NULL;
    BYTE *p = (BYTE *)a;
    ZeroMemory(p, sz);
    *cur = p + sz;
    return p;
}

static void copy_cstr(char *dst, const char *src) {
    while ((*dst++ = *src++) != 0) {}
}

static void copy_wstr(WCHAR *dst, const WCHAR *src) {
    while ((*dst++ = *src++) != 0) {}
}

/* Make an IF_LUID matching Windows NET_LUID layout: IfType in bits [63:48], NetLuidIndex in bits [47:24] */
static ULONGLONG make_luid(DWORD ifType, DWORD index) {
    return ((ULONGLONG)(ifType & 0xFFFF) << 48) | ((ULONGLONG)(index & 0xFFFFFF) << 24);
}

ULONG WINAPI GetAdaptersAddresses(
    ULONG  Family,
    ULONG  Flags,
    PVOID  Reserved,
    PVOID  AdapterAddresses,
    PULONG SizePointer
    )
{
    (void)Flags; (void)Reserved;
    if (!SizePointer) return ERROR_INVALID_PARAMETER;

    const ULONG needSize = 4096;
    if (!AdapterAddresses || *SizePointer < needSize) {
        *SizePointer = needSize;
        return ERROR_BUFFER_OVERFLOW;
    }

    ANET_INFO_OUT info;
    query_kernel_net_info(&info);

    BYTE *cur = (BYTE *)AdapterAddresses;
    BYTE *end = cur + *SizePointer;

    /* Adapter 1: VirtIO Ethernet NIC */
    IP_ADAPTER_ADDRESSES_LH_IP *eth = (IP_ADAPTER_ADDRESSES_LH_IP *)arena_alloc(&cur, end, sizeof(*eth));
    if (!eth) { *SizePointer = needSize; return ERROR_BUFFER_OVERFLOW; }

    eth->Length  = sizeof(*eth);
    eth->IfIndex = 1;
    eth->AdapterName = (PCHAR)arena_alloc(&cur, end, 40);
    copy_cstr(eth->AdapterName, "{11111111-1111-1111-1111-111111111111}");
    eth->DnsSuffix = (PWCHAR)arena_alloc(&cur, end, 4);
    eth->DnsSuffix[0] = 0;
    eth->Description = (PWCHAR)arena_alloc(&cur, end, 64);
    copy_wstr(eth->Description, L"VirtIO Ethernet Adapter");
    eth->FriendlyName = (PWCHAR)arena_alloc(&cur, end, 32);
    copy_wstr(eth->FriendlyName, L"Ethernet");
    for (int i = 0; i < 6; i++) eth->PhysicalAddress[i] = info.Mac[i];
    eth->PhysicalAddressLength = 6;
    eth->Flags = 0x00000084UL; /* DHCP_ENABLED | IPV4_ENABLED */
    eth->Mtu   = info.Mtu ? info.Mtu : 1500;
    eth->IfType = IF_TYPE_ETHERNET_CSMACD;
    eth->OperStatus = (info.Ready && info.LinkUp) ? IfOperStatusUp : IfOperStatusDown;
    eth->TransmitLinkSpeed = 1000000000ULL;
    eth->ReceiveLinkSpeed  = 1000000000ULL;
    eth->Ipv4Metric = 10;
    eth->Luid = make_luid(IF_TYPE_ETHERNET_CSMACD, 1);

    if (Family == AF_UNSPEC_IP || Family == AF_INET_IP) {
        DWORD ip4 = info.Ip4NetOrder;
        if (ip4 != 0) {
            IP_ADAPTER_UNICAST_ADDRESS_LH_IP *ua = (IP_ADAPTER_UNICAST_ADDRESS_LH_IP *)arena_alloc(&cur, end, sizeof(*ua));
            SOCKADDR_IN_IP *sa = (SOCKADDR_IN_IP *)arena_alloc(&cur, end, sizeof(*sa));
            if (ua && sa) {
                sa->sin_family = AF_INET_IP;
                sa->sin_addr   = ip4;
                ua->Length     = sizeof(*ua);
                ua->Flags      = 3; /* DNS_ELIGIBLE | TRANSIENT */
                ua->Address.lpSockaddr      = sa;
                ua->Address.iSockaddrLength = sizeof(*sa);
                ua->PrefixOrigin = 3; /* IpPrefixOriginDhcp */
                ua->SuffixOrigin = 3;
                ua->DadState     = 4; /* IpDadStatePreferred */
                ua->ValidLifetime     = 86400;
                ua->PreferredLifetime = 86400;
                ua->LeaseLifetime     = 86400;
                ua->OnLinkPrefixLength = mask_to_prefix_len(info.NetmaskNetOrder);
                eth->FirstUnicastAddress = ua;
            }
        }

        if (info.GatewayNetOrder != 0) {
            IP_ADAPTER_GATEWAY_ADDRESS_LH_IP *gw = (IP_ADAPTER_GATEWAY_ADDRESS_LH_IP *)arena_alloc(&cur, end, sizeof(*gw));
            SOCKADDR_IN_IP *sa = (SOCKADDR_IN_IP *)arena_alloc(&cur, end, sizeof(*sa));
            if (gw && sa) {
                sa->sin_family = AF_INET_IP;
                sa->sin_addr   = info.GatewayNetOrder;
                gw->Length     = sizeof(*gw);
                gw->Address.lpSockaddr      = sa;
                gw->Address.iSockaddrLength = sizeof(*sa);
                eth->FirstGatewayAddress = gw;
            }
        }

        DWORD dnsCnt = info.DnsCount;
        DWORD fallbackDns = 0x0302000AUL; /* 10.0.2.3 */
        if (dnsCnt == 0 && info.DhcpBound) dnsCnt = 1;
        IP_ADAPTER_DNS_SERVER_ADDRESS_XP_IP *dnsTail = NULL;
        for (DWORD i = 0; i < dnsCnt && i < 4; i++) {
            IP_ADAPTER_DNS_SERVER_ADDRESS_XP_IP *ds = (IP_ADAPTER_DNS_SERVER_ADDRESS_XP_IP *)arena_alloc(&cur, end, sizeof(*ds));
            SOCKADDR_IN_IP *sa = (SOCKADDR_IN_IP *)arena_alloc(&cur, end, sizeof(*sa));
            if (!ds || !sa) break;
            sa->sin_family = AF_INET_IP;
            sa->sin_addr   = (info.DnsCount > i) ? info.DnsNetOrder[i] : fallbackDns;
            ds->Length     = sizeof(*ds);
            ds->Address.lpSockaddr      = sa;
            ds->Address.iSockaddrLength = sizeof(*sa);
            if (!eth->FirstDnsServerAddress) eth->FirstDnsServerAddress = ds;
            else dnsTail->Next = ds;
            dnsTail = ds;
        }
    }

    /* Adapter 2: Loopback 127.0.0.1 */
    IP_ADAPTER_ADDRESSES_LH_IP *lo = (IP_ADAPTER_ADDRESSES_LH_IP *)arena_alloc(&cur, end, sizeof(*lo));
    if (lo) {
        lo->Length  = sizeof(*lo);
        lo->IfIndex = 2;
        lo->AdapterName = (PCHAR)arena_alloc(&cur, end, 40);
        copy_cstr(lo->AdapterName, "{22222222-2222-2222-2222-222222222222}");
        lo->DnsSuffix = (PWCHAR)arena_alloc(&cur, end, 4);
        lo->DnsSuffix[0] = 0;
        lo->Description = (PWCHAR)arena_alloc(&cur, end, 64);
        copy_wstr(lo->Description, L"Software Loopback Interface 1");
        lo->FriendlyName = (PWCHAR)arena_alloc(&cur, end, 32);
        copy_wstr(lo->FriendlyName, L"Loopback");
        lo->Mtu = 65536;
        lo->IfType = IF_TYPE_SOFTWARE_LOOPBACK;
        lo->OperStatus = IfOperStatusUp;
        lo->Ipv4Metric = 75;
        lo->Luid = make_luid(IF_TYPE_SOFTWARE_LOOPBACK, 2);

        if (Family == AF_UNSPEC_IP || Family == AF_INET_IP) {
            IP_ADAPTER_UNICAST_ADDRESS_LH_IP *ua = (IP_ADAPTER_UNICAST_ADDRESS_LH_IP *)arena_alloc(&cur, end, sizeof(*ua));
            SOCKADDR_IN_IP *sa = (SOCKADDR_IN_IP *)arena_alloc(&cur, end, sizeof(*sa));
            if (ua && sa) {
                sa->sin_family = AF_INET_IP;
                sa->sin_addr   = 0x0100007FUL; /* 127.0.0.1 */
                ua->Length     = sizeof(*ua);
                ua->Address.lpSockaddr      = sa;
                ua->Address.iSockaddrLength = sizeof(*sa);
                ua->DadState   = 4;
                ua->OnLinkPrefixLength = 8;
                lo->FirstUnicastAddress = ua;
            }
        }
        eth->Next = lo;
    }

    *SizePointer = (ULONG)(cur - (BYTE *)AdapterAddresses);
    return ERROR_SUCCESS;
}

DWORD WINAPI GetAdaptersInfo(PVOID AdapterInfo, PULONG SizePointer) {
    if (!SizePointer) return ERROR_INVALID_PARAMETER;
    if (!AdapterInfo || *SizePointer < sizeof(IP_ADAPTER_INFO_IP)) {
        *SizePointer = sizeof(IP_ADAPTER_INFO_IP);
        return ERROR_BUFFER_OVERFLOW;
    }
    ANET_INFO_OUT info;
    query_kernel_net_info(&info);

    IP_ADAPTER_INFO_IP *ai = (IP_ADAPTER_INFO_IP *)AdapterInfo;
    ZeroMemory(ai, sizeof(*ai));
    copy_cstr(ai->AdapterName, "{11111111-1111-1111-1111-111111111111}");
    copy_cstr(ai->Description, "VirtIO Ethernet Adapter");
    ai->AddressLength = 6;
    for (int i = 0; i < 6; i++) ai->Address[i] = info.Mac[i];
    ai->Index = 1;
    ai->Type  = IF_TYPE_ETHERNET_CSMACD;
    ai->DhcpEnabled = 1;
    ip4_to_str(info.Ip4NetOrder, ai->IpAddressList.IpAddress);
    ip4_to_str(info.NetmaskNetOrder, ai->IpAddressList.IpMask);
    ip4_to_str(info.GatewayNetOrder, ai->GatewayList.IpAddress);
    copy_cstr(ai->GatewayList.IpMask, "255.255.255.255");
    ip4_to_str(info.GatewayNetOrder, ai->DhcpServer.IpAddress);
    *SizePointer = sizeof(IP_ADAPTER_INFO_IP);
    return ERROR_SUCCESS;
}

DWORD WINAPI GetNetworkParams(PVOID pFixedInfo, PULONG pOutBufLen) {
    if (!pOutBufLen) return ERROR_INVALID_PARAMETER;
    if (!pFixedInfo || *pOutBufLen < sizeof(FIXED_INFO_IP)) {
        *pOutBufLen = sizeof(FIXED_INFO_IP);
        return ERROR_BUFFER_OVERFLOW;
    }
    ANET_INFO_OUT info;
    query_kernel_net_info(&info);

    FIXED_INFO_IP *fi = (FIXED_INFO_IP *)pFixedInfo;
    ZeroMemory(fi, sizeof(*fi));
    copy_cstr(fi->HostName, "nt35-arm64");
    DWORD dns = (info.DnsCount > 0) ? info.DnsNetOrder[0] : 0x0302000AUL;
    ip4_to_str(dns, fi->DnsServerList.IpAddress);
    fi->CurrentDnsServer = &fi->DnsServerList;
    fi->NodeType = 1; /* BROADCAST_NODETYPE */
    *pOutBufLen = sizeof(FIXED_INFO_IP);
    return ERROR_SUCCESS;
}

DWORD WINAPI GetBestInterface(DWORD dwDestAddr, PDWORD pdwBestIfIndex) {
    if (!pdwBestIfIndex) return ERROR_INVALID_PARAMETER;
    *pdwBestIfIndex = ((dwDestAddr & 0xFF) == 127) ? 2 : 1;
    return NO_ERROR;
}

DWORD WINAPI GetBestInterfaceEx(PVOID pDestAddr, PDWORD pdwBestIfIndex) {
    if (!pDestAddr || !pdwBestIfIndex) return ERROR_INVALID_PARAMETER;
    SOCKADDR_IN_IP *sa = (SOCKADDR_IN_IP *)pDestAddr;
    if (sa->sin_family == AF_INET_IP && (sa->sin_addr & 0xFF) == 127) {
        *pdwBestIfIndex = 2;
    } else {
        *pdwBestIfIndex = 1;
    }
    return NO_ERROR;
}

DWORD WINAPI GetIpForwardTable(PVOID pIpForwardTable, PULONG pdwSize, BOOL bOrder) {
    (void)bOrder;
    if (!pdwSize) return ERROR_INVALID_PARAMETER;
    DWORD need = sizeof(MIB_IPFORWARDTABLE_IP);
    if (!pIpForwardTable || *pdwSize < need) {
        *pdwSize = need;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    ANET_INFO_OUT info;
    query_kernel_net_info(&info);

    MIB_IPFORWARDTABLE_IP *t = (MIB_IPFORWARDTABLE_IP *)pIpForwardTable;
    ZeroMemory(t, need);
    t->dwNumEntries = 1;
    t->table[0].dwForwardDest    = 0;
    t->table[0].dwForwardMask    = 0;
    t->table[0].dwForwardNextHop = info.GatewayNetOrder ? info.GatewayNetOrder : 0x0202000AUL;
    t->table[0].dwForwardIfIndex = 1;
    t->table[0].dwForwardType    = 4; /* INDIRECT */
    t->table[0].dwForwardProto   = 3; /* NETMGMT */
    t->table[0].dwForwardMetric1 = 10;
    *pdwSize = need;
    return NO_ERROR;
}

DWORD WINAPI GetIpForwardTable2(WORD Family, PVOID *Table) {
    (void)Family;
    if (!Table) return ERROR_INVALID_PARAMETER;
    DWORD *tbl = (DWORD *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 16);
    if (!tbl) return ERROR_NOT_ENOUGH_MEMORY;
    *Table = tbl; /* NumEntries = 0 */
    return NO_ERROR;
}

VOID WINAPI FreeMibTable(PVOID Memory) {
    if (Memory) HeapFree(GetProcessHeap(), 0, Memory);
}

DWORD WINAPI NotifyAddrChange(PHANDLE Handle, LPOVERLAPPED overlapped) {
    if (Handle) *Handle = (HANDLE)0x49504E31ULL;
    if (overlapped) {
        return ERROR_IO_PENDING;
    }
    return NO_ERROR;
}

BOOL WINAPI CancelIPChangeNotify(LPOVERLAPPED notifyOverlapped) {
    (void)notifyOverlapped;
    return TRUE;
}

DWORD WINAPI NotifyRouteChange(PHANDLE Handle, LPOVERLAPPED overlapped) {
    if (Handle) *Handle = (HANDLE)0x49504E32ULL;
    if (overlapped) return ERROR_IO_PENDING;
    return NO_ERROR;
}

DWORD WINAPI NotifyIpInterfaceChange(
    WORD Family, PVOID Callback, PVOID CallerContext, BOOL InitialNotification, PHANDLE NotificationHandle
    )
{
    (void)Family; (void)Callback; (void)CallerContext; (void)InitialNotification;
    if (NotificationHandle) *NotificationHandle = (HANDLE)0x49504E33ULL;
    return NO_ERROR;
}

DWORD WINAPI CancelMibChangeNotify2(HANDLE NotificationHandle) {
    (void)NotificationHandle;
    return NO_ERROR;
}

PCHAR WINAPI if_indextoname(DWORD InterfaceIndex, PCHAR InterfaceName) {
    if (!InterfaceName) return NULL;
    if (InterfaceIndex == 1) copy_cstr(InterfaceName, "ethernet_0");
    else if (InterfaceIndex == 2) copy_cstr(InterfaceName, "loopback_0");
    else return NULL;
    return InterfaceName;
}

DWORD WINAPI if_nametoindex(LPCSTR InterfaceName) {
    if (!InterfaceName) return 0;
    if (InterfaceName[0] == 'e' || InterfaceName[0] == 'E') return 1;
    if (InterfaceName[0] == 'l' || InterfaceName[0] == 'L') return 2;
    return 1;
}

DWORD WINAPI ConvertInterfaceLuidToNameW(const ULONGLONG *InterfaceLuid, PWSTR InterfaceName, SIZE_T Length) {
    if (!InterfaceLuid || !InterfaceName || Length < 12) return ERROR_INVALID_PARAMETER;
    DWORD ifType = (DWORD)((*InterfaceLuid) >> 48);
    if (ifType == IF_TYPE_SOFTWARE_LOOPBACK) copy_wstr(InterfaceName, L"loopback_0");
    else copy_wstr(InterfaceName, L"ethernet_0");
    return NO_ERROR;
}

DWORD WINAPI ConvertInterfaceLuidToNameA(const ULONGLONG *InterfaceLuid, PSTR InterfaceName, SIZE_T Length) {
    if (!InterfaceLuid || !InterfaceName || Length < 12) return ERROR_INVALID_PARAMETER;
    DWORD ifType = (DWORD)((*InterfaceLuid) >> 48);
    if (ifType == IF_TYPE_SOFTWARE_LOOPBACK) copy_cstr(InterfaceName, "loopback_0");
    else copy_cstr(InterfaceName, "ethernet_0");
    return NO_ERROR;
}

DWORD WINAPI ConvertInterfaceIndexToLuid(DWORD InterfaceIndex, ULONGLONG *InterfaceLuid) {
    if (!InterfaceLuid) return ERROR_INVALID_PARAMETER;
    if (InterfaceIndex == 2) *InterfaceLuid = make_luid(IF_TYPE_SOFTWARE_LOOPBACK, 2);
    else *InterfaceLuid = make_luid(IF_TYPE_ETHERNET_CSMACD, InterfaceIndex ? InterfaceIndex : 1);
    return NO_ERROR;
}

DWORD WINAPI ConvertInterfaceLuidToIndex(const ULONGLONG *InterfaceLuid, PDWORD InterfaceIndex) {
    if (!InterfaceLuid || !InterfaceIndex) return ERROR_INVALID_PARAMETER;
    DWORD idx = (DWORD)(((*InterfaceLuid) >> 24) & 0xFFFFFF);
    *InterfaceIndex = idx ? idx : 1;
    return NO_ERROR;
}

DWORD WINAPI GetNumberOfInterfaces(PDWORD pdwNumIf) {
    if (!pdwNumIf) return ERROR_INVALID_PARAMETER;
    *pdwNumIf = 2;
    return NO_ERROR;
}

DWORD WINAPI GetInterfaceInfo(PVOID pIfTable, PULONG dwOutBufLen) {
    if (!dwOutBufLen) return ERROR_INVALID_PARAMETER;
    if (!pIfTable || *dwOutBufLen < 4) { *dwOutBufLen = 4; return ERROR_INSUFFICIENT_BUFFER; }
    *(DWORD *)pIfTable = 0;
    return NO_ERROR;
}

DWORD WINAPI GetIfTable(PVOID pIfTable, PULONG pdwSize, BOOL bOrder) {
    (void)bOrder;
    if (!pdwSize) return ERROR_INVALID_PARAMETER;
    if (!pIfTable || *pdwSize < 4) { *pdwSize = 4; return ERROR_INSUFFICIENT_BUFFER; }
    *(DWORD *)pIfTable = 0;
    return NO_ERROR;
}

DWORD WINAPI GetIfEntry(PVOID pIfRow) {
    (void)pIfRow;
    return NO_ERROR;
}

DWORD WINAPI GetIpAddrTable(PVOID pIpAddrTable, PULONG pdwSize, BOOL bOrder) {
    (void)bOrder;
    if (!pdwSize) return ERROR_INVALID_PARAMETER;
    if (!pIpAddrTable || *pdwSize < 4) { *pdwSize = 4; return ERROR_INSUFFICIENT_BUFFER; }
    *(DWORD *)pIpAddrTable = 0;
    return NO_ERROR;
}

DWORD WINAPI GetIfTable2(PVOID *Table) {
    if (!Table) return ERROR_INVALID_PARAMETER;
    DWORD *tbl = (DWORD *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 16);
    if (!tbl) return ERROR_NOT_ENOUGH_MEMORY;
    *Table = tbl; /* NumEntries = 0 */
    return NO_ERROR;
}

DWORD WINAPI IpReleaseAddress(PVOID AdapterInfo) {
    (void)AdapterInfo;
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI IpRenewAddress(PVOID AdapterInfo) {
    (void)AdapterInfo;
    return ERROR_NOT_SUPPORTED;
}

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reason; (void)reserved;
    return TRUE;
}
