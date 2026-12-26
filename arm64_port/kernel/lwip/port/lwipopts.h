/*++
 * lwIP 2.2.1 Configuration for Windows NT 3.5 ARM64 Kernel (\Device\Arm64Net)
 * Single-owner NetWorkerThread model (NO_SYS=1): zero lock contention,
 * full TCP window scaling & generous buffers for modern HTTPS / HTTP/2.
 --*/

#ifndef _ARM64_LWIPOPTS_H_
#define _ARM64_LWIPOPTS_H_

/* Single-threaded raw API owned exclusively by Arm64NetWorkerThread */
#define NO_SYS                          1
#define LWIP_SOCKET                     0
#define LWIP_NETCONN                    0
#define SYS_LIGHTWEIGHT_PROT            0

/* Standard library / freestanding settings */
#define LWIP_NO_STDDEF_H                0
#define LWIP_NO_STDINT_H                1
#define LWIP_NO_INTTYPES_H              1
#define LWIP_NO_LIMITS_H                1
#define LWIP_NO_CTYPE_H                 1
#define LWIP_NO_UNISTD_H                1

/* Protocols */
#define LWIP_IPV4                       1
#define LWIP_IPV6                       0
#define LWIP_ARP                        1
#define LWIP_ETHERNET                   1
#define ETHARP_SUPPORT_STATIC_ENTRIES   1
#define LWIP_ICMP                       1
#define LWIP_IGMP                       0
#define LWIP_DHCP                       1
#define LWIP_DHCP_DOES_ACD_CHECK        0
#define LWIP_AUTOIP                     0
#define LWIP_DNS                        1
#define DNS_MAX_SERVERS                 4
#define DNS_TABLE_SIZE                  32
#define DNS_MAX_NAME_LENGTH             256
#define LWIP_UDP                        1
#define LWIP_TCP                        1
#define LWIP_RAW                        1

/* Loopback (127.0.0.1) support — required by Chromium & local tests */
#define LWIP_NETIF_LOOPBACK             1
#define LWIP_HAVE_LOOPIF                1
#define LWIP_LOOPBACK_MAX_PBUFS         64

/* TCP tuning for modern TLS 1.3 / HTTPS / HTTP/2 / CDNs */
#define TCP_MSS                         1460
#define LWIP_WND_SCALE                  1
#define TCP_RCV_SCALE                   4
#define TCP_WND                         (128 * 1024)
#define TCP_SND_BUF                     (48 * 1024)
#define TCP_SND_QUEUELEN                256
#define TCP_LISTEN_BACKLOG              1
#define TCP_QUEUE_OOSEQ                 1
#define LWIP_TCP_SACK_OUT               0
#define LWIP_TCP_KEEPALIVE              1
#define LWIP_TCP_TIMESTAMPS             0
#define SO_REUSE                        1
#define LWIP_SO_RCVBUF                  1
#define LWIP_SO_LINGER                  1
#define LWIP_RANDOMIZE_INITIAL_LOCAL_PORTS 1

/* Memory budgets (kernel NonPagedPool / static lwIP heap) */
#define MEM_ALIGNMENT                   8
#define MEM_SIZE                        (2 * 1024 * 1024)
#define MEMP_NUM_PBUF                   256
#define MEMP_NUM_UDP_PCB                64
#define MEMP_NUM_TCP_PCB                256
#define MEMP_NUM_TCP_PCB_LISTEN         32
#define MEMP_NUM_TCP_SEG                512
#define IP_REASS_MAX_PBUFS              64
#define MEMP_NUM_REASSDATA              16
#define MEMP_NUM_ARP_QUEUE              64
#define MEMP_NUM_SYS_TIMEOUT            32
#define PBUF_POOL_SIZE                  512
#define PBUF_POOL_BUFSIZE               1600

/* Checksums in software (no VirtIO checksum offload negotiated) */
#define CHECKSUM_GEN_IP                 1
#define CHECKSUM_GEN_UDP                1
#define CHECKSUM_GEN_TCP                1
#define CHECKSUM_GEN_ICMP               1
#define CHECKSUM_CHECK_IP               1
#define CHECKSUM_CHECK_UDP              1
#define CHECKSUM_CHECK_TCP              1
#define CHECKSUM_CHECK_ICMP             1

/* Netif hooks */
#define LWIP_NETIF_STATUS_CALLBACK      1
#define LWIP_NETIF_LINK_CALLBACK        1
#define LWIP_NETIF_HOSTNAME             1

/* Cryptographically strong random numbers from VirtIO-RNG ChaCha20-DRBG */
extern unsigned int Arm64NetLwipRand(void);
#define LWIP_RAND()                     Arm64NetLwipRand()

/* Disable stats/debug noise in release kernel */
#define LWIP_STATS                      0
#define LWIP_DEBUG                      0
#define LWIP_NOASSERT                   1

#endif /* _ARM64_LWIPOPTS_H_ */
