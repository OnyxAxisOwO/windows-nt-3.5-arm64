/*++
 * lwIP Architecture / Compiler Glue for Freestanding ARM64 NT 3.5 Kernel
 --*/

#ifndef _LWIP_ARCH_CC_H_
#define _LWIP_ARCH_CC_H_

#define BYTE_ORDER LITTLE_ENDIAN

/* Fixed-width integer types for Clang --target=aarch64-windows-msvc (LLP64) */
typedef unsigned char      u8_t;
typedef signed char        s8_t;
typedef unsigned short     u16_t;
typedef signed short       s16_t;
typedef unsigned int       u32_t;
typedef signed int         s32_t;
typedef unsigned long long u64_t;
typedef signed long long   s64_t;
typedef unsigned long long mem_ptr_t;

typedef u8_t  uint8_t;
typedef s8_t  int8_t;
typedef u16_t uint16_t;
typedef s16_t int16_t;
typedef u32_t uint32_t;
typedef s32_t int32_t;
typedef u64_t uint64_t;
typedef s64_t int64_t;
typedef unsigned long long uintptr_t;
typedef signed long long   intptr_t;
typedef signed long long   ssize_t;

#ifndef INT_MAX
#define INT_MAX   0x7fffffff
#endif
#ifndef UINT_MAX
#define UINT_MAX  0xffffffffU
#endif
#ifndef SSIZE_MAX
#define SSIZE_MAX 0x7fffffffffffffffLL
#endif

/* printf format specifiers */
#define X8_F  "02x"
#define U16_F "u"
#define S16_F "d"
#define X16_F "x"
#define U32_F "u"
#define S32_F "d"
#define X32_F "x"
#define SZT_F "llu"

/* Struct packing */
#define PACK_STRUCT_FIELD(x) x
#define PACK_STRUCT_STRUCT   __attribute__((packed))
#define PACK_STRUCT_BEGIN
#define PACK_STRUCT_END

/* Kernel freestanding CRT helpers */
extern void Arm64LwipLog(const char *msg);
extern int  _snprintf(char *buf, size_t count, const char *fmt, ...);

#define LWIP_PLATFORM_DIAG(x)   do { } while (0)
#define LWIP_PLATFORM_ASSERT(x) do { Arm64LwipLog(x); } while (0)

#define LWIP_PROVIDE_ERRNO 1

#endif /* _LWIP_ARCH_CC_H_ */
