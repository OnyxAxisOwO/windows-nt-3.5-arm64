/* Compatibility prelude for compiling 1994 NT 3.5 C source with Clang ARM64 */
#ifndef _ARM64_COMPAT_H_
#define _ARM64_COMPAT_H_

#ifndef _SIZE_T_DEFINED
typedef unsigned long long size_t;
#define _SIZE_T_DEFINED
#endif

#ifndef _PTRDIFF_T_DEFINED
typedef long long ptrdiff_t;
#define _PTRDIFF_T_DEFINED
#endif

#ifndef _WCHAR_T_DEFINED
#if !defined(__cplusplus)
typedef unsigned short wchar_t;
#endif
#define _WCHAR_T_DEFINED
#endif

#ifndef _ARM64_PTR_TYPES_DEFINED
#define _ARM64_PTR_TYPES_DEFINED
typedef unsigned long long ULONG_PTR, *PULONG_PTR;
typedef long long LONG_PTR, *PLONG_PTR;
typedef long long INT_PTR, *PINT_PTR;
typedef unsigned long long UINT_PTR, *PUINT_PTR;
typedef ULONG_PTR DWORD_PTR, *PDWORD_PTR;
typedef ULONG_PTR SIZE_T, *PSIZE_T;
typedef LONG_PTR SSIZE_T, *PSSIZE_T;
#endif

#ifndef _VA_LIST_DEFINED
typedef __builtin_va_list va_list;
#define _VA_LIST_DEFINED
#endif

/* Suppress 1994 CRT stdarg.h / excpt.h conflicts cleanly */
#ifndef _INC_STDARG
#define _INC_STDARG
#define va_start(ap, param) __builtin_va_start(ap, param)
#define va_end(ap)          __builtin_va_end(ap)
#define va_arg(ap, type)    __builtin_va_arg(ap, type)
#endif

#ifndef _MSC_VER
#define _MSC_VER 900
#endif

#ifndef __unaligned
#define __unaligned
#endif

#endif /* _ARM64_COMPAT_H_ */
