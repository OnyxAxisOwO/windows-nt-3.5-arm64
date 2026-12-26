/*++
ARM64 Memory Management hardware-dependent header for Windows NT 3.5 (Build 782).
--*/
#ifndef _MIARM64_
#define _MIARM64_

#define MM_SYSTEM_RANGE_START           (0x80000000)
#define MM_SYSTEM_SPACE_START           (0xC3000000)
#define MM_SYSTEM_CACHE_START           (0xC4000000)
#define MM_SYSTEM_CACHE_END             (0xE1000000)
#define MM_SYSTEM_CACHE_WORKING_SET     (0xC3000000)
#define MM_PAGED_POOL_START             ((PVOID)0xE1000000)
#define MM_LOWEST_NONPAGED_SYSTEM_START ((PVOID)0xEB000000)
#define MM_NONPAGED_POOL_END            ((PVOID)(0xFE000000 - (16 * PAGE_SIZE)))
#define NON_PAGED_SYSTEM_END            ((PVOID)0xFFFFFFF0)
#define MM_SYSTEM_SPACE_END             (0xFFFFFFFF)
#define HYPER_SPACE_END                 (0xC1FFFFFF)
#define PDE_BASE                        ((ULONG)0xC0300000)
#define PTE_BASE                        ((ULONG)0xC0000000)
#define PDE_TOP                         (0xC0300FFF)
#define MmProtopte_Base                 ((ULONG)0xE1000000)

#define MM_VIRTUAL_PAGE_SHIFT           (20)
#define MM_MAXIMUM_SYSTEM_CACHE_SIZE    (((ULONG)MM_SYSTEM_CACHE_END - (ULONG)MM_SYSTEM_CACHE_START) >> PAGE_SHIFT)
#define MM_MINIMUM_SYSTEM_PTES          4000
#define MM_MAXIMUM_SYSTEM_PTES          20000
#define MM_DEFAULT_SYSTEM_PTES          10000
#define MM_MAXIMUM_FLUSH_COUNT          7
#define MM_MAX_INITIAL_NONPAGED_POOL    ((ULONG)(128*1024*1024))
#define MM_MAX_ADDITIONAL_NONPAGED_POOL ((ULONG)((256*1024*1024)-16))
#define MM_MAX_PAGED_POOL               ((ULONG)(240*1024*1024))
#define MM_MAX_TOTAL_POOL               (((ULONG)MM_NONPAGED_POOL_END) - ((ULONG)MM_PAGED_POOL_START))
#define MAX_PAGE_FILES                  (8)
#define PTE_SHIFT                       (3)
#define PHYSICAL_ADDRESS_BITS           (48)
#define MM_VA_MAPPED_BY_PDE             (0x200000)
#define LOWEST_IO_ADDRESS               (0)

typedef struct _MMPTE_SOFTWARE {
    ULONGLONG Valid : 1;
    ULONGLONG PageFileLow : 4;
    ULONGLONG Protection : 5;
    ULONGLONG Prototype : 1;
    ULONGLONG Transition : 1;
    ULONGLONG Reserved : 20;
    ULONGLONG PageFileHigh : 32;
} MMPTE_SOFTWARE;

typedef struct _MMPTE_TRANSITION {
    ULONGLONG Valid : 1;
    ULONGLONG Write : 1;
    ULONGLONG Owner : 1;
    ULONGLONG WriteThrough : 1;
    ULONGLONG CacheDisable : 1;
    ULONGLONG Protection : 5;
    ULONGLONG Prototype : 1;
    ULONGLONG Transition : 1;
    ULONGLONG PageFrameNumber : 36;
    ULONGLONG Reserved : 16;
} MMPTE_TRANSITION;

typedef struct _MMPTE_PROTOTYPE {
    ULONGLONG Valid : 1;
    ULONGLONG ProtoAddressLow : 7;
    ULONGLONG ReadOnly : 1;
    ULONGLONG WhichPool : 1;
    ULONGLONG Prototype : 1;
    ULONGLONG ProtoAddressHigh : 21;
    ULONGLONG Reserved : 32;
} MMPTE_PROTOTYPE;

typedef struct _MMPTE_SUBSECTION {
    ULONGLONG Valid : 1;
    ULONGLONG SubsectionAddressLow : 4;
    ULONGLONG Protection : 5;
    ULONGLONG Prototype : 1;
    ULONGLONG SubsectionAddressHigh : 20;
    ULONGLONG WhichPool : 1;
    ULONGLONG Reserved : 32;
} MMPTE_SUBSECTION;

typedef struct _MMPTE_LIST {
    ULONGLONG Valid : 1;
    ULONGLONG OneEntry : 1;
    ULONGLONG filler10 : 10;
    ULONGLONG NextEntry : 20;
    ULONGLONG Reserved : 32;
} MMPTE_LIST;

typedef struct _MMPTE {
    union {
        ULONGLONG Long;
        HARDWARE_PTE Hard;
        MMPTE_PROTOTYPE Proto;
        MMPTE_SOFTWARE Soft;
        MMPTE_TRANSITION Trans;
        MMPTE_SUBSECTION Subsect;
        MMPTE_LIST List;
    } u;
} MMPTE, *PMMPTE;

#define MM_USER_PAGE_TABLE_PAGES        (512)
#define MM_MAXIMUM_NUMBER_OF_COLORS     (1)
#define MM_PROTO_PTE_ALIGNMENT          ((ULONG)MM_MAXIMUM_NUMBER_OF_COLORS * (ULONG)PAGE_SIZE)
#define MI_GET_PAGE_FRAME_FROM_PTE(PTE)       ((ULONG)((PTE)->u.Hard.PageFrameNumber))
#define MI_GET_PAGE_FRAME_FROM_TRANSITION_PTE(PTE) ((ULONG)((PTE)->u.Trans.PageFrameNumber))
#define MI_IS_PHYSICAL_ADDRESS(Va) \
    (((ULONG_PTR)(Va) >= KSEG0_BASE) && ((ULONG_PTR)(Va) < KSEG2_BASE))
#define MI_CONVERT_PHYSICAL_TO_PFN(Va)        (((ULONG_PTR)(Va) - KSEG0_BASE) >> PAGE_SHIFT)

#endif /* _MIARM64_ */
