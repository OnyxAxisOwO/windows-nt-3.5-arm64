/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 Native Memory Manager for Windows NT 3.5 (Build 782)

Module Name:

    mm_arm64.c

Abstract:

    Native ARM64 (AArch64) 3-level 4KB-granule Memory Manager implementing
    the Windows NT 3.5 MM kernel contract with 64-bit Chromium-grade extensions:
    - Physical frame allocator up to 4 GB RAM (1,048,576 4KB pages):
        * Low 512 MB (KSEG0 0x80000000..0x9FFFFFFF) for 32-bit-safe kernel pools,
          page tables, DMA buffers, and kernel stacks
        * High RAM (512 MB..4 GB) for user-mode pages, PE images, and sections,
          accessed from EL1 via fast temporary kmap slots at 0xC4000000
    - Split 39-bit TTBR0_EL1 address space (512 GB total):
        * Low User VA:  0x00010000..0x7FFDFFFF (legacy DLLs, PEB, 2-page TEBs)
        * SharedUser:   0x7FFE0000 (EL0 RO)
        * Kernel Space: 0x80000000..0xFFFFFFFF (EL1 only)
        * High User VA: 0x0000000100000000..0x0000007FFFFF0000 (508 GB user VA)
    - Per-process sorted VAD table with true MEM_RESERVE (zero RAM), MEM_COMMIT,
      demand-zero page faults, one-shot PAGE_GUARD + transparent stack growth,
      lossless PAGE_NOACCESS, MEM_DECOMMIT/MEM_RELEASE frame reclamation, and
      accurate NtQueryVirtualMemory(MemoryBasicInformation)
    - Streaming non-contiguous shared-RO + COW PE32+ SEC_IMAGE loader (no 3x
      contiguous copy, no 64 MB cap, relocated EXE TransferAddress fix)
    - 2-page (8 KB) TEB allocation (fixing sizeof(TEB)=7088 / TlsSlots overflow)

--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "mi.h"
#include "zwapi.h"

/* ============================================================================
 * Public MM Global Variables expected by NT 3.5 Executive / Kernel / IO / PS
 * ============================================================================ */

ULONG MmNumberOfPhysicalPages = 0;
ULONG MmLowestPhysicalPage = 0xFFFFFFFF;
ULONG MmHighestPhysicalPage = 0;
ULONG MmAvailablePages = 0;
LONG MmResidentAvailablePages = 0;
ULONG MmTotalCommittedPages = 0;
ULONG MmTotalCommitLimit = 0;
ULONG MmPeakCommitment = 0;
ULONG MmExtendedCommit = 0;
ULONG MmSharedCommit = 0;
ULONG MmDriverCommit = 0;
ULONG MmProcessCommit = 0;
ULONG MmPagedPoolCommit = 0;
ULONG MmZeroedPageCount = 0;
ULONG MmNumberOfPagingFiles = 0;
ULONG MmSizeOfPagedPoolInBytes = 16 * 1024 * 1024;
ULONG MmSizeOfNonPagedPoolInBytes = 16 * 1024 * 1024;
ULONG MmMaximumNonPagedPoolInBytes = 64 * 1024 * 1024;
ULONG MmMinimumNonPagedPoolSize = 4 * 1024 * 1024;
ULONG MmAllocatedNonPagedPool = 0;
ULONG MmAllocatedPagedPool = 0;
ULONG MmAllocatedCodePagedPool = 0;
ULONG MmPagedPoolPage = 0;
ULONG MmSubsectionBase = 0;
ULONG MmSectionCommitMutexHolder = 0;
ULONG MmSystemCodePage = 0;
ULONG MmSystemCachePage = 0;
ULONG MmPagedPoolAllocationFailures = 0;
ULONG MmNonPagedPoolAllocationFailures = 0;
ULONG MmPageFaultCount = 0;
ULONG MmCopyOnWriteCount = 0;
ULONG MmTransitionCount = 0;
ULONG MmCacheTransitionCount = 0;
ULONG MmDemandZeroCount = 0;
ULONG MmPageReadCount = 0;
ULONG MmPageReadIoCount = 0;
ULONG MmCacheReadCount = 0;
ULONG MmDirtyPagesWriteCount = 0;
ULONG MmDirtyWriteIoCount = 0;
ULONG MmMappedPagesWriteCount = 0;
ULONG MmMappedWriteIoCount = 0;
ULONG MmTotalSystemCodePages = 0;
ULONG MmTotalSystemDriverPages = 0;
ULONG MmSystemDriverPage = 0;
ULONG MmStandbyPageListCount = 0;
ULONG MmFreePageListCount = 0;
ULONG MmModifiedPageListCount = 0;
ULONG MmZeroedPageListCount = 0;
ULONG MmBadPageListCount = 0;
ULONG MmSystemCacheWsMinimum = 256;
ULONG MmSystemCacheWsMaximum = 1024;
ULONG MmCritsectTimeoutSeconds = 2592000;
LARGE_INTEGER MmCriticalSectionTimeout;
LARGE_INTEGER MmSevenMinutes;
LARGE_INTEGER MmFiveSecondsAbsolute;
LARGE_INTEGER MmOneSecond;
LARGE_INTEGER MmTwentySeconds;
LARGE_INTEGER MmShortTime;
LARGE_INTEGER MmHalfSecond;
LARGE_INTEGER Mm30Milliseconds;

PVOID MmNonPagedPoolStart = (PVOID)0x80000000;
PVOID MmNonPagedPoolEnd   = (PVOID)0x9FFFFFFF;
PVOID MmPagedPoolStart    = (PVOID)0xE1000000;
PVOID MmPagedPoolEnd      = (PVOID)0xEAFFFFFF;
PVOID MmHighestUserAddress = MM_HIGHEST_USER_ADDRESS;
PVOID MmSystemRangeStart  = (PVOID)MM_SYSTEM_RANGE_START;
ULONG MmUserProbeAddress  = MM_USER_PROBE_ADDRESS;
PVOID MmSystemCacheStart  = (PVOID)MM_SYSTEM_CACHE_START;
PVOID MmSystemCacheEnd    = (PVOID)MM_SYSTEM_CACHE_END;
PMMPFN MmPfnDatabase       = NULL;
PPHYSICAL_MEMORY_DESCRIPTOR MmPhysicalMemoryBlock = NULL;
POBJECT_TYPE MmSectionObjectType = NULL;
POBJECT_TYPE MmSectionObjectTypeBackup = NULL;
KEVENT MmAvailablePagesEvent;
KEVENT MmAvailablePagesEventHigh;
KEVENT MmZeroingPageEvent;
KEVENT MmWorkingSetManagerEvent;
MMPFNLIST MmModifiedPageListHead = { 0, ModifiedPageList, MM_EMPTY_LIST, MM_EMPTY_LIST };
ULONG MmReadClusterSize = 7;
ULONG MmThrottleTop = 450;
ULONG MmThrottleBottom = 80;
ULONG MmNumberOfColors = 1;
ULONG MmSizeOfSystemCacheInPages = 1024;
ULONG MmLockLimitInBytes = 8 * 1024 * 1024;
ULONG MmOverCommit = 0;
MMINFO_COUNTERS MmInfoCounters;
KMUTANT MmSystemLoadLock;
FAST_MUTEX MmSectionCommitMutex;
FAST_MUTEX MmSectionBasedMutex;
MMSUPPORT MmSystemCacheWs;
PMMWSL MmWorkingSetList = NULL;
PETHREAD MmModifiedPageWriterThread = NULL;
ULONG MmNumberOfSystemPtes = 4096;
ULONG MmTotalFreeSystemPtes[2] = { 4096, 4096 };
ULONG MmSystemLockPagesCount = 0;
ULONG MmLargeSystemCache = 0;
ULONG MmProductType = 0;
BOOLEAN MmDisablePagingExecutive = TRUE;

/* ============================================================================
 * Physical Frame Allocator (up to 4 GB = 1,048,576 4KB pages)
 *   - Low KSEG0 zone [0 .. 131071]: directly mapped at 0x80000000..0x9FFFFFFF
 *   - High RAM zone [131072 .. 1048575]: accessed from EL1 via kmap @ 0xC4000000
 * ============================================================================ */

#define MAX_PHYS_PAGES   MM_ARM64_MAX_PHYS_PAGES   /* 1,048,576 pages = 4 GB */
#define KSEG0_MAX_PAGES  MM_ARM64_KSEG0_MAX_PAGES  /* 131,072 pages = 512 MB */
#define MAX_PHYS_WORDS   (MAX_PHYS_PAGES / 32UL)
#define KSEG0_WORDS      (KSEG0_MAX_PAGES / 32UL)

static ULONGLONG gRamBase = 0x40000000ULL;
static ULONGLONG gKernelL1Phys = 0;
static ULONGLONG gSharedDataPhys = 0;
static ULONG gMaxPages = 0;
static ULONG gLowMaxPages = 0;
static ULONG gHintLowWord = 0;
static ULONG gHintHighWord = KSEG0_WORDS;
static ULONG gFreeBitmap[MAX_PHYS_WORDS];          /* 1 = FREE, 0 = USED (128 KB) */
static UCHAR gPoolTypeTag[KSEG0_MAX_PAGES];        /* 0=none, 1=NonPaged, 2=Paged (128 KB) */
static ULONG gAllocRunLen[KSEG0_MAX_PAGES];        /* Run length at start page (512 KB) */
static KSPIN_LOCK gPfnSpinLock = 0;
static KSPIN_LOCK gMmPtLock = 0;
static KSPIN_LOCK gKmapZeroLock = 0;
static KSPIN_LOCK gKmapIoLock = 0;
static ULONGLONG *gKmapL3 = NULL;
static volatile NTSTATUS gLastFaultStatus = STATUS_ACCESS_VIOLATION;

static __inline PVOID pfn_to_kseg0(ULONG pfn) {
    return (PVOID)(ULONG_PTR)(0x80000000ULL + ((ULONGLONG)pfn << PAGE_SHIFT));
}

static __inline ULONGLONG pfn_to_pa(ULONG pfn) {
    return gRamBase + ((ULONGLONG)pfn << PAGE_SHIFT);
}

static __inline ULONG pa_to_pfn(ULONGLONG pa) {
    return (ULONG)((pa - gRamBase) >> PAGE_SHIFT);
}

static __inline ULONG kseg0_to_pfn(PVOID va) {
    return (ULONG)(((ULONG_PTR)va - 0x80000000ULL) >> PAGE_SHIFT);
}

static __inline BOOLEAN bit_is_free(ULONG pfn) {
    return (BOOLEAN)((gFreeBitmap[pfn >> 5] & (1UL << (pfn & 31))) != 0);
}

static __inline VOID bit_set_free(ULONG pfn) {
    gFreeBitmap[pfn >> 5] |= (1UL << (pfn & 31));
}

static __inline VOID bit_set_used(ULONG pfn) {
    gFreeBitmap[pfn >> 5] &= ~(1UL << (pfn & 31));
}

/* ============================================================================
 * AArch64 3-Level 4KB Page Table Definitions (T0SZ=25, 39-bit VA = 512 GB)
 * ============================================================================ */

#define PT_VALID        (1ULL << 0)
#define PT_TABLE        (1ULL << 1)
#define PT_PAGE         (1ULL << 1)
#define PT_AF           (1ULL << 10)
#define PT_SH_INNER     (3ULL << 8)
#define PT_AP_EL1_RW    (0ULL << 6)
#define PT_AP_EL0_RW    (1ULL << 6)
#define PT_AP_EL1_RO    (2ULL << 6)
#define PT_AP_EL0_RO    (3ULL << 6)
#define PT_ATTR_NORMAL  (0ULL << 2)
#define PT_ATTR_DEVICE  (1ULL << 2)
#define PT_ATTR_NC      (2ULL << 2)
#define PT_PXN          (1ULL << 53)
#define PT_UXN          (1ULL << 54)
#define PT_SW_PRIVATE   (1ULL << 55) /* Free underlying physical page on unmap/exit */
#define PT_SW_BACKED    (1ULL << 56) /* PFN retained in PTE even when PT_VALID==0 (NOACCESS/GUARD) */
#define PT_PA_MASK      0x0000FFFFFFFFF000ULL

static __inline VOID pt_flush_va(ULONG_PTR va) {
    ULONG_PTR arg = (va >> PAGE_SHIFT) & 0x00000FFFFFFFFFFFULL;
    __asm__ volatile(
        "dsb ishst\n\t"
        "tlbi vaae1, %0\n\t"
        "dsb ish\n\t"
        "isb\n\t"
        :: "r"(arg) : "memory"
    );
}

/* ============================================================================
 * Fast Temporary High-RAM Kernel Mapping Window (0xC4000000..0xC4007FFF)
 *   Slot 0: zeroing freshly allocated high-RAM pages (under gKmapZeroLock)
 *   Slot 1, 2: kernel read/write/copy of high-RAM pages (under gKmapIoLock)
 * ============================================================================ */

static __inline PVOID kmap_map_slot_raw(ULONG slot, ULONG pfn) {
    if (pfn < KSEG0_MAX_PAGES) {
        return pfn_to_kseg0(pfn);
    }
    ULONG_PTR kva = MM_ARM64_KMAP_BASE + ((ULONG_PTR)slot << PAGE_SHIFT);
    gKmapL3[slot] = pfn_to_pa(pfn) | PT_VALID | PT_PAGE | PT_AF |
                    PT_ATTR_NORMAL | PT_SH_INNER | PT_AP_EL1_RW | PT_PXN | PT_UXN;
    pt_flush_va(kva);
    return (PVOID)kva;
}

static __inline VOID kmap_unmap_slot_raw(ULONG slot, ULONG pfn) {
    if (pfn < KSEG0_MAX_PAGES) {
        return;
    }
    ULONG_PTR kva = MM_ARM64_KMAP_BASE + ((ULONG_PTR)slot << PAGE_SHIFT);
    gKmapL3[slot] = 0;
    pt_flush_va(kva);
}

static VOID kmap_zero_page(ULONG pfn) {
    if (pfn < KSEG0_MAX_PAGES) {
        RtlZeroMemory(pfn_to_kseg0(pfn), PAGE_SIZE);
        return;
    }
    KIRQL OldIrql;
    KeAcquireSpinLock(&gKmapZeroLock, &OldIrql);
    PVOID p = kmap_map_slot_raw(0, pfn);
    RtlZeroMemory(p, PAGE_SIZE);
    kmap_unmap_slot_raw(0, pfn);
    KeReleaseSpinLock(&gKmapZeroLock, OldIrql);
}

static VOID kmap_read_pfn(ULONG pfn, ULONG offset, OUT PVOID dst, ULONG len) {
    if (len == 0) return;
    if (pfn < KSEG0_MAX_PAGES) {
        RtlMoveMemory(dst, (PUCHAR)pfn_to_kseg0(pfn) + offset, len);
        return;
    }
    KIRQL OldIrql;
    KeAcquireSpinLock(&gKmapIoLock, &OldIrql);
    PUCHAR p = (PUCHAR)kmap_map_slot_raw(1, pfn);
    RtlMoveMemory(dst, p + offset, len);
    kmap_unmap_slot_raw(1, pfn);
    KeReleaseSpinLock(&gKmapIoLock, OldIrql);
}

static VOID kmap_write_pfn(ULONG pfn, ULONG offset, IN const VOID *src, ULONG len, BOOLEAN flush_icache) {
    if (len == 0) return;
    if (pfn < KSEG0_MAX_PAGES) {
        PUCHAR dst = (PUCHAR)pfn_to_kseg0(pfn) + offset;
        RtlMoveMemory(dst, src, len);
        if (flush_icache) HalSweepIcacheRange(dst, len);
        return;
    }
    KIRQL OldIrql;
    KeAcquireSpinLock(&gKmapIoLock, &OldIrql);
    PUCHAR p = (PUCHAR)kmap_map_slot_raw(1, pfn);
    RtlMoveMemory(p + offset, src, len);
    if (flush_icache) HalSweepIcacheRange(p + offset, len);
    kmap_unmap_slot_raw(1, pfn);
    KeReleaseSpinLock(&gKmapIoLock, OldIrql);
}

static VOID kmap_copy_page(ULONG dst_pfn, ULONG src_pfn, BOOLEAN flush_icache) {
    if (dst_pfn < KSEG0_MAX_PAGES && src_pfn < KSEG0_MAX_PAGES) {
        PVOID d = pfn_to_kseg0(dst_pfn);
        RtlMoveMemory(d, pfn_to_kseg0(src_pfn), PAGE_SIZE);
        if (flush_icache) HalSweepIcacheRange(d, PAGE_SIZE);
        return;
    }
    KIRQL OldIrql;
    KeAcquireSpinLock(&gKmapIoLock, &OldIrql);
    PVOID d = kmap_map_slot_raw(1, dst_pfn);
    PVOID s = kmap_map_slot_raw(2, src_pfn);
    RtlMoveMemory(d, s, PAGE_SIZE);
    if (flush_icache) HalSweepIcacheRange(d, PAGE_SIZE);
    kmap_unmap_slot_raw(2, src_pfn);
    kmap_unmap_slot_raw(1, dst_pfn);
    KeReleaseSpinLock(&gKmapIoLock, OldIrql);
}

static VOID kmap_copy_slice(ULONG dst_pfn, ULONG dst_off, ULONG src_pfn, ULONG src_off, ULONG len) {
    if (len == 0) return;
    if (dst_pfn < KSEG0_MAX_PAGES && src_pfn < KSEG0_MAX_PAGES) {
        RtlMoveMemory((PUCHAR)pfn_to_kseg0(dst_pfn) + dst_off,
                      (PUCHAR)pfn_to_kseg0(src_pfn) + src_off, len);
        return;
    }
    KIRQL OldIrql;
    KeAcquireSpinLock(&gKmapIoLock, &OldIrql);
    PUCHAR d = (PUCHAR)kmap_map_slot_raw(1, dst_pfn);
    PUCHAR s = (PUCHAR)kmap_map_slot_raw(2, src_pfn);
    RtlMoveMemory(d + dst_off, s + src_off, len);
    kmap_unmap_slot_raw(2, src_pfn);
    kmap_unmap_slot_raw(1, dst_pfn);
    KeReleaseSpinLock(&gKmapIoLock, OldIrql);
}

/* ============================================================================
 * Physical Page Allocator (Low KSEG0 contiguous + High-RAM single-page)
 * ============================================================================ */

static ULONG alloc_single_from_word_range(ULONG start_word, ULONG end_word, PULONG hint_word, ULONG min_pfn, ULONG max_pfn) {
    if (start_word >= end_word) return 0xFFFFFFFF;
    ULONG h = *hint_word;
    if (h < start_word || h >= end_word) h = start_word;

    for (ULONG pass = 0; pass < 2; pass++) {
        ULONG lo = (pass == 0) ? h : start_word;
        ULONG hi = (pass == 0) ? end_word : h;
        for (ULONG w = lo; w < hi; w++) {
            ULONG bits = gFreeBitmap[w];
            if (bits == 0) continue;
            if ((w << 5) < min_pfn) {
                ULONG skip = min_pfn - (w << 5);
                if (skip >= 32) continue;
                bits &= ~((1UL << skip) - 1UL);
                if (bits == 0) continue;
            }
            ULONG b = (ULONG)__builtin_ctz(bits);
            ULONG pfn = (w << 5) | b;
            if (pfn >= max_pfn) continue;
            bit_set_used(pfn);
            *hint_word = w;
            return pfn;
        }
    }
    return 0xFFFFFFFF;
}

/* Allocate physically contiguous pages strictly inside LOW 512 MB KSEG0 (for kernel pools, PTs, DMA, stacks) */
static ULONG alloc_kseg_pages(ULONG count, UCHAR pool_tag) {
    KIRQL OldIrql;
    if (count == 0 || count > gLowMaxPages) return 0xFFFFFFFF;
    KeAcquireSpinLock(&gPfnSpinLock, &OldIrql);

    if (count == 1) {
        ULONG max_w = (gLowMaxPages + 31UL) >> 5;
        ULONG pfn = alloc_single_from_word_range(0, max_w, &gHintLowWord, 16, gLowMaxPages);
        if (pfn == 0xFFFFFFFF) {
            KeReleaseSpinLock(&gPfnSpinLock, OldIrql);
            return 0xFFFFFFFF;
        }
        gPoolTypeTag[pfn] = pool_tag;
        gAllocRunLen[pfn] = 1;
        if (MmAvailablePages >= 1) MmAvailablePages -= 1;
        MmTotalCommittedPages += 1;
        KeReleaseSpinLock(&gPfnSpinLock, OldIrql);
        RtlZeroMemory(pfn_to_kseg0(pfn), PAGE_SIZE);
        return pfn;
    }

    ULONG run = 0;
    ULONG start = 0;
    for (ULONG p = 16; p < gLowMaxPages; p++) {
        if (bit_is_free(p)) {
            if (run == 0) start = p;
            run++;
            if (run == count) {
                for (ULONG k = 0; k < count; k++) {
                    bit_set_used(start + k);
                    gPoolTypeTag[start + k] = pool_tag;
                }
                gAllocRunLen[start] = count;
                if (MmAvailablePages >= count) MmAvailablePages -= count;
                MmTotalCommittedPages += count;
                KeReleaseSpinLock(&gPfnSpinLock, OldIrql);
                RtlZeroMemory(pfn_to_kseg0(start), count * PAGE_SIZE);
                return start;
            }
        } else {
            run = 0;
        }
    }

    KeReleaseSpinLock(&gPfnSpinLock, OldIrql);
    return 0xFFFFFFFF;
}

/* Allocate 1 zeroed 4KB page for user memory / sections: prefers HIGH RAM (>512 MB), falls back to LOW KSEG0 */
static ULONG alloc_user_page(VOID) {
    KIRQL OldIrql;
    ULONG pfn = 0xFFFFFFFF;
    KeAcquireSpinLock(&gPfnSpinLock, &OldIrql);

    if (gMaxPages > KSEG0_MAX_PAGES) {
        ULONG hi_end_w = (gMaxPages + 31UL) >> 5;
        pfn = alloc_single_from_word_range(KSEG0_WORDS, hi_end_w, &gHintHighWord, KSEG0_MAX_PAGES, gMaxPages);
    }
    if (pfn == 0xFFFFFFFF) {
        ULONG lo_end_w = (gLowMaxPages + 31UL) >> 5;
        pfn = alloc_single_from_word_range(0, lo_end_w, &gHintLowWord, 16, gLowMaxPages);
        if (pfn != 0xFFFFFFFF) {
            gPoolTypeTag[pfn] = 0;
            gAllocRunLen[pfn] = 1;
        }
    }
    if (pfn != 0xFFFFFFFF) {
        if (MmAvailablePages >= 1) MmAvailablePages -= 1;
        MmTotalCommittedPages += 1;
    }
    KeReleaseSpinLock(&gPfnSpinLock, OldIrql);

    if (pfn != 0xFFFFFFFF) {
        kmap_zero_page(pfn);
    }
    return pfn;
}

static ULONG free_phys_pages(ULONG start_pfn) {
    KIRQL OldIrql;
    if (start_pfn >= gMaxPages) return 0;
    KeAcquireSpinLock(&gPfnSpinLock, &OldIrql);

    ULONG count = 1;
    if (start_pfn < KSEG0_MAX_PAGES) {
        count = gAllocRunLen[start_pfn];
        if (count == 0) count = 1;
        gAllocRunLen[start_pfn] = 0;
        for (ULONG k = 0; k < count && (start_pfn + k) < gLowMaxPages; k++) {
            bit_set_free(start_pfn + k);
            gPoolTypeTag[start_pfn + k] = 0;
        }
        ULONG w = start_pfn >> 5;
        if (w < gHintLowWord) gHintLowWord = w;
    } else {
        bit_set_free(start_pfn);
        ULONG w = start_pfn >> 5;
        if (w < gHintHighWord) gHintHighWord = w;
    }

    MmAvailablePages += count;
    if (MmTotalCommittedPages >= count) MmTotalCommittedPages -= count;
    KeReleaseSpinLock(&gPfnSpinLock, OldIrql);
    return count;
}

/* ============================================================================
 * AArch64 3-Level Page Table Manipulation (Page tables always in LOW KSEG0)
 * ============================================================================ */

static __inline ULONGLONG *pa_to_pt_va(ULONGLONG pa) {
    return (ULONGLONG *)pfn_to_kseg0(pa_to_pfn(pa));
}

static ULONGLONG protect_to_arm64_attrs(ULONG Protect, BOOLEAN UserAccessible) {
    ULONGLONG attrs = PT_SH_INNER;
    if (Protect & PAGE_NOCACHE) {
        attrs |= PT_ATTR_NC;
    } else {
        attrs |= PT_ATTR_NORMAL;
    }
    ULONG base = Protect & 0xFF;
    BOOLEAN ro = (base == PAGE_READONLY || base == PAGE_EXECUTE_READ ||
                  base == PAGE_EXECUTE || base == PAGE_WRITECOPY ||
                  base == PAGE_EXECUTE_WRITECOPY);
    BOOLEAN exec = (base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ ||
                    base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY);
    if (UserAccessible) {
        attrs |= ro ? PT_AP_EL0_RO : PT_AP_EL0_RW;
        attrs |= PT_PXN; /* Never execute user pages from EL1 */
        if (!exec) attrs |= PT_UXN;
    } else {
        attrs |= ro ? PT_AP_EL1_RO : PT_AP_EL1_RW;
        attrs |= PT_UXN;
        if (!exec) attrs |= PT_PXN;
    }
    return attrs;
}

static BOOLEAN protect_is_writable(ULONG Protect) {
    ULONG base = Protect & 0xFF;
    return (BOOLEAN)(base == PAGE_READWRITE || base == PAGE_EXECUTE_READWRITE ||
                     base == PAGE_WRITECOPY || base == PAGE_EXECUTE_WRITECOPY);
}

static BOOLEAN protect_is_executable(ULONG Protect) {
    ULONG base = Protect & 0xFF;
    return (BOOLEAN)(base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ ||
                     base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY);
}

static BOOLEAN protect_is_copy_on_write(ULONG Protect) {
    ULONG base = Protect & 0xFF;
    return (BOOLEAN)(base == PAGE_WRITECOPY || base == PAGE_EXECUTE_WRITECOPY);
}

static BOOLEAN protect_needs_inaccessible_pte(ULONG Protect) {
    ULONG base = Protect & 0xFF;
    return (BOOLEAN)(base == PAGE_NOACCESS || base == 0 || (Protect & PAGE_GUARD) != 0);
}

static ULONGLONG *pt_get_or_alloc(ULONGLONG *parent, ULONG idx) {
    ULONGLONG e = parent[idx];
    if ((e & (PT_VALID | PT_TABLE)) == (PT_VALID | PT_TABLE)) {
        return pa_to_pt_va(e & PT_PA_MASK);
    }
    ULONG pfn = alloc_kseg_pages(1, 1);
    if (pfn == 0xFFFFFFFF) return NULL;
    ULONGLONG child_pa = pfn_to_pa(pfn);
    ULONGLONG *child = (ULONGLONG *)pfn_to_kseg0(pfn);
    if ((e & PT_VALID) && !(e & PT_TABLE)) {
        /* Split 2MB block */
        ULONGLONG blk_pa = e & 0x0000FFFFFFE00000ULL;
        ULONGLONG flags = (e & ~PT_PA_MASK) | PT_PAGE;
        for (ULONG i = 0; i < 512; i++) {
            child[i] = (blk_pa + ((ULONGLONG)i << PAGE_SHIFT)) | flags;
        }
    }
    parent[idx] = child_pa | PT_VALID | PT_TABLE;
    return child;
}

static BOOLEAN pt_set_raw_pte(ULONGLONG l1_phys, ULONG_PTR va, ULONGLONG pte_val) {
    ULONGLONG *l1 = pa_to_pt_va(l1_phys);
    ULONG i1 = (ULONG)((va >> 30) & 0x1FF);
    ULONG i2 = (ULONG)((va >> 21) & 0x1FF);
    ULONG i3 = (ULONG)((va >> 12) & 0x1FF);
    ULONGLONG *l2 = pt_get_or_alloc(l1, i1);
    if (!l2) return FALSE;
    ULONGLONG *l3 = pt_get_or_alloc(l2, i2);
    if (!l3) return FALSE;
    l3[i3] = pte_val;
    return TRUE;
}

static BOOLEAN pt_map_4kb(ULONGLONG l1_phys, ULONG_PTR va, ULONGLONG pa, ULONGLONG attrs) {
    return pt_set_raw_pte(l1_phys, va, (pa & PT_PA_MASK) | PT_VALID | PT_PAGE | PT_AF | attrs);
}

static ULONGLONG pt_lookup_pte(ULONGLONG l1_phys, ULONG_PTR va) {
    ULONGLONG *l1 = pa_to_pt_va(l1_phys);
    ULONGLONG e1 = l1[(va >> 30) & 0x1FF];
    if ((e1 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) return 0;
    ULONGLONG *l2 = pa_to_pt_va(e1 & PT_PA_MASK);
    ULONGLONG e2 = l2[(va >> 21) & 0x1FF];
    if ((e2 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) return 0;
    ULONGLONG *l3 = pa_to_pt_va(e2 & PT_PA_MASK);
    return l3[(va >> 12) & 0x1FF];
}

static VOID pt_unmap_4kb(ULONGLONG l1_phys, ULONG_PTR va) {
    ULONGLONG *l1 = pa_to_pt_va(l1_phys);
    ULONGLONG e1 = l1[(va >> 30) & 0x1FF];
    if ((e1 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) return;
    ULONGLONG *l2 = pa_to_pt_va(e1 & PT_PA_MASK);
    ULONGLONG e2 = l2[(va >> 21) & 0x1FF];
    if ((e2 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) return;
    ULONGLONG *l3 = pa_to_pt_va(e2 & PT_PA_MASK);
    l3[(va >> 12) & 0x1FF] = 0;
}

static ULONGLONG get_process_l1_phys(PEPROCESS Process) {
    if (Process && Process->Pcb.DirectoryTableBase[0] != 0) {
        return (ULONGLONG)Process->Pcb.DirectoryTableBase[0];
    }
    return gKernelL1Phys;
}

/* Check whether [start, end) lies strictly in valid low OR high user VA space (never touching kernel 0x80000000..0xFFFFFFFF!) */
static BOOLEAN is_valid_user_va_range(ULONG_PTR start, ULONG_PTR end, BOOLEAN allow_shared_ro) {
    if (end < start) return FALSE;
    ULONG_PTR low_end = allow_shared_ro ? MM_ARM64_LOW_USER_READ_END : MM_ARM64_LOW_USER_END;
    if (start >= MM_ARM64_LOW_USER_START && end <= low_end) return TRUE;
    if (start >= MM_ARM64_HIGH_USER_START && end <= MM_ARM64_HIGH_USER_END) return TRUE;
    return FALSE;
}

/* ============================================================================
 * Section Object & Per-Process VAD Structures
 * ============================================================================ */

static FILE_OBJECT gDummySectionFileObj;

#define IMG_PG_READ    (1U << 0)
#define IMG_PG_WRITE   (1U << 1)
#define IMG_PG_EXEC    (1U << 2)
#define IMG_PG_SHARED  (1U << 3)

#define MAX_IMAGE_SECTION_PAGES  (262144UL) /* 1 GB max PE32+ image */
#define MAX_DATA_SECTION_PAGES   (131072UL) /* 512 MB max data/shared section */

typedef struct _ARM64_SECTION {
    SECTION NtSection;
    SEGMENT NtSegment;
    CONTROL_AREA NtControlArea;
    PFILE_OBJECT FileObj;
    ULONG SizeInBytes;
    ULONG NumPages;
    BOOLEAN IsImage;
    BOOLEAN IsBased;
    BOOLEAN WritableFile;
    ULONG FileDataBytes;
    ULONG_PTR PreferredBase;
    ULONG_PTR LastMappedBase;  /* Actual mapped/relocated base for SectionImageInformation */
    ULONG EntryPointRva;
    ULONG RelocRva;
    ULONG RelocSize;
    ULONG StackReserve;
    ULONG StackCommit;
    USHORT SubSystemType;
    USHORT ImageCharacteristics;
    USHORT Machine;
    ULONG FirstPfn;            /* Optional contiguous low-KSEG0 run for small data/NLS sections */
    PULONG PagePfns;           /* Non-contiguous per-page PFNs (0xFFFFFFFF = sparse demand-zero .bss) */
    PUCHAR PageFlags;          /* Per-page IMG_PG_* flags for SEC_IMAGE */
} ARM64_SECTION, *PARM64_SECTION;

#define VAD_TYPE_PRIVATE  1
#define VAD_TYPE_MAPPED   2
#define VAD_TYPE_IMAGE    3
#define VAD_TYPE_PHYS     4
#define VAD_TYPE_SPECIAL  5

typedef struct _ARM64_VAD {
    ULONG_PTR StartVa;         /* Inclusive, page-aligned */
    ULONG_PTR EndVa;           /* Exclusive, page-aligned */
    ULONG_PTR AllocBase;       /* Original AllocationBase */
    ULONG     AllocProtect;    /* Original AllocationProtect */
    ULONG     Protect;         /* Current Win32 protection (incl. PAGE_GUARD, PAGE_NOACCESS) */
    ULONG     State;           /* MEM_RESERVE or MEM_COMMIT */
    UCHAR     Type;            /* VAD_TYPE_* */
    UCHAR     Reserved[3];
    PARM64_SECTION Section;    /* Backing section for MAPPED/IMAGE views */
    ULONG     SectionPageOff;  /* Starting page index in Section */
} ARM64_VAD, *PARM64_VAD;

typedef struct _ARM64_MAPPED_VIEW {
    struct _ARM64_MAPPED_VIEW *Next;
    ULONG_PTR BaseVa;
    ULONG_PTR EndVa;
    PARM64_SECTION Section;
} ARM64_MAPPED_VIEW, *PARM64_MAPPED_VIEW;

typedef struct _ARM64_PROC_MM {
    struct _ARM64_PROC_MM *Next;
    ULONGLONG L1Phys;
    PARM64_VAD Vads;
    ULONG VadCount;
    ULONG VadCap;
    PARM64_MAPPED_VIEW Views;
} ARM64_PROC_MM, *PARM64_PROC_MM;

static PARM64_PROC_MM gProcMmHead = NULL;

extern BOOLEAN BootVolGetFileSizeForSection(IN PFILE_OBJECT FileObject, OUT PULONG OutSize);
extern NTSTATUS BootVolReadFileForSection(IN PFILE_OBJECT FileObject, IN ULONG Offset, OUT PVOID Buffer, IN ULONG Length, OUT PULONG BytesRead OPTIONAL);
extern NTSTATUS BootVolWriteFileFromSection(IN PFILE_OBJECT FileObject, IN ULONG Offset, IN const VOID *Buffer, IN ULONG Length);
extern VOID BootVolFlushAll(VOID);

static ULONG section_get_pfn(IN PARM64_SECTION Sec, IN ULONG PageIndex) {
    if (!Sec || PageIndex >= Sec->NumPages) return 0xFFFFFFFF;
    if (Sec->PagePfns) return Sec->PagePfns[PageIndex];
    if (Sec->FirstPfn != 0xFFFFFFFF) return Sec->FirstPfn + PageIndex;
    return 0xFFFFFFFF;
}

/* ============================================================================
 * Per-Process Sorted VAD Engine (all helpers called under gMmPtLock)
 * ============================================================================ */

static BOOLEAN vad_ensure_cap(PARM64_PROC_MM pmm, ULONG need) {
    if (need <= pmm->VadCap) return TRUE;
    ULONG newCap = pmm->VadCap ? (pmm->VadCap * 2UL) : 64UL;
    while (newCap < need) newCap *= 2UL;
    PARM64_VAD nbuf = (PARM64_VAD)ExAllocatePoolWithTag(NonPagedPool, newCap * sizeof(ARM64_VAD), 'daVM');
    if (!nbuf) return FALSE;
    if (pmm->Vads && pmm->VadCount > 0) {
        RtlMoveMemory(nbuf, pmm->Vads, pmm->VadCount * sizeof(ARM64_VAD));
    }
    if (pmm->Vads) ExFreePool(pmm->Vads);
    pmm->Vads = nbuf;
    pmm->VadCap = newCap;
    return TRUE;
}

static ULONG vad_lower_bound(PARM64_PROC_MM pmm, ULONG_PTR va) {
    ULONG lo = 0, hi = pmm->VadCount;
    while (lo < hi) {
        ULONG mid = lo + ((hi - lo) >> 1);
        if (pmm->Vads[mid].EndVa <= va) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

static LONG vad_find_index(PARM64_PROC_MM pmm, ULONG_PTR va) {
    if (!pmm || pmm->VadCount == 0) return -1;
    ULONG idx = vad_lower_bound(pmm, va);
    if (idx < pmm->VadCount && pmm->Vads[idx].StartVa <= va && va < pmm->Vads[idx].EndVa) {
        return (LONG)idx;
    }
    return -1;
}

static BOOLEAN vad_range_is_free(PARM64_PROC_MM pmm, ULONG_PTR start, ULONG_PTR end) {
    if (!pmm || start >= end) return FALSE;
    ULONG idx = vad_lower_bound(pmm, start);
    if (idx < pmm->VadCount && pmm->Vads[idx].StartVa < end) {
        return FALSE;
    }
    return TRUE;
}

static BOOLEAN vad_can_merge(const ARM64_VAD *a, const ARM64_VAD *b) {
    if (a->EndVa != b->StartVa) return FALSE;
    if (a->AllocBase != b->AllocBase || a->AllocProtect != b->AllocProtect) return FALSE;
    if (a->Protect != b->Protect || a->State != b->State || a->Type != b->Type) return FALSE;
    if (a->Section != b->Section) return FALSE;
    if (a->Section != NULL) {
        ULONG a_pages = (ULONG)((a->EndVa - a->StartVa) >> PAGE_SHIFT);
        if (a->SectionPageOff + a_pages != b->SectionPageOff) return FALSE;
    }
    return TRUE;
}

static VOID vad_coalesce_from(PARM64_PROC_MM pmm, ULONG idx) {
    if (!pmm || pmm->VadCount < 2) return;
    if (idx > 0 && idx < pmm->VadCount && vad_can_merge(&pmm->Vads[idx - 1], &pmm->Vads[idx])) {
        pmm->Vads[idx - 1].EndVa = pmm->Vads[idx].EndVa;
        if (idx + 1 < pmm->VadCount) {
            RtlMoveMemory(&pmm->Vads[idx], &pmm->Vads[idx + 1],
                          (pmm->VadCount - idx - 1) * sizeof(ARM64_VAD));
        }
        pmm->VadCount--;
        idx--;
    }
    while (idx + 1 < pmm->VadCount && vad_can_merge(&pmm->Vads[idx], &pmm->Vads[idx + 1])) {
        pmm->Vads[idx].EndVa = pmm->Vads[idx + 1].EndVa;
        if (idx + 2 < pmm->VadCount) {
            RtlMoveMemory(&pmm->Vads[idx + 1], &pmm->Vads[idx + 2],
                          (pmm->VadCount - idx - 2) * sizeof(ARM64_VAD));
        }
        pmm->VadCount--;
    }
}

static BOOLEAN vad_insert(PARM64_PROC_MM pmm, const ARM64_VAD *v) {
    if (!pmm || !v || v->StartVa >= v->EndVa) return FALSE;
    ULONG idx = vad_lower_bound(pmm, v->StartVa);
    if (idx < pmm->VadCount && pmm->Vads[idx].StartVa < v->EndVa) {
        return FALSE;
    }
    if (!vad_ensure_cap(pmm, pmm->VadCount + 1)) return FALSE;
    if (idx < pmm->VadCount) {
        RtlMoveMemory(&pmm->Vads[idx + 1], &pmm->Vads[idx],
                      (pmm->VadCount - idx) * sizeof(ARM64_VAD));
    }
    pmm->Vads[idx] = *v;
    pmm->VadCount++;
    vad_coalesce_from(pmm, idx);
    return TRUE;
}

static BOOLEAN vad_split_at(PARM64_PROC_MM pmm, ULONG_PTR split_va) {
    LONG idx = vad_find_index(pmm, split_va);
    if (idx < 0) return TRUE;
    ARM64_VAD *v = &pmm->Vads[idx];
    if (split_va <= v->StartVa || split_va >= v->EndVa) return TRUE;
    if (!vad_ensure_cap(pmm, pmm->VadCount + 1)) return FALSE;
    v = &pmm->Vads[idx]; /* Re-fetch after potential realloc */
    if ((ULONG)idx + 1 < pmm->VadCount) {
        RtlMoveMemory(&pmm->Vads[idx + 2], &pmm->Vads[idx + 1],
                      (pmm->VadCount - (ULONG)idx - 1) * sizeof(ARM64_VAD));
    }
    ARM64_VAD right = *v;
    ULONG left_pages = (ULONG)((split_va - v->StartVa) >> PAGE_SHIFT);
    v->EndVa = split_va;
    right.StartVa = split_va;
    if (right.Section != NULL) {
        right.SectionPageOff += left_pages;
    }
    pmm->Vads[idx + 1] = right;
    pmm->VadCount++;
    return TRUE;
}

static VOID vad_remove_range(PARM64_PROC_MM pmm, ULONG_PTR start, ULONG_PTR end) {
    if (!pmm || start >= end) return;
    vad_split_at(pmm, start);
    vad_split_at(pmm, end);
    ULONG first = vad_lower_bound(pmm, start);
    ULONG last = first;
    while (last < pmm->VadCount && pmm->Vads[last].StartVa < end) {
        last++;
    }
    if (last > first) {
        if (last < pmm->VadCount) {
            RtlMoveMemory(&pmm->Vads[first], &pmm->Vads[last],
                          (pmm->VadCount - last) * sizeof(ARM64_VAD));
        }
        pmm->VadCount -= (last - first);
    }
}

/* Fast O(N_vads) free-gap search supporting both bottom-up and top-down across 508 GB! */
static ULONG_PTR vad_find_free_va(
    PARM64_PROC_MM pmm,
    ULONG_PTR min_va,
    ULONG_PTR max_va,
    SIZE_T size_bytes,
    ULONG_PTR align_bytes,
    BOOLEAN top_down
    )
{
    if (!pmm || size_bytes == 0 || min_va >= max_va || (max_va - min_va) < size_bytes) {
        return 0;
    }
    if (align_bytes < PAGE_SIZE) align_bytes = PAGE_SIZE;

    if (!top_down) {
        ULONG_PTR cur = (min_va + align_bytes - 1ULL) & ~(align_bytes - 1ULL);
        ULONG idx = vad_lower_bound(pmm, cur);
        while (cur < max_va && (max_va - cur) >= size_bytes) {
            if (idx >= pmm->VadCount || pmm->Vads[idx].StartVa >= cur + size_bytes) {
                return cur;
            }
            if (pmm->Vads[idx].EndVa > cur) {
                cur = (pmm->Vads[idx].EndVa + align_bytes - 1ULL) & ~(align_bytes - 1ULL);
            }
            idx++;
        }
        return 0;
    } else {
        ULONG_PTR hi = max_va;
        LONG idx = (LONG)pmm->VadCount - 1;
        while (idx >= 0 && pmm->Vads[idx].StartVa >= hi) idx--;
        while (hi > min_va && (hi - min_va) >= size_bytes) {
            ULONG_PTR cand = (hi - size_bytes) & ~(align_bytes - 1ULL);
            if (cand < min_va) return 0;
            if (idx < 0 || pmm->Vads[idx].EndVa <= cand) {
                return cand;
            }
            hi = pmm->Vads[idx].StartVa;
            idx--;
        }
        return 0;
    }
}

static PARM64_PROC_MM proc_mm_get(ULONGLONG l1_phys, BOOLEAN create) {
    for (PARM64_PROC_MM p = gProcMmHead; p; p = p->Next) {
        if (p->L1Phys == l1_phys) return p;
    }
    if (!create) return NULL;
    PARM64_PROC_MM p = (PARM64_PROC_MM)ExAllocatePoolWithTag(NonPagedPool, sizeof(ARM64_PROC_MM), 'mMpP');
    if (!p) return NULL;
    RtlZeroMemory(p, sizeof(*p));
    p->L1Phys = l1_phys;
    p->Next = gProcMmHead;
    gProcMmHead = p;

    /* Record SharedUserData RO page at 0x7FFE0000 */
    ARM64_VAD sv;
    RtlZeroMemory(&sv, sizeof(sv));
    sv.StartVa      = 0x7FFE0000ULL;
    sv.EndVa        = 0x7FFE1000ULL;
    sv.AllocBase    = 0x7FFE0000ULL;
    sv.AllocProtect = PAGE_READONLY;
    sv.Protect      = PAGE_READONLY;
    sv.State        = MEM_COMMIT;
    sv.Type         = VAD_TYPE_SPECIAL;
    vad_insert(p, &sv);
    return p;
}

/* ============================================================================
 * Demand-Zero & COW Materialization Helper (called under gMmPtLock)
 * ============================================================================ */

static BOOLEAN mm_materialize_page_locked(
    ULONGLONG l1_phys,
    PARM64_PROC_MM pmm,
    ULONG_PTR page_va,
    BOOLEAN for_write,
    OUT PBOOLEAN OutWasGuard OPTIONAL
    )
{
    if (OutWasGuard) *OutWasGuard = FALSE;
    LONG idx = vad_find_index(pmm, page_va);
    if (idx < 0) return FALSE;
    ARM64_VAD *vad = &pmm->Vads[idx];
    if (vad->State != MEM_COMMIT) return FALSE;

    ULONG prot = vad->Protect;
    ULONG base_prot = prot & 0xFF;
    if (base_prot == PAGE_NOACCESS || base_prot == 0) return FALSE;
    if (prot & PAGE_GUARD) {
        if (OutWasGuard) *OutWasGuard = TRUE;
        return FALSE;
    }

    ULONGLONG pte = pt_lookup_pte(l1_phys, page_va);
    if (pte & PT_VALID) {
        if (!for_write) return TRUE;
        if (!(pte & PT_AP_EL1_RO)) return TRUE; /* Already writable */
        /* Write to RO PTE: handle Copy-On-Write if VAD allows WRITECOPY! */
        if (protect_is_copy_on_write(prot)) {
            ULONG old_pfn = pa_to_pfn(pte & PT_PA_MASK);
            ULONG new_pfn = alloc_user_page();
            if (new_pfn == 0xFFFFFFFF) return FALSE;
            BOOLEAN is_exec = protect_is_executable(prot);
            kmap_copy_page(new_pfn, old_pfn, is_exec);
            ULONG new_prot = is_exec ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
            ULONGLONG attrs = protect_to_arm64_attrs(new_prot, TRUE) | PT_SW_PRIVATE;
            if (!pt_map_4kb(l1_phys, page_va, pfn_to_pa(new_pfn), attrs)) {
                free_phys_pages(new_pfn);
                return FALSE;
            }
            if ((pte & PT_SW_PRIVATE) && old_pfn < gMaxPages && pfn_to_pa(old_pfn) != gSharedDataPhys) {
                free_phys_pages(old_pfn);
            }
            if (vad_split_at(pmm, page_va) && vad_split_at(pmm, page_va + PAGE_SIZE)) {
                LONG nidx = vad_find_index(pmm, page_va);
                if (nidx >= 0) {
                    pmm->Vads[nidx].Protect = new_prot;
                    vad_coalesce_from(pmm, (ULONG)nidx);
                }
            }
            pt_flush_va(page_va);
            MmCopyOnWriteCount++;
            return TRUE;
        }
        return FALSE;
    }

    /* PTE is not valid */
    if (for_write && !protect_is_writable(prot)) {
        return FALSE;
    }

    if (pte & PT_SW_BACKED) {
        /* Saved frame from prior NOACCESS/GUARD */
        ULONGLONG pa = pte & PT_PA_MASK;
        ULONGLONG sw = pte & PT_SW_PRIVATE;
        ULONGLONG attrs = protect_to_arm64_attrs(prot, TRUE) | sw;
        if (!pt_map_4kb(l1_phys, page_va, pa, attrs)) return FALSE;
        pt_flush_va(page_va);
        if (protect_is_executable(prot)) HalSweepIcache();
        return TRUE;
    }

    if (vad->Type == VAD_TYPE_MAPPED && vad->Section != NULL) {
        /* Re-materialize a previously MEM_DECOMMIT-ed SEC_BASED/mapped section page (e.g. CSRSS Desktop Heap) */
        ULONG pg = vad->SectionPageOff + (ULONG)((page_va - vad->StartVa) >> PAGE_SHIFT);
        ULONG pfn = section_get_pfn(vad->Section, pg);
        if (pfn == 0xFFFFFFFF) return FALSE;
        ULONGLONG attrs = protect_to_arm64_attrs(prot, TRUE);
        if (!pt_map_4kb(l1_phys, page_va, pfn_to_pa(pfn), attrs)) return FALSE;
        pt_flush_va(page_va);
        if (protect_is_executable(prot)) HalSweepIcache();
        return TRUE;
    }

    if (vad->Type == VAD_TYPE_PRIVATE || vad->Type == VAD_TYPE_IMAGE) {
        ULONG pfn = alloc_user_page();
        if (pfn == 0xFFFFFFFF) return FALSE;
        ULONG eff_prot = prot;
        if (for_write && protect_is_copy_on_write(prot)) {
            eff_prot = protect_is_executable(prot) ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
        }
        ULONGLONG attrs = protect_to_arm64_attrs(eff_prot, TRUE) | PT_SW_PRIVATE;
        if (!pt_map_4kb(l1_phys, page_va, pfn_to_pa(pfn), attrs)) {
            free_phys_pages(pfn);
            return FALSE;
        }
        if (eff_prot != prot && vad_split_at(pmm, page_va) && vad_split_at(pmm, page_va + PAGE_SIZE)) {
            LONG nidx = vad_find_index(pmm, page_va);
            if (nidx >= 0) {
                pmm->Vads[nidx].Protect = eff_prot;
                vad_coalesce_from(pmm, (ULONG)nidx);
            }
        }
        pt_flush_va(page_va);
        if (protect_is_executable(eff_prot)) HalSweepIcache();
        MmDemandZeroCount++;
        return TRUE;
    }

    return FALSE;
}

/* Validate that a user-mode virtual range [Address, Address+Length) is strictly in valid
 * low or high user VA space and accessible (materializing demand-zero/COW pages if committed). */
BOOLEAN MmArm64ValidateUserBuffer(IN PVOID Address, IN ULONG Length, IN BOOLEAN WriteAccess) {
    if (Length == 0) return TRUE;
    ULONG_PTR start = (ULONG_PTR)Address;
    ULONG_PTR end = start + (ULONG_PTR)Length;
    if (!is_valid_user_va_range(start, end, !WriteAccess)) {
        return FALSE;
    }
    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    ULONGLONG l1 = get_process_l1_phys(PsGetCurrentProcess());
    PARM64_PROC_MM pmm = proc_mm_get(l1, FALSE);
    ULONG_PTR page = start & ~(ULONG_PTR)(PAGE_SIZE - 1);
    ULONG_PTR last = (end - 1) & ~(ULONG_PTR)(PAGE_SIZE - 1);
    BOOLEAN ok = TRUE;
    for (ULONG_PTR p = page; p <= last; p += PAGE_SIZE) {
        ULONGLONG pte = pt_lookup_pte(l1, p);
        if ((pte & PT_VALID) && (pte & PT_AP_EL0_RW)) {
            if (!WriteAccess || !(pte & PT_AP_EL1_RO)) {
                continue;
            }
        }
        if (!pmm || !mm_materialize_page_locked(l1, pmm, p, WriteAccess, NULL)) {
            ok = FALSE;
            break;
        }
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    return ok;
}

/* ============================================================================
 * Real NT 3.5 EX/POOL.C Backing Routines (always in LOW KSEG0)
 * ============================================================================ */

PVOID MiAllocatePoolPages(IN POOL_TYPE PoolType, IN ULONG SizeInBytes) {
    ULONG pages = (SizeInBytes + PAGE_SIZE - 1) >> PAGE_SHIFT;
    if (pages == 0) pages = 1;
    UCHAR tag = ((PoolType & 1) == NonPagedPool) ? 1 : 2;
    ULONG pfn = alloc_kseg_pages(pages, tag);
    if (pfn == 0xFFFFFFFF) {
        if (tag == 1) MmNonPagedPoolAllocationFailures++;
        else MmPagedPoolAllocationFailures++;
        return NULL;
    }
    if (tag == 1) MmAllocatedNonPagedPool += pages;
    else MmAllocatedPagedPool += pages;
    return pfn_to_kseg0(pfn);
}

ULONG MiFreePoolPages(IN PVOID StartingAddress) {
    if (!StartingAddress) return 0;
    ULONG_PTR va = (ULONG_PTR)StartingAddress;
    if (va < 0x80000000ULL || va >= 0xA0000000ULL) return 0;
    ULONG pfn = kseg0_to_pfn(StartingAddress);
    UCHAR tag = gPoolTypeTag[pfn];
    ULONG count = free_phys_pages(pfn);
    if (tag == 1 && MmAllocatedNonPagedPool >= count) MmAllocatedNonPagedPool -= count;
    if (tag == 2 && MmAllocatedPagedPool >= count) MmAllocatedPagedPool -= count;
    return count;
}

POOL_TYPE MmDeterminePoolType(IN PVOID VirtualAddress) {
    ULONG_PTR va = (ULONG_PTR)VirtualAddress;
    if (va >= 0x80000000ULL && va < 0xA0000000ULL) {
        ULONG pfn = kseg0_to_pfn(VirtualAddress);
        if (pfn < gLowMaxPages && gPoolTypeTag[pfn] == 2) {
            return PagedPool;
        }
    }
    return NonPagedPool;
}

/* ============================================================================
 * Initialization (Phase 0 & Phase 1)
 * ============================================================================ */

VOID
MmInitializeMemoryLimits (
    IN PLOADER_PARAMETER_BLOCK LoaderBlock,
    IN PBOOLEAN IncludeType,
    IN OUT PPHYSICAL_MEMORY_DESCRIPTOR Memory
    )
{
    PLIST_ENTRY NextMd = LoaderBlock->MemoryDescriptorListHead.Flink;
    ULONG MaxRuns = Memory->NumberOfRuns;
    ULONG RunIdx = 0;
    ULONG TotalPages = 0;

    while (NextMd != &LoaderBlock->MemoryDescriptorListHead) {
        PMEMORY_ALLOCATION_DESCRIPTOR Md = CONTAINING_RECORD(NextMd, MEMORY_ALLOCATION_DESCRIPTOR, ListEntry);
        if (Md->MemoryType < LoaderMaximum && IncludeType[Md->MemoryType]) {
            TotalPages += Md->PageCount;
            if (RunIdx > 0 &&
                Memory->Run[RunIdx - 1].BasePage + Memory->Run[RunIdx - 1].PageCount == Md->BasePage) {
                Memory->Run[RunIdx - 1].PageCount += Md->PageCount;
            } else if (RunIdx < MaxRuns) {
                Memory->Run[RunIdx].BasePage = Md->BasePage;
                Memory->Run[RunIdx].PageCount = Md->PageCount;
                RunIdx++;
            }
        }
        NextMd = NextMd->Flink;
    }

    Memory->NumberOfRuns = RunIdx;
    Memory->NumberOfPages = TotalPages;
}

static VOID flush_writable_file_section(IN PARM64_SECTION Sec) {
    if (!Sec || !Sec->WritableFile || !Sec->FileObj || Sec->IsImage || Sec->FileDataBytes == 0) return;
    UCHAR pageBuf[PAGE_SIZE];
    ULONG rem = Sec->FileDataBytes;
    ULONG off = 0;
    for (ULONG p = 0; p < Sec->NumPages && rem > 0; p++) {
        ULONG pfn = section_get_pfn(Sec, p);
        if (pfn == 0xFFFFFFFF) break;
        ULONG chunk = (rem < PAGE_SIZE) ? rem : PAGE_SIZE;
        if (pfn < KSEG0_MAX_PAGES) {
            BootVolWriteFileFromSection(Sec->FileObj, off, pfn_to_kseg0(pfn), chunk);
        } else {
            kmap_read_pfn(pfn, 0, pageBuf, chunk);
            BootVolWriteFileFromSection(Sec->FileObj, off, pageBuf, chunk);
        }
        off += chunk;
        rem -= chunk;
    }
}

static VOID MmArm64DeleteSection(IN PVOID Object) {
    PARM64_SECTION Sec = (PARM64_SECTION)Object;
    if (Sec) {
        if (Sec->WritableFile && Sec->FileObj) {
            flush_writable_file_section(Sec);
        }
        if (Sec->FileObj) {
            ObDereferenceObject(Sec->FileObj);
            Sec->FileObj = NULL;
        }
        if (Sec->PagePfns) {
            for (ULONG i = 0; i < Sec->NumPages; i++) {
                if (Sec->PagePfns[i] != 0 && Sec->PagePfns[i] != 0xFFFFFFFF) {
                    free_phys_pages(Sec->PagePfns[i]);
                }
            }
            ExFreePool(Sec->PagePfns);
            Sec->PagePfns = NULL;
        }
        if (Sec->PageFlags) {
            ExFreePool(Sec->PageFlags);
            Sec->PageFlags = NULL;
        }
        if (Sec->FirstPfn != 0 && Sec->FirstPfn != 0xFFFFFFFF) {
            free_phys_pages(Sec->FirstPfn);
            Sec->FirstPfn = 0xFFFFFFFF;
        }
    }
}

BOOLEAN
MmInitSystem (
    IN ULONG Phase,
    IN PLOADER_PARAMETER_BLOCK LoaderBlock,
    IN PPHYSICAL_MEMORY_DESCRIPTOR PhysicalMemoryBlock
    )
{
    if (Phase == 0) {
        gRamBase = LoaderBlock->u.Arm64.PhysicalRamBase;
        gKernelL1Phys = ((ULONGLONG)LoaderBlock->u.Arm64.PageTableRootPhysHigh << 32) |
                        (ULONGLONG)LoaderBlock->u.Arm64.PageTableRootPhysLow;

        /* Remember SharedUserData physical address mapped at 0xFFDF0000 */
        ULONGLONG spte = pt_lookup_pte(gKernelL1Phys, 0xFFDF0000ULL);
        gSharedDataPhys = spte & PT_PA_MASK;

        KeInitializeSpinLock(&gPfnSpinLock);
        KeInitializeSpinLock(&gMmPtLock);
        KeInitializeSpinLock(&gKmapZeroLock);
        KeInitializeSpinLock(&gKmapIoLock);
        KeInitializeEvent(&MmAvailablePagesEvent, NotificationEvent, TRUE);
        KeInitializeEvent(&MmAvailablePagesEventHigh, NotificationEvent, TRUE);
        KeInitializeEvent(&MmZeroingPageEvent, NotificationEvent, FALSE);
        KeInitializeEvent(&MmWorkingSetManagerEvent, SynchronizationEvent, FALSE);
        KeInitializeMutant(&MmSystemLoadLock, FALSE);
        ExInitializeFastMutex(&MmSectionCommitMutex);
        ExInitializeFastMutex(&MmSectionBasedMutex);

        /* Initialize time constants */
        MmSevenMinutes.QuadPart = -(LONGLONG)7 * 60 * 10000000LL;
        MmFiveSecondsAbsolute.QuadPart = 5 * 10000000LL;
        MmOneSecond.QuadPart = -10000000LL;
        MmTwentySeconds.QuadPart = -200000000LL;
        MmShortTime.QuadPart = -100000LL;
        MmHalfSecond.QuadPart = -5000000LL;
        Mm30Milliseconds.QuadPart = -300000LL;
        MmCriticalSectionTimeout.QuadPart = -(LONGLONG)MmCritsectTimeoutSeconds * 10000000LL;

        /* Scan LoaderBlock->MemoryDescriptorListHead to build 4 GB physical page bitmap */
        RtlZeroMemory(gFreeBitmap, sizeof(gFreeBitmap));
        RtlZeroMemory(gPoolTypeTag, sizeof(gPoolTypeTag));
        RtlZeroMemory(gAllocRunLen, sizeof(gAllocRunLen));

        PLIST_ENTRY NextMd = LoaderBlock->MemoryDescriptorListHead.Flink;
        ULONG total_pages = 0;
        ULONG free_pages = 0;
        ULONG hi_page = 0;
        ULONG lo_page = 0xFFFFFFFF;

        while (NextMd != &LoaderBlock->MemoryDescriptorListHead) {
            PMEMORY_ALLOCATION_DESCRIPTOR Md = CONTAINING_RECORD(NextMd, MEMORY_ALLOCATION_DESCRIPTOR, ListEntry);
            ULONG bp = Md->BasePage;
            ULONG pc = Md->PageCount;
            if (bp < MAX_PHYS_PAGES) {
                if (bp + pc > MAX_PHYS_PAGES) pc = MAX_PHYS_PAGES - bp;
                if (bp < lo_page) lo_page = bp;
                if (bp + pc > hi_page) hi_page = bp + pc;
                total_pages += pc;
                if (Md->MemoryType == LoaderFree) {
                    for (ULONG p = bp; p < bp + pc; p++) {
                        if (!bit_is_free(p)) {
                            bit_set_free(p);
                            free_pages++;
                        }
                    }
                }
            }
            NextMd = NextMd->Flink;
        }

        /* Belt-and-suspenders: ensure GOP framebuffer pages in RAM are never handed out */
        if (LoaderBlock->u.Arm64.FramebufferPhysBase >= gRamBase &&
            LoaderBlock->u.Arm64.FramebufferSize > 0) {
            ULONGLONG fb_off = LoaderBlock->u.Arm64.FramebufferPhysBase - gRamBase;
            ULONG fb_pfn = (ULONG)(fb_off >> PAGE_SHIFT);
            ULONG fb_cnt = (LoaderBlock->u.Arm64.FramebufferSize + PAGE_SIZE - 1) >> PAGE_SHIFT;
            for (ULONG p = fb_pfn; p < fb_pfn + fb_cnt && p < MAX_PHYS_PAGES; p++) {
                if (bit_is_free(p)) {
                    bit_set_used(p);
                    if (free_pages > 0) free_pages--;
                }
            }
        }

        gMaxPages = hi_page;
        gLowMaxPages = (hi_page < KSEG0_MAX_PAGES) ? hi_page : KSEG0_MAX_PAGES;
        gHintLowWord = 0;
        gHintHighWord = KSEG0_WORDS;
        MmLowestPhysicalPage = lo_page;
        MmHighestPhysicalPage = hi_page > 0 ? hi_page - 1 : 0;
        MmNumberOfPhysicalPages = total_pages;
        MmAvailablePages = free_pages;
        MmResidentAvailablePages = (LONG)free_pages;
        MmTotalCommitLimit = free_pages;
        MmZeroedPageCount = free_pages;

        /* Pre-allocate L2/L3 page tables for the temporary high-RAM kmap window (0xC4000000)
         * inside shared kernel L1[3] so EVERY process automatically shares gKmapL3! */
        {
            ULONGLONG *l1 = pa_to_pt_va(gKernelL1Phys);
            ULONG i1 = (ULONG)((MM_ARM64_KMAP_BASE >> 30) & 0x1FF);
            ULONG i2 = (ULONG)((MM_ARM64_KMAP_BASE >> 21) & 0x1FF);
            ULONGLONG *l2 = pt_get_or_alloc(l1, i1);
            gKmapL3 = l2 ? pt_get_or_alloc(l2, i2) : NULL;
        }

        /* Clear temporary identity RAM mappings in 0x00000000..0x7FFDFFFF so user space starts clean! */
        {
            ULONGLONG *l1 = pa_to_pt_va(gKernelL1Phys);
            l1[0] = 0;
            l1[1] = 0;
            if (gSharedDataPhys) {
                pt_map_4kb(gKernelL1Phys, 0x7FFE0000ULL, gSharedDataPhys,
                           PT_ATTR_NORMAL | PT_SH_INNER | PT_AP_EL0_RO | PT_PXN | PT_UXN);
            }
            KeFlushCurrentTb();
        }

        /* Initialize real NT 3.5 Executive Pool Allocators (EX/POOL.C)! */
        InitializePool(NonPagedPool, 0);
        InitializePool(PagedPool, 0);

        /* Snapshot PhysicalMemoryBlock into NonPagedPool */
        if (PhysicalMemoryBlock) {
            ULONG sz = sizeof(PHYSICAL_MEMORY_DESCRIPTOR) +
                       PhysicalMemoryBlock->NumberOfRuns * sizeof(PHYSICAL_MEMORY_RUN);
            MmPhysicalMemoryBlock = ExAllocatePoolWithTag(NonPagedPool, sz, 'mMmM');
            if (MmPhysicalMemoryBlock) {
                RtlMoveMemory(MmPhysicalMemoryBlock, PhysicalMemoryBlock, sz);
            }
        }

        return TRUE;
    }

    if (Phase == 1) {
        /* Create real NT Section Object Type via Object Manager! */
        OBJECT_TYPE_INITIALIZER oti;
        UNICODE_STRING type_name;
        RtlZeroMemory(&oti, sizeof(oti));
        oti.Length = sizeof(oti);
        oti.PoolType = PagedPool;
        oti.DefaultPagedPoolCharge = sizeof(ARM64_SECTION);
        oti.ValidAccessMask = SECTION_ALL_ACCESS;
        oti.GenericMapping.GenericRead = STANDARD_RIGHTS_READ | SECTION_QUERY | SECTION_MAP_READ;
        oti.GenericMapping.GenericWrite = STANDARD_RIGHTS_WRITE | SECTION_MAP_WRITE;
        oti.GenericMapping.GenericExecute = STANDARD_RIGHTS_EXECUTE | SECTION_MAP_EXECUTE;
        oti.GenericMapping.GenericAll = SECTION_ALL_ACCESS;
        oti.DeleteProcedure = MmArm64DeleteSection;
        oti.UseDefaultObject = TRUE;
        oti.SecurityRequired = TRUE;
        RtlInitUnicodeString(&type_name, L"Section");

        NTSTATUS st = ObCreateObjectType(&type_name, &oti, NULL, &MmSectionObjectType);
        if (!NT_SUCCESS(st)) {
            DbgPrint("MM(ARM64): ObCreateObjectType(Section) failed 0x%08X\n", st);
            return FALSE;
        }
        DbgPrint("MM(ARM64): %lu MB RAM (%lu pages, %lu high-RAM pages), 508 GB high user VA ready\n",
                 (MmNumberOfPhysicalPages * 4UL) / 1024UL,
                 MmNumberOfPhysicalPages,
                 (gMaxPages > KSEG0_MAX_PAGES) ? (gMaxPages - KSEG0_MAX_PAGES) : 0UL);
        return TRUE;
    }

    return TRUE;
}

MM_SYSTEMSIZE MmQuerySystemSize(VOID) {
    if (MmNumberOfPhysicalPages >= 16384) return MmLargeSystem;
    if (MmNumberOfPhysicalPages >= 8192)  return MmMediumSystem;
    return MmSmallSystem;
}

BOOLEAN MmIsThisAnNtAsSystem(VOID) { return FALSE; }
VOID MmFreeLoaderBlock(IN PLOADER_PARAMETER_BLOCK LoaderBlock) { (VOID)LoaderBlock; }

VOID MmZeroPageThread(VOID) {
    KeSetPriorityThread(KeGetCurrentThread(), 0);
    while (TRUE) {
        LARGE_INTEGER interval;
        interval.QuadPart = -10000000LL; /* 1 second */
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
    }
}

/* ============================================================================
 * Kernel Stacks, Process Address Space, PEB, and 2-Page (8 KB) TEB
 * ============================================================================ */

PVOID MmCreateKernelStack(VOID) {
    ULONG pages = KERNEL_STACK_SIZE >> PAGE_SHIFT; /* 32KB = 8 pages in LOW KSEG0 */
    ULONG pfn = alloc_kseg_pages(pages, 1);
    if (pfn == 0xFFFFFFFF) return NULL;
    return (PVOID)((PUCHAR)pfn_to_kseg0(pfn) + KERNEL_STACK_SIZE);
}

VOID MmDeleteKernelStack(IN PVOID PointerKernelStack) {
    if (!PointerKernelStack) return;
    PVOID base = (PVOID)((PUCHAR)PointerKernelStack - KERNEL_STACK_SIZE);
    ULONG_PTR va = (ULONG_PTR)base;
    if (va >= 0x80000000ULL && va < 0xA0000000ULL) {
        free_phys_pages(kseg0_to_pfn(base));
    }
}

BOOLEAN MmCreateProcessAddressSpace(IN ULONG MinimumWorkingSetSize, IN PEPROCESS NewProcess, OUT PULONG DirectoryTableBase) {
    (VOID)MinimumWorkingSetSize;
    /* L1 page table MUST stay in LOW 512 MB KSEG0 so DirectoryTableBase[0] fits in 32-bit PA! */
    ULONG l1_pfn = alloc_kseg_pages(1, 1);
    if (l1_pfn == 0xFFFFFFFF) return FALSE;
    ULONGLONG l1_pa = pfn_to_pa(l1_pfn);
    ULONGLONG *new_l1 = (ULONGLONG *)pfn_to_kseg0(l1_pfn);
    ULONGLONG *kern_l1 = pa_to_pt_va(gKernelL1Phys);

    /* Share ONLY kernel L1[2] (KSEG0 0x80000000..0xBFFFFFFF) and L1[3] (0xC0000000..0xFFFFFFFF).
     * L1[0..1] (low 2 GB user VA) AND L1[4..511] (high 508 GB user VA) start zeroed & per-process! */
    new_l1[2] = kern_l1[2];
    new_l1[3] = kern_l1[3];

    /* Map SharedUserData at 0x7FFE0000 (EL0 RO) in the new process's user space */
    if (gSharedDataPhys) {
        pt_map_4kb(l1_pa, 0x7FFE0000ULL, gSharedDataPhys,
                   PT_ATTR_NORMAL | PT_SH_INNER | PT_AP_EL0_RO | PT_PXN | PT_UXN);
    }

    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    proc_mm_get(l1_pa, TRUE);
    KeReleaseSpinLock(&gMmPtLock, OldIrql);

    DirectoryTableBase[0] = (ULONG)l1_pa;
    DirectoryTableBase[1] = 0;
    NewProcess->Pcb.DirectoryTableBase[0] = (ULONG)l1_pa;
    NewProcess->Pcb.DirectoryTableBase[1] = 0;
    return TRUE;
}

NTSTATUS MmInitializeProcessAddressSpace(IN PEPROCESS ProcessToInitialize, IN PEPROCESS ProcessToClone OPTIONAL, IN PVOID SectionToMap OPTIONAL) {
    (VOID)ProcessToClone;
    if (SectionToMap != NULL) {
        PVOID ViewBase = NULL;
        ULONG ViewSize = 0;
        LARGE_INTEGER Offset;
        Offset.QuadPart = 0;
        NTSTATUS st = MmMapViewOfSection(SectionToMap, ProcessToInitialize, &ViewBase, 0, 0,
                                         &Offset, &ViewSize, ViewShare, 0, PAGE_EXECUTE_READWRITE);
        if (!NT_SUCCESS(st)) return st;
        ProcessToInitialize->SectionBaseAddress = ViewBase;
    }
    return STATUS_SUCCESS;
}

VOID MmDeleteProcessAddressSpace(IN PEPROCESS Process) {
    if (!Process) return;
    ULONGLONG l1_phys = (ULONGLONG)Process->Pcb.DirectoryTableBase[0];
    if (l1_phys == 0 || l1_phys == gKernelL1Phys) return;

    /* Never free the currently active TTBR0_EL1; switch back to kernel L1 first */
    ULONGLONG cur_ttbr0 = 0;
    __asm__ volatile("mrs %0, ttbr0_el1" : "=r"(cur_ttbr0));
    if (cur_ttbr0 == l1_phys) {
        __asm__ volatile(
            "dsb sy\n\tmsr ttbr0_el1, %0\n\tisb\n\ttlbi vmalle1\n\tdsb sy\n\tisb\n\t"
            :: "r"(gKernelL1Phys) : "memory"
        );
    }

    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    ULONGLONG *l1 = pa_to_pt_va(l1_phys);

    /* Walk ALL user L1 entries: L1[0..1] (low 2 GB) AND L1[4..511] (high 508 GB); skip shared kernel L1[2..3]! */
    for (ULONG i1 = 0; i1 < 512; i1++) {
        if (i1 == 2 || i1 == 3) continue;
        ULONGLONG e1 = l1[i1];
        if ((e1 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) continue;
        ULONGLONG l2_pa = e1 & PT_PA_MASK;
        ULONGLONG *l2 = pa_to_pt_va(l2_pa);
        for (ULONG i2 = 0; i2 < 512; i2++) {
            ULONGLONG e2 = l2[i2];
            if ((e2 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) continue;
            ULONGLONG l3_pa = e2 & PT_PA_MASK;
            ULONGLONG *l3 = pa_to_pt_va(l3_pa);
            for (ULONG i3 = 0; i3 < 512; i3++) {
                ULONGLONG e3 = l3[i3];
                if ((e3 & (PT_VALID | PT_SW_BACKED)) && (e3 & PT_SW_PRIVATE)) {
                    ULONGLONG pa = e3 & PT_PA_MASK;
                    if (pa >= gRamBase && pa != gSharedDataPhys) {
                        free_phys_pages(pa_to_pfn(pa));
                    }
                }
            }
            if (l3_pa >= gRamBase) free_phys_pages(pa_to_pfn(l3_pa));
        }
        if (l2_pa >= gRamBase) free_phys_pages(pa_to_pfn(l2_pa));
        l1[i1] = 0;
    }
    Process->Pcb.DirectoryTableBase[0] = 0;
    if (l1_phys >= gRamBase) free_phys_pages(pa_to_pfn(l1_phys));

    /* Detach ARM64_PROC_MM + mapped view section refs; dereference sections AFTER dropping gMmPtLock! */
    PARM64_PROC_MM dead_pmm = NULL;
    PARM64_PROC_MM *pp = &gProcMmHead;
    while (*pp) {
        if ((*pp)->L1Phys == l1_phys) {
            dead_pmm = *pp;
            *pp = dead_pmm->Next;
            break;
        }
        pp = &(*pp)->Next;
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    KeFlushCurrentTb();

    if (dead_pmm) {
        PARM64_MAPPED_VIEW mv = dead_pmm->Views;
        while (mv) {
            PARM64_MAPPED_VIEW nxt = mv->Next;
            PARM64_SECTION sec = mv->Section;
            ExFreePool(mv);
            if (sec) ObDereferenceObject(sec);
            mv = nxt;
        }
        if (dead_pmm->Vads) ExFreePool(dead_pmm->Vads);
        ExFreePool(dead_pmm);
    }
}

VOID MmCleanProcessAddressSpace(VOID) {}

PPEB MmCreatePeb(IN PEPROCESS TargetProcess, IN PINITIAL_PEB InitialPeb) {
    KIRQL OldIrql;
    ULONGLONG l1 = get_process_l1_phys(TargetProcess);
    PVOID nls_view = NULL;
    if (InitNlsSectionPointer != NULL) {
        LARGE_INTEGER nls_off;
        ULONG nls_sz = 0;
        nls_off.QuadPart = 0;
        MmMapViewOfSection(InitNlsSectionPointer, TargetProcess, &nls_view,
                           0, 0, &nls_off, &nls_sz, ViewShare, 0, PAGE_READONLY);
    }
    ULONG pfn = alloc_user_page();
    if (pfn == 0xFFFFFFFF) return NULL;
    ULONG_PTR peb_va = 0x7FFDF000ULL;

    PEB peb_tmp;
    RtlZeroMemory(&peb_tmp, sizeof(peb_tmp));
    peb_tmp.ImageBaseAddress = TargetProcess->SectionBaseAddress;
    peb_tmp.Mutant = (HANDLE)(LONG_PTR)-1;
    if (InitialPeb) {
        peb_tmp.InheritedAddressSpace = InitialPeb->InheritedAddressSpace;
        peb_tmp.Mutant = InitialPeb->Mutant;
    }
    if (nls_view != NULL) {
        peb_tmp.AnsiCodePageData     = (PVOID)((PUCHAR)nls_view + InitAnsiCodePageDataOffset);
        peb_tmp.OemCodePageData      = (PVOID)((PUCHAR)nls_view + InitOemCodePageDataOffset);
        peb_tmp.UnicodeCaseTableData = (PVOID)((PUCHAR)nls_view + InitUnicodeCaseTableDataOffset);
    }
    peb_tmp.CriticalSectionTimeout = MmCriticalSectionTimeout;
    peb_tmp.TlsExpansionCounter = KeNumberProcessors;
    kmap_write_pfn(pfn, 0, &peb_tmp, sizeof(peb_tmp), FALSE);

    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    PARM64_PROC_MM pmm = proc_mm_get(l1, TRUE);
    pt_map_4kb(l1, peb_va, pfn_to_pa(pfn), protect_to_arm64_attrs(PAGE_READWRITE, TRUE) | PT_SW_PRIVATE);
    if (pmm) {
        ARM64_VAD pv;
        RtlZeroMemory(&pv, sizeof(pv));
        pv.StartVa      = peb_va;
        pv.EndVa        = peb_va + PAGE_SIZE;
        pv.AllocBase    = peb_va;
        pv.AllocProtect = PAGE_READWRITE;
        pv.Protect      = PAGE_READWRITE;
        pv.State        = MEM_COMMIT;
        pv.Type         = VAD_TYPE_SPECIAL;
        vad_insert(pmm, &pv);
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);

    TargetProcess->Peb = (PPEB)peb_va;
    KeFlushCurrentTb();
    return (PPEB)peb_va;
}

/* Allocate 2 full pages (8 KB) per TEB starting at 0x7FFDD000 descending by 8 KB so
 * sizeof(TEB) = 7088 B (and TlsSlots at +0x1980) NEVER overflows into PEB (0x7FFDF000) or adjacent TEBs! */
PTEB MmCreateTeb(IN PEPROCESS TargetProcess, IN PINITIAL_TEB InitialTeb, IN PCLIENT_ID ClientId) {
    KIRQL OldIrql;
    ULONGLONG l1 = get_process_l1_phys(TargetProcess);
    ULONG pfn0 = alloc_user_page();
    if (pfn0 == 0xFFFFFFFF) return NULL;
    ULONG pfn1 = alloc_user_page();
    if (pfn1 == 0xFFFFFFFF) {
        free_phys_pages(pfn0);
        return NULL;
    }

    ULONG_PTR teb_va = MM_ARM64_TEB_TOP; /* 0x7FFDD000 .. 0x7FFDEFFF (strictly below PEB @ 0x7FFDF000) */
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    PARM64_PROC_MM pmm = proc_mm_get(l1, TRUE);
    while (teb_va >= MM_ARM64_TEB_BOTTOM &&
           ((pt_lookup_pte(l1, teb_va) & PT_VALID) ||
            (pt_lookup_pte(l1, teb_va + PAGE_SIZE) & PT_VALID))) {
        teb_va -= (MM_ARM64_TEB_PAGES * PAGE_SIZE);
    }
    if (teb_va < MM_ARM64_TEB_BOTTOM) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        free_phys_pages(pfn0);
        free_phys_pages(pfn1);
        return NULL;
    }

    ULONGLONG attrs = protect_to_arm64_attrs(PAGE_READWRITE, TRUE) | PT_SW_PRIVATE;
    pt_map_4kb(l1, teb_va,             pfn_to_pa(pfn0), attrs);
    pt_map_4kb(l1, teb_va + PAGE_SIZE, pfn_to_pa(pfn1), attrs);
    if (pmm) {
        ARM64_VAD tv;
        RtlZeroMemory(&tv, sizeof(tv));
        tv.StartVa      = teb_va;
        tv.EndVa        = teb_va + (MM_ARM64_TEB_PAGES * PAGE_SIZE);
        tv.AllocBase    = teb_va;
        tv.AllocProtect = PAGE_READWRITE;
        tv.Protect      = PAGE_READWRITE;
        tv.State        = MEM_COMMIT;
        tv.Type         = VAD_TYPE_SPECIAL;
        vad_insert(pmm, &tv);
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);

    /* Populate initial TEB header fields (all in page 0, offsets < 0x100) */
    {
        UCHAR hdr[256];
        RtlZeroMemory(hdr, sizeof(hdr));
        PTEB teb_h = (PTEB)hdr;
        teb_h->NtTib.Self = (PNT_TIB)teb_va;
        if (InitialTeb) {
            teb_h->NtTib.StackBase  = InitialTeb->StackBase;
            teb_h->NtTib.StackLimit = InitialTeb->StackLimit;
        }
        if (ClientId) {
            teb_h->ClientId = *ClientId;
        }
        teb_h->ProcessEnvironmentBlock = TargetProcess->Peb;
        kmap_write_pfn(pfn0, 0, hdr, sizeof(hdr), FALSE);
    }

    KeFlushCurrentTb();
    return (PTEB)teb_va;
}

VOID MmDeleteTeb(IN PEPROCESS TargetProcess, IN PVOID TebBase) {
    if (!TargetProcess || !TebBase) return;
    ULONG_PTR va = (ULONG_PTR)TebBase & ~(ULONG_PTR)(PAGE_SIZE - 1);
    if (va < MM_ARM64_TEB_BOTTOM || va > MM_ARM64_TEB_TOP) return;
    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    ULONGLONG l1 = get_process_l1_phys(TargetProcess);
    PARM64_PROC_MM pmm = proc_mm_get(l1, FALSE);
    for (ULONG p = 0; p < MM_ARM64_TEB_PAGES; p++) {
        ULONG_PTR pva = va + ((ULONG_PTR)p << PAGE_SHIFT);
        ULONGLONG pte = pt_lookup_pte(l1, pva);
        if (pte & (PT_VALID | PT_SW_BACKED)) {
            ULONGLONG pa = pte & PT_PA_MASK;
            pt_unmap_4kb(l1, pva);
            if ((pte & PT_SW_PRIVATE) && pa >= gRamBase && pa != gSharedDataPhys) {
                free_phys_pages(pa_to_pfn(pa));
            }
        }
    }
    if (pmm) {
        vad_remove_range(pmm, va, va + (MM_ARM64_TEB_PAGES * PAGE_SIZE));
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    KeFlushCurrentTb();
}

/* ============================================================================
 * Virtual Memory Syscalls (Real VAD + MEM_RESERVE + Demand-Zero + Guard + 508 GB VA)
 * ============================================================================ */

static NTSTATUS resolve_process_handle(
    IN HANDLE ProcessHandle,
    IN ACCESS_MASK DesiredAccess,
    OUT PEPROCESS *OutProcess,
    OUT BOOLEAN *NeedDeref
    )
{
    *NeedDeref = FALSE;
    if (ProcessHandle == NtCurrentProcess() || ProcessHandle == NULL) {
        *OutProcess = PsGetCurrentProcess();
        return STATUS_SUCCESS;
    }
    NTSTATUS st = ObReferenceObjectByHandle(ProcessHandle, DesiredAccess, PsProcessType,
                                            KeGetPreviousMode(), (PVOID *)OutProcess, NULL);
    if (NT_SUCCESS(st)) *NeedDeref = TRUE;
    return st;
}

static NTSTATUS
mm_allocate_virtual_memory_internal (
    IN HANDLE ProcessHandle,
    IN OUT PVOID *BaseAddress,
    IN ULONG ZeroBits,
    IN OUT PSIZE_T RegionSize64,
    IN ULONG AllocationType,
    IN ULONG Protect,
    IN ULONG_PTR Alignment
    )
{
    PEPROCESS Proc = NULL;
    BOOLEAN Deref = FALSE;
    NTSTATUS st = resolve_process_handle(ProcessHandle, PROCESS_VM_OPERATION, &Proc, &Deref);
    if (!NT_SUCCESS(st)) return st;

    SIZE_T req_size = *RegionSize64;
    if (req_size == 0 || req_size > 0x4000000000ULL /* 256 GB */) {
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_INVALID_PARAMETER_4;
    }

    if (Alignment != 0 && ((Alignment & (Alignment - 1ULL)) != 0 || Alignment > 0x400000000ULL)) {
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_INVALID_PARAMETER;
    }

    /* Default to MEM_COMMIT if caller passed neither flag */
    if ((AllocationType & (MEM_COMMIT | MEM_RESERVE)) == 0) {
        AllocationType |= MEM_COMMIT;
    }

    ULONG_PTR orig_va = (ULONG_PTR)(*BaseAddress);
    ULONG_PTR va = orig_va & ~(ULONG_PTR)(PAGE_SIZE - 1);
    SIZE_T byte_span = ((orig_va - va) + req_size + (PAGE_SIZE - 1ULL)) & ~(SIZE_T)(PAGE_SIZE - 1ULL);
    if (byte_span == 0) byte_span = PAGE_SIZE;

    ULONG_PTR align = Alignment;
    if (align == 0) {
        align = (byte_span >= 0x100000000ULL) ? 0x100000000ULL : 0x10000ULL;
    } else if (align < 0x10000ULL) {
        align = 0x10000ULL;
    }

    ULONGLONG l1 = get_process_l1_phys(Proc);
    BOOLEAN want_reserve = (BOOLEAN)((AllocationType & MEM_RESERVE) != 0);
    BOOLEAN want_commit  = (BOOLEAN)((AllocationType & MEM_COMMIT) != 0);
    BOOLEAN top_down     = (BOOLEAN)((AllocationType & MEM_TOP_DOWN) != 0);

    /* NT 3.5 RTLEXEC.C reserves low 1MB (BaseAddress=4, Size=0xFFF00, MEM_RESERVE)
     * for VDM/DOS compatibility without committing it; leave low pages unmapped so NULL faults! */
    if (orig_va != 0 && want_reserve && !want_commit &&
        va < 0x00100000ULL && (va + byte_span) >= va && (va + byte_span) <= 0x00200000ULL) {
        *BaseAddress  = (PVOID)va;
        *RegionSize64 = byte_span;
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_SUCCESS;
    }

    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    PARM64_PROC_MM pmm = proc_mm_get(l1, TRUE);
    if (!pmm) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_NO_MEMORY;
    }

    if (orig_va == 0) {
        /* Pick VA: small legacy allocations <= 16 MB prefer low < 2 GB space first (unless MEM_TOP_DOWN or >64KB align);
         * large allocations (> 16 MB, e.g. V8 4 GB cage / PartitionAlloc) or low-space overflow use 508 GB high user space! */
        ULONG_PTR low_limit = MM_ARM64_TEB_BOTTOM;
        if (ZeroBits != 0) {
            ULONG_PTR zmax = (ZeroBits < 64) ? (1ULL << (64 - ZeroBits)) : MM_ARM64_TEB_BOTTOM;
            if (zmax > MM_ARM64_LOW_USER_END && zmax <= MM_ARM64_HIGH_USER_START) zmax = MM_ARM64_TEB_BOTTOM;
            if (zmax < low_limit) low_limit = zmax;
            va = vad_find_free_va(pmm, 0x10000000ULL, low_limit, byte_span, align, top_down);
            if (va == 0) {
                va = vad_find_free_va(pmm, 0x00020000ULL, low_limit, byte_span, align, top_down);
            }
        } else {
            va = 0;
            if (!top_down && byte_span <= (16ULL * 1024 * 1024) && align <= 0x10000ULL) {
                va = vad_find_free_va(pmm, 0x10000000ULL, 0x4E000000ULL, byte_span, align, FALSE);
            }
            if (va == 0) {
                /* 508 GB High 64-bit User Space (keep 0x1_0000_0000..0x1_FFFF_FFFF clear for 64-bit PE bases) */
                va = vad_find_free_va(pmm, 0x0000000200000000ULL, MM_ARM64_HIGH_USER_END,
                                      byte_span, align, top_down);
            }
            if (va == 0 && byte_span < (MM_ARM64_TEB_BOTTOM - 0x00020000ULL)) {
                va = vad_find_free_va(pmm, 0x00020000ULL, MM_ARM64_TEB_BOTTOM,
                                      byte_span, align, top_down);
            }
        }
        if (va == 0) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_NO_MEMORY;
        }

        ARM64_VAD nv;
        RtlZeroMemory(&nv, sizeof(nv));
        nv.StartVa      = va;
        nv.EndVa        = va + byte_span;
        nv.AllocBase    = va;
        nv.AllocProtect = Protect;
        nv.Protect      = want_commit ? Protect : PAGE_NOACCESS;
        nv.State        = want_commit ? MEM_COMMIT : MEM_RESERVE;
        nv.Type         = VAD_TYPE_PRIVATE;
        if (!vad_insert(pmm, &nv)) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_NO_MEMORY;
        }

        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        *BaseAddress  = (PVOID)va;
        *RegionSize64 = byte_span;
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_SUCCESS;
    }

    /* Fixed BaseAddress != NULL */
    ULONG_PTR end_va = va + byte_span;
    if (end_va < va || !is_valid_user_va_range(va, end_va, FALSE)) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_CONFLICTING_ADDRESSES;
    }

    if (want_reserve) {
        if (!vad_range_is_free(pmm, va, end_va)) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_CONFLICTING_ADDRESSES;
        }
        ARM64_VAD nv;
        RtlZeroMemory(&nv, sizeof(nv));
        nv.StartVa      = va;
        nv.EndVa        = end_va;
        nv.AllocBase    = va;
        nv.AllocProtect = Protect;
        nv.Protect      = want_commit ? Protect : PAGE_NOACCESS;
        nv.State        = want_commit ? MEM_COMMIT : MEM_RESERVE;
        nv.Type         = VAD_TYPE_PRIVATE;
        if (!vad_insert(pmm, &nv)) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_NO_MEMORY;
        }
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        *BaseAddress  = (PVOID)va;
        *RegionSize64 = byte_span;
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_SUCCESS;
    }

    /* MEM_COMMIT only at fixed BaseAddress: either commit inside existing VAD(s) or create standalone VAD if free */
    if (vad_range_is_free(pmm, va, end_va)) {
        ARM64_VAD nv;
        RtlZeroMemory(&nv, sizeof(nv));
        nv.StartVa      = va;
        nv.EndVa        = end_va;
        nv.AllocBase    = va;
        nv.AllocProtect = Protect;
        nv.Protect      = Protect;
        nv.State        = MEM_COMMIT;
        nv.Type         = VAD_TYPE_PRIVATE;
        if (!vad_insert(pmm, &nv)) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_NO_MEMORY;
        }
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        *BaseAddress  = (PVOID)va;
        *RegionSize64 = byte_span;
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_SUCCESS;
    }

    /* Verify entire [va, end_va) is contiguously covered by existing VAD(s) */
    {
        ULONG_PTR scan = va;
        ULONG idx = vad_lower_bound(pmm, va);
        while (scan < end_va) {
            if (idx >= pmm->VadCount || pmm->Vads[idx].StartVa > scan) {
                KeReleaseSpinLock(&gMmPtLock, OldIrql);
                if (Deref) ObDereferenceObject(Proc);
                return STATUS_CONFLICTING_ADDRESSES;
            }
            scan = pmm->Vads[idx].EndVa;
            idx++;
        }
    }

    if (!vad_split_at(pmm, va) || !vad_split_at(pmm, end_va)) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_NO_MEMORY;
    }

    /* Update VAD slices to MEM_COMMIT + new Protect; update any existing PTEs */
    BOOLEAN need_tlb = FALSE;
    BOOLEAN inacc = protect_needs_inaccessible_pte(Protect);
    ULONGLONG attrs = protect_to_arm64_attrs(Protect, TRUE);
    ULONG idx = vad_lower_bound(pmm, va);
    while (idx < pmm->VadCount && pmm->Vads[idx].StartVa < end_va) {
        pmm->Vads[idx].State   = MEM_COMMIT;
        pmm->Vads[idx].Protect = Protect;
        for (ULONG_PTR p = pmm->Vads[idx].StartVa; p < pmm->Vads[idx].EndVa; p += PAGE_SIZE) {
            ULONGLONG pte = pt_lookup_pte(l1, p);
            if (pte & (PT_VALID | PT_SW_BACKED)) {
                ULONGLONG pa = pte & PT_PA_MASK;
                ULONGLONG sw = pte & PT_SW_PRIVATE;
                if (inacc) {
                    pt_set_raw_pte(l1, p, pa | PT_SW_BACKED | sw);
                } else {
                    pt_map_4kb(l1, p, pa, attrs | sw);
                }
                need_tlb = TRUE;
            }
        }
        idx++;
    }
    ULONG cidx = vad_lower_bound(pmm, va);
    if (cidx < pmm->VadCount) vad_coalesce_from(pmm, cidx);
    cidx = vad_lower_bound(pmm, end_va);
    if (cidx < pmm->VadCount) vad_coalesce_from(pmm, cidx);

    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    if (need_tlb) KeFlushCurrentTb();

    *BaseAddress  = (PVOID)va;
    *RegionSize64 = byte_span;
    if (Deref) ObDereferenceObject(Proc);
    return STATUS_SUCCESS;
}

NTSTATUS
NtAllocateVirtualMemory (
    IN HANDLE ProcessHandle,
    IN OUT PVOID *BaseAddress,
    IN ULONG ZeroBits,
    IN OUT PULONG RegionSize,
    IN ULONG AllocationType,
    IN ULONG Protect
    )
{
    if (!BaseAddress || !RegionSize) return STATUS_INVALID_PARAMETER;
    if (KeGetPreviousMode() == UserMode) {
        if (!MmArm64ValidateUserBuffer(BaseAddress, sizeof(PVOID), TRUE) ||
            !MmArm64ValidateUserBuffer(RegionSize, sizeof(ULONG), TRUE)) {
            return STATUS_ACCESS_VIOLATION;
        }
    }
    ULONG req32 = *RegionSize;
    if (req32 == 0 || req32 > 0xFFFFF000UL) {
        return STATUS_INVALID_PARAMETER_4;
    }
    PVOID base = *BaseAddress;
    SIZE_T sz64 = (SIZE_T)req32;
    NTSTATUS st = mm_allocate_virtual_memory_internal(
        ProcessHandle, &base, ZeroBits, &sz64, AllocationType, Protect, 0x10000ULL);
    if (NT_SUCCESS(st)) {
        *BaseAddress = base;
        *RegionSize  = (sz64 > 0xFFFFF000ULL) ? 0xFFFFF000UL : (ULONG)sz64;
    }
    return st;
}

NTSTATUS
NtAllocateVirtualMemoryEx (
    IN HANDLE ProcessHandle,
    IN OUT PVOID *BaseAddress,
    IN OUT PSIZE_T RegionSize,
    IN ULONG AllocationType,
    IN ULONG Protect,
    IN ULONG_PTR Alignment
    )
{
    if (!BaseAddress || !RegionSize) return STATUS_INVALID_PARAMETER;
    if (KeGetPreviousMode() == UserMode) {
        if (!MmArm64ValidateUserBuffer(BaseAddress, sizeof(PVOID), TRUE) ||
            !MmArm64ValidateUserBuffer(RegionSize, sizeof(SIZE_T), TRUE)) {
            return STATUS_ACCESS_VIOLATION;
        }
    }
    PVOID base = *BaseAddress;
    SIZE_T sz64 = *RegionSize;
    NTSTATUS st = mm_allocate_virtual_memory_internal(
        ProcessHandle, &base, 0, &sz64, AllocationType, Protect, Alignment);
    if (NT_SUCCESS(st)) {
        *BaseAddress = base;
        *RegionSize  = sz64;
    }
    return st;
}

static VOID unmap_and_free_private_range(ULONGLONG l1, ULONG_PTR start, ULONG_PTR end, PBOOLEAN OutTlbDirty) {
    /* Fast page-table walk skipping unallocated L1/L2 subtrees so freeing a 4 GB reservation is instant! */
    ULONGLONG *l1_va = pa_to_pt_va(l1);
    ULONG_PTR cur = start;
    while (cur < end) {
        ULONG i1 = (ULONG)((cur >> 30) & 0x1FF);
        ULONGLONG e1 = l1_va[i1];
        if ((e1 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) {
            ULONG_PTR next1 = (cur & ~((1ULL << 30) - 1ULL)) + (1ULL << 30);
            cur = (next1 > cur && next1 < end) ? next1 : end;
            continue;
        }
        ULONGLONG *l2_va = pa_to_pt_va(e1 & PT_PA_MASK);
        ULONG i2 = (ULONG)((cur >> 21) & 0x1FF);
        ULONGLONG e2 = l2_va[i2];
        if ((e2 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) {
            ULONG_PTR next2 = (cur & ~((1ULL << 21) - 1ULL)) + (1ULL << 21);
            cur = (next2 > cur && next2 < end) ? next2 : end;
            continue;
        }
        ULONGLONG *l3_va = pa_to_pt_va(e2 & PT_PA_MASK);
        ULONG i3 = (ULONG)((cur >> 12) & 0x1FF);
        ULONG_PTR blk_end = (cur & ~((1ULL << 21) - 1ULL)) + (1ULL << 21);
        if (blk_end > end || blk_end < cur) blk_end = end;
        while (cur < blk_end) {
            ULONGLONG e3 = l3_va[i3];
            if (e3 & (PT_VALID | PT_SW_BACKED)) {
                ULONGLONG pa = e3 & PT_PA_MASK;
                l3_va[i3] = 0;
                *OutTlbDirty = TRUE;
                if ((e3 & PT_SW_PRIVATE) && pa >= gRamBase && pa != gSharedDataPhys) {
                    free_phys_pages(pa_to_pfn(pa));
                }
            }
            cur += PAGE_SIZE;
            i3++;
        }
    }
}

NTSTATUS
NtFreeVirtualMemory (
    IN HANDLE ProcessHandle,
    IN OUT PVOID *BaseAddress,
    IN OUT PULONG RegionSize,
    IN ULONG FreeType
    )
{
    if (!BaseAddress || !RegionSize) return STATUS_INVALID_PARAMETER;
    if (KeGetPreviousMode() == UserMode) {
        if (!MmArm64ValidateUserBuffer(BaseAddress, sizeof(PVOID), TRUE) ||
            !MmArm64ValidateUserBuffer(RegionSize, sizeof(ULONG), TRUE)) {
            return STATUS_ACCESS_VIOLATION;
        }
    }

    PEPROCESS Proc = NULL;
    BOOLEAN Deref = FALSE;
    NTSTATUS st = resolve_process_handle(ProcessHandle, PROCESS_VM_OPERATION, &Proc, &Deref);
    if (!NT_SUCCESS(st)) return st;

    ULONG_PTR orig_va = (ULONG_PTR)(*BaseAddress);
    ULONG_PTR va = orig_va & ~(ULONG_PTR)(PAGE_SIZE - 1);
    ULONG sz = *RegionSize;
    if (!is_valid_user_va_range(va, va + PAGE_SIZE, FALSE)) {
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_INVALID_PARAMETER_2;
    }

    ULONGLONG l1 = get_process_l1_phys(Proc);
    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    PARM64_PROC_MM pmm = proc_mm_get(l1, FALSE);
    if (!pmm) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_MEMORY_NOT_ALLOCATED;
    }

    LONG first_idx = vad_find_index(pmm, va);
    if (first_idx < 0) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_MEMORY_NOT_ALLOCATED;
    }
    ULONG_PTR alloc_base = pmm->Vads[first_idx].AllocBase;

    ULONG_PTR end_va = 0;
    if (sz == 0) {
        /* Entire allocation belonging to alloc_base starting from va */
        ULONG idx = (ULONG)first_idx;
        end_va = pmm->Vads[idx].EndVa;
        while (idx + 1 < pmm->VadCount && pmm->Vads[idx + 1].AllocBase == alloc_base) {
            idx++;
            end_va = pmm->Vads[idx].EndVa;
        }
    } else {
        SIZE_T span = ((orig_va - va) + (SIZE_T)sz + (PAGE_SIZE - 1ULL)) & ~(SIZE_T)(PAGE_SIZE - 1ULL);
        end_va = va + span;
        if (!is_valid_user_va_range(va, end_va, FALSE)) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_INVALID_PARAMETER_3;
        }
    }

    BOOLEAN tlb_dirty = FALSE;
    unmap_and_free_private_range(l1, va, end_va, &tlb_dirty);

    if ((FreeType & MEM_DECOMMIT) && !(FreeType & MEM_RELEASE)) {
        /* Decommit: physical frames are freed; VAD reverts to MEM_RESERVE! */
        if (vad_split_at(pmm, va) && vad_split_at(pmm, end_va)) {
            ULONG idx = vad_lower_bound(pmm, va);
            while (idx < pmm->VadCount && pmm->Vads[idx].StartVa < end_va) {
                pmm->Vads[idx].State   = MEM_RESERVE;
                pmm->Vads[idx].Protect = PAGE_NOACCESS;
                idx++;
            }
            ULONG cidx = vad_lower_bound(pmm, va);
            if (cidx < pmm->VadCount) vad_coalesce_from(pmm, cidx);
            cidx = vad_lower_bound(pmm, end_va);
            if (cidx < pmm->VadCount) vad_coalesce_from(pmm, cidx);
        }
    } else {
        /* MEM_RELEASE: remove VAD entries completely */
        vad_remove_range(pmm, va, end_va);
    }

    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    if (tlb_dirty) KeFlushCurrentTb();

    SIZE_T freed = end_va - va;
    *BaseAddress = (PVOID)va;
    *RegionSize  = (freed > 0xFFFFF000ULL) ? 0xFFFFF000UL : (ULONG)freed;
    if (Deref) ObDereferenceObject(Proc);
    return STATUS_SUCCESS;
}

NTSTATUS
NtProtectVirtualMemory (
    IN HANDLE ProcessHandle,
    IN OUT PVOID *BaseAddress,
    IN OUT PULONG RegionSize,
    IN ULONG NewProtect,
    OUT PULONG OldProtect
    )
{
    if (!BaseAddress || !RegionSize) return STATUS_INVALID_PARAMETER;
    if (KeGetPreviousMode() == UserMode) {
        if (!MmArm64ValidateUserBuffer(BaseAddress, sizeof(PVOID), TRUE) ||
            !MmArm64ValidateUserBuffer(RegionSize, sizeof(ULONG), TRUE) ||
            (OldProtect && !MmArm64ValidateUserBuffer(OldProtect, sizeof(ULONG), TRUE))) {
            return STATUS_ACCESS_VIOLATION;
        }
    }

    PEPROCESS Proc = NULL;
    BOOLEAN Deref = FALSE;
    NTSTATUS st = resolve_process_handle(ProcessHandle, PROCESS_VM_OPERATION, &Proc, &Deref);
    if (!NT_SUCCESS(st)) return st;

    ULONG_PTR orig_va = (ULONG_PTR)(*BaseAddress);
    ULONG_PTR va = orig_va & ~(ULONG_PTR)(PAGE_SIZE - 1);
    ULONG sz = *RegionSize;
    SIZE_T span = ((orig_va - va) + (SIZE_T)sz + (PAGE_SIZE - 1ULL)) & ~(SIZE_T)(PAGE_SIZE - 1ULL);
    if (sz == 0 || span == 0 || !is_valid_user_va_range(va, va + span, FALSE)) {
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_INVALID_PARAMETER;
    }
    ULONG_PTR end_va = va + span;

    ULONGLONG l1 = get_process_l1_phys(Proc);
    BOOLEAN inacc = protect_needs_inaccessible_pte(NewProtect);
    BOOLEAN want_write = protect_is_writable(NewProtect);
    BOOLEAN want_exec  = protect_is_executable(NewProtect);
    ULONGLONG attrs = protect_to_arm64_attrs(NewProtect, TRUE);
    ULONG prev_prot = PAGE_READWRITE;

    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    PARM64_PROC_MM pmm = proc_mm_get(l1, FALSE);
    if (!pmm) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_INVALID_PARAMETER;
    }

    LONG first_idx = vad_find_index(pmm, va);
    if (first_idx < 0 || pmm->Vads[first_idx].State != MEM_COMMIT) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_NOT_COMMITTED;
    }
    prev_prot = pmm->Vads[first_idx].Protect;

    /* Ensure whole [va, end_va) is committed */
    {
        ULONG_PTR scan = va;
        ULONG idx = (ULONG)first_idx;
        while (scan < end_va) {
            if (idx >= pmm->VadCount || pmm->Vads[idx].StartVa > scan || pmm->Vads[idx].State != MEM_COMMIT) {
                KeReleaseSpinLock(&gMmPtLock, OldIrql);
                if (Deref) ObDereferenceObject(Proc);
                return STATUS_NOT_COMMITTED;
            }
            scan = pmm->Vads[idx].EndVa;
            idx++;
        }
    }

    if (!vad_split_at(pmm, va) || !vad_split_at(pmm, end_va)) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_NO_MEMORY;
    }

    BOOLEAN tlb_dirty = FALSE;
    ULONG idx = vad_lower_bound(pmm, va);
    while (idx < pmm->VadCount && pmm->Vads[idx].StartVa < end_va) {
        BOOLEAN is_image = (BOOLEAN)(pmm->Vads[idx].Type == VAD_TYPE_IMAGE);
        pmm->Vads[idx].Protect = NewProtect;

        for (ULONG_PTR p = pmm->Vads[idx].StartVa; p < pmm->Vads[idx].EndVa; p += PAGE_SIZE) {
            ULONGLONG pte = pt_lookup_pte(l1, p);
            if (!(pte & (PT_VALID | PT_SW_BACKED))) continue;
            ULONGLONG pa = pte & PT_PA_MASK;
            ULONGLONG sw = pte & PT_SW_PRIVATE;

            /* CRITICAL: If making a shared SEC_IMAGE RO page writable (e.g. LdrpSnapIAT / relocs),
             * COW-clone it to a private page so other processes' shared .rdata/.text is NEVER corrupted! */
            if (is_image && want_write && !inacc && !protect_is_copy_on_write(NewProtect) && !sw) {
                ULONG old_pfn = pa_to_pfn(pa);
                ULONG new_pfn = alloc_user_page();
                if (new_pfn != 0xFFFFFFFF) {
                    kmap_copy_page(new_pfn, old_pfn, want_exec);
                    pa = pfn_to_pa(new_pfn);
                    sw = PT_SW_PRIVATE;
                }
            }

            if (inacc) {
                pt_set_raw_pte(l1, p, pa | PT_SW_BACKED | sw);
            } else {
                pt_map_4kb(l1, p, pa, attrs | sw);
            }
            tlb_dirty = TRUE;
        }
        idx++;
    }

    ULONG cidx = vad_lower_bound(pmm, va);
    if (cidx < pmm->VadCount) vad_coalesce_from(pmm, cidx);
    cidx = vad_lower_bound(pmm, end_va);
    if (cidx < pmm->VadCount) vad_coalesce_from(pmm, cidx);

    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    if (tlb_dirty) KeFlushCurrentTb();
    if (want_exec && !inacc) HalSweepIcache();

    *BaseAddress = (PVOID)va;
    *RegionSize  = (span > 0xFFFFF000ULL) ? 0xFFFFF000UL : (ULONG)span;
    if (OldProtect) *OldProtect = prev_prot;
    if (Deref) ObDereferenceObject(Proc);
    return STATUS_SUCCESS;
}

NTSTATUS
NtQueryVirtualMemory (
    IN HANDLE ProcessHandle,
    IN PVOID BaseAddress,
    IN MEMORY_INFORMATION_CLASS MemoryInformationClass,
    OUT PVOID MemoryInformation,
    IN ULONG MemoryInformationLength,
    OUT PULONG ReturnLength OPTIONAL
    )
{
    if (KeGetPreviousMode() == UserMode) {
        if (!MmArm64ValidateUserBuffer(MemoryInformation, MemoryInformationLength, TRUE) ||
            (ReturnLength && !MmArm64ValidateUserBuffer(ReturnLength, sizeof(ULONG), TRUE))) {
            return STATUS_ACCESS_VIOLATION;
        }
        ULONG_PTR qva = (ULONG_PTR)BaseAddress;
        if (qva >= MM_ARM64_LOW_USER_READ_END && qva < MM_ARM64_HIGH_USER_START) {
            return STATUS_INVALID_PARAMETER;
        }
        if (qva >= MM_ARM64_HIGH_USER_END) {
            return STATUS_INVALID_PARAMETER;
        }
    }

    if (MemoryInformationClass == MemoryBasicInformation &&
        MemoryInformationLength >= sizeof(MEMORY_BASIC_INFORMATION)) {
        PEPROCESS Proc = NULL;
        BOOLEAN Deref = FALSE;
        NTSTATUS st = resolve_process_handle(ProcessHandle, PROCESS_QUERY_INFORMATION, &Proc, &Deref);
        if (!NT_SUCCESS(st)) return st;

        ULONG_PTR base_va = (ULONG_PTR)BaseAddress & ~(ULONG_PTR)(PAGE_SIZE - 1);
        ULONGLONG l1 = get_process_l1_phys(Proc);

        ULONG_PTR alloc_base = 0;
        ULONG alloc_prot = 0;
        SIZE_T region_size = PAGE_SIZE;
        ULONG state = MEM_FREE;
        ULONG prot = PAGE_NOACCESS;
        ULONG type = 0;

        KIRQL OldIrql;
        KeAcquireSpinLock(&gMmPtLock, &OldIrql);
        PARM64_PROC_MM pmm = proc_mm_get(l1, FALSE);

        LONG idx = pmm ? vad_find_index(pmm, base_va) : -1;
        if (idx >= 0) {
            ARM64_VAD *v = &pmm->Vads[idx];
            alloc_base = v->AllocBase;
            alloc_prot = v->AllocProtect;
            state      = v->State;
            prot       = (v->State == MEM_COMMIT) ? v->Protect : 0;
            if (v->Type == VAD_TYPE_IMAGE) type = MEM_IMAGE;
            else if (v->Type == VAD_TYPE_MAPPED || v->Type == VAD_TYPE_PHYS) type = MEM_MAPPED;
            else type = MEM_PRIVATE;

            ULONG_PTR end = v->EndVa;
            ULONG next = (ULONG)idx + 1;
            while (next < pmm->VadCount) {
                ARM64_VAD *nv = &pmm->Vads[next];
                if (nv->StartVa != end || nv->AllocBase != alloc_base ||
                    nv->State != state || nv->Protect != v->Protect || nv->Type != v->Type) {
                    break;
                }
                end = nv->EndVa;
                next++;
            }
            region_size = end - base_va;
        } else {
            /* Free region: extends up to the next VAD or boundary of current user VA zone */
            ULONG_PTR zone_end = (base_va < MM_ARM64_LOW_USER_READ_END)
                                 ? MM_ARM64_LOW_USER_END
                                 : MM_ARM64_HIGH_USER_END;
            ULONG next = pmm ? vad_lower_bound(pmm, base_va) : 0;
            ULONG_PTR limit = zone_end;
            if (pmm && next < pmm->VadCount && pmm->Vads[next].StartVa < limit) {
                limit = pmm->Vads[next].StartVa;
            }
            region_size = (limit > base_va) ? (limit - base_va) : PAGE_SIZE;
        }
        KeReleaseSpinLock(&gMmPtLock, OldIrql);

        PMEMORY_BASIC_INFORMATION mbi = (PMEMORY_BASIC_INFORMATION)MemoryInformation;
        RtlZeroMemory(mbi, sizeof(*mbi));
        mbi->BaseAddress       = (PVOID)base_va;
        mbi->AllocationBase    = (PVOID)alloc_base;
        mbi->AllocationProtect = alloc_prot;
        /* ABI-safe assignment: works identically whether RegionSize is 32-bit ULONG or 64-bit SIZE_T! */
        if (sizeof(mbi->RegionSize) == sizeof(ULONG) && region_size > 0xFFFFF000ULL) {
            mbi->RegionSize = (ULONG)0xFFFFF000UL;
        } else {
            mbi->RegionSize = region_size;
        }
        mbi->State   = state;
        mbi->Protect = prot;
        mbi->Type    = type;
        if (ReturnLength) *ReturnLength = sizeof(*mbi);
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS NtReadVirtualMemory(IN HANDLE ProcessHandle, IN PVOID BaseAddress, OUT PVOID Buffer, IN ULONG BufferSize, OUT PULONG NumberOfBytesRead OPTIONAL) {
    if (NumberOfBytesRead && KeGetPreviousMode() == UserMode &&
        !MmArm64ValidateUserBuffer(NumberOfBytesRead, sizeof(ULONG), TRUE)) {
        return STATUS_ACCESS_VIOLATION;
    }
    if (KeGetPreviousMode() == UserMode) {
        ULONG_PTR bva = (ULONG_PTR)BaseAddress;
        if (!is_valid_user_va_range(bva, bva + BufferSize, TRUE)) {
            return STATUS_ACCESS_VIOLATION;
        }
        if (!MmArm64ValidateUserBuffer(Buffer, BufferSize, TRUE)) {
            return STATUS_ACCESS_VIOLATION;
        }
    }
    if (BufferSize == 0) {
        if (NumberOfBytesRead) *NumberOfBytesRead = 0;
        return STATUS_SUCCESS;
    }

    PEPROCESS Proc = NULL;
    BOOLEAN Deref = FALSE;
    NTSTATUS st = resolve_process_handle(ProcessHandle, PROCESS_VM_READ, &Proc, &Deref);
    if (!NT_SUCCESS(st)) return st;

    ULONGLONG l1 = get_process_l1_phys(Proc);
    PUCHAR dst = (PUCHAR)Buffer;
    ULONG done = 0;
    KPROCESSOR_MODE prevMode = KeGetPreviousMode();

    while (done < BufferSize) {
        ULONG_PTR va = (ULONG_PTR)BaseAddress + done;
        ULONG_PTR page_va = va & ~(ULONG_PTR)(PAGE_SIZE - 1);
        ULONG off = (ULONG)(va & (PAGE_SIZE - 1));
        ULONG chunk = BufferSize - done;
        if (chunk > PAGE_SIZE - off) chunk = PAGE_SIZE - off;

        KIRQL OldIrql;
        KeAcquireSpinLock(&gMmPtLock, &OldIrql);
        ULONGLONG pte = pt_lookup_pte(l1, page_va);
        if (!(pte & PT_VALID)) {
            PARM64_PROC_MM pmm = proc_mm_get(l1, FALSE);
            if (pmm && mm_materialize_page_locked(l1, pmm, page_va, FALSE, NULL)) {
                pte = pt_lookup_pte(l1, page_va);
            }
        }
        KeReleaseSpinLock(&gMmPtLock, OldIrql);

        if (!(pte & PT_VALID) || (prevMode == UserMode && !(pte & PT_AP_EL0_RW))) {
            if (NumberOfBytesRead) *NumberOfBytesRead = done;
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_PARTIAL_COPY;
        }
        ULONG pfn = pa_to_pfn(pte & PT_PA_MASK);
        kmap_read_pfn(pfn, off, dst + done, chunk);
        done += chunk;
    }

    if (NumberOfBytesRead) *NumberOfBytesRead = done;
    if (Deref) ObDereferenceObject(Proc);
    return STATUS_SUCCESS;
}

NTSTATUS NtWriteVirtualMemory(IN HANDLE ProcessHandle, IN PVOID BaseAddress, IN PVOID Buffer, IN ULONG BufferSize, OUT PULONG NumberOfBytesWritten OPTIONAL) {
    if (NumberOfBytesWritten && KeGetPreviousMode() == UserMode &&
        !MmArm64ValidateUserBuffer(NumberOfBytesWritten, sizeof(ULONG), TRUE)) {
        return STATUS_ACCESS_VIOLATION;
    }
    if (KeGetPreviousMode() == UserMode) {
        ULONG_PTR bva = (ULONG_PTR)BaseAddress;
        if (!is_valid_user_va_range(bva, bva + BufferSize, FALSE)) {
            return STATUS_ACCESS_VIOLATION;
        }
        if (!MmArm64ValidateUserBuffer(Buffer, BufferSize, FALSE)) {
            return STATUS_ACCESS_VIOLATION;
        }
    }
    if (BufferSize == 0) {
        if (NumberOfBytesWritten) *NumberOfBytesWritten = 0;
        return STATUS_SUCCESS;
    }

    PEPROCESS Proc = NULL;
    BOOLEAN Deref = FALSE;
    NTSTATUS st = resolve_process_handle(ProcessHandle, PROCESS_VM_WRITE, &Proc, &Deref);
    if (!NT_SUCCESS(st)) return st;

    ULONGLONG l1 = get_process_l1_phys(Proc);
    const UCHAR *src = (const UCHAR *)Buffer;
    ULONG done = 0;
    KPROCESSOR_MODE prevMode = KeGetPreviousMode();

    while (done < BufferSize) {
        ULONG_PTR va = (ULONG_PTR)BaseAddress + done;
        ULONG_PTR page_va = va & ~(ULONG_PTR)(PAGE_SIZE - 1);
        ULONG off = (ULONG)(va & (PAGE_SIZE - 1));
        ULONG chunk = BufferSize - done;
        if (chunk > PAGE_SIZE - off) chunk = PAGE_SIZE - off;

        KIRQL OldIrql;
        KeAcquireSpinLock(&gMmPtLock, &OldIrql);
        ULONGLONG pte = pt_lookup_pte(l1, page_va);
        if (!(pte & PT_VALID) || (pte & PT_AP_EL1_RO)) {
            PARM64_PROC_MM pmm = proc_mm_get(l1, FALSE);
            if (pmm && mm_materialize_page_locked(l1, pmm, page_va, TRUE, NULL)) {
                pte = pt_lookup_pte(l1, page_va);
            }
        }
        KeReleaseSpinLock(&gMmPtLock, OldIrql);

        if (!(pte & PT_VALID) || (prevMode == UserMode && (!(pte & PT_AP_EL0_RW) || (pte & PT_AP_EL1_RO)))) {
            if (NumberOfBytesWritten) *NumberOfBytesWritten = done;
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_PARTIAL_COPY;
        }
        ULONG pfn = pa_to_pfn(pte & PT_PA_MASK);
        kmap_write_pfn(pfn, off, src + done, chunk, (BOOLEAN)((pte & PT_UXN) == 0));
        done += chunk;
    }

    if (NumberOfBytesWritten) *NumberOfBytesWritten = done;
    if (Deref) ObDereferenceObject(Proc);
    return STATUS_SUCCESS;
}

NTSTATUS NtLockVirtualMemory(IN HANDLE ProcessHandle, IN OUT PVOID *BaseAddress, IN OUT PULONG RegionSize, IN ULONG MapType) {
    (VOID)ProcessHandle; (VOID)BaseAddress; (VOID)RegionSize; (VOID)MapType; return STATUS_SUCCESS;
}
NTSTATUS NtUnlockVirtualMemory(IN HANDLE ProcessHandle, IN OUT PVOID *BaseAddress, IN OUT PULONG RegionSize, IN ULONG MapType) {
    (VOID)ProcessHandle; (VOID)BaseAddress; (VOID)RegionSize; (VOID)MapType; return STATUS_SUCCESS;
}
NTSTATUS NtFlushVirtualMemory(IN HANDLE ProcessHandle, IN OUT PVOID *BaseAddress, IN OUT PULONG RegionSize, OUT PIO_STATUS_BLOCK IoStatus) {
    if (BaseAddress && RegionSize) {
        PEPROCESS Proc = NULL;
        BOOLEAN Deref = FALSE;
        if (NT_SUCCESS(resolve_process_handle(ProcessHandle, PROCESS_VM_OPERATION, &Proc, &Deref))) {
            ULONGLONG l1 = get_process_l1_phys(Proc);
            ULONG_PTR va = ((ULONG_PTR)(*BaseAddress)) & ~(ULONG_PTR)(PAGE_SIZE - 1);
            PARM64_SECTION secToFlush = NULL;
            KIRQL OldIrql;
            KeAcquireSpinLock(&gMmPtLock, &OldIrql);
            PARM64_PROC_MM pmm = proc_mm_get(l1, FALSE);
            if (pmm) {
                for (PARM64_MAPPED_VIEW mv = pmm->Views; mv; mv = mv->Next) {
                    if (mv->Section && mv->Section->WritableFile &&
                        va >= mv->BaseVa && va < mv->EndVa) {
                        secToFlush = mv->Section;
                        break;
                    }
                }
            }
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            if (secToFlush) {
                flush_writable_file_section(secToFlush);
                BootVolFlushAll();
            }
            if (Deref) ObDereferenceObject(Proc);
        }
    }
    if (IoStatus) { IoStatus->Status = STATUS_SUCCESS; IoStatus->Information = 0; }
    return STATUS_SUCCESS;
}

/* ============================================================================
 * Streaming Non-Contiguous Shared-RO PE32+ SEC_IMAGE & Large Data Sections
 * ============================================================================ */

static BOOLEAN sec_read_bytes(PARM64_SECTION Sec, ULONG rva, OUT PVOID dst, ULONG len) {
    if (!Sec || rva + len < rva || rva + len > Sec->SizeInBytes) return FALSE;
    PUCHAR out = (PUCHAR)dst;
    ULONG done = 0;
    while (done < len) {
        ULONG cur = rva + done;
        ULONG pg = cur >> PAGE_SHIFT;
        ULONG off = cur & (PAGE_SIZE - 1);
        ULONG chunk = len - done;
        if (chunk > PAGE_SIZE - off) chunk = PAGE_SIZE - off;
        ULONG pfn = section_get_pfn(Sec, pg);
        if (pfn == 0xFFFFFFFF) {
            RtlZeroMemory(out + done, chunk);
        } else {
            kmap_read_pfn(pfn, off, out + done, chunk);
        }
        done += chunk;
    }
    return TRUE;
}

static NTSTATUS sec_write_image_bytes(PARM64_SECTION Sec, ULONG rva, IN const VOID *src, ULONG len) {
    if (!Sec || !Sec->PagePfns || rva + len < rva || rva + len > Sec->SizeInBytes) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    const UCHAR *in = (const UCHAR *)src;
    ULONG done = 0;
    while (done < len) {
        ULONG cur = rva + done;
        ULONG pg = cur >> PAGE_SHIFT;
        ULONG off = cur & (PAGE_SIZE - 1);
        ULONG chunk = len - done;
        if (chunk > PAGE_SIZE - off) chunk = PAGE_SIZE - off;
        ULONG pfn = Sec->PagePfns[pg];
        if (pfn == 0xFFFFFFFF) {
            pfn = alloc_user_page();
            if (pfn == 0xFFFFFFFF) return STATUS_NO_MEMORY;
            Sec->PagePfns[pg] = pfn;
        }
        kmap_write_pfn(pfn, off, in + done, chunk, FALSE);
        done += chunk;
    }
    return STATUS_SUCCESS;
}

/* Stream PE32+ image directly from FileObj into non-contiguous high-RAM PFNs (32 KB scratch only!) */
static NTSTATUS load_pe64_streaming(IN PFILE_OBJECT FileObj, IN ULONG FileSize, OUT PARM64_SECTION Sec) {
    if (FileSize < sizeof(IMAGE_DOS_HEADER)) return STATUS_INVALID_IMAGE_FORMAT;

    /* Step 1: Read initial header chunk (up to 64 KB) to parse DOS + NT + Section headers */
    ULONG probe_len = (FileSize < 65536UL) ? FileSize : 65536UL;
    PUCHAR hdrBuf = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, probe_len, 'hpMM');
    if (!hdrBuf) return STATUS_NO_MEMORY;

    ULONG got = 0;
    NTSTATUS st = BootVolReadFileForSection(FileObj, 0, hdrBuf, probe_len, &got);
    if (!NT_SUCCESS(st) || got < sizeof(IMAGE_DOS_HEADER)) {
        ExFreePool(hdrBuf);
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)hdrBuf;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE ||
        (ULONG)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > got) {
        ExFreePool(hdrBuf);
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(hdrBuf + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.Machine != IMAGE_FILE_MACHINE_ARM64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        ExFreePool(hdrBuf);
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    ULONG num_secs = nt->FileHeader.NumberOfSections;
    ULONG hdr_end = (ULONG)dos->e_lfanew + FIELD_OFFSET(IMAGE_NT_HEADERS, OptionalHeader) +
                    nt->FileHeader.SizeOfOptionalHeader + num_secs * sizeof(IMAGE_SECTION_HEADER);
    if (hdr_end > got) {
        ExFreePool(hdrBuf);
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    ULONG img_sz = (nt->OptionalHeader.SizeOfImage + PAGE_SIZE - 1UL) & ~(PAGE_SIZE - 1UL);
    ULONG pages = img_sz >> PAGE_SHIFT;
    if (pages == 0 || pages > MAX_IMAGE_SECTION_PAGES) {
        ExFreePool(hdrBuf);
        return STATUS_NO_MEMORY;
    }

    PULONG pfns = (PULONG)ExAllocatePoolWithTag(NonPagedPool, pages * sizeof(ULONG), 'pImM');
    PUCHAR pflg = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, pages, 'fImM');
    if (!pfns || !pflg) {
        if (pfns) ExFreePool(pfns);
        if (pflg) ExFreePool(pflg);
        ExFreePool(hdrBuf);
        return STATUS_NO_MEMORY;
    }
    for (ULONG p = 0; p < pages; p++) pfns[p] = 0xFFFFFFFF;
    RtlZeroMemory(pflg, pages);

    Sec->IsImage              = TRUE;
    Sec->NtSection.u.Flags.Image = 1;
    Sec->NtSection.SizeOfSection.QuadPart = (LONGLONG)img_sz;
    Sec->SizeInBytes          = img_sz;
    Sec->NumPages             = pages;
    Sec->FirstPfn             = 0xFFFFFFFF;
    Sec->PagePfns             = pfns;
    Sec->PageFlags            = pflg;
    Sec->PreferredBase        = (ULONG_PTR)nt->OptionalHeader.ImageBase;
    Sec->LastMappedBase       = Sec->PreferredBase;
    Sec->EntryPointRva        = nt->OptionalHeader.AddressOfEntryPoint;
    Sec->StackReserve         = (ULONG)nt->OptionalHeader.SizeOfStackReserve;
    Sec->StackCommit          = (ULONG)nt->OptionalHeader.SizeOfStackCommit;
    Sec->SubSystemType        = nt->OptionalHeader.Subsystem;
    Sec->ImageCharacteristics = nt->FileHeader.Characteristics;
    Sec->Machine              = nt->FileHeader.Machine;
    Sec->RelocRva             = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    Sec->RelocSize            = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;

#ifndef IMAGE_DIRECTORY_ENTRY_IAT
#define IMAGE_DIRECTORY_ENTRY_IAT 12
#endif
    ULONG nrva     = nt->OptionalHeader.NumberOfRvaAndSizes;
    ULONG iat_rva  = (nrva > IMAGE_DIRECTORY_ENTRY_IAT) ? nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress : 0;
    ULONG iat_sz   = (nrva > IMAGE_DIRECTORY_ENTRY_IAT) ? nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size : 0;
    ULONG imp_rva  = (nrva > IMAGE_DIRECTORY_ENTRY_IMPORT) ? nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress : 0;
    ULONG imp_sz   = (nrva > IMAGE_DIRECTORY_ENTRY_IMPORT) ? nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size : 0;

    /* Step 2: Copy PE headers into image page 0..hdr_pages-1 */
    ULONG hdr_sz = nt->OptionalHeader.SizeOfHeaders;
    if (hdr_sz > FileSize) hdr_sz = FileSize;
    if (hdr_sz > img_sz)   hdr_sz = img_sz;
    ULONG hdr_pages = (hdr_sz + PAGE_SIZE - 1UL) >> PAGE_SHIFT;
    for (ULONG p = 0; p < hdr_pages && p < pages; p++) pflg[p] = IMG_PG_READ;
    if (hdr_sz <= got) {
        st = sec_write_image_bytes(Sec, 0, hdrBuf, hdr_sz);
    } else {
        st = sec_write_image_bytes(Sec, 0, hdrBuf, got);
        ULONG hpos = got;
        UCHAR htmp[4096];
        while (NT_SUCCESS(st) && hpos < hdr_sz) {
            ULONG chunk = (hdr_sz - hpos < sizeof(htmp)) ? (hdr_sz - hpos) : sizeof(htmp);
            ULONG hgot = 0;
            st = BootVolReadFileForSection(FileObj, hpos, htmp, chunk, &hgot);
            if (!NT_SUCCESS(st) || hgot == 0) break;
            st = sec_write_image_bytes(Sec, hpos, htmp, hgot);
            hpos += hgot;
        }
    }
    if (!NT_SUCCESS(st)) {
        ExFreePool(hdrBuf);
        return st;
    }

    /* Step 3: Stream every PE section from disk in 32 KB bursts directly into non-contiguous PFNs! */
    #define PE_STREAM_BUF_SZ (32768UL)
    PUCHAR ioBuf = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, PE_STREAM_BUF_SZ, 'sImM');
    if (!ioBuf) {
        ExFreePool(hdrBuf);
        return STATUS_NO_MEMORY;
    }

    PIMAGE_SECTION_HEADER sh = IMAGE_FIRST_SECTION(nt);
    for (ULONG i = 0; i < num_secs; i++) {
        ULONG rva = sh[i].VirtualAddress;
        ULONG raw_sz = sh[i].SizeOfRawData;
        ULONG virt_sz = sh[i].Misc.VirtualSize ? sh[i].Misc.VirtualSize : raw_sz;
        ULONG span = (virt_sz > raw_sz) ? virt_sz : raw_sz;
        if (rva >= img_sz) continue;
        if (rva + span > img_sz) span = img_sz - rva;

        UCHAR flg = IMG_PG_READ;
        if (sh[i].Characteristics & IMAGE_SCN_MEM_WRITE)   flg |= IMG_PG_WRITE;
        if (sh[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) flg |= IMG_PG_EXEC;
        if (sh[i].Characteristics & IMAGE_SCN_MEM_SHARED)  flg |= IMG_PG_SHARED;

        ULONG spg = rva >> PAGE_SHIFT;
        ULONG epg = (span > 0) ? ((rva + span + PAGE_SIZE - 1UL) >> PAGE_SHIFT) : spg;
        if (epg > pages) epg = pages;
        for (ULONG p = spg; p < epg; p++) {
            pflg[p] |= flg;
        }

        if (raw_sz > 0 && sh[i].PointerToRawData < FileSize) {
            ULONG copy_len = raw_sz;
            if (sh[i].PointerToRawData + copy_len > FileSize) copy_len = FileSize - sh[i].PointerToRawData;
            if (rva + copy_len > img_sz) copy_len = img_sz - rva;
            ULONG done = 0;
            while (done < copy_len) {
                ULONG chunk = (copy_len - done > PE_STREAM_BUF_SZ) ? PE_STREAM_BUF_SZ : (copy_len - done);
                ULONG rd = 0;
                st = BootVolReadFileForSection(FileObj, sh[i].PointerToRawData + done, ioBuf, chunk, &rd);
                if (!NT_SUCCESS(st) && st != STATUS_END_OF_FILE) {
                    ExFreePool(ioBuf);
                    ExFreePool(hdrBuf);
                    return st;
                }
                if (rd == 0) break;
                st = sec_write_image_bytes(Sec, rva + done, ioBuf, rd);
                if (!NT_SUCCESS(st)) {
                    ExFreePool(ioBuf);
                    ExFreePool(hdrBuf);
                    return st;
                }
                done += rd;
            }
        }
    }

    ExFreePool(ioBuf);
    ExFreePool(hdrBuf);

    /* Step 4: Mark IAT pages as IMG_PG_WRITE (COW) so NT 3.5 LdrpSnapIAT can write thunks
     * cleanly even when lld-link folds the IAT into read-only .rdata! */
    if (iat_rva && iat_sz && iat_rva < img_sz) {
        ULONG iend = (iat_rva + iat_sz > img_sz) ? img_sz : (iat_rva + iat_sz);
        ULONG spg = iat_rva >> PAGE_SHIFT;
        ULONG epg = (iend + PAGE_SIZE - 1UL) >> PAGE_SHIFT;
        for (ULONG p = spg; p < epg && p < pages; p++) pflg[p] |= IMG_PG_WRITE;
    }
    if (imp_rva && imp_sz && imp_rva + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= img_sz) {
        ULONG off = imp_rva;
        for (ULONG guard = 0; guard < 256 && off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= img_sz; guard++) {
            IMAGE_IMPORT_DESCRIPTOR desc;
            if (!sec_read_bytes(Sec, off, &desc, sizeof(desc))) break;
            if (desc.Name == 0 && desc.FirstThunk == 0) break;
            if (desc.FirstThunk && desc.FirstThunk < img_sz) {
                ULONG t_rva = desc.FirstThunk;
                for (ULONG tguard = 0; tguard < 8192 && t_rva + sizeof(ULONGLONG) <= img_sz; tguard++) {
                    ULONG pg = t_rva >> PAGE_SHIFT;
                    if (pg < pages) pflg[pg] |= IMG_PG_WRITE;
                    ULONGLONG val = 0;
                    if (!sec_read_bytes(Sec, t_rva, &val, sizeof(val)) || val == 0) break;
                    t_rva += sizeof(ULONGLONG);
                }
            }
            off += sizeof(IMAGE_IMPORT_DESCRIPTOR);
        }
    }

    return STATUS_SUCCESS;
}

static NTSTATUS alloc_section_pages(IN PARM64_SECTION Sec, IN ULONG Pages) {
    if (Pages == 0) Pages = 1;
    if (Pages > MAX_DATA_SECTION_PAGES) return STATUS_NO_MEMORY;

    /* Small sections <= 64 KB (e.g. NLS, tiny IPC views): try low contiguous KSEG0 first for MmMapViewInSystemCache */
    if (Pages <= 16) {
        ULONG contig = alloc_kseg_pages(Pages, 1);
        if (contig != 0xFFFFFFFF) {
            Sec->FirstPfn = contig;
            Sec->PagePfns = NULL;
            Sec->NumPages = Pages;
            Sec->SizeInBytes = Pages * PAGE_SIZE;
            Sec->NtSection.SizeOfSection.QuadPart = (LONGLONG)Sec->SizeInBytes;
            return STATUS_SUCCESS;
        }
    }

    /* Non-contiguous page-by-page backing (prefers HIGH RAM > 512 MB, supports up to 512 MB!) */
    PULONG arr = (PULONG)ExAllocatePoolWithTag(NonPagedPool, Pages * sizeof(ULONG), 'pSmM');
    if (!arr) return STATUS_NO_MEMORY;
    for (ULONG i = 0; i < Pages; i++) arr[i] = 0xFFFFFFFF;
    for (ULONG i = 0; i < Pages; i++) {
        ULONG pfn = alloc_user_page();
        if (pfn == 0xFFFFFFFF) {
            for (ULONG k = 0; k < i; k++) free_phys_pages(arr[k]);
            ExFreePool(arr);
            return STATUS_NO_MEMORY;
        }
        arr[i] = pfn;
    }
    Sec->PagePfns = arr;
    Sec->FirstPfn = 0xFFFFFFFF;
    Sec->NumPages = Pages;
    Sec->SizeInBytes = Pages * PAGE_SIZE;
    Sec->NtSection.SizeOfSection.QuadPart = (LONGLONG)Sec->SizeInBytes;
    return STATUS_SUCCESS;
}

NTSTATUS
NtCreateSection (
    OUT PHANDLE SectionHandle,
    IN ACCESS_MASK DesiredAccess,
    IN POBJECT_ATTRIBUTES ObjectAttributes OPTIONAL,
    IN PLARGE_INTEGER MaximumSize OPTIONAL,
    IN ULONG SectionPageProtection,
    IN ULONG AllocationAttributes,
    IN HANDLE FileHandle OPTIONAL
    )
{
    if (!MmSectionObjectType) return STATUS_UNSUCCESSFUL;
    if (!SectionHandle) return STATUS_INVALID_PARAMETER;

    KPROCESSOR_MODE PrevMode = KeGetPreviousMode();
    LARGE_INTEGER CapturedMaxSize;
    CapturedMaxSize.QuadPart = 0;
    if (PrevMode == UserMode) {
        if (!MmArm64ValidateUserBuffer(SectionHandle, sizeof(HANDLE), TRUE)) {
            return STATUS_ACCESS_VIOLATION;
        }
        if (MaximumSize) {
            if (!MmArm64ValidateUserBuffer(MaximumSize, sizeof(LARGE_INTEGER), FALSE)) {
                return STATUS_ACCESS_VIOLATION;
            }
            CapturedMaxSize = *MaximumSize;
        }
    } else if (MaximumSize) {
        CapturedMaxSize = *MaximumSize;
    }

    PARM64_SECTION Sec = NULL;
    NTSTATUS st = ObCreateObject(PrevMode, MmSectionObjectType, ObjectAttributes,
                                 PrevMode, NULL, sizeof(ARM64_SECTION), 0, 0, (PVOID *)&Sec);
    if (!NT_SUCCESS(st)) return st;
    RtlZeroMemory(Sec, sizeof(ARM64_SECTION));
    Sec->FirstPfn = 0xFFFFFFFF;
    Sec->IsBased = (BOOLEAN)((AllocationAttributes & SEC_BASED) != 0);
    Sec->NtSection.Segment = &Sec->NtSegment;
    Sec->NtSegment.ControlArea = &Sec->NtControlArea;
    Sec->NtControlArea.FilePointer = &gDummySectionFileObj;

    if (FileHandle != NULL) {
        extern POBJECT_TYPE IoFileObjectType;
        PFILE_OBJECT FileObj = NULL;
        ACCESS_MASK fileAccess = (AllocationAttributes & SEC_IMAGE) ? FILE_EXECUTE : FILE_READ_DATA;
        st = ObReferenceObjectByHandle(FileHandle, fileAccess, IoFileObjectType,
                                       PrevMode, (PVOID *)&FileObj, NULL);
        if (!NT_SUCCESS(st)) {
            ObDereferenceObject(Sec);
            return st;
        }
        ULONG file_size = 0;
        if (!BootVolGetFileSizeForSection(FileObj, &file_size)) {
            ObDereferenceObject(FileObj);
            ObDereferenceObject(Sec);
            return STATUS_INVALID_IMAGE_FORMAT;
        }
        Sec->FileObj = FileObj;
        Sec->NtControlArea.FilePointer = FileObj;

        if (AllocationAttributes & SEC_IMAGE) {
            st = load_pe64_streaming(FileObj, file_size, Sec);
            if (!NT_SUCCESS(st)) {
                ObDereferenceObject(Sec);
                return st;
            }
        } else {
            ULONGLONG sz64 = CapturedMaxSize.QuadPart ? (ULONGLONG)CapturedMaxSize.QuadPart : (ULONGLONG)file_size;
            if (sz64 == 0) {
                ObDereferenceObject(Sec);
                return STATUS_MAPPED_FILE_SIZE_ZERO;
            }
            ULONGLONG pages64 = (sz64 + PAGE_SIZE - 1ULL) >> PAGE_SHIFT;
            if (pages64 > MAX_DATA_SECTION_PAGES) {
                ObDereferenceObject(Sec);
                return STATUS_NO_MEMORY;
            }
            ULONG sz = (ULONG)sz64;
            ULONG pages = (ULONG)pages64;
            st = alloc_section_pages(Sec, pages);
            if (!NT_SUCCESS(st)) { ObDereferenceObject(Sec); return st; }

            /* Stream file contents in 32 KB bursts into section PFNs via kmap */
            PUCHAR ioBuf = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, 32768UL, 'dSmM');
            if (!ioBuf) { ObDereferenceObject(Sec); return STATUS_NO_MEMORY; }
            ULONG copy_rem = (file_size < sz) ? file_size : sz;
            ULONG file_off = 0;
            while (copy_rem > 0) {
                ULONG chunk = (copy_rem > 32768UL) ? 32768UL : copy_rem;
                ULONG got = 0;
                NTSTATUS rst = BootVolReadFileForSection(FileObj, file_off, ioBuf, chunk, &got);
                if (!NT_SUCCESS(rst) && rst != STATUS_END_OF_FILE) {
                    ExFreePool(ioBuf);
                    ObDereferenceObject(Sec);
                    return rst;
                }
                if (got == 0) break;
                ULONG written = 0;
                while (written < got) {
                    ULONG abs_off = file_off + written;
                    ULONG pg = abs_off >> PAGE_SHIFT;
                    ULONG poff = abs_off & (PAGE_SIZE - 1);
                    ULONG pchunk = got - written;
                    if (pchunk > PAGE_SIZE - poff) pchunk = PAGE_SIZE - poff;
                    kmap_write_pfn(section_get_pfn(Sec, pg), poff, ioBuf + written, pchunk, FALSE);
                    written += pchunk;
                }
                file_off += got;
                copy_rem -= got;
            }
            ExFreePool(ioBuf);

            ULONG baseProt = SectionPageProtection & 0xFF;
            if (baseProt == PAGE_READWRITE || baseProt == PAGE_EXECUTE_READWRITE) {
                Sec->WritableFile = TRUE;
                Sec->FileDataBytes = sz;
            }
        }
    } else {
        ULONGLONG sz64 = CapturedMaxSize.QuadPart ? (ULONGLONG)CapturedMaxSize.QuadPart : (ULONGLONG)PAGE_SIZE;
        ULONGLONG pages64 = (sz64 + PAGE_SIZE - 1ULL) >> PAGE_SHIFT;
        if (pages64 == 0) pages64 = 1;
        if (pages64 > MAX_DATA_SECTION_PAGES) {
            ObDereferenceObject(Sec);
            return STATUS_NO_MEMORY;
        }
        st = alloc_section_pages(Sec, (ULONG)pages64);
        if (!NT_SUCCESS(st)) { ObDereferenceObject(Sec); return st; }
    }

    st = ObInsertObject(Sec, NULL, DesiredAccess, 0, NULL, SectionHandle);
    return st;
}

NTSTATUS
NtOpenSection (
    OUT PHANDLE SectionHandle,
    IN ACCESS_MASK DesiredAccess,
    IN POBJECT_ATTRIBUTES ObjectAttributes
    )
{
    return ObOpenObjectByName(ObjectAttributes, MmSectionObjectType, KeGetPreviousMode(),
                              NULL, DesiredAccess, NULL, SectionHandle);
}

NTSTATUS
NtQuerySection (
    IN HANDLE SectionHandle,
    IN SECTION_INFORMATION_CLASS SectionInformationClass,
    OUT PVOID SectionInformation,
    IN ULONG SectionInformationLength,
    OUT PULONG ReturnLength OPTIONAL
    )
{
    PARM64_SECTION Sec = NULL;
    NTSTATUS st = ObReferenceObjectByHandle(SectionHandle, SECTION_QUERY, MmSectionObjectType,
                                            KeGetPreviousMode(), (PVOID *)&Sec, NULL);
    if (!NT_SUCCESS(st)) return st;

    if (SectionInformationClass == SectionBasicInformation &&
        SectionInformationLength >= sizeof(SECTION_BASIC_INFORMATION)) {
        PSECTION_BASIC_INFORMATION bi = (PSECTION_BASIC_INFORMATION)SectionInformation;
        RtlZeroMemory(bi, sizeof(*bi));
        bi->BaseAddress = (PVOID)Sec->LastMappedBase;
        bi->AllocationAttributes = Sec->IsImage ? SEC_IMAGE : (Sec->IsBased ? (SEC_BASED | SEC_COMMIT) : SEC_COMMIT);
        bi->MaximumSize.QuadPart = Sec->SizeInBytes;
        if (ReturnLength) *ReturnLength = sizeof(*bi);
        ObDereferenceObject(Sec);
        return STATUS_SUCCESS;
    }

    if (SectionInformationClass == SectionImageInformation &&
        SectionInformationLength >= sizeof(SECTION_IMAGE_INFORMATION)) {
        PSECTION_IMAGE_INFORMATION ii = (PSECTION_IMAGE_INFORMATION)SectionInformation;
        RtlZeroMemory(ii, sizeof(*ii));
        /* Use actual mapped/relocated base (Sec->LastMappedBase) so relocated EXEs start at the right PC! */
        ULONG_PTR actual_base = Sec->LastMappedBase ? Sec->LastMappedBase : Sec->PreferredBase;
        ii->TransferAddress = (PVOID)(actual_base + Sec->EntryPointRva);
        ii->MaximumStackSize = Sec->StackReserve ? Sec->StackReserve : 0x40000;
        ii->CommittedStackSize = Sec->StackCommit ? Sec->StackCommit : 0x10000;
        ii->SubSystemType = Sec->SubSystemType;
        ii->SubSystemVersion = (50 << 16) | 3; /* Major=3 (low 16), Minor=50 (high 16) */
        ii->ImageCharacteristics = Sec->ImageCharacteristics;
        ii->Machine = Sec->Machine;
        if (ReturnLength) *ReturnLength = sizeof(*ii);
        ObDereferenceObject(Sec);
        return STATUS_SUCCESS;
    }

    ObDereferenceObject(Sec);
    return STATUS_INVALID_INFO_CLASS;
}

/* COW-clone a mapped image page in process `l1` if it is still sharing the backing section PFN,
 * returning the writable private PFN (called under gMmPtLock). */
static ULONG ensure_private_reloc_page(ULONGLONG l1, ULONG_PTR page_va, PARM64_SECTION Sec, ULONG pg_idx) {
    ULONGLONG pte = pt_lookup_pte(l1, page_va);
    if ((pte & PT_VALID) && (pte & PT_SW_PRIVATE)) {
        return pa_to_pfn(pte & PT_PA_MASK);
    }
    ULONG old_pfn = (pte & PT_VALID) ? pa_to_pfn(pte & PT_PA_MASK) : section_get_pfn(Sec, pg_idx);
    ULONG new_pfn = alloc_user_page();
    if (new_pfn == 0xFFFFFFFF) return 0xFFFFFFFF;
    if (old_pfn != 0xFFFFFFFF) {
        kmap_copy_page(new_pfn, old_pfn, FALSE);
    }
    ULONGLONG keep_attrs = (pte & PT_VALID)
                           ? (pte & ~(PT_PA_MASK | PT_VALID | PT_PAGE | PT_AF))
                           : protect_to_arm64_attrs(PAGE_READONLY, TRUE);
    pt_map_4kb(l1, page_va, pfn_to_pa(new_pfn), keep_attrs | PT_SW_PRIVATE);
    return new_pfn;
}

/* Apply PE32+ base relocations directly into COW-cloned pages of a mapped process view (under gMmPtLock). */
static VOID relocate_mapped_pe64(ULONGLONG l1, ULONG_PTR view_va, PARM64_SECTION Sec) {
    LONGLONG delta = (LONGLONG)view_va - (LONGLONG)Sec->PreferredBase;
    if (delta == 0) return;

    /* 1. Update nt->OptionalHeader.ImageBase in this process's private copy of PE header page(s) */
    {
        IMAGE_DOS_HEADER dos;
        if (sec_read_bytes(Sec, 0, &dos, sizeof(dos)) && dos.e_magic == IMAGE_DOS_SIGNATURE) {
            ULONG ib_rva = (ULONG)dos.e_lfanew + FIELD_OFFSET(IMAGE_NT_HEADERS, OptionalHeader) +
                           FIELD_OFFSET(IMAGE_OPTIONAL_HEADER64, ImageBase);
            if (ib_rva + sizeof(ULONGLONG) <= Sec->SizeInBytes) {
                ULONG pg = ib_rva >> PAGE_SHIFT;
                ULONG off = ib_rva & (PAGE_SIZE - 1);
                ULONG pfn = ensure_private_reloc_page(l1, view_va + ((ULONG_PTR)pg << PAGE_SHIFT), Sec, pg);
                if (pfn != 0xFFFFFFFF) {
                    ULONGLONG new_base = (ULONGLONG)view_va;
                    if (off + sizeof(ULONGLONG) <= PAGE_SIZE) {
                        kmap_write_pfn(pfn, off, &new_base, sizeof(new_base), FALSE);
                    } else {
                        ULONG first = PAGE_SIZE - off;
                        kmap_write_pfn(pfn, off, &new_base, first, FALSE);
                        ULONG pfn2 = ensure_private_reloc_page(l1, view_va + ((ULONG_PTR)(pg + 1) << PAGE_SHIFT), Sec, pg + 1);
                        if (pfn2 != 0xFFFFFFFF) {
                            kmap_write_pfn(pfn2, 0, ((const UCHAR *)&new_base) + first, sizeof(new_base) - first, FALSE);
                        }
                    }
                }
            }
        }
    }

    if (!Sec->RelocRva || !Sec->RelocSize || Sec->RelocRva >= Sec->SizeInBytes) return;

    ULONG off = 0;
    while (off + sizeof(IMAGE_BASE_RELOCATION) <= Sec->RelocSize) {
        IMAGE_BASE_RELOCATION blk;
        if (!sec_read_bytes(Sec, Sec->RelocRva + off, &blk, sizeof(blk))) break;
        if (blk.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || off + blk.SizeOfBlock > Sec->RelocSize) break;
        ULONG cnt = (blk.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2UL;
        ULONG ent_rva = Sec->RelocRva + off + sizeof(IMAGE_BASE_RELOCATION);

        for (ULONG j = 0; j < cnt; j++) {
            USHORT ent = 0;
            if (!sec_read_bytes(Sec, ent_rva + j * 2UL, &ent, sizeof(ent))) break;
            USHORT type = ent >> 12;
            USHORT roff = ent & 0x0FFFU;
            if (type != IMAGE_REL_BASED_DIR64 && type != IMAGE_REL_BASED_HIGHLOW) continue;

            ULONG target_rva = blk.VirtualAddress + roff;
            ULONG val_sz = (type == IMAGE_REL_BASED_DIR64) ? 8UL : 4UL;
            if (target_rva + val_sz > Sec->SizeInBytes) continue;

            ULONG pg = target_rva >> PAGE_SHIFT;
            ULONG poff = target_rva & (PAGE_SIZE - 1);
            ULONG pfn0 = ensure_private_reloc_page(l1, view_va + ((ULONG_PTR)pg << PAGE_SHIFT), Sec, pg);
            if (pfn0 == 0xFFFFFFFF) continue;

            if (poff + val_sz <= PAGE_SIZE) {
                if (type == IMAGE_REL_BASED_DIR64) {
                    ULONGLONG v = 0;
                    kmap_read_pfn(pfn0, poff, &v, 8);
                    v = (ULONGLONG)((LONGLONG)v + delta);
                    kmap_write_pfn(pfn0, poff, &v, 8, FALSE);
                } else {
                    ULONG v = 0;
                    kmap_read_pfn(pfn0, poff, &v, 4);
                    v = (ULONG)((LONGLONG)v + delta);
                    kmap_write_pfn(pfn0, poff, &v, 4, FALSE);
                }
            } else {
                /* Unaligned relocation straddling 4KB page boundary */
                ULONG pfn1 = ensure_private_reloc_page(l1, view_va + ((ULONG_PTR)(pg + 1) << PAGE_SHIFT), Sec, pg + 1);
                if (pfn1 == 0xFFFFFFFF) continue;
                UCHAR buf[8];
                ULONG first = PAGE_SIZE - poff;
                kmap_read_pfn(pfn0, poff, buf, first);
                kmap_read_pfn(pfn1, 0, buf + first, val_sz - first);
                if (type == IMAGE_REL_BASED_DIR64) {
                    ULONGLONG v = *(ULONGLONG *)buf;
                    v = (ULONGLONG)((LONGLONG)v + delta);
                    *(ULONGLONG *)buf = v;
                } else {
                    ULONG v = *(ULONG *)buf;
                    v = (ULONG)((LONGLONG)v + delta);
                    *(ULONG *)buf = v;
                }
                kmap_write_pfn(pfn0, poff, buf, first, FALSE);
                kmap_write_pfn(pfn1, 0, buf + first, val_sz - first, FALSE);
            }
        }
        off += blk.SizeOfBlock;
    }
}

static ULONG image_page_win32_protect(UCHAR flg, BOOLEAN allow_rdata_cow) {
    if (flg & IMG_PG_SHARED) {
        return (flg & IMG_PG_EXEC) ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
    }
    if (flg & IMG_PG_WRITE) {
        return (flg & IMG_PG_EXEC) ? PAGE_EXECUTE_WRITECOPY : PAGE_WRITECOPY;
    }
    if (flg & IMG_PG_EXEC) {
        return PAGE_EXECUTE_READ;
    }
    /* Legacy 1994 NT 3.5 DLLs (< 4 GB base, e.g. WINSRV.DLL) occasionally mutate C string
     * literals in-place that Clang places in .rdata. Map those shared RO with COW fallback
     * (zero extra RAM unless actually written); modern 64-bit PE32+ .rdata stays strict RO. */
    return allow_rdata_cow ? PAGE_WRITECOPY : PAGE_READONLY;
}

NTSTATUS
MmMapViewOfSection (
    IN PVOID SectionToMap,
    IN PEPROCESS Process,
    IN OUT PVOID *CapturedBase,
    IN ULONG ZeroBits,
    IN ULONG CommitSize,
    IN OUT PLARGE_INTEGER SectionOffset,
    IN OUT PULONG CapturedViewSize,
    IN SECTION_INHERIT InheritDisposition,
    IN ULONG AllocationType,
    IN ULONG Protect
    )
{
    (VOID)CommitSize; (VOID)InheritDisposition;
    PARM64_SECTION Sec = (PARM64_SECTION)SectionToMap;
    if (!Sec || Sec->NumPages == 0 || (Sec->FirstPfn == 0xFFFFFFFF && !Sec->PagePfns)) {
        return STATUS_INVALID_PARAMETER;
    }

    ULONG off_bytes = (SectionOffset && !Sec->IsImage) ? (SectionOffset->LowPart & ~(PAGE_SIZE - 1)) : 0;
    ULONG off_pages = off_bytes >> PAGE_SHIFT;
    if (off_pages >= Sec->NumPages) {
        return STATUS_INVALID_VIEW_SIZE;
    }

    ULONG max_view_pages = Sec->NumPages - off_pages;
    ULONG req_view_bytes = (CapturedViewSize && !Sec->IsImage) ? *CapturedViewSize : 0;
    ULONG view_pages = req_view_bytes ? ((req_view_bytes + PAGE_SIZE - 1) >> PAGE_SHIFT) : max_view_pages;
    if (view_pages == 0) view_pages = 1;
    if (view_pages > max_view_pages) view_pages = max_view_pages;
    SIZE_T view_bytes = (SIZE_T)view_pages << PAGE_SHIFT;

    ULONGLONG l1 = get_process_l1_phys(Process);
    ULONG_PTR va = CapturedBase ? ((ULONG_PTR)(*CapturedBase) & ~(ULONG_PTR)(PAGE_SIZE - 1)) : 0;

    PARM64_MAPPED_VIEW mv = (PARM64_MAPPED_VIEW)ExAllocatePoolWithTag(NonPagedPool, sizeof(ARM64_MAPPED_VIEW), 'vMmM');
    if (!mv) return STATUS_NO_MEMORY;

    NTSTATUS refSt = ObReferenceObjectByPointer(Sec, 0, MmSectionObjectType, KernelMode);
    if (!NT_SUCCESS(refSt)) {
        ExFreePool(mv);
        return refSt;
    }

    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    PARM64_PROC_MM pmm = proc_mm_get(l1, TRUE);
    if (!pmm) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        ExFreePool(mv);
        ObDereferenceObject(Sec);
        return STATUS_NO_MEMORY;
    }

    BOOLEAN top_down = (BOOLEAN)((AllocationType & MEM_TOP_DOWN) != 0);

    if (va != 0) {
        ULONG_PTR end_va = va + view_bytes;
        if (!is_valid_user_va_range(va, end_va, FALSE) || !vad_range_is_free(pmm, va, end_va)) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            ExFreePool(mv);
            ObDereferenceObject(Sec);
            return STATUS_CONFLICTING_ADDRESSES;
        }
    } else {
        /* 1. Try PreferredBase (supports BOTH low < 2 GB AND native 64-bit 0x140000000/0x180000000!) */
        if ((Sec->IsImage || Sec->IsBased) && Sec->PreferredBase != 0) {
            ULONG_PTR pb = Sec->PreferredBase & ~(ULONG_PTR)(PAGE_SIZE - 1);
            if (is_valid_user_va_range(pb, pb + view_bytes, FALSE) &&
                (pb >= MM_ARM64_HIGH_USER_START || (pb + view_bytes) <= MM_ARM64_TEB_BOTTOM) &&
                vad_range_is_free(pmm, pb, pb + view_bytes)) {
                va = pb;
            }
        }
        /* 2. Otherwise search appropriate VA space */
        if (va == 0) {
            if (Sec->IsBased) {
                va = vad_find_free_va(pmm, 0x50000000ULL, 0x5E000000ULL, view_bytes, 0x10000ULL, FALSE);
                if (va == 0) {
                    va = vad_find_free_va(pmm, 0x0000000200000000ULL, MM_ARM64_HIGH_USER_END,
                                          view_bytes, 0x10000ULL, FALSE);
                }
                if (va != 0 && Sec->PreferredBase == 0) {
                    Sec->PreferredBase = va;
                }
            } else if (ZeroBits != 0) {
                va = vad_find_free_va(pmm, 0x20000000ULL, MM_ARM64_TEB_BOTTOM, view_bytes, 0x10000ULL, top_down);
                if (va == 0) {
                    va = vad_find_free_va(pmm, 0x00020000ULL, MM_ARM64_TEB_BOTTOM, view_bytes, 0x10000ULL, top_down);
                }
            } else if (Sec->IsImage && (Sec->PreferredBase >= MM_ARM64_HIGH_USER_START || view_bytes > 64ULL * 1024 * 1024)) {
                /* Large or native-64-bit PE32+ image: map in 508 GB high user space */
                va = vad_find_free_va(pmm, 0x0000000180000000ULL, MM_ARM64_HIGH_USER_END,
                                      view_bytes, 0x10000ULL, top_down);
            } else if (!top_down && view_bytes <= 16ULL * 1024 * 1024) {
                /* Small legacy DLL or shared section: try low space first, then high 508 GB space */
                va = vad_find_free_va(pmm, 0x20000000ULL, 0x4E000000ULL, view_bytes, 0x10000ULL, FALSE);
                if (va == 0) {
                    va = vad_find_free_va(pmm, 0x0000000200000000ULL, MM_ARM64_HIGH_USER_END,
                                          view_bytes, 0x10000ULL, FALSE);
                }
            } else {
                va = vad_find_free_va(pmm, 0x0000000200000000ULL, MM_ARM64_HIGH_USER_END,
                                      view_bytes, 0x10000ULL, top_down);
            }
            if (va == 0) {
                KeReleaseSpinLock(&gMmPtLock, OldIrql);
                ExFreePool(mv);
                ObDereferenceObject(Sec);
                return STATUS_NO_MEMORY;
            }
        }
    }

    BOOLEAN flush_icache = FALSE;

    if (Sec->IsImage) {
        /* Record actual mapped/relocated base so NtQuerySection(SectionImageInformation) is always exact! */
        Sec->LastMappedBase = va;

        /* Map backing PFNs directly:
         *   - RO .text/.rdata -> shared RX/R across processes (ZERO copies!)
         *   - Writable .data/IAT -> COW (shared RO until first write, then private!)
         *   - Sparse .bss (PFN == 0xFFFFFFFF) -> unmapped demand-zero!
         *   - IMAGE_SCN_MEM_SHARED -> direct shared RW! */
        ULONG run_start = 0;
        ULONG run_prot = 0;
        BOOLEAN allow_rdata_cow = (BOOLEAN)(Sec->PreferredBase < MM_ARM64_HIGH_USER_START);
        for (ULONG p = 0; p < view_pages; p++) {
            UCHAR flg = Sec->PageFlags ? Sec->PageFlags[p] : (IMG_PG_READ | IMG_PG_WRITE | IMG_PG_EXEC);
            ULONG win_prot = image_page_win32_protect(flg, allow_rdata_cow);
            if (flg & IMG_PG_EXEC) flush_icache = TRUE;

            ULONG pfn = section_get_pfn(Sec, p);
            if (pfn != 0xFFFFFFFF) {
                ULONGLONG attrs = protect_to_arm64_attrs(win_prot, TRUE);
                if (!pt_map_4kb(l1, va + ((ULONG_PTR)p << PAGE_SHIFT), pfn_to_pa(pfn), attrs)) {
                    BOOLEAN dummy = FALSE;
                    unmap_and_free_private_range(l1, va, va + ((ULONG_PTR)p << PAGE_SHIFT), &dummy);
                    KeReleaseSpinLock(&gMmPtLock, OldIrql);
                    ExFreePool(mv);
                    ObDereferenceObject(Sec);
                    return STATUS_NO_MEMORY;
                }
            }

            if (p == 0) {
                run_start = 0;
                run_prot = win_prot;
            } else if (win_prot != run_prot) {
                ARM64_VAD iv;
                RtlZeroMemory(&iv, sizeof(iv));
                iv.StartVa        = va + ((ULONG_PTR)run_start << PAGE_SHIFT);
                iv.EndVa          = va + ((ULONG_PTR)p << PAGE_SHIFT);
                iv.AllocBase      = va;
                iv.AllocProtect   = PAGE_EXECUTE_WRITECOPY;
                iv.Protect        = run_prot;
                iv.State          = MEM_COMMIT;
                iv.Type           = VAD_TYPE_IMAGE;
                iv.Section        = Sec;
                iv.SectionPageOff = run_start;
                vad_insert(pmm, &iv);
                run_start = p;
                run_prot = win_prot;
            }
        }
        /* Final VAD slice of image */
        {
            ARM64_VAD iv;
            RtlZeroMemory(&iv, sizeof(iv));
            iv.StartVa        = va + ((ULONG_PTR)run_start << PAGE_SHIFT);
            iv.EndVa          = va + ((ULONG_PTR)view_pages << PAGE_SHIFT);
            iv.AllocBase      = va;
            iv.AllocProtect   = PAGE_EXECUTE_WRITECOPY;
            iv.Protect        = run_prot;
            iv.State          = MEM_COMMIT;
            iv.Type           = VAD_TYPE_IMAGE;
            iv.Section        = Sec;
            iv.SectionPageOff = run_start;
            vad_insert(pmm, &iv);
        }

        /* Apply base relocations into COW-cloned private pages only if va != PreferredBase */
        if (va != Sec->PreferredBase) {
            relocate_mapped_pe64(l1, va, Sec);
        }
    } else {
        /* Non-image (shared/LPC/file/Skia DIB) section: map exact shared physical PFNs across processes! */
        ULONGLONG attrs = protect_to_arm64_attrs(Protect, TRUE);
        BOOLEAN inacc = protect_needs_inaccessible_pte(Protect);
        if (protect_is_executable(Protect)) flush_icache = TRUE;

        for (ULONG p = 0; p < view_pages; p++) {
            ULONG pfn = section_get_pfn(Sec, off_pages + p);
            if (pfn == 0xFFFFFFFF) continue;
            BOOLEAN ok = inacc
                         ? pt_set_raw_pte(l1, va + ((ULONG_PTR)p << PAGE_SHIFT), pfn_to_pa(pfn) | PT_SW_BACKED)
                         : pt_map_4kb(l1, va + ((ULONG_PTR)p << PAGE_SHIFT), pfn_to_pa(pfn), attrs);
            if (!ok) {
                BOOLEAN dummy = FALSE;
                unmap_and_free_private_range(l1, va, va + ((ULONG_PTR)p << PAGE_SHIFT), &dummy);
                KeReleaseSpinLock(&gMmPtLock, OldIrql);
                ExFreePool(mv);
                ObDereferenceObject(Sec);
                return STATUS_NO_MEMORY;
            }
        }

        ARM64_VAD dv;
        RtlZeroMemory(&dv, sizeof(dv));
        dv.StartVa        = va;
        dv.EndVa          = va + view_bytes;
        dv.AllocBase      = va;
        dv.AllocProtect   = Protect;
        dv.Protect        = Protect;
        dv.State          = MEM_COMMIT;
        dv.Type           = VAD_TYPE_MAPPED;
        dv.Section        = Sec;
        dv.SectionPageOff = off_pages;
        vad_insert(pmm, &dv);
    }

    /* Pin Sec alive for the lifetime of this mapped view */
    mv->BaseVa  = va;
    mv->EndVa   = va + view_bytes;
    mv->Section = Sec;
    mv->Next    = pmm->Views;
    pmm->Views  = mv;

    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    if (flush_icache) HalSweepIcache();
    KeFlushCurrentTb();

    if (CapturedBase) *CapturedBase = (PVOID)va;
    if (SectionOffset && !Sec->IsImage) {
        SectionOffset->LowPart = off_bytes;
        SectionOffset->HighPart = 0;
    }
    if (CapturedViewSize) *CapturedViewSize = (ULONG)view_bytes;
    return STATUS_SUCCESS;
}

NTSTATUS
NtMapViewOfSection (
    IN HANDLE SectionHandle,
    IN HANDLE ProcessHandle,
    IN OUT PVOID *BaseAddress,
    IN ULONG ZeroBits,
    IN ULONG CommitSize,
    IN OUT PLARGE_INTEGER SectionOffset OPTIONAL,
    IN OUT PULONG ViewSize,
    IN SECTION_INHERIT InheritDisposition,
    IN ULONG AllocationType,
    IN ULONG Protect
    )
{
    if (!BaseAddress || !ViewSize) return STATUS_INVALID_PARAMETER;
    KPROCESSOR_MODE PrevMode = KeGetPreviousMode();
    PVOID CapturedBase = NULL;
    ULONG CapturedViewSize = 0;
    LARGE_INTEGER CapturedOffset;
    CapturedOffset.QuadPart = 0;

    if (PrevMode == UserMode) {
        if (!MmArm64ValidateUserBuffer(BaseAddress, sizeof(PVOID), TRUE) ||
            !MmArm64ValidateUserBuffer(ViewSize, sizeof(ULONG), TRUE) ||
            (SectionOffset && !MmArm64ValidateUserBuffer(SectionOffset, sizeof(LARGE_INTEGER), TRUE))) {
            return STATUS_ACCESS_VIOLATION;
        }
    }
    CapturedBase = *BaseAddress;
    CapturedViewSize = *ViewSize;
    if (SectionOffset) CapturedOffset = *SectionOffset;

    PARM64_SECTION Sec = NULL;
    PEPROCESS Proc = NULL;
    BOOLEAN Deref = FALSE;
    ULONG baseProt = Protect & 0xFF;
    ACCESS_MASK secAccess;
    if (baseProt == PAGE_EXECUTE) {
        secAccess = SECTION_MAP_EXECUTE;
    } else if (baseProt == PAGE_EXECUTE_READ || baseProt == PAGE_EXECUTE_WRITECOPY) {
        secAccess = SECTION_MAP_EXECUTE | SECTION_MAP_READ;
    } else if (baseProt == PAGE_READWRITE) {
        secAccess = SECTION_MAP_WRITE;
    } else if (baseProt == PAGE_EXECUTE_READWRITE) {
        secAccess = SECTION_MAP_EXECUTE | SECTION_MAP_WRITE;
    } else {
        secAccess = SECTION_MAP_READ;
    }
    NTSTATUS st = ObReferenceObjectByHandle(SectionHandle, secAccess, MmSectionObjectType,
                                            PrevMode, (PVOID *)&Sec, NULL);
    if (!NT_SUCCESS(st)) return st;
    st = resolve_process_handle(ProcessHandle, PROCESS_VM_OPERATION, &Proc, &Deref);
    if (!NT_SUCCESS(st)) { ObDereferenceObject(Sec); return st; }

    st = MmMapViewOfSection(Sec, Proc, &CapturedBase, ZeroBits, CommitSize, &CapturedOffset, &CapturedViewSize,
                            InheritDisposition, AllocationType, Protect);
    if (NT_SUCCESS(st)) {
        *BaseAddress = CapturedBase;
        *ViewSize = CapturedViewSize;
        if (SectionOffset) *SectionOffset = CapturedOffset;
    }
    if (Deref) ObDereferenceObject(Proc);
    ObDereferenceObject(Sec);
    return st;
}

NTSTATUS MmUnmapViewOfSection(IN PEPROCESS Process, IN PVOID BaseAddress) {
    ULONG_PTR va = (ULONG_PTR)BaseAddress & ~(ULONG_PTR)(PAGE_SIZE - 1);
    if (!Process || !is_valid_user_va_range(va, va + PAGE_SIZE, FALSE)) return STATUS_NOT_MAPPED_VIEW;

    ULONGLONG l1 = get_process_l1_phys(Process);
    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    PARM64_PROC_MM pmm = proc_mm_get(l1, FALSE);
    if (!pmm) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        return STATUS_NOT_MAPPED_VIEW;
    }

    LONG idx = vad_find_index(pmm, va);
    if (idx < 0 || (pmm->Vads[idx].Type != VAD_TYPE_MAPPED &&
                    pmm->Vads[idx].Type != VAD_TYPE_IMAGE &&
                    pmm->Vads[idx].Type != VAD_TYPE_PHYS)) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        return STATUS_NOT_MAPPED_VIEW;
    }

    ULONG_PTR alloc_base = pmm->Vads[idx].AllocBase;
    ULONG_PTR view_end = pmm->Vads[idx].EndVa;
    /* Find full span sharing alloc_base */
    ULONG scan = vad_lower_bound(pmm, alloc_base);
    while (scan < pmm->VadCount && pmm->Vads[scan].AllocBase == alloc_base) {
        view_end = pmm->Vads[scan].EndVa;
        scan++;
    }

    BOOLEAN tlb_dirty = FALSE;
    unmap_and_free_private_range(l1, alloc_base, view_end, &tlb_dirty);
    vad_remove_range(pmm, alloc_base, view_end);

    /* Unlink pinned view section reference */
    PARM64_MAPPED_VIEW unlinked = NULL;
    PARM64_MAPPED_VIEW *pp = &pmm->Views;
    while (*pp) {
        if ((*pp)->BaseVa == alloc_base) {
            unlinked = *pp;
            *pp = unlinked->Next;
            break;
        }
        pp = &(*pp)->Next;
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    if (tlb_dirty) KeFlushCurrentTb();

    if (unlinked) {
        PARM64_SECTION sec = unlinked->Section;
        ExFreePool(unlinked);
        if (sec) {
            if (sec->WritableFile && sec->FileObj) {
                flush_writable_file_section(sec);
            }
            ObDereferenceObject(sec);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS NtUnmapViewOfSection(IN HANDLE ProcessHandle, IN PVOID BaseAddress) {
    PEPROCESS Proc = NULL;
    BOOLEAN Deref = FALSE;
    NTSTATUS st = resolve_process_handle(ProcessHandle, PROCESS_VM_OPERATION, &Proc, &Deref);
    if (!NT_SUCCESS(st)) return st;
    st = MmUnmapViewOfSection(Proc, BaseAddress);
    if (Deref) ObDereferenceObject(Proc);
    return st;
}

NTSTATUS MmMapViewInSystemCache(IN PVOID SectionToMap, OUT PVOID *CapturedBase, IN OUT PLARGE_INTEGER SectionOffset, IN OUT PULONG CapturedViewSize) {
    PARM64_SECTION Sec = (PARM64_SECTION)SectionToMap;
    if (!Sec || (Sec->FirstPfn == 0xFFFFFFFF && !Sec->PagePfns)) return STATUS_INVALID_PARAMETER;
    ULONG off = SectionOffset ? SectionOffset->LowPart : 0;
    if (off >= Sec->SizeInBytes) return STATUS_INVALID_PARAMETER;
    if (Sec->FirstPfn != 0xFFFFFFFF) {
        if (CapturedBase) *CapturedBase = (PUCHAR)pfn_to_kseg0(Sec->FirstPfn) + off;
    } else {
        /* Map non-contiguous section pages contiguously into System Cache VA (0xF0000000..0xF7FFFFFF) */
        static ULONG_PTR next_sys_va = 0xF0000000ULL;
        KIRQL OldIrql;
        KeAcquireSpinLock(&gMmPtLock, &OldIrql);
        if (next_sys_va + (ULONG_PTR)Sec->NumPages * PAGE_SIZE > 0xF8000000ULL) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            return STATUS_NO_MEMORY;
        }
        ULONG_PTR va = next_sys_va;
        next_sys_va += (ULONG_PTR)Sec->NumPages * PAGE_SIZE;
        ULONGLONG attrs = PT_ATTR_NORMAL | PT_SH_INNER | PT_AP_EL1_RW | PT_PXN | PT_UXN;
        for (ULONG p = 0; p < Sec->NumPages; p++) {
            pt_map_4kb(gKernelL1Phys, va + (ULONG_PTR)p * PAGE_SIZE, pfn_to_pa(Sec->PagePfns[p]), attrs);
        }
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        KeFlushCurrentTb();
        if (CapturedBase) *CapturedBase = (PUCHAR)va + off;
    }
    if (CapturedViewSize && (*CapturedViewSize == 0 || *CapturedViewSize > Sec->SizeInBytes - off)) {
        *CapturedViewSize = Sec->SizeInBytes - off;
    }
    ObReferenceObjectByPointer(Sec, 0, MmSectionObjectType, KernelMode);
    return STATUS_SUCCESS;
}

VOID MmUnmapViewInSystemCache(IN PVOID BaseAddress, IN PVOID SectionToUnmap) {
    (VOID)BaseAddress;
    if (SectionToUnmap) {
        ObDereferenceObject(SectionToUnmap);
    }
}

NTSTATUS MmMapViewInSystemSpace(IN PVOID Section, OUT PVOID *MappedBase, IN OUT PULONG ViewSize) {
    LARGE_INTEGER off; off.QuadPart = 0;
    return MmMapViewInSystemCache(Section, MappedBase, &off, ViewSize);
}

NTSTATUS MmUnmapViewInSystemSpace(IN PVOID MappedBase) { (VOID)MappedBase; return STATUS_SUCCESS; }
NTSTATUS NtExtendSection(IN HANDLE SectionHandle, IN OUT PLARGE_INTEGER NewSectionSize) { (VOID)SectionHandle; (VOID)NewSectionSize; return STATUS_SUCCESS; }

/* ============================================================================
 * Page Fault Handler: Demand-Zero, Copy-On-Write, One-Shot PAGE_GUARD & Stack Growth
 * ============================================================================ */

NTSTATUS MmArm64GetLastFaultStatus(VOID) {
    return gLastFaultStatus;
}

BOOLEAN MmArm64AccessFault(IN BOOLEAN StoreInstruction, IN PVOID VirtualAddress, IN KPROCESSOR_MODE PreviousMode) {
    (VOID)PreviousMode;
    MmPageFaultCount++;
    gLastFaultStatus = STATUS_ACCESS_VIOLATION;

    ULONG_PTR page_va = (ULONG_PTR)VirtualAddress & ~(ULONG_PTR)(PAGE_SIZE - 1);
    if (!is_valid_user_va_range(page_va, page_va + PAGE_SIZE, FALSE)) {
        return FALSE;
    }

    PEPROCESS Proc = PsGetCurrentProcess();
    ULONGLONG l1 = get_process_l1_phys(Proc);

    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    PARM64_PROC_MM pmm = proc_mm_get(l1, FALSE);
    if (!pmm) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        return FALSE;
    }

    BOOLEAN was_guard = FALSE;
    if (mm_materialize_page_locked(l1, pmm, page_va, StoreInstruction, &was_guard)) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        return TRUE;
    }

    if (was_guard) {
        /* One-shot PAGE_GUARD handling: clear PAGE_GUARD on this single page & make it accessible */
        LONG idx = vad_find_index(pmm, page_va);
        if (idx >= 0) {
            ULONG_PTR alloc_base = pmm->Vads[idx].AllocBase;
            ULONG cleared_prot = pmm->Vads[idx].Protect & ~PAGE_GUARD;
            if (vad_split_at(pmm, page_va) && vad_split_at(pmm, page_va + PAGE_SIZE)) {
                LONG pidx = vad_find_index(pmm, page_va);
                if (pidx >= 0) {
                    pmm->Vads[pidx].Protect = cleared_prot;
                    /* Materialize the page immediately so the next access succeeds */
                    mm_materialize_page_locked(l1, pmm, page_va, StoreInstruction, NULL);
                    vad_coalesce_from(pmm, (ULONG)pidx);
                }
            }

            /* Check if this guard page belongs to the current thread's stack -> transparent stack growth! */
            PKTHREAD Thread = KeGetCurrentThread();
            PTEB Teb = Thread ? (PTEB)Thread->Teb : NULL;
            if (Teb != NULL) {
                ULONGLONG teb_pte = pt_lookup_pte(l1, (ULONG_PTR)Teb & ~(ULONG_PTR)(PAGE_SIZE - 1));
                if (teb_pte & PT_VALID) {
                    ULONG teb_pfn = pa_to_pfn(teb_pte & PT_PA_MASK);
                    NT_TIB tib;
                    kmap_read_pfn(teb_pfn, 0, &tib, sizeof(tib));
                    ULONG_PTR stack_base  = (ULONG_PTR)tib.StackBase;
                    ULONG_PTR stack_limit = (ULONG_PTR)tib.StackLimit;
                    if (stack_base != 0 && page_va < stack_base && page_va >= alloc_base &&
                        (stack_base - page_va) <= (64ULL * 1024 * 1024) &&
                        (page_va < stack_limit || page_va == stack_limit - PAGE_SIZE)) {
                        /* Update TEB->NtTib.StackLimit and advance guard page down by 1 page if reserve allows */
                        tib.StackLimit = (PVOID)page_va;
                        kmap_write_pfn(teb_pfn, FIELD_OFFSET(NT_TIB, StackLimit),
                                       &tib.StackLimit, sizeof(tib.StackLimit), FALSE);

                        ULONG_PTR next_guard = page_va - PAGE_SIZE;
                        if (next_guard >= alloc_base + PAGE_SIZE) {
                            LONG gidx = vad_find_index(pmm, next_guard);
                            if (gidx >= 0 && pmm->Vads[gidx].AllocBase == alloc_base &&
                                pmm->Vads[gidx].State == MEM_RESERVE) {
                                if (vad_split_at(pmm, next_guard) && vad_split_at(pmm, next_guard + PAGE_SIZE)) {
                                    LONG ng = vad_find_index(pmm, next_guard);
                                    if (ng >= 0) {
                                        pmm->Vads[ng].State   = MEM_COMMIT;
                                        pmm->Vads[ng].Protect = PAGE_READWRITE | PAGE_GUARD;
                                    }
                                }
                            }
                        }
                        KeReleaseSpinLock(&gMmPtLock, OldIrql);
                        return TRUE;
                    }
                }
            }
        }
        gLastFaultStatus = STATUS_GUARD_PAGE_VIOLATION;
    }

    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    return FALSE;
}

NTSTATUS MmAccessFault(IN BOOLEAN StoreInstruction, IN PVOID VirtualAddress, IN KPROCESSOR_MODE PreviousMode) {
    return MmArm64AccessFault(StoreInstruction, VirtualAddress, PreviousMode)
           ? STATUS_SUCCESS : gLastFaultStatus;
}

/* ============================================================================
 * Physical / I/O Mapping, MDL, Cross-Process Copy, and Misc MM Exports
 * ============================================================================ */

static ULONGLONG mm_arm64_max_pa(VOID) {
    ULONGLONG tcr = 0;
    __asm__ volatile("mrs %0, tcr_el1" : "=r"(tcr));
    ULONG ips = (ULONG)((tcr >> 32) & 0x7ULL);
    static const UCHAR ips_bits[8] = { 32, 36, 40, 42, 44, 48, 52, 52 };
    ULONG bits = ips_bits[ips];
    return (bits >= 52) ? 0x000FFFFFFFFFFFFFULL : ((1ULL << bits) - 1ULL);
}

typedef struct _MM_IO_MAP_ENTRY {
    ULONGLONG PaStart;
    ULONGLONG PaEnd;
    ULONG_PTR VaStart;
    BOOLEAN   CacheEnable;
} MM_IO_MAP_ENTRY;

static MM_IO_MAP_ENTRY gIoMapCache[64];
static ULONG gIoMapCacheCount = 0;

PVOID MmMapIoSpace(IN PHYSICAL_ADDRESS PhysicalAddress, IN ULONG NumberOfBytes, IN BOOLEAN CacheEnable) {
    static ULONG_PTR next_io_va = 0xFF000000ULL;
    ULONGLONG pa_aligned = (ULONGLONG)PhysicalAddress.QuadPart & ~0xFFFULL;
    ULONG off = (ULONG)(PhysicalAddress.QuadPart & 0xFFFULL);
    ULONG pages = (NumberOfBytes + off + PAGE_SIZE - 1) >> PAGE_SHIFT;
    if (pages == 0) return NULL;
    ULONGLONG pa_last = pa_aligned + (((ULONGLONG)pages << PAGE_SHIFT) - 1ULL);
    if (pa_last < pa_aligned || pa_last > mm_arm64_max_pa()) {
        return NULL;
    }
    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    /* Reuse any existing permanent kernel I/O mapping that covers this PA range & caching mode */
    for (ULONG i = 0; i < gIoMapCacheCount; i++) {
        if (gIoMapCache[i].CacheEnable == CacheEnable &&
            pa_aligned >= gIoMapCache[i].PaStart &&
            pa_last <= gIoMapCache[i].PaEnd) {
            ULONG_PTR reuse_va = gIoMapCache[i].VaStart + (ULONG_PTR)(pa_aligned - gIoMapCache[i].PaStart) + off;
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            return (PVOID)reuse_va;
        }
    }
    if (next_io_va + (ULONG_PTR)pages * PAGE_SIZE > 0xFFDF0000ULL) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        return NULL;
    }
    ULONG_PTR va = next_io_va;
    next_io_va += (ULONG_PTR)pages * PAGE_SIZE;
    ULONGLONG attrs = (CacheEnable ? (PT_ATTR_NORMAL | PT_SH_INNER) : PT_ATTR_DEVICE) | PT_AP_EL1_RW | PT_PXN | PT_UXN;
    for (ULONG i = 0; i < pages; i++) {
        pt_map_4kb(gKernelL1Phys, va + (ULONG_PTR)i * PAGE_SIZE, pa_aligned + ((ULONGLONG)i << PAGE_SHIFT), attrs);
    }
    if (gIoMapCacheCount < 64) {
        gIoMapCache[gIoMapCacheCount].PaStart     = pa_aligned;
        gIoMapCache[gIoMapCacheCount].PaEnd       = pa_last;
        gIoMapCache[gIoMapCacheCount].VaStart     = va;
        gIoMapCache[gIoMapCacheCount].CacheEnable = CacheEnable;
        gIoMapCacheCount++;
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    KeFlushCurrentTb();
    return (PVOID)(va + off);
}

VOID MmUnmapIoSpace(IN PVOID BaseAddress, IN ULONG NumberOfBytes) { (VOID)BaseAddress; (VOID)NumberOfBytes; }

PHYSICAL_ADDRESS MmGetPhysicalAddress(IN PVOID BaseAddress) {
    PHYSICAL_ADDRESS pa;
    ULONG_PTR va = (ULONG_PTR)BaseAddress;
    if (va >= 0x80000000ULL && va < 0xA0000000ULL) {
        pa.QuadPart = (LONGLONG)(gRamBase + (va - 0x80000000ULL));
    } else {
        ULONGLONG pte = pt_lookup_pte(get_process_l1_phys(PsGetCurrentProcess()), va);
        pa.QuadPart = (pte & PT_VALID) ? (LONGLONG)((pte & PT_PA_MASK) | (va & 0xFFF)) : 0;
    }
    return pa;
}

BOOLEAN MmIsAddressValid(IN PVOID VirtualAddress) {
    ULONG_PTR va = (ULONG_PTR)VirtualAddress;
    if (va >= 0x80000000ULL && va < 0xA0000000ULL) return TRUE;
    return (BOOLEAN)((pt_lookup_pte(get_process_l1_phys(PsGetCurrentProcess()), va) & PT_VALID) != 0);
}

PVOID MmAllocateNonPagedPool(IN ULONG NumberOfBytes) { return ExAllocatePool(NonPagedPool, NumberOfBytes); }
VOID MmFreeNonPagedPool(IN PVOID BaseAddress) { ExFreePool(BaseAddress); }
PVOID MmAllocateContiguousMemory(IN ULONG NumberOfBytes, IN PHYSICAL_ADDRESS HighestAcceptableAddress) {
    (VOID)HighestAcceptableAddress;
    return MiAllocatePoolPages(NonPagedPool, NumberOfBytes);
}
VOID MmFreeContiguousMemory(IN PVOID BaseAddress) { MiFreePoolPages(BaseAddress); }
PVOID MmAllocateNonCachedMemory(IN ULONG NumberOfBytes) { return MiAllocatePoolPages(NonPagedPool, NumberOfBytes); }
VOID MmFreeNonCachedMemory(IN PVOID BaseAddress, IN ULONG NumberOfBytes) { (VOID)NumberOfBytes; MiFreePoolPages(BaseAddress); }

VOID MmBuildMdlForNonPagedPool(IN OUT PMDL MemoryDescriptorList) {
    if (!MemoryDescriptorList) return;
    MemoryDescriptorList->MdlFlags |= MDL_SOURCE_IS_NONPAGED_POOL;
    MemoryDescriptorList->MappedSystemVa = (PVOID)((PUCHAR)MemoryDescriptorList->StartVa + MemoryDescriptorList->ByteOffset);
}

VOID MmProbeAndLockPages(IN OUT PMDL MemoryDescriptorList, IN KPROCESSOR_MODE AccessMode, IN LOCK_OPERATION Operation) {
    (VOID)AccessMode; (VOID)Operation;
    if (!MemoryDescriptorList) return;
    MemoryDescriptorList->MdlFlags |= MDL_PAGES_LOCKED;
    MemoryDescriptorList->MappedSystemVa = (PVOID)((PUCHAR)MemoryDescriptorList->StartVa + MemoryDescriptorList->ByteOffset);
}

VOID MmUnlockPages(IN OUT PMDL MemoryDescriptorList) {
    if (MemoryDescriptorList) MemoryDescriptorList->MdlFlags &= ~MDL_PAGES_LOCKED;
}

PVOID MmMapLockedPages(IN PMDL MemoryDescriptorList, IN KPROCESSOR_MODE AccessMode) {
    (VOID)AccessMode;
    if (!MemoryDescriptorList) return NULL;
    MemoryDescriptorList->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
    if (!MemoryDescriptorList->MappedSystemVa) {
        MemoryDescriptorList->MappedSystemVa = (PVOID)((PUCHAR)MemoryDescriptorList->StartVa + MemoryDescriptorList->ByteOffset);
    }
    return MemoryDescriptorList->MappedSystemVa;
}

VOID MmUnmapLockedPages(IN PVOID BaseAddress, IN PMDL MemoryDescriptorList) {
    (VOID)BaseAddress;
    if (MemoryDescriptorList) MemoryDescriptorList->MdlFlags &= ~MDL_MAPPED_TO_SYSTEM_VA;
}

/* Misc MM routines referenced by INIT, PS, IO, CACHE, CONFIG, EX, SE */
NTSTATUS MmCheckSystemImage(IN HANDLE ImageFileHandle) { (VOID)ImageFileHandle; return STATUS_SUCCESS; }
NTSTATUS MmLoadSystemImage(IN PUNICODE_STRING ImageFileName, OUT PVOID *ImageBaseAddress, OUT PVOID *SectionPointer) {
    (VOID)ImageFileName; if (ImageBaseAddress) *ImageBaseAddress = NULL; if (SectionPointer) *SectionPointer = NULL;
    return STATUS_NOT_IMPLEMENTED;
}
NTSTATUS MmUnloadSystemImage(IN PVOID SectionPointer) { (VOID)SectionPointer; return STATUS_SUCCESS; }
VOID MmFreeDriverInitialization(IN PVOID SectionPointer) { (VOID)SectionPointer; }
PVOID MmLockPagableImageSection(IN PVOID AddressWithinSection) { return AddressWithinSection; }
PVOID MmLockPagableCodeSection(IN PVOID AddressWithinSection) { return AddressWithinSection; }
PVOID MmLockPagableDataSection(IN PVOID AddressWithinSection) { return AddressWithinSection; }
VOID MmUnlockPagableImageSection(IN PVOID ImageSectionHandle) { (VOID)ImageSectionHandle; }
VOID MmLockPagableSectionByHandle(IN PVOID ImageSectionHandle) { (VOID)ImageSectionHandle; }
VOID MmResetDriverPaging(IN PVOID AddressWithinSection) { (VOID)AddressWithinSection; }
VOID MmPageEntireDriver(IN PVOID AddressWithinSection) { (VOID)AddressWithinSection; }
NTSTATUS MmGrowKernelStack(IN PVOID CurrentStack) { (VOID)CurrentStack; return STATUS_SUCCESS; }
VOID MmOutSwapProcess(IN PKPROCESS Process) { (VOID)Process; }
VOID MmInSwapProcess(IN PKPROCESS Process) { (VOID)Process; }
VOID MmOutPageKernelStack(IN PKTHREAD Thread) { (VOID)Thread; }
VOID MmInPageKernelStack(IN PKTHREAD Thread) { (VOID)Thread; }
VOID MmWorkingSetManager(VOID) {}
NTSTATUS MmAdjustWorkingSetSize(IN ULONG Min, IN ULONG Max) { (VOID)Min; (VOID)Max; return STATUS_SUCCESS; }
BOOLEAN MmTrimAllSystemPagableMemory(IN BOOLEAN PurgeTransition) { (VOID)PurgeTransition; return FALSE; }
VOID MmSetAddressRangeModified(IN PVOID Address, IN ULONG Length) { (VOID)Address; (VOID)Length; }
BOOLEAN MmCheckCachedPageState(IN PVOID Address, IN BOOLEAN SetToZero) { (VOID)Address; (VOID)SetToZero; return TRUE; }
BOOLEAN MmFlushImageSection(IN PSECTION_OBJECT_POINTERS SectionObjectPointer, IN MMFLUSH_TYPE FlushType) { (VOID)SectionObjectPointer; (VOID)FlushType; return TRUE; }
BOOLEAN MmForceSectionClosed(IN PSECTION_OBJECT_POINTERS SectionObjectPointer, IN BOOLEAN DelayClose) { (VOID)SectionObjectPointer; (VOID)DelayClose; return TRUE; }
BOOLEAN MmCanFileBeTruncated(IN PSECTION_OBJECT_POINTERS SectionObjectPointer, IN PLARGE_INTEGER NewFileSize) { (VOID)SectionObjectPointer; (VOID)NewFileSize; return TRUE; }
BOOLEAN MmPurgeSection(IN PSECTION_OBJECT_POINTERS SectionObjectPointer, IN PLARGE_INTEGER Offset OPTIONAL, IN ULONG RegionSize) {
    (VOID)SectionObjectPointer; (VOID)Offset; (VOID)RegionSize; return TRUE;
}
NTSTATUS MmFlushSection(IN PSECTION_OBJECT_POINTERS SectionObjectPointer, IN PLARGE_INTEGER Offset OPTIONAL, IN ULONG RegionSize, OUT PIO_STATUS_BLOCK IoStatus) {
    (VOID)SectionObjectPointer; (VOID)Offset; (VOID)RegionSize;
    if (IoStatus) { IoStatus->Status = STATUS_SUCCESS; IoStatus->Information = 0; }
    return STATUS_SUCCESS;
}
NTSTATUS MmSetBankedSection(IN HANDLE ProcessHandle, IN PVOID VirtualAddress, IN ULONG BankLength, IN BOOLEAN ReadWriteBank, IN PVOID BankRoutine, IN PVOID Context) {
    (VOID)ProcessHandle; (VOID)VirtualAddress; (VOID)BankLength; (VOID)ReadWriteBank; (VOID)BankRoutine; (VOID)Context; return STATUS_NOT_IMPLEMENTED;
}
BOOLEAN MmDisableModifiedWriteOfSection(IN PSECTION_OBJECT_POINTERS SectionObjectPointer) { (VOID)SectionObjectPointer; return TRUE; }
NTSTATUS MmCreateSection(OUT PVOID *SectionObject, IN ACCESS_MASK DesiredAccess, IN POBJECT_ATTRIBUTES ObjectAttributes OPTIONAL, IN PLARGE_INTEGER MaximumSize, IN ULONG SectionPageProtection, IN ULONG AllocationAttributes, IN HANDLE FileHandle OPTIONAL, IN PFILE_OBJECT File OPTIONAL) {
    (VOID)SectionObject; (VOID)DesiredAccess; (VOID)ObjectAttributes; (VOID)MaximumSize;
    (VOID)SectionPageProtection; (VOID)AllocationAttributes; (VOID)FileHandle; (VOID)File;
    return STATUS_NOT_IMPLEMENTED;
}
NTSTATUS MmExtendSection(IN PVOID SectionToExtend, IN OUT PLARGE_INTEGER NewSectionSize, IN ULONG IgnoreFileSizeChecking) {
    (VOID)SectionToExtend; (VOID)NewSectionSize; (VOID)IgnoreFileSizeChecking; return STATUS_SUCCESS;
}
BOOLEAN MmShutdownSystem(IN BOOLEAN RebootPending) {
    (VOID)RebootPending;
    BootVolFlushAll();
    return TRUE;
}
NTSTATUS MmAssignProcessToJob(VOID) { return STATUS_SUCCESS; }
NTSTATUS MmGetSystemRoutineAddress(VOID) { return STATUS_NOT_IMPLEMENTED; }
NTSTATUS NtCreatePagingFile(IN PUNICODE_STRING PageFileName, IN PLARGE_INTEGER MinimumSize, IN PLARGE_INTEGER MaximumSize, IN ULONG Priority) {
    (VOID)PageFileName; (VOID)MinimumSize; (VOID)MaximumSize; (VOID)Priority; return STATUS_SUCCESS;
}
NTSTATUS MmGetPageFileInformation(OUT PVOID SystemInformation, IN ULONG SystemInformationLength, OUT PULONG Length) {
    (VOID)SystemInformation; (VOID)SystemInformationLength;
    if (Length) *Length = 0;
    return STATUS_SUCCESS;
}
NTSTATUS MmGetFileNameForSection(IN HANDLE Section, OUT PSTRING FileName) {
    (VOID)Section; (VOID)FileName; return STATUS_NOT_IMPLEMENTED;
}
VOID MmSetKernelDumpRange(IN PVOID DumpContext) { (VOID)DumpContext; }
NTSTATUS MmGetCrashDumpInformation(IN PSYSTEM_CRASH_DUMP_INFORMATION DumpInfo) { (VOID)DumpInfo; return STATUS_NOT_IMPLEMENTED; }
NTSTATUS MmGetCrashDumpStateInformation(IN PSYSTEM_CRASH_STATE_INFORMATION DumpInfo) { (VOID)DumpInfo; return STATUS_NOT_IMPLEMENTED; }
ULONG MmSizeOfMdl(IN PVOID Base, IN ULONG Length) {
    ULONG pages = (((ULONG_PTR)Base & (PAGE_SIZE - 1)) + Length + PAGE_SIZE - 1) >> PAGE_SHIFT;
    return sizeof(MDL) + pages * sizeof(ULONG);
}
PMDL MmCreateMdl(IN PMDL MemoryDescriptorList OPTIONAL, IN PVOID Base, IN ULONG Length) {
    ULONG sz = MmSizeOfMdl(Base, Length);
    PMDL mdl = MemoryDescriptorList ? MemoryDescriptorList : ExAllocatePool(NonPagedPool, sz);
    if (!mdl) return NULL;
    RtlZeroMemory(mdl, sz);
    mdl->Size = (CSHORT)sz;
    mdl->StartVa = (PVOID)((ULONG_PTR)Base & ~(ULONG_PTR)(PAGE_SIZE - 1));
    mdl->ByteOffset = (ULONG)((ULONG_PTR)Base & (PAGE_SIZE - 1));
    mdl->ByteCount = Length;
    return mdl;
}

/* Map a contiguous physical I/O / framebuffer range into a user process's EL0 address space.
 * Does NOT set PT_SW_PRIVATE so physical device/framebuffer memory is never freed on unmap/exit! */
NTSTATUS MmArm64MapPhysicalIntoProcess(
    IN PEPROCESS Process,
    IN ULONGLONG PhysBase,
    IN ULONG Length,
    IN OUT PVOID *VirtualAddress,
    IN BOOLEAN NonCacheable
    )
{
    if (!Process || !VirtualAddress || Length == 0) return STATUS_INVALID_PARAMETER;
    ULONGLONG pa_aligned = PhysBase & ~0xFFFULL;
    ULONG off = (ULONG)(PhysBase & 0xFFFULL);
    ULONG pages = (Length + off + PAGE_SIZE - 1) >> PAGE_SHIFT;
    SIZE_T view_bytes = (SIZE_T)pages << PAGE_SHIFT;
    ULONGLONG l1 = get_process_l1_phys(Process);

    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    PARM64_PROC_MM pmm = proc_mm_get(l1, TRUE);
    if (!pmm) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        return STATUS_NO_MEMORY;
    }

    ULONG_PTR va = ((ULONG_PTR)(*VirtualAddress)) & ~(ULONG_PTR)(PAGE_SIZE - 1);
    if (va != 0) {
        if (!is_valid_user_va_range(va, va + view_bytes, FALSE) || !vad_range_is_free(pmm, va, va + view_bytes)) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            return STATUS_CONFLICTING_ADDRESSES;
        }
    } else {
        va = vad_find_free_va(pmm, 0x60000000ULL, MM_ARM64_TEB_BOTTOM, view_bytes, 0x10000ULL, FALSE);
        if (va == 0) {
            va = vad_find_free_va(pmm, 0x0000000200000000ULL, MM_ARM64_HIGH_USER_END, view_bytes, 0x10000ULL, FALSE);
        }
        if (va == 0) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            return STATUS_NO_MEMORY;
        }
    }

    ULONGLONG attrs = (NonCacheable ? (PT_ATTR_NC | PT_SH_INNER) : PT_ATTR_DEVICE) |
                      PT_AP_EL0_RW | PT_PXN | PT_UXN;
    for (ULONG p = 0; p < pages; p++) {
        if (!pt_map_4kb(l1, va + ((ULONG_PTR)p << PAGE_SHIFT), pa_aligned + ((ULONGLONG)p << PAGE_SHIFT), attrs)) {
            for (ULONG k = 0; k < p; k++) {
                pt_unmap_4kb(l1, va + ((ULONG_PTR)k << PAGE_SHIFT));
            }
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            KeFlushCurrentTb();
            return STATUS_NO_MEMORY;
        }
    }

    ARM64_VAD pv;
    RtlZeroMemory(&pv, sizeof(pv));
    pv.StartVa      = va;
    pv.EndVa        = va + view_bytes;
    pv.AllocBase    = va;
    pv.AllocProtect = PAGE_READWRITE | PAGE_NOCACHE;
    pv.Protect      = PAGE_READWRITE | PAGE_NOCACHE;
    pv.State        = MEM_COMMIT;
    pv.Type         = VAD_TYPE_PHYS;
    vad_insert(pmm, &pv);

    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    KeFlushCurrentTb();
    *VirtualAddress = (PVOID)(va + off);
    return STATUS_SUCCESS;
}

NTSTATUS MmArm64UnmapPhysicalFromProcess(IN PEPROCESS Process, IN PVOID VirtualAddress) {
    return MmUnmapViewOfSection(Process, VirtualAddress);
}

NTSTATUS MmCopyVirtualMemory(IN PEPROCESS FromProcess, IN PVOID FromAddress, IN PEPROCESS ToProcess, OUT PVOID ToAddress, IN ULONG BufferSize, IN KPROCESSOR_MODE PreviousMode, OUT PULONG NumberOfBytesCopied) {
    if (NumberOfBytesCopied) *NumberOfBytesCopied = 0;
    if (!FromProcess || !ToProcess) return STATUS_INVALID_PARAMETER;
    if (BufferSize == 0) return STATUS_SUCCESS;

    ULONG_PTR src_va = (ULONG_PTR)FromAddress;
    ULONG_PTR dst_va = (ULONG_PTR)ToAddress;
    if (PreviousMode == UserMode) {
        if (!is_valid_user_va_range(src_va, src_va + BufferSize, TRUE) ||
            !is_valid_user_va_range(dst_va, dst_va + BufferSize, FALSE)) {
            return STATUS_ACCESS_VIOLATION;
        }
    }

    ULONGLONG src_l1 = get_process_l1_phys(FromProcess);
    ULONGLONG dst_l1 = get_process_l1_phys(ToProcess);
    ULONG copied = 0;

    while (copied < BufferSize) {
        ULONG_PTR sva = src_va + copied;
        ULONG_PTR dva = dst_va + copied;
        ULONG_PTR spage = sva & ~(ULONG_PTR)(PAGE_SIZE - 1);
        ULONG_PTR dpage = dva & ~(ULONG_PTR)(PAGE_SIZE - 1);
        ULONG s_off = (ULONG)(sva & (PAGE_SIZE - 1));
        ULONG d_off = (ULONG)(dva & (PAGE_SIZE - 1));
        ULONG chunk = BufferSize - copied;
        if (chunk > PAGE_SIZE - s_off) chunk = PAGE_SIZE - s_off;
        if (chunk > PAGE_SIZE - d_off) chunk = PAGE_SIZE - d_off;

        KIRQL OldIrql;
        KeAcquireSpinLock(&gMmPtLock, &OldIrql);
        ULONGLONG spte = pt_lookup_pte(src_l1, spage);
        if (!(spte & PT_VALID)) {
            PARM64_PROC_MM spmm = proc_mm_get(src_l1, FALSE);
            if (spmm && mm_materialize_page_locked(src_l1, spmm, spage, FALSE, NULL)) {
                spte = pt_lookup_pte(src_l1, spage);
            }
        }
        ULONGLONG dpte = pt_lookup_pte(dst_l1, dpage);
        if (!(dpte & PT_VALID) || (dpte & PT_AP_EL1_RO)) {
            PARM64_PROC_MM dpmm = proc_mm_get(dst_l1, FALSE);
            if (dpmm && mm_materialize_page_locked(dst_l1, dpmm, dpage, TRUE, NULL)) {
                dpte = pt_lookup_pte(dst_l1, dpage);
            }
        }
        KeReleaseSpinLock(&gMmPtLock, OldIrql);

        if (!(spte & PT_VALID) || !(dpte & PT_VALID)) {
            if (NumberOfBytesCopied) *NumberOfBytesCopied = copied;
            return STATUS_PARTIAL_COPY;
        }
        if (PreviousMode == UserMode && (!(spte & PT_AP_EL0_RW) || !(dpte & PT_AP_EL0_RW) || (dpte & PT_AP_EL1_RO))) {
            if (NumberOfBytesCopied) *NumberOfBytesCopied = copied;
            return STATUS_PARTIAL_COPY;
        }
        ULONGLONG spa = spte & PT_PA_MASK;
        ULONGLONG dpa = dpte & PT_PA_MASK;
        if (spa < gRamBase || dpa < gRamBase) {
            if (NumberOfBytesCopied) *NumberOfBytesCopied = copied;
            return STATUS_PARTIAL_COPY;
        }
        kmap_copy_slice(pa_to_pfn(dpa), d_off, pa_to_pfn(spa), s_off, chunk);
        copied += chunk;
    }

    if (NumberOfBytesCopied) *NumberOfBytesCopied = copied;
    return STATUS_SUCCESS;
}

NTSTATUS MmQueryWorkingSetInformation(OUT PULONG PeakWorkingSetSize, OUT PULONG WorkingSetSize, OUT PULONG MinimumWorkingSetSize, OUT PULONG MaximumWorkingSetSize, OUT PULONG HardEnforcement) {
    if (PeakWorkingSetSize) *PeakWorkingSetSize = 64 * PAGE_SIZE;
    if (WorkingSetSize) *WorkingSetSize = 32 * PAGE_SIZE;
    if (MinimumWorkingSetSize) *MinimumWorkingSetSize = 16 * PAGE_SIZE;
    if (MaximumWorkingSetSize) *MaximumWorkingSetSize = 512 * PAGE_SIZE;
    if (HardEnforcement) *HardEnforcement = 0;
    return STATUS_SUCCESS;
}
VOID MmWstrProcessName(VOID) {}
VOID MmAllowWorkingSetExpansion(VOID) {}
BOOLEAN MmIsNonPagedSystemAddressValid(IN PVOID VirtualAddress) { return MmIsAddressValid(VirtualAddress); }
PVOID MmDbgReadCheck(IN PVOID VirtualAddress) { return MmIsAddressValid(VirtualAddress) ? VirtualAddress : NULL; }
PVOID MmDbgWriteCheck(IN PVOID VirtualAddress) { return VirtualAddress; }
PVOID MmDbgTranslatePhysicalAddress(IN PHYSICAL_ADDRESS PhysicalAddress) {
    if ((ULONGLONG)PhysicalAddress.QuadPart >= gRamBase &&
        (ULONGLONG)PhysicalAddress.QuadPart < gRamBase + ((ULONGLONG)KSEG0_MAX_PAGES << PAGE_SHIFT)) {
        return pfn_to_kseg0(pa_to_pfn((ULONGLONG)PhysicalAddress.QuadPart));
    }
    return NULL;
}
VOID MmUnlockCachedPage(IN PVOID AddressInCache) { (VOID)AddressInCache; }
NTSTATUS MmCopyToCachedPage(IN PVOID Address, IN PVOID UserBuffer, IN ULONG Offset, IN ULONG CountInBytes, IN BOOLEAN DontZero) {
    (VOID)DontZero;
    if (Address && UserBuffer && CountInBytes) RtlMoveMemory((PUCHAR)Address + Offset, UserBuffer, CountInBytes);
    return STATUS_SUCCESS;
}
NTSTATUS MmSnapShotPool(IN POOL_TYPE PoolType, IN PMM_SNAPSHOT_POOL_PAGE SnapShotPoolPage, IN PRTL_HEAP_INFORMATION PoolInformation, IN ULONG Length, IN OUT PULONG RequiredLength) {
    (VOID)PoolType; (VOID)SnapShotPoolPage; (VOID)PoolInformation; (VOID)Length;
    if (RequiredLength) *RequiredLength = 0;
    return STATUS_NOT_IMPLEMENTED;
}
VOID MmMapMemoryDumpMdl(IN OUT PMDL MemoryDumpMdl) {
    (VOID)MemoryDumpMdl;
}
BOOLEAN MmRaisePoolQuota(IN POOL_TYPE PoolType, IN ULONG OldQuotaLimit, OUT PULONG NewQuotaLimit) {
    (VOID)PoolType;
    if (NewQuotaLimit) *NewQuotaLimit = OldQuotaLimit + 0x100000;
    return TRUE;
}
VOID MmReturnPoolQuota(IN POOL_TYPE PoolType, IN ULONG ReturnedQuota) { (VOID)PoolType; (VOID)ReturnedQuota; }
VOID MiReturnPageFileQuota(IN ULONG QuotaCharge, IN PEPROCESS CurrentProcess) { (VOID)QuotaCharge; (VOID)CurrentProcess; }
VOID MmSetMemoryPriorityProcess(IN PEPROCESS Process, IN UCHAR MemoryPriority) { (VOID)Process; (VOID)MemoryPriority; }
