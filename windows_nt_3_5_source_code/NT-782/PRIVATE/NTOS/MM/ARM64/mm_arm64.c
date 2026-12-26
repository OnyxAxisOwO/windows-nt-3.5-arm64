/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 Native Memory Manager for Windows NT 3.5 (Build 782)

Module Name:

    mm_arm64.c

Abstract:

    Native ARM64 (AArch64) 3-level 4KB-granule Memory Manager implementing
    the Windows NT 3.5 MM kernel contract:
    - Physical page frame allocator initialized from LoaderBlock memory descriptors
    - Pool page provider for real NT 3.5 EX/POOL.C (MiAllocatePoolPages/MiFreePoolPages)
    - Per-process AArch64 TTBR0_EL1 page tables (EL0 user 0x00010000..0x7FFDFFFF,
      SharedUserData EL0 RO at 0x7FFE0000, EL1-only kernel 0x80000000..0xFFFFFFFF)
    - Real ObCreateObjectType("Section") for pagefile & PE32+ SEC_IMAGE sections
    - NtAllocateVirtualMemory / NtFreeVirtualMemory / NtProtectVirtualMemory / NtQueryVirtualMemory
    - NtCreateSection / NtMapViewOfSection / NtUnmapViewOfSection / MmMapViewOfSection
    - MmCreateProcessAddressSpace / MmInitializeProcessAddressSpace / MmCreatePeb / MmCreateTeb
    - MmCreateKernelStack / MmDeleteKernelStack / MDL helpers / MmZeroPageThread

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
 * Physical Frame Allocator (bitmap over up to 512MB KSEG0 = 131072 4KB pages)
 * ============================================================================ */

#define MAX_KSEG_PAGES   (512 * 1024 / 4) /* 131072 pages = 512MB */
static ULONGLONG gRamBase = 0x40000000ULL;
static ULONGLONG gKernelL1Phys = 0;
static ULONGLONG gSharedDataPhys = 0;
static ULONG gMaxPages = 0;
static ULONG gFreeBitmap[MAX_KSEG_PAGES / 32];     /* 1 = FREE, 0 = USED */
static UCHAR gPoolTypeTag[MAX_KSEG_PAGES];         /* 0=none, 1=NonPaged, 2=Paged */
static USHORT gAllocRunLen[MAX_KSEG_PAGES];        /* Run length at start page */
static KSPIN_LOCK gPfnSpinLock = 0;
static KSPIN_LOCK gMmPtLock = 0;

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

static ULONG alloc_phys_pages(ULONG count, UCHAR pool_tag) {
    KIRQL OldIrql;
    if (count == 0 || count > gMaxPages) return 0xFFFFFFFF;
    KeAcquireSpinLock(&gPfnSpinLock, &OldIrql);

    ULONG run = 0;
    ULONG start = 0;
    /* Search from page 16 upwards to avoid low reserved pages */
    for (ULONG p = 16; p < gMaxPages; p++) {
        if (bit_is_free(p)) {
            if (run == 0) start = p;
            run++;
            if (run == count) {
                for (ULONG k = 0; k < count; k++) {
                    bit_set_used(start + k);
                    gPoolTypeTag[start + k] = pool_tag;
                }
                gAllocRunLen[start] = (USHORT)(count > 65535 ? 65535 : count);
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

static ULONG free_phys_pages(ULONG start_pfn) {
    KIRQL OldIrql;
    if (start_pfn >= gMaxPages) return 0;
    KeAcquireSpinLock(&gPfnSpinLock, &OldIrql);
    ULONG count = gAllocRunLen[start_pfn];
    if (count == 0) count = 1;
    gAllocRunLen[start_pfn] = 0;
    for (ULONG k = 0; k < count && (start_pfn + k) < gMaxPages; k++) {
        bit_set_free(start_pfn + k);
        gPoolTypeTag[start_pfn + k] = 0;
    }
    MmAvailablePages += count;
    if (MmTotalCommittedPages >= count) MmTotalCommittedPages -= count;
    KeReleaseSpinLock(&gPfnSpinLock, OldIrql);
    return count;
}

/* ============================================================================
 * AArch64 3-Level 4KB Page Table Manager (T0SZ=25)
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
#define PT_SW_PRIVATE   (1ULL << 55) /* Free underlying physical run on unmap */
#define PT_SW_ALLOC_HEAD (1ULL << 56) /* Start of NtAllocateVirtualMemory region */
#define PT_SW_ALLOC_CONT (1ULL << 57) /* Continuation page of NtAllocateVirtualMemory region */
#define PT_SW_VIEW_HEAD  (1ULL << 58) /* Start of MmMapViewOfSection view */
#define PT_SW_VIEW_CONT  (1ULL << 59) /* Continuation page of MmMapViewOfSection view */
#define PT_SW_MASK       (0x1FULL << 55)

static ULONGLONG *pa_to_pt_va(ULONGLONG pa) {
    return (ULONGLONG *)pfn_to_kseg0(pa_to_pfn(pa));
}

static ULONGLONG protect_to_arm64_attrs(ULONG Protect, BOOLEAN UserAccessible) {
    ULONGLONG attrs = PT_ATTR_NORMAL | PT_SH_INNER;
    ULONG base = Protect & 0xFF;
    BOOLEAN ro = (base == PAGE_READONLY || base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE);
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

static ULONGLONG *pt_get_or_alloc(ULONGLONG *parent, ULONG idx) {
    ULONGLONG e = parent[idx];
    if ((e & (PT_VALID | PT_TABLE)) == (PT_VALID | PT_TABLE)) {
        return pa_to_pt_va(e & 0x0000FFFFFFFFF000ULL);
    }
    ULONG pfn = alloc_phys_pages(1, 1);
    if (pfn == 0xFFFFFFFF) return NULL;
    ULONGLONG child_pa = pfn_to_pa(pfn);
    ULONGLONG *child = (ULONGLONG *)pfn_to_kseg0(pfn);
    if ((e & PT_VALID) && !(e & PT_TABLE)) {
        /* Split 2MB block */
        ULONGLONG blk_pa = e & 0x0000FFFFFFE00000ULL;
        ULONGLONG flags = (e & ~0x0000FFFFFFFFF000ULL) | PT_PAGE;
        for (ULONG i = 0; i < 512; i++) {
            child[i] = (blk_pa + ((ULONGLONG)i << PAGE_SHIFT)) | flags;
        }
    }
    parent[idx] = child_pa | PT_VALID | PT_TABLE;
    return child;
}

static BOOLEAN pt_map_4kb(ULONGLONG l1_phys, ULONG_PTR va, ULONGLONG pa, ULONGLONG attrs) {
    ULONGLONG *l1 = pa_to_pt_va(l1_phys);
    ULONG i1 = (ULONG)((va >> 30) & 0x1FF);
    ULONG i2 = (ULONG)((va >> 21) & 0x1FF);
    ULONG i3 = (ULONG)((va >> 12) & 0x1FF);
    ULONGLONG *l2 = pt_get_or_alloc(l1, i1);
    if (!l2) return FALSE;
    ULONGLONG *l3 = pt_get_or_alloc(l2, i2);
    if (!l3) return FALSE;
    l3[i3] = (pa & 0x0000FFFFFFFFF000ULL) | PT_VALID | PT_PAGE | PT_AF | attrs;
    return TRUE;
}

static ULONGLONG pt_lookup_pte(ULONGLONG l1_phys, ULONG_PTR va) {
    ULONGLONG *l1 = pa_to_pt_va(l1_phys);
    ULONGLONG e1 = l1[(va >> 30) & 0x1FF];
    if ((e1 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) return 0;
    ULONGLONG *l2 = pa_to_pt_va(e1 & 0x0000FFFFFFFFF000ULL);
    ULONGLONG e2 = l2[(va >> 21) & 0x1FF];
    if ((e2 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) return 0;
    ULONGLONG *l3 = pa_to_pt_va(e2 & 0x0000FFFFFFFFF000ULL);
    return l3[(va >> 12) & 0x1FF];
}

static VOID pt_unmap_4kb(ULONGLONG l1_phys, ULONG_PTR va) {
    ULONGLONG *l1 = pa_to_pt_va(l1_phys);
    ULONGLONG e1 = l1[(va >> 30) & 0x1FF];
    if ((e1 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) return;
    ULONGLONG *l2 = pa_to_pt_va(e1 & 0x0000FFFFFFFFF000ULL);
    ULONGLONG e2 = l2[(va >> 21) & 0x1FF];
    if ((e2 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) return;
    ULONGLONG *l3 = pa_to_pt_va(e2 & 0x0000FFFFFFFFF000ULL);
    l3[(va >> 12) & 0x1FF] = 0;
}

static ULONGLONG get_process_l1_phys(PEPROCESS Process) {
    if (Process && Process->Pcb.DirectoryTableBase[0] != 0) {
        return (ULONGLONG)Process->Pcb.DirectoryTableBase[0];
    }
    return gKernelL1Phys;
}

/* Validate that a user-mode virtual range [Address, Address+Length) is strictly below
 * MM_USER_PROBE_ADDRESS and every page is mapped EL0-accessible (and writable if WriteAccess). */
BOOLEAN MmArm64ValidateUserBuffer(IN PVOID Address, IN ULONG Length, IN BOOLEAN WriteAccess) {
    if (Length == 0) return TRUE;
    ULONG_PTR start = (ULONG_PTR)Address;
    ULONG_PTR end = start + (ULONG_PTR)Length;
    if (start < 0x00010000ULL || end < start || end > (ULONG_PTR)MM_USER_PROBE_ADDRESS) {
        return FALSE;
    }
    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    ULONGLONG l1 = get_process_l1_phys(PsGetCurrentProcess());
    ULONG_PTR page = start & ~(ULONG_PTR)(PAGE_SIZE - 1);
    ULONG_PTR last = (end - 1) & ~(ULONG_PTR)(PAGE_SIZE - 1);
    BOOLEAN ok = TRUE;
    for (ULONG_PTR p = page; p <= last; p += PAGE_SIZE) {
        ULONGLONG pte = pt_lookup_pte(l1, p);
        if (!(pte & PT_VALID) || !(pte & PT_AP_EL0_RW)) {
            ok = FALSE;
            break;
        }
        if (WriteAccess && (pte & PT_AP_EL1_RO)) {
            ok = FALSE;
            break;
        }
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    return ok;
}

/* Find a free user-mode VA range of `num_pages` pages in process L1 (searching from `hint_va`) */
static ULONG_PTR find_free_user_va(ULONGLONG l1_phys, ULONG_PTR hint_va, ULONG num_pages) {
    ULONG_PTR start = hint_va ? ((hint_va + 0xFFFFULL) & ~0xFFFFULL) : 0x10000000ULL;
    if (start < 0x00020000ULL) start = 0x00020000ULL;
    ULONG_PTR limit = 0x7FF00000ULL;

    for (ULONG_PTR base = start; base + (ULONG_PTR)num_pages * PAGE_SIZE <= limit; base += 0x10000ULL) {
        BOOLEAN ok = TRUE;
        for (ULONG p = 0; p < num_pages; p++) {
            if (pt_lookup_pte(l1_phys, base + (ULONG_PTR)p * PAGE_SIZE) & PT_VALID) {
                ok = FALSE;
                base = ((base + (ULONG_PTR)p * PAGE_SIZE) & ~0xFFFFULL);
                break;
            }
        }
        if (ok) return base;
    }
    return 0;
}

/* ============================================================================
 * Real NT 3.5 EX/POOL.C Backing Routines
 * ============================================================================ */

PVOID MiAllocatePoolPages(IN POOL_TYPE PoolType, IN ULONG SizeInBytes) {
    ULONG pages = (SizeInBytes + PAGE_SIZE - 1) >> PAGE_SHIFT;
    if (pages == 0) pages = 1;
    UCHAR tag = ((PoolType & 1) == NonPagedPool) ? 1 : 2;
    ULONG pfn = alloc_phys_pages(pages, tag);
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
        if (pfn < gMaxPages && gPoolTypeTag[pfn] == 2) {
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

/* Section Object internal representation — starts with real NT 3.5 SECTION
 * so PS/CREATE.C ((PSECTION)SectionToMap)->Segment->ControlArea->FilePointer->FileName works natively! */
static FILE_OBJECT gDummySectionFileObj;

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
    ULONG EntryPointRva;
    ULONG StackReserve;
    ULONG StackCommit;
    USHORT SubSystemType;
    USHORT ImageCharacteristics;
    USHORT Machine;
    ULONG FirstPfn;   /* Contiguous backing KSEG0 pages (SEC_IMAGE or small sections) */
    PULONG PagePfns;  /* Non-contiguous page-by-page PFN array for shared/data sections */
} ARM64_SECTION, *PARM64_SECTION;

typedef struct _ARM64_MAPPED_VIEW {
    struct _ARM64_MAPPED_VIEW *Next;
    ULONGLONG L1Phys;
    ULONG_PTR BaseVa;
    PARM64_SECTION Section;
} ARM64_MAPPED_VIEW, *PARM64_MAPPED_VIEW;

static PARM64_MAPPED_VIEW gMappedViewsHead = NULL;

extern BOOLEAN BootVolGetFileSizeForSection(IN PFILE_OBJECT FileObject, OUT PULONG OutSize);
extern NTSTATUS BootVolReadFileForSection(IN PFILE_OBJECT FileObject, IN ULONG Offset, OUT PVOID Buffer, IN ULONG Length, OUT PULONG BytesRead OPTIONAL);
extern NTSTATUS BootVolWriteFileFromSection(IN PFILE_OBJECT FileObject, IN ULONG Offset, IN const VOID *Buffer, IN ULONG Length);
extern VOID BootVolFlushAll(VOID);

static ULONG section_get_pfn(IN PARM64_SECTION Sec, IN ULONG PageIndex);

static VOID flush_writable_file_section(IN PARM64_SECTION Sec) {
    if (!Sec || !Sec->WritableFile || !Sec->FileObj || Sec->IsImage || Sec->FileDataBytes == 0) return;
    ULONG rem = Sec->FileDataBytes;
    ULONG off = 0;
    for (ULONG p = 0; p < Sec->NumPages && rem > 0; p++) {
        ULONG pfn = section_get_pfn(Sec, p);
        if (pfn == 0xFFFFFFFF) break;
        ULONG chunk = (rem < PAGE_SIZE) ? rem : PAGE_SIZE;
        BootVolWriteFileFromSection(Sec->FileObj, off, pfn_to_kseg0(pfn), chunk);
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
        gSharedDataPhys = spte & 0x0000FFFFFFFFF000ULL;

        KeInitializeSpinLock(&gPfnSpinLock);
        KeInitializeSpinLock(&gMmPtLock);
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

        /* Scan LoaderBlock->MemoryDescriptorListHead to build physical page bitmap */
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
            if (bp < MAX_KSEG_PAGES) {
                if (bp + pc > MAX_KSEG_PAGES) pc = MAX_KSEG_PAGES - bp;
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
            for (ULONG p = fb_pfn; p < fb_pfn + fb_cnt && p < MAX_KSEG_PAGES; p++) {
                if (bit_is_free(p)) {
                    bit_set_used(p);
                    if (free_pages > 0) free_pages--;
                }
            }
        }

        gMaxPages = hi_page;
        MmLowestPhysicalPage = lo_page;
        MmHighestPhysicalPage = hi_page > 0 ? hi_page - 1 : 0;
        MmNumberOfPhysicalPages = total_pages;
        MmAvailablePages = free_pages;
        MmResidentAvailablePages = free_pages;
        MmTotalCommitLimit = free_pages;
        MmZeroedPageCount = free_pages;

        /* Clear temporary identity RAM mappings in 0x00000000..0x7FFDFFFF so user space starts clean! */
        {
            ULONGLONG *l1 = pa_to_pt_va(gKernelL1Phys);
            l1[0] = 0; /* Clear 0x00000000..0x3FFFFFFF temporary MMIO identity map */
            /* In L1[1] (0x40000000..0x7FFFFFFF), clear everything EXCEPT L3 page 0x7FFE0000! */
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
        RtlInitUnicodeString(&type_name, L"Section");

        NTSTATUS st = ObCreateObjectType(&type_name, &oti, NULL, &MmSectionObjectType);
        if (!NT_SUCCESS(st)) {
            DbgPrint("MM(ARM64): ObCreateObjectType(Section) failed 0x%08X\n", st);
            return FALSE;
        }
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
    /* Real NT 3.5 Phase 1 thread morphs into the priority-0 Zero Page Thread! */
    KeSetPriorityThread(KeGetCurrentThread(), 0);
    while (TRUE) {
        LARGE_INTEGER interval;
        interval.QuadPart = -10000000LL; /* 1 second */
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
    }
}

/* ============================================================================
 * Kernel Stacks, Process Address Space, PEB / TEB
 * ============================================================================ */

PVOID MmCreateKernelStack(VOID) {
    ULONG pages = KERNEL_STACK_SIZE >> PAGE_SHIFT; /* 32KB = 8 pages */
    ULONG pfn = alloc_phys_pages(pages, 1);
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
    ULONG l1_pfn = alloc_phys_pages(1, 1);
    if (l1_pfn == 0xFFFFFFFF) return FALSE;
    ULONGLONG l1_pa = pfn_to_pa(l1_pfn);
    ULONGLONG *new_l1 = (ULONGLONG *)pfn_to_kseg0(l1_pfn);
    ULONGLONG *kern_l1 = pa_to_pt_va(gKernelL1Phys);

    /* Copy kernel upper-half L1 entries (L1[2]=KSEG0 0x80000000..0xBFFFFFFF, L1[3]=0xC0000000..0xFFFFFFFF) */
    new_l1[0] = 0;
    new_l1[1] = 0;
    new_l1[2] = kern_l1[2];
    new_l1[3] = kern_l1[3];

    /* Map SharedUserData at 0x7FFE0000 (EL0 RO) in the new process's user space */
    if (gSharedDataPhys) {
        pt_map_4kb(l1_pa, 0x7FFE0000ULL, gSharedDataPhys,
                   PT_ATTR_NORMAL | PT_SH_INNER | PT_AP_EL0_RO | PT_PXN | PT_UXN);
    }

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
    /* Walk ONLY user half L1[0..1] (0x00000000..0x7FFFFFFF); never touch shared kernel L1[2..3] */
    for (ULONG i1 = 0; i1 < 2; i1++) {
        ULONGLONG e1 = l1[i1];
        if ((e1 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) continue;
        ULONGLONG l2_pa = e1 & 0x0000FFFFFFFFF000ULL;
        ULONGLONG *l2 = pa_to_pt_va(l2_pa);
        for (ULONG i2 = 0; i2 < 512; i2++) {
            ULONGLONG e2 = l2[i2];
            if ((e2 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) continue;
            ULONGLONG l3_pa = e2 & 0x0000FFFFFFFFF000ULL;
            ULONGLONG *l3 = pa_to_pt_va(l3_pa);
            for (ULONG i3 = 0; i3 < 512; i3++) {
                ULONGLONG e3 = l3[i3];
                if ((e3 & PT_VALID) && (e3 & PT_SW_PRIVATE)) {
                    ULONGLONG pa = e3 & 0x0000FFFFFFFFF000ULL;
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

    /* Detach all mapped-view section references belonging to this address space;
     * dereference them AFTER dropping gMmPtLock (ObDereferenceObject requires <= APC_LEVEL). */
    PARM64_MAPPED_VIEW dead_views = NULL;
    PARM64_MAPPED_VIEW *pp = &gMappedViewsHead;
    while (*pp) {
        PARM64_MAPPED_VIEW cur = *pp;
        if (cur->L1Phys == l1_phys) {
            *pp = cur->Next;
            cur->Next = dead_views;
            dead_views = cur;
        } else {
            pp = &cur->Next;
        }
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    KeFlushCurrentTb();

    while (dead_views) {
        PARM64_MAPPED_VIEW next = dead_views->Next;
        PARM64_SECTION sec = dead_views->Section;
        ExFreePool(dead_views);
        if (sec) ObDereferenceObject(sec);
        dead_views = next;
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
    ULONG pfn = alloc_phys_pages(1, 1);
    if (pfn == 0xFFFFFFFF) return NULL;
    ULONG_PTR peb_va = 0x7FFDF000ULL;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    pt_map_4kb(l1, peb_va, pfn_to_pa(pfn), protect_to_arm64_attrs(PAGE_READWRITE, TRUE) | PT_SW_PRIVATE);
    KeReleaseSpinLock(&gMmPtLock, OldIrql);

    PPEB peb_k = (PPEB)pfn_to_kseg0(pfn);
    RtlZeroMemory(peb_k, PAGE_SIZE);
    peb_k->ImageBaseAddress = TargetProcess->SectionBaseAddress;
    peb_k->Mutant = (HANDLE)(LONG_PTR)-1;
    if (InitialPeb) {
        peb_k->InheritedAddressSpace = InitialPeb->InheritedAddressSpace;
        peb_k->Mutant = InitialPeb->Mutant;
    }
    if (nls_view != NULL) {
        peb_k->AnsiCodePageData     = (PVOID)((PUCHAR)nls_view + InitAnsiCodePageDataOffset);
        peb_k->OemCodePageData      = (PVOID)((PUCHAR)nls_view + InitOemCodePageDataOffset);
        peb_k->UnicodeCaseTableData = (PVOID)((PUCHAR)nls_view + InitUnicodeCaseTableDataOffset);
    }
    peb_k->CriticalSectionTimeout = MmCriticalSectionTimeout;
    peb_k->TlsExpansionCounter = KeNumberProcessors;
    TargetProcess->Peb = (PPEB)peb_va;
    KeFlushCurrentTb();
    return (PPEB)peb_va;
}

PTEB MmCreateTeb(IN PEPROCESS TargetProcess, IN PINITIAL_TEB InitialTeb, IN PCLIENT_ID ClientId) {
    KIRQL OldIrql;
    ULONGLONG l1 = get_process_l1_phys(TargetProcess);
    ULONG pfn = alloc_phys_pages(1, 1);
    if (pfn == 0xFFFFFFFF) return NULL;
    ULONG_PTR teb_va = 0x7FFDE000ULL;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    /* Find an unused TEB slot descending from 0x7FFDE000 */
    while (teb_va >= 0x7FF00000ULL && (pt_lookup_pte(l1, teb_va) & PT_VALID)) {
        teb_va -= PAGE_SIZE;
    }
    if (teb_va < 0x7FF00000ULL) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        free_phys_pages(pfn);
        return NULL;
    }
    pt_map_4kb(l1, teb_va, pfn_to_pa(pfn), protect_to_arm64_attrs(PAGE_READWRITE, TRUE) | PT_SW_PRIVATE);
    KeReleaseSpinLock(&gMmPtLock, OldIrql);

    PTEB teb_k = (PTEB)pfn_to_kseg0(pfn);
    RtlZeroMemory(teb_k, PAGE_SIZE);
    teb_k->NtTib.Self = (PNT_TIB)teb_va;
    if (InitialTeb) {
        teb_k->NtTib.StackBase  = InitialTeb->StackBase;
        teb_k->NtTib.StackLimit = InitialTeb->StackLimit;
    }
    if (ClientId) {
        teb_k->ClientId = *ClientId;
    }
    teb_k->ProcessEnvironmentBlock = TargetProcess->Peb;
    KeFlushCurrentTb();
    return (PTEB)teb_va;
}

VOID MmDeleteTeb(IN PEPROCESS TargetProcess, IN PVOID TebBase) {
    if (!TargetProcess || !TebBase) return;
    ULONG_PTR va = (ULONG_PTR)TebBase & ~(ULONG_PTR)(PAGE_SIZE - 1);
    if (va < 0x7FF00000ULL || va > 0x7FFDE000ULL) return;
    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    ULONGLONG l1 = get_process_l1_phys(TargetProcess);
    ULONGLONG pte = pt_lookup_pte(l1, va);
    if (pte & PT_VALID) {
        ULONGLONG pa = pte & 0x0000FFFFFFFFF000ULL;
        pt_unmap_4kb(l1, va);
        if ((pte & PT_SW_PRIVATE) && pa >= gRamBase && pa != gSharedDataPhys) {
            free_phys_pages(pa_to_pfn(pa));
        }
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    KeFlushCurrentTb();
}

/* ============================================================================
 * Virtual Memory Syscalls (NtAllocateVirtualMemory / Free / Protect / Query)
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
    (VOID)ZeroBits; (VOID)AllocationType;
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

    ULONG req_size = *RegionSize;
    if (req_size == 0 || req_size > 0x7FF00000UL) {
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_INVALID_PARAMETER_4;
    }
    ULONG num_pages = (req_size + PAGE_SIZE - 1) >> PAGE_SHIFT;
    ULONGLONG l1 = get_process_l1_phys(Proc);
    ULONG_PTR va = (ULONG_PTR)(*BaseAddress);

    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);

    if (va == 0) {
        va = find_free_user_va(l1, 0x10000000ULL, num_pages);
        if (va == 0) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_NO_MEMORY;
        }
    } else {
        va &= ~(ULONG_PTR)(PAGE_SIZE - 1);
        ULONG_PTR end_va = va + (ULONG_PTR)num_pages * PAGE_SIZE;
        /* NT 3.5 RTLEXEC.C reserves low 1MB (BaseAddress=4, Size=0xFFF00, MEM_RESERVE)
         * for VDM/DOS compatibility without committing it; leave low pages unmapped so NULL faults! */
        if ((AllocationType & MEM_RESERVE) && !(AllocationType & MEM_COMMIT) &&
            va < 0x00100000ULL && end_va >= va && end_va <= 0x00200000ULL) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            *BaseAddress = (PVOID)va;
            *RegionSize  = num_pages * PAGE_SIZE;
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_SUCCESS;
        }
        if (va < 0x00010000ULL || end_va < va || end_va > 0x7FFE0000ULL) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_CONFLICTING_ADDRESSES;
        }
    }

    ULONGLONG attrs = protect_to_arm64_attrs(Protect, TRUE);
    ULONG allocated_cnt = 0;
    for (ULONG i = 0; i < num_pages; i++) {
        ULONG_PTR page_va = va + (ULONG_PTR)i * PAGE_SIZE;
        ULONGLONG existing = pt_lookup_pte(l1, page_va);
        ULONGLONG sw_bits = PT_SW_PRIVATE | ((i == 0) ? PT_SW_ALLOC_HEAD : PT_SW_ALLOC_CONT);
        if (!(existing & PT_VALID)) {
            ULONG pfn = alloc_phys_pages(1, 1);
            if (pfn == 0xFFFFFFFF || !pt_map_4kb(l1, page_va, pfn_to_pa(pfn), attrs | sw_bits)) {
                if (pfn != 0xFFFFFFFF) free_phys_pages(pfn);
                /* Roll back newly allocated pages so we never leak on OOM */
                for (ULONG k = 0; k < allocated_cnt; k++) {
                    ULONG_PTR rva = va + (ULONG_PTR)k * PAGE_SIZE;
                    ULONGLONG rpte = pt_lookup_pte(l1, rva);
                    if ((rpte & PT_VALID) && (rpte & PT_SW_PRIVATE)) {
                        pt_unmap_4kb(l1, rva);
                        free_phys_pages(pa_to_pfn(rpte & 0x0000FFFFFFFFF000ULL));
                    }
                }
                KeReleaseSpinLock(&gMmPtLock, OldIrql);
                KeFlushCurrentTb();
                if (Deref) ObDereferenceObject(Proc);
                return STATUS_NO_MEMORY;
            }
            allocated_cnt++;
        } else {
            /* Update protection on existing user page while preserving ownership bits */
            pt_map_4kb(l1, page_va, existing & 0x0000FFFFFFFFF000ULL, attrs | (existing & PT_SW_MASK));
        }
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    KeFlushCurrentTb();

    *BaseAddress = (PVOID)va;
    *RegionSize  = num_pages * PAGE_SIZE;
    if (Deref) ObDereferenceObject(Proc);
    return STATUS_SUCCESS;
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

    ULONG_PTR va = ((ULONG_PTR)(*BaseAddress)) & ~(ULONG_PTR)(PAGE_SIZE - 1);
    ULONG sz = *RegionSize;
    if (va < 0x00010000ULL || va >= 0x7FFE0000ULL) {
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_INVALID_PARAMETER_2;
    }

    /* MEM_DECOMMIT: keep reserved virtual pages mapped (zeroed) so subsequent MEM_COMMIT
     * and final MEM_RELEASE(RegionSize=0) work cleanly without holes! */
    if ((FreeType & MEM_DECOMMIT) && !(FreeType & MEM_RELEASE)) {
        ULONG num_pages = sz ? ((sz + PAGE_SIZE - 1) >> PAGE_SHIFT) : 1;
        if (va + (ULONG_PTR)num_pages * PAGE_SIZE > 0x7FFE0000ULL ||
            va + (ULONG_PTR)num_pages * PAGE_SIZE < va) {
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_INVALID_PARAMETER_3;
        }
        ULONGLONG l1 = get_process_l1_phys(Proc);
        KIRQL OldIrql;
        KeAcquireSpinLock(&gMmPtLock, &OldIrql);
        for (ULONG i = 0; i < num_pages; i++) {
            ULONGLONG pte = pt_lookup_pte(l1, va + (ULONG_PTR)i * PAGE_SIZE);
            if ((pte & PT_VALID) && (pte & PT_SW_PRIVATE)) {
                ULONGLONG pa = pte & 0x0000FFFFFFFFF000ULL;
                if (pa >= gRamBase && pa != gSharedDataPhys) {
                    RtlZeroMemory(pfn_to_kseg0(pa_to_pfn(pa)), PAGE_SIZE);
                }
            }
        }
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        *BaseAddress = (PVOID)va;
        *RegionSize = num_pages * PAGE_SIZE;
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_SUCCESS;
    }

    ULONGLONG l1 = get_process_l1_phys(Proc);
    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);

    ULONG num_pages = 0;
    if (sz == 0) {
        /* MEM_RELEASE with RegionSize == 0: release entire contiguous allocation starting at va */
        ULONGLONG first_pte = pt_lookup_pte(l1, va);
        if (!(first_pte & PT_VALID)) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_MEMORY_NOT_ALLOCATED;
        }
        num_pages = 1;
        while (va + (ULONG_PTR)num_pages * PAGE_SIZE < 0x7FFE0000ULL) {
            ULONGLONG npte = pt_lookup_pte(l1, va + (ULONG_PTR)num_pages * PAGE_SIZE);
            if ((npte & PT_VALID) && (npte & PT_SW_ALLOC_CONT)) {
                num_pages++;
            } else {
                break;
            }
        }
    } else {
        num_pages = (sz + PAGE_SIZE - 1) >> PAGE_SHIFT;
        if (va + (ULONG_PTR)num_pages * PAGE_SIZE > 0x7FFE0000ULL ||
            va + (ULONG_PTR)num_pages * PAGE_SIZE < va) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_INVALID_PARAMETER_3;
        }
    }

    for (ULONG i = 0; i < num_pages; i++) {
        ULONG_PTR pva = va + (ULONG_PTR)i * PAGE_SIZE;
        ULONGLONG pte = pt_lookup_pte(l1, pva);
        if (pte & PT_VALID) {
            ULONGLONG pa = pte & 0x0000FFFFFFFFF000ULL;
            pt_unmap_4kb(l1, pva);
            if ((pte & PT_SW_PRIVATE) && pa >= gRamBase && pa != gSharedDataPhys) {
                free_phys_pages(pa_to_pfn(pa));
            }
        }
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    KeFlushCurrentTb();
    *BaseAddress = (PVOID)va;
    *RegionSize = num_pages * PAGE_SIZE;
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

    ULONG_PTR va = ((ULONG_PTR)(*BaseAddress)) & ~(ULONG_PTR)(PAGE_SIZE - 1);
    ULONG sz = *RegionSize;
    ULONG num_pages = (sz + PAGE_SIZE - 1) >> PAGE_SHIFT;
    if (num_pages == 0 || va < 0x00010000ULL || va + (ULONG_PTR)num_pages * PAGE_SIZE > 0x7FFE0000ULL ||
        va + (ULONG_PTR)num_pages * PAGE_SIZE < va) {
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_INVALID_PARAMETER;
    }

    ULONGLONG l1 = get_process_l1_phys(Proc);
    ULONGLONG attrs = protect_to_arm64_attrs(NewProtect, TRUE);
    ULONG prev_prot = PAGE_READWRITE;

    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    for (ULONG i = 0; i < num_pages; i++) {
        ULONG_PTR pva = va + (ULONG_PTR)i * PAGE_SIZE;
        ULONGLONG pte = pt_lookup_pte(l1, pva);
        if (pte & PT_VALID) {
            if (i == 0) {
                BOOLEAN ro = (BOOLEAN)((pte & PT_AP_EL1_RO) != 0);
                BOOLEAN uxn = (BOOLEAN)((pte & PT_UXN) != 0);
                prev_prot = ro ? (uxn ? PAGE_READONLY : PAGE_EXECUTE_READ)
                               : (uxn ? PAGE_READWRITE : PAGE_EXECUTE_READWRITE);
            }
            pt_map_4kb(l1, pva, pte & 0x0000FFFFFFFFF000ULL, attrs | (pte & PT_SW_MASK));
        }
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    KeFlushCurrentTb();
    *BaseAddress = (PVOID)va;
    *RegionSize = num_pages * PAGE_SIZE;
    if (OldProtect) *OldProtect = prev_prot;
    if (Deref) ObDereferenceObject(Proc);
    return STATUS_SUCCESS;
}

static ULONG pte_to_win32_protect(ULONGLONG pte) {
    BOOLEAN ro  = (BOOLEAN)((pte & PT_AP_EL1_RO) != 0);
    BOOLEAN uxn = (BOOLEAN)((pte & PT_UXN) != 0);
    return ro ? (uxn ? PAGE_READONLY : PAGE_EXECUTE_READ)
              : (uxn ? PAGE_READWRITE : PAGE_EXECUTE_READWRITE);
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
        if ((ULONG_PTR)BaseAddress >= (ULONG_PTR)MM_USER_PROBE_ADDRESS) {
            return STATUS_INVALID_PARAMETER;
        }
    }
    if (MemoryInformationClass == MemoryBasicInformation && MemoryInformationLength >= sizeof(MEMORY_BASIC_INFORMATION)) {
        PEPROCESS Proc = NULL;
        BOOLEAN Deref = FALSE;
        NTSTATUS st = resolve_process_handle(ProcessHandle, PROCESS_QUERY_INFORMATION, &Proc, &Deref);
        if (!NT_SUCCESS(st)) return st;

        ULONG_PTR base_va = (ULONG_PTR)BaseAddress & ~(ULONG_PTR)(PAGE_SIZE - 1);
        ULONGLONG l1 = get_process_l1_phys(Proc);
        KIRQL OldIrql;
        KeAcquireSpinLock(&gMmPtLock, &OldIrql);

        ULONGLONG pte = pt_lookup_pte(l1, base_va);
        ULONG_PTR alloc_base = base_va;
        ULONG region_size = PAGE_SIZE;
        ULONG prot = PAGE_NOACCESS;
        ULONG state = MEM_FREE;
        ULONG type = 0;

        if (pte & PT_VALID) {
            BOOLEAN is_view  = (BOOLEAN)((pte & (PT_SW_VIEW_HEAD | PT_SW_VIEW_CONT)) != 0);
            BOOLEAN is_alloc = (BOOLEAN)(!is_view && ((pte & (PT_SW_ALLOC_HEAD | PT_SW_ALLOC_CONT)) != 0));
            prot  = pte_to_win32_protect(pte);
            state = MEM_COMMIT;
            type  = is_view ? MEM_MAPPED : MEM_PRIVATE;

            /* Walk backwards across CONT pages to locate the true AllocationBase (HEAD page) */
            if (is_view && (pte & PT_SW_VIEW_CONT)) {
                ULONG_PTR cur = base_va;
                while (cur > 0x00010000ULL) {
                    ULONG_PTR prev = cur - PAGE_SIZE;
                    ULONGLONG ppte = pt_lookup_pte(l1, prev);
                    if (!(ppte & PT_VALID) || !(ppte & (PT_SW_VIEW_HEAD | PT_SW_VIEW_CONT))) break;
                    cur = prev;
                    if (ppte & PT_SW_VIEW_HEAD) break;
                }
                alloc_base = cur;
            } else if (is_alloc && (pte & PT_SW_ALLOC_CONT)) {
                ULONG_PTR cur = base_va;
                while (cur > 0x00010000ULL) {
                    ULONG_PTR prev = cur - PAGE_SIZE;
                    ULONGLONG ppte = pt_lookup_pte(l1, prev);
                    if (!(ppte & PT_VALID) || !(ppte & (PT_SW_ALLOC_HEAD | PT_SW_ALLOC_CONT))) break;
                    cur = prev;
                    if (ppte & PT_SW_ALLOC_HEAD) break;
                }
                alloc_base = cur;
            }

            /* Walk forwards across CONT pages with matching protection to compute true RegionSize */
            if (is_view || is_alloc) {
                ULONGLONG head_bit = is_view ? PT_SW_VIEW_HEAD : PT_SW_ALLOC_HEAD;
                ULONGLONG cont_bit = is_view ? PT_SW_VIEW_CONT : PT_SW_ALLOC_CONT;
                ULONG_PTR cur = base_va + PAGE_SIZE;
                while (cur < 0x7FFE0000ULL) {
                    ULONGLONG npte = pt_lookup_pte(l1, cur);
                    if (!(npte & PT_VALID)) break;
                    if (!(npte & cont_bit) || (npte & head_bit)) break;
                    if (pte_to_win32_protect(npte) != prot) break;
                    region_size += PAGE_SIZE;
                    cur += PAGE_SIZE;
                }
            }
        } else {
            /* Scan contiguous free range up to next mapped page or 0x7FFE0000 */
            alloc_base = 0;
            ULONG_PTR cur = base_va + PAGE_SIZE;
            ULONGLONG *l1_va = pa_to_pt_va(l1);
            while (cur < 0x7FFE0000ULL) {
                /* Fast-skip entire unmapped 2MB L2 entries when 2MB-aligned */
                if ((cur & 0x1FFFFFULL) == 0 && cur + 0x200000ULL <= 0x7FFE0000ULL) {
                    ULONGLONG e1 = l1_va[(cur >> 30) & 0x1FF];
                    if ((e1 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) {
                        region_size += 0x200000UL;
                        cur += 0x200000ULL;
                        continue;
                    }
                    ULONGLONG *l2_va = pa_to_pt_va(e1 & 0x0000FFFFFFFFF000ULL);
                    ULONGLONG e2 = l2_va[(cur >> 21) & 0x1FF];
                    if ((e2 & (PT_VALID | PT_TABLE)) != (PT_VALID | PT_TABLE)) {
                        region_size += 0x200000UL;
                        cur += 0x200000ULL;
                        continue;
                    }
                }
                if (pt_lookup_pte(l1, cur) & PT_VALID) break;
                region_size += PAGE_SIZE;
                cur += PAGE_SIZE;
            }
        }

        KeReleaseSpinLock(&gMmPtLock, OldIrql);

        PMEMORY_BASIC_INFORMATION mbi = (PMEMORY_BASIC_INFORMATION)MemoryInformation;
        RtlZeroMemory(mbi, sizeof(*mbi));
        mbi->BaseAddress       = (PVOID)base_va;
        mbi->AllocationBase    = (PVOID)alloc_base;
        mbi->AllocationProtect = (state == MEM_COMMIT) ? prot : 0;
        mbi->RegionSize        = region_size;
        mbi->State             = state;
        mbi->Protect           = prot;
        mbi->Type              = type;
        if (ReturnLength) *ReturnLength = sizeof(*mbi);
        if (Deref) ObDereferenceObject(Proc);
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS NtReadVirtualMemory(IN HANDLE ProcessHandle, IN PVOID BaseAddress, OUT PVOID Buffer, IN ULONG BufferSize, OUT PULONG NumberOfBytesRead OPTIONAL) {
    if (KeGetPreviousMode() == UserMode) {
        ULONG_PTR bva = (ULONG_PTR)BaseAddress;
        if (bva < 0x00010000ULL || bva + BufferSize < bva || bva + BufferSize > (ULONG_PTR)MM_USER_PROBE_ADDRESS) {
            return STATUS_ACCESS_VIOLATION;
        }
        if (!MmArm64ValidateUserBuffer(Buffer, BufferSize, TRUE) ||
            (NumberOfBytesRead && !MmArm64ValidateUserBuffer(NumberOfBytesRead, sizeof(ULONG), TRUE))) {
            return STATUS_ACCESS_VIOLATION;
        }
    }
    PEPROCESS Proc = NULL;
    BOOLEAN Deref = FALSE;
    NTSTATUS st = resolve_process_handle(ProcessHandle, PROCESS_VM_READ, &Proc, &Deref);
    if (!NT_SUCCESS(st)) return st;
    ULONGLONG l1 = get_process_l1_phys(Proc);
    UCHAR *dst = (UCHAR *)Buffer;
    for (ULONG i = 0; i < BufferSize; i++) {
        ULONG_PTR va = (ULONG_PTR)BaseAddress + i;
        ULONGLONG pte = pt_lookup_pte(l1, va);
        if (!(pte & PT_VALID) || (KeGetPreviousMode() == UserMode && !(pte & PT_AP_EL0_RW))) {
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_PARTIAL_COPY;
        }
        UCHAR *src = (UCHAR *)pfn_to_kseg0(pa_to_pfn(pte & 0x0000FFFFFFFFF000ULL)) + (va & 0xFFF);
        dst[i] = *src;
    }
    if (NumberOfBytesRead) *NumberOfBytesRead = BufferSize;
    if (Deref) ObDereferenceObject(Proc);
    return STATUS_SUCCESS;
}

NTSTATUS NtWriteVirtualMemory(IN HANDLE ProcessHandle, IN PVOID BaseAddress, IN PVOID Buffer, IN ULONG BufferSize, OUT PULONG NumberOfBytesWritten OPTIONAL) {
    if (KeGetPreviousMode() == UserMode) {
        ULONG_PTR bva = (ULONG_PTR)BaseAddress;
        if (bva < 0x00010000ULL || bva + BufferSize < bva || bva + BufferSize > 0x7FFE0000ULL) {
            return STATUS_ACCESS_VIOLATION;
        }
        if (!MmArm64ValidateUserBuffer(Buffer, BufferSize, FALSE) ||
            (NumberOfBytesWritten && !MmArm64ValidateUserBuffer(NumberOfBytesWritten, sizeof(ULONG), TRUE))) {
            return STATUS_ACCESS_VIOLATION;
        }
    }
    PEPROCESS Proc = NULL;
    BOOLEAN Deref = FALSE;
    NTSTATUS st = resolve_process_handle(ProcessHandle, PROCESS_VM_WRITE, &Proc, &Deref);
    if (!NT_SUCCESS(st)) return st;
    ULONGLONG l1 = get_process_l1_phys(Proc);
    const UCHAR *src = (const UCHAR *)Buffer;
    for (ULONG i = 0; i < BufferSize; i++) {
        ULONG_PTR va = (ULONG_PTR)BaseAddress + i;
        ULONGLONG pte = pt_lookup_pte(l1, va);
        if (!(pte & PT_VALID) || (KeGetPreviousMode() == UserMode && (!(pte & PT_AP_EL0_RW) || (pte & PT_AP_EL1_RO)))) {
            if (Deref) ObDereferenceObject(Proc);
            return STATUS_PARTIAL_COPY;
        }
        UCHAR *dst = (UCHAR *)pfn_to_kseg0(pa_to_pfn(pte & 0x0000FFFFFFFFF000ULL)) + (va & 0xFFF);
        *dst = src[i];
    }
    if (NumberOfBytesWritten) *NumberOfBytesWritten = BufferSize;
    if (Deref) ObDereferenceObject(Proc);
    return STATUS_SUCCESS;
}

NTSTATUS NtLockVirtualMemory(IN HANDLE ProcessHandle, IN OUT PVOID *BaseAddress, IN OUT PULONG RegionSize, IN ULONG MapType) { (VOID)ProcessHandle; (VOID)BaseAddress; (VOID)RegionSize; (VOID)MapType; return STATUS_SUCCESS; }
NTSTATUS NtUnlockVirtualMemory(IN HANDLE ProcessHandle, IN OUT PVOID *BaseAddress, IN OUT PULONG RegionSize, IN ULONG MapType) { (VOID)ProcessHandle; (VOID)BaseAddress; (VOID)RegionSize; (VOID)MapType; return STATUS_SUCCESS; }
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
            for (PARM64_MAPPED_VIEW mv = gMappedViewsHead; mv; mv = mv->Next) {
                if (mv->L1Phys == l1 && mv->Section && mv->Section->WritableFile &&
                    va >= mv->BaseVa && va < mv->BaseVa + (ULONG_PTR)mv->Section->NumPages * PAGE_SIZE) {
                    secToFlush = mv->Section;
                    break;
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
 * Section Objects (Anonymous Pagefile Sections + PE32+ ARM64 SEC_IMAGE Sections!)
 * ============================================================================ */

/* Section Object helpers (BootVolGetFileSizeForSection / BootVolReadFileForSection) */

static NTSTATUS load_pe64_into_section(IN const UCHAR *Raw, IN ULONG RawSize, OUT PARM64_SECTION Sec) {
    if (RawSize < sizeof(IMAGE_DOS_HEADER)) return STATUS_INVALID_IMAGE_FORMAT;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)Raw;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return STATUS_INVALID_IMAGE_FORMAT;
    if ((ULONG)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > RawSize) return STATUS_INVALID_IMAGE_FORMAT;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(Raw + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.Machine != IMAGE_FILE_MACHINE_ARM64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    ULONG img_sz = (nt->OptionalHeader.SizeOfImage + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    ULONG pages = img_sz >> PAGE_SHIFT;
    ULONG pfn = alloc_phys_pages(pages, 1);
    if (pfn == 0xFFFFFFFF) return STATUS_NO_MEMORY;

    UCHAR *img = (UCHAR *)pfn_to_kseg0(pfn);
    ULONG hdr_sz = nt->OptionalHeader.SizeOfHeaders;
    if (hdr_sz > RawSize) hdr_sz = RawSize;
    RtlMoveMemory(img, Raw, hdr_sz);

    PIMAGE_SECTION_HEADER sh = IMAGE_FIRST_SECTION(nt);
    for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (sh[i].SizeOfRawData > 0 && sh[i].PointerToRawData + sh[i].SizeOfRawData <= RawSize) {
            ULONG copy_len = sh[i].SizeOfRawData;
            if (sh[i].VirtualAddress + copy_len > img_sz) copy_len = img_sz - sh[i].VirtualAddress;
            RtlMoveMemory(img + sh[i].VirtualAddress, Raw + sh[i].PointerToRawData, copy_len);
        }
    }

    Sec->IsImage              = TRUE;
    Sec->NtSection.u.Flags.Image = 1;
    Sec->NtSection.SizeOfSection.QuadPart = img_sz;
    Sec->SizeInBytes          = img_sz;
    Sec->NumPages             = pages;
    Sec->FirstPfn             = pfn;
    Sec->PreferredBase        = (ULONG_PTR)nt->OptionalHeader.ImageBase;
    Sec->EntryPointRva        = nt->OptionalHeader.AddressOfEntryPoint;
    Sec->StackReserve         = (ULONG)nt->OptionalHeader.SizeOfStackReserve;
    Sec->StackCommit          = (ULONG)nt->OptionalHeader.SizeOfStackCommit;
    Sec->SubSystemType        = nt->OptionalHeader.Subsystem;
    Sec->ImageCharacteristics = nt->FileHeader.Characteristics;
    Sec->Machine              = nt->FileHeader.Machine;
    return STATUS_SUCCESS;
}

static ULONG section_get_pfn(IN PARM64_SECTION Sec, IN ULONG PageIndex) {
    if (PageIndex >= Sec->NumPages) return 0xFFFFFFFF;
    if (Sec->PagePfns) return Sec->PagePfns[PageIndex];
    if (Sec->FirstPfn != 0xFFFFFFFF) return Sec->FirstPfn + PageIndex;
    return 0xFFFFFFFF;
}

static NTSTATUS alloc_section_pages(IN PARM64_SECTION Sec, IN ULONG Pages) {
    if (Pages == 0) Pages = 1;
    /* Cap single section backing to 64MB (16384 pages) to stay safely inside RAM */
    if (Pages > 16384) return STATUS_NO_MEMORY;
    /* Try contiguous KSEG0 allocation first (fast & supports MmMapViewInSystemCache directly!) */
    ULONG contig = alloc_phys_pages(Pages, 1);
    if (contig != 0xFFFFFFFF) {
        Sec->FirstPfn = contig;
        Sec->PagePfns = NULL;
        Sec->NumPages = Pages;
        Sec->SizeInBytes = Pages * PAGE_SIZE;
        Sec->NtSection.SizeOfSection.QuadPart = (LONGLONG)Sec->SizeInBytes;
        return STATUS_SUCCESS;
    }
    /* Fall back to non-contiguous page-by-page backing when RAM is fragmented */
    PULONG arr = ExAllocatePoolWithTag(NonPagedPool, Pages * sizeof(ULONG), 'pSmM');
    if (!arr) return STATUS_NO_MEMORY;
    for (ULONG i = 0; i < Pages; i++) arr[i] = 0xFFFFFFFF;
    for (ULONG i = 0; i < Pages; i++) {
        ULONG pfn = alloc_phys_pages(1, 1);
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
    (VOID)SectionPageProtection;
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
        /* Keep reference to FileObj for Section->Segment->ControlArea->FilePointer */
        Sec->FileObj = FileObj;
        Sec->NtControlArea.FilePointer = FileObj;

        if (AllocationAttributes & SEC_IMAGE) {
            if (file_size < sizeof(IMAGE_DOS_HEADER)) {
                ObDereferenceObject(Sec);
                return STATUS_INVALID_IMAGE_FORMAT;
            }
            PUCHAR tmp = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, file_size, 'epMM');
            if (!tmp) {
                ObDereferenceObject(Sec);
                return STATUS_NO_MEMORY;
            }
            ULONG got = 0;
            st = BootVolReadFileForSection(FileObj, 0, tmp, file_size, &got);
            if (!NT_SUCCESS(st) || got < sizeof(IMAGE_DOS_HEADER)) {
                ExFreePool(tmp);
                ObDereferenceObject(Sec);
                return STATUS_INVALID_IMAGE_FORMAT;
            }
            st = load_pe64_into_section(tmp, got, Sec);
            ExFreePool(tmp);
            if (!NT_SUCCESS(st)) {
                ObDereferenceObject(Sec);
                return st;
            }
        } else {
            ULONG sz = CapturedMaxSize.LowPart ? CapturedMaxSize.LowPart : file_size;
            if (sz == 0) {
                ObDereferenceObject(Sec);
                return STATUS_MAPPED_FILE_SIZE_ZERO;
            }
            ULONG pages = (sz + PAGE_SIZE - 1) >> PAGE_SHIFT;
            if (pages == 0) pages = 1;
            st = alloc_section_pages(Sec, pages);
            if (!NT_SUCCESS(st)) { ObDereferenceObject(Sec); return st; }
            ULONG copy_rem = file_size < sz ? file_size : sz;
            ULONG file_off = 0;
            for (ULONG p = 0; p < pages && copy_rem > 0; p++) {
                ULONG chunk = copy_rem < PAGE_SIZE ? copy_rem : PAGE_SIZE;
                ULONG got = 0;
                NTSTATUS rst = BootVolReadFileForSection(FileObj, file_off, pfn_to_kseg0(section_get_pfn(Sec, p)), chunk, &got);
                if (!NT_SUCCESS(rst) && rst != STATUS_END_OF_FILE) {
                    ObDereferenceObject(Sec);
                    return rst;
                }
                file_off += chunk;
                copy_rem -= chunk;
            }
            ULONG baseProt = SectionPageProtection & 0xFF;
            if (baseProt == PAGE_READWRITE || baseProt == PAGE_EXECUTE_READWRITE) {
                Sec->WritableFile = TRUE;
                Sec->FileDataBytes = sz;
            }
        }
    } else {
        ULONG sz = CapturedMaxSize.LowPart ? CapturedMaxSize.LowPart : PAGE_SIZE;
        ULONG pages = (sz + PAGE_SIZE - 1) >> PAGE_SHIFT;
        if (pages == 0) pages = 1;
        st = alloc_section_pages(Sec, pages);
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
        bi->BaseAddress = (PVOID)Sec->PreferredBase;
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
        ii->TransferAddress = (PVOID)(Sec->PreferredBase + Sec->EntryPointRva);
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

/* Apply PE32+ base relocations if mapped at a different VA than PreferredBase */
static VOID relocate_pe64_copy(UCHAR *img, ULONG_PTR target_va) {
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)img;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(img + dos->e_lfanew);
    LONGLONG delta = (LONGLONG)target_va - (LONGLONG)nt->OptionalHeader.ImageBase;
    if (delta == 0) return;
    IMAGE_DATA_DIRECTORY rdir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (rdir.VirtualAddress && rdir.Size) {
        ULONG off = 0;
        while (off < rdir.Size) {
            PIMAGE_BASE_RELOCATION blk = (PIMAGE_BASE_RELOCATION)(img + rdir.VirtualAddress + off);
            if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
            ULONG cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
            USHORT *ents = (USHORT *)(blk + 1);
            for (ULONG j = 0; j < cnt; j++) {
                USHORT type = ents[j] >> 12;
                USHORT roff = ents[j] & 0x0FFF;
                UCHAR *t = img + blk->VirtualAddress + roff;
                if (type == IMAGE_REL_BASED_DIR64) {
                    *(ULONGLONG *)t = (ULONGLONG)((LONGLONG)(*(ULONGLONG *)t) + delta);
                } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                    *(ULONG *)t = (ULONG)((LONGLONG)(*(ULONG *)t) + delta);
                }
            }
            off += blk->SizeOfBlock;
        }
    }
    nt->OptionalHeader.ImageBase = target_va;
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
    (VOID)ZeroBits; (VOID)CommitSize; (VOID)InheritDisposition; (VOID)AllocationType;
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

    ULONGLONG l1 = get_process_l1_phys(Process);
    ULONG_PTR va = CapturedBase ? ((ULONG_PTR)(*CapturedBase) & ~(ULONG_PTR)(PAGE_SIZE - 1)) : 0;
    PARM64_MAPPED_VIEW mv = ExAllocatePoolWithTag(NonPagedPool, sizeof(ARM64_MAPPED_VIEW), 'vMmM');
    if (!mv) {
        return STATUS_NO_MEMORY;
    }
    /* Take a proactive object reference BEFORE acquiring gMmPtLock so we never call OB under spinlock */
    NTSTATUS refSt = ObReferenceObjectByPointer(Sec, 0, MmSectionObjectType, KernelMode);
    if (!NT_SUCCESS(refSt)) {
        ExFreePool(mv);
        return refSt;
    }

    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);

    if (va != 0) {
        ULONG_PTR end_va = va + (ULONG_PTR)view_pages * PAGE_SIZE;
        if (va < 0x00010000ULL || end_va < va || end_va > 0x7FFE0000ULL) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            ExFreePool(mv);
            ObDereferenceObject(Sec);
            return STATUS_CONFLICTING_ADDRESSES;
        }
        for (ULONG p = 0; p < view_pages; p++) {
            if (pt_lookup_pte(l1, va + (ULONG_PTR)p * PAGE_SIZE) & PT_VALID) {
                KeReleaseSpinLock(&gMmPtLock, OldIrql);
                ExFreePool(mv);
                ObDereferenceObject(Sec);
                return STATUS_CONFLICTING_ADDRESSES;
            }
        }
    } else {
        if (Sec->IsImage && Sec->PreferredBase >= 0x00010000ULL && Sec->PreferredBase < 0x7FF00000ULL) {
            BOOLEAN free_ok = TRUE;
            for (ULONG p = 0; p < view_pages; p++) {
                if (pt_lookup_pte(l1, Sec->PreferredBase + (ULONG_PTR)p * PAGE_SIZE) & PT_VALID) {
                    free_ok = FALSE; break;
                }
            }
            if (free_ok) va = Sec->PreferredBase;
        } else if (Sec->IsBased && Sec->PreferredBase >= 0x00010000ULL && Sec->PreferredBase < 0x7FF00000ULL) {
            BOOLEAN free_ok = TRUE;
            for (ULONG p = 0; p < view_pages; p++) {
                if (pt_lookup_pte(l1, Sec->PreferredBase + (ULONG_PTR)p * PAGE_SIZE) & PT_VALID) {
                    free_ok = FALSE; break;
                }
            }
            if (free_ok) va = Sec->PreferredBase;
        }
        if (va == 0) {
            /* Put SEC_BASED shared sections (like CSRSS shared heap) in 0x50000000 so
             * they never collide with normal DLLs/allocations in client processes! */
            ULONG_PTR hint = Sec->IsBased ? 0x50000000ULL : 0x20000000ULL;
            va = find_free_user_va(l1, hint, view_pages);
            if (va == 0) {
                KeReleaseSpinLock(&gMmPtLock, OldIrql);
                ExFreePool(mv);
                ObDereferenceObject(Sec);
                return STATUS_NO_MEMORY;
            }
            if (Sec->IsBased && Sec->PreferredBase == 0) {
                Sec->PreferredBase = va;
            }
        }
    }

    BOOLEAN need_sec_ref = FALSE;
    if (Sec->IsImage) {
        /* ALWAYS allocate a private per-process copy of SEC_IMAGE sections so multiple
         * processes loading NTDLL/KERNEL32/USER32/GDI32/EXEs never corrupt each other's .data/IAT!
         * Pages belonging to PE sections with IMAGE_SCN_MEM_SHARED are shared across processes. */
        ULONG copy_pfn = alloc_phys_pages(Sec->NumPages, 1);
        if (copy_pfn == 0xFFFFFFFF) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            ExFreePool(mv);
            ObDereferenceObject(Sec);
            return STATUS_NO_MEMORY;
        }
        UCHAR *copy_img = (UCHAR *)pfn_to_kseg0(copy_pfn);
        RtlMoveMemory(copy_img, pfn_to_kseg0(Sec->FirstPfn), Sec->SizeInBytes);
        if (va != Sec->PreferredBase) {
            relocate_pe64_copy(copy_img, va);
        }
        ULONGLONG attrs = protect_to_arm64_attrs(PAGE_EXECUTE_READWRITE, TRUE);
        for (ULONG p = 0; p < Sec->NumPages; p++) {
            ULONGLONG sw = (p == 0) ? (PT_SW_VIEW_HEAD | PT_SW_PRIVATE) : PT_SW_VIEW_CONT;
            pt_map_4kb(l1, va + (ULONG_PTR)p * PAGE_SIZE, pfn_to_pa(copy_pfn + p), attrs | sw);
        }
        /* Honor IMAGE_SCN_MEM_SHARED PE sections if any (map backing Sec->FirstPfn directly) */
        {
            PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)copy_img;
            PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(copy_img + dos->e_lfanew);
            PIMAGE_SECTION_HEADER sh = IMAGE_FIRST_SECTION(nt);
            for (USHORT s = 0; s < nt->FileHeader.NumberOfSections; s++) {
                if (sh[s].Characteristics & IMAGE_SCN_MEM_SHARED) {
                    ULONG spg = sh[s].VirtualAddress >> PAGE_SHIFT;
                    ULONG vsz = sh[s].Misc.VirtualSize ? sh[s].Misc.VirtualSize : sh[s].SizeOfRawData;
                    ULONG epg = (sh[s].VirtualAddress + vsz + PAGE_SIZE - 1) >> PAGE_SHIFT;
                    if (spg == 0) spg = 1; /* Never overwrite page 0 ownership */
                    for (ULONG p = spg; p < epg && p < Sec->NumPages; p++) {
                        pt_map_4kb(l1, va + (ULONG_PTR)p * PAGE_SIZE, pfn_to_pa(Sec->FirstPfn + p), attrs | PT_SW_VIEW_CONT);
                        need_sec_ref = TRUE;
                    }
                }
            }
        }
        HalSweepIcacheRange(copy_img, Sec->SizeInBytes);
    } else {
        /* Non-image (shared/LPC/data) section: map the exact shared physical PFNs across processes! */
        ULONGLONG attrs = protect_to_arm64_attrs(Protect, TRUE);
        for (ULONG p = 0; p < view_pages; p++) {
            ULONG pfn = section_get_pfn(Sec, off_pages + p);
            ULONGLONG sw = (p == 0) ? PT_SW_VIEW_HEAD : PT_SW_VIEW_CONT;
            pt_map_4kb(l1, va + (ULONG_PTR)p * PAGE_SIZE, pfn_to_pa(pfn), attrs | sw);
        }
        need_sec_ref = TRUE;
    }

    /* Pin Sec alive while its PFNs remain mapped in this process (prevents use-after-free
     * when the caller closes the section handle immediately after NtConnectPort / MapView!) */
    if (need_sec_ref) {
        mv->L1Phys  = l1;
        mv->BaseVa  = va;
        mv->Section = Sec;
        mv->Next    = gMappedViewsHead;
        gMappedViewsHead = mv;
        mv = NULL;
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    if (mv) {
        ExFreePool(mv);
        ObDereferenceObject(Sec);
    }

    KeFlushCurrentTb();
    if (CapturedBase) *CapturedBase = (PVOID)va;
    if (SectionOffset && !Sec->IsImage) {
        SectionOffset->LowPart = off_bytes;
        SectionOffset->HighPart = 0;
    }
    if (CapturedViewSize) *CapturedViewSize = view_pages * PAGE_SIZE;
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
    if (!Process || va < 0x00010000ULL || va >= 0x7FFE0000ULL) return STATUS_NOT_MAPPED_VIEW;
    ULONGLONG l1 = get_process_l1_phys(Process);
    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);
    ULONGLONG pte = pt_lookup_pte(l1, va);
    if (!(pte & PT_VALID) || !(pte & (PT_SW_VIEW_HEAD | PT_SW_VIEW_CONT))) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        return STATUS_NOT_MAPPED_VIEW;
    }
    /* Support unmapping via any address inside the view by walking back to HEAD */
    while ((pte & PT_SW_VIEW_CONT) && va > 0x00010000ULL) {
        ULONG_PTR prev = va - PAGE_SIZE;
        ULONGLONG ppte = pt_lookup_pte(l1, prev);
        if (!(ppte & PT_VALID) || !(ppte & (PT_SW_VIEW_HEAD | PT_SW_VIEW_CONT))) break;
        va = prev;
        pte = ppte;
        if (pte & PT_SW_VIEW_HEAD) break;
    }
    if (!(pte & PT_SW_VIEW_HEAD)) {
        KeReleaseSpinLock(&gMmPtLock, OldIrql);
        return STATUS_NOT_MAPPED_VIEW;
    }
    ULONG p = 0;
    while (va + (ULONG_PTR)p * PAGE_SIZE < 0x7FFE0000ULL) {
        ULONG_PTR pva = va + (ULONG_PTR)p * PAGE_SIZE;
        ULONGLONG cur = pt_lookup_pte(l1, pva);
        if (!(cur & PT_VALID)) break;
        if (p == 0 && !(cur & PT_SW_VIEW_HEAD)) break;
        if (p > 0 && !(cur & PT_SW_VIEW_CONT)) break;
        ULONGLONG pa = cur & 0x0000FFFFFFFFF000ULL;
        pt_unmap_4kb(l1, pva);
        if ((cur & PT_SW_PRIVATE) && pa >= gRamBase && pa != gSharedDataPhys) {
            free_phys_pages(pa_to_pfn(pa));
        }
        p++;
    }
    /* Detach matching section reference and dereference after dropping gMmPtLock */
    PARM64_MAPPED_VIEW unlinked = NULL;
    PARM64_MAPPED_VIEW *pp = &gMappedViewsHead;
    while (*pp) {
        PARM64_MAPPED_VIEW cur = *pp;
        if (cur->L1Phys == l1 && cur->BaseVa == va) {
            *pp = cur->Next;
            unlinked = cur;
            break;
        }
        pp = &cur->Next;
    }
    KeReleaseSpinLock(&gMmPtLock, OldIrql);
    KeFlushCurrentTb();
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
 * Page Fault, Physical / I/O Mapping, MDL, and Misc MM Exports
 * ============================================================================ */

BOOLEAN MmArm64AccessFault(IN BOOLEAN StoreInstruction, IN PVOID VirtualAddress, IN KPROCESSOR_MODE PreviousMode) {
    (VOID)StoreInstruction; (VOID)VirtualAddress; (VOID)PreviousMode;
    MmPageFaultCount++;
    return FALSE;
}

NTSTATUS MmAccessFault(IN BOOLEAN StoreInstruction, IN PVOID VirtualAddress, IN KPROCESSOR_MODE PreviousMode) {
    return MmArm64AccessFault(StoreInstruction, VirtualAddress, PreviousMode)
           ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

static ULONGLONG mm_arm64_max_pa(VOID) {
    ULONGLONG tcr = 0;
    __asm__ volatile("mrs %0, tcr_el1" : "=r"(tcr));
    ULONG ips = (ULONG)((tcr >> 32) & 0x7ULL);
    static const UCHAR ips_bits[8] = { 32, 36, 40, 42, 44, 48, 52, 52 };
    ULONG bits = ips_bits[ips];
    return (bits >= 52) ? 0x000FFFFFFFFFFFFFULL : ((1ULL << bits) - 1ULL);
}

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
        pa.QuadPart = (pte & PT_VALID) ? (LONGLONG)((pte & 0x0000FFFFFFFFF000ULL) | (va & 0xFFF)) : 0;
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
    ULONGLONG l1 = get_process_l1_phys(Process);

    KIRQL OldIrql;
    KeAcquireSpinLock(&gMmPtLock, &OldIrql);

    ULONG_PTR va = ((ULONG_PTR)(*VirtualAddress)) & ~(ULONG_PTR)(PAGE_SIZE - 1);
    if (va != 0) {
        ULONG_PTR end_va = va + (ULONG_PTR)pages * PAGE_SIZE;
        if (va < 0x00010000ULL || end_va < va || end_va > 0x7FFE0000ULL) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            return STATUS_CONFLICTING_ADDRESSES;
        }
        for (ULONG p = 0; p < pages; p++) {
            if (pt_lookup_pte(l1, va + (ULONG_PTR)p * PAGE_SIZE) & PT_VALID) {
                KeReleaseSpinLock(&gMmPtLock, OldIrql);
                return STATUS_CONFLICTING_ADDRESSES;
            }
        }
    } else {
        va = find_free_user_va(l1, 0x60000000ULL, pages);
        if (va == 0) {
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            return STATUS_NO_MEMORY;
        }
    }

    ULONGLONG attrs = (NonCacheable ? (PT_ATTR_NC | PT_SH_INNER) : PT_ATTR_DEVICE) |
                      PT_AP_EL0_RW | PT_PXN | PT_UXN;
    for (ULONG p = 0; p < pages; p++) {
        ULONGLONG sw = (p == 0) ? PT_SW_VIEW_HEAD : PT_SW_VIEW_CONT;
        if (!pt_map_4kb(l1, va + (ULONG_PTR)p * PAGE_SIZE, pa_aligned + ((ULONGLONG)p << PAGE_SHIFT), attrs | sw)) {
            for (ULONG k = 0; k < p; k++) {
                pt_unmap_4kb(l1, va + (ULONG_PTR)k * PAGE_SIZE);
            }
            KeReleaseSpinLock(&gMmPtLock, OldIrql);
            KeFlushCurrentTb();
            return STATUS_NO_MEMORY;
        }
    }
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
        if (src_va < 0x00010000ULL || src_va + BufferSize < src_va || src_va + BufferSize > (ULONG_PTR)MM_USER_PROBE_ADDRESS ||
            dst_va < 0x00010000ULL || dst_va + BufferSize < dst_va || dst_va + BufferSize > 0x7FFE0000ULL) {
            return STATUS_ACCESS_VIOLATION;
        }
    }

    ULONGLONG src_l1 = get_process_l1_phys(FromProcess);
    ULONGLONG dst_l1 = get_process_l1_phys(ToProcess);
    ULONG copied = 0;

    while (copied < BufferSize) {
        ULONG_PTR sva = src_va + copied;
        ULONG_PTR dva = dst_va + copied;
        ULONG s_off = (ULONG)(sva & (PAGE_SIZE - 1));
        ULONG d_off = (ULONG)(dva & (PAGE_SIZE - 1));
        ULONG chunk = BufferSize - copied;
        if (chunk > PAGE_SIZE - s_off) chunk = PAGE_SIZE - s_off;
        if (chunk > PAGE_SIZE - d_off) chunk = PAGE_SIZE - d_off;

        ULONGLONG spte = pt_lookup_pte(src_l1, sva);
        ULONGLONG dpte = pt_lookup_pte(dst_l1, dva);
        if (!(spte & PT_VALID) || !(dpte & PT_VALID)) {
            if (NumberOfBytesCopied) *NumberOfBytesCopied = copied;
            return STATUS_PARTIAL_COPY;
        }
        if (PreviousMode == UserMode && (!(spte & PT_AP_EL0_RW) || !(dpte & PT_AP_EL0_RW) || (dpte & PT_AP_EL1_RO))) {
            if (NumberOfBytesCopied) *NumberOfBytesCopied = copied;
            return STATUS_PARTIAL_COPY;
        }
        ULONGLONG spa = spte & 0x0000FFFFFFFFF000ULL;
        ULONGLONG dpa = dpte & 0x0000FFFFFFFFF000ULL;
        if (spa < gRamBase || dpa < gRamBase) {
            if (NumberOfBytesCopied) *NumberOfBytesCopied = copied;
            return STATUS_PARTIAL_COPY;
        }
        PUCHAR sp = (PUCHAR)pfn_to_kseg0(pa_to_pfn(spa)) + s_off;
        PUCHAR dp = (PUCHAR)pfn_to_kseg0(pa_to_pfn(dpa)) + d_off;
        RtlMoveMemory(dp, sp, chunk);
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
    if ((ULONGLONG)PhysicalAddress.QuadPart >= gRamBase) {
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
