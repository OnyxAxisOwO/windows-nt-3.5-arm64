/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 UEFI OS Loader for Windows NT 3.5 (Build 782)

Module Name:

    bootaa64.c

Abstract:

    UEFI ARM64 OS Loader (BOOTAA64.EFI) that replaces BIOS/ARC OSLOADER.EXE
    for QEMU ARM64 'virt' / UTM virtual machines. Loads NTOSKRNL.EXE, HAL.DLL,
    NLS tables, SYSTEM registry hive, and boot volume binaries (NTDLL.DLL,
    SMSS.EXE), relocates PE32+ ARM64 images, binds imports, builds the NT 3.5
    LOADER_PARAMETER_BLOCK, sets up 3-level 4KB AArch64 page tables, calls
    ExitBootServices, and transfers control to KiSystemStartup.

--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1
#define DEVL 1

#include "ntos.h"
#include "efi_types.h"

int _fltused = 0;

/* Assembly helpers in trampoline.S */
extern void Arm64JumpToKernel(
    UINT64 LoaderBlockVa,
    UINT64 KernelEntryVa,
    UINT64 KernelStackVa,
    UINT64 PcrVa,
    UINT64 Ttbr0Phys
);
extern char Arm64JumpToKernelEnd[];
extern void Arm64SyncCodeRange(UINT64 Base, UINT64 Size);
typedef void (*PFN_ARM64_JUMP)(UINT64, UINT64, UINT64, UINT64, UINT64);

/* Global state */
static EFI_SYSTEM_TABLE  *gST;
static EFI_BOOT_SERVICES *gBS;
static UINT64 gRamBase = 0x40000000ULL;
static UINT64 gRamSize = 0;
static UINT64 gMaxKsegPhys = 0x5DFFFFFFULL;

/* Maximum physical RAM handed to NTOSKRNL (4 GB = 1,048,576 4KB pages).
 * First 512 MB stays directly mapped in KSEG0 (0x80000000..0x9FFFFFFF) for
 * 32-bit-safe kernel structures/pool/page tables; remaining RAM up to 4 GB
 * is managed by mm_arm64.c for user pages, sections, and high-memory kmap! */
#define MAX_NT_PHYS_RAM 0x100000000ULL

#define PA_TO_KSEG0(pa) ((ULONG_PTR)(0x80000000ULL + ((UINT64)(pa) - gRamBase)))
#define KSEG0_TO_PA(va) (gRamBase + ((UINT64)(va) - 0x80000000ULL))

/* Minimal freestanding memory/string helpers */
static void bzero_mem(void *dst, UINTN n) {
    UINT8 *p = (UINT8 *)dst;
    while (n--) *p++ = 0;
}

static void bcopy_mem(void *dst, const void *src, UINTN n) {
    UINT8 *d = (UINT8 *)dst;
    const UINT8 *s = (const UINT8 *)src;
    while (n--) *d++ = *s++;
}

static int bstrcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static int bstricmp(const char *a, const char *b) {
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return (int)(unsigned char)ca - (int)(unsigned char)cb;
        a++; b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static UINTN bstrlen(const char *s) {
    UINTN n = 0;
    while (s[n]) n++;
    return n;
}

static void bstrcpy(char *d, const char *s) {
    while ((*d++ = *s++) != 0) {}
}

/* Direct PL011 UART output (works both before and after ExitBootServices!) */
static void uart_putc(char c) {
    volatile UINT32 *fr = (volatile UINT32 *)0x09000018ULL;
    volatile UINT32 *dr = (volatile UINT32 *)0x09000000ULL;
    while ((*fr) & (1u << 5)) {}
    *dr = (UINT32)(unsigned char)c;
}

static void log_str(const char *s) {
    CHAR16 buf[2];
    buf[1] = 0;
    while (*s) {
        if (*s == '\n') {
            if (gST && gST->ConOut) {
                buf[0] = '\r';
                gST->ConOut->OutputString(gST->ConOut, buf);
            } else {
                uart_putc('\r');
            }
        }
        if (gST && gST->ConOut) {
            buf[0] = (CHAR16)(unsigned char)*s;
            gST->ConOut->OutputString(gST->ConOut, buf);
        } else {
            uart_putc(*s);
        }
        s++;
    }
}

static void log_hex(UINT64 v) {
    const char *hex = "0123456789ABCDEF";
    char buf[19];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; i++) {
        buf[2 + i] = hex[(v >> (60 - i * 4)) & 0xF];
    }
    buf[18] = 0;
    log_str(buf);
}

static void log_dec(UINT64 v) {
    char buf[24];
    int i = 0;
    if (v == 0) { log_str("0"); return; }
    while (v > 0) { buf[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i > 0) {
        char c[2] = { buf[--i], 0 };
        log_str(c);
    }
}

/* Allocate physically contiguous pages strictly inside the KSEG0 512MB window */
static EFI_PHYSICAL_ADDRESS alloc_kseg_pages(UINTN pages, EFI_MEMORY_TYPE mtype) {
    EFI_PHYSICAL_ADDRESS addr = gMaxKsegPhys;
    EFI_STATUS st = gBS->AllocatePages(AllocateMaxAddress, mtype, pages, &addr);
    if (EFI_ERROR(st) || addr < gRamBase || (addr + pages * 4096ULL) > (gRamBase + 0x20000000ULL)) {
        log_str("OSLOADER: alloc_kseg_pages FAILED pages=");
        log_dec(pages);
        log_str(" st=");
        log_hex(st);
        log_str("\n");
        return 0;
    }
    bzero_mem((void *)(UINTN)addr, pages * 4096ULL);
    return addr;
}

/* Simple bump allocator inside a KSEG0 heap block for loader metadata */
static UINT8 *gHeapPhys = 0;
static UINTN  gHeapUsed = 0;
static UINTN  gHeapSize = 0;

static void init_loader_heap(UINTN pages) {
    EFI_PHYSICAL_ADDRESS pa = alloc_kseg_pages(pages, EfiLoaderData);
    gHeapPhys = (UINT8 *)(UINTN)pa;
    gHeapSize = pages * 4096ULL;
    gHeapUsed = 0;
}

static void *heap_alloc(UINTN size, UINT64 *out_kseg_va) {
    size = (size + 15ULL) & ~15ULL;
    if (gHeapUsed + size > gHeapSize) {
        log_str("OSLOADER: loader heap exhausted!\n");
        return NULL;
    }
    void *p = gHeapPhys + gHeapUsed;
    gHeapUsed += size;
    bzero_mem(p, size);
    if (out_kseg_va) *out_kseg_va = PA_TO_KSEG0((UINT64)(UINTN)p);
    return p;
}

/* Read an entire file from the UEFI boot volume into KSEG0 pages */
static EFI_PHYSICAL_ADDRESS read_efi_file(EFI_FILE_PROTOCOL *root, CHAR16 *path, UINTN *out_size, EFI_MEMORY_TYPE mtype) {
    EFI_FILE_PROTOCOL *fh = NULL;
    EFI_STATUS st = root->Open(root, &fh, path, EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(st)) {
        return 0;
    }
    UINT8 info_buf[512];
    UINTN info_sz = sizeof(info_buf);
    st = fh->GetInfo(fh, (EFI_GUID *)&gEfiFileInfoGuid, &info_sz, info_buf);
    if (EFI_ERROR(st)) {
        fh->Close(fh);
        return 0;
    }
    EFI_FILE_INFO *fi = (EFI_FILE_INFO *)info_buf;
    UINTN fsz = (UINTN)fi->FileSize;
    UINTN pages = (fsz + 4095) / 4096;
    if (pages == 0) pages = 1;
    EFI_PHYSICAL_ADDRESS pa = alloc_kseg_pages(pages, mtype);
    if (!pa) {
        fh->Close(fh);
        return 0;
    }
    UINTN to_read = fsz;
    st = fh->Read(fh, &to_read, (void *)(UINTN)pa);
    fh->Close(fh);
    if (EFI_ERROR(st) || to_read != fsz) {
        return 0;
    }
    *out_size = fsz;
    return pa;
}

/* Loaded PE32+ image descriptor */
typedef struct {
    EFI_PHYSICAL_ADDRESS PhysBase;
    UINT64 VirtBase;       /* KSEG0 VA */
    UINT32 SizeOfImage;
    UINT32 EntryRva;
    PIMAGE_NT_HEADERS NtHdr;
} LOADED_PE;

static BOOLEAN_EFI load_pe64(
    EFI_FILE_PROTOCOL *root,
    CHAR16 *path,
    const char *label,
    LOADED_PE *out
) {
    UINTN raw_size = 0;
    EFI_PHYSICAL_ADDRESS raw_pa = read_efi_file(root, path, &raw_size, EfiBootServicesData);
    if (!raw_pa) {
        log_str("OSLOADER: Failed to read ");
        log_str(label);
        log_str("\n");
        return 0;
    }
    UINT8 *raw = (UINT8 *)(UINTN)raw_pa;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)raw;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        log_str("OSLOADER: Bad MZ header in "); log_str(label); log_str("\n");
        return 0;
    }
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(raw + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.Machine != IMAGE_FILE_MACHINE_ARM64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        log_str("OSLOADER: Not an ARM64 PE32+ image: "); log_str(label); log_str("\n");
        return 0;
    }

    UINT32 img_size = nt->OptionalHeader.SizeOfImage;
    UINTN img_pages = (img_size + 4095) / 4096;
    EFI_PHYSICAL_ADDRESS img_pa = alloc_kseg_pages(img_pages, EfiLoaderCode);
    if (!img_pa) return 0;

    UINT8 *img = (UINT8 *)(UINTN)img_pa;
    UINT64 img_va = PA_TO_KSEG0(img_pa);

    /* Copy headers */
    bcopy_mem(img, raw, nt->OptionalHeader.SizeOfHeaders);

    /* Copy sections */
    PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
    for (UINT16 i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (sec[i].SizeOfRawData > 0 && sec[i].PointerToRawData + sec[i].SizeOfRawData <= raw_size) {
            bcopy_mem(img + sec[i].VirtualAddress, raw + sec[i].PointerToRawData, sec[i].SizeOfRawData);
        }
    }

    /* Apply base relocations to img_va */
    PIMAGE_NT_HEADERS img_nt = (PIMAGE_NT_HEADERS)(img + dos->e_lfanew);
    INT64 delta = (INT64)img_va - (INT64)img_nt->OptionalHeader.ImageBase;
    if (delta != 0) {
        IMAGE_DATA_DIRECTORY reloc_dir = img_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (reloc_dir.VirtualAddress && reloc_dir.Size) {
            UINT32 off = 0;
            while (off < reloc_dir.Size) {
                PIMAGE_BASE_RELOCATION blk = (PIMAGE_BASE_RELOCATION)(img + reloc_dir.VirtualAddress + off);
                if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
                UINT32 count = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
                UINT16 *entries = (UINT16 *)(blk + 1);
                for (UINT32 j = 0; j < count; j++) {
                    UINT16 type = entries[j] >> 12;
                    UINT16 roff = entries[j] & 0x0FFF;
                    UINT8 *target = img + blk->VirtualAddress + roff;
                    if (type == IMAGE_REL_BASED_DIR64) {
                        *(UINT64 *)target = (UINT64)((INT64)(*(UINT64 *)target) + delta);
                    } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                        *(UINT32 *)target = (UINT32)((INT64)(*(UINT32 *)target) + delta);
                    }
                }
                off += blk->SizeOfBlock;
            }
        }
        img_nt->OptionalHeader.ImageBase = img_va;
    }

    /* Free raw file pages */
    gBS->FreePages(raw_pa, (raw_size + 4095) / 4096);

    out->PhysBase = img_pa;
    out->VirtBase = img_va;
    out->SizeOfImage = img_size;
    out->EntryRva = img_nt->OptionalHeader.AddressOfEntryPoint;
    out->NtHdr = img_nt;

    log_str("  Loaded ");
    log_str(label);
    log_str(" VA="); log_hex(img_va);
    log_str(" PA="); log_hex(img_pa);
    log_str(" Size="); log_hex(img_size);
    log_str(" Entry="); log_hex(img_va + out->EntryRva);
    log_str("\n");
    return 1;
}

/* Lookup an exported symbol in a loaded PE32+ image, returning its KSEG0 VA */
static UINT64 lookup_pe_export(const LOADED_PE *mod, const char *name, UINT16 ordinal, BOOLEAN_EFI by_ordinal) {
    UINT8 *base = (UINT8 *)(UINTN)mod->PhysBase;
    IMAGE_DATA_DIRECTORY exp_dir = mod->NtHdr->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!exp_dir.VirtualAddress || !exp_dir.Size) return 0;

    PIMAGE_EXPORT_DIRECTORY exp = (PIMAGE_EXPORT_DIRECTORY)(base + exp_dir.VirtualAddress);
    UINT32 *funcs = (UINT32 *)(base + exp->AddressOfFunctions);

    if (by_ordinal) {
        UINT32 idx = (UINT32)ordinal - exp->Base;
        if (idx >= exp->NumberOfFunctions) return 0;
        return mod->VirtBase + funcs[idx];
    }

    UINT32 *names = (UINT32 *)(base + exp->AddressOfNames);
    UINT16 *ords  = (UINT16 *)(base + exp->AddressOfNameOrdinals);
    for (UINT32 i = 0; i < exp->NumberOfNames; i++) {
        const char *en = (const char *)(base + names[i]);
        if (bstrcmp(en, name) == 0) {
            UINT16 ord_idx = ords[i];
            if (ord_idx < exp->NumberOfFunctions) {
                return mod->VirtBase + funcs[ord_idx];
            }
        }
    }
    return 0;
}

/* Bind PE32+ import table of `target` against `ntos` and `hal` */
static BOOLEAN_EFI bind_pe_imports(
    const LOADED_PE *target,
    const char *target_name,
    const LOADED_PE *ntos,
    const LOADED_PE *hal
) {
    UINT8 *base = (UINT8 *)(UINTN)target->PhysBase;
    IMAGE_DATA_DIRECTORY imp_dir = target->NtHdr->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!imp_dir.VirtualAddress || !imp_dir.Size) return 1;

    PIMAGE_IMPORT_DESCRIPTOR desc = (PIMAGE_IMPORT_DESCRIPTOR)(base + imp_dir.VirtualAddress);
    while (desc->Name != 0) {
        const char *dll_name = (const char *)(base + desc->Name);
        const LOADED_PE *provider = NULL;
        if (bstricmp(dll_name, "HAL.dll") == 0) {
            provider = hal;
        } else if (bstricmp(dll_name, "ntoskrnl.exe") == 0) {
            provider = ntos;
        } else {
            log_str("OSLOADER: Unknown import DLL ");
            log_str(dll_name);
            log_str(" in ");
            log_str(target_name);
            log_str("\n");
            return 0;
        }

        UINT32 orig_rva = desc->Characteristics ? desc->Characteristics : desc->FirstThunk;
        PIMAGE_THUNK_DATA orig = (PIMAGE_THUNK_DATA)(base + orig_rva);
        PIMAGE_THUNK_DATA iat  = (PIMAGE_THUNK_DATA)(base + desc->FirstThunk);

        while (orig->u1.Ordinal != 0) {
            UINT64 resolved = 0;
            if (IMAGE_SNAP_BY_ORDINAL(orig->u1.Ordinal)) {
                resolved = lookup_pe_export(provider, NULL, (UINT16)IMAGE_ORDINAL(orig->u1.Ordinal), 1);
            } else {
                PIMAGE_IMPORT_BY_NAME ibn = (PIMAGE_IMPORT_BY_NAME)(base + (UINT32)orig->u1.AddressOfData);
                resolved = lookup_pe_export(provider, (const char *)ibn->Name, 0, 0);
                if (!resolved) {
                    log_str("OSLOADER: Unresolved import ");
                    log_str(target_name);
                    log_str(" -> ");
                    log_str(dll_name);
                    log_str("!");
                    log_str((const char *)ibn->Name);
                    log_str("\n");
                    return 0;
                }
            }
            iat->u1.Function = resolved;
            orig++;
            iat++;
        }
        desc++;
    }
    return 1;
}

/* ============================================================================
 * AArch64 3-level 4KB-granule Page Table Builder (T0SZ=25, 39-bit VA)
 * L1[512] -> 1GB each; L2[512] -> 2MB each; L3[512] -> 4KB each.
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
#define PT_ATTR_NORMAL  (0ULL << 2)   /* MAIR[0] = 0xFF WB */
#define PT_ATTR_DEVICE  (1ULL << 2)   /* MAIR[1] = 0x00 Device-nGnRnE */
#define PT_ATTR_NC      (2ULL << 2)   /* MAIR[2] = 0x44 Normal Non-Cacheable */
#define PT_PXN          (1ULL << 53)
#define PT_UXN          (1ULL << 54)

#define PT_POOL_PAGES 128
static UINT64 *gPtPoolPhys = NULL;
static UINTN   gPtPoolNext = 0;

static UINT64 *alloc_pt_page(void) {
    if (gPtPoolNext >= PT_POOL_PAGES) {
        log_str("OSLOADER: Page table pool exhausted!\n");
        return NULL;
    }
    UINT64 *p = (UINT64 *)((UINT8 *)gPtPoolPhys + gPtPoolNext * 4096ULL);
    gPtPoolNext++;
    bzero_mem(p, 4096);
    return p;
}

static UINT64 *get_or_alloc_table(UINT64 *parent, UINTN idx) {
    UINT64 e = parent[idx];
    if ((e & (PT_VALID | PT_TABLE)) == (PT_VALID | PT_TABLE)) {
        return (UINT64 *)(UINTN)(e & 0x0000FFFFFFFFF000ULL);
    }
    UINT64 *child = alloc_pt_page();
    if (!child) return NULL;
    /* If splitting a 2MB block, preserve existing mappings */
    if ((e & PT_VALID) && !(e & PT_TABLE)) {
        UINT64 blk_pa = e & 0x0000FFFFFFE00000ULL;
        UINT64 flags = (e & ~0x0000FFFFFFFFF000ULL) | PT_PAGE;
        for (UINTN i = 0; i < 512; i++) {
            child[i] = (blk_pa + i * 4096ULL) | flags;
        }
    }
    parent[idx] = ((UINT64)(UINTN)child) | PT_VALID | PT_TABLE;
    return child;
}

static void map_2mb(UINT64 *l1, UINT64 va, UINT64 pa, UINT64 attrs) {
    UINTN i1 = (va >> 30) & 0x1FF;
    UINTN i2 = (va >> 21) & 0x1FF;
    UINT64 *l2 = get_or_alloc_table(l1, i1);
    l2[i2] = (pa & 0x0000FFFFFFE00000ULL) | PT_VALID | PT_AF | attrs;
}

static void map_4kb(UINT64 *l1, UINT64 va, UINT64 pa, UINT64 attrs) {
    UINTN i1 = (va >> 30) & 0x1FF;
    UINTN i2 = (va >> 21) & 0x1FF;
    UINTN i3 = (va >> 12) & 0x1FF;
    UINT64 *l2 = get_or_alloc_table(l1, i1);
    UINT64 *l3 = get_or_alloc_table(l2, i2);
    l3[i3] = (pa & 0x0000FFFFFFFFF000ULL) | PT_VALID | PT_PAGE | PT_AF | attrs;
}

/* Convert ASCII string into a heap-allocated UNICODE_STRING in KSEG0 */
static void make_kseg_unicode(UNICODE_STRING *us, const char *ascii) {
    UINTN len = bstrlen(ascii);
    UINT64 buf_va = 0;
    WCHAR *w = (WCHAR *)heap_alloc((len + 1) * sizeof(WCHAR), &buf_va);
    for (UINTN i = 0; i <= len; i++) w[i] = (WCHAR)(unsigned char)ascii[i];
    us->Length = (USHORT)(len * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
    us->Buffer = (PWSTR)(UINTN)buf_va;
}

static PCHAR make_kseg_ansi(const char *s) {
    UINTN len = bstrlen(s);
    UINT64 va = 0;
    char *p = (char *)heap_alloc(len + 1, &va);
    bstrcpy(p, s);
    return (PCHAR)(UINTN)va;
}

/* Helper to insert a KSEG0-addressed LIST_ENTRY onto a KSEG0-addressed list head */
static void kseg_list_init(LIST_ENTRY *head_phys, UINT64 head_va) {
    head_phys->Flink = (PLIST_ENTRY)(UINTN)head_va;
    head_phys->Blink = (PLIST_ENTRY)(UINTN)head_va;
}

static void kseg_list_append(LIST_ENTRY *head_phys, UINT64 head_va, LIST_ENTRY *node_phys, UINT64 node_va) {
    UINT64 tail_va = (UINT64)(UINTN)head_phys->Blink;
    LIST_ENTRY *tail_phys = (LIST_ENTRY *)(UINTN)KSEG0_TO_PA(tail_va);
    node_phys->Flink = (PLIST_ENTRY)(UINTN)head_va;
    node_phys->Blink = (PLIST_ENTRY)(UINTN)tail_va;
    tail_phys->Flink = (PLIST_ENTRY)(UINTN)node_va;
    head_phys->Blink = (PLIST_ENTRY)(UINTN)node_va;
}

/* Build a minimal ARC Hardware Configuration Tree in KSEG0 */
static PCONFIGURATION_COMPONENT_DATA build_arc_tree(void) {
    UINT64 sys_va = 0, cpu_va = 0, mfa_va = 0, dskc_va = 0, dskp_va = 0;
    PCONFIGURATION_COMPONENT_DATA sys  = (PCONFIGURATION_COMPONENT_DATA)heap_alloc(sizeof(CONFIGURATION_COMPONENT_DATA), &sys_va);
    PCONFIGURATION_COMPONENT_DATA cpu  = (PCONFIGURATION_COMPONENT_DATA)heap_alloc(sizeof(CONFIGURATION_COMPONENT_DATA), &cpu_va);
    PCONFIGURATION_COMPONENT_DATA mfa  = (PCONFIGURATION_COMPONENT_DATA)heap_alloc(sizeof(CONFIGURATION_COMPONENT_DATA), &mfa_va);
    PCONFIGURATION_COMPONENT_DATA dskc = (PCONFIGURATION_COMPONENT_DATA)heap_alloc(sizeof(CONFIGURATION_COMPONENT_DATA), &dskc_va);
    PCONFIGURATION_COMPONENT_DATA dskp = (PCONFIGURATION_COMPONENT_DATA)heap_alloc(sizeof(CONFIGURATION_COMPONENT_DATA), &dskp_va);

    /* Root: ArcSystem */
    sys->ComponentEntry.Class = SystemClass;
    sys->ComponentEntry.Type = ArcSystem;
    sys->ComponentEntry.Version = 1;
    sys->ComponentEntry.Revision = 1;
    sys->ComponentEntry.Identifier = make_kseg_ansi("ARM64-VIRT");
    sys->ComponentEntry.IdentifierLength = (ULONG)bstrlen("ARM64-VIRT") + 1;
    sys->Child = (PCONFIGURATION_COMPONENT_DATA)(UINTN)cpu_va;

    /* Child 1: CentralProcessor */
    cpu->Parent = (PCONFIGURATION_COMPONENT_DATA)(UINTN)sys_va;
    cpu->Sibling = (PCONFIGURATION_COMPONENT_DATA)(UINTN)mfa_va;
    cpu->ComponentEntry.Class = ProcessorClass;
    cpu->ComponentEntry.Type = CentralProcessor;
    cpu->ComponentEntry.Version = 1;
    cpu->ComponentEntry.Revision = 1;
    cpu->ComponentEntry.Identifier = make_kseg_ansi("ARM64");
    cpu->ComponentEntry.IdentifierLength = (ULONG)bstrlen("ARM64") + 1;

    /* Child 2: MultiFunctionAdapter -> DiskController -> DiskPeripheral */
    mfa->Parent = (PCONFIGURATION_COMPONENT_DATA)(UINTN)sys_va;
    mfa->Child  = (PCONFIGURATION_COMPONENT_DATA)(UINTN)dskc_va;
    mfa->ComponentEntry.Class = AdapterClass;
    mfa->ComponentEntry.Type = MultiFunctionAdapter;
    mfa->ComponentEntry.Identifier = make_kseg_ansi("VIRT");
    mfa->ComponentEntry.IdentifierLength = (ULONG)bstrlen("VIRT") + 1;

    dskc->Parent = (PCONFIGURATION_COMPONENT_DATA)(UINTN)mfa_va;
    dskc->Child  = (PCONFIGURATION_COMPONENT_DATA)(UINTN)dskp_va;
    dskc->ComponentEntry.Class = ControllerClass;
    dskc->ComponentEntry.Type = DiskController;

    dskp->Parent = (PCONFIGURATION_COMPONENT_DATA)(UINTN)dskc_va;
    dskp->ComponentEntry.Class = PeripheralClass;
    dskp->ComponentEntry.Type = DiskPeripheral;
    dskp->ComponentEntry.Identifier = make_kseg_ansi("00000000-19940921-A");
    dskp->ComponentEntry.IdentifierLength = (ULONG)bstrlen("00000000-19940921-A") + 1;

    return (PCONFIGURATION_COMPONENT_DATA)(UINTN)sys_va;
}

/* ============================================================================
 * Recursive UEFI Directory Staging for Boot Volume FS (up to 256 files under \NT\)
 * ============================================================================ */
#define MAX_BOOT_VOLUME_FILES 256

static void stage_dir_recursive(
    EFI_FILE_PROTOCOL *dir_handle,
    const char *rel_prefix,
    ARM64_BOOT_FILE *bv,
    UINT32 *bv_count
) {
    UINT8 info_buf[512];
    while (*bv_count < MAX_BOOT_VOLUME_FILES) {
        UINTN sz = sizeof(info_buf);
        EFI_STATUS st = dir_handle->Read(dir_handle, &sz, info_buf);
        if (EFI_ERROR(st) || sz == 0) break;

        EFI_FILE_INFO *fi = (EFI_FILE_INFO *)info_buf;
        CHAR16 *wname = fi->FileName;
        /* Skip "." and ".." */
        if (wname[0] == L'.' && (wname[1] == 0 || (wname[1] == L'.' && wname[2] == 0))) {
            continue;
        }

        /* Build uppercase ASCII relative path under \NT\ */
        char rel[64];
        UINTN rpos = 0;
        if (rel_prefix && rel_prefix[0]) {
            for (UINTN k = 0; rel_prefix[k] && rpos + 2 < sizeof(rel); k++) {
                rel[rpos++] = rel_prefix[k];
            }
            if (rpos + 2 < sizeof(rel)) rel[rpos++] = '\\';
        }
        for (UINTN k = 0; wname[k] && rpos + 1 < sizeof(rel); k++) {
            char c = (char)(wname[k] & 0xFF);
            if (c >= 'a' && c <= 'z') c -= 32;
            rel[rpos++] = c;
        }
        rel[rpos] = '\0';

        if (fi->Attribute & EFI_FILE_DIRECTORY) {
            EFI_FILE_PROTOCOL *sub = NULL;
            if (!EFI_ERROR(dir_handle->Open(dir_handle, &sub, wname, EFI_FILE_MODE_READ, 0)) && sub) {
                stage_dir_recursive(sub, rel, bv, bv_count);
                sub->Close(sub);
            }
        } else {
            UINTN fsz = (UINTN)fi->FileSize;
            EFI_FILE_PROTOCOL *fh = NULL;
            if (EFI_ERROR(dir_handle->Open(dir_handle, &fh, wname, EFI_FILE_MODE_READ, 0)) || !fh) {
                continue;
            }
            UINTN pages = (fsz + 4095) / 4096;
            if (pages == 0) pages = 1;
            EFI_PHYSICAL_ADDRESS fpa = alloc_kseg_pages(pages, EfiLoaderData);
            if (fpa) {
                UINTN to_read = fsz;
                EFI_STATUS rst = (fsz > 0) ? fh->Read(fh, &to_read, (void *)(UINTN)fpa) : EFI_SUCCESS;
                if (!EFI_ERROR(rst) && to_read == fsz) {
                    bstrcpy(bv[*bv_count].Name, rel);
                    bv[*bv_count].VirtData = (void *)(UINTN)PA_TO_KSEG0(fpa);
                    bv[*bv_count].Size = (UINT32)fsz;
                    bv[*bv_count].Reserved = 0;
                    (*bv_count)++;
                    log_str("  Staged: "); log_str(rel);
                    log_str(" ("); log_dec(fsz); log_str(" B)\n");
                }
            }
            fh->Close(fh);
        }
    }
}

/* Main UEFI entry point */
EFI_STATUS EfiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    gST = SystemTable;
    gBS = SystemTable->BootServices;

    if (gBS->SetWatchdogTimer) {
        gBS->SetWatchdogTimer(0, 0, 0, NULL);
    }

    log_str("\n====================================================================\n");
    log_str("OS Loader V3.5 (ARM64 UEFI) - Windows NT 3.5 (Build 782) Port\n");
    log_str("====================================================================\n");

    /* 1. Discover physical RAM range from initial UEFI memory map */
    {
        UINTN ms = 0, mk = 0, ds = 0;
        UINT32 dv = 0;
        gBS->GetMemoryMap(&ms, NULL, &mk, &ds, &dv);
        ms += ds * 16;
        EFI_MEMORY_DESCRIPTOR *mm = NULL;
        gBS->AllocatePool(EfiBootServicesData, ms, (void **)&mm);
        if (mm && !EFI_ERROR(gBS->GetMemoryMap(&ms, mm, &mk, &ds, &dv))) {
            UINT64 lo = ~0ULL, hi = 0;
            UINTN cnt = ms / ds;
            for (UINTN i = 0; i < cnt; i++) {
                EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)mm + i * ds);
                if (d->Type == EfiConventionalMemory || d->Type == EfiLoaderCode ||
                    d->Type == EfiLoaderData || d->Type == EfiBootServicesCode ||
                    d->Type == EfiBootServicesData) {
                    UINT64 s = d->PhysicalStart;
                    UINT64 e = s + d->NumberOfPages * 4096ULL;
                    if (s < lo) lo = s;
                    if (e > hi) hi = e;
                }
            }
            if (lo < hi) {
                gRamBase = lo & ~0x1FFFFFULL;
                gRamSize = hi - gRamBase;
                if (gRamSize > MAX_NT_PHYS_RAM) {
                    gRamSize = MAX_NT_PHYS_RAM;
                }
                UINT64 max_k = gRamBase + 0x1DFFFFFFULL;
                if (hi - 1 < max_k) max_k = hi - 1;
                gMaxKsegPhys = max_k;
            }
            gBS->FreePool(mm);
        }
    }
    log_str("Physical RAM Base="); log_hex(gRamBase);
    log_str(" Size="); log_dec(gRamSize / (1024 * 1024)); log_str(" MB\n");

    /* 2. Query UEFI GOP framebuffer (for UTM graphical window) */
    EFI_GRAPHICS_OUTPUT_PROTOCOL *gop = NULL;
    UINT64 fb_phys = 0;
    UINT32 fb_size = 0, fb_w = 0, fb_h = 0, fb_pitch = 0, fb_fmt = 0;
    if (!EFI_ERROR(gBS->LocateProtocol((EFI_GUID *)&gEfiGraphicsOutputProtocolGuid, NULL, (void **)&gop)) && gop && gop->Mode) {
        /* Prefer 1024x768 or 800x600 32-bit mode if available */
        UINT32 best_mode = gop->Mode->Mode;
        for (UINT32 m = 0; m < gop->Mode->MaxMode; m++) {
            EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *mi = NULL;
            UINTN msz = 0;
            if (!EFI_ERROR(gop->QueryMode(gop, m, &msz, &mi)) && mi) {
                if ((mi->PixelFormat == PixelBlueGreenRedReserved8BitPerColor ||
                     mi->PixelFormat == PixelRedGreenBlueReserved8BitPerColor) &&
                    mi->HorizontalResolution == 1024 && mi->VerticalResolution == 768) {
                    best_mode = m;
                    gBS->FreePool(mi);
                    break;
                }
                gBS->FreePool(mi);
            }
        }
        if (best_mode != gop->Mode->Mode) {
            gop->SetMode(gop, best_mode);
        }
        fb_phys  = gop->Mode->FrameBufferBase;
        fb_size  = (UINT32)gop->Mode->FrameBufferSize;
        fb_w     = gop->Mode->Info->HorizontalResolution;
        fb_h     = gop->Mode->Info->VerticalResolution;
        fb_pitch = gop->Mode->Info->PixelsPerScanLine * 4;
        fb_fmt   = (UINT32)gop->Mode->Info->PixelFormat;
        log_str("UEFI GOP Framebuffer: ");
        log_dec(fb_w); log_str("x"); log_dec(fb_h);
        log_str(" @ PA="); log_hex(fb_phys);
        log_str(" size="); log_hex(fb_size); log_str("\n");
    } else {
        log_str("UEFI GOP not present (serial-only mode).\n");
    }

    /* 3. Open the boot volume via LoadedImage -> SimpleFileSystem */
    EFI_LOADED_IMAGE_PROTOCOL *loaded = NULL;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *sfs = NULL;
    EFI_FILE_PROTOCOL *vol_root = NULL;
    if (EFI_ERROR(gBS->HandleProtocol(ImageHandle, (EFI_GUID *)&gEfiLoadedImageProtocolGuid, (void **)&loaded)) ||
        EFI_ERROR(gBS->HandleProtocol(loaded->DeviceHandle, (EFI_GUID *)&gEfiSimpleFileSystemProtocolGuid, (void **)&sfs)) ||
        EFI_ERROR(sfs->OpenVolume(sfs, &vol_root))) {
        log_str("OSLOADER: FATAL: Cannot open boot volume!\n");
        while (1) __asm__ volatile("wfi");
    }

    /* 4. Initialize KSEG0 Loader Heap (1MB) & Page Table Pool (512KB) */
    init_loader_heap(256);
    gPtPoolPhys = (UINT64 *)(UINTN)alloc_kseg_pages(PT_POOL_PAGES, EfiLoaderData);

    /* 5. Load NTOSKRNL.EXE and HAL.DLL */
    log_str("Loading Windows NT 3.5 ARM64 kernel and HAL...\n");
    LOADED_PE ntos_pe, hal_pe;
    if (!load_pe64(vol_root, (CHAR16 *)L"\\NT\\SYSTEM32\\NTOSKRNL.EXE", "NTOSKRNL.EXE", &ntos_pe)) {
        while (1) __asm__ volatile("wfi");
    }
    if (!load_pe64(vol_root, (CHAR16 *)L"\\NT\\SYSTEM32\\HAL.DLL", "HAL.DLL", &hal_pe)) {
        while (1) __asm__ volatile("wfi");
    }

    /* 6. Bind imports bidirectionally: NTOSKRNL.EXE <-> HAL.DLL */
    log_str("Binding NTOSKRNL.EXE <-> HAL.DLL imports...\n");
    if (!bind_pe_imports(&ntos_pe, "NTOSKRNL.EXE", &ntos_pe, &hal_pe) ||
        !bind_pe_imports(&hal_pe, "HAL.DLL", &ntos_pe, &hal_pe)) {
        log_str("OSLOADER: FATAL: Import binding failed!\n");
        while (1) __asm__ volatile("wfi");
    }
    log_str("Imports bound cleanly!\n");

    /* 7. Load contiguous real NT 3.5 NLS tables (C_1252.NLS, C_437.NLS, L_INTL.NLS)
     *    NT 3.5 INIT.C requires all three tables contiguous starting at AnsiCodePageData! */
    UINTN ansi_sz = 0, oem_sz = 0, uni_sz = 0;
    EFI_PHYSICAL_ADDRESS tmp_ansi = read_efi_file(vol_root, (CHAR16 *)L"\\NT\\SYSTEM32\\C_1252.NLS", &ansi_sz, EfiBootServicesData);
    EFI_PHYSICAL_ADDRESS tmp_oem  = read_efi_file(vol_root, (CHAR16 *)L"\\NT\\SYSTEM32\\C_437.NLS",  &oem_sz,  EfiBootServicesData);
    EFI_PHYSICAL_ADDRESS tmp_uni  = read_efi_file(vol_root, (CHAR16 *)L"\\NT\\SYSTEM32\\L_INTL.NLS", &uni_sz,  EfiBootServicesData);
    if (!tmp_ansi || !tmp_oem || !tmp_uni) {
        log_str("OSLOADER: FATAL: Missing NLS data files!\n");
        while (1) __asm__ volatile("wfi");
    }
    UINTN ansi_al = (ansi_sz + 4095) & ~4095ULL;
    UINTN oem_al  = (oem_sz  + 4095) & ~4095ULL;
    UINTN uni_al  = (uni_sz  + 4095) & ~4095ULL;
    UINTN nls_total_pages = (ansi_al + oem_al + uni_al) / 4096;
    EFI_PHYSICAL_ADDRESS nls_pa = alloc_kseg_pages(nls_total_pages, EfiLoaderData);
    bcopy_mem((UINT8 *)(UINTN)nls_pa, (void *)(UINTN)tmp_ansi, ansi_sz);
    bcopy_mem((UINT8 *)(UINTN)nls_pa + ansi_al, (void *)(UINTN)tmp_oem, oem_sz);
    bcopy_mem((UINT8 *)(UINTN)nls_pa + ansi_al + oem_al, (void *)(UINTN)tmp_uni, uni_sz);
    gBS->FreePages(tmp_ansi, (ansi_sz + 4095) / 4096);
    gBS->FreePages(tmp_oem,  (oem_sz  + 4095) / 4096);
    gBS->FreePages(tmp_uni,  (uni_sz  + 4095) / 4096);
    log_str("Loaded real NT 3.5 NLS tables (C_1252, C_437, L_INTL), total pages=");
    log_dec(nls_total_pages); log_str("\n");

    /* 8. Load SYSTEM registry hive */
    UINTN reg_sz = 0;
    EFI_PHYSICAL_ADDRESS reg_pa = read_efi_file(vol_root, (CHAR16 *)L"\\NT\\SYSTEM32\\CONFIG\\SYSTEM", &reg_sz, EfiLoaderData);
    if (reg_pa) {
        log_str("Loaded SYSTEM registry hive, size="); log_dec(reg_sz); log_str(" bytes\n");
    } else {
        log_str("Note: SYSTEM registry hive not found, using empty placeholder.\n");
    }

    /* 9. Stage minimal emergency fallback (NTDLL.DLL + SMSS.EXE) for RAM boot volume.
     *    In normal QEMU/UTM boots NTOSKRNL mounts the real persistent R/W FAT32 C: disk
     *    directly over virtio_blk.c (no 256-file UEFI staging cap or permanent RAM waste). */
    UINT64 bv_va = 0;
    ARM64_BOOT_FILE *bv = (ARM64_BOOT_FILE *)heap_alloc(sizeof(ARM64_BOOT_FILE) * MAX_BOOT_VOLUME_FILES, &bv_va);
    UINT32 bv_count = 0;
    {
        static const struct { const char *rel; const CHAR16 *efi_path; } fallback_files[] = {
            { "SYSTEM32\\NTDLL.DLL", L"\\NT\\SYSTEM32\\NTDLL.DLL" },
            { "SYSTEM32\\SMSS.EXE",  L"\\NT\\SYSTEM32\\SMSS.EXE"  },
        };
        for (UINTN i = 0; i < 2; i++) {
            UINTN fsz = 0;
            EFI_PHYSICAL_ADDRESS fpa = read_efi_file(vol_root, (CHAR16 *)fallback_files[i].efi_path, &fsz, EfiLoaderData);
            if (fpa) {
                bstrcpy(bv[bv_count].Name, fallback_files[i].rel);
                bv[bv_count].VirtData = (void *)(UINTN)PA_TO_KSEG0(fpa);
                bv[bv_count].Size = (UINT32)fsz;
                bv[bv_count].Reserved = 0;
                bv_count++;
            }
        }
        log_str("Staged "); log_dec(bv_count); log_str(" fallback boot files (C: mounted live via VirtIO-blk FAT32).\n");
    }
    vol_root->Close(vol_root);

    /* 10. Allocate KPCR (16KB), KPRCB, Kernel/Idle/DPC/Panic Stacks (32KB each), SharedUserData (4KB) */
    EFI_PHYSICAL_ADDRESS pcr_pa    = alloc_kseg_pages(4, EfiLoaderData);
    EFI_PHYSICAL_ADDRESS prcb_pa   = alloc_kseg_pages(2, EfiLoaderData);
    EFI_PHYSICAL_ADDRESS kstack_pa = alloc_kseg_pages(8, EfiLoaderData); /* 32KB */
    EFI_PHYSICAL_ADDRESS dstack_pa = alloc_kseg_pages(8, EfiLoaderData); /* 32KB */
    EFI_PHYSICAL_ADDRESS pstack_pa = alloc_kseg_pages(4, EfiLoaderData); /* 16KB */
    EFI_PHYSICAL_ADDRESS shared_pa = alloc_kseg_pages(1, EfiLoaderData); /* 4KB SharedUserData */
    EFI_PHYSICAL_ADDRESS proc_pa   = alloc_kseg_pages(2, EfiLoaderData); /* Idle EPROCESS */
    EFI_PHYSICAL_ADDRESS thrd_pa   = alloc_kseg_pages(2, EfiLoaderData); /* Idle ETHREAD */

    UINT64 pcr_va    = PA_TO_KSEG0(pcr_pa);
    UINT64 prcb_va   = PA_TO_KSEG0(prcb_pa);
    UINT64 kstack_va = PA_TO_KSEG0(kstack_pa) + 8 * 4096ULL - 64;
    UINT64 dstack_va = PA_TO_KSEG0(dstack_pa) + 8 * 4096ULL - 64;
    UINT64 pstack_va = PA_TO_KSEG0(pstack_pa) + 4 * 4096ULL - 64;
    UINT64 proc_va   = PA_TO_KSEG0(proc_pa);
    UINT64 thrd_va   = PA_TO_KSEG0(thrd_pa);

    /* Pre-populate minimal KPCR fields needed before KiInitializeKernel */
    PKPCR pcr = (PKPCR)(UINTN)pcr_pa;
    pcr->MinorVersion = PCR_MINOR_VERSION;
    pcr->MajorVersion = PCR_MAJOR_VERSION;
    pcr->Prcb         = (PKPRCB)(UINTN)prcb_va;
    pcr->SelfPcr      = (PKPCR)(UINTN)pcr_va;
    pcr->CurrentThread = (PKTHREAD)(UINTN)thrd_va;
    pcr->IdleThread   = (PKTHREAD)(UINTN)thrd_va;
    pcr->InitialStack = kstack_va;
    pcr->DpcStack     = dstack_va;
    pcr->PanicStack   = pstack_va;
    pcr->PageSize     = PAGE_SIZE;
    pcr->FirstLevelDcacheFillSize = 64;
    pcr->FirstLevelIcacheFillSize = 64;
    pcr->CurrentIrql  = HIGH_LEVEL;

    /* 11. Build LOADER_PARAMETER_BLOCK in KSEG0 */
    UINT64 lpb_va = 0;
    PLOADER_PARAMETER_BLOCK lpb = (PLOADER_PARAMETER_BLOCK)heap_alloc(sizeof(LOADER_PARAMETER_BLOCK), &lpb_va);
    kseg_list_init(&lpb->LoadOrderListHead, lpb_va + FIELD_OFFSET(LOADER_PARAMETER_BLOCK, LoadOrderListHead));
    kseg_list_init(&lpb->MemoryDescriptorListHead, lpb_va + FIELD_OFFSET(LOADER_PARAMETER_BLOCK, MemoryDescriptorListHead));
    kseg_list_init(&lpb->BootDriverListHead, lpb_va + FIELD_OFFSET(LOADER_PARAMETER_BLOCK, BootDriverListHead));

    /* LoadOrderList: ntoskrnl.exe MUST BE FIRST, hal.dll SECOND! */
    UINT64 ldr_ntos_va = 0, ldr_hal_va = 0;
    PLDR_DATA_TABLE_ENTRY ldr_ntos = (PLDR_DATA_TABLE_ENTRY)heap_alloc(sizeof(LDR_DATA_TABLE_ENTRY), &ldr_ntos_va);
    PLDR_DATA_TABLE_ENTRY ldr_hal  = (PLDR_DATA_TABLE_ENTRY)heap_alloc(sizeof(LDR_DATA_TABLE_ENTRY), &ldr_hal_va);

    ldr_ntos->DllBase     = (PVOID)(UINTN)ntos_pe.VirtBase;
    ldr_ntos->EntryPoint  = (PVOID)(UINTN)(ntos_pe.VirtBase + ntos_pe.EntryRva);
    ldr_ntos->SizeOfImage = ntos_pe.SizeOfImage;
    ldr_ntos->LoadCount   = 1;
    make_kseg_unicode(&ldr_ntos->FullDllName, "\\NT\\SYSTEM32\\ntoskrnl.exe");
    make_kseg_unicode(&ldr_ntos->BaseDllName, "ntoskrnl.exe");
    kseg_list_append(&lpb->LoadOrderListHead, lpb_va + FIELD_OFFSET(LOADER_PARAMETER_BLOCK, LoadOrderListHead),
                     &ldr_ntos->InLoadOrderLinks, ldr_ntos_va + FIELD_OFFSET(LDR_DATA_TABLE_ENTRY, InLoadOrderLinks));

    ldr_hal->DllBase      = (PVOID)(UINTN)hal_pe.VirtBase;
    ldr_hal->EntryPoint   = (PVOID)(UINTN)(hal_pe.VirtBase + hal_pe.EntryRva);
    ldr_hal->SizeOfImage  = hal_pe.SizeOfImage;
    ldr_hal->LoadCount    = 1;
    make_kseg_unicode(&ldr_hal->FullDllName, "\\NT\\SYSTEM32\\hal.dll");
    make_kseg_unicode(&ldr_hal->BaseDllName, "hal.dll");
    kseg_list_append(&lpb->LoadOrderListHead, lpb_va + FIELD_OFFSET(LOADER_PARAMETER_BLOCK, LoadOrderListHead),
                     &ldr_hal->InLoadOrderLinks, ldr_hal_va + FIELD_OFFSET(LDR_DATA_TABLE_ENTRY, InLoadOrderLinks));

    /* NLS Data Block */
    UINT64 nls_blk_va = 0;
    PNLS_DATA_BLOCK nls_blk = (PNLS_DATA_BLOCK)heap_alloc(sizeof(NLS_DATA_BLOCK), &nls_blk_va);
    nls_blk->AnsiCodePageData     = (PVOID)(UINTN)PA_TO_KSEG0(nls_pa);
    nls_blk->OemCodePageData      = (PVOID)(UINTN)PA_TO_KSEG0(nls_pa + ansi_al);
    nls_blk->UnicodeCaseTableData = (PVOID)(UINTN)PA_TO_KSEG0(nls_pa + ansi_al + oem_al);

    /* ARC Disk Info */
    UINT64 adi_va = 0, ads_va = 0;
    PARC_DISK_INFORMATION adi = (PARC_DISK_INFORMATION)heap_alloc(sizeof(ARC_DISK_INFORMATION), &adi_va);
    PARC_DISK_SIGNATURE   ads = (PARC_DISK_SIGNATURE)heap_alloc(sizeof(ARC_DISK_SIGNATURE), &ads_va);
    kseg_list_init(&adi->DiskSignatures, adi_va + FIELD_OFFSET(ARC_DISK_INFORMATION, DiskSignatures));
    ads->Signature = 0x19940921;
    ads->ArcName   = make_kseg_ansi("multi(0)disk(0)rdisk(0)");
    ads->CheckSum  = 0;
    ads->ValidPartitionTable = TRUE;
    kseg_list_append(&adi->DiskSignatures, adi_va + FIELD_OFFSET(ARC_DISK_INFORMATION, DiskSignatures),
                     &ads->ListEntry, ads_va + FIELD_OFFSET(ARC_DISK_SIGNATURE, ListEntry));

    /* Populate LPB fields */
    lpb->KernelStack        = (ULONG)kstack_va;
    lpb->Prcb               = (ULONG)prcb_va;
    lpb->Process            = (ULONG)proc_va;
    lpb->Thread             = (ULONG)thrd_va;
    lpb->RegistryBase       = reg_pa ? (PVOID)(UINTN)PA_TO_KSEG0(reg_pa) : NULL;
    lpb->RegistryLength     = (ULONG)reg_sz;
    lpb->ConfigurationRoot  = build_arc_tree();
    lpb->ArcBootDeviceName  = make_kseg_ansi("multi(0)disk(0)rdisk(0)partition(1)");
    lpb->ArcHalDeviceName   = make_kseg_ansi("multi(0)disk(0)rdisk(0)partition(1)");
    lpb->NtBootPathName     = make_kseg_ansi("\\NT\\");
    lpb->NtHalPathName      = make_kseg_ansi("\\");
    lpb->LoadOptions        = make_kseg_ansi("WINNT35 ARM64");
    lpb->NlsData            = (PNLS_DATA_BLOCK)(UINTN)nls_blk_va;
    lpb->ArcDiskInformation = (PARC_DISK_INFORMATION)(UINTN)adi_va;

    /* ARM64 hardware descriptors in LoaderBlock->u.Arm64 */
    lpb->u.Arm64.DpcStack               = (ULONG)dstack_va;
    lpb->u.Arm64.PanicStack             = (ULONG)pstack_va;
    lpb->u.Arm64.PcrPage                = (ULONG)((pcr_pa - gRamBase) >> PAGE_SHIFT);
    lpb->u.Arm64.PdrPage                = (ULONG)(((UINT64)(UINTN)gPtPoolPhys - gRamBase) >> PAGE_SHIFT);
    lpb->u.Arm64.PhysicalRamBase        = gRamBase;
    lpb->u.Arm64.PhysicalRamSize        = gRamSize;
    lpb->u.Arm64.FramebufferPhysBase    = fb_phys;
    lpb->u.Arm64.FramebufferVirtBase    = fb_phys ? 0xF8000000UL : 0;
    lpb->u.Arm64.FramebufferSize        = fb_size;
    lpb->u.Arm64.FramebufferWidth       = fb_w;
    lpb->u.Arm64.FramebufferHeight      = fb_h;
    lpb->u.Arm64.FramebufferPitch       = fb_pitch;
    lpb->u.Arm64.FramebufferPixelFormat = fb_fmt;
    lpb->u.Arm64.UartPhysBase           = 0x09000000ULL;
    lpb->u.Arm64.UartVirtBase           = 0xFE000000UL;
    lpb->u.Arm64.RtcPhysBase            = 0x09010000ULL;
    lpb->u.Arm64.RtcVirtBase            = 0xFE010000UL;
    lpb->u.Arm64.GicDistPhysBase        = 0x08000000ULL;
    lpb->u.Arm64.GicDistVirtBase        = 0xFE100000UL;
    lpb->u.Arm64.GicCpuPhysBase         = 0x08010000ULL;
    lpb->u.Arm64.GicCpuVirtBase         = 0xFE110000UL;
    lpb->u.Arm64.GicRedistPhysBase      = 0x080A0000ULL;
    lpb->u.Arm64.GicRedistVirtBase      = 0xFE200000UL;
    lpb->u.Arm64.GicVersion             = 0; /* Auto-detected by HAL */
    lpb->u.Arm64.BootVolumeCount        = bv_count;
    lpb->u.Arm64.BootVolumeTable        = (PVOID)(UINTN)bv_va;

    /* 12. Build 3-level 4KB AArch64 Page Tables */
    UINT64 *l1 = alloc_pt_page();
    UINT64 l1_phys = (UINT64)(UINTN)l1;
    lpb->u.Arm64.PageTableRootPhysLow  = (ULONG)(l1_phys & 0xFFFFFFFFULL);
    lpb->u.Arm64.PageTableRootPhysHigh = (ULONG)(l1_phys >> 32);
    lpb->u.Arm64.PageTableVirtBase     = PA_TO_KSEG0(l1_phys);

    /* Allocate a dedicated low-PA trampoline page strictly inside 0x40000000..0x5DFFFFFF
     * so its identity mapping NEVER collides with KSEG0 (0x80000000..0x9FFFFFFF) on 1.25-1.5GB+ VMs! */
    EFI_PHYSICAL_ADDRESS tramp_low_pa = alloc_kseg_pages(1, EfiLoaderCode);
    UINTN tramp_sz = (UINTN)((const UINT8 *)Arm64JumpToKernelEnd - (const UINT8 *)(UINTN)&Arm64JumpToKernel);
    if (!tramp_low_pa || tramp_sz == 0 || tramp_sz > 4096) {
        log_str("OSLOADER: FATAL: Failed to stage low-PA trampoline!\n");
        while (1) __asm__ volatile("wfi");
    }
    bcopy_mem((void *)(UINTN)tramp_low_pa, (const void *)(UINTN)&Arm64JumpToKernel, tramp_sz);

    /* (a) Temporary Identity map for MMIO 0x00000000..0x3FFFFFFF (Device-nGnRnE) */
    for (UINT64 pa = 0; pa < 0x40000000ULL; pa += 0x200000ULL) {
        map_2mb(l1, pa, pa, PT_ATTR_DEVICE | PT_AP_EL1_RW | PT_PXN | PT_UXN);
    }
    /* (b) Temporary Identity map for RAM 0x40000000..0x7FDFFFFF (Normal WB, covers tramp_low_pa!) */
    for (UINT64 pa = 0x40000000ULL; pa < 0x7FE00000ULL; pa += 0x200000ULL) {
        map_2mb(l1, pa, pa, PT_ATTR_NORMAL | PT_SH_INNER | PT_AP_EL1_RW);
    }

    /* (c) KSEG0 Direct Map: 0x80000000..0x9FFFFFFF (512MB) -> gRamBase..gRamBase+512MB, EL1-only! */
    UINT64 kseg_map_len = gRamSize < 0x20000000ULL ? gRamSize : 0x20000000ULL;
    kseg_map_len = (kseg_map_len + 0x1FFFFFULL) & ~0x1FFFFFULL;
    for (UINT64 off = 0; off < kseg_map_len; off += 0x200000ULL) {
        map_2mb(l1, 0x80000000ULL + off, gRamBase + off,
                PT_ATTR_NORMAL | PT_SH_INNER | PT_AP_EL1_RW | PT_UXN);
    }

    /* (d) SharedUserData: 0xFFDF0000 (EL1 RW) and 0x7FFE0000 (EL0 RO) -> shared_pa */
    map_4kb(l1, 0xFFDF0000ULL, shared_pa, PT_ATTR_NORMAL | PT_SH_INNER | PT_AP_EL1_RW | PT_PXN | PT_UXN);
    map_4kb(l1, 0x7FFE0000ULL, shared_pa, PT_ATTR_NORMAL | PT_SH_INNER | PT_AP_EL0_RO | PT_PXN | PT_UXN);

    /* (e) GOP Framebuffer -> 0xF8000000 (Normal Non-Cacheable, up to 16MB) */
    if (fb_phys && fb_size) {
        UINT32 fbsz = (fb_size + 4095) & ~4095U;
        if (fbsz > 16 * 1024 * 1024) fbsz = 16 * 1024 * 1024;
        for (UINT32 off = 0; off < fbsz; off += 4096) {
            map_4kb(l1, 0xF8000000ULL + off, fb_phys + off,
                    PT_ATTR_NC | PT_SH_INNER | PT_AP_EL1_RW | PT_PXN | PT_UXN);
        }
    }

    /* (f) Hardware MMIO mappings in HAL region 0xFE000000+ (Device-nGnRnE, EL1-only) */
    for (UINT32 off = 0; off < 0x10000; off += 4096) {
        map_4kb(l1, 0xFE000000ULL + off, 0x09000000ULL + off, PT_ATTR_DEVICE | PT_AP_EL1_RW | PT_PXN | PT_UXN); /* PL011 */
        map_4kb(l1, 0xFE010000ULL + off, 0x09010000ULL + off, PT_ATTR_DEVICE | PT_AP_EL1_RW | PT_PXN | PT_UXN); /* PL031 */
        map_4kb(l1, 0xFE100000ULL + off, 0x08000000ULL + off, PT_ATTR_DEVICE | PT_AP_EL1_RW | PT_PXN | PT_UXN); /* GICD */
        map_4kb(l1, 0xFE110000ULL + off, 0x08010000ULL + off, PT_ATTR_DEVICE | PT_AP_EL1_RW | PT_PXN | PT_UXN); /* GICC */
    }
    for (UINT32 off = 0; off < 0x100000; off += 4096) {
        map_4kb(l1, 0xFE200000ULL + off, 0x080A0000ULL + off, PT_ATTR_DEVICE | PT_AP_EL1_RW | PT_PXN | PT_UXN); /* GICR */
    }

    /* 13. Pre-allocate buffer for UEFI GetMemoryMap & NT MEMORY_ALLOCATION_DESCRIPTORs
     *     (Must allocate BEFORE calling GetMemoryMap/ExitBootServices!) */
    UINTN mmap_buf_sz = 64 * 1024;
    UINT8 *mmap_buf = (UINT8 *)heap_alloc(mmap_buf_sz, NULL);
    #define MAX_NT_MDS 512
    UINT64 md_array_va = 0;
    PMEMORY_ALLOCATION_DESCRIPTOR md_array =
        (PMEMORY_ALLOCATION_DESCRIPTOR)heap_alloc(sizeof(MEMORY_ALLOCATION_DESCRIPTOR) * MAX_NT_MDS, &md_array_va);

    /* Add explicit NLS descriptor so INIT.C computes exact InitNlsTableSize! */
    UINT64 nls_start_pg = (nls_pa - gRamBase) >> PAGE_SHIFT;
    UINT64 nls_end_pg   = nls_start_pg + nls_total_pages;
    UINTN md_idx = 0;
    {
        UINT64 node_va = md_array_va + md_idx * sizeof(MEMORY_ALLOCATION_DESCRIPTOR);
        md_array[md_idx].MemoryType = LoaderNlsData;
        md_array[md_idx].BasePage   = (ULONG)nls_start_pg;
        md_array[md_idx].PageCount  = (ULONG)nls_total_pages;
        kseg_list_append(&lpb->MemoryDescriptorListHead,
                         lpb_va + FIELD_OFFSET(LOADER_PARAMETER_BLOCK, MemoryDescriptorListHead),
                         &md_array[md_idx].ListEntry, node_va);
        md_idx++;
    }

    /* Sync D-cache to PoC for page tables, heap, PCR, trampoline, and relocated kernel & HAL before disabling MMU */
    Arm64SyncCodeRange((UINT64)(UINTN)gPtPoolPhys, PT_POOL_PAGES * 4096ULL);
    Arm64SyncCodeRange((UINT64)(UINTN)gHeapPhys, gHeapSize);
    Arm64SyncCodeRange(pcr_pa, 4 * 4096ULL);
    Arm64SyncCodeRange(tramp_low_pa, 4096ULL);
    Arm64SyncCodeRange(ntos_pe.PhysBase, ntos_pe.SizeOfImage);
    Arm64SyncCodeRange(hal_pe.PhysBase, hal_pe.SizeOfImage);

    log_str("Exiting UEFI Boot Services and jumping to NTOSKRNL!KiSystemStartup...\n");

    /* 14. ExitBootServices retry loop & convert UEFI MemoryMap -> NT Memory Descriptors */
    UINTN map_key = 0, desc_sz = 0;
    UINT32 desc_ver = 0;
    EFI_STATUS st;
    for (int attempt = 0; attempt < 8; attempt++) {
        UINTN cur_sz = mmap_buf_sz;
        st = gBS->GetMemoryMap(&cur_sz, (EFI_MEMORY_DESCRIPTOR *)mmap_buf, &map_key, &desc_sz, &desc_ver);
        if (EFI_ERROR(st)) continue;
        st = gBS->ExitBootServices(ImageHandle, map_key);
        if (!EFI_ERROR(st)) {
            /* Populate NT MEMORY_ALLOCATION_DESCRIPTOR list from final UEFI map,
             * splitting out [nls_start_pg, nls_end_pg) so NLS pages are not double-counted! */
            UINTN count = cur_sz / desc_sz;
            for (UINTN i = 0; i < count && md_idx < MAX_NT_MDS; i++) {
                EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)(mmap_buf + i * desc_sz);
                if (d->PhysicalStart < gRamBase) continue;
                if (d->PhysicalStart >= gRamBase + MAX_NT_PHYS_RAM) continue;
                UINT64 base_pg = (d->PhysicalStart - gRamBase) >> PAGE_SHIFT;
                UINT64 pg_cnt  = d->NumberOfPages;
                if (base_pg + pg_cnt > (MAX_NT_PHYS_RAM >> PAGE_SHIFT)) {
                    pg_cnt = (MAX_NT_PHYS_RAM >> PAGE_SHIFT) - base_pg;
                }
                if (pg_cnt == 0) continue;
                TYPE_OF_MEMORY nt_type = LoaderFirmwarePermanent;
                switch (d->Type) {
                    case EfiConventionalMemory: nt_type = LoaderFree; break;
                    case EfiBootServicesCode:
                    case EfiBootServicesData:   nt_type = LoaderFirmwareTemporary; break;
                    case EfiLoaderCode:         nt_type = LoaderSystemCode; break;
                    case EfiLoaderData:         nt_type = LoaderOsloaderHeap; break;
                    default:                    nt_type = LoaderFirmwarePermanent; break;
                }
                UINT64 segs[2][2];
                UINTN nsegs = 0;
                UINT64 end_pg = base_pg + pg_cnt;
                if (end_pg <= nls_start_pg || base_pg >= nls_end_pg) {
                    segs[nsegs][0] = base_pg;
                    segs[nsegs][1] = pg_cnt;
                    nsegs++;
                } else {
                    if (base_pg < nls_start_pg) {
                        segs[nsegs][0] = base_pg;
                        segs[nsegs][1] = nls_start_pg - base_pg;
                        nsegs++;
                    }
                    if (end_pg > nls_end_pg) {
                        segs[nsegs][0] = nls_end_pg;
                        segs[nsegs][1] = end_pg - nls_end_pg;
                        nsegs++;
                    }
                }
                for (UINTN s = 0; s < nsegs && md_idx < MAX_NT_MDS; s++) {
                    UINT64 node_va = md_array_va + md_idx * sizeof(MEMORY_ALLOCATION_DESCRIPTOR);
                    md_array[md_idx].MemoryType = nt_type;
                    md_array[md_idx].BasePage   = (ULONG)segs[s][0];
                    md_array[md_idx].PageCount  = (ULONG)segs[s][1];
                    kseg_list_append(&lpb->MemoryDescriptorListHead,
                                     lpb_va + FIELD_OFFSET(LOADER_PARAMETER_BLOCK, MemoryDescriptorListHead),
                                     &md_array[md_idx].ListEntry, node_va);
                    md_idx++;
                }
            }
            break;
        }
    }

    if (EFI_ERROR(st)) {
        uart_putc('!'); uart_putc('E'); uart_putc('B'); uart_putc('S'); uart_putc('\n');
        while (1) __asm__ volatile("wfi");
    }

    /* 15. Switch to NT 3.5 ARM64 page tables via low-PA trampoline and jump to KiSystemStartup(LoaderBlock)! */
    ((PFN_ARM64_JUMP)(UINTN)tramp_low_pa)(
        lpb_va,
        ntos_pe.VirtBase + ntos_pe.EntryRva,
        kstack_va,
        pcr_va,
        l1_phys
    );

    while (1) __asm__ volatile("wfi");
    return EFI_SUCCESS;
}
