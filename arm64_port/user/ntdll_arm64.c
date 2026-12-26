/*++
ARM64 NTDLL.DLL for Windows NT 3.5 (Build 782).
Exports all 187 NT 3.5 EL0 SVC #0 system call stubs (from SERVICES.TAB)
plus LdrInitializeThunk (dynamic PE32+ IAT import binder),
KiUserApcDispatcher, KiUserExceptionDispatcher, and NtCurrentTeb.
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1

#include "nt.h"
#include "ntimage.h"

int _fltused = 0;

struct _TEB *NtCurrentTeb(void) {
    struct _TEB *teb;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(teb));
    return teb;
}

static int ldr_strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static int ldr_stricmp(const char *a, const char *b) {
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return (int)(unsigned char)ca - (int)(unsigned char)cb;
        a++; b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static ULONG_PTR ldr_lookup_export(PUCHAR dll_base, const char *name, USHORT ordinal, BOOLEAN by_ordinal) {
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)dll_base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(dll_base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;

    IMAGE_DATA_DIRECTORY exp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!exp_dir.VirtualAddress || !exp_dir.Size) return 0;
    PIMAGE_EXPORT_DIRECTORY exp = (PIMAGE_EXPORT_DIRECTORY)(dll_base + exp_dir.VirtualAddress);
    PULONG funcs = (PULONG)(dll_base + exp->AddressOfFunctions);

    if (by_ordinal) {
        ULONG idx = (ULONG)ordinal - exp->Base;
        if (idx >= exp->NumberOfFunctions) return 0;
        return (ULONG_PTR)(dll_base + funcs[idx]);
    }

    PULONG names = (PULONG)(dll_base + exp->AddressOfNames);
    PUSHORT ords = (PUSHORT)(dll_base + exp->AddressOfNameOrdinals);
    for (ULONG i = 0; i < exp->NumberOfNames; i++) {
        const char *en = (const char *)(dll_base + names[i]);
        if (ldr_strcmp(en, name) == 0) {
            USHORT ord_idx = ords[i];
            if (ord_idx < exp->NumberOfFunctions) {
                return (ULONG_PTR)(dll_base + funcs[ord_idx]);
            }
        }
    }
    return 0;
}

static void ldr_bind_image_imports(PUCHAR img_base, PUCHAR ntdll_base) {
    if (!img_base || !ntdll_base) return;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)img_base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(img_base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return;
    }

    IMAGE_DATA_DIRECTORY imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!imp_dir.VirtualAddress || !imp_dir.Size) return;

    PIMAGE_IMPORT_DESCRIPTOR desc = (PIMAGE_IMPORT_DESCRIPTOR)(img_base + imp_dir.VirtualAddress);
    while (desc->Name != 0) {
        const char *dll_name = (const char *)(img_base + desc->Name);
        if (ldr_stricmp(dll_name, "ntdll.dll") == 0) {
            ULONG orig_rva = desc->Characteristics ? desc->Characteristics : desc->FirstThunk;
            PIMAGE_THUNK_DATA orig = (PIMAGE_THUNK_DATA)(img_base + orig_rva);
            PIMAGE_THUNK_DATA iat  = (PIMAGE_THUNK_DATA)(img_base + desc->FirstThunk);
            while (orig->u1.Ordinal != 0) {
                ULONG_PTR resolved = 0;
                if (IMAGE_SNAP_BY_ORDINAL(orig->u1.Ordinal)) {
                    resolved = ldr_lookup_export(ntdll_base, NULL, (USHORT)IMAGE_ORDINAL(orig->u1.Ordinal), TRUE);
                } else {
                    PIMAGE_IMPORT_BY_NAME ibn = (PIMAGE_IMPORT_BY_NAME)(img_base + (ULONG)orig->u1.AddressOfData);
                    resolved = ldr_lookup_export(ntdll_base, (const char *)ibn->Name, 0, FALSE);
                }
                if (resolved) {
                    iat->u1.Function = (ULONGLONG)resolved;
                }
                orig++;
                iat++;
            }
        }
        desc++;
    }
}

void LdrInitializeThunk(PVOID NormalContext, PVOID SystemArgument1, PVOID SystemArgument2) {
    (void)SystemArgument2;
    PTEB teb = NtCurrentTeb();
    if (teb && teb->ProcessEnvironmentBlock && SystemArgument1) {
        PPEB peb = teb->ProcessEnvironmentBlock;
        PVOID expected = NULL;
        if (__atomic_compare_exchange_n((PVOID *)&peb->Ldr, &expected, (PVOID)1,
                                        0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            /* First thread in this process: dynamically bind main image PE32+ imports to NTDLL.DLL */
            ldr_bind_image_imports((PUCHAR)peb->ImageBaseAddress, (PUCHAR)SystemArgument1);
            __atomic_store_n((PVOID *)&peb->Ldr, SystemArgument1, __ATOMIC_SEQ_CST);
        } else {
            /* Wait if thread 1 is still finishing IAT binding */
            while (__atomic_load_n((PVOID *)&peb->Ldr, __ATOMIC_SEQ_CST) == (PVOID)1) {
                __asm__ volatile("yield");
            }
        }
    }

    if (NormalContext) {
        NtContinue((PCONTEXT)NormalContext, FALSE);
    }
    NtTerminateThread(NtCurrentThread(), STATUS_UNSUCCESSFUL);
}

void KiUserApcDispatcher(
    PVOID NormalContext,
    PVOID SystemArgument1,
    PVOID SystemArgument2,
    PVOID NormalRoutine,
    PVOID ContextRecord
    )
{
    if (NormalRoutine == (PVOID)LdrInitializeThunk) {
        LdrInitializeThunk(ContextRecord, SystemArgument1, SystemArgument2);
        return;
    }
    if (NormalRoutine) {
        typedef void (*PFN_APC)(PVOID, PVOID, PVOID);
        ((PFN_APC)NormalRoutine)(NormalContext, SystemArgument1, SystemArgument2);
    }
    if (ContextRecord) {
        NtContinue((PCONTEXT)ContextRecord, TRUE);
    }
    NtTerminateThread(NtCurrentThread(), STATUS_SUCCESS);
}

void KiUserExceptionDispatcher(PVOID ExceptionRecord, PVOID ContextRecord) {
    (void)ExceptionRecord;
    (void)ContextRecord;
    NtTerminateThread(NtCurrentThread(), STATUS_ACCESS_VIOLATION);
}

BOOLEAN NtDllEntry(PVOID DllBase, ULONG Reason, PVOID Reserved) {
    (void)DllBase; (void)Reason; (void)Reserved;
    return TRUE;
}
