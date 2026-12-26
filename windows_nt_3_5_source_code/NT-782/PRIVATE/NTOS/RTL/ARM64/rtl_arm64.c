/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 Port for Windows NT 3.5 (Build 782)

Module Name:

    rtl_arm64.c

Abstract:

    ARM64 Runtime Library architecture-specific routines:
    - Large integer arithmetic (64-bit native on ARM64!)
    - Memory operations (RtlZeroMemory, RtlFillMemory, RtlMoveMemory, RtlCompareMemory)
    - Structured Exception Handling (__C_specific_handler, RtlRaiseException, RtlUnwind, RtlCaptureContext)
    - NtCurrentTeb, DebugBreakPoint, DebugPrompt, DebugLoadImageSymbols

--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ntrtlp.h"
#include "stdio.h"

/* Memory operations */
#undef RtlZeroMemory
#undef RtlFillMemory
#undef RtlMoveMemory
#undef RtlCopyMemory

VOID RtlZeroMemory(IN PVOID Destination, IN ULONG Length) {
    UCHAR *d = (UCHAR *)Destination;
    while (Length--) *d++ = 0;
}

VOID RtlFillMemory(IN PVOID Destination, IN ULONG Length, IN UCHAR Fill) {
    UCHAR *d = (UCHAR *)Destination;
    while (Length--) *d++ = Fill;
}

VOID RtlFillMemoryUlong(IN PVOID Destination, IN ULONG Length, IN ULONG Pattern) {
    ULONG *d = (ULONG *)Destination;
    ULONG count = Length >> 2;
    while (count--) *d++ = Pattern;
}

VOID RtlMoveMemory(IN PVOID Destination, IN CONST VOID *Source, IN ULONG Length) {
    UCHAR *d = (UCHAR *)Destination;
    const UCHAR *s = (const UCHAR *)Source;
    if (d == s || Length == 0) return;
    if (d < s || d >= s + Length) {
        while (Length--) *d++ = *s++;
    } else {
        d += Length;
        s += Length;
        while (Length--) *--d = *--s;
    }
}

VOID RtlCopyMemory(IN PVOID Destination, IN CONST VOID *Source, IN ULONG Length) {
    RtlMoveMemory(Destination, Source, Length);
}

ULONG RtlCompareMemory(IN PVOID Source1, IN PVOID Source2, IN ULONG Length) {
    const UCHAR *a = (const UCHAR *)Source1;
    const UCHAR *b = (const UCHAR *)Source2;
    ULONG i;
    for (i = 0; i < Length; i++) {
        if (a[i] != b[i]) break;
    }
    return i;
}

/* Native 64-bit Large Integer Arithmetic */
LARGE_INTEGER RtlLargeIntegerAdd(IN LARGE_INTEGER Addend1, IN LARGE_INTEGER Addend2) {
    LARGE_INTEGER r; r.QuadPart = Addend1.QuadPart + Addend2.QuadPart; return r;
}

LARGE_INTEGER RtlLargeIntegerSubtract(IN LARGE_INTEGER Minuend, IN LARGE_INTEGER Subtrahend) {
    LARGE_INTEGER r; r.QuadPart = Minuend.QuadPart - Subtrahend.QuadPart; return r;
}

LARGE_INTEGER RtlLargeIntegerNegate(IN LARGE_INTEGER Subtrahend) {
    LARGE_INTEGER r; r.QuadPart = -Subtrahend.QuadPart; return r;
}

LARGE_INTEGER RtlEnlargedIntegerMultiply(IN LONG Multiplicand, IN LONG Multiplier) {
    LARGE_INTEGER r; r.QuadPart = (LONGLONG)Multiplicand * (LONGLONG)Multiplier; return r;
}

LARGE_INTEGER RtlEnlargedUnsignedMultiply(IN ULONG Multiplicand, IN ULONG Multiplier) {
    LARGE_INTEGER r; r.QuadPart = (LONGLONG)((ULONGLONG)Multiplicand * (ULONGLONG)Multiplier); return r;
}

ULONG RtlEnlargedUnsignedDivide(IN ULARGE_INTEGER Dividend, IN ULONG Divisor, IN PULONG Remainder OPTIONAL) {
    if (Remainder) *Remainder = (ULONG)(Dividend.QuadPart % Divisor);
    return (ULONG)(Dividend.QuadPart / Divisor);
}

LARGE_INTEGER RtlExtendedIntegerMultiply(IN LARGE_INTEGER Multiplicand, IN LONG Multiplier) {
    LARGE_INTEGER r; r.QuadPart = Multiplicand.QuadPart * (LONGLONG)Multiplier; return r;
}

LARGE_INTEGER RtlExtendedLargeIntegerDivide(IN LARGE_INTEGER Dividend, IN ULONG Divisor, IN OUT PULONG Remainder OPTIONAL) {
    LARGE_INTEGER r;
    ULONGLONG u = (ULONGLONG)Dividend.QuadPart;
    if (Remainder) *Remainder = (ULONG)(u % Divisor);
    r.QuadPart = (LONGLONG)(u / Divisor);
    return r;
}

LARGE_INTEGER RtlLargeIntegerDivide(IN LARGE_INTEGER Dividend, IN LARGE_INTEGER Divisor, OUT PLARGE_INTEGER Remainder OPTIONAL) {
    LARGE_INTEGER r;
    ULONGLONG u = (ULONGLONG)Dividend.QuadPart;
    ULONGLONG d = (ULONGLONG)Divisor.QuadPart;
    if (Remainder) Remainder->QuadPart = (LONGLONG)(u % d);
    r.QuadPart = (LONGLONG)(u / d);
    return r;
}

LARGE_INTEGER RtlExtendedMagicDivide(IN LARGE_INTEGER Dividend, IN LARGE_INTEGER MagicDivisor, IN CCHAR ShiftCount) {
    /* 128-bit signed multiply high >> ShiftCount */
    LARGE_INTEGER r;
    BOOLEAN neg = FALSE;
    ULONGLONG a = (ULONGLONG)Dividend.QuadPart;
    if (Dividend.QuadPart < 0) { neg = TRUE; a = (ULONGLONG)(-Dividend.QuadPart); }
    unsigned __int128 prod = (unsigned __int128)a * (unsigned __int128)(ULONGLONG)MagicDivisor.QuadPart;
    ULONGLONG hi = (ULONGLONG)(prod >> 64);
    ULONGLONG q = hi >> ShiftCount;
    r.QuadPart = neg ? -(LONGLONG)q : (LONGLONG)q;
    return r;
}

LARGE_INTEGER RtlLargeIntegerShiftLeft(IN LARGE_INTEGER LargeInteger, IN CCHAR ShiftCount) {
    LARGE_INTEGER r; r.QuadPart = LargeInteger.QuadPart << (ShiftCount & 63); return r;
}

LARGE_INTEGER RtlLargeIntegerShiftRight(IN LARGE_INTEGER LargeInteger, IN CCHAR ShiftCount) {
    LARGE_INTEGER r; r.QuadPart = (LONGLONG)((ULONGLONG)LargeInteger.QuadPart >> (ShiftCount & 63)); return r;
}

LARGE_INTEGER RtlLargeIntegerArithmeticShift(IN LARGE_INTEGER LargeInteger, IN CCHAR ShiftCount) {
    LARGE_INTEGER r; r.QuadPart = LargeInteger.QuadPart >> (ShiftCount & 63); return r;
}

LARGE_INTEGER RtlConvertLongToLargeInteger(IN LONG SignedInteger) {
    LARGE_INTEGER r; r.QuadPart = (LONGLONG)SignedInteger; return r;
}

LARGE_INTEGER RtlConvertUlongToLargeInteger(IN ULONG UnsignedInteger) {
    LARGE_INTEGER r; r.QuadPart = (LONGLONG)(ULONGLONG)UnsignedInteger; return r;
}

/* TEB & Stack helpers */
struct _TEB *NtCurrentTeb(VOID) {
    PKTHREAD Thread = KeGetCurrentThread();
    return Thread ? (struct _TEB *)Thread->Teb : NULL;
}

VOID RtlGetCallersAddress(OUT PVOID *CallersAddress, OUT PVOID *CallersCaller) {
    if (CallersAddress) *CallersAddress = NULL;
    if (CallersCaller)  *CallersCaller  = NULL;
}

/* ============================================================================
 * Real Windows ARM64 Kernel Structured Exception Handling (.pdata / .xdata)
 * Supports Clang --target=aarch64-windows-msvc try/except/finally in NTOSKRNL!
 * ============================================================================ */

extern IMAGE_DOS_HEADER __ImageBase;
extern VOID RtlArm64RestoreContext(IN PCONTEXT ContextRecord);

typedef struct _ARM64_SCOPE_RECORD {
    ULONG BeginAddress;
    ULONG EndAddress;
    ULONG HandlerAddress;
    ULONG JumpTarget;
} ARM64_SCOPE_RECORD, *PARM64_SCOPE_RECORD;

typedef struct _ARM64_SCOPE_TABLE {
    ULONG Count;
    ARM64_SCOPE_RECORD ScopeRecord[1];
} ARM64_SCOPE_TABLE, *PARM64_SCOPE_TABLE;

static BOOLEAN RtlpGetKernelPdata(OUT ULONG_PTR *OutImageBase, OUT PRUNTIME_FUNCTION *OutTable, OUT ULONG *OutCount) {
    ULONG_PTR base = (ULONG_PTR)&__ImageBase;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return FALSE;
    IMAGE_DATA_DIRECTORY exc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (!exc.VirtualAddress || exc.Size < sizeof(RUNTIME_FUNCTION)) return FALSE;
    *OutImageBase = base;
    *OutTable = (PRUNTIME_FUNCTION)(base + exc.VirtualAddress);
    *OutCount = exc.Size / sizeof(RUNTIME_FUNCTION);
    return TRUE;
}

static ULONG RtlpGetFunctionLength(IN ULONG_PTR ImageBase, IN PRUNTIME_FUNCTION Rf) {
    if ((Rf->UnwindData & 3UL) != 0) {
        return ((Rf->UnwindData >> 2) & 0x7FFUL) * 4UL;
    }
    const ULONG *xdata = (const ULONG *)(ImageBase + Rf->UnwindData);
    return (xdata[0] & 0x3FFFFUL) * 4UL;
}

PRUNTIME_FUNCTION RtlLookupFunctionEntry(IN ULONG_PTR ControlPc, OUT PULONG_PTR ImageBase, IN OUT PVOID HistoryTable OPTIONAL) {
    (VOID)HistoryTable;
    ULONG_PTR base = 0;
    PRUNTIME_FUNCTION table = NULL;
    ULONG count = 0;
    if (!RtlpGetKernelPdata(&base, &table, &count)) {
        if (ImageBase) *ImageBase = 0;
        return NULL;
    }
    if (ControlPc < base) {
        if (ImageBase) *ImageBase = 0;
        return NULL;
    }
    ULONG rva = (ULONG)(ControlPc - base);
    ULONG lo = 0, hi = count;
    while (lo < hi) {
        ULONG mid = lo + ((hi - lo) >> 1);
        ULONG start = table[mid].BeginAddress;
        if (rva < start) {
            hi = mid;
        } else {
            ULONG flen = RtlpGetFunctionLength(base, &table[mid]);
            if (rva < start + flen) {
                if (ImageBase) *ImageBase = base;
                return &table[mid];
            }
            lo = mid + 1;
        }
    }
    if (ImageBase) *ImageBase = 0;
    return NULL;
}

typedef struct _ARM64_UNWIND_OP {
    UCHAR Kind; /* 1=alloc, 2=save_gp, 3=save_gp_pair, 4=save_fp_pair, 5=save_fp, 6=set_fp, 7=add_fp, 8=save_lrpair */
    UCHAR Reg;
    USHORT PreDec; /* non-zero: post-add SP after load */
    ULONG Offset;  /* byte offset or alloc size */
} ARM64_UNWIND_OP;

static BOOLEAN RtlpVirtualUnwindArm64(
    IN ULONG_PTR ImageBase,
    IN PRUNTIME_FUNCTION Rf,
    IN OUT PCONTEXT Ctx,
    OUT PVOID *OutHandler,
    OUT PVOID *OutHandlerData,
    OUT ULONG_PTR *OutEstablisherFrame
    )
{
    if (OutHandler) *OutHandler = NULL;
    if (OutHandlerData) *OutHandlerData = NULL;
    if (OutEstablisherFrame) *OutEstablisherFrame = (ULONG_PTR)Ctx->Fp;

    ULONG uw = Rf->UnwindData;
    ULONG flag = uw & 3UL;
    BOOLEAN lr_restored = FALSE;
    BOOLEAN used_fp = FALSE;

    if (flag != 0) {
        /* Packed ARM64 unwind data */
        ULONG regf = (uw >> 13) & 7UL;
        ULONG regi = (uw >> 16) & 0xFUL;
        ULONG h    = (uw >> 20) & 1UL;
        ULONG cr   = (uw >> 21) & 3UL;
        ULONG fsz  = ((uw >> 23) & 0x1FFUL) * 16UL;
        ULONG int_size = regi * 8UL;
        if (cr == 1) int_size += 8UL;
        ULONG fp_size = regf ? ((regf + 1UL) * 8UL) : 0UL;
        ULONG reg_save_size = (int_size + fp_size + 15UL) & ~15UL;
        ULONG_PTR sp = (ULONG_PTR)Ctx->Sp;

        if (cr == 3) {
            sp = (ULONG_PTR)Ctx->Fp;
            used_fp = TRUE;
        }
        if (OutEstablisherFrame) *OutEstablisherFrame = used_fp ? (ULONG_PTR)Ctx->Fp : (ULONG_PTR)Ctx->Sp;

        ULONG_PTR save_base = sp + fsz - reg_save_size - (h ? 64UL : 0UL);
        if (cr == 3) {
            /* FP/LR saved at [sp] */
            Ctx->Fp = *(ULONGLONG *)sp;
            Ctx->Lr = *(ULONGLONG *)(sp + 8);
            lr_restored = TRUE;
            save_base = sp + 16;
        }
        ULONG_PTR p = save_base;
        for (ULONG r = 0; r < regi && r < 10; r++) {
            Ctx->X[19 + r] = *(ULONGLONG *)p;
            p += 8;
        }
        if (cr == 1) {
            Ctx->Lr = *(ULONGLONG *)p;
            lr_restored = TRUE;
            p += 8;
        }
        if (regf) {
            for (ULONG r = 0; r <= regf && r < 8; r++) {
                *(ULONGLONG *)&Ctx->V[8 + r] = *(ULONGLONG *)p;
                p += 8;
            }
        }
        Ctx->Sp = sp + fsz;
        Ctx->Pc = Ctx->Lr;
        (VOID)lr_restored;
        return TRUE;
    }

    /* Full .xdata record */
    const ULONG *xdata = (const ULONG *)(ImageBase + uw);
    ULONG hdr = xdata[0];
    ULONG x_bit = (hdr >> 20) & 1UL;
    ULONG e_bit = (hdr >> 21) & 1UL;
    ULONG epilog_cnt = (hdr >> 22) & 0x1FUL;
    ULONG code_words = (hdr >> 27) & 0x1FUL;
    ULONG woff = 1;
    if (epilog_cnt == 0 && code_words == 0) {
        ULONG ext = xdata[woff++];
        epilog_cnt = ext & 0xFFFFUL;
        code_words = (ext >> 16) & 0xFFUL;
    }
    if (e_bit == 0) {
        woff += epilog_cnt;
    }
    const UCHAR *codes = (const UCHAR *)&xdata[woff];
    ULONG code_bytes = code_words * 4UL;
    woff += code_words;

    if (x_bit) {
        ULONG handler_rva = xdata[woff++];
        if (OutHandler && handler_rva) *OutHandler = (PVOID)(ImageBase + handler_rva);
        if (OutHandlerData) *OutHandlerData = (PVOID)&xdata[woff];
    }

    /* Pass 1: decode raw opcodes in unwind order, deferring save_next (0xE6) to resolve in forward prolog order */
    ARM64_UNWIND_OP ops[64];
    UCHAR is_save_next[64];
    ULONG nops = 0;
    ULONG i = 0;
    while (i < code_bytes && nops < 64) {
        UCHAR b0 = codes[i++];
        if (b0 == 0xE4 || b0 == 0xE5) break; /* end / end_c */
        if (b0 == 0xE3) continue;            /* nop */
        is_save_next[nops] = 0;
        RtlZeroMemory(&ops[nops], sizeof(ARM64_UNWIND_OP));
        if (b0 < 0x20) {
            ops[nops].Kind = 1; ops[nops].Offset = (ULONG)(b0 & 0x1F) * 16UL; nops++;
        } else if (b0 < 0x40) {
            ops[nops].Kind = 3; ops[nops].Reg = 19; ops[nops].Offset = 0; ops[nops].PreDec = (USHORT)((b0 & 0x1F) * 8); nops++;
        } else if (b0 < 0x80) {
            ops[nops].Kind = 3; ops[nops].Reg = 29; ops[nops].Offset = (ULONG)(b0 & 0x3F) * 8UL; nops++;
        } else if (b0 < 0xC0) {
            ops[nops].Kind = 3; ops[nops].Reg = 29; ops[nops].Offset = 0; ops[nops].PreDec = (USHORT)(((b0 & 0x3F) + 1) * 8); nops++;
        } else if (b0 < 0xC8 && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 1; ops[nops].Offset = ((((ULONG)(b0 & 7) << 8) | b1) * 16UL); nops++;
        } else if (b0 < 0xCC && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 3; ops[nops].Reg = (UCHAR)(19 + (((b0 & 3) << 2) | (b1 >> 6)));
            ops[nops].Offset = (ULONG)(b1 & 0x3F) * 8UL; nops++;
        } else if (b0 < 0xD0 && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 3; ops[nops].Reg = (UCHAR)(19 + (((b0 & 3) << 2) | (b1 >> 6)));
            ops[nops].Offset = 0; ops[nops].PreDec = (USHORT)(((b1 & 0x3F) + 1) * 8); nops++;
        } else if (b0 < 0xD4 && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 2; ops[nops].Reg = (UCHAR)(19 + (((b0 & 3) << 2) | (b1 >> 6)));
            ops[nops].Offset = (ULONG)(b1 & 0x3F) * 8UL; nops++;
        } else if (b0 < 0xD6 && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 2; ops[nops].Reg = (UCHAR)(19 + (((b0 & 1) << 3) | (b1 >> 5)));
            ops[nops].Offset = 0; ops[nops].PreDec = (USHORT)(((b1 & 0x1F) + 1) * 8); nops++;
        } else if (b0 < 0xD8 && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 8; ops[nops].Reg = (UCHAR)(19 + 2 * (((b0 & 1) << 2) | (b1 >> 6)));
            ops[nops].Offset = (ULONG)(b1 & 0x3F) * 8UL; nops++;
        } else if (b0 < 0xDA && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 4; ops[nops].Reg = (UCHAR)(8 + (((b0 & 1) << 2) | (b1 >> 6)));
            ops[nops].Offset = (ULONG)(b1 & 0x3F) * 8UL; nops++;
        } else if (b0 < 0xDC && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 4; ops[nops].Reg = (UCHAR)(8 + (((b0 & 1) << 2) | (b1 >> 6)));
            ops[nops].Offset = 0; ops[nops].PreDec = (USHORT)(((b1 & 0x3F) + 1) * 8); nops++;
        } else if (b0 < 0xDE && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 5; ops[nops].Reg = (UCHAR)(8 + (((b0 & 1) << 2) | (b1 >> 6)));
            ops[nops].Offset = (ULONG)(b1 & 0x3F) * 8UL; nops++;
        } else if (b0 == 0xDE && i < code_bytes) {
            UCHAR b1 = codes[i++];
            ops[nops].Kind = 5; ops[nops].Reg = (UCHAR)(8 + ((b1 >> 5) & 7));
            ops[nops].Offset = 0; ops[nops].PreDec = (USHORT)(((b1 & 0x1F) + 1) * 8); nops++;
        } else if (b0 == 0xE0 && i + 2 < code_bytes) {
            ULONG x = ((ULONG)codes[i] << 16) | ((ULONG)codes[i+1] << 8) | codes[i+2];
            i += 3;
            ops[nops].Kind = 1; ops[nops].Offset = x * 16UL; nops++;
        } else if (b0 == 0xE1) {
            ops[nops].Kind = 6; used_fp = TRUE; nops++;
        } else if (b0 == 0xE2 && i < code_bytes) {
            ops[nops].Kind = 7; ops[nops].Offset = (ULONG)codes[i++] * 8UL; used_fp = TRUE; nops++;
        } else if (b0 == 0xE6) {
            is_save_next[nops] = 1; nops++;
        } else if (b0 == 0xE7 && i + 1 < code_bytes) {
            i += 2;
        }
    }

    if (OutEstablisherFrame) *OutEstablisherFrame = used_fp ? (ULONG_PTR)Ctx->Fp : (ULONG_PTR)Ctx->Sp;

    /* Pass 2: resolve save_next in forward prolog order (walking ops[] from nops-1 down to 0) */
    for (LONG k = (LONG)nops - 1; k >= 0; k--) {
        if (is_save_next[k] && k + 1 < (LONG)nops) {
            ARM64_UNWIND_OP *prev = &ops[k + 1];
            ops[k].Kind   = prev->Kind;
            ops[k].Reg    = (UCHAR)(prev->Reg + 2);
            ops[k].PreDec = 0;
            ops[k].Offset = prev->Offset + 16;
        }
    }

    /* Pass 3: execute ops[] in unwind order (0 .. nops-1) */
    ULONG_PTR sp = (ULONG_PTR)Ctx->Sp;
    for (ULONG k = 0; k < nops; k++) {
        ARM64_UNWIND_OP *op = &ops[k];
        switch (op->Kind) {
            case 1: /* alloc */
                sp += op->Offset;
                break;
            case 2: /* save_gp */
                if (op->Reg < 31) Ctx->X[op->Reg] = *(ULONGLONG *)(sp + op->Offset);
                if (op->PreDec) sp += op->PreDec;
                break;
            case 3: /* save_gp_pair */
                if (op->Reg + 1 < 31) {
                    Ctx->X[op->Reg]     = *(ULONGLONG *)(sp + op->Offset);
                    Ctx->X[op->Reg + 1] = *(ULONGLONG *)(sp + op->Offset + 8);
                    if (op->Reg + 1 == 30) lr_restored = TRUE;
                }
                if (op->PreDec) sp += op->PreDec;
                break;
            case 4: /* save_fp_pair */
                if (op->Reg + 1 < 32) {
                    *(ULONGLONG *)&Ctx->V[op->Reg]     = *(ULONGLONG *)(sp + op->Offset);
                    *(ULONGLONG *)&Ctx->V[op->Reg + 1] = *(ULONGLONG *)(sp + op->Offset + 8);
                }
                if (op->PreDec) sp += op->PreDec;
                break;
            case 5: /* save_fp */
                if (op->Reg < 32) *(ULONGLONG *)&Ctx->V[op->Reg] = *(ULONGLONG *)(sp + op->Offset);
                if (op->PreDec) sp += op->PreDec;
                break;
            case 6: /* set_fp */
                sp = (ULONG_PTR)Ctx->Fp;
                break;
            case 7: /* add_fp */
                sp = (ULONG_PTR)Ctx->Fp - op->Offset;
                break;
            case 8: /* save_lrpair */
                if (op->Reg < 31) {
                    Ctx->X[op->Reg] = *(ULONGLONG *)(sp + op->Offset);
                    Ctx->Lr         = *(ULONGLONG *)(sp + op->Offset + 8);
                    lr_restored = TRUE;
                }
                break;
            default:
                break;
        }
    }

    Ctx->Sp = sp;
    Ctx->Pc = Ctx->Lr;
    (VOID)lr_restored;
    return TRUE;
}

/* Dispatch an exception through NTOSKRNL's ARM64 .pdata/.xdata SEH tables.
 * If handled, fills OutTargetContext with the resumed frame state (Pc=JumpTarget, X0=ExceptionCode)
 * and returns TRUE; otherwise returns FALSE. */
BOOLEAN RtlArm64DispatchKernelException(
    IN PEXCEPTION_RECORD ExceptionRecord,
    IN PCONTEXT InitialContext,
    OUT PCONTEXT OutTargetContext
    )
{
    CONTEXT WalkCtx = *InitialContext;
    EXCEPTION_POINTERS Ep;
    Ep.ExceptionRecord = ExceptionRecord;
    Ep.ContextRecord   = InitialContext;

    typedef LONG (*PFN_SEH_FILTER)(PEXCEPTION_POINTERS, PVOID);
    typedef VOID (*PFN_SEH_FINALLY)(BOOLEAN, PVOID);

    for (ULONG depth = 0; depth < 64; depth++) {
        ULONG_PTR control_pc = (ULONG_PTR)WalkCtx.Pc;
        if (depth > 0 && control_pc >= 4) {
            control_pc -= 4; /* Return address points after BL instruction */
        }
        ULONG_PTR img_base = 0;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(control_pc, &img_base, NULL);
        if (!rf || !img_base) {
            /* Windows ARM64 ABI: leaf functions (e.g. ProbeForWrite) have no .pdata entry;
             * unwind depth==0 leaf frame by stepping to caller's Lr! */
            if (depth == 0 && WalkCtx.Lr != 0 && WalkCtx.Lr != WalkCtx.Pc) {
                WalkCtx.Pc = WalkCtx.Lr;
                continue;
            }
            return FALSE;
        }

        CONTEXT FrameCtx = WalkCtx; /* Context BEFORE unwinding this frame */
        PVOID handler = NULL;
        PVOID handler_data = NULL;
        ULONG_PTR establisher = 0;
        if (!RtlpVirtualUnwindArm64(img_base, rf, &WalkCtx, &handler, &handler_data, &establisher)) {
            return FALSE;
        }

        if (handler == (PVOID)__C_specific_handler && handler_data != NULL) {
            PARM64_SCOPE_TABLE st = (PARM64_SCOPE_TABLE)handler_data;
            ULONG rva = (ULONG)(control_pc - img_base);
            for (ULONG idx = 0; idx < st->Count && idx < 64; idx++) {
                PARM64_SCOPE_RECORD rec = &st->ScopeRecord[idx];
                if (rva >= rec->BeginAddress && rva < rec->EndAddress && rec->JumpTarget != 0) {
                    LONG disp = 0;
                    if (rec->HandlerAddress == 1UL) {
                        disp = 1; /* EXCEPTION_EXECUTE_HANDLER */
                    } else if (rec->HandlerAddress != 0) {
                        PFN_SEH_FILTER flt = (PFN_SEH_FILTER)(img_base + rec->HandlerAddress);
                        disp = flt(&Ep, (PVOID)establisher);
                    }
                    if (disp > 0) {
                        /* Pass 2: run any __finally blocks in intermediate frames from InitialContext up to depth */
                        CONTEXT FinCtx = *InitialContext;
                        for (ULONG d2 = 0; d2 <= depth; d2++) {
                            ULONG_PTR pc2 = (ULONG_PTR)FinCtx.Pc;
                            if (d2 > 0 && pc2 >= 4) pc2 -= 4;
                            ULONG_PTR base2 = 0;
                            PRUNTIME_FUNCTION rf2 = RtlLookupFunctionEntry(pc2, &base2, NULL);
                            if (!rf2 || !base2) break;
                            PVOID h2 = NULL, hd2 = NULL;
                            ULONG_PTR est2 = 0;
                            if (!RtlpVirtualUnwindArm64(base2, rf2, &FinCtx, &h2, &hd2, &est2)) break;
                            if (h2 == (PVOID)__C_specific_handler && hd2 != NULL) {
                                PARM64_SCOPE_TABLE st2 = (PARM64_SCOPE_TABLE)hd2;
                                ULONG rva2 = (ULONG)(pc2 - base2);
                                ULONG limit = (d2 == depth) ? idx : st2->Count;
                                for (ULONG j = 0; j < limit && j < 64; j++) {
                                    PARM64_SCOPE_RECORD r2 = &st2->ScopeRecord[j];
                                    if (rva2 >= r2->BeginAddress && rva2 < r2->EndAddress &&
                                        r2->JumpTarget == 0 && r2->HandlerAddress != 0) {
                                        PFN_SEH_FINALLY fin = (PFN_SEH_FINALLY)(base2 + r2->HandlerAddress);
                                        fin(TRUE, (PVOID)est2);
                                    }
                                }
                            }
                        }

                        /* Prepare target frame context to resume at JumpTarget with X0 = ExceptionCode */
                        *OutTargetContext = FrameCtx;
                        OutTargetContext->Pc = (ULONGLONG)(img_base + rec->JumpTarget);
                        OutTargetContext->X0 = (ULONGLONG)(ULONG)ExceptionRecord->ExceptionCode;
                        return TRUE;
                    }
                }
            }
        }

        if (WalkCtx.Pc == 0 || (WalkCtx.Sp == FrameCtx.Sp && WalkCtx.Pc == FrameCtx.Pc)) {
            break;
        }
    }
    return FALSE;
}

EXCEPTION_DISPOSITION
__C_specific_handler (
    IN PEXCEPTION_RECORD ExceptionRecord,
    IN PVOID EstablisherFrame,
    IN OUT PCONTEXT ContextRecord,
    IN OUT PDISPATCHER_CONTEXT DispatcherContext
    )
{
    (VOID)ExceptionRecord; (VOID)EstablisherFrame;
    (VOID)ContextRecord; (VOID)DispatcherContext;
    return ExceptionContinueSearch;
}

VOID RtlRaiseException(IN PEXCEPTION_RECORD ExceptionRecord) {
    CONTEXT Ctx;
    CONTEXT TargetCtx;
    RtlCaptureContext(&Ctx);
    if (ExceptionRecord && ExceptionRecord->ExceptionAddress == NULL) {
        ExceptionRecord->ExceptionAddress = (PVOID)(ULONG_PTR)Ctx.Pc;
    }
    if (ExceptionRecord && RtlArm64DispatchKernelException(ExceptionRecord, &Ctx, &TargetCtx)) {
        RtlArm64RestoreContext(&TargetCtx);
    }
    KeBugCheckEx(KMODE_EXCEPTION_NOT_HANDLED,
                 ExceptionRecord ? (ULONG)ExceptionRecord->ExceptionCode : 0,
                 ExceptionRecord ? (ULONG)(ULONG_PTR)ExceptionRecord->ExceptionAddress : 0,
                 0, 0);
}

VOID RtlRaiseStatus(IN NTSTATUS Status) {
    EXCEPTION_RECORD rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.ExceptionCode = Status;
    RtlRaiseException(&rec);
}

VOID RtlUnwind(IN PVOID TargetFrame OPTIONAL, IN PVOID TargetIp OPTIONAL, IN PEXCEPTION_RECORD ExceptionRecord OPTIONAL, IN PVOID ReturnValue) {
    (VOID)TargetFrame; (VOID)TargetIp; (VOID)ExceptionRecord; (VOID)ReturnValue;
}

VOID RtlUnwind2(IN PVOID TargetFrame OPTIONAL, IN PVOID TargetIp OPTIONAL, IN PEXCEPTION_RECORD ExceptionRecord OPTIONAL, IN PVOID ReturnValue, IN PCONTEXT ContextRecord) {
    (VOID)TargetFrame; (VOID)TargetIp; (VOID)ExceptionRecord; (VOID)ReturnValue; (VOID)ContextRecord;
}

/* Debug services (used by DbgPrint, DbgLoadImageSymbols, etc.) */
NTSTATUS DebugPrint(IN PSTRING Output) {
    if (Output && Output->Buffer && Output->Length > 0) {
        CHAR tmp[256];
        ULONG n = Output->Length < 255 ? Output->Length : 255;
        RtlMoveMemory(tmp, Output->Buffer, n);
        tmp[n] = '\0';
        HalDisplayString((PUCHAR)tmp);
    }
    return STATUS_SUCCESS;
}

ULONG DebugPrompt(IN PSTRING Output, IN PSTRING Input) {
    DebugPrint(Output);
    if (Input && Input->Buffer && Input->MaximumLength > 0) {
        Input->Buffer[0] = 'i';
        Input->Length = 1;
        return 1;
    }
    return 0;
}

VOID DebugLoadImageSymbols(IN PSTRING FileName, IN PKD_SYMBOLS_INFO SymbolInfo) {
    (VOID)FileName; (VOID)SymbolInfo;
}

VOID DebugUnLoadImageSymbols(IN PSTRING FileName, IN PKD_SYMBOLS_INFO SymbolInfo) {
    (VOID)FileName; (VOID)SymbolInfo;
}

VOID DbgBreakPoint(VOID) {
    HalDisplayString((PUCHAR)"[ARM64 DbgBreakPoint - Halted]\n");
    while (1) __asm__ volatile("wfi");
}

VOID DbgBreakPointWithStatus(IN ULONG Status) {
    (VOID)Status;
    HalDisplayString((PUCHAR)"[ARM64 DbgBreakPointWithStatus]\n");
}

VOID DbgUserBreakPoint(VOID) {
    DbgBreakPoint();
}

VOID RtlpGetStackLimits(OUT PULONG LowLimit, OUT PULONG HighLimit) {
    PKTHREAD Thread = KeGetCurrentThread();
    if (LowLimit)  *LowLimit  = Thread ? (ULONG)((ULONG_PTR)Thread->InitialStack - KERNEL_STACK_SIZE) : 0;
    if (HighLimit) *HighLimit = Thread ? (ULONG)(ULONG_PTR)Thread->InitialStack : 0;
}

VOID RtlInitializeContext(
    IN HANDLE Process,
    OUT PCONTEXT Context,
    IN PVOID Parameter OPTIONAL,
    IN PVOID InitialPc OPTIONAL,
    IN PVOID InitialSp OPTIONAL
    )
{
    (VOID)Process;
    RtlZeroMemory(Context, sizeof(CONTEXT));
    Context->ContextFlags = CONTEXT_FULL;
    Context->Pc   = (ULONGLONG)(ULONG_PTR)InitialPc;
    Context->Sp   = (ULONGLONG)(ULONG_PTR)InitialSp;
    Context->X0   = (ULONGLONG)(ULONG_PTR)Parameter;
    Context->Cpsr = 0; /* EL0t, IRQs enabled */
}

ULONG DbgPrint(IN PCH Format, ...) {
    CHAR buf[512];
    va_list ap;
    va_start(ap, Format);
    _vsnprintf(buf, sizeof(buf), Format, ap);
    va_end(ap);
    HalDisplayString((PUCHAR)buf);
    return 0;
}

VOID DbgLoadImageSymbols(IN PSTRING Name, IN PVOID Base, IN ULONG ProcessId) {
    (VOID)Name; (VOID)Base; (VOID)ProcessId;
}

VOID DbgUnLoadImageSymbols(IN PSTRING Name, IN PVOID Base, IN ULONG ProcessId) {
    (VOID)Name; (VOID)Base; (VOID)ProcessId;
}
