/*
 * ARM64 MMU transition trampoline for Windows NT 3.5 (Build 782) OS Loader.
 * Safely disables EDK2's MMU first (after cleaning D-cache), loads NT's
 * MAIR_EL1/TCR_EL1/TTBR0_EL1, flushes TLB, re-enables MMU, and jumps to KiSystemStartup.
 *
 * void Arm64JumpToKernel(
 *     UINT64 LoaderBlockVa,    // x0
 *     UINT64 KernelEntryVa,    // x1
 *     UINT64 KernelStackVa,    // x2
 *     UINT64 PcrVa,            // x3
 *     UINT64 Ttbr0Phys         // x4
 * );
 */
    .text
    .align 4
    .global Arm64JumpToKernel
Arm64JumpToKernel:
    /* Mask all interrupts (DAIF) */
    msr     daifset, #0xf
    isb

    /* Flush all data writes to PoC before toggling MMU */
    dsb     sy

    /* Check CurrentEL: if EL2, cleanly drop to EL1h */
    mrs     x9, CurrentEL
    lsr     x9, x9, #2
    cmp     x9, #2
    b.ne    .L_at_el1

    /* Turn off EL2 MMU so physical execution is clean before dropping */
    mrs     x9, sctlr_el2
    bic     x9, x9, #(1 << 0)
    msr     sctlr_el2, x9
    isb

    mov     x9, #(1 << 31)          /* HCR_EL2.RW = 1 (EL1 is AArch64) */
    msr     hcr_el2, x9
    mov     x9, #3                  /* CNTHCTL_EL2: EL1PCTEN | EL1PCEN */
    msr     cnthctl_el2, x9
    msr     cntvoff_el2, xzr
    mov     x9, #0x33ff
    msr     cptr_el2, x9

    movz    x9, #0x0800
    movk    x9, #0x30d0, lsl #16
    msr     sctlr_el1, x9

    mov     x9, #0x3c5              /* EL1h, DAIF masked */
    msr     spsr_el2, x9
    adr     x9, .L_at_el1
    msr     elr_el2, x9
    isb
    eret

.L_at_el1:
    /* Safely disable EDK2's EL1 MMU BEFORE changing TCR_EL1 / TTBR0_EL1! */
    mrs     x9, sctlr_el1
    bic     x9, x9, #(1 << 0)       /* M = 0 */
    msr     sctlr_el1, x9
    isb
    tlbi    vmalle1
    dsb     sy
    isb

    /* Enable FP/SIMD in CPACR_EL1 (FPEN = 0b11) */
    mrs     x9, cpacr_el1
    orr     x9, x9, #(3 << 20)
    msr     cpacr_el1, x9
    isb

    /* Set MAIR_EL1:
     *   Attr0 = 0xFF (Normal WB RA WA)
     *   Attr1 = 0x00 (Device-nGnRnE)
     *   Attr2 = 0x44 (Normal Non-Cacheable, for framebuffer)
     */
    movz    x9, #0x00FF
    movk    x9, #0x0044, lsl #16
    msr     mair_el1, x9

    /* Set TCR_EL1: T0SZ=25 (39-bit, 3-level 4KB), IRGN0=1, ORGN0=1, SH0=3, TG0=0, EPD1=1, IPS=min(PARange,5) */
    mrs     x10, id_aa64mmfr0_el1
    and     x10, x10, #0xF
    mov     x11, #5
    cmp     x10, #5
    csel    x10, x11, x10, hi
    lsl     x10, x10, #32

    movz    x9, #0x3519
    movk    x9, #0x0080, lsl #16
    orr     x9, x9, x10
    msr     tcr_el1, x9

    /* Program our NT 3.5 TTBR0_EL1 */
    msr     ttbr0_el1, x4
    isb

    /* Flush TLB and I-cache */
    tlbi    vmalle1
    dsb     sy
    ic      iallu
    dsb     sy
    isb

    /* Enable MMU (M=0), D-cache (C=2), I-cache (I=12), EL0 DC ZVA (DZE=14),
     * EL0 CTR_EL0 (UCT=15), EL0 DC CVAU/IC IVAU (UCI=26); clear A (1) & WXN (19) */
    mrs     x9, sctlr_el1
    orr     x9, x9, #(1 << 0)
    orr     x9, x9, #(1 << 2)
    orr     x9, x9, #(1 << 12)
    orr     x9, x9, #(1 << 14)
    orr     x9, x9, #(1 << 15)
    orr     x9, x9, #(1 << 26)
    bic     x9, x9, #(1 << 1)
    bic     x9, x9, #(1 << 19)
    msr     sctlr_el1, x9

    /* Allow EL0 reads of CNTPCT_EL0, CNTVCT_EL0, CNTFRQ_EL0 (EL0PCTEN | EL0VCTEN) */
    mov     x9, #3
    msr     cntkctl_el1, x9
    isb

    /* Set TPIDR_EL1 = KPCR virtual address */
    msr     tpidr_el1, x3
    isb

    /* Switch to SP_EL1 and load NT kernel idle stack */
    msr     spsel, #1
    mov     sp, x2
    mov     x29, #0
    mov     x30, #0

    /* Jump to KiSystemStartup(LoaderBlockVa in x0)! */
    br      x1

    .global Arm64JumpToKernelEnd
Arm64JumpToKernelEnd:

/* Clean D-cache to PoC & invalidate I-cache for range [x0, x0+x1) */
    .global Arm64SyncCodeRange
Arm64SyncCodeRange:
    add     x1, x0, x1
    bic     x0, x0, #63
1:
    cmp     x0, x1
    b.hs    2f
    dc      civac, x0
    add     x0, x0, #64
    b       1b
2:
    dsb     sy
    ic      iallu
    dsb     sy
    isb
    ret
