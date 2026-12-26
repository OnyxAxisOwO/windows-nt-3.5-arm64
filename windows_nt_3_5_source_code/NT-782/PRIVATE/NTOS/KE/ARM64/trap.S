/*++
 * ARM64 Exception Vector Table (VBAR_EL1) and KTRAP_FRAME save/restore
 * for Windows NT 3.5 (Build 782).
 *
 * KTRAP_FRAME layout (848 bytes = 0x350):
 *   0x000..0x0F0: X[0..30]
 *   0x0F8:        Sp (SP_EL0 for EL0, interrupted SP_EL1 for EL1)
 *   0x100:        Pc (ELR_EL1)
 *   0x108:        Spsr (SPSR_EL1)
 *   0x110:        Esr (ESR_EL1)
 *   0x118:        Far (FAR_EL1)
 *   0x120:        PreviousMode (ULONG: 0=KernelMode, 1=UserMode)
 *   0x124:        OldIrql (ULONG)
 *   0x128:        PreviousTrapFrame (ULONGLONG)
 *   0x130..0x13F: Reserved1, Reserved2
 *   0x140:        Fpcr (ULONGLONG)
 *   0x148:        Fpsr (ULONGLONG)
 *   0x150..0x34F: V[0..31] (Q0..Q31, 512 bytes)
 --*/
    .text

    .macro SAVE_TRAP_FRAME from_el0
    sub     sp, sp, #0x350
    stp     x0,  x1,  [sp, #0x000]
    stp     x2,  x3,  [sp, #0x010]
    stp     x4,  x5,  [sp, #0x020]
    stp     x6,  x7,  [sp, #0x030]
    stp     x8,  x9,  [sp, #0x040]
    stp     x10, x11, [sp, #0x050]
    stp     x12, x13, [sp, #0x060]
    stp     x14, x15, [sp, #0x070]
    stp     x16, x17, [sp, #0x080]
    stp     x18, x19, [sp, #0x090]
    stp     x20, x21, [sp, #0x0A0]
    stp     x22, x23, [sp, #0x0B0]
    stp     x24, x25, [sp, #0x0C0]
    stp     x26, x27, [sp, #0x0D0]
    stp     x28, x29, [sp, #0x0E0]
    .if \from_el0
    mrs     x9, sp_el0
    .else
    add     x9, sp, #0x350
    .endif
    stp     x30, x9,  [sp, #0x0F0]
    mrs     x10, elr_el1
    mrs     x11, spsr_el1
    stp     x10, x11, [sp, #0x100]
    mrs     x12, esr_el1
    mrs     x13, far_el1
    stp     x12, x13, [sp, #0x110]
    mov     w14, #\from_el0
    str     w14, [sp, #0x120]
    str     wzr, [sp, #0x124]
    str     xzr, [sp, #0x128]
    stp     xzr, xzr, [sp, #0x130]
    mrs     x9, fpcr
    mrs     x10, fpsr
    stp     x9, x10, [sp, #0x140]
    stp     q0,  q1,  [sp, #0x150]
    stp     q2,  q3,  [sp, #0x170]
    stp     q4,  q5,  [sp, #0x190]
    stp     q6,  q7,  [sp, #0x1B0]
    stp     q8,  q9,  [sp, #0x1D0]
    stp     q10, q11, [sp, #0x1F0]
    stp     q12, q13, [sp, #0x210]
    stp     q14, q15, [sp, #0x230]
    stp     q16, q17, [sp, #0x250]
    stp     q18, q19, [sp, #0x270]
    stp     q20, q21, [sp, #0x290]
    stp     q22, q23, [sp, #0x2B0]
    stp     q24, q25, [sp, #0x2D0]
    stp     q26, q27, [sp, #0x2F0]
    stp     q28, q29, [sp, #0x310]
    stp     q30, q31, [sp, #0x330]
    .endm

    .macro RESTORE_TRAP_FRAME to_el0
    msr     daifset, #2
    ldp     q0,  q1,  [sp, #0x150]
    ldp     q2,  q3,  [sp, #0x170]
    ldp     q4,  q5,  [sp, #0x190]
    ldp     q6,  q7,  [sp, #0x1B0]
    ldp     q8,  q9,  [sp, #0x1D0]
    ldp     q10, q11, [sp, #0x1F0]
    ldp     q12, q13, [sp, #0x210]
    ldp     q14, q15, [sp, #0x230]
    ldp     q16, q17, [sp, #0x250]
    ldp     q18, q19, [sp, #0x270]
    ldp     q20, q21, [sp, #0x290]
    ldp     q22, q23, [sp, #0x2B0]
    ldp     q24, q25, [sp, #0x2D0]
    ldp     q26, q27, [sp, #0x2F0]
    ldp     q28, q29, [sp, #0x310]
    ldp     q30, q31, [sp, #0x330]
    ldp     x9, x10, [sp, #0x140]
    msr     fpcr, x9
    msr     fpsr, x10
    ldp     x10, x11, [sp, #0x100]
    msr     elr_el1, x10
    msr     spsr_el1, x11
    ldp     x30, x9,  [sp, #0x0F0]
    .if \to_el0
    msr     sp_el0, x9
    .endif
    ldp     x28, x29, [sp, #0x0E0]
    ldp     x26, x27, [sp, #0x0D0]
    ldp     x24, x25, [sp, #0x0C0]
    ldp     x22, x23, [sp, #0x0B0]
    ldp     x20, x21, [sp, #0x0A0]
    ldp     x18, x19, [sp, #0x090]
    ldp     x16, x17, [sp, #0x080]
    ldp     x14, x15, [sp, #0x070]
    ldp     x12, x13, [sp, #0x060]
    ldp     x10, x11, [sp, #0x050]
    ldp     x8,  x9,  [sp, #0x040]
    ldp     x6,  x7,  [sp, #0x030]
    ldp     x4,  x5,  [sp, #0x020]
    ldp     x2,  x3,  [sp, #0x010]
    ldp     x0,  x1,  [sp, #0x000]
    add     sp, sp, #0x350
    eret
    .endm

    .extern KiArm64SyncHandler
    .extern KiArm64IrqHandler
    .extern KiArm64FiqSerrorHandler

/* 2KB-aligned AArch64 Vector Table */
    .align 11
    .global KiArm64ExceptionVectors
KiArm64ExceptionVectors:
    /* Current EL with SP_EL0 */
    .align 7
    b   .L_el1_sync
    .align 7
    b   .L_el1_irq
    .align 7
    b   .L_el1_fiq
    .align 7
    b   .L_el1_serror

    /* Current EL with SP_EL1 (normal kernel execution) */
    .align 7
    b   .L_el1_sync
    .align 7
    b   .L_el1_irq
    .align 7
    b   .L_el1_fiq
    .align 7
    b   .L_el1_serror

    /* Lower EL using AArch64 (EL0 User Mode!) */
    .align 7
    b   .L_el0_sync
    .align 7
    b   .L_el0_irq
    .align 7
    b   .L_el0_fiq
    .align 7
    b   .L_el0_serror

    /* Lower EL using AArch32 (unused) */
    .align 7
    b   .L_el0_serror
    .align 7
    b   .L_el0_serror
    .align 7
    b   .L_el0_serror
    .align 7
    b   .L_el0_serror

.L_el1_sync:
    SAVE_TRAP_FRAME 0
    mov     x0, sp
    bl      KiArm64SyncHandler
    RESTORE_TRAP_FRAME 0

.L_el1_irq:
    SAVE_TRAP_FRAME 0
    mov     x0, sp
    bl      KiArm64IrqHandler
    RESTORE_TRAP_FRAME 0

.L_el1_fiq:
.L_el1_serror:
    SAVE_TRAP_FRAME 0
    mov     x0, sp
    bl      KiArm64FiqSerrorHandler
    RESTORE_TRAP_FRAME 0

.L_el0_sync:
    SAVE_TRAP_FRAME 1
    mov     x0, sp
    bl      KiArm64SyncHandler
    RESTORE_TRAP_FRAME 1

.L_el0_irq:
    SAVE_TRAP_FRAME 1
    mov     x0, sp
    bl      KiArm64IrqHandler
    RESTORE_TRAP_FRAME 1

.L_el0_fiq:
.L_el0_serror:
    SAVE_TRAP_FRAME 1
    mov     x0, sp
    bl      KiArm64FiqSerrorHandler
    RESTORE_TRAP_FRAME 1

/*
 * void KiArm64EnterUserMode(PKTRAP_FRAME UserTrapFrame);
 * Copies UserTrapFrame (0x350 bytes) onto the top of the current kernel stack and ERETs to EL0!
 */
    .align 4
    .global KiArm64EnterUserMode
KiArm64EnterUserMode:
    msr     daifset, #2
    /* x0 = pointer to KTRAP_FRAME (848 bytes = 0x350). Copy onto stack so SP_EL1 is clean after ERET */
    sub     sp, sp, #0x350
    mov     x1, sp
    mov     x2, #0x350
1:
    ldp     x3, x4, [x0], #16
    stp     x3, x4, [x1], #16
    subs    x2, x2, #16
    b.ne    1b
    RESTORE_TRAP_FRAME 1
