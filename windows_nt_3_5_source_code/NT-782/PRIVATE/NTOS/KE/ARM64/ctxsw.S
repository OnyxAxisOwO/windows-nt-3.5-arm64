/*++
 * ARM64 Context Switch and Thread Startup for Windows NT 3.5 (Build 782).
 *
 * KEXCEPTION_FRAME layout (176 bytes = 0xB0):
 *   0x00: X19, X20
 *   0x10: X21, X22
 *   0x20: X23, X24
 *   0x30: X25, X26
 *   0x40: X27, X28
 *   0x50: Fp(X29), Lr(X30)
 *   0x60: D8,  D9
 *   0x70: D10, D11
 *   0x80: D12, D13
 *   0x90: D14, D15
 *   0xA0: SwapReturn, Reserved
 --*/
    .text

/*
 * void KiArm64SwitchStack(PVOID *OldKernelStackPtr, PVOID NewKernelStack);
 * Saves callee-saved registers on OldThread's kernel stack, stores SP into
 * *OldKernelStackPtr, loads NewKernelStack, restores callee-saved registers,
 * and returns into NewThread.
 */
    .align 4
    .global KiArm64SwitchStack
KiArm64SwitchStack:
    sub     sp, sp, #0xB0
    stp     x19, x20, [sp, #0x00]
    stp     x21, x22, [sp, #0x10]
    stp     x23, x24, [sp, #0x20]
    stp     x25, x26, [sp, #0x30]
    stp     x27, x28, [sp, #0x40]
    stp     x29, x30, [sp, #0x50]
    stp     d8,  d9,  [sp, #0x60]
    stp     d10, d11, [sp, #0x70]
    stp     d12, d13, [sp, #0x80]
    stp     d14, d15, [sp, #0x90]
    stp     x30, xzr, [sp, #0xA0]

    mov     x9, sp
    str     x9, [x0]            /* OldThread->KernelStack = old SP */
    mov     sp, x1              /* SP = NewThread->KernelStack */

    ldp     x19, x20, [sp, #0x00]
    ldp     x21, x22, [sp, #0x10]
    ldp     x23, x24, [sp, #0x20]
    ldp     x25, x26, [sp, #0x30]
    ldp     x27, x28, [sp, #0x40]
    ldp     x29, x30, [sp, #0x50]
    ldp     d8,  d9,  [sp, #0x60]
    ldp     d10, d11, [sp, #0x70]
    ldp     d12, d13, [sp, #0x80]
    ldp     d14, d15, [sp, #0x90]
    add     sp, sp, #0xB0
    ret

/*
 * Initial entry point for newly created NT threads (both kernel & user).
 * KiInitializeContextThread initializes KEXCEPTION_FRAME with:
 *   Lr  = KiArm64ThreadStartup
 *   X19 = SystemRoutine
 *   X20 = StartRoutine
 *   X21 = StartContext
 *   X22 = ContextFrame (non-NULL for user-mode threads, NULL for kernel threads)
 */
    .align 4
    .global KiArm64ThreadStartup
    .extern KiArm64ThreadStartupC
KiArm64ThreadStartup:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      KiArm64ThreadStartupC
1:
    wfi
    b       1b

/*
 * VOID RtlCaptureContext(OUT PCONTEXT ContextRecord);
 * Captures caller's ARM64 register state into CONTEXT (exact NTARM64.H offsets):
 *   +0x000 ContextFlags (4), +0x004 Cpsr (4)
 *   +0x008 X0..X30 (31*8 = 0xF8) -> Fp(X29)=+0xF0, Lr(X30)=+0xF8
 *   +0x100 Sp, +0x108 Pc
 *   +0x110 V[0..31] (32*16 = 0x200) -> V8=+0x190..V15=+0x200
 */
    .align 4
    .global RtlCaptureContext
RtlCaptureContext:
    cbz     x0, 1f
    movz    w9, #0x0007
    movk    w9, #0x0040, lsl #16    /* CONTEXT_FULL = 0x00400007 */
    str     w9, [x0, #0x000]
    str     wzr, [x0, #0x004]
    stp     x0,  x1,  [x0, #0x008]
    stp     x2,  x3,  [x0, #0x018]
    stp     x4,  x5,  [x0, #0x028]
    stp     x6,  x7,  [x0, #0x038]
    stp     x8,  x9,  [x0, #0x048]
    stp     x10, x11, [x0, #0x058]
    stp     x12, x13, [x0, #0x068]
    stp     x14, x15, [x0, #0x078]
    stp     x16, x17, [x0, #0x088]
    stp     x18, x19, [x0, #0x098]
    stp     x20, x21, [x0, #0x0A8]
    stp     x22, x23, [x0, #0x0B8]
    stp     x24, x25, [x0, #0x0C8]
    stp     x26, x27, [x0, #0x0D8]
    stp     x28, x29, [x0, #0x0E8]
    mov     x9, sp
    stp     x30, x9,  [x0, #0x0F8]  /* Lr (+0xF8), Sp (+0x100) */
    str     x30, [x0, #0x108]       /* Pc = caller return address */
    stp     q8,  q9,  [x0, #0x190]
    stp     q10, q11, [x0, #0x1B0]
    stp     q12, q13, [x0, #0x1D0]
    stp     q14, q15, [x0, #0x1F0]
1:
    ret

/*
 * VOID RtlArm64RestoreContext(IN PCONTEXT ContextRecord);
 * Transfers control directly to an unwound SEH target frame (JumpTarget),
 * restoring callee-saved X19..X29, SP, D8..D15, X0 (exception code), and branching to PC!
 */
    .align 4
    .global RtlArm64RestoreContext
RtlArm64RestoreContext:
    mov     x16, x0
    ldp     q8,  q9,  [x16, #0x190]
    ldp     q10, q11, [x16, #0x1B0]
    ldp     q12, q13, [x16, #0x1D0]
    ldp     q14, q15, [x16, #0x1F0]
    ldr     x19, [x16, #0x0A0]
    ldp     x20, x21, [x16, #0x0A8]
    ldp     x22, x23, [x16, #0x0B8]
    ldp     x24, x25, [x16, #0x0C8]
    ldp     x26, x27, [x16, #0x0D8]
    ldp     x28, x29, [x16, #0x0E8]
    ldr     x30, [x16, #0x0F8]
    ldr     x9,  [x16, #0x100]      /* Sp */
    mov     sp,  x9
    ldr     x17, [x16, #0x108]      /* Pc (JumpTarget) */
    ldr     x0,  [x16, #0x008]      /* X0 (ExceptionCode) */
    br      x17
