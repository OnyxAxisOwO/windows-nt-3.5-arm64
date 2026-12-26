/*++
ARM64 User-Mode Assembly Helpers for Windows NT 3.5 (Build 782) NTDLL.DLL:
- setjmp / _setjmp / _setjmpex
- longjmp
- RtlCaptureContext
--*/

    .text
    .align 4

    .globl setjmp
    .globl _setjmp
    .globl _setjmpex
setjmp:
_setjmp:
_setjmpex:
    // x0 = jmp_buf (_JUMP_BUFFER *)
    // Layout matches PUBLIC/SDK/INC/CRT/SETJMP.H:
    //   0x00 Frame, 0x08 X19, 0x10 X20, 0x18 X21, 0x20 X22, 0x28 X23,
    //   0x30 X24, 0x38 X25, 0x40 X26, 0x48 X27, 0x50 X28, 0x58 Fp,
    //   0x60 Lr,  0x68 Sp,  0x70 Fpcr, 0x78 Fpsr, 0x80 D[0..7] (D8..D15)
    str     x29, [x0, #0x00]
    stp     x19, x20, [x0, #0x08]
    stp     x21, x22, [x0, #0x18]
    stp     x23, x24, [x0, #0x28]
    stp     x25, x26, [x0, #0x38]
    stp     x27, x28, [x0, #0x48]
    stp     x29, x30, [x0, #0x58]
    mov     x2, sp
    str     x2, [x0, #0x68]
    mrs     x2, fpcr
    mrs     x3, fpsr
    stp     x2, x3, [x0, #0x70]
    stp     d8, d9, [x0, #0x80]
    stp     d10, d11, [x0, #0x90]
    stp     d12, d13, [x0, #0xA0]
    stp     d14, d15, [x0, #0xB0]
    mov     w0, #0
    ret

    .globl longjmp
longjmp:
    // x0 = jmp_buf, w1 = value
    ldp     x19, x20, [x0, #0x08]
    ldp     x21, x22, [x0, #0x18]
    ldp     x23, x24, [x0, #0x28]
    ldp     x25, x26, [x0, #0x38]
    ldp     x27, x28, [x0, #0x48]
    ldp     x29, x30, [x0, #0x58]
    ldr     x2, [x0, #0x68]
    mov     sp, x2
    ldp     x2, x3, [x0, #0x70]
    msr     fpcr, x2
    msr     fpsr, x3
    ldp     d8, d9, [x0, #0x80]
    ldp     d10, d11, [x0, #0x90]
    ldp     d12, d13, [x0, #0xA0]
    ldp     d14, d15, [x0, #0xB0]
    cmp     w1, #0
    csinc   w0, w1, wzr, ne
    ret

    .globl RtlCaptureContext
RtlCaptureContext:
    // x0 = PCONTEXT (NTARM64.H layout):
    //   0x000 ContextFlags (4), 0x004 Cpsr (4)
    //   0x008 X[0..30] (248 bytes, ends at 0x100)
    //   0x100 Sp, 0x108 Pc
    //   0x110 V[0..31] (512 bytes, ends at 0x310)
    //   0x310 Fpcr (4), 0x314 Fpsr (4)
    stp     x0, x1,   [x0, #0x008]
    stp     x2, x3,   [x0, #0x018]
    stp     x4, x5,   [x0, #0x028]
    stp     x6, x7,   [x0, #0x038]
    stp     x8, x9,   [x0, #0x048]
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
    str     x30,      [x0, #0x0F8]
    mov     x1, sp
    str     x1,       [x0, #0x100]
    str     x30,      [x0, #0x108]
    stp     q0,  q1,  [x0, #0x110]
    stp     q2,  q3,  [x0, #0x130]
    stp     q4,  q5,  [x0, #0x150]
    stp     q6,  q7,  [x0, #0x170]
    stp     q8,  q9,  [x0, #0x190]
    stp     q10, q11, [x0, #0x1B0]
    stp     q12, q13, [x0, #0x1D0]
    stp     q14, q15, [x0, #0x1F0]
    stp     q16, q17, [x0, #0x210]
    stp     q18, q19, [x0, #0x230]
    stp     q20, q21, [x0, #0x250]
    stp     q22, q23, [x0, #0x270]
    stp     q24, q25, [x0, #0x290]
    stp     q26, q27, [x0, #0x2B0]
    stp     q28, q29, [x0, #0x2D0]
    stp     q30, q31, [x0, #0x2F0]
    mrs     x1, fpcr
    str     w1,       [x0, #0x310]
    mrs     x1, fpsr
    str     w1,       [x0, #0x314]
    // CONTEXT_FULL = 0x00400007
    movz    w1, #0x0007
    movk    w1, #0x0040, lsl #16
    str     w1,       [x0, #0x000]
    str     wzr,      [x0, #0x004]
    ret

    .globl RtlRestoreContext
RtlRestoreContext:
    // x0 = PCONTEXT ContextRecord, x1 = PEXCEPTION_RECORD (optional)
    ldp     q0,  q1,  [x0, #0x110]
    ldp     q2,  q3,  [x0, #0x130]
    ldp     q4,  q5,  [x0, #0x150]
    ldp     q6,  q7,  [x0, #0x170]
    ldp     q8,  q9,  [x0, #0x190]
    ldp     q10, q11, [x0, #0x1B0]
    ldp     q12, q13, [x0, #0x1D0]
    ldp     q14, q15, [x0, #0x1F0]
    ldp     q16, q17, [x0, #0x210]
    ldp     q18, q19, [x0, #0x230]
    ldp     q20, q21, [x0, #0x250]
    ldp     q22, q23, [x0, #0x270]
    ldp     q24, q25, [x0, #0x290]
    ldp     q26, q27, [x0, #0x2B0]
    ldp     q28, q29, [x0, #0x2D0]
    ldp     q30, q31, [x0, #0x2F0]
    ldr     w2,       [x0, #0x310]
    msr     fpcr, x2
    ldr     w2,       [x0, #0x314]
    msr     fpsr, x2
    // Keep x18 synced to current TEB (TPIDR_EL0) per Windows ARM64 ABI
    mrs     x18, tpidr_el0
    ldp     x19, x20, [x0, #0x0A0]
    ldp     x21, x22, [x0, #0x0B0]
    ldp     x23, x24, [x0, #0x0C0]
    ldp     x25, x26, [x0, #0x0D0]
    ldp     x27, x28, [x0, #0x0E0]
    ldp     x29, x30, [x0, #0x0F0]
    ldr     x2,       [x0, #0x100]
    mov     sp, x2
    mov     x17, x0
    ldr     x16,      [x17, #0x108]
    ldp     x0,  x1,  [x17, #0x008]
    ldp     x2,  x3,  [x17, #0x018]
    ldp     x4,  x5,  [x17, #0x028]
    ldp     x6,  x7,  [x17, #0x038]
    ldp     x8,  x9,  [x17, #0x048]
    ldp     x10, x11, [x17, #0x058]
    ldp     x12, x13, [x17, #0x068]
    ldp     x14, x15, [x17, #0x078]
    br      x16

// Macro: allocate 0x3C0 bytes, save caller's (x29, x30) at [sp, #0x00],
// populate full caller CONTEXT at x10 = sp + 0x10 without clobbering x0..x7
// or any callee-saved register (x19..x30, q8..q15).
.macro ENTER_CAPTURE_CALLER_CONTEXT
    mov     x9, sp
    sub     sp, sp, #0x3C0
    stp     x29, x30, [sp, #0x00]
    add     x10, sp, #0x10
    stp     x0, x1,   [x10, #0x008]
    stp     x2, x3,   [x10, #0x018]
    stp     x4, x5,   [x10, #0x028]
    stp     x6, x7,   [x10, #0x038]
    stp     x8, x9,   [x10, #0x048]
    stp     x10, x11, [x10, #0x058]
    stp     x12, x13, [x10, #0x068]
    stp     x14, x15, [x10, #0x078]
    stp     x16, x17, [x10, #0x088]
    stp     x18, x19, [x10, #0x098]
    stp     x20, x21, [x10, #0x0A8]
    stp     x22, x23, [x10, #0x0B8]
    stp     x24, x25, [x10, #0x0C8]
    stp     x26, x27, [x10, #0x0D8]
    stp     x28, x29, [x10, #0x0E8]
    str     x30,      [x10, #0x0F8]
    str     x9,       [x10, #0x100]
    str     x30,      [x10, #0x108]
    stp     q0,  q1,  [x10, #0x110]
    stp     q2,  q3,  [x10, #0x130]
    stp     q4,  q5,  [x10, #0x150]
    stp     q6,  q7,  [x10, #0x170]
    stp     q8,  q9,  [x10, #0x190]
    stp     q10, q11, [x10, #0x1B0]
    stp     q12, q13, [x10, #0x1D0]
    stp     q14, q15, [x10, #0x1F0]
    stp     q16, q17, [x10, #0x210]
    stp     q18, q19, [x10, #0x230]
    stp     q20, q21, [x10, #0x250]
    stp     q22, q23, [x10, #0x270]
    stp     q24, q25, [x10, #0x290]
    stp     q26, q27, [x10, #0x2B0]
    stp     q28, q29, [x10, #0x2D0]
    stp     q30, q31, [x10, #0x2F0]
    mrs     x11, fpcr
    str     w11,      [x10, #0x310]
    mrs     x11, fpsr
    str     w11,      [x10, #0x314]
    movz    w11, #0x0007
    movk    w11, #0x0040, lsl #16
    str     w11,      [x10, #0x000]
    str     wzr,      [x10, #0x004]
.endm

    .globl RtlCaptureStackBackTrace
RtlCaptureStackBackTrace:
    ENTER_CAPTURE_CALLER_CONTEXT
    mov     x4, x10
    bl      RtlpCaptureStackBackTraceC
    ldp     x29, x30, [sp, #0x00]
    add     sp, sp, #0x3C0
    ret

    .globl RtlRaiseException
RtlRaiseException:
    ENTER_CAPTURE_CALLER_CONTEXT
    mov     x1, x10
    bl      RtlpRaiseExceptionC
    ldp     x29, x30, [sp, #0x00]
    add     sp, sp, #0x3C0
    ret

    .globl RtlUnwindEx
RtlUnwindEx:
    ENTER_CAPTURE_CALLER_CONTEXT
    mov     x6, x10
    bl      RtlpUnwindExC
    ldp     x29, x30, [sp, #0x00]
    add     sp, sp, #0x3C0
    ret
