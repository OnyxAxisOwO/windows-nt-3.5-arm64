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
    //   0x00 ContextFlags (4), 0x04 Cpsr (4)
    //   0x08 X[0..30] (248 bytes, ends at 0x100)
    //   0x100 Sp, 0x108 Pc
    stp     x0, x1,   [x0, #0x08]
    stp     x2, x3,   [x0, #0x18]
    stp     x4, x5,   [x0, #0x28]
    stp     x6, x7,   [x0, #0x38]
    stp     x8, x9,   [x0, #0x48]
    stp     x10, x11, [x0, #0x58]
    stp     x12, x13, [x0, #0x68]
    stp     x14, x15, [x0, #0x78]
    stp     x16, x17, [x0, #0x88]
    stp     x18, x19, [x0, #0x98]
    stp     x20, x21, [x0, #0xA8]
    stp     x22, x23, [x0, #0xB8]
    stp     x24, x25, [x0, #0xC8]
    stp     x26, x27, [x0, #0xD8]
    stp     x28, x29, [x0, #0xE8]
    str     x30,      [x0, #0xF8]
    mov     x1, sp
    str     x1,       [x0, #0x100]
    str     x30,      [x0, #0x108]
    // CONTEXT_FULL = 0x00400007
    movz    w1, #0x0007
    movk    w1, #0x0040, lsl #16
    str     w1,       [x0, #0x00]
    str     wzr,      [x0, #0x04]
    ret
