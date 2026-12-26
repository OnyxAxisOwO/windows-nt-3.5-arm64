/*++
 * ARM64 Kernel Startup entry point for Windows NT 3.5 (Build 782).
 *
 * Called by BOOTAA64.EFI with:
 *   x0 = LoaderBlock (KSEG0 VA)
 *   TPIDR_EL1 = KPCR (KSEG0 VA)
 *   SP = IdleStack top (KSEG0 VA, SP_EL1)
 *   MMU enabled, interrupts masked
 --*/
    .text
    .align 4
    .global KiSystemStartup
    .extern KiArm64ExceptionVectors
    .extern KiArm64StartupC
    .extern KiArm64IdleLoopC

KiSystemStartup:
    /* Ensure interrupts masked during Phase 0 initialization */
    msr     daifset, #0xf
    isb

    /* Install our AArch64 EL1 exception vector table (VBAR_EL1) */
    adrp    x9, KiArm64ExceptionVectors
    add     x9, x9, :lo12:KiArm64ExceptionVectors
    msr     vbar_el1, x9
    isb

    /* Call C startup (initializes PCR, PRCB, IdleThread, calls KiInitializeKernel -> ExpInitializeExecutive) */
    bl      KiArm64StartupC

    /* Enter real NT Idle Loop (enables IRQs, drains DPCs, dispatches ready threads including Phase1Initialization!) */
    b       KiArm64IdleLoopC
