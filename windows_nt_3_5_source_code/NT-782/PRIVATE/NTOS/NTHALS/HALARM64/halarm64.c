/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 Hardware Abstraction Layer (HAL.DLL) for Windows NT 3.5 (Build 782)

Module Name:

    halarm64.c

Abstract:

    QEMU AArch64 'virt' / UTM Hardware Abstraction Layer:
    - UEFI GOP 32bpp linear framebuffer console (NT 3.5 blue screen + 8x16 font)
    - PL011 UART serial console (TX + interrupt-driven & polled RX)
    - PL031 Real-Time Clock (real wall-clock time)
    - ARM GICv2 AND GICv3 auto-detecting interrupt controller
    - ARM64 Generic Virtual Timer (CNTV, PPI IRQ 27, 100Hz clock tick)
    - PSCI HVC clean poweroff & reboot

--*/

#define _NTHAL_ 1
#define _ARM64_ 1
#define _M_ARM64 1
#define NT_UP 1

#include "ntos.h"
#include "font8x16.h"

int _fltused = 0;

/* Kernel callbacks imported from ntoskrnl.exe */
extern VOID KeUpdateSystemTime(IN PKTRAP_FRAME TrapFrame, IN ULONG Increment);

typedef VOID (*PHAL_ARM64_RX_CALLBACK)(VOID);
static PHAL_ARM64_RX_CALLBACK gRxCallback = NULL;

/* Hardware virtual base addresses (mapped by BOOTAA64.EFI) */
static volatile ULONG *gUartBase = (volatile ULONG *)0xFE000000ULL;
static volatile ULONG *gRtcBase  = (volatile ULONG *)0xFE010000ULL;
static volatile ULONG *gGicdBase = (volatile ULONG *)0xFE100000ULL;
static volatile ULONG *gGiccBase = (volatile ULONG *)0xFE110000ULL;
static volatile ULONG *gGicrBase = (volatile ULONG *)0xFE200000ULL;

static ULONG gGicVersion = 2;
static ULONGLONG gTimerFreq = 62500000ULL;
static ULONGLONG gTimerReload = 625000ULL; /* 10ms = 100Hz */
static ULONG gTimeIncrement = 100000;      /* 100,000 * 100ns = 10ms */

/* Framebuffer console state */
static volatile ULONG *gFbBase = NULL;
static ULONG gFbWidth = 0, gFbHeight = 0, gFbPitchPixels = 0;
static ULONG gFbCols = 80, gFbRows = 25;
static ULONG gCursorX = 0, gCursorY = 0;
static ULONG gFgColor = 0x00FFFFFF; /* Bright White */
static ULONG gBgColor = 0x000000AA; /* Classic NT 3.5 Blue */
static BOOLEAN gFbBgrx = TRUE;
static BOOLEAN gDisplayOwnedByHal = TRUE;

/* Serial RX ring buffer (filled by IRQ 33 or polling) */
#define RX_BUF_SIZE 1024
static volatile UCHAR gRxBuf[RX_BUF_SIZE];
static volatile ULONG gRxHead = 0;
static volatile ULONG gRxTail = 0;

/* Convert 0x00RRGGBB to GOP pixel format */
static ULONG fb_pack_color(ULONG rgb) {
    if (gFbBgrx) {
        return rgb; /* BGRX little-endian in memory: B=bits0..7, G=8..15, R=16..23 */
    } else {
        ULONG r = (rgb >> 16) & 0xFF;
        ULONG g = (rgb >> 8) & 0xFF;
        ULONG b = rgb & 0xFF;
        return (b << 16) | (g << 8) | r;
    }
}

static VOID fb_fill_rect(ULONG x, ULONG y, ULONG w, ULONG h, ULONG color) {
    if (!gFbBase) return;
    ULONG px = fb_pack_color(color);
    for (ULONG row = 0; row < h && (y + row) < gFbHeight; row++) {
        volatile ULONG *line = gFbBase + (y + row) * gFbPitchPixels + x;
        for (ULONG col = 0; col < w && (x + col) < gFbWidth; col++) {
            line[col] = px;
        }
    }
}

static VOID fb_clear(VOID) {
    if (!gFbBase) return;
    fb_fill_rect(0, 0, gFbWidth, gFbHeight, gBgColor);
    gCursorX = 0;
    gCursorY = 0;
}

static VOID fb_scroll(VOID) {
    if (!gFbBase || gFbRows < 2) return;
    ULONG char_h = 16;
    ULONG total_lines = gFbRows * char_h;
    if (total_lines > gFbHeight) total_lines = gFbHeight;
    for (ULONG y = 0; y + char_h < total_lines; y++) {
        volatile ULONG *dst = gFbBase + y * gFbPitchPixels;
        volatile ULONG *src = gFbBase + (y + char_h) * gFbPitchPixels;
        for (ULONG x = 0; x < gFbWidth; x++) {
            dst[x] = src[x];
        }
    }
    fb_fill_rect(0, (gFbRows - 1) * char_h, gFbWidth, char_h, gBgColor);
    gCursorY = gFbRows - 1;
}

static VOID fb_draw_char(ULONG cx, ULONG cy, UCHAR ch) {
    if (!gFbBase) return;
    if (ch < 0x20 || ch > 0x7E) ch = ' ';
    const unsigned char *glyph = gFont8x8[ch - 0x20];
    ULONG fg = fb_pack_color(gFgColor);
    ULONG bg = fb_pack_color(gBgColor);
    ULONG px = cx * 8;
    ULONG py = cy * 16;
    for (ULONG row = 0; row < 8; row++) {
        unsigned char bits = glyph[row];
        volatile ULONG *l0 = gFbBase + (py + row * 2) * gFbPitchPixels + px;
        volatile ULONG *l1 = gFbBase + (py + row * 2 + 1) * gFbPitchPixels + px;
        for (ULONG col = 0; col < 8; col++) {
            ULONG c = (bits & (0x80u >> col)) ? fg : bg;
            l0[col] = c;
            l1[col] = c;
        }
    }
}

static VOID fb_putc(UCHAR ch) {
    if (!gFbBase || !gDisplayOwnedByHal) return;
    if (ch == '\r') {
        gCursorX = 0;
        return;
    }
    if (ch == '\n') {
        gCursorX = 0;
        gCursorY++;
        if (gCursorY >= gFbRows) fb_scroll();
        return;
    }
    if (ch == '\b') {
        if (gCursorX > 0) {
            gCursorX--;
            fb_draw_char(gCursorX, gCursorY, ' ');
        }
        return;
    }
    if (ch == '\t') {
        ULONG next = (gCursorX + 8) & ~7UL;
        while (gCursorX < next && gCursorX < gFbCols) {
            fb_draw_char(gCursorX++, gCursorY, ' ');
        }
        return;
    }
    fb_draw_char(gCursorX, gCursorY, ch);
    gCursorX++;
    if (gCursorX >= gFbCols) {
        gCursorX = 0;
        gCursorY++;
        if (gCursorY >= gFbRows) fb_scroll();
    }
}

/* PL011 UART registers */
#define UART_DR   0x00
#define UART_FR   0x18
#define UART_CR   0x30
#define UART_IFLS 0x34
#define UART_IMSC 0x38
#define UART_ICR  0x44
#define UART_FR_TXFF (1u << 5)
#define UART_FR_RXFE (1u << 4)

static VOID uart_putc(UCHAR ch) {
    if (!gUartBase) return;
    while (gUartBase[UART_FR / 4] & UART_FR_TXFF) {}
    gUartBase[UART_DR / 4] = (ULONG)ch;
}

static VOID uart_poll_rx_into_ring(VOID) {
    if (!gUartBase) return;
    while ((gUartBase[UART_FR / 4] & UART_FR_RXFE) == 0) {
        UCHAR ch = (UCHAR)(gUartBase[UART_DR / 4] & 0xFF);
        ULONG next = (gRxHead + 1) % RX_BUF_SIZE;
        if (next != gRxTail) {
            gRxBuf[gRxHead] = ch;
            gRxHead = next;
        }
    }
}

/* ============================================================================
 * GICv2 / GICv3 Support (QEMU ARM64 'virt' TCG + Apple HVF)
 * ============================================================================ */
#define GICD_CTLR       0x000
#define GICD_TYPER      0x004
#define GICD_IGROUPR    0x080
#define GICD_ISENABLER  0x100
#define GICD_ICENABLER  0x180
#define GICD_IPRIORITYR 0x400
#define GICD_ITARGETSR  0x800
#define GICD_ICFGR      0xC00
#define GICD_PIDR2_V2   0xFE8
#define GICD_PIDR2_V3   0xFFE8

#define GICC_CTLR       0x000
#define GICC_PMR        0x004
#define GICC_IAR        0x00C
#define GICC_EOIR       0x010

#define GICR_WAKER      0x0014
#define GICR_SGI_BASE   0x10000
#define GICR_IGROUPR0   (GICR_SGI_BASE + 0x0080)
#define GICR_ISENABLER0 (GICR_SGI_BASE + 0x0100)
#define GICR_ICENABLER0 (GICR_SGI_BASE + 0x0180)
#define GICR_IPRIORITYR (GICR_SGI_BASE + 0x0400)

#define IRQ_VTIMER_PPI  27
#define IRQ_PTIMER_PPI  30
#define IRQ_PL011_SPI   33

static VOID gic_init(VOID) {
    ULONG pidr2_v2 = READ_REGISTER_ULONG(&gGicdBase[GICD_PIDR2_V2 / 4]);
    ULONG arch_v2  = (pidr2_v2 >> 4) & 0xF;
    ULONGLONG pfr0 = 0;
    __asm__ volatile("mrs %0, id_aa64pfr0_el1" : "=r"(pfr0));
    ULONG sysreg_gic = (ULONG)((pfr0 >> 24) & 0xF);

    if (arch_v2 == 2) {
        gGicVersion = 2;
    } else if (sysreg_gic >= 1) {
        ULONG pidr2_v3 = READ_REGISTER_ULONG(&gGicdBase[GICD_PIDR2_V3 / 4]);
        ULONG arch_v3  = (pidr2_v3 >> 4) & 0xF;
        gGicVersion = (arch_v3 >= 3) ? 3 : 2;
    } else {
        gGicVersion = 2;
    }

    ULONG typer = READ_REGISTER_ULONG(&gGicdBase[GICD_TYPER / 4]);
    ULONG num_irqs = ((typer & 0x1F) + 1) * 32;
    if (num_irqs > 256) num_irqs = 256;

    if (gGicVersion == 2) {
        /* Disable distributor & CPU interface during setup */
        WRITE_REGISTER_ULONG(&gGicdBase[GICD_CTLR / 4], 0);
        WRITE_REGISTER_ULONG(&gGiccBase[GICC_CTLR / 4], 0);

        /* Set all priorities to 0xA0 and target CPU 0 for SPIs */
        for (ULONG i = 0; i < num_irqs; i += 4) {
            WRITE_REGISTER_ULONG(&gGicdBase[(GICD_IPRIORITYR + i) / 4], 0xA0A0A0A0UL);
        }
        for (ULONG i = 32; i < num_irqs; i += 4) {
            WRITE_REGISTER_ULONG(&gGicdBase[(GICD_ITARGETSR + i) / 4], 0x01010101UL);
        }
        for (ULONG i = 0; i < num_irqs; i += 32) {
            WRITE_REGISTER_ULONG(&gGicdBase[(GICD_ICENABLER + i / 8) / 4], 0xFFFFFFFFUL);
        }

        /* Enable CPU interface & Distributor */
        WRITE_REGISTER_ULONG(&gGiccBase[GICC_PMR / 4], 0xFF);
        WRITE_REGISTER_ULONG(&gGiccBase[GICC_CTLR / 4], 1);
        WRITE_REGISTER_ULONG(&gGicdBase[GICD_CTLR / 4], 1);
    } else {
        /* GICv3 Initialization */
        WRITE_REGISTER_ULONG(&gGicdBase[GICD_CTLR / 4], 0);
        /* Wake up Redistributor 0 */
        ULONG waker = READ_REGISTER_ULONG(&gGicrBase[GICR_WAKER / 4]);
        waker &= ~(1u << 1); /* Clear ProcessorSleep */
        WRITE_REGISTER_ULONG(&gGicrBase[GICR_WAKER / 4], waker);
        for (ULONG spin = 0; spin < 1000000; spin++) {
            if ((READ_REGISTER_ULONG(&gGicrBase[GICR_WAKER / 4]) & (1u << 2)) == 0) break;
        }
        /* Group 1 NS for all PPIs/SGIs and SPIs */
        WRITE_REGISTER_ULONG(&gGicrBase[GICR_IGROUPR0 / 4], 0xFFFFFFFFUL);
        WRITE_REGISTER_ULONG(&gGicrBase[GICR_ICENABLER0 / 4], 0xFFFFFFFFUL);
        for (ULONG i = 0; i < 32; i += 4) {
            WRITE_REGISTER_ULONG(&gGicrBase[(GICR_IPRIORITYR + i) / 4], 0xA0A0A0A0UL);
        }
        for (ULONG i = 32; i < num_irqs; i += 32) {
            WRITE_REGISTER_ULONG(&gGicdBase[(GICD_IGROUPR + i / 8) / 4], 0xFFFFFFFFUL);
            WRITE_REGISTER_ULONG(&gGicdBase[(GICD_ICENABLER + i / 8) / 4], 0xFFFFFFFFUL);
        }
        for (ULONG i = 32; i < num_irqs; i += 4) {
            WRITE_REGISTER_ULONG(&gGicdBase[(GICD_IPRIORITYR + i) / 4], 0xA0A0A0A0UL);
        }
        /* Route all GICv3 SPIs to CPU 0 (Aff0=0, Aff1=0, Aff2=0, Aff3=0) via GICD_IROUTER */
        for (ULONG i = 32; i < num_irqs; i++) {
            volatile ULONGLONG *irouter = (volatile ULONGLONG *)((PUCHAR)gGicdBase + 0x6000 + i * 8);
            *irouter = 0ULL;
        }
        /* Enable Distributor (ARE_NS=bit4 | EnableGrp1NS=bit1 | EnableGrp0=bit0) */
        WRITE_REGISTER_ULONG(&gGicdBase[GICD_CTLR / 4], (1u << 4) | (1u << 1) | 1u);

        /* Enable GICv3 CPU System Register interface (ICC_SRE_EL1, ICC_PMR_EL1, ICC_IGRPEN1_EL1) */
        ULONGLONG sre = 1;
        __asm__ volatile("msr S3_0_C12_C12_5, %0\n\tisb" :: "r"(sre));
        ULONGLONG pmr = 0xFF;
        __asm__ volatile("msr S3_0_C4_C6_0, %0\n\tisb" :: "r"(pmr));
        ULONGLONG bpr = 0;
        __asm__ volatile("msr S3_0_C12_C12_3, %0\n\tisb" :: "r"(bpr));
        ULONGLONG grpen = 1;
        __asm__ volatile("msr S3_0_C12_C12_7, %0\n\tisb" :: "r"(grpen));
    }
}

static VOID gic_enable_irq(ULONG irq) {
    if (gGicVersion == 3 && irq < 32) {
        WRITE_REGISTER_ULONG(&gGicrBase[GICR_ISENABLER0 / 4], (1u << irq));
    } else {
        WRITE_REGISTER_ULONG(&gGicdBase[(GICD_ISENABLER + (irq / 32) * 4) / 4], (1u << (irq % 32)));
    }
}

static VOID gic_disable_irq(ULONG irq) {
    if (gGicVersion == 3 && irq < 32) {
        WRITE_REGISTER_ULONG(&gGicrBase[GICR_ICENABLER0 / 4], (1u << irq));
    } else {
        WRITE_REGISTER_ULONG(&gGicdBase[(GICD_ICENABLER + (irq / 32) * 4) / 4], (1u << (irq % 32)));
    }
}

static ULONG gic_ack_irq(VOID) {
    if (gGicVersion == 2) {
        return READ_REGISTER_ULONG(&gGiccBase[GICC_IAR / 4]) & 0x3FF;
    } else {
        ULONGLONG iar = 0;
        __asm__ volatile("mrs %0, S3_0_C12_C12_0" : "=r"(iar));
        return (ULONG)(iar & 0xFFFFFF);
    }
}

static VOID gic_eoi_irq(ULONG irq) {
    if (gGicVersion == 2) {
        WRITE_REGISTER_ULONG(&gGiccBase[GICC_EOIR / 4], irq);
    } else {
        ULONGLONG v = irq;
        __asm__ volatile("msr S3_0_C12_C12_1, %0\n\tisb" :: "r"(v));
    }
}

static VOID timer_arm_next(VOID) {
    __asm__ volatile("msr cntv_tval_el0, %0\n\tisb" :: "r"(gTimerReload));
    ULONGLONG ctl = 1; /* ENABLE=1, IMASK=0 */
    __asm__ volatile("msr cntv_ctl_el0, %0\n\tisb" :: "r"(ctl));
}

/* ============================================================================
 * Exported NT 3.5 HAL Public API
 * ============================================================================ */

BOOLEAN
HalInitSystem (
    IN ULONG Phase,
    IN PLOADER_PARAMETER_BLOCK LoaderBlock
    )
{
    if (Phase == 0) {
        if (LoaderBlock) {
            if (LoaderBlock->u.Arm64.UartVirtBase)
                gUartBase = (volatile ULONG *)(ULONG_PTR)LoaderBlock->u.Arm64.UartVirtBase;
            if (LoaderBlock->u.Arm64.RtcVirtBase)
                gRtcBase  = (volatile ULONG *)(ULONG_PTR)LoaderBlock->u.Arm64.RtcVirtBase;
            if (LoaderBlock->u.Arm64.GicDistVirtBase)
                gGicdBase = (volatile ULONG *)(ULONG_PTR)LoaderBlock->u.Arm64.GicDistVirtBase;
            if (LoaderBlock->u.Arm64.GicCpuVirtBase)
                gGiccBase = (volatile ULONG *)(ULONG_PTR)LoaderBlock->u.Arm64.GicCpuVirtBase;
            if (LoaderBlock->u.Arm64.GicRedistVirtBase)
                gGicrBase = (volatile ULONG *)(ULONG_PTR)LoaderBlock->u.Arm64.GicRedistVirtBase;

            if (LoaderBlock->u.Arm64.FramebufferVirtBase &&
                LoaderBlock->u.Arm64.FramebufferWidth &&
                LoaderBlock->u.Arm64.FramebufferHeight) {
                gFbBase        = (volatile ULONG *)(ULONG_PTR)LoaderBlock->u.Arm64.FramebufferVirtBase;
                gFbWidth       = LoaderBlock->u.Arm64.FramebufferWidth;
                gFbHeight      = LoaderBlock->u.Arm64.FramebufferHeight;
                gFbPitchPixels = LoaderBlock->u.Arm64.FramebufferPitch / 4;
                gFbBgrx        = (LoaderBlock->u.Arm64.FramebufferPixelFormat != 0);
                gFbCols        = gFbWidth / 8;
                gFbRows        = gFbHeight / 16;
                fb_clear();
            }
        }

        /* Read ARM64 Generic Timer frequency */
        __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(gTimerFreq));
        if (gTimerFreq == 0) gTimerFreq = 62500000ULL;
        gTimerReload = gTimerFreq / 100ULL; /* 10ms tick */
        if (PCR) {
            PCR->TimerFrequency = gTimerFreq;
        }

        /* Register system clock increment range with NT kernel: max 10ms, min 1ms */
        KeSetTimeIncrement(100000, 10000);

        /* Initialize GICv2/GICv3 */
        gic_init();

        /* Disable virtual timer until Phase 1 */
        ULONGLONG zero = 0;
        __asm__ volatile("msr cntv_ctl_el0, %0\n\tisb" :: "r"(zero));

        return TRUE;
    }

    if (Phase == 1) {
        /* Enable Virtual Timer PPI (IRQ 27) and arm 100Hz periodic clock tick */
        gic_enable_irq(IRQ_VTIMER_PPI);
        timer_arm_next();

        /* Enable PL011 UART RX interrupt (IRQ 33) with 1/8 FIFO threshold */
        if (gUartBase) {
            gUartBase[UART_IFLS / 4] = 0;
            gUartBase[UART_ICR / 4]  = 0x7FF;
            gUartBase[UART_IMSC / 4] = (1u << 4) | (1u << 6); /* RXIM | RTIM */
            gic_enable_irq(IRQ_PL011_SPI);
        }

        return TRUE;
    }

    return TRUE;
}

/* Called from KE/ARM64/TRAP.S when an IRQ fires */
VOID
HalArm64HandleIrq (
    IN PKTRAP_FRAME TrapFrame
    )
{
    ULONG irq = gic_ack_irq();
    if (irq >= 1020) {
        return; /* Spurious interrupt */
    }

    if (irq == IRQ_VTIMER_PPI) {
        timer_arm_next();
        gic_eoi_irq(irq);
        /* Advance real Windows NT 3.5 system time, interrupt time, tick count, timers & quantum! */
        KeUpdateSystemTime(TrapFrame, gTimeIncrement);
        return;
    }

    if (irq == IRQ_PL011_SPI) {
        uart_poll_rx_into_ring();
        if (gUartBase) {
            gUartBase[UART_ICR / 4] = (1u << 4) | (1u << 6);
        }
        gic_eoi_irq(irq);
        if (gRxCallback) {
            gRxCallback();
        }
        return;
    }

    /* Dispatch registered NT interrupt vector if any */
    if (irq < MAXIMUM_VECTOR && PCR && PCR->InterruptRoutine[irq]) {
        PCR->InterruptRoutine[irq]();
    }
    gic_eoi_irq(irq);
}

VOID
HalDisplayString (
    IN PUCHAR String
    )
{
    if (!String) return;
    while (*String) {
        UCHAR c = *String++;
        if (c == '\n') {
            uart_putc('\r');
        }
        uart_putc(c);
        fb_putc(c);
    }
}

VOID
HalArm64ClearScreen (
    VOID
    )
{
    fb_clear();
}

VOID
HalArm64SetDisplayColors (
    IN ULONG FgRgb,
    IN ULONG BgRgb
    )
{
    gFgColor = FgRgb;
    gBgColor = BgRgb;
}

BOOLEAN
HalArm64PollChar (
    OUT PUCHAR Ch
    )
{
    ULONGLONG daif = 0;
    BOOLEAN got = FALSE;
    __asm__ volatile("mrs %0, daif\n\tmsr daifset, #2" : "=r"(daif) :: "memory");
    uart_poll_rx_into_ring();
    if (gRxTail != gRxHead) {
        *Ch = gRxBuf[gRxTail];
        gRxTail = (gRxTail + 1) % RX_BUF_SIZE;
        got = TRUE;
    }
    __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");
    return got;
}

VOID
HalArm64RegisterRxCallback (
    IN PHAL_ARM64_RX_CALLBACK Callback
    )
{
    gRxCallback = Callback;
}

UCHAR
HalArm64GetChar (
    VOID
    )
{
    UCHAR ch = 0;
    while (!HalArm64PollChar(&ch)) {
        __asm__ volatile("wfi");
    }
    return ch;
}

VOID
HalQueryDisplayParameters (
    OUT PULONG WidthInCharacters,
    OUT PULONG HeightInLines,
    OUT PULONG CursorColumn,
    OUT PULONG CursorRow
    )
{
    if (WidthInCharacters) *WidthInCharacters = gFbCols;
    if (HeightInLines)     *HeightInLines     = gFbRows;
    if (CursorColumn)      *CursorColumn      = gCursorX;
    if (CursorRow)         *CursorRow         = gCursorY;
}

VOID
HalSetDisplayParameters (
    IN ULONG CursorColumn,
    IN ULONG CursorRow
    )
{
    if (CursorColumn < gFbCols) gCursorX = CursorColumn;
    if (CursorRow < gFbRows)    gCursorY = CursorRow;
}

VOID
HalAcquireDisplayOwnership (
    IN PHAL_RESET_DISPLAY_PARAMETERS ResetDisplayParameters
    )
{
    (VOID)ResetDisplayParameters;
    gDisplayOwnedByHal = TRUE;
}

VOID
HalArm64ReleaseDisplayOwnership (
    VOID
    )
{
    gDisplayOwnedByHal = FALSE;
}

BOOLEAN
HalAllProcessorsStarted (
    VOID
    )
{
    return TRUE;
}

VOID
HalReportResourceUsage (
    VOID
    )
{
}

/* Convert Unix epoch seconds from QEMU PL031 RTC -> NT TIME_FIELDS */
static BOOLEAN is_leap(ULONG y) {
    return (BOOLEAN)(((y % 4 == 0) && (y % 100 != 0)) || (y % 400 == 0));
}

BOOLEAN
HalQueryRealTimeClock (
    OUT PTIME_FIELDS TimeFields
    )
{
    if (!TimeFields) return FALSE;
    ULONG secs = gRtcBase ? READ_REGISTER_ULONG(&gRtcBase[0]) : 780148800UL;
    if (secs < 100000) {
        /* Fallback to NT 3.5 RTM date: 1994-09-21 12:00:00 */
        secs = 780148800UL;
    }

    ULONG days = secs / 86400UL;
    ULONG rem  = secs % 86400UL;
    TimeFields->Hour         = (CSHORT)(rem / 3600UL);
    rem %= 3600UL;
    TimeFields->Minute       = (CSHORT)(rem / 60UL);
    TimeFields->Second       = (CSHORT)(rem % 60UL);
    TimeFields->Milliseconds = 0;
    TimeFields->Weekday      = (CSHORT)((days + 4) % 7); /* 1970-01-01 was Thursday (4) */

    ULONG year = 1970;
    while (1) {
        ULONG dy = is_leap(year) ? 366 : 365;
        if (days < dy) break;
        days -= dy;
        year++;
    }
    static const ULONG mdays[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
    ULONG month = 1;
    for (ULONG m = 0; m < 12; m++) {
        ULONG dm = mdays[m] + ((m == 1 && is_leap(year)) ? 1 : 0);
        if (days < dm) { month = m + 1; break; }
        days -= dm;
    }
    TimeFields->Year  = (CSHORT)year;
    TimeFields->Month = (CSHORT)month;
    TimeFields->Day   = (CSHORT)(days + 1);
    return TRUE;
}

BOOLEAN
HalSetRealTimeClock (
    IN PTIME_FIELDS TimeFields
    )
{
    (VOID)TimeFields;
    return TRUE;
}

VOID
HalReturnToFirmware (
    IN FIRMWARE_REENTRY Routine
    )
{
    ULONG psci_fn = (Routine == HalRebootRoutine || Routine == HalRestartRoutine)
                    ? 0x84000009UL   /* PSCI SYSTEM_RESET */
                    : 0x84000008UL;  /* PSCI SYSTEM_OFF */
    __asm__ volatile(
        "mov x0, %0\n\t"
        "hvc #0\n\t"
        :: "r"((ULONGLONG)psci_fn) : "x0"
    );
    while (1) __asm__ volatile("wfi");
}

VOID
KeStallExecutionProcessor (
    IN ULONG MicroSeconds
    )
{
    ULONGLONG start = 0, now = 0;
    ULONGLONG ticks = (gTimerFreq * (ULONGLONG)MicroSeconds) / 1000000ULL;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(start));
    do {
        __asm__ volatile("mrs %0, cntvct_el0" : "=r"(now));
    } while ((now - start) < ticks);
}

LARGE_INTEGER
KeQueryPerformanceCounter (
    OUT PLARGE_INTEGER PerformanceFrequency OPTIONAL
    )
{
    ULONGLONG cnt = 0;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(cnt));
    if (PerformanceFrequency) {
        PerformanceFrequency->QuadPart = (LONGLONG)gTimerFreq;
    }
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)cnt;
    return li;
}

VOID KeFlushWriteBuffer(VOID) {
    __asm__ volatile("dsb sy" ::: "memory");
}

VOID HalSweepDcache(VOID) {
    __asm__ volatile("dsb sy" ::: "memory");
}

VOID HalSweepIcache(VOID) {
    __asm__ volatile("ic iallu\n\tdsb sy\n\tisb" ::: "memory");
}

VOID HalSweepDcacheRange(IN PVOID BaseAddress, IN ULONG Length) {
    ULONG_PTR p = (ULONG_PTR)BaseAddress & ~63ULL;
    ULONG_PTR end = (ULONG_PTR)BaseAddress + Length;
    while (p < end) {
        __asm__ volatile("dc civac, %0" :: "r"(p) : "memory");
        p += 64;
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

VOID HalSweepIcacheRange(IN PVOID BaseAddress, IN ULONG Length) {
    ULONG_PTR p = (ULONG_PTR)BaseAddress & ~63ULL;
    ULONG_PTR end = (ULONG_PTR)BaseAddress + Length;
    while (p < end) {
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
        p += 64;
    }
    __asm__ volatile("dsb ish\n\tic iallu\n\tdsb ish\n\tisb" ::: "memory");
}

VOID HalFlushIoBuffers(IN PMDL Mdl, IN BOOLEAN ReadOperation, IN BOOLEAN DmaOperation) {
    (VOID)Mdl; (VOID)ReadOperation; (VOID)DmaOperation;
    __asm__ volatile("dsb sy" ::: "memory");
}
VOID HalFlushDcachePage(IN PVOID Color, IN ULONG PageFrame, IN ULONG Length) {
    (VOID)Color; (VOID)PageFrame; (VOID)Length; __asm__ volatile("dsb sy" ::: "memory");
}
VOID HalPurgeDcachePage(IN PVOID Color, IN ULONG PageFrame, IN ULONG Length) {
    (VOID)Color; (VOID)PageFrame; (VOID)Length; __asm__ volatile("dsb sy" ::: "memory");
}
VOID HalPurgeIcachePage(IN PVOID Color, IN ULONG PageFrame, IN ULONG Length) {
    (VOID)Color; (VOID)PageFrame; (VOID)Length; HalSweepIcache();
}
VOID HalChangeColorPage(IN PVOID NewColor, IN PVOID OldColor, IN ULONG PageFrame) {
    (VOID)NewColor; (VOID)OldColor; (VOID)PageFrame;
}
VOID HalZeroPage(IN PVOID NewColor, IN PVOID OldColor, IN ULONG PageFrame) {
    (VOID)NewColor; (VOID)OldColor; (VOID)PageFrame;
}
ULONG HalGetDmaAlignmentRequirement(VOID) { return 64; }

VOID HalRequestSoftwareInterrupt(IN KIRQL RequestIrql) {
    if (PCR && (RequestIrql == APC_LEVEL || RequestIrql == DISPATCH_LEVEL)) {
        __atomic_or_fetch(&PCR->SoftwareInterruptPending, (1UL << RequestIrql), __ATOMIC_SEQ_CST);
    }
}

VOID HalClearSoftwareInterrupt(IN KIRQL RequestIrql) {
    if (PCR && (RequestIrql == APC_LEVEL || RequestIrql == DISPATCH_LEVEL)) {
        __atomic_and_fetch(&PCR->SoftwareInterruptPending, ~(1UL << RequestIrql), __ATOMIC_SEQ_CST);
    }
}

BOOLEAN HalEnableSystemInterrupt(IN ULONG Vector, IN KIRQL Irql, IN KINTERRUPT_MODE InterruptMode) {
    (VOID)Irql; (VOID)InterruptMode;
    if (Vector >= 32 && Vector < 256) {
        if (gGicVersion == 2) {
            /* Ensure SPI targets CPU 0 */
            ULONG reg_off = GICD_ITARGETSR + (Vector & ~3UL);
            ULONG shift = (Vector & 3UL) * 8;
            ULONG val = READ_REGISTER_ULONG(&gGicdBase[reg_off / 4]);
            val = (val & ~(0xFFUL << shift)) | (0x01UL << shift);
            WRITE_REGISTER_ULONG(&gGicdBase[reg_off / 4], val);
        } else {
            volatile ULONGLONG *irouter = (volatile ULONGLONG *)((PUCHAR)gGicdBase + 0x6000 + Vector * 8);
            *irouter = 0ULL;
        }
    }
    gic_enable_irq(Vector);
    return TRUE;
}

VOID HalDisableSystemInterrupt(IN ULONG Vector, IN KIRQL Irql) {
    (VOID)Irql;
    gic_disable_irq(Vector);
}

BOOLEAN HalBeginSystemInterrupt(IN KIRQL Irql, IN CCHAR Vector, OUT PKIRQL OldIrql) {
    (VOID)Vector;
    if (OldIrql && PCR) *OldIrql = (KIRQL)PCR->CurrentIrql;
    if (PCR) PCR->CurrentIrql = Irql;
    return TRUE;
}

VOID HalEndSystemInterrupt(IN KIRQL NewIrql, IN CCHAR Vector) {
    (VOID)Vector;
    if (PCR) PCR->CurrentIrql = NewIrql;
}

VOID HalRequestIpi(IN ULONG Mask) { (VOID)Mask; }
VOID HalProcessorIdle(VOID) { __asm__ volatile("wfi"); }
VOID HalCalibratePerformanceCounter(IN volatile PLONG Number) { if (Number) *Number = 0; }
VOID HalStartProfileInterrupt(IN ULONG Reserved) { (VOID)Reserved; }
VOID HalStopProfileInterrupt(IN ULONG Reserved) { (VOID)Reserved; }
ULONG HalSetProfileInterval(IN ULONG Interval) { return Interval; }
ULONG HalSetTimeIncrement(IN ULONG DesiredIncrement) {
    ULONG Clamped = DesiredIncrement;
    if (Clamped < 10000) Clamped = 10000;   /* min 1 ms (10,000 x 100ns) */
    if (Clamped > 100000) Clamped = 100000; /* max 10 ms (100,000 x 100ns) */

    ULONGLONG daif = 0;
    __asm__ volatile("mrs %0, daif\n\tmsr daifset, #2" : "=r"(daif) :: "memory");
    gTimeIncrement = Clamped;
    ULONGLONG new_reload = (gTimerFreq * (ULONGLONG)Clamped) / 10000000ULL;
    if (new_reload < 1000ULL) new_reload = 1000ULL;
    gTimerReload = new_reload;

    /* If the timer is already enabled and remaining countdown exceeds the new period, shorten it now */
    ULONGLONG ctl = 0;
    __asm__ volatile("mrs %0, cntv_ctl_el0" : "=r"(ctl));
    if (ctl & 1ULL) {
        LONGLONG cur_tval = 0;
        __asm__ volatile("mrs %0, cntv_tval_el0" : "=r"(cur_tval));
        if (cur_tval > (LONGLONG)new_reload) {
            __asm__ volatile("msr cntv_tval_el0, %0\n\tisb" :: "r"(new_reload));
        }
    }
    __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");
    return gTimeIncrement;
}
BOOLEAN HalStartNextProcessor(IN PLOADER_PARAMETER_BLOCK LoaderBlock, IN PKPROCESSOR_STATE ProcessorState) {
    (VOID)LoaderBlock; (VOID)ProcessorState; return FALSE;
}
ARC_STATUS HalGetEnvironmentVariable(IN PCHAR Variable, IN USHORT Length, OUT PCHAR Buffer) {
    (VOID)Variable; (VOID)Length; if (Buffer) Buffer[0] = 0; return 1;
}
ARC_STATUS HalSetEnvironmentVariable(IN PCHAR Variable, IN PCHAR Value) {
    (VOID)Variable; (VOID)Value; return 1;
}
NTSTATUS HalQuerySystemInformation(IN ULONG InfoClass, IN ULONG BufferSize, OUT PVOID Buffer, OUT PULONG ReturnedLength) {
    (VOID)InfoClass; (VOID)BufferSize; (VOID)Buffer; if (ReturnedLength) *ReturnedLength = 0; return STATUS_NOT_IMPLEMENTED;
}
NTSTATUS HalSetSystemInformation(IN ULONG InfoClass, IN ULONG BufferSize, IN PVOID Buffer) {
    (VOID)InfoClass; (VOID)BufferSize; (VOID)Buffer; return STATUS_NOT_IMPLEMENTED;
}
ULONG HalGetBusData(IN BUS_DATA_TYPE BusDataType, IN ULONG BusNumber, IN ULONG SlotNumber, IN PVOID Buffer, IN ULONG Length) {
    (VOID)BusDataType; (VOID)BusNumber; (VOID)SlotNumber; (VOID)Buffer; (VOID)Length; return 0;
}
ULONG HalSetBusData(IN BUS_DATA_TYPE BusDataType, IN ULONG BusNumber, IN ULONG SlotNumber, IN PVOID Buffer, IN ULONG Length) {
    (VOID)BusDataType; (VOID)BusNumber; (VOID)SlotNumber; (VOID)Buffer; (VOID)Length; return 0;
}
ULONG HalGetBusDataByOffset(IN BUS_DATA_TYPE BusDataType, IN ULONG BusNumber, IN ULONG SlotNumber, IN PVOID Buffer, IN ULONG Offset, IN ULONG Length) {
    (VOID)BusDataType; (VOID)BusNumber; (VOID)SlotNumber; (VOID)Buffer; (VOID)Offset; (VOID)Length; return 0;
}
ULONG HalSetBusDataByOffset(IN BUS_DATA_TYPE BusDataType, IN ULONG BusNumber, IN ULONG SlotNumber, IN PVOID Buffer, IN ULONG Offset, IN ULONG Length) {
    (VOID)BusDataType; (VOID)BusNumber; (VOID)SlotNumber; (VOID)Buffer; (VOID)Offset; (VOID)Length; return 0;
}
BOOLEAN HalTranslateBusAddress(IN INTERFACE_TYPE InterfaceType, IN ULONG BusNumber, IN PHYSICAL_ADDRESS BusAddress, IN OUT PULONG AddressSpace, OUT PPHYSICAL_ADDRESS TranslatedAddress) {
    (VOID)InterfaceType; (VOID)BusNumber; (VOID)AddressSpace;
    if (TranslatedAddress) *TranslatedAddress = BusAddress;
    return TRUE;
}
ULONG HalGetInterruptVector(IN INTERFACE_TYPE InterfaceType, IN ULONG BusNumber, IN ULONG BusInterruptLevel, IN ULONG BusInterruptVector, OUT PKIRQL Irql, OUT PKAFFINITY Affinity) {
    (VOID)InterfaceType; (VOID)BusNumber; (VOID)BusInterruptLevel;
    if (Irql) *Irql = DEVICE_LEVEL;
    if (Affinity) *Affinity = 1;
    return BusInterruptVector;
}
NTSTATUS HalAssignSlotResources(IN PUNICODE_STRING RegistryPath, IN PUNICODE_STRING DriverClassName, IN PDRIVER_OBJECT DriverObject, IN PDEVICE_OBJECT DeviceObject, IN INTERFACE_TYPE BusType, IN ULONG BusNumber, IN ULONG SlotNumber, IN OUT PCM_RESOURCE_LIST *AllocatedResources) {
    (VOID)RegistryPath; (VOID)DriverClassName; (VOID)DriverObject; (VOID)DeviceObject;
    (VOID)BusType; (VOID)BusNumber; (VOID)SlotNumber; (VOID)AllocatedResources;
    return STATUS_NOT_IMPLEMENTED;
}
NTSTATUS HalAdjustResourceList(IN OUT PIO_RESOURCE_REQUIREMENTS_LIST *pResourceList) {
    (VOID)pResourceList; return STATUS_SUCCESS;
}
PVOID HalAllocateCommonBuffer(IN PADAPTER_OBJECT AdapterObject, IN ULONG Length, OUT PPHYSICAL_ADDRESS LogicalAddress, IN BOOLEAN CacheEnabled) {
    (VOID)AdapterObject; (VOID)Length; (VOID)LogicalAddress; (VOID)CacheEnabled; return NULL;
}
VOID HalFreeCommonBuffer(IN PADAPTER_OBJECT AdapterObject, IN ULONG Length, IN PHYSICAL_ADDRESS LogicalAddress, IN PVOID VirtualAddress, IN BOOLEAN CacheEnabled) {
    (VOID)AdapterObject; (VOID)Length; (VOID)LogicalAddress; (VOID)VirtualAddress; (VOID)CacheEnabled;
}
PADAPTER_OBJECT HalGetAdapter(IN PDEVICE_DESCRIPTION DeviceDescription, IN OUT PULONG NumberOfMapRegisters) {
    (VOID)DeviceDescription; (VOID)NumberOfMapRegisters; return NULL;
}
NTSTATUS HalAllocateAdapterChannel(IN PADAPTER_OBJECT AdapterObject, IN PWAIT_CONTEXT_BLOCK Wcb, IN ULONG NumberOfMapRegisters, IN PDRIVER_CONTROL ExecutionRoutine) {
    (VOID)AdapterObject; (VOID)Wcb; (VOID)NumberOfMapRegisters; (VOID)ExecutionRoutine; return STATUS_NOT_IMPLEMENTED;
}
PVOID HalAllocateCrashDumpRegisters(IN PADAPTER_OBJECT AdapterObject, IN ULONG NumberOfMapRegisters) {
    (VOID)AdapterObject; (VOID)NumberOfMapRegisters; return NULL;
}
BOOLEAN HalFlushCommonBuffer(IN PADAPTER_OBJECT AdapterObject, IN ULONG Length, IN PHYSICAL_ADDRESS LogicalAddress, IN PVOID VirtualAddress) {
    (VOID)AdapterObject; (VOID)Length; (VOID)LogicalAddress; (VOID)VirtualAddress; return TRUE;
}
ULONG HalReadDmaCounter(IN PADAPTER_OBJECT AdapterObject) { (VOID)AdapterObject; return 0; }
VOID HalHandleNMI(IN OUT PVOID NmiInformation) { (VOID)NmiInformation; }
BOOLEAN HalCallBios(IN ULONG BiosCommand, IN OUT PULONG Eax, IN OUT PULONG Ebx, IN OUT PULONG Ecx, IN OUT PULONG Edx, IN OUT PULONG Esi, IN OUT PULONG Edi, IN OUT PULONG Ebp) {
    (VOID)BiosCommand; (VOID)Eax; (VOID)Ebx; (VOID)Ecx; (VOID)Edx; (VOID)Esi; (VOID)Edi; (VOID)Ebp; return FALSE;
}
VOID HalIoAssignDriveLetters(IN PLOADER_PARAMETER_BLOCK LoaderBlock, IN PSTRING NtDeviceName, OUT PUCHAR NtSystemPath, OUT PSTRING NtSystemPathString) {
    (VOID)LoaderBlock; (VOID)NtDeviceName; (VOID)NtSystemPath; (VOID)NtSystemPathString;
}
NTSTATUS HalIoReadPartitionTable(IN PDEVICE_OBJECT DeviceObject, IN ULONG SectorSize, IN BOOLEAN ReturnRecognizedPartitions, OUT struct _DRIVE_LAYOUT_INFORMATION **PartitionBuffer) {
    (VOID)DeviceObject; (VOID)SectorSize; (VOID)ReturnRecognizedPartitions; (VOID)PartitionBuffer; return STATUS_NOT_IMPLEMENTED;
}
NTSTATUS HalIoSetPartitionInformation(IN PDEVICE_OBJECT DeviceObject, IN ULONG SectorSize, IN ULONG PartitionNumber, IN ULONG PartitionType) {
    (VOID)DeviceObject; (VOID)SectorSize; (VOID)PartitionNumber; (VOID)PartitionType; return STATUS_NOT_IMPLEMENTED;
}
NTSTATUS HalIoWritePartitionTable(IN PDEVICE_OBJECT DeviceObject, IN ULONG SectorSize, IN ULONG SectorsPerTrack, IN ULONG NumberOfHeads, IN struct _DRIVE_LAYOUT_INFORMATION *PartitionBuffer) {
    (VOID)DeviceObject; (VOID)SectorSize; (VOID)SectorsPerTrack; (VOID)NumberOfHeads; (VOID)PartitionBuffer; return STATUS_NOT_IMPLEMENTED;
}
VOID HalRegisterBusHandler(VOID) {}

/* DLL entry point required by lld-link /dll */
BOOLEAN HalDllEntry(PVOID DllBase, ULONG Reason, PVOID Reserved) {
    (VOID)DllBase; (VOID)Reason; (VOID)Reserved;
    return TRUE;
}
