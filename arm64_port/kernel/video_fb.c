/*++

Copyright (c) 1994  Microsoft Corporation
ARM64 Linear Framebuffer Video Miniport/Device Driver for Windows NT 3.5 (Build 782)

Module Name:

    video_fb.c

Abstract:

    Built-in NT 3.5 Video Driver exposing \Device\Video0 (and \DosDevices\DISPLAY1)
    for the UEFI GOP 1024x768 32bpp linear framebuffer (QEMU virtio-ramfb / UTM).

    Implements the authentic NT 3.5 NTDDVDEO.H IOCTL contract required by
    NT-782 PRIVATE/WINDOWS/GDI/DISPLAYS/FRAMEBUF (FRAMEBUF.DLL) and USER/SERVER:
      - IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES
      - IOCTL_VIDEO_QUERY_AVAIL_MODES
      - IOCTL_VIDEO_QUERY_CURRENT_MODE
      - IOCTL_VIDEO_SET_CURRENT_MODE
      - IOCTL_VIDEO_MAP_VIDEO_MEMORY
      - IOCTL_VIDEO_UNMAP_VIDEO_MEMORY
      - IOCTL_VIDEO_RESET_DEVICE
    Also populates:
      - \DosDevices\DISPLAY1 -> \Device\Video0
      - \Registry\Machine\Hardware\DeviceMap\Video[\Device\Video0] ->
            \Registry\Machine\System\CurrentControlSet\Services\Arm64Video\Device0
      - \Registry\Machine\System\CurrentControlSet\Services\Arm64Video\Device0:
            InstalledDisplayDrivers = REG_MULTI_SZ "framebuf\0"
            VgaCompatible           = REG_DWORD 0

--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ntos.h"
#include "zwapi.h"
#include "ntddvdeo.h"

extern VOID HalArm64ReleaseDisplayOwnership(VOID);
extern NTSTATUS MmArm64MapPhysicalIntoProcess(
    IN PEPROCESS Process,
    IN ULONGLONG PhysBase,
    IN ULONG Length,
    IN OUT PVOID *VirtualAddress,
    IN BOOLEAN NonCacheable
    );
extern NTSTATUS MmArm64UnmapPhysicalFromProcess(
    IN PEPROCESS Process,
    IN PVOID VirtualAddress
    );

/* Captured UEFI GOP framebuffer geometry from LoaderBlock->u.Arm64 */
static ULONGLONG gFbPhysBase    = 0;
static PVOID     gFbVirtBase    = NULL;
static ULONG     gFbSize        = 0;
static ULONG     gFbWidth       = 1024;
static ULONG     gFbHeight      = 768;
static ULONG     gFbPitch       = 1024 * 4;
static ULONG     gFbPixelFormat = 1; /* 0 = RGBX, 1 = BGRX (virtio-ramfb default) */
static BOOLEAN   gFbPresent     = FALSE;
static PDEVICE_OBJECT gVideoDevice = NULL;

VOID Arm64SetVideoBootInfo(IN PLOADER_PARAMETER_BLOCK LoaderBlock) {
    if (!LoaderBlock) return;
    gFbPhysBase    = LoaderBlock->u.Arm64.FramebufferPhysBase;
    gFbVirtBase    = (PVOID)(ULONG_PTR)LoaderBlock->u.Arm64.FramebufferVirtBase;
    gFbSize        = LoaderBlock->u.Arm64.FramebufferSize;
    gFbWidth       = LoaderBlock->u.Arm64.FramebufferWidth;
    gFbHeight      = LoaderBlock->u.Arm64.FramebufferHeight;
    gFbPitch       = LoaderBlock->u.Arm64.FramebufferPitch;
    gFbPixelFormat = LoaderBlock->u.Arm64.FramebufferPixelFormat;
    if (gFbPhysBase != 0 && gFbWidth > 0 && gFbHeight > 0 && gFbPitch > 0) {
        ULONG min_sz = gFbPitch * gFbHeight;
        if (gFbSize < min_sz) gFbSize = min_sz;
        gFbPresent = TRUE;
    }
}

static VOID VideoFillModeInfo(OUT PVIDEO_MODE_INFORMATION ModeInfo) {
    RtlZeroMemory(ModeInfo, sizeof(VIDEO_MODE_INFORMATION));
    ModeInfo->Length                  = sizeof(VIDEO_MODE_INFORMATION);
    ModeInfo->ModeIndex               = 0;
    ModeInfo->VisScreenWidth          = gFbWidth;
    ModeInfo->VisScreenHeight         = gFbHeight;
    ModeInfo->ScreenStride            = gFbPitch; /* Positive => BMF_TOPDOWN */
    ModeInfo->NumberOfPlanes          = 1;
    ModeInfo->BitsPerPlane            = 32;
    ModeInfo->Frequency               = 60;
    ModeInfo->XMillimeter             = 320;
    ModeInfo->YMillimeter             = 240;
    ModeInfo->NumberRedBits           = 8;
    ModeInfo->NumberGreenBits         = 8;
    ModeInfo->NumberBlueBits          = 8;
    if (gFbPixelFormat == 0) {
        /* UEFI PixelRedGreenBlueReserved8BitPerColor (R in byte 0, G in byte 1, B in byte 2) */
        ModeInfo->RedMask   = 0x000000FFUL;
        ModeInfo->GreenMask = 0x0000FF00UL;
        ModeInfo->BlueMask  = 0x00FF0000UL;
    } else {
        /* UEFI PixelBlueGreenRedReserved8BitPerColor (B in byte 0, G in byte 1, R in byte 2) */
        ModeInfo->RedMask   = 0x00FF0000UL;
        ModeInfo->GreenMask = 0x0000FF00UL;
        ModeInfo->BlueMask  = 0x000000FFUL;
    }
    ModeInfo->AttributeFlags          = VIDEO_MODE_COLOR | VIDEO_MODE_GRAPHICS | VIDEO_MODE_NO_OFF_SCREEN;
    ModeInfo->VideoMemoryBitmapWidth  = gFbWidth;
    ModeInfo->VideoMemoryBitmapHeight = gFbHeight;
}

static NTSTATUS VideoDispatchCreateClose(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = FILE_OPENED;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS VideoDispatchDeviceControl(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG code   = irpSp->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen  = irpSp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf    = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG info = 0;

    if (!gFbPresent) {
        Irp->IoStatus.Status = STATUS_DEVICE_NOT_CONNECTED;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_DEVICE_NOT_CONNECTED;
    }

    switch (code) {
        case IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES: {
            if (!buf || outLen < sizeof(VIDEO_NUM_MODES)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            PVIDEO_NUM_MODES num = (PVIDEO_NUM_MODES)buf;
            num->NumModes = 1;
            num->ModeInformationLength = sizeof(VIDEO_MODE_INFORMATION);
            info = sizeof(VIDEO_NUM_MODES);
            break;
        }

        case IOCTL_VIDEO_QUERY_AVAIL_MODES:
        case IOCTL_VIDEO_QUERY_CURRENT_MODE: {
            if (!buf || outLen < sizeof(VIDEO_MODE_INFORMATION)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            VideoFillModeInfo((PVIDEO_MODE_INFORMATION)buf);
            info = sizeof(VIDEO_MODE_INFORMATION);
            break;
        }

        case IOCTL_VIDEO_SET_CURRENT_MODE: {
            if (!buf || inLen < sizeof(VIDEO_MODE)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            ULONG reqMode = ((PVIDEO_MODE)buf)->RequestedMode;
            ULONG modeIdx = reqMode & ~VIDEO_MODE_NO_ZERO_MEMORY;
            if (modeIdx != 0) {
                status = STATUS_INVALID_PARAMETER;
                break;
            }
            /* Hand display ownership from HAL boot text console to GDI/FRAMEBUF */
            HalArm64ReleaseDisplayOwnership();
            if (!(reqMode & VIDEO_MODE_NO_ZERO_MEMORY) && gFbVirtBase != NULL) {
                ULONG fbBytes = gFbPitch * gFbHeight;
                RtlZeroMemory(gFbVirtBase, fbBytes);
            }
            info = 0;
            break;
        }

        case IOCTL_VIDEO_MAP_VIDEO_MEMORY: {
            if (!buf || inLen < sizeof(VIDEO_MEMORY) || outLen < sizeof(VIDEO_MEMORY_INFORMATION)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            PVOID reqVa = ((PVIDEO_MEMORY)buf)->RequestedVirtualAddress;
            ULONG fbBytes = gFbPitch * gFbHeight;
            ULONG mapBytes = (gFbSize >= fbBytes) ? gFbSize : fbBytes;
            mapBytes = (mapBytes + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);

            /* Hand display ownership from HAL text console to GDI/FRAMEBUF */
            HalArm64ReleaseDisplayOwnership();

            PVOID mappedVa = reqVa;
            status = MmArm64MapPhysicalIntoProcess(
                PsGetCurrentProcess(),
                gFbPhysBase,
                mapBytes,
                &mappedVa,
                TRUE /* Normal Non-Cacheable */
            );
            if (NT_SUCCESS(status)) {
                PVIDEO_MEMORY_INFORMATION vmi = (PVIDEO_MEMORY_INFORMATION)buf;
                vmi->VideoRamBase      = mappedVa;
                vmi->VideoRamLength    = mapBytes;
                vmi->FrameBufferBase   = mappedVa;
                vmi->FrameBufferLength = fbBytes;
                info = sizeof(VIDEO_MEMORY_INFORMATION);
            }
            break;
        }

        case IOCTL_VIDEO_UNMAP_VIDEO_MEMORY: {
            if (!buf || inLen < sizeof(VIDEO_MEMORY)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            PVOID unmapVa = ((PVIDEO_MEMORY)buf)->RequestedVirtualAddress;
            if (unmapVa != NULL) {
                MmArm64UnmapPhysicalFromProcess(PsGetCurrentProcess(), unmapVa);
            }
            info = 0;
            break;
        }

        case IOCTL_VIDEO_RESET_DEVICE:
            status = STATUS_SUCCESS;
            info = 0;
            break;

        case IOCTL_VIDEO_QUERY_POINTER_CAPABILITIES:
        case IOCTL_VIDEO_QUERY_COLOR_CAPABILITIES:
        default:
            /* FRAMEBUF cleanly falls back to GRE software pointer & default gamma */
            status = STATUS_NOT_IMPLEMENTED;
            info = 0;
            break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS VideoEnsureKey(IN PWSTR KeyPath, IN ULONG CreateOptions, OUT PHANDLE KeyHandle) {
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    RtlInitUnicodeString(&us, KeyPath);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    return ZwCreateKey(KeyHandle, KEY_ALL_ACCESS, &oa, 0, NULL, CreateOptions, NULL);
}

static VOID VideoInitRegistryDeviceMap(VOID) {
    HANDLE hKey = NULL;
    UNICODE_STRING valName;

    /* 1. Create \Registry\Machine\Hardware\DeviceMap\Video (volatile) */
    if (NT_SUCCESS(VideoEnsureKey(L"\\Registry\\Machine\\Hardware", REG_OPTION_VOLATILE, &hKey))) {
        ZwClose(hKey);
    }
    if (NT_SUCCESS(VideoEnsureKey(L"\\Registry\\Machine\\Hardware\\DeviceMap", REG_OPTION_VOLATILE, &hKey))) {
        ZwClose(hKey);
    }
    if (NT_SUCCESS(VideoEnsureKey(L"\\Registry\\Machine\\Hardware\\DeviceMap\\Video", REG_OPTION_VOLATILE, &hKey))) {
        static const WCHAR svcPath[] =
            L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Arm64Video\\Device0";
        RtlInitUnicodeString(&valName, L"\\Device\\Video0");
        ZwSetValueKey(hKey, &valName, 0, REG_SZ, (PVOID)svcPath, sizeof(svcPath));
        ZwClose(hKey);
    }

    /* 2. Create \Registry\Machine\System\CurrentControlSet\Services\Arm64Video\Device0 */
    if (NT_SUCCESS(VideoEnsureKey(L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Arm64Video", 0, &hKey))) {
        ZwClose(hKey);
    }
    if (NT_SUCCESS(VideoEnsureKey(L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Arm64Video\\Device0", 0, &hKey))) {
        /* REG_MULTI_SZ requires double NUL terminator */
        static const WCHAR dispDrv[] = L"framebuf\0";
        ULONG vgaCompat = 0;
        RtlInitUnicodeString(&valName, L"InstalledDisplayDrivers");
        ZwSetValueKey(hKey, &valName, 0, REG_MULTI_SZ, (PVOID)dispDrv, sizeof(dispDrv));

        RtlInitUnicodeString(&valName, L"VgaCompatible");
        ZwSetValueKey(hKey, &valName, 0, REG_DWORD, &vgaCompat, sizeof(vgaCompat));

        ULONG bpp = 32, xres = gFbWidth, yres = gFbHeight, vref = 60, inter = 0;
        RtlInitUnicodeString(&valName, L"DefaultSettings.BitsPerPel");
        ZwSetValueKey(hKey, &valName, 0, REG_DWORD, &bpp, sizeof(bpp));
        RtlInitUnicodeString(&valName, L"DefaultSettings.XResolution");
        ZwSetValueKey(hKey, &valName, 0, REG_DWORD, &xres, sizeof(xres));
        RtlInitUnicodeString(&valName, L"DefaultSettings.YResolution");
        ZwSetValueKey(hKey, &valName, 0, REG_DWORD, &yres, sizeof(yres));
        RtlInitUnicodeString(&valName, L"DefaultSettings.VRefresh");
        ZwSetValueKey(hKey, &valName, 0, REG_DWORD, &vref, sizeof(vref));
        RtlInitUnicodeString(&valName, L"DefaultSettings.Interlaced");
        ZwSetValueKey(hKey, &valName, 0, REG_DWORD, &inter, sizeof(inter));
        ZwClose(hKey);
    }
}

NTSTATUS Arm64VideoDriverInitialize(IN PDRIVER_OBJECT DriverObject, IN PUNICODE_STRING RegistryPath) {
    (VOID)RegistryPath;
    UNICODE_STRING devName, linkName;
    NTSTATUS st;

    DriverObject->MajorFunction[IRP_MJ_CREATE]         = VideoDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = VideoDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP]        = VideoDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = VideoDispatchDeviceControl;

    RtlInitUnicodeString(&devName, L"\\Device\\Video0");
    st = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_VIDEO, 0, FALSE, &gVideoDevice);
    if (!NT_SUCCESS(st)) {
        DbgPrint("ARM64VIDEO: IoCreateDevice(\\Device\\Video0) failed 0x%08X\n", st);
        return st;
    }

    gVideoDevice->Flags |= DO_BUFFERED_IO;
    gVideoDevice->Flags &= ~DO_DEVICE_INITIALIZING;

    /* Create \DosDevices\DISPLAY1 -> \Device\Video0 for USER/SERVER CreateFileW("\\\\.\\DISPLAY1") */
    RtlInitUnicodeString(&linkName, L"\\DosDevices\\DISPLAY1");
    IoCreateSymbolicLink(&linkName, &devName);

    VideoInitRegistryDeviceMap();

    if (gFbPresent) {
        DbgPrint("ARM64VIDEO: \\Device\\Video0 (\\DosDevices\\DISPLAY1) ready: %ux%u 32bpp PA=0x%llx pitch=%u fmt=%u\n",
                 gFbWidth, gFbHeight, (unsigned long long)gFbPhysBase, gFbPitch, gFbPixelFormat);
    } else {
        DbgPrint("ARM64VIDEO: \\Device\\Video0 created (no GOP framebuffer present)\n");
    }

    return STATUS_SUCCESS;
}
