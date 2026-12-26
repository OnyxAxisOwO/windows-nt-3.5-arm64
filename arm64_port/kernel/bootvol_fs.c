/*++
ARM64 Boot Volume & Console Built-in NT 3.5 Driver.

Creates two real NT Device Objects via IoCreateDevice:
  1. \Device\Harddisk0\Partition1
     - Linked via \ArcName\multi(0)disk(0)rdisk(0)partition(1)
     - Linked via \DosDevices\C: (for Win32 C:\NT\SYSTEM32\... paths!)
     Serves all FAT32 boot partition files dynamically staged under \NT\ by BOOTAA64.EFI
     (NTDLL.DLL, SMSS.EXE, CSRSS.EXE, CSRSRV.DLL, BASESRV.DLL, KERNEL32.DLL, GDI32.DLL,
      USER32.DLL, WINSRV.DLL, FRAMEBUF.DLL, KBDUS.DLL, *.FON, *.NLS, WINVER.EXE, PROGMAN.EXE, etc.)
     so INIT.C CreateSystemRootLink, PsInitSystem, RtlCreateUserProcess, LdrLoadDll,
     and Win32 CreateFile/ReadFile/FindFirstFile/GetFileAttributes work natively!
  2. \Device\Arm64Console
     Interactive serial console device (NtReadFile / NtWriteFile from EL0!).
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ntos.h"
#include "zwapi.h"
#include "virtio_blk.h"
#include "fat32_fs.h"

typedef struct _ARM64_BOOT_FILE {
    char Name[64];
    void *VirtData;
    ULONG Size;
    ULONG Reserved;
} ARM64_BOOT_FILE;

typedef VOID (*PHAL_ARM64_RX_CALLBACK)(VOID);
extern UCHAR HalArm64GetChar(VOID);
extern BOOLEAN HalArm64PollChar(OUT PUCHAR Ch);
extern VOID HalArm64RegisterRxCallback(IN PHAL_ARM64_RX_CALLBACK Callback);

static ARM64_BOOT_FILE *gBootFiles = NULL;
static ULONG gBootFileCount = 0;
static PDEVICE_OBJECT gBootVolDevice = NULL;
static PDEVICE_OBJECT gConsoleDevice = NULL;
static KEVENT gConsoleRxEvent;
static KDPC gConsoleRxDpc;
static BOOLEAN gConsoleRxInit = FALSE;

static VOID BootVolConsoleRxDpc(
    IN PKDPC Dpc,
    IN PVOID DeferredContext,
    IN PVOID SystemArgument1,
    IN PVOID SystemArgument2
    )
{
    (VOID)Dpc; (VOID)DeferredContext; (VOID)SystemArgument1; (VOID)SystemArgument2;
    KeSetEvent(&gConsoleRxEvent, IO_NO_INCREMENT, FALSE);
}

static VOID BootVolConsoleRxIrq(VOID) {
    if (gConsoleRxInit) {
        KeInsertQueueDpc(&gConsoleRxDpc, NULL, NULL);
    }
}

typedef struct _BOOTVOL_FCB {
    ULONG Magic;
    BOOLEAN IsDirectory;
    ULONG FileIndex;
    ULONG DirEnumIndex;
    char DirPrefix[64]; /* Uppercase normalized relative prefix under \NT\, e.g. "SYSTEM32" or "" */
} BOOTVOL_FCB;

#define BOOTVOL_FCB_MAGIC 0x42564643UL

static int bv_stricmp(const char *a, const char *b) {
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return ca - cb;
        a++; b++;
    }
    return *a - *b;
}

static int bv_strnicmp(const char *a, const char *b, ULONG n) {
    while (n--) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb || ca == 0) return ca - cb;
        a++; b++;
    }
    return 0;
}

static ULONG bv_strlen(const char *s) {
    ULONG n = 0;
    while (s[n]) n++;
    return n;
}

static const char *bv_basename(const char *path) {
    const char *last = path;
    for (const char *p = path; *p; p++) {
        if (*p == '\\' || *p == '/') last = p + 1;
    }
    return last;
}

/* Convert UNICODE_STRING (plus optional RelatedFileObject DirPrefix) into normalized
 * uppercase relative path under \NT\ (no leading or trailing backslash). */
static VOID normalize_nt_relpath(IN PFILE_OBJECT fo, OUT char *out, IN ULONG out_cap) {
    char raw[128];
    ULONG r = 0;

    if (fo->RelatedFileObject && fo->RelatedFileObject->FsContext) {
        BOOTVOL_FCB *rfcb = (BOOTVOL_FCB *)fo->RelatedFileObject->FsContext;
        if (rfcb->Magic == BOOTVOL_FCB_MAGIC && rfcb->IsDirectory && rfcb->DirPrefix[0]) {
            for (ULONG i = 0; rfcb->DirPrefix[i] && r + 2 < sizeof(raw); i++) {
                raw[r++] = rfcb->DirPrefix[i];
            }
            if (r + 2 < sizeof(raw)) raw[r++] = '\\';
        }
    }

    ULONG n = fo->FileName.Length / sizeof(WCHAR);
    for (ULONG i = 0; i < n && r + 1 < sizeof(raw); i++) {
        char c = (char)(fo->FileName.Buffer[i] & 0xFF);
        if (c == '/') c = '\\';
        if (c >= 'a' && c <= 'z') c -= 32;
        raw[r++] = c;
    }
    raw[r] = '\0';

    /* Strip leading backslashes */
    const char *p = raw;
    while (*p == '\\') p++;

    /* Strip optional "NT\" or exact "NT" prefix */
    if (bv_stricmp(p, "NT") == 0) {
        p += 2;
    } else if (bv_strnicmp(p, "NT\\", 3) == 0) {
        p += 3;
    }
    while (*p == '\\') p++;

    ULONG j = 0;
    while (*p && j + 1 < out_cap) {
        /* Collapse duplicate backslashes */
        if (*p == '\\' && j > 0 && out[j - 1] == '\\') {
            p++;
            continue;
        }
        out[j++] = *p++;
    }
    while (j > 0 && out[j - 1] == '\\') j--;
    out[j] = '\0';
}

static BOOLEAN is_known_directory(const char *rel) {
    if (rel[0] == '\0') return TRUE;
    if (bv_stricmp(rel, "SYSTEM32") == 0 ||
        bv_stricmp(rel, "SYSTEM32\\CONFIG") == 0 ||
        bv_stricmp(rel, "SYSTEM32\\DRIVERS") == 0 ||
        bv_stricmp(rel, "SYSTEM") == 0 ||
        bv_stricmp(rel, "FONTS") == 0) {
        return TRUE;
    }
    ULONG rlen = bv_strlen(rel);
    for (ULONG i = 0; i < gBootFileCount; i++) {
        if (bv_strnicmp(gBootFiles[i].Name, rel, rlen) == 0 &&
            gBootFiles[i].Name[rlen] == '\\') {
            return TRUE;
        }
    }
    return FALSE;
}

BOOLEAN BootVolGetFileByFileObject(IN PFILE_OBJECT FileObject, OUT PVOID *OutData, OUT PULONG OutSize) {
    if (!FileObject || !FileObject->FsContext) return FALSE;
    BOOTVOL_FCB *fcb = (BOOTVOL_FCB *)FileObject->FsContext;
    if (fcb->Magic != BOOTVOL_FCB_MAGIC || fcb->IsDirectory || fcb->FileIndex >= gBootFileCount) {
        return FALSE;
    }
    if (OutData) *OutData = gBootFiles[fcb->FileIndex].VirtData;
    if (OutSize) *OutSize = gBootFiles[fcb->FileIndex].Size;
    return TRUE;
}

BOOLEAN BootVolGetFileSizeForSection(IN PFILE_OBJECT FileObject, OUT PULONG OutSize) {
    if (!FileObject || !FileObject->FsContext) return FALSE;
    if (Arm64Fat32IsMounted() && Arm64Fat32GetFileSizeByFileObject(FileObject, OutSize)) {
        return TRUE;
    }
    return BootVolGetFileByFileObject(FileObject, NULL, OutSize);
}

NTSTATUS BootVolReadFileForSection(
    IN PFILE_OBJECT FileObject,
    IN ULONG Offset,
    OUT PVOID Buffer,
    IN ULONG Length,
    OUT PULONG BytesRead OPTIONAL
    )
{
    if (!FileObject || !FileObject->FsContext || !Buffer) return STATUS_INVALID_PARAMETER;
    if (Arm64Fat32IsMounted()) {
        NTSTATUS st = Arm64Fat32ReadFileByFileObject(FileObject, Offset, Buffer, Length, BytesRead);
        if (st != STATUS_INVALID_PARAMETER) return st;
    }
    PVOID data = NULL;
    ULONG sz = 0;
    if (!BootVolGetFileByFileObject(FileObject, &data, &sz) || !data) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    if (Offset >= sz) {
        if (BytesRead) *BytesRead = 0;
        return STATUS_END_OF_FILE;
    }
    ULONG avail = sz - Offset;
    ULONG n = (Length < avail) ? Length : avail;
    RtlMoveMemory(Buffer, (PUCHAR)data + Offset, n);
    if (BytesRead) *BytesRead = n;
    return STATUS_SUCCESS;
}

NTSTATUS BootVolWriteFileFromSection(
    IN PFILE_OBJECT FileObject,
    IN ULONG Offset,
    IN const VOID *Buffer,
    IN ULONG Length
    )
{
    if (!Arm64Fat32IsMounted()) return STATUS_SUCCESS;
    return Arm64Fat32WriteFileByFileObject(FileObject, Offset, Buffer, Length, NULL);
}

VOID BootVolFlushAll(VOID) {
    if (Arm64Fat32IsMounted()) {
        Arm64Fat32FlushVolume();
    }
}

static NTSTATUS BootVolDispatchCreate(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = irpSp->FileObject;
    NTSTATUS status = STATUS_SUCCESS;

    if (DeviceObject == gConsoleDevice) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = FILE_OPENED;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    if (DeviceObject == gBootVolDevice && Arm64Fat32IsMounted()) {
        return Arm64Fat32Create(DeviceObject, Irp);
    }

    char rel[64];
    normalize_nt_relpath(fo, rel, sizeof(rel));

    /* 1. Exact relative path match against staged boot files */
    ULONG found = 0xFFFFFFFF;
    if (rel[0] != '\0') {
        for (ULONG i = 0; i < gBootFileCount; i++) {
            if (bv_stricmp(gBootFiles[i].Name, rel) == 0) {
                found = i;
                break;
            }
        }
    }

    if (found != 0xFFFFFFFF) {
        BOOTVOL_FCB *fcb = ExAllocatePoolWithTag(NonPagedPool, sizeof(BOOTVOL_FCB), 'BVfc');
        if (!fcb) {
            status = STATUS_NO_MEMORY;
        } else {
            RtlZeroMemory(fcb, sizeof(*fcb));
            fcb->Magic = BOOTVOL_FCB_MAGIC;
            fcb->IsDirectory = FALSE;
            fcb->FileIndex = found;
            fo->FsContext = fcb;
        }
    } else if (is_known_directory(rel)) {
        BOOTVOL_FCB *fcb = ExAllocatePoolWithTag(NonPagedPool, sizeof(BOOTVOL_FCB), 'BVfc');
        if (!fcb) {
            status = STATUS_NO_MEMORY;
        } else {
            RtlZeroMemory(fcb, sizeof(*fcb));
            fcb->Magic = BOOTVOL_FCB_MAGIC;
            fcb->IsDirectory = TRUE;
            RtlMoveMemory(fcb->DirPrefix, rel, bv_strlen(rel) + 1);
            fo->FsContext = fcb;
        }
    } else {
        /* 2. Basename fallback match (supports legacy flat lookups like \SystemRoot\NTDLL.DLL) */
        const char *base = bv_basename(rel);
        if (base[0] != '\0') {
            for (ULONG i = 0; i < gBootFileCount; i++) {
                if (bv_stricmp(bv_basename(gBootFiles[i].Name), base) == 0) {
                    found = i;
                    break;
                }
            }
        }
        if (found == 0xFFFFFFFF) {
            status = STATUS_OBJECT_NAME_NOT_FOUND;
        } else {
            BOOTVOL_FCB *fcb = ExAllocatePoolWithTag(NonPagedPool, sizeof(BOOTVOL_FCB), 'BVfc');
            if (!fcb) {
                status = STATUS_NO_MEMORY;
            } else {
                RtlZeroMemory(fcb, sizeof(*fcb));
                fcb->Magic = BOOTVOL_FCB_MAGIC;
                fcb->IsDirectory = FALSE;
                fcb->FileIndex = found;
                fo->FsContext = fcb;
            }
        }
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = NT_SUCCESS(status) ? FILE_OPENED : 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS BootVolDispatchCleanup(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    if (DeviceObject == gBootVolDevice && Arm64Fat32IsMounted()) {
        return Arm64Fat32Cleanup(DeviceObject, Irp);
    }
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS BootVolDispatchClose(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    if (DeviceObject == gBootVolDevice && Arm64Fat32IsMounted()) {
        return Arm64Fat32Close(DeviceObject, Irp);
    }
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    if (DeviceObject == gBootVolDevice && irpSp->FileObject && irpSp->FileObject->FsContext) {
        BOOTVOL_FCB *fcb = (BOOTVOL_FCB *)irpSp->FileObject->FsContext;
        if (fcb->Magic == BOOTVOL_FCB_MAGIC) {
            irpSp->FileObject->FsContext = NULL;
            ExFreePool(fcb);
        }
    }
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS BootVolDispatchRead(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG len = irpSp->Parameters.Read.Length;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer ? Irp->AssociatedIrp.SystemBuffer : Irp->UserBuffer;
    if (!buf && Irp->MdlAddress) buf = MmMapLockedPages(Irp->MdlAddress, KernelMode);

    if (DeviceObject == gConsoleDevice) {
        if (!buf || len == 0) {
            Irp->IoStatus.Status = STATUS_SUCCESS;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_SUCCESS;
        }
        UCHAR ch = 0;
        while (!HalArm64PollChar(&ch)) {
            LARGE_INTEGER timeout;
            timeout.QuadPart = -1000000LL; /* 100ms safety wakeup */
            KeWaitForSingleObject(&gConsoleRxEvent, Executive, KernelMode, FALSE, &timeout);
        }
        ((UCHAR *)buf)[0] = ch;
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 1;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    if (DeviceObject == gBootVolDevice && Arm64Fat32IsMounted()) {
        return Arm64Fat32Read(DeviceObject, Irp);
    }

    PFILE_OBJECT fo = irpSp->FileObject;
    BOOTVOL_FCB *fcb = fo ? (BOOTVOL_FCB *)fo->FsContext : NULL;
    if (!fcb || fcb->Magic != BOOTVOL_FCB_MAGIC || fcb->IsDirectory || fcb->FileIndex >= gBootFileCount || !buf) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    ARM64_BOOT_FILE *bf = &gBootFiles[fcb->FileIndex];
    LARGE_INTEGER reqOff = irpSp->Parameters.Read.ByteOffset;
    ULONG off;
    if (reqOff.HighPart == -1 && reqOff.LowPart == FILE_USE_FILE_POINTER_POSITION) {
        off = fo->CurrentByteOffset.LowPart;
    } else {
        off = reqOff.LowPart;
    }
    if (off >= bf->Size) {
        Irp->IoStatus.Status = STATUS_END_OF_FILE;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_END_OF_FILE;
    }
    ULONG avail = bf->Size - off;
    ULONG n = len < avail ? len : avail;
    RtlMoveMemory(buf, (PUCHAR)bf->VirtData + off, n);
    fo->CurrentByteOffset.QuadPart = (LONGLONG)(off + n);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = n;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS BootVolDispatchWrite(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG len = irpSp->Parameters.Write.Length;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer ? Irp->AssociatedIrp.SystemBuffer : Irp->UserBuffer;
    if (!buf && Irp->MdlAddress) buf = MmMapLockedPages(Irp->MdlAddress, KernelMode);

    if (DeviceObject == gConsoleDevice && buf && len > 0) {
        CHAR tmp[256];
        ULONG pos = 0;
        while (pos < len) {
            ULONG chunk = (len - pos < 255) ? (len - pos) : 255;
            RtlMoveMemory(tmp, (PUCHAR)buf + pos, chunk);
            tmp[chunk] = '\0';
            HalDisplayString((PUCHAR)tmp);
            pos += chunk;
        }
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = len;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    if (DeviceObject == gBootVolDevice && Arm64Fat32IsMounted()) {
        return Arm64Fat32Write(DeviceObject, Irp);
    }

    Irp->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_MEDIA_WRITE_PROTECTED;
}

static NTSTATUS BootVolDispatchQueryInfo(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    if (DeviceObject == gBootVolDevice && Arm64Fat32IsMounted()) {
        return Arm64Fat32QueryInfo(DeviceObject, Irp);
    }
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = irpSp->FileObject;
    BOOTVOL_FCB *fcb = fo ? (BOOTVOL_FCB *)fo->FsContext : NULL;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    ULONG len = irpSp->Parameters.QueryFile.Length;
    FILE_INFORMATION_CLASS cls = irpSp->Parameters.QueryFile.FileInformationClass;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG info = 0;
    (VOID)DeviceObject;

    BOOLEAN isFile = (fcb && fcb->Magic == BOOTVOL_FCB_MAGIC && !fcb->IsDirectory && fcb->FileIndex < gBootFileCount);
    ULONG fileSize = isFile ? gBootFiles[fcb->FileIndex].Size : 0;

    if (!buf) {
        status = STATUS_INVALID_PARAMETER;
    } else if (cls == FileStandardInformation && len >= sizeof(FILE_STANDARD_INFORMATION)) {
        PFILE_STANDARD_INFORMATION si = (PFILE_STANDARD_INFORMATION)buf;
        RtlZeroMemory(si, sizeof(*si));
        si->EndOfFile.QuadPart = fileSize;
        si->AllocationSize.QuadPart = (fileSize + 4095UL) & ~4095UL;
        si->Directory = !isFile;
        si->NumberOfLinks = 1;
        info = sizeof(*si);
    } else if (cls == FileBasicInformation && len >= sizeof(FILE_BASIC_INFORMATION)) {
        PFILE_BASIC_INFORMATION bi = (PFILE_BASIC_INFORMATION)buf;
        RtlZeroMemory(bi, sizeof(*bi));
        bi->FileAttributes = isFile ? FILE_ATTRIBUTE_NORMAL : FILE_ATTRIBUTE_DIRECTORY;
        info = sizeof(*bi);
    } else if (cls == FileInternalInformation && len >= sizeof(FILE_INTERNAL_INFORMATION)) {
        PFILE_INTERNAL_INFORMATION ii = (PFILE_INTERNAL_INFORMATION)buf;
        ii->IndexNumber.QuadPart = isFile ? (LONGLONG)(fcb->FileIndex + 1) : 0;
        info = sizeof(*ii);
    } else if (cls == FileEaInformation && len >= sizeof(FILE_EA_INFORMATION)) {
        PFILE_EA_INFORMATION ei = (PFILE_EA_INFORMATION)buf;
        ei->EaSize = 0;
        info = sizeof(*ei);
    } else if (cls == FilePositionInformation && len >= sizeof(FILE_POSITION_INFORMATION)) {
        PFILE_POSITION_INFORMATION pi = (PFILE_POSITION_INFORMATION)buf;
        pi->CurrentByteOffset = fo->CurrentByteOffset;
        info = sizeof(*pi);
    } else if (cls == FileNameInformation && len >= sizeof(FILE_NAME_INFORMATION)) {
        PFILE_NAME_INFORMATION ni = (PFILE_NAME_INFORMATION)buf;
        ULONG avail = (len - FIELD_OFFSET(FILE_NAME_INFORMATION, FileName)) / sizeof(WCHAR);
        ULONG nchars = fo->FileName.Length / sizeof(WCHAR);
        if (nchars > avail) {
            nchars = avail;
            status = STATUS_BUFFER_OVERFLOW;
        }
        ni->FileNameLength = fo->FileName.Length;
        if (nchars > 0 && fo->FileName.Buffer) {
            RtlMoveMemory(ni->FileName, fo->FileName.Buffer, nchars * sizeof(WCHAR));
        }
        info = FIELD_OFFSET(FILE_NAME_INFORMATION, FileName) + nchars * sizeof(WCHAR);
    } else if (cls == FileAllInformation && len >= sizeof(FILE_ALL_INFORMATION)) {
        PFILE_ALL_INFORMATION ai = (PFILE_ALL_INFORMATION)buf;
        RtlZeroMemory(ai, sizeof(*ai));
        ai->BasicInformation.FileAttributes = isFile ? FILE_ATTRIBUTE_NORMAL : FILE_ATTRIBUTE_DIRECTORY;
        ai->StandardInformation.EndOfFile.QuadPart = fileSize;
        ai->StandardInformation.AllocationSize.QuadPart = (fileSize + 4095UL) & ~4095UL;
        ai->StandardInformation.Directory = !isFile;
        ai->StandardInformation.NumberOfLinks = 1;
        ai->InternalInformation.IndexNumber.QuadPart = isFile ? (LONGLONG)(fcb->FileIndex + 1) : 0;
        ai->PositionInformation.CurrentByteOffset = fo->CurrentByteOffset;
        ai->NameInformation.FileNameLength = 0;
        info = sizeof(*ai);
    } else {
        status = STATUS_INVALID_INFO_CLASS;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS BootVolDispatchSetInfo(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    if (DeviceObject == gBootVolDevice && Arm64Fat32IsMounted()) {
        return Arm64Fat32SetInfo(DeviceObject, Irp);
    }
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = irpSp->FileObject;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    FILE_INFORMATION_CLASS cls = irpSp->Parameters.SetFile.FileInformationClass;
    NTSTATUS status = STATUS_SUCCESS;

    if (cls == FilePositionInformation && buf && irpSp->Parameters.SetFile.Length >= sizeof(FILE_POSITION_INFORMATION)) {
        fo->CurrentByteOffset = ((PFILE_POSITION_INFORMATION)buf)->CurrentByteOffset;
    } else {
        status = STATUS_MEDIA_WRITE_PROTECTED;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS BootVolDispatchQueryVolInfo(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    if (DeviceObject == gBootVolDevice && Arm64Fat32IsMounted()) {
        return Arm64Fat32QueryVolInfo(DeviceObject, Irp);
    }
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    ULONG len = irpSp->Parameters.QueryVolume.Length;
    FS_INFORMATION_CLASS cls = irpSp->Parameters.QueryVolume.FsInformationClass;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG info = 0;

    if (!buf) {
        status = STATUS_INVALID_PARAMETER;
    } else if (cls == FileFsVolumeInformation && len >= sizeof(FILE_FS_VOLUME_INFORMATION)) {
        PFILE_FS_VOLUME_INFORMATION vi = (PFILE_FS_VOLUME_INFORMATION)buf;
        RtlZeroMemory(vi, sizeof(*vi));
        vi->VolumeSerialNumber = 0x19940921UL;
        vi->VolumeLabelLength = 0;
        vi->SupportsObjects = FALSE;
        info = FIELD_OFFSET(FILE_FS_VOLUME_INFORMATION, VolumeLabel);
    } else if (cls == FileFsAttributeInformation && len >= sizeof(FILE_FS_ATTRIBUTE_INFORMATION) + 8) {
        PFILE_FS_ATTRIBUTE_INFORMATION ai = (PFILE_FS_ATTRIBUTE_INFORMATION)buf;
        RtlZeroMemory(ai, sizeof(*ai));
        ai->FileSystemAttributes = FILE_CASE_PRESERVED_NAMES;
        ai->MaximumComponentNameLength = 255;
        ai->FileSystemNameLength = 6;
        ai->FileSystemName[0] = L'F'; ai->FileSystemName[1] = L'A'; ai->FileSystemName[2] = L'T';
        info = FIELD_OFFSET(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName) + 6;
    } else if (cls == FileFsDeviceInformation && len >= sizeof(FILE_FS_DEVICE_INFORMATION)) {
        PFILE_FS_DEVICE_INFORMATION di = (PFILE_FS_DEVICE_INFORMATION)buf;
        di->DeviceType = FILE_DEVICE_DISK;
        di->Characteristics = FILE_READ_ONLY_DEVICE;
        info = sizeof(*di);
    } else if (cls == FileFsSizeInformation && len >= sizeof(FILE_FS_SIZE_INFORMATION)) {
        PFILE_FS_SIZE_INFORMATION si = (PFILE_FS_SIZE_INFORMATION)buf;
        si->TotalAllocationUnits.QuadPart = 16384;
        si->AvailableAllocationUnits.QuadPart = 0;
        si->SectorsPerAllocationUnit = 8;
        si->BytesPerSector = 512;
        info = sizeof(*si);
    } else {
        status = STATUS_INVALID_INFO_CLASS;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static BOOLEAN dir_entry_matches_prefix(const char *fileRel, const char *dirPrefix, const char **outLeaf) {
    ULONG plen = bv_strlen(dirPrefix);
    const char *rest = fileRel;
    if (plen > 0) {
        if (bv_strnicmp(fileRel, dirPrefix, plen) != 0 || fileRel[plen] != '\\') {
            return FALSE;
        }
        rest = fileRel + plen + 1;
    }
    /* Direct child file (no further backslash) */
    for (const char *p = rest; *p; p++) {
        if (*p == '\\') return FALSE;
    }
    *outLeaf = rest;
    return TRUE;
}

static NTSTATUS BootVolDispatchDirControl(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    if (DeviceObject == gBootVolDevice && Arm64Fat32IsMounted()) {
        return Arm64Fat32DirControl(DeviceObject, Irp);
    }
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = irpSp->FileObject;
    BOOTVOL_FCB *fcb = fo ? (BOOTVOL_FCB *)fo->FsContext : NULL;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer ? Irp->AssociatedIrp.SystemBuffer : Irp->UserBuffer;
    ULONG len = irpSp->Parameters.QueryDirectory.Length;
    FILE_INFORMATION_CLASS cls = irpSp->Parameters.QueryDirectory.FileInformationClass;
    (VOID)DeviceObject;

    if (!fcb || fcb->Magic != BOOTVOL_FCB_MAGIC || !buf || len < sizeof(FILE_DIRECTORY_INFORMATION) + 64) {
        Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_PARAMETER;
    }

    if (irpSp->Flags & SL_RESTART_SCAN) {
        fcb->DirEnumIndex = 0;
    }

    const char *leaf = NULL;
    ARM64_BOOT_FILE *bf = NULL;
    while (fcb->DirEnumIndex < gBootFileCount) {
        ARM64_BOOT_FILE *cand = &gBootFiles[fcb->DirEnumIndex++];
        if (dir_entry_matches_prefix(cand->Name, fcb->DirPrefix, &leaf)) {
            bf = cand;
            break;
        }
    }
    if (!bf || !leaf) {
        Irp->IoStatus.Status = STATUS_NO_MORE_FILES;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_NO_MORE_FILES;
    }

    ULONG nlen = bv_strlen(leaf);
    if (nlen > 60) nlen = 60;
    ULONG info = 0;

    if (cls == FileBothDirectoryInformation && len >= sizeof(FILE_BOTH_DIR_INFORMATION) + nlen * sizeof(WCHAR)) {
        PFILE_BOTH_DIR_INFORMATION di = (PFILE_BOTH_DIR_INFORMATION)buf;
        RtlZeroMemory(di, sizeof(*di));
        for (ULONG i = 0; i < nlen; i++) di->FileName[i] = (WCHAR)(UCHAR)leaf[i];
        di->FileNameLength = nlen * sizeof(WCHAR);
        di->EndOfFile.QuadPart = bf->Size;
        di->AllocationSize.QuadPart = (bf->Size + 4095UL) & ~4095UL;
        di->FileAttributes = FILE_ATTRIBUTE_NORMAL;
        info = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, FileName) + di->FileNameLength;
    } else if (cls == FileFullDirectoryInformation && len >= sizeof(FILE_FULL_DIR_INFORMATION) + nlen * sizeof(WCHAR)) {
        PFILE_FULL_DIR_INFORMATION di = (PFILE_FULL_DIR_INFORMATION)buf;
        RtlZeroMemory(di, sizeof(*di));
        for (ULONG i = 0; i < nlen; i++) di->FileName[i] = (WCHAR)(UCHAR)leaf[i];
        di->FileNameLength = nlen * sizeof(WCHAR);
        di->EndOfFile.QuadPart = bf->Size;
        di->AllocationSize.QuadPart = (bf->Size + 4095UL) & ~4095UL;
        di->FileAttributes = FILE_ATTRIBUTE_NORMAL;
        info = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, FileName) + di->FileNameLength;
    } else if (cls == FileNamesInformation && len >= sizeof(FILE_NAMES_INFORMATION) + nlen * sizeof(WCHAR)) {
        PFILE_NAMES_INFORMATION di = (PFILE_NAMES_INFORMATION)buf;
        RtlZeroMemory(di, sizeof(*di));
        for (ULONG i = 0; i < nlen; i++) di->FileName[i] = (WCHAR)(UCHAR)leaf[i];
        di->FileNameLength = nlen * sizeof(WCHAR);
        info = FIELD_OFFSET(FILE_NAMES_INFORMATION, FileName) + di->FileNameLength;
    } else {
        PFILE_DIRECTORY_INFORMATION di = (PFILE_DIRECTORY_INFORMATION)buf;
        RtlZeroMemory(di, sizeof(*di));
        for (ULONG i = 0; i < nlen; i++) di->FileName[i] = (WCHAR)(UCHAR)leaf[i];
        di->FileNameLength = nlen * sizeof(WCHAR);
        di->EndOfFile.QuadPart = bf->Size;
        di->AllocationSize.QuadPart = (bf->Size + 4095UL) & ~4095UL;
        di->FileAttributes = FILE_ATTRIBUTE_NORMAL;
        info = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileName) + di->FileNameLength;
    }

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS BootVolDispatchFlushShutdown(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    if (DeviceObject == gBootVolDevice && Arm64Fat32IsMounted()) {
        return Arm64Fat32FlushBuffers(DeviceObject, Irp);
    }
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS BootVolDriverEntry(IN PDRIVER_OBJECT DriverObject, IN PUNICODE_STRING RegistryPath);

NTSTATUS Arm64BootVolDriverInitialize(IN PDRIVER_OBJECT DriverObject, IN PUNICODE_STRING RegistryPath) {
    return BootVolDriverEntry(DriverObject, RegistryPath);
}

static NTSTATUS BootVolDriverEntry(IN PDRIVER_OBJECT DriverObject, IN PUNICODE_STRING RegistryPath) {
    (VOID)RegistryPath;
    UNICODE_STRING devName, arcName, dosCName, conName;
    NTSTATUS st;

    DriverObject->MajorFunction[IRP_MJ_CREATE]                   = BootVolDispatchCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]                    = BootVolDispatchClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP]                  = BootVolDispatchCleanup;
    DriverObject->MajorFunction[IRP_MJ_READ]                     = BootVolDispatchRead;
    DriverObject->MajorFunction[IRP_MJ_WRITE]                    = BootVolDispatchWrite;
    DriverObject->MajorFunction[IRP_MJ_QUERY_INFORMATION]        = BootVolDispatchQueryInfo;
    DriverObject->MajorFunction[IRP_MJ_SET_INFORMATION]          = BootVolDispatchSetInfo;
    DriverObject->MajorFunction[IRP_MJ_QUERY_VOLUME_INFORMATION] = BootVolDispatchQueryVolInfo;
    DriverObject->MajorFunction[IRP_MJ_DIRECTORY_CONTROL]        = BootVolDispatchDirControl;
    DriverObject->MajorFunction[IRP_MJ_FLUSH_BUFFERS]            = BootVolDispatchFlushShutdown;
    DriverObject->MajorFunction[IRP_MJ_SHUTDOWN]                 = BootVolDispatchFlushShutdown;

    /* Bring up real persistent R/W VirtIO-blk + FAT32 on C: (falls back to RAM boot table if absent) */
    if (Arm64VirtioBlkInitialize()) {
        Arm64Fat32Mount();
    }

    if (!gConsoleRxInit) {
        KeInitializeEvent(&gConsoleRxEvent, SynchronizationEvent, FALSE);
        KeInitializeDpc(&gConsoleRxDpc, BootVolConsoleRxDpc, NULL);
        gConsoleRxInit = TRUE;
        HalArm64RegisterRxCallback(BootVolConsoleRxIrq);
    }

    /* Create \Device\Harddisk0\Partition1 (create intermediate directory \Device\Harddisk0 first) */
    {
        HANDLE dirHandle = NULL;
        UNICODE_STRING hd0;
        OBJECT_ATTRIBUTES oa;
        RtlInitUnicodeString(&hd0, L"\\Device\\Harddisk0");
        InitializeObjectAttributes(&oa, &hd0, OBJ_PERMANENT | OBJ_CASE_INSENSITIVE, NULL, NULL);
        if (NT_SUCCESS(ZwCreateDirectoryObject(&dirHandle, DIRECTORY_ALL_ACCESS, &oa))) {
            ZwClose(dirHandle);
        }
    }

    RtlInitUnicodeString(&devName, L"\\Device\\Harddisk0\\Partition1");
    st = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_DISK_FILE_SYSTEM, 0, FALSE, &gBootVolDevice);
    if (NT_SUCCESS(st)) {
        gBootVolDevice->Flags |= DO_BUFFERED_IO;
        gBootVolDevice->Flags &= ~DO_DEVICE_INITIALIZING;

        RtlInitUnicodeString(&arcName, L"\\ArcName\\multi(0)disk(0)rdisk(0)partition(1)");
        IoCreateSymbolicLink(&arcName, &devName);

        /* Expose C: -> \Device\Harddisk0\Partition1 so Win32 C:\NT\SYSTEM32\... paths work natively! */
        RtlInitUnicodeString(&dosCName, L"\\DosDevices\\C:");
        IoCreateSymbolicLink(&dosCName, &devName);

        /* Receive IRP_MJ_SHUTDOWN during NtShutdownSystem to flush dirty disk sectors before PSCI poweroff */
        IoRegisterShutdownNotification(gBootVolDevice);
    }

    /* Create \Device\Arm64Console for interactive EL0 console I/O */
    RtlInitUnicodeString(&conName, L"\\Device\\Arm64Console");
    st = IoCreateDevice(DriverObject, 0, &conName, FILE_DEVICE_UNKNOWN, 0, FALSE, &gConsoleDevice);
    if (NT_SUCCESS(st)) {
        gConsoleDevice->Flags |= DO_BUFFERED_IO;
        gConsoleDevice->Flags &= ~DO_DEVICE_INITIALIZING;
    }

    return STATUS_SUCCESS;
}

VOID Arm64SetBootVolumeTable(IN PLOADER_PARAMETER_BLOCK LoaderBlock) {
    if (LoaderBlock) {
        gBootFiles = (ARM64_BOOT_FILE *)LoaderBlock->u.Arm64.BootVolumeTable;
        gBootFileCount = LoaderBlock->u.Arm64.BootVolumeCount;
    }
}

BOOLEAN Arm64InitBootVolumeDriver(IN PLOADER_PARAMETER_BLOCK LoaderBlock) {
    if (LoaderBlock) {
        gBootFiles = (ARM64_BOOT_FILE *)LoaderBlock->u.Arm64.BootVolumeTable;
        gBootFileCount = LoaderBlock->u.Arm64.BootVolumeCount;
    }

    {
        HANDLE h = NULL;
        UNICODE_STRING an;
        OBJECT_ATTRIBUTES oa;
        RtlInitUnicodeString(&an, L"\\ArcName");
        InitializeObjectAttributes(&oa, &an, OBJ_PERMANENT | OBJ_CASE_INSENSITIVE, NULL, NULL);
        if (NT_SUCCESS(ZwCreateDirectoryObject(&h, DIRECTORY_ALL_ACCESS, &oa))) {
            ZwClose(h);
        }
    }

    PDRIVER_OBJECT drv = ExAllocatePoolWithTag(NonPagedPool, sizeof(DRIVER_OBJECT), 'vrdB');
    if (!drv) return FALSE;
    RtlZeroMemory(drv, sizeof(DRIVER_OBJECT));
    drv->Type = IO_TYPE_DRIVER;
    drv->Size = sizeof(DRIVER_OBJECT);
    BootVolDriverEntry(drv, NULL);
    return TRUE;
}
