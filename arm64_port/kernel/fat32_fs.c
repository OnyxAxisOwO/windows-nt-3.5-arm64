/*++
 * Windows NT 3.5 (Build 782) ARM64 Persistent Read/Write FAT32 Filesystem Driver
 *
 * Mounted on \Device\Harddisk0\Partition1 (\DosDevices\C:, \SystemRoot -> \NT)
 * directly over arm64_port/kernel/virtio_blk.c.
 *
 * Features:
 *   - GPT partition 1 discovery ("EFI PART") + raw FAT32 superfloppy fallback
 *   - Full in-memory FAT32 table cache with write-through dirty tracking to BOTH FATs + FSInfo
 *   - 1024-slot O(1) write-through sector cache (512 KB) for fast reads + crash-safe writes
 *   - Full VFAT Long File Names (LFN, 0x0F) + 8.3 short alias creation & checksum validation
 *   - Full NT CreateDisposition (OPEN/CREATE/OPEN_IF/OVERWRITE/OVERWRITE_IF/SUPERSEDE)
 *   - Read, Write (incl. FILE_WRITE_TO_END_OF_FILE), Truncate/SetEndOfFile, Delete
 *     (FileDispositionInformation + FILE_DELETE_ON_CLOSE), Rename/Move (SL_OPEN_TARGET_DIRECTORY),
 *     Mkdir/Rmdir, RelatedFileObject relative opens, FileBasicInformation timestamp/attr set
 *   - Full NT wildcard directory enumeration (*, ?, DOS < > ", multi-entry packed buffers)
 *   - Real live volume geometry/free-space queries (FileFsVolume/Size/Attribute/DeviceInformation)
 *   - Flush & Shutdown persistence (VIRTIO_BLK_T_FLUSH)
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ntos.h"
#include "virtio_blk.h"
#include "fat32_fs.h"

#define FAT32_SECTOR_SIZE   512UL
#define FAT32_EOC           0x0FFFFFF8UL
#define FAT32_EOC_MARK      0x0FFFFFFFUL
#define FAT32_MASK          0x0FFFFFFFUL

#define FAT_ATTR_READ_ONLY  0x01U
#define FAT_ATTR_HIDDEN     0x02U
#define FAT_ATTR_SYSTEM     0x04U
#define FAT_ATTR_VOLUME_ID  0x08U
#define FAT_ATTR_DIRECTORY  0x10U
#define FAT_ATTR_ARCHIVE    0x20U
#define FAT_ATTR_LFN        0x0FU

#define FAT32_FCB_MAGIC     0x46415433UL /* 'FAT3' */
#define FAT32_MAX_PATH      260UL
#define FAT32_MAX_NAME      256UL

#define SECCACHE_SLOTS      1024UL
#define SECCACHE_MASK       (SECCACHE_SLOTS - 1UL)
#define FAT32_BURST_SECTORS 64UL /* 32 KB multi-sector burst matching VirtIO-blk bounce buffer */

#define FAT32_MAX_LOCKS     128UL
typedef struct _FAT32_BYTE_LOCK {
    BOOLEAN      InUse;
    BOOLEAN      Exclusive;
    ULONG        ParentDirCluster;
    ULONG        MainSlot;
    PFILE_OBJECT FileObject;
    ULONG        Key;
    ULONGLONG    Offset;
    ULONGLONG    Length;
} FAT32_BYTE_LOCK;

static FAT32_BYTE_LOCK gFatLocks[FAT32_MAX_LOCKS];
static UCHAR gFatZeroBurst[FAT32_BURST_SECTORS * FAT32_SECTOR_SIZE]; /* 32 KB zeroed .bss */

#pragma pack(push, 1)
typedef struct _FAT32_DIRENT {
    UCHAR  Name[11];
    UCHAR  Attr;
    UCHAR  NtRes;
    UCHAR  CrtTimeTenth;
    USHORT CrtTime;
    USHORT CrtDate;
    USHORT LstAccDate;
    USHORT FstClusHI;
    USHORT WrtTime;
    USHORT WrtDate;
    USHORT FstClusLO;
    ULONG  FileSize;
} FAT32_DIRENT;

typedef struct _FAT32_LFN_ENT {
    UCHAR  Ord;
    USHORT Name1[5];
    UCHAR  Attr;
    UCHAR  Type;
    UCHAR  Chksum;
    USHORT Name2[6];
    USHORT FstClusLO;
    USHORT Name3[2];
} FAT32_LFN_ENT;
#pragma pack(pop)

typedef struct _SECCACHE_ENTRY {
    ULONGLONG Lba;
    BOOLEAN   Valid;
    UCHAR     Data[FAT32_SECTOR_SIZE];
} SECCACHE_ENTRY;

typedef struct _FAT32_VOLUME {
    BOOLEAN   Mounted;
    ULONGLONG PartStartLba;
    ULONGLONG PartSectors;
    ULONG     BytesPerSector;
    ULONG     SectorsPerCluster;
    ULONG     ClusterSize;
    ULONG     ReservedSectors;
    ULONG     NumFats;
    ULONG     FatSectors;
    ULONG     RootCluster;
    ULONG     FsInfoSector;
    ULONG     BackupBootSector;
    ULONGLONG DataStartLba;
    ULONG     TotalClusters;
    ULONG     FreeClusters;
    ULONG     NextFreeHint;
    ULONG     VolumeSerial;
    WCHAR     VolumeLabel[12];
    ULONG     VolumeLabelLen; /* chars */

    PULONG          FatTable;      /* FatSectors * 128 ULONGs */
    PUCHAR          FatDirtyBits;  /* 1 bit per FAT sector */
    BOOLEAN         FsInfoDirty;
    SECCACHE_ENTRY *SecCache;
    KMUTEX          Lock;
} FAT32_VOLUME;

typedef struct _FAT32_FCB {
    ULONG   Magic;
    BOOLEAN IsDirectory;
    BOOLEAN IsRoot;
    BOOLEAN DeletePending;
    BOOLEAN Modified;
    BOOLEAN DirEnumStarted;
    BOOLEAN IsTargetDirOpen; /* Opened via SL_OPEN_TARGET_DIRECTORY for rename */

    ULONG   ParentDirCluster;
    ULONG   FirstSlot;       /* First LFN slot (or MainSlot if no LFN) */
    ULONG   MainSlot;        /* 8.3 dirent slot in ParentDirCluster */

    ULONG   FirstCluster;
    ULONG   FileSize;
    UCHAR   FatAttr;
    USHORT  CrtTime, CrtDate;
    USHORT  LstAccDate;
    USHORT  WrtTime, WrtDate;

    /* Sequential cluster walk cursor (O(1) sequential Read/Write!) */
    ULONG   CacheClusIdx;
    ULONG   CacheClusNum;

    /* Directory enumeration state */
    ULONG   DirNextSlot;
    WCHAR   SearchPattern[FAT32_MAX_NAME];
    BOOLEAN HasPattern;

    /* Full volume-relative path (starts with '\', e.g. "\NT\SYSTEM32\NTDLL.DLL") */
    WCHAR   FullPath[FAT32_MAX_PATH];
    /* Target leaf name when IsTargetDirOpen == TRUE */
    WCHAR   TargetLeaf[FAT32_MAX_NAME];
} FAT32_FCB, *PFAT32_FCB;

typedef struct _FAT32_ENUM_ITEM {
    ULONG   FirstSlot;
    ULONG   MainSlot;
    ULONG   FirstCluster;
    ULONG   FileSize;
    UCHAR   FatAttr;
    USHORT  CrtTime, CrtDate, LstAccDate, WrtTime, WrtDate;
    WCHAR   LongName[FAT32_MAX_NAME];
    ULONG   LongNameLen;
    WCHAR   ShortName[13];
    ULONG   ShortNameLen;
    UCHAR   RawName83[11];
} FAT32_ENUM_ITEM;

static FAT32_VOLUME gFat;

/* ============================================================================
 * Utility: String, Wildcard, Checksum, and Timestamp Helpers
 * ============================================================================ */

static WCHAR w_upper(WCHAR c) {
    if (c >= L'a' && c <= L'z') return (WCHAR)(c - 32);
    return c;
}

static ULONG w_len(const WCHAR *s) {
    ULONG n = 0;
    while (s[n]) n++;
    return n;
}

static int w_icmp(const WCHAR *a, const WCHAR *b) {
    while (*a && *b) {
        WCHAR ca = w_upper(*a), cb = w_upper(*b);
        if (ca != cb) return (int)ca - (int)cb;
        a++; b++;
    }
    return (int)w_upper(*a) - (int)w_upper(*b);
}

static VOID w_copy(WCHAR *dst, ULONG cap, const WCHAR *src) {
    if (cap == 0) return;
    ULONG i = 0;
    while (src[i] && i + 1 < cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

static UCHAR fat_lfn_checksum(const UCHAR name83[11]) {
    UCHAR sum = 0;
    for (int i = 0; i < 11; i++) {
        sum = (UCHAR)(((sum & 1U) ? 0x80U : 0U) + (sum >> 1) + name83[i]);
    }
    return sum;
}

static VOID fat_format_83_to_wstr(const UCHAR raw[11], WCHAR out[13], PULONG outLen) {
    ULONG p = 0;
    ULONG baseEnd = 8;
    while (baseEnd > 0 && raw[baseEnd - 1] == ' ') baseEnd--;
    for (ULONG i = 0; i < baseEnd; i++) {
        UCHAR c = raw[i];
        if (i == 0 && c == 0x05) c = 0xE5;
        out[p++] = (WCHAR)c;
    }
    ULONG extEnd = 3;
    while (extEnd > 0 && raw[8 + extEnd - 1] == ' ') extEnd--;
    if (extEnd > 0) {
        out[p++] = L'.';
        for (ULONG i = 0; i < extEnd; i++) {
            out[p++] = (WCHAR)raw[8 + i];
        }
    }
    out[p] = 0;
    if (outLen) *outLen = p;
}

/* Current DOS date/time from HAL RTC (fallback 1994-09-21 12:00:00) */
static VOID fat_now_dos(OUT PUSHORT OutDate, OUT PUSHORT OutTime) {
    TIME_FIELDS tf;
    RtlZeroMemory(&tf, sizeof(tf));
    if (HalQueryRealTimeClock(&tf) && tf.Year >= 1980 && tf.Year <= 2107 &&
        tf.Month >= 1 && tf.Month <= 12 && tf.Day >= 1 && tf.Day <= 31) {
        *OutDate = (USHORT)(((tf.Year - 1980) << 9) | (tf.Month << 5) | tf.Day);
        *OutTime = (USHORT)((tf.Hour << 11) | (tf.Minute << 5) | (tf.Second >> 1));
    } else {
        *OutDate = (USHORT)(((1994 - 1980) << 9) | (9 << 5) | 21);
        *OutTime = (USHORT)((12 << 11) | (0 << 5) | 0);
    }
}

static LARGE_INTEGER fat_dos_to_nttime(USHORT dosDate, USHORT dosTime) {
    TIME_FIELDS tf;
    LARGE_INTEGER li;
    li.QuadPart = 0;
    if (dosDate == 0) {
        tf.Year = 1994; tf.Month = 9; tf.Day = 21;
        tf.Hour = 12; tf.Minute = 0; tf.Second = 0; tf.Milliseconds = 0;
    } else {
        tf.Year = (CSHORT)(((dosDate >> 9) & 0x7F) + 1980);
        tf.Month = (CSHORT)((dosDate >> 5) & 0x0F);
        tf.Day = (CSHORT)(dosDate & 0x1F);
        tf.Hour = (CSHORT)((dosTime >> 11) & 0x1F);
        tf.Minute = (CSHORT)((dosTime >> 5) & 0x3F);
        tf.Second = (CSHORT)((dosTime & 0x1F) * 2);
        tf.Milliseconds = 0;
        if (tf.Month < 1 || tf.Month > 12) tf.Month = 1;
        if (tf.Day < 1 || tf.Day > 31) tf.Day = 1;
        if (tf.Hour > 23) tf.Hour = 0;
        if (tf.Minute > 59) tf.Minute = 0;
        if (tf.Second > 59) tf.Second = 0;
    }
    if (!RtlTimeFieldsToTime(&tf, &li)) {
        li.QuadPart = 0x01BA000000000000LL;
    }
    return li;
}

static VOID fat_nttime_to_dos(LARGE_INTEGER ntTime, OUT PUSHORT OutDate, OUT PUSHORT OutTime) {
    TIME_FIELDS tf;
    if (ntTime.QuadPart <= 0) return;
    RtlTimeToTimeFields(&ntTime, &tf);
    if (tf.Year < 1980) tf.Year = 1980;
    if (tf.Year > 2107) tf.Year = 2107;
    if (OutDate) *OutDate = (USHORT)(((tf.Year - 1980) << 9) | (tf.Month << 5) | tf.Day);
    if (OutTime) *OutTime = (USHORT)((tf.Hour << 11) | (tf.Minute << 5) | (tf.Second >> 1));
}

static ULONG fat_attr_to_nt(UCHAR fatAttr) {
    ULONG a = 0;
    if (fatAttr & FAT_ATTR_READ_ONLY) a |= FILE_ATTRIBUTE_READONLY;
    if (fatAttr & FAT_ATTR_HIDDEN)    a |= FILE_ATTRIBUTE_HIDDEN;
    if (fatAttr & FAT_ATTR_SYSTEM)    a |= FILE_ATTRIBUTE_SYSTEM;
    if (fatAttr & FAT_ATTR_DIRECTORY) a |= FILE_ATTRIBUTE_DIRECTORY;
    if (fatAttr & FAT_ATTR_ARCHIVE)   a |= FILE_ATTRIBUTE_ARCHIVE;
    if (a == 0) a = FILE_ATTRIBUTE_NORMAL;
    return a;
}

static UCHAR nt_attr_to_fat(ULONG ntAttr, BOOLEAN isDir) {
    UCHAR a = isDir ? FAT_ATTR_DIRECTORY : FAT_ATTR_ARCHIVE;
    if (ntAttr & FILE_ATTRIBUTE_READONLY) a |= FAT_ATTR_READ_ONLY;
    if (ntAttr & FILE_ATTRIBUTE_HIDDEN)   a |= FAT_ATTR_HIDDEN;
    if (ntAttr & FILE_ATTRIBUTE_SYSTEM)   a |= FAT_ATTR_SYSTEM;
    if (!isDir && (ntAttr & FILE_ATTRIBUTE_ARCHIVE)) a |= FAT_ATTR_ARCHIVE;
    return a;
}

/* NT wildcard matcher supporting '*', '?', DOS_STAR ('<'), DOS_QM ('>'), DOS_DOT ('"') */
static BOOLEAN fat_wildcard_match_rec(const WCHAR *pat, const WCHAR *str) {
    while (*pat) {
        WCHAR p = *pat;
        if (p == L'*') {
            while (*pat == L'*') pat++;
            if (*pat == 0) return TRUE;
            while (*str) {
                if (fat_wildcard_match_rec(pat, str)) return TRUE;
                str++;
            }
            return fat_wildcard_match_rec(pat, str);
        } else if (p == L'<') {
            /* DOS_STAR: matches 0 or more chars EXCEPT '.' unless followed by non-dot match */
            pat++;
            if (*pat == 0) return TRUE;
            const WCHAR *lastDot = NULL;
            for (const WCHAR *q = str; *q; q++) if (*q == L'.') lastDot = q;
            const WCHAR *limit = lastDot ? lastDot : (str + w_len(str));
            for (const WCHAR *s = str; s <= limit; s++) {
                if (fat_wildcard_match_rec(pat, s)) return TRUE;
            }
            /* Also try matching entire remainder if pattern consumes '.' */
            for (const WCHAR *s = limit; *s; s++) {
                if (fat_wildcard_match_rec(pat, s)) return TRUE;
            }
            return fat_wildcard_match_rec(pat, str + w_len(str));
        } else if (p == L'?') {
            if (*str == 0) return FALSE;
            pat++; str++;
        } else if (p == L'>') {
            /* DOS_QM: matches single char except '.', or 0 chars at '.' or end */
            pat++;
            if (*str == 0 || *str == L'.') continue;
            str++;
        } else if (p == L'"') {
            /* DOS_DOT: matches '.' or end of string */
            pat++;
            if (*str == L'.') str++;
            else if (*str != 0) return FALSE;
        } else {
            if (*str == 0 || w_upper(p) != w_upper(*str)) return FALSE;
            pat++; str++;
        }
    }
    return (*str == 0) ? TRUE : FALSE;
}

static BOOLEAN fat_name_matches_pattern(const WCHAR *pat, const WCHAR *longName, const WCHAR *shortName) {
    if (!pat || pat[0] == 0) return TRUE;
    if (pat[0] == L'*' && pat[1] == 0) return TRUE;
    if (pat[0] == L'<' && pat[1] == 0) return TRUE;
    if (pat[0] == L'*' && pat[1] == L'.' && pat[2] == L'*' && pat[3] == 0) return TRUE;
    if (fat_wildcard_match_rec(pat, longName)) return TRUE;
    if (shortName && shortName[0] && fat_wildcard_match_rec(pat, shortName)) return TRUE;
    return FALSE;
}

/* ============================================================================
 * Sector Cache (1024-slot O(1) write-through) & FAT Table Management
 * ============================================================================ */

static NTSTATUS fat_read_sector(ULONGLONG lba, OUT UCHAR buf[FAT32_SECTOR_SIZE]) {
    ULONG slot = (ULONG)(lba & SECCACHE_MASK);
    if (gFat.SecCache && gFat.SecCache[slot].Valid && gFat.SecCache[slot].Lba == lba) {
        RtlMoveMemory(buf, gFat.SecCache[slot].Data, FAT32_SECTOR_SIZE);
        return STATUS_SUCCESS;
    }
    NTSTATUS st = Arm64VirtioBlkReadSectors(lba, 1, buf);
    if (NT_SUCCESS(st) && gFat.SecCache) {
        gFat.SecCache[slot].Lba = lba;
        gFat.SecCache[slot].Valid = TRUE;
        RtlMoveMemory(gFat.SecCache[slot].Data, buf, FAT32_SECTOR_SIZE);
    }
    return st;
}

static VOID fat_invalidate_sec_cache_range(ULONGLONG lba, ULONG count) {
    if (!gFat.SecCache) return;
    for (ULONG i = 0; i < count; i++) {
        ULONGLONG cur = lba + i;
        ULONG slot = (ULONG)(cur & SECCACHE_MASK);
        if (gFat.SecCache[slot].Valid && gFat.SecCache[slot].Lba == cur) {
            gFat.SecCache[slot].Valid = FALSE;
        }
    }
}

static NTSTATUS fat_write_sector(ULONGLONG lba, IN const UCHAR buf[FAT32_SECTOR_SIZE]) {
    NTSTATUS st = Arm64VirtioBlkWriteSectors(lba, 1, buf);
    if (NT_SUCCESS(st) && gFat.SecCache) {
        ULONG slot = (ULONG)(lba & SECCACHE_MASK);
        gFat.SecCache[slot].Lba = lba;
        gFat.SecCache[slot].Valid = TRUE;
        RtlMoveMemory(gFat.SecCache[slot].Data, buf, FAT32_SECTOR_SIZE);
    }
    return st;
}

static ULONGLONG fat_cluster_to_lba(ULONG cluster) {
    return gFat.DataStartLba + (ULONGLONG)(cluster - 2UL) * (ULONGLONG)gFat.SectorsPerCluster;
}

static ULONG fat_get_entry(ULONG cluster) {
    if (cluster < 2 || cluster >= gFat.TotalClusters + 2) return FAT32_EOC_MARK;
    return gFat.FatTable[cluster] & FAT32_MASK;
}

static VOID fat_mark_sector_dirty(ULONG fatSecIdx) {
    if (fatSecIdx < gFat.FatSectors && gFat.FatDirtyBits) {
        gFat.FatDirtyBits[fatSecIdx >> 3] |= (UCHAR)(1U << (fatSecIdx & 7U));
    }
}

static NTSTATUS fat_flush_dirty_fat_sectors(VOID) {
    if (!gFat.Mounted || !gFat.FatTable || !gFat.FatDirtyBits) return STATUS_SUCCESS;
    for (ULONG s = 0; s < gFat.FatSectors; s++) {
        if (gFat.FatDirtyBits[s >> 3] & (UCHAR)(1U << (s & 7U))) {
            const UCHAR *secPtr = (const UCHAR *)gFat.FatTable + s * FAT32_SECTOR_SIZE;
            for (ULONG f = 0; f < gFat.NumFats; f++) {
                ULONGLONG lba = gFat.PartStartLba + gFat.ReservedSectors +
                                (ULONGLONG)f * gFat.FatSectors + s;
                NTSTATUS st = fat_write_sector(lba, secPtr);
                if (!NT_SUCCESS(st)) return st;
            }
            gFat.FatDirtyBits[s >> 3] &= (UCHAR)~(1U << (s & 7U));
        }
    }
    if (gFat.FsInfoDirty && gFat.FsInfoSector > 0 && gFat.FsInfoSector < gFat.ReservedSectors) {
        UCHAR fsi[FAT32_SECTOR_SIZE];
        ULONGLONG fsiLba = gFat.PartStartLba + gFat.FsInfoSector;
        if (NT_SUCCESS(fat_read_sector(fsiLba, fsi))) {
            *(ULONG *)(fsi + 488) = gFat.FreeClusters;
            *(ULONG *)(fsi + 492) = gFat.NextFreeHint;
            fat_write_sector(fsiLba, fsi);
            if (gFat.BackupBootSector > 0 && gFat.BackupBootSector + 1 < gFat.ReservedSectors) {
                fat_write_sector(gFat.PartStartLba + gFat.BackupBootSector + 1, fsi);
            }
            gFat.FsInfoDirty = FALSE;
        }
    }
    return STATUS_SUCCESS;
}

static VOID fat_set_entry(ULONG cluster, ULONG val) {
    if (cluster < 2 || cluster >= gFat.TotalClusters + 2) return;
    ULONG oldVal = gFat.FatTable[cluster] & FAT32_MASK;
    ULONG newVal = val & FAT32_MASK;
    gFat.FatTable[cluster] = (gFat.FatTable[cluster] & ~FAT32_MASK) | newVal;
    if (oldVal == 0 && newVal != 0) {
        if (gFat.FreeClusters > 0) gFat.FreeClusters--;
        gFat.FsInfoDirty = TRUE;
    } else if (oldVal != 0 && newVal == 0) {
        gFat.FreeClusters++;
        if (cluster < gFat.NextFreeHint) gFat.NextFreeHint = cluster;
        gFat.FsInfoDirty = TRUE;
    }
    fat_mark_sector_dirty(cluster / 128UL);
}

static ULONG fat_alloc_cluster(BOOLEAN zeroFill) {
    ULONG maxClus = gFat.TotalClusters + 2;
    ULONG start = gFat.NextFreeHint;
    if (start < 2 || start >= maxClus) start = 2;

    ULONG found = 0;
    for (ULONG pass = 0; pass < 2 && found == 0; pass++) {
        ULONG lo = (pass == 0) ? start : 2;
        ULONG hi = (pass == 0) ? maxClus : start;
        for (ULONG c = lo; c < hi; c++) {
            if ((gFat.FatTable[c] & FAT32_MASK) == 0) {
                found = c;
                break;
            }
        }
    }
    if (found == 0) return 0;

    fat_set_entry(found, FAT32_EOC_MARK);
    gFat.NextFreeHint = (found + 1 < maxClus) ? (found + 1) : 2;

    if (zeroFill) {
        ULONGLONG lba = fat_cluster_to_lba(found);
        ULONG rem = gFat.SectorsPerCluster;
        ULONGLONG cur = lba;
        while (rem > 0) {
            ULONG chunk = (rem > FAT32_BURST_SECTORS) ? FAT32_BURST_SECTORS : rem;
            Arm64VirtioBlkWriteSectors(cur, chunk, gFatZeroBurst);
            fat_invalidate_sec_cache_range(cur, chunk);
            cur += chunk;
            rem -= chunk;
        }
    }
    return found;
}

static VOID fat_free_chain(ULONG firstCluster) {
    ULONG c = firstCluster;
    ULONG guard = 0;
    while (c >= 2 && c < gFat.TotalClusters + 2 && guard++ < gFat.TotalClusters) {
        ULONG nxt = fat_get_entry(c);
        fat_set_entry(c, 0);
        if (nxt >= FAT32_EOC || nxt < 2) break;
        c = nxt;
    }
}

/* Walk to cluster index 'idx' in chain starting at firstCluster (optionally extending if grow==TRUE). */
static ULONG fat_chain_get_cluster(ULONG firstCluster, ULONG idx, BOOLEAN grow, OUT PULONG OutFirstClus) {
    if (firstCluster < 2) {
        if (!grow) return 0;
        firstCluster = fat_alloc_cluster(TRUE);
        if (firstCluster == 0) return 0;
        if (OutFirstClus) *OutFirstClus = firstCluster;
    }
    ULONG c = firstCluster;
    for (ULONG i = 0; i < idx; i++) {
        ULONG nxt = fat_get_entry(c);
        if (nxt >= FAT32_EOC || nxt < 2) {
            if (!grow) return 0;
            nxt = fat_alloc_cluster(TRUE);
            if (nxt == 0) return 0;
            fat_set_entry(c, nxt);
        }
        c = nxt;
    }
    return c;
}

/* ============================================================================
 * Directory Entry Slot Access & VFAT LFN Parsing / Creation
 * ============================================================================ */

static NTSTATUS fat_dir_rw_slot(ULONG dirCluster, ULONG slotIdx, BOOLEAN isWrite, IN OUT UCHAR entry32[32], BOOLEAN growDir) {
    ULONG entriesPerClus = gFat.ClusterSize / 32UL;
    ULONG clusIdx = slotIdx / entriesPerClus;
    ULONG offInClus = (slotIdx % entriesPerClus) * 32UL;
    ULONG secInClus = offInClus / FAT32_SECTOR_SIZE;
    ULONG offInSec  = offInClus % FAT32_SECTOR_SIZE;

    ULONG clus = fat_chain_get_cluster(dirCluster, clusIdx, growDir, NULL);
    if (clus < 2) return isWrite ? STATUS_DISK_FULL : STATUS_NO_MORE_FILES;

    ULONGLONG lba = fat_cluster_to_lba(clus) + secInClus;
    UCHAR sec[FAT32_SECTOR_SIZE];
    NTSTATUS st = fat_read_sector(lba, sec);
    if (!NT_SUCCESS(st)) return st;

    if (isWrite) {
        RtlMoveMemory(sec + offInSec, entry32, 32);
        st = fat_write_sector(lba, sec);
    } else {
        RtlMoveMemory(entry32, sec + offInSec, 32);
    }
    return st;
}

/* Read the next valid directory entry starting at *InOutSlot (handles LFN assembly!). */
static NTSTATUS fat_dir_read_next(ULONG dirCluster, IN OUT PULONG InOutSlot, OUT FAT32_ENUM_ITEM *Item) {
    ULONG slot = *InOutSlot;
    WCHAR lfnBuf[260];
    BOOLEAN lfnActive = FALSE;
    UCHAR lfnChecksum = 0;
    ULONG lfnFirstSlot = 0;
    ULONG lfnMaxChar = 0;
    UCHAR raw[32];

    RtlZeroMemory(lfnBuf, sizeof(lfnBuf));

    for (ULONG guard = 0; guard < 65536UL; guard++) {
        NTSTATUS st = fat_dir_rw_slot(dirCluster, slot, FALSE, raw, FALSE);
        if (!NT_SUCCESS(st)) {
            *InOutSlot = slot;
            return STATUS_NO_MORE_FILES;
        }
        if (raw[0] == 0x00) {
            *InOutSlot = slot;
            return STATUS_NO_MORE_FILES;
        }
        if (raw[0] == 0xE5) {
            lfnActive = FALSE;
            slot++;
            continue;
        }
        FAT32_DIRENT *de = (FAT32_DIRENT *)raw;
        if (de->Attr == FAT_ATTR_LFN) {
            FAT32_LFN_ENT *le = (FAT32_LFN_ENT *)raw;
            ULONG seq = (ULONG)(le->Ord & 0x1FU);
            if (seq >= 1 && seq <= 20) {
                if (le->Ord & 0x40U) {
                    RtlZeroMemory(lfnBuf, sizeof(lfnBuf));
                    lfnActive = TRUE;
                    lfnChecksum = le->Chksum;
                    lfnFirstSlot = slot;
                    lfnMaxChar = seq * 13UL;
                }
                if (lfnActive && le->Chksum == lfnChecksum) {
                    ULONG base = (seq - 1UL) * 13UL;
                    WCHAR chunk[13];
                    for (int k = 0; k < 5; k++) chunk[k] = le->Name1[k];
                    for (int k = 0; k < 6; k++) chunk[5 + k] = le->Name2[k];
                    for (int k = 0; k < 2; k++) chunk[11 + k] = le->Name3[k];
                    for (int k = 0; k < 13 && base + (ULONG)k < 255; k++) {
                        WCHAR wc = chunk[k];
                        if (wc == 0x0000 || wc == 0xFFFF) {
                            lfnBuf[base + (ULONG)k] = 0;
                            break;
                        }
                        lfnBuf[base + (ULONG)k] = wc;
                    }
                } else {
                    lfnActive = FALSE;
                }
            }
            slot++;
            continue;
        }
        if (de->Attr & FAT_ATTR_VOLUME_ID) {
            lfnActive = FALSE;
            slot++;
            continue;
        }

        /* Valid 8.3 entry! */
        RtlZeroMemory(Item, sizeof(*Item));
        Item->MainSlot = slot;
        Item->FirstSlot = (lfnActive && fat_lfn_checksum(de->Name) == lfnChecksum) ? lfnFirstSlot : slot;
        Item->FirstCluster = (((ULONG)de->FstClusHI) << 16) | (ULONG)de->FstClusLO;
        Item->FileSize = de->FileSize;
        Item->FatAttr = de->Attr;
        Item->CrtTime = de->CrtTime;
        Item->CrtDate = de->CrtDate;
        Item->LstAccDate = de->LstAccDate;
        Item->WrtTime = de->WrtTime;
        Item->WrtDate = de->WrtDate;
        RtlMoveMemory(Item->RawName83, de->Name, 11);
        fat_format_83_to_wstr(de->Name, Item->ShortName, &Item->ShortNameLen);

        if (lfnActive && fat_lfn_checksum(de->Name) == lfnChecksum && lfnBuf[0] != 0) {
            if (lfnMaxChar < 256) lfnBuf[lfnMaxChar] = 0;
            w_copy(Item->LongName, FAT32_MAX_NAME, lfnBuf);
            Item->LongNameLen = w_len(Item->LongName);
        } else {
            w_copy(Item->LongName, FAT32_MAX_NAME, Item->ShortName);
            Item->LongNameLen = Item->ShortNameLen;
        }

        *InOutSlot = slot + 1;
        return STATUS_SUCCESS;
    }

    *InOutSlot = slot;
    return STATUS_NO_MORE_FILES;
}

static NTSTATUS fat_dir_find_entry(ULONG dirCluster, const WCHAR *name, OUT FAT32_ENUM_ITEM *OutItem) {
    ULONG slot = 0;
    FAT32_ENUM_ITEM it;
    while (NT_SUCCESS(fat_dir_read_next(dirCluster, &slot, &it))) {
        if (w_icmp(it.LongName, name) == 0 || w_icmp(it.ShortName, name) == 0) {
            if (OutItem) *OutItem = it;
            return STATUS_SUCCESS;
        }
    }
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

static BOOLEAN fat_is_valid_83_char(WCHAR c) {
    if (c >= L'A' && c <= L'Z') return TRUE;
    if (c >= L'0' && c <= L'9') return TRUE;
    switch (c) {
        case L'!': case L'#': case L'$': case L'%': case L'&': case L'\'':
        case L'(': case L')': case L'-': case L'@': case L'^': case L'_':
        case L'`': case L'{': case L'}': case L'~':
            return TRUE;
        default:
            return FALSE;
    }
}

/* Check if name is exact uppercase 8.3 (no LFN needed) and build 11-byte 8.3 name. */
static BOOLEAN fat_try_pure_83(const WCHAR *name, OUT UCHAR out83[11]) {
    ULONG len = w_len(name);
    if (len == 0 || len > 12) return FALSE;
    const WCHAR *dot = NULL;
    for (ULONG i = 0; i < len; i++) {
        if (name[i] == L'.') {
            if (dot != NULL) return FALSE; /* Multiple dots */
            dot = &name[i];
        } else if (!fat_is_valid_83_char(name[i])) {
            return FALSE; /* Lowercase, space, or non-8.3 char -> write LFN to preserve exact case/chars */
        }
    }
    ULONG baseLen = dot ? (ULONG)(dot - name) : len;
    ULONG extLen  = dot ? (ULONG)(len - baseLen - 1) : 0;
    if (baseLen == 0 || baseLen > 8 || extLen > 3) return FALSE;
    if (dot && extLen == 0) return FALSE;

    RtlFillMemory(out83, 11, ' ');
    for (ULONG i = 0; i < baseLen; i++) out83[i] = (UCHAR)name[i];
    for (ULONG i = 0; i < extLen; i++)  out83[8 + i] = (UCHAR)dot[1 + i];
    return TRUE;
}

static BOOLEAN fat_83_exists_in_dir(ULONG dirCluster, const UCHAR name83[11]) {
    ULONG slot = 0;
    FAT32_ENUM_ITEM it;
    while (NT_SUCCESS(fat_dir_read_next(dirCluster, &slot, &it))) {
        BOOLEAN same = TRUE;
        for (int i = 0; i < 11; i++) {
            if (it.RawName83[i] != name83[i]) { same = FALSE; break; }
        }
        if (same) return TRUE;
    }
    return FALSE;
}

/* Generate unique 8.3 short alias for an LFN (e.g. "Accessories.grp" -> "ACCESS~1GRP"). */
static VOID fat_generate_short_83(ULONG dirCluster, const WCHAR *name, OUT UCHAR out83[11]) {
    ULONG len = w_len(name);
    const WCHAR *lastDot = NULL;
    for (ULONG i = 0; i < len; i++) {
        if (name[i] == L'.') lastDot = &name[i];
    }

    UCHAR base[8], ext[3];
    ULONG bLen = 0, eLen = 0;
    ULONG baseSrcLen = (lastDot && lastDot != name) ? (ULONG)(lastDot - name) : len;
    for (ULONG i = 0; i < baseSrcLen && bLen < 8; i++) {
        WCHAR c = w_upper(name[i]);
        if (fat_is_valid_83_char(c)) base[bLen++] = (UCHAR)c;
    }
    if (bLen == 0) { base[0] = 'F'; base[1] = 'I'; base[2] = 'L'; base[3] = 'E'; bLen = 4; }
    if (lastDot && lastDot != name) {
        for (ULONG i = 1; lastDot[i] && eLen < 3; i++) {
            WCHAR c = w_upper(lastDot[i]);
            if (fat_is_valid_83_char(c)) ext[eLen++] = (UCHAR)c;
        }
    }

    /* Try lossless uppercase 8.3 first if base <= 8 and no invalid chars were stripped */
    RtlFillMemory(out83, 11, ' ');
    for (ULONG i = 0; i < bLen; i++) out83[i] = base[i];
    for (ULONG i = 0; i < eLen; i++) out83[8 + i] = ext[i];
    if (baseSrcLen <= 8 && (!lastDot || w_len(lastDot + 1) <= 3) && !fat_83_exists_in_dir(dirCluster, out83)) {
        return;
    }

    /* Otherwise generate ~1 .. ~9999 */
    for (ULONG n = 1; n < 10000UL; n++) {
        char numBuf[8];
        ULONG nlen = 0;
        ULONG tmp = n;
        char rev[8];
        while (tmp > 0) { rev[nlen++] = (char)('0' + (tmp % 10)); tmp /= 10; }
        numBuf[0] = '~';
        for (ULONG k = 0; k < nlen; k++) numBuf[1 + k] = rev[nlen - 1 - k];
        ULONG tailLen = 1 + nlen;
        ULONG prefixLen = (bLen + tailLen <= 8) ? bLen : (8 - tailLen);

        RtlFillMemory(out83, 11, ' ');
        for (ULONG i = 0; i < prefixLen; i++) out83[i] = base[i];
        for (ULONG i = 0; i < tailLen; i++) out83[prefixLen + i] = (UCHAR)numBuf[i];
        for (ULONG i = 0; i < eLen; i++) out83[8 + i] = ext[i];
        if (!fat_83_exists_in_dir(dirCluster, out83)) return;
    }
}

/* Allocate 'neededSlots' contiguous free slots in dirCluster (growing dir chain if needed). */
static NTSTATUS fat_dir_alloc_slots(ULONG dirCluster, ULONG neededSlots, OUT PULONG OutFirstSlot) {
    ULONG runStart = 0;
    ULONG runLen = 0;
    UCHAR raw[32];

    for (ULONG slot = 0; slot < 65536UL; slot++) {
        NTSTATUS st = fat_dir_rw_slot(dirCluster, slot, FALSE, raw, FALSE);
        if (!NT_SUCCESS(st)) {
            /* Reached end of current directory chain -> extend by allocating needed slots */
            if (runLen == 0) runStart = slot;
            for (ULONG k = runLen; k < neededSlots; k++) {
                UCHAR zero[32];
                RtlZeroMemory(zero, sizeof(zero));
                st = fat_dir_rw_slot(dirCluster, runStart + k, TRUE, zero, TRUE);
                if (!NT_SUCCESS(st)) return st;
            }
            *OutFirstSlot = runStart;
            return STATUS_SUCCESS;
        }
        if (raw[0] == 0x00 || raw[0] == 0xE5) {
            if (runLen == 0) runStart = slot;
            runLen++;
            if (runLen >= neededSlots) {
                /* If we consumed a 0x00 end-of-dir marker, ensure the slot AFTER our run is valid (already 0x00 in fresh cluster) */
                *OutFirstSlot = runStart;
                return STATUS_SUCCESS;
            }
            if (raw[0] == 0x00) {
                /* Everything from here onward in this cluster is free; ensure remaining needed slots exist */
                for (ULONG k = runLen; k < neededSlots; k++) {
                    UCHAR zero[32];
                    RtlZeroMemory(zero, sizeof(zero));
                    st = fat_dir_rw_slot(dirCluster, runStart + k, TRUE, zero, TRUE);
                    if (!NT_SUCCESS(st)) return st;
                }
                *OutFirstSlot = runStart;
                return STATUS_SUCCESS;
            }
        } else {
            runLen = 0;
        }
    }
    return STATUS_DISK_FULL;
}

/* Create a new directory entry (with optional VFAT LFN entries) in dirCluster. */
static NTSTATUS fat_dir_create_entry(
    ULONG dirCluster,
    const WCHAR *name,
    UCHAR fatAttr,
    ULONG firstCluster,
    ULONG fileSize,
    USHORT crtDate,
    USHORT crtTime,
    USHORT wrtDate,
    USHORT wrtTime,
    OUT PULONG OutFirstSlot,
    OUT PULONG OutMainSlot
    )
{
    UCHAR name83[11];
    BOOLEAN needLfn = !fat_try_pure_83(name, name83);
    if (needLfn) {
        fat_generate_short_83(dirCluster, name, name83);
    }

    ULONG nameLen = w_len(name);
    ULONG lfnCount = needLfn ? ((nameLen + 12UL) / 13UL) : 0UL;
    ULONG totalSlots = lfnCount + 1UL;
    ULONG firstSlot = 0;

    NTSTATUS st = fat_dir_alloc_slots(dirCluster, totalSlots, &firstSlot);
    if (!NT_SUCCESS(st)) return st;

    if (needLfn) {
        UCHAR chksum = fat_lfn_checksum(name83);
        for (ULONG idx = 0; idx < lfnCount; idx++) {
            ULONG seq = lfnCount - idx; /* Written in reverse order: lfnCount..1 */
            ULONG base = (seq - 1UL) * 13UL;
            FAT32_LFN_ENT le;
            RtlZeroMemory(&le, sizeof(le));
            le.Ord = (UCHAR)(seq | ((idx == 0) ? 0x40U : 0U));
            le.Attr = FAT_ATTR_LFN;
            le.Type = 0;
            le.Chksum = chksum;
            le.FstClusLO = 0;

            WCHAR chunk[13];
            for (ULONG k = 0; k < 13; k++) {
                ULONG ci = base + k;
                if (ci < nameLen) chunk[k] = name[ci];
                else if (ci == nameLen) chunk[k] = 0x0000;
                else chunk[k] = 0xFFFF;
            }
            for (int k = 0; k < 5; k++) le.Name1[k] = chunk[k];
            for (int k = 0; k < 6; k++) le.Name2[k] = chunk[5 + k];
            for (int k = 0; k < 2; k++) le.Name3[k] = chunk[11 + k];

            st = fat_dir_rw_slot(dirCluster, firstSlot + idx, TRUE, (UCHAR *)&le, TRUE);
            if (!NT_SUCCESS(st)) return st;
        }
    }

    FAT32_DIRENT de;
    RtlZeroMemory(&de, sizeof(de));
    RtlMoveMemory(de.Name, name83, 11);
    de.Attr       = fatAttr;
    de.CrtDate    = crtDate;
    de.CrtTime    = crtTime;
    de.LstAccDate = wrtDate;
    de.WrtDate    = wrtDate;
    de.WrtTime    = wrtTime;
    de.FstClusHI  = (USHORT)((firstCluster >> 16) & 0xFFFFU);
    de.FstClusLO  = (USHORT)(firstCluster & 0xFFFFU);
    de.FileSize   = fileSize;

    ULONG mainSlot = firstSlot + lfnCount;
    st = fat_dir_rw_slot(dirCluster, mainSlot, TRUE, (UCHAR *)&de, TRUE);
    if (!NT_SUCCESS(st)) return st;

    fat_flush_dirty_fat_sectors();
    if (OutFirstSlot) *OutFirstSlot = firstSlot;
    if (OutMainSlot)  *OutMainSlot  = mainSlot;
    return STATUS_SUCCESS;
}

static NTSTATUS fat_dir_mark_deleted(ULONG dirCluster, ULONG firstSlot, ULONG mainSlot) {
    UCHAR raw[32];
    for (ULONG s = firstSlot; s <= mainSlot; s++) {
        NTSTATUS st = fat_dir_rw_slot(dirCluster, s, FALSE, raw, FALSE);
        if (!NT_SUCCESS(st)) return st;
        raw[0] = 0xE5;
        st = fat_dir_rw_slot(dirCluster, s, TRUE, raw, FALSE);
        if (!NT_SUCCESS(st)) return st;
    }
    return STATUS_SUCCESS;
}

static BOOLEAN fat_dir_is_empty(ULONG dirCluster) {
    ULONG slot = 0;
    FAT32_ENUM_ITEM it;
    while (NT_SUCCESS(fat_dir_read_next(dirCluster, &slot, &it))) {
        if ((it.LongName[0] == L'.' && it.LongName[1] == 0) ||
            (it.LongName[0] == L'.' && it.LongName[1] == L'.' && it.LongName[2] == 0)) {
            continue;
        }
        return FALSE;
    }
    return TRUE;
}

static NTSTATUS fat_update_fcb_dirent(PFAT32_FCB fcb) {
    if (!fcb || fcb->IsRoot || fcb->IsTargetDirOpen) return STATUS_SUCCESS;
    FAT32_DIRENT de;
    NTSTATUS st = fat_dir_rw_slot(fcb->ParentDirCluster, fcb->MainSlot, FALSE, (UCHAR *)&de, FALSE);
    if (!NT_SUCCESS(st)) return st;
    de.Attr       = fcb->FatAttr;
    de.CrtTime    = fcb->CrtTime;
    de.CrtDate    = fcb->CrtDate;
    de.LstAccDate = fcb->LstAccDate;
    de.WrtTime    = fcb->WrtTime;
    de.WrtDate    = fcb->WrtDate;
    de.FstClusHI  = (USHORT)((fcb->FirstCluster >> 16) & 0xFFFFU);
    de.FstClusLO  = (USHORT)(fcb->FirstCluster & 0xFFFFU);
    de.FileSize   = fcb->IsDirectory ? 0 : fcb->FileSize;
    return fat_dir_rw_slot(fcb->ParentDirCluster, fcb->MainSlot, TRUE, (UCHAR *)&de, FALSE);
}

/* Refresh live metadata from cached dirent sector so multiple handles stay coherent. */
static VOID fat_refresh_fcb_from_disk(PFAT32_FCB fcb) {
    if (!fcb || fcb->IsRoot || fcb->IsTargetDirOpen) return;
    FAT32_DIRENT de;
    if (NT_SUCCESS(fat_dir_rw_slot(fcb->ParentDirCluster, fcb->MainSlot, FALSE, (UCHAR *)&de, FALSE))) {
        if (de.Name[0] != 0x00 && de.Name[0] != 0xE5) {
            ULONG diskClus = (((ULONG)de.FstClusHI) << 16) | (ULONG)de.FstClusLO;
            if (diskClus != fcb->FirstCluster) {
                fcb->FirstCluster = diskClus;
                fcb->CacheClusIdx = 0;
                fcb->CacheClusNum = diskClus;
            }
            fcb->FileSize   = de.FileSize;
            fcb->FatAttr    = de.Attr;
            fcb->WrtTime    = de.WrtTime;
            fcb->WrtDate    = de.WrtDate;
            fcb->CrtTime    = de.CrtTime;
            fcb->CrtDate    = de.CrtDate;
            fcb->LstAccDate = de.LstAccDate;
        }
    }
}

/* ============================================================================
 * Path Normalization & Resolution
 * ============================================================================ */

static VOID fat_build_full_path(IN PFILE_OBJECT fo, OUT WCHAR outPath[FAT32_MAX_PATH]) {
    WCHAR raw[FAT32_MAX_PATH * 2];
    ULONG pos = 0;

    if (fo->RelatedFileObject && fo->RelatedFileObject->FsContext) {
        PFAT32_FCB rfcb = (PFAT32_FCB)fo->RelatedFileObject->FsContext;
        if (rfcb->Magic == FAT32_FCB_MAGIC && rfcb->FullPath[0]) {
            ULONG rlen = w_len(rfcb->FullPath);
            for (ULONG i = 0; i < rlen && pos + 2 < FAT32_MAX_PATH * 2; i++) {
                raw[pos++] = rfcb->FullPath[i];
            }
            if (pos > 0 && raw[pos - 1] != L'\\' && pos + 2 < FAT32_MAX_PATH * 2) {
                raw[pos++] = L'\\';
            }
        }
    }

    ULONG nchars = fo->FileName.Length / sizeof(WCHAR);
    for (ULONG i = 0; i < nchars && pos + 1 < FAT32_MAX_PATH * 2; i++) {
        WCHAR c = fo->FileName.Buffer[i];
        if (c == L'/') c = L'\\';
        raw[pos++] = c;
    }
    raw[pos] = 0;

    /* Canonicalize into leading '\', collapsing duplicate '\', skipping '.', and popping '..' */
    ULONG out = 0;
    outPath[out++] = L'\\';
    ULONG i = 0;
    while (i < pos) {
        while (i < pos && raw[i] == L'\\') i++;
        if (i >= pos) break;
        ULONG start = i;
        while (i < pos && raw[i] != L'\\') i++;
        ULONG clen = i - start;

        if (clen == 1 && raw[start] == L'.') {
            continue;
        }
        if (clen == 2 && raw[start] == L'.' && raw[start + 1] == L'.') {
            if (out > 1) {
                /* Pop trailing component */
                while (out > 1 && outPath[out - 1] != L'\\') out--;
                if (out > 1) out--; /* remove separating '\' */
            }
            continue;
        }
        if (out > 1 && out + 1 < FAT32_MAX_PATH) {
            outPath[out++] = L'\\';
        }
        for (ULONG k = 0; k < clen && out + 1 < FAT32_MAX_PATH; k++) {
            outPath[out++] = raw[start + k];
        }
    }
    outPath[out] = 0;
}

/* Resolve parent directory and final leaf component of a normalized path (starts with '\').
 * For root "\", OutIsRoot = TRUE, OutParentClus = RootCluster, OutLeaf = "". */
static NTSTATUS fat_resolve_parent(
    const WCHAR *fullPath,
    OUT PULONG OutParentClus,
    OUT WCHAR OutLeaf[FAT32_MAX_NAME],
    OUT PBOOLEAN OutIsRoot
    )
{
    OutLeaf[0] = 0;
    if (fullPath[0] == L'\\' && fullPath[1] == 0) {
        *OutParentClus = gFat.RootCluster;
        *OutIsRoot = TRUE;
        return STATUS_SUCCESS;
    }
    *OutIsRoot = FALSE;

    ULONG curClus = gFat.RootCluster;
    const WCHAR *p = fullPath;
    while (*p == L'\\') p++;

    while (*p) {
        WCHAR comp[FAT32_MAX_NAME];
        ULONG clen = 0;
        while (*p && *p != L'\\') {
            if (clen + 1 < FAT32_MAX_NAME) comp[clen++] = *p;
            p++;
        }
        comp[clen] = 0;
        while (*p == L'\\') p++;

        if (*p == 0) {
            /* Final component */
            if (comp[0] == L'.' && comp[1] == 0) {
                /* Path ends with \. -> refers to curClus itself; handle cleanly */
                if (curClus == gFat.RootCluster) {
                    *OutParentClus = gFat.RootCluster;
                    *OutIsRoot = TRUE;
                    return STATUS_SUCCESS;
                }
            }
            *OutParentClus = curClus;
            w_copy(OutLeaf, FAT32_MAX_NAME, comp);
            return STATUS_SUCCESS;
        }

        /* Intermediate directory component */
        if (comp[0] == L'.' && comp[1] == 0) continue;
        FAT32_ENUM_ITEM it;
        NTSTATUS st = fat_dir_find_entry(curClus, comp, &it);
        if (!NT_SUCCESS(st)) return STATUS_OBJECT_PATH_NOT_FOUND;
        if (!(it.FatAttr & FAT_ATTR_DIRECTORY)) return STATUS_OBJECT_PATH_NOT_FOUND;
        curClus = (it.FirstCluster >= 2) ? it.FirstCluster : gFat.RootCluster;
    }

    *OutParentClus = gFat.RootCluster;
    *OutIsRoot = TRUE;
    return STATUS_SUCCESS;
}

/* ============================================================================
 * File Data Read / Write / Resize Engine
 * ============================================================================ */

static ULONG fat_fcb_get_cluster(PFAT32_FCB fcb, ULONG clusIdx, BOOLEAN grow) {
    if (fcb->FirstCluster < 2) {
        if (!grow) return 0;
        ULONG c = fat_alloc_cluster(TRUE);
        if (c == 0) return 0;
        fcb->FirstCluster = c;
        fcb->CacheClusIdx = 0;
        fcb->CacheClusNum = c;
    }

    ULONG startIdx = 0;
    ULONG c = fcb->FirstCluster;
    if (fcb->CacheClusNum >= 2 && clusIdx >= fcb->CacheClusIdx) {
        startIdx = fcb->CacheClusIdx;
        c = fcb->CacheClusNum;
    }

    for (ULONG i = startIdx; i < clusIdx; i++) {
        ULONG nxt = fat_get_entry(c);
        if (nxt >= FAT32_EOC || nxt < 2) {
            if (!grow) return 0;
            nxt = fat_alloc_cluster(TRUE);
            if (nxt == 0) return 0;
            fat_set_entry(c, nxt);
        }
        c = nxt;
    }
    fcb->CacheClusIdx = clusIdx;
    fcb->CacheClusNum = c;
    return c;
}

static NTSTATUS fat_fcb_read_data(PFAT32_FCB fcb, ULONG offset, OUT PVOID buffer, ULONG length, OUT PULONG outRead) {
    if (outRead) *outRead = 0;
    if (length == 0) return STATUS_SUCCESS;
    fat_refresh_fcb_from_disk(fcb);
    if (offset >= fcb->FileSize) return STATUS_END_OF_FILE;
    ULONG avail = fcb->FileSize - offset;
    ULONG toRead = (length < avail) ? length : avail;
    if (toRead == 0) return STATUS_SUCCESS;

    PUCHAR dst = (PUCHAR)buffer;
    ULONG done = 0;
    UCHAR secBuf[FAT32_SECTOR_SIZE];

    while (done < toRead) {
        ULONG curOff   = offset + done;
        ULONG clusIdx  = curOff / gFat.ClusterSize;
        ULONG clusOff  = curOff % gFat.ClusterSize;
        ULONG secInCl  = clusOff / FAT32_SECTOR_SIZE;
        ULONG offInSec = clusOff % FAT32_SECTOR_SIZE;

        ULONG clus = fat_fcb_get_cluster(fcb, clusIdx, FALSE);
        if (clus < 2) break;

        ULONGLONG lba = fat_cluster_to_lba(clus) + secInCl;
        ULONG chunk = FAT32_SECTOR_SIZE - offInSec;
        if (chunk > toRead - done) chunk = toRead - done;

        /* Fast 32 KB multi-sector / multi-cluster burst path for aligned full-sector reads */
        if (offInSec == 0 && chunk == FAT32_SECTOR_SIZE && (toRead - done) >= FAT32_SECTOR_SIZE) {
            ULONG maxSecs = (toRead - done) / FAT32_SECTOR_SIZE;
            if (maxSecs > FAT32_BURST_SECTORS) maxSecs = FAT32_BURST_SECTORS;

            ULONG batchSecs = gFat.SectorsPerCluster - secInCl;
            if (batchSecs > maxSecs) batchSecs = maxSecs;

            ULONG lastClus = clus;
            ULONG lastClusIdx = clusIdx;
            while (batchSecs < maxSecs) {
                ULONG nxt = fat_get_entry(lastClus);
                if (nxt != lastClus + 1UL || nxt >= FAT32_EOC || nxt < 2) break;
                lastClus = nxt;
                lastClusIdx++;
                ULONG add = gFat.SectorsPerCluster;
                if (batchSecs + add > maxSecs) add = maxSecs - batchSecs;
                batchSecs += add;
            }

            fcb->CacheClusIdx = lastClusIdx;
            fcb->CacheClusNum = lastClus;

            NTSTATUS st;
            if (batchSecs >= 2) {
                /* SecCache is strictly write-through, so direct multi-sector VirtIO-blk read is 100% coherent */
                st = Arm64VirtioBlkReadSectors(lba, batchSecs, dst + done);
            } else {
                st = fat_read_sector(lba, dst + done);
            }
            if (!NT_SUCCESS(st)) {
                if (outRead) *outRead = done;
                return st;
            }
            done += batchSecs * FAT32_SECTOR_SIZE;
        } else {
            NTSTATUS st = fat_read_sector(lba, secBuf);
            if (!NT_SUCCESS(st)) {
                if (outRead) *outRead = done;
                return st;
            }
            RtlMoveMemory(dst + done, secBuf + offInSec, chunk);
            done += chunk;
        }
    }

    if (outRead) *outRead = done;
    return STATUS_SUCCESS;
}

static NTSTATUS fat_fcb_resize(PFAT32_FCB fcb, ULONG newSize) {
    fat_refresh_fcb_from_disk(fcb);
    ULONG oldSize = fcb->FileSize;
    if (newSize == oldSize) return STATUS_SUCCESS;

    if (newSize == 0) {
        if (fcb->FirstCluster >= 2) {
            fat_free_chain(fcb->FirstCluster);
            fcb->FirstCluster = 0;
            fcb->CacheClusIdx = 0;
            fcb->CacheClusNum = 0;
        }
        fcb->FileSize = 0;
    } else if (newSize < oldSize) {
        ULONG keepClus = (newSize + gFat.ClusterSize - 1UL) / gFat.ClusterSize;
        if (fcb->FirstCluster >= 2 && keepClus > 0) {
            ULONG lastKeep = fat_chain_get_cluster(fcb->FirstCluster, keepClus - 1UL, FALSE, NULL);
            if (lastKeep >= 2) {
                ULONG nextClus = fat_get_entry(lastKeep);
                fat_set_entry(lastKeep, FAT32_EOC_MARK);
                if (nextClus >= 2 && nextClus < FAT32_EOC) {
                    fat_free_chain(nextClus);
                }
            }
        }
        fcb->CacheClusIdx = 0;
        fcb->CacheClusNum = fcb->FirstCluster;
        fcb->FileSize = newSize;
    } else {
        /* Grow: ensure clusters up to newSize exist (fat_alloc_cluster zero-fills new clusters) */
        ULONG needClus = (newSize + gFat.ClusterSize - 1UL) / gFat.ClusterSize;
        if (needClus > 0) {
            ULONG last = fat_fcb_get_cluster(fcb, needClus - 1UL, TRUE);
            if (last < 2) return STATUS_DISK_FULL;
        }
        /* Zero tail of previous last cluster between oldSize and min(newSize, aligned end) */
        ULONG oldTailOff = oldSize % gFat.ClusterSize;
        if (oldSize > 0 && oldTailOff != 0) {
            ULONG clusIdx = oldSize / gFat.ClusterSize;
            ULONG clus = fat_fcb_get_cluster(fcb, clusIdx, FALSE);
            if (clus >= 2) {
                ULONG zeroEnd = gFat.ClusterSize;
                if (newSize < (clusIdx + 1UL) * gFat.ClusterSize) {
                    zeroEnd = newSize % gFat.ClusterSize;
                }
                ULONG cur = oldTailOff;
                UCHAR secBuf[FAT32_SECTOR_SIZE];
                while (cur < zeroEnd) {
                    ULONG secInCl = cur / FAT32_SECTOR_SIZE;
                    ULONG offInSec = cur % FAT32_SECTOR_SIZE;
                    ULONG chunk = FAT32_SECTOR_SIZE - offInSec;
                    if (chunk > zeroEnd - cur) chunk = zeroEnd - cur;
                    ULONGLONG lba = fat_cluster_to_lba(clus) + secInCl;
                    if (NT_SUCCESS(fat_read_sector(lba, secBuf))) {
                        RtlZeroMemory(secBuf + offInSec, chunk);
                        fat_write_sector(lba, secBuf);
                    }
                    cur += chunk;
                }
            }
        }
        fcb->FileSize = newSize;
    }

    fat_now_dos(&fcb->WrtDate, &fcb->WrtTime);
    fcb->LstAccDate = fcb->WrtDate;
    fcb->FatAttr |= FAT_ATTR_ARCHIVE;
    fcb->Modified = TRUE;
    NTSTATUS st = fat_update_fcb_dirent(fcb);
    fat_flush_dirty_fat_sectors();
    return st;
}

static NTSTATUS fat_fcb_write_data(PFAT32_FCB fcb, ULONG offset, IN const VOID *buffer, ULONG length, OUT PULONG outWritten) {
    if (outWritten) *outWritten = 0;
    fat_refresh_fcb_from_disk(fcb);
    if (fcb->FatAttr & FAT_ATTR_READ_ONLY) return STATUS_ACCESS_DENIED;
    if (length == 0) return STATUS_SUCCESS;

    /* If writing past EOF, zero-fill gap first */
    if (offset > fcb->FileSize) {
        NTSTATUS gst = fat_fcb_resize(fcb, offset);
        if (!NT_SUCCESS(gst)) return gst;
    }

    const UCHAR *src = (const UCHAR *)buffer;
    ULONG done = 0;
    UCHAR secBuf[FAT32_SECTOR_SIZE];

    while (done < length) {
        ULONG curOff   = offset + done;
        ULONG clusIdx  = curOff / gFat.ClusterSize;
        ULONG clusOff  = curOff % gFat.ClusterSize;
        ULONG secInCl  = clusOff / FAT32_SECTOR_SIZE;
        ULONG offInSec = clusOff % FAT32_SECTOR_SIZE;

        ULONG clus = fat_fcb_get_cluster(fcb, clusIdx, TRUE);
        if (clus < 2) {
            if (done > 0 && offset + done > fcb->FileSize) {
                fcb->FileSize = offset + done;
                fat_update_fcb_dirent(fcb);
                fat_flush_dirty_fat_sectors();
            }
            if (outWritten) *outWritten = done;
            return STATUS_DISK_FULL;
        }

        ULONGLONG lba = fat_cluster_to_lba(clus) + secInCl;
        ULONG chunk = FAT32_SECTOR_SIZE - offInSec;
        if (chunk > length - done) chunk = length - done;

        NTSTATUS st;
        if (offInSec == 0 && chunk == FAT32_SECTOR_SIZE && (length - done) >= FAT32_SECTOR_SIZE) {
            ULONG maxSecs = (length - done) / FAT32_SECTOR_SIZE;
            if (maxSecs > FAT32_BURST_SECTORS) maxSecs = FAT32_BURST_SECTORS;

            ULONG batchSecs = gFat.SectorsPerCluster - secInCl;
            if (batchSecs > maxSecs) batchSecs = maxSecs;

            ULONG lastClus = clus;
            ULONG lastClusIdx = clusIdx;
            while (batchSecs < maxSecs) {
                ULONG nxt = fat_get_entry(lastClus);
                if (nxt == lastClus + 1UL && nxt < FAT32_EOC && nxt >= 2) {
                    lastClus = nxt;
                    lastClusIdx++;
                    ULONG add = gFat.SectorsPerCluster;
                    if (batchSecs + add > maxSecs) add = maxSecs - batchSecs;
                    batchSecs += add;
                } else if ((nxt >= FAT32_EOC || nxt < 2) &&
                           (maxSecs - batchSecs) >= gFat.SectorsPerCluster &&
                           (lastClus + 1UL) < (gFat.TotalClusters + 2UL) &&
                           (gFat.FatTable[lastClus + 1UL] & FAT32_MASK) == 0) {
                    /* Fast contiguous file extension: full cluster will be overwritten immediately */
                    ULONG nextFree = lastClus + 1UL;
                    fat_set_entry(lastClus, nextFree);
                    fat_set_entry(nextFree, FAT32_EOC_MARK);
                    if (gFat.NextFreeHint == nextFree) {
                        gFat.NextFreeHint = (nextFree + 1UL < gFat.TotalClusters + 2UL) ? (nextFree + 1UL) : 2UL;
                    }
                    lastClus = nextFree;
                    lastClusIdx++;
                    batchSecs += gFat.SectorsPerCluster;
                } else {
                    break;
                }
            }

            fcb->CacheClusIdx = lastClusIdx;
            fcb->CacheClusNum = lastClus;

            if (batchSecs >= 2) {
                st = Arm64VirtioBlkWriteSectors(lba, batchSecs, src + done);
                if (NT_SUCCESS(st)) {
                    fat_invalidate_sec_cache_range(lba, batchSecs);
                }
            } else {
                st = fat_write_sector(lba, src + done);
            }
            if (!NT_SUCCESS(st)) {
                if (outWritten) *outWritten = done;
                return st;
            }
            done += batchSecs * FAT32_SECTOR_SIZE;
            continue;
        } else {
            st = fat_read_sector(lba, secBuf);
            if (NT_SUCCESS(st)) {
                RtlMoveMemory(secBuf + offInSec, src + done, chunk);
                st = fat_write_sector(lba, secBuf);
            }
        }
        if (!NT_SUCCESS(st)) {
            if (outWritten) *outWritten = done;
            return st;
        }
        done += chunk;
    }

    if (offset + done > fcb->FileSize) {
        fcb->FileSize = offset + done;
    }
    fat_now_dos(&fcb->WrtDate, &fcb->WrtTime);
    fcb->LstAccDate = fcb->WrtDate;
    fcb->FatAttr |= FAT_ATTR_ARCHIVE;
    fcb->Modified = TRUE;
    fat_update_fcb_dirent(fcb);
    fat_flush_dirty_fat_sectors();

    if (outWritten) *outWritten = done;
    return STATUS_SUCCESS;
}

/* ============================================================================
 * Mount & Flush
 * ============================================================================ */

BOOLEAN Arm64Fat32Mount(VOID) {
    if (gFat.Mounted) return TRUE;
    if (!Arm64VirtioBlkIsReady()) return FALSE;

    RtlZeroMemory(&gFat, sizeof(gFat));
    KeInitializeMutex(&gFat.Lock, 0);

    UCHAR sec[FAT32_SECTOR_SIZE];
    if (!NT_SUCCESS(Arm64VirtioBlkReadSectors(0, 1, sec))) return FALSE;

    ULONGLONG partStart = 0;
    ULONGLONG partSectors = Arm64VirtioBlkGetSectorCount();

    /* Check GPT Header at LBA 1 ("EFI PART") */
    UCHAR gpt[FAT32_SECTOR_SIZE];
    if (NT_SUCCESS(Arm64VirtioBlkReadSectors(1, 1, gpt)) &&
        gpt[0]=='E' && gpt[1]=='F' && gpt[2]=='I' && gpt[3]==' ' &&
        gpt[4]=='P' && gpt[5]=='A' && gpt[6]=='R' && gpt[7]=='T') {
        ULONGLONG entriesLba = *(ULONGLONG *)(gpt + 72);
        UCHAR ent[FAT32_SECTOR_SIZE];
        if (NT_SUCCESS(Arm64VirtioBlkReadSectors(entriesLba, 1, ent))) {
            ULONGLONG firstLba = *(ULONGLONG *)(ent + 32);
            ULONGLONG lastLba  = *(ULONGLONG *)(ent + 40);
            if (firstLba > 0 && lastLba > firstLba && lastLba < Arm64VirtioBlkGetSectorCount()) {
                partStart = firstLba;
                partSectors = lastLba - firstLba + 1ULL;
            }
        }
    } else if (sec[510] == 0x55 && sec[511] == 0xAA && sec[450] != 0x00 && sec[450] != 0xEE) {
        /* Legacy MBR Partition 1 */
        ULONG lba0 = *(ULONG *)(sec + 454);
        ULONG cnt0 = *(ULONG *)(sec + 458);
        if (lba0 > 0 && cnt0 > 0 && (ULONGLONG)lba0 + cnt0 <= Arm64VirtioBlkGetSectorCount()) {
            partStart = lba0;
            partSectors = cnt0;
        }
    }

    /* Read FAT32 BPB */
    UCHAR bpb[FAT32_SECTOR_SIZE];
    if (!NT_SUCCESS(Arm64VirtioBlkReadSectors(partStart, 1, bpb))) return FALSE;
    if (bpb[510] != 0x55 || bpb[511] != 0xAA) return FALSE;

    USHORT bps   = *(USHORT *)(bpb + 11);
    UCHAR  spc   = bpb[13];
    USHORT rsvd  = *(USHORT *)(bpb + 14);
    UCHAR  nfats = bpb[16];
    USHORT rootE = *(USHORT *)(bpb + 17);
    ULONG  tot32 = *(ULONG  *)(bpb + 32);
    ULONG  fatSz = *(ULONG  *)(bpb + 36);
    ULONG  rootC = *(ULONG  *)(bpb + 44);
    USHORT fsiS  = *(USHORT *)(bpb + 48);
    USHORT bkpS  = *(USHORT *)(bpb + 50);

    if (bps != FAT32_SECTOR_SIZE || spc == 0 || nfats == 0 || rootE != 0 || fatSz == 0 || rootC < 2) {
        DbgPrint("FAT32: invalid BPB at LBA %llu (bps=%u spc=%u fatSz=%u rootC=%u)\n",
                 (unsigned long long)partStart, bps, spc, fatSz, rootC);
        return FALSE;
    }

    gFat.PartStartLba      = partStart;
    gFat.PartSectors       = (tot32 > 0) ? (ULONGLONG)tot32 : partSectors;
    gFat.BytesPerSector    = bps;
    gFat.SectorsPerCluster = spc;
    gFat.ClusterSize       = (ULONG)bps * (ULONG)spc;
    gFat.ReservedSectors   = rsvd;
    gFat.NumFats           = nfats;
    gFat.FatSectors        = fatSz;
    gFat.RootCluster       = rootC;
    gFat.FsInfoSector      = fsiS;
    gFat.BackupBootSector  = bkpS;
    gFat.DataStartLba      = partStart + (ULONGLONG)rsvd + (ULONGLONG)nfats * (ULONGLONG)fatSz;
    gFat.TotalClusters     = (ULONG)((gFat.PartSectors - ((ULONGLONG)rsvd + (ULONGLONG)nfats * fatSz)) / spc);
    gFat.VolumeSerial      = *(ULONG *)(bpb + 67);

    /* Extract trimmed BPB volume label */
    ULONG lblEnd = 11;
    while (lblEnd > 0 && (bpb[71 + lblEnd - 1] == ' ' || bpb[71 + lblEnd - 1] == 0)) lblEnd--;
    if (lblEnd == 0) {
        w_copy(gFat.VolumeLabel, 12, L"NT35_ARM64");
        gFat.VolumeLabelLen = 10;
    } else {
        for (ULONG i = 0; i < lblEnd; i++) gFat.VolumeLabel[i] = (WCHAR)bpb[71 + i];
        gFat.VolumeLabel[lblEnd] = 0;
        gFat.VolumeLabelLen = lblEnd;
    }

    /* Allocate & load FAT #0 into RAM */
    ULONG fatBytes = gFat.FatSectors * FAT32_SECTOR_SIZE;
    gFat.FatTable = (PULONG)ExAllocatePoolWithTag(NonPagedPool, fatBytes, 'taFF');
    gFat.FatDirtyBits = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, (gFat.FatSectors + 7UL) / 8UL, 'dtFF');
    gFat.SecCache = (SECCACHE_ENTRY *)ExAllocatePoolWithTag(NonPagedPool, SECCACHE_SLOTS * sizeof(SECCACHE_ENTRY), 'csFF');
    if (!gFat.FatTable || !gFat.FatDirtyBits || !gFat.SecCache) {
        DbgPrint("FAT32: failed to allocate FAT/cache memory\n");
        return FALSE;
    }
    RtlZeroMemory(gFat.FatDirtyBits, (gFat.FatSectors + 7UL) / 8UL);
    RtlZeroMemory(gFat.SecCache, SECCACHE_SLOTS * sizeof(SECCACHE_ENTRY));

    ULONGLONG fat0Lba = gFat.PartStartLba + gFat.ReservedSectors;
    if (!NT_SUCCESS(Arm64VirtioBlkReadSectors(fat0Lba, gFat.FatSectors, gFat.FatTable))) {
        DbgPrint("FAT32: failed to read FAT table\n");
        return FALSE;
    }

    /* Compute exact live free cluster count and first-free hint */
    ULONG freeCnt = 0;
    ULONG firstFree = 2;
    BOOLEAN gotHint = FALSE;
    for (ULONG c = 2; c < gFat.TotalClusters + 2; c++) {
        if ((gFat.FatTable[c] & FAT32_MASK) == 0) {
            freeCnt++;
            if (!gotHint) { firstFree = c; gotHint = TRUE; }
        }
    }
    gFat.FreeClusters = freeCnt;
    gFat.NextFreeHint = firstFree;
    gFat.Mounted = TRUE;

    DbgPrint("FAT32: Mounted persistent R/W C: (LBA=%llu, %lu clusters x %lu B, %lu KB free, label=%ls)\n",
             (unsigned long long)gFat.PartStartLba, gFat.TotalClusters, gFat.ClusterSize,
             (ULONG)(((ULONGLONG)gFat.FreeClusters * gFat.ClusterSize) / 1024ULL),
             gFat.VolumeLabel);
    return TRUE;
}

BOOLEAN Arm64Fat32IsMounted(VOID) {
    return gFat.Mounted;
}

NTSTATUS Arm64Fat32FlushVolume(VOID) {
    if (!gFat.Mounted) return STATUS_SUCCESS;
    BOOLEAN locked = FALSE;
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
        KeWaitForSingleObject(&gFat.Lock, Executive, KernelMode, FALSE, NULL);
        locked = TRUE;
    }
    NTSTATUS st = fat_flush_dirty_fat_sectors();
    NTSTATUS fl = Arm64VirtioBlkFlush();
    if (locked) KeReleaseMutex(&gFat.Lock, FALSE);
    return NT_SUCCESS(st) ? fl : st;
}

/* ============================================================================
 * NT IRP Handlers
 * ============================================================================ */

NTSTATUS Arm64Fat32Create(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    /* Ensure IRP_MJ_LOCK_CONTROL is registered on the boot volume driver (for SQLite/Chromium locks) */
    if (DeviceObject && DeviceObject->DriverObject &&
        DeviceObject->DriverObject->MajorFunction[IRP_MJ_LOCK_CONTROL] != Arm64Fat32LockControl) {
        DeviceObject->DriverObject->MajorFunction[IRP_MJ_LOCK_CONTROL] = Arm64Fat32LockControl;
    }
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = irpSp->FileObject;
    ULONG options = irpSp->Parameters.Create.Options;
    ULONG disp    = (options >> 24) & 0xFFUL;
    ULONG createOpts = options & 0x00FFFFFFUL;
    BOOLEAN wantDir    = (BOOLEAN)((createOpts & FILE_DIRECTORY_FILE) != 0);
    BOOLEAN wantNonDir = (BOOLEAN)((createOpts & FILE_NON_DIRECTORY_FILE) != 0);
    BOOLEAN openTargetDir = (BOOLEAN)((irpSp->Flags & SL_OPEN_TARGET_DIRECTORY) != 0);

    KeWaitForSingleObject(&gFat.Lock, Executive, KernelMode, FALSE, NULL);

    WCHAR fullPath[FAT32_MAX_PATH];
    fat_build_full_path(fo, fullPath);

    ULONG parentClus = gFat.RootCluster;
    WCHAR leaf[FAT32_MAX_NAME];
    BOOLEAN isRoot = FALSE;
    NTSTATUS st = fat_resolve_parent(fullPath, &parentClus, leaf, &isRoot);
    if (!NT_SUCCESS(st)) {
        KeReleaseMutex(&gFat.Lock, FALSE);
        Irp->IoStatus.Status = st;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return st;
    }

    /* Special case: SL_OPEN_TARGET_DIRECTORY (used by IO Manager for FileRenameInformation) */
    if (openTargetDir) {
        if (isRoot || leaf[0] == 0) {
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = STATUS_OBJECT_NAME_INVALID;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_OBJECT_NAME_INVALID;
        }
        FAT32_ENUM_ITEM existing;
        BOOLEAN exists = NT_SUCCESS(fat_dir_find_entry(parentClus, leaf, &existing));

        PFAT32_FCB fcb = (PFAT32_FCB)ExAllocatePoolWithTag(NonPagedPool, sizeof(FAT32_FCB), 'cfFF');
        if (!fcb) {
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = STATUS_NO_MEMORY;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_NO_MEMORY;
        }
        RtlZeroMemory(fcb, sizeof(*fcb));
        fcb->Magic = FAT32_FCB_MAGIC;
        fcb->IsDirectory = TRUE;
        fcb->IsTargetDirOpen = TRUE;
        fcb->FirstCluster = parentClus;
        fcb->ParentDirCluster = parentClus;
        w_copy(fcb->TargetLeaf, FAT32_MAX_NAME, leaf);
        w_copy(fcb->FullPath, FAT32_MAX_PATH, fullPath);
        fo->FsContext = fcb;

        KeReleaseMutex(&gFat.Lock, FALSE);
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = exists ? FILE_EXISTS : FILE_DOES_NOT_EXIST;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    /* Opening root directory "\" or volume device itself (fo->FileName.Length == 0, e.g. CreateSystemRootLink) */
    if (isRoot) {
        BOOLEAN isVolumeOpen = (BOOLEAN)(fo->FileName.Length == 0 && fo->RelatedFileObject == NULL);
        if (wantNonDir && !isVolumeOpen) {
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = STATUS_FILE_IS_A_DIRECTORY;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_FILE_IS_A_DIRECTORY;
        }
        if (disp == FILE_CREATE) {
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = STATUS_OBJECT_NAME_COLLISION;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_OBJECT_NAME_COLLISION;
        }
        PFAT32_FCB fcb = (PFAT32_FCB)ExAllocatePoolWithTag(NonPagedPool, sizeof(FAT32_FCB), 'cfFF');
        if (!fcb) {
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = STATUS_NO_MEMORY;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_NO_MEMORY;
        }
        RtlZeroMemory(fcb, sizeof(*fcb));
        fcb->Magic = FAT32_FCB_MAGIC;
        fcb->IsDirectory = TRUE;
        fcb->IsRoot = TRUE;
        fcb->ParentDirCluster = gFat.RootCluster;
        fcb->FirstCluster = gFat.RootCluster;
        fcb->FatAttr = FAT_ATTR_DIRECTORY;
        w_copy(fcb->FullPath, FAT32_MAX_PATH, L"\\");
        fo->FsContext = fcb;

        KeReleaseMutex(&gFat.Lock, FALSE);
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = FILE_OPENED;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    FAT32_ENUM_ITEM item;
    BOOLEAN exists = NT_SUCCESS(fat_dir_find_entry(parentClus, leaf, &item));
    ULONG info = FILE_OPENED;

    if (exists) {
        BOOLEAN isDir = (BOOLEAN)((item.FatAttr & FAT_ATTR_DIRECTORY) != 0);
        if (disp == FILE_CREATE) {
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = STATUS_OBJECT_NAME_COLLISION;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_OBJECT_NAME_COLLISION;
        }
        if (wantDir && !isDir) {
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = STATUS_NOT_A_DIRECTORY;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_NOT_A_DIRECTORY;
        }
        if (wantNonDir && isDir) {
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = STATUS_FILE_IS_A_DIRECTORY;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_FILE_IS_A_DIRECTORY;
        }
        if (isDir && (disp == FILE_OVERWRITE || disp == FILE_OVERWRITE_IF || disp == FILE_SUPERSEDE)) {
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = STATUS_FILE_IS_A_DIRECTORY;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_FILE_IS_A_DIRECTORY;
        }

        PFAT32_FCB fcb = (PFAT32_FCB)ExAllocatePoolWithTag(NonPagedPool, sizeof(FAT32_FCB), 'cfFF');
        if (!fcb) {
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = STATUS_NO_MEMORY;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_NO_MEMORY;
        }
        RtlZeroMemory(fcb, sizeof(*fcb));
        fcb->Magic = FAT32_FCB_MAGIC;
        fcb->IsDirectory = isDir;
        fcb->DeletePending = (BOOLEAN)((createOpts & FILE_DELETE_ON_CLOSE) != 0);
        fcb->ParentDirCluster = parentClus;
        fcb->FirstSlot = item.FirstSlot;
        fcb->MainSlot = item.MainSlot;
        fcb->FirstCluster = item.FirstCluster;
        fcb->FileSize = item.FileSize;
        fcb->FatAttr = item.FatAttr;
        fcb->CrtTime = item.CrtTime;
        fcb->CrtDate = item.CrtDate;
        fcb->LstAccDate = item.LstAccDate;
        fcb->WrtTime = item.WrtTime;
        fcb->WrtDate = item.WrtDate;
        fcb->CacheClusIdx = 0;
        fcb->CacheClusNum = item.FirstCluster;
        w_copy(fcb->FullPath, FAT32_MAX_PATH, fullPath);

        if (disp == FILE_OVERWRITE || disp == FILE_OVERWRITE_IF || disp == FILE_SUPERSEDE) {
            if (fcb->FatAttr & FAT_ATTR_READ_ONLY) {
                ExFreePool(fcb);
                KeReleaseMutex(&gFat.Lock, FALSE);
                Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
                Irp->IoStatus.Information = 0;
                IoCompleteRequest(Irp, IO_NO_INCREMENT);
                return STATUS_ACCESS_DENIED;
            }
            st = fat_fcb_resize(fcb, 0);
            if (!NT_SUCCESS(st)) {
                ExFreePool(fcb);
                KeReleaseMutex(&gFat.Lock, FALSE);
                Irp->IoStatus.Status = st;
                Irp->IoStatus.Information = 0;
                IoCompleteRequest(Irp, IO_NO_INCREMENT);
                return st;
            }
            info = (disp == FILE_SUPERSEDE) ? FILE_SUPERSEDED : FILE_OVERWRITTEN;
        }
        fo->FsContext = fcb;
    } else {
        /* Target does not exist */
        if (disp == FILE_OPEN || disp == FILE_OVERWRITE) {
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = STATUS_OBJECT_NAME_NOT_FOUND;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        if (Arm64VirtioBlkIsReadOnly()) {
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_MEDIA_WRITE_PROTECTED;
        }

        USHORT nowDate = 0, nowTime = 0;
        fat_now_dos(&nowDate, &nowTime);
        UCHAR fatAttr = nt_attr_to_fat(irpSp->Parameters.Create.FileAttributes, wantDir);
        ULONG newClus = 0;

        if (wantDir) {
            newClus = fat_alloc_cluster(TRUE);
            if (newClus < 2) {
                KeReleaseMutex(&gFat.Lock, FALSE);
                Irp->IoStatus.Status = STATUS_DISK_FULL;
                Irp->IoStatus.Information = 0;
                IoCompleteRequest(Irp, IO_NO_INCREMENT);
                return STATUS_DISK_FULL;
            }
            /* Initialize "." and ".." entries in new directory */
            FAT32_DIRENT dot, dotdot;
            RtlZeroMemory(&dot, sizeof(dot));
            RtlFillMemory(dot.Name, 11, ' ');
            dot.Name[0] = '.';
            dot.Attr = FAT_ATTR_DIRECTORY;
            dot.CrtDate = dot.WrtDate = dot.LstAccDate = nowDate;
            dot.CrtTime = dot.WrtTime = nowTime;
            dot.FstClusHI = (USHORT)((newClus >> 16) & 0xFFFFU);
            dot.FstClusLO = (USHORT)(newClus & 0xFFFFU);

            ULONG parentLink = (parentClus == gFat.RootCluster) ? 0UL : parentClus;
            RtlZeroMemory(&dotdot, sizeof(dotdot));
            RtlFillMemory(dotdot.Name, 11, ' ');
            dotdot.Name[0] = '.'; dotdot.Name[1] = '.';
            dotdot.Attr = FAT_ATTR_DIRECTORY;
            dotdot.CrtDate = dotdot.WrtDate = dotdot.LstAccDate = nowDate;
            dotdot.CrtTime = dotdot.WrtTime = nowTime;
            dotdot.FstClusHI = (USHORT)((parentLink >> 16) & 0xFFFFU);
            dotdot.FstClusLO = (USHORT)(parentLink & 0xFFFFU);

            fat_dir_rw_slot(newClus, 0, TRUE, (UCHAR *)&dot, FALSE);
            fat_dir_rw_slot(newClus, 1, TRUE, (UCHAR *)&dotdot, FALSE);
        }

        ULONG firstSlot = 0, mainSlot = 0;
        st = fat_dir_create_entry(parentClus, leaf, fatAttr, newClus, 0,
                                  nowDate, nowTime, nowDate, nowTime, &firstSlot, &mainSlot);
        if (!NT_SUCCESS(st)) {
            if (newClus >= 2) { fat_free_chain(newClus); fat_flush_dirty_fat_sectors(); }
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = st;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return st;
        }

        PFAT32_FCB fcb = (PFAT32_FCB)ExAllocatePoolWithTag(NonPagedPool, sizeof(FAT32_FCB), 'cfFF');
        if (!fcb) {
            KeReleaseMutex(&gFat.Lock, FALSE);
            Irp->IoStatus.Status = STATUS_NO_MEMORY;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_NO_MEMORY;
        }
        RtlZeroMemory(fcb, sizeof(*fcb));
        fcb->Magic = FAT32_FCB_MAGIC;
        fcb->IsDirectory = wantDir;
        fcb->DeletePending = (BOOLEAN)((createOpts & FILE_DELETE_ON_CLOSE) != 0);
        fcb->Modified = TRUE;
        fcb->ParentDirCluster = parentClus;
        fcb->FirstSlot = firstSlot;
        fcb->MainSlot = mainSlot;
        fcb->FirstCluster = newClus;
        fcb->FileSize = 0;
        fcb->FatAttr = fatAttr;
        fcb->CrtTime = fcb->WrtTime = nowTime;
        fcb->CrtDate = fcb->WrtDate = fcb->LstAccDate = nowDate;
        fcb->CacheClusIdx = 0;
        fcb->CacheClusNum = newClus;
        w_copy(fcb->FullPath, FAT32_MAX_PATH, fullPath);
        fo->FsContext = fcb;
        info = FILE_CREATED;
    }

    KeReleaseMutex(&gFat.Lock, FALSE);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS Arm64Fat32Cleanup(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = irpSp->FileObject;
    PFAT32_FCB fcb = fo ? (PFAT32_FCB)fo->FsContext : NULL;

    if (fcb && fcb->Magic == FAT32_FCB_MAGIC && !fcb->IsRoot && !fcb->IsTargetDirOpen) {
        KeWaitForSingleObject(&gFat.Lock, Executive, KernelMode, FALSE, NULL);
        /* Release any byte-range locks held by this FILE_OBJECT */
        for (ULONG i = 0; i < FAT32_MAX_LOCKS; i++) {
            if (gFatLocks[i].InUse && gFatLocks[i].FileObject == fo) {
                gFatLocks[i].InUse = FALSE;
            }
        }
        if (fcb->DeletePending) {
            fat_refresh_fcb_from_disk(fcb);
            BOOLEAN ok = TRUE;
            if (fcb->IsDirectory && fcb->FirstCluster >= 2 && !fat_dir_is_empty(fcb->FirstCluster)) {
                ok = FALSE;
            }
            if (ok) {
                if (fcb->FirstCluster >= 2) {
                    fat_free_chain(fcb->FirstCluster);
                    fcb->FirstCluster = 0;
                }
                fat_dir_mark_deleted(fcb->ParentDirCluster, fcb->FirstSlot, fcb->MainSlot);
                fat_flush_dirty_fat_sectors();
                fcb->DeletePending = FALSE;
            }
        } else if (fcb->Modified) {
            fat_flush_dirty_fat_sectors();
            fcb->Modified = FALSE;
        }
        KeReleaseMutex(&gFat.Lock, FALSE);
    }

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS Arm64Fat32Close(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = irpSp->FileObject;
    if (fo && fo->FsContext) {
        PFAT32_FCB fcb = (PFAT32_FCB)fo->FsContext;
        if (fcb->Magic == FAT32_FCB_MAGIC) {
            fo->FsContext = NULL;
            ExFreePool(fcb);
        }
    }
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS Arm64Fat32Read(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = irpSp->FileObject;
    PFAT32_FCB fcb = fo ? (PFAT32_FCB)fo->FsContext : NULL;
    ULONG len = irpSp->Parameters.Read.Length;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer ? Irp->AssociatedIrp.SystemBuffer : Irp->UserBuffer;
    if (!buf && Irp->MdlAddress) buf = MmMapLockedPages(Irp->MdlAddress, KernelMode);

    if (!fcb || fcb->Magic != FAT32_FCB_MAGIC || fcb->IsDirectory || (!buf && len > 0)) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    LARGE_INTEGER reqOff = irpSp->Parameters.Read.ByteOffset;
    ULONG off;
    if (reqOff.HighPart == -1 && reqOff.LowPart == FILE_USE_FILE_POINTER_POSITION) {
        off = fo->CurrentByteOffset.LowPart;
    } else {
        off = reqOff.LowPart;
    }

    ULONG nread = 0;
    KeWaitForSingleObject(&gFat.Lock, Executive, KernelMode, FALSE, NULL);
    NTSTATUS st = fat_fcb_read_data(fcb, off, buf, len, &nread);
    KeReleaseMutex(&gFat.Lock, FALSE);

    if (NT_SUCCESS(st)) {
        fo->CurrentByteOffset.QuadPart = (LONGLONG)(off + nread);
    }
    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = nread;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}

NTSTATUS Arm64Fat32Write(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = irpSp->FileObject;
    PFAT32_FCB fcb = fo ? (PFAT32_FCB)fo->FsContext : NULL;
    ULONG len = irpSp->Parameters.Write.Length;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer ? Irp->AssociatedIrp.SystemBuffer : Irp->UserBuffer;
    if (!buf && Irp->MdlAddress) buf = MmMapLockedPages(Irp->MdlAddress, KernelMode);

    if (!fcb || fcb->Magic != FAT32_FCB_MAGIC || fcb->IsDirectory || (!buf && len > 0)) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    KeWaitForSingleObject(&gFat.Lock, Executive, KernelMode, FALSE, NULL);
    fat_refresh_fcb_from_disk(fcb);

    LARGE_INTEGER reqOff = irpSp->Parameters.Write.ByteOffset;
    ULONG off;
    if (reqOff.HighPart == -1 && reqOff.LowPart == FILE_WRITE_TO_END_OF_FILE) {
        off = fcb->FileSize;
    } else if (reqOff.HighPart == -1 && reqOff.LowPart == FILE_USE_FILE_POINTER_POSITION) {
        off = fo->CurrentByteOffset.LowPart;
    } else {
        off = reqOff.LowPart;
    }

    ULONG nwritten = 0;
    NTSTATUS st = fat_fcb_write_data(fcb, off, buf, len, &nwritten);
    KeReleaseMutex(&gFat.Lock, FALSE);

    if (NT_SUCCESS(st)) {
        fo->CurrentByteOffset.QuadPart = (LONGLONG)(off + nwritten);
    }
    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = nwritten;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}

NTSTATUS Arm64Fat32QueryInfo(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = irpSp->FileObject;
    PFAT32_FCB fcb = fo ? (PFAT32_FCB)fo->FsContext : NULL;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    ULONG len = irpSp->Parameters.QueryFile.Length;
    FILE_INFORMATION_CLASS cls = irpSp->Parameters.QueryFile.FileInformationClass;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG info = 0;

    if (!fcb || fcb->Magic != FAT32_FCB_MAGIC || !buf) {
        Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_PARAMETER;
    }

    KeWaitForSingleObject(&gFat.Lock, Executive, KernelMode, FALSE, NULL);
    fat_refresh_fcb_from_disk(fcb);

    ULONG allocSz = fcb->IsDirectory ? 0 : ((fcb->FileSize + gFat.ClusterSize - 1UL) & ~(gFat.ClusterSize - 1UL));
    LARGE_INTEGER crtT = fat_dos_to_nttime(fcb->CrtDate, fcb->CrtTime);
    LARGE_INTEGER accT = fat_dos_to_nttime(fcb->LstAccDate, 0);
    LARGE_INTEGER wrtT = fat_dos_to_nttime(fcb->WrtDate, fcb->WrtTime);
    ULONG ntAttr = fat_attr_to_nt(fcb->FatAttr);
    ULONG pathChars = w_len(fcb->FullPath);
    ULONG pathBytes = pathChars * sizeof(WCHAR);

    if (cls == FileStandardInformation && len >= sizeof(FILE_STANDARD_INFORMATION)) {
        PFILE_STANDARD_INFORMATION si = (PFILE_STANDARD_INFORMATION)buf;
        RtlZeroMemory(si, sizeof(*si));
        si->AllocationSize.QuadPart = allocSz;
        si->EndOfFile.QuadPart = fcb->IsDirectory ? 0 : fcb->FileSize;
        si->NumberOfLinks = 1;
        si->DeletePending = fcb->DeletePending;
        si->Directory = fcb->IsDirectory;
        info = sizeof(*si);
    } else if (cls == FileBasicInformation && len >= sizeof(FILE_BASIC_INFORMATION)) {
        PFILE_BASIC_INFORMATION bi = (PFILE_BASIC_INFORMATION)buf;
        RtlZeroMemory(bi, sizeof(*bi));
        bi->CreationTime   = crtT;
        bi->LastAccessTime = accT;
        bi->LastWriteTime  = wrtT;
        bi->ChangeTime     = wrtT;
        bi->FileAttributes = ntAttr;
        info = sizeof(*bi);
    } else if (cls == FileInternalInformation && len >= sizeof(FILE_INTERNAL_INFORMATION)) {
        PFILE_INTERNAL_INFORMATION ii = (PFILE_INTERNAL_INFORMATION)buf;
        ii->IndexNumber.QuadPart = (((LONGLONG)fcb->ParentDirCluster) << 32) | (LONGLONG)(fcb->MainSlot + 1);
        info = sizeof(*ii);
    } else if (cls == FileEaInformation && len >= sizeof(FILE_EA_INFORMATION)) {
        PFILE_EA_INFORMATION ei = (PFILE_EA_INFORMATION)buf;
        ei->EaSize = 0;
        info = sizeof(*ei);
    } else if (cls == FilePositionInformation && len >= sizeof(FILE_POSITION_INFORMATION)) {
        PFILE_POSITION_INFORMATION pi = (PFILE_POSITION_INFORMATION)buf;
        pi->CurrentByteOffset = fo->CurrentByteOffset;
        info = sizeof(*pi);
    } else if (cls == FileAlignmentInformation && len >= sizeof(FILE_ALIGNMENT_INFORMATION)) {
        PFILE_ALIGNMENT_INFORMATION ai = (PFILE_ALIGNMENT_INFORMATION)buf;
        ai->AlignmentRequirement = 0;
        info = sizeof(*ai);
    } else if (cls == FileNameInformation && len >= sizeof(FILE_NAME_INFORMATION)) {
        PFILE_NAME_INFORMATION ni = (PFILE_NAME_INFORMATION)buf;
        ULONG availChars = (len - FIELD_OFFSET(FILE_NAME_INFORMATION, FileName)) / sizeof(WCHAR);
        ULONG copyChars = pathChars;
        if (copyChars > availChars) {
            copyChars = availChars;
            status = STATUS_BUFFER_OVERFLOW;
        }
        ni->FileNameLength = pathBytes;
        if (copyChars > 0) {
            RtlMoveMemory(ni->FileName, fcb->FullPath, copyChars * sizeof(WCHAR));
        }
        info = FIELD_OFFSET(FILE_NAME_INFORMATION, FileName) + copyChars * sizeof(WCHAR);
    } else if (cls == FileAllInformation && len >= sizeof(FILE_ALL_INFORMATION)) {
        PFILE_ALL_INFORMATION ai = (PFILE_ALL_INFORMATION)buf;
        RtlZeroMemory(ai, sizeof(*ai));
        ai->BasicInformation.CreationTime   = crtT;
        ai->BasicInformation.LastAccessTime = accT;
        ai->BasicInformation.LastWriteTime  = wrtT;
        ai->BasicInformation.ChangeTime     = wrtT;
        ai->BasicInformation.FileAttributes = ntAttr;
        ai->StandardInformation.AllocationSize.QuadPart = allocSz;
        ai->StandardInformation.EndOfFile.QuadPart = fcb->IsDirectory ? 0 : fcb->FileSize;
        ai->StandardInformation.NumberOfLinks = 1;
        ai->StandardInformation.DeletePending = fcb->DeletePending;
        ai->StandardInformation.Directory = fcb->IsDirectory;
        ai->InternalInformation.IndexNumber.QuadPart = (((LONGLONG)fcb->ParentDirCluster) << 32) | (LONGLONG)(fcb->MainSlot + 1);
        ai->PositionInformation.CurrentByteOffset = fo->CurrentByteOffset;
        ULONG availChars = (len - FIELD_OFFSET(FILE_ALL_INFORMATION, NameInformation.FileName)) / sizeof(WCHAR);
        ULONG copyChars = pathChars;
        if (copyChars > availChars) {
            copyChars = availChars;
            status = STATUS_BUFFER_OVERFLOW;
        }
        ai->NameInformation.FileNameLength = pathBytes;
        if (copyChars > 0) {
            RtlMoveMemory(ai->NameInformation.FileName, fcb->FullPath, copyChars * sizeof(WCHAR));
        }
        info = FIELD_OFFSET(FILE_ALL_INFORMATION, NameInformation.FileName) + copyChars * sizeof(WCHAR);
    } else {
        status = STATUS_INVALID_INFO_CLASS;
    }

    KeReleaseMutex(&gFat.Lock, FALSE);
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

NTSTATUS Arm64Fat32SetInfo(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = irpSp->FileObject;
    PFAT32_FCB fcb = fo ? (PFAT32_FCB)fo->FsContext : NULL;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    ULONG len = irpSp->Parameters.SetFile.Length;
    FILE_INFORMATION_CLASS cls = irpSp->Parameters.SetFile.FileInformationClass;
    NTSTATUS status = STATUS_SUCCESS;

    if (!fcb || fcb->Magic != FAT32_FCB_MAGIC || !buf) {
        Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_PARAMETER;
    }

    if (cls == FilePositionInformation && len >= sizeof(FILE_POSITION_INFORMATION)) {
        fo->CurrentByteOffset = ((PFILE_POSITION_INFORMATION)buf)->CurrentByteOffset;
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    if (Arm64VirtioBlkIsReadOnly()) {
        Irp->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_MEDIA_WRITE_PROTECTED;
    }

    KeWaitForSingleObject(&gFat.Lock, Executive, KernelMode, FALSE, NULL);
    fat_refresh_fcb_from_disk(fcb);

    if (cls == FileBasicInformation && len >= sizeof(FILE_BASIC_INFORMATION)) {
        PFILE_BASIC_INFORMATION bi = (PFILE_BASIC_INFORMATION)buf;
        if (!fcb->IsRoot) {
            if (bi->FileAttributes != 0) {
                fcb->FatAttr = nt_attr_to_fat(bi->FileAttributes, fcb->IsDirectory);
            }
            if (bi->CreationTime.QuadPart > 0)   fat_nttime_to_dos(bi->CreationTime, &fcb->CrtDate, &fcb->CrtTime);
            if (bi->LastAccessTime.QuadPart > 0) fat_nttime_to_dos(bi->LastAccessTime, &fcb->LstAccDate, NULL);
            if (bi->LastWriteTime.QuadPart > 0)  fat_nttime_to_dos(bi->LastWriteTime, &fcb->WrtDate, &fcb->WrtTime);
            status = fat_update_fcb_dirent(fcb);
        }
    } else if (cls == FileEndOfFileInformation && len >= sizeof(FILE_END_OF_FILE_INFORMATION)) {
        if (fcb->IsDirectory) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            PFILE_END_OF_FILE_INFORMATION eof = (PFILE_END_OF_FILE_INFORMATION)buf;
            status = fat_fcb_resize(fcb, eof->EndOfFile.LowPart);
        }
    } else if (cls == FileAllocationInformation && len >= sizeof(FILE_ALLOCATION_INFORMATION)) {
        if (!fcb->IsDirectory) {
            PFILE_ALLOCATION_INFORMATION ai = (PFILE_ALLOCATION_INFORMATION)buf;
            if (ai->AllocationSize.LowPart < fcb->FileSize) {
                status = fat_fcb_resize(fcb, ai->AllocationSize.LowPart);
            }
        }
    } else if (cls == FileDispositionInformation && len >= sizeof(FILE_DISPOSITION_INFORMATION)) {
        PFILE_DISPOSITION_INFORMATION di = (PFILE_DISPOSITION_INFORMATION)buf;
        if (di->DeleteFile) {
            if (fcb->IsRoot) {
                status = STATUS_CANNOT_DELETE;
            } else if (fcb->FatAttr & FAT_ATTR_READ_ONLY) {
                status = STATUS_CANNOT_DELETE;
            } else if (fcb->IsDirectory && fcb->FirstCluster >= 2 && !fat_dir_is_empty(fcb->FirstCluster)) {
                status = STATUS_DIRECTORY_NOT_EMPTY;
            } else {
                fcb->DeletePending = TRUE;
            }
        } else {
            fcb->DeletePending = FALSE;
        }
    } else if (cls == FileRenameInformation && len >= sizeof(FILE_RENAME_INFORMATION)) {
        PFILE_RENAME_INFORMATION ri = (PFILE_RENAME_INFORMATION)buf;
        BOOLEAN replace = irpSp->Parameters.SetFile.ReplaceIfExists || ri->ReplaceIfExists;
        PFILE_OBJECT targetFo = irpSp->Parameters.SetFile.FileObject;
        ULONG dstParentClus = fcb->ParentDirCluster;
        WCHAR newLeaf[FAT32_MAX_NAME];
        newLeaf[0] = 0;

        if (fcb->IsRoot) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            if (targetFo && targetFo->FsContext) {
                PFAT32_FCB tfcb = (PFAT32_FCB)targetFo->FsContext;
                if (tfcb->Magic == FAT32_FCB_MAGIC) {
                    dstParentClus = tfcb->FirstCluster;
                    w_copy(newLeaf, FAT32_MAX_NAME, tfcb->TargetLeaf);
                }
            } else {
                ULONG nchars = ri->FileNameLength / sizeof(WCHAR);
                if (nchars >= FAT32_MAX_NAME) nchars = FAT32_MAX_NAME - 1;
                for (ULONG i = 0; i < nchars; i++) newLeaf[i] = ri->FileName[i];
                newLeaf[nchars] = 0;
            }

            if (newLeaf[0] == 0) {
                status = STATUS_OBJECT_NAME_INVALID;
            } else {
                FAT32_ENUM_ITEM collide;
                BOOLEAN exists = NT_SUCCESS(fat_dir_find_entry(dstParentClus, newLeaf, &collide));
                if (exists && !(dstParentClus == fcb->ParentDirCluster && collide.MainSlot == fcb->MainSlot)) {
                    if (!replace || (collide.FatAttr & FAT_ATTR_DIRECTORY)) {
                        status = STATUS_OBJECT_NAME_COLLISION;
                    } else {
                        if (collide.FirstCluster >= 2) fat_free_chain(collide.FirstCluster);
                        fat_dir_mark_deleted(dstParentClus, collide.FirstSlot, collide.MainSlot);
                    }
                }
                if (NT_SUCCESS(status)) {
                    ULONG oldParent = fcb->ParentDirCluster;
                    ULONG oldFirst  = fcb->FirstSlot;
                    ULONG oldMain   = fcb->MainSlot;

                    /* Delete old directory entry FIRST (handles same-dir case-only rename!) */
                    fat_dir_mark_deleted(oldParent, oldFirst, oldMain);

                    ULONG newFirst = 0, newMain = 0;
                    status = fat_dir_create_entry(
                        dstParentClus, newLeaf, fcb->FatAttr, fcb->FirstCluster, fcb->FileSize,
                        fcb->CrtDate, fcb->CrtTime, fcb->WrtDate, fcb->WrtTime,
                        &newFirst, &newMain
                    );
                    if (NT_SUCCESS(status)) {
                        fcb->ParentDirCluster = dstParentClus;
                        fcb->FirstSlot = newFirst;
                        fcb->MainSlot  = newMain;
                        /* If moving a subdirectory to a different parent, update its ".." entry */
                        if (fcb->IsDirectory && fcb->FirstCluster >= 2 && dstParentClus != oldParent) {
                            FAT32_DIRENT dotdot;
                            if (NT_SUCCESS(fat_dir_rw_slot(fcb->FirstCluster, 1, FALSE, (UCHAR *)&dotdot, FALSE)) &&
                                dotdot.Name[0] == '.' && dotdot.Name[1] == '.') {
                                ULONG pl = (dstParentClus == gFat.RootCluster) ? 0UL : dstParentClus;
                                dotdot.FstClusHI = (USHORT)((pl >> 16) & 0xFFFFU);
                                dotdot.FstClusLO = (USHORT)(pl & 0xFFFFU);
                                fat_dir_rw_slot(fcb->FirstCluster, 1, TRUE, (UCHAR *)&dotdot, FALSE);
                            }
                        }
                        if (targetFo && targetFo->FsContext && ((PFAT32_FCB)targetFo->FsContext)->Magic == FAT32_FCB_MAGIC) {
                            w_copy(fcb->FullPath, FAT32_MAX_PATH, ((PFAT32_FCB)targetFo->FsContext)->FullPath);
                        } else {
                            /* Update leaf component of FullPath */
                            ULONG lastSlash = 0;
                            for (ULONG i = 0; fcb->FullPath[i]; i++) {
                                if (fcb->FullPath[i] == L'\\') lastSlash = i;
                            }
                            w_copy(fcb->FullPath + lastSlash + 1, FAT32_MAX_PATH - lastSlash - 1, newLeaf);
                        }
                        fat_flush_dirty_fat_sectors();
                    }
                }
            }
        }
    } else {
        status = STATUS_INVALID_INFO_CLASS;
    }

    KeReleaseMutex(&gFat.Lock, FALSE);
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

NTSTATUS Arm64Fat32QueryVolInfo(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    ULONG len = irpSp->Parameters.QueryVolume.Length;
    FS_INFORMATION_CLASS cls = irpSp->Parameters.QueryVolume.FsInformationClass;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG info = 0;

    if (!buf) {
        Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_PARAMETER;
    }

    KeWaitForSingleObject(&gFat.Lock, Executive, KernelMode, FALSE, NULL);

    if (cls == FileFsVolumeInformation && len >= sizeof(FILE_FS_VOLUME_INFORMATION)) {
        PFILE_FS_VOLUME_INFORMATION vi = (PFILE_FS_VOLUME_INFORMATION)buf;
        RtlZeroMemory(vi, sizeof(*vi));
        vi->VolumeCreationTime = fat_dos_to_nttime(0, 0);
        vi->VolumeSerialNumber = gFat.VolumeSerial;
        vi->SupportsObjects = FALSE;
        ULONG lblBytes = gFat.VolumeLabelLen * sizeof(WCHAR);
        ULONG avail = len - FIELD_OFFSET(FILE_FS_VOLUME_INFORMATION, VolumeLabel);
        ULONG copyB = (lblBytes <= avail) ? lblBytes : avail;
        vi->VolumeLabelLength = lblBytes;
        if (copyB > 0) RtlMoveMemory(vi->VolumeLabel, gFat.VolumeLabel, copyB);
        info = FIELD_OFFSET(FILE_FS_VOLUME_INFORMATION, VolumeLabel) + copyB;
        if (copyB < lblBytes) status = STATUS_BUFFER_OVERFLOW;
    } else if (cls == FileFsAttributeInformation && len >= FIELD_OFFSET(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName) + 10) {
        PFILE_FS_ATTRIBUTE_INFORMATION ai = (PFILE_FS_ATTRIBUTE_INFORMATION)buf;
        RtlZeroMemory(ai, sizeof(*ai));
        ai->FileSystemAttributes = FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK;
        ai->MaximumComponentNameLength = 255;
        ai->FileSystemNameLength = 10; /* L"FAT32" = 5 WCHARs */
        ai->FileSystemName[0] = L'F'; ai->FileSystemName[1] = L'A';
        ai->FileSystemName[2] = L'T'; ai->FileSystemName[3] = L'3'; ai->FileSystemName[4] = L'2';
        info = FIELD_OFFSET(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName) + 10;
    } else if (cls == FileFsDeviceInformation && len >= sizeof(FILE_FS_DEVICE_INFORMATION)) {
        PFILE_FS_DEVICE_INFORMATION di = (PFILE_FS_DEVICE_INFORMATION)buf;
        di->DeviceType = FILE_DEVICE_DISK;
        di->Characteristics = Arm64VirtioBlkIsReadOnly() ? FILE_READ_ONLY_DEVICE : 0;
        info = sizeof(*di);
    } else if (cls == FileFsSizeInformation && len >= sizeof(FILE_FS_SIZE_INFORMATION)) {
        PFILE_FS_SIZE_INFORMATION si = (PFILE_FS_SIZE_INFORMATION)buf;
        si->TotalAllocationUnits.QuadPart     = (LONGLONG)gFat.TotalClusters;
        si->AvailableAllocationUnits.QuadPart = (LONGLONG)gFat.FreeClusters;
        si->SectorsPerAllocationUnit          = gFat.SectorsPerCluster;
        si->BytesPerSector                    = gFat.BytesPerSector;
        info = sizeof(*si);
    } else {
        status = STATUS_INVALID_INFO_CLASS;
    }

    KeReleaseMutex(&gFat.Lock, FALSE);
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

NTSTATUS Arm64Fat32DirControl(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = irpSp->FileObject;
    PFAT32_FCB fcb = fo ? (PFAT32_FCB)fo->FsContext : NULL;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer ? Irp->AssociatedIrp.SystemBuffer : Irp->UserBuffer;
    if (!buf && Irp->MdlAddress) buf = MmMapLockedPages(Irp->MdlAddress, KernelMode);
    ULONG len = irpSp->Parameters.QueryDirectory.Length;
    FILE_INFORMATION_CLASS cls = irpSp->Parameters.QueryDirectory.FileInformationClass;
    BOOLEAN single  = (BOOLEAN)((irpSp->Flags & SL_RETURN_SINGLE_ENTRY) != 0);
    BOOLEAN restart = (BOOLEAN)((irpSp->Flags & SL_RESTART_SCAN) != 0);
    BOOLEAN byIndex = (BOOLEAN)((irpSp->Flags & SL_INDEX_SPECIFIED) != 0);

    if (irpSp->MinorFunction != IRP_MN_QUERY_DIRECTORY) {
        Irp->IoStatus.Status = STATUS_NOT_IMPLEMENTED;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_NOT_IMPLEMENTED;
    }

    if (!fcb || fcb->Magic != FAT32_FCB_MAGIC || !fcb->IsDirectory || !buf || len < sizeof(FILE_NAMES_INFORMATION)) {
        Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_PARAMETER;
    }

    KeWaitForSingleObject(&gFat.Lock, Executive, KernelMode, FALSE, NULL);

    BOOLEAN firstScan = !fcb->DirEnumStarted;
    if (firstScan || restart) {
        fcb->DirNextSlot = 0;
        fcb->DirEnumStarted = TRUE;
        PUNICODE_STRING patUs = (PUNICODE_STRING)irpSp->Parameters.QueryDirectory.FileName;
        if (patUs && patUs->Buffer && patUs->Length > 0) {
            ULONG pc = patUs->Length / sizeof(WCHAR);
            if (pc >= FAT32_MAX_NAME) pc = FAT32_MAX_NAME - 1;
            for (ULONG i = 0; i < pc; i++) fcb->SearchPattern[i] = patUs->Buffer[i];
            fcb->SearchPattern[pc] = 0;
            fcb->HasPattern = TRUE;
        } else if (firstScan) {
            fcb->SearchPattern[0] = L'*';
            fcb->SearchPattern[1] = 0;
            fcb->HasPattern = TRUE;
        }
    }
    if (byIndex) {
        fcb->DirNextSlot = irpSp->Parameters.QueryDirectory.FileIndex;
    }

    ULONG dirClus = fcb->IsRoot ? gFat.RootCluster : fcb->FirstCluster;
    ULONG outOff = 0;
    ULONG prevEntryOff = 0;
    ULONG count = 0;
    NTSTATUS status = STATUS_SUCCESS;

    while (dirClus >= 2) {
        ULONG savedSlot = fcb->DirNextSlot;
        FAT32_ENUM_ITEM it;
        if (!NT_SUCCESS(fat_dir_read_next(dirClus, &fcb->DirNextSlot, &it))) {
            break;
        }
        if (!fat_name_matches_pattern(fcb->HasPattern ? fcb->SearchPattern : NULL, it.LongName, it.ShortName)) {
            continue;
        }

        ULONG nameBytes = it.LongNameLen * sizeof(WCHAR);
        ULONG needBytes = 0;
        if (cls == FileBothDirectoryInformation) {
            needBytes = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, FileName) + nameBytes;
        } else if (cls == FileFullDirectoryInformation) {
            needBytes = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, FileName) + nameBytes;
        } else if (cls == FileNamesInformation) {
            needBytes = FIELD_OFFSET(FILE_NAMES_INFORMATION, FileName) + nameBytes;
        } else if (cls == FileDirectoryInformation) {
            needBytes = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileName) + nameBytes;
        } else {
            status = STATUS_INVALID_INFO_CLASS;
            break;
        }

        ULONG alignedOff = (outOff + 7UL) & ~7UL;
        if (alignedOff + needBytes > len) {
            /* Buffer full: rewind slot so next call returns this item */
            fcb->DirNextSlot = savedSlot;
            if (count == 0) status = STATUS_BUFFER_OVERFLOW;
            break;
        }

        if (count > 0) {
            /* Link previous entry's NextEntryOffset */
            *(PULONG)((PUCHAR)buf + prevEntryOff) = alignedOff - prevEntryOff;
        }

        PUCHAR dst = (PUCHAR)buf + alignedOff;
        ULONG allocSz = (it.FatAttr & FAT_ATTR_DIRECTORY)
                        ? 0
                        : ((it.FileSize + gFat.ClusterSize - 1UL) & ~(gFat.ClusterSize - 1UL));
        LARGE_INTEGER crtT = fat_dos_to_nttime(it.CrtDate, it.CrtTime);
        LARGE_INTEGER accT = fat_dos_to_nttime(it.LstAccDate, 0);
        LARGE_INTEGER wrtT = fat_dos_to_nttime(it.WrtDate, it.WrtTime);
        ULONG ntAttr = fat_attr_to_nt(it.FatAttr);

        if (cls == FileBothDirectoryInformation) {
            PFILE_BOTH_DIR_INFORMATION di = (PFILE_BOTH_DIR_INFORMATION)dst;
            RtlZeroMemory(di, needBytes);
            di->FileIndex = it.MainSlot;
            di->CreationTime = crtT;
            di->LastAccessTime = accT;
            di->LastWriteTime = wrtT;
            di->ChangeTime = wrtT;
            di->EndOfFile.QuadPart = (it.FatAttr & FAT_ATTR_DIRECTORY) ? 0 : it.FileSize;
            di->AllocationSize.QuadPart = allocSz;
            di->FileAttributes = ntAttr;
            di->FileNameLength = nameBytes;
            ULONG sc = (it.ShortNameLen > 12) ? 12 : it.ShortNameLen;
            di->ShortNameLength = (CCHAR)(sc * sizeof(WCHAR));
            if (sc > 0) RtlMoveMemory(di->ShortName, it.ShortName, sc * sizeof(WCHAR));
            RtlMoveMemory(di->FileName, it.LongName, nameBytes);
        } else if (cls == FileFullDirectoryInformation) {
            PFILE_FULL_DIR_INFORMATION di = (PFILE_FULL_DIR_INFORMATION)dst;
            RtlZeroMemory(di, needBytes);
            di->FileIndex = it.MainSlot;
            di->CreationTime = crtT;
            di->LastAccessTime = accT;
            di->LastWriteTime = wrtT;
            di->ChangeTime = wrtT;
            di->EndOfFile.QuadPart = (it.FatAttr & FAT_ATTR_DIRECTORY) ? 0 : it.FileSize;
            di->AllocationSize.QuadPart = allocSz;
            di->FileAttributes = ntAttr;
            di->FileNameLength = nameBytes;
            RtlMoveMemory(di->FileName, it.LongName, nameBytes);
        } else if (cls == FileNamesInformation) {
            PFILE_NAMES_INFORMATION di = (PFILE_NAMES_INFORMATION)dst;
            RtlZeroMemory(di, needBytes);
            di->FileIndex = it.MainSlot;
            di->FileNameLength = nameBytes;
            RtlMoveMemory(di->FileName, it.LongName, nameBytes);
        } else {
            PFILE_DIRECTORY_INFORMATION di = (PFILE_DIRECTORY_INFORMATION)dst;
            RtlZeroMemory(di, needBytes);
            di->FileIndex = it.MainSlot;
            di->CreationTime = crtT;
            di->LastAccessTime = accT;
            di->LastWriteTime = wrtT;
            di->ChangeTime = wrtT;
            di->EndOfFile.QuadPart = (it.FatAttr & FAT_ATTR_DIRECTORY) ? 0 : it.FileSize;
            di->AllocationSize.QuadPart = allocSz;
            di->FileAttributes = ntAttr;
            di->FileNameLength = nameBytes;
            RtlMoveMemory(di->FileName, it.LongName, nameBytes);
        }

        prevEntryOff = alignedOff;
        outOff = alignedOff + needBytes;
        count++;
        if (single) break;
    }

    if (NT_SUCCESS(status) && count == 0) {
        status = (firstScan || restart) ? STATUS_NO_SUCH_FILE : STATUS_NO_MORE_FILES;
    }

    KeReleaseMutex(&gFat.Lock, FALSE);
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = outOff;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

NTSTATUS Arm64Fat32FlushBuffers(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    NTSTATUS st = Arm64Fat32FlushVolume();
    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}

static BOOLEAN fat_ranges_overlap(ULONGLONG s1, ULONGLONG l1, ULONGLONG s2, ULONGLONG l2) {
    if (l1 == 0 || l2 == 0) return FALSE;
    ULONGLONG e1 = (s1 + l1 < s1) ? ~0ULL : (s1 + l1);
    ULONGLONG e2 = (s2 + l2 < s2) ? ~0ULL : (s2 + l2);
    return (BOOLEAN)(s1 < e2 && s2 < e1);
}

NTSTATUS Arm64Fat32LockControl(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp) {
    (VOID)DeviceObject;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT fo = irpSp->FileObject;
    PFAT32_FCB fcb = fo ? (PFAT32_FCB)fo->FsContext : NULL;
    NTSTATUS status = STATUS_SUCCESS;

    if (!fcb || fcb->Magic != FAT32_FCB_MAGIC || fcb->IsDirectory) {
        Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_PARAMETER;
    }

    KeWaitForSingleObject(&gFat.Lock, Executive, KernelMode, FALSE, NULL);

    if (irpSp->MinorFunction == IRP_MN_LOCK) {
        ULONGLONG off = (ULONGLONG)irpSp->Parameters.LockControl.ByteOffset.QuadPart;
        ULONGLONG len = irpSp->Parameters.LockControl.Length
                        ? (ULONGLONG)irpSp->Parameters.LockControl.Length->QuadPart : 0ULL;
        ULONG key = irpSp->Parameters.LockControl.Key;
        BOOLEAN excl = (BOOLEAN)((irpSp->Flags & SL_EXCLUSIVE_LOCK) != 0);

        /* Check for conflicting locks on the same underlying file from another handle/key */
        for (ULONG i = 0; i < FAT32_MAX_LOCKS; i++) {
            if (!gFatLocks[i].InUse) continue;
            if (gFatLocks[i].ParentDirCluster != fcb->ParentDirCluster ||
                gFatLocks[i].MainSlot != fcb->MainSlot) continue;
            if (gFatLocks[i].FileObject == fo && gFatLocks[i].Key == key) continue;
            if ((excl || gFatLocks[i].Exclusive) &&
                fat_ranges_overlap(off, len, gFatLocks[i].Offset, gFatLocks[i].Length)) {
                status = STATUS_LOCK_NOT_GRANTED;
                break;
            }
        }

        if (NT_SUCCESS(status)) {
            ULONG freeIdx = FAT32_MAX_LOCKS;
            for (ULONG i = 0; i < FAT32_MAX_LOCKS; i++) {
                if (!gFatLocks[i].InUse) { freeIdx = i; break; }
            }
            if (freeIdx < FAT32_MAX_LOCKS) {
                gFatLocks[freeIdx].InUse            = TRUE;
                gFatLocks[freeIdx].Exclusive        = excl;
                gFatLocks[freeIdx].ParentDirCluster = fcb->ParentDirCluster;
                gFatLocks[freeIdx].MainSlot         = fcb->MainSlot;
                gFatLocks[freeIdx].FileObject       = fo;
                gFatLocks[freeIdx].Key              = key;
                gFatLocks[freeIdx].Offset           = off;
                gFatLocks[freeIdx].Length           = len;
            }
        }
    } else if (irpSp->MinorFunction == IRP_MN_UNLOCK_SINGLE) {
        ULONGLONG off = (ULONGLONG)irpSp->Parameters.LockControl.ByteOffset.QuadPart;
        ULONGLONG len = irpSp->Parameters.LockControl.Length
                        ? (ULONGLONG)irpSp->Parameters.LockControl.Length->QuadPart : 0ULL;
        ULONG key = irpSp->Parameters.LockControl.Key;
        BOOLEAN found = FALSE;
        for (ULONG i = 0; i < FAT32_MAX_LOCKS; i++) {
            if (gFatLocks[i].InUse && gFatLocks[i].FileObject == fo &&
                gFatLocks[i].Key == key && gFatLocks[i].Offset == off && gFatLocks[i].Length == len) {
                gFatLocks[i].InUse = FALSE;
                found = TRUE;
                break;
            }
        }
        status = found ? STATUS_SUCCESS : STATUS_RANGE_NOT_LOCKED;
    } else if (irpSp->MinorFunction == IRP_MN_UNLOCK_ALL) {
        for (ULONG i = 0; i < FAT32_MAX_LOCKS; i++) {
            if (gFatLocks[i].InUse && gFatLocks[i].FileObject == fo) {
                gFatLocks[i].InUse = FALSE;
            }
        }
        status = STATUS_SUCCESS;
    } else if (irpSp->MinorFunction == IRP_MN_UNLOCK_ALL_BY_KEY) {
        ULONG key = irpSp->Parameters.LockControl.Key;
        for (ULONG i = 0; i < FAT32_MAX_LOCKS; i++) {
            if (gFatLocks[i].InUse && gFatLocks[i].FileObject == fo && gFatLocks[i].Key == key) {
                gFatLocks[i].InUse = FALSE;
            }
        }
        status = STATUS_SUCCESS;
    }

    KeReleaseMutex(&gFat.Lock, FALSE);
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

/* ============================================================================
 * Direct Section-Mapping Helpers for mm_arm64.c
 * ============================================================================ */

BOOLEAN Arm64Fat32GetFileSizeByFileObject(IN PFILE_OBJECT FileObject, OUT PULONG OutSize) {
    if (!gFat.Mounted || !FileObject || !FileObject->FsContext) return FALSE;
    PFAT32_FCB fcb = (PFAT32_FCB)FileObject->FsContext;
    if (fcb->Magic != FAT32_FCB_MAGIC || fcb->IsDirectory) return FALSE;
    KeWaitForSingleObject(&gFat.Lock, Executive, KernelMode, FALSE, NULL);
    fat_refresh_fcb_from_disk(fcb);
    if (OutSize) *OutSize = fcb->FileSize;
    KeReleaseMutex(&gFat.Lock, FALSE);
    return TRUE;
}

NTSTATUS Arm64Fat32ReadFileByFileObject(
    IN PFILE_OBJECT FileObject,
    IN ULONG Offset,
    OUT PVOID Buffer,
    IN ULONG Length,
    OUT PULONG BytesRead OPTIONAL
    )
{
    if (!gFat.Mounted || !FileObject || !FileObject->FsContext || !Buffer) return STATUS_INVALID_PARAMETER;
    PFAT32_FCB fcb = (PFAT32_FCB)FileObject->FsContext;
    if (fcb->Magic != FAT32_FCB_MAGIC || fcb->IsDirectory) return STATUS_INVALID_PARAMETER;
    KeWaitForSingleObject(&gFat.Lock, Executive, KernelMode, FALSE, NULL);
    NTSTATUS st = fat_fcb_read_data(fcb, Offset, Buffer, Length, BytesRead);
    KeReleaseMutex(&gFat.Lock, FALSE);
    return st;
}

NTSTATUS Arm64Fat32WriteFileByFileObject(
    IN PFILE_OBJECT FileObject,
    IN ULONG Offset,
    IN const VOID *Buffer,
    IN ULONG Length,
    OUT PULONG BytesWritten OPTIONAL
    )
{
    if (!gFat.Mounted || !FileObject || !FileObject->FsContext || !Buffer) return STATUS_INVALID_PARAMETER;
    PFAT32_FCB fcb = (PFAT32_FCB)FileObject->FsContext;
    if (fcb->Magic != FAT32_FCB_MAGIC || fcb->IsDirectory) return STATUS_INVALID_PARAMETER;
    KeWaitForSingleObject(&gFat.Lock, Executive, KernelMode, FALSE, NULL);
    NTSTATUS st = fat_fcb_write_data(fcb, Offset, Buffer, Length, BytesWritten);
    KeReleaseMutex(&gFat.Lock, FALSE);
    return st;
}
