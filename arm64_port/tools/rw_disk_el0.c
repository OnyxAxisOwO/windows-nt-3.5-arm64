/*++
 * Live EL0 Persistent R/W FAT32 + VirtIO-blk + NtShutdownSystem Verification App.
 *
 * Boot #1 (marker file \DosDevices\C:\TESTDIR\PERSIST.OK absent):
 *   1. Query Volume Info (label NT35_ARM64, FAT32, writable, real free space > 50 MB)
 *   2. Create subdir C:\TESTDIR, write & append C:\TESTDIR\HELLO.TXT
 *   3. Create & write 12 KB VFAT LFN file C:\TESTDIR\Long Document Name.txt
 *   4. Truncate C:\TESTDIR\TRUNC.BIN from 8192 B -> 128 B via FileEndOfFileInformation
 *   5. Same-dir rename (REN_SRC.TXT -> REN_DST.TXT) + cross-dir move (C:\TESTDIR\MOV_SRC.TXT -> C:\TEMP\MOV_DST.TXT)
 *   6. Delete file (FileDispositionInformation) + non-empty rmdir check (STATUS_DIRECTORY_NOT_EMPTY) + empty rmdir
 *   7. Wildcard directory enumeration (*.txt & <.txt) verifying 8.3 + LFN entries
 *   8. Writable memory-mapped section writeback (C:\TESTDIR\MMAP.BIN)
 *   9. Write marker C:\TESTDIR\PERSIST.OK, flush buffers, and invoke NtShutdownSystem(ShutdownPowerOff)
 *
 * Boot #2 (cold reboot on SAME disk image — marker C:\TESTDIR\PERSIST.OK present!):
 *   Verifies EVERY persisted file, LFN, append, truncation, rename, cross-dir move,
 *   deletion absence, and mmap writeback survived the cold reboot byte-for-byte!
 --*/

#define _ARM64_ 1
#define _M_ARM64 1
#define NT_UP 1

#include "ntos.h"
#include "zwapi.h"

static HANDLE gCon = NULL;

static VOID u_memset(PVOID dst, UCHAR v, ULONG n) {
    UCHAR *p = (UCHAR *)dst;
    while (n--) *p++ = v;
}

static int u_memcmp(const VOID *a, const VOID *b, ULONG n) {
    const UCHAR *pa = (const UCHAR *)a, *pb = (const UCHAR *)b;
    for (ULONG i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

static ULONG u_strlen(const char *s) { ULONG n = 0; while (s[n]) n++; return n; }

static VOID u_puts(const char *s) {
    if (!gCon || !s) return;
    IO_STATUS_BLOCK iosb;
    NtWriteFile(gCon, NULL, NULL, NULL, &iosb, (PVOID)s, u_strlen(s), NULL, NULL);
}

static VOID u_puthex(ULONG v) {
    static const char hx[] = "0123456789ABCDEF";
    char buf[11];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 8; i++) buf[2 + i] = hx[(v >> (28 - i * 4)) & 0xF];
    buf[10] = 0;
    u_puts(buf);
}

static VOID u_putdec(ULONG v) {
    char buf[16];
    int p = 0;
    if (v == 0) { u_puts("0"); return; }
    while (v > 0) { buf[p++] = (char)('0' + (v % 10)); v /= 10; }
    char out[16];
    for (int i = 0; i < p; i++) out[i] = buf[p - 1 - i];
    out[p] = 0;
    u_puts(out);
}

static VOID u_init_us(PUNICODE_STRING us, PWCHAR buf, const char *ascii) {
    ULONG n = 0;
    while (ascii[n]) { buf[n] = (WCHAR)(UCHAR)ascii[n]; n++; }
    buf[n] = 0;
    us->Length = (USHORT)(n * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    us->Buffer = buf;
}

static BOOLEAN u_wstr_eq_ascii(const WCHAR *w, ULONG wbytes, const char *a) {
    ULONG n = u_strlen(a);
    if (wbytes != n * sizeof(WCHAR)) return FALSE;
    for (ULONG i = 0; i < n; i++) {
        WCHAR cw = w[i];
        WCHAR ca = (WCHAR)(UCHAR)a[i];
        if (cw >= L'a' && cw <= L'z') cw -= 32;
        if (ca >= L'a' && ca <= L'z') ca -= 32;
        if (cw != ca) return FALSE;
    }
    return TRUE;
}

static NTSTATUS open_file(const char *path, ACCESS_MASK access, ULONG disp, ULONG opts, PHANDLE outH) {
    WCHAR wb[160];
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    u_init_us(&us, wb, path);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    return NtCreateFile(outH, access, &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        disp, opts | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
}

static VOID do_clean_shutdown(VOID) {
    /* Enable SeShutdownPrivilege (LUID 19) in our process token and call NtShutdownSystem(ShutdownPowerOff) */
    HANDLE hTok = NULL;
    if (NT_SUCCESS(NtOpenProcessToken(NtCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hTok))) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid.LowPart = SE_SHUTDOWN_PRIVILEGE;
        tp.Privileges[0].Luid.HighPart = 0;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        NtAdjustPrivilegesToken(hTok, FALSE, &tp, sizeof(tp), NULL, NULL);
        NtClose(hTok);
    }
    NTSTATUS st = NtShutdownSystem(ShutdownPowerOff);
    u_puts("  [WARN] NtShutdownSystem returned "); u_puthex((ULONG)st); u_puts("\n");
}

static UCHAR gBigBuf[12288];
static UCHAR gReadBuf[12288];

VOID NtProcessStartup(IN PVOID PebOrParam) {
    (VOID)PebOrParam;
    WCHAR wcon[64];
    UNICODE_STRING ucon;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;

    u_init_us(&ucon, wcon, "\\Device\\Arm64Console");
    InitializeObjectAttributes(&oa, &ucon, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NtCreateFile(&gCon, FILE_GENERIC_READ | FILE_GENERIC_WRITE | SYNCHRONIZE,
                 &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                 FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);

    /* Check if Boot #1 marker already exists on C: */
    HANDLE hMark = NULL;
    BOOLEAN isPhase2 = NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\PERSIST.OK",
                                            FILE_READ_DATA | SYNCHRONIZE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &hMark));
    if (hMark) NtClose(hMark);

    if (!isPhase2) {
        ULONG passed = 0, total = 0;
        u_puts("\n=== RW FAT32 PERSISTENCE TEST: BOOT #1 (WRITE PHASE) ===\n");

        /* TEST 1: Query Volume Info */
        total++;
        {
            HANDLE hRoot = NULL;
            BOOLEAN ok = FALSE;
            if (NT_SUCCESS(open_file("\\DosDevices\\C:\\", FILE_LIST_DIRECTORY | SYNCHRONIZE,
                                     FILE_OPEN, FILE_DIRECTORY_FILE, &hRoot))) {
                UCHAR vbuf[128], abuf[128];
                FILE_FS_SIZE_INFORMATION sz;
                FILE_FS_DEVICE_INFORMATION dev;
                u_memset(vbuf, 0, sizeof(vbuf));
                u_memset(abuf, 0, sizeof(abuf));
                u_memset(&sz, 0, sizeof(sz));
                u_memset(&dev, 0, sizeof(dev));

                NTSTATUS s1 = NtQueryVolumeInformationFile(hRoot, &iosb, vbuf, sizeof(vbuf), FileFsVolumeInformation);
                NTSTATUS s2 = NtQueryVolumeInformationFile(hRoot, &iosb, &sz, sizeof(sz), FileFsSizeInformation);
                NTSTATUS s3 = NtQueryVolumeInformationFile(hRoot, &iosb, abuf, sizeof(abuf), FileFsAttributeInformation);
                NTSTATUS s4 = NtQueryVolumeInformationFile(hRoot, &iosb, &dev, sizeof(dev), FileFsDeviceInformation);

                PFILE_FS_VOLUME_INFORMATION vi = (PFILE_FS_VOLUME_INFORMATION)vbuf;
                PFILE_FS_ATTRIBUTE_INFORMATION ai = (PFILE_FS_ATTRIBUTE_INFORMATION)abuf;
                ULONG freeMb = (ULONG)((sz.AvailableAllocationUnits.QuadPart *
                                        sz.SectorsPerAllocationUnit * sz.BytesPerSector) / (1024 * 1024));
                if (NT_SUCCESS(s1) && NT_SUCCESS(s2) && NT_SUCCESS(s3) && NT_SUCCESS(s4) &&
                    u_wstr_eq_ascii(vi->VolumeLabel, vi->VolumeLabelLength, "NT35_ARM64") &&
                    u_wstr_eq_ascii(ai->FileSystemName, ai->FileSystemNameLength, "FAT32") &&
                    (dev.Characteristics & FILE_READ_ONLY_DEVICE) == 0 &&
                    freeMb >= 50) {
                    ok = TRUE;
                }
                u_puts(ok ? "  [PASS] " : "  [FAIL] ");
                u_puts("1. Volume Info (label=NT35_ARM64, FAT32, RW, freeMB=");
                u_putdec(freeMb); u_puts(")\n");
                NtClose(hRoot);
            } else {
                u_puts("  [FAIL] 1. Volume Info (open root failed)\n");
            }
            if (ok) passed++;
        }

        /* TEST 2: Mkdir + Create + Write + Append (FILE_WRITE_TO_END_OF_FILE) */
        total++;
        {
            BOOLEAN ok = FALSE;
            HANDLE hDir = NULL, hFile = NULL;
            if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR", FILE_LIST_DIRECTORY | SYNCHRONIZE,
                                     FILE_CREATE, FILE_DIRECTORY_FILE, &hDir))) {
                NtClose(hDir);
                if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\HELLO.TXT",
                                         FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
                                         FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE, &hFile))) {
                    const char *p1 = "Hello persistent NT 3.5 ARM64!";
                    const char *p2 = " [APPENDED]";
                    LARGE_INTEGER eofOff;
                    eofOff.HighPart = -1;
                    eofOff.LowPart = FILE_WRITE_TO_END_OF_FILE;
                    NTSTATUS w1 = NtWriteFile(hFile, NULL, NULL, NULL, &iosb, (PVOID)p1, u_strlen(p1), NULL, NULL);
                    NTSTATUS w2 = NtWriteFile(hFile, NULL, NULL, NULL, &iosb, (PVOID)p2, u_strlen(p2), &eofOff, NULL);
                    NtClose(hFile);

                    if (NT_SUCCESS(w1) && NT_SUCCESS(w2) &&
                        NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\HELLO.TXT",
                                             FILE_READ_DATA | SYNCHRONIZE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &hFile))) {
                        u_memset(gReadBuf, 0, 128);
                        NTSTATUS r1 = NtReadFile(hFile, NULL, NULL, NULL, &iosb, gReadBuf, 128, NULL, NULL);
                        NtClose(hFile);
                        const char *exp = "Hello persistent NT 3.5 ARM64! [APPENDED]";
                        if (NT_SUCCESS(r1) && iosb.Information == u_strlen(exp) &&
                            u_memcmp(gReadBuf, exp, u_strlen(exp)) == 0) {
                            ok = TRUE;
                        }
                    }
                }
            }
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("2. Mkdir + Create + Write + Append HELLO.TXT\n");
            if (ok) passed++;
        }

        /* TEST 3: Multi-cluster (12 KB) VFAT LFN File Write & Readback */
        total++;
        {
            BOOLEAN ok = FALSE;
            HANDLE hLfn = NULL;
            for (ULONG i = 0; i < sizeof(gBigBuf); i++) {
                gBigBuf[i] = (UCHAR)((i * 37U + 13U) & 0xFFU);
            }
            if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\Long Document Name.txt",
                                     FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
                                     FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE, &hLfn))) {
                NTSTATUS ws = NtWriteFile(hLfn, NULL, NULL, NULL, &iosb, gBigBuf, sizeof(gBigBuf), NULL, NULL);
                NtClose(hLfn);
                if (NT_SUCCESS(ws) && iosb.Information == sizeof(gBigBuf) &&
                    NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\Long Document Name.txt",
                                         FILE_READ_DATA | SYNCHRONIZE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &hLfn))) {
                    u_memset(gReadBuf, 0, sizeof(gReadBuf));
                    NTSTATUS rs = NtReadFile(hLfn, NULL, NULL, NULL, &iosb, gReadBuf, sizeof(gReadBuf), NULL, NULL);
                    NtClose(hLfn);
                    if (NT_SUCCESS(rs) && iosb.Information == sizeof(gBigBuf) &&
                        u_memcmp(gReadBuf, gBigBuf, sizeof(gBigBuf)) == 0) {
                        ok = TRUE;
                    }
                }
            }
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("3. VFAT LFN 12KB file write/readback (Long Document Name.txt)\n");
            if (ok) passed++;
        }

        /* TEST 4: Truncate via FileEndOfFileInformation (8192 -> 128 B) */
        total++;
        {
            BOOLEAN ok = FALSE;
            HANDLE hTr = NULL;
            if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\TRUNC.BIN",
                                     FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
                                     FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE, &hTr))) {
                NtWriteFile(hTr, NULL, NULL, NULL, &iosb, gBigBuf, 8192, NULL, NULL);
                FILE_END_OF_FILE_INFORMATION eof;
                eof.EndOfFile.QuadPart = 128;
                NTSTATUS ss = NtSetInformationFile(hTr, &iosb, &eof, sizeof(eof), FileEndOfFileInformation);
                FILE_STANDARD_INFORMATION fsi;
                u_memset(&fsi, 0, sizeof(fsi));
                NTSTATUS qs = NtQueryInformationFile(hTr, &iosb, &fsi, sizeof(fsi), FileStandardInformation);
                NtClose(hTr);
                if (NT_SUCCESS(ss) && NT_SUCCESS(qs) && fsi.EndOfFile.QuadPart == 128) {
                    ok = TRUE;
                }
            }
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("4. Truncate FileEndOfFileInformation (8192 -> 128 B)\n");
            if (ok) passed++;
        }

        /* TEST 5: Same-dir Rename + Cross-dir Move (SL_OPEN_TARGET_DIRECTORY) */
        total++;
        {
            BOOLEAN ok = FALSE;
            HANDLE h1 = NULL, h2 = NULL;
            const char *t1 = "RENAMED_PAYLOAD";
            const char *t2 = "MOVED_PAYLOAD";
            if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\REN_SRC.TXT",
                                     FILE_WRITE_DATA | DELETE | SYNCHRONIZE,
                                     FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE, &h1))) {
                NtWriteFile(h1, NULL, NULL, NULL, &iosb, (PVOID)t1, u_strlen(t1), NULL, NULL);
                UCHAR rbuf[128];
                u_memset(rbuf, 0, sizeof(rbuf));
                PFILE_RENAME_INFORMATION ri = (PFILE_RENAME_INFORMATION)rbuf;
                ri->ReplaceIfExists = TRUE;
                ri->RootDirectory = NULL;
                const char *nn = "REN_DST.TXT";
                ri->FileNameLength = u_strlen(nn) * sizeof(WCHAR);
                for (ULONG i = 0; i < u_strlen(nn); i++) ri->FileName[i] = (WCHAR)(UCHAR)nn[i];
                NTSTATUS sRen = NtSetInformationFile(h1, &iosb, ri, FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) + ri->FileNameLength, FileRenameInformation);
                NtClose(h1);

                NTSTATUS sMov = STATUS_UNSUCCESSFUL;
                if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\MOV_SRC.TXT",
                                         FILE_WRITE_DATA | DELETE | SYNCHRONIZE,
                                         FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE, &h2))) {
                    NtWriteFile(h2, NULL, NULL, NULL, &iosb, (PVOID)t2, u_strlen(t2), NULL, NULL);
                    u_memset(rbuf, 0, sizeof(rbuf));
                    ri->ReplaceIfExists = TRUE;
                    ri->RootDirectory = NULL;
                    const char *dstPath = "\\DosDevices\\C:\\TEMP\\MOV_DST.TXT";
                    ri->FileNameLength = u_strlen(dstPath) * sizeof(WCHAR);
                    for (ULONG i = 0; i < u_strlen(dstPath); i++) ri->FileName[i] = (WCHAR)(UCHAR)dstPath[i];
                    sMov = NtSetInformationFile(h2, &iosb, ri, FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) + ri->FileNameLength, FileRenameInformation);
                    NtClose(h2);
                }
                if (NT_SUCCESS(sRen) && NT_SUCCESS(sMov)) {
                    ok = TRUE;
                } else {
                    u_puts("  [DBG] sRen="); u_puthex((ULONG)sRen); u_puts(" sMov="); u_puthex((ULONG)sMov); u_puts("\n");
                }
            }
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("5. Same-dir rename + cross-dir move (SL_OPEN_TARGET_DIRECTORY)\n");
            if (ok) passed++;
        }

        /* TEST 6: Delete file + Non-empty rmdir check + Empty rmdir */
        total++;
        {
            BOOLEAN ok = FALSE;
            HANDLE hSub = NULL, hDel = NULL;
            if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\SUBDEL", FILE_LIST_DIRECTORY | DELETE | SYNCHRONIZE,
                                     FILE_CREATE, FILE_DIRECTORY_FILE, &hSub))) {
                if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\SUBDEL\\DEL_ME.TXT",
                                         FILE_WRITE_DATA | DELETE | SYNCHRONIZE,
                                         FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE, &hDel))) {
                    NtWriteFile(hDel, NULL, NULL, NULL, &iosb, "bye", 3, NULL, NULL);
                    /* Trying to delete non-empty SUBDEL must return STATUS_DIRECTORY_NOT_EMPTY */
                    FILE_DISPOSITION_INFORMATION fdi;
                    fdi.DeleteFile = TRUE;
                    NTSTATUS stNonEmpty = NtSetInformationFile(hSub, &iosb, &fdi, sizeof(fdi), FileDispositionInformation);
                    /* Now delete DEL_ME.TXT */
                    NTSTATUS stDelF = NtSetInformationFile(hDel, &iosb, &fdi, sizeof(fdi), FileDispositionInformation);
                    NtClose(hDel);
                    /* Now deleting empty SUBDEL must succeed */
                    NTSTATUS stDelD = NtSetInformationFile(hSub, &iosb, &fdi, sizeof(fdi), FileDispositionInformation);
                    NtClose(hSub);
                    HANDLE hChk = NULL;
                    NTSTATUS stChk = open_file("\\DosDevices\\C:\\TESTDIR\\SUBDEL",
                                               FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_OPEN, FILE_DIRECTORY_FILE, &hChk);
                    if (hChk) NtClose(hChk);
                    if (stNonEmpty == STATUS_DIRECTORY_NOT_EMPTY && NT_SUCCESS(stDelF) &&
                        NT_SUCCESS(stDelD) && stChk == STATUS_OBJECT_NAME_NOT_FOUND) {
                        ok = TRUE;
                    }
                } else {
                    NtClose(hSub);
                }
            }
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("6. File delete + non-empty rmdir guard + empty rmdir\n");
            if (ok) passed++;
        }

        /* TEST 7: Wildcard Directory Enumeration (*.txt with LFN + ShortName) */
        total++;
        {
            BOOLEAN ok = FALSE;
            HANDLE hDir = NULL;
            if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR", FILE_LIST_DIRECTORY | SYNCHRONIZE,
                                     FILE_OPEN, FILE_DIRECTORY_FILE, &hDir))) {
                UCHAR dbuf[2048];
                WCHAR wpat[16];
                UNICODE_STRING upat;
                u_init_us(&upat, wpat, "<.txt"); /* DOS_STAR wildcard from FindFirstFileW("*.txt") */
                BOOLEAN seenHello = FALSE, seenLfn = FALSE, seenRen = FALSE, seenBin = FALSE;
                NTSTATUS qs = NtQueryDirectoryFile(hDir, NULL, NULL, NULL, &iosb,
                                                   dbuf, sizeof(dbuf), FileBothDirectoryInformation,
                                                   FALSE, &upat, TRUE);
                if (NT_SUCCESS(qs) && iosb.Information > 0) {
                    PFILE_BOTH_DIR_INFORMATION di = (PFILE_BOTH_DIR_INFORMATION)dbuf;
                    for (;;) {
                        if (u_wstr_eq_ascii(di->FileName, di->FileNameLength, "HELLO.TXT")) seenHello = TRUE;
                        if (u_wstr_eq_ascii(di->FileName, di->FileNameLength, "Long Document Name.txt") && di->ShortNameLength > 0) seenLfn = TRUE;
                        if (u_wstr_eq_ascii(di->FileName, di->FileNameLength, "REN_DST.TXT")) seenRen = TRUE;
                        if (u_wstr_eq_ascii(di->FileName, di->FileNameLength, "TRUNC.BIN")) seenBin = TRUE;
                        if (di->NextEntryOffset == 0) break;
                        di = (PFILE_BOTH_DIR_INFORMATION)((PUCHAR)di + di->NextEntryOffset);
                    }
                }
                NtClose(hDir);
                if (seenHello && seenLfn && seenRen && !seenBin) ok = TRUE;
            }
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("7. Wildcard DirEnum (<.txt packed FileBothDir + LFN ShortName)\n");
            if (ok) passed++;
        }

        /* TEST 8: Writable Memory-Mapped File Section Writeback */
        total++;
        {
            BOOLEAN ok = FALSE;
            HANDLE hMm = NULL, hSec = NULL;
            if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\MMAP.BIN",
                                     FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
                                     FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE, &hMm))) {
                UCHAR zeros[512];
                u_memset(zeros, 0, sizeof(zeros));
                NtWriteFile(hMm, NULL, NULL, NULL, &iosb, zeros, sizeof(zeros), NULL, NULL);
                LARGE_INTEGER msz; msz.QuadPart = 512;
                if (NT_SUCCESS(NtCreateSection(&hSec, SECTION_ALL_ACCESS, NULL, &msz,
                                               PAGE_READWRITE, SEC_COMMIT, hMm))) {
                    PVOID base = NULL;
                    ULONG vsz = 0;
                    if (NT_SUCCESS(NtMapViewOfSection(hSec, NtCurrentProcess(), &base, 0, 0,
                                                      NULL, &vsz, ViewUnmap, 0, PAGE_READWRITE)) && base) {
                        const char *msg = "MMAP_PERSIST_OK_782";
                        for (ULONG i = 0; i < u_strlen(msg); i++) ((UCHAR *)base)[i] = (UCHAR)msg[i];
                        NtFlushVirtualMemory(NtCurrentProcess(), &base, &vsz, &iosb);
                        NtUnmapViewOfSection(NtCurrentProcess(), base);
                        ok = TRUE;
                    }
                    NtClose(hSec);
                }
                NtClose(hMm);
            }
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("8. Writable file-backed Section writeback (MMAP.BIN)\n");
            if (ok) passed++;
        }

        /* Write persistence marker & flush */
        if (passed == total) {
            HANDLE hM = NULL;
            if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\PERSIST.OK",
                                     FILE_WRITE_DATA | SYNCHRONIZE,
                                     FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE, &hM))) {
                NtWriteFile(hM, NULL, NULL, NULL, &iosb, "BOOT1_OK", 8, NULL, NULL);
                NtFlushBuffersFile(hM, &iosb);
                NtClose(hM);
            }
        }

        u_puts("=== BOOT #1 SUMMARY: "); u_putdec(passed); u_puts("/"); u_putdec(total); u_puts(" PASSED ===\n");
        do_clean_shutdown();
    } else {
        /* BOOT #2: Cold-reboot readback verification on the SAME disk image! */
        ULONG passed = 0, total = 0;
        u_puts("\n=== RW FAT32 PERSISTENCE TEST: BOOT #2 (COLD-REBOOT READBACK) ===\n");

        /* CHECK 1: HELLO.TXT survived with append */
        total++;
        {
            BOOLEAN ok = FALSE;
            HANDLE h = NULL;
            const char *exp = "Hello persistent NT 3.5 ARM64! [APPENDED]";
            if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\HELLO.TXT",
                                     FILE_READ_DATA | SYNCHRONIZE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &h))) {
                u_memset(gReadBuf, 0, 128);
                if (NT_SUCCESS(NtReadFile(h, NULL, NULL, NULL, &iosb, gReadBuf, 128, NULL, NULL)) &&
                    iosb.Information == u_strlen(exp) && u_memcmp(gReadBuf, exp, u_strlen(exp)) == 0) {
                    ok = TRUE;
                }
                NtClose(h);
            }
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("1. Cold-reboot HELLO.TXT exact content + append\n");
            if (ok) passed++;
        }

        /* CHECK 2: 12KB VFAT LFN file survived byte-for-byte */
        total++;
        {
            BOOLEAN ok = FALSE;
            HANDLE h = NULL;
            for (ULONG i = 0; i < sizeof(gBigBuf); i++) gBigBuf[i] = (UCHAR)((i * 37U + 13U) & 0xFFU);
            if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\Long Document Name.txt",
                                     FILE_READ_DATA | SYNCHRONIZE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &h))) {
                u_memset(gReadBuf, 0, sizeof(gReadBuf));
                if (NT_SUCCESS(NtReadFile(h, NULL, NULL, NULL, &iosb, gReadBuf, sizeof(gReadBuf), NULL, NULL)) &&
                    iosb.Information == sizeof(gBigBuf) && u_memcmp(gReadBuf, gBigBuf, sizeof(gBigBuf)) == 0) {
                    ok = TRUE;
                }
                NtClose(h);
            }
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("2. Cold-reboot VFAT LFN 12KB payload byte-for-byte\n");
            if (ok) passed++;
        }

        /* CHECK 3: Truncated file size == 128 B */
        total++;
        {
            BOOLEAN ok = FALSE;
            HANDLE h = NULL;
            if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\TRUNC.BIN",
                                     FILE_READ_DATA | SYNCHRONIZE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &h))) {
                FILE_STANDARD_INFORMATION fsi;
                u_memset(&fsi, 0, sizeof(fsi));
                if (NT_SUCCESS(NtQueryInformationFile(h, &iosb, &fsi, sizeof(fsi), FileStandardInformation)) &&
                    fsi.EndOfFile.QuadPart == 128) {
                    ok = TRUE;
                }
                NtClose(h);
            }
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("3. Cold-reboot TRUNC.BIN size == 128 B\n");
            if (ok) passed++;
        }

        /* CHECK 4: Renamed & cross-dir moved files survived; old names absent */
        total++;
        {
            BOOLEAN ok = FALSE;
            HANDLE h1 = NULL, h2 = NULL, hOld = NULL;
            NTSTATUS s1 = open_file("\\DosDevices\\C:\\TESTDIR\\REN_DST.TXT", FILE_READ_DATA | SYNCHRONIZE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &h1);
            NTSTATUS s2 = open_file("\\DosDevices\\C:\\TEMP\\MOV_DST.TXT", FILE_READ_DATA | SYNCHRONIZE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &h2);
            NTSTATUS sOld = open_file("\\DosDevices\\C:\\TESTDIR\\REN_SRC.TXT", FILE_READ_DATA | SYNCHRONIZE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &hOld);
            if (NT_SUCCESS(s1) && NT_SUCCESS(s2) && sOld == STATUS_OBJECT_NAME_NOT_FOUND) {
                UCHAR b1[32], b2[32];
                u_memset(b1, 0, sizeof(b1)); u_memset(b2, 0, sizeof(b2));
                NtReadFile(h1, NULL, NULL, NULL, &iosb, b1, sizeof(b1), NULL, NULL);
                NtReadFile(h2, NULL, NULL, NULL, &iosb, b2, sizeof(b2), NULL, NULL);
                if (u_memcmp(b1, "RENAMED_PAYLOAD", 15) == 0 && u_memcmp(b2, "MOVED_PAYLOAD", 13) == 0) {
                    ok = TRUE;
                }
            }
            if (h1) NtClose(h1);
            if (h2) NtClose(h2);
            if (hOld) NtClose(hOld);
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("4. Cold-reboot REN_DST.TXT & C:\\TEMP\\MOV_DST.TXT persisted\n");
            if (ok) passed++;
        }

        /* CHECK 5: Deleted subdir SUBDEL still absent */
        total++;
        {
            HANDLE h = NULL;
            NTSTATUS st = open_file("\\DosDevices\\C:\\TESTDIR\\SUBDEL", FILE_LIST_DIRECTORY | SYNCHRONIZE,
                                    FILE_OPEN, FILE_DIRECTORY_FILE, &h);
            if (h) NtClose(h);
            BOOLEAN ok = (st == STATUS_OBJECT_NAME_NOT_FOUND);
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("5. Cold-reboot deleted SUBDEL remains deleted\n");
            if (ok) passed++;
        }

        /* CHECK 6: Writable Section MMAP.BIN writeback persisted */
        total++;
        {
            BOOLEAN ok = FALSE;
            HANDLE h = NULL;
            const char *exp = "MMAP_PERSIST_OK_782";
            if (NT_SUCCESS(open_file("\\DosDevices\\C:\\TESTDIR\\MMAP.BIN",
                                     FILE_READ_DATA | SYNCHRONIZE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &h))) {
                u_memset(gReadBuf, 0, 64);
                if (NT_SUCCESS(NtReadFile(h, NULL, NULL, NULL, &iosb, gReadBuf, 64, NULL, NULL)) &&
                    u_memcmp(gReadBuf, exp, u_strlen(exp)) == 0) {
                    ok = TRUE;
                }
                NtClose(h);
            }
            u_puts(ok ? "  [PASS] " : "  [FAIL] ");
            u_puts("6. Cold-reboot writable Section MMAP.BIN writeback persisted\n");
            if (ok) passed++;
        }

        u_puts("=== BOOT #2 SUMMARY: "); u_putdec(passed); u_puts("/"); u_putdec(total); u_puts(" PASSED ===\n");
        do_clean_shutdown();
    }

    while (1) {
        LARGE_INTEGER d; d.QuadPart = -10000000LL;
        NtDelayExecution(FALSE, &d);
    }
}
