#!/usr/bin/env python3
"""
Create a bootable GPT + FAT32 disk image (EFI System Partition) without root.
Supports VFAT Long File Names (LFN) + 8.3 short aliases, arbitrary directory
trees (EFI/BOOT/BOOTAA64.EFI, NT/SYSTEM32/..., TEMP/), and volume label NT35_ARM64.
"""
import os
import struct
import sys
import uuid
import zlib

SECTOR = 512
VALID_83_EXTRA = set("!#$%&'()-@^_`{}~")

def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF

def is_valid_83_char(ch: str) -> bool:
    return ("A" <= ch <= "Z") or ("0" <= ch <= "9") or (ch in VALID_83_EXTRA)

def try_pure_83(name: str):
    if not name or len(name) > 12:
        return None
    if name.count(".") > 1:
        return None
    if "." in name:
        base, ext = name.split(".", 1)
        if not ext:
            return None
    else:
        base, ext = name, ""
    if not base or len(base) > 8 or len(ext) > 3:
        return None
    if not all(is_valid_83_char(c) for c in base + ext):
        return None
    return (base.ljust(8, " ") + ext.ljust(3, " ")).encode("ascii")

def lfn_checksum(name83: bytes) -> int:
    s = 0
    for b in name83:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s

class Fat32Builder:
    def __init__(self, total_sectors: int, spc: int = 2, label: bytes = b"NT35_ARM64 "):
        self.total_sectors = total_sectors
        self.spc = spc
        self.label = label[:11].ljust(11, b" ")
        self.reserved_sectors = 32
        self.num_fats = 2
        data_approx = total_sectors - self.reserved_sectors
        clusters_approx = data_approx // spc
        self.fat_sectors = ((clusters_approx + 2) * 4 + SECTOR - 1) // SECTOR
        self.data_start_sector = self.reserved_sectors + self.num_fats * self.fat_sectors
        self.total_clusters = (total_sectors - self.data_start_sector) // spc
        self.fat = [0] * (self.total_clusters + 2)
        self.fat[0] = 0x0FFFFFF8
        self.fat[1] = 0x0FFFFFFF
        self.next_cluster = 2
        self.clusters = {}
        self.root_cluster = self.alloc_cluster()
        self.dir_entries = {self.root_cluster: bytearray()}
        self.used_83 = {self.root_cluster: set()}
        self.dirs = {}

    def alloc_cluster(self) -> int:
        c = self.next_cluster
        if c >= self.total_clusters + 2:
            raise RuntimeError("FAT32 image out of space")
        self.next_cluster += 1
        self.fat[c] = 0x0FFFFFFF
        self.clusters[c] = bytearray(self.spc * SECTOR)
        return c

    def write_chain(self, data: bytes) -> int:
        if not data:
            return 0
        csz = self.spc * SECTOR
        first = 0
        prev = 0
        off = 0
        while off < len(data):
            c = self.alloc_cluster()
            if first == 0:
                first = c
            if prev != 0:
                self.fat[prev] = c
            chunk = data[off:off + csz]
            self.clusters[c][:len(chunk)] = chunk
            prev = c
            off += csz
        return first

    def gen_short_83(self, parent_cluster: int, name: str) -> bytes:
        used = self.used_83.setdefault(parent_cluster, set())
        if "." in name and not name.startswith("."):
            base_raw, ext_raw = name.rsplit(".", 1)
        else:
            base_raw, ext_raw = name, ""
        base = "".join(c for c in base_raw.upper() if is_valid_83_char(c))[:8] or "FILE"
        ext = "".join(c for c in ext_raw.upper() if is_valid_83_char(c))[:3]
        cand = (base.ljust(8, " ") + ext.ljust(3, " ")).encode("ascii")
        if len(base_raw) <= 8 and len(ext_raw) <= 3 and cand not in used:
            used.add(cand)
            return cand
        for n in range(1, 10000):
            tail = f"~{n}"
            b = base[:max(1, 8 - len(tail))] + tail
            cand = (b.ljust(8, " ") + ext.ljust(3, " ")).encode("ascii")
            if cand not in used:
                used.add(cand)
                return cand
        raise RuntimeError(f"Could not allocate 8.3 alias for {name}")

    def make_dirent_with_lfn(self, parent_cluster: int, name: str, attr: int, first_cluster: int, size: int) -> bytes:
        pure = try_pure_83(name)
        out = bytearray()
        if pure is not None:
            name83 = pure
            self.used_83.setdefault(parent_cluster, set()).add(name83)
        else:
            name83 = self.gen_short_83(parent_cluster, name)
            chksum = lfn_checksum(name83)
            u16 = [ord(c) for c in name]
            n_ents = (len(u16) + 12) // 13
            for seq in range(n_ents, 0, -1):
                ord_byte = seq | (0x40 if seq == n_ents else 0)
                base = (seq - 1) * 13
                chunk = []
                for k in range(13):
                    idx = base + k
                    if idx < len(u16):
                        chunk.append(u16[idx])
                    elif idx == len(u16):
                        chunk.append(0x0000)
                    else:
                        chunk.append(0xFFFF)
                out += struct.pack(
                    "<B5HBBB6HH2H",
                    ord_byte,
                    chunk[0], chunk[1], chunk[2], chunk[3], chunk[4],
                    0x0F, 0, chksum,
                    chunk[5], chunk[6], chunk[7], chunk[8], chunk[9], chunk[10],
                    0,
                    chunk[11], chunk[12]
                )

        hi = (first_cluster >> 16) & 0xFFFF
        lo = first_cluster & 0xFFFF
        dos_date = ((1994 - 1980) << 9) | (9 << 5) | 21
        dos_time = (12 << 11) | (0 << 5) | 0
        out += struct.pack(
            "<11sBBBHHHHHHHI",
            name83, attr, 0, 0,
            dos_time, dos_date, dos_date,
            hi, dos_time, dos_date,
            lo, size
        )
        return bytes(out)

    def ensure_dir(self, parts):
        cur = self.root_cluster
        for part in parts:
            key = (cur, part.upper())
            if key in self.dirs:
                cur = self.dirs[key]
            else:
                new_c = self.alloc_cluster()
                self.dirs[key] = new_c
                self.dir_entries[new_c] = bytearray()
                self.used_83[new_c] = set()
                dot = b".          " + struct.pack("<BBBHHHHHHHI", 0x10, 0, 0, 0, 0, 0, (new_c >> 16) & 0xFFFF, 0, 0, new_c & 0xFFFF, 0)
                parent_link = 0 if cur == self.root_cluster else cur
                dotdot = b"..         " + struct.pack("<BBBHHHHHHHI", 0x10, 0, 0, 0, 0, 0, (parent_link >> 16) & 0xFFFF, 0, 0, parent_link & 0xFFFF, 0)
                self.dir_entries[new_c] += dot + dotdot
                self.dir_entries[cur] += self.make_dirent_with_lfn(cur, part, 0x10, new_c, 0)
                cur = new_c
        return cur

    def add_file(self, rel_path: str, data: bytes):
        parts = [p for p in rel_path.replace("\\", "/").split("/") if p]
        parent = self.ensure_dir(parts[:-1])
        first_c = self.write_chain(data)
        self.dir_entries[parent] += self.make_dirent_with_lfn(parent, parts[-1], 0x20, first_c, len(data))

    def write_to_file(self, f, part_start_offset: int):
        """Stream FAT32 partition directly into disk file at part_start_offset (handles multi-GB fast!)."""
        csz = self.spc * SECTOR
        for start_c, blob in self.dir_entries.items():
            off = 0
            cur = start_c
            while True:
                chunk = blob[off:off + csz]
                self.clusters[cur][:len(chunk)] = chunk
                off += csz
                if off >= len(blob):
                    break
                nxt = self.alloc_cluster()
                self.fat[cur] = nxt
                cur = nxt

        # Boot Sector (BPB)
        bpb = bytearray(SECTOR)
        bpb[0:3] = b"\xEB\x58\x90"
        bpb[3:11] = b"MSDOS5.0"
        struct.pack_into("<HBHBHHBHHHII", bpb, 11,
            SECTOR, self.spc, self.reserved_sectors, self.num_fats,
            0, 0, 0xF8, 0, 63, 255, 2048, self.total_sectors)
        struct.pack_into("<IHHIHH12sBBBI11s8s", bpb, 36,
            self.fat_sectors, 0, 0, self.root_cluster, 1, 6,
            b"\x00" * 12, 0x80, 0, 0x29, 0x19940921,
            self.label, b"FAT32   ")
        bpb[510:512] = b"\x55\xAA"
        f.seek(part_start_offset)
        f.write(bpb)
        f.seek(part_start_offset + 6 * SECTOR)
        f.write(bpb)

        # FSInfo Sector
        fsi = bytearray(SECTOR)
        struct.pack_into("<I", fsi, 0, 0x41615252)
        struct.pack_into("<I", fsi, 484, 0x61417272)
        free_cnt = (self.total_clusters + 2) - self.next_cluster
        struct.pack_into("<II", fsi, 488, free_cnt, self.next_cluster)
        fsi[510:512] = b"\x55\xAA"
        f.seek(part_start_offset + SECTOR)
        f.write(fsi)
        f.seek(part_start_offset + 7 * SECTOR)
        f.write(fsi)

        # FAT tables
        fat_bytes = bytearray(self.fat_sectors * SECTOR)
        for i, val in enumerate(self.fat):
            struct.pack_into("<I", fat_bytes, i * 4, val)
        for fidx in range(self.num_fats):
            off = (self.reserved_sectors + fidx * self.fat_sectors) * SECTOR
            f.seek(part_start_offset + off)
            f.write(fat_bytes)

        # Data clusters (written in sorted order for sequential host I/O)
        for c in sorted(self.clusters.keys()):
            sec = self.data_start_sector + (c - 2) * self.spc
            f.seek(part_start_offset + sec * SECTOR)
            f.write(self.clusters[c])

    def finalize(self) -> bytearray:
        csz = self.spc * SECTOR
        for start_c, blob in self.dir_entries.items():
            off = 0
            cur = start_c
            while True:
                chunk = blob[off:off + csz]
                self.clusters[cur][:len(chunk)] = chunk
                off += csz
                if off >= len(blob):
                    break
                nxt = self.alloc_cluster()
                self.fat[cur] = nxt
                cur = nxt

        img = bytearray(self.total_sectors * SECTOR)

        # Boot Sector (BPB)
        bpb = bytearray(SECTOR)
        bpb[0:3] = b"\xEB\x58\x90"
        bpb[3:11] = b"MSDOS5.0"
        struct.pack_into("<HBHBHHBHHHII", bpb, 11,
            SECTOR, self.spc, self.reserved_sectors, self.num_fats,
            0, 0, 0xF8, 0, 63, 255, 2048, self.total_sectors)
        struct.pack_into("<IHHIHH12sBBBI11s8s", bpb, 36,
            self.fat_sectors, 0, 0, self.root_cluster, 1, 6,
            b"\x00" * 12, 0x80, 0, 0x29, 0x19940921,
            self.label, b"FAT32   ")
        bpb[510:512] = b"\x55\xAA"
        img[0:SECTOR] = bpb
        img[6 * SECTOR:7 * SECTOR] = bpb

        # FSInfo Sector
        fsi = bytearray(SECTOR)
        struct.pack_into("<I", fsi, 0, 0x41615252)
        struct.pack_into("<I", fsi, 484, 0x61417272)
        free_cnt = (self.total_clusters + 2) - self.next_cluster
        struct.pack_into("<II", fsi, 488, free_cnt, self.next_cluster)
        fsi[510:512] = b"\x55\xAA"
        img[SECTOR:2 * SECTOR] = fsi
        img[7 * SECTOR:8 * SECTOR] = fsi

        # FAT tables
        fat_bytes = bytearray(self.fat_sectors * SECTOR)
        for i, val in enumerate(self.fat):
            struct.pack_into("<I", fat_bytes, i * 4, val)
        for fidx in range(self.num_fats):
            off = (self.reserved_sectors + fidx * self.fat_sectors) * SECTOR
            img[off:off + len(fat_bytes)] = fat_bytes

        # Data clusters
        for c, data in self.clusters.items():
            sec = self.data_start_sector + (c - 2) * self.spc
            off = sec * SECTOR
            img[off:off + len(data)] = data

        return img

def choose_fat32_spc(size_mb: int) -> int:
    # Ensure total_clusters >= 65525 (strict FAT32 threshold for UEFI/NT) while keeping
    # the FAT table compact (<= 2 MB) even for 512 MB - 4 GB Chromium disk images.
    if size_mb >= 2048:
        return 16  # 8 KB clusters (2 GB -> ~261k clusters, 1 MB FAT; 4 GB -> 2 MB FAT)
    if size_mb >= 300:
        return 8   # 4 KB clusters (512 MB -> ~130k clusters, 512 KB FAT; 1 GB -> 1 MB FAT)
    if size_mb >= 140:
        return 4   # 2 KB clusters (256 MB -> ~130k clusters, 512 KB FAT)
    if size_mb >= 80:
        return 2   # 1 KB clusters (128 MB -> ~129k clusters, 512 KB FAT)
    return 1

def build_gpt_disk(out_path: str, size_mb: int, files: list, dirs: list = None, extra_dirs: list = None):
    total_sectors = (size_mb * 1024 * 1024) // SECTOR
    part_start = 2048
    part_end = total_sectors - 34
    part_sectors = part_end - part_start + 1

    spc = choose_fat32_spc(size_mb)
    fat = Fat32Builder(part_sectors, spc=spc, label=b"NT35_ARM64 ")

    # Always ensure standard Windows NT TEMP directory exists on C:\
    fat.ensure_dir(["TEMP"])
    for d in (dirs or []):
        parts = [p for p in d.replace("\\", "/").split("/") if p]
        if parts:
            fat.ensure_dir(parts)

    staged_files = list(files)
    for dst_prefix, src_dir in (extra_dirs or []):
        if not os.path.isdir(src_dir):
            raise FileNotFoundError(f"TREE source directory not found: {src_dir}")
        dst_prefix_clean = dst_prefix.replace("\\", "/").strip("/")
        for root, subdirs, fnames in os.walk(src_dir):
            subdirs.sort()
            fnames.sort()
            rel_dir = os.path.relpath(root, src_dir)
            if rel_dir == ".":
                rel_dir = ""
            parts = [p for p in (dst_prefix_clean + "/" + rel_dir).replace("\\", "/").split("/") if p]
            if parts:
                fat.ensure_dir(parts)
            for fn in fnames:
                src_p = os.path.join(root, fn)
                if not os.path.isfile(src_p):
                    continue
                rel_dst = "/".join(parts + [fn])
                staged_files.append((rel_dst, src_p))

    for rel_path, src_path in staged_files:
        with open(src_path, "rb") as f:
            data = f.read()
        fat.add_file(rel_path, data)

    # Protective MBR (LBA 0)
    mbr = bytearray(SECTOR)
    struct.pack_into("<BBBBBBBBII", mbr, 446,
        0x00, 0x00, 0x02, 0x00,
        0xEE, 0xFF, 0xFF, 0xFF,
        1, min(total_sectors - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xAA"

    # GPT Partition Entries (128 entries x 128 bytes = 16384 bytes = 32 sectors)
    entries = bytearray(128 * 128)
    esp_guid = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B").bytes_le
    part_guid = uuid.UUID("35000782-A640-4E54-9350-000000000001").bytes_le
    disk_guid = uuid.UUID("35000782-A640-4E54-9350-000000000000").bytes_le
    part_name = "NT35_ARM64_SYS".encode("utf-16le").ljust(72, b"\x00")
    struct.pack_into("<16s16sQQQ72s", entries, 0,
        esp_guid, part_guid, part_start, part_end, 0, part_name)
    entries_crc = crc32(bytes(entries))

    def make_gpt_hdr(my_lba, alt_lba, entries_lba):
        hdr = bytearray(SECTOR)
        struct.pack_into("<8sIIIIQQQQ16sQIII", hdr, 0,
            b"EFI PART", 0x00010000, 92, 0, 0,
            my_lba, alt_lba, 34, total_sectors - 34,
            disk_guid, entries_lba, 128, 128, entries_crc)
        hcrc = crc32(bytes(hdr[:92]))
        struct.pack_into("<I", hdr, 16, hcrc)
        return hdr

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.truncate(total_sectors * SECTOR)
        f.seek(0)
        f.write(mbr)
        f.seek(1 * SECTOR)
        f.write(make_gpt_hdr(1, total_sectors - 1, 2))
        f.seek(2 * SECTOR)
        f.write(entries)
        fat.write_to_file(f, part_start * SECTOR)
        f.seek((total_sectors - 33) * SECTOR)
        f.write(entries)
        f.seek((total_sectors - 1) * SECTOR)
        f.write(make_gpt_hdr(total_sectors - 1, 1, total_sectors - 33))
    print(f"Created GPT+FAT32 disk image: {out_path} ({size_mb} MB, spc={spc}, {len(staged_files)} files)")

if __name__ == "__main__":
    # Usage: mkdisk.py <out.img> <size_mb> [DIR:path ...] [TREE:dest_dir=host_dir ...] [dest_path=src_path ...]
    out_img = sys.argv[1]
    size_mb = int(sys.argv[2])
    files = []
    dirs = []
    extra_dirs = []
    for arg in sys.argv[3:]:
        if arg.startswith("DIR:"):
            dirs.append(arg[4:])
        elif arg.startswith("TREE:"):
            dst, src = arg[5:].split("=", 1)
            extra_dirs.append((dst, src))
        else:
            dst, src = arg.split("=", 1)
            files.append((dst, src))
    build_gpt_disk(out_img, size_mb, files, dirs, extra_dirs)
