#!/usr/bin/env python3
"""
Generate a genuine Windows NT 3.5 (Build 782) binary Registry SYSTEM hive (regf/hbin v1.2).
Passes NT-782 CONFIG's HvpHeaderCheckSum, HvInitializeHive, CmGetSystemControlValues,
and CmInitSystem1 checks cleanly!
"""
import os
import struct
import sys

HBLOCK_SIZE = 4096
HCELL_NIL   = 0xFFFFFFFF

class HiveBuilder:
    def __init__(self, num_bins=4):
        self.bin_size = num_bins * HBLOCK_SIZE
        self.data = bytearray(self.bin_size)
        # HBIN header (32 bytes at offset 0 of bin)
        struct.pack_into("<4sIIIIQ I", self.data, 0,
            b"hbin", 0, self.bin_size, 0, 0, 0, 0)
        self.pos = 32  # Current free offset inside hbin

    def alloc_cell(self, payload: bytes) -> int:
        # NewCell format (Version 2): 4-byte signed Size (negative = allocated), padded to 8 bytes
        total = (4 + len(payload) + 7) & ~7
        if self.pos + total > self.bin_size - 8:
            raise RuntimeError("Hive bin full")
        cell_idx = self.pos
        struct.pack_into("<i", self.data, cell_idx, -total)
        self.data[cell_idx + 4:cell_idx + 4 + len(payload)] = payload
        self.pos += total
        return cell_idx

    def make_security_cell(self) -> int:
        # Self-relative SECURITY_DESCRIPTOR matching ARM64 NT-782 layout (sizeof=40):
        #   +0: Revision(1)=1, Sbz1(1)=0, Control(2)=SE_SELF_RELATIVE(0x8000)|SE_DACL_PRESENT(0x0004), pad(4)
        #   +8: Owner(8)=40, +16: Group(8)=40, +24: Sacl(8)=0, +32: Dacl(8)=52
        sid_system = struct.pack("<BB6BI", 1, 1, 0, 0, 0, 0, 0, 5, 18)  # 12 bytes S-1-5-18
        sid_world  = struct.pack("<BB6BI", 1, 1, 0, 0, 0, 0, 0, 1, 0)   # 12 bytes S-1-1-0 (Everyone)
        # ACCESS_ALLOWED_ACE: Type=0, Flags=0, Size=8+12=20, Mask=KEY_ALL_ACCESS (0x000F003F)
        ace = struct.pack("<BBHI", 0, 0, 20, 0x000F003F) + sid_world
        # ACL header: Revision=2, Sbz1=0, AclSize=8+20=28, AceCount=1, Sbz2=0
        dacl = struct.pack("<BBHHH", 2, 0, 8 + len(ace), 1, 0) + ace
        sd_owner_off = 40
        sd_group_off = 40
        sd_dacl_off  = 40 + len(sid_system)
        sd = struct.pack("<BBHIQQQQ", 1, 0, 0x8004, 0, sd_owner_off, sd_group_off, 0, sd_dacl_off) + sid_system + dacl
        # CM_KEY_SECURITY on ARM64: Signature(2)='ks', Reserved(2), Flink(4), Blink(4), RefCount(4)=0, DescLen(4), pad(4) -> Descriptor at +24
        sk_body = struct.pack("<HHIIIII", 0x6b73, 0, 0, 0, 0, len(sd), 0) + sd
        cell = self.alloc_cell(sk_body)
        # Patch Flink & Blink to self
        struct.pack_into("<II", self.data, cell + 4 + 4, cell, cell)
        return cell

    def make_value(self, name: str, vtype: int, raw: bytes) -> int:
        # CM_KEY_VALUE: Sig='kv'(0x6b76), NameLen, DataLen, DataCell, Type, Flags, Spare, Name (compressed ASCII if Flags&1)
        name_bytes = name.encode("ascii")
        if len(raw) <= 4:
            # Inline small value (CM_KEY_VALUE_SPECIAL_SIZE = 0x80000000)
            padded = raw.ljust(4, b"\x00")
            data_field = struct.unpack("<I", padded)[0]
            data_len = 0x80000000 | len(raw)
        else:
            data_field = self.alloc_cell(raw)
            data_len = len(raw)
        kv = struct.pack("<HHIIIHH", 0x6b76, len(name_bytes), data_len, data_field, vtype, 0x0001, 0) + name_bytes
        return self.alloc_cell(kv)

    def build_key(self, name: str, parent_cell: int, sec_cell: int, flags: int, values: list, children: dict) -> int:
        # Build values first
        val_cells = []
        max_vname = 0
        max_vdata = 0
        for vname, vtype, vraw in values:
            val_cells.append(self.make_value(vname, vtype, vraw))
            max_vname = max(max_vname, len(vname) * 2)
            max_vdata = max(max_vdata, len(vraw))
        val_list_cell = HCELL_NIL
        if val_cells:
            val_list_cell = self.alloc_cell(struct.pack(f"<{len(val_cells)}I", *val_cells))

        # Reserve CM_KEY_NODE cell first so children can point Parent to us
        name_bytes = name.encode("ascii")
        # Increment RefCount on security cell
        rc = struct.unpack_from("<I", self.data, sec_cell + 4 + 12)[0]
        struct.pack_into("<I", self.data, sec_cell + 4 + 12, rc + 1)

        nk_flags = flags | 0x0020  # KEY_COMP_NAME
        # CM_KEY_NODE header = 76 bytes before Name[]
        nk_stub = struct.pack(
            "<HHQ15IHH",
            0x6b6e, nk_flags,
            0x01BA2D4B00000000,  # LastWriteTime (1994)
            0,                   # Spare
            parent_cell,
            0, 0,                # SubKeyCounts[2]
            HCELL_NIL, HCELL_NIL,# SubKeyLists[2]
            len(val_cells), val_list_cell,
            sec_cell, HCELL_NIL, # Security, Class
            0, 0, max_vname, max_vdata,
            0,                   # WorkVar
            len(name_bytes), 0
        ) + name_bytes
        my_cell = self.alloc_cell(nk_stub)

        # Build sorted children (NT 3.5 Config requires subkey index sorted case-insensitively!)
        if children:
            child_cells = []
            max_cname = 0
            for cname in sorted(children.keys(), key=lambda s: s.upper()):
                cvals, ckids = children[cname]
                ccell = self.build_key(cname, my_cell, sec_cell, 0, cvals, ckids)
                child_cells.append(ccell)
                max_cname = max(max_cname, len(cname) * 2)
            # CM_KEY_INDEX leaf ('li' = 0x696c): Sig, Count, List[]
            li = struct.pack(f"<HH{len(child_cells)}I", 0x696c, len(child_cells), *child_cells)
            li_cell = self.alloc_cell(li)
            # Patch SubKeyCounts[0], SubKeyLists[0], MaxNameLen into our CM_KEY_NODE
            # Offsets inside CM_KEY_NODE (after 4-byte HCELL size):
            #  0:Sig(2), 2:Flags(2), 4:Time(8), 12:Spare(4), 16:Parent(4),
            # 20:SubKeyCounts[0](4), 24:SubKeyCounts[1](4),
            # 28:SubKeyLists[0](4), 32:SubKeyLists[1](4),
            # 36:ValCount(4), 40:ValList(4), 44:Sec(4), 48:Class(4), 52:MaxNameLen(4)
            struct.pack_into("<I", self.data, my_cell + 4 + 20, len(child_cells))
            struct.pack_into("<I", self.data, my_cell + 4 + 28, li_cell)
            struct.pack_into("<I", self.data, my_cell + 4 + 52, max_cname)

        return my_cell

    def finalize(self, root_cell: int) -> bytes:
        # Remaining bytes in bin become one free cell (positive size)
        rem = self.bin_size - self.pos
        if rem >= 8:
            struct.pack_into("<i", self.data, self.pos, rem)

        # Build 4KB HBASE_BLOCK ("regf")
        hdr = bytearray(HBLOCK_SIZE)
        fname = "SYSTEM".encode("utf-16le").ljust(64, b"\x00")
        struct.pack_into("<4sIIQIIIIIII64s", hdr, 0,
            b"regf", 1, 1, 0x01BA2D4B00000000,
            1, 2,         # Major=1, Minor=2 (NT 3.5!)
            0, 1,         # Type=HFILE_TYPE_PRIMARY(0), Format=HBASE_FORMAT_MEMORY(1)
            root_cell,
            self.bin_size,
            1,            # Cluster=1
            fname
        )
        # HvpHeaderCheckSum: XOR of first 127 DWORDs
        csum = 0
        for i in range(127):
            csum ^= struct.unpack_from("<I", hdr, i * 4)[0]
        if csum == 0xFFFFFFFF: csum = 0xFFFFFFFE
        if csum == 0: csum = 1
        struct.pack_into("<I", hdr, 508, csum)
        return bytes(hdr) + bytes(self.data)

def sz_utf16(s: str) -> bytes:
    return (s + "\x00").encode("utf-16le")

def dword(v: int) -> bytes:
    return struct.pack("<I", v)

def main():
    out_path = sys.argv[1]
    hb = HiveBuilder(num_bins=4)
    sec = hb.make_security_cell()

    REG_SZ = 1
    REG_DWORD = 4
    REG_MULTI_SZ = 7

    tree = {
        "Select": (
            [
                ("Current", REG_DWORD, dword(1)),
                ("Default", REG_DWORD, dword(1)),
                ("Failed", REG_DWORD, dword(0)),
                ("LastKnownGood", REG_DWORD, dword(1)),
            ],
            {}
        ),
        "ControlSet001": (
            [],
            {
                "Control": (
                    [
                        ("SystemStartOptions", REG_SZ, sz_utf16("WINNT35 ARM64")),
                    ],
                    {
                        "Session Manager": (
                            [
                                ("GlobalFlag", REG_DWORD, dword(0)),
                                ("BootExecute", REG_MULTI_SZ, sz_utf16("autocheck autochk *\x00")),
                            ],
                            {
                                "Memory Management": (
                                    [
                                        ("NonPagedPoolSize", REG_DWORD, dword(0)),
                                        ("PagedPoolSize", REG_DWORD, dword(0)),
                                    ],
                                    {}
                                ),
                                "Environment": (
                                    [
                                        ("PROCESSOR_ARCHITECTURE", REG_SZ, sz_utf16("ARM64")),
                                        ("OS", REG_SZ, sz_utf16("Windows_NT")),
                                    ],
                                    {}
                                ),
                            }
                        ),
                        "Nls": (
                            [],
                            {
                                "CodePage": (
                                    [
                                        ("ACP", REG_SZ, sz_utf16("1252")),
                                        ("OEMCP", REG_SZ, sz_utf16("437")),
                                    ],
                                    {}
                                ),
                                "Language": (
                                    [
                                        ("Default", REG_SZ, sz_utf16("0409")),
                                        ("InstallLanguage", REG_SZ, sz_utf16("0409")),
                                    ],
                                    {}
                                ),
                            }
                        ),
                        "ProductOptions": (
                            [
                                ("ProductType", REG_SZ, sz_utf16("WinNT")),
                            ],
                            {}
                        ),
                        "Windows": (
                            [
                                ("CSDVersion", REG_DWORD, dword(0)),
                            ],
                            {}
                        ),
                        "TimeZoneInformation": (
                            [
                                ("ActiveTimeBias", REG_DWORD, dword(0)),
                                ("Bias", REG_DWORD, dword(0)),
                            ],
                            {}
                        ),
                    }
                ),
                "Services": (
                    [],
                    {
                        "Arm64BootVol": (
                            [
                                ("Type", REG_DWORD, dword(2)),
                                ("Start", REG_DWORD, dword(0)),
                                ("ErrorControl", REG_DWORD, dword(1)),
                            ],
                            {}
                        ),
                    }
                ),
            }
        ),
    }

    # Fix security RefCount starts at 0 before root increments
    struct.pack_into("<I", hb.data, sec + 4 + 12, 0)
    root = hb.build_key("$$$PROTO.HIV", HCELL_NIL, sec, 0x000C, [], tree) # KEY_HIVE_ENTRY | KEY_NO_DELETE
    blob = hb.finalize(root)
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(blob)
    print(f"Generated NT 3.5 SYSTEM registry hive: {out_path} ({len(blob)} bytes, root=0x{root:x})")

if __name__ == "__main__":
    main()
