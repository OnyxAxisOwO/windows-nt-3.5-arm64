#!/usr/bin/env python3
"""
Generate bugcodes.h, msg00001.bin (Windows MESSAGE_RESOURCE_DATA), and
ntoskrnl_msg.rc directly from NT-782/PRIVATE/NTOS/NLS/BUGCODES.MC.
"""
import os
import re
import struct
import sys

def parse_mc(mc_path):
    severities = {"Fatal": 0, "None": 1}
    facilities = {"Kernel": 0}
    messages = []  # list of (code, symname, text)
    cur_id = 0
    cur_sev = 0
    cur_fac = 0
    cur_sym = None
    in_text = False
    text_lines = []

    in_sev = False
    in_fac = False
    with open(mc_path, "r", encoding="latin-1") as f:
        for raw_line in f:
            line = raw_line.rstrip("\r\n")
            if in_text:
                if line.strip() == ".":
                    text = "\r\n".join(text_lines) + "\r\n" if text_lines else "\r\n"
                    code = ((cur_sev & 0x3) << 30) | ((cur_fac & 0xFFF) << 16) | (cur_id & 0xFFFF)
                    messages.append((code, cur_sym, text))
                    in_text = False
                    text_lines = []
                    cur_sym = None
                else:
                    text_lines.append(line)
                continue

            s = line.strip()
            if not s or s.startswith(";"):
                continue

            if in_sev or s.startswith("SeverityNames="):
                for m in re.finditer(r"(\w+)\s*=\s*(0x[0-9a-fA-F]+|\d+)", s):
                    severities[m.group(1)] = int(m.group(2), 0)
                in_sev = "(" in s and ")" not in s if not in_sev else ")" not in s
                continue
            if in_fac or s.startswith("FacilityNames="):
                for m in re.finditer(r"(\w+)\s*=\s*(0x[0-9a-fA-F]+|\d+)", s):
                    facilities[m.group(1)] = int(m.group(2), 0)
                in_fac = "(" in s and ")" not in s if not in_fac else ")" not in s
                continue

            if s.startswith("MessageId="):
                m_id = re.search(r"MessageId\s*=\s*(\+?\s*(?:0x[0-9a-fA-F]+|\d+))?", s)
                if m_id and m_id.group(1):
                    val = m_id.group(1).strip()
                    if val.startswith("+"):
                        cur_id += int(val[1:].strip(), 0)
                    else:
                        cur_id = int(val, 0)
                else:
                    cur_id += 1
                m_fac = re.search(r"Facility\s*=\s*(\w+)", s)
                if m_fac:
                    cur_fac = facilities.get(m_fac.group(1), 0)
                m_sev = re.search(r"Severity\s*=\s*(\w+)", s)
                if m_sev:
                    cur_sev = severities.get(m_sev.group(1), 0)
                m_sym = re.search(r"SymbolicName\s*=\s*(\w+)", s)
                if m_sym:
                    cur_sym = m_sym.group(1)
                continue

            if s.startswith("Facility=") or s.startswith("Severity=") or s.startswith("SymbolicName="):
                m_fac = re.search(r"Facility\s*=\s*(\w+)", s)
                if m_fac:
                    cur_fac = facilities.get(m_fac.group(1), 0)
                m_sev = re.search(r"Severity\s*=\s*(\w+)", s)
                if m_sev:
                    cur_sev = severities.get(m_sev.group(1), 0)
                m_sym = re.search(r"SymbolicName\s*=\s*(\w+)", s)
                if m_sym:
                    cur_sym = m_sym.group(1)
                continue

            if s.startswith("Language="):
                in_text = True
                text_lines = []
                continue

    return messages

def build_message_resource_data(messages):
    # Sort by message ID and group into contiguous blocks
    msgs = sorted(messages, key=lambda x: x[0])
    blocks = []
    for code, sym, text in msgs:
        if blocks and blocks[-1][-1][0] + 1 == code:
            blocks[-1].append((code, sym, text))
        else:
            blocks.append([(code, sym, text)])

    # Header: ULONG NumberOfBlocks + blocks * (LowId, HighId, OffsetToEntries)
    header_size = 4 + len(blocks) * 12
    entries_blobs = []
    block_headers = []
    cur_off = header_size
    for blk in blocks:
        low_id = blk[0][0]
        high_id = blk[-1][0]
        block_headers.append((low_id, high_id, cur_off))
        blob = bytearray()
        for code, sym, text in blk:
            # ANSI message entry (Flags = 0)
            raw = text.encode("latin-1") + b"\x00"
            # Pad to 4-byte boundary (entry header is 4 bytes: USHORT Length, USHORT Flags)
            entry_len = (4 + len(raw) + 3) & ~3
            pad = entry_len - (4 + len(raw))
            blob += struct.pack("<HH", entry_len, 0) + raw + (b"\x00" * pad)
        entries_blobs.append(bytes(blob))
        cur_off += len(blob)

    out = bytearray()
    out += struct.pack("<I", len(blocks))
    for low_id, high_id, off in block_headers:
        out += struct.pack("<III", low_id, high_id, off)
    for blob in entries_blobs:
        out += blob
    return bytes(out)

def main():
    if len(sys.argv) != 4:
        print("Usage: gen_bugcodes.py <BUGCODES.MC> <out_bugcodes.h> <out_msg00001.bin>")
        sys.exit(1)

    mc_path, out_h, out_bin = sys.argv[1], sys.argv[2], sys.argv[3]
    messages = parse_mc(mc_path)
    os.makedirs(os.path.dirname(out_h), exist_ok=True)
    os.makedirs(os.path.dirname(out_bin), exist_ok=True)

    guard = "_" + os.path.splitext(os.path.basename(out_h))[0].upper() + "_"
    with open(out_h, "w", encoding="ascii") as f:
        f.write(f"/* Auto-generated from {os.path.basename(mc_path)} */\n")
        f.write(f"#ifndef {guard}\n#define {guard}\n\n")
        for code, sym, text in messages:
            if sym:
                f.write(f"#define {sym:48s} ((ULONG)0x{code:08X}L)\n")
        f.write(f"\n#endif /* {guard} */\n")

    blob = build_message_resource_data(messages)
    with open(out_bin, "wb") as f:
        f.write(blob)

    rc_path = os.path.join(os.path.dirname(out_bin), "ntoskrnl_msg.rc")
    with open(rc_path, "w", encoding="ascii") as f:
        f.write("LANGUAGE 0x9, 0x1\n")
        f.write(f'1 11 "{os.path.basename(out_bin)}"\n')

    print(f"Generated {len(messages)} bugcodes -> {out_h}, {out_bin} ({len(blob)} bytes)")

if __name__ == "__main__":
    main()
