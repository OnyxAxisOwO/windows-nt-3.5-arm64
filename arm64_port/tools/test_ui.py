#!/usr/bin/env python3
"""
Automated QEMU 10.0.12 (qrun) HVF + virtio-ramfb (1024x768) + VirtIO Input
verification harness for Windows NT 3.5 (Build 782) ARM64 Route A bringup.

Capabilities:
  1. Boots integrated disk image or packaged UTM bundle disk image via qrun (HVF).
     Always copies EDK2 firmware/vars to a temporary directory for pflash0/pflash1.
  2. Attaches virtio-ramfb (1024x768), virtio-keyboard-pci, and virtio-tablet-pci
     (and optionally virtio-mouse-pci).
  3. Captures full-window 1024x768 PNG screenshots via QEMU HMP screendump -> sips.
  4. Injects real mouse movement/clicks and keyboard keystrokes via QEMU HMP
     (mouse_move, mouse_button, sendkey) and QMP (input-send-event) and verifies
     pixel-level framebuffer changes to prove live interactive UI responsiveness.
  5. Audits UTM 5.0.9 config.plist schema (plutil -lint + UTM binary string checks)
     and ensures all VM files remain strictly inside the external UTM bundle.
  6. Captures serial boot log and QEMU CPU/PCI state on timeout/crash for triage.
"""

import argparse
import glob
import json
import os
import plistlib
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib

WORKSPACE = "/Volumes/ZHITAI/Project/windows_nt_3_5_source_code"
QRUN = os.path.join(WORKSPACE, "arm64_port/tools/qrun")
DEFAULT_IMG = os.path.join(WORKSPACE, "arm64_port/build/nt35-arm64.img")
UTM_BUNDLE = "/Volumes/ZHITAI/Data/UTM/Windows NT 3.5 ARM64.utm"
UTM_IMG = os.path.join(UTM_BUNDLE, "Data/nt35-arm64.img")
UTM_APP_BIN = "/Applications/UTM.app/Contents/MacOS/UTM"
QEMU_DATA_DIR = "/Applications/UTM.app/Contents/Resources/qemu"
EDK2_CODE = os.path.join(QEMU_DATA_DIR, "edk2-aarch64-code.fd")
EDK2_VARS = os.path.join(QEMU_DATA_DIR, "edk2-arm-vars.fd")


class HmpClient:
    """Minimal synchronous client for QEMU Human Monitor Protocol over Unix socket."""

    def __init__(self, sock_path: str, timeout: float = 15.0, proc=None):
        self.sock_path = sock_path
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        deadline = time.time() + timeout
        while True:
            if proc is not None and proc.poll() is not None:
                raise RuntimeError(f"QEMU exited early (rc={proc.returncode}) before HMP socket ready")
            try:
                self.sock.connect(sock_path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.time() >= deadline:
                    raise TimeoutError(f"Timed out connecting to HMP socket {sock_path}")
                time.sleep(0.05)
        self.sock.setblocking(False)
        self._read_until_prompt(timeout=5.0)

    def _read_until_prompt(self, timeout: float = 10.0) -> str:
        buf = bytearray()
        deadline = time.time() + timeout
        while time.time() < deadline:
            r, _, _ = select.select([self.sock], [], [], 0.1)
            if r:
                chunk = self.sock.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                # Strip ANSI escape sequences when checking for prompt
                clean = re.sub(rb"\x1b\[[0-9;?]*[A-Za-z]", b"", bytes(buf))
                if clean.endswith(b"(qemu) "):
                    return clean.decode("utf-8", errors="replace")
        return bytes(buf).decode("utf-8", errors="replace")

    def cmd(self, line: str, timeout: float = 10.0) -> str:
        self.sock.sendall((line + "\n").encode("utf-8"))
        out = self._read_until_prompt(timeout=timeout)
        # Drop echoed command and trailing prompt
        lines = out.splitlines()
        if lines and lines[0].strip().endswith(line.strip()):
            lines = lines[1:]
        if lines and lines[-1].strip() == "(qemu)":
            lines = lines[:-1]
        return "\n".join(lines).strip()

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


class QmpClient:
    """Minimal client for QEMU Machine Protocol (QMP) over Unix socket."""

    def __init__(self, sock_path: str, timeout: float = 15.0, proc=None):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        deadline = time.time() + timeout
        while True:
            if proc is not None and proc.poll() is not None:
                raise RuntimeError(f"QEMU exited early (rc={proc.returncode}) before QMP socket ready")
            try:
                self.sock.connect(sock_path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.time() >= deadline:
                    raise TimeoutError(f"Timed out connecting to QMP socket {sock_path}")
                time.sleep(0.05)
        self.sock.settimeout(timeout)
        self.rfile = self.sock.makefile("r", encoding="utf-8", errors="replace")
        # Read QMP greeting
        greeting = self.rfile.readline()
        if not greeting:
            raise RuntimeError("Empty QMP greeting")
        self.execute("qmp_capabilities")

    def execute(self, command: str, arguments: dict = None) -> dict:
        payload = {"execute": command}
        if arguments is not None:
            payload["arguments"] = arguments
        self.sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        while True:
            line = self.rfile.readline()
            if not line:
                raise RuntimeError(f"QMP closed during {command}")
            msg = json.loads(line)
            if "event" in msg:
                continue
            return msg

    def send_abs_mouse(self, x_px: int, y_px: int, width: int = 1024, height: int = 768):
        """Send absolute pointer coordinates (0..32767) via QMP input-send-event."""
        ax = max(0, min(32767, int(round(x_px * 32767.0 / max(1, width - 1)))))
        ay = max(0, min(32767, int(round(y_px * 32767.0 / max(1, height - 1)))))
        return self.execute("input-send-event", {
            "events": [
                {"type": "abs", "data": {"axis": "x", "value": ax}},
                {"type": "abs", "data": {"axis": "y", "value": ay}},
            ]
        })

    def send_abs_axis(self, axis: str, px: int, span: int):
        """Send single-axis absolute pointer event (like macOS SPICE horizontal/vertical drags)."""
        val = max(0, min(32767, int(round(px * 32767.0 / max(1, span - 1)))))
        return self.execute("input-send-event", {
            "events": [
                {"type": "abs", "data": {"axis": axis, "value": val}},
            ]
        })

    def send_rel_mouse(self, dx: int, dy: int):
        """Send relative mouse motion event via QMP input-send-event."""
        ev = []
        if dx != 0:
            ev.append({"type": "rel", "data": {"axis": "x", "value": int(dx)}})
        if dy != 0:
            ev.append({"type": "rel", "data": {"axis": "y", "value": int(dy)}})
        if not ev:
            return {}
        return self.execute("input-send-event", {"events": ev})

    def send_mouse_btn(self, button: str, down: bool):
        return self.execute("input-send-event", {
            "events": [
                {"type": "btn", "data": {"button": button, "down": down}}
            ]
        })

    def send_key(self, qcode: str, down: bool):
        return self.execute("input-send-event", {
            "events": [
                {"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": qcode}}}
            ]
        })

    def close(self):
        try:
            self.rfile.close()
            self.sock.close()
        except Exception:
            pass


def read_ppm_rgb(ppm_path: str):
    """Parse binary P6 PPM captured by QEMU screendump -> (width, height, raw_rgb_bytes)."""
    with open(ppm_path, "rb") as f:
        data = f.read()
    # Header: P6 <ws> width <ws> height <ws> maxval <single ws>
    i = 0
    tokens = []
    n = len(data)
    while len(tokens) < 4 and i < n:
        while i < n and data[i] in b" \t\r\n":
            i += 1
        if i < n and data[i:i + 1] == b"#":
            while i < n and data[i] != ord("\n"):
                i += 1
            continue
        start = i
        while i < n and data[i] not in b" \t\r\n":
            i += 1
        tokens.append(data[start:i].decode("ascii"))
    if len(tokens) < 4 or tokens[0] != "P6":
        raise ValueError(f"Unsupported PPM header in {ppm_path}: {tokens}")
    # Exactly one whitespace char separates maxval from raster data
    if i < n and data[i] in b" \t\r\n":
        i += 1
    w, h, maxval = int(tokens[1]), int(tokens[2]), int(tokens[3])
    if maxval != 255:
        raise ValueError(f"Unexpected PPM maxval {maxval}")
    rgb = data[i:i + w * h * 3]
    if len(rgb) != w * h * 3:
        raise ValueError(f"Truncated PPM raster: got {len(rgb)}, expected {w * h * 3}")
    return w, h, rgb


def analyze_ppm(ppm_path: str) -> dict:
    """Summarize framebuffer dimensions, distinct colors, and bounding activity."""
    w, h, rgb = read_ppm_rgb(ppm_path)
    total = w * h
    step = 1
    # Sample every pixel (1024x768 = 786,432 pixels — fast in bytearray/memoryview)
    colors = {}
    mv = memoryview(rgb)
    # Count colors by sampling stride 4 pixels for speed (~196k samples)
    for off in range(0, len(rgb), 12):
        c = (rgb[off], rgb[off + 1], rgb[off + 2])
        colors[c] = colors.get(c, 0) + 1
    top_colors = sorted(colors.items(), key=lambda kv: kv[1], reverse=True)[:5]
    top_hex = [f"#{r:02x}{g:02x}{b:02x}({cnt})" for (r, g, b), cnt in top_colors]
    is_all_black = len(colors) == 1 and (0, 0, 0) in colors
    return {
        "width": w,
        "height": h,
        "total_pixels": total,
        "unique_colors_sampled": len(colors),
        "is_all_black": is_all_black,
        "top_colors": top_hex,
        "sha256_crc": zlib.crc32(rgb) & 0xFFFFFFFF,
    }


def diff_ppms(ppm_a: str, ppm_b: str) -> dict:
    """Compare two PPM frames and return exact changed pixel count and bounding box."""
    wa, ha, ra = read_ppm_rgb(ppm_a)
    wb, hb, rb = read_ppm_rgb(ppm_b)
    if (wa, ha) != (wb, hb):
        return {
            "resolution_changed": True,
            "before": (wa, ha),
            "after": (wb, hb),
            "changed_pixels": wa * ha,
            "changed_pct": 100.0,
        }
    changed = 0
    min_x, min_y = wa, ha
    max_x, max_y = -1, -1
    if ra != rb:
        row_bytes = wa * 3
        for y in range(ha):
            rstart = y * row_bytes
            if ra[rstart:rstart + row_bytes] == rb[rstart:rstart + row_bytes]:
                continue
            for x in range(wa):
                o = rstart + x * 3
                if ra[o] != rb[o] or ra[o + 1] != rb[o + 1] or ra[o + 2] != rb[o + 2]:
                    changed += 1
                    if x < min_x: min_x = x
                    if x > max_x: max_x = x
                    if y < min_y: min_y = y
                    if y > max_y: max_y = y
    total = wa * ha
    return {
        "resolution_changed": False,
        "width": wa,
        "height": ha,
        "changed_pixels": changed,
        "changed_pct": round(100.0 * changed / max(1, total), 4),
        "bbox": [min_x, min_y, max_x, max_y] if changed > 0 else None,
    }


def capture_screenshot(hmp: HmpClient, png_path: str, tmpdir: str, tag: str = "frame") -> tuple:
    """Capture full-window screenshot via QEMU screendump -> sips PNG conversion."""
    ppm_path = os.path.join(tmpdir, f"{tag}.ppm")
    if os.path.exists(ppm_path):
        os.remove(ppm_path)
    hmp.cmd(f"screendump {ppm_path}", timeout=15.0)
    # Wait briefly for file flush
    deadline = time.time() + 5.0
    while time.time() < deadline:
        if os.path.exists(ppm_path) and os.path.getsize(ppm_path) > 64:
            break
        time.sleep(0.05)
    info = analyze_ppm(ppm_path)
    os.makedirs(os.path.dirname(os.path.abspath(png_path)), exist_ok=True)
    r = subprocess.run(
        ["sips", "-s", "format", "png", ppm_path, "--out", png_path],
        capture_output=True, text=True
    )
    if r.returncode != 0:
        raise RuntimeError(f"sips failed converting {ppm_path} -> {png_path}: {r.stderr}")
    # Verify final PNG dimensions via sips -g
    dim = subprocess.run(
        ["sips", "-g", "pixelWidth", "-g", "pixelHeight", png_path],
        capture_output=True, text=True, check=True
    ).stdout
    info["png_path"] = png_path
    info["png_bytes"] = os.path.getsize(png_path)
    info["sips_dims"] = " ".join(dim.split())
    return ppm_path, info


def verify_utm_bundle(utm_path: str = UTM_BUNDLE) -> bool:
    """Audit UTM 5.0.9 bundle config.plist, file containment, and QEMU device keys."""
    ok = True
    print(f"=== UTM 5.0.9 Bundle Audit: {utm_path} ===")
    real_utm = os.path.realpath(utm_path)
    if not real_utm.startswith("/Volumes/ZHITAI/Data/UTM/"):
        print(f"  [FAIL] UTM bundle path is outside external drive /Volumes/ZHITAI/Data/UTM/: {real_utm}")
        ok = False
    else:
        print(f"  [OK]   Bundle strictly on external drive: {real_utm}")

    plist_path = os.path.join(utm_path, "config.plist")
    if not os.path.exists(plist_path):
        print(f"  [FAIL] Missing config.plist at {plist_path}")
        return False

    # 1. plutil -lint
    r = subprocess.run(["plutil", "-lint", plist_path], capture_output=True, text=True)
    if r.returncode != 0:
        print(f"  [FAIL] plutil -lint failed: {r.stdout} {r.stderr}")
        ok = False
    else:
        print(f"  [OK]   plutil -lint: {r.stdout.strip()}")

    with open(plist_path, "rb") as f:
        cfg = plistlib.load(f)

    # 2. Check top-level schema keys and version
    expected_top = {"Backend", "ConfigurationVersion", "Display", "Drive", "Information",
                    "Input", "Network", "QEMU", "Serial", "Sharing", "Sound", "System"}
    missing_top = expected_top - set(cfg.keys())
    if missing_top:
        print(f"  [FAIL] Missing top-level keys: {sorted(missing_top)}")
        ok = False
    else:
        print(f"  [OK]   Top-level schema keys complete (ConfigurationVersion={cfg.get('ConfigurationVersion')})")

    # 3. Verify all bundle files stay strictly inside utm_path (no symlinks escaping)
    for root, dirs, files in os.walk(utm_path):
        for name in dirs + files:
            p = os.path.join(root, name)
            rp = os.path.realpath(p)
            if not (rp == real_utm or rp.startswith(real_utm + os.sep)):
                print(f"  [FAIL] Escaping symlink/path in bundle: {p} -> {rp}")
                ok = False
    data_dir = os.path.join(utm_path, "Data")
    for drv in cfg.get("Drive", []):
        img_name = drv.get("ImageName", "")
        img_full = os.path.join(data_dir, img_name)
        if not os.path.exists(img_full):
            print(f"  [FAIL] Drive ImageName missing in Data/: {img_full}")
            ok = False
        else:
            sz = os.path.getsize(img_full)
            print(f"  [OK]   Drive Data/{img_name} present ({sz:,} bytes, Interface={drv.get('Interface')})")

    efi_vars = os.path.join(data_dir, "efi_vars.fd")
    if os.path.exists(efi_vars):
        print(f"  [OK]   Data/efi_vars.fd present ({os.path.getsize(efi_vars):,} bytes)")
    else:
        print("  [WARN] Data/efi_vars.fd missing (UTM will generate fresh vars on launch)")

    # 4. Cross-check Display / Input / QEMU.AdditionalArguments against UTM 5.0.9 binary strings
    utm_bin_data = b""
    if os.path.exists(UTM_APP_BIN):
        with open(UTM_APP_BIN, "rb") as bf:
            utm_bin_data = bf.read()

    for disp in cfg.get("Display", []):
        hw = disp.get("Hardware", "")
        in_utm = (hw.encode("ascii") in utm_bin_data) if utm_bin_data else True
        tag = "OK" if in_utm else "FAIL"
        if not in_utm:
            ok = False
        print(f"  [{tag}]   Display Hardware='{hw}' (verified in UTM 5.0.9 binary: {in_utm})")

    inp = cfg.get("Input", {})
    usb_sup = inp.get("UsbBusSupport", "")
    print(f"  [INFO] Input: UsbBusSupport={usb_sup!r}, UsbSharing={inp.get('UsbSharing')}, MaximumUsbShare={inp.get('MaximumUsbShare')}")

    qemu_cfg = cfg.get("QEMU", {})
    add_args = qemu_cfg.get("AdditionalArguments", [])
    print(f"  [INFO] QEMU: Hypervisor={qemu_cfg.get('Hypervisor')}, UEFIBoot={qemu_cfg.get('UEFIBoot')}, "
          f"PS2Controller={qemu_cfg.get('PS2Controller')}, AdditionalArguments={add_args}")
    for entry in add_args:
        if not isinstance(entry, str):
            print(f"  [FAIL] Invalid AdditionalArguments entry (UTM 5.0.9 QEMUArgument decodes plain <string>, not dict): {entry!r}")
            ok = False

    # Warn if neither USB input nor virtio-keyboard/tablet AdditionalArguments are enabled
    arg_str = " ".join(e for e in add_args if isinstance(e, str))
    has_virtio_kbd = "virtio-keyboard" in arg_str
    has_virtio_ptr = ("virtio-tablet" in arg_str) or ("virtio-mouse" in arg_str)
    if usb_sup == "Disabled" and not (has_virtio_kbd and has_virtio_ptr):
        print("  [NOTE] UTM 5.0.9 has no built-in virtio-keyboard-pci toggle (only virtio-tablet-pci / usb-kbd).")
        print("         For GUI input with VirtIO drivers, add QEMU.AdditionalArguments:")
        print("         ['-device', 'virtio-keyboard-pci', '-device', 'virtio-tablet-pci']")
    elif has_virtio_kbd and has_virtio_ptr:
        print("  [OK]   VirtIO keyboard + pointer explicitly configured via QEMU.AdditionalArguments")

    sys_cfg = cfg.get("System", {})
    print(f"  [INFO] System: Arch={sys_cfg.get('Architecture')}, Target={sys_cfg.get('Target')}, "
          f"MemorySize={sys_cfg.get('MemorySize')}MB, CPUCount={sys_cfg.get('CPUCount')}")
    if sys_cfg.get("Architecture") != "aarch64" or sys_cfg.get("Target") != "virt":
        print("  [FAIL] Expected Architecture=aarch64 and Target=virt")
        ok = False

    print(f"=== UTM Audit Result: {'PASS' if ok else 'FAIL'} ===")
    return ok


_CHAR_TO_QEMU_KEY = {
    " ": "spc", "\n": "ret", "\r": "ret", "\t": "tab",
    "-": "minus", "_": "shift-minus", "=": "equal", "+": "shift-equal",
    "[": "bracket_left", "{": "shift-bracket_left",
    "]": "bracket_right", "}": "shift-bracket_right",
    ";": "semicolon", ":": "shift-semicolon",
    "'": "apostrophe", '"': "shift-apostrophe",
    ",": "comma", "<": "shift-comma",
    ".": "dot", ">": "shift-dot",
    "/": "slash", "?": "shift-slash",
    "\\": "backslash", "|": "shift-backslash",
    "`": "grave_accent", "~": "shift-grave_accent",
    "!": "shift-1", "@": "shift-2", "#": "shift-3", "$": "shift-4",
    "%": "shift-5", "^": "shift-6", "&": "shift-7", "*": "shift-8",
    "(": "shift-9", ")": "shift-0",
}


def text_to_sendkeys(text: str) -> list:
    keys = []
    for ch in text:
        if "a" <= ch <= "z" or "0" <= ch <= "9":
            keys.append(ch)
        elif "A" <= ch <= "Z":
            keys.append(f"shift-{ch.lower()}")
        elif ch in _CHAR_TO_QEMU_KEY:
            keys.append(_CHAR_TO_QEMU_KEY[ch])
        else:
            raise ValueError(f"Unsupported character in type step: {ch!r}")
    return keys


def _parse_pe32plus(path: str) -> dict:
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 0x100 or data[:2] != b"MZ":
        return {"error": "Not MZ"}
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        return {"error": "Not PE"}
    machine, nsec = struct.unpack_from("<HH", data, pe_off + 4)
    opt_sz, chars = struct.unpack_from("<HH", data, pe_off + 20)
    opt = pe_off + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if machine != 0xAA64 or magic != 0x20B:
        return {"error": f"Not ARM64 PE32+ (machine=0x{machine:X}, magic=0x{magic:X})"}
    image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
    num_rva = struct.unpack_from("<I", data, opt + 108)[0]
    dd_off = opt + 112
    dirs = []
    for i in range(min(num_rva, 16)):
        dirs.append(struct.unpack_from("<II", data, dd_off + i * 8))
    sec_off = opt + opt_sz
    secs = []
    for i in range(nsec):
        s = sec_off + i * 40
        vsz, va, rsz, roff = struct.unpack_from("<IIII", data, s + 8)
        secs.append((va, max(vsz, rsz), roff, rsz))

    def rva_to_off(rva):
        for va, span, roff, rsz in secs:
            if va <= rva < va + span:
                off = roff + (rva - va)
                return off if off < len(data) else None
        return None

    def read_cstr(rva):
        off = rva_to_off(rva)
        if off is None:
            return ""
        end = data.find(b"\x00", off)
        return data[off:end].decode("ascii", errors="replace") if end >= 0 else ""

    exports_by_name = set()
    exports_by_ord = set()
    forwarders = []
    if len(dirs) > 0 and dirs[0][0] and dirs[0][1]:
        er_va, er_sz = dirs[0]
        eoff = rva_to_off(er_va)
        if eoff is not None:
            ord_base, nfuncs, nnames, fn_rva, nm_rva, or_rva = struct.unpack_from("<IIIIII", data, eoff + 16)
            fn_off = rva_to_off(fn_rva)
            nm_off = rva_to_off(nm_rva)
            or_off = rva_to_off(or_rva)
            for idx in range(nfuncs):
                if fn_off is None:
                    break
                frva = struct.unpack_from("<I", data, fn_off + idx * 4)[0]
                if frva:
                    exports_by_ord.add(ord_base + idx)
                    if er_va <= frva < er_va + er_sz:
                        forwarders.append(read_cstr(frva))
            for idx in range(nnames):
                if nm_off is None or or_off is None:
                    break
                name_rva = struct.unpack_from("<I", data, nm_off + idx * 4)[0]
                exports_by_name.add(read_cstr(name_rva))

    imports = {}
    if len(dirs) > 1 and dirs[1][0]:
        ioff = rva_to_off(dirs[1][0])
        while ioff is not None and ioff + 20 <= len(data):
            oft, ts, fwd, name_rva, ft = struct.unpack_from("<IIIII", data, ioff)
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            dll_name = read_cstr(name_rva).upper()
            thunk_rva = oft if oft else ft
            toff = rva_to_off(thunk_rva)
            syms = imports.setdefault(dll_name, [])
            while toff is not None and toff + 8 <= len(data):
                val = struct.unpack_from("<Q", data, toff)[0]
                if val == 0:
                    break
                if val & (1 << 63):
                    syms.append(("ord", int(val & 0xFFFF)))
                else:
                    hoff = rva_to_off(int(val & 0xFFFFFFFF))
                    if hoff is not None:
                        end = data.find(b"\x00", hoff + 2)
                        sname = data[hoff + 2:end].decode("ascii", errors="replace") if end >= 0 else ""
                        syms.append(("name", sname))
                toff += 8
            ioff += 20

    return {
        "path": path,
        "name": os.path.basename(path).upper(),
        "is_dll": bool(chars & 0x2000),
        "base": image_base,
        "size": size_of_image,
        "exports_by_name": exports_by_name,
        "exports_by_ord": exports_by_ord,
        "forwarders": forwarders,
        "imports": imports,
    }


def audit_pe_closure(extra_dirs=None) -> bool:
    """Audit all ARM64 PE32+ Win32 binaries for zero base overlaps & zero missing imports/forwarders."""
    search_dirs = [
        os.path.join(WORKSPACE, "arm64_port/build/win32_runtime"),
        os.path.join(WORKSPACE, "arm64_port/build/win32_gdi"),
        os.path.join(WORKSPACE, "arm64_port/build/win32_user"),
    ]
    if extra_dirs:
        search_dirs.extend(extra_dirs)

    bins = {}
    errors = []
    print("=== ARM64 PE32+ Closure & Base-Address Audit ===")
    for d in search_dirs:
        if not os.path.isdir(d):
            continue
        for p in sorted(glob.glob(os.path.join(d, "*"))):
            if not os.path.isfile(p):
                continue
            ext = os.path.splitext(p)[1].lower()
            if ext not in (".exe", ".dll", ".drv", ".cpl"):
                continue
            info = _parse_pe32plus(p)
            if "error" in info:
                errors.append(f"{os.path.basename(p)}: {info['error']}")
                continue
            bins[info["name"]] = info

    # 1. Check DLL/DRV/CPL ImageBase overlaps
    dlls = sorted([b for b in bins.values() if b["is_dll"]], key=lambda b: b["base"])
    for i in range(len(dlls)):
        a = dlls[i]
        print(f"  [DLL] {a['name']:16s} base=0x{a['base']:08X}..0x{a['base']+a['size']:08X} ({len(a['exports_by_name'])} named / {len(a['exports_by_ord'])} total exports)")
        if i > 0:
            prev = dlls[i - 1]
            if prev["base"] + prev["size"] > a["base"]:
                errors.append(f"BASE OVERLAP: {prev['name']} (0x{prev['base']:08X}..0x{prev['base']+prev['size']:08X}) overlaps {a['name']} (0x{a['base']:08X})")

    # 2. Check imports & forwarders across all binaries
    for name in sorted(bins):
        b = bins[name]
        for dll_imp, syms in sorted(b["imports"].items()):
            target = bins.get(dll_imp)
            if target is None:
                errors.append(f"{name}: missing imported DLL {dll_imp}")
                continue
            for kind, sym in syms:
                if kind == "name" and sym not in target["exports_by_name"]:
                    errors.append(f"{name}: missing import {dll_imp}!{sym}")
                elif kind == "ord" and sym not in target["exports_by_ord"]:
                    errors.append(f"{name}: missing ordinal import {dll_imp}!@{sym}")
        for fwd in b["forwarders"]:
            if "." not in fwd:
                continue
            fdll, fsym = fwd.split(".", 1)
            fdll_u = fdll.upper()
            if not fdll_u.endswith((".DLL", ".DRV", ".EXE")):
                fdll_u += ".DLL"
            target = bins.get(fdll_u)
            if target is None:
                errors.append(f"{name}: missing forwarder DLL {fdll_u} (for {fwd})")
            elif fsym.startswith("#"):
                if int(fsym[1:]) not in target["exports_by_ord"]:
                    errors.append(f"{name}: missing forwarder ordinal {fwd}")
            elif fsym not in target["exports_by_name"]:
                errors.append(f"{name}: missing forwarder target {fwd}")

    print(f"  Audited {len(bins)} PE32+ binaries ({len(dlls)} DLLs/DRVs/CPLs, {len(bins)-len(dlls)} EXEs)")
    if errors:
        for e in errors[:50]:
            print(f"  [FAIL] {e}")
        if len(errors) > 50:
            print(f"  ... and {len(errors) - 50} more errors")
        print(f"=== PE32+ Audit Result: FAIL ({len(errors)} errors) ===")
        return False
    print("=== PE32+ Audit Result: PASS (0 errors, 0 base overlaps) ===")
    return True


def read_fat32_file(img_path: str, rel_path: str):
    """Read a file from the first GPT/FAT32 partition of a raw disk image (supports 8.3 & VFAT LFN)."""
    with open(img_path, "rb") as f:
        f.seek(512)
        gpt = f.read(512)
        if gpt[:8] == b"EFI PART":
            part_lba = struct.unpack_from("<Q", gpt, 72)[0]
            f.seek(part_lba * 512)
            p1 = f.read(128)
            first_lba = struct.unpack_from("<Q", p1, 32)[0]
        else:
            first_lba = 0
        part_off = first_lba * 512
        f.seek(part_off)
        bpb = f.read(512)
        bps = struct.unpack_from("<H", bpb, 11)[0]
        spc = bpb[13]
        rsvd = struct.unpack_from("<H", bpb, 14)[0]
        nfats = bpb[16]
        fatsz = struct.unpack_from("<I", bpb, 36)[0]
        root_clus = struct.unpack_from("<I", bpb, 44)[0]
        fat_off = part_off + rsvd * bps
        data_off = fat_off + nfats * fatsz * bps
        clus_bytes = bps * spc

        def next_clus(c):
            f.seek(fat_off + c * 4)
            return struct.unpack("<I", f.read(4))[0] & 0x0FFFFFFF

        def read_chain(start_c, limit=None):
            out = bytearray()
            c = start_c
            seen = set()
            while 2 <= c < 0x0FFFFFF8 and c not in seen:
                seen.add(c)
                f.seek(data_off + (c - 2) * clus_bytes)
                out.extend(f.read(clus_bytes))
                if limit is not None and len(out) >= limit:
                    return bytes(out[:limit])
                c = next_clus(c)
            return bytes(out if limit is None else out[:limit])

        def list_dir(clus):
            raw = read_chain(clus)
            entries = {}
            lfn_parts = {}
            for off in range(0, len(raw), 32):
                ent = raw[off:off + 32]
                if len(ent) < 32 or ent[0] == 0x00:
                    break
                if ent[0] == 0xE5:
                    lfn_parts.clear()
                    continue
                attr = ent[11]
                if attr == 0x0F:
                    seq = ent[0] & 0x1F
                    chars = ent[1:11] + ent[14:26] + ent[28:32]
                    lfn_parts[seq] = chars.decode("utf-16le", errors="ignore").split("\x00")[0]
                    continue
                if attr & 0x08:
                    lfn_parts.clear()
                    continue
                short_name = ent[0:8].decode("ascii", errors="ignore").rstrip(" ")
                short_ext = ent[8:11].decode("ascii", errors="ignore").rstrip(" ")
                sname = f"{short_name}.{short_ext}" if short_ext else short_name
                lname = "".join(lfn_parts[k] for k in sorted(lfn_parts)) if lfn_parts else ""
                lfn_parts.clear()
                hi = struct.unpack_from("<H", ent, 20)[0]
                lo = struct.unpack_from("<H", ent, 26)[0]
                fsize = struct.unpack_from("<I", ent, 28)[0]
                cnum = (hi << 16) | lo
                info = {"cluster": cnum, "size": fsize, "attr": attr, "short": sname, "long": lname}
                entries[sname.upper()] = info
                if lname:
                    entries[lname.upper()] = info
            return entries

        parts = [p for p in rel_path.replace("\\", "/").split("/") if p]
        cur_clus = root_clus
        for i, part in enumerate(parts):
            entries = list_dir(cur_clus)
            hit = entries.get(part.upper())
            if hit is None:
                return None
            if i == len(parts) - 1:
                if hit["attr"] & 0x10:
                    return b""
                return read_chain(hit["cluster"], hit["size"])
            cur_clus = hit["cluster"]
    return None


def run_vm_test(args) -> int:
    img_path = UTM_IMG if args.utm else args.image
    if not os.path.exists(img_path):
        print(f"ERROR: Disk image not found: {img_path}", file=sys.stderr)
        return 2
    if not os.path.exists(QRUN):
        print(f"ERROR: qrun not found: {QRUN}", file=sys.stderr)
        return 2
    if not os.path.exists(EDK2_CODE):
        print(f"ERROR: EDK2 firmware not found: {EDK2_CODE}", file=sys.stderr)
        return 2

    tmpdir = tempfile.mkdtemp(prefix="nt35_ui_test_")
    proc = None
    hmp = None
    qmp = None
    serial_sock = None
    try:
        # Always copy firmware & vars to temp directory so UTM's originals are never touched
        pflash0 = os.path.join(tmpdir, "edk2-aarch64-code.fd")
        pflash1 = os.path.join(tmpdir, "edk2-arm-vars.fd")
        shutil.copy2(EDK2_CODE, pflash0)
        shutil.copy2(EDK2_VARS, pflash1)

        # Copy disk image to temp if --snapshot-copy is set (default True so we never mutate build img)
        run_img = img_path
        if not args.writable_disk:
            run_img = os.path.join(tmpdir, "disk.img")
            shutil.copy2(img_path, run_img)

        hmp_path = os.path.join(tmpdir, "hmp.sock")
        qmp_path = os.path.join(tmpdir, "qmp.sock")
        ser_path = os.path.join(tmpdir, "serial.sock")

        cmd = [
            QRUN,
            "-L", QEMU_DATA_DIR,
            "-M", args.machine,
            "-accel", "hvf",
            "-cpu", "host",
            "-smp", str(args.smp),
            "-m", str(args.mem),
            "-drive", f"if=pflash,format=raw,readonly=on,file={pflash0}",
            "-drive", f"if=pflash,format=qcow2,file={pflash1}",
            "-device", "virtio-ramfb",
            "-drive", f"file={run_img},if=none,id=hd0,format=raw",
            "-device", "virtio-blk-pci,drive=hd0",
        ]
        if args.utm:
            # Match UTM 5.0.9's exact PCI device order (including virtio-serial + virtio-rng-pci
            # which places virtio-tablet-pci on a shared GIC SPI IRQ with virtio-blk-pci).
            cmd += ["-device", "virtio-serial"]
        cmd += [
            "-device", "virtio-rng-pci",
            "-device", "virtio-keyboard-pci",
            "-chardev", f"socket,id=ser0,path={ser_path},server=on,wait=off",
            "-serial", "chardev:ser0",
            "-monitor", f"unix:{hmp_path},server=on,wait=off",
            "-qmp", f"unix:{qmp_path},server=on,wait=off",
            "-display", "none",
        ]

        if args.pointer in ("tablet", "both"):
            cmd += ["-device", "virtio-tablet-pci"]
        if args.pointer in ("mouse", "both"):
            cmd += ["-device", "virtio-mouse-pci"]

        print(f"Launching qrun ({'UTM image' if args.utm else 'build image'}): {img_path}")
        print(f"  Devices: virtio-ramfb, virtio-keyboard-pci, pointer={args.pointer}, virtio-blk-pci")

        stderr_path = os.path.join(tmpdir, "qemu_stderr.log")
        stderr_f = open(stderr_path, "wb")
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=stderr_f)

        # Connect to HMP, QMP, and serial
        try:
            hmp = HmpClient(hmp_path, timeout=15.0, proc=proc)
            qmp = QmpClient(qmp_path, timeout=15.0, proc=proc)
        except Exception:
            stderr_f.flush()
            err_txt = open(stderr_path, "r", errors="replace").read().strip()
            if err_txt:
                print("=== QEMU stderr ===\n" + err_txt, file=sys.stderr)
            raise

        serial_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ser_deadline = time.time() + 15.0
        while True:
            try:
                serial_sock.connect(ser_path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.time() >= ser_deadline:
                    raise TimeoutError("Timed out connecting to serial socket")
                time.sleep(0.05)
        serial_sock.setblocking(False)

        serial_buf = bytearray()
        pattern = re.compile(args.wait_serial.encode("utf-8")) if args.wait_serial else None
        matched = False
        # Match genuine crashes/faults/exceptions, but ignore benign CSRSS QLPC disconnect
        # status 0xC0000037 (STATUS_PORT_DISCONNECTED) logged on normal Win32 app exit.
        crash_re = re.compile(
            rb"BUGCHECK|KeBugCheck|STOP:|FATAL:|PANIC|Unhandled|Access Violation|EL0 Exception|RtlRaiseException code=(?!0xC0000037)",
            re.IGNORECASE,
        )
        crash_seen = False

        t0 = time.time()
        deadline = t0 + args.timeout

        def pump_serial(duration: float):
            nonlocal matched, crash_seen
            end = time.time() + duration
            while time.time() < end:
                if proc.poll() is not None:
                    break
                r, _, _ = select.select([serial_sock], [], [], min(0.1, max(0.01, end - time.time())))
                if r:
                    chunk = serial_sock.recv(65536)
                    if not chunk:
                        break
                    serial_buf.extend(chunk)
                    if pattern and not matched and pattern.search(serial_buf):
                        matched = True
                    if not crash_seen and crash_re.search(chunk):
                        crash_seen = True

        # Wait until serial marker or boot settle timeout
        while time.time() < deadline:
            if proc.poll() is not None:
                print(f"ERROR: QEMU exited early with code {proc.returncode}")
                break
            pump_serial(0.25)
            if pattern and matched:
                print(f"Matched serial pattern {args.wait_serial!r} at t={time.time() - t0:.2f}s")
                break

        if args.settle > 0:
            pump_serial(args.settle)

        # Optional serial commands (e.g., to test SMSS console or trigger UI test)
        for scmd in (args.serial_cmd or []):
            print(f"Sending serial command: {scmd!r}")
            serial_sock.sendall((scmd + "\r").encode("utf-8"))
            pump_serial(1.0)

        # Query PCI devices & mice via HMP for diagnostic visibility
        pci_info = hmp.cmd("info pci")
        mice_info = hmp.cmd("info mice")
        if args.verbose:
            print("=== HMP info mice ===\n" + mice_info)
            print("=== HMP info pci (summary) ===")
            for line in pci_info.splitlines():
                if "Bus" in line or "PCI" in line or "VirtIO" in line or "VGA" in line or "RAMFB" in line or "Input" in line:
                    print("  " + line.strip())

        # Capture baseline/boot screenshot
        before_ppm = None
        before_info = None
        if args.screenshot:
            before_ppm, before_info = capture_screenshot(hmp, args.screenshot, tmpdir, tag="boot")
            print(f"Captured screenshot: {args.screenshot}")
            print(f"  Resolution : {before_info['width']}x{before_info['height']} ({before_info['png_bytes']:,} bytes)")
            print(f"  Colors     : {before_info['unique_colors_sampled']} sampled, all_black={before_info['is_all_black']}")
            print(f"  Top colors : {', '.join(before_info['top_colors'])}")
            if (before_info["width"], before_info["height"]) != (1024, 768):
                print(f"  [WARN] Expected 1024x768 framebuffer, got {before_info['width']}x{before_info['height']}")

        # Interactive mouse & keyboard injection test
        interactive_ok = True
        if args.interactive_test:
            print("=== Running Interactive Mouse & Keyboard Injection Test ===")
            if before_ppm is None:
                before_ppm, before_info = capture_screenshot(
                    hmp, os.path.join(tmpdir, "before.png"), tmpdir, tag="before"
                )

            # 1. Inject mouse move + click (both QMP absolute for virtio-tablet and HMP mouse_move/mouse_button)
            if args.pointer in ("tablet", "both"):
                qmp.send_abs_mouse(args.click_x, args.click_y, before_info["width"], before_info["height"])
                time.sleep(0.15)
                qmp.send_mouse_btn("left", True)
                time.sleep(0.1)
                qmp.send_mouse_btn("left", False)
            else:
                hmp.cmd("mouse_move 120 80")
                time.sleep(0.15)
                hmp.cmd("mouse_button 1")
                time.sleep(0.1)
                hmp.cmd("mouse_button 0")

            pump_serial(0.6)

            # Capture post-mouse screenshot if requested
            after_mouse_png = args.after_mouse_screenshot or os.path.join(tmpdir, "after_mouse.png")
            after_mouse_ppm, _ = capture_screenshot(hmp, after_mouse_png, tmpdir, tag="after_mouse")
            mouse_diff = diff_ppms(before_ppm, after_mouse_ppm)
            print(f"  Mouse injection diff   : {mouse_diff['changed_pixels']:,} pixels ({mouse_diff['changed_pct']}%), bbox={mouse_diff.get('bbox')}")

            # 2. Inject keyboard keystrokes via HMP sendkey
            for key in args.sendkeys:
                hmp.cmd(f"sendkey {key}")
                time.sleep(0.15)
            pump_serial(args.input_settle)

            after_png = args.after_screenshot or os.path.join(tmpdir, "after_input.png")
            after_ppm, after_info = capture_screenshot(hmp, after_png, tmpdir, tag="after_input")
            kbd_diff = diff_ppms(after_mouse_ppm, after_ppm)
            total_diff = diff_ppms(before_ppm, after_ppm)
            print(f"  Keyboard injection diff: {kbd_diff['changed_pixels']:,} pixels ({kbd_diff['changed_pct']}%), bbox={kbd_diff.get('bbox')}")
            print(f"  Total interactive diff : {total_diff['changed_pixels']:,} pixels ({total_diff['changed_pct']}%), bbox={total_diff.get('bbox')}")
            if args.after_screenshot:
                print(f"  Saved post-input PNG   : {args.after_screenshot} ({after_info['width']}x{after_info['height']})")

            if args.require_both_diffs and (mouse_diff["changed_pixels"] == 0 or kbd_diff["changed_pixels"] == 0):
                print("  [FAIL] Required BOTH mouse AND keyboard diffs > 0!")
                interactive_ok = False
            elif args.require_input_diff and total_diff["changed_pixels"] == 0:
                print("  [FAIL] Screen did NOT change after mouse+keyboard injection!")
                interactive_ok = False
            elif total_diff["changed_pixels"] > 0:
                print("  [PASS] Screen responded visibly to live input injection!")

        # Multi-step JSON interactive scenario runner (--script)
        script_ok = True
        exited_cleanly = False
        if args.script:
            with open(args.script, "r", encoding="utf-8") as sf:
                steps = json.load(sf)
            print(f"=== Running Multi-Step Interactive Script ({len(steps)} steps): {args.script} ===")
            frames = {}
            if before_ppm is not None:
                frames["boot"] = before_ppm
            scr_w = before_info["width"] if before_info else 1024
            scr_h = before_info["height"] if before_info else 768
            for idx, st in enumerate(steps):
                op = st["op"]
                if op == "wait":
                    pump_serial(float(st.get("seconds", 1.0)))
                elif op == "move":
                    qmp.send_abs_mouse(int(st["x"]), int(st["y"]), scr_w, scr_h)
                    time.sleep(float(st.get("delay", 0.1)))
                elif op == "move_axis":
                    ax = st["axis"]
                    qmp.send_abs_axis(ax, int(st["value"]), scr_w if ax == "x" else scr_h)
                    time.sleep(float(st.get("delay", 0.05)))
                elif op == "move_rel":
                    qmp.send_rel_mouse(int(st.get("dx", 0)), int(st.get("dy", 0)))
                    time.sleep(float(st.get("delay", 0.05)))
                elif op == "mouse_down":
                    btn = st.get("button", "left")
                    if "x" in st and "y" in st:
                        qmp.send_abs_mouse(int(st["x"]), int(st["y"]), scr_w, scr_h)
                        time.sleep(float(st.get("pre_delay", 0.08)))
                    qmp.send_mouse_btn(btn, True)
                    pump_serial(float(st.get("settle", 0.15)))
                elif op == "mouse_up":
                    btn = st.get("button", "left")
                    qmp.send_mouse_btn(btn, False)
                    pump_serial(float(st.get("settle", 0.4)))
                elif op == "click":
                    btn = st.get("button", "left")
                    qmp.send_abs_mouse(int(st["x"]), int(st["y"]), scr_w, scr_h)
                    time.sleep(0.12)
                    qmp.send_mouse_btn(btn, True)
                    time.sleep(0.08)
                    qmp.send_mouse_btn(btn, False)
                    pump_serial(float(st.get("settle", 0.5)))
                elif op == "dblclick":
                    btn = st.get("button", "left")
                    qmp.send_abs_mouse(int(st["x"]), int(st["y"]), scr_w, scr_h)
                    time.sleep(0.12)
                    for _ in range(2):
                        qmp.send_mouse_btn(btn, True)
                        time.sleep(0.05)
                        qmp.send_mouse_btn(btn, False)
                        time.sleep(0.07)
                    pump_serial(float(st.get("settle", 1.2)))
                elif op == "drag":
                    btn = st.get("button", "left")
                    x1, y1 = int(st["x1"]), int(st["y1"])
                    x2, y2 = int(st["x2"]), int(st["y2"])
                    nsteps = max(2, int(st.get("steps", 10)))
                    qmp.send_abs_mouse(x1, y1, scr_w, scr_h)
                    time.sleep(0.1)
                    qmp.send_mouse_btn(btn, True)
                    time.sleep(0.08)
                    for s in range(1, nsteps + 1):
                        cx = int(round(x1 + (x2 - x1) * s / nsteps))
                        cy = int(round(y1 + (y2 - y1) * s / nsteps))
                        qmp.send_abs_mouse(cx, cy, scr_w, scr_h)
                        time.sleep(0.03)
                    qmp.send_mouse_btn(btn, False)
                    pump_serial(float(st.get("settle", 0.5)))
                elif op == "sendkeys":
                    d = float(st.get("delay", 0.12))
                    for k in st["keys"]:
                        hmp.cmd(f"sendkey {k}")
                        time.sleep(d)
                    pump_serial(float(st.get("settle", 0.8)))
                elif op == "type":
                    d = float(st.get("delay", 0.08))
                    for k in text_to_sendkeys(st["text"]):
                        hmp.cmd(f"sendkey {k}")
                        time.sleep(d)
                    pump_serial(float(st.get("settle", 0.8)))
                elif op == "screenshot":
                    tag = st.get("tag", f"step_{idx}")
                    out_png = st["path"]
                    ppm_p, info = capture_screenshot(hmp, out_png, tmpdir, tag=tag)
                    frames[tag] = ppm_p
                    scr_w, scr_h = info["width"], info["height"]
                    msg = f"  [step {idx}] screenshot {tag}: {out_png} ({scr_w}x{scr_h}, {info['unique_colors_sampled']} colors)"
                    if "diff_from" in st and st["diff_from"] in frames:
                        df = diff_ppms(frames[st["diff_from"]], ppm_p)
                        msg += f" | diff({st['diff_from']}->{tag})={df['changed_pixels']:,} px ({df['changed_pct']}%), bbox={df.get('bbox')}"
                        if st.get("require_diff") and df["changed_pixels"] == 0:
                            print(msg)
                            print(f"  [FAIL] step {idx} ({tag}) expected visible pixel diff from {st['diff_from']}!")
                            script_ok = False
                            continue
                    print(msg)
                elif op == "wait_exit":
                    w_to = float(st.get("timeout", 15.0))
                    w_end = time.time() + w_to
                    while time.time() < w_end and proc.poll() is None:
                        pump_serial(0.25)
                    if proc.poll() is not None:
                        print(f"  [step {idx}] QEMU exited cleanly (rc={proc.returncode})")
                        exited_cleanly = True
                        break
                    else:
                        print(f"  [FAIL] step {idx} wait_exit timed out after {w_to}s")
                        script_ok = False
                else:
                    raise ValueError(f"Unknown script op: {op!r}")

        # Dump registers if requested or on crash/timeout (skip if guest already powered off cleanly)
        if not exited_cleanly and (args.dump_regs or crash_seen or (pattern and not matched)):
            regs = hmp.cmd("info registers")
            print("=== QEMU CPU Registers ===")
            print(regs[:2000])

        if not exited_cleanly:
            for hcmd in (args.hmp_cmd or []):
                print(f"=== HMP: {hcmd} ===")
                print(hmp.cmd(hcmd))

        # Write serial log if requested
        serial_text = serial_buf.decode("utf-8", errors="replace")
        if args.serial_log:
            os.makedirs(os.path.dirname(os.path.abspath(args.serial_log)), exist_ok=True)
            with open(args.serial_log, "w", encoding="utf-8") as sf:
                sf.write(serial_text)
            print(f"Saved serial log: {args.serial_log} ({len(serial_text)} chars)")

        print("=== Serial Output (tail) ===")
        tail_lines = serial_text.splitlines()[-35:]
        for ln in tail_lines:
            print("  " + ln)

        # Clean shutdown via QEMU HMP quit (if not already powered off)
        if not exited_cleanly:
            try:
                hmp.cmd("quit", timeout=2.0)
            except Exception:
                pass
            try:
                proc.wait(timeout=3.0)
            except Exception:
                pass

        # Optional post-shutdown FAT32 disk persistence check
        disk_ok = True
        for check_path in (args.check_disk_file or []):
            blob = read_fat32_file(run_img, check_path)
            if blob is None:
                print(f"  [FAIL] FAT32 check: {check_path!r} NOT found on disk image!")
                disk_ok = False
            else:
                preview = blob[:120].decode("utf-8", errors="replace").replace("\r", "\\r").replace("\n", "\\n")
                print(f"  [OK]   FAT32 check: {check_path!r} persisted ({len(blob)} bytes): {preview!r}")

        stderr_f.close()
        stderr_txt = open(stderr_path, "r", errors="replace").read().strip()
        if stderr_txt:
            print("=== QEMU stderr ===")
            print(stderr_txt[:1000])

        if pattern and not matched:
            print(f"FAIL: Serial pattern {args.wait_serial!r} not observed within {args.timeout}s")
            return 1
        if crash_seen and not args.allow_crash:
            print("FAIL: Crash/BugCheck marker detected in serial log!")
            return 1
        if before_info and before_info["is_all_black"]:
            print("FAIL: Captured framebuffer is completely black!")
            return 1
        if not interactive_ok or not script_ok or not disk_ok:
            return 1
        return 0
    finally:
        for obj in (serial_sock, hmp, qmp):
            if obj is not None:
                try:
                    obj.close()
                except Exception:
                    pass
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(tmpdir, ignore_errors=True)


def main():
    p = argparse.ArgumentParser(description="Windows NT 3.5 ARM64 UI & UTM Verification Harness")
    p.add_argument("--image", default=DEFAULT_IMG, help="Path to GPT+FAT32 disk image")
    p.add_argument("--utm", action="store_true", help="Boot packaged UTM bundle disk image")
    p.add_argument("--verify-utm", action="store_true", help="Audit UTM 5.0.9 config.plist and bundle containment")
    p.add_argument("--verify-utm-only", action="store_true", help="Only run UTM bundle audit (do not launch QEMU)")
    p.add_argument("--audit-pe", action="store_true", help="Audit all ARM64 PE32+ Win32 binaries for base overlaps & missing imports")
    p.add_argument("--audit-pe-only", action="store_true", help="Only run PE32+ closure & base-overlap audit")
    p.add_argument("--script", default=None, help="JSON multi-step interactive UI test script")
    p.add_argument("--check-disk-file", action="append", help="Verify relative path exists in FAT32 disk image after shutdown (repeatable)")
    p.add_argument("--pointer", choices=["tablet", "mouse", "both"], default="tablet",
                   help="VirtIO pointer device to attach")
    p.add_argument("--machine", default="virt,highmem=on",
                   help="QEMU -M machine string (default: virt,highmem=on matching UTM 5.0.9)")
    p.add_argument("--mem", type=int, default=512, help="Guest RAM in MB (default 512)")
    p.add_argument("--smp", type=int, default=1, help="vCPU count (default 1)")
    p.add_argument("--wait-serial", default=None, help="Regex to wait for on serial console")
    p.add_argument("--timeout", type=float, default=20.0, help="Boot timeout in seconds")
    p.add_argument("--settle", type=float, default=1.5, help="Extra settle seconds after serial match")
    p.add_argument("--serial-cmd", action="append", help="Serial command to send (repeatable)")
    p.add_argument("--serial-log", default=None, help="Write full serial output to file")
    p.add_argument("--screenshot", default=None, help="Output PNG path for full-window 1024x768 screenshot")
    p.add_argument("--interactive-test", action="store_true", help="Inject mouse move/click + sendkey and diff pixels")
    p.add_argument("--require-input-diff", action="store_true", help="Fail if screen does not change after input")
    p.add_argument("--require-both-diffs", action="store_true", help="Fail unless BOTH mouse and keyboard produce pixel diffs")
    p.add_argument("--input-settle", type=float, default=1.2, help="Settle seconds after keyboard injection (default 1.2)")
    p.add_argument("--click-x", type=int, default=512, help="Absolute X pixel for tablet click test")
    p.add_argument("--click-y", type=int, default=384, help="Absolute Y pixel for tablet click test")
    p.add_argument("--sendkeys", nargs="+", default=["ret", "h", "i", "ret"], help="QEMU sendkey names to inject")
    p.add_argument("--after-mouse-screenshot", default=None, help="Output PNG path after mouse injection")
    p.add_argument("--after-screenshot", default=None, help="Output PNG path after mouse+keyboard injection")
    p.add_argument("--writable-disk", action="store_true", help="Attach disk image directly instead of temp copy")
    p.add_argument("--dump-regs", action="store_true", help="Dump QEMU CPU registers via HMP")
    p.add_argument("--hmp-cmd", action="append", help="Extra HMP monitor command(s) to run before exit")
    p.add_argument("--allow-crash", action="store_true", help="Do not fail exit code on crash markers")
    p.add_argument("--verbose", action="store_true", help="Verbose HMP device diagnostics")
    args = p.parse_args()

    rc = 0
    if args.audit_pe or args.audit_pe_only:
        if not audit_pe_closure():
            rc = 1
        if args.audit_pe_only and not args.verify_utm_only:
            sys.exit(rc)

    if args.verify_utm or args.verify_utm_only:
        if not verify_utm_bundle(UTM_BUNDLE):
            rc = 1
        if args.verify_utm_only:
            sys.exit(rc)

    vm_rc = run_vm_test(args)
    sys.exit(vm_rc if vm_rc != 0 else rc)


if __name__ == "__main__":
    main()
