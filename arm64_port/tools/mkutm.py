#!/usr/bin/env python3
"""
Package the built Windows NT 3.5 (Build 782) ARM64 disk image into a ready-to-run
UTM 5.0.9 (.utm) virtual machine bundle on the external hard drive (/Volumes/ZHITAI).
"""
import argparse
import os
import plistlib
import shutil
import subprocess
import sys
import uuid

DEFAULT_IMG = "/Volumes/ZHITAI/Project/windows_nt_3_5_source_code/arm64_port/build/nt35-arm64.img"
DEFAULT_UTM = "/Volumes/ZHITAI/Data/UTM/Windows NT 3.5 ARM64.utm"
UTM_EFI_VARS = "/Applications/UTM.app/Contents/Resources/qemu/edk2-arm-vars.fd"

# Deterministic UUIDs so re-running mkutm.py updates the VM in place cleanly
# instead of causing UTM to treat each build as a brand-new orphaned VM.
FIXED_VM_UUID = str(uuid.uuid5(uuid.NAMESPACE_DNS, "windows-nt-3.5-build782-arm64.utm")).upper()
FIXED_DRIVE_UUID = str(uuid.uuid5(uuid.NAMESPACE_DNS, "windows-nt-3.5-build782-arm64.drive0")).upper()

def build_utm_bundle(img_path: str, utm_path: str, mem_mb: int = 2048, net_mode: str = "Emulated"):
    if not os.path.exists(img_path):
        raise FileNotFoundError(f"Disk image not found: {img_path}")
    img_mb = max(1, os.path.getsize(img_path) // (1024 * 1024))

    data_dir = os.path.join(utm_path, "Data")
    os.makedirs(data_dir, exist_ok=True)

    # Copy bootable GPT+FAT32 disk image into UTM bundle Data/
    dst_img = os.path.join(data_dir, "nt35-arm64.img")
    shutil.copy2(img_path, dst_img)

    # Copy pristine UTM EDK2 ARM64 UEFI vars into Data/efi_vars.fd
    if os.path.exists(UTM_EFI_VARS):
        shutil.copy2(UTM_EFI_VARS, os.path.join(data_dir, "efi_vars.fd"))

    vm_uuid = FIXED_VM_UUID
    drive_uuid = FIXED_DRIVE_UUID
    plist_path = os.path.join(utm_path, "config.plist")
    if os.path.exists(plist_path):
        try:
            with open(plist_path, "rb") as f:
                old_cfg = plistlib.load(f)
            old_vm_uuid = old_cfg.get("Information", {}).get("UUID")
            if isinstance(old_vm_uuid, str) and len(old_vm_uuid) == 36:
                vm_uuid = old_vm_uuid.upper()
            old_drives = old_cfg.get("Drive", [])
            if old_drives and isinstance(old_drives[0].get("Identifier"), str):
                drive_uuid = old_drives[0]["Identifier"].upper()
        except Exception:
            pass

    config = {
        "Backend": "QEMU",
        "ConfigurationVersion": 4,
        "Display": [
            {
                "DownscalingFilter": "Linear",
                "DynamicResolution": False,
                "Hardware": "virtio-ramfb",
                "NativeResolution": False,
                "UpscalingFilter": "Linear",
            }
        ],
        "Drive": [
            {
                "Identifier": drive_uuid,
                "ImageName": "nt35-arm64.img",
                "ImageType": "Disk",
                "Interface": "VirtIO",
                "InterfaceVersion": 2,
                "ReadOnly": False,
            }
        ],
        "Information": {
            "Icon": "windows",
            "IconCustom": False,
            "Name": "Windows NT 3.5 ARM64",
            "Notes": (
                "Windows NT 3.5 (Build 782) compiled natively for ARM64 (0xAA64 PE32+) "
                "from authentic NT-782 source code.\n"
                "- UEFI Loader: BOOTAA64.EFI\n"
                f"- Kernel: NTOSKRNL.EXE (authentic NT-782 subsystems + ARM64 4GB MM/SEH/LPC/Video0/VirtIO-Blk/FAT32/VirtIO-Input/VirtIO-Net+lwIP/VirtIO-RNG/NPFS)\n"
                f"- HAL: HAL.DLL (GICv2/GICv3, PL011 UART, PL031 RTC, 100Hz CNTV timer, 1024x768 GOP framebuffer, PSCI)\n"
                f"- Persistent {img_mb} MB R/W FAT32 C: disk over VirtIO-Blk ({mem_mb} MB RAM, VirtIO-Net SLIRP)\n"
                "- Win32 Graphical Desktop: CSRSS, BASESRV, WINSRV+CONSRV, GDI32, FRAMEBUF, USER32, SHELL32, "
                "WINLOGON, PROGMAN, CMD, WINFILE, NOTEPAD, PAINTBRS, CALC, CLOCK, SOL, WINMINE, FREECELL, CONTROL, WINVER.\n"
                "- Modern Web Browser: Chromium M136 (click Chrome in Program Manager Main group, C:\\CHROME\\chrome.exe, with Noto Sans SC CJK font)."
            ),
            "UUID": vm_uuid,
        },
        "Input": {
            "MaximumUsbShare": 0,
            "UsbBusSupport": "Disabled",
            "UsbSharing": False,
        },
        "Network": [
            {
                "Hardware": "virtio-net-pci",
                "IsolateFromHost": False,
                "MacAddress": "52:54:00:12:35:64",
                "Mode": net_mode,
                "PortForward": [],
            }
        ],
        "QEMU": {
            # UTM 5.0.9 (ConfigurationVersion 4) decodes QEMU.AdditionalArguments as
            # [QEMUArgument] where QEMUArgument.init(from:) decodes a plain String directly.
            "AdditionalArguments": [
                "-device",
                "virtio-keyboard-pci",
                "-device",
                "virtio-tablet-pci",
            ],
            "BalloonDevice": False,
            "DebugLog": False,
            "Hypervisor": True,
            "PS2Controller": False,
            "RNGDevice": True,
            "RTCLocalTime": False,
            "TPMDevice": False,
            "TSO": False,
            "UEFIBoot": True,
        },
        "Serial": [
            {
                "Mode": "Terminal",
                "Target": "Auto",
                "Terminal": {
                    "BackgroundColor": "#0000aa",
                    "CursorBlink": True,
                    "Font": "Menlo-Regular",
                    "FontSize": 13,
                    "ForegroundColor": "#ffffff",
                    "ResizeCommand": "",
                    "Theme": "Default",
                },
            }
        ],
        "Sharing": {
            "ClipboardSharing": False,
            "DirectoryShareMode": "None",
            "DirectoryShareReadOnly": False,
        },
        "Sound": [],
        "System": {
            "Architecture": "aarch64",
            "CPU": "default",
            "CPUCount": 1,
            "CPUFlagsAdd": [],
            "CPUFlagsRemove": [],
            "ForceMulticore": False,
            "JITCacheSize": 0,
            "MemorySize": mem_mb,
            "Target": "virt",
        },
    }

    with open(plist_path, "wb") as f:
        plistlib.dump(config, f, fmt=plistlib.FMT_XML, sort_keys=True)

    # Validate plist syntax with macOS plutil
    subprocess.run(["plutil", "-lint", plist_path], check=True)
    print(f"Created UTM bundle: {utm_path}")
    print(f"  config.plist : {os.path.getsize(plist_path)} bytes (plutil OK, mem={mem_mb}MB, net=virtio-net-pci/{net_mode})")
    print(f"  nt35-arm64.img: {os.path.getsize(dst_img)} bytes")
    if os.path.exists(os.path.join(data_dir, "efi_vars.fd")):
        print(f"  efi_vars.fd   : {os.path.getsize(os.path.join(data_dir, 'efi_vars.fd'))} bytes")

if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Package NT 3.5 ARM64 disk image into a UTM 5.0.9 bundle.")
    p.add_argument("img", nargs="?", default=DEFAULT_IMG, help="Source GPT+FAT32 disk image")
    p.add_argument("utm", nargs="?", default=DEFAULT_UTM, help="Destination .utm bundle directory")
    p.add_argument("--mem", type=int, default=2048, help="VM RAM size in MB (default: 2048)")
    p.add_argument("--net-mode", choices=["Emulated", "Shared"], default="Emulated",
                   help="UTM network mode (Emulated=SLIRP, Shared=vmnet-shared)")
    args = p.parse_args()
    build_utm_bundle(args.img, args.utm, mem_mb=args.mem, net_mode=args.net_mode)
