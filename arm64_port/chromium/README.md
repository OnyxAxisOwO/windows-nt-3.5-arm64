# Chromium M136 (`136.0.7103.187`) for Windows NT 3.5 (Build 782) ARM64

This directory preserves the reproducible source patches and PE32+ import closure manifest for running real modern **Chromium M136 (`136.0.7103.187`: Blink + V8 + Skia + BoringSSL + Chromium `net`)** natively on our ARM64 port of Windows NT 3.5 (Build 782).

## Preserved Artifacts

- `nt35_patches.diff` — Complete 21-file patch against Chromium `136.0.7103.187` (`content_shell`).
- `out_imports_manifest.txt` — Full PE32+ import manifest of the linked ARM64 `content_shell.exe` (**13 eager DLLs / 514 symbols + 37 delayload DLLs / 486 symbols = 1,000 / 1,000 resolved on NT 3.5 ARM64**, with **0** imports from `DWrite.dll`, `dcomp.dll`, or `ucrtbase.dll`).

## Key Chromium Patches (`nt35_patches.diff`)

1. **DirectWrite-Free FreeType Text Stack (`DWrite.dll` = 0 imports)**:
   - `skia/BUILD.gn`, `skia/ext/font_utils.cc`, `ui/gfx/win/direct_write.cc`, `content/child/dwrite_font_proxy/dwrite_font_proxy_init_impl_win.cc`, `content/child/font_warmup_win.cc`, `third_party/blink/renderer/platform/fonts/font_cache.cc`
   - Uses `SkFontMgr_New_Custom_Directory` scanning `C:\Windows\Fonts` -> fallback `C:\NT\SYSTEM32` (NT 3.5's 15 authentic `.TTF` TrueType fonts) -> `SkFontMgr_New_Custom_Empty()`.
2. **Pure Win32 GDI Software Compositor (`dcomp.dll` = 0 imports)**:
   - `components/viz/service/display_embedder/software_output_device_win.cc`: forces `SoftwareOutputDeviceWinDirect` (`CreateDIBSection` + `BitBlt`) unconditionally.
   - `ui/gl/init/gl_initializer_win.cc`, `ui/gl/init/gl_factory_win.cc`, `gpu/ipc/service/gpu_init.cc`, `gpu/command_buffer/service/BUILD.gn`, `gpu/command_buffer/service/shared_image/d3d_image_*`: cleanly supports `--use-gl=disabled` (`kGLImplementationDisabled`) on Windows without D3D/ANGLE/DirectComposition.
3. **Zero-Flag NT 3.5 Runtime Defaults & Static CRT**:
   - `content/shell/app/shell_main_delegate.cc`: appends `--single-process --no-sandbox --disable-gpu --disable-gpu-compositing --disable-software-rasterizer --disable-accelerated-2d-canvas --use-gl=disabled --no-zygote --disable-features=RemoveRedirectionBitmap,CalculateNativeWinOcclusion` automatically so `C:\CHROMIUM\content_shell.exe [url]` launches directly with zero CLI flags.
   - `base/win/windows_version.cc`, `base/allocator/partition_allocator/.../allocator_shim_default_dispatch_to_winheap.cc`, `build/config/win/BUILD.gn`: reports Windows 10.0.19045 fallback, uses static CRT `/MT` and WinHeap dispatch, and disables V8 sandbox / Dawn.
4. **macOS Host -> Win_Arm64 Cross-Compile Toolchain Glue**:
   - `build/vs_toolchain.py`, `build/config/apple/sdk_info.py`, `build/mac/find_sdk.py`: enables building `target_os = "win"`, `target_cpu = "arm64"` on Apple Silicon macOS with an `xwin`-staged Windows SDK/CRT.

## Exact Cross-Compile GN Arguments (`args.gn`)

```gn
target_os = "win"
target_cpu = "arm64"
is_debug = false
is_component_build = false
symbol_level = 0
blink_symbol_level = 0
v8_symbol_level = 0
optimize_for_size = true
v8_enable_sandbox = false
use_partition_alloc_as_malloc = false
enable_backup_ref_ptr_support = false
enable_nacl = false
enable_widevine = false
use_kerberos = false
enable_mdns = false
enable_vr = false
skia_use_dawn = false
treat_warnings_as_errors = false
fatal_linker_warnings = false
dawn_use_built_dxc = false
```

## Staging & Running Inside Windows NT 3.5 ARM64

### 1. Build the 1 GB Shipping Disk Image & UTM Bundle
`arm64_port/build_nt35.py` automatically detects `/Volumes/ZHITAI/Project/chromium_nt35/dist` (or pass `--chromium-dir <dir>`; pass `--no-chromium` for a compact 128 MB OS-only image):

```bash
python3 arm64_port/build_nt35.py
```

When Chromium is staged:
- Disk image `arm64_port/build/nt35-arm64.img` is built at **1024 MB** (`FAT32`, `spc=8` / 4 KB clusters).
- Runtime bundle is staged to `C:\CHROMIUM\` (`content_shell.exe`, `icudtl.dat`, `content_shell.pak`, `snapshot_blob.bin`, `resources\`).
- Convenience launcher `C:\NT\SYSTEM32\CHROMIUM.CMD` (`@start C:\CHROMIUM\content_shell.exe %*`) is installed on `PATH`.
- UTM bundle `/Volumes/ZHITAI/Data/UTM/Windows NT 3.5 ARM64.utm` is updated with **2048 MB RAM** and **`virtio-net-pci`** enabled.

### 2. Run in QEMU/HVF (`qrun`) or UTM
- **From NT 3.5 Desktop (`CMD.EXE` or Program Manager -> File -> Run)**:
  ```cmd
  CHROMIUM https://example.com/
  ```
  or directly:
  ```cmd
  C:\CHROMIUM\content_shell.exe https://en.wikipedia.org/wiki/Windows_NT_3.5
  ```
- **Automated Phase 3 End-to-End Verification Gate** (local HTML5/CSS3/SVG/Canvas2D/V8 + interactive click/scroll/type + live outbound TLS 1.3 HTTPS):
  ```bash
  python3 arm64_port/tools/test_phase3_chromium.py \
      --chromium-dir /Volumes/ZHITAI/Project/chromium_nt35/dist \
      --check-delayload
  ```
- **PE32+ Import Closure Audit**:
  ```bash
  python3 arm64_port/tools/test_ui.py \
      --audit-pe-only \
      --extra-pe /Volumes/ZHITAI/Project/chromium_nt35/dist/content_shell.exe \
      --check-delayload
  ```
