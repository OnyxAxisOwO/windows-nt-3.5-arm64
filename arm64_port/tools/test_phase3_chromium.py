#!/usr/bin/env python3
"""
Phase 3 Automated End-to-End Chromium Verification Harness on Windows NT 3.5 ARM64.

Capabilities:
  1. Preflight check: verifies Chromium ARM64 artifacts in `--chromium-dir`
     (`content_shell.exe`, `icudtl.dat`, `content_shell.pak`, `v8_context_snapshot.bin`)
     and runs `test_ui.audit_pe_closure(extra_pes=[...])` against NT 3.5's DLL set.
  2. Compiles a lightweight Win32 launcher (`phase3_launcher.exe`) that reads
     `C:\\CHROMIUM\\LAUNCH.CMD`, launches `content_shell.exe` with stdout/stderr
     piped straight to PL011 serial via `DbgPrint`, and logs exit codes.
  3. Stages a 1 GB GPT+FAT32 test disk image ONCE (`phase3_base.img`) with a
     4096-byte patchable `LAUNCH.CMD` slot so multiple URL runs reuse the 1 GB
     image in milliseconds without rebuilding FAT32.
  4. Test A (Local Host Modern Web Test Suite on `http://10.0.2.2:<port>/`):
     - Serves an HTML5 / CSS3 Grid+Flexbox / SVG / Canvas 2D / ES2024 JS / V8
       compute / `fetch('/beacon?...')` page from embedded `HostTestServer`.
     - Asserts:
       * Host receives `/beacon` with `stage=load`, `v8_fib=832040`, non-empty `canvas_hash`
       * Zero kernel BugChecks / Access Violations / premature renderer crashes
       * Full 1024x768 screenshot passes viewport richness check (`min_colors >= 64`)
       * Interactive click + mouse wheel scroll + keyboard input trigger BOTH
         visible pixel diff AND interactive DOM beacon(s) back to host!
  5. Test B (Real Outbound Modern HTTPS Websites via QEMU SLIRP `-netdev user`):
     - Launches Chromium to `https://example.com/` and modern CSS/JS HTTPS sites
       (default: `https://news.ycombinator.com/`, configurable via `--https-urls`).
     - Captures full-window 1024x768 screenshots before & after wheel scroll,
       verifies non-blank rendered viewport + clean serial log, and prints
       `Screenshot: <abs_path> | <description>` lines for visual proof.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import test_ui

CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLD = "/opt/homebrew/opt/lld@22/bin/lld-link"

LAUNCH_MAGIC = b"#NT35_PHASE3_LAUNCH_V1\n"
LAUNCH_SLOT_SIZE = 4096

DEFAULT_CHROMIUM_FLAGS = (
    "--single-process --no-sandbox --disable-gpu --disable-gpu-compositing "
    "--disable-software-rasterizer --disable-accelerated-2d-canvas "
    "--use-gl=disabled --no-zygote "
    "--disable-features=RemoveRedirectionBitmap,CalculateNativeWinOcclusion"
)

LAUNCHER_C = r'''
#define UNICODE
#define _UNICODE
#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN
#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <windows.h>

static HANDLE g_pipe_rd = NULL;

static DWORD WINAPI pipe_drain_thread(LPVOID param)
{
    (void)param;
    char buf[240];
    DWORD got = 0;
    while (g_pipe_rd && ReadFile(g_pipe_rd, buf, sizeof(buf) - 1, &got, NULL) && got > 0) {
        buf[got] = 0;
        DbgPrint("[CHROMIUM_IO] %s", buf);
    }
    return 0;
}

static BOOL read_launch_cmdline(WCHAR *out_w, int max_chars)
{
    HANDLE h = CreateFileW(L"C:\\CHROMIUM\\LAUNCH.CMD", GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DbgPrint("[PHASE3] Failed to open C:\\CHROMIUM\\LAUNCH.CMD err=%lu\n", GetLastError());
        return FALSE;
    }
    char raw[4096];
    DWORD got = 0;
    RtlZeroMemory(raw, sizeof(raw));
    BOOL ok = ReadFile(h, raw, sizeof(raw) - 1, &got, NULL);
    CloseHandle(h);
    if (!ok || got == 0) return FALSE;

    /* Skip first header line (#NT35_PHASE3_LAUNCH_V1\n) */
    char *p = raw;
    if (p[0] == '#') {
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    int n = 0;
    while (*p && *p != '\r' && *p != '\n' && n < max_chars - 1) {
        out_w[n++] = (WCHAR)(unsigned char)(*p++);
    }
    while (n > 0 && (out_w[n - 1] == L' ' || out_w[n - 1] == L'\t')) n--;
    out_w[n] = 0;
    return (n > 0);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmd, int nShow)
{
    (void)hInst; (void)hPrev; (void)lpCmd; (void)nShow;
    WCHAR cmdline[2048];
    if (!read_launch_cmdline(cmdline, 2048)) {
        DbgPrint("[PHASE3] [FAIL] Empty or missing LAUNCH.CMD\n");
        return 1;
    }

    SetEnvironmentVariableW(L"TEMP", L"C:\\TEMP");
    SetEnvironmentVariableW(L"TMP", L"C:\\TEMP");
    SetEnvironmentVariableW(L"LOCALAPPDATA", L"C:\\TEMP");
    SetEnvironmentVariableW(L"USERPROFILE", L"C:\\TEMP");
    SetCurrentDirectoryW(L"C:\\CHROMIUM");

    DbgPrint("[PHASE3] LAUNCHING: %ws\n", cmdline);

    HANDLE hRd = NULL, hWr = NULL;
    SECURITY_ATTRIBUTES sa;
    RtlZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    BOOL has_pipe = CreatePipe(&hRd, &hWr, &sa, 16384);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    RtlZeroMemory(&si, sizeof(si));
    RtlZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    si.lpDesktop = L"WinSta0\\Default";
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWMAXIMIZED;
    if (has_pipe) {
        si.dwFlags |= STARTF_USESTDHANDLES;
        si.hStdOutput = hWr;
        si.hStdError = hWr;
        si.hStdInput = INVALID_HANDLE_VALUE;
    }

    BOOL created = CreateProcessW(
        NULL, cmdline, NULL, NULL, has_pipe,
        0, NULL, L"C:\\CHROMIUM", &si, &pi);
    if (!created && has_pipe) {
        DbgPrint("[PHASE3] Retrying CreateProcessW without redirected pipes (err=%lu)...\n", GetLastError());
        CloseHandle(hRd); CloseHandle(hWr);
        hRd = hWr = NULL;
        has_pipe = FALSE;
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.hStdOutput = si.hStdError = si.hStdInput = NULL;
        created = CreateProcessW(NULL, cmdline, NULL, NULL, FALSE, 0, NULL, L"C:\\CHROMIUM", &si, &pi);
    }

    if (!created) {
        DbgPrint("[PHASE3] [FAIL] CreateProcessW failed err=%lu\n", GetLastError());
        return 2;
    }

    if (has_pipe) {
        CloseHandle(hWr);
        g_pipe_rd = hRd;
        HANDLE tDrain = CreateThread(NULL, 0, pipe_drain_thread, NULL, 0, NULL);
        if (tDrain) CloseHandle(tDrain);
    }

    DbgPrint("[PHASE3] CHROMIUM_STARTED pid=%lu\n", pi.dwProcessId);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    DbgPrint("[PHASE3] PROCESS_EXITED pid=%lu rc=0x%08lx\n", pi.dwProcessId, exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (hRd) CloseHandle(hRd);
    return (int)exit_code;
}
'''


LOCAL_TEST_HTML = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>NT 3.5 ARM64 Chromium Modern Web Verification</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: Arial, Helvetica, sans-serif;
    background: linear-gradient(135deg, #0b1e3b 0%, #163b6e 50%, #0f4c5c 100%);
    color: #f4f7fb;
    min-height: 2200px;
    padding: 16px;
  }
  header {
    position: sticky; top: 0; z-index: 10;
    background: rgba(12, 24, 48, 0.92);
    border: 2px solid #38bdf8;
    border-radius: 10px;
    padding: 12px 18px;
    display: flex; justify-content: space-between; align-items: center;
    margin-bottom: 16px;
  }
  .badge { background: #10b981; color: #052e16; font-weight: bold; padding: 6px 12px; border-radius: 6px; }
  .grid {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 14px;
    margin-bottom: 16px;
  }
  .card {
    background: #1e293b;
    border: 1px solid #475569;
    border-radius: 10px;
    padding: 14px;
    box-shadow: 0 4px 12px rgba(0,0,0,0.35);
  }
  .swatches { display: flex; gap: 10px; margin-top: 8px; }
  .sw { width: 70px; height: 48px; border-radius: 6px; border: 2px solid #fff; }
  .controls {
    display: flex; gap: 14px; align-items: center;
    background: #0f172a; border: 2px solid #f59e0b; border-radius: 10px;
    padding: 14px; margin-bottom: 16px;
  }
  #actionBtn {
    background: #ef4444; color: #fff; font-size: 18px; font-weight: bold;
    border: none; border-radius: 8px; padding: 14px 28px; cursor: pointer;
  }
  #actionBtn.clicked { background: #22c55e; color: #052e16; }
  #textInput {
    font-size: 18px; padding: 10px 14px; border-radius: 6px;
    border: 2px solid #38bdf8; background: #fff; color: #0f172a; width: 280px;
  }
  #statusPanel {
    font-family: "Courier New", monospace;
    background: #020617; color: #a7f3d0;
    border: 1px solid #10b981; border-radius: 8px;
    padding: 12px; font-size: 15px; line-height: 1.5;
  }
  .scrollSection {
    margin-top: 24px; height: 1400px;
    background: repeating-linear-gradient(
      45deg, #1e1b4b, #1e1b4b 30px, #312e81 30px, #312e81 60px
    );
    border-radius: 12px; padding: 24px;
  }
</style>
</head>
<body>
  <header>
    <div>
      <h1>Windows NT 3.5 ARM64 + Real Chromium</h1>
      <div id="uaLine" style="font-size:12px;color:#93c5fd;">Initializing Blink + V8 + Skia...</div>
    </div>
    <div id="scrollBadge" class="badge">scrollY=0</div>
  </header>

  <div class="grid">
    <div class="card">
      <h3>CSS3 Flexbox &amp; Color Swatches</h3>
      <div class="swatches">
        <div class="sw" style="background:#ef4444;"></div>
        <div class="sw" style="background:#22c55e;"></div>
        <div class="sw" style="background:#3b82f6;"></div>
      </div>
      <p id="esOut" style="margin-top:10px;color:#fde68a;">Computing ES2024 + V8...</p>
    </div>

    <div class="card">
      <h3>HTML5 Canvas 2D (Skia CPU)</h3>
      <canvas id="cv" width="260" height="96" style="border:1px solid #94a3b8;margin-top:6px;"></canvas>
    </div>

    <div class="card">
      <h3>Inline SVG Vector</h3>
      <svg width="240" height="96" viewBox="0 0 240 96" style="margin-top:6px;">
        <defs>
          <linearGradient id="g1" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#f97316"/>
            <stop offset="50%" stop-color="#ec4899"/>
            <stop offset="100%" stop-color="#8b5cf6"/>
          </linearGradient>
        </defs>
        <rect x="4" y="4" width="232" height="88" rx="12" fill="url(#g1)"/>
        <circle cx="60" cy="48" r="28" fill="#fef08a" fill-opacity="0.85"/>
        <polygon points="150,18 195,78 105,78" fill="#38bdf8" fill-opacity="0.9"/>
      </svg>
    </div>
  </div>

  <div class="controls">
    <button id="actionBtn" type="button">CLICK TEST (0)</button>
    <input id="textInput" type="text" placeholder="Type here..." />
    <div id="clickState" style="font-weight:bold;color:#fde047;">Waiting for interaction...</div>
  </div>

  <div id="statusPanel">Running Phase 3 JS/V8/Canvas/Fetch verification...</div>

  <div class="scrollSection">
    <h2>Scrollable Content Region (Verifying WM_MOUSEWHEEL / Smooth Scroll)</h2>
    <p style="margin-top:12px;">If you see this shifted upward, Chromium processed real VirtIO mouse-wheel scrolling on NT 3.5 ARM64!</p>
  </div>

<script>
(async function() {
  const statusEl = document.getElementById('statusPanel');
  const esOut = document.getElementById('esOut');
  const uaLine = document.getElementById('uaLine');
  uaLine.textContent = navigator.userAgent;

  // 1. V8 ES2024 compute benchmark (fib(30) == 832040, BigInt, Array.prototype.at)
  function fib(n) { return n <= 1 ? n : fib(n - 1) + fib(n - 2); }
  const v8Fib = fib(30);
  const bigVal = (BigInt(v8Fib) * 1000n + 35n).toString();
  const atCheck = [10, 20, 35].at(-1);
  esOut.textContent = `V8 fib(30)=${v8Fib} | BigInt=${bigVal} | at(-1)=${atCheck}`;

  // 2. Canvas 2D gradient + shapes + deterministic pixel hash
  const cv = document.getElementById('cv');
  const ctx = cv.getContext('2d');
  const grad = ctx.createLinearGradient(0, 0, cv.width, cv.height);
  grad.addColorStop(0, '#ff3366');
  grad.addColorStop(0.5, '#33dd99');
  grad.addColorStop(1, '#3366ff');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, cv.width, cv.height);
  ctx.fillStyle = 'rgba(255, 255, 0, 0.75)';
  ctx.beginPath();
  ctx.arc(80, 48, 30, 0, Math.PI * 2);
  ctx.fill();
  ctx.fillStyle = '#ffffff';
  ctx.font = 'bold 18px Arial';
  ctx.fillText('NT35 SKIA', 120, 54);

  const px = ctx.getImageData(0, 0, cv.width, cv.height).data;
  let h = 2166136261 >>> 0;
  for (let i = 0; i < px.length; i += 16) {
    h ^= px[i];
    h = Math.imul(h, 16777619) >>> 0;
  }
  const canvasHash = h.toString(16).padStart(8, '0');

  async function sendBeacon(params) {
    const qs = new URLSearchParams(params).toString();
    try {
      await fetch('/beacon?' + qs, { cache: 'no-store' });
    } catch (e) {
      statusEl.textContent += '\nBeacon error: ' + e;
    }
  }

  statusEl.textContent =
    `LOAD OK | v8_fib=${v8Fib} | canvas_hash=${canvasHash} | viewport=${window.innerWidth}x${window.innerHeight}`;

  await sendBeacon({
    stage: 'load',
    v8_fib: String(v8Fib),
    bigint: bigVal,
    canvas_hash: canvasHash,
    w: String(window.innerWidth),
    h: String(window.innerHeight),
    ua: navigator.userAgent.slice(0, 120)
  });

  // 3. Interactive handlers (click, scroll, key/input)
  let clicks = 0;
  const btn = document.getElementById('actionBtn');
  const inp = document.getElementById('textInput');
  const clickState = document.getElementById('clickState');

  function handleClick() {
    clicks++;
    btn.classList.add('clicked');
    btn.textContent = `CLICKED (${clicks})`;
    clickState.textContent = `Clicks=${clicks} (DOM UPDATED)`;
    document.body.style.background = 'linear-gradient(135deg, #064e3b 0%, #0f766e 50%, #1d4ed8 100%)';
    inp.focus();
    sendBeacon({ stage: 'click', clicks: String(clicks) });
  }
  btn.addEventListener('click', handleClick);
  document.addEventListener('mousedown', (ev) => {
    if (ev.target !== btn && ev.target !== inp) handleClick();
  });

  let scrollSent = false;
  window.addEventListener('scroll', () => {
    const sy = Math.round(window.scrollY);
    document.getElementById('scrollBadge').textContent = `scrollY=${sy}`;
    if (!scrollSent && sy > 0) {
      scrollSent = true;
      sendBeacon({ stage: 'scroll', y: String(sy) });
    }
  });

  let typed = '';
  document.addEventListener('keydown', (ev) => {
    if (ev.key && ev.key.length === 1) {
      typed += ev.key;
      if (document.activeElement !== inp) inp.value = typed;
      statusEl.textContent = `INTERACTIVE OK | clicks=${clicks} | scrollY=${Math.round(window.scrollY)} | typed=${typed}`;
      sendBeacon({ stage: 'key', text: typed });
    }
  });
})();
</script>
</body>
</html>
'''


def compile_launcher(ws: str, out_dir: str) -> str:
    nt_root = os.path.join(ws, "windows_nt_3_5_source_code/NT-782")
    port = os.path.join(ws, "arm64_port")
    rt_dir = os.path.join(ws, "arm64_port/build/win32_runtime")
    os.makedirs(out_dir, exist_ok=True)

    launcher_src = os.path.join(out_dir, "phase3_launcher.c")
    with open(launcher_src, "w", encoding="utf-8") as f:
        f.write(LAUNCHER_C)

    inc = [
        "-include", os.path.join(port, "gen/inc/arm64_compat.h"),
        "-I" + os.path.join(port, "gen/inc"),
        "-I" + os.path.join(nt_root, "PRIVATE/NTOS/INC"),
        "-I" + os.path.join(nt_root, "PRIVATE/INC"),
        "-I" + os.path.join(nt_root, "PUBLIC/OAK/INC"),
        "-I" + os.path.join(nt_root, "PUBLIC/SDK/INC"),
        "-I" + os.path.join(nt_root, "PUBLIC/SDK/INC/CRT"),
    ]
    defs = [
        "-D_ARM64_=1", "-D_M_ARM64=1", "-DNT_UP=1", "-DDEVL=1", "-DDBG=0",
        "-DCONDITION_HANDLING=1", "-DNT_INST=0", "-DWIN32=100",
        "-D_NT1X_=100", "-DWINNT=1", "-DUNICODE=1", "-D_UNICODE=1",
    ]
    base_cc = [
        CLANG, "--target=aarch64-windows-msvc", "-std=gnu99",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-mno-stack-arg-probe", "-fms-extensions", "-fms-compatibility",
        "-funwind-tables", "-fcommon", "-O2",
        "-Wall", "-Wno-unused-function", "-Wno-unknown-pragmas",
        "-Wno-pragma-pack", "-Wno-nonportable-include-path",
        "-Wno-microsoft-anon-tag", "-Werror=implicit-function-declaration",
    ]

    crt_obj = os.path.join(out_dir, "wincrt_winmain.obj")
    lnch_obj = os.path.join(out_dir, "phase3_launcher.obj")
    exe_path = os.path.join(out_dir, "phase3_launcher.exe")
    crt_src = os.path.join(port, "user_shell/wincrt_entry.c")

    for desc, cmd in [
        ("cc wincrt_entry.c", base_cc + ["-DBUILD_WINMAIN_STARTUP=1"] + defs + inc + ["-x", "c", "-c", crt_src, "-o", crt_obj]),
        ("cc phase3_launcher.c", base_cc + defs + inc + ["-x", "c", "-c", launcher_src, "-o", lnch_obj]),
    ]:
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print(f"FAIL [{desc}]:\n{r.stderr[:4000]}", file=sys.stderr)
            raise RuntimeError(f"Compilation failed: {desc}")

    link_cmd = [
        LLD, "/machine:arm64", "/subsystem:windows", "/nodefaultlib",
        "/errorlimit:0", "/base:0x00400000", "/fixed:no",
        "/entry:WinMainCRTStartup", "/stack:0x80000,0x10000",
        f"/out:{exe_path}", crt_obj, lnch_obj,
        os.path.join(rt_dir, "kernel32.lib"),
        os.path.join(rt_dir, "ntdll.lib"),
    ]
    r = subprocess.run(link_cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAIL [link phase3_launcher.exe]:\n{r.stderr[:4000]}", file=sys.stderr)
        raise RuntimeError("Link failed for phase3_launcher.exe")
    print(f"Built {exe_path} ({os.path.getsize(exe_path):,} bytes)")
    return exe_path


def make_launch_cmd_blob(cmdline: str) -> bytes:
    payload = LAUNCH_MAGIC + cmdline.encode("ascii") + b"\n"
    if len(payload) > LAUNCH_SLOT_SIZE:
        raise ValueError(f"LAUNCH.CMD exceeds {LAUNCH_SLOT_SIZE} bytes")
    return payload.ljust(LAUNCH_SLOT_SIZE, b" ")


def patch_launch_cmd_in_image(img_path: str, cmdline: str):
    """Fast in-place patch of C:\\CHROMIUM\\LAUNCH.CMD slot inside a temp copy of the disk image."""
    blob = make_launch_cmd_blob(cmdline)
    with open(img_path, "r+b") as f:
        data = f.read()
        pos = data.find(LAUNCH_MAGIC)
        if pos < 0:
            raise RuntimeError(f"LAUNCH_MAGIC marker not found in {img_path}")
        f.seek(pos)
        f.write(blob)


def collect_chromium_files(chromium_dir: str, exe_name: str) -> list:
    """Return list of (rel_dest, src_path) for Chromium runtime assets inside chromium_dir."""
    exe_path = os.path.join(chromium_dir, exe_name)
    if not os.path.isfile(exe_path):
        raise FileNotFoundError(f"Missing Chromium executable: {exe_path}")

    recommended = ["icudtl.dat", "content_shell.pak"]
    for req in recommended:
        if not os.path.isfile(os.path.join(chromium_dir, req)):
            print(f"  [WARN] Optional/expected Chromium asset not found in {chromium_dir}: {req}")
    if not any(os.path.isfile(os.path.join(chromium_dir, s)) for s in ("snapshot_blob.bin", "v8_context_snapshot.bin")):
        print(f"  [WARN] Optional/expected V8 snapshot not found in {chromium_dir}: snapshot_blob.bin / v8_context_snapshot.bin")

    staged = []
    allow_ext = (".exe", ".dll", ".dat", ".pak", ".bin", ".json", ".crt", ".pem")
    for root, dirs, files in os.walk(chromium_dir):
        # Skip huge debug/obj subdirectories if pointing directly at an out/ build dir
        rel_root = os.path.relpath(root, chromium_dir)
        in_asset_subdir = False
        if rel_root != ".":
            top = rel_root.split(os.sep)[0].lower()
            if top not in ("locales", "resources"):
                dirs[:] = []
                continue
            in_asset_subdir = True
        for fn in sorted(files):
            low = fn.lower()
            if low.endswith(".pdb") or low == ".ds_store":
                continue
            if in_asset_subdir or low.endswith(allow_ext):
                full = os.path.join(root, fn)
                rel = fn if rel_root == "." else os.path.join(rel_root, fn).replace("\\", "/")
                staged.append((f"CHROMIUM/{rel}", full))
    return staged


def stage_phase3_base_disk(ws: str, out_dir: str, launcher_exe: str, chromium_files: list, disk_mb: int) -> str:
    build = os.path.join(ws, "arm64_port/build")
    port = os.path.join(ws, "arm64_port")
    nt_root = os.path.join(ws, "windows_nt_3_5_source_code/NT-782")
    nls_dir = os.path.join(nt_root, "PRIVATE/WINDOWS/WINNLS/DATA")
    fnt_dir = os.path.join(build, "win32_gdi/fonts")

    launch_file = os.path.join(out_dir, "LAUNCH.CMD")
    with open(launch_file, "wb") as f:
        f.write(make_launch_cmd_blob("C:\\CHROMIUM\\content_shell.exe about:blank"))

    entries = [
        f"EFI/BOOT/BOOTAA64.EFI={build}/BOOTAA64.EFI",
        f"NT/SYSTEM32/NTOSKRNL.EXE={build}/NTOSKRNL.EXE",
        f"NT/SYSTEM32/HAL.DLL={build}/HAL.DLL",
        f"NT/SYSTEM32/CONFIG/SYSTEM={build}/SYSTEM",
        f"NT/SYSTEM32/PROGMAN.EXE={launcher_exe}",
        f"CHROMIUM/LAUNCH.CMD={launch_file}",
    ]
    seen = {"NTOSKRNL.EXE", "HAL.DLL", "PROGMAN.EXE"}

    for sub in ("win32_runtime", "win32_gdi", "win32_user", "win32_net", "win32_compat"):
        d = os.path.join(build, sub)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            up = fn.upper()
            p = os.path.join(d, fn)
            if os.path.isfile(p) and up.endswith((".DLL", ".EXE", ".DRV", ".CPL")) and up not in seen:
                seen.add(up)
                entries.append(f"NT/SYSTEM32/{up}={p}")

    for fn in ("C_1252.NLS", "C_437.NLS", "L_INTL.NLS", "UNICODE.NLS",
               "LOCALE.NLS", "CTYPE.NLS", "SORTKEY.NLS", "SORTTBLS.NLS"):
        p = os.path.join(nls_dir, fn)
        if os.path.isfile(p):
            entries.append(f"NT/SYSTEM32/{fn}={p}")

    if os.path.isdir(fnt_dir):
        for fn in sorted(os.listdir(fnt_dir)):
            if fn.upper().endswith((".FON", ".TTF")):
                entries.append(f"NT/SYSTEM32/{fn.upper()}={os.path.join(fnt_dir, fn)}")
        for fn in ("VGASYS.FON", "VGAFIX.FON", "VGAOEM.FON", "SSERIFE.FON"):
            p = os.path.join(fnt_dir, fn)
            if os.path.isfile(p):
                entries.append(f"NT/SYSTEM/{fn}={p}")

    for dest, src in chromium_files:
        entries.append(f"{dest}={src}")

    img_path = os.path.join(out_dir, "phase3_base.img")
    mkdisk = os.path.join(port, "tools/mkdisk.py")
    print(f"Staging {disk_mb} MB Phase 3 Chromium disk image ({len(chromium_files)} Chromium files)...")
    r = subprocess.run(["python3", mkdisk, img_path, str(disk_mb)] + entries, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAIL [mkdisk]:\n{r.stdout}\n{r.stderr}", file=sys.stderr)
        raise RuntimeError("mkdisk failed")
    print(r.stdout.strip())
    return img_path


def run_test_a_local(base_img: str, args, art_dir: str) -> bool:
    print("\n================ PHASE 3 TEST A: Local Modern Web Suite (10.0.2.2) ================")
    with test_ui.HostTestServer(host="127.0.0.1", port=0) as srv:
        srv.set_route("/", LOCAL_TEST_HTML, "text/html; charset=utf-8")
        srv.set_route("/test.html", LOCAL_TEST_HTML, "text/html; charset=utf-8")
        target_url = srv.guest_url("/")
        cmdline = f"C:\\CHROMIUM\\{args.exe_name} {args.chromium_flags} {target_url}"

        with tempfile.TemporaryDirectory(prefix="nt35_p3a_") as td:
            run_img = os.path.join(td, "disk.img")
            shutil.copy2(base_img, run_img)
            patch_launch_cmd_in_image(run_img, cmdline)

            png_load = os.path.join(art_dir, "phase3_local_load.png")
            png_interact = os.path.join(art_dir, "phase3_local_after_input.png")
            serial_log = os.path.join(art_dir, "phase3_local_serial.log")
            pcap_path = os.path.join(art_dir, "phase3_local.pcap") if args.pcap else None

            steps = [
                {"op": "wait_beacon", "query": {"stage": "load"}, "timeout": args.timeout, "required": True},
                {"op": "wait", "seconds": 1.5},
                {"op": "screenshot", "tag": "load", "path": png_load},
                {
                    "op": "assert_viewport",
                    "frame": "load",
                    "rect": [10, 90, 1014, 758],
                    "min_colors": 64,
                    "not_all_black": True,
                    "not_uniform": True,
                },
                # Click the interactive button / page body, scroll down with wheel, type text
                {"op": "click", "x": 140, "y": 420, "settle": 1.0},
                {"op": "wheel", "x": 512, "y": 500, "clicks": -5, "settle": 1.0},
                {"op": "type", "text": "NT35", "delay": 0.1, "settle": 1.0},
                {"op": "screenshot", "tag": "interact", "path": png_interact, "diff_from": "load", "require_diff": True},
            ]

            ui_args = test_ui.build_arg_parser().parse_args([
                "--image", run_img,
                "--writable-disk",  # already a temp copy; avoid copying 1 GB twice!
                "--mem", str(args.mem),
                "--net", "user",
                "--wait-serial", r"\[PHASE3\] CHROMIUM_STARTED",
                "--timeout", str(args.timeout),
                "--settle", "1.0",
                "--serial-log", serial_log,
            ] + (["--pcap", pcap_path] if pcap_path else []))
            ui_args.script_steps = steps

            vm_rc = test_ui.run_vm_test(ui_args, host_server=srv)

            load_b = next((b for b in srv.beacons if b.get("query", {}).get("stage") == "load"), None)
            interact_bs = [b for b in srv.beacons if b.get("query", {}).get("stage") in ("click", "scroll", "key")]
            v8_ok = bool(load_b and load_b["query"].get("v8_fib") == "832040" and load_b["query"].get("canvas_hash"))
            serial_txt = open(serial_log, "r", encoding="utf-8", errors="replace").read() if os.path.exists(serial_log) else ""
            exited_early = "[PHASE3] PROCESS_EXITED" in serial_txt

            print("  --- Test A Summary ---")
            print(f"  Load beacon     : {load_b['query'] if load_b else 'MISSING'}")
            print(f"  Interact beacons: {[b['query'] for b in interact_bs]}")
            print(f"  Premature exit  : {exited_early}")
            if os.path.exists(png_load):
                print(f"Screenshot: {os.path.abspath(png_load)} | Phase 3 Chromium Local HTML5/CSS3/Canvas/SVG/V8 Render")
            if os.path.exists(png_interact):
                print(f"Screenshot: {os.path.abspath(png_interact)} | Phase 3 Chromium Local Interactive Click+Scroll+Type")

            ok = (vm_rc == 0) and v8_ok and (len(interact_bs) >= 1) and (not exited_early)
            print(f"=== PHASE 3 TEST A (LOCAL): {'PASS' if ok else 'FAIL'} ===")
            return ok


def run_test_b_https(base_img: str, args, art_dir: str, url: str, idx: int) -> bool:
    safe_slug = re.sub(r"[^A-Za-z0-9]+", "_", url).strip("_")[:40]
    print(f"\n================ PHASE 3 TEST B{idx + 1}: Outbound HTTPS ({url}) ================")
    cmdline = f"C:\\CHROMIUM\\{args.exe_name} {args.chromium_flags} {url}"

    with tempfile.TemporaryDirectory(prefix=f"nt35_p3b{idx}_") as td:
        run_img = os.path.join(td, "disk.img")
        shutil.copy2(base_img, run_img)
        patch_launch_cmd_in_image(run_img, cmdline)

        png_loaded = os.path.join(art_dir, f"phase3_https_{idx}_{safe_slug}.png")
        png_scrolled = os.path.join(art_dir, f"phase3_https_{idx}_{safe_slug}_scrolled.png")
        serial_log = os.path.join(art_dir, f"phase3_https_{idx}_{safe_slug}_serial.log")
        pcap_path = os.path.join(art_dir, f"phase3_https_{idx}_{safe_slug}.pcap") if args.pcap else None

        min_colors = 6 if "example.com" in url else 16
        steps = [
            {"op": "wait", "seconds": args.https_settle},
            {"op": "screenshot", "tag": "loaded", "path": png_loaded},
            {
                "op": "assert_viewport",
                "frame": "loaded",
                "rect": [10, 90, 1014, 758],
                "min_colors": min_colors,
                "not_all_black": True,
                "not_uniform": True,
            },
            {"op": "wheel", "x": 512, "y": 420, "clicks": -5, "settle": 1.2},
            {"op": "screenshot", "tag": "scrolled", "path": png_scrolled, "diff_from": "loaded", "require_diff": False},
        ]

        ui_args = test_ui.build_arg_parser().parse_args([
            "--image", run_img,
            "--writable-disk",
            "--mem", str(args.mem),
            "--net", "user",
            "--wait-serial", r"\[PHASE3\] CHROMIUM_STARTED",
            "--timeout", str(args.timeout),
            "--settle", "1.0",
            "--serial-log", serial_log,
        ] + (["--pcap", pcap_path] if pcap_path else []))
        ui_args.script_steps = steps

        vm_rc = test_ui.run_vm_test(ui_args)
        serial_txt = open(serial_log, "r", encoding="utf-8", errors="replace").read() if os.path.exists(serial_log) else ""
        exited_early = "[PHASE3] PROCESS_EXITED" in serial_txt

        if os.path.exists(png_loaded):
            print(f"Screenshot: {os.path.abspath(png_loaded)} | Phase 3 Chromium Real HTTPS Render: {url}")
        ok = (vm_rc == 0) and (not exited_early)
        print(f"=== PHASE 3 TEST B{idx + 1} ({url}): {'PASS' if ok else 'FAIL'} ===")
        return ok


def main():
    ap = argparse.ArgumentParser(description="Phase 3 Gate: End-to-End Real Chromium on Windows NT 3.5 ARM64")
    ap.add_argument("--chromium-dir", required=True, help="Directory containing content_shell.exe + icudtl.dat + .pak + snapshot")
    ap.add_argument("--exe-name", default="content_shell.exe", help="Chromium executable filename (default: content_shell.exe)")
    ap.add_argument("--chromium-flags", default=DEFAULT_CHROMIUM_FLAGS, help="Command-line flags passed to Chromium")
    ap.add_argument("--workspace", default=None, help="Override NT 3.5 workspace root directory")
    ap.add_argument("--out-dir", default=None, help="Build/disk staging directory (default: <ws>/arm64_port/build/phase3_test)")
    ap.add_argument("--artifacts-dir", default=None, help="Output directory for screenshots, serial logs & pcaps")
    ap.add_argument("--mem", type=int, default=2048, help="Guest RAM in MB (default 2048)")
    ap.add_argument("--disk-mb", type=int, default=1024, help="Test disk image size in MB (default 1024)")
    ap.add_argument("--timeout", type=float, default=90.0, help="Launch + load timeout in seconds (default 90)")
    ap.add_argument("--https-settle", type=float, default=18.0, help="Seconds to wait for outbound HTTPS page load (default 18)")
    ap.add_argument("--https-urls", nargs="+",
                    default=["https://example.com/", "https://news.ycombinator.com/", "https://en.wikipedia.org/wiki/Windows_NT_3.5"],
                    help="Outbound modern HTTPS URLs to render and capture")
    ap.add_argument("--skip-local", action="store_true", help="Skip Test A (local 10.0.2.2 HTML5/V8/Canvas/fetch suite)")
    ap.add_argument("--skip-https", action="store_true", help="Skip Test B (real outbound HTTPS websites)")
    ap.add_argument("--skip-pe-audit", action="store_true", help="Skip PE32+ import closure preflight audit")
    ap.add_argument("--check-delayload", action="store_true", help="Fail preflight on missing delay-load imports")
    ap.add_argument("--audit-only", action="store_true", help="Only run PE32+ closure preflight & launcher compile")
    ap.add_argument("--pcap", action="store_true", help="Capture guest network .pcap files via QEMU filter-dump")
    args = ap.parse_args()

    ws = os.path.abspath(args.workspace) if args.workspace else test_ui.WORKSPACE
    out_dir = args.out_dir or os.path.join(ws, "arm64_port/build/phase3_test")
    art_dir = args.artifacts_dir or out_dir
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(art_dir, exist_ok=True)

    chromium_files = collect_chromium_files(args.chromium_dir, args.exe_name)
    exe_full = os.path.join(args.chromium_dir, args.exe_name)

    pe_ok = True
    if not args.skip_pe_audit:
        extra_pes = [exe_full] + [
            src for _, src in chromium_files
            if src != exe_full and src.lower().endswith(".dll")
        ]
        pe_ok = test_ui.audit_pe_closure(
            extra_pes=extra_pes,
            check_delayload=args.check_delayload,
            workspace=ws,
        )

    launcher_exe = compile_launcher(ws, out_dir)
    if args.audit_only:
        print(f"=== Phase 3 audit-only {'PASS' if pe_ok else 'FAIL'} ===")
        return 0 if pe_ok else 1

    if not pe_ok:
        print("FAIL: Preflight PE32+ import closure audit failed (use --skip-pe-audit to override).", file=sys.stderr)
        return 1

    base_img = stage_phase3_base_disk(ws, out_dir, launcher_exe, chromium_files, args.disk_mb)

    all_ok = True
    if not args.skip_local:
        if not run_test_a_local(base_img, args, art_dir):
            all_ok = False
    if not args.skip_https:
        for i, url in enumerate(args.https_urls):
            if not run_test_b_https(base_img, args, art_dir, url, i):
                all_ok = False

    print(f"\n=== PHASE 3 CHROMIUM GATE: {'PASS' if all_ok else 'FAIL'} ===")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
