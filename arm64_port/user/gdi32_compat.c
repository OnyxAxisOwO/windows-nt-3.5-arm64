/*++
ARM64 Modern Win32 Compatibility Layer for Windows NT 3.5 (Build 782) GDI32.DLL.

Implements modern GDI32 APIs required by Chromium & Skia:
  - GdiAlphaBlend: real premultiplied 32bpp BGRA software Porter-Duff Source-Over
    compositing via CreateDIBSection + BitBlt (handles AC_SRC_ALPHA & SourceConstantAlpha)
  - GdiTransparentBlt: real software color-key blit
  - EnumFontFamiliesExW/A: wraps NT 3.5 EnumFontFamiliesW/A
  - GetFontUnicodeRanges: parses real TrueType 'cmap' table (format 4) via GetFontData
  - AddFontResourceExW/A, RemoveFontResourceExW/A
  - AddFontMemResourceEx, RemoveFontMemResourceEx (stages TTF to C:\TEMP + AddFontResourceW)
  - SetLayout, GetLayout, GetICMProfileW, SetDCBrushColor, GetDCBrushColor,
    SetDCPenColor, GetDCPenColor
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _GDI32_ 1

#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <windows.h>

/* ============================================================================
 * 1. GdiAlphaBlend (Software Premultiplied BGRA Porter-Duff Source-Over)
 * ============================================================================ */

typedef struct _GDI_BLENDFUNCTION {
    BYTE BlendOp;
    BYTE BlendFlags;
    BYTE SourceConstantAlpha;
    BYTE AlphaFormat;
} GDI_BLENDFUNCTION;

#define GDI_AC_SRC_OVER  0x00
#define GDI_AC_SRC_ALPHA 0x01

BOOL WINAPI GdiAlphaBlend(
    HDC hdcDest, int xoriginDest, int yoriginDest, int wDest, int hDest,
    HDC hdcSrc,  int xoriginSrc,  int yoriginSrc,  int wSrc,  int hSrc,
    DWORD ftnRaw)
{
    if (!hdcDest || !hdcSrc || wDest <= 0 || hDest <= 0 || wSrc <= 0 || hSrc <= 0) {
        return FALSE;
    }
    GDI_BLENDFUNCTION bf;
    bf.BlendOp             = (BYTE)(ftnRaw & 0xFF);
    bf.BlendFlags          = (BYTE)((ftnRaw >> 8) & 0xFF);
    bf.SourceConstantAlpha = (BYTE)((ftnRaw >> 16) & 0xFF);
    bf.AlphaFormat         = (BYTE)((ftnRaw >> 24) & 0xFF);

    if (bf.SourceConstantAlpha == 0) return TRUE;
    if (bf.SourceConstantAlpha == 255 && !(bf.AlphaFormat & GDI_AC_SRC_ALPHA)) {
        if (wDest == wSrc && hDest == hSrc) {
            return BitBlt(hdcDest, xoriginDest, yoriginDest, wDest, hDest,
                          hdcSrc, xoriginSrc, yoriginSrc, SRCCOPY);
        }
        return StretchBlt(hdcDest, xoriginDest, yoriginDest, wDest, hDest,
                          hdcSrc, xoriginSrc, yoriginSrc, wSrc, hSrc, SRCCOPY);
    }

    BITMAPINFO bmi;
    RtlZeroMemory(&bmi, sizeof(bmi));
    bmi.bmiHeader.biSize        = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth       = wDest;
    bmi.bmiHeader.biHeight      = -hDest; /* top-down 32bpp BGRA */
    bmi.bmiHeader.biPlanes      = 1;
    bmi.bmiHeader.biBitCount    = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    BYTE *dstBits = NULL, *srcBits = NULL;
    HDC memDst = CreateCompatibleDC(hdcDest);
    HDC memSrc = CreateCompatibleDC(hdcSrc);
    if (!memDst || !memSrc) {
        if (memDst) DeleteDC(memDst);
        if (memSrc) DeleteDC(memSrc);
        return FALSE;
    }

    HBITMAP hbmDst = CreateDIBSection(memDst, &bmi, DIB_RGB_COLORS, (VOID **)&dstBits, NULL, 0);
    HBITMAP hbmSrc = CreateDIBSection(memSrc, &bmi, DIB_RGB_COLORS, (VOID **)&srcBits, NULL, 0);
    if (!hbmDst || !hbmSrc || !dstBits || !srcBits) {
        if (hbmDst) DeleteObject(hbmDst);
        if (hbmSrc) DeleteObject(hbmSrc);
        DeleteDC(memDst);
        DeleteDC(memSrc);
        return FALSE;
    }

    HGDIOBJ oldDst = SelectObject(memDst, hbmDst);
    HGDIOBJ oldSrc = SelectObject(memSrc, hbmSrc);

    /* Capture destination pixels and scaled source pixels */
    BitBlt(memDst, 0, 0, wDest, hDest, hdcDest, xoriginDest, yoriginDest, SRCCOPY);
    if (wDest == wSrc && hDest == hSrc) {
        BitBlt(memSrc, 0, 0, wDest, hDest, hdcSrc, xoriginSrc, yoriginSrc, SRCCOPY);
    } else {
        StretchBlt(memSrc, 0, 0, wDest, hDest, hdcSrc, xoriginSrc, yoriginSrc, wSrc, hSrc, SRCCOPY);
    }

    ULONG npix = (ULONG)wDest * (ULONG)hDest;
    ULONG sca = bf.SourceConstantAlpha;
    BOOL usePerPixel = (bf.AlphaFormat & GDI_AC_SRC_ALPHA) != 0;

    for (ULONG i = 0; i < npix; i++) {
        BYTE *s = srcBits + i * 4;
        BYTE *d = dstBits + i * 4;
        if (usePerPixel) {
            /* Premultiplied source: out = src * (sca/255) + dst * (1 - (srcA*sca)/(255*255)) */
            ULONG sa = (s[3] * sca + 127) / 255;
            ULONG invA = 255 - sa;
            for (int c = 0; c < 3; c++) {
                ULONG sv = (s[c] * sca + 127) / 255;
                ULONG out = sv + ((d[c] * invA + 127) / 255);
                d[c] = (out > 255) ? 255 : (BYTE)out;
            }
            ULONG oa = sa + ((d[3] * invA + 127) / 255);
            d[3] = (oa > 255) ? 255 : (BYTE)oa;
        } else {
            ULONG invA = 255 - sca;
            for (int c = 0; c < 3; c++) {
                d[c] = (BYTE)((s[c] * sca + d[c] * invA + 127) / 255);
            }
        }
    }

    BOOL ok = BitBlt(hdcDest, xoriginDest, yoriginDest, wDest, hDest, memDst, 0, 0, SRCCOPY);

    SelectObject(memDst, oldDst);
    SelectObject(memSrc, oldSrc);
    DeleteObject(hbmDst);
    DeleteObject(hbmSrc);
    DeleteDC(memDst);
    DeleteDC(memSrc);
    return ok;
}

BOOL WINAPI GdiTransparentBlt(
    HDC hdcDest, int xoriginDest, int yoriginDest, int wDest, int hDest,
    HDC hdcSrc,  int xoriginSrc,  int yoriginSrc,  int wSrc,  int hSrc,
    UINT crTransparent)
{
    if (!hdcDest || !hdcSrc || wDest <= 0 || hDest <= 0 || wSrc <= 0 || hSrc <= 0) return FALSE;
    BITMAPINFO bmi;
    RtlZeroMemory(&bmi, sizeof(bmi));
    bmi.bmiHeader.biSize        = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth       = wDest;
    bmi.bmiHeader.biHeight      = -hDest;
    bmi.bmiHeader.biPlanes      = 1;
    bmi.bmiHeader.biBitCount    = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    BYTE *dstBits = NULL, *srcBits = NULL;
    HDC memDst = CreateCompatibleDC(hdcDest);
    HDC memSrc = CreateCompatibleDC(hdcSrc);
    HBITMAP hbmDst = memDst ? CreateDIBSection(memDst, &bmi, DIB_RGB_COLORS, (VOID **)&dstBits, NULL, 0) : NULL;
    HBITMAP hbmSrc = memSrc ? CreateDIBSection(memSrc, &bmi, DIB_RGB_COLORS, (VOID **)&srcBits, NULL, 0) : NULL;
    if (!hbmDst || !hbmSrc || !dstBits || !srcBits) {
        if (hbmDst) DeleteObject(hbmDst);
        if (hbmSrc) DeleteObject(hbmSrc);
        if (memDst) DeleteDC(memDst);
        if (memSrc) DeleteDC(memSrc);
        return FALSE;
    }

    HGDIOBJ oldDst = SelectObject(memDst, hbmDst);
    HGDIOBJ oldSrc = SelectObject(memSrc, hbmSrc);
    BitBlt(memDst, 0, 0, wDest, hDest, hdcDest, xoriginDest, yoriginDest, SRCCOPY);
    StretchBlt(memSrc, 0, 0, wDest, hDest, hdcSrc, xoriginSrc, yoriginSrc, wSrc, hSrc, SRCCOPY);

    BYTE tr = (BYTE)(crTransparent & 0xFF);
    BYTE tg = (BYTE)((crTransparent >> 8) & 0xFF);
    BYTE tb = (BYTE)((crTransparent >> 16) & 0xFF);
    ULONG npix = (ULONG)wDest * (ULONG)hDest;
    for (ULONG i = 0; i < npix; i++) {
        BYTE *s = srcBits + i * 4;
        if (s[0] != tb || s[1] != tg || s[2] != tr) {
            BYTE *d = dstBits + i * 4;
            d[0] = s[0]; d[1] = s[1]; d[2] = s[2]; d[3] = s[3];
        }
    }
    BOOL ok = BitBlt(hdcDest, xoriginDest, yoriginDest, wDest, hDest, memDst, 0, 0, SRCCOPY);
    SelectObject(memDst, oldDst);
    SelectObject(memSrc, oldSrc);
    DeleteObject(hbmDst);
    DeleteObject(hbmSrc);
    DeleteDC(memDst);
    DeleteDC(memSrc);
    return ok;
}

/* ============================================================================
 * 2. Font Enumeration, Unicode Ranges (TTF cmap) & Memory Font Resource Shims
 * ============================================================================ */

typedef int (CALLBACK *FONTENUMPROCW_COMPAT)(const LOGFONTW *, const TEXTMETRICW *, DWORD, LPARAM);
typedef int (CALLBACK *FONTENUMPROCA_COMPAT)(const LOGFONTA *, const TEXTMETRICA *, DWORD, LPARAM);

int WINAPI EnumFontFamiliesExW(
    HDC hdc, LPLOGFONTW lpLogfont, FONTENUMPROCW_COMPAT lpProc, LPARAM lParam, DWORD dwFlags)
{
    (void)dwFlags;
    LPCWSTR face = (lpLogfont && lpLogfont->lfFaceName[0]) ? lpLogfont->lfFaceName : NULL;
    return EnumFontFamiliesW(hdc, face, (FONTENUMPROC)lpProc, lParam);
}

int WINAPI EnumFontFamiliesExA(
    HDC hdc, LPLOGFONTA lpLogfont, FONTENUMPROCA_COMPAT lpProc, LPARAM lParam, DWORD dwFlags)
{
    (void)dwFlags;
    LPCSTR face = (lpLogfont && lpLogfont->lfFaceName[0]) ? lpLogfont->lfFaceName : NULL;
    return EnumFontFamiliesA(hdc, face, (FONTENUMPROC)lpProc, lParam);
}

typedef struct _GDI_WCRANGE {
    WCHAR  wcLow;
    USHORT cGlyphs;
} GDI_WCRANGE;

typedef struct _GDI_GLYPHSET {
    DWORD       cbThis;
    DWORD       flAccel;
    DWORD       cGlyphsSupported;
    DWORD       cRanges;
    GDI_WCRANGE ranges[1];
} GDI_GLYPHSET;

static USHORT gdi_be16(const BYTE *p) { return (USHORT)(((USHORT)p[0] << 8) | p[1]); }
static ULONG  gdi_be32(const BYTE *p) { return ((ULONG)p[0] << 24) | ((ULONG)p[1] << 16) | ((ULONG)p[2] << 8) | p[3]; }

DWORD WINAPI GetFontUnicodeRanges(HDC hdc, GDI_GLYPHSET *lpgs) {
    /* Try parsing real TrueType 'cmap' (0x70616D63 little-endian) format 4 subtable */
    DWORD cmapSz = GetFontData(hdc, 0x70616D63UL, 0, NULL, 0);
    if (cmapSz != GDI_ERROR && cmapSz >= 12 && cmapSz < 2 * 1024 * 1024) {
        BYTE *buf = (BYTE *)RtlAllocateHeap(RtlProcessHeap(), 0, cmapSz);
        if (buf) {
            if (GetFontData(hdc, 0x70616D63UL, 0, buf, cmapSz) == cmapSz) {
                USHORT numSub = gdi_be16(buf + 2);
                ULONG fmt4Off = 0;
                for (USHORT i = 0; i < numSub && (ULONG)(4 + (i + 1) * 8) <= cmapSz; i++) {
                    USHORT plat = gdi_be16(buf + 4 + i * 8);
                    USHORT enc  = gdi_be16(buf + 4 + i * 8 + 2);
                    ULONG  off  = gdi_be32(buf + 4 + i * 8 + 4);
                    if ((plat == 3 && (enc == 1 || enc == 10)) || plat == 0) {
                        if (off + 14 <= cmapSz && gdi_be16(buf + off) == 4) {
                            fmt4Off = off;
                            break;
                        }
                    }
                }
                if (fmt4Off != 0) {
                    USHORT segCountX2 = gdi_be16(buf + fmt4Off + 6);
                    USHORT segCount = segCountX2 / 2;
                    ULONG endOff   = fmt4Off + 14;
                    ULONG startOff = endOff + segCountX2 + 2;
                    if (segCount > 0 && startOff + segCountX2 <= cmapSz) {
                        DWORD validRanges = 0;
                        DWORD totalGlyphs = 0;
                        for (USHORT s = 0; s < segCount; s++) {
                            USHORT sc = gdi_be16(buf + startOff + s * 2);
                            USHORT ec = gdi_be16(buf + endOff + s * 2);
                            if (sc == 0xFFFF && ec == 0xFFFF) break;
                            if (ec >= sc) {
                                validRanges++;
                                totalGlyphs += (DWORD)(ec - sc + 1);
                            }
                        }
                        DWORD need = (DWORD)(sizeof(GDI_GLYPHSET) + (validRanges > 1 ? (validRanges - 1) * sizeof(GDI_WCRANGE) : 0));
                        if (!lpgs) {
                            RtlFreeHeap(RtlProcessHeap(), 0, buf);
                            return need;
                        }
                        if (lpgs->cbThis >= need) {
                            lpgs->cbThis = need;
                            lpgs->flAccel = 0;
                            lpgs->cGlyphsSupported = totalGlyphs;
                            lpgs->cRanges = validRanges;
                            DWORD idx = 0;
                            for (USHORT s = 0; s < segCount && idx < validRanges; s++) {
                                USHORT sc = gdi_be16(buf + startOff + s * 2);
                                USHORT ec = gdi_be16(buf + endOff + s * 2);
                                if (sc == 0xFFFF && ec == 0xFFFF) break;
                                if (ec >= sc) {
                                    lpgs->ranges[idx].wcLow   = (WCHAR)sc;
                                    lpgs->ranges[idx].cGlyphs = (USHORT)(ec - sc + 1);
                                    idx++;
                                }
                            }
                            RtlFreeHeap(RtlProcessHeap(), 0, buf);
                            return need;
                        }
                    }
                }
            }
            RtlFreeHeap(RtlProcessHeap(), 0, buf);
        }
    }

    /* Fallback: Basic Latin printable range (0x0020..0x007E) */
    DWORD need = sizeof(GDI_GLYPHSET);
    if (!lpgs) return need;
    if (lpgs->cbThis < need) return 0;
    lpgs->cbThis           = need;
    lpgs->flAccel          = 0;
    lpgs->cGlyphsSupported = 95;
    lpgs->cRanges          = 1;
    lpgs->ranges[0].wcLow   = 0x0020;
    lpgs->ranges[0].cGlyphs = 95;
    return need;
}

int WINAPI AddFontResourceExW(LPCWSTR name, DWORD fl, PVOID res) {
    (void)fl; (void)res;
    return AddFontResourceW(name);
}

int WINAPI AddFontResourceExA(LPCSTR name, DWORD fl, PVOID res) {
    (void)fl; (void)res;
    return AddFontResourceA(name);
}

BOOL WINAPI RemoveFontResourceExW(LPCWSTR name, DWORD fl, PVOID pdv) {
    (void)fl; (void)pdv;
    return RemoveFontResourceW(name);
}

BOOL WINAPI RemoveFontResourceExA(LPCSTR name, DWORD fl, PVOID pdv) {
    (void)fl; (void)pdv;
    return RemoveFontResourceA(name);
}

typedef struct _GDI_MEM_FONT {
    WCHAR Path[MAX_PATH];
} GDI_MEM_FONT;

static volatile LONG g_mem_font_seq = 0;

HANDLE WINAPI AddFontMemResourceEx(PVOID pFileView, DWORD cjSize, PVOID pvResrved, DWORD *pNumFonts) {
    (void)pvResrved;
    if (!pFileView || cjSize == 0) {
        if (pNumFonts) *pNumFonts = 0;
        return NULL;
    }
    GDI_MEM_FONT *mf = (GDI_MEM_FONT *)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, sizeof(GDI_MEM_FONT));
    if (!mf) return NULL;

    LONG seq = __atomic_add_fetch(&g_mem_font_seq, 1, __ATOMIC_RELAXED);
    /* Build C:\TEMP\ntf_<seq>.ttf without sprintf dependency */
    WCHAR *p = mf->Path;
    const WCHAR *pre = L"C:\\TEMP\\ntf_";
    while (*pre) *p++ = *pre++;
    WCHAR digs[16]; int nd = 0;
    ULONG v = (ULONG)seq;
    if (v == 0) digs[nd++] = L'0';
    else while (v) { digs[nd++] = (WCHAR)(L'0' + (v % 10)); v /= 10; }
    while (nd > 0) *p++ = digs[--nd];
    const WCHAR *ext = L".ttf";
    while (*ext) *p++ = *ext++;
    *p = 0;

    HANDLE hf = CreateFileW(mf->Path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        RtlFreeHeap(RtlProcessHeap(), 0, mf);
        if (pNumFonts) *pNumFonts = 0;
        return NULL;
    }
    DWORD written = 0;
    BOOL wrOk = WriteFile(hf, pFileView, cjSize, &written, NULL);
    CloseHandle(hf);
    if (!wrOk || written != cjSize) {
        DeleteFileW(mf->Path);
        RtlFreeHeap(RtlProcessHeap(), 0, mf);
        if (pNumFonts) *pNumFonts = 0;
        return NULL;
    }
    int added = AddFontResourceW(mf->Path);
    if (added <= 0) {
        DeleteFileW(mf->Path);
        RtlFreeHeap(RtlProcessHeap(), 0, mf);
        if (pNumFonts) *pNumFonts = 0;
        return NULL;
    }
    if (pNumFonts) *pNumFonts = (DWORD)added;
    return (HANDLE)mf;
}

BOOL WINAPI RemoveFontMemResourceEx(HANDLE h) {
    GDI_MEM_FONT *mf = (GDI_MEM_FONT *)h;
    if (!mf) return FALSE;
    RemoveFontResourceW(mf->Path);
    DeleteFileW(mf->Path);
    RtlFreeHeap(RtlProcessHeap(), 0, mf);
    return TRUE;
}

/* ============================================================================
 * 3. Layout, ICM Profile & DC Brush/Pen Color State
 * ============================================================================ */

DWORD WINAPI SetLayout(HDC hdc, DWORD l) { (void)hdc; (void)l; return 0; }
DWORD WINAPI GetLayout(HDC hdc) { (void)hdc; return 0; }

BOOL WINAPI GetICMProfileW(HDC hdc, LPDWORD pBufSize, LPWSTR pszFilename) {
    (void)hdc; (void)pBufSize; (void)pszFilename;
    SetLastError(ERROR_FILE_NOT_FOUND);
    return FALSE;
}

static COLORREF g_dc_brush_color = RGB(255, 255, 255);
static COLORREF g_dc_pen_color   = RGB(0, 0, 0);

COLORREF WINAPI SetDCBrushColor(HDC hdc, COLORREF color) {
    (void)hdc;
    COLORREF prev = g_dc_brush_color;
    g_dc_brush_color = color;
    return prev;
}

COLORREF WINAPI GetDCBrushColor(HDC hdc) {
    (void)hdc;
    return g_dc_brush_color;
}

COLORREF WINAPI SetDCPenColor(HDC hdc, COLORREF color) {
    (void)hdc;
    COLORREF prev = g_dc_pen_color;
    g_dc_pen_color = color;
    return prev;
}

COLORREF WINAPI GetDCPenColor(HDC hdc) {
    (void)hdc;
    return g_dc_pen_color;
}
