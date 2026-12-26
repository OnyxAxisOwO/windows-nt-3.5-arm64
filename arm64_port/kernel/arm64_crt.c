/*++
Freestanding ARM64 Kernel CRT for Windows NT 3.5 (Build 782).
Includes NT-specific %Z (PANSI_STRING), %wZ (PUNICODE_STRING), and %ws (PWSTR)
format specifiers required by NTOS/INIT/INIT.C and kernel DbgPrint/sprintf.
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define _NTSYSTEM_ 1
#define NT_UP 1

#include "ntos.h"

/* Character classification table expected by NT 3.5 <ctype.h> */
unsigned short _ctype[257] = {
    0, /* EOF */
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x28,0x28,0x28,0x28,0x28,0x20,0x20,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,
    0x48,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,
    0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x10,0x10,0x10,0x10,0x10,0x10,
    0x10,0x81,0x81,0x81,0x81,0x81,0x81,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
    0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x10,0x10,0x10,0x10,0x10,
    0x10,0x82,0x82,0x82,0x82,0x82,0x82,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
    0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x10,0x10,0x10,0x10,0x20
};
unsigned short *_pctype = &_ctype[1];

#undef toupper
#undef tolower
#undef isdigit
#undef isspace
#undef isalpha
#undef isalnum
#undef isxdigit
#undef isprint
#undef islower
#undef isupper

int toupper(int c) { return (c >= 'a' && c <= 'z') ? (c - 32) : c; }
int tolower(int c) { return (c >= 'A' && c <= 'Z') ? (c + 32) : c; }
int isdigit(int c) { return (c >= '0' && c <= '9'); }
int isspace(int c) { return (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'); }
int isupper(int c) { return (c >= 'A' && c <= 'Z'); }
int islower(int c) { return (c >= 'a' && c <= 'z'); }
int isalpha(int c) { return isupper(c) || islower(c); }
int isalnum(int c) { return isalpha(c) || isdigit(c); }
int isxdigit(int c) { return isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
int isprint(int c) { return (c >= 0x20 && c <= 0x7E); }
int iscntrl(int c) { return (c >= 0 && c < 0x20) || c == 0x7F; }
int ispunct(int c) { return isprint(c) && !isalnum(c) && c != ' '; }
int isgraph(int c) { return (c > 0x20 && c <= 0x7E); }

void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    if (d == s || n == 0) return dst;
    if (d < s || d >= s + n) {
        while (n--) *d++ = *s++;
    } else {
        d += n; s += n;
        while (n--) *--d = *--s;
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    while (n--) *d++ = (unsigned char)c;
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    while (n--) {
        if (*x != *y) return (int)*x - (int)*y;
        x++; y++;
    }
    return 0;
}

size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

char *strcpy(char *d, const char *s) {
    char *r = d;
    while ((*d++ = *s++) != 0) {}
    return r;
}

char *strncpy(char *d, const char *s, size_t n) {
    char *r = d;
    while (n && *s) { *d++ = *s++; n--; }
    while (n--) *d++ = '\0';
    return r;
}

char *strcat(char *d, const char *s) {
    char *r = d;
    while (*d) d++;
    while ((*d++ = *s++) != 0) {}
    return r;
}

char *strncat(char *d, const char *s, size_t n) {
    char *r = d;
    while (*d) d++;
    while (n-- && *s) *d++ = *s++;
    *d = '\0';
    return r;
}

int strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int strncmp(const char *a, const char *b, size_t n) {
    while (n--) {
        if (*a != *b || *a == 0) return (int)(unsigned char)*a - (int)(unsigned char)*b;
        a++; b++;
    }
    return 0;
}

int _stricmp(const char *a, const char *b) {
    while (*a && *b) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        a++; b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

int _strnicmp(const char *a, const char *b, size_t n) {
    while (n--) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb || ca == 0) return ca - cb;
        a++; b++;
    }
    return 0;
}

char *strchr(const char *s, int c) {
    while (*s) {
        if (*s == (char)c) return (char *)s;
        s++;
    }
    return (c == 0) ? (char *)s : NULL;
}

char *strrchr(const char *s, int c) {
    const char *last = NULL;
    do {
        if (*s == (char)c) last = s;
    } while (*s++);
    return (char *)last;
}

char *strstr(const char *haystack, const char *needle) {
    if (!*needle) return (char *)haystack;
    size_t nlen = strlen(needle);
    while (*haystack) {
        if (strncmp(haystack, needle, nlen) == 0) return (char *)haystack;
        haystack++;
    }
    return NULL;
}

char *_strupr(char *s) {
    char *p = s;
    while (*p) { *p = (char)toupper((unsigned char)*p); p++; }
    return s;
}

#undef strupr
char *strupr(char *s) { return _strupr(s); }

char *_strlwr(char *s) {
    char *p = s;
    while (*p) { *p = (char)tolower((unsigned char)*p); p++; }
    return s;
}

long atol(const char *s) {
    long v = 0;
    int neg = 0;
    while (isspace((unsigned char)*s)) s++;
    if (*s == '-') { neg = 1; s++; }
    else if (*s == '+') s++;
    while (isdigit((unsigned char)*s)) { v = v * 10 + (*s - '0'); s++; }
    return neg ? -v : v;
}

int atoi(const char *s) { return (int)atol(s); }

size_t wcslen(const wchar_t *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

wchar_t *wcscpy(wchar_t *d, const wchar_t *s) {
    wchar_t *r = d;
    while ((*d++ = *s++) != 0) {}
    return r;
}

wchar_t *wcsncpy(wchar_t *d, const wchar_t *s, size_t n) {
    wchar_t *r = d;
    while (n && *s) { *d++ = *s++; n--; }
    while (n--) *d++ = 0;
    return r;
}

wchar_t *wcscat(wchar_t *d, const wchar_t *s) {
    wchar_t *r = d;
    while (*d) d++;
    while ((*d++ = *s++) != 0) {}
    return r;
}

int wcscmp(const wchar_t *a, const wchar_t *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)*a - (int)*b;
}

int wcsncmp(const wchar_t *a, const wchar_t *b, size_t n) {
    while (n--) {
        if (*a != *b || *a == 0) return (int)*a - (int)*b;
        a++; b++;
    }
    return 0;
}

int _wcsicmp(const wchar_t *a, const wchar_t *b) {
    while (*a && *b) {
        int ca = (*a >= 'A' && *a <= 'Z') ? (*a + 32) : *a;
        int cb = (*b >= 'A' && *b <= 'Z') ? (*b + 32) : *b;
        if (ca != cb) return ca - cb;
        a++; b++;
    }
    int ca = (*a >= 'A' && *a <= 'Z') ? (*a + 32) : *a;
    int cb = (*b >= 'A' && *b <= 'Z') ? (*b + 32) : *b;
    return ca - cb;
}

int _wcsnicmp(const wchar_t *a, const wchar_t *b, size_t n) {
    while (n--) {
        int ca = (*a >= 'A' && *a <= 'Z') ? (*a + 32) : *a;
        int cb = (*b >= 'A' && *b <= 'Z') ? (*b + 32) : *b;
        if (ca != cb || ca == 0) return ca - cb;
        a++; b++;
    }
    return 0;
}

wchar_t *wcschr(const wchar_t *s, wchar_t c) {
    while (*s) { if (*s == c) return (wchar_t *)s; s++; }
    return (c == 0) ? (wchar_t *)s : NULL;
}

wchar_t *wcsrchr(const wchar_t *s, wchar_t c) {
    const wchar_t *last = NULL;
    do { if (*s == c) last = s; } while (*s++);
    return (wchar_t *)last;
}

wchar_t *wcsstr(const wchar_t *h, const wchar_t *n) {
    if (!*n) return (wchar_t *)h;
    size_t nl = wcslen(n);
    while (*h) {
        if (wcsncmp(h, n, nl) == 0) return (wchar_t *)h;
        h++;
    }
    return NULL;
}

void qsort(void *base, size_t num, size_t size, int (*cmp)(const void *, const void *)) {
    unsigned char *b = (unsigned char *)base;
    for (size_t i = 1; i < num; i++) {
        size_t j = i;
        while (j > 0 && cmp(b + (j - 1) * size, b + j * size) > 0) {
            for (size_t k = 0; k < size; k++) {
                unsigned char t = b[(j - 1) * size + k];
                b[(j - 1) * size + k] = b[j * size + k];
                b[j * size + k] = t;
            }
            j--;
        }
    }
}

/* ============================================================================
 * NT-compatible vsprintf / _vsnprintf / sprintf / _snwprintf
 * Supports: %d %i %u %x %X %p %c %s %ws %S %Z %wZ %% + width/zero-pad/l/ll
 * ============================================================================ */

static int fmt_out(char *buf, size_t max, size_t *pos, const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (*pos + 1 < max) buf[*pos] = s[i];
        (*pos)++;
    }
    return (int)len;
}

static void fmt_uint(char *buf, size_t max, size_t *pos, unsigned long long v, int base, int upper, int width, int zero_pad, int is_neg) {
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[32];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    else while (v > 0) { tmp[n++] = digits[v % (unsigned)base]; v /= (unsigned)base; }
    int total = n + (is_neg ? 1 : 0);
    if (is_neg && zero_pad) fmt_out(buf, max, pos, "-", 1);
    while (total < width) {
        char pad = zero_pad ? '0' : ' ';
        fmt_out(buf, max, pos, &pad, 1);
        total++;
    }
    if (is_neg && !zero_pad) fmt_out(buf, max, pos, "-", 1);
    while (n > 0) fmt_out(buf, max, pos, &tmp[--n], 1);
}

int _vsnprintf(char *buf, size_t count, const char *fmt, va_list ap) {
    size_t pos = 0;
    while (*fmt) {
        if (*fmt != '%') {
            fmt_out(buf, count, &pos, fmt++, 1);
            continue;
        }
        fmt++;
        int zero_pad = 0, width = 0, is_long = 0, is_wide = 0, left_align = 0;
        if (*fmt == '-') { left_align = 1; fmt++; }
        if (*fmt == '0') { zero_pad = 1; fmt++; }
        while (*fmt >= '0' && *fmt <= '9') { width = width * 10 + (*fmt - '0'); fmt++; }
        if (*fmt == '.') { fmt++; while (*fmt >= '0' && *fmt <= '9') fmt++; }
        if (*fmt == 'l') { is_long = 1; fmt++; if (*fmt == 'l') { is_long = 2; fmt++; } }
        else if (*fmt == 'h') { fmt++; }
        else if (*fmt == 'w') { is_wide = 1; fmt++; }
        else if (*fmt == 'I' && fmt[1] == '6' && fmt[2] == '4') { is_long = 2; fmt += 3; }

        char spec = *fmt ? *fmt++ : 0;
        (VOID)left_align;
        switch (spec) {
        case '%':
            fmt_out(buf, count, &pos, "%", 1);
            break;
        case 'c': {
            char ch = (char)va_arg(ap, int);
            fmt_out(buf, count, &pos, &ch, 1);
            break;
        }
        case 'd':
        case 'i': {
            long long v = (is_long == 2) ? va_arg(ap, long long)
                        : (is_long == 1) ? (long long)va_arg(ap, long)
                        : (long long)va_arg(ap, int);
            int neg = (v < 0);
            unsigned long long uv = neg ? (unsigned long long)(-v) : (unsigned long long)v;
            fmt_uint(buf, count, &pos, uv, 10, 0, width, zero_pad, neg);
            break;
        }
        case 'u': {
            unsigned long long v = (is_long == 2) ? va_arg(ap, unsigned long long)
                                 : (is_long == 1) ? (unsigned long long)va_arg(ap, unsigned long)
                                 : (unsigned long long)va_arg(ap, unsigned int);
            fmt_uint(buf, count, &pos, v, 10, 0, width, zero_pad, 0);
            break;
        }
        case 'x':
        case 'X': {
            unsigned long long v = (is_long == 2) ? va_arg(ap, unsigned long long)
                                 : (is_long == 1) ? (unsigned long long)va_arg(ap, unsigned long)
                                 : (unsigned long long)va_arg(ap, unsigned int);
            fmt_uint(buf, count, &pos, v, 16, (spec == 'X'), width, zero_pad, 0);
            break;
        }
        case 'p': {
            unsigned long long v = (unsigned long long)(ULONG_PTR)va_arg(ap, void *);
            fmt_uint(buf, count, &pos, v, 16, 1, width ? width : 8, 1, 0);
            break;
        }
        case 's': {
            if (is_wide || is_long) {
                const wchar_t *ws = va_arg(ap, const wchar_t *);
                if (!ws) ws = L"(null)";
                while (*ws) {
                    char ch = (char)(*ws & 0xFF);
                    fmt_out(buf, count, &pos, &ch, 1);
                    ws++;
                }
            } else {
                const char *s = va_arg(ap, const char *);
                if (!s) s = "(null)";
                fmt_out(buf, count, &pos, s, strlen(s));
            }
            break;
        }
        case 'S': {
            const wchar_t *ws = va_arg(ap, const wchar_t *);
            if (!ws) ws = L"(null)";
            while (*ws) {
                char ch = (char)(*ws & 0xFF);
                fmt_out(buf, count, &pos, &ch, 1);
                ws++;
            }
            break;
        }
        case 'Z': {
            if (is_wide) {
                PUNICODE_STRING us = va_arg(ap, PUNICODE_STRING);
                if (us && us->Buffer) {
                    USHORT n = us->Length / sizeof(WCHAR);
                    for (USHORT i = 0; i < n; i++) {
                        char ch = (char)(us->Buffer[i] & 0xFF);
                        fmt_out(buf, count, &pos, &ch, 1);
                    }
                }
            } else {
                PANSI_STRING as = va_arg(ap, PANSI_STRING);
                if (as && as->Buffer) {
                    fmt_out(buf, count, &pos, as->Buffer, as->Length);
                }
            }
            break;
        }
        default:
            break;
        }
    }
    if (count > 0) {
        buf[pos < count ? pos : count - 1] = '\0';
    }
    return (int)pos;
}

int vsprintf(char *buf, const char *fmt, va_list ap) {
    return _vsnprintf(buf, 4096, fmt, ap);
}

int sprintf(char *buf, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = _vsnprintf(buf, 4096, fmt, ap);
    va_end(ap);
    return r;
}

int _snprintf(char *buf, size_t count, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = _vsnprintf(buf, count, fmt, ap);
    va_end(ap);
    return r;
}

int _snwprintf(wchar_t *wbuf, size_t count, const wchar_t *wfmt, ...) {
    char fmt_a[256];
    char out_a[512];
    size_t i = 0;
    while (wfmt[i] && i < 255) { fmt_a[i] = (char)(wfmt[i] & 0xFF); i++; }
    fmt_a[i] = '\0';
    va_list ap;
    va_start(ap, wfmt);
    int n = _vsnprintf(out_a, sizeof(out_a), fmt_a, ap);
    va_end(ap);
    size_t j = 0;
    while (out_a[j] && j + 1 < count) { wbuf[j] = (wchar_t)(unsigned char)out_a[j]; j++; }
    if (count > 0) wbuf[j] = 0;
    return n;
}

int _vsnwprintf(wchar_t *wbuf, size_t count, const wchar_t *wfmt, va_list ap) {
    char fmt_a[256];
    char out_a[512];
    size_t i = 0;
    while (wfmt[i] && i < 255) { fmt_a[i] = (char)(wfmt[i] & 0xFF); i++; }
    fmt_a[i] = '\0';
    int n = _vsnprintf(out_a, sizeof(out_a), fmt_a, ap);
    size_t j = 0;
    while (out_a[j] && j + 1 < count) { wbuf[j] = (wchar_t)(unsigned char)out_a[j]; j++; }
    if (count > 0) wbuf[j] = 0;
    return n;
}

int swprintf(wchar_t *wbuf, const wchar_t *wfmt, ...) {
    char fmt_a[256];
    char out_a[512];
    size_t i = 0;
    while (wfmt[i] && i < 255) { fmt_a[i] = (char)(wfmt[i] & 0xFF); i++; }
    fmt_a[i] = '\0';
    va_list ap;
    va_start(ap, wfmt);
    int n = _vsnprintf(out_a, sizeof(out_a), fmt_a, ap);
    va_end(ap);
    size_t j = 0;
    while (out_a[j]) { wbuf[j] = (wchar_t)(unsigned char)out_a[j]; j++; }
    wbuf[j] = 0;
    return n;
}
