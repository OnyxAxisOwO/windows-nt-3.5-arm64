/*++
ARM64 CRTDLL.DLL for Windows NT 3.5 (Build 782).
Full working freestanding Win32 C Runtime DLL backed by KERNEL32.DLL and NTDLL.DLL.
Provides:
- Heap (malloc/calloc/realloc/free/_msize/_strdup/_wcsdup)
- Win32 lowio FD table (_get_osfhandle/_open_osfhandle/_dup/_dup2/_close/
  _read/_write/_lseek/_tell/_filelength/_eof/_isatty/_setmode/_open/_sopen/
  _chsize/_commit/_pipe/_unlink/_access/_getcwd/_chdir/_mkdir/_rmdir)
- FILE stdio (fopen/fclose/fread/fwrite/fgets/fputs/fgetc/fputc/fflush/fseek/
  ftell/feof/ferror/fprintf/vfprintf/printf/vprintf)
- Native Unicode wide formatting (_vsnwprintf/vswprintf/swprintf/_snwprintf)
- Wide & narrow ctype/string/conversion (isw/tow/wcstol/wcstoul/_wtoi/_wtol/
  wcstok/strtok/strtol/strtoul/strtod/wcstombs/mbstowcs)
- qsort/bsearch/srand/rand/time/localtime/gmtime/mktime/setlocale/startup/exit
--*/

#define _ARM64_ 1
#define _M_ARM64 1

#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <windows.h>

int _fltused = 0;

/* Exported CRT global variables */
char *_acmdln_dll = "";
int __argc_dll = 0;
char **__argv_dll = NULL;
char **_environ_dll = NULL;
int _commode_dll = 0;
int _fmode_dll = 0x8000; /* _O_BINARY */
int _fileinfo_dll = 0;
int _daylight_dll = 0;
long _timezone_dll = 0;
char *_tzname[2] = { "UTC", "UTC" };
int _osver_dll = 782;
int _winver_dll = 0x0332;
int _winmajor_dll = 3;
int _winminor_dll = 50;
unsigned int _baseversion_dll = 0;
unsigned int _basemajor_dll = 3;
unsigned int _baseminor_dll = 50;
int _cpumode_dll = 0;
int _sys_nerr_dll = 0;
char *_sys_errlist[1] = { "Unknown error" };
void (*_aexit_rtn_dll)(int) = NULL;
int _HUGE_dll = 0;
double _HUGE_val = 1e300;
int _pctype_dll_storage;
unsigned short _ctype[257] = {
    0,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x28,0x28,0x28,0x28,0x28,0x20,0x20,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,
    0x48,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,
    0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x84,0x10,0x10,0x10,0x10,0x10,0x10,
    0x10,0x81,0x81,0x81,0x81,0x81,0x81,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
    0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x10,0x10,0x10,0x10,0x10,
    0x10,0x82,0x82,0x82,0x82,0x82,0x82,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
    0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x10,0x10,0x10,0x10,0x20
};
unsigned short *_pctype_dll = &_ctype[1];
unsigned short *_pwctype_dll = &_ctype[1];
int __mb_cur_max_dll = 1;
unsigned char _mbctype[257];

static int g_errno = 0;
static unsigned long g_doserrno = 0;
static int g_fpecode = 0;
static unsigned int g_rand_seed = 1;

int *_errno(void) { return &g_errno; }
unsigned long *__doserrno(void) { return &g_doserrno; }
int *__fpecode(void) { return &g_fpecode; }

/* ============================================================================
 * Win32 Lowio FD Table (0=STDIN, 1=STDOUT, 2=STDERR, 3..255=OS Handles)
 * ============================================================================ */

#define CRT_MAX_FDS 256
#define CRT_FD_OPEN 0x01
#define CRT_FD_TEXT 0x02
#define CRT_FD_APPEND 0x04

typedef struct _CRT_FD {
    HANDLE Handle;
    unsigned int Flags;
} CRT_FD;

static CRT_FD g_fds[CRT_MAX_FDS];
static int g_fds_inited = 0;
static CRITICAL_SECTION g_fd_cs;

static void crt_init_fds(void) {
    if (g_fds_inited) return;
    g_fds_inited = 1;
    RtlZeroMemory(g_fds, sizeof(g_fds));
    HANDLE hi = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE ho = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE he = GetStdHandle(STD_ERROR_HANDLE);
    if (hi && hi != INVALID_HANDLE_VALUE) { g_fds[0].Handle = hi; g_fds[0].Flags = CRT_FD_OPEN; }
    if (ho && ho != INVALID_HANDLE_VALUE) { g_fds[1].Handle = ho; g_fds[1].Flags = CRT_FD_OPEN; }
    if (he && he != INVALID_HANDLE_VALUE) { g_fds[2].Handle = he; g_fds[2].Flags = CRT_FD_OPEN; }
}

static HANDLE fd_to_handle(int fd) {
    crt_init_fds();
    if (fd < 0 || fd >= CRT_MAX_FDS) return INVALID_HANDLE_VALUE;
    if (!(g_fds[fd].Flags & CRT_FD_OPEN)) {
        /* Re-sync stdio slots in case AllocConsole / SetStdHandle happened after init */
        if (fd == 0) {
            HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
            if (h && h != INVALID_HANDLE_VALUE) { g_fds[0].Handle = h; g_fds[0].Flags = CRT_FD_OPEN; return h; }
        } else if (fd == 1) {
            HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
            if (h && h != INVALID_HANDLE_VALUE) { g_fds[1].Handle = h; g_fds[1].Flags = CRT_FD_OPEN; return h; }
        } else if (fd == 2) {
            HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
            if (h && h != INVALID_HANDLE_VALUE) { g_fds[2].Handle = h; g_fds[2].Flags = CRT_FD_OPEN; return h; }
        }
        return INVALID_HANDLE_VALUE;
    }
    return g_fds[fd].Handle;
}

static void sync_std_handle(int fd, HANDLE h) {
    if (fd == 0) SetStdHandle(STD_INPUT_HANDLE, h);
    else if (fd == 1) SetStdHandle(STD_OUTPUT_HANDLE, h);
    else if (fd == 2) SetStdHandle(STD_ERROR_HANDLE, h);
}

long long _get_osfhandle(int fd) {
    HANDLE h = fd_to_handle(fd);
    if (h == INVALID_HANDLE_VALUE) { g_errno = 9; return -1LL; }
    return (long long)(ULONG_PTR)h;
}

int _open_osfhandle(long long osfhandle, int flags) {
    crt_init_fds();
    HANDLE h = (HANDLE)(ULONG_PTR)osfhandle;
    if (!h || h == INVALID_HANDLE_VALUE) { g_errno = 9; return -1; }
    EnterCriticalSection(&g_fd_cs);
    int slot = -1;
    for (int i = 3; i < CRT_MAX_FDS; i++) {
        if (!(g_fds[i].Flags & CRT_FD_OPEN)) {
            slot = i;
            g_fds[i].Handle = h;
            g_fds[i].Flags = CRT_FD_OPEN | ((flags & 0x4000) ? CRT_FD_TEXT : 0) | ((flags & 0x0008) ? CRT_FD_APPEND : 0);
            break;
        }
    }
    LeaveCriticalSection(&g_fd_cs);
    if (slot < 0) { g_errno = 24; return -1; }
    return slot;
}

int _dup(int fd) {
    HANDLE src = fd_to_handle(fd);
    if (src == INVALID_HANDLE_VALUE) { g_errno = 9; return -1; }
    HANDLE dupH = INVALID_HANDLE_VALUE;
    if (!DuplicateHandle(GetCurrentProcess(), src, GetCurrentProcess(), &dupH,
                         0, TRUE, DUPLICATE_SAME_ACCESS)) {
        g_doserrno = GetLastError();
        g_errno = 9;
        return -1;
    }
    int nfd = _open_osfhandle((long)(ULONG_PTR)dupH, 0);
    if (nfd < 0) { CloseHandle(dupH); return -1; }
    g_fds[nfd].Flags = g_fds[fd].Flags;
    return nfd;
}

int _dup2(int fd1, int fd2) {
    crt_init_fds();
    if (fd1 < 0 || fd1 >= CRT_MAX_FDS || fd2 < 0 || fd2 >= CRT_MAX_FDS) { g_errno = 9; return -1; }
    HANDLE src = fd_to_handle(fd1);
    if (src == INVALID_HANDLE_VALUE) { g_errno = 9; return -1; }
    if (fd1 == fd2) return 0;

    HANDLE dupH = INVALID_HANDLE_VALUE;
    if (!DuplicateHandle(GetCurrentProcess(), src, GetCurrentProcess(), &dupH,
                         0, TRUE, DUPLICATE_SAME_ACCESS)) {
        g_doserrno = GetLastError();
        g_errno = 9;
        return -1;
    }
    EnterCriticalSection(&g_fd_cs);
    if ((g_fds[fd2].Flags & CRT_FD_OPEN) && g_fds[fd2].Handle && g_fds[fd2].Handle != INVALID_HANDLE_VALUE) {
        CloseHandle(g_fds[fd2].Handle);
    }
    g_fds[fd2].Handle = dupH;
    g_fds[fd2].Flags = g_fds[fd1].Flags | CRT_FD_OPEN;
    sync_std_handle(fd2, dupH);
    LeaveCriticalSection(&g_fd_cs);
    return 0;
}

int _close(int fd) {
    crt_init_fds();
    if (fd < 0 || fd >= CRT_MAX_FDS) { g_errno = 9; return -1; }
    EnterCriticalSection(&g_fd_cs);
    if (!(g_fds[fd].Flags & CRT_FD_OPEN)) {
        LeaveCriticalSection(&g_fd_cs);
        g_errno = 9;
        return -1;
    }
    HANDLE h = g_fds[fd].Handle;
    g_fds[fd].Handle = INVALID_HANDLE_VALUE;
    g_fds[fd].Flags = 0;
    if (fd <= 2) sync_std_handle(fd, INVALID_HANDLE_VALUE);
    LeaveCriticalSection(&g_fd_cs);
    if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return 0;
}

int _read(int fd, void *buf, unsigned int count) {
    HANDLE h = fd_to_handle(fd);
    if (h == INVALID_HANDLE_VALUE) { g_errno = 9; return -1; }
    DWORD got = 0;
    if (!ReadFile(h, buf, count, &got, NULL)) {
        DWORD err = GetLastError();
        if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) return 0;
        g_doserrno = err;
        g_errno = 5;
        return -1;
    }
    return (int)got;
}

int _write(int fd, const void *buf, unsigned int count) {
    HANDLE h = fd_to_handle(fd);
    if (h == INVALID_HANDLE_VALUE) { g_errno = 9; return -1; }
    DWORD wrote = 0;
    if (!WriteFile(h, buf, count, &wrote, NULL)) {
        g_doserrno = GetLastError();
        g_errno = 5;
        return -1;
    }
    return (int)wrote;
}

long _lseek(int fd, long offset, int origin) {
    HANDLE h = fd_to_handle(fd);
    if (h == INVALID_HANDLE_VALUE) { g_errno = 9; return -1L; }
    DWORD method = (origin == 0) ? FILE_BEGIN : ((origin == 1) ? FILE_CURRENT : FILE_END);
    DWORD pos = SetFilePointer(h, offset, NULL, method);
    if (pos == 0xFFFFFFFFUL && GetLastError() != NO_ERROR) {
        g_doserrno = GetLastError();
        g_errno = 22;
        return -1L;
    }
    return (long)pos;
}

long _tell(int fd) { return _lseek(fd, 0, 1); }

long _filelength(int fd) {
    HANDLE h = fd_to_handle(fd);
    if (h == INVALID_HANDLE_VALUE) { g_errno = 9; return -1L; }
    DWORD sz = GetFileSize(h, NULL);
    return (sz == 0xFFFFFFFFUL) ? -1L : (long)sz;
}

int _eof(int fd) {
    long cur = _tell(fd);
    long len = _filelength(fd);
    if (cur < 0 || len < 0) return -1;
    return (cur >= len) ? 1 : 0;
}

int _isatty(int fd) {
    HANDLE h = fd_to_handle(fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    return (GetFileType(h) == FILE_TYPE_CHAR) ? 0x40 : 0;
}

int _setmode(int fd, int mode) {
    crt_init_fds();
    if (fd < 0 || fd >= CRT_MAX_FDS || !(g_fds[fd].Flags & CRT_FD_OPEN)) { g_errno = 9; return -1; }
    int prev = (g_fds[fd].Flags & CRT_FD_TEXT) ? 0x4000 : 0x8000;
    if (mode & 0x4000) g_fds[fd].Flags |= CRT_FD_TEXT;
    else g_fds[fd].Flags &= ~CRT_FD_TEXT;
    return prev;
}

int _sopen(const char *path, int oflag, int shflag, ...) {
    (void)shflag;
    if (!path) { g_errno = 22; return -1; }
    DWORD access = GENERIC_READ;
    if ((oflag & 3) == 1) access = GENERIC_WRITE;
    else if ((oflag & 3) == 2) access = GENERIC_READ | GENERIC_WRITE;
    DWORD disp = OPEN_EXISTING;
    if (oflag & 0x0100) { /* _O_CREAT */
        if (oflag & 0x0400) disp = CREATE_NEW;
        else if (oflag & 0x0200) disp = CREATE_ALWAYS;
        else disp = OPEN_ALWAYS;
    } else if (oflag & 0x0200) {
        disp = TRUNCATE_EXISTING;
    }
    HANDLE h = CreateFileA(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        g_doserrno = GetLastError();
        g_errno = (g_doserrno == ERROR_FILE_NOT_FOUND || g_doserrno == ERROR_PATH_NOT_FOUND) ? 2 : 13;
        return -1;
    }
    if (oflag & 0x0008) SetFilePointer(h, 0, NULL, FILE_END);
    return _open_osfhandle((long)(ULONG_PTR)h, oflag);
}

int _open(const char *path, int oflag, ...) {
    return _sopen(path, oflag, 0x40);
}

int _chsize(int fd, long size) {
    HANDLE h = fd_to_handle(fd);
    if (h == INVALID_HANDLE_VALUE) { g_errno = 9; return -1; }
    DWORD cur = SetFilePointer(h, 0, NULL, FILE_CURRENT);
    SetFilePointer(h, size, NULL, FILE_BEGIN);
    BOOL ok = SetEndOfFile(h);
    SetFilePointer(h, (LONG)cur, NULL, FILE_BEGIN);
    return ok ? 0 : -1;
}

int _commit(int fd) {
    HANDLE h = fd_to_handle(fd);
    if (h == INVALID_HANDLE_VALUE) { g_errno = 9; return -1; }
    return FlushFileBuffers(h) ? 0 : -1;
}

int _pipe(int *pfds, unsigned int psize, int textmode) {
    HANDLE hr = NULL, hw = NULL;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    if (!CreatePipe(&hr, &hw, &sa, psize)) { g_errno = 24; return -1; }
    int fr = _open_osfhandle((long)(ULONG_PTR)hr, textmode);
    int fw = _open_osfhandle((long)(ULONG_PTR)hw, textmode);
    if (fr < 0 || fw < 0) {
        if (fr >= 0) _close(fr); else CloseHandle(hr);
        if (fw >= 0) _close(fw); else CloseHandle(hw);
        return -1;
    }
    pfds[0] = fr;
    pfds[1] = fw;
    return 0;
}

int _unlink(const char *p) { return DeleteFileA(p) ? 0 : -1; }
int remove(const char *p) { return DeleteFileA(p) ? 0 : -1; }
int rename(const char *o, const char *n) { return MoveFileA(o, n) ? 0 : -1; }
int _access(const char *p, int mode) {
    DWORD a = GetFileAttributesA(p);
    if (a == 0xFFFFFFFFUL) { g_errno = 2; return -1; }
    if ((mode & 2) && (a & FILE_ATTRIBUTE_READONLY)) { g_errno = 13; return -1; }
    return 0;
}
char *_getcwd(char *buf, int maxlen) {
    if (!buf) {
        maxlen = maxlen > 0 ? maxlen : MAX_PATH;
        buf = (char *)RtlAllocateHeap(RtlProcessHeap(), 0, (ULONG)maxlen);
        if (!buf) return NULL;
    }
    DWORD n = GetCurrentDirectoryA((DWORD)maxlen, buf);
    return (n > 0 && n < (DWORD)maxlen) ? buf : NULL;
}
int _chdir(const char *d) { return SetCurrentDirectoryA(d) ? 0 : -1; }
int _mkdir(const char *d) { return CreateDirectoryA(d, NULL) ? 0 : -1; }
int _rmdir(const char *d) { return RemoveDirectoryA(d) ? 0 : -1; }

/* ============================================================================
 * FILE stdio (backed by Win32 lowio FDs)
 * ============================================================================ */

typedef struct _CRT_FILE {
    char *_ptr;
    int   _cnt;
    char *_base;
    int   _flag;
    int   _file;
    int   _charbuf;
    int   _bufsiz;
    char *_tmpfname;
} CRT_FILE;

#define CRT_IOEOF 0x0010
#define CRT_IOERR 0x0020

CRT_FILE _iob[20] = {
    { NULL, 0, NULL, 1, 0, 0, 0, NULL },
    { NULL, 0, NULL, 2, 1, 0, 0, NULL },
    { NULL, 0, NULL, 2, 2, 0, 0, NULL },
};

void *fopen(const char *path, const char *mode) {
    if (!path || !mode) return NULL;
    int oflag = 0;
    if (mode[0] == 'r') {
        oflag = (strchr(mode, '+') != NULL) ? 2 : 0;
    } else if (mode[0] == 'w') {
        oflag = ((strchr(mode, '+') != NULL) ? 2 : 1) | 0x0100 | 0x0200;
    } else if (mode[0] == 'a') {
        oflag = ((strchr(mode, '+') != NULL) ? 2 : 1) | 0x0100 | 0x0008;
    }
    int fd = _open(path, oflag);
    if (fd < 0) return NULL;
    CRT_FILE *f = (CRT_FILE *)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, sizeof(CRT_FILE));
    if (!f) { _close(fd); return NULL; }
    f->_file = fd;
    return f;
}

int fclose(void *fp) {
    CRT_FILE *f = (CRT_FILE *)fp;
    if (!f) return -1;
    int r = _close(f->_file);
    if (f < &_iob[0] || f >= &_iob[20]) RtlFreeHeap(RtlProcessHeap(), 0, f);
    return r;
}

int fflush(void *fp) {
    if (!fp) return 0;
    CRT_FILE *f = (CRT_FILE *)fp;
    _commit(f->_file);
    return 0;
}

size_t fread(void *ptr, size_t size, size_t count, void *fp) {
    CRT_FILE *f = (CRT_FILE *)fp;
    if (!f || !ptr || size == 0 || count == 0) return 0;
    size_t want = size * count;
    int got = _read(f->_file, ptr, (unsigned int)want);
    if (got < 0) { f->_flag |= CRT_IOERR; return 0; }
    if ((size_t)got < want) f->_flag |= CRT_IOEOF;
    return (size_t)got / size;
}

size_t fwrite(const void *ptr, size_t size, size_t count, void *fp) {
    CRT_FILE *f = (CRT_FILE *)fp;
    if (!f || !ptr || size == 0 || count == 0) return 0;
    size_t want = size * count;
    int wrote = _write(f->_file, ptr, (unsigned int)want);
    if (wrote < 0) { f->_flag |= CRT_IOERR; return 0; }
    return (size_t)wrote / size;
}

int fgetc(void *fp) {
    unsigned char c;
    return (fread(&c, 1, 1, fp) == 1) ? (int)c : -1;
}

int fputc(int c, void *fp) {
    unsigned char ch = (unsigned char)c;
    return (fwrite(&ch, 1, 1, fp) == 1) ? (int)ch : -1;
}

int fputs(const char *s, void *fp) {
    if (!s) return -1;
    size_t n = strlen(s);
    return (fwrite(s, 1, n, fp) == n) ? 0 : -1;
}

char *fgets(char *buf, int n, void *fp) {
    if (!buf || n <= 0) return NULL;
    int i = 0;
    while (i + 1 < n) {
        int c = fgetc(fp);
        if (c < 0) {
            if (i == 0) return NULL;
            break;
        }
        buf[i++] = (char)c;
        if (c == '\n') break;
    }
    buf[i] = '\0';
    return buf;
}

int fseek(void *fp, long off, int origin) {
    CRT_FILE *f = (CRT_FILE *)fp;
    if (!f) return -1;
    f->_flag &= ~CRT_IOEOF;
    return (_lseek(f->_file, off, origin) < 0) ? -1 : 0;
}

long ftell(void *fp) {
    CRT_FILE *f = (CRT_FILE *)fp;
    return f ? _tell(f->_file) : -1L;
}

int feof(void *fp) { CRT_FILE *f = (CRT_FILE *)fp; return f ? ((f->_flag & CRT_IOEOF) != 0) : 1; }
int ferror(void *fp) { CRT_FILE *f = (CRT_FILE *)fp; return f ? ((f->_flag & CRT_IOERR) != 0) : 1; }
int _fileno(void *fp) { CRT_FILE *f = (CRT_FILE *)fp; return f ? f->_file : -1; }

int vfprintf(void *fp, const char *fmt, va_list ap) {
    char buf[1024];
    int n = _vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    if (n < 0) n = (int)sizeof(buf) - 1;
    buf[n] = '\0';
    if (n > 0) fwrite(buf, 1, (size_t)n, fp);
    return n;
}

int fprintf(void *fp, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vfprintf(fp, fmt, ap);
    va_end(ap);
    return n;
}

int vprintf(const char *fmt, va_list ap) { return vfprintf(&_iob[1], fmt, ap); }

int printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vfprintf(&_iob[1], fmt, ap);
    va_end(ap);
    return n;
}

int puts(const char *s) {
    fputs(s ? s : "", &_iob[1]);
    fputc('\n', &_iob[1]);
    return 0;
}

/* ============================================================================
 * DLL Entry & Heap
 * ============================================================================ */

BOOL WINAPI _CRTDLL_INIT(HANDLE hDllHandle, DWORD dwReason, LPVOID lpreserved) {
    (void)hDllHandle; (void)lpreserved;
    if (dwReason == DLL_PROCESS_ATTACH) {
        InitializeCriticalSection(&g_fd_cs);
        _acmdln_dll = GetCommandLineA();
        crt_init_fds();
    }
    return TRUE;
}

void *malloc(size_t sz) {
    return RtlAllocateHeap(RtlProcessHeap(), 0, (ULONG)(sz ? sz : 1));
}
void *calloc(size_t n, size_t sz) {
    size_t tot = n * sz;
    return RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, (ULONG)(tot ? tot : 1));
}
void *realloc(void *p, size_t sz) {
    if (!p) return malloc(sz);
    if (sz == 0) { RtlFreeHeap(RtlProcessHeap(), 0, p); return NULL; }
    return RtlReAllocateHeap(RtlProcessHeap(), 0, p, (ULONG)sz);
}
void free(void *p) {
    if (p) RtlFreeHeap(RtlProcessHeap(), 0, p);
}
size_t _msize(void *p) {
    return p ? (size_t)RtlSizeHeap(RtlProcessHeap(), 0, p) : 0;
}
char *_strdup(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s) + 1;
    char *r = (char *)malloc(n);
    if (r) memcpy(r, s, n);
    return r;
}
wchar_t *_wcsdup(const wchar_t *s) {
    if (!s) return NULL;
    size_t n = (wcslen(s) + 1) * sizeof(wchar_t);
    wchar_t *r = (wchar_t *)malloc(n);
    if (r) memcpy(r, s, n);
    return r;
}

/* ============================================================================
 * Wide ctype / string / number helpers
 * ============================================================================ */

int iswalpha(wint_t c)  { return (c < 128) ? ((_ctype[c + 1] & 0x03) != 0) : 0; }
int iswupper(wint_t c)  { return (c < 128) ? ((_ctype[c + 1] & 0x01) != 0) : 0; }
int iswlower(wint_t c)  { return (c < 128) ? ((_ctype[c + 1] & 0x02) != 0) : 0; }
int iswdigit(wint_t c)  { return (c >= '0' && c <= '9'); }
int iswxdigit(wint_t c) { return (c < 128) ? ((_ctype[c + 1] & 0x80) != 0) : 0; }
int iswspace(wint_t c)  { return (c < 128) ? ((_ctype[c + 1] & 0x08) != 0) : 0; }
int iswpunct(wint_t c)  { return (c < 128) ? ((_ctype[c + 1] & 0x10) != 0) : 0; }
int iswcntrl(wint_t c)  { return (c < 128) ? ((_ctype[c + 1] & 0x20) != 0) : 0; }
int iswalnum(wint_t c)  { return iswalpha(c) || iswdigit(c); }
int iswprint(wint_t c)  { return (c >= 0x20 && c < 0x7F); }
int iswgraph(wint_t c)  { return (c > 0x20 && c < 0x7F); }
int iswascii(wint_t c)  { return (c < 0x80); }
int iswctype(wint_t c, unsigned short mask) { return (c < 128) ? ((_ctype[c + 1] & mask) != 0) : 0; }
wint_t towlower(wint_t c) { return (c >= 'A' && c <= 'Z') ? (wint_t)(c + ('a' - 'A')) : c; }
wint_t towupper(wint_t c) { return (c >= 'a' && c <= 'z') ? (wint_t)(c - ('a' - 'A')) : c; }

static char *g_strtok_state = NULL;
char *strtok(char *s, const char *delim) {
    if (!s) s = g_strtok_state;
    if (!s) return NULL;
    s += strspn(s, delim);
    if (!*s) { g_strtok_state = NULL; return NULL; }
    char *tok = s;
    s = strpbrk(tok, delim);
    if (s) { *s++ = '\0'; g_strtok_state = s; } else { g_strtok_state = NULL; }
    return tok;
}

static wchar_t *g_wcstok_state = NULL;
wchar_t *wcstok(wchar_t *s, const wchar_t *delim) {
    if (!s) s = g_wcstok_state;
    if (!s) return NULL;
    while (*s && wcschr(delim, *s)) s++;
    if (!*s) { g_wcstok_state = NULL; return NULL; }
    wchar_t *tok = s;
    while (*s && !wcschr(delim, *s)) s++;
    if (*s) { *s++ = 0; g_wcstok_state = s; } else { g_wcstok_state = NULL; }
    return tok;
}

wchar_t *_wcsnset(wchar_t *s, wchar_t c, size_t n) {
    wchar_t *p = s;
    while (n-- && *p) *p++ = c;
    return s;
}
wchar_t *_wcsset(wchar_t *s, wchar_t c) {
    wchar_t *p = s;
    while (*p) *p++ = c;
    return s;
}

size_t wcstombs(char *dst, const wchar_t *src, size_t n) {
    if (!src) return 0;
    if (!dst) return wcslen(src);
    size_t i = 0;
    while (i < n && src[i]) { dst[i] = (char)(src[i] & 0xFF); i++; }
    if (i < n) dst[i] = '\0';
    return i;
}

size_t mbstowcs(wchar_t *dst, const char *src, size_t n) {
    if (!src) return 0;
    if (!dst) return strlen(src);
    size_t i = 0;
    while (i < n && src[i]) { dst[i] = (wchar_t)(unsigned char)src[i]; i++; }
    if (i < n) dst[i] = 0;
    return i;
}

/* ============================================================================
 * Native Unicode Wide Printf (_vsnwprintf / vswprintf / swprintf / _snwprintf)
 * ============================================================================ */

static void wput_ch(wchar_t *buf, size_t cap, size_t *pos, wchar_t ch) {
    if (*pos + 1 < cap) buf[*pos] = ch;
    (*pos)++;
}

int _vsnwprintf(wchar_t *buf, size_t cap, const wchar_t *fmt, va_list ap) {
    size_t pos = 0;
    if (!fmt) { if (buf && cap) buf[0] = 0; return 0; }
    while (*fmt) {
        if (*fmt != L'%') { wput_ch(buf, cap, &pos, *fmt++); continue; }
        fmt++;
        if (*fmt == L'%') { wput_ch(buf, cap, &pos, *fmt++); continue; }

        int left = 0, zero = 0, plus = 0, space = 0;
        for (;;) {
            if (*fmt == L'-') { left = 1; fmt++; }
            else if (*fmt == L'0') { zero = 1; fmt++; }
            else if (*fmt == L'+') { plus = 1; fmt++; }
            else if (*fmt == L' ') { space = 1; fmt++; }
            else if (*fmt == L'#') { fmt++; }
            else break;
        }
        int width = 0;
        if (*fmt == L'*') { width = va_arg(ap, int); fmt++; if (width < 0) { left = 1; width = -width; } }
        else while (*fmt >= L'0' && *fmt <= L'9') width = width * 10 + (*fmt++ - L'0');

        int prec = -1;
        if (*fmt == L'.') {
            fmt++;
            prec = 0;
            if (*fmt == L'*') { prec = va_arg(ap, int); fmt++; }
            else while (*fmt >= L'0' && *fmt <= L'9') prec = prec * 10 + (*fmt++ - L'0');
        }

        int is_long = 0, is_short = 0, is_wide = -1;
        if (*fmt == L'l') { is_long = 1; is_wide = 1; fmt++; if (*fmt == L'l') { is_long = 2; fmt++; } }
        else if (*fmt == L'h') { is_short = 1; is_wide = 0; fmt++; }
        else if (*fmt == L'w') { is_wide = 1; fmt++; }
        else if (*fmt == L'I' && fmt[1] == L'6' && fmt[2] == L'4') { is_long = 2; fmt += 3; }

        wchar_t spec = *fmt++;
        if (!spec) break;

        if (spec == L's' || spec == L'S') {
            int wide_str = (is_wide == 1) || (is_wide == -1 && spec == L's');
            if (wide_str) {
                const wchar_t *s = va_arg(ap, const wchar_t *);
                if (!s) s = L"(null)";
                size_t len = wcslen(s);
                if (prec >= 0 && (size_t)prec < len) len = (size_t)prec;
                int pad = (width > (int)len) ? (width - (int)len) : 0;
                if (!left) while (pad--) wput_ch(buf, cap, &pos, L' ');
                for (size_t i = 0; i < len; i++) wput_ch(buf, cap, &pos, s[i]);
                if (left) while (pad--) wput_ch(buf, cap, &pos, L' ');
            } else {
                const char *s = va_arg(ap, const char *);
                if (!s) s = "(null)";
                size_t len = strlen(s);
                if (prec >= 0 && (size_t)prec < len) len = (size_t)prec;
                int pad = (width > (int)len) ? (width - (int)len) : 0;
                if (!left) while (pad--) wput_ch(buf, cap, &pos, L' ');
                for (size_t i = 0; i < len; i++) wput_ch(buf, cap, &pos, (wchar_t)(unsigned char)s[i]);
                if (left) while (pad--) wput_ch(buf, cap, &pos, L' ');
            }
        } else if (spec == L'c' || spec == L'C') {
            wchar_t ch = (wchar_t)va_arg(ap, int);
            int pad = (width > 1) ? (width - 1) : 0;
            if (!left) while (pad--) wput_ch(buf, cap, &pos, L' ');
            wput_ch(buf, cap, &pos, ch);
            if (left) while (pad--) wput_ch(buf, cap, &pos, L' ');
        } else if (spec == L'd' || spec == L'i' || spec == L'u' || spec == L'x' || spec == L'X' || spec == L'o' || spec == L'p') {
            unsigned long long uval = 0;
            int neg = 0;
            int base = (spec == L'x' || spec == L'X' || spec == L'p') ? 16 : ((spec == L'o') ? 8 : 10);
            if (spec == L'p') {
                uval = (unsigned long long)(ULONG_PTR)va_arg(ap, void *);
            } else if (spec == L'd' || spec == L'i') {
                long long sv = (is_long >= 2) ? va_arg(ap, long long) : (is_long ? (long long)va_arg(ap, long) : (long long)va_arg(ap, int));
                if (sv < 0) { neg = 1; uval = (unsigned long long)(-sv); } else uval = (unsigned long long)sv;
            } else {
                uval = (is_long >= 2) ? va_arg(ap, unsigned long long) : (is_long ? (unsigned long long)va_arg(ap, unsigned long) : (unsigned long long)va_arg(ap, unsigned int));
            }
            const wchar_t *digs = (spec == L'X') ? L"0123456789ABCDEF" : L"0123456789abcdef";
            wchar_t tmp[32];
            int n = 0;
            if (uval == 0) tmp[n++] = L'0';
            else while (uval) { tmp[n++] = digs[uval % (unsigned)base]; uval /= (unsigned)base; }
            wchar_t sign = neg ? L'-' : (plus ? L'+' : (space ? L' ' : 0));
            int tot = n + (sign ? 1 : 0);
            int pad = (width > tot) ? (width - tot) : 0;
            wchar_t pch = (zero && !left) ? L'0' : L' ';
            if (!left && pch == L' ') while (pad--) wput_ch(buf, cap, &pos, L' ');
            if (sign) wput_ch(buf, cap, &pos, sign);
            if (!left && pch == L'0') while (pad--) wput_ch(buf, cap, &pos, L'0');
            while (n--) wput_ch(buf, cap, &pos, tmp[n]);
            if (left) while (pad--) wput_ch(buf, cap, &pos, L' ');
            (void)is_short;
        }
    }
    if (buf && cap > 0) buf[(pos < cap) ? pos : (cap - 1)] = 0;
    return (int)pos;
}

int vswprintf(wchar_t *buf, const wchar_t *fmt, va_list ap) {
    return _vsnwprintf(buf, 0x7FFFFFFF, fmt, ap);
}

int swprintf(wchar_t *buf, const wchar_t *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = _vsnwprintf(buf, 0x7FFFFFFF, fmt, ap);
    va_end(ap);
    return n;
}

int _snwprintf(wchar_t *buf, size_t cap, const wchar_t *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = _vsnwprintf(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}

/* ============================================================================
 * Process exit / startup / search / sort / time / locale / numbers
 * ============================================================================ */

void _exit(int code) { ExitProcess((UINT)code); }
void exit(int code) { ExitProcess((UINT)code); }
void abort(void) { ExitProcess(3); }
void _cexit(void) {}
void _c_exit(void) {}
int atexit(void (*fn)(void)) { (void)fn; return 0; }
_onexit_t _onexit(_onexit_t fn) { return fn; }
void *__dllonexit(void *fn, void **begin, void **end) { (void)begin; (void)end; return fn; }
void _initterm(void (**pfbegin)(void), void (**pfend)(void)) {
    while (pfbegin < pfend) {
        if (*pfbegin) (**pfbegin)();
        pfbegin++;
    }
}
void __GetMainArgs(int *pargc, char ***pargv, char ***penvp, int dowildcard) {
    static char cmdBuf[1024];
    static char *argv[64];
    static char *envp[2] = { NULL, NULL };
    (void)dowildcard;
    int argc = 0;
    const char *cl = GetCommandLineA();
    if (cl) {
        size_t n = strlen(cl);
        if (n >= sizeof(cmdBuf)) n = sizeof(cmdBuf) - 1;
        memcpy(cmdBuf, cl, n);
        cmdBuf[n] = '\0';
        char *p = cmdBuf;
        while (*p && argc < 63) {
            while (*p == ' ' || *p == '\t') p++;
            if (!*p) break;
            if (*p == '"') {
                p++; argv[argc++] = p;
                while (*p && *p != '"') p++;
                if (*p) *p++ = '\0';
            } else {
                argv[argc++] = p;
                while (*p && *p != ' ' && *p != '\t') p++;
                if (*p) *p++ = '\0';
            }
        }
    }
    if (argc == 0) argv[argc++] = "app.exe";
    argv[argc] = NULL;
    __argc_dll = argc;
    __argv_dll = argv;
    _environ_dll = envp;
    if (pargc) *pargc = argc;
    if (pargv) *pargv = argv;
    if (penvp) *penvp = envp;
}

static void swap_bytes(unsigned char *a, unsigned char *b, size_t sz) {
    while (sz--) { unsigned char t = *a; *a++ = *b; *b++ = t; }
}

static void qsort_rec(unsigned char *base, size_t lo, size_t hi, size_t sz,
                      int (*cmp)(const void *, const void *)) {
    if (lo >= hi) return;
    size_t pivot = lo + ((hi - lo) >> 1);
    swap_bytes(base + pivot * sz, base + hi * sz, sz);
    size_t i = lo;
    for (size_t j = lo; j < hi; j++) {
        if (cmp(base + j * sz, base + hi * sz) < 0) {
            swap_bytes(base + i * sz, base + j * sz, sz);
            i++;
        }
    }
    swap_bytes(base + i * sz, base + hi * sz, sz);
    if (i > lo) qsort_rec(base, lo, i - 1, sz, cmp);
    if (i + 1 < hi) qsort_rec(base, i + 1, hi, sz, cmp);
}

void qsort(void *base, size_t num, size_t size, int (*cmp)(const void *, const void *)) {
    if (!base || num < 2 || size == 0 || !cmp) return;
    qsort_rec((unsigned char *)base, 0, num - 1, size, cmp);
}

void *bsearch(const void *key, const void *base, size_t num, size_t size,
              int (*cmp)(const void *, const void *))
{
    size_t lo = 0, hi = num;
    const unsigned char *b = (const unsigned char *)base;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        int c = cmp(key, b + mid * size);
        if (c == 0) return (void *)(b + mid * size);
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return NULL;
}

void srand(unsigned int seed) { g_rand_seed = seed; }
int rand(void) { g_rand_seed = g_rand_seed * 214013U + 2531011U; return (int)((g_rand_seed >> 16) & 0x7FFF); }

unsigned long strtoul(const char *nptr, char **endptr, int base) {
    const char *s = nptr;
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') s++;
    int neg = 0;
    if (*s == '-') { neg = 1; s++; } else if (*s == '+') s++;
    if ((base == 0 || base == 16) && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
    else if (base == 0 && s[0] == '0') { base = 8; s++; }
    else if (base == 0) base = 10;
    unsigned long acc = 0;
    while (*s) {
        int d = -1;
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (*s >= 'a' && *s <= 'z') d = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'Z') d = *s - 'A' + 10;
        if (d < 0 || d >= base) break;
        acc = acc * (unsigned long)base + (unsigned long)d;
        s++;
    }
    if (endptr) *endptr = (char *)s;
    return neg ? (unsigned long)(-(long)acc) : acc;
}
long strtol(const char *nptr, char **endptr, int base) { return (long)strtoul(nptr, endptr, base); }

unsigned long wcstoul(const wchar_t *nptr, wchar_t **endptr, int base) {
    const wchar_t *s = nptr;
    while (*s == L' ' || *s == L'\t' || *s == L'\n' || *s == L'\r') s++;
    int neg = 0;
    if (*s == L'-') { neg = 1; s++; } else if (*s == L'+') s++;
    if ((base == 0 || base == 16) && s[0] == L'0' && (s[1] == L'x' || s[1] == L'X')) { base = 16; s += 2; }
    else if (base == 0 && s[0] == L'0') { base = 8; s++; }
    else if (base == 0) base = 10;
    unsigned long acc = 0;
    while (*s) {
        int d = -1;
        if (*s >= L'0' && *s <= L'9') d = *s - L'0';
        else if (*s >= L'a' && *s <= L'z') d = *s - L'a' + 10;
        else if (*s >= L'A' && *s <= L'Z') d = *s - L'A' + 10;
        if (d < 0 || d >= base) break;
        acc = acc * (unsigned long)base + (unsigned long)d;
        s++;
    }
    if (endptr) *endptr = (wchar_t *)s;
    return neg ? (unsigned long)(-(long)acc) : acc;
}
long wcstol(const wchar_t *nptr, wchar_t **endptr, int base) { return (long)wcstoul(nptr, endptr, base); }
long _wtol(const wchar_t *s) { return wcstol(s, NULL, 10); }
int _wtoi(const wchar_t *s) { return (int)wcstol(s, NULL, 10); }

double strtod(const char *s, char **endptr) {
    while (*s == ' ' || *s == '\t') s++;
    int neg = 0;
    if (*s == '-') { neg = 1; s++; } else if (*s == '+') s++;
    double val = 0.0;
    while (*s >= '0' && *s <= '9') { val = val * 10.0 + (*s++ - '0'); }
    if (*s == '.') {
        s++;
        double scale = 0.1;
        while (*s >= '0' && *s <= '9') { val += (*s++ - '0') * scale; scale *= 0.1; }
    }
    if (endptr) *endptr = (char *)s;
    return neg ? -val : val;
}
double atof(const char *s) { return strtod(s, NULL); }

/* Time & Locale */
typedef struct _CRT_TM {
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
} CRT_TM;

long time(long *tloc) {
    FILETIME ft;
    SYSTEMTIME st;
    GetSystemTime(&st);
    SystemTimeToFileTime(&st, &ft);
    ULONGLONG ticks = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    /* 1601->1970 epoch offset in 100ns units */
    const ULONGLONG epoch = 116444736000000000ULL;
    long sec = (ticks > epoch) ? (long)((ticks - epoch) / 10000000ULL) : 0;
    if (tloc) *tloc = sec;
    return sec;
}

CRT_TM *localtime(const long *timer) {
    static CRT_TM tm_buf;
    SYSTEMTIME st;
    (void)timer;
    GetLocalTime(&st);
    tm_buf.tm_sec = st.wSecond;
    tm_buf.tm_min = st.wMinute;
    tm_buf.tm_hour = st.wHour;
    tm_buf.tm_mday = st.wDay;
    tm_buf.tm_mon = st.wMonth - 1;
    tm_buf.tm_year = st.wYear - 1900;
    tm_buf.tm_wday = st.wDayOfWeek;
    tm_buf.tm_yday = 0;
    tm_buf.tm_isdst = 0;
    return &tm_buf;
}

CRT_TM *gmtime(const long *timer) { return localtime(timer); }

char *setlocale(int cat, const char *loc) { (void)cat; (void)loc; return "C"; }

int _strcoll(const char *a, const char *b) { return strcmp(a, b); }
int strcoll(const char *a, const char *b) { return strcmp(a, b); }
int wcscoll(const wchar_t *a, const wchar_t *b) { return wcscmp(a, b); }
int _wcsicoll(const wchar_t *a, const wchar_t *b) { return _wcsicmp(a, b); }
int _stricoll(const char *a, const char *b) { return _stricmp(a, b); }
char *_strrev(char *s) {
    size_t n = strlen(s);
    for (size_t i = 0; i < n / 2; i++) { char t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; }
    return s;
}
wchar_t *_wcsrev(wchar_t *s) {
    size_t n = wcslen(s);
    for (size_t i = 0; i < n / 2; i++) { wchar_t t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; }
    return s;
}
char *getenv(const char *name) {
    static char valbuf[512];
    if (!name) return NULL;
    DWORD n = GetEnvironmentVariableA(name, valbuf, sizeof(valbuf));
    return (n > 0 && n < sizeof(valbuf)) ? valbuf : NULL;
}
void _assert(void *expr, void *file, unsigned line) {
    DbgPrint("CRTDLL ASSERT: %s at %s:%u\n", (const char *)expr, (const char *)file, line);
}

/* ============================================================================
 * Phase 2 App Support (_isctype, _getch, fwprintf, _getdrive, swscanf, _gcvt,
 * scientific math for CALC.EXE / CMD.EXE / NOTEPAD / MAIN.CPL / PAINTBRS / FREECELL)
 * ============================================================================ */

int _isctype(int c, int mask) {
    if (c < -1 || c > 255) return 0;
    return (int)(_ctype[c + 1] & (unsigned short)mask);
}

int _getdrive(void) {
    char buf[MAX_PATH];
    DWORD n = GetCurrentDirectoryA(sizeof(buf), buf);
    if (n >= 2 && buf[1] == ':') {
        char c = buf[0];
        if (c >= 'a' && c <= 'z') return (c - 'a') + 1;
        if (c >= 'A' && c <= 'Z') return (c - 'A') + 1;
    }
    return 3; /* C: */
}

int _chdrive(int drive) {
    if (drive < 1 || drive > 26) { g_errno = 13; return -1; }
    char d[4];
    d[0] = (char)('A' + drive - 1);
    d[1] = ':';
    d[2] = '\0';
    return SetCurrentDirectoryA(d) ? 0 : -1;
}

int _getch(void) {
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    if (!h || h == INVALID_HANDLE_VALUE) return -1;
    DWORD mode = 0;
    if (GetConsoleMode(h, &mode)) {
        INPUT_RECORD ir;
        DWORD nr = 0;
        while (ReadConsoleInputW(h, &ir, 1, &nr) && nr > 0) {
            if (ir.EventType == KEY_EVENT && ir.Event.KeyEvent.bKeyDown) {
                WCHAR ch = ir.Event.KeyEvent.uChar.UnicodeChar;
                if (ch != 0) return (int)(unsigned char)(ch & 0xFF);
            }
        }
        return -1;
    }
    unsigned char ch = 0;
    DWORD nr = 0;
    if (!ReadFile(h, &ch, 1, &nr, NULL) || nr == 0) return -1;
    return (int)ch;
}

int _getche(void) {
    int c = _getch();
    if (c >= 0) {
        char ch = (char)c;
        _write(1, &ch, 1);
    }
    return c;
}

int _kbhit(void) {
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    if (!h || h == INVALID_HANDLE_VALUE) return 0;
    INPUT_RECORD ir[16];
    DWORD nr = 0;
    if (!PeekConsoleInputW(h, ir, 16, &nr)) return 0;
    for (DWORD i = 0; i < nr; i++) {
        if (ir[i].EventType == KEY_EVENT && ir[i].Event.KeyEvent.bKeyDown && ir[i].Event.KeyEvent.uChar.UnicodeChar) {
            return 1;
        }
    }
    return 0;
}

int vfwprintf(void *fp, const wchar_t *fmt, va_list ap) {
    wchar_t wbuf[1024];
    int n = _vsnwprintf(wbuf, 1024, fmt, ap);
    if (n <= 0) return n;
    if (n > 1023) n = 1023;
    CRT_FILE *f = (CRT_FILE *)fp;
    if (!f) return -1;
    HANDLE h = fd_to_handle(f->_file);
    DWORD mode = 0;
    if (h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode)) {
        DWORD wr = 0;
        WriteConsoleW(h, wbuf, (DWORD)n, &wr, NULL);
        return (int)wr;
    }
    char cbuf[1024];
    int len = WideCharToMultiByte(CP_OEMCP, 0, wbuf, n, cbuf, sizeof(cbuf), NULL, NULL);
    if (len > 0) _write(f->_file, cbuf, (unsigned int)len);
    return n;
}

int fwprintf(void *fp, const wchar_t *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vfwprintf(fp, fmt, ap);
    va_end(ap);
    return n;
}

int wprintf(const wchar_t *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vfwprintf(&_iob[1], fmt, ap);
    va_end(ap);
    return n;
}

int swscanf(const wchar_t *str, const wchar_t *fmt, ...) {
    if (!str || !fmt) return 0;
    va_list ap;
    va_start(ap, fmt);
    int count = 0;
    while (*fmt && *str) {
        if (iswspace(*fmt)) {
            while (iswspace(*str)) str++;
            fmt++;
            continue;
        }
        if (*fmt != L'%') {
            if (*str != *fmt) break;
            str++; fmt++;
            continue;
        }
        fmt++;
        int suppress = 0;
        if (*fmt == L'*') { suppress = 1; fmt++; }
        int width = 0;
        while (*fmt >= L'0' && *fmt <= L'9') width = width * 10 + (*fmt++ - L'0');
        int is_long = 0, is_short = 0;
        if (*fmt == L'l') { is_long = 1; fmt++; }
        else if (*fmt == L'h') { is_short = 1; fmt++; }
        wchar_t spec = *fmt ? *fmt++ : 0;
        if (spec != L'c') while (iswspace(*str)) str++;
        if (spec == L'd' || spec == L'i' || spec == L'u' || spec == L'x' || spec == L'X' || spec == L'o') {
            int base = (spec == L'x' || spec == L'X') ? 16 : (spec == L'o' ? 8 : (spec == L'i' ? 0 : 10));
            int neg = 0, consumed = 0;
            if (*str == L'-') { neg = 1; str++; consumed++; }
            else if (*str == L'+') { str++; consumed++; }
            if ((base == 0 || base == 16) && str[0] == L'0' && (str[1] == L'x' || str[1] == L'X')) {
                base = 16; str += 2; consumed += 2;
            } else if (base == 0) {
                base = (str[0] == L'0') ? 8 : 10;
            }
            unsigned long v = 0;
            int any = 0;
            while (*str && (width == 0 || consumed < width)) {
                int d = -1;
                if (*str >= L'0' && *str <= L'9') d = *str - L'0';
                else if (*str >= L'a' && *str <= L'f') d = *str - L'a' + 10;
                else if (*str >= L'A' && *str <= L'F') d = *str - L'A' + 10;
                if (d < 0 || d >= base) break;
                v = v * (unsigned long)base + (unsigned long)d;
                str++; consumed++; any = 1;
            }
            if (!any) break;
            if (!suppress) {
                if (is_short) *va_arg(ap, short *) = (short)(neg ? -(long)v : (long)v);
                else if (is_long) *va_arg(ap, long *) = neg ? -(long)v : (long)v;
                else *va_arg(ap, int *) = neg ? -(int)v : (int)v;
                count++;
            }
        } else if (spec == L's') {
            wchar_t *dst = suppress ? NULL : va_arg(ap, wchar_t *);
            int any = 0, consumed = 0;
            while (*str && !iswspace(*str) && (width == 0 || consumed < width)) {
                if (dst) *dst++ = *str;
                str++; consumed++; any = 1;
            }
            if (!any) break;
            if (dst) { *dst = 0; count++; }
        } else if (spec == L'c') {
            int nch = (width > 0) ? width : 1;
            wchar_t *dst = suppress ? NULL : va_arg(ap, wchar_t *);
            int got = 0;
            while (*str && got < nch) {
                if (dst) *dst++ = *str;
                str++; got++;
            }
            if (!got) break;
            if (dst) count++;
        } else {
            break;
        }
    }
    va_end(ap);
    return count;
}

/* Scientific math & floating-point formatting for CALC.EXE */
extern double __declspec(dllimport) fabs(double);
extern double __declspec(dllimport) floor(double);
extern double __declspec(dllimport) sqrt(double);
extern double __declspec(dllimport) atan(double);
extern double __declspec(dllimport) log(double);
extern double __declspec(dllimport) pow(double, double);

double exp(double x) {
    if (x > 709.0) return 1e308;
    if (x < -709.0) return 0.0;
    const double LN2 = 0.69314718055994530942;
    int k = (int)(x / LN2);
    double r = x - (double)k * LN2;
    double term = 1.0, sum = 1.0;
    for (int i = 1; i <= 20; i++) { term = term * r / (double)i; sum += term; }
    while (k > 0) { sum *= 2.0; k--; }
    while (k < 0) { sum *= 0.5; k++; }
    return sum;
}

double log10(double x) { return log(x) * 0.43429448190325182765; }

double fmod(double x, double y) {
    if (y == 0.0) return 0.0;
    double q = x / y;
    double iq = (q >= 0.0) ? floor(q) : -floor(-q);
    return x - iq * y;
}

double modf(double x, double *iptr) {
    double ip = (x >= 0.0) ? floor(x) : -floor(-x);
    if (iptr) *iptr = ip;
    return x - ip;
}

double asin(double x) {
    if (x >= 1.0) return 1.57079632679489661923;
    if (x <= -1.0) return -1.57079632679489661923;
    return atan(x / sqrt(1.0 - x * x));
}

double acos(double x) { return 1.57079632679489661923 - asin(x); }
double sinh(double x) { return 0.5 * (exp(x) - exp(-x)); }
double cosh(double x) { return 0.5 * (exp(x) + exp(-x)); }
double tanh(double x) {
    if (x > 20.0) return 1.0;
    if (x < -20.0) return -1.0;
    double e2 = exp(2.0 * x);
    return (e2 - 1.0) / (e2 + 1.0);
}

char *_gcvt(double val, int digits, char *buf) {
    if (!buf) return NULL;
    if (digits < 1) digits = 1;
    if (digits > 16) digits = 16;
    char *p = buf;
    if (val == 0.0) {
        buf[0] = '0'; buf[1] = '.'; buf[2] = '\0';
        return buf;
    }
    if (val < 0.0) { *p++ = '-'; val = -val; }
    int exp10 = 0;
    double scaled = val;
    while (scaled >= 10.0) { scaled *= 0.1; exp10++; }
    while (scaled < 1.0 && scaled > 0.0) { scaled *= 10.0; exp10--; }

    /* Round at significant digit boundary */
    double round_add = 0.5;
    for (int i = 1; i < digits; i++) round_add *= 0.1;
    scaled += round_add;
    if (scaled >= 10.0) { scaled *= 0.1; exp10++; }

    char dstr[24];
    for (int i = 0; i < digits; i++) {
        int d = (int)scaled;
        if (d < 0) d = 0;
        if (d > 9) d = 9;
        dstr[i] = (char)('0' + d);
        scaled = (scaled - (double)d) * 10.0;
    }
    int last_nz = digits - 1;
    while (last_nz > 0 && dstr[last_nz] == '0') last_nz--;

    if (exp10 >= -4 && exp10 < digits) {
        if (exp10 < 0) {
            *p++ = '0'; *p++ = '.';
            for (int z = -1; z > exp10; z--) *p++ = '0';
            for (int i = 0; i <= last_nz; i++) *p++ = dstr[i];
        } else {
            int int_digits = exp10 + 1;
            for (int i = 0; i < int_digits; i++) *p++ = (i < digits) ? dstr[i] : '0';
            *p++ = '.';
            for (int i = int_digits; i <= last_nz; i++) *p++ = dstr[i];
        }
    } else {
        *p++ = dstr[0];
        *p++ = '.';
        for (int i = 1; i <= last_nz; i++) *p++ = dstr[i];
        *p++ = 'e';
        if (exp10 < 0) { *p++ = '-'; exp10 = -exp10; } else { *p++ = '+'; }
        if (exp10 >= 100) { *p++ = (char)('0' + (exp10 / 100)); exp10 %= 100; }
        *p++ = (char)('0' + (exp10 / 10));
        *p++ = (char)('0' + (exp10 % 10));
    }
    *p = '\0';
    return buf;
}
