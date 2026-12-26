/*
 * Lightweight ARM64 Win32 CRT startup stubs for NT 3.5 Win32 apps
 * (WINVER.EXE, PROGMAN.EXE, WIN32TST.EXE).
 */
#include <windows.h>

/*
 * Standard C/ASCII ctype table backing <ctype.h> inline macros (_pctype / __mb_cur_max)
 * for NT 3.5 Win32 apps compiled without _CRTDLL_DLL data-import thunks.
 */
#define _C_UP  0x01
#define _C_LO  0x02
#define _C_DG  0x04
#define _C_SP  0x08
#define _C_PN  0x10
#define _C_CT  0x20
#define _C_BL  0x40
#define _C_HX  0x80

static const unsigned short g_ascii_ctype[257] = {
    0, /* EOF (-1) */
    _C_CT,_C_CT,_C_CT,_C_CT,_C_CT,_C_CT,_C_CT,_C_CT, /* 0x00..0x07 */
    _C_CT,_C_SP|_C_CT,_C_SP|_C_CT,_C_SP|_C_CT,_C_SP|_C_CT,_C_SP|_C_CT,_C_CT,_C_CT, /* 0x08..0x0F */
    _C_CT,_C_CT,_C_CT,_C_CT,_C_CT,_C_CT,_C_CT,_C_CT, /* 0x10..0x17 */
    _C_CT,_C_CT,_C_CT,_C_CT,_C_CT,_C_CT,_C_CT,_C_CT, /* 0x18..0x1F */
    _C_SP|_C_BL,_C_PN,_C_PN,_C_PN,_C_PN,_C_PN,_C_PN,_C_PN, /* ' '..'\'' */
    _C_PN,_C_PN,_C_PN,_C_PN,_C_PN,_C_PN,_C_PN,_C_PN, /* '('..'/' */
    _C_DG|_C_HX,_C_DG|_C_HX,_C_DG|_C_HX,_C_DG|_C_HX,_C_DG|_C_HX,_C_DG|_C_HX,_C_DG|_C_HX,_C_DG|_C_HX, /* '0'..'7' */
    _C_DG|_C_HX,_C_DG|_C_HX,_C_PN,_C_PN,_C_PN,_C_PN,_C_PN,_C_PN, /* '8'..'?' */
    _C_PN,_C_UP|_C_HX,_C_UP|_C_HX,_C_UP|_C_HX,_C_UP|_C_HX,_C_UP|_C_HX,_C_UP|_C_HX,_C_UP, /* '@'..'G' */
    _C_UP,_C_UP,_C_UP,_C_UP,_C_UP,_C_UP,_C_UP,_C_UP, /* 'H'..'O' */
    _C_UP,_C_UP,_C_UP,_C_UP,_C_UP,_C_UP,_C_UP,_C_UP, /* 'P'..'W' */
    _C_UP,_C_UP,_C_UP,_C_PN,_C_PN,_C_PN,_C_PN,_C_PN, /* 'X'..'_' */
    _C_PN,_C_LO|_C_HX,_C_LO|_C_HX,_C_LO|_C_HX,_C_LO|_C_HX,_C_LO|_C_HX,_C_LO|_C_HX,_C_LO, /* '`'..'g' */
    _C_LO,_C_LO,_C_LO,_C_LO,_C_LO,_C_LO,_C_LO,_C_LO, /* 'h'..'o' */
    _C_LO,_C_LO,_C_LO,_C_LO,_C_LO,_C_LO,_C_LO,_C_LO, /* 'p'..'w' */
    _C_LO,_C_LO,_C_LO,_C_PN,_C_PN,_C_PN,_C_PN,_C_CT, /* 'x'..0x7F */
};
unsigned short *_pctype = (unsigned short *)&g_ascii_ctype[1];
unsigned short __mb_cur_max = 1;

#ifdef BUILD_WINMAIN_STARTUP
extern int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int);

VOID
WinMainCRTStartup(
    VOID
    )
{
    HINSTANCE hInst = GetModuleHandleW(NULL);
    LPSTR lpCmd = GetCommandLineA();
    STARTUPINFOA si;
    int nShow = SW_SHOWDEFAULT;
    int rc;

    /* Skip executable name in command line */
    if (lpCmd) {
        if (*lpCmd == '"') {
            lpCmd++;
            while (*lpCmd && *lpCmd != '"') lpCmd++;
            if (*lpCmd == '"') lpCmd++;
        } else {
            while (*lpCmd && *lpCmd != ' ' && *lpCmd != '\t') lpCmd++;
        }
        while (*lpCmd == ' ' || *lpCmd == '\t') lpCmd++;
    } else {
        lpCmd = "";
    }

    si.cb = sizeof(si);
    GetStartupInfoA(&si);
    if (si.dwFlags & STARTF_USESHOWWINDOW) {
        nShow = si.wShowWindow;
    }

    rc = WinMain(hInst, NULL, lpCmd, nShow);
    ExitProcess((UINT)rc);
}
#endif

#ifdef BUILD_MAIN_STARTUP
extern int main(int argc, char *argv[], char *envp[]);

VOID
mainCRTStartup(
    VOID
    )
{
    static char cmdBuf[1024];
    static char *argv[64];
    static char *envp[1] = { NULL };
    LPSTR lpCmd = GetCommandLineA();
    int argc = 0;
    char *p = cmdBuf;
    int i = 0;

    if (lpCmd) {
        while (lpCmd[i] && i < (int)(sizeof(cmdBuf) - 1)) {
            cmdBuf[i] = lpCmd[i];
            i++;
        }
    }
    cmdBuf[i] = '\0';

    while (*p && argc < 63) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (*p == '"') {
            p++;
            argv[argc++] = p;
            while (*p && *p != '"') p++;
            if (*p == '"') *p++ = '\0';
        } else {
            argv[argc++] = p;
            while (*p && *p != ' ' && *p != '\t') p++;
            if (*p) *p++ = '\0';
        }
    }
    if (argc == 0) {
        argv[argc++] = "app.exe";
    }
    argv[argc] = NULL;

    ExitProcess((UINT)main(argc, argv, envp));
}
#endif
