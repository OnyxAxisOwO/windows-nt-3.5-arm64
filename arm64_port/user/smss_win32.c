/*++

Copyright (c) 1994  Microsoft Corporation
Authentic ARM64 Session Manager Subsystem (SMSS.EXE) for Windows NT 3.5 (Build 782) Win32 Bringup

Module Name:

    smss_win32.c

Abstract:

    Native NT 3.5 Subsystem executable (IMAGE_SUBSYSTEM_NATIVE) launched by
    NTOSKRNL!Phase1Initialization.
    Performs the authentic Windows NT 3.5 Win32 boot sequence in ARM64 EL0:
      1. Populates volatile Win32 registry keys (\Registry\Machine\Software,
         \Registry\User\.Default, NLS codepage/language mappings, GRE_Initialize,
         Fonts, IniFileMapping, Keyboard Layout, NT 3.5 Desktop colors).
      2. Starts real \DbgSsApiPort and \SmApiPort LPC listener threads.
      3. Launches real NT-782 CSRSS.EXE (ObjectDirectory=\Windows, SharedSection,
         BASESRV, WINSRV:UserServerDllInitialization, WINSRV:ConServerDllInitialization).
      4. Waits for CSRSS to finish initialization and connect to \SmApiPort.
      5. Launches WINLOGON.EXE suspended, duplicates handles into CSRSS, and registers
         the session via real NT 3.5 SbCreateSessionApi on \Windows\SbApiPort!
      6. Monitors CSRSS & WINLOGON and logs clean diagnostics on serial console.

--*/

#define _ARM64_ 1
#define _M_ARM64 1

#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>
#include <ntsm.h>

int _fltused = 0;

/* Synchronization events between SMSS main thread and LPC port listeners */
static HANDLE gDbgPortReadyEvent = NULL;
static HANDLE gSmPortReadyEvent  = NULL;
static HANDLE gCsrConnectedEvent = NULL;
static HANDLE gSmApiPort         = NULL;
static HANDLE gDbgSsApiPort      = NULL;

static WCHAR  gCsrSbPortNameBuf[128];
static volatile BOOLEAN gCsrSbPortValid = FALSE;

static void sm_puts(const char *s) {
    WCHAR wbuf[256];
    ULONG i = 0;
    while (s[i] && i < 254) {
        wbuf[i] = (WCHAR)(unsigned char)s[i];
        i++;
    }
    wbuf[i] = 0;
    UNICODE_STRING us;
    us.Buffer = wbuf;
    us.Length = (USHORT)(i * sizeof(WCHAR));
    us.MaximumLength = (USHORT)((i + 1) * sizeof(WCHAR));
    NtDisplayString(&us);
}

/* ============================================================================
 * Volatile Registry Tree Builder (creates parent keys recursively as needed)
 * ============================================================================ */

static HANDLE reg_ensure_key(PCWSTR fullPath) {
    WCHAR buf[256];
    ULONG len = 0;
    while (fullPath[len] && len < 255) {
        buf[len] = fullPath[len];
        len++;
    }
    buf[len] = 0;

    /* Walk path components starting after "\Registry\Machine\" or "\Registry\User\" */
    HANDLE hKey = NULL;
    ULONG pos = 1;
    while (pos <= len) {
        if (buf[pos] == L'\\' || buf[pos] == 0) {
            WCHAR saved = buf[pos];
            buf[pos] = 0;
            /* Skip "\Registry" itself; start creating from "\Registry\Machine\..." or "\Registry\User\..." */
            if (pos > 10) {
                UNICODE_STRING us;
                OBJECT_ATTRIBUTES oa;
                ULONG disp = 0;
                HANDLE hCur = NULL;
                RtlInitUnicodeString(&us, buf);
                InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
                NTSTATUS st = NtOpenKey(&hCur, KEY_ALL_ACCESS, &oa);
                if (!NT_SUCCESS(st)) {
                    st = NtCreateKey(&hCur, KEY_ALL_ACCESS, &oa, 0, NULL, REG_OPTION_VOLATILE, &disp);
                    if (!NT_SUCCESS(st)) {
                        st = NtCreateKey(&hCur, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp);
                    }
                }
                if (NT_SUCCESS(st)) {
                    if (saved == 0) {
                        hKey = hCur;
                    } else {
                        NtClose(hCur);
                    }
                }
            }
            buf[pos] = saved;
        }
        pos++;
    }
    return hKey;
}

static void reg_set_sz(HANDLE hKey, PCWSTR name, PCWSTR val) {
    if (!hKey) return;
    UNICODE_STRING vn;
    RtlInitUnicodeString(&vn, name);
    ULONG n = 0;
    while (val[n]) n++;
    NtSetValueKey(hKey, &vn, 0, REG_SZ, (PVOID)val, (n + 1) * sizeof(WCHAR));
}

static void reg_set_dword(HANDLE hKey, PCWSTR name, ULONG val) {
    if (!hKey) return;
    UNICODE_STRING vn;
    RtlInitUnicodeString(&vn, name);
    NtSetValueKey(hKey, &vn, 0, REG_DWORD, &val, sizeof(ULONG));
}

static void init_win32_registry(void) {
    HANDLE h;

    /* 1. System\CurrentControlSet\Control\Nls (file mappings for WINNLS) */
    h = reg_ensure_key(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\CodePage");
    if (h) {
        reg_set_sz(h, L"ACP", L"1252");
        reg_set_sz(h, L"OEMCP", L"437");
        reg_set_sz(h, L"MACCP", L"10000");
        reg_set_sz(h, L"1252", L"c_1252.nls");
        reg_set_sz(h, L"437", L"c_437.nls");
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\Language");
    if (h) {
        reg_set_sz(h, L"Default", L"0409");
        reg_set_sz(h, L"InstallLanguage", L"0409");
        reg_set_sz(h, L"0409", L"l_intl.nls");
        NtClose(h);
    }

    /* 2. System\CurrentControlSet\Control\Keyboard Layout */
    h = reg_ensure_key(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Keyboard Layout");
    if (h) {
        reg_set_sz(h, L"00000409", L"KBDUS.DLL");
        NtClose(h);
    }

    /* 3. System\CurrentControlSet\Control\Windows & PriorityControl & Session Manager */
    h = reg_ensure_key(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Windows");
    if (h) {
        reg_set_dword(h, L"ErrorMode", 0);
        reg_set_dword(h, L"CSDVersion", 0);
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\PriorityControl");
    if (h) {
        reg_set_dword(h, L"Win32PrioritySeparation", 2);
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\SubSystems");
    if (h) {
        reg_set_sz(h, L"Windows",
            L"%SystemRoot%\\system32\\csrss.exe ObjectDirectory=\\Windows SharedSection=1024,3072 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:GdiServerDllInitialization,4 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=winsrv:ConServerDllInitialization,2 ProfileControl=Off MaxRequestThreads=16");
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\Environment");
    if (h) {
        reg_set_sz(h, L"ComSpec", L"C:\\NT\\System32\\cmd.exe");
        reg_set_sz(h, L"Path", L"C:\\NT\\System32;C:\\NT;C:\\NT\\System");
        reg_set_sz(h, L"SystemRoot", L"C:\\NT");
        reg_set_sz(h, L"windir", L"C:\\NT");
        reg_set_sz(h, L"SystemDrive", L"C:");
        reg_set_sz(h, L"OS", L"Windows_NT");
        reg_set_sz(h, L"PROCESSOR_ARCHITECTURE", L"ARM64");
        reg_set_sz(h, L"TEMP", L"C:\\TEMP");
        reg_set_sz(h, L"TMP", L"C:\\TEMP");
        NtClose(h);
    }

    /* 4. Software\Classes (HKEY_CLASSES_ROOT for WINFILE/ShellExecute) */
    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Classes\\.txt");
    if (h) { reg_set_sz(h, L"", L"txtfile"); NtClose(h); }
    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Classes\\txtfile\\shell\\open\\command");
    if (h) { reg_set_sz(h, L"", L"C:\\NT\\System32\\notepad.exe %1"); NtClose(h); }
    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Classes\\.ini");
    if (h) { reg_set_sz(h, L"", L"inifile"); NtClose(h); }
    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Classes\\inifile\\shell\\open\\command");
    if (h) { reg_set_sz(h, L"", L"C:\\NT\\System32\\notepad.exe %1"); NtClose(h); }
    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Classes\\.bmp");
    if (h) { reg_set_sz(h, L"", L"Paint.Picture"); NtClose(h); }
    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Classes\\Paint.Picture\\shell\\open\\command");
    if (h) { reg_set_sz(h, L"", L"C:\\NT\\System32\\paintbrs.exe %1"); NtClose(h); }

    /* 4b. Software\Microsoft\Windows NT\CurrentVersion */
    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion");
    if (h) {
        reg_set_sz(h, L"CurrentVersion", L"3.50");
        reg_set_sz(h, L"CurrentBuildNumber", L"782");
        reg_set_sz(h, L"CurrentType", L"Uniprocessor Free");
        reg_set_sz(h, L"SystemRoot", L"C:\\NT");
        reg_set_sz(h, L"RegisteredOwner", L"ARM64 User");
        reg_set_sz(h, L"RegisteredOrganization", L"Windows NT 3.5 ARM64 Port");
        NtClose(h);
    }

    /* 5. GRE_Initialize (GDI stock system/fixed/OEM fonts) */
    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\GRE_Initialize");
    if (h) {
        reg_set_sz(h, L"FONTS.FON",    L"vgasys.fon");
        reg_set_sz(h, L"FIXEDFON.FON", L"vgafix.fon");
        reg_set_sz(h, L"OEMFONT.FON",  L"vgaoem.fon");
        reg_set_dword(h, L"DisableRemoteFonts", 0);
        NtClose(h);
    }

    /* 6. Fonts (authentic NT 3.5 raster & TrueType fonts) */
    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Fonts");
    if (h) {
        reg_set_sz(h, L"MS Sans Serif 8,10,12,14,18,24 (VGA res)", L"SSERIFE.FON");
        reg_set_sz(h, L"MS Serif 8,10,12,14,18,24 (VGA res)",      L"SERIFE.FON");
        reg_set_sz(h, L"Courier 10,12,15 (VGA res)",               L"COURE.FON");
        reg_set_sz(h, L"Small Fonts (VGA res)",                    L"SMALLE.FON");
        reg_set_sz(h, L"Symbol 8,10,12,14,18,24 (VGA res)",        L"SYMBOLE.FON");
        reg_set_sz(h, L"Modern (Plotter)",                         L"MODERN.FON");
        reg_set_sz(h, L"Roman (Plotter)",                          L"ROMAN.FON");
        reg_set_sz(h, L"Script (Plotter)",                         L"SCRIPT.FON");
        reg_set_sz(h, L"Arial (TrueType)",                         L"ARIAL.TTF");
        reg_set_sz(h, L"Arial Bold (TrueType)",                    L"ARIALBD.TTF");
        reg_set_sz(h, L"Arial Italic (TrueType)",                  L"ARIALI.TTF");
        reg_set_sz(h, L"Arial Bold Italic (TrueType)",             L"ARIALBI.TTF");
        reg_set_sz(h, L"Courier New (TrueType)",                   L"COUR.TTF");
        reg_set_sz(h, L"Courier New Bold (TrueType)",              L"COURBD.TTF");
        reg_set_sz(h, L"Courier New Italic (TrueType)",            L"COURI.TTF");
        reg_set_sz(h, L"Courier New Bold Italic (TrueType)",       L"COURBI.TTF");
        reg_set_sz(h, L"Lucida Console (TrueType)",                L"LUCON.TTF");
        reg_set_sz(h, L"Times New Roman (TrueType)",               L"TIMES.TTF");
        reg_set_sz(h, L"Times New Roman Bold (TrueType)",          L"TIMESBD.TTF");
        reg_set_sz(h, L"Times New Roman Italic (TrueType)",        L"TIMESI.TTF");
        reg_set_sz(h, L"Times New Roman Bold Italic (TrueType)",   L"TIMESBI.TTF");
        reg_set_sz(h, L"Symbol (TrueType)",                        L"SYMBOL.TTF");
        reg_set_sz(h, L"Wingdings (TrueType)",                     L"WINGDING.TTF");
        NtClose(h);
    }

    /* 7. FontSubstitutes & FontDPI */
    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes");
    if (h) {
        reg_set_sz(h, L"Helv",         L"MS Sans Serif");
        reg_set_sz(h, L"Tms Rmn",      L"MS Serif");
        reg_set_sz(h, L"MS Shell Dlg", L"MS Sans Serif");
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\FontDPI");
    if (h) {
        reg_set_dword(h, L"LogPixels", 96);
        NtClose(h);
    }

    /* 8. Software\Microsoft\Windows NT\CurrentVersion\Windows */
    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows");
    if (h) {
        reg_set_sz(h, L"AppInit_DLLs", L"");
        NtClose(h);
    }

    /* 9. IniFileMapping (read by BASESRV!BaseSrvInitializeIniFileMappings) */
    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\IniFileMapping\\win.ini");
    if (h) {
        reg_set_sz(h, L"GRE_Initialize",  L"SYS:Microsoft\\Windows NT\\CurrentVersion\\GRE_Initialize");
        reg_set_sz(h, L"Fonts",           L"SYS:Microsoft\\Windows NT\\CurrentVersion\\Fonts");
        reg_set_sz(h, L"FontSubstitutes", L"SYS:Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes");
        reg_set_sz(h, L"Windows",         L"#USR:Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows");
        reg_set_sz(h, L"Colors",          L"#USR:Control Panel\\Colors");
        reg_set_sz(h, L"Desktop",         L"#USR:Control Panel\\Desktop");
        reg_set_sz(h, L"Intl",            L"#USR:Control Panel\\International");
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\IniFileMapping\\system.ini");
    if (h) {
        reg_set_sz(h, L"386enh",          L"SYS:Microsoft\\Windows NT\\CurrentVersion\\WOW\\386enh");
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\WOW\\386enh");
    if (h) {
        reg_set_sz(h, L"woafont",         L"dosapp.fon");
        reg_set_sz(h, L"ega80woa.fon",    L"ega80woa.fon");
        reg_set_sz(h, L"ega40woa.fon",    L"ega40woa.fon");
        reg_set_sz(h, L"cga80woa.fon",    L"cga80woa.fon");
        reg_set_sz(h, L"cga40woa.fon",    L"cga40woa.fon");
        NtClose(h);
    }

    /* 10. \Registry\User\.Default (classic NT 3.5 desktop appearance & input defaults) */
    h = reg_ensure_key(L"\\Registry\\User\\.Default\\Control Panel\\Colors");
    if (h) {
        reg_set_sz(h, L"Background",          L"0 128 128");
        reg_set_sz(h, L"ActiveTitle",         L"0 0 128");
        reg_set_sz(h, L"TitleText",           L"255 255 255");
        reg_set_sz(h, L"InactiveTitle",       L"192 192 192");
        reg_set_sz(h, L"InactiveTitleText",   L"0 0 0");
        reg_set_sz(h, L"Menu",                L"255 255 255");
        reg_set_sz(h, L"MenuText",            L"0 0 0");
        reg_set_sz(h, L"Window",              L"255 255 255");
        reg_set_sz(h, L"WindowText",          L"0 0 0");
        reg_set_sz(h, L"WindowFrame",         L"0 0 0");
        reg_set_sz(h, L"Scrollbar",           L"192 192 192");
        reg_set_sz(h, L"ActiveBorder",        L"192 192 192");
        reg_set_sz(h, L"InactiveBorder",      L"192 192 192");
        reg_set_sz(h, L"AppWorkspace",        L"192 192 192");
        reg_set_sz(h, L"Hilight",             L"0 0 128");
        reg_set_sz(h, L"HilightText",         L"255 255 255");
        reg_set_sz(h, L"ButtonFace",          L"192 192 192");
        reg_set_sz(h, L"ButtonShadow",        L"128 128 128");
        reg_set_sz(h, L"ButtonHilight",       L"255 255 255");
        reg_set_sz(h, L"ButtonText",          L"0 0 0");
        reg_set_sz(h, L"GrayText",            L"128 128 128");
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\User\\.Default\\Control Panel\\Desktop");
    if (h) {
        reg_set_sz(h, L"BorderWidth", L"3");
        reg_set_sz(h, L"CursorBlinkRate", L"530");
        reg_set_sz(h, L"DragFullWindows", L"0");
        reg_set_sz(h, L"Wallpaper", L"(None)");
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\User\\.Default\\Control Panel\\Mouse");
    if (h) {
        reg_set_sz(h, L"DoubleClickSpeed", L"500");
        reg_set_sz(h, L"MouseThreshold1", L"6");
        reg_set_sz(h, L"MouseThreshold2", L"10");
        reg_set_sz(h, L"MouseSpeed", L"1");
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\User\\.Default\\Control Panel\\Keyboard");
    if (h) {
        reg_set_sz(h, L"KeyboardDelay", L"1");
        reg_set_sz(h, L"KeyboardSpeed", L"31");
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\User\\.Default\\Keyboard Layout");
    if (h) {
        reg_set_sz(h, L"Active", L"00000409");
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\User\\.Default\\Control Panel\\International");
    if (h) {
        reg_set_sz(h, L"Locale",      L"00000409");
        reg_set_sz(h, L"sLanguage",   L"ENU");
        reg_set_sz(h, L"sCountry",    L"United States");
        reg_set_sz(h, L"iCountry",    L"1");
        reg_set_sz(h, L"sList",       L",");
        reg_set_sz(h, L"iMeasure",    L"1");
        reg_set_sz(h, L"sDecimal",    L".");
        reg_set_sz(h, L"sThousand",   L",");
        reg_set_sz(h, L"iDigits",     L"2");
        reg_set_sz(h, L"iLZero",      L"1");
        reg_set_sz(h, L"sCurrency",   L"$");
        reg_set_sz(h, L"iCurrency",   L"0");
        reg_set_sz(h, L"iNegCurr",    L"0");
        reg_set_sz(h, L"sDate",       L"/");
        reg_set_sz(h, L"sTime",       L":");
        reg_set_sz(h, L"sShortDate",  L"M/d/yy");
        reg_set_sz(h, L"sLongDate",   L"dddd, MMMM dd, yyyy");
        reg_set_sz(h, L"iDate",       L"0");
        reg_set_sz(h, L"iTime",       L"0");
        reg_set_sz(h, L"iTLZero",     L"0");
        reg_set_sz(h, L"s1159",       L"AM");
        reg_set_sz(h, L"s2359",       L"PM");
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\User\\.Default\\Console");
    if (h) {
        reg_set_sz(h,    L"FaceName",               L"");
        reg_set_dword(h, L"FontFamily",             0);
        reg_set_dword(h, L"FontSize",               0x000C0008);
        reg_set_dword(h, L"FontWeight",             400);
        reg_set_dword(h, L"ScreenBufferSize",       0x00320050);
        reg_set_dword(h, L"WindowSize",             0x00190050);
        reg_set_dword(h, L"ScreenColors",           0x00000007);
        reg_set_dword(h, L"PopupColors",            0x000000F5);
        reg_set_dword(h, L"InsertMode",             1);
        reg_set_dword(h, L"QuickEdit",              0);
        reg_set_dword(h, L"HistoryBufferSize",      50);
        reg_set_dword(h, L"NumberOfHistoryBuffers", 4);
        reg_set_dword(h, L"CursorSize",             25);
        NtClose(h);
    }

    h = reg_ensure_key(L"\\Registry\\User\\.Default\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows");
    if (h) {
        reg_set_sz(h, L"NullPort",  L"None");
        reg_set_sz(h, L"Programs",  L"com exe bat pif cmd");
        reg_set_sz(h, L"Documents", L"txt ini bmp");
        reg_set_sz(h, L"Beep",      L"yes");
        NtClose(h);
    }

    DbgPrint("SMSS(ARM64): Volatile Win32 registry keys initialized.\n");
}

/* ============================================================================
 * \DbgSsApiPort Listener Thread (accepts CSRSS DbgSsInitialize)
 * ============================================================================ */

static NTSTATUS dbgss_port_thread(PVOID param) {
    (void)param;
    UNICODE_STRING portName;
    OBJECT_ATTRIBUTES oa;
    RtlInitUnicodeString(&portName, L"\\DbgSsApiPort");
    InitializeObjectAttributes(&oa, &portName, 0, NULL, NULL);

    NTSTATUS st = NtCreatePort(&gDbgSsApiPort, &oa, 64, 512, 0);
    DbgPrint("SMSS(ARM64): NtCreatePort(\\DbgSsApiPort) -> 0x%08X\n", (ULONG)st);
    NtSetEvent(gDbgPortReadyEvent, NULL);
    if (!NT_SUCCESS(st)) {
        NtTerminateThread(NtCurrentThread(), st);
        return st;
    }

    __attribute__((aligned(8))) UCHAR msgBuf[512];
    PPORT_MESSAGE msg = (PPORT_MESSAGE)msgBuf;
    PPORT_MESSAGE reply = NULL;

    while (TRUE) {
        RtlZeroMemory(msgBuf, sizeof(msgBuf));
        st = NtReplyWaitReceivePort(gDbgSsApiPort, NULL, reply, msg);
        reply = NULL;
        if (!NT_SUCCESS(st)) continue;

        USHORT mtype = msg->u2.s2.Type & 0x00FF;
        if (mtype == LPC_CONNECTION_REQUEST) {
            HANDLE commPort = NULL;
            NTSTATUS ast = NtAcceptConnectPort(&commPort, NULL, msg, TRUE, NULL, NULL);
            if (NT_SUCCESS(ast)) {
                NtCompleteConnectPort(commPort);
            }
            DbgPrint("SMSS(ARM64): Accepted \\DbgSsApiPort connection (st=0x%08X)\n", (ULONG)ast);
        } else if (mtype == LPC_REQUEST) {
            reply = msg;
        }
    }
    return STATUS_SUCCESS;
}

/* ============================================================================
 * \SmApiPort Listener Thread (accepts CSRSS SmConnectToSm)
 * ============================================================================ */

static NTSTATUS sm_port_thread(PVOID param) {
    (void)param;
    UNICODE_STRING portName;
    OBJECT_ATTRIBUTES oa;
    RtlInitUnicodeString(&portName, L"\\SmApiPort");
    InitializeObjectAttributes(&oa, &portName, 0, NULL, NULL);

    NTSTATUS st = NtCreatePort(&gSmApiPort, &oa, sizeof(SBCONNECTINFO), sizeof(SBAPIMSG), 0);
    DbgPrint("SMSS(ARM64): NtCreatePort(\\SmApiPort) -> 0x%08X (conn=%u msg=%u)\n",
             (ULONG)st, (ULONG)sizeof(SBCONNECTINFO), (ULONG)sizeof(SBAPIMSG));
    NtSetEvent(gSmPortReadyEvent, NULL);
    if (!NT_SUCCESS(st)) {
        NtTerminateThread(NtCurrentThread(), st);
        return st;
    }

    SBAPIMSG msg;
    PPORT_MESSAGE reply = NULL;

    while (TRUE) {
        RtlZeroMemory(&msg, sizeof(msg));
        st = NtReplyWaitReceivePort(gSmApiPort, NULL, reply, (PPORT_MESSAGE)&msg);
        reply = NULL;
        if (!NT_SUCCESS(st)) continue;

        USHORT mtype = msg.h.u2.s2.Type & 0x00FF;
        if (mtype == LPC_CONNECTION_REQUEST) {
            HANDLE commPort = NULL;
            if (msg.ConnectionRequest.EmulationSubSystemPortName[0]) {
                ULONG k = 0;
                while (k < 119 && msg.ConnectionRequest.EmulationSubSystemPortName[k]) {
                    gCsrSbPortNameBuf[k] = msg.ConnectionRequest.EmulationSubSystemPortName[k];
                    k++;
                }
                gCsrSbPortNameBuf[k] = 0;
                gCsrSbPortValid = TRUE;
            }
            NTSTATUS ast = NtAcceptConnectPort(&commPort, NULL, (PPORT_MESSAGE)&msg, TRUE, NULL, NULL);
            if (NT_SUCCESS(ast)) {
                NtCompleteConnectPort(commPort);
            }
            DbgPrint("SMSS(ARM64): CSRSS connected to \\SmApiPort! (SubSysType=%u SbPort=%ws st=0x%08X)\n",
                     msg.ConnectionRequest.SubsystemImageType,
                     gCsrSbPortValid ? gCsrSbPortNameBuf : L"(none)",
                     (ULONG)ast);
            NtSetEvent(gCsrConnectedEvent, NULL);
        } else if (mtype == LPC_REQUEST) {
            msg.ReturnedStatus = STATUS_SUCCESS;
            reply = (PPORT_MESSAGE)&msg;
        }
    }
    return STATUS_SUCCESS;
}

/* ============================================================================
 * Build Environment Block for Win32 Processes
 * ============================================================================ */

static PVOID create_win32_environment(void) {
    static const WCHAR env_block[] =
        L"SystemRoot=C:\\NT\0"
        L"windir=C:\\NT\0"
        L"SystemDrive=C:\0"
        L"Path=C:\\NT\\System32;C:\\NT;C:\\NT\\System\0"
        L"ComSpec=C:\\NT\\System32\\cmd.exe\0"
        L"OS=Windows_NT\0"
        L"PROCESSOR_ARCHITECTURE=ARM64\0"
        L"TEMP=C:\\TEMP\0"
        L"TMP=C:\\TEMP\0"
        L"\0";
    PVOID mem = NULL;
    ULONG sz = sizeof(env_block);
    if (!NT_SUCCESS(NtAllocateVirtualMemory(NtCurrentProcess(), &mem, 0, &sz, MEM_COMMIT, PAGE_READWRITE))) {
        return NULL;
    }
    RtlCopyMemory(mem, env_block, sizeof(env_block));
    return mem;
}

/* ============================================================================
 * Launch a User Process Suspended via RtlCreateUserProcess
 * ============================================================================ */

static NTSTATUS create_suspended_process(
    PCWSTR ntImagePath,
    PCWSTR cmdLine,
    PVOID envBlock,
    PRTL_USER_PROCESS_INFORMATION procInfo
) {
    UNICODE_STRING imgUs, cmdUs, dllPathUs, curDirUs, deskUs;
    PRTL_USER_PROCESS_PARAMETERS params = NULL;

    RtlInitUnicodeString(&imgUs, ntImagePath);
    RtlInitUnicodeString(&cmdUs, cmdLine);
    RtlInitUnicodeString(&dllPathUs, L"C:\\NT\\System32;C:\\NT;C:\\NT\\System");
    RtlInitUnicodeString(&curDirUs, L"C:\\NT\\System32\\");
    RtlInitUnicodeString(&deskUs, L"WinSta0\\Default");

    NTSTATUS st = RtlCreateProcessParameters(
        &params,
        &imgUs,
        &dllPathUs,
        &curDirUs,
        &cmdUs,
        envBlock,
        &imgUs,
        &deskUs,
        NULL,
        NULL
    );
    if (!NT_SUCCESS(st)) {
        DbgPrint("SMSS(ARM64): RtlCreateProcessParameters(%ws) failed: 0x%08X\n", ntImagePath, (ULONG)st);
        return st;
    }

    RtlZeroMemory(procInfo, sizeof(*procInfo));
    st = RtlCreateUserProcess(
        &imgUs,
        OBJ_CASE_INSENSITIVE,
        params,
        NULL,
        NULL,
        NULL,
        FALSE,
        NULL,
        NULL,
        procInfo
    );
    RtlDestroyProcessParameters(params);

    if (!NT_SUCCESS(st)) {
        DbgPrint("SMSS(ARM64): RtlCreateUserProcess(%ws) failed: 0x%08X\n", ntImagePath, (ULONG)st);
    } else {
        DbgPrint("SMSS(ARM64): Created %ws PID=%lu TID=%lu SubSys=%u Entry=0x%p\n",
                 ntImagePath,
                 (ULONG)(ULONG_PTR)procInfo->ClientId.UniqueProcess,
                 (ULONG)(ULONG_PTR)procInfo->ClientId.UniqueThread,
                 procInfo->ImageInformation.SubSystemType,
                 procInfo->ImageInformation.TransferAddress);
    }
    return st;
}

/* ============================================================================
 * Register a Win32 Process with CSRSS via Real NT 3.5 SbCreateSessionApi
 * ============================================================================ */

static NTSTATUS start_win32_session_via_csrss(
    HANDLE hCsrProcess,
    PRTL_USER_PROCESS_INFORMATION procInfo
) {
    UNICODE_STRING sbPortName;
    SECURITY_QUALITY_OF_SERVICE qos;
    HANDLE hSbPort = NULL;

    qos.Length = sizeof(qos);
    qos.ImpersonationLevel = SecurityImpersonation;
    qos.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING;
    qos.EffectiveOnly = TRUE;

    RtlInitUnicodeString(&sbPortName, gCsrSbPortValid ? gCsrSbPortNameBuf : L"\\Windows\\SbApiPort");
    NTSTATUS st = NtConnectPort(&hSbPort, &sbPortName, &qos, NULL, NULL, NULL, NULL, NULL);
    if (!NT_SUCCESS(st)) {
        DbgPrint("SMSS(ARM64): NtConnectPort(%wZ) failed: 0x%08X\n", &sbPortName, (ULONG)st);
        return st;
    }
    DbgPrint("SMSS(ARM64): Connected to %wZ (handle=%p)\n", &sbPortName, hSbPort);

    SBAPIMSG sbMsg;
    RtlZeroMemory(&sbMsg, sizeof(sbMsg));
    sbMsg.u.CreateSession.ProcessInformation = *procInfo;

    st = NtDuplicateObject(
        NtCurrentProcess(),
        procInfo->Process,
        hCsrProcess,
        &sbMsg.u.CreateSession.ProcessInformation.Process,
        PROCESS_ALL_ACCESS,
        0,
        0
    );
    if (!NT_SUCCESS(st)) {
        DbgPrint("SMSS(ARM64): NtDuplicateObject(Process -> CSRSS) failed: 0x%08X\n", (ULONG)st);
        NtClose(hSbPort);
        return st;
    }

    st = NtDuplicateObject(
        NtCurrentProcess(),
        procInfo->Thread,
        hCsrProcess,
        &sbMsg.u.CreateSession.ProcessInformation.Thread,
        THREAD_ALL_ACCESS,
        0,
        0
    );
    if (!NT_SUCCESS(st)) {
        DbgPrint("SMSS(ARM64): NtDuplicateObject(Thread -> CSRSS) failed: 0x%08X\n", (ULONG)st);
        NtClose(hSbPort);
        return st;
    }

    sbMsg.u.CreateSession.SessionId = 1;
    sbMsg.u.CreateSession.DebugSession = 0;
    sbMsg.ApiNumber = SbCreateSessionApi;
    sbMsg.h.u1.s1.DataLength = sizeof(SBAPIMSG) - sizeof(PORT_MESSAGE);
    sbMsg.h.u1.s1.TotalLength = sizeof(SBAPIMSG);
    sbMsg.h.u2.ZeroInit = 0;

    st = NtRequestWaitReplyPort(hSbPort, (PPORT_MESSAGE)&sbMsg, (PPORT_MESSAGE)&sbMsg);
    DbgPrint("SMSS(ARM64): SbCreateSessionApi -> transport=0x%08X returned=0x%08X\n",
             (ULONG)st, (ULONG)sbMsg.ReturnedStatus);
    NtClose(hSbPort);

    if (!NT_SUCCESS(st)) return st;
    return sbMsg.ReturnedStatus;
}

/* ============================================================================
 * Main Entry Point (IMAGE_SUBSYSTEM_NATIVE)
 * ============================================================================ */

void NtProcessStartup(PPEB Peb) {
    (void)Peb;
    NTSTATUS st;

    sm_puts("\n====================================================================\n");
    sm_puts("Windows NT 3.5 (Build 782) ARM64 Session Manager Subsystem (SMSS)\n");
    sm_puts("Booting Authentic Win32 Graphical Subsystem (CSRSS -> WINLOGON)\n");
    sm_puts("====================================================================\n");
    DbgPrint("SMSS(ARM64): Win32 boot sequence starting (PID=%lu TID=%lu)\n",
             (ULONG)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueProcess,
             (ULONG)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueThread);

    /* 1. Populate volatile Win32 registry keys */
    init_win32_registry();

    /* 2. Start \DbgSsApiPort & \SmApiPort listener threads */
    NtCreateEvent(&gDbgPortReadyEvent, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE);
    NtCreateEvent(&gSmPortReadyEvent,  EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE);
    NtCreateEvent(&gCsrConnectedEvent, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE);

    HANDLE hDbgThread = NULL, hSmThread = NULL;
    RtlCreateUserThread(NtCurrentProcess(), NULL, FALSE, 0, 0, 0, dbgss_port_thread, NULL, &hDbgThread, NULL);
    RtlCreateUserThread(NtCurrentProcess(), NULL, FALSE, 0, 0, 0, sm_port_thread, NULL, &hSmThread, NULL);

    LARGE_INTEGER wait5s;
    wait5s.QuadPart = -50000000LL; /* 5s */
    NtWaitForSingleObject(gDbgPortReadyEvent, FALSE, &wait5s);
    NtWaitForSingleObject(gSmPortReadyEvent,  FALSE, &wait5s);

    /* 3. Create Win32 environment block */
    PVOID envBlock = create_win32_environment();

    /* 4. Launch authentic NT 3.5 CSRSS.EXE */
    RTL_USER_PROCESS_INFORMATION csrInfo;
    st = create_suspended_process(
        L"\\SystemRoot\\System32\\csrss.exe",
        L"csrss.exe ObjectDirectory=\\Windows SharedSection=1024,3072 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:GdiServerDllInitialization,4 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=winsrv:ConServerDllInitialization,2 ProfileControl=Off MaxRequestThreads=16",
        envBlock,
        &csrInfo
    );
    if (!NT_SUCCESS(st)) {
        DbgPrint("SMSS(ARM64): FATAL - failed to create CSRSS.EXE (0x%08X)\n", (ULONG)st);
        goto park;
    }

    st = NtResumeThread(csrInfo.Thread, NULL);
    DbgPrint("SMSS(ARM64): Resumed CSRSS.EXE (st=0x%08X), waiting for \\SmApiPort connect...\n", (ULONG)st);

    /* Wait for EITHER CSRSS to connect to \SmApiPort OR CSRSS process termination */
    HANDLE csrWaits[2] = { gCsrConnectedEvent, csrInfo.Process };
    LARGE_INTEGER wait30s;
    wait30s.QuadPart = -300000000LL; /* 30 seconds */
    st = NtWaitForMultipleObjects(2, csrWaits, WaitAny, FALSE, &wait30s);
    if (st == STATUS_WAIT_1) {
        PROCESS_BASIC_INFORMATION pbi;
        RtlZeroMemory(&pbi, sizeof(pbi));
        NtQueryInformationProcess(csrInfo.Process, ProcessBasicInformation, &pbi, sizeof(pbi), NULL);
        DbgPrint("SMSS(ARM64): FATAL - CSRSS.EXE exited prematurely! ExitStatus=0x%08X\n", (ULONG)pbi.ExitStatus);
        goto park;
    } else if (st != STATUS_WAIT_0) {
        DbgPrint("SMSS(ARM64): WARNING - Timed out waiting for CSRSS \\SmApiPort connect (st=0x%08X); proceeding...\n", (ULONG)st);
    } else {
        DbgPrint("SMSS(ARM64): CSRSS.EXE is ONLINE and listening on \\Windows\\ApiPort!\n");
    }

    /* Brief settle so CsrServerInitialization finishes NtSetEvent & NtSetDefaultHardErrorPort */
    LARGE_INTEGER settle;
    settle.QuadPart = -2000000LL; /* 200ms */
    NtDelayExecution(FALSE, &settle);

    /* 5. Launch WINLOGON.EXE suspended and register with CSRSS via SbCreateSessionApi */
    RTL_USER_PROCESS_INFORMATION wlInfo;
    st = create_suspended_process(
        L"\\SystemRoot\\System32\\winlogon.exe",
        L"winlogon.exe",
        envBlock,
        &wlInfo
    );
    if (!NT_SUCCESS(st)) {
        DbgPrint("SMSS(ARM64): FATAL - failed to create WINLOGON.EXE (0x%08X)\n", (ULONG)st);
        goto park;
    }

    st = start_win32_session_via_csrss(csrInfo.Process, &wlInfo);
    if (!NT_SUCCESS(st)) {
        DbgPrint("SMSS(ARM64): SbCreateSessionApi failed (0x%08X), resuming WINLOGON directly as fallback\n", (ULONG)st);
        NtResumeThread(wlInfo.Thread, NULL);
    } else {
        DbgPrint("SMSS(ARM64): WINLOGON.EXE registered & resumed via CSRSS SbCreateSession!\n");
    }

    /* 6. Monitor CSRSS & WINLOGON lifetime */
    HANDLE procWaits[2] = { csrInfo.Process, wlInfo.Process };
    st = NtWaitForMultipleObjects(2, procWaits, WaitAny, FALSE, NULL);
    {
        PROCESS_BASIC_INFORMATION pbi;
        RtlZeroMemory(&pbi, sizeof(pbi));
        if (st == STATUS_WAIT_0) {
            NtQueryInformationProcess(csrInfo.Process, ProcessBasicInformation, &pbi, sizeof(pbi), NULL);
            DbgPrint("SMSS(ARM64): CSRSS.EXE terminated (ExitStatus=0x%08X)\n", (ULONG)pbi.ExitStatus);
        } else if (st == STATUS_WAIT_1) {
            NtQueryInformationProcess(wlInfo.Process, ProcessBasicInformation, &pbi, sizeof(pbi), NULL);
            DbgPrint("SMSS(ARM64): WINLOGON.EXE terminated (ExitStatus=0x%08X)\n", (ULONG)pbi.ExitStatus);
        }
    }

park:
    /* Keep SMSS alive cleanly */
    while (TRUE) {
        LARGE_INTEGER snooze;
        snooze.QuadPart = -100000000LL; /* 10s */
        NtDelayExecution(FALSE, &snooze);
    }
}
