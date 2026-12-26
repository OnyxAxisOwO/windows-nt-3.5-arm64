/*++
Native Subsystem (UMTYPE=ntss) Entry Point for CSRSS.EXE on ARM64.
Parses PEB->ProcessParameters->CommandLine into ANSI argc/argv and calls main().
--*/

#define _ARM64_ 1
#define _M_ARM64 1

#include <nt.h>
#include <ntrtl.h>
#include <nturtl.h>

int _fltused = 0;

extern int main(ULONG argc, PCH argv[], PCH envp[], ULONG DebugFlag);

void NtProcessStartup(PPEB Peb) {
    static char cmd_buf[1024];
    static char *argv[64];
    static char *envp[2] = { NULL, NULL };
    ULONG argc = 0;

    if (!Peb) Peb = NtCurrentPeb();
    if (Peb && Peb->ProcessParameters) {
        PRTL_USER_PROCESS_PARAMETERS pp = RtlNormalizeProcessParams(Peb->ProcessParameters);
        if (pp && pp->CommandLine.Buffer && pp->CommandLine.Length > 0) {
            USHORT chars = pp->CommandLine.Length / sizeof(WCHAR);
            if (chars >= sizeof(cmd_buf)) chars = sizeof(cmd_buf) - 1;
            for (USHORT i = 0; i < chars; i++) {
                cmd_buf[i] = (char)(pp->CommandLine.Buffer[i] & 0xFF);
            }
            cmd_buf[chars] = '\0';

            char *p = cmd_buf;
            while (*p && argc < 63) {
                while (*p == ' ' || *p == '\t') p++;
                if (!*p) break;
                if (*p == '"') {
                    p++;
                    argv[argc++] = p;
                    while (*p && *p != '"') p++;
                    if (*p) *p++ = '\0';
                } else {
                    argv[argc++] = p;
                    while (*p && *p != ' ' && *p != '\t') p++;
                    if (*p) *p++ = '\0';
                }
            }
        }
    }
    if (argc == 0) {
        argv[0] = "csrss.exe";
        argc = 1;
    }
    argv[argc] = NULL;

    int rc = main(argc, argv, envp, 0);
    NtTerminateProcess(NtCurrentProcess(), (NTSTATUS)rc);
}
