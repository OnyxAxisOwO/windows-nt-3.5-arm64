/*
 * Local static helper stubs for optional Phase 2 NT 3.5 app subsystems:
 *   - BUILD_PAINTBRS_OLE_STUBS: standalone OLE 1.0 server stubs for PAINTBRS.EXE
 *     (fOLE is FALSE in standalone mode, matching PAINTBRS/MYOLE.C).
 *   - BUILD_MAINCPL_T1_STUBS: optional PostScript Type 1 font installer stubs
 *     for MAIN.CPL (Control Panel Fonts applet).
 */
#include <windows.h>

#ifdef BUILD_PAINTBRS_OLE_STUBS
#define OLE_ERROR_OUTOFDATE 24
typedef int OLESTATUS;
typedef LONG LHSERVER;
typedef LONG LHSERVERDOC;
typedef int OLE_SERVER_USE;

OLESTATUS WINAPI OleRegisterServer(LPSTR p1, PVOID p2, LHSERVER *p3, HANDLE p4, OLE_SERVER_USE p5)
{
    (void)p1; (void)p2; (void)p3; (void)p4; (void)p5;
    return OLE_ERROR_OUTOFDATE;
}

OLESTATUS WINAPI OleRegisterServerDoc(LHSERVER p1, LPSTR p2, PVOID p3, LHSERVERDOC *p4)
{
    (void)p1; (void)p2; (void)p3; (void)p4;
    return OLE_ERROR_OUTOFDATE;
}

OLESTATUS WINAPI OleRenameServerDoc(LHSERVERDOC p1, LPSTR p2)
{
    (void)p1; (void)p2;
    return OLE_ERROR_OUTOFDATE;
}

OLESTATUS WINAPI OleRevokeServer(LHSERVER p1)
{
    (void)p1;
    return OLE_ERROR_OUTOFDATE;
}

OLESTATUS WINAPI OleRevokeServerDoc(LHSERVERDOC p1)
{
    (void)p1;
    return OLE_ERROR_OUTOFDATE;
}

OLESTATUS WINAPI OleSavedServerDoc(LHSERVERDOC p1)
{
    (void)p1;
    return OLE_ERROR_OUTOFDATE;
}

OLESTATUS WINAPI OleBlockServer(LHSERVER p1)
{
    (void)p1;
    return OLE_ERROR_OUTOFDATE;
}

OLESTATUS WINAPI OleUnblockServer(LHSERVER p1, BOOL *p2)
{
    (void)p1;
    if (p2) *p2 = FALSE;
    return OLE_ERROR_OUTOFDATE;
}

OLESTATUS WINAPI OleRevertServerDoc(LHSERVERDOC p1)
{
    (void)p1;
    return OLE_ERROR_OUTOFDATE;
}
#endif

#ifdef BUILD_MAINCPL_T1_STUBS
BOOL WINAPI CheckType1A(
    LPSTR szKeyFile, DWORD cchDesc, LPSTR szDesc,
    DWORD cchPfm, LPSTR szPfm, DWORD cchPfb, LPSTR szPfb,
    BOOL *pbPFM)
{
    (void)szKeyFile; (void)cchDesc; (void)szDesc;
    (void)cchPfm; (void)szPfm; (void)cchPfb; (void)szPfb;
    if (pbPFM) *pbPFM = FALSE;
    return FALSE;
}

short WINAPI ConvertTypefaceA(
    LPSTR szPfb, LPSTR szPfm, LPSTR szTtf,
    PVOID fnProgress, PVOID pvArg)
{
    (void)szPfb; (void)szPfm; (void)szTtf; (void)fnProgress; (void)pvArg;
    return -1;
}

short WINAPI CheckCopyrightA(LPSTR szPfb, DWORD cchCopy, LPSTR szCopy)
{
    (void)szPfb; (void)cchCopy;
    if (szCopy && cchCopy > 0) szCopy[0] = '\0';
    return 0;
}
#endif
