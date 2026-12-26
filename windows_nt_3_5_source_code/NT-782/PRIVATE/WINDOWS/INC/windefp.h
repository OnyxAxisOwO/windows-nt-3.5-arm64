/*++ BUILD Version: 0003    // Increment this if a change has global effects

Copyright (c) 1985-91, Microsoft Corporation

Module Name:

    windefp.h

Abstract:

    Private
    Procedure declarations, constant definitions and macros for the Basic
    Windows Types

--*/
#ifndef _WINDEFP_
#define _WINDEFP_
#ifdef __cplusplus
extern "C" {
#endif
#if(WINVER < 0x0400)
DECLARE_HANDLE(HCOLORSPACE);
#endif /* WINVER < 0x0400 */
#ifdef __cplusplus
}
#endif
#ifndef _WINDEFP_NO_PDEVBRUSH
typedef PVOID   PDEVBRUSH;
#endif

typedef ULONG   LBOOL;
typedef ULONG   RBOOL;

typedef ULONG   COLOR;
typedef ULONG   COUNT;
typedef ULONG   PID;
typedef ULONG	TID;

// Note: these are not duplicates of types declared in ntdef.h, so
//	 you don't need to delete them.  Really, you don't.

#define CHAR_TO_WCHAR(ch)      ((WCHAR) ((UCHAR) (ch)))


typedef PVOID *PPVOID;

/* DEFALULT NEAR FONT MAPPER WEIGHTS */

#define NEAR_WT_FACENAME          0
#define NEAR_WT_FAMILYNAME        0
#define NEAR_WT_AVGWIDTH        250
#define NEAR_WT_XHEIGHT         100
#define NEAR_WT_SIZE            250
#define NEAR_WT_TECH              0
#define NEAR_WT_PANOSE          500
#define NEAR_WT_PANFAMILY         0
#define NEAR_WT_PANSERIF          7
#define NEAR_WT_PANWEIGHT         7
#define NEAR_WT_PANPROP           5
#define NEAR_WT_PANCONTRAST       6
#define NEAR_WT_PANSTROKEVAR      4
#define NEAR_WT_PANARMSTYLE       3
#define NEAR_WT_PANLETTER         5
#define NEAR_WT_PANMIDLINE        9
#define NEAR_WT_PANXHEIGHT        1
#define NEAR_WT_CHARSET         900

/* DEFAULT FAR FONT MAPPER WEIGHTS */

#define FAR_WT_FACENAME           0
#define FAR_WT_FAMILYNAME         0
#define FAR_WT_AVGWIDTH         250
#define FAR_WT_XHEIGHT          100
#define FAR_WT_SIZE             250
#define FAR_WT_TECH               0
#define FAR_WT_PANOSE           300
#define FAR_WT_PANFAMILY          0
#define FAR_WT_PANSERIF           8
#define FAR_WT_PANWEIGHT          5
#define FAR_WT_PANPROP            3
#define FAR_WT_PANCONTRAST        2
#define FAR_WT_PANSTROKEVAR       2
#define FAR_WT_PANARMSTYLE        2
#define FAR_WT_PANLETTER          2
#define FAR_WT_PANMIDLINE         1
#define FAR_WT_PANXHEIGHT         4
#define FAR_WT_CHARSET          900

/* DEFAULT FONT MAPPER CRITICAL DISTANCES */

#define FAR_DIST_FACENAME        10
#define FAR_DIST_FAMILYNAME      10
#define FAR_DIST_AVGWIDTH        10
#define FAR_DIST_XHEIGHT         10
#define FAR_DIST_SIZE            10
#define FAR_DIST_TECH            10
#define FAR_DIST_PANOSE          10
#define FAR_DIST_PANFAMILY       10
#define FAR_DIST_PANSERIF        10
#define FAR_DIST_PANWEIGHT       10
#define FAR_DIST_PANPROP         10
#define FAR_DIST_PANCONTRAST     10
#define FAR_DIST_PANSTROKEVAR    10
#define FAR_DIST_PANARMSTYLE     10
#define FAR_DIST_PANLETTER       10
#define FAR_DIST_PANMIDLINE      10
#define FAR_DIST_PANXHEIGHT      10
#define FAR_DIST_CHARSET         10

/* DEFAULT MAX DISTANCE SUM FOR FONT MAPPER */

#define FM_DISTSETSUM_MAX       1000
#endif /* _WINDEFP_ */ 
