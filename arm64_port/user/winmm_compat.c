/*++
ARM64 Modern Win32 Compatibility Layer for Windows NT 3.5 (Build 782) WINMM.DLL.

Provides real high-resolution multimedia timers (timeGetTime, timeGetSystemTime,
timeGetDevCaps, timeBeginPeriod, timeEndPeriod, timeSetEvent, timeKillEvent) and
clean audio/MIDI no-hardware responses (waveOutGetNumDevs=0, midiIn/OutGetNumDevs=0,
MMSYSERR_NODRIVER=6) so Chromium audio/MIDI probing degrades gracefully without crashes.
--*/

#define _ARM64_ 1
#define _M_ARM64 1
#define WIN32_LEAN_AND_MEAN 1

#include <windows.h>

int _fltused = 0;

#define MMSYSERR_NOERROR     0
#define MMSYSERR_ERROR       1
#define MMSYSERR_BADDEVICEID 2
#define MMSYSERR_INVALHANDLE 5
#define MMSYSERR_NODRIVER    6
#define TIMERR_NOERROR       0

BOOL WINAPI DllMain(PVOID h, DWORD r, PVOID p) {
    (void)h; (void)r; (void)p;
    return TRUE;
}

DWORD WINAPI timeGetTime(void) {
    return GetTickCount();
}

UINT WINAPI timeGetSystemTime(PVOID pmmt, UINT cbmmt) {
    if (pmmt && cbmmt >= 8) {
        UINT *u = (UINT *)pmmt;
        u[0] = 1; /* TIME_MS */
        u[1] = (UINT)GetTickCount();
    }
    return TIMERR_NOERROR;
}

UINT WINAPI timeGetDevCaps(PVOID ptc, UINT cbtc) {
    if (ptc && cbtc >= 8) {
        UINT *u = (UINT *)ptc;
        u[0] = 1;       /* wPeriodMin = 1 ms */
        u[1] = 1000000; /* wPeriodMax */
    }
    return TIMERR_NOERROR;
}

UINT WINAPI timeBeginPeriod(UINT uPeriod) { (void)uPeriod; return TIMERR_NOERROR; }
UINT WINAPI timeEndPeriod(UINT uPeriod)   { (void)uPeriod; return TIMERR_NOERROR; }
UINT WINAPI mmsystemGetVersion(void)      { return 0x0332; }

BOOL WINAPI PlaySoundA(LPCSTR s, HMODULE h, DWORD f)  { (void)s; (void)h; (void)f; return TRUE; }
BOOL WINAPI PlaySoundW(LPCWSTR s, HMODULE h, DWORD f) { (void)s; (void)h; (void)f; return TRUE; }
BOOL WINAPI sndPlaySoundA(LPCSTR s, UINT f)           { (void)s; (void)f; return TRUE; }
BOOL WINAPI sndPlaySoundW(LPCWSTR s, UINT f)          { (void)s; (void)f; return TRUE; }

/* Lightweight threaded multimedia timer (timeSetEvent / timeKillEvent) */
typedef VOID (CALLBACK *MM_TIMECALLBACK)(UINT uTimerID, UINT uMsg, DWORD_PTR dwUser, DWORD_PTR dw1, DWORD_PTR dw2);
typedef struct _MM_TIMER {
    UINT            Id;
    UINT            Delay;
    UINT            EventFlags;
    MM_TIMECALLBACK Callback;
    DWORD_PTR       User;
    HANDLE          CancelEv;
    HANDLE          Thread;
    volatile LONG   Stopped;
} MM_TIMER;

static volatile LONG g_mm_timer_seq = 1;
static MM_TIMER     *g_mm_timers[32];

static DWORD WINAPI mm_timer_proc(LPVOID param) {
    MM_TIMER *t = (MM_TIMER *)param;
    for (;;) {
        DWORD r = WaitForSingleObject(t->CancelEv, t->Delay);
        if (r == WAIT_OBJECT_0 || __atomic_load_n(&t->Stopped, __ATOMIC_ACQUIRE)) break;
        if (t->Callback && !(t->EventFlags & 0x0010 /* TIME_CALLBACK_EVENT_SET */)) {
            t->Callback(t->Id, 0, t->User, 0, 0);
        } else if (t->Callback && (t->EventFlags & 0x0010)) {
            SetEvent((HANDLE)t->Callback);
        }
        if (!(t->EventFlags & 0x0001 /* TIME_PERIODIC */)) break;
    }
    return 0;
}

UINT WINAPI timeSetEvent(UINT uDelay, UINT uResolution, MM_TIMECALLBACK lpTimeProc, DWORD_PTR dwUser, UINT fuEvent) {
    (void)uResolution;
    if (!lpTimeProc) return 0;
    MM_TIMER *t = (MM_TIMER *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(MM_TIMER));
    if (!t) return 0;
    t->Id         = (UINT)__atomic_add_fetch(&g_mm_timer_seq, 1, __ATOMIC_RELAXED);
    t->Delay      = uDelay ? uDelay : 1;
    t->EventFlags = fuEvent;
    t->Callback   = lpTimeProc;
    t->User       = dwUser;
    t->CancelEv   = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 32; i++) {
        if (!g_mm_timers[i]) { g_mm_timers[i] = t; break; }
    }
    DWORD tid = 0;
    t->Thread = CreateThread(NULL, 65536, mm_timer_proc, t, 0, &tid);
    return t->Id;
}

UINT WINAPI timeKillEvent(UINT uTimerID) {
    for (int i = 0; i < 32; i++) {
        MM_TIMER *t = g_mm_timers[i];
        if (t && t->Id == uTimerID) {
            g_mm_timers[i] = NULL;
            __atomic_store_n(&t->Stopped, 1, __ATOMIC_RELEASE);
            if (t->CancelEv) SetEvent(t->CancelEv);
            if (t->Thread) { WaitForSingleObject(t->Thread, 500); CloseHandle(t->Thread); }
            if (t->CancelEv) CloseHandle(t->CancelEv);
            HeapFree(GetProcessHeap(), 0, t);
            return TIMERR_NOERROR;
        }
    }
    return TIMERR_NOERROR;
}

/* Wave / MIDI / Mixer: report 0 hardware devices cleanly */
UINT WINAPI waveOutGetNumDevs(void) { return 0; }
UINT WINAPI waveInGetNumDevs(void)  { return 0; }
UINT WINAPI midiOutGetNumDevs(void) { return 0; }
UINT WINAPI midiInGetNumDevs(void)  { return 0; }
UINT WINAPI mixerGetNumDevs(void)   { return 0; }

UINT WINAPI waveOutOpen(PVOID phwo, UINT uDeviceID, LPCVOID pwfx, DWORD_PTR dwCallback, DWORD_PTR dwInstance, DWORD fdwOpen) {
    (void)uDeviceID; (void)pwfx; (void)dwCallback; (void)dwInstance; (void)fdwOpen;
    if (phwo) *(PVOID *)phwo = NULL;
    return MMSYSERR_NODRIVER;
}
UINT WINAPI waveOutClose(PVOID hwo) { (void)hwo; return MMSYSERR_INVALHANDLE; }
UINT WINAPI waveOutPrepareHeader(PVOID hwo, PVOID pwh, UINT cbwh) { (void)hwo; (void)pwh; (void)cbwh; return MMSYSERR_INVALHANDLE; }
UINT WINAPI waveOutUnprepareHeader(PVOID hwo, PVOID pwh, UINT cbwh) { (void)hwo; (void)pwh; (void)cbwh; return MMSYSERR_INVALHANDLE; }
UINT WINAPI waveOutWrite(PVOID hwo, PVOID pwh, UINT cbwh) { (void)hwo; (void)pwh; (void)cbwh; return MMSYSERR_INVALHANDLE; }
UINT WINAPI waveOutPause(PVOID hwo) { (void)hwo; return MMSYSERR_INVALHANDLE; }
UINT WINAPI waveOutRestart(PVOID hwo) { (void)hwo; return MMSYSERR_INVALHANDLE; }
UINT WINAPI waveOutReset(PVOID hwo) { (void)hwo; return MMSYSERR_INVALHANDLE; }

UINT WINAPI midiInGetDevCapsW(UINT_PTR uDeviceID, PVOID pmic, UINT cbmic) { (void)uDeviceID; (void)pmic; (void)cbmic; return MMSYSERR_BADDEVICEID; }
UINT WINAPI midiInOpen(PVOID phmi, UINT uDeviceID, DWORD_PTR dwCallback, DWORD_PTR dwInstance, DWORD fdwOpen) {
    (void)uDeviceID; (void)dwCallback; (void)dwInstance; (void)fdwOpen;
    if (phmi) *(PVOID *)phmi = NULL;
    return MMSYSERR_NODRIVER;
}
UINT WINAPI midiInClose(PVOID hmi) { (void)hmi; return MMSYSERR_INVALHANDLE; }
UINT WINAPI midiInStart(PVOID hmi) { (void)hmi; return MMSYSERR_INVALHANDLE; }
UINT WINAPI midiInReset(PVOID hmi) { (void)hmi; return MMSYSERR_INVALHANDLE; }
UINT WINAPI midiInAddBuffer(PVOID hmi, PVOID pmh, UINT cbmh) { (void)hmi; (void)pmh; (void)cbmh; return MMSYSERR_INVALHANDLE; }
UINT WINAPI midiInPrepareHeader(PVOID hmi, PVOID pmh, UINT cbmh) { (void)hmi; (void)pmh; (void)cbmh; return MMSYSERR_INVALHANDLE; }
UINT WINAPI midiInUnprepareHeader(PVOID hmi, PVOID pmh, UINT cbmh) { (void)hmi; (void)pmh; (void)cbmh; return MMSYSERR_INVALHANDLE; }

UINT WINAPI midiOutGetDevCapsW(UINT_PTR uDeviceID, PVOID pmoc, UINT cbmoc) { (void)uDeviceID; (void)pmoc; (void)cbmoc; return MMSYSERR_BADDEVICEID; }
UINT WINAPI midiOutOpen(PVOID phmo, UINT uDeviceID, DWORD_PTR dwCallback, DWORD_PTR dwInstance, DWORD fdwOpen) {
    (void)uDeviceID; (void)dwCallback; (void)dwInstance; (void)fdwOpen;
    if (phmo) *(PVOID *)phmo = NULL;
    return MMSYSERR_NODRIVER;
}
UINT WINAPI midiOutClose(PVOID hmo) { (void)hmo; return MMSYSERR_INVALHANDLE; }
UINT WINAPI midiOutReset(PVOID hmo) { (void)hmo; return MMSYSERR_INVALHANDLE; }
UINT WINAPI midiOutShortMsg(PVOID hmo, DWORD dwMsg) { (void)hmo; (void)dwMsg; return MMSYSERR_INVALHANDLE; }
UINT WINAPI midiOutLongMsg(PVOID hmo, PVOID pmh, UINT cbmh) { (void)hmo; (void)pmh; (void)cbmh; return MMSYSERR_INVALHANDLE; }
UINT WINAPI midiOutPrepareHeader(PVOID hmo, PVOID pmh, UINT cbmh) { (void)hmo; (void)pmh; (void)cbmh; return MMSYSERR_INVALHANDLE; }
UINT WINAPI midiOutUnprepareHeader(PVOID hmo, PVOID pmh, UINT cbmh) { (void)hmo; (void)pmh; (void)cbmh; return MMSYSERR_INVALHANDLE; }
