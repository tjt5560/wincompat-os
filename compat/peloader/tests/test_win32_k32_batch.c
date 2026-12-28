/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room unit tests for the KERNEL32.dll M0+ shim API batch in win32.c. */
#define _GNU_SOURCE
#include "win32.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define WINAPI __attribute__((ms_abi))

typedef uint32_t DWORD;
typedef int32_t BOOL;
typedef void *HANDLE;

typedef struct {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
} WCOS_FILETIME;

typedef struct {
    void *DebugInfo;
    int32_t LockCount;
    int32_t RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    uintptr_t SpinCount;
} WCOS_CRITICAL_SECTION;

static int g_checks = 0;
static int g_fails = 0;

static void check(int cond, const char *name)
{
    g_checks++;
    if (!cond) {
        g_fails++;
        fprintf(stderr, "FAIL: %s\n", name);
    }
}

static void *resolve_k32(const char *name)
{
    void *fn = win32_resolve("KERNEL32.dll", name, 0, 0);
    check(fn != NULL, name);
    return fn;
}

int main(void)
{
    check(win32_export_count() == 371, "win32_export_count == 371");

    typedef DWORD (WINAPI *fn_GetLastError)(void);
    typedef void (WINAPI *fn_SetLastError)(DWORD);
    typedef HANDLE (WINAPI *fn_GetCurrentProcess)(void);
    typedef DWORD (WINAPI *fn_GetCurrentProcessId)(void);
    typedef DWORD (WINAPI *fn_GetCurrentThreadId)(void);
    typedef BOOL (WINAPI *fn_QPC)(int64_t *);
    typedef BOOL (WINAPI *fn_QPF)(int64_t *);
    typedef void (WINAPI *fn_GetSysTimeFT)(WCOS_FILETIME *);
    typedef BOOL (WINAPI *fn_CloseHandle)(HANDLE);
    typedef HANDLE (WINAPI *fn_GetStdHandle)(DWORD);
    typedef void (WINAPI *fn_InitCS)(WCOS_CRITICAL_SECTION *);
    typedef void (WINAPI *fn_EnterCS)(WCOS_CRITICAL_SECTION *);
    typedef void (WINAPI *fn_LeaveCS)(WCOS_CRITICAL_SECTION *);
    typedef void (WINAPI *fn_DeleteCS)(WCOS_CRITICAL_SECTION *);
    typedef BOOL (WINAPI *fn_IsDebuggerPresent)(void);
    typedef BOOL (WINAPI *fn_IsProcFeat)(DWORD);
    typedef BOOL (WINAPI *fn_TerminateProcess)(HANDLE, DWORD);
    typedef HANDLE (WINAPI *fn_LocalFree)(HANDLE);
    typedef void *(WINAPI *fn_SetUEF)(void *);
    typedef HANDLE (WINAPI *fn_GetModA)(const char *);
    typedef HANDLE (WINAPI *fn_GetModW)(const uint16_t *);
    typedef void *(WINAPI *fn_GetProcAddress)(HANDLE, const char *);
    typedef int (WINAPI *fn_MB2WC)(DWORD, DWORD, const char *, int, uint16_t *, int);
    typedef int (WINAPI *fn_WC2MB)(DWORD, DWORD, const uint16_t *, int, char *, int, const char *, BOOL *);

    fn_GetLastError pGetLastError = (fn_GetLastError)resolve_k32("GetLastError");
    fn_SetLastError pSetLastError = (fn_SetLastError)resolve_k32("SetLastError");
    fn_GetCurrentProcess pGetCurrentProcess = (fn_GetCurrentProcess)resolve_k32("GetCurrentProcess");
    fn_GetCurrentProcessId pGetCurrentProcessId = (fn_GetCurrentProcessId)resolve_k32("GetCurrentProcessId");
    fn_GetCurrentThreadId pGetCurrentThreadId = (fn_GetCurrentThreadId)resolve_k32("GetCurrentThreadId");
    fn_QPC pQPC = (fn_QPC)resolve_k32("QueryPerformanceCounter");
    fn_QPF pQPF = (fn_QPF)resolve_k32("QueryPerformanceFrequency");
    fn_GetSysTimeFT pGetSysTimeFT = (fn_GetSysTimeFT)resolve_k32("GetSystemTimeAsFileTime");
    fn_CloseHandle pCloseHandle = (fn_CloseHandle)resolve_k32("CloseHandle");
    fn_GetStdHandle pGetStdHandle = (fn_GetStdHandle)resolve_k32("GetStdHandle");
    fn_InitCS pInitCS = (fn_InitCS)resolve_k32("InitializeCriticalSection");
    fn_EnterCS pEnterCS = (fn_EnterCS)resolve_k32("EnterCriticalSection");
    fn_LeaveCS pLeaveCS = (fn_LeaveCS)resolve_k32("LeaveCriticalSection");
    fn_DeleteCS pDeleteCS = (fn_DeleteCS)resolve_k32("DeleteCriticalSection");
    fn_IsDebuggerPresent pIsDbg = (fn_IsDebuggerPresent)resolve_k32("IsDebuggerPresent");
    fn_IsProcFeat pIsFeat = (fn_IsProcFeat)resolve_k32("IsProcessorFeaturePresent");
    fn_TerminateProcess pTermProc = (fn_TerminateProcess)resolve_k32("TerminateProcess");
    fn_LocalFree pLocalFree = (fn_LocalFree)resolve_k32("LocalFree");
    fn_SetUEF pSetUEF = (fn_SetUEF)resolve_k32("SetUnhandledExceptionFilter");
    fn_GetModA pGetModA = (fn_GetModA)resolve_k32("GetModuleHandleA");
    fn_GetModW pGetModW = (fn_GetModW)resolve_k32("GetModuleHandleW");
    fn_GetProcAddress pGetProc = (fn_GetProcAddress)resolve_k32("GetProcAddress");
    fn_MB2WC pMB2WC = (fn_MB2WC)resolve_k32("MultiByteToWideChar");
    fn_WC2MB pWC2MB = (fn_WC2MB)resolve_k32("WideCharToMultiByte");

    /* Process & thread identity */
    check(pGetCurrentProcess() == (HANDLE)(intptr_t)-1, "GetCurrentProcess == -1");
    check(pGetCurrentProcessId() == (DWORD)getpid(), "GetCurrentProcessId == getpid");
    check(pGetCurrentThreadId() == (DWORD)gettid(), "GetCurrentThreadId == gettid");

    /* Performance counter & frequency */
    int64_t freq = 0, t1 = 0, t2 = 0;
    check(pQPF(&freq) == 1 && freq == 1000000000LL, "QueryPerformanceFrequency == 1e9");
    check(pQPF(NULL) == 0 && pGetLastError() == 87, "QueryPerformanceFrequency(NULL) -> ERROR_INVALID_PARAMETER");
    check(pQPC(&t1) == 1 && t1 > 0, "QueryPerformanceCounter t1 > 0");
    check(pQPC(&t2) == 1 && t2 >= t1, "QueryPerformanceCounter monotonic");
    check(pQPC(NULL) == 0 && pGetLastError() == 87, "QueryPerformanceCounter(NULL) -> ERROR_INVALID_PARAMETER");

    /* FILETIME epoch (> 2020-01-01 = 132223104000000000) */
    WCOS_FILETIME ft = {0, 0};
    pGetSysTimeFT(&ft);
    uint64_t ft64 = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    check(ft64 > 132223104000000000ULL, "GetSystemTimeAsFileTime > 2020 epoch");
    pGetSysTimeFT(NULL); /* NULL-safe */

    /* CloseHandle */
    HANDLE hOut = pGetStdHandle((DWORD)-11);
    check(pCloseHandle(hOut) == 1, "CloseHandle(stdout pseudo-handle) succeeds");
    check(pCloseHandle(NULL) == 0 && pGetLastError() == 6, "CloseHandle(NULL) -> ERROR_INVALID_HANDLE");
    check(pCloseHandle((HANDLE)(intptr_t)-1) == 0 && pGetLastError() == 6, "CloseHandle(INVALID_HANDLE_VALUE) -> ERROR_INVALID_HANDLE");

    /* CriticalSection lifecycle */
    WCOS_CRITICAL_SECTION cs;
    pInitCS(&cs);
    check(cs.LockCount == -1 && cs.RecursionCount == 0 && cs.OwningThread == NULL, "InitializeCriticalSection");
    pEnterCS(&cs);
    check(cs.LockCount == 0 && cs.RecursionCount == 1 && cs.OwningThread == (HANDLE)(uintptr_t)gettid(), "EnterCriticalSection 1");
    pEnterCS(&cs);
    check(cs.LockCount == 1 && cs.RecursionCount == 2, "EnterCriticalSection recursive");
    pLeaveCS(&cs);
    check(cs.LockCount == 0 && cs.RecursionCount == 1 && cs.OwningThread != NULL, "LeaveCriticalSection 1");
    pLeaveCS(&cs);
    check(cs.LockCount == -1 && cs.RecursionCount == 0 && cs.OwningThread == NULL, "LeaveCriticalSection 2");
    pDeleteCS(&cs);
    check(cs.LockCount == 0 && cs.RecursionCount == 0, "DeleteCriticalSection");

    /* Diagnostics, processor features, TerminateProcess error path, LocalFree, UEF */
    check(pIsDbg() == 0, "IsDebuggerPresent == 0");
    check(pIsFeat(6) == 1 && pIsFeat(10) == 1 && pIsFeat(12) == 1 && pIsFeat(999) == 0, "IsProcessorFeaturePresent");
    check(pTermProc((HANDLE)0x1234, 1) == 0 && pGetLastError() == 6, "TerminateProcess(bad handle) -> ERROR_INVALID_HANDLE");
    void *mem = malloc(64);
    check(pLocalFree(mem) == NULL, "LocalFree(malloc) == NULL");
    check(pLocalFree(NULL) == NULL, "LocalFree(NULL) == NULL");
    void *sentinel = (void *)(uintptr_t)0xDEADBEEF;
    check(pSetUEF(sentinel) == NULL, "SetUnhandledExceptionFilter first returns NULL");
    check(pSetUEF(NULL) == sentinel, "SetUnhandledExceptionFilter second returns previous");

    /* GetModuleHandleA/W + GetProcAddress */
    HANDLE hSelf = pGetModA(NULL);
    HANDLE hK32A = pGetModA("KERNEL32.dll");
    HANDLE hK32Short = pGetModA("kernel32");
    uint16_t wK32[] = {'k','e','r','n','e','l','3','2','.','d','l','l',0};
    uint16_t wBad[] = {'n','o','p','e','.','d','l','l',0};
    check(hSelf != NULL && hK32A != NULL && hK32A == hK32Short, "GetModuleHandleA kernel32");
    check(pGetModW(NULL) == hSelf && pGetModW(wK32) == hK32A, "GetModuleHandleW kernel32");
    check(pGetModW(wBad) == NULL && pGetLastError() == 126, "GetModuleHandleW unknown -> ERROR_MOD_NOT_FOUND");
    check(pGetProc(hK32A, "GetCurrentThreadId") == (void *)pGetCurrentThreadId, "GetProcAddress resolves GetCurrentThreadId");
    check(pGetProc(hK32A, "NoSuchApi") == NULL && pGetLastError() == 127, "GetProcAddress unknown -> ERROR_PROC_NOT_FOUND");
    check(pGetProc(hK32A, (const char *)(uintptr_t)42) == NULL && pGetLastError() == 127, "GetProcAddress ordinal rejected");

    /* MultiByteToWideChar + WideCharToMultiByte (ASCII, BMP, supplementary surrogate pair, errors) */
    const char utf8_src[] = "Hi \xC3\xA9 \xF0\x9F\x9A\x80"; /* "Hi é 🚀" */
    int req_w = pMB2WC(65001, 0, utf8_src, -1, NULL, 0);
    check(req_w == 8, "MB2WC length query (Hi + space + e-acute + space + surrogate pair + NUL == 8)");
    uint16_t wbuf[16];
    pSetLastError(0);
    check(pMB2WC(65001, 0, utf8_src, -1, wbuf, 4) == 0 && pGetLastError() == 122, "MB2WC insufficient buffer -> 122");
    int got_w = pMB2WC(65001, 0, utf8_src, -1, wbuf, 16);
    check(got_w == 8 && wbuf[0] == 'H' && wbuf[3] == 0x00E9 && wbuf[5] == 0xD83D && wbuf[6] == 0xDE80 && wbuf[7] == 0, "MB2WC UTF-8 -> UTF-16LE with surrogate pair");

    /* Invalid UTF-8 handling with MB_ERR_INVALID_CHARS (0x08) vs replacement */
    const char bad_utf8[] = "\xFF";
    check(pMB2WC(65001, 0x08, bad_utf8, 1, wbuf, 16) == 0 && pGetLastError() == 1113, "MB2WC invalid UTF-8 + MB_ERR_INVALID_CHARS -> 1113");
    check(pMB2WC(65001, 0, bad_utf8, 1, wbuf, 16) == 1 && wbuf[0] == 0xFFFD, "MB2WC invalid UTF-8 replacement -> U+FFFD");

    /* Round-trip WideCharToMultiByte */
    int req_m = pWC2MB(65001, 0, wbuf, 0, NULL, 0, NULL, NULL);
    check(req_m == 0 && pGetLastError() == 87, "WC2MB zero length -> ERROR_INVALID_PARAMETER");
    pMB2WC(65001, 0, utf8_src, -1, wbuf, 16);
    req_m = pWC2MB(65001, 0, wbuf, -1, NULL, 0, NULL, NULL);
    check(req_m == (int)sizeof(utf8_src), "WC2MB length query matches UTF-8 NUL-terminated size");
    char mbuf[32];
    BOOL used_def = 1;
    check(pWC2MB(65001, 0, wbuf, -1, mbuf, 3, NULL, &used_def) == 0 && pGetLastError() == 122, "WC2MB insufficient buffer -> 122");
    int got_m = pWC2MB(65001, 0, wbuf, -1, mbuf, (int)sizeof(mbuf), NULL, &used_def);
    check(got_m == (int)sizeof(utf8_src) && strcmp(mbuf, utf8_src) == 0 && used_def == 0, "WC2MB UTF-16LE -> UTF-8 exact round-trip");

    printf("test_win32_k32_batch: %d checks, %d failures\n", g_checks, g_fails);
    return g_fails ? 1 : 0;
}
