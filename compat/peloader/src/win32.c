/* SPDX-License-Identifier: MPL-2.0 */
/* WCOS M0 Win32 shim: a handful of kernel32/user32 functions implemented on
 * POSIX, using the Microsoft x64 calling convention (ms_abi) so PE code can
 * call them directly. Behaviour is written from the public Win32 API docs. */
#define _GNU_SOURCE
#include "win32.h"

#include <dirent.h>
#include <errno.h>
#include <stddef.h>
#include <fcntl.h>
#include <glob.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <termios.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <limits.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <sched.h>
#include <pthread.h>
#include <sys/statvfs.h>
#include <sys/resource.h>
#if defined(__x86_64__)
#include <cpuid.h>
#endif

#define WINAPI __attribute__((ms_abi))
typedef uint32_t DWORD;
typedef int BOOL;
typedef void *HANDLE;

static jmp_buf g_exit_jmp;
static volatile sig_atomic_t g_in_run;
static int g_exit_code;
static _Thread_local DWORD g_last_error;
static const char *g_cmdline = "";

/* Guest threads share one recursive lock around the compatibility APIs. */
static pthread_mutex_t th_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t th_cond;
static pthread_once_t th_once = PTHREAD_ONCE_INIT;
static _Thread_local unsigned th_depth;
static _Thread_local void *th_self;

/* Minimal per-thread TEB reachable through the GS segment base.
 * Windows x64 code reads a few publicly documented NT_TIB fields via GS,
 * most commonly the stack-probe helper comparing the target stack pointer
 * with StackLimit (gs:0x10). Linux leaves the GS base at 0, so such reads
 * fault. Only the documented NT_TIB/TEB header fields below are filled in;
 * everything else stays zero. Written from public documentation only. */
#ifndef ARCH_SET_GS
#define ARCH_SET_GS 0x1001
#endif
#define TEB_BYTES 0x2000u
#define TEB_EXCEPTION_LIST 0x00u
#define TEB_STACK_BASE 0x08u
#define TEB_STACK_LIMIT 0x10u
#define TEB_SELF 0x30u
#define TEB_CLIENT_PROCESS 0x40u
#define TEB_CLIENT_THREAD 0x48u
#define TEB_PEB 0x60u
static uint8_t g_teb_peb[0x1000] __attribute__((aligned(64)));
static _Thread_local uint8_t *th_teb;

static void teb_put(uint8_t *t, unsigned off, uintptr_t v) { memcpy(t + off, &v, sizeof v); }

/* Install a TEB for the calling thread. Returns 1 on success (or if one is
 * already installed), 0 if the GS base could not be set. */
static int teb_install(void)
{
    if (th_teb) return 1;
    void *mem = mmap(NULL, TEB_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return 0;
    uint8_t *t = mem;
    const uintptr_t page = 0x1000u;
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
    uintptr_t lo = 0, hi = 0;
    pthread_attr_t attr;
    if (pthread_getattr_np(pthread_self(), &attr) == 0) {
        void *addr = NULL;
        size_t size = 0;
        if (pthread_attr_getstack(&attr, &addr, &size) == 0 && size) {
            lo = (uintptr_t)addr;
            hi = lo + size;
        }
        pthread_attr_destroy(&attr);
    }
    if (!hi || sp < lo || sp >= hi) {
        lo = 0;
        hi = (sp + page) & ~(page - 1);
    }
    /* StackLimit must be the lowest usable stack address, never the page
     * of the current sp. The guest stack-probe helper stores a zero byte at
     * every page from StackLimit down to the new stack pointer; Windows
     * moves StackLimit down as its guard page is touched, but nothing does
     * that here. A StackLimit above live frames therefore had those probes
     * zero bytes inside active callers' frames once the stack grew past
     * it, which corrupted multi-threaded decoding at random. Linux stacks
     * are mapped (or grow on demand) down to lo, so with StackLimit at lo
     * probes only run on a real overflow. With no known floor, 0 makes
     * every probe a no-op. */
    uintptr_t limit = (lo + page - 1) & ~(page - 1);
    teb_put(t, TEB_EXCEPTION_LIST, UINTPTR_MAX);
    teb_put(t, TEB_STACK_BASE, hi);
    teb_put(t, TEB_STACK_LIMIT, limit);
    teb_put(t, TEB_SELF, (uintptr_t)t);
    teb_put(t, TEB_CLIENT_PROCESS, (uintptr_t)getpid());
    teb_put(t, TEB_CLIENT_THREAD, (uintptr_t)gettid());
    teb_put(t, TEB_PEB, (uintptr_t)g_teb_peb);
    if (syscall(SYS_arch_prctl, ARCH_SET_GS, (unsigned long)(uintptr_t)t) != 0) {
        munmap(mem, TEB_BYTES);
        return 0;
    }
    th_teb = t;
    return 1;
}

static void teb_remove(void)
{
    if (!th_teb) return;
    (void)syscall(SYS_arch_prctl, ARCH_SET_GS, 0UL);
    munmap(th_teb, TEB_BYTES);
    th_teb = NULL;
}
static int th_used, th_stopping, th_exit_pending;

static void th_init_cond(void)
{
    pthread_condattr_t a;
    pthread_condattr_init(&a);
    pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    pthread_cond_init(&th_cond, &a);
    pthread_condattr_destroy(&a);
}

static void th_lock(void)
{
    if (!th_depth) pthread_mutex_lock(&th_mutex);
    th_depth++;
}

static void th_unlock(void)
{
    if (th_depth && --th_depth == 0) pthread_mutex_unlock(&th_mutex);
}

static unsigned th_unlock_all(void)
{
    unsigned saved = th_depth;
    if (saved) {
        th_depth = 0;
        pthread_mutex_unlock(&th_mutex);
    }
    return saved;
}

static void th_relock(unsigned saved)
{
    if (saved) {
        pthread_mutex_lock(&th_mutex);
        th_depth = saved;
    }
}

static uint64_t th_now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

/* Wait while holding the lock; the caller must hold it. */
static void th_wait_ns(uint64_t ns)
{
    pthread_once(&th_once, th_init_cond);
    if (ns > UINT64_C(50000000)) ns = UINT64_C(50000000);
    uint64_t end = th_now() + ns;
    struct timespec t = {(time_t)(end / UINT64_C(1000000000)), (long)(end % UINT64_C(1000000000))};
    unsigned saved = th_depth;
    th_depth = 0;
    pthread_cond_timedwait(&th_cond, &th_mutex, &t);
    th_depth = saved;
}

static void th_notify(void) { pthread_cond_broadcast(&th_cond); }

static __attribute__((noreturn)) void th_finish(unsigned code);
static void th_shutdown(void);

static void th_checkpoint(void)
{
    if (th_self) {
        if (th_stopping || th_exit_pending) th_finish(0);
    } else if (th_exit_pending && g_in_run) {
        longjmp(g_exit_jmp, 1);
    }
}

static int th_guard_enter(void)
{
    th_lock();
    th_checkpoint();
    return 0;
}

static void th_guard_exit(int *unused)
{
    (void)unused;
    th_unlock();
}

#define TH_GUARD int th_guard __attribute__((cleanup(th_guard_exit), unused)) = th_guard_enter()

static __attribute__((noreturn)) void th_exit_run(void)
{
    if (th_self) {
        if (!g_in_run) _exit(g_exit_code);
        th_exit_pending = 1;
        th_notify();
        th_finish((unsigned)g_exit_code);
    }
    longjmp(g_exit_jmp, 1);
}

#define STD_INPUT_HANDLE ((DWORD)-10)
#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define STD_ERROR_HANDLE ((DWORD)-12)
#define ERROR_INVALID_HANDLE 6
#define ERROR_INVALID_PARAMETER 87
#define ERROR_NOT_ENOUGH_MEMORY 8
#define WIN32_MAX_HEAP_ALLOC (64U * 1024U * 1024U)
#define WIN32_MAX_WRITE_BYTES (64U * 1024U * 1024U)
#define WIN32_MAX_SLEEP_MS 60000U
#define ERROR_WRITE_FAULT 29
#define ERROR_INSUFFICIENT_BUFFER 122
#define ERROR_MOD_NOT_FOUND 126
#define ERROR_PROC_NOT_FOUND 127
#define ERROR_NO_UNICODE_TRANSLATION 1113
#define WIN32_INVALID_HANDLE ((HANDLE)(intptr_t)-1)
#define WIN32_CURRENT_PROCESS ((HANDLE)(intptr_t)-1)
#define WIN32_HMOD_KERNEL32 ((HANDLE)0x30)
#define WIN32_HMOD_USER32 ((HANDLE)0x31)
#define WIN32_HMOD_SHLWAPI ((HANDLE)0x32)
#define WIN32_HMOD_BCRYPT ((HANDLE)0x33)
#define WIN32_HMOD_MSIMG32 ((HANDLE)0x34)
#define WIN32_HMOD_GDI32 ((HANDLE)0x35)
#define WIN32_HMOD_WININET ((HANDLE)0x36)
#define WIN32_HMOD_OLEAUT32 ((HANDLE)0x37)
#define WIN32_HMOD_COMDLG32 ((HANDLE)0x38)
#define WIN32_HMOD_USERENV ((HANDLE)0x39)
#define WIN32_HMOD_POWRPROF ((HANDLE)0x3a)
#define WIN32_HMOD_VIRTDISK ((HANDLE)0x3b)
#define WIN32_HMOD_MPR ((HANDLE)0x3c)
#define WIN32_HMOD_URLMON ((HANDLE)0x3d)
#define WIN32_HMOD_UIAUTOMATIONCORE ((HANDLE)0x3e)
#define WIN32_HMOD_GDIPLUS ((HANDLE)0x3f)
#define WIN32_HMOD_SELF ((HANDLE)0x40)
#define WIN32_HMOD_ADVAPI32 ((HANDLE)0x41)
#define WIN32_HMOD_RPCRT4 ((HANDLE)0x42)
#define WIN32_HMOD_CRYPT32 ((HANDLE)0x43)
#define WIN32_HMOD_UXTHEME ((HANDLE)0x44)
#define WIN32_HMOD_DWMAPI ((HANDLE)0x45)
#define WIN32_HMOD_IMM32 ((HANDLE)0x46)
#define WIN32_HMOD_SHCORE ((HANDLE)0x47)
#define WIN32_HMOD_SHELL32 ((HANDLE)0x48)
#define WIN32_HMOD_WTSAPI32 ((HANDLE)0x49)
#define WIN32_HMOD_WINDOWSCODECS ((HANDLE)0x4a)
#define WIN32_HMOD_MSVCRT ((HANDLE)0x4b)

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

static void *g_unhandled_exc_filter;
/* Pseudo handles for the standard streams: fd + 0x10 (never NULL / INVALID_HANDLE_VALUE). */
static int handle_to_fd(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    return (v >= 0x10 && v <= 0x12) ? (int)(v - 0x10) : -1;
}

static WINAPI HANDLE k32_GetStdHandle(DWORD which)
{
    TH_GUARD;
    switch (which) {
    case STD_INPUT_HANDLE: return (HANDLE)0x10;
    case STD_OUTPUT_HANDLE: return (HANDLE)0x11;
    case STD_ERROR_HANDLE: return (HANDLE)0x12;
    default: g_last_error = ERROR_INVALID_HANDLE; return (HANDLE)(intptr_t)-1;
    }
}

static int wcos_file_write_fd(HANDLE h);

static WINAPI BOOL k32_WriteFile(HANDLE h, const void *buf, DWORD n, DWORD *written, void *overlapped)
{
    TH_GUARD;
    int fd = handle_to_fd(h);
    int is_file = 0;
    if (fd < 0) {
        fd = wcos_file_write_fd(h);
        if (fd == -2) {
            if (written) *written = 0;
            g_last_error = 5;
            return 0;
        }
        is_file = fd >= 0;
    }
    if (fd < 0) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    if (is_file && overlapped) {
        if (written) *written = 0;
        g_last_error = 50;
        return 0;
    }
    if (n == 0) { if (written) *written = 0; return 1; }
    if (!buf || n > WIN32_MAX_WRITE_BYTES) { g_last_error = ERROR_INVALID_PARAMETER; if (written) *written = 0; return 0; }
    ssize_t r;
    do { r = write(fd, buf, n); } while (r < 0 && errno == EINTR);
    if (r < 0) g_last_error = is_file && errno == ENOSPC ? 112 : ERROR_WRITE_FAULT;
    if (written) *written = r > 0 ? (DWORD)r : 0;
    return r >= 0;
}

static WINAPI BOOL k32_WriteConsoleA(HANDLE h, const void *buf, DWORD n, DWORD *written, void *reserved)
{
    TH_GUARD;
    return k32_WriteFile(h, buf, n, written, reserved);
}

static void wcos_release_objects(void);
static WINAPI __attribute__((noreturn)) void k32_ExitProcess(DWORD code)
{
    TH_GUARD;
    g_exit_code = (int)code;
    if (g_in_run) th_exit_run();
    wcos_release_objects();
    _exit(g_exit_code);
}

static WINAPI DWORD k32_GetLastError(void) {
    TH_GUARD; return g_last_error; }
static WINAPI void k32_SetLastError(DWORD e) {
    TH_GUARD; g_last_error = e; }
static WINAPI int k32_lstrlenA(const char *s) {
    TH_GUARD; return s ? (int)strnlen(s, (size_t)INT_MAX) : 0; }
static WINAPI const char *k32_GetCommandLineA(void) {
    TH_GUARD; return g_cmdline; }
static WINAPI HANDLE k32_GetProcessHeap(void) {
    TH_GUARD; return (HANDLE)0x20; }
static WINAPI void *k32_HeapAlloc(HANDLE heap, DWORD flags, size_t n)
{
    TH_GUARD;
    (void)heap;
    if (n > WIN32_MAX_HEAP_ALLOC) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    void *p = (flags & 0x8) ? calloc(1, n ? n : 1) : malloc(n ? n : 1); /* 0x8 = HEAP_ZERO_MEMORY */
    if (!p) g_last_error = ERROR_NOT_ENOUGH_MEMORY;
    return p;
}
static WINAPI BOOL k32_HeapFree(HANDLE heap, DWORD flags, void *p) {
    TH_GUARD; (void)heap; (void)flags; free(p); return 1; }
static WINAPI DWORD k32_GetTickCount(void)
{
    TH_GUARD;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (DWORD)(((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL));
}
static WINAPI void k32_Sleep(DWORD ms)
{
    TH_GUARD;
    if (th_used) {
        if (ms > WIN32_MAX_SLEEP_MS && ms != 0xFFFFFFFFu) ms = WIN32_MAX_SLEEP_MS;
        uint64_t end = th_now() + (uint64_t)ms * UINT64_C(1000000);
        if (!ms) {
            unsigned saved = th_unlock_all();
            sched_yield();
            th_relock(saved);
            th_checkpoint();
            return;
        }
        for (;;) {
            th_checkpoint();
            uint64_t now = th_now();
            if (ms != 0xFFFFFFFFu && now >= end) return;
            th_wait_ns(ms == 0xFFFFFFFFu ? UINT64_C(50000000) : end - now);
        }
    }
    if (ms > WIN32_MAX_SLEEP_MS) ms = WIN32_MAX_SLEEP_MS;
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)((ms % 1000u) * 1000000u);
    nanosleep(&req, NULL);
}

static WINAPI HANDLE k32_GetCurrentProcess(void) {
    TH_GUARD; return WIN32_CURRENT_PROCESS; }
static WINAPI DWORD k32_GetCurrentProcessId(void) {
    TH_GUARD; return (DWORD)getpid(); }
static WINAPI DWORD k32_GetCurrentThreadId(void) {
    TH_GUARD; return (DWORD)gettid(); }

static WINAPI BOOL k32_QueryPerformanceCounter(int64_t *out)
{
    TH_GUARD;
    if (!out) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    *out = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    return 1;
}

static WINAPI BOOL k32_QueryPerformanceFrequency(int64_t *out)
{
    TH_GUARD;
    if (!out) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    *out = 1000000000LL;
    return 1;
}

static WINAPI void k32_GetSystemTimeAsFileTime(WCOS_FILETIME *ft)
{
    TH_GUARD;
    if (!ft) return;
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        ft->dwLowDateTime = 0;
        ft->dwHighDateTime = 0;
        return;
    }
    /* Windows FILETIME epoch: 100-ns intervals since 1601-01-01 (11644473600 s before 1970-01-01). */
    uint64_t ticks = ((uint64_t)ts.tv_sec + 11644473600ULL) * 10000000ULL + (uint64_t)(ts.tv_nsec / 100);
    ft->dwLowDateTime = (DWORD)(ticks & 0xFFFFFFFFULL);
    ft->dwHighDateTime = (DWORD)(ticks >> 32);
}

static BOOL wcos_close_object(HANDLE h);

static WINAPI BOOL k32_CloseHandle(HANDLE h)
{
    TH_GUARD;
    if (!h || h == WIN32_INVALID_HANDLE) {
        g_last_error = ERROR_INVALID_HANDLE;
        return 0;
    }
    if (handle_to_fd(h) >= 0) return 1;
    return wcos_close_object(h);
}

static WINAPI void k32_InitializeCriticalSection(WCOS_CRITICAL_SECTION *cs)
{
    TH_GUARD;
    if (!cs) return;
    memset(cs, 0, sizeof(*cs));
    cs->LockCount = -1;
}

static WINAPI void k32_EnterCriticalSection(WCOS_CRITICAL_SECTION *cs)
{
    TH_GUARD;
    if (!cs) return;
    HANDLE self = (HANDLE)(uintptr_t)k32_GetCurrentThreadId();
    while (th_used && cs->RecursionCount > 0 && cs->OwningThread && cs->OwningThread != self) {
        th_wait_ns(UINT64_C(50000000));
        th_checkpoint();
    }
    cs->LockCount++;
    cs->RecursionCount++;
    cs->OwningThread = (HANDLE)(uintptr_t)k32_GetCurrentThreadId();
}

static WINAPI void k32_LeaveCriticalSection(WCOS_CRITICAL_SECTION *cs)
{
    TH_GUARD;
    if (!cs) return;
    if (cs->RecursionCount > 0) cs->RecursionCount--;
    if (cs->LockCount > -1) cs->LockCount--;
    if (cs->RecursionCount == 0) cs->OwningThread = NULL;
    if (th_used) th_notify();
}

static WINAPI void k32_DeleteCriticalSection(WCOS_CRITICAL_SECTION *cs)
{
    TH_GUARD;
    if (!cs) return;
    memset(cs, 0, sizeof(*cs));
}

static WINAPI BOOL k32_IsDebuggerPresent(void) {
    TH_GUARD; return 0; }

static WINAPI BOOL k32_IsProcessorFeaturePresent(DWORD feature)
{
    TH_GUARD;
    switch (feature) {
    case 2:  /* PF_COMPARE_EXCHANGE_DOUBLE */
    case 3:  /* PF_MMX_INSTRUCTIONS_AVAILABLE */
    case 6:  /* PF_XMMI_INSTRUCTIONS_AVAILABLE (SSE) */
    case 8:  /* PF_RDTSC_INSTRUCTION_AVAILABLE */
    case 10: /* PF_XMMI64_INSTRUCTIONS_AVAILABLE (SSE2) */
    case 12: /* PF_NX_ENABLED */
    case 13: /* PF_SSE3_INSTRUCTIONS_AVAILABLE */
    case 23: /* PF_FASTFAIL_AVAILABLE */
        return 1;
    default:
        return 0;
    }
}

static WINAPI BOOL k32_TerminateProcess(HANDLE hProcess, DWORD uExitCode)
{
    TH_GUARD;
    if (hProcess == WIN32_CURRENT_PROCESS) {
        k32_ExitProcess(uExitCode);
    }
    g_last_error = ERROR_INVALID_HANDLE;
    return 0;
}

static WINAPI HANDLE k32_LocalFree(HANDLE hMem)
{
    TH_GUARD;
    free(hMem);
    return NULL;
}

static WINAPI void *k32_SetUnhandledExceptionFilter(void *filter)
{
    TH_GUARD;
    void *prev = g_unhandled_exc_filter;
    g_unhandled_exc_filter = filter;
    return prev;
}

static WINAPI HANDLE k32_GetModuleHandleA(const char *name)
{
    TH_GUARD;
    if (!name) return WIN32_HMOD_SELF;
    if (strcasecmp(name, "kernel32.dll") == 0 || strcasecmp(name, "kernel32") == 0) return WIN32_HMOD_KERNEL32;
    if (strcasecmp(name, "user32.dll") == 0 || strcasecmp(name, "user32") == 0) return WIN32_HMOD_USER32;
    if (strcasecmp(name, "shlwapi.dll") == 0 || strcasecmp(name, "shlwapi") == 0) return WIN32_HMOD_SHLWAPI;
    if (strcasecmp(name, "bcrypt.dll") == 0 || strcasecmp(name, "bcrypt") == 0) return WIN32_HMOD_BCRYPT;
    if (strcasecmp(name, "msimg32.dll") == 0 || strcasecmp(name, "msimg32") == 0) return WIN32_HMOD_MSIMG32;
    if (strcasecmp(name, "gdi32.dll") == 0 || strcasecmp(name, "gdi32") == 0) return WIN32_HMOD_GDI32;
    if (strcasecmp(name, "wininet.dll") == 0 || strcasecmp(name, "wininet") == 0) return WIN32_HMOD_WININET;
    if (strcasecmp(name, "oleaut32.dll") == 0 || strcasecmp(name, "oleaut32") == 0) return WIN32_HMOD_OLEAUT32;
    if (strcasecmp(name, "comdlg32.dll") == 0 || strcasecmp(name, "comdlg32") == 0) return WIN32_HMOD_COMDLG32;
    if (strcasecmp(name, "userenv.dll") == 0 || strcasecmp(name, "userenv") == 0) return WIN32_HMOD_USERENV;
    if (strcasecmp(name, "powrprof.dll") == 0 || strcasecmp(name, "powrprof") == 0) return WIN32_HMOD_POWRPROF;
    if (strcasecmp(name, "virtdisk.dll") == 0 || strcasecmp(name, "virtdisk") == 0) return WIN32_HMOD_VIRTDISK;
    if (strcasecmp(name, "mpr.dll") == 0 || strcasecmp(name, "mpr") == 0) return WIN32_HMOD_MPR;
    if (strcasecmp(name, "urlmon.dll") == 0 || strcasecmp(name, "urlmon") == 0) return WIN32_HMOD_URLMON;
    if (strcasecmp(name, "uiautomationcore.dll") == 0 || strcasecmp(name, "uiautomationcore") == 0) return WIN32_HMOD_UIAUTOMATIONCORE;
    if (strcasecmp(name, "gdiplus.dll") == 0 || strcasecmp(name, "gdiplus") == 0) return WIN32_HMOD_GDIPLUS;
    if (strcasecmp(name, "advapi32.dll") == 0 || strcasecmp(name, "advapi32") == 0) return WIN32_HMOD_ADVAPI32;
    if (strcasecmp(name, "rpcrt4.dll") == 0 || strcasecmp(name, "rpcrt4") == 0) return WIN32_HMOD_RPCRT4;
    if (strcasecmp(name, "crypt32.dll") == 0 || strcasecmp(name, "crypt32") == 0) return WIN32_HMOD_CRYPT32;
    if (strcasecmp(name, "uxtheme.dll") == 0 || strcasecmp(name, "uxtheme") == 0) return WIN32_HMOD_UXTHEME;
    if (strcasecmp(name, "dwmapi.dll") == 0 || strcasecmp(name, "dwmapi") == 0) return WIN32_HMOD_DWMAPI;
    if (strcasecmp(name, "imm32.dll") == 0 || strcasecmp(name, "imm32") == 0) return WIN32_HMOD_IMM32;
    if (strcasecmp(name, "shcore.dll") == 0 || strcasecmp(name, "shcore") == 0) return WIN32_HMOD_SHCORE;
    if (strcasecmp(name, "shell32.dll") == 0 || strcasecmp(name, "shell32") == 0) return WIN32_HMOD_SHELL32;
    if (strcasecmp(name, "wtsapi32.dll") == 0 || strcasecmp(name, "wtsapi32") == 0) return WIN32_HMOD_WTSAPI32;
    if (strcasecmp(name, "windowscodecs.dll") == 0 || strcasecmp(name, "windowscodecs") == 0) return WIN32_HMOD_WINDOWSCODECS;
    if (strcasecmp(name, "msvcrt.dll") == 0 || strcasecmp(name, "msvcrt") == 0) return WIN32_HMOD_MSVCRT;
    g_last_error = ERROR_MOD_NOT_FOUND;
    return NULL;
}

static WINAPI HANDLE k32_GetModuleHandleW(const uint16_t *wname)
{
    TH_GUARD;
    if (!wname) return WIN32_HMOD_SELF;
    char buf[64];
    size_t i = 0;
    while (wname[i] != 0) {
        if (i + 1 >= sizeof(buf) || wname[i] > 0x7Fu) {
            g_last_error = ERROR_MOD_NOT_FOUND;
            return NULL;
        }
        buf[i] = (char)wname[i];
        i++;
    }
    buf[i] = '\0';
    return k32_GetModuleHandleA(buf);
}

static WINAPI void *k32_GetProcAddress(HANDLE hModule, const char *procName)
{
    TH_GUARD;
    if (!procName || ((uintptr_t)procName >> 16) == 0) {
        g_last_error = ERROR_PROC_NOT_FOUND;
        return NULL;
    }
    const char *dll = NULL;
    if (hModule == WIN32_HMOD_KERNEL32) dll = "kernel32.dll";
    else if (hModule == WIN32_HMOD_USER32) dll = "user32.dll";
    else if (hModule == WIN32_HMOD_SHLWAPI) dll = "shlwapi.dll";
    else if (hModule == WIN32_HMOD_BCRYPT) dll = "bcrypt.dll";
    else if (hModule == WIN32_HMOD_MSIMG32) dll = "msimg32.dll";
    else if (hModule == WIN32_HMOD_GDI32) dll = "gdi32.dll";
    else if (hModule == WIN32_HMOD_WININET) dll = "wininet.dll";
    else if (hModule == WIN32_HMOD_OLEAUT32) dll = "oleaut32.dll";
    else if (hModule == WIN32_HMOD_COMDLG32) dll = "comdlg32.dll";
    else if (hModule == WIN32_HMOD_USERENV) dll = "userenv.dll";
    else if (hModule == WIN32_HMOD_POWRPROF) dll = "powrprof.dll";
    else if (hModule == WIN32_HMOD_VIRTDISK) dll = "virtdisk.dll";
    else if (hModule == WIN32_HMOD_MPR) dll = "mpr.dll";
    else if (hModule == WIN32_HMOD_URLMON) dll = "urlmon.dll";
    else if (hModule == WIN32_HMOD_UIAUTOMATIONCORE) dll = "uiautomationcore.dll";
    else if (hModule == WIN32_HMOD_GDIPLUS) dll = "gdiplus.dll";
    else if (hModule == WIN32_HMOD_ADVAPI32) dll = "advapi32.dll";
    else if (hModule == WIN32_HMOD_RPCRT4) dll = "rpcrt4.dll";
    else if (hModule == WIN32_HMOD_CRYPT32) dll = "crypt32.dll";
    else if (hModule == WIN32_HMOD_UXTHEME) dll = "uxtheme.dll";
    else if (hModule == WIN32_HMOD_DWMAPI) dll = "dwmapi.dll";
    else if (hModule == WIN32_HMOD_IMM32) dll = "imm32.dll";
    else if (hModule == WIN32_HMOD_SHCORE) dll = "shcore.dll";
    else if (hModule == WIN32_HMOD_SHELL32) dll = "shell32.dll";
    else if (hModule == WIN32_HMOD_WTSAPI32) dll = "wtsapi32.dll";
    else if (hModule == WIN32_HMOD_WINDOWSCODECS) dll = "windowscodecs.dll";
    else if (hModule == WIN32_HMOD_MSVCRT) dll = "msvcrt.dll";
    else {
        g_last_error = ERROR_PROC_NOT_FOUND;
        return NULL;
    }
    void *fn = win32_resolve(dll, procName, 0, 0);
    if (!fn) g_last_error = ERROR_PROC_NOT_FOUND;
    return fn;
}

static WINAPI int k32_MultiByteToWideChar(
    DWORD codePage, DWORD flags, const char *src, int cbMultiByte, uint16_t *dst, int cchWideChar)
{
    TH_GUARD;
    (void)codePage;
    if (!src || cbMultiByte == 0 || cchWideChar < 0 || (cchWideChar > 0 && !dst)) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    size_t slen = 0;
    if (cbMultiByte < 0) {
        size_t n = strnlen(src, WIN32_MAX_WRITE_BYTES);
        if (n >= WIN32_MAX_WRITE_BYTES) {
            g_last_error = ERROR_INVALID_PARAMETER;
            return 0;
        }
        slen = n + 1;
    } else {
        if ((size_t)cbMultiByte > WIN32_MAX_WRITE_BYTES) {
            g_last_error = ERROR_INVALID_PARAMETER;
            return 0;
        }
        slen = (size_t)cbMultiByte;
    }

    int err_invalid = (flags & 0x08u) != 0; /* MB_ERR_INVALID_CHARS */
    size_t out_n = 0;
    size_t i = 0;
    while (i < slen) {
        unsigned char b0 = (unsigned char)src[i];
        uint32_t cp = 0xFFFDu;
        size_t adv = 1;
        int valid = 1;
        if (b0 < 0x80u) {
            cp = b0;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < slen &&
                   ((unsigned char)src[i + 1] & 0xC0u) == 0x80u) {
            cp = ((uint32_t)(b0 & 0x1Fu) << 6) | ((uint32_t)((unsigned char)src[i + 1] & 0x3Fu));
            if (cp < 0x80u) valid = 0;
            else adv = 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < slen &&
                   ((unsigned char)src[i + 1] & 0xC0u) == 0x80u &&
                   ((unsigned char)src[i + 2] & 0xC0u) == 0x80u) {
            cp = ((uint32_t)(b0 & 0x0Fu) << 12) |
                 ((uint32_t)((unsigned char)src[i + 1] & 0x3Fu) << 6) |
                 ((uint32_t)((unsigned char)src[i + 2] & 0x3Fu));
            if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) valid = 0;
            else adv = 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < slen &&
                   ((unsigned char)src[i + 1] & 0xC0u) == 0x80u &&
                   ((unsigned char)src[i + 2] & 0xC0u) == 0x80u &&
                   ((unsigned char)src[i + 3] & 0xC0u) == 0x80u) {
            cp = ((uint32_t)(b0 & 0x07u) << 18) |
                 ((uint32_t)((unsigned char)src[i + 1] & 0x3Fu) << 12) |
                 ((uint32_t)((unsigned char)src[i + 2] & 0x3Fu) << 6) |
                 ((uint32_t)((unsigned char)src[i + 3] & 0x3Fu));
            if (cp < 0x10000u || cp > 0x10FFFFu) valid = 0;
            else adv = 4;
        } else {
            valid = 0;
        }
        if (!valid) {
            if (err_invalid) {
                g_last_error = ERROR_NO_UNICODE_TRANSLATION;
                return 0;
            }
            cp = 0xFFFDu;
            adv = 1;
        }
        i += adv;
        if (cp <= 0xFFFFu) {
            if (cchWideChar > 0) {
                if (out_n >= (size_t)cchWideChar) {
                    g_last_error = ERROR_INSUFFICIENT_BUFFER;
                    return 0;
                }
                dst[out_n] = (uint16_t)cp;
            }
            out_n++;
        } else {
            uint32_t v = cp - 0x10000u;
            if (cchWideChar > 0) {
                if (out_n + 2 > (size_t)cchWideChar) {
                    g_last_error = ERROR_INSUFFICIENT_BUFFER;
                    return 0;
                }
                dst[out_n] = (uint16_t)(0xD800u + (v >> 10));
                dst[out_n + 1] = (uint16_t)(0xDC00u + (v & 0x3FFu));
            }
            out_n += 2;
        }
    }
    return (int)out_n;
}

static WINAPI int k32_WideCharToMultiByte(
    DWORD codePage, DWORD flags, const uint16_t *src, int cchWideChar,
    char *dst, int cbMultiByte, const char *defaultChar, BOOL *usedDefaultChar)
{
    TH_GUARD;
    (void)codePage;
    (void)flags;
    (void)defaultChar;
    if (usedDefaultChar) *usedDefaultChar = 0;
    if (!src || cchWideChar == 0 || cbMultiByte < 0 || (cbMultiByte > 0 && !dst)) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    size_t slen = 0;
    if (cchWideChar < 0) {
        size_t max_u16 = WIN32_MAX_WRITE_BYTES / 2U;
        while (slen < max_u16 && src[slen] != 0) slen++;
        if (slen >= max_u16) {
            g_last_error = ERROR_INVALID_PARAMETER;
            return 0;
        }
        slen++; /* include NUL */
    } else {
        if ((size_t)cchWideChar > WIN32_MAX_WRITE_BYTES / 2U) {
            g_last_error = ERROR_INVALID_PARAMETER;
            return 0;
        }
        slen = (size_t)cchWideChar;
    }

    size_t out_n = 0;
    for (size_t i = 0; i < slen; i++) {
        uint32_t cp = src[i];
        if (cp >= 0xD800u && cp <= 0xDBFFu) {
            if (i + 1 < slen && src[i + 1] >= 0xDC00u && src[i + 1] <= 0xDFFFu) {
                cp = 0x10000u + (((cp - 0xD800u) << 10) | ((uint32_t)src[i + 1] - 0xDC00u));
                i++;
            } else {
                cp = 0xFFFDu;
            }
        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            cp = 0xFFFDu;
        }
        char buf[4];
        size_t nbytes = 0;
        if (cp < 0x80u) {
            buf[0] = (char)cp;
            nbytes = 1;
        } else if (cp < 0x800u) {
            buf[0] = (char)(0xC0u | (cp >> 6));
            buf[1] = (char)(0x80u | (cp & 0x3Fu));
            nbytes = 2;
        } else if (cp < 0x10000u) {
            buf[0] = (char)(0xE0u | (cp >> 12));
            buf[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            buf[2] = (char)(0x80u | (cp & 0x3Fu));
            nbytes = 3;
        } else {
            buf[0] = (char)(0xF0u | (cp >> 18));
            buf[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
            buf[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            buf[3] = (char)(0x80u | (cp & 0x3Fu));
            nbytes = 4;
        }
        if (cbMultiByte > 0) {
            if (out_n + nbytes > (size_t)cbMultiByte) {
                g_last_error = ERROR_INSUFFICIENT_BUFFER;
                return 0;
            }
            memcpy(dst + out_n, buf, nbytes);
        }
        out_n += nbytes;
    }
    return (int)out_n;
}

static int win32_is_path_delim(unsigned char c)
{
    return c == '/' || c == '\\' || c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
           c == '\'' || c == '"' || c == ')';
}

static int win32_is_root_boundary(unsigned char c)
{
    return !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
             (c >= '0' && c <= '9') || c == '_' || c == '-');
}

static int win32_is_file_uri_authority_end(const char *base, const char *s)
{
    const char *p = s;
    while (p > base) {
        unsigned char c = (unsigned char)p[-1];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
            p--;
        } else {
            break;
        }
    }
    if (p - base < 7) return 0;
    const char *f = p - 7;
    static const char scheme[7] = "file://";
    for (size_t i = 0; i < 7; i++) {
        unsigned char a = (unsigned char)f[i];
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
        if (a != (unsigned char)scheme[i]) return 0;
    }
    return 1;
}

static void win32_scrub_text_raw(const char *src, char *out, size_t outsz)
{
    if (!out || outsz == 0) return;
    out[0] = '\0';
    if (!src) return;
    static const char *const prefixes[] = {"/home/", "/root/", "/Users/", "/run/media/", "/media/", "/mnt/"};
    const char *s = src;
    size_t pos = 0;
    while (*s && pos + 1 < outsz) {
        int matched = 0;
        if (s == src || win32_is_path_delim((unsigned char)s[-1]) || s[-1] == '(' || s[-1] == '[' || s[-1] == '{' || s[-1] == ':' || win32_is_file_uri_authority_end(src, s)) {
            unsigned char d0 = (unsigned char)s[0];
            if (((d0 >= 'A' && d0 <= 'Z') || (d0 >= 'a' && d0 <= 'z')) && s[1] == ':' &&
                (s[2] == '\\' || s[2] == '/')) {
                const char *q = s + 2;
                while (*q == '\\' || *q == '/') q++;
                if (strncasecmp(q, "users", 5) == 0 && (q[5] == '\\' || q[5] == '/')) {
                    q += 5;
                    while (*q == '\\' || *q == '/') q++;
                    if (*q && !win32_is_path_delim((unsigned char)*q)) {
                        while (*q && !win32_is_path_delim((unsigned char)*q)) q++;
                        const char *rep = "/<user-dir>";
                        size_t rlen = strlen(rep);
                        if (pos + rlen >= outsz) rlen = outsz - 1 - pos;
                        memcpy(out + pos, rep, rlen);
                        pos += rlen;
                        s = q;
                        matched = 1;
                    }
                }
            }
            for (size_t k = 0; !matched && k < sizeof(prefixes) / sizeof(prefixes[0]); k++) {
                size_t plen = strlen(prefixes[k]);
                if (strncasecmp(s, prefixes[k], plen) == 0) {
                    const char *u = s + plen;
                    if (*u && !win32_is_path_delim((unsigned char)*u)) {
                        while (*u && !win32_is_path_delim((unsigned char)*u)) u++;
                        const char *rep = "/<user-dir>";
                        size_t rlen = strlen(rep);
                        if (pos + rlen >= outsz) rlen = outsz - 1 - pos;
                        memcpy(out + pos, rep, rlen);
                        pos += rlen;
                        s = u;
                        matched = 1;
                    }
                }
            }
            if (!matched && strncasecmp(s, "/root", 5) == 0 && win32_is_root_boundary((unsigned char)s[5])) {
                const char *rep = "/<user-dir>";
                size_t rlen = strlen(rep);
                if (pos + rlen >= outsz) rlen = outsz - 1 - pos;
                memcpy(out + pos, rep, rlen);
                pos += rlen;
                if (s[5] == '/' || s[5] == '\\') {
                    const char *u = s + 6;
                    while (*u && !win32_is_path_delim((unsigned char)*u)) u++;
                    s = u;
                } else {
                    s += 5;
                }
                matched = 1;
            }
        }
        if (matched) continue;
        unsigned char c = (unsigned char)*s++;
        out[pos++] = (c < 0x20U || c == 0x7fU) ? ' ' : (char)c;
    }
    out[pos] = '\0';
}

static int win32_hex_val(unsigned char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static int win32_is_pct_tok_delim(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
           c == '"' || c == '\'' || c == '(' || c == ')' ||
           c == '[' || c == ']' || c == '{' || c == '}' ||
           c == '<' || c == '>' || c == ',' || c == ';' || c == '=';
}

static void win32_scrub_text(const char *src, char *dst, size_t dst_cap)
{
    if (!dst || dst_cap == 0) return;
    if (!src || (!strchr(src, '%') && !strchr(src, '\\') && !strchr(src, '&'))) {
        win32_scrub_text_raw(src, dst, dst_cap);
        return;
    }

    char mid[2048];
    size_t mid_cap = sizeof(mid);
    size_t d = 0;
    const char *p = src;
    while (*p && d + 1 < mid_cap) {
        if (win32_is_pct_tok_delim((unsigned char)*p)) {
            mid[d++] = *p++;
            continue;
        }
        const char *tok_start = p;
        int has_special = 0;
        int in_amp = 0;
        while (*p) {
            unsigned char uc = (unsigned char)*p;
            if (uc == ';' && in_amp) {
                in_amp = 0;
                p++;
                continue;
            }
            if (win32_is_pct_tok_delim(uc)) break;
            if (uc == '%' || uc == '\\' || uc == '&') has_special = 1;
            if (uc == '&') {
                in_amp = 1;
            } else if (in_amp && !(uc == '#' || (uc >= '0' && uc <= '9') ||
                                   (uc >= 'A' && uc <= 'Z') || (uc >= 'a' && uc <= 'z'))) {
                in_amp = 0;
            }
            p++;
        }
        size_t tok_len = (size_t)(p - tok_start);
        const char *emit = tok_start;
        size_t emit_len = tok_len;
        char dec[512];
        char scrubbed[512];
        if (has_special && tok_len < sizeof(dec)) {
            memcpy(dec, tok_start, tok_len);
            dec[tok_len] = '\0';
            int any_changed = 0;
            for (int pass = 0; pass < 3; pass++) {
                char next_dec[512];
                size_t cur_len = strlen(dec);
                size_t di = 0;
                int pass_changed = 0;
                for (size_t k = 0; k < cur_len && di + 1 < sizeof(next_dec); ) {
                    if (dec[k] == '%') {
                        if (k + 5 < cur_len &&
                            (dec[k + 1] == 'u' || dec[k + 1] == 'U') &&
                            dec[k + 2] == '0' && dec[k + 3] == '0') {
                            int hi = win32_hex_val((unsigned char)dec[k + 4]);
                            int lo = win32_hex_val((unsigned char)dec[k + 5]);
                            if (hi >= 0 && lo >= 0) {
                                int val = (hi << 4) | lo;
                                if (val >= 0x20 && val <= 0x7E) {
                                    next_dec[di++] = (char)val;
                                    k += 6;
                                    pass_changed = 1;
                                    continue;
                                }
                            }
                        }
                        if (k + 2 < cur_len) {
                            int hi = win32_hex_val((unsigned char)dec[k + 1]);
                            int lo = win32_hex_val((unsigned char)dec[k + 2]);
                            if (hi >= 0 && lo >= 0) {
                                int val = (hi << 4) | lo;
                                if (val >= 0x20 && val <= 0x7E) {
                                    next_dec[di++] = (char)val;
                                    k += 3;
                                    pass_changed = 1;
                                    continue;
                                }
                            }
                        }
                    } else if (dec[k] == '&') {
                        if (k + 5 < cur_len &&
                            (dec[k + 1] == 'b' || dec[k + 1] == 'B') &&
                            (dec[k + 2] == 's' || dec[k + 2] == 'S') &&
                            (dec[k + 3] == 'o' || dec[k + 3] == 'O') &&
                            (dec[k + 4] == 'l' || dec[k + 4] == 'L') &&
                            dec[k + 5] == ';') {
                            next_dec[di++] = '\\';
                            k += 6;
                            pass_changed = 1;
                            continue;
                        }
                        if (k + 4 < cur_len &&
                            (dec[k + 1] == 's' || dec[k + 1] == 'S') &&
                            (dec[k + 2] == 'o' || dec[k + 2] == 'O') &&
                            (dec[k + 3] == 'l' || dec[k + 3] == 'L') &&
                            dec[k + 4] == ';') {
                            next_dec[di++] = '/';
                            k += 5;
                            pass_changed = 1;
                            continue;
                        }
                        if (k + 3 < cur_len && dec[k + 1] == '#') {
                            size_t q = k + 2;
                            int is_hex = 0;
                            if (dec[q] == 'x' || dec[q] == 'X') {
                                is_hex = 1;
                                q++;
                            }
                            size_t dstart = q;
                            unsigned int val = 0;
                            int overflow = 0;
                            while (q < cur_len && dec[q] != ';') {
                                int dv = is_hex ? win32_hex_val((unsigned char)dec[q])
                                                : ((dec[q] >= '0' && dec[q] <= '9') ? (dec[q] - '0') : -1);
                                if (dv < 0) { overflow = 1; break; }
                                if (val > 0x10000U) { overflow = 1; }
                                else { val = val * (is_hex ? 16U : 10U) + (unsigned int)dv; }
                                q++;
                            }
                            if (!overflow && q > dstart && q < cur_len && dec[q] == ';' &&
                                val >= 0x20U && val <= 0x7EU) {
                                next_dec[di++] = (char)val;
                                k = q + 1;
                                pass_changed = 1;
                                continue;
                            }
                        }
                    }
                    next_dec[di++] = dec[k++];
                }
                next_dec[di] = '\0';
                if (!pass_changed) break;
                memcpy(dec, next_dec, di + 1);
                any_changed = 1;
            }
            int matched = 0;
            if (any_changed) {
                win32_scrub_text_raw(dec, scrubbed, sizeof(scrubbed));
                if (strcmp(dec, scrubbed) != 0) {
                    emit = scrubbed;
                    emit_len = strlen(scrubbed);
                    matched = 1;
                }
            }
            if (!matched && strchr(dec, '\\') != NULL) {
                int is_win_drive = ((((unsigned char)dec[0] >= 'A' && (unsigned char)dec[0] <= 'Z') ||
                                     ((unsigned char)dec[0] >= 'a' && (unsigned char)dec[0] <= 'z')) &&
                                    dec[1] == ':');
                if (!is_win_drive) {
                    char norm[512];
                    size_t nlen = strlen(dec);
                    for (size_t k = 0; k < nlen && k + 1 < sizeof(norm); k++) {
                        norm[k] = (dec[k] == '\\') ? '/' : dec[k];
                    }
                    norm[nlen < sizeof(norm) ? nlen : sizeof(norm) - 1] = '\0';
                    win32_scrub_text_raw(norm, scrubbed, sizeof(scrubbed));
                    if (strcmp(norm, scrubbed) != 0) {
                        emit = scrubbed;
                        emit_len = strlen(scrubbed);
                    }
                }
            }
        }
        for (size_t k = 0; k < emit_len && d + 1 < mid_cap; k++) {
            mid[d++] = emit[k];
        }
    }
    mid[d] = '\0';
    win32_scrub_text_raw(mid, dst, dst_cap);
}

/* user32!MessageBoxA has no display yet (Graphics M1): log it headlessly and return IDOK. */
static WINAPI int u32_MessageBoxA(HANDLE hwnd, const char *text, const char *caption, unsigned type)
{
    TH_GUARD;
    (void)hwnd; (void)type;
    char safe_cap[257];
    char safe_txt[1025];
    win32_scrub_text(caption ? caption : "Error", safe_cap, sizeof safe_cap);
    win32_scrub_text(text ? text : "", safe_txt, sizeof safe_txt);
    fflush(stdout);
    dprintf(1, "[MessageBoxA] %s: %s\n", safe_cap, safe_txt);
    return 1; /* IDOK */
}

/* Synchronous regular-file handles and single-threaded events.
 * Handle values are never reused, so a closed handle cannot alias a new object. */
#define WCOS_MAX_OBJECTS 64
#define WCOS_OBJ_FILE 1
#define WCOS_OBJ_EVENT 2
#define WCOS_OBJ_MAPPING 3
#define WCOS_OBJ_SEMAPHORE 4
#define WCOS_OBJ_THREAD 5

typedef struct ms_shared {
    struct ms_shared *next;
    int kind;
    unsigned refs, handles;
    int fd;
    uint64_t size;
    int writable;
    int32_t count, maximum;
    int named;
    size_t name_len;
    uint16_t name[260];
    int ev_manual, ev_signaled;
    struct ms_shared *th_next;
    pthread_t th;
    pid_t tid;
    unsigned (WINAPI *th_start)(void *);
    void *th_arg;
    unsigned th_code;
    int th_ready, th_suspended, th_done;
} ms_shared;

typedef struct {
    uintptr_t id;
    int kind;
    int fd;
    int readable, writable;
    DWORD share;
    dev_t dev;
    ino_t ino;
    int manual, signaled;
    ms_shared *shared;
    DWORD access;
} wcos_object;

static wcos_object g_objects[WCOS_MAX_OBJECTS];
static uintptr_t g_object_serial = 0x10000;
static uint16_t *g_cmdline_w;
static char *g_cmdline_w_src;
static int g_cleanup_registered;

static void bc_release_all(void);
static void gd_release_all(void);
static void reg_release_all(void);
static void oa_release_all(void);
static void crt_release_all(void);
static void vm_release_all(void);
static void crt_stdio_reset(void);
static void crt_runtime_release(void);
static void fs_restore_cwd(void);
static void find_release_all(void);
static void ms_drop(ms_shared *m);
static void ms_release_all(void);
static void con_release_all(void);
static void mod_release_all(void);
static void cc_stop(void);
static void wcos_release_objects(void)
{
    th_lock();
    th_shutdown();
    for (size_t i = 0; i < WCOS_MAX_OBJECTS; i++) {
        if (g_objects[i].kind == WCOS_OBJ_FILE && g_objects[i].fd >= 0) close(g_objects[i].fd);
        memset(&g_objects[i], 0, sizeof g_objects[i]);
    }
    ms_release_all();
    bc_release_all();
    gd_release_all();
    reg_release_all();
    oa_release_all();
    crt_release_all();
    vm_release_all();
    crt_stdio_reset();
    crt_runtime_release();
    find_release_all();
    con_release_all();
    mod_release_all();
    fs_restore_cwd();
    th_unlock();
}

static void wcos_cleanup_at_exit(void)
{
    wcos_release_objects();
    free(g_cmdline_w);
    free(g_cmdline_w_src);
    g_cmdline_w = NULL;
    g_cmdline_w_src = NULL;
}

static int wcos_register_cleanup(void)
{
    if (!g_cleanup_registered) {
        if (atexit(wcos_cleanup_at_exit) != 0) return 0;
        g_cleanup_registered = 1;
    }
    return 1;
}

static wcos_object *wcos_find_object(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (!v) return NULL;
    for (size_t i = 0; i < WCOS_MAX_OBJECTS; i++)
        if (g_objects[i].kind && g_objects[i].id == v) return &g_objects[i];
    return NULL;
}

static wcos_object *wcos_free_object(void)
{
    if (!wcos_register_cleanup()) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    for (size_t i = 0; i < WCOS_MAX_OBJECTS; i++)
        if (!g_objects[i].kind) return &g_objects[i];
    g_last_error = 4; /* ERROR_TOO_MANY_OPEN_FILES */
    return NULL;
}

static HANDLE wcos_publish_object(wcos_object *o)
{
    g_object_serial += 4;
    o->id = g_object_serial;
    return (HANDLE)o->id;
}

static DWORD wcos_errno(int e)
{
    switch (e) {
    case ENOENT: return 2;       /* ERROR_FILE_NOT_FOUND */
    case ENOTDIR: return 3;      /* ERROR_PATH_NOT_FOUND */
    case EACCES: case EPERM: case EROFS: case EISDIR: return 5;
    case EBADF: return ERROR_INVALID_HANDLE;
    case ENOMEM: return ERROR_NOT_ENOUGH_MEMORY;
    case EEXIST: return 80;      /* ERROR_FILE_EXISTS */
    case EMFILE: case ENFILE: return 4;
    case ENAMETOOLONG: return 206;
    case ENOSPC: return 112;     /* ERROR_DISK_FULL */
    case EPIPE: return 109;      /* ERROR_BROKEN_PIPE */
    case ELOOP: return 1921;     /* ERROR_CANT_RESOLVE_FILENAME */
    case EINVAL: return ERROR_INVALID_PARAMETER;
    default: return 31;          /* ERROR_GEN_FAILURE */
    }
}

/* Write without letting SIGPIPE terminate the loader when a reader has gone away. */
static ssize_t wcos_write_fd(int fd, const void *buf, size_t n)
{
    sigset_t set, old, pending;
    sigemptyset(&set);
    sigaddset(&set, SIGPIPE);
    if (sigprocmask(SIG_BLOCK, &set, &old) != 0) return -1;
    int was_pending = sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1;
    ssize_t r;
    do { r = write(fd, buf, n); } while (r < 0 && errno == EINTR);
    int saved = errno;
    if (r < 0 && saved == EPIPE && !was_pending &&
        sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1) {
        struct timespec zero = {0, 0};
        while (sigtimedwait(&set, NULL, &zero) < 0 && errno == EINTR) {}
    }
    sigprocmask(SIG_SETMASK, &old, NULL);
    errno = saved;
    return r;
}

static WINAPI uint16_t *k32_GetCommandLineW(void)
{
    TH_GUARD;
    if (g_cmdline_w && g_cmdline_w_src && strcmp(g_cmdline_w_src, g_cmdline) == 0)
        return g_cmdline_w;
    if (!wcos_register_cleanup()) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    int n = k32_MultiByteToWideChar(65001, 0, g_cmdline, -1, NULL, 0);
    if (n <= 0) return NULL;
    uint16_t *w = malloc((size_t)n * sizeof *w);
    char *src = strdup(g_cmdline);
    if (!w || !src) {
        free(w);
        free(src);
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    if (k32_MultiByteToWideChar(65001, 0, g_cmdline, -1, w, n) != n) {
        free(w);
        free(src);
        return NULL;
    }
    free(g_cmdline_w);
    free(g_cmdline_w_src);
    g_cmdline_w = w;
    g_cmdline_w_src = src;
    return w;
}

static int wcos_console_fd(HANDLE h, struct termios *t)
{
    int fd = handle_to_fd(h);
    if (fd < 0) {
        g_last_error = ERROR_INVALID_HANDLE;
        return -1;
    }
    if (tcgetattr(fd, t) != 0) {
        g_last_error = ERROR_INVALID_HANDLE;
        return -1;
    }
    return fd;
}

typedef struct con_saved {
    struct con_saved *next;
    int fd;
    struct stat id;
    struct termios original;
    int wrap_disabled;
    int cursor_unresponsive;
} con_saved;

static con_saved *con_saved_list;
static struct {
    int set;
    struct stat id;
    DWORD extra;
} con_mode[3];
static int con_file_oem;

static int con_same(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_rdev == b->st_rdev && a->st_ino == b->st_ino;
}

static con_saved *con_find(int fd)
{
    struct stat st;
    if (fstat(fd, &st) != 0) return NULL;
    for (con_saved *c = con_saved_list; c; c = c->next)
        if (con_same(&c->id, &st)) return c;
    return NULL;
}

static con_saved *con_save(int fd, const struct termios *t)
{
    con_saved *c = con_find(fd);
    if (c) return c;
    if (!wcos_register_cleanup()) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    c = calloc(1, sizeof *c);
    if (!c) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    if (fstat(fd, &c->id) != 0) {
        g_last_error = wcos_errno(errno);
        free(c);
        return NULL;
    }
    c->fd = fcntl(fd, F_DUPFD_CLOEXEC, 10);
    if (c->fd < 0) {
        g_last_error = wcos_errno(errno);
        free(c);
        return NULL;
    }
    c->original = *t;
    c->next = con_saved_list;
    con_saved_list = c;
    return c;
}

static DWORD con_extra(int fd)
{
    struct stat st;
    if (fd < 0 || fd > 2 || !con_mode[fd].set || fstat(fd, &st) != 0) return 0;
    return con_same(&con_mode[fd].id, &st) ? con_mode[fd].extra : 0;
}

static WINAPI BOOL k32_GetConsoleMode(HANDLE h, DWORD *mode)
{
    TH_GUARD;
    struct termios t;
    int fd = wcos_console_fd(h, &t);
    if (fd < 0) return 0;
    if (!mode) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    DWORD m = 0;
    if (fd == 0) {
        if (t.c_lflag & ISIG) m |= 0x0001;   /* ENABLE_PROCESSED_INPUT */
        if (t.c_lflag & ICANON) m |= 0x0002; /* ENABLE_LINE_INPUT */
        if (t.c_lflag & ECHO) m |= 0x0004;   /* ENABLE_ECHO_INPUT */
        m |= con_extra(fd) & 0x0200u;
    } else {
        if (t.c_oflag & OPOST) m |= 0x0001;  /* ENABLE_PROCESSED_OUTPUT */
        DWORD extra = con_extra(fd);
        if (!(extra & 0x80000000u)) m |= 0x0002; /* ENABLE_WRAP_AT_EOL_OUTPUT */
        m |= extra & 0x000cu;
    }
    *mode = m;
    return 1;
}

static WINAPI BOOL k32_WriteConsoleW(HANDLE h, const void *buffer, DWORD n, DWORD *written, void *reserved)
{
    TH_GUARD;
    if (written) *written = 0;
    struct termios t;
    int fd = wcos_console_fd(h, &t);
    if (fd < 0) return 0;
    if (fd == 0) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    if (reserved || n > WIN32_MAX_WRITE_BYTES / 2U || (n && !buffer)) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    const unsigned char *bytes = buffer;
    DWORD i = 0;
    while (i < n) {
        char out[1024];
        size_t used = 0;
        DWORD start = i;
        size_t ends[256];
        DWORD units[256];
        size_t chars = 0;
        while (i < n && chars < 256) {
            uint16_t c, d = 0;
            memcpy(&c, bytes + (size_t)i * 2U, sizeof c);
            uint32_t cp = c;
            DWORD adv = 1;
            if (c >= 0xD800u && c <= 0xDBFFu) {
                if (i + 1 < n) memcpy(&d, bytes + (size_t)(i + 1) * 2U, sizeof d);
                if (d >= 0xDC00u && d <= 0xDFFFu) {
                    cp = 0x10000u + (((uint32_t)(c - 0xD800u) << 10) | (uint32_t)(d - 0xDC00u));
                    adv = 2;
                } else cp = 0xFFFDu;
            } else if (c >= 0xDC00u && c <= 0xDFFFu) cp = 0xFFFDu;
            if (cp < 0x80u) out[used++] = (char)cp;
            else if (cp < 0x800u) {
                out[used++] = (char)(0xC0u | (cp >> 6));
                out[used++] = (char)(0x80u | (cp & 0x3Fu));
            } else if (cp < 0x10000u) {
                out[used++] = (char)(0xE0u | (cp >> 12));
                out[used++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                out[used++] = (char)(0x80u | (cp & 0x3Fu));
            } else {
                out[used++] = (char)(0xF0u | (cp >> 18));
                out[used++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
                out[used++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                out[used++] = (char)(0x80u | (cp & 0x3Fu));
            }
            i += adv;
            ends[chars] = used;
            units[chars] = i - start;
            chars++;
        }
        size_t done = 0;
        int failed = 0;
        while (done < used) {
            ssize_t r = wcos_write_fd(fd, out + done, used - done);
            if (r <= 0) {
                g_last_error = r < 0 && errno == EPIPE ? 109 : ERROR_WRITE_FAULT;
                failed = 1;
                break;
            }
            done += (size_t)r;
        }
        DWORD complete = 0;
        for (size_t k = 0; k < chars && ends[k] <= done; k++) complete = units[k];
        if (written) *written = start + complete;
        if (failed) return 0;
    }
    return 1;
}

/* Strict UTF-16 to UTF-8: never replace characters in a path, which could name a different file. */
static int wcos_path_to_utf8(const uint16_t *w, char *out, size_t cap)
{
    if (!w || !w[0]) { g_last_error = 3; return 0; }
    size_t len = 0;
    while (len < cap && w[len]) len++;
    if (len >= cap) { g_last_error = 206; return 0; }
    size_t o = 0;
    for (size_t i = 0; i < len; i++) {
        uint32_t cp = w[i];
        if (cp >= 0xD800u && cp <= 0xDBFFu) {
            if (i + 1 >= len || w[i + 1] < 0xDC00u || w[i + 1] > 0xDFFFu) {
                g_last_error = ERROR_NO_UNICODE_TRANSLATION;
                return 0;
            }
            cp = 0x10000u + ((cp - 0xD800u) << 10) + (uint32_t)(w[++i] - 0xDC00u);
        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            g_last_error = ERROR_NO_UNICODE_TRANSLATION;
            return 0;
        }
        if (cp == '\\') cp = '/';
        if (cp == ':') { g_last_error = 50; return 0; } /* no drive letters or alternate streams */
        unsigned char b[4];
        size_t k;
        if (cp < 0x80u) { b[0] = (unsigned char)cp; k = 1; }
        else if (cp < 0x800u) {
            b[0] = (unsigned char)(0xC0u | (cp >> 6));
            b[1] = (unsigned char)(0x80u | (cp & 0x3Fu)); k = 2;
        } else if (cp < 0x10000u) {
            b[0] = (unsigned char)(0xE0u | (cp >> 12));
            b[1] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
            b[2] = (unsigned char)(0x80u | (cp & 0x3Fu)); k = 3;
        } else {
            b[0] = (unsigned char)(0xF0u | (cp >> 18));
            b[1] = (unsigned char)(0x80u | ((cp >> 12) & 0x3Fu));
            b[2] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
            b[3] = (unsigned char)(0x80u | (cp & 0x3Fu)); k = 4;
        }
        if (o + k >= cap) { g_last_error = 206; return 0; }
        memcpy(out + o, b, k);
        o += k;
    }
    out[o] = '\0';
    if (out[0] == '/' && out[1] == '/') { g_last_error = 50; return 0; } /* UNC and device namespaces */
    return 1;
}

static WINAPI HANDLE k32_CreateFileW(const uint16_t *name, DWORD access, DWORD share, void *security,
                                     DWORD disposition, DWORD flags, HANDLE template_file)
{
    TH_GUARD;
    char path[PATH_MAX];
    if (!wcos_path_to_utf8(name, path, sizeof path)) return WIN32_INVALID_HANDLE;
    if (security || template_file) { g_last_error = 50; return WIN32_INVALID_HANDLE; }
    if (disposition < 1 || disposition > 5 || (share & ~7u)) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return WIN32_INVALID_HANDLE;
    }
    const DWORD allowed_access = 0x80000000u | 0x40000000u | 0x10000000u | 0x00120116u | 0x00120089u;
    const DWORD allowed_flags = 0x00000001u | 0x00000020u | 0x00000080u | 0x08000000u | 0x10000000u;
    if (access & ~allowed_access) { g_last_error = 50; return WIN32_INVALID_HANDLE; }
    if (flags & ~allowed_flags) { g_last_error = 50; return WIN32_INVALID_HANDLE; }
    int rd = (access & (0x80000000u | 0x10000000u | 0x00000001u)) != 0;
    int wr = (access & (0x40000000u | 0x10000000u | 0x00000002u | 0x00000004u)) != 0;
    if (!rd && !wr) { g_last_error = ERROR_INVALID_PARAMETER; return WIN32_INVALID_HANDLE; }
    if (disposition == 5 && !wr) { g_last_error = ERROR_INVALID_PARAMETER; return WIN32_INVALID_HANDLE; }
    /* Truncation requires a writable descriptor; refuse read-only CREATE_ALWAYS. */
    if (disposition == 2 && !wr) { g_last_error = 50; return WIN32_INVALID_HANDLE; }

    wcos_object *slot = wcos_free_object();
    if (!slot) return WIN32_INVALID_HANDLE;

    int base = (rd && wr ? O_RDWR : wr ? O_WRONLY : O_RDONLY) | O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
    if (wr && (access & 4u) && !(access & (0x40000000u | 0x10000000u | 2u))) base |= O_APPEND;
    mode_t mode = (flags & 1u) ? 0444 : 0666;
    int fd = -1, existed = 0;

    if (disposition == 1 || disposition == 2 || disposition == 4) {
        do { fd = open(path, base | O_CREAT | O_EXCL, mode); } while (fd < 0 && errno == EINTR);
        if (fd < 0 && errno == EEXIST && disposition != 1) {
            do { fd = open(path, base); } while (fd < 0 && errno == EINTR);
            existed = fd >= 0;
        }
    } else {
        do { fd = open(path, base); } while (fd < 0 && errno == EINTR);
        existed = fd >= 0;
    }
    if (fd < 0) {
        int saved = errno;
        g_last_error = wcos_errno(saved);
        if (saved == ENOENT) {
            char *slash = strrchr(path, '/');
            if (slash && slash != path) {
                struct stat parent;
                *slash = '\0';
                if (stat(path, &parent) != 0 || !S_ISDIR(parent.st_mode)) g_last_error = 3;
                *slash = '/';
            }
        }
        return WIN32_INVALID_HANDLE;
    }
    int created = !existed;

    DWORD error = 0;
    struct stat st;
    if (fstat(fd, &st) != 0) error = wcos_errno(errno);
    else if (!S_ISREG(st.st_mode)) error = 50;
    if (!error) {
        for (size_t i = 0; i < WCOS_MAX_OBJECTS; i++) {
            const wcos_object *o = &g_objects[i];
            if (o->kind != WCOS_OBJ_FILE || o->dev != st.st_dev || o->ino != st.st_ino) continue;
            if ((rd && !(o->share & 1u)) || (wr && !(o->share & 2u)) ||
                (o->readable && !(share & 1u)) || (o->writable && !(share & 2u))) {
                error = 32; /* ERROR_SHARING_VIOLATION */
                break;
            }
        }
    }
    if (!error && fd <= 2) {
        int moved = fcntl(fd, F_DUPFD_CLOEXEC, 3);
        if (moved < 0) error = wcos_errno(errno);
        else { close(fd); fd = moved; }
    }
    if (!error) {
        int fl = fcntl(fd, F_GETFL);
        if (fl < 0 || fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) < 0) error = wcos_errno(errno);
    }
    if (!error && existed && (disposition == 2 || disposition == 5)) {
        int rc;
        do { rc = ftruncate(fd, 0); } while (rc < 0 && errno == EINTR);
        if (rc < 0) error = wcos_errno(errno);
    }
    if (error) {
        close(fd);
        if (created) unlink(path);
        g_last_error = error;
        return WIN32_INVALID_HANDLE;
    }
    memset(slot, 0, sizeof *slot);
    slot->kind = WCOS_OBJ_FILE;
    slot->fd = fd;
    slot->readable = rd;
    slot->writable = wr;
    slot->share = share;
    slot->dev = st.st_dev;
    slot->ino = st.st_ino;
    if (disposition == 2 || disposition == 4) g_last_error = existed ? 183 : 0;
    return wcos_publish_object(slot);
}

static WINAPI BOOL k32_ReadFile(HANDLE h, void *buf, DWORD n, DWORD *got, void *overlapped)
{
    TH_GUARD;
    if (got) *got = 0;
    int fd = handle_to_fd(h);
    wcos_object *o = wcos_find_object(h);
    if (fd < 0) {
        if (!o || o->kind != WCOS_OBJ_FILE) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
        fd = o->fd;
        if (!o->readable) { g_last_error = 5; return 0; }
    }
    if (overlapped) { g_last_error = 50; return 0; }
    if (!got || n > WIN32_MAX_WRITE_BYTES || (n && !buf)) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    if (n == 0) return 1;
    ssize_t r;
    do { r = read(fd, buf, n); } while (r < 0 && errno == EINTR);
    if (r < 0) { g_last_error = errno == EBADF ? 5 : wcos_errno(errno); return 0; }
    if (r == 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISFIFO(st.st_mode)) {
            g_last_error = 109; /* ERROR_BROKEN_PIPE */
            return 0;
        }
    }
    *got = (DWORD)r;
    return 1;
}

#define TH_EVENT_MODIFY 0x0002u
#define TH_SYNCHRONIZE 0x00100000u
#define TH_EVENT_ALL 0x001f0003u

static HANDLE th_create_named_event(BOOL manual, BOOL initial, const uint16_t *name);
static DWORD th_wait(DWORD count, const HANDLE *handles, BOOL all, DWORD ms, int multiple);

static int th_event_allowed(const wcos_object *o, DWORD right)
{
    return o->kind != WCOS_OBJ_EVENT || !o->shared || (o->access & right) != 0;
}

static WINAPI HANDLE k32_CreateEventW(void *security, BOOL manual, BOOL initial, const uint16_t *name)
{
    TH_GUARD;
    if (security) { g_last_error = 50; return NULL; }
    if (name) return th_create_named_event(manual, initial, name);
    wcos_object *o = wcos_free_object();
    if (!o) return NULL;
    memset(o, 0, sizeof *o);
    o->kind = WCOS_OBJ_EVENT;
    o->fd = -1;
    o->manual = manual != 0;
    o->signaled = initial != 0;
    return wcos_publish_object(o);
}

static BOOL th_change_event(HANDLE h, int value)
{
    wcos_object *o = wcos_find_object(h);
    if (!o || o->kind != WCOS_OBJ_EVENT) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    if (!th_event_allowed(o, TH_EVENT_MODIFY)) { g_last_error = 5; return 0; }
    if (o->shared) o->shared->ev_signaled = value;
    else o->signaled = value;
    if (th_used) th_notify();
    return 1;
}

static WINAPI BOOL k32_SetEvent(HANDLE h) {
    TH_GUARD; return th_change_event(h, 1); }
static WINAPI BOOL k32_ResetEvent(HANDLE h) {
    TH_GUARD; return th_change_event(h, 0); }

static WINAPI DWORD k32_WaitForSingleObject(HANDLE h, DWORD ms)
{
    TH_GUARD;
    return th_wait(1, &h, 0, ms, 0);
}

static int wcos_file_write_fd(HANDLE h)
{
    wcos_object *o = wcos_find_object(h);
    if (!o || o->kind != WCOS_OBJ_FILE) return -1;
    return o->writable ? o->fd : -2;
}

static BOOL wcos_close_object(HANDLE h)
{
    wcos_object *o = wcos_find_object(h);
    if (!o) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    int rc = 0, saved = 0;
    if (o->kind == WCOS_OBJ_FILE) { rc = close(o->fd); saved = errno; }
    if (o->shared) {
        o->shared->handles--;
        ms_drop(o->shared);
    }
    memset(o, 0, sizeof *o);
    if (rc < 0) { g_last_error = wcos_errno(saved); return 0; }
    return 1;
}

/* ---------------- SHLWAPI.dll path helpers ---------------- */
#define SHL_MAX_PATH 260u

static int shl_sep(uint16_t c) { return c == '\\' || c == '/'; }

static int shl_drive(const uint16_t *p)
{
    return ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':';
}

static WINAPI char *shl_PathFindFileNameA(const char *path)
{
    TH_GUARD;
    if (!path) return NULL;
    const char *name = path;
    if (path[0] && path[1] == ':' &&
        ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')))
        name = path + 2;
    for (const char *p = name; *p; p++)
        if (*p == '\\' || *p == '/') name = p + 1;
    return (char *)(uintptr_t)name;
}

static WINAPI char *shl_PathFindExtensionA(const char *path)
{
    TH_GUARD;
    if (!path) return NULL;
    const char *name = shl_PathFindFileNameA(path);
    const char *ext = NULL;
    const char *p = name;
    for (; *p; p++)
        if (*p == '.') ext = p;
    return (char *)(uintptr_t)(ext ? ext : p);
}

static WINAPI BOOL shl_PathIsRelativeW(const uint16_t *path)
{
    TH_GUARD;
    if (!path) return 1;
    return !(shl_sep(path[0]) || shl_drive(path));
}

static uint16_t shl_fold(uint16_t c)
{
    if (c >= 'A' && c <= 'Z') return (uint16_t)(c + ('a' - 'A'));
    if (c >= 0xC0 && c <= 0xDE && c != 0xD7) return (uint16_t)(c + 0x20);
    return c;
}

/* Recognizes UNC paths; the diagnostic loader has no mapped network drives. */
static WINAPI BOOL shl_PathIsNetworkPathW(const uint16_t *path)
{
    TH_GUARD;
    if (!path || path[0] != '\\' || path[1] != '\\' || !path[2] || path[2] == '\\') return 0;
    if ((path[2] == '?' || path[2] == '.') && path[3] == '\\') {
        if (path[2] == '?' && shl_fold(path[4]) == 'u' && path[4] &&
            shl_fold(path[5]) == 'n' && shl_fold(path[6]) == 'c' &&
            path[7] == '\\' && path[8] && path[8] != '\\')
            return 1;
        return 0;
    }
    return 1;
}

static WINAPI BOOL shl_PathAppendW(uint16_t *path, const uint16_t *more)
{
    TH_GUARD;
    if (!path || !more) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    size_t a = 0, b = 0;
    while (a < SHL_MAX_PATH && path[a]) a++;
    while (b < SHL_MAX_PATH && more[b]) b++;
    if (a >= SHL_MAX_PATH || b >= SHL_MAX_PATH) { g_last_error = 206; return 0; }

    /* Copy both inputs first so the appended string may alias the destination. */
    uint16_t c[2 * SHL_MAX_PATH + 2];
    size_t n = a;
    memcpy(c, path, a * sizeof *c);
    size_t start = 0;
    if (a) {
        while (start < b && shl_sep(more[start])) start++;
        if (start < b && !shl_sep(c[n - 1])) c[n++] = '\\';
    }
    for (size_t k = start; k < b; k++) c[n++] = more[k];
    c[n] = 0;

    uint16_t out[2 * SHL_MAX_PATH + 4];
    size_t begin[2 * SHL_MAX_PATH + 2], text[2 * SHL_MAX_PATH + 2];
    size_t o = 0, i = 0, count = 0;
    int absolute = 0;

    if (n >= 3 && shl_sep(c[0]) && shl_sep(c[1]) && !shl_sep(c[2])) {
        /* Preserve the UNC server and share as the root. */
        absolute = 1;
        out[o++] = '\\'; out[o++] = '\\'; i = 2;
        while (i < n && !shl_sep(c[i])) out[o++] = c[i++];
        size_t j = i;
        while (j < n && shl_sep(c[j])) j++;
        if (j < n) {
            out[o++] = '\\';
            i = j;
            while (i < n && !shl_sep(c[i])) out[o++] = c[i++];
        }
    } else if (shl_drive(c)) {
        absolute = 1;
        out[o++] = c[0]; out[o++] = ':'; i = 2;
        if (i < n && shl_sep(c[i])) { out[o++] = '\\'; i++; }
    } else if (n && shl_sep(c[0])) {
        absolute = 1;
        out[o++] = '\\'; i = 1;
    }

    while (i < n) {
        while (i < n && shl_sep(c[i])) i++;
        if (i == n) break;
        size_t s = i;
        while (i < n && !shl_sep(c[i])) i++;
        size_t len = i - s;
        if (len == 1 && c[s] == '.') continue;
        if (len == 2 && c[s] == '.' && c[s + 1] == '.') {
            int last_parent = count && o - text[count - 1] == 2 &&
                              out[text[count - 1]] == '.' && out[text[count - 1] + 1] == '.';
            if (count && !last_parent) { o = begin[--count]; continue; }
            if (absolute) continue;
        }
        begin[count] = o;
        if (o > 0 && out[o - 1] != '\\') out[o++] = '\\';
        text[count++] = o;
        memcpy(out + o, c + s, len * sizeof *c);
        o += len;
    }
    if (n && shl_sep(c[n - 1]) && o && out[o - 1] != '\\') out[o++] = '\\';
    if (o == 0 && n > 0) out[o++] = '.';
    if (o >= SHL_MAX_PATH) { g_last_error = 206; return 0; }
    out[o] = 0;
    memcpy(path, out, (o + 1) * sizeof *out);
    return 1;
}

static WINAPI BOOL shl_PathFileExistsW(const uint16_t *path)
{
    TH_GUARD;
    char host[PATH_MAX];
    if (!wcos_path_to_utf8(path, host, sizeof host)) return 0;
    struct stat st;
    if (stat(host, &st) != 0) {
        int saved = errno;
        g_last_error = wcos_errno(saved);
        return 0;
    }
    return 1;
}

static int shl_wild(const uint16_t *file, const uint16_t *pat, size_t plen)
{
    size_t i = 0, j = 0, star = SIZE_MAX, retry = 0;
    while (file[i]) {
        if (j < plen && pat[j] == '*') { star = j++; retry = i; }
        else if (j < plen && (pat[j] == '?' || shl_fold(pat[j]) == shl_fold(file[i]))) { i++; j++; }
        else if (star != SIZE_MAX) { j = star + 1; i = ++retry; }
        else return 0;
    }
    while (j < plen && pat[j] == '*') j++;
    return j == plen;
}

static WINAPI BOOL shl_PathMatchSpecW(const uint16_t *file, const uint16_t *spec)
{
    TH_GUARD;
    if (!file || !spec) return 0;
    const uint16_t *p = spec;
    for (;;) {
        const uint16_t *start = p;
        while (*p && *p != ';') p++;
        while (start < p && *start == ' ') start++;
        if (shl_wild(file, start, (size_t)(p - start))) return 1;
        if (!*p) break;
        p++;
    }
    return 0;
}

/* ---------------- SHLWAPI.dll substring search ----------------
 * Public API descriptions:
 * https://learn.microsoft.com/windows/win32/api/shlwapi/nf-shlwapi-strstrw
 * https://learn.microsoft.com/windows/win32/api/shlwapi/nf-shlwapi-strstriw
 * https://learn.microsoft.com/windows/win32/api/shlwapi/nf-shlwapi-strrstriw
 * Case mappings are single-unit Unicode uppercase mappings for the BMP. */
typedef struct { uint16_t first, last, step; int32_t delta; } shl_case_run;
static const shl_case_run shl_case_runs[] = {
    {0x00B5, 0x00B5, 1, 743},
    {0x00E0, 0x00F6, 1, -32},
    {0x00F8, 0x00FE, 1, -32},
    {0x00FF, 0x00FF, 1, 121},
    {0x0101, 0x012F, 2, -1},
    {0x0133, 0x0137, 2, -1},
    {0x013A, 0x0148, 2, -1},
    {0x014B, 0x0177, 2, -1},
    {0x017A, 0x017E, 2, -1},
    {0x017F, 0x017F, 1, -300},
    {0x0180, 0x0180, 1, 195},
    {0x0183, 0x0185, 2, -1},
    {0x0188, 0x0188, 1, -1},
    {0x018C, 0x018C, 1, -1},
    {0x0192, 0x0192, 1, -1},
    {0x0195, 0x0195, 1, 97},
    {0x0199, 0x0199, 1, -1},
    {0x019A, 0x019A, 1, 163},
    {0x019E, 0x019E, 1, 130},
    {0x01A1, 0x01A5, 2, -1},
    {0x01A8, 0x01A8, 1, -1},
    {0x01AD, 0x01AD, 1, -1},
    {0x01B0, 0x01B0, 1, -1},
    {0x01B4, 0x01B6, 2, -1},
    {0x01B9, 0x01B9, 1, -1},
    {0x01BD, 0x01BD, 1, -1},
    {0x01BF, 0x01BF, 1, 56},
    {0x01C5, 0x01C5, 1, -1},
    {0x01C6, 0x01C6, 1, -2},
    {0x01C8, 0x01C8, 1, -1},
    {0x01C9, 0x01C9, 1, -2},
    {0x01CB, 0x01CB, 1, -1},
    {0x01CC, 0x01CC, 1, -2},
    {0x01CE, 0x01DC, 2, -1},
    {0x01DD, 0x01DD, 1, -79},
    {0x01DF, 0x01EF, 2, -1},
    {0x01F2, 0x01F2, 1, -1},
    {0x01F3, 0x01F3, 1, -2},
    {0x01F5, 0x01F5, 1, -1},
    {0x01F9, 0x021F, 2, -1},
    {0x0223, 0x0233, 2, -1},
    {0x023C, 0x023C, 1, -1},
    {0x023F, 0x0240, 1, 10815},
    {0x0242, 0x0242, 1, -1},
    {0x0247, 0x024F, 2, -1},
    {0x0250, 0x0250, 1, 10783},
    {0x0251, 0x0251, 1, 10780},
    {0x0252, 0x0252, 1, 10782},
    {0x0253, 0x0253, 1, -210},
    {0x0254, 0x0254, 1, -206},
    {0x0256, 0x0257, 1, -205},
    {0x0259, 0x0259, 1, -202},
    {0x025B, 0x025B, 1, -203},
    {0x025C, 0x025C, 1, 42319},
    {0x0260, 0x0260, 1, -205},
    {0x0261, 0x0261, 1, 42315},
    {0x0263, 0x0263, 1, -207},
    {0x0265, 0x0265, 1, 42280},
    {0x0266, 0x0266, 1, 42308},
    {0x0268, 0x0268, 1, -209},
    {0x0269, 0x0269, 1, -211},
    {0x026A, 0x026A, 1, 42308},
    {0x026B, 0x026B, 1, 10743},
    {0x026C, 0x026C, 1, 42305},
    {0x026F, 0x026F, 1, -211},
    {0x0271, 0x0271, 1, 10749},
    {0x0272, 0x0272, 1, -213},
    {0x0275, 0x0275, 1, -214},
    {0x027D, 0x027D, 1, 10727},
    {0x0280, 0x0280, 1, -218},
    {0x0282, 0x0282, 1, 42307},
    {0x0283, 0x0283, 1, -218},
    {0x0287, 0x0287, 1, 42282},
    {0x0288, 0x0288, 1, -218},
    {0x0289, 0x0289, 1, -69},
    {0x028A, 0x028B, 1, -217},
    {0x028C, 0x028C, 1, -71},
    {0x0292, 0x0292, 1, -219},
    {0x029D, 0x029D, 1, 42261},
    {0x029E, 0x029E, 1, 42258},
    {0x0345, 0x0345, 1, 84},
    {0x0371, 0x0373, 2, -1},
    {0x0377, 0x0377, 1, -1},
    {0x037B, 0x037D, 1, 130},
    {0x03AC, 0x03AC, 1, -38},
    {0x03AD, 0x03AF, 1, -37},
    {0x03B1, 0x03C1, 1, -32},
    {0x03C2, 0x03C2, 1, -31},
    {0x03C3, 0x03CB, 1, -32},
    {0x03CC, 0x03CC, 1, -64},
    {0x03CD, 0x03CE, 1, -63},
    {0x03D0, 0x03D0, 1, -62},
    {0x03D1, 0x03D1, 1, -57},
    {0x03D5, 0x03D5, 1, -47},
    {0x03D6, 0x03D6, 1, -54},
    {0x03D7, 0x03D7, 1, -8},
    {0x03D9, 0x03EF, 2, -1},
    {0x03F0, 0x03F0, 1, -86},
    {0x03F1, 0x03F1, 1, -80},
    {0x03F2, 0x03F2, 1, 7},
    {0x03F3, 0x03F3, 1, -116},
    {0x03F5, 0x03F5, 1, -96},
    {0x03F8, 0x03F8, 1, -1},
    {0x03FB, 0x03FB, 1, -1},
    {0x0430, 0x044F, 1, -32},
    {0x0450, 0x045F, 1, -80},
    {0x0461, 0x0481, 2, -1},
    {0x048B, 0x04BF, 2, -1},
    {0x04C2, 0x04CE, 2, -1},
    {0x04CF, 0x04CF, 1, -15},
    {0x04D1, 0x052F, 2, -1},
    {0x0561, 0x0586, 1, -48},
    {0x10D0, 0x10FA, 1, 3008},
    {0x10FD, 0x10FF, 1, 3008},
    {0x13F8, 0x13FD, 1, -8},
    {0x1C80, 0x1C80, 1, -6254},
    {0x1C81, 0x1C81, 1, -6253},
    {0x1C82, 0x1C82, 1, -6244},
    {0x1C83, 0x1C84, 1, -6242},
    {0x1C85, 0x1C85, 1, -6243},
    {0x1C86, 0x1C86, 1, -6236},
    {0x1C87, 0x1C87, 1, -6181},
    {0x1C88, 0x1C88, 1, 35266},
    {0x1D79, 0x1D79, 1, 35332},
    {0x1D7D, 0x1D7D, 1, 3814},
    {0x1D8E, 0x1D8E, 1, 35384},
    {0x1E01, 0x1E95, 2, -1},
    {0x1E9B, 0x1E9B, 1, -59},
    {0x1EA1, 0x1EFF, 2, -1},
    {0x1F00, 0x1F07, 1, 8},
    {0x1F10, 0x1F15, 1, 8},
    {0x1F20, 0x1F27, 1, 8},
    {0x1F30, 0x1F37, 1, 8},
    {0x1F40, 0x1F45, 1, 8},
    {0x1F51, 0x1F57, 2, 8},
    {0x1F60, 0x1F67, 1, 8},
    {0x1F70, 0x1F71, 1, 74},
    {0x1F72, 0x1F75, 1, 86},
    {0x1F76, 0x1F77, 1, 100},
    {0x1F78, 0x1F79, 1, 128},
    {0x1F7A, 0x1F7B, 1, 112},
    {0x1F7C, 0x1F7D, 1, 126},
    {0x1FB0, 0x1FB1, 1, 8},
    {0x1FBE, 0x1FBE, 1, -7205},
    {0x1FD0, 0x1FD1, 1, 8},
    {0x1FE0, 0x1FE1, 1, 8},
    {0x1FE5, 0x1FE5, 1, 7},
    {0x214E, 0x214E, 1, -28},
    {0x2170, 0x217F, 1, -16},
    {0x2184, 0x2184, 1, -1},
    {0x24D0, 0x24E9, 1, -26},
    {0x2C30, 0x2C5F, 1, -48},
    {0x2C61, 0x2C61, 1, -1},
    {0x2C65, 0x2C65, 1, -10795},
    {0x2C66, 0x2C66, 1, -10792},
    {0x2C68, 0x2C6C, 2, -1},
    {0x2C73, 0x2C73, 1, -1},
    {0x2C76, 0x2C76, 1, -1},
    {0x2C81, 0x2CE3, 2, -1},
    {0x2CEC, 0x2CEE, 2, -1},
    {0x2CF3, 0x2CF3, 1, -1},
    {0x2D00, 0x2D25, 1, -7264},
    {0x2D27, 0x2D27, 1, -7264},
    {0x2D2D, 0x2D2D, 1, -7264},
    {0xA641, 0xA66D, 2, -1},
    {0xA681, 0xA69B, 2, -1},
    {0xA723, 0xA72F, 2, -1},
    {0xA733, 0xA76F, 2, -1},
    {0xA77A, 0xA77C, 2, -1},
    {0xA77F, 0xA787, 2, -1},
    {0xA78C, 0xA78C, 1, -1},
    {0xA791, 0xA793, 2, -1},
    {0xA794, 0xA794, 1, 48},
    {0xA797, 0xA7A9, 2, -1},
    {0xA7B5, 0xA7C3, 2, -1},
    {0xA7C8, 0xA7CA, 2, -1},
    {0xA7D1, 0xA7D1, 1, -1},
    {0xA7D7, 0xA7D9, 2, -1},
    {0xA7F6, 0xA7F6, 1, -1},
    {0xAB53, 0xAB53, 1, -928},
    {0xAB70, 0xABBF, 1, -38864},
    {0xFF41, 0xFF5A, 1, -32},
};

static uint16_t shl_search_fold(uint16_t c)
{
    if (c < 128) return (c >= 'a' && c <= 'z') ? (uint16_t)(c - ('a' - 'A')) : c;
    size_t lo = 0, hi = sizeof shl_case_runs / sizeof shl_case_runs[0];
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (shl_case_runs[mid].last < c) lo = mid + 1;
        else hi = mid;
    }
    if (lo < sizeof shl_case_runs / sizeof shl_case_runs[0]) {
        const shl_case_run *r = &shl_case_runs[lo];
        if (c >= r->first && c <= r->last && (c - r->first) % r->step == 0)
            return (uint16_t)((int32_t)c + r->delta);
    }
    return c;
}

static int shl_prefix(const uint16_t *s, const uint16_t *needle, int ignore_case)
{
    for (size_t i = 0; needle[i]; i++) {
        if (!s[i]) return 0;
        uint16_t a = s[i], b = needle[i];
        if (a == b) continue;
        if (!ignore_case || shl_search_fold(a) != shl_search_fold(b)) return 0;
    }
    return 1;
}

static uint16_t *shl_search(const uint16_t *s, const uint16_t *needle, int ignore_case)
{
    if (!s || !needle || !*needle) return NULL;
    for (; *s; s++)
        if (shl_prefix(s, needle, ignore_case)) return (uint16_t *)(uintptr_t)s;
    return NULL;
}

static WINAPI uint16_t *shl_StrStrW(const uint16_t *s, const uint16_t *needle)
{
    TH_GUARD;
    return shl_search(s, needle, 0);
}

static WINAPI uint16_t *shl_StrStrIW(const uint16_t *s, const uint16_t *needle)
{
    TH_GUARD;
    return shl_search(s, needle, 1);
}

/* last, when non-NULL, is the latest position at which a match may start. */
static WINAPI uint16_t *shl_StrRStrIW(const uint16_t *s, const uint16_t *last, const uint16_t *needle)
{
    TH_GUARD;
    if (!s || !needle || !*needle) return NULL;
    const uint16_t *found = NULL;
    for (; *s; s++) {
        if (last && (uintptr_t)s > (uintptr_t)last) break;
        if (shl_prefix(s, needle, 1)) found = s;
    }
    return (uint16_t *)(uintptr_t)found;
}

/* ---------------- bcrypt.dll hash functions ----------------
 * API: https://learn.microsoft.com/windows/win32/api/bcrypt/
 * Hashes: RFC 1321 (MD5), FIPS 180-4 (SHA-1, SHA-256, SHA-384, SHA-512),
 * RFC 2104 (HMAC). Self-contained so the static loader needs no crypto library. */
typedef int32_t BC_STATUS;
#define BC_SUCCESS ((BC_STATUS)0)
#define BC_INVALID_HANDLE ((BC_STATUS)0xC0000008u)
#define BC_INVALID_PARAMETER ((BC_STATUS)0xC000000Du)
#define BC_NO_MEMORY ((BC_STATUS)0xC0000017u)
#define BC_BUFFER_TOO_SMALL ((BC_STATUS)0xC0000023u)
#define BC_NOT_SUPPORTED ((BC_STATUS)0xC00000BBu)
#define BC_NOT_FOUND ((BC_STATUS)0xC0000225u)
#define BC_HMAC_FLAG 0x00000008u
#define BC_REUSABLE_FLAG 0x00000020u
#define BC_MAX_HANDLES 128
#define BC_OBJECT_LENGTH 1024u

static const uint32_t bc_md5_k[64] = {
    0xd76aa478U, 0xe8c7b756U, 0x242070dbU, 0xc1bdceeeU, 0xf57c0fafU, 0x4787c62aU, 0xa8304613U, 0xfd469501U,
    0x698098d8U, 0x8b44f7afU, 0xffff5bb1U, 0x895cd7beU, 0x6b901122U, 0xfd987193U, 0xa679438eU, 0x49b40821U,
    0xf61e2562U, 0xc040b340U, 0x265e5a51U, 0xe9b6c7aaU, 0xd62f105dU, 0x02441453U, 0xd8a1e681U, 0xe7d3fbc8U,
    0x21e1cde6U, 0xc33707d6U, 0xf4d50d87U, 0x455a14edU, 0xa9e3e905U, 0xfcefa3f8U, 0x676f02d9U, 0x8d2a4c8aU,
    0xfffa3942U, 0x8771f681U, 0x6d9d6122U, 0xfde5380cU, 0xa4beea44U, 0x4bdecfa9U, 0xf6bb4b60U, 0xbebfbc70U,
    0x289b7ec6U, 0xeaa127faU, 0xd4ef3085U, 0x04881d05U, 0xd9d4d039U, 0xe6db99e5U, 0x1fa27cf8U, 0xc4ac5665U,
    0xf4292244U, 0x432aff97U, 0xab9423a7U, 0xfc93a039U, 0x655b59c3U, 0x8f0ccc92U, 0xffeff47dU, 0x85845dd1U,
    0x6fa87e4fU, 0xfe2ce6e0U, 0xa3014314U, 0x4e0811a1U, 0xf7537e82U, 0xbd3af235U, 0x2ad7d2bbU, 0xeb86d391U,
};
static const uint32_t bc_sha256_k[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};
static const uint32_t bc_sha256_iv[8] = {
    0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU, 0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
};
static const uint64_t bc_sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};
static const uint64_t bc_sha512_iv[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};
static const uint64_t bc_sha384_iv[8] = {
    0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
    0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL, 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL,
};

enum { BC_MD5, BC_SHA1, BC_SHA256, BC_SHA384, BC_SHA512 };
typedef struct { const char *name; uint32_t digest, block; } bc_alg;
static const bc_alg bc_algs[] = {
    {"MD5", 16, 64}, {"SHA1", 20, 64}, {"SHA256", 32, 64},
    {"SHA384", 48, 128}, {"SHA512", 64, 128}
};

typedef struct {
    int alg;
    uint64_t h[8];
    uint64_t bytes;
    uint8_t buf[128];
    uint32_t used;
} bc_state;

enum { BC_FREE, BC_PROVIDER, BC_HASH };
typedef struct {
    uintptr_t id;
    int kind, alg, hmac, reusable, finished;
    bc_state state;
    uint8_t ipad[128], opad[128];
} bc_object;

static bc_object bc_objects[BC_MAX_HANDLES];
static uintptr_t bc_serial = 0x10000000;

static void bc_wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
}

static void bc_release_all(void) { bc_wipe(bc_objects, sizeof bc_objects); }

static uint32_t bc_rol32(uint32_t x, unsigned n) { return (x << n) | (x >> (32 - n)); }
static uint32_t bc_ror32(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
static uint64_t bc_ror64(uint64_t x, unsigned n) { return (x >> n) | (x << (64 - n)); }

static void bc_compress(bc_state *s, const uint8_t *b)
{
    if (s->alg == BC_MD5) {
        static const unsigned shift[4][4] = {
            {7, 12, 17, 22}, {5, 9, 14, 20}, {4, 11, 16, 23}, {6, 10, 15, 21}
        };
        uint32_t m[16];
        for (unsigned i = 0; i < 16; i++)
            m[i] = (uint32_t)b[4*i] | (uint32_t)b[4*i+1] << 8 |
                   (uint32_t)b[4*i+2] << 16 | (uint32_t)b[4*i+3] << 24;
        uint32_t a = (uint32_t)s->h[0], bb = (uint32_t)s->h[1];
        uint32_t c = (uint32_t)s->h[2], d = (uint32_t)s->h[3];
        for (unsigned i = 0; i < 64; i++) {
            uint32_t f; unsigned g;
            if (i < 16) { f = (bb & c) | (~bb & d); g = i; }
            else if (i < 32) { f = (d & bb) | (~d & c); g = (5*i + 1) % 16; }
            else if (i < 48) { f = bb ^ c ^ d; g = (3*i + 5) % 16; }
            else { f = c ^ (bb | ~d); g = (7*i) % 16; }
            uint32_t t = d;
            d = c; c = bb;
            bb = bb + bc_rol32(a + f + bc_md5_k[i] + m[g], shift[i/16][i%4]);
            a = t;
        }
        s->h[0] = (uint32_t)s->h[0] + a;
        s->h[1] = (uint32_t)s->h[1] + bb;
        s->h[2] = (uint32_t)s->h[2] + c;
        s->h[3] = (uint32_t)s->h[3] + d;
        bc_wipe(m, sizeof m);
    } else if (s->alg == BC_SHA1 || s->alg == BC_SHA256) {
        uint32_t w[80];
        for (unsigned i = 0; i < 16; i++)
            w[i] = (uint32_t)b[4*i] << 24 | (uint32_t)b[4*i+1] << 16 |
                   (uint32_t)b[4*i+2] << 8 | (uint32_t)b[4*i+3];
        if (s->alg == BC_SHA1) {
            for (unsigned i = 16; i < 80; i++)
                w[i] = bc_rol32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
            uint32_t a=(uint32_t)s->h[0], bb=(uint32_t)s->h[1], c=(uint32_t)s->h[2];
            uint32_t d=(uint32_t)s->h[3], e=(uint32_t)s->h[4];
            for (unsigned i = 0; i < 80; i++) {
                uint32_t f, k;
                if (i < 20) { f=(bb & c) | (~bb & d); k=0x5a827999U; }
                else if (i < 40) { f=bb ^ c ^ d; k=0x6ed9eba1U; }
                else if (i < 60) { f=(bb & c) | (bb & d) | (c & d); k=0x8f1bbcdcU; }
                else { f=bb ^ c ^ d; k=0xca62c1d6U; }
                uint32_t t=bc_rol32(a,5)+f+e+k+w[i];
                e=d; d=c; c=bc_rol32(bb,30); bb=a; a=t;
            }
            s->h[0]=(uint32_t)s->h[0]+a; s->h[1]=(uint32_t)s->h[1]+bb;
            s->h[2]=(uint32_t)s->h[2]+c; s->h[3]=(uint32_t)s->h[3]+d;
            s->h[4]=(uint32_t)s->h[4]+e;
        } else {
            for (unsigned i = 16; i < 64; i++) {
                uint32_t x=w[i-15], y=w[i-2];
                uint32_t s0=bc_ror32(x,7)^bc_ror32(x,18)^(x>>3);
                uint32_t s1=bc_ror32(y,17)^bc_ror32(y,19)^(y>>10);
                w[i]=w[i-16]+s0+w[i-7]+s1;
            }
            uint32_t a=(uint32_t)s->h[0], bb=(uint32_t)s->h[1], c=(uint32_t)s->h[2], d=(uint32_t)s->h[3];
            uint32_t e=(uint32_t)s->h[4], f=(uint32_t)s->h[5], g=(uint32_t)s->h[6], h=(uint32_t)s->h[7];
            for (unsigned i=0;i<64;i++) {
                uint32_t s1=bc_ror32(e,6)^bc_ror32(e,11)^bc_ror32(e,25);
                uint32_t ch=(e & f)^(~e & g);
                uint32_t t1=h+s1+ch+bc_sha256_k[i]+w[i];
                uint32_t s0=bc_ror32(a,2)^bc_ror32(a,13)^bc_ror32(a,22);
                uint32_t maj=(a & bb)^(a & c)^(bb & c);
                uint32_t t2=s0+maj;
                h=g; g=f; f=e; e=d+t1; d=c; c=bb; bb=a; a=t1+t2;
            }
            uint32_t out[8]={a,bb,c,d,e,f,g,h};
            for (unsigned i=0;i<8;i++) s->h[i]=(uint32_t)s->h[i]+out[i];
            bc_wipe(out,sizeof out);
        }
        bc_wipe(w,sizeof w);
    } else {
        uint64_t w[80];
        for (unsigned i=0;i<16;i++) {
            w[i]=0;
            for (unsigned j=0;j<8;j++) w[i]=(w[i]<<8)|b[8*i+j];
        }
        for (unsigned i=16;i<80;i++) {
            uint64_t x=w[i-15], y=w[i-2];
            uint64_t s0=bc_ror64(x,1)^bc_ror64(x,8)^(x>>7);
            uint64_t s1=bc_ror64(y,19)^bc_ror64(y,61)^(y>>6);
            w[i]=w[i-16]+s0+w[i-7]+s1;
        }
        uint64_t a=s->h[0], bb=s->h[1], c=s->h[2], d=s->h[3];
        uint64_t e=s->h[4], f=s->h[5], g=s->h[6], h=s->h[7];
        for (unsigned i=0;i<80;i++) {
            uint64_t s1=bc_ror64(e,14)^bc_ror64(e,18)^bc_ror64(e,41);
            uint64_t ch=(e & f)^(~e & g);
            uint64_t t1=h+s1+ch+bc_sha512_k[i]+w[i];
            uint64_t s0=bc_ror64(a,28)^bc_ror64(a,34)^bc_ror64(a,39);
            uint64_t maj=(a & bb)^(a & c)^(bb & c);
            uint64_t t2=s0+maj;
            h=g; g=f; f=e; e=d+t1; d=c; c=bb; bb=a; a=t1+t2;
        }
        s->h[0]+=a; s->h[1]+=bb; s->h[2]+=c; s->h[3]+=d;
        s->h[4]+=e; s->h[5]+=f; s->h[6]+=g; s->h[7]+=h;
        bc_wipe(w,sizeof w);
    }
}

static void bc_init(bc_state *s, int alg)
{
    memset(s,0,sizeof *s);
    s->alg=alg;
    if (alg==BC_MD5 || alg==BC_SHA1) {
        s->h[0]=0x67452301U; s->h[1]=0xefcdab89U;
        s->h[2]=0x98badcfeU; s->h[3]=0x10325476U;
        s->h[4]=0xc3d2e1f0U;
    } else if (alg==BC_SHA256) {
        for (unsigned i=0;i<8;i++) s->h[i]=bc_sha256_iv[i];
    } else if (alg==BC_SHA384) {
        memcpy(s->h,bc_sha384_iv,sizeof s->h);
    } else {
        memcpy(s->h,bc_sha512_iv,sizeof s->h);
    }
}

static void bc_update(bc_state *s, const uint8_t *data, size_t n)
{
    uint32_t block=bc_algs[s->alg].block;
    s->bytes += n;
    while (n) {
        size_t take=block-s->used;
        if (take>n) take=n;
        memcpy(s->buf+s->used,data,take);
        s->used+=(uint32_t)take; data+=take; n-=take;
        if (s->used==block) { bc_compress(s,s->buf); s->used=0; }
    }
}

static void bc_final(bc_state *s, uint8_t *out)
{
    uint32_t block=bc_algs[s->alg].block;
    uint32_t lenbytes=block==128 ? 16 : 8;
    uint64_t bits=s->bytes*8;
    s->buf[s->used++]=0x80;
    if (s->used>block-lenbytes) {
        memset(s->buf+s->used,0,block-s->used);
        bc_compress(s,s->buf); s->used=0;
    }
    memset(s->buf+s->used,0,block-s->used);
    for (unsigned i=0;i<8;i++) {
        if (s->alg==BC_MD5) s->buf[block-8+i]=(uint8_t)(bits>>(8*i));
        else s->buf[block-1-i]=(uint8_t)(bits>>(8*i));
    }
    bc_compress(s,s->buf);
    uint32_t digest=bc_algs[s->alg].digest;
    for (uint32_t i=0;i<digest;i++) {
        if (s->alg==BC_MD5) out[i]=(uint8_t)(s->h[i/4]>>(8*(i%4)));
        else if (block==128) out[i]=(uint8_t)(s->h[i/8]>>(8*(7-i%8)));
        else out[i]=(uint8_t)(s->h[i/4]>>(8*(3-i%4)));
    }
}

/* SHA-256 of a whole buffer, for the loader's pre-run gate hash check (main.c). */
void win32_sha256(const void *data, size_t n, uint8_t out[32])
{
    bc_state s;
    bc_init(&s, BC_SHA256);
    bc_update(&s, (const uint8_t *)data, n);
    bc_final(&s, out);
    bc_wipe(&s, sizeof s);
}

static int bc_wide_eq(const uint16_t *w, const char *s)
{
    if (!w) return 0;
    size_t i=0;
    for (;s[i];i++) if (w[i]!=(unsigned char)s[i]) return 0;
    return w[i]==0;
}

static bc_object *bc_find(HANDLE h, int kind)
{
    uintptr_t id=(uintptr_t)h;
    if (!id) return NULL;
    for (size_t i=0;i<BC_MAX_HANDLES;i++)
        if (bc_objects[i].kind!=BC_FREE && bc_objects[i].id==id &&
            (!kind || bc_objects[i].kind==kind)) return &bc_objects[i];
    return NULL;
}

static bc_object *bc_alloc(int kind)
{
    if (!wcos_register_cleanup() || bc_serial>=UINTPTR_MAX-16) return NULL;
    for (size_t i=0;i<BC_MAX_HANDLES;i++) {
        if (bc_objects[i].kind==BC_FREE) {
            memset(&bc_objects[i],0,sizeof bc_objects[i]);
            bc_serial+=16;
            bc_objects[i].id=bc_serial;
            bc_objects[i].kind=kind;
            return &bc_objects[i];
        }
    }
    return NULL;
}

static WINAPI BC_STATUS bc_BCryptOpenAlgorithmProvider(HANDLE *out, const uint16_t *alg,
                                                       const uint16_t *impl, DWORD flags)
{
    TH_GUARD;
    if (!out) return BC_INVALID_PARAMETER;
    *out=NULL;
    if (!alg) return BC_INVALID_PARAMETER;
    if (flags & ~BC_HMAC_FLAG) return BC_NOT_SUPPORTED;
    if (impl && !bc_wide_eq(impl,"Microsoft Primitive Provider")) return BC_NOT_FOUND;
    int found=-1;
    for (int i=0;i<(int)(sizeof bc_algs/sizeof bc_algs[0]);i++)
        if (bc_wide_eq(alg,bc_algs[i].name)) found=i;
    if (found<0) return BC_NOT_FOUND;
    bc_object *o=bc_alloc(BC_PROVIDER);
    if (!o) return BC_NO_MEMORY;
    o->alg=found; o->hmac=(flags & BC_HMAC_FLAG)!=0;
    *out=(HANDLE)o->id;
    return BC_SUCCESS;
}

static WINAPI BC_STATUS bc_BCryptCloseAlgorithmProvider(HANDLE h, DWORD flags)
{
    TH_GUARD;
    bc_object *o=bc_find(h,BC_PROVIDER);
    if (!o) return BC_INVALID_HANDLE;
    if (flags) return BC_INVALID_PARAMETER;
    bc_wipe(o,sizeof *o);
    return BC_SUCCESS;
}

static void bc_hash_reset(bc_object *o)
{
    bc_init(&o->state,o->alg);
    if (o->hmac) bc_update(&o->state,o->ipad,bc_algs[o->alg].block);
    o->finished=0;
}

static WINAPI BC_STATUS bc_BCryptCreateHash(HANDLE alg, HANDLE *out, uint8_t *object, DWORD object_len,
                                            uint8_t *secret, DWORD secret_len, DWORD flags)
{
    TH_GUARD;
    if (!out) return BC_INVALID_PARAMETER;
    *out=NULL;
    bc_object *p=bc_find(alg,BC_PROVIDER);
    if (!p) return BC_INVALID_HANDLE;
    if (flags & ~BC_REUSABLE_FLAG) return BC_NOT_SUPPORTED;
    if ((!object && object_len) || (object && object_len<BC_OBJECT_LENGTH)) return BC_INVALID_PARAMETER;
    if (!secret && secret_len) return BC_INVALID_PARAMETER;
    if (!p->hmac && (secret || secret_len)) return BC_INVALID_PARAMETER;

    bc_object *o=bc_alloc(BC_HASH);
    if (!o) return BC_NO_MEMORY;
    o->alg=p->alg; o->hmac=p->hmac; o->reusable=(flags & BC_REUSABLE_FLAG)!=0;
    if (o->hmac) {
        uint8_t key[128]={0};
        uint32_t block=bc_algs[o->alg].block;
        if (secret_len>block) {
            bc_state t;
            bc_init(&t,o->alg);
            bc_update(&t,secret,secret_len);
            bc_final(&t,key);
            bc_wipe(&t,sizeof t);
        } else if (secret_len) memcpy(key,secret,secret_len);
        for (uint32_t i=0;i<block;i++) {
            o->ipad[i]=key[i]^0x36;
            o->opad[i]=key[i]^0x5c;
        }
        bc_wipe(key,sizeof key);
    }
    bc_hash_reset(o);
    *out=(HANDLE)o->id;
    return BC_SUCCESS;
}

static WINAPI BC_STATUS bc_BCryptHashData(HANDLE h, uint8_t *input, DWORD len, DWORD flags)
{
    TH_GUARD;
    bc_object *o=bc_find(h,BC_HASH);
    if (!o || o->finished) return BC_INVALID_HANDLE;
    if (flags) return BC_INVALID_PARAMETER;
    if (!input && len) return BC_INVALID_PARAMETER;
    if (len) bc_update(&o->state,input,len);
    return BC_SUCCESS;
}

static WINAPI BC_STATUS bc_BCryptFinishHash(HANDLE h, uint8_t *out, DWORD len, DWORD flags)
{
    TH_GUARD;
    bc_object *o=bc_find(h,BC_HASH);
    if (!o || o->finished) return BC_INVALID_HANDLE;
    if (flags || !out || len!=bc_algs[o->alg].digest) return BC_INVALID_PARAMETER;
    uint8_t digest[64];
    bc_final(&o->state,digest);
    if (o->hmac) {
        bc_state outer;
        bc_init(&outer,o->alg);
        bc_update(&outer,o->opad,bc_algs[o->alg].block);
        bc_update(&outer,digest,len);
        bc_final(&outer,digest);
        bc_wipe(&outer,sizeof outer);
    }
    memcpy(out,digest,len);
    bc_wipe(digest,sizeof digest);
    if (o->reusable) bc_hash_reset(o);
    else {
        o->finished=1;
        bc_wipe(&o->state,sizeof o->state);
        bc_wipe(o->ipad,sizeof o->ipad);
        bc_wipe(o->opad,sizeof o->opad);
    }
    return BC_SUCCESS;
}

static WINAPI BC_STATUS bc_BCryptDestroyHash(HANDLE h)
{
    TH_GUARD;
    bc_object *o=bc_find(h,BC_HASH);
    if (!o) return BC_INVALID_HANDLE;
    bc_wipe(o,sizeof *o);
    return BC_SUCCESS;
}

static WINAPI BC_STATUS bc_BCryptGetProperty(HANDLE h, const uint16_t *prop, uint8_t *out,
                                             DWORD len, DWORD *result, DWORD flags)
{
    TH_GUARD;
    if (result) *result=0;
    bc_object *o=bc_find(h,0);
    if (!o) return BC_INVALID_HANDLE;
    if (!prop || !result || flags) return BC_INVALID_PARAMETER;
    uint8_t value[64]={0};
    DWORD size=4, number=0;
    if (bc_wide_eq(prop,"ObjectLength")) number=BC_OBJECT_LENGTH;
    else if (bc_wide_eq(prop,"HashDigestLength")) number=bc_algs[o->alg].digest;
    else if (bc_wide_eq(prop,"AlgorithmName")) {
        const char *name=bc_algs[o->alg].name;
        size=(DWORD)((strlen(name)+1)*2);
        for (size_t i=0;name[i];i++) value[2*i]=(uint8_t)name[i];
    } else return BC_NOT_SUPPORTED;
    if (!bc_wide_eq(prop,"AlgorithmName")) memcpy(value,&number,4);
    *result=size;
    if (!out && !len) return BC_SUCCESS;
    if (!out) { *result=0; return BC_INVALID_PARAMETER; }
    if (len<size) return BC_BUFFER_TOO_SMALL;
    memcpy(out,value,size);
    return BC_SUCCESS;
}

/* ---------------- memory bitmaps and msimg32.dll drawing ----------------
 * API (accessed 2026-12-27):
 * https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-gradientfill
 * https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-alphablend
 * https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-createdibsection
 * Only 32-bit uncompressed memory bitmaps are supported; there is no display DC. */
#define GD_MAX_OBJECTS 64
#define GD_MAX_BYTES (64U * 1024U * 1024U)
#define GD_DEFAULT_BITMAP ((HANDLE)(uintptr_t)0x50)
#define GD_DC 1
#define GD_BITMAP 2
#define ERROR_NOT_SUPPORTED 50

typedef struct {
    int kind;
    uintptr_t id;
    int32_t width, height;
    int top_down;
    uint8_t *pixels;
    size_t bytes;
    uintptr_t bitmap; /* selected bitmap for a DC */
} gd_object;

static gd_object gd_objects[GD_MAX_OBJECTS];
static uintptr_t gd_serial = 0x20000000;

static void gd_release_all(void)
{
    for (size_t i = 0; i < GD_MAX_OBJECTS; i++) free(gd_objects[i].pixels);
    memset(gd_objects, 0, sizeof gd_objects);
}

static gd_object *gd_find_id(uintptr_t id, int kind)
{
    if (!id) return NULL;
    for (size_t i = 0; i < GD_MAX_OBJECTS; i++)
        if (gd_objects[i].kind == kind && gd_objects[i].id == id) return &gd_objects[i];
    return NULL;
}

static gd_object *gd_find(HANDLE h, int kind) { return gd_find_id((uintptr_t)h, kind); }

static gd_object *gd_alloc(int kind)
{
    if (!wcos_register_cleanup() || gd_serial >= UINTPTR_MAX - 16) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    for (size_t i = 0; i < GD_MAX_OBJECTS; i++) {
        if (!gd_objects[i].kind) {
            memset(&gd_objects[i], 0, sizeof gd_objects[i]);
            gd_serial += 16;
            gd_objects[i].id = gd_serial;
            gd_objects[i].kind = kind;
            return &gd_objects[i];
        }
    }
    g_last_error = ERROR_NOT_ENOUGH_MEMORY;
    return NULL;
}

static gd_object *gd_surface(HANDLE h)
{
    gd_object *dc = gd_find(h, GD_DC);
    if (!dc) { g_last_error = ERROR_INVALID_HANDLE; return NULL; }
    gd_object *b = gd_find_id(dc->bitmap, GD_BITMAP);
    if (!b) g_last_error = ERROR_INVALID_HANDLE;
    return b;
}

static uint8_t *gd_pixel(gd_object *b, int64_t x, int64_t y)
{
    int64_t row = b->top_down ? y : (int64_t)b->height - 1 - y;
    return b->pixels + ((size_t)row * (size_t)b->width + (size_t)x) * 4;
}

typedef struct {
    DWORD size;
    int32_t width, height;
    uint16_t planes, bit_count;
    DWORD compression, size_image;
    int32_t x_ppm, y_ppm;
    DWORD clr_used, clr_important;
} gd_bitmap_header;

static WINAPI HANDLE gd_CreateCompatibleDC(HANDLE h)
{
    TH_GUARD;
    if (h && !gd_find(h, GD_DC)) { g_last_error = ERROR_INVALID_HANDLE; return NULL; }
    gd_object *dc = gd_alloc(GD_DC);
    return dc ? (HANDLE)dc->id : NULL;
}

static WINAPI HANDLE gd_CreateDIBSection(HANDLE h, const gd_bitmap_header *info, unsigned usage,
                                         void **bits, HANDLE section, DWORD offset)
{
    TH_GUARD;
    if (bits) *bits = NULL;
    if (h && !gd_find(h, GD_DC)) { g_last_error = ERROR_INVALID_HANDLE; return NULL; }
    if (!info || !bits) { g_last_error = ERROR_INVALID_PARAMETER; return NULL; }
    if (info->size != sizeof(gd_bitmap_header) || info->width <= 0 || info->height == 0 ||
        info->height == INT32_MIN || info->planes != 1) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return NULL;
    }
    if (info->bit_count != 32 || info->compression != 0 || usage != 0 || section || offset) {
        g_last_error = ERROR_NOT_SUPPORTED;
        return NULL;
    }
    uint64_t w = (uint64_t)info->width;
    uint64_t ht = info->height < 0 ? (uint64_t)(-(int64_t)info->height) : (uint64_t)info->height;
    size_t used = 0;
    for (size_t i = 0; i < GD_MAX_OBJECTS; i++)
        if (gd_objects[i].kind == GD_BITMAP) used += gd_objects[i].bytes;
    if (w > GD_MAX_BYTES / 4 || ht > GD_MAX_BYTES / (w * 4) ||
        w * ht * 4 > GD_MAX_BYTES - used) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    size_t bytes = (size_t)(w * ht * 4);
    gd_object *b = gd_alloc(GD_BITMAP);
    if (!b) return NULL;
    b->pixels = calloc(1, bytes);
    if (!b->pixels) {
        memset(b, 0, sizeof *b);
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    b->width = (int32_t)w;
    b->height = (int32_t)ht;
    b->top_down = info->height < 0;
    b->bytes = bytes;
    *bits = b->pixels;
    return (HANDLE)b->id;
}

static WINAPI HANDLE gd_SelectObject(HANDLE hdc, HANDLE object)
{
    TH_GUARD;
    gd_object *dc = gd_find(hdc, GD_DC);
    if (!dc) { g_last_error = ERROR_INVALID_HANDLE; return NULL; }
    uintptr_t next = 0;
    if (object != GD_DEFAULT_BITMAP) {
        gd_object *b = gd_find(object, GD_BITMAP);
        if (!b) { g_last_error = ERROR_INVALID_HANDLE; return NULL; }
        for (size_t i = 0; i < GD_MAX_OBJECTS; i++) {
            gd_object *other = &gd_objects[i];
            if (other != dc && other->kind == GD_DC && other->bitmap == b->id) {
                g_last_error = ERROR_INVALID_PARAMETER;
                return NULL;
            }
        }
        next = b->id;
    }
    HANDLE previous = dc->bitmap ? (HANDLE)dc->bitmap : GD_DEFAULT_BITMAP;
    dc->bitmap = next;
    return previous;
}

static WINAPI BOOL gd_DeleteDC(HANDLE hdc)
{
    TH_GUARD;
    gd_object *dc = gd_find(hdc, GD_DC);
    if (!dc) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    memset(dc, 0, sizeof *dc);
    return 1;
}

static WINAPI BOOL gd_DeleteObject(HANDLE object)
{
    TH_GUARD;
    if (object == GD_DEFAULT_BITMAP) return 1;
    gd_object *b = gd_find(object, GD_BITMAP);
    if (!b) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    for (size_t i = 0; i < GD_MAX_OBJECTS; i++) {
        if (gd_objects[i].kind == GD_DC && gd_objects[i].bitmap == b->id) {
            g_last_error = ERROR_INVALID_PARAMETER;
            return 0;
        }
    }
    free(b->pixels);
    memset(b, 0, sizeof *b);
    return 1;
}

typedef struct {
    int32_t x, y;
    uint16_t red, green, blue, alpha;
} gd_vertex;

static int64_t gd_min(int64_t a, int64_t b) { return a < b ? a : b; }
static int64_t gd_max(int64_t a, int64_t b) { return a > b ? a : b; }

static __int128 gd_edge(const gd_vertex *a, const gd_vertex *b, int64_t x, int64_t y)
{
    return ((__int128)b->x - a->x) * ((__int128)y - a->y) -
           ((__int128)b->y - a->y) * ((__int128)x - a->x);
}

static uint16_t gd_channel(const gd_vertex *v, int c)
{
    return c == 0 ? v->blue : c == 1 ? v->green : v->red;
}

static WINAPI BOOL mi_GradientFill(HANDLE hdc, gd_vertex *vertices, DWORD nvertex,
                                   void *mesh, DWORD nmesh, DWORD mode)
{
    TH_GUARD;
    gd_object *dst = gd_surface(hdc);
    if (!dst) return 0;
    if (!vertices || !mesh || !nvertex || !nmesh || mode > 2) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    size_t stride = mode == 2 ? 12 : 8;
    /* Validate the whole mesh before changing any pixel. */
    for (DWORD i = 0; i < nmesh; i++) {
        DWORD idx[3] = {0, 0, 0};
        memcpy(idx, (const uint8_t *)mesh + (size_t)i * stride, stride);
        for (size_t j = 0; j < stride / 4; j++) {
            if (idx[j] >= nvertex) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
        }
        const gd_vertex *a = &vertices[idx[0]], *b = &vertices[idx[1]];
        if (mode == 2) {
            const gd_vertex *c = &vertices[idx[2]];
            if (gd_edge(a, b, c->x, c->y) == 0) {
                g_last_error = ERROR_INVALID_PARAMETER;
                return 0;
            }
        } else if (a->x == b->x || a->y == b->y) {
            g_last_error = ERROR_INVALID_PARAMETER;
            return 0;
        }
    }

    for (DWORD i = 0; i < nmesh; i++) {
        DWORD idx[3] = {0, 0, 0};
        memcpy(idx, (const uint8_t *)mesh + (size_t)i * stride, stride);
        const gd_vertex *a = &vertices[idx[0]], *b = &vertices[idx[1]];
        const gd_vertex *c = mode == 2 ? &vertices[idx[2]] : b;
        int64_t left = gd_min(a->x, gd_min(b->x, c->x));
        int64_t right = gd_max(a->x, gd_max(b->x, c->x));
        int64_t top = gd_min(a->y, gd_min(b->y, c->y));
        int64_t bottom = gd_max(a->y, gd_max(b->y, c->y));
        if (mode == 2) { right++; bottom++; } /* include triangle boundary vertices */
        left = gd_max(left, 0); top = gd_max(top, 0);
        right = gd_min(right, dst->width); bottom = gd_min(bottom, dst->height);
        __int128 area = mode == 2 ? gd_edge(a, b, c->x, c->y) : 0;

        for (int64_t y = top; y < bottom; y++) {
            for (int64_t x = left; x < right; x++) {
                uint8_t *p = gd_pixel(dst, x, y);
                if (mode == 2) {
                    __int128 w0 = gd_edge(b, c, x, y);
                    __int128 w1 = gd_edge(c, a, x, y);
                    __int128 w2 = gd_edge(a, b, x, y);
                    __int128 total = area;
                    if (total < 0) { total = -total; w0 = -w0; w1 = -w1; w2 = -w2; }
                    if (w0 < 0 || w1 < 0 || w2 < 0) continue;
                    for (int k = 0; k < 3; k++) {
                        __int128 v = w0 * (gd_channel(a, k) >> 8) +
                                     w1 * (gd_channel(b, k) >> 8) +
                                     w2 * (gd_channel(c, k) >> 8);
                        p[k] = (uint8_t)(v / total);
                    }
                } else {
                    int64_t start = mode == 0 ? a->x : a->y;
                    int64_t end = mode == 0 ? b->x : b->y;
                    int64_t pos = mode == 0 ? x : y;
                    int64_t num = pos - start, den = end - start;
                    if (den < 0) { num = -num; den = -den; }
                    for (int k = 0; k < 3; k++) {
                        int64_t c0 = gd_channel(a, k) >> 8, c1 = gd_channel(b, k) >> 8;
                        p[k] = (uint8_t)((c0 * (den - num) + c1 * num) / den);
                    }
                }
                p[3] = 255;
            }
        }
    }
    return 1;
}

typedef struct {
    uint8_t op, flags, constant_alpha, alpha_format;
} gd_blend;

static WINAPI BOOL mi_AlphaBlend(HANDLE hdc_dst, int xdst, int ydst, int wdst, int hdst,
                                 HANDLE hdc_src, int xsrc, int ysrc, int wsrc, int hsrc,
                                 gd_blend blend)
{
    TH_GUARD;
    gd_object *dst = gd_surface(hdc_dst);
    if (!dst) return 0;
    gd_object *src = gd_surface(hdc_src);
    if (!src) return 0;
    if (wdst <= 0 || hdst <= 0 || wsrc <= 0 || hsrc <= 0 ||
        blend.op != 0 || blend.flags != 0 || (blend.alpha_format & ~1u) != 0 ||
        xsrc < 0 || ysrc < 0 ||
        (int64_t)xsrc + wsrc > src->width || (int64_t)ysrc + hsrc > src->height) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }

    int per_pixel = blend.alpha_format == 1;
    if (per_pixel) {
        for (int64_t y = ysrc; y < (int64_t)ysrc + hsrc; y++) {
            for (int64_t x = xsrc; x < (int64_t)xsrc + wsrc; x++) {
                const uint8_t *s = gd_pixel(src, x, y);
                if (s[0] > s[3] || s[1] > s[3] || s[2] > s[3]) {
                    g_last_error = ERROR_INVALID_PARAMETER;
                    return 0;
                }
            }
        }
    }

    int64_t left = gd_max(xdst, 0), top = gd_max(ydst, 0);
    int64_t right = gd_min((int64_t)xdst + wdst, dst->width);
    int64_t bottom = gd_min((int64_t)ydst + hdst, dst->height);
    if (left >= right || top >= bottom) return 1; /* fully clipped */

    uint8_t *snapshot = NULL;
    if (src == dst) {
        snapshot = malloc(src->bytes);
        if (!snapshot) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; return 0; }
        memcpy(snapshot, src->pixels, src->bytes);
    }
    gd_object source = *src;
    if (snapshot) source.pixels = snapshot;

    for (int64_t y = top; y < bottom; y++) {
        int64_t sy = ysrc + (y - ydst) * hsrc / hdst;
        for (int64_t x = left; x < right; x++) {
            int64_t sx = xsrc + (x - xdst) * wsrc / wdst;
            const uint8_t *s = gd_pixel(&source, sx, sy);
            uint8_t *d = gd_pixel(dst, x, y);
            uint32_t sa = per_pixel ? s[3] : 255;
            uint32_t inverse = 65025u - sa * blend.constant_alpha;
            for (int k = 0; k < 4; k++) {
                uint32_t sc = k == 3 ? sa : s[k];
                uint32_t value = (sc * blend.constant_alpha * 255u + d[k] * inverse + 32512u) / 65025u;
                d[k] = (uint8_t)(value > 255 ? 255 : value);
            }
        }
    }
    free(snapshot);
    return 1;
}

/* Private in-memory registry for the diagnostic loader. Nothing is written to disk
 * or shared with Wine. All entries are released at the start and end of each run. */
#define REG_FILE_NOT_FOUND 2
#define REG_ACCESS_DENIED 5
#define REG_MORE_DATA 234
#define REG_MAX_BYTES (64U * 1024U * 1024U)

typedef struct reg_value {
    struct reg_value *next;
    uint16_t *name;
    DWORD type, size;
    uint8_t *data;
} reg_value;

typedef struct reg_key {
    struct reg_key *parent, *child, *next;
    uint16_t *name;
    DWORD root;
    reg_value *values;
} reg_key;

static reg_key *g_reg_roots;
static size_t g_reg_bytes;
static const uint16_t reg_empty[1] = {0};

static void reg_free_value(reg_value *v)
{
    free(v->name);
    free(v->data);
    free(v);
}

static size_t reg_len(const uint16_t *s);

static size_t reg_key_cost(reg_key *top)
{
    size_t total = 0;
    reg_key *k = top;
    for (;;) {
        total += sizeof *k + (reg_len(k->name) + 1) * sizeof(uint16_t);
        for (const reg_value *v = k->values; v; v = v->next)
            total += sizeof *v + (reg_len(v->name) + 1) * sizeof(uint16_t) + v->size;
        if (k->child) { k = k->child; continue; }
        while (k != top && !k->next) k = k->parent;
        if (k == top) break;
        k = k->next;
    }
    return total;
}

/* Frees a detached subtree iteratively so deep key paths cannot exhaust the stack. */
static void reg_free_key(reg_key *k)
{
    reg_key *pending = k;
    k->next = NULL;
    while (pending) {
        reg_key *cur = pending;
        pending = cur->next;
        while (cur->child) {
            reg_key *c = cur->child;
            cur->child = c->next;
            c->next = pending;
            pending = c;
        }
        while (cur->values) {
            reg_value *v = cur->values;
            cur->values = v->next;
            reg_free_value(v);
        }
        free(cur->name);
        free(cur);
    }
}

static void reg_release_all(void)
{
    while (g_reg_roots) {
        reg_key *k = g_reg_roots;
        g_reg_roots = k->next;
        reg_free_key(k);
    }
    g_reg_bytes = 0;
}

static size_t reg_len(const uint16_t *s)
{
    size_t n = 0;
    if (s) while (s[n]) n++;
    return n;
}

static uint16_t *reg_dup(const uint16_t *s, size_t n)
{
    uint16_t *p = malloc((n + 1) * sizeof *p);
    if (!p) return NULL;
    if (n) memcpy(p, s, n * sizeof *p);
    p[n] = 0;
    return p;
}

static int reg_equal(const uint16_t *a, const uint16_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (!a[i] || shl_search_fold(a[i]) != shl_search_fold(b[i])) return 0;
    return a[n] == 0;
}

static int32_t reg_root_id(HANDLE h, DWORD *id)
{
    uintptr_t v = (uintptr_t)h;
    uintptr_t hi = v >> 32;
    uint32_t lo = (uint32_t)v;
    if (hi != 0 && hi != 0xffffffffU) return ERROR_INVALID_HANDLE;
    switch (lo) {
    case 0x80000000U: /* HKEY_CLASSES_ROOT */
    case 0x80000001U: /* HKEY_CURRENT_USER */
    case 0x80000002U: /* HKEY_LOCAL_MACHINE */
    case 0x80000003U: /* HKEY_USERS */
    case 0x80000005U: /* HKEY_CURRENT_CONFIG */
    case 0x80000007U: /* HKEY_CURRENT_USER_LOCAL_SETTINGS */
        *id = lo;
        return 0;
    default:
        return ERROR_INVALID_HANDLE;
    }
}

static void reg_unlink_key(reg_key *k)
{
    reg_key **p = k->parent ? &k->parent->child : &g_reg_roots;
    while (*p && *p != k) p = &(*p)->next;
    if (*p) *p = k->next;
}

/* Finds a key below a predefined root. If create is set, missing keys are created
 * and *created receives the topmost new key so a later failure can roll back. */
static int32_t reg_find(HANDLE h, const uint16_t *sub, int create, reg_key **out, reg_key **created)
{
    DWORD id;
    int32_t rc = reg_root_id(h, &id);
    if (created) *created = NULL;
    if (rc) return rc;
    if (!sub) sub = reg_empty;

    size_t len = 0;
    for (;;) {
        size_t start = len;
        while (sub[len] && sub[len] != '\\') {
            len++;
            if (len - start > 255) return ERROR_INVALID_PARAMETER;
        }
        if (len == start && sub[len] == '\\') return ERROR_INVALID_PARAMETER;
        if (!sub[len]) break;
        len++;
        if (len > 16384) return ERROR_INVALID_PARAMETER;
    }

    reg_key *k = g_reg_roots;
    while (k && k->root != id) k = k->next;
    if (!k) {
        if (!create) return REG_FILE_NOT_FOUND;
        if (!wcos_register_cleanup()) return ERROR_NOT_ENOUGH_MEMORY;
        k = calloc(1, sizeof *k);
        if (!k) return ERROR_NOT_ENOUGH_MEMORY;
        k->name = reg_dup(reg_empty, 0);
        if (!k->name) { free(k); return ERROR_NOT_ENOUGH_MEMORY; }
        k->root = id;
        k->next = g_reg_roots;
        g_reg_roots = k;
        g_reg_bytes += sizeof *k + sizeof(uint16_t);
    }

    for (size_t pos = 0; pos < len;) {
        size_t n = 0;
        while (sub[pos + n] && sub[pos + n] != '\\') n++;
        reg_key *c = k->child;
        while (c && !reg_equal(c->name, sub + pos, n)) c = c->next;
        if (!c) {
            if (!create) return REG_FILE_NOT_FOUND;
            size_t cost = sizeof *c + (n + 1) * sizeof(uint16_t);
            c = cost <= REG_MAX_BYTES - g_reg_bytes ? calloc(1, sizeof *c) : NULL;
            if (c) {
                c->name = reg_dup(sub + pos, n);
                if (!c->name) { free(c); c = NULL; }
            }
            if (!c) {
                if (created && *created) {
                    reg_key *top = *created;
                    g_reg_bytes -= reg_key_cost(top);
                    reg_unlink_key(top);
                    reg_free_key(top);
                    *created = NULL;
                }
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            c->parent = k;
            c->next = k->child;
            k->child = c;
            g_reg_bytes += cost;
            if (created && !*created) *created = c;
        }
        k = c;
        pos += n;
        if (pos < len && sub[pos] == '\\') pos++;
    }
    *out = k;
    return 0;
}

static reg_value *reg_find_value(reg_key *k, const uint16_t *name)
{
    if (!name) name = reg_empty;
    size_t n = reg_len(name);
    for (reg_value *v = k->values; v; v = v->next)
        if (reg_equal(v->name, name, n)) return v;
    return NULL;
}

static WINAPI int32_t shl_SHSetValueW(HANDLE h, const uint16_t *sub, const uint16_t *name,
                                      DWORD type, const void *data, DWORD size)
{
    TH_GUARD;
    if (!data && size) return ERROR_INVALID_PARAMETER;
    if (!name) name = reg_empty;
    size_t nlen = 0;
    while (name[nlen]) {
        if (++nlen > 16383) return ERROR_INVALID_PARAMETER;
    }
    if (size > REG_MAX_BYTES) return ERROR_NOT_ENOUGH_MEMORY;

    uint8_t *copy = NULL;
    if (size) {
        copy = malloc(size);
        if (!copy) return ERROR_NOT_ENOUGH_MEMORY;
        memcpy(copy, data, size);
    }
    reg_key *k = NULL, *created = NULL;
    int32_t rc = reg_find(h, sub, 1, &k, &created);
    if (rc) { free(copy); return rc; }

    reg_value *v = reg_find_value(k, name);
    if (v) {
        size_t base = g_reg_bytes - v->size;
        if (size > REG_MAX_BYTES - base) { free(copy); return ERROR_NOT_ENOUGH_MEMORY; }
        free(v->data);
        v->data = copy;
        v->size = size;
        v->type = type;
        g_reg_bytes = base + size;
        return 0;
    }

    size_t cost = sizeof(reg_value) + (nlen + 1) * sizeof(uint16_t) + size;
    if (cost <= REG_MAX_BYTES - g_reg_bytes) v = calloc(1, sizeof *v);
    if (v) {
        v->name = reg_dup(name, nlen);
        if (!v->name) { free(v); v = NULL; }
    }
    if (!v) {
        free(copy);
        if (created) {
            g_reg_bytes -= reg_key_cost(created);
            reg_unlink_key(created);
            reg_free_key(created);
        }
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    v->type = type;
    v->size = size;
    v->data = copy;
    v->next = k->values;
    k->values = v;
    g_reg_bytes += cost;
    return 0;
}

static WINAPI int32_t shl_SHGetValueW(HANDLE h, const uint16_t *sub, const uint16_t *name,
                                      DWORD *type, void *data, DWORD *size)
{
    TH_GUARD;
    if (data && !size) return ERROR_INVALID_PARAMETER;
    reg_key *k = NULL;
    int32_t rc = reg_find(h, sub, 0, &k, NULL);
    if (rc) return rc;
    reg_value *v = reg_find_value(k, name);
    if (!v) return REG_FILE_NOT_FOUND;
    DWORD capacity = size ? *size : 0;
    if (type) *type = v->type;
    if (size) *size = v->size;
    if (!data) return 0;
    if (capacity < v->size) return REG_MORE_DATA;
    if (v->size) memcpy(data, v->data, v->size);
    return 0;
}

static WINAPI int32_t shl_SHDeleteValueW(HANDLE h, const uint16_t *sub, const uint16_t *name)
{
    TH_GUARD;
    reg_key *k = NULL;
    int32_t rc = reg_find(h, sub, 0, &k, NULL);
    if (rc) return rc;
    reg_value *v = reg_find_value(k, name);
    if (!v) return REG_FILE_NOT_FOUND;
    reg_value **p = &k->values;
    while (*p != v) p = &(*p)->next;
    *p = v->next;
    g_reg_bytes -= sizeof *v + (reg_len(v->name) + 1) * sizeof(uint16_t) + v->size;
    reg_free_value(v);
    return 0;
}

static WINAPI int32_t shl_SHDeleteKeyW(HANDLE h, const uint16_t *sub)
{
    TH_GUARD;
    DWORD id;
    int32_t rc = reg_root_id(h, &id);
    if (rc) return rc;
    if (!sub || !*sub) return REG_ACCESS_DENIED;
    reg_key *k = NULL;
    rc = reg_find(h, sub, 0, &k, NULL);
    if (rc) return rc;
    if (!k->parent) return REG_ACCESS_DENIED;
    g_reg_bytes -= reg_key_cost(k);
    reg_unlink_key(k);
    reg_free_key(k);
    return 0;
}

/* URL escaping. */
#define URL_E_POINTER ((int32_t)0x80004003U)
#define URL_E_INVALIDARG ((int32_t)0x80070057U)
#define URL_E_OUTOFMEMORY ((int32_t)0x8007000EU)
#define URL_PERCENT 0x00001000U
#define URL_SEGMENT 0x00002000U
#define URL_UTF8 0x00040000U
#define URL_COMPONENT 0x00080000U
#define URL_KEEP_EXTRA 0x02000000U
#define URL_SPACES 0x04000000U
#define URL_MAX_INPUT 2084U

static int url_alpha(uint16_t c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}
static int url_digit(uint16_t c) { return c >= '0' && c <= '9'; }

static void url_emit(uint16_t *out, size_t *n, uint16_t c, int escape)
{
    static const char hex[] = "0123456789ABCDEF";
    if (escape) {
        out[(*n)++] = '%';
        out[(*n)++] = (uint16_t)hex[(c >> 4) & 15];
        out[(*n)++] = (uint16_t)hex[c & 15];
    } else {
        out[(*n)++] = c;
    }
}

/* End of the server portion, including its trailing slash, or zero if there is none. */
static size_t url_server_end(const uint16_t *s, size_t len)
{
    if (!len || !url_alpha(s[0])) return 0;
    size_t i = 1;
    while (i < len && (url_alpha(s[i]) || url_digit(s[i]) || s[i] == '+' || s[i] == '-' || s[i] == '.')) i++;
    if (i + 2 >= len || s[i] != ':' || s[i + 1] != '/' || s[i + 2] != '/') return 0;
    i += 3;
    while (i < len && s[i] != '/' && s[i] != '?' && s[i] != '#') i++;
    if (i < len && s[i] == '/') i++;
    return i;
}

static WINAPI int32_t shl_UrlEscapeW(const uint16_t *url, uint16_t *escaped, DWORD *count, DWORD flags)
{
    TH_GUARD;
    if (!url || !count) return URL_E_POINTER;
    const DWORD known = URL_PERCENT | URL_SEGMENT | URL_UTF8 | URL_COMPONENT | URL_KEEP_EXTRA | URL_SPACES;
    if (flags & ~known) return URL_E_INVALIDARG;
    if ((flags & URL_SPACES) && (flags & (URL_PERCENT | URL_SEGMENT))) return URL_E_INVALIDARG;
    if ((flags & URL_SEGMENT) && (flags & URL_KEEP_EXTRA)) return URL_E_INVALIDARG;

    size_t len = 0;
    while (url[len]) {
        if (++len > URL_MAX_INPUT) return URL_E_INVALIDARG;
    }
    /* A UTF-16 unit needs at most 9 characters when encoded as UTF-8. */
    uint16_t *tmp = malloc((len * 9 + 1) * sizeof *tmp);
    if (!tmp) return URL_E_OUTOFMEMORY;
    size_t n = 0;
    size_t server = url_server_end(url, len);
    int extra = 0;

    for (size_t i = 0; i < len; i++) {
        uint16_t c = url[i];
        if (c == '?' || c == '#') extra = 1;

        if (flags & URL_SPACES) {
            url_emit(tmp, &n, c, c == ' ' && !(extra && (flags & URL_KEEP_EXTRA)));
            continue;
        }
        if (extra && !(flags & (URL_SEGMENT | URL_COMPONENT))) {
            tmp[n++] = c;
            continue;
        }
        if (c >= 0x80 && (flags & URL_UTF8)) {
            uint32_t cp = c;
            if (c >= 0xD800 && c <= 0xDBFF) {
                if (i + 1 >= len || url[i + 1] < 0xDC00 || url[i + 1] > 0xDFFF) {
                    free(tmp);
                    return URL_E_INVALIDARG;
                }
                cp = 0x10000U + (((uint32_t)c - 0xD800U) << 10) + ((uint32_t)url[++i] - 0xDC00U);
            } else if (c >= 0xDC00 && c <= 0xDFFF) {
                free(tmp);
                return URL_E_INVALIDARG;
            }
            uint8_t b[4];
            size_t m;
            if (cp < 0x800) {
                b[0] = (uint8_t)(0xC0 | (cp >> 6));
                b[1] = (uint8_t)(0x80 | (cp & 0x3F));
                m = 2;
            } else if (cp < 0x10000) {
                b[0] = (uint8_t)(0xE0 | (cp >> 12));
                b[1] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
                b[2] = (uint8_t)(0x80 | (cp & 0x3F));
                m = 3;
            } else {
                b[0] = (uint8_t)(0xF0 | (cp >> 18));
                b[1] = (uint8_t)(0x80 | ((cp >> 12) & 0x3F));
                b[2] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
                b[3] = (uint8_t)(0x80 | (cp & 0x3F));
                m = 4;
            }
            for (size_t j = 0; j < m; j++) url_emit(tmp, &n, b[j], 1);
            continue;
        }

        int esc = 0;
        if (flags & URL_COMPONENT) {
            if (c < 0x80)
                esc = !(url_alpha(c) || url_digit(c) || c == '-' || c == '.' || c == '_' || c == '~');
        } else {
            if (c <= 0x20 || c == 0x7F) esc = 1;
            switch (c) {
            case '^': case '&': case '`': case '{': case '}': case '|':
            case ']': case '[': case '"': case '<': case '>': case '\\':
                esc = 1;
                break;
            case '%':
                esc = (flags & URL_PERCENT) && ((flags & URL_SEGMENT) || i >= server);
                break;
            case '#': case '?': case '/':
                esc = (flags & URL_SEGMENT) != 0;
                break;
            default:
                break;
            }
        }
        url_emit(tmp, &n, c, esc);
    }
    tmp[n] = 0;
    DWORD capacity = *count;
    if (!escaped || capacity < n + 1) {
        *count = (DWORD)(n + 1);
        free(tmp);
        return URL_E_POINTER;
    }
    memcpy(escaped, tmp, (n + 1) * sizeof *tmp);
    *count = (DWORD)n;
    free(tmp);
    return 0;
}

/* WinINet: the diagnostic loader is offline. Every function fails with
 * ERROR_INTERNET_DISCONNECTED and no Internet handle is ever created. */
#define WINET_DISCONNECTED 12163U

static WINAPI HANDLE net_InternetOpenW(const uint16_t *agent, DWORD access, const uint16_t *proxy,
                                       const uint16_t *bypass, DWORD flags)
{
    TH_GUARD;
    (void)agent; (void)access; (void)proxy; (void)bypass; (void)flags;
    g_last_error = WINET_DISCONNECTED;
    return NULL;
}
static WINAPI HANDLE net_InternetConnectW(HANDLE h, const uint16_t *server, uint16_t port,
                                          const uint16_t *user, const uint16_t *password,
                                          DWORD service, DWORD flags, uintptr_t context)
{
    TH_GUARD;
    (void)h; (void)server; (void)port; (void)user; (void)password; (void)service; (void)flags; (void)context;
    g_last_error = WINET_DISCONNECTED;
    return NULL;
}
static WINAPI HANDLE net_HttpOpenRequestW(HANDLE h, const uint16_t *verb, const uint16_t *object,
                                          const uint16_t *version, const uint16_t *referrer,
                                          const uint16_t **accept, DWORD flags, uintptr_t context)
{
    TH_GUARD;
    (void)h; (void)verb; (void)object; (void)version; (void)referrer; (void)accept; (void)flags; (void)context;
    g_last_error = WINET_DISCONNECTED;
    return NULL;
}
static WINAPI BOOL net_HttpSendRequestA(HANDLE h, const char *headers, DWORD headers_len,
                                        void *optional, DWORD optional_len)
{
    TH_GUARD;
    (void)h; (void)headers; (void)headers_len; (void)optional; (void)optional_len;
    g_last_error = WINET_DISCONNECTED;
    return 0;
}
static WINAPI HANDLE net_InternetOpenUrlW(HANDLE h, const uint16_t *url, const uint16_t *headers,
                                          DWORD headers_len, DWORD flags, uintptr_t context)
{
    TH_GUARD;
    (void)h; (void)url; (void)headers; (void)headers_len; (void)flags; (void)context;
    g_last_error = WINET_DISCONNECTED;
    return NULL;
}
static WINAPI BOOL net_InternetReadFile(HANDLE h, void *buffer, DWORD size, DWORD *read_bytes)
{
    TH_GUARD;
    (void)h; (void)buffer; (void)size;
    if (read_bytes) *read_bytes = 0;
    g_last_error = WINET_DISCONNECTED;
    return 0;
}
static WINAPI BOOL net_HttpQueryInfoW(HANDLE h, DWORD level, void *buffer, DWORD *buffer_len, DWORD *index)
{
    TH_GUARD;
    (void)h; (void)level; (void)buffer; (void)buffer_len; (void)index;
    g_last_error = WINET_DISCONNECTED;
    return 0;
}
static WINAPI BOOL net_InternetSetOptionW(HANDLE h, DWORD option, void *buffer, DWORD buffer_len)
{
    TH_GUARD;
    (void)h; (void)option; (void)buffer; (void)buffer_len;
    g_last_error = WINET_DISCONNECTED;
    return 0;
}
static WINAPI BOOL net_InternetGetLastResponseInfoA(DWORD *error, char *buffer, DWORD *buffer_len)
{
    TH_GUARD;
    (void)error; (void)buffer; (void)buffer_len;
    g_last_error = WINET_DISCONNECTED;
    return 0;
}
static WINAPI BOOL net_InternetCloseHandle(HANDLE h)
{
    TH_GUARD;
    (void)h;
    g_last_error = WINET_DISCONNECTED;
    return 0;
}

/* OLE Automation strings and a bounded subset of VARIANT types. */
#include <float.h>
#include <math.h>
#include <inttypes.h>

#define OA_S_OK 0
#define OA_E_INVALIDARG ((int32_t)0x80070057U)
#define OA_E_OUTOFMEMORY ((int32_t)0x8007000EU)
#define OA_E_BADVARTYPE ((int32_t)0x80020008U)
#define OA_E_OVERFLOW ((int32_t)0x8002000AU)
#define OA_E_TYPEMISMATCH ((int32_t)0x80020005U)

enum {
    OA_EMPTY = 0, OA_NULL = 1, OA_I2 = 2, OA_I4 = 3, OA_R4 = 4, OA_R8 = 5,
    OA_BSTR = 8, OA_BOOL = 11, OA_I1 = 16, OA_UI1 = 17, OA_UI2 = 18,
    OA_UI4 = 19, OA_I8 = 20, OA_UI8 = 21, OA_INT = 22, OA_UINT = 23
};

#define OA_MAX_STRINGS 2048U
#define OA_BUCKETS 4096U
#define OA_MAX_STRING_BYTES (1024U * 1024U)
#define OA_MAX_TOTAL_BYTES (16U * 1024U * 1024U)

typedef struct {
    unsigned char *base;
    uint16_t *text;
    size_t size;
} oa_entry;

static oa_entry oa_table[OA_BUCKETS];
static size_t oa_count, oa_total;

typedef struct {
    uint16_t vt;
    uint16_t reserved[3];
    union {
        uint64_t align;
        unsigned char bytes[16];
    } value;
} oa_variant;

static size_t oa_hash(const void *p)
{
    uint64_t x = (uint64_t)(uintptr_t)p >> 3;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    return (size_t)x & (OA_BUCKETS - 1U);
}

static int oa_find(const void *p)
{
    if (!p) return -1;
    size_t i = oa_hash(p);
    while (oa_table[i].base) {
        if ((const void *)oa_table[i].text == p) return (int)i;
        i = (i + 1U) & (OA_BUCKETS - 1U);
    }
    return -1;
}

static uint16_t *oa_alloc(const uint16_t *src, size_t chars)
{
    if (chars > OA_MAX_STRING_BYTES / 2U) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    size_t bytes = chars * 2U;
    size_t size = 8U + bytes + 2U;
    if (oa_count >= OA_MAX_STRINGS || size > OA_MAX_TOTAL_BYTES - oa_total || !wcos_register_cleanup()) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    unsigned char *base = malloc(size);
    if (!base) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    uint32_t prefix = (uint32_t)bytes;
    memset(base, 0, 4);
    memcpy(base + 4, &prefix, 4);
    uint16_t *text = (uint16_t *)(void *)(base + 8);
    if (bytes) {
        if (src) memcpy(text, src, bytes);
        else memset(text, 0, bytes);
    }
    text[chars] = 0;
    size_t i = oa_hash(text);
    while (oa_table[i].base) i = (i + 1U) & (OA_BUCKETS - 1U);
    oa_table[i].base = base;
    oa_table[i].text = text;
    oa_table[i].size = size;
    oa_count++;
    oa_total += size;
    return text;
}

static void oa_release(size_t i)
{
    free(oa_table[i].base);
    oa_total -= oa_table[i].size;
    oa_count--;
    size_t hole = i;
    for (size_t j = (i + 1U) & (OA_BUCKETS - 1U); oa_table[j].base; j = (j + 1U) & (OA_BUCKETS - 1U)) {
        size_t k = oa_hash(oa_table[j].text);
        if (((j - k) & (OA_BUCKETS - 1U)) >= ((j - hole) & (OA_BUCKETS - 1U))) {
            oa_table[hole] = oa_table[j];
            hole = j;
        }
    }
    memset(&oa_table[hole], 0, sizeof oa_table[hole]);
}

static void oa_release_all(void)
{
    for (size_t i = 0; i < OA_BUCKETS; i++) {
        free(oa_table[i].base);
        memset(&oa_table[i], 0, sizeof oa_table[i]);
    }
    oa_count = 0;
    oa_total = 0;
}

static WINAPI uint16_t *oa_SysAllocString(const uint16_t *s)
{
    TH_GUARD;
    if (!s) return NULL;
    size_t n = 0;
    while (n <= OA_MAX_STRING_BYTES / 2U && s[n]) n++;
    return oa_alloc(s, n);
}

static WINAPI void oa_SysFreeString(uint16_t *s)
{
    TH_GUARD;
    if (!s) return;
    int i = oa_find(s);
    if (i < 0) {
        g_last_error = ERROR_INVALID_HANDLE;
        return;
    }
    oa_release((size_t)i);
}

static int oa_supported(uint16_t vt)
{
    switch (vt) {
    case OA_EMPTY: case OA_NULL: case OA_I2: case OA_I4: case OA_R4: case OA_R8:
    case OA_BSTR: case OA_BOOL: case OA_I1: case OA_UI1: case OA_UI2: case OA_UI4:
    case OA_I8: case OA_UI8: case OA_INT: case OA_UINT:
        return 1;
    default:
        return 0;
    }
}

static uint16_t *oa_get_bstr(const oa_variant *v)
{
    uint16_t *p;
    memcpy(&p, v->value.bytes, sizeof p);
    return p;
}

static int32_t oa_validate(const oa_variant *v)
{
    if (!oa_supported(v->vt)) return OA_E_BADVARTYPE;
    if (v->vt == OA_BSTR) {
        uint16_t *p = oa_get_bstr(v);
        if (p && oa_find(p) < 0) return OA_E_INVALIDARG;
    }
    return OA_S_OK;
}

static WINAPI void oa_VariantInit(oa_variant *v)
{
    TH_GUARD;
    if (!v) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return;
    }
    memset(v, 0, sizeof *v);
}

static WINAPI int32_t oa_VariantClear(oa_variant *v)
{
    TH_GUARD;
    if (!v) return OA_E_INVALIDARG;
    int32_t hr = oa_validate(v);
    if (hr) return hr;
    if (v->vt == OA_BSTR) {
        int i = oa_find(oa_get_bstr(v));
        if (i >= 0) oa_release((size_t)i);
    }
    memset(v, 0, sizeof *v);
    return OA_S_OK;
}

static WINAPI uint16_t *oa_SysAllocStringLen(const uint16_t *s, uint32_t len)
{
    TH_GUARD;
    return oa_alloc(s, (size_t)len);
}

static WINAPI uint32_t oa_SysStringLen(const uint16_t *s)
{
    TH_GUARD;
    if (!s) return 0;
    int i = oa_find(s);
    if (i < 0) {
        g_last_error = ERROR_INVALID_HANDLE;
        return 0;
    }
    uint32_t bytes = 0;
    memcpy(&bytes, oa_table[i].base + 4, 4);
    return bytes / 2U;
}

static WINAPI int32_t oa_VariantCopy(oa_variant *dest, const oa_variant *src)
{
    TH_GUARD;
    if (!dest || !src) return OA_E_INVALIDARG;
    int32_t hr = oa_validate(src);
    if (hr) return hr;
    if (dest == src) return OA_S_OK;
    oa_variant copy = *src;
    if (src->vt == OA_BSTR) {
        uint16_t *p = oa_get_bstr(src);
        uint16_t *dup = NULL;
        if (p) {
            int bi = oa_find(p);
            if (bi < 0) return OA_E_INVALIDARG;
            uint32_t bytes = 0;
            memcpy(&bytes, oa_table[bi].base + 4, 4);
            dup = oa_alloc(p, (size_t)(bytes / 2U));
            if (!dup) return (int32_t)0x8007000EU; /* E_OUTOFMEMORY */
        }
        memset(copy.value.bytes, 0, sizeof copy.value.bytes);
        memcpy(copy.value.bytes, &dup, sizeof dup);
    }
    hr = oa_VariantClear(dest);
    if (hr) {
        if (copy.vt == OA_BSTR) {
            uint16_t *dup = oa_get_bstr(&copy);
            if (dup) {
                int bi = oa_find(dup);
                if (bi >= 0) oa_release((size_t)bi);
            }
        }
        return hr;
    }
    *dest = copy;
    return OA_S_OK;
}

/* Exact integer magnitude and sign, or a finite floating-point value. */
typedef struct {
    int floating;
    int negative;
    uint64_t magnitude;
    double real;
} oa_number;

static oa_number oa_signed(int64_t x)
{
    oa_number n = {0};
    n.negative = x < 0;
    n.magnitude = x < 0 ? (uint64_t)(-(x + 1)) + 1U : (uint64_t)x;
    return n;
}

static oa_number oa_unsigned(uint64_t x)
{
    oa_number n = {0};
    n.magnitude = x;
    return n;
}

static double oa_double(const oa_number *n)
{
    if (n->floating) return n->real;
    double d = (double)n->magnitude;
    return n->negative ? -d : d;
}

static int oa_zero(const oa_number *n)
{
    return n->floating ? n->real == 0.0 : n->magnitude == 0;
}

static int oa_space(uint16_t c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

static int oa_digit(char c) { return c >= '0' && c <= '9'; }

static int32_t oa_parse(const uint16_t *s, uint16_t target, oa_number *n)
{
    memset(n, 0, sizeof *n);
    if (!s) return OA_E_TYPEMISMATCH;
    int idx = oa_find(s);
    if (idx < 0) return OA_E_INVALIDARG;
    size_t len = (oa_table[idx].size - 10U) / 2U;
    size_t start = 0, end = len;
    while (start < end && oa_space(s[start])) start++;
    while (end > start && oa_space(s[end - 1])) end--;
    len = end - start;
    if (!len || len > 127) return OA_E_TYPEMISMATCH;
    char buf[128];
    for (size_t i = 0; i < len; i++) {
        uint16_t c = s[start + i];
        if (!c || c > 127) return OA_E_TYPEMISMATCH;
        buf[i] = (char)c;
    }
    buf[len] = 0;
    if (target == OA_BOOL) {
        if (strcasecmp(buf, "true") == 0) { *n = oa_signed(-1); return OA_S_OK; }
        if (strcasecmp(buf, "false") == 0) { *n = oa_signed(0); return OA_S_OK; }
    }

    size_t p = 0;
    int neg = 0;
    if (buf[p] == '+' || buf[p] == '-') { neg = buf[p] == '-'; p++; }
    size_t digits = 0;
    int overflow = 0;
    uint64_t mag = 0;
    while (oa_digit(buf[p])) {
        unsigned d = (unsigned)(buf[p++] - '0');
        if (mag > (UINT64_MAX - d) / 10U) overflow = 1;
        else mag = mag * 10U + d;
        digits++;
    }
    int plain = 1;
    if (buf[p] == '.') {
        plain = 0;
        p++;
        while (oa_digit(buf[p])) { p++; digits++; }
    }
    if (!digits) return OA_E_TYPEMISMATCH;
    if (buf[p] == 'e' || buf[p] == 'E') {
        plain = 0;
        p++;
        if (buf[p] == '+' || buf[p] == '-') p++;
        size_t exp = 0;
        while (oa_digit(buf[p])) { p++; exp++; }
        if (!exp) return OA_E_TYPEMISMATCH;
    }
    if (buf[p]) return OA_E_TYPEMISMATCH;
    if (plain && !overflow) {
        n->negative = neg && mag != 0;
        n->magnitude = mag;
        return OA_S_OK;
    }
    errno = 0;
    double d = strtod(buf, NULL);
    if (!isfinite(d)) return OA_E_OVERFLOW;
    n->floating = 1;
    n->real = d;
    return OA_S_OK;
}

#define OA_READ(dst, v) memcpy(&(dst), (v)->value.bytes, sizeof(dst))
#define OA_WRITE(v, src) memcpy((v)->value.bytes, &(src), sizeof(src))

static int32_t oa_read_number(const oa_variant *v, uint16_t target, oa_number *n)
{
    memset(n, 0, sizeof *n);
    switch (v->vt) {
    case OA_EMPTY: return OA_S_OK;
    case OA_I1: { int8_t x; OA_READ(x, v); *n = oa_signed(x); return 0; }
    case OA_I2: case OA_BOOL: { int16_t x; OA_READ(x, v); *n = oa_signed(x); return 0; }
    case OA_I4: case OA_INT: { int32_t x; OA_READ(x, v); *n = oa_signed(x); return 0; }
    case OA_I8: { int64_t x; OA_READ(x, v); *n = oa_signed(x); return 0; }
    case OA_UI1: { uint8_t x; OA_READ(x, v); *n = oa_unsigned(x); return 0; }
    case OA_UI2: { uint16_t x; OA_READ(x, v); *n = oa_unsigned(x); return 0; }
    case OA_UI4: case OA_UINT: { uint32_t x; OA_READ(x, v); *n = oa_unsigned(x); return 0; }
    case OA_UI8: { uint64_t x; OA_READ(x, v); *n = oa_unsigned(x); return 0; }
    case OA_R4: {
        float x; OA_READ(x, v);
        if (!isfinite(x)) return OA_E_OVERFLOW;
        n->floating = 1; n->real = x; return 0;
    }
    case OA_R8: {
        double x; OA_READ(x, v);
        if (!isfinite(x)) return OA_E_OVERFLOW;
        n->floating = 1; n->real = x; return 0;
    }
    case OA_BSTR: return oa_parse(oa_get_bstr(v), target, n);
    default: return OA_E_TYPEMISMATCH;
    }
}

static int32_t oa_to_integer(const oa_number *in, oa_number *out)
{
    *out = *in;
    if (!in->floating) return OA_S_OK;
    double x = in->real;
    if (!isfinite(x)) return OA_E_OVERFLOW;
    double a = fabs(x);
    if (a >= 18446744073709551616.0) return OA_E_OVERFLOW;
    uint64_t whole = (uint64_t)a;
    double frac = a - (double)whole;
    if (frac > 0.5 || (frac == 0.5 && (whole & 1U))) {
        if (whole == UINT64_MAX) return OA_E_OVERFLOW;
        whole++;
    }
    out->floating = 0;
    out->real = 0;
    out->magnitude = whole;
    out->negative = x < 0 && whole != 0;
    return OA_S_OK;
}

static int32_t oa_write_number(oa_variant *out, uint16_t vt, const oa_number *n)
{
    out->vt = vt;
    if (vt == OA_BOOL) {
        int16_t b = oa_zero(n) ? 0 : -1;
        OA_WRITE(out, b);
        return 0;
    }
    if (vt == OA_R4 || vt == OA_R8) {
        double d = oa_double(n);
        if (vt == OA_R8) { OA_WRITE(out, d); return 0; }
        if (d > (double)FLT_MAX || d < -(double)FLT_MAX) return OA_E_OVERFLOW;
        float f = (float)d;
        OA_WRITE(out, f);
        return 0;
    }
    oa_number z;
    int32_t hr = oa_to_integer(n, &z);
    if (hr) return hr;
    unsigned bits;
    int is_signed;
    switch (vt) {
    case OA_I1: bits = 8; is_signed = 1; break;
    case OA_I2: bits = 16; is_signed = 1; break;
    case OA_I4: case OA_INT: bits = 32; is_signed = 1; break;
    case OA_I8: bits = 64; is_signed = 1; break;
    case OA_UI1: bits = 8; is_signed = 0; break;
    case OA_UI2: bits = 16; is_signed = 0; break;
    case OA_UI4: case OA_UINT: bits = 32; is_signed = 0; break;
    case OA_UI8: bits = 64; is_signed = 0; break;
    default: return OA_E_BADVARTYPE;
    }
    uint64_t max;
    if (is_signed) {
        uint64_t limit = UINT64_C(1) << (bits - 1U);
        max = z.negative ? limit : limit - 1U;
    } else {
        if (z.negative && z.magnitude) return OA_E_OVERFLOW;
        max = bits == 64 ? UINT64_MAX : (UINT64_C(1) << bits) - 1U;
    }
    if (z.magnitude > max) return OA_E_OVERFLOW;
    uint64_t raw = z.negative ? UINT64_C(0) - z.magnitude : z.magnitude;
    memcpy(out->value.bytes, &raw, bits / 8U);
    return 0;
}

static int32_t oa_write_string(oa_variant *out, const uint16_t *s, size_t chars)
{
    uint16_t *p = oa_alloc(s, chars);
    if (!p) return OA_E_OUTOFMEMORY;
    out->vt = OA_BSTR;
    OA_WRITE(out, p);
    return 0;
}

static WINAPI int32_t oa_VariantChangeType(oa_variant *dest, const oa_variant *src, uint16_t flags, uint16_t vt)
{
    TH_GUARD;
    if (!dest || !src) return OA_E_INVALIDARG;
    if (flags & (uint16_t)~0x0017U) return OA_E_INVALIDARG;
    if (!oa_supported(vt)) return OA_E_BADVARTYPE;
    int32_t hr = oa_validate(src);
    if (hr) return hr;
    hr = oa_validate(dest);
    if (hr) return hr;

    oa_variant out;
    memset(&out, 0, sizeof out);
    out.vt = vt;

    if (src->vt == OA_NULL || vt == OA_NULL) {
        if (src->vt != vt) return OA_E_TYPEMISMATCH;
    } else if (vt == OA_EMPTY) {
        if (src->vt != OA_EMPTY) return OA_E_TYPEMISMATCH;
    } else if (vt == OA_BSTR) {
        if (src->vt == OA_BSTR) {
            uint16_t *s = oa_get_bstr(src);
            if (dest == src) return OA_S_OK;
            if (s) {
                int i = oa_find(s);
                hr = oa_write_string(&out, s, (oa_table[i].size - 10U) / 2U);
            }
        } else if (src->vt == OA_EMPTY) {
            hr = oa_write_string(&out, NULL, 0);
        } else {
            oa_number n;
            hr = oa_read_number(src, vt, &n);
            if (hr) return hr;
            char buf[64];
            if (src->vt == OA_BOOL && (flags & 2U)) {
                snprintf(buf, sizeof buf, "%s", oa_zero(&n) ? "False" : "True");
            } else if (!n.floating) {
                snprintf(buf, sizeof buf, "%s%" PRIu64, n.negative ? "-" : "", n.magnitude);
            } else if (src->vt == OA_R4) {
                snprintf(buf, sizeof buf, "%.7g", n.real);
                if ((float)strtod(buf, NULL) != (float)n.real)
                    snprintf(buf, sizeof buf, "%.9g", n.real);
            } else {
                snprintf(buf, sizeof buf, "%.15g", n.real);
                if (strtod(buf, NULL) != n.real)
                    snprintf(buf, sizeof buf, "%.17g", n.real);
            }
            uint16_t w[64];
            size_t len = strlen(buf);
            for (size_t i = 0; i < len; i++) w[i] = (uint8_t)buf[i];
            hr = oa_write_string(&out, w, len);
        }
        if (hr) return hr;
    } else {
        oa_number n;
        hr = oa_read_number(src, vt, &n);
        if (hr) return hr;
        hr = oa_write_number(&out, vt, &n);
        if (hr) return hr;
    }

    if (dest->vt == OA_BSTR) {
        int i = oa_find(oa_get_bstr(dest));
        if (i >= 0) oa_release((size_t)i);
    }
    memcpy(dest, &out, sizeof out);
    return OA_S_OK;
}

#undef OA_READ
#undef OA_WRITE

/* Unavailable dialogs, user profiles, power information, virtual disks and network drives. */
static WINAPI BOOL fc_ChooseColorW(void *color)
{
    TH_GUARD;
    (void)color;
    g_last_error = 50U; /* ERROR_NOT_SUPPORTED */
    return 0;
}

static WINAPI BOOL fc_GetSaveFileNameW(void *file)
{
    TH_GUARD;
    (void)file;
    g_last_error = 50U; /* ERROR_NOT_SUPPORTED */
    return 0;
}

static WINAPI BOOL fc_GetOpenFileNameW(void *file)
{
    TH_GUARD;
    (void)file;
    g_last_error = 50U; /* ERROR_NOT_SUPPORTED */
    return 0;
}

static WINAPI BOOL fc_GetUserProfileDirectoryW(HANDLE token, uint16_t *dir, DWORD *size)
{
    TH_GUARD;
    (void)token; (void)dir; (void)size;
    g_last_error = 50U; /* ERROR_NOT_SUPPORTED */
    return 0;
}

static WINAPI int32_t fc_CallNtPowerInformation(int32_t level, void *input, DWORD input_len, void *output, DWORD output_len)
{
    TH_GUARD;
    (void)level; (void)input; (void)input_len; (void)output; (void)output_len;
    g_last_error = 50U; /* ERROR_NOT_SUPPORTED */
    return (int32_t)0xC00000BBU; /* STATUS_NOT_SUPPORTED */
}

static WINAPI DWORD fc_OpenVirtualDisk(void *storage, const uint16_t *path, DWORD access, DWORD flags, void *params, HANDLE *handle)
{
    TH_GUARD;
    (void)storage; (void)path; (void)access; (void)flags; (void)params;
    g_last_error = 50U; /* ERROR_NOT_SUPPORTED */
    if (handle) *handle = NULL;
    return 50U;
}

static WINAPI DWORD fc_CompactVirtualDisk(HANDLE handle, DWORD flags, void *params, void *overlapped)
{
    TH_GUARD;
    (void)handle; (void)flags; (void)params; (void)overlapped;
    g_last_error = 50U; /* ERROR_NOT_SUPPORTED */
    return 50U;
}

static WINAPI DWORD fc_WNetAddConnection2W(void *resource, const uint16_t *password, const uint16_t *user, DWORD flags)
{
    TH_GUARD;
    (void)resource; (void)password; (void)user; (void)flags;
    g_last_error = 50U; /* ERROR_NOT_SUPPORTED */
    return 50U;
}

/* Unavailable COM interface lookup, internet sessions and UI Automation. */
#define FC_E_NOINTERFACE ((int32_t)0x80004002U)
#define FC_E_NOTIMPL ((int32_t)0x80004001U)

static WINAPI int32_t fc_QISearch(void *object, const void *table, const void *iid, void **out)
{
    TH_GUARD;
    (void)object; (void)table; (void)iid;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_E_NOINTERFACE;
}

static WINAPI int32_t fc_CoInternetGetSession(DWORD mode, void **out, DWORD reserved)
{
    TH_GUARD;
    (void)mode; (void)reserved;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_E_NOTIMPL;
}

static WINAPI int32_t fc_UiaRaiseStructureChangedEvent(void *provider, int32_t type, int32_t *runtime_id, int32_t length)
{
    TH_GUARD;
    (void)provider; (void)type; (void)runtime_id; (void)length;
    g_last_error = 50U;
    return FC_E_NOTIMPL;
}

static WINAPI int32_t fc_UiaGetReservedNotSupportedValue(void **out)
{
    TH_GUARD;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_E_NOTIMPL;
}

static WINAPI int32_t fc_UiaRaiseAutomationEvent(void *provider, int32_t event)
{
    TH_GUARD;
    (void)provider; (void)event;
    g_last_error = 50U;
    return FC_E_NOTIMPL;
}

static WINAPI intptr_t fc_UiaReturnRawElementProvider(HANDLE hwnd, uintptr_t wparam, intptr_t lparam, void *element)
{
    TH_GUARD;
    (void)hwnd; (void)wparam; (void)lparam; (void)element;
    g_last_error = 50U;
    return 0; /* No provider is exposed to the client. */
}

static WINAPI int32_t fc_UiaHostProviderFromHwnd(HANDLE hwnd, void **out)
{
    TH_GUARD;
    (void)hwnd;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_E_NOTIMPL;
}

/* Unavailable GDI+ lifecycle and cleanup. Status 6 is GDI+ NotImplemented. */
#define FC_GDIP_NOT_IMPLEMENTED 6

static WINAPI int32_t fc_GdiplusStartup(uintptr_t *token, const void *input, void **output)
{
    TH_GUARD;
    (void)input;
    if (token) *token = 0;
    if (output) {
        output[0] = NULL; /* notification hook */
        output[1] = NULL; /* notification unhook */
    }
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI void fc_GdiplusShutdown(uintptr_t token)
{
    TH_GUARD;
    (void)token;
    g_last_error = 50U;
}

static WINAPI void *fc_GdipAlloc(size_t size)
{
    TH_GUARD;
    (void)size;
    g_last_error = 50U;
    return NULL;
}

static WINAPI void fc_GdipFree(void *ptr)
{
    TH_GUARD;
    (void)ptr;
    g_last_error = 50U;
}

static WINAPI int32_t fc_GdipDeleteBrush(void *object)
{
    TH_GUARD;
    (void)object;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDeleteFont(void *object)
{
    TH_GUARD;
    (void)object;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDeleteFontFamily(void *object)
{
    TH_GUARD;
    (void)object;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDeleteGraphics(void *object)
{
    TH_GUARD;
    (void)object;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDeleteMatrix(void *object)
{
    TH_GUARD;
    (void)object;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDeletePath(void *object)
{
    TH_GUARD;
    (void)object;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDeletePen(void *object)
{
    TH_GUARD;
    (void)object;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDeleteRegion(void *object)
{
    TH_GUARD;
    (void)object;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDeleteStringFormat(void *object)
{
    TH_GUARD;
    (void)object;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDisposeImage(void *object)
{
    TH_GUARD;
    (void)object;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDisposeImageAttributes(void *object)
{
    TH_GUARD;
    (void)object;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

/* Unavailable GDI+ object creation and cloning. */
static WINAPI int32_t fc_GdipCreateImageAttributes(void **out)
{
    TH_GUARD;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateBitmapFromScan0(int32_t a0, int32_t a1, int32_t a2, int32_t a3, uint8_t * a4, void **out)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateBitmapFromGraphics(int32_t a0, int32_t a1, void * a2, void **out)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateBitmapFromGdiDib(const void * a0, void * a1, void **out)
{
    TH_GUARD;
    (void)a0; (void)a1;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateBitmapFromHBITMAP(void * a0, void * a1, void **out)
{
    TH_GUARD;
    (void)a0; (void)a1;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateBitmapFromStream(void * a0, void **out)
{
    TH_GUARD;
    (void)a0;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreatePath(int32_t a0, void **out)
{
    TH_GUARD;
    (void)a0;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateFont(const void * a0, float a1, int32_t a2, int32_t a3, void **out)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateFontFamilyFromName(const uint16_t * a0, void * a1, void **out)
{
    TH_GUARD;
    (void)a0; (void)a1;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateFontFromDC(void * a0, void **out)
{
    TH_GUARD;
    (void)a0;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateFontFromLogfontA(void * a0, const void * a1, void **out)
{
    TH_GUARD;
    (void)a0; (void)a1;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateStringFormat(int32_t a0, uint16_t a1, void **out)
{
    TH_GUARD;
    (void)a0; (void)a1;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateRegion(void **out)
{
    TH_GUARD;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateMatrix(void **out)
{
    TH_GUARD;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateSolidFill(uint32_t a0, void **out)
{
    TH_GUARD;
    (void)a0;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreatePen1(uint32_t a0, float a1, int32_t a2, void **out)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreatePen2(void * a0, float a1, int32_t a2, void **out)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateHatchBrush(int32_t a0, uint32_t a1, uint32_t a2, void **out)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateFromHDC(void * a0, void **out)
{
    TH_GUARD;
    (void)a0;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCloneBrush(void * a0, void **out)
{
    TH_GUARD;
    (void)a0;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCloneImage(void * a0, void **out)
{
    TH_GUARD;
    (void)a0;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCloneStringFormat(const void * a0, void **out)
{
    TH_GUARD;
    (void)a0;
    if (out) *out = NULL;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

/* Unavailable GDI+ queries. Structured buffers and existing clip regions are left unchanged. */
static WINAPI int32_t fc_GdipGetImagePixelFormat(void * a0, int32_t * a1)
{
    TH_GUARD;
    (void)a0;
    if (a1) memset(a1, 0, 4);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetImageHorizontalResolution(void * a0, float * a1)
{
    TH_GUARD;
    (void)a0;
    if (a1) memset(a1, 0, 4);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetPropertyItem(void * a0, uint32_t a1, uint32_t a2, void * a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetPropertyItemSize(void * a0, uint32_t a1, uint32_t * a2)
{
    TH_GUARD;
    (void)a0; (void)a1;
    if (a2) memset(a2, 0, 4);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetImageHeight(void * a0, uint32_t * a1)
{
    TH_GUARD;
    (void)a0;
    if (a1) memset(a1, 0, 4);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetImageWidth(void * a0, uint32_t * a1)
{
    TH_GUARD;
    (void)a0;
    if (a1) memset(a1, 0, 4);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetFamily(void * a0, void ** a1)
{
    TH_GUARD;
    (void)a0;
    if (a1) memset(a1, 0, 8);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetFamilyName(const void * a0, uint16_t * a1, uint16_t a2)
{
    TH_GUARD;
    (void)a0; (void)a2;
    if (a1) memset(a1, 0, 64);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetLogFontW(void * a0, void * a1, void * a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetFontHeight(const void * a0, const void * a1, float * a2)
{
    TH_GUARD;
    (void)a0; (void)a1;
    if (a2) memset(a2, 0, 4);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetClip(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetRegionHRgn(void * a0, void * a1, void ** a2)
{
    TH_GUARD;
    (void)a0; (void)a1;
    if (a2) memset(a2, 0, 8);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetRegionBounds(void * a0, void * a1, float * a2)
{
    TH_GUARD;
    (void)a0; (void)a1;
    if (a2) memset(a2, 0, 16);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetStringFormatFlags(const void * a0, int32_t * a1)
{
    TH_GUARD;
    (void)a0;
    if (a1) memset(a1, 0, 4);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetImageEncodersSize(uint32_t * a0, uint32_t * a1)
{
    TH_GUARD;
    if (a0) memset(a0, 0, 4);
    if (a1) memset(a1, 0, 4);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetImageEncoders(uint32_t a0, uint32_t a1, void * a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipImageGetFrameCount(void * a0, const void * a1, uint32_t * a2)
{
    TH_GUARD;
    (void)a0; (void)a1;
    if (a2) memset(a2, 0, 4);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipStringFormatGetGenericDefault(void ** a0)
{
    TH_GUARD;
    if (a0) memset(a0, 0, 8);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipStringFormatGetGenericTypographic(void ** a0)
{
    TH_GUARD;
    if (a0) memset(a0, 0, 8);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetGenericFontFamilySansSerif(void ** a0)
{
    TH_GUARD;
    if (a0) memset(a0, 0, 8);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

/* Unavailable GDI+ state calls. No caller memory is read or changed. */
static WINAPI int32_t fc_GdipImageSelectActiveFrame(void * a0, const void * a1, uint32_t a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetPageUnit(void * a0, int32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCloneBitmapAreaI(int32_t a0, int32_t a1, int32_t a2, int32_t a3, int32_t a4, void * a5, void ** a6)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetInterpolationMode(void * a0, int32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetSmoothingMode(void * a0, int32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipBitmapLockBits(void * a0, const void * a1, uint32_t a2, int32_t a3, void * a4)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipBitmapUnlockBits(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetCompositingQuality(void * a0, int32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipBitmapSetResolution(void * a0, float a1, float a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetStringFormatFlags(void * a0, int32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetStringFormatAlign(void * a0, int32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetSolidFillColor(void * a0, uint32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetImageAttributesWrapMode(void * a0, int32_t a1, uint32_t a2, int32_t a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetTextRenderingHint(void * a0, int32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetCompositingMode(void * a0, int32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetStringFormatTrimming(void * a0, int32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetStringFormatLineAlign(void * a0, int32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetStringFormatMeasurableCharacterRanges(void * a0, int32_t a1, const void * a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetPropertyItem(void * a0, const void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetPenDashStyle(void * a0, int32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

/* Unavailable GDI+ transform calls. No caller memory is read or changed. */
static WINAPI int32_t fc_GdipTranslateWorldTransform(void * a0, float a1, float a2, int32_t a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipRotateWorldTransform(void * a0, float a1, int32_t a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipResetWorldTransform(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipScaleWorldTransform(void * a0, float a1, float a2, int32_t a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSetWorldTransform(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipInvertMatrix(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipTranslateMatrix(void * a0, float a1, float a2, int32_t a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipTransformMatrixPoints(void * a0, void * a1, int32_t a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipScaleMatrix(void * a0, float a1, float a2, int32_t a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipRotateMatrix(void * a0, float a1, int32_t a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

/* Unavailable GDI+ image and text calls. Clear only dedicated output buffers. */
static WINAPI int32_t fc_GdipGetImageGraphicsContext(void * a0, void ** a1)
{
    TH_GUARD;
    (void)a0;
    if (a1) memset(a1, 0, 8);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipMeasureString(void * a0, const void * a1, int32_t a2, const void * a3, const void * a4, const void * a5, float * a6, int32_t * a7, int32_t * a8)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    if (a6) memset(a6, 0, 16);
    if (a7) memset(a7, 0, 4);
    if (a8) memset(a8, 0, 4);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipWindingModeOutline(void * a0, void * a1, float a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipAddPathRectangleI(void * a0, int32_t a1, int32_t a2, int32_t a3, int32_t a4)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipGetDC(void * a0, void ** a1)
{
    TH_GUARD;
    (void)a0;
    if (a1) memset(a1, 0, 8);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipReleaseDC(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipCreateHBITMAPFromBitmap(void * a0, void ** a1, uint32_t a2)
{
    TH_GUARD;
    (void)a0; (void)a2;
    if (a1) memset(a1, 0, 8);
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipSaveImageToFile(void * a0, const void * a1, const void * a2, const void * a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipMeasureCharacterRanges(void * a0, const void * a1, int32_t a2, const void * a3, const void * a4, const void * a5, int32_t a6, void ** a7)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipImageRotateFlip(void * a0, int32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

typedef int32_t (WINAPI *abort_cb)(void *);
/* Unavailable GDI+ drawing calls. No caller memory is read or changed, and no callback is invoked. */
static WINAPI int32_t fc_GdipDrawLine(void * a0, void * a1, float a2, float a3, float a4, float a5)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDrawImageRectRect(void * a0, void * a1, float a2, float a3, float a4, float a5, float a6, float a7, float a8, float a9, int32_t a10, const void * a11, abort_cb a12, void * a13)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; (void)a10; (void)a11; (void)a12; (void)a13;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDrawImageI(void * a0, void * a1, int32_t a2, int32_t a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDrawString(void * a0, const void * a1, int32_t a2, const void * a3, const void * a4, const void * a5, const void * a6)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipFillPath(void * a0, void * a1, void * a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipFillEllipseI(void * a0, void * a1, int32_t a2, int32_t a3, int32_t a4, int32_t a5)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDrawImageRectRectI(void * a0, void * a1, int32_t a2, int32_t a3, int32_t a4, int32_t a5, int32_t a6, int32_t a7, int32_t a8, int32_t a9, int32_t a10, const void * a11, abort_cb a12, void * a13)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; (void)a10; (void)a11; (void)a12; (void)a13;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDrawLineI(void * a0, void * a1, int32_t a2, int32_t a3, int32_t a4, int32_t a5)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDrawRectangleI(void * a0, void * a1, int32_t a2, int32_t a3, int32_t a4, int32_t a5)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipFillRectangleI(void * a0, void * a1, int32_t a2, int32_t a3, int32_t a4, int32_t a5)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

static WINAPI int32_t fc_GdipDrawPath(void * a0, void * a1, void * a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return FC_GDIP_NOT_IMPLEMENTED;
}

/* Unavailable system, registry and UUID calls. No caller memory is read or changed. */
static WINAPI uint32_t fc_GetFinalPathNameByHandleW(void * a0, void * a1, uint32_t a2, uint32_t a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return 0;
}

static WINAPI uint32_t fc_GetLogicalProcessorInformation(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

static WINAPI void fc_GetNativeSystemInfo(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
}

static WINAPI int fc_GetSystemTimes(void * a0, void * a1, void * a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_GetTimeZoneInformationForYear(uint16_t a0, void * a1, void * a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_IsWow64Process(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

static WINAPI uint32_t fc_LocaleNameToLCID(const void * a0, uint32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_ProcessIdToSessionId(uint32_t a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

static WINAPI int32_t fc_RegDeleteKeyExW(void * a0, const void * a1, uint32_t a2, uint32_t a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return 50;
}

static WINAPI int32_t fc_UuidCreate(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return 50;
}

/* Unavailable certificate store calls. No caller memory is read, changed, or freed. */
static WINAPI int fc_CertCloseStore(void * a0, uint32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

static WINAPI const void * fc_CertDuplicateCertificateContext(const void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return NULL;
}

static WINAPI const void * fc_CertFindCertificateInStore(void * a0, uint32_t a1, uint32_t a2, uint32_t a3, const void * a4, const void * a5)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    g_last_error = 50U;
    return NULL;
}

static WINAPI const void * fc_CertFindChainInStore(void * a0, uint32_t a1, uint32_t a2, uint32_t a3, const void * a4, const void * a5)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    g_last_error = 50U;
    return NULL;
}

static WINAPI int fc_CertFreeCertificateContext(const void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return 0;
}

static WINAPI uint32_t fc_CertGetNameStringW(const void * a0, uint32_t a1, uint32_t a2, void * a3, void * a4, uint32_t a5)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    g_last_error = 50U;
    return 0;
}

static WINAPI uint32_t fc_CertNameToStrW(uint32_t a0, void * a1, uint32_t a2, void * a3, uint32_t a4)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    g_last_error = 50U;
    return 0;
}

static WINAPI void * fc_CertOpenStore(const void * a0, uint32_t a1, uintptr_t a2, uint32_t a3, const void * a4)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    g_last_error = 50U;
    return NULL;
}

static WINAPI void * fc_CertOpenSystemStoreW(uintptr_t a0, const void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return NULL;
}

static WINAPI int fc_CryptDecodeObject(uint32_t a0, const void * a1, const void * a2, uint32_t a3, uint32_t a4, void * a5, void * a6)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    g_last_error = 50U;
    return 0;
}

static WINAPI void * fc_PFXImportCertStore(void * a0, const void * a1, uint32_t a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return NULL;
}

/* Unavailable theme and buffered paint calls. No caller memory is read, changed, or freed. */
static WINAPI void * fc_BeginBufferedAnimation(void * a0, void * a1, const void * a2, int32_t a3, void * a4, void * a5, void * a6, void * a7)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7;
    g_last_error = 50U;
    return NULL;
}

static WINAPI void * fc_BeginBufferedPaint(void * a0, const void * a1, int32_t a2, void * a3, void * a4)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    g_last_error = 50U;
    return NULL;
}

static WINAPI int32_t fc_BufferedPaintInit(void)
{
    TH_GUARD;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int fc_BufferedPaintRenderAnimation(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

static WINAPI int32_t fc_BufferedPaintSetAlpha(void * a0, const void * a1, uint8_t a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int32_t fc_BufferedPaintStopAllAnimations(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int32_t fc_BufferedPaintUnInit(void)
{
    TH_GUARD;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int32_t fc_DrawThemeTextEx(void * a0, void * a1, int32_t a2, int32_t a3, const void * a4, int32_t a5, uint32_t a6, void * a7, const void * a8)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int32_t fc_EndBufferedAnimation(void * a0, int a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int32_t fc_EndBufferedPaint(void * a0, int a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI void * fc_OpenThemeDataForDpi(void * a0, const void * a1, uint32_t a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return NULL;
}

/* Unavailable DPI and gesture calls. No caller memory is read, changed, or freed. */
static WINAPI int fc_AdjustWindowRectExForDpi(void * a0, uint32_t a1, int a2, uint32_t a3, uint32_t a4)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_AreDpiAwarenessContextsEqual(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_CloseGestureInfoHandle(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return 0;
}

static WINAPI uint32_t fc_GetDpiForWindow(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_GetGestureInfo(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

static WINAPI int32_t fc_GetSystemMetricsForDpi(int32_t a0, uint32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

static WINAPI void * fc_GetWindowDpiAwarenessContext(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return NULL;
}

static WINAPI int fc_PhysicalToLogicalPoint(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_SetGestureConfig(void * a0, uint32_t a1, uint32_t a2, void * a3, uint32_t a4)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_SystemParametersInfoForDpi(uint32_t a0, uint32_t a1, void * a2, uint32_t a3, uint32_t a4)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    g_last_error = 50U;
    return 0;
}

/* Unavailable desktop window manager calls. No caller memory is read, changed, or freed. */
static WINAPI int fc_DwmDefWindowProc(void * a0, uint32_t a1, uintptr_t a2, intptr_t a3, void * a4)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    g_last_error = 50U;
    return 0;
}

static WINAPI int32_t fc_DwmExtendFrameIntoClientArea(void * a0, const void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int32_t fc_DwmGetColorizationColor(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int32_t fc_DwmGetWindowAttribute(void * a0, uint32_t a1, void * a2, uint32_t a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int32_t fc_DwmIsCompositionEnabled(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int32_t fc_DwmSetWindowAttribute(void * a0, uint32_t a1, const void * a2, uint32_t a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

/* Unavailable input method calls. No caller memory is read, changed, or freed. */
static WINAPI int fc_ImmAssociateContextEx(void * a0, void * a1, uint32_t a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return 0;
}

static WINAPI void * fc_ImmGetContext(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return NULL;
}

static WINAPI int fc_ImmGetConversionStatus(void * a0, void * a1, void * a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return 0;
}

static WINAPI uint32_t fc_ImmGetVirtualKey(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_ImmIsIME(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_ImmReleaseContext(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_ImmSetConversionStatus(void * a0, uint32_t a1, uint32_t a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_ImmSetOpenStatus(void * a0, int a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

/* Unavailable remaining WinSCP calls. No caller memory is read, changed, or freed. */
static WINAPI int32_t fc_GetDpiForMonitor(void * a0, int32_t a1, void * a2, void * a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int32_t fc_GetProcessDpiAwareness(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int32_t fc_GetScaleFactorForMonitor(void * a0, void * a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int32_t fc_SHCreateItemFromParsingName(const void * a0, void * a1, const void * a2, void * a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int32_t fc_SHGetKnownFolderPath(const void * a0, uint32_t a1, void * a2, void * a3)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

static WINAPI int fc_WTSRegisterSessionNotification(void * a0, uint32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_WTSUnRegisterSessionNotification(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return 0;
}

static WINAPI int32_t fc_WICConvertBitmapSource(const void * a0, void * a1, void * a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return (int32_t)0x80004001U;
}

/* Unavailable 7za ordinary imports. No caller memory is read, changed, or freed. */
static WINAPI int fc_OpenProcessToken(void * a0, uint32_t a1, void * a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return 0;
}

static WINAPI uint8_t fc_SystemFunction036(void * a0, uint32_t a1)
{
    TH_GUARD;
    (void)a0; (void)a1;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_GetFileSecurityW(const void * a0, uint32_t a1, void * a2, uint32_t a3, void * a4)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_SetFileSecurityW(const void * a0, uint32_t a1, void * a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return 0;
}

static WINAPI int32_t fc_RegOpenKeyExW(void * a0, const void * a1, uint32_t a2, uint32_t a3, void * a4)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    g_last_error = 50U;
    return 50;
}

static WINAPI int fc_AdjustTokenPrivileges(void * a0, int a1, void * a2, uint32_t a3, void * a4, void * a5)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    g_last_error = 50U;
    return 0;
}

static WINAPI int fc_LookupPrivilegeValueW(const void * a0, const void * a1, void * a2)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2;
    g_last_error = 50U;
    return 0;
}

static WINAPI int32_t fc_RegQueryValueExW(void * a0, const void * a1, void * a2, void * a3, void * a4, void * a5)
{
    TH_GUARD;
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    g_last_error = 50U;
    return 50;
}

static WINAPI int32_t fc_RegCloseKey(void * a0)
{
    TH_GUARD;
    (void)a0;
    g_last_error = 50U;
    return 50;
}

static uint16_t u32_upper_wch(uint16_t ch)
{
    if (ch >= 'a' && ch <= 'z') return (uint16_t)(ch - 32U);
    if ((ch >= 0x00E0U && ch <= 0x00F6U) || (ch >= 0x00F8U && ch <= 0x00FEU))
        return (uint16_t)(ch - 32U);
    return ch;
}

static WINAPI uint16_t *u32_CharUpperW(uint16_t *s)
{
    TH_GUARD;
    if (!s) return NULL;
    uintptr_t v = (uintptr_t)s;
    if (v <= 0xFFFFU) {
        return (uint16_t *)(uintptr_t)u32_upper_wch((uint16_t)v);
    }
    for (uint16_t *q = s; *q; q++) *q = u32_upper_wch(*q);
    return s;
}

static WINAPI char *u32_CharPrevExA(uint16_t cp, const char *start, const char *cur, uint32_t flags)
{
    TH_GUARD;
    (void)flags;
    if (!start || !cur) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return NULL;
    }
    if (cur <= start) return (char *)start;
    const char *q = cur - 1;
    if (cp == 65001U) {
        while (q > start && (((unsigned char)*q) & 0xC0U) == 0x80U) q--;
    }
    return (char *)q;
}

/* Working msvcrt.dll memory and string functions for Windows x64.
 * Windows wchar_t is 16 bits; Linux wchar_t is 32 bits. */
static WINAPI void *crt_memmove(void *dest, const void *src, uint64_t n)
{
    TH_GUARD;
    if (n == 0 || dest == src) return dest;
    unsigned char *d = dest;
    const unsigned char *s = src;
    uintptr_t da = (uintptr_t)dest, sa = (uintptr_t)src;
    if (da > sa && da - sa < n) {
        for (uint64_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
    } else {
        for (uint64_t i = 0; i < n; i++) d[i] = s[i];
    }
    return dest;
}

/* ISO C leaves overlapping memcpy undefined; this implementation copies as memmove does. */
static WINAPI void *crt_memcpy(void *dest, const void *src, uint64_t n)
{
    TH_GUARD;
    return crt_memmove(dest, src, n);
}

static WINAPI void *crt_memset(void *dest, int value, uint64_t n)
{
    TH_GUARD;
    unsigned char *d = dest;
    for (uint64_t i = 0; i < n; i++) d[i] = (unsigned char)value;
    return dest;
}

static WINAPI int crt_memcmp(const void *a, const void *b, uint64_t n)
{
    TH_GUARD;
    const unsigned char *x = a, *y = b;
    for (uint64_t i = 0; i < n; i++) {
        if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1;
    }
    return 0;
}

static WINAPI uint64_t crt_strlen(const char *s)
{
    TH_GUARD;
    uint64_t n = 0;
    while (s[n]) n++;
    return n;
}

static WINAPI int crt_strcmp(const char *a, const char *b)
{
    TH_GUARD;
    const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b;
    while (*x && *x == *y) { x++; y++; }
    return *x == *y ? 0 : (*x < *y ? -1 : 1);
}

static WINAPI int crt_wcscmp(const uint16_t *a, const uint16_t *b)
{
    TH_GUARD;
    while (*a && *a == *b) { a++; b++; }
    return *a == *b ? 0 : (*a < *b ? -1 : 1);
}

static WINAPI uint16_t *crt_wcsstr(const uint16_t *s, const uint16_t *sub)
{
    TH_GUARD;
    for (size_t i = 0;; i++) {
        size_t j = 0;
        while (sub[j] && s[i + j] == sub[j]) j++;
        if (!sub[j]) return (uint16_t *)(uintptr_t)(s + i);
        if (!s[i]) return NULL;
    }
}

/* Working msvcrt.dll allocation functions for Windows x64.
 * Separate tracking records keep the returned blocks exact-sized for sanitizers. */
#define CRT_ALLOC_BUCKETS 1024u
typedef struct crt_allocation {
    struct crt_allocation *next;
    void *ptr;
    size_t size;
} crt_allocation;
static crt_allocation *crt_allocations[CRT_ALLOC_BUCKETS];

static size_t crt_alloc_bucket(const void *p)
{
    uint64_t v = (uint64_t)(uintptr_t)p >> 4;
    v ^= v >> 17;
    v *= UINT64_C(0x9e3779b97f4a7c15);
    return (size_t)(v ^ (v >> 29)) % CRT_ALLOC_BUCKETS;
}

static crt_allocation **crt_alloc_find(const void *p)
{
    crt_allocation **link = &crt_allocations[crt_alloc_bucket(p)];
    while (*link && (*link)->ptr != p) link = &(*link)->next;
    return link;
}

static void crt_alloc_insert(crt_allocation *a)
{
    size_t b = crt_alloc_bucket(a->ptr);
    a->next = crt_allocations[b];
    crt_allocations[b] = a;
}

static void crt_release_all(void)
{
    for (size_t i = 0; i < CRT_ALLOC_BUCKETS; i++) {
        crt_allocation *a = crt_allocations[i];
        while (a) {
            crt_allocation *next = a->next;
            free(a->ptr);
            free(a);
            a = next;
        }
        crt_allocations[i] = NULL;
    }
}

static void *crt_alloc_fail(void)
{
    g_last_error = ERROR_NOT_ENOUGH_MEMORY;
    return NULL;
}

static void *crt_alloc_bytes(uint64_t n)
{
    if (n > SIZE_MAX) return NULL;
    return malloc(n ? (size_t)n : 1);
}

static WINAPI void *crt_malloc(uint64_t n)
{
    TH_GUARD;
    if (n > SIZE_MAX || !wcos_register_cleanup()) return crt_alloc_fail();
    crt_allocation *a = malloc(sizeof *a);
    if (!a) return crt_alloc_fail();
    a->ptr = crt_alloc_bytes(n);
    if (!a->ptr) {
        free(a);
        return crt_alloc_fail();
    }
    a->size = (size_t)n;
    crt_alloc_insert(a);
    return a->ptr;
}

static void crt_invalid_allocation(void)
{
    dprintf(2, "wcos-peload: program used an invalid or freed MSVCRT allocation; terminating (exit 3)\n");
    g_exit_code = 3;
    if (g_in_run) th_exit_run();
    crt_release_all();
    vm_release_all();
    _exit(3);
}

static WINAPI void crt_free(void *p)
{
    TH_GUARD;
    if (!p) return;
    crt_allocation **link = crt_alloc_find(p);
    crt_allocation *a = *link;
    if (!a) {
        crt_invalid_allocation();
        return;
    }
    *link = a->next;
    free(a->ptr);
    free(a);
}

static WINAPI void *crt_realloc(void *p, uint64_t n)
{
    TH_GUARD;
    if (!p) return crt_malloc(n);
    crt_allocation **link = crt_alloc_find(p);
    crt_allocation *a = *link;
    if (!a) {
        crt_invalid_allocation();
        return NULL;
    }
    if (n == 0) {
        crt_free(p);
        return NULL;
    }
    void *next = crt_alloc_bytes(n);
    if (!next) return crt_alloc_fail();
    memcpy(next, a->ptr, a->size < n ? a->size : (size_t)n);
    *link = a->next;
    free(a->ptr);
    a->ptr = next;
    a->size = (size_t)n;
    crt_alloc_insert(a);
    return next;
}

/* Working kernel32.dll file time functions. FILETIME counts 100 ns intervals
 * from 1601-01-01. Conversions do not apply time zone changes. */
#define FT_TICKS_PER_SECOND UINT64_C(10000000)
#define FT_TICKS_PER_DAY (FT_TICKS_PER_SECOND * 86400u)

typedef struct {
    uint16_t year, month, weekday, day, hour, minute, second, milliseconds;
} wcos_system_time;

static int ft_leap(unsigned y)
{
    return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

static unsigned ft_month_days(unsigned y, unsigned m)
{
    static const unsigned char days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    return days[m - 1] + (m == 2 && ft_leap(y) ? 1u : 0u);
}

static uint64_t ft_read(const WCOS_FILETIME *p)
{
    WCOS_FILETIME v;
    memcpy(&v, p, sizeof v);
    return ((uint64_t)v.dwHighDateTime << 32) | v.dwLowDateTime;
}

static BOOL ft_invalid(void)
{
    g_last_error = ERROR_INVALID_PARAMETER;
    return 0;
}

static BOOL ft_decode(uint64_t ticks, wcos_system_time *out)
{
    if (ticks > UINT64_C(0x7fffffffffffffff)) return 0;
    uint64_t days = ticks / FT_TICKS_PER_DAY;
    uint64_t rem = ticks % FT_TICKS_PER_DAY;
    out->weekday = (uint16_t)((days + 1) % 7); /* 1601-01-01 was a Monday. */
    unsigned year = 1601 + (unsigned)(days / 146097u) * 400u;
    unsigned day = (unsigned)(days % 146097u);
    while (day >= 365u + (unsigned)ft_leap(year)) {
        day -= 365u + (unsigned)ft_leap(year);
        year++;
    }
    unsigned month = 1;
    while (day >= ft_month_days(year, month)) {
        day -= ft_month_days(year, month);
        month++;
    }
    unsigned seconds = (unsigned)(rem / FT_TICKS_PER_SECOND);
    out->year = (uint16_t)year;
    out->month = (uint16_t)month;
    out->day = (uint16_t)(day + 1);
    out->hour = (uint16_t)(seconds / 3600);
    out->minute = (uint16_t)(seconds / 60 % 60);
    out->second = (uint16_t)(seconds % 60);
    out->milliseconds = (uint16_t)(rem % FT_TICKS_PER_SECOND / 10000);
    return 1;
}

static WINAPI int32_t k32_CompareFileTime(const WCOS_FILETIME *a, const WCOS_FILETIME *b)
{
    TH_GUARD;
    if (!a || !b) { ft_invalid(); return 0; }
    uint64_t x = ft_read(a), y = ft_read(b);
    return (x > y) - (x < y);
}

static WINAPI BOOL k32_FileTimeToSystemTime(const WCOS_FILETIME *ft, wcos_system_time *out)
{
    TH_GUARD;
    wcos_system_time v;
    if (!ft || !out || !ft_decode(ft_read(ft), &v)) return ft_invalid();
    memcpy(out, &v, sizeof v);
    return 1;
}

static WINAPI BOOL k32_FileTimeToDosDateTime(const WCOS_FILETIME *ft, uint16_t *date, uint16_t *time)
{
    TH_GUARD;
    wcos_system_time v;
    if (!ft || !date || !time || !ft_decode(ft_read(ft), &v)) return ft_invalid();
    if (v.year < 1980 || v.year > 2107) return ft_invalid();
    uint16_t d = (uint16_t)(((unsigned)(v.year - 1980) << 9) | ((unsigned)v.month << 5) | v.day);
    uint16_t t = (uint16_t)(((unsigned)v.hour << 11) | ((unsigned)v.minute << 5) | (v.second / 2u));
    memcpy(date, &d, sizeof d);
    memcpy(time, &t, sizeof t);
    return 1;
}

static WINAPI BOOL k32_DosDateTimeToFileTime(uint16_t date, uint16_t time, WCOS_FILETIME *out)
{
    TH_GUARD;
    unsigned year = 1980u + (date >> 9);
    unsigned month = (date >> 5) & 15u;
    unsigned day = date & 31u;
    unsigned hour = time >> 11;
    unsigned minute = (time >> 5) & 63u;
    unsigned second = (time & 31u) * 2u;
    if (!out || month < 1 || month > 12 || day < 1 || day > ft_month_days(year, month) ||
        hour > 23 || minute > 59 || second > 59) return ft_invalid();

    unsigned prev = year - 1;
    unsigned leaps = prev / 4 - prev / 100 + prev / 400;
    unsigned base_leaps = 1600 / 4 - 1600 / 100 + 1600 / 400;
    uint64_t days = (uint64_t)(year - 1601) * 365u + leaps - base_leaps + day - 1;
    for (unsigned m = 1; m < month; m++) days += ft_month_days(year, m);
    uint64_t ticks = days * FT_TICKS_PER_DAY +
                     (uint64_t)(hour * 3600u + minute * 60u + second) * FT_TICKS_PER_SECOND;
    WCOS_FILETIME v = {(DWORD)ticks, (DWORD)(ticks >> 32)};
    memcpy(out, &v, sizeof v);
    return 1;
}

/* Working kernel32.dll virtual memory functions. Each reservation is aligned
 * to 64 KiB; committed pages are tracked individually. */
#define VM_PAGE 4096u
#define VM_GRANULARITY 65536u
#define VM_COMMIT 0x00001000u
#define VM_RESERVE 0x00002000u
#define VM_DECOMMIT 0x00004000u
#define VM_RELEASE 0x00008000u
#define VM_TOP_DOWN 0x00100000u
#define VM_MAX_REGION (UINT64_C(4) * 1024u * 1024u * 1024u)
#define VM_INVALID_ADDRESS 487u
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

typedef struct vm_region {
    struct vm_region *next;
    uintptr_t base;
    size_t len;
    unsigned char *pages; /* 0 = reserved; otherwise the committed Windows protection. */
} vm_region;
static vm_region *vm_regions;

static void vm_release_all(void)
{
    while (vm_regions) {
        vm_region *r = vm_regions;
        vm_regions = r->next;
        munmap((void *)r->base, r->len);
        free(r->pages);
        free(r);
    }
}

static void *vm_fail(DWORD error)
{
    g_last_error = error;
    return NULL;
}

static int vm_protection(DWORD protect)
{
    switch (protect) {
    case 0x01: return PROT_NONE;                 /* PAGE_NOACCESS */
    case 0x02: return PROT_READ;                 /* PAGE_READONLY */
    case 0x04: return PROT_READ | PROT_WRITE;    /* PAGE_READWRITE */
    case 0x10: return PROT_EXEC;                 /* PAGE_EXECUTE */
    case 0x20: return PROT_READ | PROT_EXEC;     /* PAGE_EXECUTE_READ */
    case 0x40: case 0x80:                        /* writable and executable */
        g_last_error = 5; return -1;
    case 0x08:                                   /* PAGE_WRITECOPY */
        g_last_error = 50; return -1;
    default: {
        DWORD base = protect & 0xffu;
        if ((protect & ~0x7ffu) == 0 && (protect & 0x700u)) {
            if (base == 0x40 || base == 0x80) { g_last_error = 5; return -1; }
            if (base == 0x01 || base == 0x02 || base == 0x04 || base == 0x08 ||
                base == 0x10 || base == 0x20) { g_last_error = 50; return -1; }
        }
        g_last_error = ERROR_INVALID_PARAMETER;
        return -1;
    }
    }
}

static vm_region *vm_find(uintptr_t address)
{
    for (vm_region *r = vm_regions; r; r = r->next)
        if (address >= r->base && address - r->base < r->len) return r;
    return NULL;
}

static int vm_range(vm_region *r, uintptr_t address, uint64_t size, size_t *first, size_t *count)
{
    if (!r) return 0;
    size_t offset = (size_t)(address - r->base);
    if (size > r->len - offset) return 0;
    size_t start = offset & ~(size_t)(VM_PAGE - 1);
    size_t end = (offset + (size_t)size + VM_PAGE - 1) & ~(size_t)(VM_PAGE - 1);
    *first = start / VM_PAGE;
    *count = (end - start) / VM_PAGE;
    return 1;
}

static int vm_commit(vm_region *r, size_t first, size_t count, DWORD protect, int host)
{
    if (mprotect((void *)(r->base + first * VM_PAGE), count * VM_PAGE, host) != 0) {
        /* Restore every page to its previous protection if the host fails. */
        size_t i = 0;
        while (i < count) {
            unsigned char old = r->pages[first + i];
            size_t j = i + 1;
            while (j < count && r->pages[first + j] == old) j++;
            DWORD saved = g_last_error;
            int previous = old ? vm_protection(old) : PROT_NONE;
            g_last_error = saved;
            mprotect((void *)(r->base + (first + i) * VM_PAGE), (j - i) * VM_PAGE, previous);
            i = j;
        }
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return 0;
    }
    memset(r->pages + first, (int)protect, count);
    return 1;
}

static WINAPI void *k32_VirtualAlloc(void *address, uint64_t size, DWORD type, DWORD protect)
{
    TH_GUARD;
    DWORD basic = type & ~VM_TOP_DOWN;
    if (!size) return vm_fail(ERROR_INVALID_PARAMETER);
    if (basic != VM_COMMIT && basic != VM_RESERVE && basic != (VM_COMMIT | VM_RESERVE)) {
        DWORD known = VM_COMMIT | VM_RESERVE | VM_TOP_DOWN | 0x00080000u | 0x01000000u |
                      0x20000000u | 0x00400000u | 0x00200000u;
        DWORD unsupported = 0x00080000u | 0x01000000u | 0x20000000u | 0x00400000u | 0x00200000u;
        if ((type & ~known) == 0 && (type & unsupported)) return vm_fail(50);
        return vm_fail(ERROR_INVALID_PARAMETER);
    }
    int host = vm_protection(protect);
    if (host < 0) return NULL;
    if (sysconf(_SC_PAGESIZE) != VM_PAGE) return vm_fail(50);

    uintptr_t a = (uintptr_t)address;
    if (a && basic == VM_COMMIT) {
        if (type & VM_TOP_DOWN) return vm_fail(ERROR_INVALID_PARAMETER);
        vm_region *r = vm_find(a);
        size_t first, count;
        if (!vm_range(r, a, size, &first, &count)) return vm_fail(VM_INVALID_ADDRESS);
        if (!vm_commit(r, first, count, protect, host)) return NULL;
        return (void *)(r->base + first * VM_PAGE);
    }

    uintptr_t start = a & ~(uintptr_t)(VM_GRANULARITY - 1);
    uint64_t prefix = a ? (uint64_t)(a - start) : 0;
    if (a && !start) return vm_fail(VM_INVALID_ADDRESS);
    if (size > VM_MAX_REGION || prefix > VM_MAX_REGION - size) {
        if (a && size > UINTPTR_MAX - a) return vm_fail(VM_INVALID_ADDRESS);
        return vm_fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    size_t len = (size_t)((prefix + size + VM_PAGE - 1) & ~(uint64_t)(VM_PAGE - 1));
    if (a && len > UINTPTR_MAX - start) return vm_fail(VM_INVALID_ADDRESS);
    if (!wcos_register_cleanup()) return vm_fail(ERROR_NOT_ENOUGH_MEMORY);

    vm_region *r = calloc(1, sizeof *r);
    if (!r) return vm_fail(ERROR_NOT_ENOUGH_MEMORY);
    r->pages = calloc(len / VM_PAGE, 1);
    if (!r->pages) { free(r); return vm_fail(ERROR_NOT_ENOUGH_MEMORY); }

    int initial = (basic & VM_COMMIT) ? host : PROT_NONE;
    void *mapped = MAP_FAILED;
    if (a) {
        mapped = mmap((void *)start, len, initial,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        DWORD host_error = errno == ENOMEM ? ERROR_NOT_ENOUGH_MEMORY : VM_INVALID_ADDRESS;
        if (mapped != MAP_FAILED && (uintptr_t)mapped != start) {
            munmap(mapped, len);
            mapped = MAP_FAILED;
            host_error = VM_INVALID_ADDRESS;
        }
        if (mapped == MAP_FAILED) {
            DWORD error = host_error;
            free(r->pages); free(r);
            return vm_fail(error);
        }
    } else {
        size_t total = len + VM_GRANULARITY;
        void *raw = mmap(NULL, total, initial, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (raw == MAP_FAILED) {
            free(r->pages); free(r);
            return vm_fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        uintptr_t p = (uintptr_t)raw;
        uintptr_t aligned = (p + VM_GRANULARITY - 1) & ~(uintptr_t)(VM_GRANULARITY - 1);
        size_t before = (size_t)(aligned - p);
        size_t after = total - before - len;
        if (before) munmap(raw, before);
        if (after) munmap((void *)(aligned + len), after);
        mapped = (void *)aligned;
    }
    r->base = (uintptr_t)mapped;
    r->len = len;
    if (basic & VM_COMMIT) memset(r->pages, (int)protect, len / VM_PAGE);
    r->next = vm_regions;
    vm_regions = r;
    return mapped;
}

static WINAPI BOOL k32_VirtualFree(void *address, uint64_t size, DWORD type)
{
    TH_GUARD;
    if (type != VM_RELEASE && type != VM_DECOMMIT) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    uintptr_t a = (uintptr_t)address;
    vm_region **link = &vm_regions;
    while (*link) {
        vm_region *r = *link;
        if (a >= r->base && a - r->base < r->len) break;
        link = &r->next;
    }
    vm_region *r = *link;
    if (!r) { g_last_error = VM_INVALID_ADDRESS; return 0; }

    if (type == VM_RELEASE) {
        if (a != r->base) { g_last_error = VM_INVALID_ADDRESS; return 0; }
        if (size != 0) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
        if (munmap((void *)r->base, r->len) != 0) {
            g_last_error = ERROR_NOT_ENOUGH_MEMORY;
            return 0;
        }
        *link = r->next;
        free(r->pages);
        free(r);
        return 1;
    }

    size_t first = 0, count = r->len / VM_PAGE;
    if (size == 0) {
        if (a != r->base) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    } else if (!vm_range(r, a, size, &first, &count)) {
        g_last_error = VM_INVALID_ADDRESS;
        return 0;
    }
    void *target = (void *)(r->base + first * VM_PAGE);
    size_t len = count * VM_PAGE;
    void *p = mmap(target, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (p == MAP_FAILED) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return 0;
    }
    memset(r->pages + first, 0, count);
    return 1;
}

/* Working msvcrt.dll standard streams. _iob is a data export: the legacy
 * MSVCRT FILE structure is 48 bytes on Windows x64. */
typedef struct {
    char *ptr;
    int32_t count;
    char *base;
    int32_t flags;
    int32_t file;
    int32_t charbuf;
    int32_t bufsize;
    char *tmpname;
} crt_stdio_file;
_Static_assert(sizeof(crt_stdio_file) == 48, "MSVCRT x64 FILE size");

#define CRT_IOREAD 0x0001
#define CRT_IOWRT  0x0002
#define CRT_IONBF  0x0004
#define CRT_IOEOF  0x0010
#define CRT_IOERR  0x0020
static crt_stdio_file crt_iob[20] = {
    {.flags = CRT_IOREAD | CRT_IONBF, .file = 0},
    {.flags = CRT_IOWRT | CRT_IONBF, .file = 1},
    {.flags = CRT_IOWRT | CRT_IONBF, .file = 2}
};

static void crt_stdio_reset(void)
{
    for (int i = 0; i < 3; i++)
        crt_iob[i].flags = (i == 0 ? CRT_IOREAD : CRT_IOWRT) | CRT_IONBF;
}

/* Compare addresses without dereferencing an unknown stream. */
static int crt_stdio_index(void *stream)
{
    for (int i = 0; i < 3; i++)
        if (stream == (void *)&crt_iob[i]) return i;
    g_last_error = stream ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER;
    return -1;
}

static int crt_stdio_write(void *stream, const void *data, size_t len)
{
    int i = crt_stdio_index(stream);
    if (i < 0) return -1;
    crt_stdio_file *f = &crt_iob[i];
    if (i == 0) {
        f->flags |= CRT_IOERR;
        g_last_error = ERROR_INVALID_HANDLE;
        return -1;
    }
    const unsigned char *p = data;
    while (len) {
        size_t chunk = len > (size_t)INT_MAX ? (size_t)INT_MAX : len;
        ssize_t n = wcos_write_fd(i, p, chunk);
        if (n <= 0) {
            f->flags |= CRT_IOERR;
            g_last_error = n < 0 ? wcos_errno(errno) : ERROR_WRITE_FAULT;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static WINAPI int crt_fflush(void *stream)
{
    TH_GUARD;
    if (!stream) {
        int result = 0;
        DWORD error = g_last_error;
        for (int i = 1; i < 3; i++) {
            if (fcntl(i, F_GETFD) < 0) {
                crt_iob[i].flags |= CRT_IOERR;
                error = wcos_errno(errno);
                result = -1;
            }
        }
        g_last_error = error;
        return result;
    }
    int i = crt_stdio_index(stream);
    if (i < 0) return -1;
    if (i == 0) return 0;
    if (fcntl(i, F_GETFD) < 0) {
        crt_iob[i].flags |= CRT_IOERR;
        g_last_error = wcos_errno(errno);
        return -1;
    }
    return 0;
}

static WINAPI int crt_fputc(int c, void *stream)
{
    TH_GUARD;
    unsigned char b = (unsigned char)c;
    return crt_stdio_write(stream, &b, 1) == 0 ? (int)b : -1;
}

static WINAPI int crt_fputs(const char *s, void *stream)
{
    TH_GUARD;
    if (!s) {
        int i = crt_stdio_index(stream);
        if (i >= 0) crt_iob[i].flags |= CRT_IOERR;
        g_last_error = ERROR_INVALID_PARAMETER;
        return -1;
    }
    return crt_stdio_write(stream, s, strlen(s));
}

static WINAPI int crt_fgetc(void *stream)
{
    TH_GUARD;
    int i = crt_stdio_index(stream);
    if (i < 0) return -1;
    crt_stdio_file *f = &crt_iob[i];
    if (i != 0) {
        f->flags |= CRT_IOERR;
        g_last_error = ERROR_INVALID_HANDLE;
        return -1;
    }
    if (f->flags & CRT_IOEOF) return -1;
    unsigned char b;
    ssize_t n;
    do { n = read(0, &b, 1); } while (n < 0 && errno == EINTR);
    if (n == 1) return (int)b;
    if (n == 0) f->flags |= CRT_IOEOF;
    else {
        f->flags |= CRT_IOERR;
        g_last_error = wcos_errno(errno);
    }
    return -1;
}

/* Working msvcrt.dll startup and exit functions. */
extern char **environ;
typedef void (WINAPI *crt_callback)(void);
typedef struct {
    char **items;
    size_t count, capacity;
} crt_vector;
typedef struct crt_startup {
    struct crt_startup *next;
    crt_vector args, env;
} crt_startup;
static crt_startup *crt_startups;
static crt_callback *crt_exit_callbacks;
typedef int (WINAPI *crt_matherr_fn)(void *);
static char **crt_initenv;
static crt_vector crt_initial_env;
static int32_t crt_commode;
static int32_t crt_fmode = 0x4000; /* _O_TEXT */
static crt_matherr_fn crt_matherr;
static int crt_app_type;
static int crt_prepare_initial_env(void);
static size_t crt_exit_count, crt_exit_capacity;

static void crt_vector_free(crt_vector *v)
{
    for (size_t i = 0; i < v->count; i++) free(v->items[i]);
    free(v->items);
    memset(v, 0, sizeof *v);
}

static void crt_startup_free(crt_startup *s)
{
    crt_vector_free(&s->args);
    crt_vector_free(&s->env);
    free(s);
}

static void crt_runtime_release(void)
{
    crt_vector_free(&crt_initial_env);
    crt_initenv = NULL;
    crt_commode = 0;
    crt_fmode = 0x4000;
    crt_matherr = NULL;
    crt_app_type = 0;
    while (crt_startups) {
        crt_startup *next = crt_startups->next;
        crt_startup_free(crt_startups);
        crt_startups = next;
    }
    free(crt_exit_callbacks);
    crt_exit_callbacks = NULL;
    crt_exit_count = crt_exit_capacity = 0;
}

static int crt_vector_add(crt_vector *v, const char *s)
{
    if (v->count >= (size_t)INT_MAX - 1) return 0;
    if (v->count + 2 > v->capacity) {
        size_t cap = v->capacity ? v->capacity * 2 : 8;
        if (cap > SIZE_MAX / sizeof(char *)) return 0;
        char **next = realloc(v->items, cap * sizeof(char *));
        if (!next) return 0;
        v->items = next;
        v->capacity = cap;
    }
    char *copy = strdup(s);
    if (!copy) return 0;
    v->items[v->count++] = copy;
    v->items[v->count] = NULL;
    return 1;
}

static int crt_space(char c) { return c == ' ' || c == '\t'; }

static int crt_add_argument(crt_vector *v, const char *arg, int wildcards)
{
    if (!wildcards || !v->count || !strpbrk(arg, "*?")) return crt_vector_add(v, arg);
    size_t len = strlen(arg);
    char *pattern = malloc(len * 2 + 1);
    if (!pattern) return 0;
    size_t n = 0;
    for (size_t i = 0; i < len; i++) {
        if (arg[i] == '\\' || arg[i] == '[' || arg[i] == ']') pattern[n++] = '\\';
        pattern[n++] = arg[i];
    }
    pattern[n] = 0;
    glob_t matches;
    memset(&matches, 0, sizeof matches);
    int rc = glob(pattern, 0, NULL, &matches);
    free(pattern);
    int ok = 1;
    if (rc == 0) {
        for (size_t i = 0; i < matches.gl_pathc && ok; i++)
            ok = crt_vector_add(v, matches.gl_pathv[i]);
    } else if (rc == GLOB_NOMATCH) ok = crt_vector_add(v, arg);
    else ok = 0;
    globfree(&matches);
    return ok;
}

static WINAPI int crt_getmainargs(int *argc, char ***argv, char ***envp, int wildcards, void *startinfo)
{
    TH_GUARD;
    (void)startinfo;
    if (!argc || !argv || !envp) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return -1;
    }
    if (!wcos_register_cleanup()) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return -1;
    }
    crt_startup *s = calloc(1, sizeof *s);
    const char *p = g_cmdline ? g_cmdline : "";
    char *buf = malloc(strlen(p) + 1);
    int ok = s && buf;
    if (ok) {
        while (crt_space(*p)) p++;
        size_t n = 0;
        int quoted = 0;
        /* The program name treats backslashes literally. */
        while (*p && (quoted || !crt_space(*p))) {
            if (*p == '"') quoted = !quoted;
            else buf[n++] = *p;
            p++;
        }
        buf[n] = 0;
        ok = crt_vector_add(&s->args, buf);
    }
    while (ok) {
        while (crt_space(*p)) p++;
        if (!*p) break;
        size_t n = 0;
        int quoted = 0;
        while (*p && (quoted || !crt_space(*p))) {
            if (*p == '\\') {
                size_t slashes = 0;
                while (*p == '\\') { slashes++; p++; }
                if (*p == '"') {
                    for (size_t i = 0; i < slashes / 2; i++) buf[n++] = '\\';
                    if (slashes % 2) { buf[n++] = '"'; p++; }
                } else {
                    for (size_t i = 0; i < slashes; i++) buf[n++] = '\\';
                }
            } else if (*p == '"') {
                if (quoted && p[1] == '"') {
                    buf[n++] = '"';
                    p += 2;
                } else {
                    quoted = !quoted;
                    p++;
                }
            } else buf[n++] = *p++;
        }
        buf[n] = 0;
        ok = crt_add_argument(&s->args, buf, wildcards == 1);
    }
    if (ok && environ) {
        for (char **e = environ; *e && ok; e++) ok = crt_vector_add(&s->env, *e);
    }
    if (ok && !s->env.items) {
        s->env.items = calloc(1, sizeof(char *));
        if (!s->env.items) ok = 0;
        else s->env.capacity = 1;
    }
    free(buf);
    if (!ok) {
        if (s) crt_startup_free(s);
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return -1;
    }
    if (!crt_prepare_initial_env()) {
        crt_startup_free(s);
        return -1;
    }
    s->next = crt_startups;
    crt_startups = s;
    *argc = (int)s->args.count;
    *argv = s->args.items;
    *envp = s->env.items;
    return 0;
}

static int crt_prepare_initial_env(void)
{
    if (crt_initenv) return 1;
    if (!wcos_register_cleanup()) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return 0;
    }
    crt_vector v = {0};
    int ok = 1;
    if (environ) {
        for (char **e = environ; *e && ok; e++) ok = crt_vector_add(&v, *e);
    }
    if (ok && !v.items) {
        v.items = calloc(1, sizeof(char *));
        if (v.items) v.capacity = 1;
        else ok = 0;
    }
    if (!ok) {
        crt_vector_free(&v);
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return 0;
    }
    crt_initial_env = v;
    crt_initenv = v.items;
    return 1;
}

static WINAPI void crt_setusermatherr(crt_matherr_fn fn)
{
    TH_GUARD;
    if (!wcos_register_cleanup()) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return;
    }
    crt_matherr = fn;
}

static WINAPI void crt_set_app_type(int type)
{
    TH_GUARD;
    if (type < 0 || type > 2) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return;
    }
    if (!wcos_register_cleanup()) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return;
    }
    crt_app_type = type;
}

static int crt_fd_open(int fd)
{
    return fcntl(fd, F_GETFD) != -1;
}

static WINAPI int crt_isatty(int fd)
{
    TH_GUARD;
    int saved = errno;
    int result = 0;
    if (fd < 0 || fd > 2 || !crt_fd_open(fd)) g_last_error = ERROR_INVALID_HANDLE;
    else result = isatty(fd) ? 1 : 0;
    errno = saved;
    return result;
}

static WINAPI intptr_t crt_get_osfhandle(int fd)
{
    TH_GUARD;
    int saved = errno;
    intptr_t result;
    if (fd < 0 || fd > 2) {
        g_last_error = ERROR_INVALID_HANDLE;
        result = -1;
    } else if (!crt_fd_open(fd)) {
        result = -2;
    } else {
        result = (intptr_t)k32_GetStdHandle((DWORD)(-10 - fd));
    }
    errno = saved;
    return result;
}

static WINAPI void crt_initterm(crt_callback *start, crt_callback *end)
{
    TH_GUARD;
    if (start == end) return;
    if (!start || !end || (uintptr_t)start > (uintptr_t)end ||
        ((uintptr_t)end - (uintptr_t)start) % sizeof(crt_callback) != 0) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return;
    }
    for (crt_callback *p = start; p < end; p++) {
        crt_callback fn;
        memcpy(&fn, p, sizeof fn);
        if (fn) {
            unsigned saved = th_unlock_all();
            fn();
            th_relock(saved);
            th_checkpoint();
        }
    }
}

static WINAPI crt_callback crt_onexit(crt_callback fn)
{
    TH_GUARD;
    if (!fn) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return NULL;
    }
    if (!wcos_register_cleanup()) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    if (crt_exit_count == crt_exit_capacity) {
        size_t cap = crt_exit_capacity ? crt_exit_capacity * 2 : 32;
        if (cap > 65536) {
            g_last_error = ERROR_NOT_ENOUGH_MEMORY;
            return NULL;
        }
        crt_callback *next = realloc(crt_exit_callbacks, cap * sizeof *next);
        if (!next) {
            g_last_error = ERROR_NOT_ENOUGH_MEMORY;
            return NULL;
        }
        crt_exit_callbacks = next;
        crt_exit_capacity = cap;
    }
    crt_exit_callbacks[crt_exit_count++] = fn;
    return fn;
}

static WINAPI __attribute__((noreturn)) void crt_exit(int code)
{
    TH_GUARD;
    while (crt_exit_count) {
        crt_callback fn = crt_exit_callbacks[--crt_exit_count];
        unsigned saved = th_unlock_all();
        fn();
        th_relock(saved);
        th_checkpoint();
    }
    DWORD error = g_last_error;
    crt_fflush(NULL);
    fflush(stdout);
    fflush(stderr);
    g_last_error = error;
    g_exit_code = code;
    if (g_in_run) th_exit_run();
    wcos_release_objects();
    _exit(code);
}

static WINAPI __attribute__((noreturn)) void crt_quick_exit(int code)
{
    TH_GUARD;
    g_exit_code = code;
    if (g_in_run) th_exit_run();
    wcos_release_objects();
    _exit(code);
}

/* Working kernel32.dll directory and file management functions. */
static int fs_saved_cwd = -1;

static void fs_restore_cwd(void)
{
    if (fs_saved_cwd >= 0) {
        int rc;
        do { rc = fchdir(fs_saved_cwd); } while (rc < 0 && errno == EINTR);
        close(fs_saved_cwd);
        fs_saved_cwd = -1;
    }
}

static BOOL fs_fail(int e, const char *path)
{
    DWORD error = wcos_errno(e);
    switch (e) {
    case EEXIST: error = 183; break;       /* ERROR_ALREADY_EXISTS */
    case ENOTEMPTY: error = 145; break;    /* ERROR_DIR_NOT_EMPTY */
    case EXDEV: error = 17; break;         /* ERROR_NOT_SAME_DEVICE */
    case EBUSY: error = 32; break;         /* ERROR_SHARING_VIOLATION */
    case ENOTDIR: error = 267; break;      /* ERROR_DIRECTORY */
    case ENOENT:
        if (path) {
            char parent[PATH_MAX];
            snprintf(parent, sizeof parent, "%s", path);
            char *slash = strrchr(parent, '/');
            if (slash && slash != parent) {
                struct stat st;
                *slash = 0;
                if (stat(parent, &st) != 0 || !S_ISDIR(st.st_mode)) error = 3;
            }
        }
        break;
    default: break;
    }
    g_last_error = error;
    return 0;
}

static BOOL fs_share_delete(const struct stat *st)
{
    if (S_ISLNK(st->st_mode)) return 1;
    for (size_t i = 0; i < WCOS_MAX_OBJECTS; i++) {
        const wcos_object *o = &g_objects[i];
        if (o->kind == WCOS_OBJ_FILE && o->dev == st->st_dev && o->ino == st->st_ino &&
            !(o->share & 4u)) {
            g_last_error = 32;
            return 0;
        }
    }
    return 1;
}

static WINAPI BOOL k32_CreateDirectoryW(const uint16_t *name, void *security)
{
    TH_GUARD;
    char path[PATH_MAX];
    if (!wcos_path_to_utf8(name, path, sizeof path)) return 0;
    if (security) { g_last_error = 50; return 0; }
    if (mkdir(path, 0777) == 0) return 1;
    int e = errno;
    fs_fail(e, path);
    if (e == ENOENT || e == ENOTDIR) g_last_error = 3;
    return 0;
}

static WINAPI BOOL k32_RemoveDirectoryW(const uint16_t *name)
{
    TH_GUARD;
    char path[PATH_MAX];
    struct stat st, cwd;
    if (!wcos_path_to_utf8(name, path, sizeof path)) return 0;
    if (lstat(path, &st) != 0) return fs_fail(errno, path);
    if (S_ISLNK(st.st_mode)) {
        struct stat target;
        if (stat(path, &target) == 0 && !S_ISDIR(target.st_mode)) {
            g_last_error = 267;
            return 0;
        }
        return unlink(path) == 0 ? 1 : fs_fail(errno, path);
    }
    if (!S_ISDIR(st.st_mode)) { g_last_error = 267; return 0; }
    if (stat(".", &cwd) == 0 && cwd.st_dev == st.st_dev && cwd.st_ino == st.st_ino) {
        g_last_error = 5;
        return 0;
    }
    return rmdir(path) == 0 ? 1 : fs_fail(errno, path);
}

static WINAPI BOOL k32_DeleteFileW(const uint16_t *name)
{
    TH_GUARD;
    char path[PATH_MAX];
    struct stat st;
    if (!wcos_path_to_utf8(name, path, sizeof path)) return 0;
    if (lstat(path, &st) != 0) return fs_fail(errno, path);
    if (S_ISDIR(st.st_mode) || (!S_ISLNK(st.st_mode) && !(st.st_mode & 0222))) {
        g_last_error = 5;
        return 0;
    }
    if (!fs_share_delete(&st)) return 0;
    return unlink(path) == 0 ? 1 : fs_fail(errno, path);
}

static int fs_rename_new(const char *from, const char *to)
{
    int rc;
    do {
        rc = (int)syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to, 1u /* RENAME_NOREPLACE */);
    } while (rc < 0 && errno == EINTR);
    if (rc == 0 || (errno != ENOSYS && errno != EINVAL)) return rc;

    struct stat st, dest;
    if (lstat(from, &st) != 0) return -1;
    if (lstat(to, &dest) == 0) { errno = EEXIST; return -1; }
    if (errno != ENOENT) return -1;
    if (S_ISDIR(st.st_mode)) {
        /* The original EINVAL may mean a directory is being moved into itself. */
        errno = EINVAL;
        return -1;
    }
    if (link(from, to) != 0) return -1;
    if (unlink(from) == 0) return 0;
    int e = errno;
    unlink(to);
    errno = e;
    return -1;
}

static int fs_copy_across(const char *from, const char *to, const struct stat *st)
{
    if (S_ISLNK(st->st_mode)) {
        char target[PATH_MAX];
        ssize_t n = readlink(from, target, sizeof target - 1);
        if (n < 0) return -1;
        if ((size_t)n == sizeof target - 1) { errno = ENAMETOOLONG; return -1; }
        target[n] = 0;
        if (symlink(target, to) != 0) return -1;
        if (unlink(from) == 0) return 0;
        int e = errno;
        unlink(to);
        errno = e;
        return -1;
    }
    if (!S_ISREG(st->st_mode)) {
        errno = S_ISDIR(st->st_mode) ? EXDEV : EINVAL;
        return -1;
    }

    int in = open(from, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (in < 0) return -1;
    struct stat opened;
    if (fstat(in, &opened) != 0 || opened.st_dev != st->st_dev || opened.st_ino != st->st_ino) {
        close(in);
        errno = EIO;
        return -1;
    }
    char temp[PATH_MAX];
    const char *slash = strrchr(to, '/');
    int n;
    if (slash) n = snprintf(temp, sizeof temp, "%.*s.wcos-move-XXXXXX", (int)(slash - to + 1), to);
    else n = snprintf(temp, sizeof temp, ".wcos-move-XXXXXX");
    if (n < 0 || (size_t)n >= sizeof temp) {
        close(in);
        errno = ENAMETOOLONG;
        return -1;
    }
    int out = mkstemp(temp);
    if (out < 0) {
        int e = errno;
        close(in);
        errno = e;
        return -1;
    }
    int e = 0;
    char buf[16384];
    for (;;) {
        ssize_t got = read(in, buf, sizeof buf);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) { e = errno; break; }
        if (got == 0) break;
        ssize_t done = 0;
        while (done < got) {
            ssize_t wrote = write(out, buf + done, (size_t)(got - done));
            if (wrote < 0 && errno == EINTR) continue;
            if (wrote <= 0) { e = wrote < 0 ? errno : EIO; break; }
            done += wrote;
        }
        if (e) break;
    }
    if (!e && fchmod(out, opened.st_mode & 0777) != 0) e = errno;
    if (!e) {
        struct timespec times[2] = {opened.st_atim, opened.st_mtim};
        if (futimens(out, times) != 0) e = errno;
    }
    if (close(out) != 0 && !e) e = errno;
    close(in);
    if (!e && fs_rename_new(temp, to) != 0) e = errno;
    if (e) {
        unlink(temp);
        errno = e;
        return -1;
    }
    if (unlink(from) != 0) {
        e = errno;
        unlink(to);
        errno = e;
        return -1;
    }
    return 0;
}

static WINAPI BOOL k32_MoveFileW(const uint16_t *existing, const uint16_t *replacement)
{
    TH_GUARD;
    char from[PATH_MAX], to[PATH_MAX];
    struct stat st;
    if (!wcos_path_to_utf8(existing, from, sizeof from) ||
        !wcos_path_to_utf8(replacement, to, sizeof to)) return 0;
    if (lstat(from, &st) != 0) return fs_fail(errno, from);
    if (!fs_share_delete(&st)) return 0;
    if (fs_rename_new(from, to) == 0) return 1;
    int e = errno;
    if (e == EXDEV && !S_ISDIR(st.st_mode)) {
        if (fs_copy_across(from, to, &st) == 0) return 1;
        e = errno;
    }
    if (e == ENOENT) {
        struct stat dest;
        if (lstat(to, &dest) != 0 && errno == ENOENT) return fs_fail(e, to);
    }
    return fs_fail(e, from);
}

static WINAPI DWORD k32_GetCurrentDirectoryW(DWORD length, uint16_t *buffer)
{
    TH_GUARD;
    char path[PATH_MAX];
    if (!getcwd(path, sizeof path)) {
        fs_fail(errno, NULL);
        return 0;
    }
    uint16_t wide[PATH_MAX];
    DWORD saved = g_last_error;
    int n = k32_MultiByteToWideChar(65001, 0x08u, path, -1, wide, PATH_MAX);
    if (n <= 0) return 0;
    g_last_error = saved;
    if (length < (DWORD)n) return (DWORD)n;
    if (!buffer) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    memcpy(buffer, wide, (size_t)n * sizeof *wide);
    return (DWORD)n - 1;
}

static WINAPI BOOL k32_SetCurrentDirectoryW(const uint16_t *name)
{
    TH_GUARD;
    char path[PATH_MAX];
    if (!wcos_path_to_utf8(name, path, sizeof path)) return 0;
    int fd;
    do { fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        int e = errno;
        fs_fail(e, path);
        if (e == ENOENT) g_last_error = 3;
        return 0;
    }
    char current[PATH_MAX];
    /* Refuse directories whose paths cannot be returned and reused by these APIs. */
    char proc[64];
    snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(proc, current, sizeof current - 1);
    if (n >= 0) {
        current[n] = 0;
        int bad = 0;
        for (ssize_t i = 0; i < n; i++)
            if (current[i] == ':' || current[i] == '\\') bad = 1;
        uint16_t wide[PATH_MAX];
        DWORD saved = g_last_error;
        if (!bad && k32_MultiByteToWideChar(65001, 0x08u, current, -1, wide, PATH_MAX) <= 0) bad = 1;
        if (bad) {
            close(fd);
            g_last_error = 50;
            return 0;
        }
        g_last_error = saved;
    }
    if (g_in_run && fs_saved_cwd < 0) {
        fs_saved_cwd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fs_saved_cwd < 0) {
            int e = errno;
            close(fd);
            return fs_fail(e, NULL);
        }
    }
    int rc;
    do { rc = fchdir(fd); } while (rc < 0 && errno == EINTR);
    int e = errno;
    close(fd);
    return rc == 0 ? 1 : fs_fail(e, path);
}

/* Working kernel32.dll file search and information functions.
 * Public API descriptions:
 * https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findfirstfilew
 * https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findnextfilew
 * https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findclose
 * https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getfileattributesw
 * https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getfileinformationbyhandle */
typedef struct {
    DWORD attributes;
    WCOS_FILETIME created, accessed, written;
    DWORD size_high, size_low;
    DWORD reserved0, reserved1;
    uint16_t name[260];
    uint16_t alternate[14];
} wcos_find_data;

typedef struct {
    DWORD attributes;
    WCOS_FILETIME created, accessed, written;
    DWORD volume;
    DWORD size_high, size_low;
    DWORD links;
    DWORD index_high, index_low;
} wcos_handle_info;

_Static_assert(sizeof(wcos_find_data) == 592, "WIN32_FIND_DATAW size");
_Static_assert(offsetof(wcos_find_data, name) == 44, "WIN32_FIND_DATAW name offset");
_Static_assert(sizeof(wcos_handle_info) == 52, "BY_HANDLE_FILE_INFORMATION size");

#define WCOS_MAX_FINDS 64
typedef struct {
    uintptr_t id;
    DIR *dir;
    uint16_t *pattern;
    char exact[NAME_MAX + 1];
    int has_exact, exact_done;
    int is_stream;
} wcos_find;
static wcos_find g_finds[WCOS_MAX_FINDS];

static void find_free(wcos_find *f)
{
    if (f->dir) closedir(f->dir);
    free(f->pattern);
    memset(f, 0, sizeof *f);
}

static void find_release_all(void)
{
    for (size_t i = 0; i < WCOS_MAX_FINDS; i++)
        if (g_finds[i].id) find_free(&g_finds[i]);
}

static wcos_find *find_lookup(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (v) {
        for (size_t i = 0; i < WCOS_MAX_FINDS; i++)
            if (g_finds[i].id == v) return &g_finds[i];
    }
    g_last_error = ERROR_INVALID_HANDLE;
    return NULL;
}

static WCOS_FILETIME find_time(int64_t sec, uint32_t nsec)
{
    WCOS_FILETIME ft = {0, 0};
    if (sec < -11644473600LL) return ft;
    uint64_t ticks = (uint64_t)(sec + 11644473600LL) * 10000000ULL + nsec / 100;
    ft.dwLowDateTime = (DWORD)ticks;
    ft.dwHighDateTime = (DWORD)(ticks >> 32);
    return ft;
}

#define FP_XATTR_CREATED "user.wcos.creationtime"
#define FP_XATTR_ATTRS "user.wcos.fileattributes"

static DWORD fp_xattr_error(int e)
{
    if (e == ENOTSUP || e == EOPNOTSUPP) return 50;
    return wcos_errno(e);
}

static int fp_read_xattr(int fd, const char *name, int flags, const char *attr,
                         unsigned char *out, size_t size)
{
    ssize_t n;
    if (flags & AT_EMPTY_PATH) {
        n = fgetxattr(fd, attr, out, size);
    } else if (fd == AT_FDCWD) {
        n = lgetxattr(name, attr, out, size);
    } else {
        char path[PATH_MAX];
        int k = snprintf(path, sizeof path, "/proc/self/fd/%d/%s", fd, name);
        if (k < 0 || (size_t)k >= sizeof path) return 0;
        n = lgetxattr(path, attr, out, size);
    }
    return n == (ssize_t)size;
}

static WCOS_FILETIME find_birth(int fd, const char *name, int flags)
{
    unsigned char stored[8];
    if (fp_read_xattr(fd, name, flags, FP_XATTR_CREATED, stored, sizeof stored)) {
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v |= (uint64_t)stored[i] << (i * 8);
        WCOS_FILETIME ft = {(DWORD)v, (DWORD)(v >> 32)};
        return ft;
    }

    struct statx sx;
    WCOS_FILETIME zero = {0, 0};
    memset(&sx, 0, sizeof sx);
    if (statx(fd, name, flags, STATX_BTIME, &sx) == 0 && (sx.stx_mask & STATX_BTIME))
        return find_time(sx.stx_btime.tv_sec, sx.stx_btime.tv_nsec);
    return zero;
}

static DWORD find_attributes(const struct stat *st, const char *name, int target_dir)
{
    DWORD a = 0;
    if (S_ISDIR(st->st_mode)) a |= 0x10u;
    else if (S_ISREG(st->st_mode)) a |= 0x20u;
    if (S_ISLNK(st->st_mode)) {
        a |= 0x400u;
        if (target_dir) a |= 0x10u;
    } else if (!(st->st_mode & 0222)) {
        a |= 0x01u;
    }
    if (name) {
        size_t end = strlen(name);
        while (end > 1 && name[end - 1] == '/') end--;
        size_t begin = end;
        while (begin > 0 && name[begin - 1] != '/') begin--;
        size_t n = end - begin;
        if (n && name[begin] == '.' && !(n == 1) && !(n == 2 && name[begin + 1] == '.'))
            a |= 0x02u;
    }
    return a ? a : 0x80u;
}


static DWORD find_stored_attributes(DWORD a, const struct stat *st, int fd, const char *name, int flags)
{
    unsigned char data[4];
    if (S_ISLNK(st->st_mode) ||
        !fp_read_xattr(fd, name, flags, FP_XATTR_ATTRS, data, sizeof data)) return a;
    DWORD stored = 0;
    for (int i = 0; i < 4; i++) stored |= (DWORD)data[i] << (i * 8);
    a = (a & (0x01u | 0x10u)) | (stored & (0x02u | 0x04u | 0x20u | 0x100u | 0x1000u | 0x2000u));
    return a ? a : 0x80u;
}

static uint32_t find_codepoint(const uint16_t *s, size_t *i)
{
    uint32_t c = s[(*i)++];
    if (c >= 0xD800u && c <= 0xDBFFu && s[*i] >= 0xDC00u && s[*i] <= 0xDFFFu) {
        c = 0x10000u + ((c - 0xD800u) << 10) + (uint32_t)(s[(*i)++] - 0xDC00u);
    }
    return c;
}

static uint32_t find_fold(uint32_t c)
{
    if (c <= 0xFFFFu) return shl_search_fold((uint16_t)c);
    /* Deseret and Osage supplementary letters. */
    if ((c >= 0x10428u && c <= 0x1044Fu) || (c >= 0x104D8u && c <= 0x104FFu)) return c - 40u;
    return c;
}

static int find_matches(const uint16_t *pattern, const uint16_t *name)
{
    /* The traditional *.* pattern enumerates every entry, including names without a dot. */
    if (pattern[0] == '*' && pattern[1] == '.' && pattern[2] == '*' && pattern[3] == 0) return 1;
    size_t p = 0, n = 0, star = SIZE_MAX, retry = 0;
    while (name[n]) {
        if (pattern[p] == '*') {
            star = p++;
            retry = n;
            continue;
        }
        if (pattern[p]) {
            size_t pp = p, nn = n;
            uint32_t a = find_codepoint(pattern, &pp);
            uint32_t b = find_codepoint(name, &nn);
            if (a == '?' || find_fold(a) == find_fold(b)) {
                p = pp;
                n = nn;
                continue;
            }
        }
        if (star == SIZE_MAX) return 0;
        p = star + 1;
        (void)find_codepoint(name, &retry);
        n = retry;
    }
    while (pattern[p] == '*') p++;
    return pattern[p] == 0;
}

static int find_next_entry(wcos_find *f, wcos_find_data *out)
{
    int fd = dirfd(f->dir);
    for (;;) {
        const char *name;
        if (f->has_exact) {
            if (f->exact_done) { g_last_error = 18; return 0; }
            f->exact_done = 1;
            name = f->exact;
        } else {
            errno = 0;
            struct dirent *e = readdir(f->dir);
            if (!e) {
                if (errno == EINTR) continue;
                g_last_error = errno ? wcos_errno(errno) : 18; /* ERROR_NO_MORE_FILES */
                return 0;
            }
            name = e->d_name;
        }

        wcos_find_data data;
        memset(&data, 0, sizeof data);
        DWORD saved = g_last_error;
        int n = k32_MultiByteToWideChar(65001, 0x08u, name, -1, data.name, 260);
        g_last_error = saved;
        /* Skip host names that cannot be represented losslessly in the Windows structure. */
        if (n <= 0) continue;
        if (!f->has_exact && !find_matches(f->pattern, data.name)) continue;

        struct stat st;
        if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) continue; /* removed during enumeration */
            g_last_error = wcos_errno(errno);
            return 0;
        }
        int target_dir = 0;
        if (S_ISLNK(st.st_mode)) {
            struct stat target;
            if (fstatat(fd, name, &target, 0) == 0 && S_ISDIR(target.st_mode)) target_dir = 1;
            data.reserved0 = 0xA000000Cu; /* IO_REPARSE_TAG_SYMLINK */
        }
        data.attributes = find_stored_attributes(find_attributes(&st, name, target_dir), &st, fd, name, AT_SYMLINK_NOFOLLOW);
        data.created = find_birth(fd, name, AT_SYMLINK_NOFOLLOW);
        data.accessed = find_time(st.st_atim.tv_sec, (uint32_t)st.st_atim.tv_nsec);
        data.written = find_time(st.st_mtim.tv_sec, (uint32_t)st.st_mtim.tv_nsec);
        uint64_t size = S_ISDIR(st.st_mode) ? 0 : (uint64_t)st.st_size;
        data.size_high = (DWORD)(size >> 32);
        data.size_low = (DWORD)size;
        *out = data;
        return 1;
    }
}

static WINAPI HANDLE k32_FindFirstFileW(const uint16_t *name, wcos_find_data *out)
{
    TH_GUARD;
    char path[PATH_MAX];
    if (!out) { g_last_error = ERROR_INVALID_PARAMETER; return WIN32_INVALID_HANDLE; }
    if (!wcos_path_to_utf8(name, path, sizeof path)) return WIN32_INVALID_HANDLE;
    size_t len = strlen(path);
    if (path[len - 1] == '/') { g_last_error = 123; return WIN32_INVALID_HANDLE; } /* ERROR_INVALID_NAME */

    char *slash = strrchr(path, '/');
    const char *pattern = path;
    const char *directory = ".";
    if (slash) {
        pattern = slash + 1;
        directory = path;
        if (slash != path) *slash = 0;
    }
    char root[] = "/";
    if (slash == path) directory = root;
    if (strpbrk(directory, "*?")) { g_last_error = 123; return WIN32_INVALID_HANDLE; }

    wcos_find *slot = NULL;
    for (size_t i = 0; i < WCOS_MAX_FINDS; i++)
        if (!g_finds[i].id) { slot = &g_finds[i]; break; }
    if (!slot) { g_last_error = 4; return WIN32_INVALID_HANDLE; }
    if (!wcos_register_cleanup()) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; return WIN32_INVALID_HANDLE; }

    int fd;
    do { fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        int e = errno;
        g_last_error = (e == ENOENT || e == ENOTDIR) ? 3 : wcos_errno(e);
        return WIN32_INVALID_HANDLE;
    }
    DIR *dir = fdopendir(fd);
    if (!dir) {
        int e = errno;
        close(fd);
        g_last_error = wcos_errno(e);
        return WIN32_INVALID_HANDLE;
    }

    memset(slot, 0, sizeof *slot);
    slot->dir = dir;
    DWORD saved = g_last_error;
    int count = k32_MultiByteToWideChar(65001, 0x08u, pattern, -1, NULL, 0);
    if (count > 0) slot->pattern = malloc((size_t)count * sizeof *slot->pattern);
    if (count <= 0 || !slot->pattern ||
        k32_MultiByteToWideChar(65001, 0x08u, pattern, -1, slot->pattern, count) != count) {
        find_free(slot);
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return WIN32_INVALID_HANDLE;
    }
    g_last_error = saved;

    /* Prefer an exact spelling when the host directory also contains a different-case name. */
    if (!strpbrk(pattern, "*?") && strlen(pattern) <= NAME_MAX) {
        struct stat st;
        if (fstatat(fd, pattern, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            memcpy(slot->exact, pattern, strlen(pattern) + 1);
            slot->has_exact = 1;
        }
    }
    if (!find_next_entry(slot, out)) {
        if (g_last_error == 18) g_last_error = 2; /* ERROR_FILE_NOT_FOUND */
        find_free(slot);
        return WIN32_INVALID_HANDLE;
    }
    g_object_serial += 4;
    slot->id = g_object_serial;
    return (HANDLE)slot->id;
}

static WINAPI BOOL k32_FindNextFileW(HANDLE h, wcos_find_data *out)
{
    TH_GUARD;
    wcos_find *f = find_lookup(h);
    if (!f || f->is_stream) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    if (!out) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    return find_next_entry(f, out);
}

static WINAPI BOOL k32_FindClose(HANDLE h)
{
    TH_GUARD;
    wcos_find *f = find_lookup(h);
    if (!f) return 0;
    if (f->is_stream) {
        find_free(f);
        return 1;
    }
    int rc = closedir(f->dir);
    int e = errno;
    f->dir = NULL;
    find_free(f);
    if (rc != 0) { g_last_error = wcos_errno(e); return 0; }
    return 1;
}

static WINAPI DWORD k32_GetFileAttributesW(const uint16_t *name)
{
    TH_GUARD;
    char path[PATH_MAX];
    struct stat st;
    if (!wcos_path_to_utf8(name, path, sizeof path)) return 0xFFFFFFFFu;
    if (lstat(path, &st) != 0) {
        int e = errno;
        fs_fail(e, path);
        if (e == ENOTDIR) g_last_error = 3;
        return 0xFFFFFFFFu;
    }
    int target_dir = 0;
    if (S_ISLNK(st.st_mode)) {
        struct stat target;
        if (stat(path, &target) == 0 && S_ISDIR(target.st_mode)) target_dir = 1;
    }
    return find_stored_attributes(find_attributes(&st, path, target_dir), &st, AT_FDCWD, path, AT_SYMLINK_NOFOLLOW);
}

static WINAPI BOOL k32_GetFileInformationByHandle(HANDLE h, wcos_handle_info *out)
{
    TH_GUARD;
    int fd = handle_to_fd(h);
    if (fd < 0) {
        wcos_object *o = wcos_find_object(h);
        if (!o || o->kind != WCOS_OBJ_FILE) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
        fd = o->fd;
    }
    if (!out) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    struct stat st;
    if (fstat(fd, &st) != 0) { g_last_error = wcos_errno(errno); return 0; }

    char proc[64], path[PATH_MAX];
    snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(proc, path, sizeof path - 1);
    if (n >= 0) path[n] = 0;

    wcos_handle_info info;
    memset(&info, 0, sizeof info);
    info.attributes = find_stored_attributes(find_attributes(&st, n >= 0 ? path : NULL, 0), &st, fd, "", AT_EMPTY_PATH);
    info.created = find_birth(fd, "", AT_EMPTY_PATH);
    info.accessed = find_time(st.st_atim.tv_sec, (uint32_t)st.st_atim.tv_nsec);
    info.written = find_time(st.st_mtim.tv_sec, (uint32_t)st.st_mtim.tv_nsec);
    uint64_t dev = (uint64_t)st.st_dev, size = S_ISDIR(st.st_mode) ? 0 : (uint64_t)st.st_size;
    uint64_t ino = (uint64_t)st.st_ino;
    info.volume = (DWORD)dev ^ (DWORD)(dev >> 32);
    info.size_high = (DWORD)(size >> 32);
    info.size_low = (DWORD)size;
    info.links = (DWORD)st.st_nlink;
    info.index_high = (DWORD)(ino >> 32);
    info.index_low = (DWORD)ino;
    *out = info;
    return 1;
}

/* Working kernel32.dll file position, time and attribute functions.
 * Public API descriptions:
 * https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getfilesize
 * https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-setfilepointer
 * https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-setendoffile
 * https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-gettemppathw
 * https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-setfiletime
 * https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-setfileattributesw */
static int fp_fd(HANDLE h, int write)
{
    int fd = handle_to_fd(h);
    int writable = 0;
    if (fd >= 0) {
        int flags = fcntl(fd, F_GETFL);
        if (flags < 0) { g_last_error = wcos_errno(errno); return -1; }
        writable = (flags & O_ACCMODE) == O_WRONLY || (flags & O_ACCMODE) == O_RDWR;
    } else {
        wcos_object *o = wcos_find_object(h);
        if (!o || o->kind != WCOS_OBJ_FILE) { g_last_error = ERROR_INVALID_HANDLE; return -1; }
        fd = o->fd;
        writable = o->writable;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) { g_last_error = wcos_errno(errno); return -1; }
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) { g_last_error = 1; return -1; } /* ERROR_INVALID_FUNCTION */
    if (write && !writable) { g_last_error = 5; return -1; }
    return fd;
}

static WINAPI DWORD k32_GetFileSize(HANDLE h, DWORD *high)
{
    TH_GUARD;
    int fd = fp_fd(h, 0);
    if (fd < 0) return 0xFFFFFFFFu;
    struct stat st;
    if (fstat(fd, &st) != 0) { g_last_error = wcos_errno(errno); return 0xFFFFFFFFu; }
    uint64_t size = (uint64_t)st.st_size;
    if (high) *high = (DWORD)(size >> 32);
    g_last_error = 0;
    return (DWORD)size;
}

static WINAPI DWORD k32_SetFilePointer(HANDLE h, int32_t low, int32_t *high, DWORD method)
{
    TH_GUARD;
    int fd = fp_fd(h, 0);
    if (fd < 0) return 0xFFFFFFFFu;
    if (method > 2) { g_last_error = ERROR_INVALID_PARAMETER; return 0xFFFFFFFFu; }

    int64_t distance = low;
    if (high) {
        uint64_t bits = ((uint64_t)(uint32_t)*high << 32) | (uint32_t)low;
        memcpy(&distance, &bits, sizeof distance);
    }
    int64_t base = 0;
    if (method == 1) {
        off_t pos = lseek(fd, 0, SEEK_CUR);
        if (pos < 0) { g_last_error = wcos_errno(errno); return 0xFFFFFFFFu; }
        base = (int64_t)pos;
    } else if (method == 2) {
        struct stat st;
        if (fstat(fd, &st) != 0) { g_last_error = wcos_errno(errno); return 0xFFFFFFFFu; }
        base = (int64_t)st.st_size;
    }
    __int128 target = (__int128)base + (__int128)distance;
    if (target < 0) { g_last_error = 131; return 0xFFFFFFFFu; } /* ERROR_NEGATIVE_SEEK */
    if (target > INT64_MAX) { g_last_error = 534; return 0xFFFFFFFFu; } /* ERROR_ARITHMETIC_OVERFLOW */
    if (!high && target > 0xFFFFFFFFLL) { g_last_error = ERROR_INVALID_PARAMETER; return 0xFFFFFFFFu; }

    off_t pos = lseek(fd, (off_t)target, SEEK_SET);
    if (pos < 0) { g_last_error = wcos_errno(errno); return 0xFFFFFFFFu; }
    uint64_t result = (uint64_t)pos;
    if (high) {
        uint32_t upper = (uint32_t)(result >> 32);
        memcpy(high, &upper, sizeof upper);
    }
    g_last_error = 0;
    return (DWORD)result;
}

static WINAPI BOOL k32_SetEndOfFile(HANDLE h)
{
    TH_GUARD;
    int fd = fp_fd(h, 1);
    if (fd < 0) return 0;
    off_t pos = lseek(fd, 0, SEEK_CUR);
    if (pos < 0) { g_last_error = wcos_errno(errno); return 0; }
    int rc;
    do { rc = ftruncate(fd, pos); } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        int e = errno;
        g_last_error = e == EFBIG ? 223 : wcos_errno(e); /* ERROR_FILE_TOO_LARGE */
        return 0;
    }
    return 1;
}

static WINAPI DWORD k32_GetTempPathW(DWORD length, uint16_t *buffer)
{
    TH_GUARD;
    static const char *const vars[] = {"TMP", "TEMP", "USERPROFILE", "TMPDIR"};
    const char *selected = "/tmp";
    for (size_t i = 0; i < sizeof vars / sizeof vars[0]; i++) {
        const char *v = getenv(vars[i]);
        if (v && *v) { selected = v; break; }
    }
    size_t slen = strlen(selected);
    if (slen >= PATH_MAX) { g_last_error = 206; return 0; }

    char input[PATH_MAX * 2];
    size_t n = 0;
    if (selected[0] != '/' && selected[0] != '\\') {
        if (!getcwd(input, PATH_MAX)) { g_last_error = wcos_errno(errno); return 0; }
        n = strlen(input);
        input[n++] = '/';
    }
    memcpy(input + n, selected, slen + 1);
    for (size_t i = n; input[i]; i++) {
        if (input[i] == '\\') input[i] = '/';
        if (input[i] == ':') { g_last_error = 50; return 0; }
    }
    if (input[0] == '/' && input[1] == '/') { g_last_error = 50; return 0; }

    char path[PATH_MAX * 2 + 2];
    size_t out = 1;
    path[0] = '/';
    char *save = NULL;
    for (char *part = strtok_r(input, "/", &save); part; part = strtok_r(NULL, "/", &save)) {
        if (!strcmp(part, ".")) continue;
        if (!strcmp(part, "..")) {
            if (out > 1) {
                out--; /* remove trailing slash */
                while (out > 1 && path[out - 1] != '/') out--;
            }
            continue;
        }
        size_t k = strlen(part);
        if (out + k + 2 > PATH_MAX) { g_last_error = 206; return 0; }
        memcpy(path + out, part, k);
        out += k;
        path[out++] = '/';
    }
    path[out] = 0;

    uint16_t wide[PATH_MAX];
    DWORD saved = g_last_error;
    int count = k32_MultiByteToWideChar(65001, 0x08u, path, -1, wide, PATH_MAX);
    if (count <= 0) return 0;
    g_last_error = saved;
    if (length < (DWORD)count) return (DWORD)count;
    if (!buffer) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    memcpy(buffer, wide, (size_t)count * sizeof *wide);
    return (DWORD)count - 1;
}

static int fp_convert_time(const WCOS_FILETIME *ft, struct timespec *ts, uint64_t *value)
{
    *value = ft ? ((uint64_t)ft->dwHighDateTime << 32) | ft->dwLowDateTime : 0;
    ts->tv_sec = 0;
    ts->tv_nsec = UTIME_OMIT;
    if (!*value) return 1;
    if (*value == UINT64_MAX || *value == UINT64_MAX - 1) {
        g_last_error = 50; /* disabling or restoring automatic timestamp updates */
        return 0;
    }
    if (*value > INT64_MAX) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    ts->tv_sec = (time_t)((int64_t)(*value / 10000000ULL) - 11644473600LL);
    ts->tv_nsec = (long)(*value % 10000000ULL) * 100;
    return 1;
}

static WINAPI BOOL k32_SetFileTime(HANDLE h, const WCOS_FILETIME *created,
                                   const WCOS_FILETIME *accessed, const WCOS_FILETIME *written)
{
    TH_GUARD;
    int fd = fp_fd(h, 1);
    if (fd < 0) return 0;
    struct timespec times[2], unused;
    uint64_t creation, a, w;
    if (!fp_convert_time(created, &unused, &creation) ||
        !fp_convert_time(accessed, &times[0], &a) ||
        !fp_convert_time(written, &times[1], &w)) return 0;

    if (creation) {
        unsigned char data[8];
        for (int i = 0; i < 8; i++) data[i] = (unsigned char)(creation >> (i * 8));
        unsigned char previous[8];
        ssize_t old = fgetxattr(fd, FP_XATTR_CREATED, previous, sizeof previous);
        if (fsetxattr(fd, FP_XATTR_CREATED, data, sizeof data, 0) != 0) {
            g_last_error = fp_xattr_error(errno);
            return 0;
        }
        if ((a || w) && futimens(fd, times) != 0) {
            int e = errno;
            if (old == (ssize_t)sizeof previous) fsetxattr(fd, FP_XATTR_CREATED, previous, sizeof previous, 0);
            else fremovexattr(fd, FP_XATTR_CREATED);
            g_last_error = wcos_errno(e);
            return 0;
        }
        return 1;
    }
    if ((a || w) && futimens(fd, times) != 0) {
        g_last_error = wcos_errno(errno);
        return 0;
    }
    return 1;
}

static WINAPI BOOL k32_SetFileAttributesW(const uint16_t *name, DWORD attributes)
{
    TH_GUARD;
    char path[PATH_MAX];
    if (!wcos_path_to_utf8(name, path, sizeof path)) return 0;
    const DWORD supported = 0x01u | 0x02u | 0x04u | 0x20u | 0x80u | 0x100u | 0x1000u | 0x2000u;
    if (attributes & ~(supported | 0x10u)) { g_last_error = 50; return 0; }

    int fd;
    do { fd = open(path, O_PATH | O_CLOEXEC | O_NOFOLLOW); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        int e = errno;
        fs_fail(e, path);
        if (e == ENOTDIR) g_last_error = 3;
        return 0;
    }
    BOOL result = 0;
    struct stat st;
    char proc[64];
    snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
    if (fstat(fd, &st) != 0) { g_last_error = wcos_errno(errno); goto done; }
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) { g_last_error = 50; goto done; }
    if ((attributes & 0x10u) && !S_ISDIR(st.st_mode)) { g_last_error = 50; goto done; }

    DWORD stored = attributes & ~(0x01u | 0x10u | 0x80u);
    unsigned char data[4], previous[4];
    for (int i = 0; i < 4; i++) data[i] = (unsigned char)(stored >> (i * 8));
    ssize_t old = getxattr(proc, FP_XATTR_ATTRS, previous, sizeof previous);
    mode_t original = st.st_mode & 07777;
    mode_t mode = original;
    if (S_ISREG(st.st_mode)) {
        if (attributes & 0x01u) mode &= ~(mode_t)0222;
        else if (!(mode & 0222)) mode |= 0200;
    }

    int changed_xattr = 0;
    if (!(old == (ssize_t)sizeof data && memcmp(previous, data, sizeof data) == 0)) {
        int rc = setxattr(proc, FP_XATTR_ATTRS, data, sizeof data, 0);
        int e = errno;
        /* Linux user extended attributes require write permission. The owner may
         * still change the attributes of a read-only file. */
        if (rc != 0 && (e == EACCES || e == EPERM) && S_ISREG(st.st_mode) &&
            !(original & 0200) && chmod(proc, original | 0200) == 0) {
            rc = setxattr(proc, FP_XATTR_ATTRS, data, sizeof data, 0);
            e = errno;
            if (chmod(proc, original) != 0) {
                int restore = errno;
                if (rc == 0) {
                    if (old == (ssize_t)sizeof previous)
                        setxattr(proc, FP_XATTR_ATTRS, previous, sizeof previous, 0);
                    else removexattr(proc, FP_XATTR_ATTRS);
                }
                g_last_error = wcos_errno(restore);
                goto done;
            }
        }
        if (rc != 0) {
            /* Filesystems without user extended attributes can still change read-only permissions. */
            DWORD defaults = find_attributes(&st, path, 0) & ~(0x01u | 0x10u | 0x80u);
            if ((e != ENOTSUP && e != EOPNOTSUPP) || stored != defaults) {
                g_last_error = fp_xattr_error(e);
                goto done;
            }
        } else changed_xattr = 1;
    }

    if (mode != original && chmod(proc, mode) != 0) {
        int e = errno;
        if (changed_xattr) {
            if (old == (ssize_t)sizeof previous) setxattr(proc, FP_XATTR_ATTRS, previous, sizeof previous, 0);
            else removexattr(proc, FP_XATTR_ATTRS);
        }
        g_last_error = wcos_errno(e);
        goto done;
    }
    result = 1;
done:
    close(fd);
    return result;
}

/* Working kernel32.dll system information, disk space and local time functions. */
#define SI_MIN_ADDRESS UINT64_C(0x10000)
#define SI_END_ADDRESS UINT64_C(0x00007ffffffff000)

typedef struct {
    uint16_t architecture, reserved;
    DWORD page_size;
    void *minimum_address, *maximum_address;
    uintptr_t processor_mask;
    DWORD processors, processor_type, allocation_granularity;
    uint16_t processor_level, processor_revision;
} wcos_system_info;

typedef struct {
    DWORD length, load;
    uint64_t total_phys, avail_phys, total_commit, avail_commit;
    uint64_t total_virtual, avail_virtual, avail_extended;
} wcos_memory_status;

_Static_assert(sizeof(wcos_system_info) == 48, "SYSTEM_INFO size");
_Static_assert(sizeof(wcos_memory_status) == 64, "MEMORYSTATUSEX size");

static WINAPI void k32_GetSystemInfo(void *out)
{
    TH_GUARD;
    if (!out) { g_last_error = ERROR_INVALID_PARAMETER; return; }
    wcos_system_info v;
    memset(&v, 0, sizeof v);
    v.architecture = 9; /* PROCESSOR_ARCHITECTURE_AMD64 */
    long page = sysconf(_SC_PAGESIZE);
    v.page_size = page > 0 ? (DWORD)page : VM_PAGE;
    v.minimum_address = (void *)(uintptr_t)SI_MIN_ADDRESS;
    v.maximum_address = (void *)(uintptr_t)(SI_END_ADDRESS - 1);
    v.processor_type = 8664;
    v.allocation_granularity = VM_GRANULARITY;

    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof set, &set) == 0 && CPU_COUNT(&set) > 0) {
        int high = 0;
        for (int i = 64; i < CPU_SETSIZE; i++) if (CPU_ISSET(i, &set)) high = 1;
        for (int i = 0; i < CPU_SETSIZE && v.processors < 64; i++) {
            if (!CPU_ISSET(i, &set)) continue;
            unsigned bit = high ? v.processors : (unsigned)i;
            v.processor_mask |= (uintptr_t)1 << bit;
            v.processors++;
        }
    } else {
        long n = sysconf(_SC_NPROCESSORS_ONLN);
        v.processors = n < 1 ? 1 : n > 64 ? 64 : (DWORD)n;
        for (DWORD i = 0; i < v.processors; i++) v.processor_mask |= (uintptr_t)1 << i;
    }

#if defined(__x86_64__)
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        unsigned family = (eax >> 8) & 15u;
        unsigned model = (eax >> 4) & 15u;
        unsigned stepping = eax & 15u;
        if (family == 6 || family == 15) model |= ((eax >> 16) & 15u) << 4;
        if (family == 15) family += (eax >> 20) & 255u;
        v.processor_level = (uint16_t)family;
        v.processor_revision = (uint16_t)((model << 8) | stepping);
    }
#endif
    memcpy(out, &v, sizeof v);
}

static uint64_t si_min(uint64_t a, uint64_t b) { return a < b ? a : b; }

static WINAPI BOOL k32_GlobalMemoryStatusEx(void *out)
{
    TH_GUARD;
    if (!out) return ft_invalid();
    DWORD length;
    memcpy(&length, out, sizeof length);
    if (length != sizeof(wcos_memory_status)) return ft_invalid();

    FILE *f = fopen("/proc/meminfo", "re");
    if (!f) { g_last_error = wcos_errno(errno); return 0; }
    uint64_t total = 0, available = 0, free_mem = 0, buffers = 0, cached = 0;
    uint64_t swap_total = 0, swap_free = 0, commit_limit = 0, committed = 0;
    int have_total = 0, have_available = 0;
    char content[16384];
    size_t used = fread(content, 1, sizeof content - 1, f);
    content[used] = 0;
    int truncated = used == sizeof content - 1;
    for (char *line = content; line && *line; ) {
        char *next = strchr(line, '\n');
        if (next) *next++ = 0;
        char key[64];
        unsigned long long value;
        if (sscanf(line, "%63[^:]: %llu", key, &value) != 2) continue;
        uint64_t bytes = (uint64_t)value * 1024u;
        if (!strcmp(key, "MemTotal")) { total = bytes; have_total = 1; }
        else if (!strcmp(key, "MemAvailable")) { available = bytes; have_available = 1; }
        else if (!strcmp(key, "MemFree")) free_mem = bytes;
        else if (!strcmp(key, "Buffers")) buffers = bytes;
        else if (!strcmp(key, "Cached")) cached = bytes;
        else if (!strcmp(key, "SwapTotal")) swap_total = bytes;
        else if (!strcmp(key, "SwapFree")) swap_free = bytes;
        else if (!strcmp(key, "CommitLimit")) commit_limit = bytes;
        else if (!strcmp(key, "Committed_AS")) committed = bytes;
        line = next;
    }
    int failed = ferror(f) || truncated;
    fclose(f);
    if (failed || !have_total || !total) { g_last_error = 31; return 0; }
    if (!have_available) available = free_mem + buffers + cached;
    available = si_min(available, total);

    wcos_memory_status v;
    memset(&v, 0, sizeof v);
    v.length = sizeof v;
    v.total_phys = total;
    v.avail_phys = available;
    v.load = (DWORD)((unsigned __int128)(total - available) * 100u / total);

    /* With heuristic overcommit, CommitLimit is not an enforced limit. */
    int strict = 0;
    f = fopen("/proc/sys/vm/overcommit_memory", "re");
    if (f) {
        int mode = 0;
        if (fscanf(f, "%d", &mode) == 1 && mode == 2) strict = 1;
        fclose(f);
    }
    if (strict && commit_limit) {
        v.total_commit = commit_limit;
        v.avail_commit = commit_limit > committed ? commit_limit - committed : 0;
    } else {
        v.total_commit = total + swap_total;
        v.avail_commit = available + si_min(swap_free, swap_total);
    }

    unsigned long long virt_pages = 0, resident_pages = 0;
    f = fopen("/proc/self/statm", "re");
    if (!f) { g_last_error = wcos_errno(errno); return 0; }
    int got = fscanf(f, "%llu %llu", &virt_pages, &resident_pages);
    fclose(f);
    long page = sysconf(_SC_PAGESIZE);
    if (got != 2 || page <= 0) { g_last_error = 31; return 0; }
    uint64_t virt = (uint64_t)virt_pages * (uint64_t)page;
    v.total_virtual = SI_END_ADDRESS - SI_MIN_ADDRESS;
    v.avail_virtual = v.total_virtual > virt ? v.total_virtual - virt : 0;

    struct rlimit lim;
    if (getrlimit(RLIMIT_AS, &lim) == 0 && lim.rlim_cur != RLIM_INFINITY) {
        uint64_t cap = (uint64_t)lim.rlim_cur;
        uint64_t left = cap > virt ? cap - virt : 0;
        v.total_virtual = si_min(v.total_virtual, cap);
        v.avail_virtual = si_min(v.avail_virtual, left);
        v.total_commit = si_min(v.total_commit, cap);
        v.avail_commit = si_min(v.avail_commit, left);
    }
    memcpy(out, &v, sizeof v);
    return 1;
}

static BOOL si_disk(const uint16_t *name, struct statvfs *fs, uint64_t *unit)
{
    char path[PATH_MAX];
    /* NULL refers to the filesystem containing the current directory. */
    if (name) {
        if (!wcos_path_to_utf8(name, path, sizeof path)) return 0;
    } else memcpy(path, ".", 2);
    struct stat st;
    if (stat(path, &st) != 0) return fs_fail(errno, path);
    if (!S_ISDIR(st.st_mode)) { g_last_error = 267; return 0; }
    if (faccessat(AT_FDCWD, path, R_OK, AT_EACCESS) != 0) return fs_fail(errno, path);
    int rc;
    do { rc = statvfs(path, fs); } while (rc != 0 && errno == EINTR);
    if (rc != 0) return fs_fail(errno, path);
    *unit = fs->f_frsize ? fs->f_frsize : fs->f_bsize;
    if (!*unit) { g_last_error = 31; return 0; }
    return 1;
}

static BOOL si_bytes(uint64_t blocks, uint64_t unit, uint64_t *out)
{
    if (blocks && unit > UINT64_MAX / blocks) { g_last_error = 534; return 0; }
    *out = blocks * unit;
    return 1;
}

static WINAPI BOOL k32_GetDiskFreeSpaceExW(const uint16_t *name, void *available, void *total, void *free_bytes)
{
    TH_GUARD;
    struct statvfs fs;
    uint64_t unit, a, t, f;
    if (!si_disk(name, &fs, &unit)) return 0;
    if (!si_bytes(fs.f_bavail, unit, &a) || !si_bytes(fs.f_blocks, unit, &t) ||
        !si_bytes(fs.f_bfree, unit, &f)) return 0;
    if (available) memcpy(available, &a, sizeof a);
    if (total) memcpy(total, &t, sizeof t);
    if (free_bytes) memcpy(free_bytes, &f, sizeof f);
    return 1;
}

static WINAPI BOOL k32_GetDiskFreeSpaceW(const uint16_t *name, void *sectors, void *bytes,
                                         void *free_clusters, void *total_clusters)
{
    TH_GUARD;
    struct statvfs fs;
    uint64_t unit;
    if (!si_disk(name, &fs, &unit)) return 0;
    uint64_t sector = unit % 512u == 0 ? 512u : 1u;
    uint64_t per = unit / sector;
    uint64_t free_n = fs.f_bavail, total_n = fs.f_blocks;
    /* Enlarge the reported cluster size when counts do not fit in 32 bits. */
    while (free_n > UINT32_MAX || total_n > UINT32_MAX || per > UINT32_MAX) {
        if (per > UINT64_MAX / 2u) { g_last_error = 534; return 0; }
        per *= 2u;
        free_n /= 2u;
        total_n /= 2u;
        if (per > UINT32_MAX) {
            /* Move the scale into the sector size if necessary. */
            if (sector <= UINT32_MAX / 2u) { sector *= 2u; per /= 2u; }
            else { g_last_error = 534; return 0; }
        }
    }
    DWORD values[4] = {(DWORD)per, (DWORD)sector, (DWORD)free_n, (DWORD)total_n};
    void *outs[4] = {sectors, bytes, free_clusters, total_clusters};
    for (int i = 0; i < 4; i++) if (outs[i]) memcpy(outs[i], &values[i], sizeof(DWORD));
    return 1;
}

/* Both legacy conversions use the time zone offset in effect now, including
 * its current daylight saving adjustment. */
static BOOL si_convert_time(const WCOS_FILETIME *in, WCOS_FILETIME *out, int to_local)
{
    if (!in || !out || in == out) return ft_invalid();
    uint64_t value = ft_read(in);
    const uint64_t max = UINT64_C(0x7fffffffffffffff);
    if (value > max) return ft_invalid();
    time_t now = time(NULL);
    struct tm local;
    tzset();
    if (now == (time_t)-1 || !localtime_r(&now, &local)) { g_last_error = 31; return 0; }
    int64_t offset = (int64_t)local.tm_gmtoff;
    if (!to_local) offset = -offset;
    uint64_t delta = (uint64_t)(offset < 0 ? -offset : offset) * FT_TICKS_PER_SECOND;
    if (offset < 0) {
        if (value < delta) return ft_invalid();
        value -= delta;
    } else {
        if (value > max - delta) return ft_invalid();
        value += delta;
    }
    WCOS_FILETIME result = {(DWORD)value, (DWORD)(value >> 32)};
    memcpy(out, &result, sizeof result);
    return 1;
}

static WINAPI BOOL k32_FileTimeToLocalFileTime(const WCOS_FILETIME *in, WCOS_FILETIME *out)
{
    TH_GUARD;
    return si_convert_time(in, out, 1);
}

static WINAPI BOOL k32_LocalFileTimeToFileTime(const WCOS_FILETIME *in, WCOS_FILETIME *out)
{
    TH_GUARD;
    return si_convert_time(in, out, 0);
}

/* Working kernel32.dll file mappings, semaphores and multiple-object waits.
 * Named objects are visible only within the current diagnostic process. */
#define MS_MAP_COPY 0x0001u
#define MS_MAP_WRITE 0x0002u
#define MS_MAP_READ 0x0004u
#define MS_MAP_ALL 0x000f001fu
#define MS_MAX_ANON (UINT64_C(1024) * 1024u * 1024u)

typedef struct ms_view {
    struct ms_view *next;
    void *base;
    size_t len;
    ms_shared *shared;
} ms_view;

static ms_shared *ms_objects;
static ms_view *ms_views;

static void ms_drop(ms_shared *m)
{
    if (--m->refs) return;
    for (ms_shared **p = &ms_objects; *p; p = &(*p)->next) {
        if (*p == m) { *p = m->next; break; }
    }
    if (m->fd >= 0) close(m->fd);
    free(m);
}

static void ms_release_all(void)
{
    while (ms_views) {
        ms_view *v = ms_views;
        ms_views = v->next;
        munmap(v->base, v->len);
        free(v);
    }
    while (ms_objects) {
        ms_shared *m = ms_objects;
        ms_objects = m->next;
        if (m->fd >= 0) close(m->fd);
        free(m);
    }
}

static void *ms_fail(DWORD error)
{
    g_last_error = error;
    return NULL;
}

typedef struct {
    const uint16_t *text;
    size_t len;
    int named;
} ms_name;

static int ms_prefix(const uint16_t *s, const char *prefix)
{
    size_t i = 0;
    for (; prefix[i]; i++) if (s[i] != (uint16_t)(unsigned char)prefix[i]) return 0;
    return (int)i;
}

static int ms_parse_name(const uint16_t *name, ms_name *out)
{
    memset(out, 0, sizeof *out);
    if (!name) return 1;
    size_t n = 0;
    while (n <= 260 && name[n]) n++;
    if (n > 260) { g_last_error = 206; return 0; }
    if (!n) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    int prefix = ms_prefix(name, "Local\\");
    if (!prefix) prefix = ms_prefix(name, "Global\\");
    out->text = name + prefix;
    out->len = n - (size_t)prefix;
    out->named = 1;
    if (!out->len) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    for (size_t i = 0; i < out->len; i++) {
        if (out->text[i] == '\\') { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    }
    return 1;
}

static ms_shared *ms_lookup(const ms_name *n)
{
    if (!n->named) return NULL;
    for (ms_shared *m = ms_objects; m; m = m->next) {
        if (m->named && m->handles && m->name_len == n->len &&
            !memcmp(m->name, n->text, n->len * sizeof(uint16_t))) return m;
    }
    return NULL;
}

static ms_shared *ms_new(int kind, const ms_name *n)
{
    ms_shared *m = calloc(1, sizeof *m);
    if (!m) return ms_fail(ERROR_NOT_ENOUGH_MEMORY);
    m->kind = kind;
    m->fd = -1;
    m->named = n->named;
    m->name_len = n->len;
    if (n->len) memcpy(m->name, n->text, n->len * sizeof(uint16_t));
    m->next = ms_objects;
    ms_objects = m;
    return m;
}

static HANDLE ms_handle(wcos_object *slot, ms_shared *m, DWORD access)
{
    memset(slot, 0, sizeof *slot);
    slot->kind = m->kind;
    slot->fd = -1;
    slot->shared = m;
    slot->access = access;
    m->refs++;
    m->handles++;
    return wcos_publish_object(slot);
}

/* Normalize requested mapping access to read, write or copy. */
static DWORD ms_access(DWORD access)
{
    if (access == MS_MAP_ALL || access == 0x10000000u) return MS_MAP_WRITE;
    if (access == 0x80000000u) return MS_MAP_READ;
    if (access == 0x40000000u || access == 0xc0000000u) return MS_MAP_WRITE;
    if (access == MS_MAP_READ || access == MS_MAP_COPY) return access;
    if (access == MS_MAP_WRITE || access == (MS_MAP_WRITE | MS_MAP_READ)) return MS_MAP_WRITE;
    if (access == (MS_MAP_COPY | MS_MAP_READ)) return MS_MAP_COPY;
    return 0;
}

static DWORD ms_access_error(DWORD access)
{
    if (!access) return ERROR_INVALID_PARAMETER;
    if (access & (0x20u | 0x80000000u)) return 50;
    return ERROR_INVALID_PARAMETER;
}

static WINAPI HANDLE k32_CreateFileMappingW(HANDLE file, void *security, DWORD protect,
                                            DWORD high, DWORD low, const uint16_t *name)
{
    TH_GUARD;
    if (security) return ms_fail(50);
    DWORD prot = protect & ~0x08000000u; /* SEC_COMMIT */
    if (prot != 0x02 && prot != 0x04 && prot != 0x08) {
        DWORD base = protect & 0xffu;
        if (base == 0x02 || base == 0x04 || base == 0x08 || base == 0x10 ||
            base == 0x20 || base == 0x40 || base == 0x80) return ms_fail(50);
        return ms_fail(ERROR_INVALID_PARAMETER);
    }
    ms_name n;
    if (!ms_parse_name(name, &n)) return NULL;
    wcos_object *slot = wcos_free_object();
    if (!slot) return NULL;
    ms_shared *existing = ms_lookup(&n);
    if (existing) {
        if (existing->kind != WCOS_OBJ_MAPPING) return ms_fail(ERROR_INVALID_HANDLE);
        if (prot == 0x04 && !existing->writable) return ms_fail(5);
        HANDLE h = ms_handle(slot, existing, prot == 0x04 ? MS_MAP_WRITE : MS_MAP_READ);
        g_last_error = 183;
        return h;
    }

    uint64_t size = ((uint64_t)high << 32) | low;
    int fd = -1;
    if (file == WIN32_INVALID_HANDLE) {
        if (!size) return ms_fail(ERROR_INVALID_PARAMETER);
        if (size > MS_MAX_ANON) return ms_fail(ERROR_NOT_ENOUGH_MEMORY);
        fd = memfd_create("wcos-file-mapping", MFD_CLOEXEC);
        if (fd < 0) return ms_fail(wcos_errno(errno));
        int rc;
        do { rc = ftruncate(fd, (off_t)size); } while (rc < 0 && errno == EINTR);
        if (rc < 0) { int e = errno; close(fd); return ms_fail(wcos_errno(e)); }
    } else {
        wcos_object *f = wcos_find_object(file);
        if (!f || f->kind != WCOS_OBJ_FILE) return ms_fail(ERROR_INVALID_HANDLE);
        if (!f->readable || (prot == 0x04 && !f->writable)) return ms_fail(5);
        struct stat st;
        if (fstat(f->fd, &st) != 0) return ms_fail(wcos_errno(errno));
        if (!S_ISREG(st.st_mode)) return ms_fail(50);
        if (!size) size = (uint64_t)st.st_size;
        if (!size) return ms_fail(1006); /* ERROR_FILE_INVALID */
        if (size > (uint64_t)INT64_MAX) return ms_fail(ERROR_INVALID_PARAMETER);
        if (size > (uint64_t)st.st_size) {
            if (prot != 0x04) return ms_fail(1006);
            int rc;
            do { rc = ftruncate(f->fd, (off_t)size); } while (rc < 0 && errno == EINTR);
            if (rc < 0) return ms_fail(wcos_errno(errno));
        }
        fd = fcntl(f->fd, F_DUPFD_CLOEXEC, 3);
        if (fd < 0) return ms_fail(wcos_errno(errno));
    }
    ms_shared *m = ms_new(WCOS_OBJ_MAPPING, &n);
    if (!m) { close(fd); return NULL; }
    m->fd = fd;
    m->size = size;
    m->writable = prot == 0x04;
    HANDLE h = ms_handle(slot, m, m->writable ? MS_MAP_WRITE : MS_MAP_READ);
    if (n.named) g_last_error = 0;
    return h;
}

static WINAPI HANDLE k32_OpenFileMappingW(DWORD desired, BOOL inherit, const uint16_t *name)
{
    TH_GUARD;
    if (!name) return ms_fail(ERROR_INVALID_PARAMETER);
    DWORD access = ms_access(desired);
    if (!access) return ms_fail(ms_access_error(desired));
    if (inherit) return ms_fail(50);
    ms_name n;
    if (!ms_parse_name(name, &n)) return NULL;
    ms_shared *m = ms_lookup(&n);
    if (!m) return ms_fail(2);
    if (m->kind != WCOS_OBJ_MAPPING) return ms_fail(ERROR_INVALID_HANDLE);
    if (access == MS_MAP_WRITE && !m->writable) return ms_fail(5);
    wcos_object *slot = wcos_free_object();
    if (!slot) return NULL;
    return ms_handle(slot, m, access);
}

static WINAPI void *k32_MapViewOfFile(HANDLE mapping, DWORD desired, DWORD high, DWORD low, size_t bytes)
{
    TH_GUARD;
    wcos_object *o = wcos_find_object(mapping);
    if (!o || o->kind != WCOS_OBJ_MAPPING) return ms_fail(ERROR_INVALID_HANDLE);
    DWORD access = ms_access(desired);
    if (!access) return ms_fail(ms_access_error(desired));
    ms_shared *m = o->shared;
    if (access == MS_MAP_WRITE && (!m->writable || o->access != MS_MAP_WRITE)) return ms_fail(5);
    uint64_t offset = ((uint64_t)high << 32) | low;
    if (offset % VM_GRANULARITY) return ms_fail(1132); /* ERROR_MAPPED_ALIGNMENT */
    if (offset >= m->size) return ms_fail(ERROR_INVALID_PARAMETER);
    uint64_t len = bytes ? (uint64_t)bytes : m->size - offset;
    if (len > m->size - offset) return ms_fail(8);
    if (len > UINT64_MAX - 2u * VM_GRANULARITY) return ms_fail(ERROR_NOT_ENOUGH_MEMORY);

    ms_view *v = calloc(1, sizeof *v);
    if (!v) return ms_fail(ERROR_NOT_ENOUGH_MEMORY);
    size_t rounded = (size_t)((len + VM_PAGE - 1) & ~(uint64_t)(VM_PAGE - 1));
    size_t reserve = rounded + VM_GRANULARITY;
    void *area = mmap(NULL, reserve, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED) { int e = errno; free(v); return ms_fail(wcos_errno(e)); }
    uintptr_t start = (uintptr_t)area;
    uintptr_t aligned = (start + VM_GRANULARITY - 1) & ~(uintptr_t)(VM_GRANULARITY - 1);
    uintptr_t end = start + reserve;
    if (aligned > start) munmap(area, aligned - start);
    if (end > aligned + rounded) munmap((void *)(aligned + rounded), end - (aligned + rounded));

    int prot = PROT_READ;
    int flags = MAP_SHARED;
    if (access == MS_MAP_WRITE) prot |= PROT_WRITE;
    if (access == MS_MAP_COPY) { prot |= PROT_WRITE; flags = MAP_PRIVATE; }
    void *p = mmap((void *)aligned, rounded, prot, flags | MAP_FIXED, m->fd, (off_t)offset);
    if (p == MAP_FAILED) {
        int e = errno;
        munmap((void *)aligned, rounded);
        free(v);
        return ms_fail(wcos_errno(e));
    }
    v->base = p;
    v->len = rounded;
    v->shared = m;
    m->refs++;
    v->next = ms_views;
    ms_views = v;
    return p;
}

static WINAPI BOOL k32_UnmapViewOfFile(const void *address)
{
    TH_GUARD;
    for (ms_view **p = &ms_views; *p; p = &(*p)->next) {
        ms_view *v = *p;
        if (v->base != address) continue;
        if (munmap(v->base, v->len) != 0) { g_last_error = wcos_errno(errno); return 0; }
        *p = v->next;
        ms_drop(v->shared);
        free(v);
        return 1;
    }
    g_last_error = 487; /* ERROR_INVALID_ADDRESS */
    return 0;
}

static WINAPI HANDLE k32_CreateSemaphoreW(void *security, int32_t initial, int32_t maximum,
                                          const uint16_t *name)
{
    TH_GUARD;
    if (security) return ms_fail(50);
    ms_name n;
    if (!ms_parse_name(name, &n)) return NULL;
    ms_shared *existing = ms_lookup(&n);
    if (existing) {
        if (existing->kind != WCOS_OBJ_SEMAPHORE) return ms_fail(ERROR_INVALID_HANDLE);
        wcos_object *slot = wcos_free_object();
        if (!slot) return NULL;
        HANDLE h = ms_handle(slot, existing, 0);
        g_last_error = 183;
        return h;
    }
    if (initial < 0 || maximum <= 0 || initial > maximum) return ms_fail(ERROR_INVALID_PARAMETER);
    wcos_object *slot = wcos_free_object();
    if (!slot) return NULL;
    ms_shared *m = ms_new(WCOS_OBJ_SEMAPHORE, &n);
    if (!m) return NULL;
    m->count = initial;
    m->maximum = maximum;
    HANDLE h = ms_handle(slot, m, 0);
    if (n.named) g_last_error = 0;
    return h;
}

static WINAPI BOOL k32_ReleaseSemaphore(HANDLE semaphore, int32_t count, int32_t *previous)
{
    TH_GUARD;
    wcos_object *o = wcos_find_object(semaphore);
    if (!o || o->kind != WCOS_OBJ_SEMAPHORE) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    if (count <= 0) return ft_invalid();
    ms_shared *m = o->shared;
    if (count > m->maximum - m->count) { g_last_error = 298; return 0; } /* ERROR_TOO_MANY_POSTS */
    int32_t before = m->count;
    m->count += count;
    if (previous) memcpy(previous, &before, sizeof before);
    if (th_used) th_notify();
    return 1;
}

static int ms_signaled(const wcos_object *o)
{
    if (o->kind == WCOS_OBJ_SEMAPHORE) return o->shared->count > 0;
    if (o->kind == WCOS_OBJ_THREAD) return o->shared->th_done;
    if (o->shared) return o->shared->ev_signaled != 0;
    return o->signaled != 0;
}

static void ms_consume(wcos_object *o)
{
    if (o->kind == WCOS_OBJ_SEMAPHORE) o->shared->count--;
    else if (o->kind == WCOS_OBJ_EVENT) {
        if (o->shared) {
            if (!o->shared->ev_manual) o->shared->ev_signaled = 0;
        } else if (!o->manual) o->signaled = 0;
    }
}

#define TH_CURRENT_THREAD ((HANDLE)(intptr_t)-2)
#define TH_MAX_THREADS 64

static ms_shared *th_threads;

static int th_other_live(void)
{
    for (ms_shared *m = th_threads; m; m = m->th_next)
        if (!m->th_done && (void *)m != th_self) return 1;
    return th_self != NULL;
}

static DWORD th_wait(DWORD count, const HANDLE *handles, BOOL all, DWORD ms, int multiple)
{
    if (!count || count > 64 || !handles) { g_last_error = ERROR_INVALID_PARAMETER; return 0xFFFFFFFFu; }
    HANDLE saved[64];
    memcpy(saved, handles, (size_t)count * sizeof saved[0]);
    uint64_t start = 0;
    int waited = 0;
    for (;;) {
        wcos_object *objs[64];
        for (DWORD i = 0; i < count; i++) {
            objs[i] = wcos_find_object(saved[i]);
            if (!objs[i]) { g_last_error = ERROR_INVALID_HANDLE; return 0xFFFFFFFFu; }
            int k = objs[i]->kind;
            if (k != WCOS_OBJ_EVENT && k != WCOS_OBJ_SEMAPHORE && k != WCOS_OBJ_THREAD) {
                g_last_error = 50;
                return 0xFFFFFFFFu;
            }
            if (!th_event_allowed(objs[i], TH_SYNCHRONIZE)) { g_last_error = 5; return 0xFFFFFFFFu; }
            if (multiple) {
                for (DWORD j = 0; j < i; j++) {
                    if (objs[j] == objs[i] || (objs[i]->shared && objs[j]->shared == objs[i]->shared)) {
                        g_last_error = ERROR_INVALID_PARAMETER;
                        return 0xFFFFFFFFu;
                    }
                }
            }
        }
        if (multiple && all) {
            DWORD i = 0;
            while (i < count && ms_signaled(objs[i])) i++;
            if (i == count) {
                for (i = 0; i < count; i++) ms_consume(objs[i]);
                return 0;
            }
        } else {
            for (DWORD i = 0; i < count; i++) {
                if (ms_signaled(objs[i])) { ms_consume(objs[i]); return i; }
            }
        }
        if (!ms) return 258;
        if (!th_used) {
            /* Without guest threads, nothing else can signal an object during this call. */
            if (ms == 0xFFFFFFFFu || ms > WIN32_MAX_SLEEP_MS) { g_last_error = 50; return 0xFFFFFFFFu; }
            struct timespec req = {(time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L};
            while (nanosleep(&req, &req) < 0) {
                if (errno != EINTR) { g_last_error = wcos_errno(errno); return 0xFFFFFFFFu; }
            }
            return 258;
        }
        uint64_t now = th_now();
        if (!waited) { start = now; waited = 1; }
        uint64_t remaining = UINT64_C(50000000);
        if (ms != 0xFFFFFFFFu) {
            uint64_t total = (uint64_t)ms * UINT64_C(1000000);
            if (now - start >= total) return 258;
            if (total - (now - start) < remaining) remaining = total - (now - start);
        }
        if ((ms == 0xFFFFFFFFu || ms > WIN32_MAX_SLEEP_MS) && !th_other_live()) {
            g_last_error = 50;
            return 0xFFFFFFFFu;
        }
        th_wait_ns(remaining);
        th_checkpoint();
    }
}

static WINAPI DWORD k32_WaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL all, DWORD ms)
{
    TH_GUARD;
    return th_wait(count, handles, all, ms, 1);
}

static HANDLE th_create_named_event(BOOL manual, BOOL initial, const uint16_t *name)
{
    ms_name n;
    if (!ms_parse_name(name, &n)) return NULL;
    wcos_object *slot = wcos_free_object();
    if (!slot) return NULL;
    ms_shared *m = ms_lookup(&n);
    if (m) {
        if (m->kind != WCOS_OBJ_EVENT) return ms_fail(ERROR_INVALID_HANDLE);
        HANDLE h = ms_handle(slot, m, TH_EVENT_ALL);
        g_last_error = 183;
        return h;
    }
    m = ms_new(WCOS_OBJ_EVENT, &n);
    if (!m) return NULL;
    m->ev_manual = manual != 0;
    m->ev_signaled = initial != 0;
    HANDLE h = ms_handle(slot, m, TH_EVENT_ALL);
    g_last_error = 0;
    return h;
}

static WINAPI HANDLE k32_OpenEventW(DWORD desired, BOOL inherit, const uint16_t *name)
{
    TH_GUARD;
    if (!name) return ms_fail(ERROR_INVALID_PARAMETER);
    if (inherit) return ms_fail(50);
    DWORD access = desired;
    if (access & (0x10000000u | 0x02000000u))
        access = (access & ~(0x10000000u | 0x02000000u)) | TH_EVENT_ALL;
    if (access & 0x80000000u) access = (access & ~0x80000000u) | 0x00120001u;
    if (access & 0x40000000u) access = (access & ~0x40000000u) | 0x00120002u;
    if (access & 0x20000000u) access = (access & ~0x20000000u) | 0x00120000u;
    if (access & ~TH_EVENT_ALL) return ms_fail(ERROR_INVALID_PARAMETER);
    ms_name n;
    if (!ms_parse_name(name, &n)) return NULL;
    ms_shared *m = ms_lookup(&n);
    if (!m) return ms_fail(2);
    if (m->kind != WCOS_OBJ_EVENT) return ms_fail(ERROR_INVALID_HANDLE);
    wcos_object *slot = wcos_free_object();
    if (!slot) return NULL;
    return ms_handle(slot, m, access);
}

/* The initial host affinity defines the processors available to the guest. */
static int th_aff_ready, th_aff_changed, th_process_aff_set;
static cpu_set_t th_aff_original;
static pid_t th_aff_owner;
static int th_cpu[64];
static uintptr_t th_system_mask, th_process_mask;

static int th_aff_setup(void)
{
    if (th_aff_ready) return 1;
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof set, &set) != 0) { g_last_error = wcos_errno(errno); return 0; }
    if (CPU_COUNT(&set) <= 0) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    int high = 0;
    for (int i = 64; i < CPU_SETSIZE; i++) if (CPU_ISSET(i, &set)) high = 1;
    unsigned n = 0;
    th_system_mask = 0;
    for (int i = 0; i < CPU_SETSIZE && n < 64; i++) {
        if (!CPU_ISSET(i, &set)) continue;
        unsigned bit = high ? n : (unsigned)i;
        th_cpu[bit] = i;
        th_system_mask |= (uintptr_t)1 << bit;
        n++;
    }
    th_aff_original = set;
    th_aff_owner = gettid();
    th_process_mask = th_system_mask;
    th_aff_ready = 1;
    return 1;
}

static void th_mask_set(uintptr_t mask, cpu_set_t *set)
{
    CPU_ZERO(set);
    for (unsigned i = 0; i < 64; i++)
        if (mask & ((uintptr_t)1 << i)) CPU_SET(th_cpu[i], set);
}

static int th_get_tid_mask(pid_t tid, uintptr_t *mask)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(tid, sizeof set, &set) != 0) { g_last_error = wcos_errno(errno); return 0; }
    *mask = 0;
    for (unsigned i = 0; i < 64; i++)
        if ((th_system_mask & ((uintptr_t)1 << i)) && CPU_ISSET(th_cpu[i], &set))
            *mask |= (uintptr_t)1 << i;
    return 1;
}

static int th_set_tid_mask(pid_t tid, uintptr_t mask)
{
    cpu_set_t set;
    th_mask_set(mask, &set);
    if (sched_setaffinity(tid, sizeof set, &set) != 0) { g_last_error = wcos_errno(errno); return 0; }
    th_aff_changed = 1;
    return 1;
}

static void th_reap(void)
{
    for (ms_shared **p = &th_threads; *p; ) {
        ms_shared *m = *p;
        if (m->th_done) {
            pthread_join(m->th, NULL);
            *p = m->th_next;
            ms_drop(m);
        } else p = &m->th_next;
    }
}

static __attribute__((noreturn)) void th_finish(unsigned code)
{
    teb_remove();
    ms_shared *m = th_self;
    m->th_code = code;
    m->th_done = 1;
    th_self = NULL;
    th_notify();
    th_unlock_all();
    pthread_exit(NULL);
}

static void *th_entry(void *arg)
{
    ms_shared *m = arg;
    th_lock();
    th_self = m;
    m->tid = gettid();
    if (th_process_aff_set) {
        cpu_set_t set;
        th_mask_set(th_process_mask, &set);
        if (sched_setaffinity(0, sizeof set, &set) != 0) {
            m->th_ready = -1;
            th_notify();
            th_finish(0);
        }
    }
    if (!teb_install() && getenv("WCOS_PELOAD_VERBOSE"))
        fprintf(stderr, "wcos-peload: thread TEB/GS setup failed\n");
    m->th_ready = 1;
    th_notify();
    while (m->th_suspended && !th_stopping && !th_exit_pending)
        th_wait_ns(UINT64_C(50000000));
    th_checkpoint();
    unsigned (WINAPI *start)(void *) = m->th_start;
    void *start_arg = m->th_arg;
    th_unlock_all();
    unsigned code = start(start_arg);
    th_lock();
    th_finish(code);
}

static void th_shutdown(void)
{
    cc_stop();
    if (th_threads) {
        th_stopping = 1;
        th_notify();
        uint64_t start = th_now();
        for (;;) {
            int live = 0;
            for (ms_shared *m = th_threads; m; m = m->th_next)
                if (!m->th_done) live = 1;
            if (!live) break;
            if (th_now() - start > UINT64_C(3000000000)) {
                dprintf(2, "wcos-peload: guest thread did not stop; terminating (exit 3)\n");
                _exit(3);
            }
            th_wait_ns(UINT64_C(50000000));
        }
        th_reap();
    }
    if (th_aff_changed) sched_setaffinity(th_aff_owner, sizeof th_aff_original, &th_aff_original);
    th_aff_ready = th_aff_changed = th_process_aff_set = 0;
    th_used = th_stopping = th_exit_pending = 0;
}

static uintptr_t th_begin_fail(DWORD error)
{
    g_last_error = error;
    return 0;
}

static WINAPI uintptr_t crt_beginthreadex(void *security, unsigned stack_size,
                                          unsigned (WINAPI *start)(void *), void *arg,
                                          unsigned flags, unsigned *thread_id)
{
    TH_GUARD;
    if (!start) return th_begin_fail(ERROR_INVALID_PARAMETER);
    if (security) return th_begin_fail(50);
    if (flags & ~(0x4u | 0x10000u)) return th_begin_fail(ERROR_INVALID_PARAMETER);
    pthread_once(&th_once, th_init_cond);
    th_reap();
    unsigned live = 0;
    for (ms_shared *m = th_threads; m; m = m->th_next) live++;
    if (live >= TH_MAX_THREADS) return th_begin_fail(8);
    if (!th_aff_setup()) return 0;
    wcos_object *slot = wcos_free_object();
    if (!slot) return 0;

    pthread_attr_t attr;
    int rc = pthread_attr_init(&attr);
    if (rc) return th_begin_fail(wcos_errno(rc));
    if (stack_size) {
        size_t size = stack_size, def = 0;
        pthread_attr_getstacksize(&attr, &def);
        if (!(flags & 0x10000u) && size < def) size = def;
        long page = sysconf(_SC_PAGESIZE);
        size_t align = page > 0 ? (size_t)page : 4096u;
        if (size < (size_t)PTHREAD_STACK_MIN) size = (size_t)PTHREAD_STACK_MIN;
        size = (size + align - 1) / align * align;
        rc = pthread_attr_setstacksize(&attr, size);
        if (rc) {
            pthread_attr_destroy(&attr);
            return th_begin_fail(wcos_errno(rc));
        }
    }
    ms_name n = {0};
    ms_shared *m = ms_new(WCOS_OBJ_THREAD, &n);
    if (!m) { pthread_attr_destroy(&attr); return 0; }
    m->th_start = start;
    m->th_arg = arg;
    m->th_suspended = (flags & 0x4u) != 0;
    rc = pthread_create(&m->th, &attr, th_entry, m);
    pthread_attr_destroy(&attr);
    if (rc) {
        m->refs = 1;
        ms_drop(m);
        return th_begin_fail(wcos_errno(rc));
    }
    m->refs = 1; /* The registry owns this reference until the thread is joined. */
    m->th_next = th_threads;
    th_threads = m;
    th_used = 1;
    HANDLE h = ms_handle(slot, m, 0);
    while (!m->th_ready) th_wait_ns(UINT64_C(50000000));
    if (m->th_ready < 0) {
        wcos_close_object(h);
        th_reap();
        return th_begin_fail(5);
    }
    if (thread_id) {
        unsigned id = (unsigned)m->tid;
        memcpy(thread_id, &id, sizeof id);
    }
    return (uintptr_t)h;
}

static ms_shared *th_find(HANDLE h)
{
    if (h == TH_CURRENT_THREAD) return th_self;
    wcos_object *o = wcos_find_object(h);
    return o && o->kind == WCOS_OBJ_THREAD ? o->shared : NULL;
}

static WINAPI DWORD k32_ResumeThread(HANDLE h)
{
    TH_GUARD;
    if (h == TH_CURRENT_THREAD) return 0;
    ms_shared *m = th_find(h);
    if (!m) { g_last_error = ERROR_INVALID_HANDLE; return 0xFFFFFFFFu; }
    if (m->th_done) { g_last_error = 5; return 0xFFFFFFFFu; }
    DWORD previous = m->th_suspended ? 1u : 0u;
    m->th_suspended = 0;
    th_notify();
    return previous;
}

static WINAPI BOOL k32_GetProcessAffinityMask(HANDLE process, uintptr_t *process_mask, uintptr_t *system_mask)
{
    TH_GUARD;
    if (process != WIN32_CURRENT_PROCESS) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    if (!process_mask || !system_mask) { g_last_error = 998; return 0; }
    if (!th_aff_setup()) return 0;
    memcpy(process_mask, &th_process_mask, sizeof th_process_mask);
    memcpy(system_mask, &th_system_mask, sizeof th_system_mask);
    return 1;
}

static WINAPI BOOL k32_SetProcessAffinityMask(HANDLE process, uintptr_t mask)
{
    TH_GUARD;
    if (process != WIN32_CURRENT_PROCESS) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    if (!th_aff_setup()) return 0;
    if (!mask || (mask & ~th_system_mask)) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    if (!wcos_register_cleanup()) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; return 0; }
    pid_t tids[TH_MAX_THREADS + 1];
    uintptr_t previous[TH_MAX_THREADS + 1];
    unsigned n = 0;
    tids[n++] = th_aff_owner;
    for (ms_shared *m = th_threads; m; m = m->th_next)
        if (!m->th_done && m->tid != th_aff_owner) tids[n++] = m->tid;
    for (unsigned i = 0; i < n; i++)
        if (!th_get_tid_mask(tids[i], &previous[i])) return 0;
    for (unsigned i = 0; i < n; i++) {
        if (!th_set_tid_mask(tids[i], mask)) {
            DWORD error = g_last_error;
            for (unsigned j = 0; j < i; j++) th_set_tid_mask(tids[j], previous[j]);
            g_last_error = error;
            return 0;
        }
    }
    th_process_mask = mask;
    th_process_aff_set = 1;
    return 1;
}

static WINAPI uintptr_t k32_SetThreadAffinityMask(HANDLE thread, uintptr_t mask)
{
    TH_GUARD;
    pid_t tid;
    if (thread == TH_CURRENT_THREAD) tid = gettid();
    else {
        ms_shared *m = th_find(thread);
        if (!m) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
        if (m->th_done) { g_last_error = 5; return 0; }
        tid = m->tid;
    }
    if (!th_aff_setup()) return 0;
    if (!mask || (mask & ~th_process_mask)) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    if (!wcos_register_cleanup()) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; return 0; }
    uintptr_t previous;
    if (!th_get_tid_mask(tid, &previous) || !th_set_tid_mask(tid, mask)) return 0;
    return previous;
}

static WINAPI void unimplemented(void)
{
    dprintf(2, "wcos-peload: program called an unimplemented import; terminating (exit 3)\n");
    g_exit_code = 3;
    if (g_in_run) th_exit_run();
    _exit(3);
}

typedef struct { const char *dll, *name; void *fn; } export_entry;
typedef BOOL (WINAPI *cc_handler)(DWORD);
#define CC_MAX_HANDLERS 32
static cc_handler cc_handlers[CC_MAX_HANDLERS];
static unsigned cc_count;
static int cc_ignore, cc_installed, cc_started;
static int cc_pipe[2] = {-1, -1};
static volatile sig_atomic_t cc_signal_fd = -1;
static const int cc_signals[3] = {SIGINT, SIGQUIT, SIGHUP};
static struct sigaction cc_previous[3];

static void cc_on_signal(int sig)
{
    int saved = errno;
    int fd = cc_signal_fd;
    if (fd >= 0) {
        unsigned char event = sig == SIGINT ? 0 : sig == SIGQUIT ? 1 : 2;
        ssize_t n = write(fd, &event, 1);
        (void)n;
    }
    errno = saved;
}

static void cc_restore_signals(void)
{
    if (!cc_installed) return;
    for (unsigned i = 0; i < 3; i++) {
        struct sigaction current;
        if (sigaction(cc_signals[i], NULL, &current) == 0 &&
            !(current.sa_flags & SA_SIGINFO) && current.sa_handler == cc_on_signal)
            sigaction(cc_signals[i], &cc_previous[i], NULL);
    }
    cc_installed = 0;
}

static void cc_stop(void)
{
    cc_restore_signals();
    cc_signal_fd = -1;
    if (cc_pipe[1] >= 0) {
        unsigned char stop = 0xff;
        ssize_t n = write(cc_pipe[1], &stop, 1);
        (void)n;
    }
}

static void con_release_all(void)
{
    cc_restore_signals();
    cc_signal_fd = -1;
    for (unsigned i = 0; i < 2; i++) {
        if (cc_pipe[i] >= 0) close(cc_pipe[i]);
        cc_pipe[i] = -1;
    }
    cc_count = 0;
    cc_ignore = cc_started = 0;
    memset(cc_handlers, 0, sizeof cc_handlers);
    while (con_saved_list) {
        con_saved *c = con_saved_list;
        con_saved_list = c->next;
        while (tcsetattr(c->fd, TCSANOW, &c->original) < 0 && errno == EINTR) {}
        if (c->wrap_disabled) {
            static const char enable[] = "\033[?7h";
            (void)wcos_write_fd(c->fd, enable, sizeof enable - 1);
        }
        close(c->fd);
        free(c);
    }
    memset(con_mode, 0, sizeof con_mode);
    con_file_oem = 0;
}

static WINAPI BOOL k32_SetConsoleMode(HANDLE h, DWORD mode)
{
    TH_GUARD;
    struct termios t;
    int fd = wcos_console_fd(h, &t);
    if (fd < 0) return 0;
    DWORD allowed = fd == 0 ? 0x0207u : 0x000fu;
    if (mode & ~allowed) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    if (fd == 0 && (mode & 0x0004u) && !(mode & 0x0002u)) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    con_saved *c = con_save(fd, &t);
    if (!c) return 0;
    DWORD extra = 0;
    if (fd == 0) {
        if (mode & 1u) t.c_lflag |= ISIG; else t.c_lflag &= ~(tcflag_t)ISIG;
        if (mode & 2u) {
            t.c_lflag |= ICANON;
            t.c_cc[VMIN] = c->original.c_cc[VMIN];
            t.c_cc[VTIME] = c->original.c_cc[VTIME];
        } else {
            t.c_lflag &= ~(tcflag_t)ICANON;
            t.c_cc[VMIN] = 1;
            t.c_cc[VTIME] = 0;
        }
        if (mode & 4u) t.c_lflag |= ECHO; else t.c_lflag &= ~(tcflag_t)ECHO;
        extra = mode & 0x0200u;
    } else {
        if (mode & 1u) t.c_oflag |= OPOST; else t.c_oflag &= ~(tcflag_t)OPOST;
        if (mode & 8u) t.c_oflag &= ~(tcflag_t)ONLCR;
        else if (con_extra(fd) & 8u)
            t.c_oflag = (t.c_oflag & ~(tcflag_t)ONLCR) | (c->original.c_oflag & ONLCR);
        extra = mode & 0x000cu;
        if (!(mode & 2u)) extra |= 0x80000000u;
    }
    int rc;
    do { rc = tcsetattr(fd, TCSANOW, &t); } while (rc < 0 && errno == EINTR);
    if (rc < 0) { g_last_error = wcos_errno(errno); return 0; }
    if (fd != 0) {
        int disable = !(mode & 2u);
        if (disable || c->wrap_disabled) {
            const char *seq = disable ? "\033[?7l" : "\033[?7h";
            if (wcos_write_fd(fd, seq, 5) != 5) {
                g_last_error = ERROR_WRITE_FAULT;
                return 0;
            }
            c->wrap_disabled = disable;
        }
    }
    con_mode[fd].set = 1;
    con_mode[fd].id = c->id;
    con_mode[fd].extra = extra;
    return 1;
}

typedef struct {
    int16_t size_x, size_y;
    int16_t cursor_x, cursor_y;
    uint16_t attributes;
    int16_t left, top, right, bottom;
    int16_t max_x, max_y;
} k32_console_screen_info;
_Static_assert(sizeof(k32_console_screen_info) == 22, "CONSOLE_SCREEN_BUFFER_INFO layout");

/* Ask the terminal for its cursor position without consuming input that is
 * already waiting. Terminals that do not answer leave the cursor at 0,0. */
static void con_cursor(int fd, k32_console_screen_info *info)
{
    con_saved *saved = con_find(fd);
    if (saved && saved->cursor_unresponsive) return;
    char name[128];
    if (ttyname_r(fd, name, sizeof name) != 0) return;
    int tfd = open(name, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (tfd < 0) return;
    struct pollfd p = {tfd, POLLIN, 0};
    struct termios old, raw;
    if (poll(&p, 1, 0) != 0 || tcgetattr(tfd, &old) != 0) {
        close(tfd);
        return;
    }
    raw = old;
    raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(tfd, TCSANOW, &raw) != 0) {
        close(tfd);
        return;
    }
    static const char query[] = "\033[6n";
    int got = 0, row = 0, col = 0, state = 0;
    if (wcos_write_fd(tfd, query, sizeof query - 1) == (ssize_t)(sizeof query - 1)) {
        uint64_t end = th_now() + UINT64_C(100000000);
        while (state >= 0 && !got) {
            uint64_t now = th_now();
            if (now >= end) break;
            int ms = (int)((end - now + 999999u) / 1000000u);
            p.revents = 0;
            int rc = poll(&p, 1, ms);
            if (rc < 0 && errno == EINTR) continue;
            if (rc <= 0) break;
            unsigned char ch;
            ssize_t n = read(tfd, &ch, 1);
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            if (n <= 0) break;
            if (state == 0) state = ch == 033 ? 1 : -1;
            else if (state == 1) state = ch == '[' ? 2 : -1;
            else if (ch >= '0' && ch <= '9') {
                int *v = state == 2 ? &row : &col;
                if (*v > 32767) state = -1;
                else *v = *v * 10 + (ch - '0');
            } else if (ch == ';' && state == 2) state = 3;
            else if (ch == 'R' && state == 3) got = row > 0 && col > 0;
            else state = -1;
        }
    }
    while (tcsetattr(tfd, TCSANOW, &old) < 0 && errno == EINTR) {}
    close(tfd);
    if (got) {
        row--; col--;
        if (row > info->bottom) row = info->bottom;
        if (col > info->right) col = info->right;
        info->cursor_x = (int16_t)col;
        info->cursor_y = (int16_t)row;
    } else {
        saved = con_save(fd, &old);
        if (saved) saved->cursor_unresponsive = 1;
    }
}

static WINAPI BOOL k32_GetConsoleScreenBufferInfo(HANDLE h, k32_console_screen_info *info)
{
    TH_GUARD;
    struct termios t;
    int fd = wcos_console_fd(h, &t);
    if (fd < 0) return 0;
    if (fd == 0) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    if (!info) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    struct winsize ws;
    memset(&ws, 0, sizeof ws);
    if (ioctl(fd, TIOCGWINSZ, &ws) != 0) {
        g_last_error = wcos_errno(errno);
        return 0;
    }
    int cols = ws.ws_col ? ws.ws_col : 80;
    int rows = ws.ws_row ? ws.ws_row : 24;
    if (cols > 32767) cols = 32767;
    if (rows > 32767) rows = 32767;
    k32_console_screen_info out;
    memset(&out, 0, sizeof out);
    out.size_x = out.max_x = (int16_t)cols;
    out.size_y = out.max_y = (int16_t)rows;
    out.right = (int16_t)(cols - 1);
    out.bottom = (int16_t)(rows - 1);
    out.attributes = 7; /* light gray on black */
    DWORD previous = g_last_error;
    con_cursor(fd, &out);
    g_last_error = previous;
    *info = out;
    return 1;
}

static WINAPI unsigned cc_dispatch(void *arg)
{
    (void)arg;
    sigset_t set;
    sigemptyset(&set);
    for (unsigned i = 0; i < 3; i++) sigaddset(&set, cc_signals[i]);
    pthread_sigmask(SIG_UNBLOCK, &set, NULL);
    for (;;) {
        th_lock();
        th_checkpoint();
        int fd = cc_pipe[0];
        th_unlock();
        struct pollfd p = {fd, POLLIN, 0};
        int rc = poll(&p, 1, 100);
        if (rc < 0 && errno != EINTR) return 1;
        th_lock();
        th_checkpoint();
        unsigned char event;
        ssize_t n = read(cc_pipe[0], &event, 1);
        if (n != 1 || event == 0xff) {
            th_unlock();
            continue;
        }
        if (event == 0 && cc_ignore) {
            th_unlock();
            continue;
        }
        cc_handler snapshot[CC_MAX_HANDLERS];
        unsigned count = cc_count;
        memcpy(snapshot, cc_handlers, sizeof snapshot);
        th_unlock();
        BOOL handled = 0;
        for (unsigned i = count; i > 0 && !handled; i--) {
            cc_handler fn = snapshot[i - 1];
            int present = 0;
            th_lock();
            th_checkpoint();
            for (unsigned j = 0; j < cc_count; j++)
                if (cc_handlers[j] == fn) present = 1;
            th_unlock();
            if (present) handled = fn((DWORD)event);
        }
        /* Windows terminates after a close event even when a handler returns. */
        if (!handled || event == 2) k32_ExitProcess(0xC000013Au);
    }
}

static int cc_start(void)
{
    if (cc_started) return 1;
    if (!wcos_register_cleanup()) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; return 0; }
    int fds[2];
    if (pipe2(fds, O_NONBLOCK | O_CLOEXEC) != 0) {
        g_last_error = wcos_errno(errno);
        return 0;
    }
    for (unsigned i = 0; i < 2; i++) {
        if (fds[i] < 10) {
            int high = fcntl(fds[i], F_DUPFD_CLOEXEC, 10);
            if (high < 0) {
                g_last_error = wcos_errno(errno);
                close(fds[0]); close(fds[1]);
                return 0;
            }
            close(fds[i]);
            fds[i] = high;
        }
    }
    cc_pipe[0] = fds[0];
    cc_pipe[1] = fds[1];
    uintptr_t h = crt_beginthreadex(NULL, 0, cc_dispatch, NULL, 0, NULL);
    if (!h) {
        close(cc_pipe[0]); close(cc_pipe[1]);
        cc_pipe[0] = cc_pipe[1] = -1;
        return 0;
    }
    wcos_close_object((HANDLE)h);
    cc_started = 1;
    cc_signal_fd = cc_pipe[1];
    return 1;
}

static int cc_install(void)
{
    if (cc_installed) return 1;
    if (!cc_start()) return 0;
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = cc_on_signal;
    sigemptyset(&action.sa_mask);
    action.sa_flags = SA_RESTART;
    for (unsigned i = 0; i < 3; i++) {
        if (sigaction(cc_signals[i], &action, &cc_previous[i]) != 0) {
            int saved = errno;
            while (i > 0) {
                i--;
                sigaction(cc_signals[i], &cc_previous[i], NULL);
            }
            g_last_error = wcos_errno(saved);
            return 0;
        }
    }
    cc_installed = 1;
    return 1;
}

static WINAPI BOOL k32_SetConsoleCtrlHandler(cc_handler handler, BOOL add)
{
    TH_GUARD;
    DWORD previous = g_last_error;
    if (!handler) {
        if (add && !cc_install()) return 0;
        cc_ignore = add != 0;
    } else if (add) {
        if (cc_count == CC_MAX_HANDLERS) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; return 0; }
        if (!cc_install()) return 0;
        cc_handlers[cc_count++] = handler;
    } else {
        unsigned i = cc_count;
        while (i > 0 && cc_handlers[i - 1] != handler) i--;
        if (!i) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
        memmove(&cc_handlers[i - 1], &cc_handlers[i], (cc_count - i) * sizeof cc_handlers[0]);
        cc_count--;
    }
    if (!cc_count && !cc_ignore) cc_restore_signals();
    g_last_error = previous;
    return 1;
}

/* The loader's text conversion and file system use UTF-8. */
static WINAPI unsigned k32_GetOEMCP(void)
{
    TH_GUARD;
    return 65001u;
}

static WINAPI BOOL k32_SetFileApisToOEM(void)
{
    TH_GUARD;
    if (!wcos_register_cleanup()) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; return 0; }
    con_file_oem = 1;
    return 1;
}

/* Compatibility version matching the Windows 10 version reported by Wine. */
static WINAPI DWORD k32_GetVersion(void)
{
    TH_GUARD;
    return ((DWORD)19043u << 16) | 10u;
}


/* ── Module, process time, large page, and message formatting APIs ──────── */
#define ERROR_MR_MID_NOT_FOUND 317u
#define FM_ALLOCATE_BUFFER 0x00000100u
#define FM_IGNORE_INSERTS  0x00000200u
#define FM_FROM_STRING     0x00000400u
#define FM_FROM_HMODULE    0x00000800u
#define FM_FROM_SYSTEM     0x00001000u
#define FM_ARGUMENT_ARRAY  0x00002000u
#define FM_MAX_WIDTH_MASK  0x000000FFu
#define FM_MAX_CHARS       65536u

typedef struct {
    HANDLE hmod;
    const char *dll;
    const char *stem;
} wcos_builtin_mod;

static const wcos_builtin_mod wcos_builtin_mods[] = {
    {WIN32_HMOD_KERNEL32, "kernel32.dll", "kernel32"},
    {WIN32_HMOD_USER32, "user32.dll", "user32"},
    {WIN32_HMOD_SHLWAPI, "shlwapi.dll", "shlwapi"},
    {WIN32_HMOD_BCRYPT, "bcrypt.dll", "bcrypt"},
    {WIN32_HMOD_MSIMG32, "msimg32.dll", "msimg32"},
    {WIN32_HMOD_GDI32, "gdi32.dll", "gdi32"},
    {WIN32_HMOD_WININET, "wininet.dll", "wininet"},
    {WIN32_HMOD_OLEAUT32, "oleaut32.dll", "oleaut32"},
    {WIN32_HMOD_COMDLG32, "comdlg32.dll", "comdlg32"},
    {WIN32_HMOD_USERENV, "userenv.dll", "userenv"},
    {WIN32_HMOD_POWRPROF, "powrprof.dll", "powrprof"},
    {WIN32_HMOD_VIRTDISK, "virtdisk.dll", "virtdisk"},
    {WIN32_HMOD_MPR, "mpr.dll", "mpr"},
    {WIN32_HMOD_URLMON, "urlmon.dll", "urlmon"},
    {WIN32_HMOD_UIAUTOMATIONCORE, "uiautomationcore.dll", "uiautomationcore"},
    {WIN32_HMOD_GDIPLUS, "gdiplus.dll", "gdiplus"},
    {WIN32_HMOD_ADVAPI32, "advapi32.dll", "advapi32"},
    {WIN32_HMOD_RPCRT4, "rpcrt4.dll", "rpcrt4"},
    {WIN32_HMOD_CRYPT32, "crypt32.dll", "crypt32"},
    {WIN32_HMOD_UXTHEME, "uxtheme.dll", "uxtheme"},
    {WIN32_HMOD_DWMAPI, "dwmapi.dll", "dwmapi"},
    {WIN32_HMOD_IMM32, "imm32.dll", "imm32"},
    {WIN32_HMOD_SHCORE, "shcore.dll", "shcore"},
    {WIN32_HMOD_SHELL32, "shell32.dll", "shell32"},
    {WIN32_HMOD_WTSAPI32, "wtsapi32.dll", "wtsapi32"},
    {WIN32_HMOD_WINDOWSCODECS, "windowscodecs.dll", "windowscodecs"},
    {WIN32_HMOD_MSVCRT, "msvcrt.dll", "msvcrt"},
};

static uint32_t mod_refcounts[sizeof wcos_builtin_mods / sizeof wcos_builtin_mods[0]];
static WCOS_FILETIME g_proc_create_ft;
static int g_proc_create_set;

static void mod_capture_creation_time(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        uint64_t ticks = ((uint64_t)ts.tv_sec + 11644473600ULL) * 10000000ULL + (uint64_t)(ts.tv_nsec / 100);
        g_proc_create_ft.dwLowDateTime = (DWORD)(ticks & 0xFFFFFFFFULL);
        g_proc_create_ft.dwHighDateTime = (DWORD)(ticks >> 32);
    } else {
        g_proc_create_ft.dwLowDateTime = 0;
        g_proc_create_ft.dwHighDateTime = 0;
    }
    g_proc_create_set = 1;
}

static void mod_release_all(void)
{
    memset(mod_refcounts, 0, sizeof mod_refcounts);
    g_proc_create_ft.dwLowDateTime = 0;
    g_proc_create_ft.dwHighDateTime = 0;
    g_proc_create_set = 0;
}

/* VirtualAlloc does not support MEM_LARGE_PAGES, so report 0 per Win32 spec. */
static WINAPI size_t k32_GetLargePageMinimum(void)
{
    TH_GUARD;
    return 0;
}

static WINAPI BOOL k32_GetProcessTimes(
    HANDLE hProcess,
    WCOS_FILETIME *lpCreationTime,
    WCOS_FILETIME *lpExitTime,
    WCOS_FILETIME *lpKernelTime,
    WCOS_FILETIME *lpUserTime)
{
    TH_GUARD;
    if (hProcess != WIN32_CURRENT_PROCESS) {
        g_last_error = ERROR_INVALID_HANDLE;
        return 0;
    }
    if (!lpCreationTime || !lpExitTime || !lpKernelTime || !lpUserTime) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    if (!g_proc_create_set) mod_capture_creation_time();
    *lpCreationTime = g_proc_create_ft;
    lpExitTime->dwLowDateTime = 0;
    lpExitTime->dwHighDateTime = 0;
    uint64_t kticks = (uint64_t)ru.ru_stime.tv_sec * 10000000ULL + (uint64_t)ru.ru_stime.tv_usec * 10ULL;
    uint64_t uticks = (uint64_t)ru.ru_utime.tv_sec * 10000000ULL + (uint64_t)ru.ru_utime.tv_usec * 10ULL;
    lpKernelTime->dwLowDateTime = (DWORD)(kticks & 0xFFFFFFFFULL);
    lpKernelTime->dwHighDateTime = (DWORD)(kticks >> 32);
    lpUserTime->dwLowDateTime = (DWORD)(uticks & 0xFFFFFFFFULL);
    lpUserTime->dwHighDateTime = (DWORD)(uticks >> 32);
    return 1;
}

static int mod_extract_self_path(char *out, size_t cap)
{
    if (!out || cap < 2) return 0;
    const char *p = g_cmdline ? g_cmdline : "";
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '\0') {
        size_t len = 0;
        if (*p == '"') {
            p++;
            while (*p && *p != '"') {
                if (len + 1 >= cap) return 0;
                out[len++] = *p++;
            }
        } else {
            while (*p && *p != ' ' && *p != '\t') {
                if (len + 1 >= cap) return 0;
                out[len++] = *p++;
            }
        }
        if (len > 0) {
            out[len] = '\0';
            return 1;
        }
    }
    ssize_t n = readlink("/proc/self/exe", out, cap - 1);
    if (n > 0 && (size_t)n < cap) {
        out[n] = '\0';
        return 1;
    }
    snprintf(out, cap, "%s", "wcos-peload.exe");
    return 1;
}

static WINAPI DWORD k32_GetModuleFileNameW(HANDLE hModule, uint16_t *lpFilename, DWORD nSize)
{
    TH_GUARD;
    char path[PATH_MAX];
    if (!hModule || hModule == WIN32_HMOD_SELF) {
        if (!mod_extract_self_path(path, sizeof path)) {
            g_last_error = ERROR_INSUFFICIENT_BUFFER;
            return 0;
        }
    } else {
        const char *dll = NULL;
        for (size_t i = 0; i < sizeof wcos_builtin_mods / sizeof wcos_builtin_mods[0]; i++) {
            if (wcos_builtin_mods[i].hmod == hModule) {
                dll = wcos_builtin_mods[i].dll;
                break;
            }
        }
        if (!dll) {
            g_last_error = ERROR_MOD_NOT_FOUND;
            return 0;
        }
        snprintf(path, sizeof path, "C:\\Windows\\System32\\%s", dll);
    }
    if (!lpFilename) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    if (nSize == 0) {
        g_last_error = ERROR_INSUFFICIENT_BUFFER;
        return 0;
    }
    uint16_t wide[PATH_MAX];
    DWORD saved = g_last_error;
    int need = k32_MultiByteToWideChar(65001, 0, path, -1, wide, PATH_MAX);
    if (need <= 0) {
        g_last_error = ERROR_INSUFFICIENT_BUFFER;
        return 0;
    }
    DWORD len = (DWORD)(need - 1);
    if (len < nSize) {
        memcpy(lpFilename, wide, (size_t)(len + 1) * sizeof(uint16_t));
        g_last_error = saved;
        return len;
    }
    if (nSize > 1) memcpy(lpFilename, wide, (size_t)(nSize - 1) * sizeof(uint16_t));
    lpFilename[nSize - 1] = 0;
    g_last_error = ERROR_INSUFFICIENT_BUFFER;
    return nSize;
}

typedef struct {
    DWORD code;
    const char *text;
} fm_sys_entry;

static const fm_sys_entry fm_sys_table[] = {
    {0u, "The operation completed successfully."},
    {1u, "Incorrect function."},
    {2u, "The system cannot find the file specified."},
    {3u, "The system cannot find the path specified."},
    {4u, "The system cannot open the file."},
    {5u, "Access is denied."},
    {6u, "The handle is invalid."},
    {8u, "Not enough memory resources are available."},
    {14u, "Not enough memory resources are available."},
    {15u, "The system cannot find the drive specified."},
    {19u, "The media is write protected."},
    {21u, "The device is not ready."},
    {23u, "Data error (cyclic redundancy check)."},
    {29u, "The system cannot write to the specified device."},
    {32u, "The process cannot access the file because it is being used by another process."},
    {33u, "The process cannot access the file because another process has locked a portion of the file."},
    {38u, "Reached the end of the file."},
    {39u, "The disk is full."},
    {50u, "The request is not supported."},
    {80u, "The file exists."},
    {82u, "The directory or file cannot be created."},
    {87u, "The parameter is incorrect."},
    {110u, "The system cannot open the device or file specified."},
    {112u, "There is not enough space on the disk."},
    {122u, "The data area passed to a system call is too small."},
    {123u, "The filename, directory name, or volume label syntax is incorrect."},
    {126u, "The specified module could not be found."},
    {127u, "The specified procedure could not be found."},
    {145u, "The directory is not empty."},
    {183u, "Cannot create a file when that file already exists."},
    {206u, "The filename or extension is too long."},
    {234u, "More data is available."},
    {258u, "The wait operation timed out."},
    {259u, "No more data is available."},
    {317u, "The system cannot find message text for the requested message number."},
    {995u, "The I/O operation has been aborted."},
    {1008u, "An attempt was made to reference a token that does not exist."},
    {1455u, "The paging file is too small for this operation to complete."},
};

typedef struct {
    uint16_t *data;
    size_t len;
    size_t cap;
    int oom;
} fm_wbuf;

static void fm_push(fm_wbuf *b, uint16_t ch)
{
    if (b->oom) return;
    if (b->len >= FM_MAX_CHARS) { b->oom = 1; return; }
    if (b->len + 1 >= b->cap) {
        size_t ncap = b->cap ? b->cap * 2 : 128;
        if (ncap > FM_MAX_CHARS + 1) ncap = FM_MAX_CHARS + 1;
        uint16_t *nd = realloc(b->data, ncap * sizeof(uint16_t));
        if (!nd) { b->oom = 1; return; }
        b->data = nd;
        b->cap = ncap;
    }
    b->data[b->len++] = ch;
}

static void fm_push_ascii(fm_wbuf *b, const char *s)
{
    while (*s) fm_push(b, (uint16_t)(unsigned char)*s++);
}

static void fm_push_wide(fm_wbuf *b, const uint16_t *w)
{
    if (!w) return;
    while (*w) fm_push(b, *w++);
}

static WINAPI DWORD k32_FormatMessageW(
    DWORD dwFlags,
    const void *lpSource,
    DWORD dwMessageId,
    DWORD dwLanguageId,
    uint16_t *lpBuffer,
    DWORD nSize,
    void *Arguments)
{
    TH_GUARD;
    (void)dwLanguageId;
    if (!lpBuffer) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    if (dwFlags & FM_ALLOCATE_BUFFER) *(uint16_t **)lpBuffer = NULL;

    uint16_t *sys_tmpl = NULL;
    const uint16_t *tmpl = NULL;
    if (dwFlags & FM_FROM_STRING) {
        if (!lpSource) {
            g_last_error = ERROR_INVALID_PARAMETER;
            return 0;
        }
        tmpl = (const uint16_t *)lpSource;
    } else if (dwFlags & FM_FROM_SYSTEM) {
        const char *msg = NULL;
        for (size_t i = 0; i < sizeof fm_sys_table / sizeof fm_sys_table[0]; i++) {
            if (fm_sys_table[i].code == dwMessageId) {
                msg = fm_sys_table[i].text;
                break;
            }
        }
        if (!msg) {
            g_last_error = ERROR_MR_MID_NOT_FOUND;
            return 0;
        }
        size_t mlen = strlen(msg);
        int add_crlf = (dwFlags & FM_MAX_WIDTH_MASK) == 0;
        sys_tmpl = malloc((mlen + (add_crlf ? 3 : 1)) * sizeof(uint16_t));
        if (!sys_tmpl) {
            g_last_error = ERROR_NOT_ENOUGH_MEMORY;
            return 0;
        }
        for (size_t i = 0; i < mlen; i++) sys_tmpl[i] = (uint16_t)(unsigned char)msg[i];
        size_t pos = mlen;
        if (add_crlf) {
            sys_tmpl[pos++] = '\r';
            sys_tmpl[pos++] = '\n';
        }
        sys_tmpl[pos] = 0;
        tmpl = sys_tmpl;
    } else if (dwFlags & FM_FROM_HMODULE) {
        g_last_error = ERROR_MR_MID_NOT_FOUND;
        return 0;
    } else {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }

    fm_wbuf out = {0};
    int bad_param = 0;
    if (dwFlags & FM_IGNORE_INSERTS) {
        fm_push_wide(&out, tmpl);
    } else {
        const uintptr_t *arg_arr = ((dwFlags & FM_ARGUMENT_ARRAY) && Arguments)
                                       ? (const uintptr_t *)Arguments
                                       : NULL;
        for (size_t i = 0; tmpl[i] != 0 && !out.oom && !bad_param; i++) {
            if (tmpl[i] != '%') {
                fm_push(&out, tmpl[i]);
                continue;
            }
            uint16_t nx = tmpl[i + 1];
            if (nx == 0) { fm_push(&out, '%'); break; }
            if (nx == '0') break;
            i++;
            if (nx == '%') { fm_push(&out, '%'); }
            else if (nx == 'n') {
                if (dwFlags & FM_MAX_WIDTH_MASK) fm_push(&out, ' ');
                else { fm_push(&out, '\r'); fm_push(&out, '\n'); }
            } else if (nx == 'r') { fm_push(&out, '\r'); }
            else if (nx == 't') { fm_push(&out, '\t'); }
            else if (nx == 'b') { fm_push(&out, ' '); }
            else if (nx >= '1' && nx <= '9') {
                if (!arg_arr) { bad_param = 1; break; }
                size_t idx = (size_t)(nx - '1');
                char spec = 's';
                if (tmpl[i + 1] == '!') {
                    size_t j = i + 2;
                    while (tmpl[j] && tmpl[j] != '!') j++;
                    if (tmpl[j] == '!' && j > i + 2) {
                        uint16_t last = tmpl[j - 1];
                        if (last == 'u' || last == 'd' || last == 'x' || last == 'X' || last == 's')
                            spec = (char)last;
                        i = j;
                    }
                }
                if (spec == 's') {
                    fm_push_wide(&out, (const uint16_t *)arg_arr[idx]);
                } else {
                    char num[32];
                    if (spec == 'u') snprintf(num, sizeof num, "%llu", (unsigned long long)arg_arr[idx]);
                    else if (spec == 'd') snprintf(num, sizeof num, "%lld", (long long)(intptr_t)arg_arr[idx]);
                    else if (spec == 'x') snprintf(num, sizeof num, "%llx", (unsigned long long)arg_arr[idx]);
                    else snprintf(num, sizeof num, "%llX", (unsigned long long)arg_arr[idx]);
                    fm_push_ascii(&out, num);
                }
            } else {
                fm_push(&out, nx);
            }
        }
    }
    free(sys_tmpl);

    if (bad_param) {
        free(out.data);
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    if (out.oom) {
        free(out.data);
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return 0;
    }

    size_t out_len = out.len;
    if (dwFlags & FM_ALLOCATE_BUFFER) {
        size_t alloc_chars = out_len + 1;
        if (nSize > alloc_chars) alloc_chars = nSize;
        uint16_t *buf = malloc(alloc_chars * sizeof(uint16_t));
        if (!buf) {
            free(out.data);
            g_last_error = ERROR_NOT_ENOUGH_MEMORY;
            return 0;
        }
        if (out_len > 0) memcpy(buf, out.data, out_len * sizeof(uint16_t));
        buf[out_len] = 0;
        free(out.data);
        *(uint16_t **)lpBuffer = buf;
        return (DWORD)out_len;
    }

    if (nSize == 0 || out_len + 1 > (size_t)nSize) {
        free(out.data);
        g_last_error = ERROR_INSUFFICIENT_BUFFER;
        return 0;
    }
    if (out_len > 0) memcpy(lpBuffer, out.data, out_len * sizeof(uint16_t));
    lpBuffer[out_len] = 0;
    free(out.data);
    return (DWORD)out_len;
}

static WINAPI HANDLE k32_LoadLibraryW(const uint16_t *lpLibFileName)
{
    TH_GUARD;
    if (!lpLibFileName || !lpLibFileName[0]) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return NULL;
    }
    const uint16_t *base = lpLibFileName;
    for (const uint16_t *p = lpLibFileName; *p; p++) {
        if (*p == '\\' || *p == '/') base = p + 1;
    }
    if (!base[0]) {
        g_last_error = ERROR_MOD_NOT_FOUND;
        return NULL;
    }
    char name[64];
    size_t n = 0;
    while (base[n]) {
        if (n + 1 >= sizeof name || base[n] > 0x7Fu) {
            g_last_error = ERROR_MOD_NOT_FOUND;
            return NULL;
        }
        name[n] = (char)base[n];
        n++;
    }
    name[n] = '\0';
    for (size_t i = 0; i < sizeof wcos_builtin_mods / sizeof wcos_builtin_mods[0]; i++) {
        if (strcasecmp(name, wcos_builtin_mods[i].dll) == 0 ||
            strcasecmp(name, wcos_builtin_mods[i].stem) == 0) {
            if (!wcos_register_cleanup()) {
                g_last_error = ERROR_NOT_ENOUGH_MEMORY;
                return NULL;
            }
            if (mod_refcounts[i] < UINT32_MAX) mod_refcounts[i]++;
            return wcos_builtin_mods[i].hmod;
        }
    }
    g_last_error = ERROR_MOD_NOT_FOUND;
    return NULL;
}

static WINAPI BOOL k32_FreeLibrary(HANDLE hLibModule)
{
    TH_GUARD;
    for (size_t i = 0; i < sizeof wcos_builtin_mods / sizeof wcos_builtin_mods[0]; i++) {
        if (wcos_builtin_mods[i].hmod == hLibModule) {
            if (mod_refcounts[i] > 0) mod_refcounts[i]--;
            return 1;
        }
    }
    g_last_error = ERROR_INVALID_HANDLE;
    return 0;
}

/* --------------------------------------------------------------------------
 * KERNEL32 filesystem, stream, drive, and DeviceIoControl batch
 * -------------------------------------------------------------------------- */

#define WCOS_MOVEFILE_REPLACE_EXISTING     0x00000001u
#define WCOS_MOVEFILE_COPY_ALLOWED         0x00000002u
#define WCOS_MOVEFILE_DELAY_UNTIL_REBOOT   0x00000004u
#define WCOS_MOVEFILE_WRITE_THROUGH        0x00000008u
#define WCOS_MOVEFILE_SUPPORTED_MASK       (WCOS_MOVEFILE_REPLACE_EXISTING | WCOS_MOVEFILE_COPY_ALLOWED | WCOS_MOVEFILE_WRITE_THROUGH)
#define WCOS_PROGRESS_CONTINUE             0u
#define WCOS_PROGRESS_CANCEL               1u
#define WCOS_PROGRESS_STOP                 2u
#define WCOS_CALLBACK_CHUNK_FINISHED       0u
#define WCOS_CALLBACK_STREAM_SWITCH        1u
#define WCOS_ERROR_REQUEST_ABORTED         1235u
#define WCOS_ERROR_HANDLE_EOF              38u
#define WCOS_ERROR_MORE_DATA               234u
#define WCOS_ERROR_NOT_A_REPARSE_POINT     4390u
#define WCOS_FSCTL_GET_REPARSE_POINT       0x000900A8u
#define WCOS_FSCTL_SET_SPARSE              0x000900C4u
#define WCOS_FSCTL_QUERY_ALLOCATED_RANGES  0x000940CFu

typedef DWORD (WINAPI *wcos_progress_routine)(
    int64_t total_size, int64_t total_transferred,
    int64_t stream_size, int64_t stream_transferred,
    DWORD stream_number, DWORD callback_reason,
    HANDLE src_file, HANDLE dst_file, void *data);

typedef struct {
    int64_t stream_size;
    uint16_t stream_name[296];
} wcos_find_stream_data;

_Static_assert(sizeof(wcos_find_stream_data) == 600, "WIN32_FIND_STREAM_DATA size");
_Static_assert(offsetof(wcos_find_stream_data, stream_name) == 8, "WIN32_FIND_STREAM_DATA name offset");

typedef struct {
    int64_t file_offset;
    int64_t length;
} wcos_allocated_range;

_Static_assert(sizeof(wcos_allocated_range) == 16, "FILE_ALLOCATED_RANGE_BUFFER size");

static int fs_copy_across_replace(const char *from, const char *to, const struct stat *st, int replace)
{
    if (!replace) return fs_copy_across(from, to, st);
    if (S_ISLNK(st->st_mode)) {
        char target[PATH_MAX];
        ssize_t n = readlink(from, target, sizeof target - 1);
        if (n < 0) return -1;
        if ((size_t)n == sizeof target - 1) { errno = ENAMETOOLONG; return -1; }
        target[n] = 0;
        char temp[PATH_MAX];
        const char *slash = strrchr(to, '/');
        int len = slash ? snprintf(temp, sizeof temp, "%.*s.wcos-mvlnk-%d", (int)(slash - to + 1), to, (int)getpid())
                        : snprintf(temp, sizeof temp, ".wcos-mvlnk-%d", (int)getpid());
        if (len < 0 || (size_t)len >= sizeof temp) { errno = ENAMETOOLONG; return -1; }
        unlink(temp);
        if (symlink(target, temp) != 0) return -1;
        if (rename(temp, to) != 0) {
            int e = errno;
            unlink(temp);
            errno = e;
            return -1;
        }
        if (unlink(from) != 0) return -1;
        return 0;
    }
    if (!S_ISREG(st->st_mode)) {
        errno = S_ISDIR(st->st_mode) ? EXDEV : EINVAL;
        return -1;
    }
    int in = open(from, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (in < 0) return -1;
    struct stat opened;
    if (fstat(in, &opened) != 0 || opened.st_dev != st->st_dev || opened.st_ino != st->st_ino) {
        close(in);
        errno = EIO;
        return -1;
    }
    char temp[PATH_MAX];
    const char *slash = strrchr(to, '/');
    int n = slash ? snprintf(temp, sizeof temp, "%.*s.wcos-move-XXXXXX", (int)(slash - to + 1), to)
                  : snprintf(temp, sizeof temp, ".wcos-move-XXXXXX");
    if (n < 0 || (size_t)n >= sizeof temp) {
        close(in);
        errno = ENAMETOOLONG;
        return -1;
    }
    int out = mkstemp(temp);
    if (out < 0) {
        int e = errno;
        close(in);
        errno = e;
        return -1;
    }
    int e = 0;
    char buf[16384];
    for (;;) {
        ssize_t got = read(in, buf, sizeof buf);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) { e = errno; break; }
        if (got == 0) break;
        ssize_t done = 0;
        while (done < got) {
            ssize_t wrote = write(out, buf + done, (size_t)(got - done));
            if (wrote < 0 && errno == EINTR) continue;
            if (wrote <= 0) { e = wrote < 0 ? errno : EIO; break; }
            done += wrote;
        }
        if (e) break;
    }
    if (!e && fchmod(out, opened.st_mode & 0777) != 0) e = errno;
    if (!e) {
        struct timespec times[2] = {opened.st_atim, opened.st_mtim};
        if (futimens(out, times) != 0) e = errno;
    }
    if (close(out) != 0 && !e) e = errno;
    close(in);
    if (!e && rename(temp, to) != 0) e = errno;
    if (e) {
        unlink(temp);
        errno = e;
        return -1;
    }
    if (unlink(from) != 0) return -1;
    return 0;
}

static WINAPI BOOL k32_MoveFileWithProgressW(const uint16_t *existing, const uint16_t *replacement,
                                             void *progress_routine, void *data, DWORD flags)
{
    TH_GUARD;
    if (flags & ~WCOS_MOVEFILE_SUPPORTED_MASK) {
        g_last_error = ERROR_NOT_SUPPORTED;
        return 0;
    }
    char from[PATH_MAX], to[PATH_MAX];
    struct stat st;
    if (!wcos_path_to_utf8(existing, from, sizeof from) ||
        !wcos_path_to_utf8(replacement, to, sizeof to)) return 0;
    if (lstat(from, &st) != 0) return fs_fail(errno, from);
    if (!fs_share_delete(&st)) return 0;

    int replace = (flags & WCOS_MOVEFILE_REPLACE_EXISTING) != 0;
    int copy_ok = (flags & WCOS_MOVEFILE_COPY_ALLOWED) != 0;
    struct stat dst;
    int dst_exists = (lstat(to, &dst) == 0);
    if (dst_exists) {
        if (!replace) {
            g_last_error = 183; /* ERROR_ALREADY_EXISTS */
            return 0;
        }
        if (S_ISDIR(dst.st_mode)) {
            g_last_error = 5; /* ERROR_ACCESS_DENIED */
            return 0;
        }
        if (S_ISDIR(st.st_mode)) {
            g_last_error = 183; /* ERROR_ALREADY_EXISTS */
            return 0;
        }
        if (!fs_share_delete(&dst)) return 0;
        if (st.st_dev == dst.st_dev && st.st_ino == dst.st_ino) return 1;
    }

    wcos_progress_routine cb = (wcos_progress_routine)progress_routine;
    int64_t fsz = S_ISREG(st.st_mode) ? (int64_t)st.st_size : 0;
    if (cb) {
        DWORD act = cb(fsz, 0, fsz, 0, 1u, WCOS_CALLBACK_STREAM_SWITCH,
                       WIN32_INVALID_HANDLE, WIN32_INVALID_HANDLE, data);
        if (act == WCOS_PROGRESS_CANCEL || act == WCOS_PROGRESS_STOP) {
            g_last_error = WCOS_ERROR_REQUEST_ABORTED;
            return 0;
        }
    }

    int rc = replace ? rename(from, to) : fs_rename_new(from, to);
    if (rc != 0) {
        int e = errno;
        if (e == EXDEV && copy_ok && !S_ISDIR(st.st_mode)) {
            if (fs_copy_across_replace(from, to, &st, replace) == 0) {
                rc = 0;
            } else {
                e = errno;
            }
        }
        if (rc != 0) {
            if (e == ENOENT) {
                struct stat chk;
                if (lstat(to, &chk) != 0 && errno == ENOENT) return fs_fail(e, to);
            }
            return fs_fail(e, from);
        }
    }

    if (flags & WCOS_MOVEFILE_WRITE_THROUGH) {
        int fd = open(to, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0) {
            (void)fsync(fd);
            close(fd);
        }
    }
    if (cb) {
        (void)cb(fsz, fsz, fsz, fsz, 1u, WCOS_CALLBACK_CHUNK_FINISHED,
                 WIN32_INVALID_HANDLE, WIN32_INVALID_HANDLE, data);
    }
    return 1;
}

static WINAPI BOOL k32_CreateHardLinkW(const uint16_t *new_link, const uint16_t *existing,
                                       void *security_attributes)
{
    TH_GUARD;
    (void)security_attributes;
    char dst[PATH_MAX], src[PATH_MAX];
    struct stat st;
    if (!wcos_path_to_utf8(new_link, dst, sizeof dst) ||
        !wcos_path_to_utf8(existing, src, sizeof src)) return 0;
    if (lstat(src, &st) != 0) return fs_fail(errno, src);
    if (S_ISDIR(st.st_mode)) {
        g_last_error = 5; /* ERROR_ACCESS_DENIED */
        return 0;
    }
    if (link(src, dst) == 0) return 1;
    int e = errno;
    if (e == EEXIST) {
        g_last_error = 183; /* ERROR_ALREADY_EXISTS */
        return 0;
    }
    return fs_fail(e, dst);
}

static WINAPI HANDLE k32_FindFirstStreamW(const uint16_t *filename, DWORD info_level,
                                          void *find_stream_data, DWORD flags)
{
    TH_GUARD;
    if (info_level != 0 || flags != 0 || !find_stream_data) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return WIN32_INVALID_HANDLE;
    }
    char path[PATH_MAX];
    struct stat st;
    if (!wcos_path_to_utf8(filename, path, sizeof path)) return WIN32_INVALID_HANDLE;
    if (lstat(path, &st) != 0) {
        fs_fail(errno, path);
        return WIN32_INVALID_HANDLE;
    }
    /* Directories have no default unnamed ::$DATA stream and POSIX has no NTFS ADS. */
    if (S_ISDIR(st.st_mode)) {
        g_last_error = WCOS_ERROR_HANDLE_EOF;
        return WIN32_INVALID_HANDLE;
    }
    wcos_find *slot = NULL;
    for (size_t i = 0; i < WCOS_MAX_FINDS; i++) {
        if (!g_finds[i].id) { slot = &g_finds[i]; break; }
    }
    if (!slot) {
        g_last_error = 4; /* ERROR_TOO_MANY_OPEN_FILES */
        return WIN32_INVALID_HANDLE;
    }
    if (!wcos_register_cleanup()) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return WIN32_INVALID_HANDLE;
    }
    wcos_find_stream_data *out = (wcos_find_stream_data *)find_stream_data;
    memset(out, 0, sizeof *out);
    out->stream_size = S_ISREG(st.st_mode) ? (int64_t)st.st_size : 0;
    static const uint16_t k_default_stream[] = {':', ':', '$', 'D', 'A', 'T', 'A', 0};
    memcpy(out->stream_name, k_default_stream, sizeof k_default_stream);

    memset(slot, 0, sizeof *slot);
    slot->is_stream = 1;
    g_object_serial += 4;
    slot->id = g_object_serial;
    return (HANDLE)slot->id;
}

static WINAPI BOOL k32_FindNextStreamW(HANDLE h, void *find_stream_data)
{
    TH_GUARD;
    wcos_find *f = find_lookup(h);
    if (!f || !f->is_stream) {
        g_last_error = ERROR_INVALID_HANDLE;
        return 0;
    }
    if (!find_stream_data) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    /* No additional alternate data streams on POSIX filesystems. */
    g_last_error = WCOS_ERROR_HANDLE_EOF;
    return 0;
}

static WINAPI DWORD k32_GetLogicalDriveStringsW(DWORD buffer_length, uint16_t *buffer)
{
    TH_GUARD;
    /* Expose a single logical drive root "C:\  " (4 chars + final NUL = 5). */
    static const uint16_t k_drives[] = {'C', ':', '\\', 0, 0};
    const DWORD chars_no_final_nul = 4u;
    const DWORD needed = 5u;
    if (buffer_length < needed) return needed;
    if (!buffer) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    memcpy(buffer, k_drives, sizeof k_drives);
    return chars_no_final_nul;
}

static WINAPI BOOL k32_DeviceIoControl(HANDLE device, DWORD io_control_code,
                                       void *in_buf, DWORD in_size,
                                       void *out_buf, DWORD out_size,
                                       DWORD *bytes_returned, void *overlapped)
{
    TH_GUARD;
    if (bytes_returned) *bytes_returned = 0;
    if (!bytes_returned && !overlapped) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    if ((in_size > 0 && !in_buf) || (out_size > 0 && !out_buf)) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    wcos_object *o = wcos_find_object(device);
    if (!o || o->kind != WCOS_OBJ_FILE || o->fd < 0) {
        g_last_error = ERROR_INVALID_HANDLE;
        return 0;
    }
    switch (io_control_code) {
    case WCOS_FSCTL_SET_SPARSE:
        if (!o->writable) {
            g_last_error = 5; /* ERROR_ACCESS_DENIED */
            return 0;
        }
        return 1;
    case WCOS_FSCTL_GET_REPARSE_POINT:
        g_last_error = WCOS_ERROR_NOT_A_REPARSE_POINT;
        return 0;
    case WCOS_FSCTL_QUERY_ALLOCATED_RANGES: {
        if (in_size < sizeof(wcos_allocated_range) || !in_buf) {
            g_last_error = ERROR_INVALID_PARAMETER;
            return 0;
        }
        wcos_allocated_range req;
        memcpy(&req, in_buf, sizeof req);
        if (req.file_offset < 0 || req.length < 0) {
            g_last_error = ERROR_INVALID_PARAMETER;
            return 0;
        }
        struct stat st;
        if (fstat(o->fd, &st) != 0) return fs_fail(errno, NULL);
        int64_t fsz = S_ISREG(st.st_mode) ? (int64_t)st.st_size : 0;
        if (req.length == 0 || req.file_offset >= fsz) {
            return 1;
        }
        int64_t avail = fsz - req.file_offset;
        int64_t rlen = req.length < avail ? req.length : avail;
        if (out_size < sizeof(wcos_allocated_range)) {
            g_last_error = WCOS_ERROR_MORE_DATA;
            return 0;
        }
        wcos_allocated_range res = {req.file_offset, rlen};
        memcpy(out_buf, &res, sizeof res);
        if (bytes_returned) *bytes_returned = (DWORD)sizeof res;
        return 1;
    }
    default:
        g_last_error = 1; /* ERROR_INVALID_FUNCTION */
        return 0;
    }
}

/* --------------------------------------------------------------------------
 * MSVCRT CRT lifecycle and minimal C++/SEH exception-runtime exports
 * -------------------------------------------------------------------------- */

#define WCOS_EXCEPTION_CONTINUE_SEARCH 1u

static WINAPI void crt_cexit(void)
{
    TH_GUARD;
    while (crt_exit_count) {
        crt_callback fn = crt_exit_callbacks[--crt_exit_count];
        unsigned saved = th_unlock_all();
        fn();
        th_relock(saved);
        th_checkpoint();
    }
    DWORD error = g_last_error;
    crt_fflush(NULL);
    fflush(stdout);
    fflush(stderr);
    g_last_error = error;
}

static WINAPI void crt_c_exit(void)
{
    TH_GUARD;
    crt_exit_count = 0;
}

static WINAPI crt_callback crt_dllonexit(crt_callback fn, crt_callback **pbegin, crt_callback **pend)
{
    TH_GUARD;
    if (!fn || !pbegin || !pend) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return NULL;
    }
    if ((*pbegin == NULL) != (*pend == NULL)) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return NULL;
    }
    if (*pbegin && *pend < *pbegin) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return NULL;
    }
    size_t count = *pbegin ? (size_t)(*pend - *pbegin) : 0;
    if (count >= 65536) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    crt_callback *next = realloc(*pbegin, (count + 1) * sizeof *next);
    if (!next) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    next[count] = fn;
    *pbegin = next;
    *pend = next + count + 1;
    return fn;
}

static WINAPI int crt_xcpt_filter(unsigned long xcpt_num, void *xcpt_info)
{
    TH_GUARD;
    (void)xcpt_num;
    (void)xcpt_info;
    return 0; /* EXCEPTION_CONTINUE_SEARCH (SEH filter value) */
}

static WINAPI __attribute__((noreturn)) void crt_terminate(void)
{
    crt_quick_exit(3);
}

static WINAPI __attribute__((noreturn)) void crt_purecall(void)
{
    crt_quick_exit(3);
}

static WINAPI void crt_type_info_dtor(void *self)
{
    TH_GUARD;
    (void)self;
}

static WINAPI DWORD crt_c_specific_handler(void *exception_record, void *establisher_frame,
                                           void *context_record, void *dispatcher_context)
{
    TH_GUARD;
    (void)exception_record;
    (void)establisher_frame;
    (void)context_record;
    (void)dispatcher_context;
    return WCOS_EXCEPTION_CONTINUE_SEARCH;
}

static WINAPI DWORD crt_cxx_frame_handler(void *exception_record, void *establisher_frame,
                                          void *context_record, void *dispatcher_context)
{
    TH_GUARD;
    (void)exception_record;
    (void)establisher_frame;
    (void)context_record;
    (void)dispatcher_context;
    return WCOS_EXCEPTION_CONTINUE_SEARCH;
}

static WINAPI __attribute__((noreturn)) void crt_cxx_throw_exception(void *exception_object,
                                                                     void *throw_info)
{
    (void)exception_object;
    (void)throw_info;
    crt_quick_exit(3);
}

static const export_entry exports[] = {
    {"kernel32.dll", "GetStdHandle", (void *)k32_GetStdHandle},
    {"kernel32.dll", "WriteFile", (void *)k32_WriteFile},
    {"kernel32.dll", "WriteConsoleA", (void *)k32_WriteConsoleA},
    {"kernel32.dll", "ExitProcess", (void *)k32_ExitProcess},
    {"kernel32.dll", "GetLastError", (void *)k32_GetLastError},
    {"kernel32.dll", "SetLastError", (void *)k32_SetLastError},
    {"kernel32.dll", "lstrlenA", (void *)k32_lstrlenA},
    {"kernel32.dll", "GetCommandLineA", (void *)k32_GetCommandLineA},
    {"kernel32.dll", "GetProcessHeap", (void *)k32_GetProcessHeap},
    {"kernel32.dll", "HeapAlloc", (void *)k32_HeapAlloc},
    {"kernel32.dll", "HeapFree", (void *)k32_HeapFree},
    {"kernel32.dll", "GetTickCount", (void *)k32_GetTickCount},
    {"kernel32.dll", "Sleep", (void *)k32_Sleep},
    {"kernel32.dll", "GetCurrentProcess", (void *)k32_GetCurrentProcess},
    {"kernel32.dll", "GetCurrentProcessId", (void *)k32_GetCurrentProcessId},
    {"kernel32.dll", "GetCurrentThreadId", (void *)k32_GetCurrentThreadId},
    {"kernel32.dll", "QueryPerformanceCounter", (void *)k32_QueryPerformanceCounter},
    {"kernel32.dll", "QueryPerformanceFrequency", (void *)k32_QueryPerformanceFrequency},
    {"kernel32.dll", "GetSystemTimeAsFileTime", (void *)k32_GetSystemTimeAsFileTime},
    {"kernel32.dll", "CloseHandle", (void *)k32_CloseHandle},
    {"kernel32.dll", "InitializeCriticalSection", (void *)k32_InitializeCriticalSection},
    {"kernel32.dll", "EnterCriticalSection", (void *)k32_EnterCriticalSection},
    {"kernel32.dll", "LeaveCriticalSection", (void *)k32_LeaveCriticalSection},
    {"kernel32.dll", "DeleteCriticalSection", (void *)k32_DeleteCriticalSection},
    {"kernel32.dll", "IsDebuggerPresent", (void *)k32_IsDebuggerPresent},
    {"kernel32.dll", "IsProcessorFeaturePresent", (void *)k32_IsProcessorFeaturePresent},
    {"kernel32.dll", "TerminateProcess", (void *)k32_TerminateProcess},
    {"kernel32.dll", "LocalFree", (void *)k32_LocalFree},
    {"kernel32.dll", "SetUnhandledExceptionFilter", (void *)k32_SetUnhandledExceptionFilter},
    {"kernel32.dll", "GetModuleHandleA", (void *)k32_GetModuleHandleA},
    {"kernel32.dll", "GetModuleHandleW", (void *)k32_GetModuleHandleW},
    {"kernel32.dll", "GetProcAddress", (void *)k32_GetProcAddress},
    {"kernel32.dll", "MultiByteToWideChar", (void *)k32_MultiByteToWideChar},
    {"kernel32.dll", "WideCharToMultiByte", (void *)k32_WideCharToMultiByte},
    {"kernel32.dll", "GetCommandLineW", (void *)k32_GetCommandLineW},
    {"kernel32.dll", "GetConsoleMode", (void *)k32_GetConsoleMode},
    {"kernel32.dll", "SetConsoleMode", (void *)k32_SetConsoleMode},
    {"kernel32.dll", "GetConsoleScreenBufferInfo", (void *)k32_GetConsoleScreenBufferInfo},
    {"kernel32.dll", "SetConsoleCtrlHandler", (void *)k32_SetConsoleCtrlHandler},
    {"kernel32.dll", "GetOEMCP", (void *)k32_GetOEMCP},
    {"kernel32.dll", "SetFileApisToOEM", (void *)k32_SetFileApisToOEM},
    {"kernel32.dll", "GetVersion", (void *)k32_GetVersion},
    {"kernel32.dll", "GetLargePageMinimum", (void *)k32_GetLargePageMinimum},
    {"kernel32.dll", "GetProcessTimes", (void *)k32_GetProcessTimes},
    {"kernel32.dll", "GetModuleFileNameW", (void *)k32_GetModuleFileNameW},
    {"kernel32.dll", "FormatMessageW", (void *)k32_FormatMessageW},
    {"kernel32.dll", "LoadLibraryW", (void *)k32_LoadLibraryW},
    {"kernel32.dll", "FreeLibrary", (void *)k32_FreeLibrary},
    {"kernel32.dll", "WriteConsoleW", (void *)k32_WriteConsoleW},
    {"kernel32.dll", "ReadFile", (void *)k32_ReadFile},
    {"kernel32.dll", "CreateFileW", (void *)k32_CreateFileW},
    {"kernel32.dll", "CreateEventW", (void *)k32_CreateEventW},
    {"kernel32.dll", "SetEvent", (void *)k32_SetEvent},
    {"kernel32.dll", "ResetEvent", (void *)k32_ResetEvent},
    {"kernel32.dll", "WaitForSingleObject", (void *)k32_WaitForSingleObject},
    {"user32.dll", "MessageBoxA", (void *)u32_MessageBoxA},
    {"shlwapi.dll", "PathFindFileNameA", (void *)shl_PathFindFileNameA},
    {"shlwapi.dll", "PathFindExtensionA", (void *)shl_PathFindExtensionA},
    {"shlwapi.dll", "PathIsRelativeW", (void *)shl_PathIsRelativeW},
    {"shlwapi.dll", "PathIsNetworkPathW", (void *)shl_PathIsNetworkPathW},
    {"shlwapi.dll", "PathAppendW", (void *)shl_PathAppendW},
    {"shlwapi.dll", "PathFileExistsW", (void *)shl_PathFileExistsW},
    {"shlwapi.dll", "PathMatchSpecW", (void *)shl_PathMatchSpecW},
    {"shlwapi.dll", "StrStrW", (void *)shl_StrStrW},
    {"shlwapi.dll", "StrStrIW", (void *)shl_StrStrIW},
    {"shlwapi.dll", "StrRStrIW", (void *)shl_StrRStrIW},
    {"bcrypt.dll", "BCryptOpenAlgorithmProvider", (void *)bc_BCryptOpenAlgorithmProvider},
    {"bcrypt.dll", "BCryptCloseAlgorithmProvider", (void *)bc_BCryptCloseAlgorithmProvider},
    {"bcrypt.dll", "BCryptGetProperty", (void *)bc_BCryptGetProperty},
    {"bcrypt.dll", "BCryptCreateHash", (void *)bc_BCryptCreateHash},
    {"bcrypt.dll", "BCryptHashData", (void *)bc_BCryptHashData},
    {"bcrypt.dll", "BCryptFinishHash", (void *)bc_BCryptFinishHash},
    {"bcrypt.dll", "BCryptDestroyHash", (void *)bc_BCryptDestroyHash},
    {"msimg32.dll", "GradientFill", (void *)mi_GradientFill},
    {"msimg32.dll", "AlphaBlend", (void *)mi_AlphaBlend},
    {"gdi32.dll", "CreateCompatibleDC", (void *)gd_CreateCompatibleDC},
    {"gdi32.dll", "CreateDIBSection", (void *)gd_CreateDIBSection},
    {"gdi32.dll", "SelectObject", (void *)gd_SelectObject},
    {"gdi32.dll", "DeleteDC", (void *)gd_DeleteDC},
    {"gdi32.dll", "DeleteObject", (void *)gd_DeleteObject},
    {"shlwapi.dll", "SHGetValueW", (void *)shl_SHGetValueW},
    {"shlwapi.dll", "SHSetValueW", (void *)shl_SHSetValueW},
    {"shlwapi.dll", "SHDeleteValueW", (void *)shl_SHDeleteValueW},
    {"shlwapi.dll", "SHDeleteKeyW", (void *)shl_SHDeleteKeyW},
    {"shlwapi.dll", "UrlEscapeW", (void *)shl_UrlEscapeW},
    {"wininet.dll", "InternetOpenW", (void *)net_InternetOpenW},
    {"wininet.dll", "InternetConnectW", (void *)net_InternetConnectW},
    {"wininet.dll", "HttpOpenRequestW", (void *)net_HttpOpenRequestW},
    {"wininet.dll", "HttpSendRequestA", (void *)net_HttpSendRequestA},
    {"wininet.dll", "InternetOpenUrlW", (void *)net_InternetOpenUrlW},
    {"wininet.dll", "InternetReadFile", (void *)net_InternetReadFile},
    {"wininet.dll", "HttpQueryInfoW", (void *)net_HttpQueryInfoW},
    {"wininet.dll", "InternetSetOptionW", (void *)net_InternetSetOptionW},
    {"wininet.dll", "InternetGetLastResponseInfoA", (void *)net_InternetGetLastResponseInfoA},
    {"wininet.dll", "InternetCloseHandle", (void *)net_InternetCloseHandle},
    {"oleaut32.dll", "SysAllocString", (void *)oa_SysAllocString},
    {"oleaut32.dll", "SysFreeString", (void *)oa_SysFreeString},
    {"oleaut32.dll", "VariantInit", (void *)oa_VariantInit},
    {"oleaut32.dll", "VariantClear", (void *)oa_VariantClear},
    {"oleaut32.dll", "VariantChangeType", (void *)oa_VariantChangeType},
    {"comdlg32.dll", "ChooseColorW", (void *)fc_ChooseColorW},
    {"comdlg32.dll", "GetSaveFileNameW", (void *)fc_GetSaveFileNameW},
    {"comdlg32.dll", "GetOpenFileNameW", (void *)fc_GetOpenFileNameW},
    {"userenv.dll", "GetUserProfileDirectoryW", (void *)fc_GetUserProfileDirectoryW},
    {"powrprof.dll", "CallNtPowerInformation", (void *)fc_CallNtPowerInformation},
    {"virtdisk.dll", "OpenVirtualDisk", (void *)fc_OpenVirtualDisk},
    {"virtdisk.dll", "CompactVirtualDisk", (void *)fc_CompactVirtualDisk},
    {"mpr.dll", "WNetAddConnection2W", (void *)fc_WNetAddConnection2W},
    {"shlwapi.dll", "QISearch", (void *)fc_QISearch},
    {"urlmon.dll", "CoInternetGetSession", (void *)fc_CoInternetGetSession},
    {"uiautomationcore.dll", "UiaRaiseStructureChangedEvent", (void *)fc_UiaRaiseStructureChangedEvent},
    {"uiautomationcore.dll", "UiaGetReservedNotSupportedValue", (void *)fc_UiaGetReservedNotSupportedValue},
    {"uiautomationcore.dll", "UiaRaiseAutomationEvent", (void *)fc_UiaRaiseAutomationEvent},
    {"uiautomationcore.dll", "UiaReturnRawElementProvider", (void *)fc_UiaReturnRawElementProvider},
    {"uiautomationcore.dll", "UiaHostProviderFromHwnd", (void *)fc_UiaHostProviderFromHwnd},
    {"gdiplus.dll", "GdiplusStartup", (void *)fc_GdiplusStartup},
    {"gdiplus.dll", "GdiplusShutdown", (void *)fc_GdiplusShutdown},
    {"gdiplus.dll", "GdipAlloc", (void *)fc_GdipAlloc},
    {"gdiplus.dll", "GdipFree", (void *)fc_GdipFree},
    {"gdiplus.dll", "GdipDeleteBrush", (void *)fc_GdipDeleteBrush},
    {"gdiplus.dll", "GdipDeleteFont", (void *)fc_GdipDeleteFont},
    {"gdiplus.dll", "GdipDeleteFontFamily", (void *)fc_GdipDeleteFontFamily},
    {"gdiplus.dll", "GdipDeleteGraphics", (void *)fc_GdipDeleteGraphics},
    {"gdiplus.dll", "GdipDeleteMatrix", (void *)fc_GdipDeleteMatrix},
    {"gdiplus.dll", "GdipDeletePath", (void *)fc_GdipDeletePath},
    {"gdiplus.dll", "GdipDeletePen", (void *)fc_GdipDeletePen},
    {"gdiplus.dll", "GdipDeleteRegion", (void *)fc_GdipDeleteRegion},
    {"gdiplus.dll", "GdipDeleteStringFormat", (void *)fc_GdipDeleteStringFormat},
    {"gdiplus.dll", "GdipDisposeImage", (void *)fc_GdipDisposeImage},
    {"gdiplus.dll", "GdipDisposeImageAttributes", (void *)fc_GdipDisposeImageAttributes},
    {"gdiplus.dll", "GdipCreateImageAttributes", (void *)fc_GdipCreateImageAttributes},
    {"gdiplus.dll", "GdipCreateBitmapFromScan0", (void *)fc_GdipCreateBitmapFromScan0},
    {"gdiplus.dll", "GdipCreateBitmapFromGraphics", (void *)fc_GdipCreateBitmapFromGraphics},
    {"gdiplus.dll", "GdipCreateBitmapFromGdiDib", (void *)fc_GdipCreateBitmapFromGdiDib},
    {"gdiplus.dll", "GdipCreateBitmapFromHBITMAP", (void *)fc_GdipCreateBitmapFromHBITMAP},
    {"gdiplus.dll", "GdipCreateBitmapFromStream", (void *)fc_GdipCreateBitmapFromStream},
    {"gdiplus.dll", "GdipCreatePath", (void *)fc_GdipCreatePath},
    {"gdiplus.dll", "GdipCreateFont", (void *)fc_GdipCreateFont},
    {"gdiplus.dll", "GdipCreateFontFamilyFromName", (void *)fc_GdipCreateFontFamilyFromName},
    {"gdiplus.dll", "GdipCreateFontFromDC", (void *)fc_GdipCreateFontFromDC},
    {"gdiplus.dll", "GdipCreateFontFromLogfontA", (void *)fc_GdipCreateFontFromLogfontA},
    {"gdiplus.dll", "GdipCreateStringFormat", (void *)fc_GdipCreateStringFormat},
    {"gdiplus.dll", "GdipCreateRegion", (void *)fc_GdipCreateRegion},
    {"gdiplus.dll", "GdipCreateMatrix", (void *)fc_GdipCreateMatrix},
    {"gdiplus.dll", "GdipCreateSolidFill", (void *)fc_GdipCreateSolidFill},
    {"gdiplus.dll", "GdipCreatePen1", (void *)fc_GdipCreatePen1},
    {"gdiplus.dll", "GdipCreatePen2", (void *)fc_GdipCreatePen2},
    {"gdiplus.dll", "GdipCreateHatchBrush", (void *)fc_GdipCreateHatchBrush},
    {"gdiplus.dll", "GdipCreateFromHDC", (void *)fc_GdipCreateFromHDC},
    {"gdiplus.dll", "GdipCloneBrush", (void *)fc_GdipCloneBrush},
    {"gdiplus.dll", "GdipCloneImage", (void *)fc_GdipCloneImage},
    {"gdiplus.dll", "GdipCloneStringFormat", (void *)fc_GdipCloneStringFormat},
    {"gdiplus.dll", "GdipGetImagePixelFormat", (void *)fc_GdipGetImagePixelFormat},
    {"gdiplus.dll", "GdipGetImageHorizontalResolution", (void *)fc_GdipGetImageHorizontalResolution},
    {"gdiplus.dll", "GdipGetPropertyItem", (void *)fc_GdipGetPropertyItem},
    {"gdiplus.dll", "GdipGetPropertyItemSize", (void *)fc_GdipGetPropertyItemSize},
    {"gdiplus.dll", "GdipGetImageHeight", (void *)fc_GdipGetImageHeight},
    {"gdiplus.dll", "GdipGetImageWidth", (void *)fc_GdipGetImageWidth},
    {"gdiplus.dll", "GdipGetFamily", (void *)fc_GdipGetFamily},
    {"gdiplus.dll", "GdipGetFamilyName", (void *)fc_GdipGetFamilyName},
    {"gdiplus.dll", "GdipGetLogFontW", (void *)fc_GdipGetLogFontW},
    {"gdiplus.dll", "GdipGetFontHeight", (void *)fc_GdipGetFontHeight},
    {"gdiplus.dll", "GdipGetClip", (void *)fc_GdipGetClip},
    {"gdiplus.dll", "GdipGetRegionHRgn", (void *)fc_GdipGetRegionHRgn},
    {"gdiplus.dll", "GdipGetRegionBounds", (void *)fc_GdipGetRegionBounds},
    {"gdiplus.dll", "GdipGetStringFormatFlags", (void *)fc_GdipGetStringFormatFlags},
    {"gdiplus.dll", "GdipGetImageEncodersSize", (void *)fc_GdipGetImageEncodersSize},
    {"gdiplus.dll", "GdipGetImageEncoders", (void *)fc_GdipGetImageEncoders},
    {"gdiplus.dll", "GdipImageGetFrameCount", (void *)fc_GdipImageGetFrameCount},
    {"gdiplus.dll", "GdipStringFormatGetGenericDefault", (void *)fc_GdipStringFormatGetGenericDefault},
    {"gdiplus.dll", "GdipStringFormatGetGenericTypographic", (void *)fc_GdipStringFormatGetGenericTypographic},
    {"gdiplus.dll", "GdipGetGenericFontFamilySansSerif", (void *)fc_GdipGetGenericFontFamilySansSerif},
    {"gdiplus.dll", "GdipImageSelectActiveFrame", (void *)fc_GdipImageSelectActiveFrame},
    {"gdiplus.dll", "GdipSetPageUnit", (void *)fc_GdipSetPageUnit},
    {"gdiplus.dll", "GdipCloneBitmapAreaI", (void *)fc_GdipCloneBitmapAreaI},
    {"gdiplus.dll", "GdipSetInterpolationMode", (void *)fc_GdipSetInterpolationMode},
    {"gdiplus.dll", "GdipSetSmoothingMode", (void *)fc_GdipSetSmoothingMode},
    {"gdiplus.dll", "GdipBitmapLockBits", (void *)fc_GdipBitmapLockBits},
    {"gdiplus.dll", "GdipBitmapUnlockBits", (void *)fc_GdipBitmapUnlockBits},
    {"gdiplus.dll", "GdipSetCompositingQuality", (void *)fc_GdipSetCompositingQuality},
    {"gdiplus.dll", "GdipBitmapSetResolution", (void *)fc_GdipBitmapSetResolution},
    {"gdiplus.dll", "GdipSetStringFormatFlags", (void *)fc_GdipSetStringFormatFlags},
    {"gdiplus.dll", "GdipSetStringFormatAlign", (void *)fc_GdipSetStringFormatAlign},
    {"gdiplus.dll", "GdipSetSolidFillColor", (void *)fc_GdipSetSolidFillColor},
    {"gdiplus.dll", "GdipSetImageAttributesWrapMode", (void *)fc_GdipSetImageAttributesWrapMode},
    {"gdiplus.dll", "GdipSetTextRenderingHint", (void *)fc_GdipSetTextRenderingHint},
    {"gdiplus.dll", "GdipSetCompositingMode", (void *)fc_GdipSetCompositingMode},
    {"gdiplus.dll", "GdipSetStringFormatTrimming", (void *)fc_GdipSetStringFormatTrimming},
    {"gdiplus.dll", "GdipSetStringFormatLineAlign", (void *)fc_GdipSetStringFormatLineAlign},
    {"gdiplus.dll", "GdipSetStringFormatMeasurableCharacterRanges", (void *)fc_GdipSetStringFormatMeasurableCharacterRanges},
    {"gdiplus.dll", "GdipSetPropertyItem", (void *)fc_GdipSetPropertyItem},
    {"gdiplus.dll", "GdipSetPenDashStyle", (void *)fc_GdipSetPenDashStyle},
    {"gdiplus.dll", "GdipTranslateWorldTransform", (void *)fc_GdipTranslateWorldTransform},
    {"gdiplus.dll", "GdipRotateWorldTransform", (void *)fc_GdipRotateWorldTransform},
    {"gdiplus.dll", "GdipResetWorldTransform", (void *)fc_GdipResetWorldTransform},
    {"gdiplus.dll", "GdipScaleWorldTransform", (void *)fc_GdipScaleWorldTransform},
    {"gdiplus.dll", "GdipSetWorldTransform", (void *)fc_GdipSetWorldTransform},
    {"gdiplus.dll", "GdipInvertMatrix", (void *)fc_GdipInvertMatrix},
    {"gdiplus.dll", "GdipTranslateMatrix", (void *)fc_GdipTranslateMatrix},
    {"gdiplus.dll", "GdipTransformMatrixPoints", (void *)fc_GdipTransformMatrixPoints},
    {"gdiplus.dll", "GdipScaleMatrix", (void *)fc_GdipScaleMatrix},
    {"gdiplus.dll", "GdipRotateMatrix", (void *)fc_GdipRotateMatrix},
    {"gdiplus.dll", "GdipGetImageGraphicsContext", (void *)fc_GdipGetImageGraphicsContext},
    {"gdiplus.dll", "GdipMeasureString", (void *)fc_GdipMeasureString},
    {"gdiplus.dll", "GdipWindingModeOutline", (void *)fc_GdipWindingModeOutline},
    {"gdiplus.dll", "GdipAddPathRectangleI", (void *)fc_GdipAddPathRectangleI},
    {"gdiplus.dll", "GdipGetDC", (void *)fc_GdipGetDC},
    {"gdiplus.dll", "GdipReleaseDC", (void *)fc_GdipReleaseDC},
    {"gdiplus.dll", "GdipCreateHBITMAPFromBitmap", (void *)fc_GdipCreateHBITMAPFromBitmap},
    {"gdiplus.dll", "GdipSaveImageToFile", (void *)fc_GdipSaveImageToFile},
    {"gdiplus.dll", "GdipMeasureCharacterRanges", (void *)fc_GdipMeasureCharacterRanges},
    {"gdiplus.dll", "GdipImageRotateFlip", (void *)fc_GdipImageRotateFlip},
    {"gdiplus.dll", "GdipDrawLine", (void *)fc_GdipDrawLine},
    {"gdiplus.dll", "GdipDrawImageRectRect", (void *)fc_GdipDrawImageRectRect},
    {"gdiplus.dll", "GdipDrawImageI", (void *)fc_GdipDrawImageI},
    {"gdiplus.dll", "GdipDrawString", (void *)fc_GdipDrawString},
    {"gdiplus.dll", "GdipFillPath", (void *)fc_GdipFillPath},
    {"gdiplus.dll", "GdipFillEllipseI", (void *)fc_GdipFillEllipseI},
    {"gdiplus.dll", "GdipDrawImageRectRectI", (void *)fc_GdipDrawImageRectRectI},
    {"gdiplus.dll", "GdipDrawLineI", (void *)fc_GdipDrawLineI},
    {"gdiplus.dll", "GdipDrawRectangleI", (void *)fc_GdipDrawRectangleI},
    {"gdiplus.dll", "GdipFillRectangleI", (void *)fc_GdipFillRectangleI},
    {"gdiplus.dll", "GdipDrawPath", (void *)fc_GdipDrawPath},
    {"kernel32.dll", "GetFinalPathNameByHandleW", (void *)fc_GetFinalPathNameByHandleW},
    {"kernel32.dll", "GetLogicalProcessorInformation", (void *)fc_GetLogicalProcessorInformation},
    {"kernel32.dll", "GetNativeSystemInfo", (void *)fc_GetNativeSystemInfo},
    {"kernel32.dll", "GetSystemTimes", (void *)fc_GetSystemTimes},
    {"kernel32.dll", "GetTimeZoneInformationForYear", (void *)fc_GetTimeZoneInformationForYear},
    {"kernel32.dll", "IsWow64Process", (void *)fc_IsWow64Process},
    {"kernel32.dll", "LocaleNameToLCID", (void *)fc_LocaleNameToLCID},
    {"kernel32.dll", "ProcessIdToSessionId", (void *)fc_ProcessIdToSessionId},
    {"advapi32.dll", "RegDeleteKeyExW", (void *)fc_RegDeleteKeyExW},
    {"rpcrt4.dll", "UuidCreate", (void *)fc_UuidCreate},
    {"crypt32.dll", "CertCloseStore", (void *)fc_CertCloseStore},
    {"crypt32.dll", "CertDuplicateCertificateContext", (void *)fc_CertDuplicateCertificateContext},
    {"crypt32.dll", "CertFindCertificateInStore", (void *)fc_CertFindCertificateInStore},
    {"crypt32.dll", "CertFindChainInStore", (void *)fc_CertFindChainInStore},
    {"crypt32.dll", "CertFreeCertificateContext", (void *)fc_CertFreeCertificateContext},
    {"crypt32.dll", "CertGetNameStringW", (void *)fc_CertGetNameStringW},
    {"crypt32.dll", "CertNameToStrW", (void *)fc_CertNameToStrW},
    {"crypt32.dll", "CertOpenStore", (void *)fc_CertOpenStore},
    {"crypt32.dll", "CertOpenSystemStoreW", (void *)fc_CertOpenSystemStoreW},
    {"crypt32.dll", "CryptDecodeObject", (void *)fc_CryptDecodeObject},
    {"crypt32.dll", "PFXImportCertStore", (void *)fc_PFXImportCertStore},
    {"uxtheme.dll", "BeginBufferedAnimation", (void *)fc_BeginBufferedAnimation},
    {"uxtheme.dll", "BeginBufferedPaint", (void *)fc_BeginBufferedPaint},
    {"uxtheme.dll", "BufferedPaintInit", (void *)fc_BufferedPaintInit},
    {"uxtheme.dll", "BufferedPaintRenderAnimation", (void *)fc_BufferedPaintRenderAnimation},
    {"uxtheme.dll", "BufferedPaintSetAlpha", (void *)fc_BufferedPaintSetAlpha},
    {"uxtheme.dll", "BufferedPaintStopAllAnimations", (void *)fc_BufferedPaintStopAllAnimations},
    {"uxtheme.dll", "BufferedPaintUnInit", (void *)fc_BufferedPaintUnInit},
    {"uxtheme.dll", "DrawThemeTextEx", (void *)fc_DrawThemeTextEx},
    {"uxtheme.dll", "EndBufferedAnimation", (void *)fc_EndBufferedAnimation},
    {"uxtheme.dll", "EndBufferedPaint", (void *)fc_EndBufferedPaint},
    {"uxtheme.dll", "OpenThemeDataForDpi", (void *)fc_OpenThemeDataForDpi},
    {"user32.dll", "AdjustWindowRectExForDpi", (void *)fc_AdjustWindowRectExForDpi},
    {"user32.dll", "AreDpiAwarenessContextsEqual", (void *)fc_AreDpiAwarenessContextsEqual},
    {"user32.dll", "CloseGestureInfoHandle", (void *)fc_CloseGestureInfoHandle},
    {"user32.dll", "GetDpiForWindow", (void *)fc_GetDpiForWindow},
    {"user32.dll", "GetGestureInfo", (void *)fc_GetGestureInfo},
    {"user32.dll", "GetSystemMetricsForDpi", (void *)fc_GetSystemMetricsForDpi},
    {"user32.dll", "GetWindowDpiAwarenessContext", (void *)fc_GetWindowDpiAwarenessContext},
    {"user32.dll", "PhysicalToLogicalPoint", (void *)fc_PhysicalToLogicalPoint},
    {"user32.dll", "SetGestureConfig", (void *)fc_SetGestureConfig},
    {"user32.dll", "SystemParametersInfoForDpi", (void *)fc_SystemParametersInfoForDpi},
    {"dwmapi.dll", "DwmDefWindowProc", (void *)fc_DwmDefWindowProc},
    {"dwmapi.dll", "DwmExtendFrameIntoClientArea", (void *)fc_DwmExtendFrameIntoClientArea},
    {"dwmapi.dll", "DwmGetColorizationColor", (void *)fc_DwmGetColorizationColor},
    {"dwmapi.dll", "DwmGetWindowAttribute", (void *)fc_DwmGetWindowAttribute},
    {"dwmapi.dll", "DwmIsCompositionEnabled", (void *)fc_DwmIsCompositionEnabled},
    {"dwmapi.dll", "DwmSetWindowAttribute", (void *)fc_DwmSetWindowAttribute},
    {"imm32.dll", "ImmAssociateContextEx", (void *)fc_ImmAssociateContextEx},
    {"imm32.dll", "ImmGetContext", (void *)fc_ImmGetContext},
    {"imm32.dll", "ImmGetConversionStatus", (void *)fc_ImmGetConversionStatus},
    {"imm32.dll", "ImmGetVirtualKey", (void *)fc_ImmGetVirtualKey},
    {"imm32.dll", "ImmIsIME", (void *)fc_ImmIsIME},
    {"imm32.dll", "ImmReleaseContext", (void *)fc_ImmReleaseContext},
    {"imm32.dll", "ImmSetConversionStatus", (void *)fc_ImmSetConversionStatus},
    {"imm32.dll", "ImmSetOpenStatus", (void *)fc_ImmSetOpenStatus},
    {"shcore.dll", "GetDpiForMonitor", (void *)fc_GetDpiForMonitor},
    {"shcore.dll", "GetProcessDpiAwareness", (void *)fc_GetProcessDpiAwareness},
    {"shcore.dll", "GetScaleFactorForMonitor", (void *)fc_GetScaleFactorForMonitor},
    {"shell32.dll", "SHCreateItemFromParsingName", (void *)fc_SHCreateItemFromParsingName},
    {"shell32.dll", "SHGetKnownFolderPath", (void *)fc_SHGetKnownFolderPath},
    {"wtsapi32.dll", "WTSRegisterSessionNotification", (void *)fc_WTSRegisterSessionNotification},
    {"wtsapi32.dll", "WTSUnRegisterSessionNotification", (void *)fc_WTSUnRegisterSessionNotification},
    {"windowscodecs.dll", "WICConvertBitmapSource", (void *)fc_WICConvertBitmapSource},
    {"advapi32.dll", "OpenProcessToken", (void *)fc_OpenProcessToken},
    {"advapi32.dll", "SystemFunction036", (void *)fc_SystemFunction036},
    {"advapi32.dll", "GetFileSecurityW", (void *)fc_GetFileSecurityW},
    {"advapi32.dll", "SetFileSecurityW", (void *)fc_SetFileSecurityW},
    {"advapi32.dll", "RegOpenKeyExW", (void *)fc_RegOpenKeyExW},
    {"advapi32.dll", "AdjustTokenPrivileges", (void *)fc_AdjustTokenPrivileges},
    {"advapi32.dll", "LookupPrivilegeValueW", (void *)fc_LookupPrivilegeValueW},
    {"advapi32.dll", "RegQueryValueExW", (void *)fc_RegQueryValueExW},
    {"advapi32.dll", "RegCloseKey", (void *)fc_RegCloseKey},
    {"user32.dll", "CharUpperW", (void *)u32_CharUpperW},
    {"user32.dll", "CharPrevExA", (void *)u32_CharPrevExA},
    {"oleaut32.dll", "SysAllocStringLen", (void *)oa_SysAllocStringLen},
    {"oleaut32.dll", "SysStringLen", (void *)oa_SysStringLen},
    {"oleaut32.dll", "VariantCopy", (void *)oa_VariantCopy},
    {"msvcrt.dll", "memcpy", (void *)crt_memcpy},
    {"msvcrt.dll", "memmove", (void *)crt_memmove},
    {"msvcrt.dll", "memset", (void *)crt_memset},
    {"msvcrt.dll", "memcmp", (void *)crt_memcmp},
    {"msvcrt.dll", "strlen", (void *)crt_strlen},
    {"msvcrt.dll", "strcmp", (void *)crt_strcmp},
    {"msvcrt.dll", "wcscmp", (void *)crt_wcscmp},
    {"msvcrt.dll", "wcsstr", (void *)crt_wcsstr},
    {"msvcrt.dll", "malloc", (void *)crt_malloc},
    {"msvcrt.dll", "realloc", (void *)crt_realloc},
    {"msvcrt.dll", "free", (void *)crt_free},
    {"msvcrt.dll", "_iob", (void *)crt_iob},
    {"msvcrt.dll", "fflush", (void *)crt_fflush},
    {"msvcrt.dll", "fputc", (void *)crt_fputc},
    {"msvcrt.dll", "fputs", (void *)crt_fputs},
    {"msvcrt.dll", "fgetc", (void *)crt_fgetc},
    {"msvcrt.dll", "__getmainargs", (void *)crt_getmainargs},
    {"msvcrt.dll", "_initterm", (void *)crt_initterm},
    {"msvcrt.dll", "_onexit", (void *)crt_onexit},
    {"msvcrt.dll", "exit", (void *)crt_exit},
    {"msvcrt.dll", "_exit", (void *)crt_quick_exit},
    {"kernel32.dll", "FindFirstFileW", (void *)k32_FindFirstFileW},
    {"kernel32.dll", "FindNextFileW", (void *)k32_FindNextFileW},
    {"kernel32.dll", "FindClose", (void *)k32_FindClose},
    {"kernel32.dll", "GetFileAttributesW", (void *)k32_GetFileAttributesW},
    {"kernel32.dll", "GetFileInformationByHandle", (void *)k32_GetFileInformationByHandle},
    {"kernel32.dll", "GetFileSize", (void *)k32_GetFileSize},
    {"kernel32.dll", "SetFilePointer", (void *)k32_SetFilePointer},
    {"kernel32.dll", "SetEndOfFile", (void *)k32_SetEndOfFile},
    {"kernel32.dll", "GetTempPathW", (void *)k32_GetTempPathW},
    {"kernel32.dll", "SetFileTime", (void *)k32_SetFileTime},
    {"kernel32.dll", "SetFileAttributesW", (void *)k32_SetFileAttributesW},
    {"kernel32.dll", "GetSystemInfo", (void *)k32_GetSystemInfo},
    {"kernel32.dll", "GlobalMemoryStatusEx", (void *)k32_GlobalMemoryStatusEx},
    {"kernel32.dll", "GetDiskFreeSpaceExW", (void *)k32_GetDiskFreeSpaceExW},
    {"kernel32.dll", "GetDiskFreeSpaceW", (void *)k32_GetDiskFreeSpaceW},
    {"kernel32.dll", "FileTimeToLocalFileTime", (void *)k32_FileTimeToLocalFileTime},
    {"kernel32.dll", "LocalFileTimeToFileTime", (void *)k32_LocalFileTimeToFileTime},
    {"kernel32.dll", "CreateFileMappingW", (void *)k32_CreateFileMappingW},
    {"kernel32.dll", "OpenFileMappingW", (void *)k32_OpenFileMappingW},
    {"kernel32.dll", "MapViewOfFile", (void *)k32_MapViewOfFile},
    {"kernel32.dll", "UnmapViewOfFile", (void *)k32_UnmapViewOfFile},
    {"kernel32.dll", "WaitForMultipleObjects", (void *)k32_WaitForMultipleObjects},
    {"kernel32.dll", "CreateSemaphoreW", (void *)k32_CreateSemaphoreW},
    {"kernel32.dll", "ReleaseSemaphore", (void *)k32_ReleaseSemaphore},
    {"kernel32.dll", "CreateDirectoryW", (void *)k32_CreateDirectoryW},
    {"kernel32.dll", "RemoveDirectoryW", (void *)k32_RemoveDirectoryW},
    {"kernel32.dll", "DeleteFileW", (void *)k32_DeleteFileW},
    {"kernel32.dll", "MoveFileW", (void *)k32_MoveFileW},
    {"kernel32.dll", "GetCurrentDirectoryW", (void *)k32_GetCurrentDirectoryW},
    {"kernel32.dll", "SetCurrentDirectoryW", (void *)k32_SetCurrentDirectoryW},
    {"kernel32.dll", "CompareFileTime", (void *)k32_CompareFileTime},
    {"kernel32.dll", "FileTimeToSystemTime", (void *)k32_FileTimeToSystemTime},
    {"kernel32.dll", "FileTimeToDosDateTime", (void *)k32_FileTimeToDosDateTime},
    {"kernel32.dll", "DosDateTimeToFileTime", (void *)k32_DosDateTimeToFileTime},
    {"kernel32.dll", "VirtualAlloc", (void *)k32_VirtualAlloc},
    {"kernel32.dll", "VirtualFree", (void *)k32_VirtualFree},
    {"msvcrt.dll", "_beginthreadex", (void *)crt_beginthreadex},
    {"msvcrt.dll", "__initenv", (void *)&crt_initenv},
    {"msvcrt.dll", "__setusermatherr", (void *)crt_setusermatherr},
    {"msvcrt.dll", "_commode", (void *)&crt_commode},
    {"msvcrt.dll", "_fmode", (void *)&crt_fmode},
    {"msvcrt.dll", "__set_app_type", (void *)crt_set_app_type},
    {"msvcrt.dll", "_isatty", (void *)crt_isatty},
    {"msvcrt.dll", "_get_osfhandle", (void *)crt_get_osfhandle},
    {"kernel32.dll", "ResumeThread", (void *)k32_ResumeThread},
    {"kernel32.dll", "OpenEventW", (void *)k32_OpenEventW},
    {"kernel32.dll", "GetProcessAffinityMask", (void *)k32_GetProcessAffinityMask},
    {"kernel32.dll", "SetProcessAffinityMask", (void *)k32_SetProcessAffinityMask},
    {"kernel32.dll", "SetThreadAffinityMask", (void *)k32_SetThreadAffinityMask},
    {"kernel32.dll", "MoveFileWithProgressW", (void *)k32_MoveFileWithProgressW},
    {"kernel32.dll", "CreateHardLinkW", (void *)k32_CreateHardLinkW},
    {"kernel32.dll", "FindFirstStreamW", (void *)k32_FindFirstStreamW},
    {"kernel32.dll", "FindNextStreamW", (void *)k32_FindNextStreamW},
    {"kernel32.dll", "GetLogicalDriveStringsW", (void *)k32_GetLogicalDriveStringsW},
    {"kernel32.dll", "DeviceIoControl", (void *)k32_DeviceIoControl},
    {"msvcrt.dll", "_cexit", (void *)crt_cexit},
    {"msvcrt.dll", "_c_exit", (void *)crt_c_exit},
    {"msvcrt.dll", "__dllonexit", (void *)crt_dllonexit},
    {"msvcrt.dll", "_XcptFilter", (void *)crt_xcpt_filter},
    {"msvcrt.dll", "?terminate@@YAXXZ", (void *)crt_terminate},
    {"msvcrt.dll", "_purecall", (void *)crt_purecall},
    {"msvcrt.dll", "??1type_info@@UEAA@XZ", (void *)crt_type_info_dtor},
    {"msvcrt.dll", "__C_specific_handler", (void *)crt_c_specific_handler},
    {"msvcrt.dll", "__CxxFrameHandler", (void *)crt_cxx_frame_handler},
    {"msvcrt.dll", "_CxxThrowException", (void *)crt_cxx_throw_exception},
};

void *win32_resolve(const char *dll, const char *name, uint16_t ordinal, int by_ordinal)
{
    if (dll && *dll && by_ordinal && strcasecmp(dll, "oleaut32.dll") == 0) {
        switch (ordinal) {
        case 2: return (void *)oa_SysAllocString;
        case 4: return (void *)oa_SysAllocStringLen;
        case 6: return (void *)oa_SysFreeString;
        case 7: return (void *)oa_SysStringLen;
        case 8: return (void *)oa_VariantInit;
        case 9: return (void *)oa_VariantClear;
        case 10: return (void *)oa_VariantCopy;
        case 12: return (void *)oa_VariantChangeType;
        default: return NULL;
        }
    }
    if (dll && *dll && by_ordinal && strcasecmp(dll, "shlwapi.dll") == 0 && ordinal == 219)
        return (void *)fc_QISearch;
    if (!dll || !*dll || by_ordinal || !name || !*name) return NULL;
    if (strcasecmp(dll, "msvcrt.dll") == 0 && strcmp(name, "__initenv") == 0) {
        th_lock();
        void *result = crt_prepare_initial_env() ? (void *)&crt_initenv : NULL;
        th_unlock();
        return result;
    }
    for (size_t i = 0; i < sizeof exports / sizeof exports[0]; i++)
        if (strcasecmp(dll, exports[i].dll) == 0 && strcmp(name, exports[i].name) == 0) return exports[i].fn;
    return NULL;
}

void *win32_unimplemented_stub(void) { return (void *)unimplemented; }
int win32_export_count(void) { return (int)(sizeof exports / sizeof exports[0]); }
const char *win32_export_name(int i, const char **dll)
{
    if (i < 0 || (size_t)i >= sizeof exports / sizeof exports[0]) {
        if (dll) *dll = NULL;
        return NULL;
    }
    if (dll) *dll = exports[i].dll;
    return exports[i].name;
}

int win32_run_exe(void *entry, const char *cmdline)
{
    typedef DWORD(WINAPI * exe_entry)(void);
    if (!entry) return -1;
    g_exit_code = 0;
    g_last_error = 0;
    g_unhandled_exc_filter = NULL;
    g_cmdline = cmdline ? cmdline : "";
    wcos_release_objects();
    mod_capture_creation_time();
    fflush(NULL);
    th_lock();
    int env_ready = crt_prepare_initial_env();
    th_unlock();
    if (!env_ready) return -1;
    if (!teb_install())
        fprintf(stderr, "wcos-peload: TEB/GS setup failed; GS-relative reads will fault\n");
    g_in_run = 1;
    if (setjmp(g_exit_jmp) == 0) {
        DWORD r = ((exe_entry)entry)();
        th_lock();
        if (!th_exit_pending) g_exit_code = (int)r;
        th_unlock();
    }
    th_unlock_all();
    teb_remove();
    g_in_run = 0;
    wcos_release_objects();
    fflush(NULL);
    return g_exit_code;
}
