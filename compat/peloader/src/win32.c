/* SPDX-License-Identifier: MPL-2.0 */
/* WCOS M0 Win32 shim: a handful of kernel32/user32 functions implemented on
 * POSIX, using the Microsoft x64 calling convention (ms_abi) so PE code can
 * call them directly. Behaviour is written from the public Win32 API docs. */
#define _GNU_SOURCE
#include "win32.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <termios.h>
#include <limits.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t DWORD;
typedef int BOOL;
typedef void *HANDLE;

static jmp_buf g_exit_jmp;
static volatile sig_atomic_t g_in_run;
static int g_exit_code;
static DWORD g_last_error;
static const char *g_cmdline = "";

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
#define WIN32_HMOD_SELF ((HANDLE)0x40)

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
    return k32_WriteFile(h, buf, n, written, reserved);
}

static WINAPI __attribute__((noreturn)) void k32_ExitProcess(DWORD code)
{
    g_exit_code = (int)code;
    if (g_in_run) longjmp(g_exit_jmp, 1);
    _exit(g_exit_code);
}

static WINAPI DWORD k32_GetLastError(void) { return g_last_error; }
static WINAPI void k32_SetLastError(DWORD e) { g_last_error = e; }
static WINAPI int k32_lstrlenA(const char *s) { return s ? (int)strnlen(s, (size_t)INT_MAX) : 0; }
static WINAPI const char *k32_GetCommandLineA(void) { return g_cmdline; }
static WINAPI HANDLE k32_GetProcessHeap(void) { return (HANDLE)0x20; }
static WINAPI void *k32_HeapAlloc(HANDLE heap, DWORD flags, size_t n)
{
    (void)heap;
    if (n > WIN32_MAX_HEAP_ALLOC) {
        g_last_error = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    void *p = (flags & 0x8) ? calloc(1, n ? n : 1) : malloc(n ? n : 1); /* 0x8 = HEAP_ZERO_MEMORY */
    if (!p) g_last_error = ERROR_NOT_ENOUGH_MEMORY;
    return p;
}
static WINAPI BOOL k32_HeapFree(HANDLE heap, DWORD flags, void *p) { (void)heap; (void)flags; free(p); return 1; }
static WINAPI DWORD k32_GetTickCount(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (DWORD)(((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL));
}
static WINAPI void k32_Sleep(DWORD ms)
{
    if (ms > WIN32_MAX_SLEEP_MS) ms = WIN32_MAX_SLEEP_MS;
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)((ms % 1000u) * 1000000u);
    nanosleep(&req, NULL);
}

static WINAPI HANDLE k32_GetCurrentProcess(void) { return WIN32_CURRENT_PROCESS; }
static WINAPI DWORD k32_GetCurrentProcessId(void) { return (DWORD)getpid(); }
static WINAPI DWORD k32_GetCurrentThreadId(void) { return (DWORD)gettid(); }

static WINAPI BOOL k32_QueryPerformanceCounter(int64_t *out)
{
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
    if (!out) {
        g_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    *out = 1000000000LL;
    return 1;
}

static WINAPI void k32_GetSystemTimeAsFileTime(WCOS_FILETIME *ft)
{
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
    if (!h || h == WIN32_INVALID_HANDLE) {
        g_last_error = ERROR_INVALID_HANDLE;
        return 0;
    }
    if (handle_to_fd(h) >= 0) return 1;
    return wcos_close_object(h);
}

static WINAPI void k32_InitializeCriticalSection(WCOS_CRITICAL_SECTION *cs)
{
    if (!cs) return;
    memset(cs, 0, sizeof(*cs));
    cs->LockCount = -1;
}

static WINAPI void k32_EnterCriticalSection(WCOS_CRITICAL_SECTION *cs)
{
    if (!cs) return;
    cs->LockCount++;
    cs->RecursionCount++;
    cs->OwningThread = (HANDLE)(uintptr_t)k32_GetCurrentThreadId();
}

static WINAPI void k32_LeaveCriticalSection(WCOS_CRITICAL_SECTION *cs)
{
    if (!cs) return;
    if (cs->RecursionCount > 0) cs->RecursionCount--;
    if (cs->LockCount > -1) cs->LockCount--;
    if (cs->RecursionCount == 0) cs->OwningThread = NULL;
}

static WINAPI void k32_DeleteCriticalSection(WCOS_CRITICAL_SECTION *cs)
{
    if (!cs) return;
    memset(cs, 0, sizeof(*cs));
}

static WINAPI BOOL k32_IsDebuggerPresent(void) { return 0; }

static WINAPI BOOL k32_IsProcessorFeaturePresent(DWORD feature)
{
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
    if (hProcess == WIN32_CURRENT_PROCESS) {
        k32_ExitProcess(uExitCode);
    }
    g_last_error = ERROR_INVALID_HANDLE;
    return 0;
}

static WINAPI HANDLE k32_LocalFree(HANDLE hMem)
{
    free(hMem);
    return NULL;
}

static WINAPI void *k32_SetUnhandledExceptionFilter(void *filter)
{
    void *prev = g_unhandled_exc_filter;
    g_unhandled_exc_filter = filter;
    return prev;
}

static WINAPI HANDLE k32_GetModuleHandleA(const char *name)
{
    if (!name) return WIN32_HMOD_SELF;
    if (strcasecmp(name, "kernel32.dll") == 0 || strcasecmp(name, "kernel32") == 0) return WIN32_HMOD_KERNEL32;
    if (strcasecmp(name, "user32.dll") == 0 || strcasecmp(name, "user32") == 0) return WIN32_HMOD_USER32;
    if (strcasecmp(name, "shlwapi.dll") == 0 || strcasecmp(name, "shlwapi") == 0) return WIN32_HMOD_SHLWAPI;
    g_last_error = ERROR_MOD_NOT_FOUND;
    return NULL;
}

static WINAPI HANDLE k32_GetModuleHandleW(const uint16_t *wname)
{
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
    if (!procName || ((uintptr_t)procName >> 16) == 0) {
        g_last_error = ERROR_PROC_NOT_FOUND;
        return NULL;
    }
    const char *dll = NULL;
    if (hModule == WIN32_HMOD_KERNEL32) dll = "kernel32.dll";
    else if (hModule == WIN32_HMOD_USER32) dll = "user32.dll";
    else if (hModule == WIN32_HMOD_SHLWAPI) dll = "shlwapi.dll";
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

typedef struct {
    uintptr_t id;
    int kind;
    int fd;
    int readable, writable;
    DWORD share;
    dev_t dev;
    ino_t ino;
    int manual, signaled;
} wcos_object;

static wcos_object g_objects[WCOS_MAX_OBJECTS];
static uintptr_t g_object_serial = 0x10000;
static uint16_t *g_cmdline_w;
static char *g_cmdline_w_src;
static int g_cleanup_registered;

static void wcos_release_objects(void)
{
    for (size_t i = 0; i < WCOS_MAX_OBJECTS; i++) {
        if (g_objects[i].kind == WCOS_OBJ_FILE && g_objects[i].fd >= 0) close(g_objects[i].fd);
        memset(&g_objects[i], 0, sizeof g_objects[i]);
    }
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

static WINAPI BOOL k32_GetConsoleMode(HANDLE h, DWORD *mode)
{
    struct termios t;
    int fd = wcos_console_fd(h, &t);
    if (fd < 0) return 0;
    if (!mode) { g_last_error = ERROR_INVALID_PARAMETER; return 0; }
    DWORD m = 0;
    if (fd == 0) {
        if (t.c_lflag & ISIG) m |= 0x0001;   /* ENABLE_PROCESSED_INPUT */
        if (t.c_lflag & ICANON) m |= 0x0002; /* ENABLE_LINE_INPUT */
        if (t.c_lflag & ECHO) m |= 0x0004;   /* ENABLE_ECHO_INPUT */
    } else {
        if (t.c_oflag & OPOST) m |= 0x0001;  /* ENABLE_PROCESSED_OUTPUT */
        m |= 0x0002;                         /* ENABLE_WRAP_AT_EOL_OUTPUT */
    }
    *mode = m;
    return 1;
}

static WINAPI BOOL k32_WriteConsoleW(HANDLE h, const void *buffer, DWORD n, DWORD *written, void *reserved)
{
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

static WINAPI HANDLE k32_CreateEventW(void *security, BOOL manual, BOOL initial, const uint16_t *name)
{
    if (security || name) { g_last_error = 50; return NULL; }
    wcos_object *o = wcos_free_object();
    if (!o) return NULL;
    memset(o, 0, sizeof *o);
    o->kind = WCOS_OBJ_EVENT;
    o->fd = -1;
    o->manual = manual != 0;
    o->signaled = initial != 0;
    return wcos_publish_object(o);
}

static WINAPI BOOL k32_SetEvent(HANDLE h)
{
    wcos_object *o = wcos_find_object(h);
    if (!o || o->kind != WCOS_OBJ_EVENT) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    o->signaled = 1;
    return 1;
}

static WINAPI BOOL k32_ResetEvent(HANDLE h)
{
    wcos_object *o = wcos_find_object(h);
    if (!o || o->kind != WCOS_OBJ_EVENT) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    o->signaled = 0;
    return 1;
}

static WINAPI DWORD k32_WaitForSingleObject(HANDLE h, DWORD ms)
{
    wcos_object *o = wcos_find_object(h);
    if (!o) { g_last_error = ERROR_INVALID_HANDLE; return 0xFFFFFFFFu; }
    if (o->kind != WCOS_OBJ_EVENT) { g_last_error = 50; return 0xFFFFFFFFu; }
    if (o->signaled) {
        if (!o->manual) o->signaled = 0;
        return 0;
    }
    if (ms == 0) return 258; /* WAIT_TIMEOUT */
    /* The diagnostic loader has no guest threads that could signal this event. */
    if (ms == 0xFFFFFFFFu || ms > WIN32_MAX_SLEEP_MS) {
        g_last_error = 50;
        return 0xFFFFFFFFu;
    }
    struct timespec req = {(time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L};
    while (nanosleep(&req, &req) < 0) {
        if (errno != EINTR) { g_last_error = wcos_errno(errno); return 0xFFFFFFFFu; }
    }
    return 258;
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
    return shl_search(s, needle, 0);
}

static WINAPI uint16_t *shl_StrStrIW(const uint16_t *s, const uint16_t *needle)
{
    return shl_search(s, needle, 1);
}

/* last, when non-NULL, is the latest position at which a match may start. */
static WINAPI uint16_t *shl_StrRStrIW(const uint16_t *s, const uint16_t *last, const uint16_t *needle)
{
    if (!s || !needle || !*needle) return NULL;
    const uint16_t *found = NULL;
    for (; *s; s++) {
        if (last && (uintptr_t)s > (uintptr_t)last) break;
        if (shl_prefix(s, needle, 1)) found = s;
    }
    return (uint16_t *)(uintptr_t)found;
}

static WINAPI void unimplemented(void)
{
    dprintf(2, "wcos-peload: program called an unimplemented import; terminating (exit 3)\n");
    g_exit_code = 3;
    if (g_in_run) longjmp(g_exit_jmp, 1);
    _exit(3);
}

typedef struct { const char *dll, *name; void *fn; } export_entry;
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
};

void *win32_resolve(const char *dll, const char *name, uint16_t ordinal, int by_ordinal)
{
    (void)ordinal;
    if (!dll || !*dll || by_ordinal || !name || !*name) return NULL;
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
    fflush(NULL);
    g_in_run = 1;
    if (setjmp(g_exit_jmp) == 0) {
        DWORD r = ((exe_entry)entry)();
        g_exit_code = (int)r;
    }
    g_in_run = 0;
    wcos_release_objects();
    fflush(NULL);
    return g_exit_code;
}
