/* SPDX-License-Identifier: MPL-2.0 */
/* WCOS M0 Win32 shim: a handful of kernel32/user32 functions implemented on
 * POSIX, using the Microsoft x64 calling convention (ms_abi) so PE code can
 * call them directly. Behaviour is written from the public Win32 API docs. */
#define _GNU_SOURCE
#include "win32.h"

#include <errno.h>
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

static WINAPI BOOL k32_WriteFile(HANDLE h, const void *buf, DWORD n, DWORD *written, void *overlapped)
{
    (void)overlapped;
    int fd = handle_to_fd(h);
    if (fd < 0) { g_last_error = ERROR_INVALID_HANDLE; return 0; }
    if (n == 0) { if (written) *written = 0; return 1; }
    if (!buf || n > WIN32_MAX_WRITE_BYTES) { g_last_error = ERROR_INVALID_PARAMETER; if (written) *written = 0; return 0; }
    ssize_t r;
    do { r = write(fd, buf, n); } while (r < 0 && errno == EINTR);
    if (r < 0) g_last_error = ERROR_WRITE_FAULT;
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
    {"user32.dll", "MessageBoxA", (void *)u32_MessageBoxA},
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
    g_cmdline = cmdline ? cmdline : "";
    fflush(NULL);
    g_in_run = 1;
    if (setjmp(g_exit_jmp) == 0) {
        DWORD r = ((exe_entry)entry)();
        g_exit_code = (int)r;
    }
    g_in_run = 0;
    fflush(NULL);
    return g_exit_code;
}
