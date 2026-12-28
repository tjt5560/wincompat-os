/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for command-line, console, synchronous file and event APIs. */
#define _GNU_SOURCE
#include "win32.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t DWORD;
typedef void *HANDLE;
#define INVALID ((HANDLE)(intptr_t)-1)
#define GR 0x80000000u
#define GW 0x40000000u
#define SHARE_ALL 7u

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); } } while (0)

static void *res(const char *name)
{
    void *p = win32_resolve("kernel32.dll", name, 0, 0);
    if (!p) { fprintf(stderr, "missing export %s\n", name); exit(1); }
    return p;
}

static uint16_t *(WINAPI *GetCommandLineW_)(void);
static int (WINAPI *GetConsoleMode_)(HANDLE, DWORD *);
static int (WINAPI *WriteConsoleW_)(HANDLE, const void *, DWORD, DWORD *, void *);
static int (WINAPI *ReadFile_)(HANDLE, void *, DWORD, DWORD *, void *);
static int (WINAPI *WriteFile_)(HANDLE, const void *, DWORD, DWORD *, void *);
static HANDLE (WINAPI *CreateFileW_)(const uint16_t *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
static HANDLE (WINAPI *CreateEventW_)(void *, int, int, const uint16_t *);
static int (WINAPI *SetEvent_)(HANDLE);
static int (WINAPI *ResetEvent_)(HANDLE);
static DWORD (WINAPI *WaitForSingleObject_)(HANDLE, DWORD);
static int (WINAPI *CloseHandle_)(HANDLE);
static DWORD (WINAPI *GetLastError_)(void);
static void (WINAPI *SetLastError_)(DWORD);
static HANDLE (WINAPI *GetStdHandle_)(DWORD);

static void wide(const char *s, uint16_t *out)
{
    size_t i = 0;
    for (; s[i]; i++) out[i] = (unsigned char)s[i];
    out[i] = 0;
}

static HANDLE openw(const char *path, DWORD access, DWORD share, DWORD disp)
{
    uint16_t w[1024];
    wide(path, w);
    return CreateFileW_(w, access, share, NULL, disp, 0x80, NULL);
}

static uint16_t *seen_command;
static int command_stable;
static HANDLE leaked_file;
static const char *run_path;

static WINAPI DWORD command_entry(void)
{
    seen_command = GetCommandLineW_();
    command_stable = seen_command == GetCommandLineW_();
    leaked_file = openw(run_path, GR, SHARE_ALL, 3);
    return 0;
}

static size_t read_pty(int master, unsigned char *out, size_t want)
{
    size_t got = 0;
    while (got < want) {
        struct pollfd p = {master, POLLIN, 0};
        if (poll(&p, 1, 1000) <= 0) break;
        ssize_t r = read(master, out + got, want - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    return got;
}

int main(void)
{
    GetCommandLineW_ = res("GetCommandLineW");
    GetConsoleMode_ = res("GetConsoleMode");
    WriteConsoleW_ = res("WriteConsoleW");
    ReadFile_ = res("ReadFile");
    WriteFile_ = res("WriteFile");
    CreateFileW_ = res("CreateFileW");
    CreateEventW_ = res("CreateEventW");
    SetEvent_ = res("SetEvent");
    ResetEvent_ = res("ResetEvent");
    WaitForSingleObject_ = res("WaitForSingleObject");
    CloseHandle_ = res("CloseHandle");
    GetLastError_ = res("GetLastError");
    SetLastError_ = res("SetLastError");
    GetStdHandle_ = res("GetStdHandle");

    char dir[] = "/tmp/wcos-k32-io-XXXXXX";
    if (!mkdtemp(dir)) return 1;
    char path[256], missing[256], fifo[256], sub[256];
    snprintf(path, sizeof path, "%s/data.bin", dir);
    snprintf(missing, sizeof missing, "%s/missing.bin", dir);
    snprintf(fifo, sizeof fifo, "%s/pipe", dir);
    snprintf(sub, sizeof sub, "%s/no-dir/file", dir);
    run_path = path;

    /* Command line: UTF-8 host text becomes a stable UTF-16 string. */
    uint16_t *initial = GetCommandLineW_();
    CHECK(initial && initial[0] == 0);
    HANDLE seed = openw(path, GW, SHARE_ALL, 1);
    CHECK(seed != INVALID);
    CHECK(CloseHandle_(seed) == 1);
    CHECK(win32_run_exe((void *)command_entry, "app \xC3\xA9 \xF0\x9F\x9A\x80") == 0);
    const uint16_t expected[] = {'a','p','p',' ',0xE9,' ',0xD83D,0xDE80,0};
    CHECK(seen_command && memcmp(seen_command, expected, sizeof expected) == 0);
    CHECK(command_stable);
    CHECK(leaked_file != INVALID && CloseHandle_(leaked_file) == 0 && GetLastError_() == 6);
    CHECK(win32_run_exe((void *)command_entry, NULL) == 0);
    CHECK(GetCommandLineW_()[0] == 0);

    /* File creation, writing, reading, EOF and dispositions. */
    DWORD n = 99;
    char buf[32];
    CHECK(openw(path, GW, SHARE_ALL, 1) == INVALID && GetLastError_() == 80);
    HANDLE h = openw(path, GR | GW, SHARE_ALL, 2);
    CHECK(h != INVALID && GetLastError_() == 183);
    CHECK(WriteFile_(h, "hello", 5, &n, NULL) == 1 && n == 5);
    CHECK(CloseHandle_(h) == 1);
    CHECK(CloseHandle_(h) == 0 && GetLastError_() == 6);
    CHECK(ReadFile_(h, buf, 1, &n, NULL) == 0 && GetLastError_() == 6);

    h = openw(path, GR, SHARE_ALL, 3);
    CHECK(h != INVALID);
    memset(buf, 0, sizeof buf);
    CHECK(ReadFile_(h, buf, 2, &n, NULL) == 1 && n == 2 && memcmp(buf, "he", 2) == 0);
    CHECK(ReadFile_(h, buf, sizeof buf, &n, NULL) == 1 && n == 3 && memcmp(buf, "llo", 3) == 0);
    n = 99;
    CHECK(ReadFile_(h, buf, sizeof buf, &n, NULL) == 1 && n == 0);
    CHECK(ReadFile_(h, NULL, 0, &n, NULL) == 1 && n == 0);
    CHECK(ReadFile_(h, NULL, 1, &n, NULL) == 0 && GetLastError_() == 87);
    CHECK(ReadFile_(h, buf, 1, NULL, NULL) == 0 && GetLastError_() == 87);
    CHECK(ReadFile_(h, buf, 1, &n, buf) == 0 && GetLastError_() == 50);
    CHECK(ReadFile_(h, buf, 65u * 1024u * 1024u, &n, NULL) == 0 && GetLastError_() == 87);
    CHECK(WriteFile_(h, "x", 1, &n, NULL) == 0 && GetLastError_() == 5);
    CHECK(CloseHandle_(h) == 1);

    h = openw(path, GW, SHARE_ALL, 4);
    CHECK(h != INVALID && GetLastError_() == 183);
    CHECK(ReadFile_(h, buf, 1, &n, NULL) == 0 && GetLastError_() == 5);
    CHECK(WriteFile_(h, "x", 1, &n, buf) == 0 && GetLastError_() == 50);
    CHECK(CloseHandle_(h) == 1);
    struct stat st;
    CHECK(stat(path, &st) == 0 && st.st_size == 5);

    h = openw(path, 4u /* FILE_APPEND_DATA */, SHARE_ALL, 3);
    CHECK(h != INVALID);
    CHECK(WriteFile_(h, "!", 1, &n, NULL) == 1 && n == 1);
    CHECK(CloseHandle_(h) == 1);
    CHECK(stat(path, &st) == 0 && st.st_size == 6);

    h = openw(path, GR, 1u /* FILE_SHARE_READ */, 3);
    CHECK(h != INVALID);
    CHECK(openw(path, GW, SHARE_ALL, 2) == INVALID && GetLastError_() == 32);
    CHECK(stat(path, &st) == 0 && st.st_size == 6); /* rejected open must not truncate */
    HANDLE h2 = openw(path, GR, 1u, 3);
    CHECK(h2 != INVALID);
    CHECK(CloseHandle_(h2) == 1);
    CHECK(CloseHandle_(h) == 1);

    CHECK(openw(path, GR, SHARE_ALL, 5) == INVALID && GetLastError_() == 87);
    h = openw(path, GW, SHARE_ALL, 5);
    CHECK(h != INVALID);
    CHECK(stat(path, &st) == 0 && st.st_size == 0);
    CHECK(CloseHandle_(h) == 1);

    CHECK(openw(missing, GR, SHARE_ALL, 3) == INVALID && GetLastError_() == 2);
    CHECK(openw(sub, GW, SHARE_ALL, 2) == INVALID && GetLastError_() == 3);
    h = openw(missing, GW, 0, 4);
    CHECK(h != INVALID && GetLastError_() == 0);
    CHECK(CloseHandle_(h) == 1);

    /* Unsupported paths, flags and special files fail without blocking. */
    CHECK(openw("", GR, SHARE_ALL, 3) == INVALID);
    CHECK(CreateFileW_(NULL, GR, SHARE_ALL, NULL, 3, 0, NULL) == INVALID);
    CHECK(openw("C:\\data.bin", GR, SHARE_ALL, 3) == INVALID && GetLastError_() == 50);
    CHECK(openw("\\\\server\\share\\x", GR, SHARE_ALL, 3) == INVALID && GetLastError_() == 50);
    CHECK(openw(path, GR, SHARE_ALL, 0) == INVALID && GetLastError_() == 87);
    CHECK(openw(dir, GR, SHARE_ALL, 3) == INVALID);
    uint16_t w[1024];
    wide(path, w);
    CHECK(CreateFileW_(w, GR, SHARE_ALL, NULL, 3, 0x40000000u, NULL) == INVALID && GetLastError_() == 50);
    CHECK(CreateFileW_(w, GR, SHARE_ALL, buf, 3, 0, NULL) == INVALID && GetLastError_() == 50);
    uint16_t bad[] = {0xD800, 0};
    CHECK(CreateFileW_(bad, GW, SHARE_ALL, NULL, 2, 0, NULL) == INVALID && GetLastError_() == 1113);
    CHECK(mkfifo(fifo, 0600) == 0);
    CHECK(openw(fifo, GR, SHARE_ALL, 3) == INVALID && GetLastError_() == 50);
    CHECK(openw("/dev/null", GR, SHARE_ALL, 3) == INVALID && GetLastError_() == 50);

    /* Backslash separators and non-ASCII file names. */
    size_t len = 0;
    wide(path, w);
    while (w[len]) { if (w[len] == '/') w[len] = '\\'; len++; }
    h = CreateFileW_(w, GR, SHARE_ALL, NULL, 3, 0, NULL);
    CHECK(h != INVALID);
    CHECK(CloseHandle_(h) == 1);
    wide(dir, w);
    len = strlen(dir);
    w[len++] = '/';
    w[len++] = 0xD83D;
    w[len++] = 0xDE80;
    w[len] = 0;
    h = CreateFileW_(w, GW, SHARE_ALL, NULL, 1, 0, NULL);
    CHECK(h != INVALID);
    CHECK(CloseHandle_(h) == 1);
    char unicode_path[300];
    snprintf(unicode_path, sizeof unicode_path, "%s/\xF0\x9F\x9A\x80", dir);
    CHECK(unlink(unicode_path) == 0);

    /* Handle table limit and recovery. */
    HANDLE many[64];
    int count = 0;
    for (; count < 64; count++) {
        many[count] = CreateEventW_(NULL, 1, 0, NULL);
        if (!many[count]) break;
    }
    CHECK(count == 64);
    CHECK(openw(path, GW, SHARE_ALL, 2) == INVALID && GetLastError_() == 4);
    for (int i = 0; i < count; i++) CHECK(CloseHandle_(many[i]) == 1);

    /* Standard input through a pipe, then EOF. */
    int saved_in = dup(0), saved_out = dup(1);
    CHECK(saved_in >= 0 && saved_out >= 0);
    int p[2];
    CHECK(pipe(p) == 0);
    CHECK(write(p[1], "in", 2) == 2);
    close(p[1]);
    CHECK(dup2(p[0], 0) == 0);
    close(p[0]);
    HANDLE in = GetStdHandle_((DWORD)-10), out = GetStdHandle_((DWORD)-11);
    CHECK(ReadFile_(in, buf, sizeof buf, &n, NULL) == 1 && n == 2 && memcmp(buf, "in", 2) == 0);
    CHECK(ReadFile_(in, buf, sizeof buf, &n, NULL) == 0 && n == 0 && GetLastError_() == 109);
    DWORD mode = 123;
    CHECK(GetConsoleMode_(in, &mode) == 0 && GetLastError_() == 6 && mode == 123);

    CHECK(pipe(p) == 0);
    CHECK(dup2(p[1], 1) == 1);
    close(p[1]);
    const uint16_t text[] = {'A', 0xE9, 0xD83D, 0xDE80, 0xD800};
    CHECK(GetConsoleMode_(out, &mode) == 0 && GetLastError_() == 6);
    CHECK(WriteConsoleW_(out, text, 5, &n, NULL) == 0 && n == 0 && GetLastError_() == 6);
    close(p[0]);

    /* Console behaviour on a pseudo-terminal. */
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(master >= 0);
    if (master >= 0) {
        CHECK(grantpt(master) == 0);
        CHECK(unlockpt(master) == 0);
        char *slave_name = ptsname(master);
        int slave = slave_name ? open(slave_name, O_RDWR | O_NOCTTY) : -1;
        CHECK(slave >= 0);
        if (slave >= 0) {
            struct termios t;
            CHECK(tcgetattr(slave, &t) == 0);
            t.c_lflag |= ISIG | ICANON | ECHO;
            t.c_oflag |= OPOST;
            CHECK(tcsetattr(slave, TCSANOW, &t) == 0);
            CHECK(dup2(slave, 0) == 0);
            CHECK(dup2(slave, 1) == 1);
            CHECK(GetConsoleMode_(in, &mode) == 1 && mode == 7);
            CHECK(GetConsoleMode_(out, &mode) == 1 && mode == 3);
            CHECK(GetConsoleMode_(out, NULL) == 0 && GetLastError_() == 87);
            const unsigned char utf8[] = {'A', 0xC3, 0xA9, 0xF0, 0x9F, 0x9A, 0x80, 0xEF, 0xBF, 0xBD};
            unsigned char got[1200];
            CHECK(WriteConsoleW_(out, text, 5, &n, NULL) == 1 && n == 5);
            CHECK(read_pty(master, got, sizeof utf8) == sizeof utf8 && memcmp(got, utf8, sizeof utf8) == 0);
            CHECK(WriteConsoleW_(out, NULL, 0, &n, NULL) == 1 && n == 0);
            CHECK(WriteConsoleW_(out, NULL, 1, &n, NULL) == 0 && GetLastError_() == 87);
            CHECK(WriteConsoleW_(out, text, 1, &n, buf) == 0 && GetLastError_() == 87);
            CHECK(WriteConsoleW_(in, text, 1, &n, NULL) == 0 && GetLastError_() == 6);

            uint16_t longtext[300];
            for (int i = 0; i < 300; i++) longtext[i] = 'z';
            CHECK(WriteConsoleW_(out, longtext, 300, &n, NULL) == 1 && n == 300);
            CHECK(read_pty(master, got, 300) == 300 && got[0] == 'z' && got[299] == 'z');

            /* A surrogate pair split across the internal 256-character chunk boundary. */
            longtext[255] = 0xD83D;
            longtext[256] = 0xDE80;
            CHECK(WriteConsoleW_(out, longtext, 257, &n, NULL) == 1 && n == 257);
            CHECK(read_pty(master, got, 259) == 259 && memcmp(got + 255, "\xF0\x9F\x9A\x80", 4) == 0);
            close(slave);
        }
    }
    fflush(stdout);
    CHECK(dup2(saved_in, 0) == 0);
    CHECK(dup2(saved_out, 1) == 1);
    close(saved_in);
    close(saved_out);
    if (master >= 0) close(master);
    CHECK(GetConsoleMode_(INVALID, &mode) == 0 && GetLastError_() == 6);
    CHECK(WriteConsoleW_(NULL, text, 1, &n, NULL) == 0 && GetLastError_() == 6);

    /* Manual-reset and auto-reset events. */
    HANDLE manual = CreateEventW_(NULL, 1, 0, NULL);
    HANDLE automatic = CreateEventW_(NULL, 0, 1, NULL);
    CHECK(manual != NULL && automatic != NULL && manual != automatic);
    CHECK(WaitForSingleObject_(manual, 0) == 258);
    CHECK(WaitForSingleObject_(manual, 1) == 258);
    CHECK(WaitForSingleObject_(manual, 0xFFFFFFFFu) == 0xFFFFFFFFu && GetLastError_() == 50);
    CHECK(SetEvent_(manual) == 1);
    CHECK(WaitForSingleObject_(manual, 0) == 0);
    CHECK(WaitForSingleObject_(manual, 0xFFFFFFFFu) == 0);
    CHECK(ResetEvent_(manual) == 1);
    CHECK(WaitForSingleObject_(manual, 0) == 258);
    CHECK(WaitForSingleObject_(automatic, 0) == 0);
    CHECK(WaitForSingleObject_(automatic, 0) == 258);
    CHECK(SetEvent_(automatic) == 1);
    CHECK(WaitForSingleObject_(automatic, 0) == 0);
    CHECK(ReadFile_(manual, buf, 1, &n, NULL) == 0 && GetLastError_() == 6);
    CHECK(WriteFile_(manual, "x", 1, &n, NULL) == 0 && GetLastError_() == 6);
    CHECK(SetEvent_(out) == 0 && GetLastError_() == 6);
    CHECK(WaitForSingleObject_(NULL, 0) == 0xFFFFFFFFu && GetLastError_() == 6);
    uint16_t named[] = {'e', 0};
    HANDLE named_event = CreateEventW_(NULL, 1, 0, named);
    CHECK(named_event != NULL && GetLastError_() == 0);
    CHECK(WaitForSingleObject_(named_event, 0) == 258);
    CHECK(CloseHandle_(named_event) == 1);
    CHECK(CloseHandle_(manual) == 1);
    CHECK(SetEvent_(manual) == 0 && GetLastError_() == 6);
    CHECK(WaitForSingleObject_(manual, 0) == 0xFFFFFFFFu && GetLastError_() == 6);
    CHECK(CloseHandle_(automatic) == 1);
    h = openw(path, GR, SHARE_ALL, 3);
    CHECK(h != INVALID);
    CHECK(WaitForSingleObject_(h, 0) == 0xFFFFFFFFu && GetLastError_() == 50);
    CHECK(CloseHandle_(h) == 1);
    SetLastError_(0);

    unlink(path);
    unlink(missing);
    unlink(fifo);
    CHECK(rmdir(dir) == 0);
    printf("test_win32_k32_io: %d checks, %d failures\n", checks, fails);
    return fails ? 1 : 0;
}
