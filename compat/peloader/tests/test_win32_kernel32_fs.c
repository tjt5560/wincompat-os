/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for working KERNEL32 directory and file management. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <ftw.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
typedef uint16_t W16;
static int checks, failures, diag = 2;
#define CHECK(c) do { checks++; if (!(c)) { failures++; dprintf(diag, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
static void fatal(const char *s) { dprintf(diag, "%s failed\n", s); exit(1); }

static void *res(const char *dll, const char *name)
{
    void *p = win32_resolve(dll, name, 0, 0);
    if (!p) { dprintf(diag, "missing export %s!%s\n", dll, name); exit(1); }
    return p;
}

enum { MKDIR, RMDIR, DELETE, MOVE, GETCWD, SETCWD, TERMINATOR, GET_ERROR, SET_ERROR, EXIT_PROCESS, NAMES };
static const char *const names[NAMES] = {
    "CreateDirectoryW", "RemoveDirectoryW", "DeleteFileW", "MoveFileW",
    "GetCurrentDirectoryW", "SetCurrentDirectoryW", NULL, "GetLastError", "SetLastError", "ExitProcess"
};
static const char *dll_for(int i) { (void)i; return "kernel32.dll"; }

static int (WINAPI *mkdir_)(const W16 *, void *);
static int (WINAPI *rmdir_)(const W16 *);
static int (WINAPI *delete_)(const W16 *);
static int (WINAPI *move_)(const W16 *, const W16 *);
static U (WINAPI *getcwd_)(U, W16 *);
static int (WINAPI *setcwd_)(const W16 *);
static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);

long __real_syscall(long number, ...);
long __wrap_syscall(long number, ...);
static int forced_error;
long __wrap_syscall(long number, ...)
{
    va_list ap;
    va_start(ap, number);
    long a = va_arg(ap, long), b = va_arg(ap, long), c = va_arg(ap, long);
    long d = va_arg(ap, long), e = va_arg(ap, long);
    va_end(ap);
    if (number == SYS_renameat2 && forced_error) {
        errno = forced_error;
        forced_error = 0;
        return -1;
    }
    return __real_syscall(number, a, b, c, d, e);
}

/* Test inputs are valid UTF-8. */
static const W16 *wide(const char *s)
{
    static W16 ring[8][PATH_MAX];
    static unsigned index;
    W16 *out = ring[index++ % 8];
    size_t n = 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        uint32_t cp = *p++;
        int more = 0;
        if (cp >= 0xf0) { cp &= 7; more = 3; }
        else if (cp >= 0xe0) { cp &= 15; more = 2; }
        else if (cp >= 0xc0) { cp &= 31; more = 1; }
        while (more--) cp = (cp << 6) | (*p++ & 63u);
        if (n + 2 >= PATH_MAX) fatal("wide path");
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out[n++] = (W16)(0xd800 + (cp >> 10));
            out[n++] = (W16)(0xdc00 + (cp & 1023));
        } else out[n++] = (W16)cp;
    }
    out[n] = 0;
    return out;
}

static size_t wlen(const W16 *s) { size_t n = 0; while (s[n]) n++; return n; }
static int weq(const W16 *a, const W16 *b)
{
    size_t n = wlen(a);
    return n == wlen(b) && memcmp(a, b, (n + 1) * sizeof *a) == 0;
}
static int exists(const char *p) { struct stat st; return lstat(p, &st) == 0; }
static int isdir(const char *p) { struct stat st; return lstat(p, &st) == 0 && S_ISDIR(st.st_mode); }
static void make_file(const char *p, const char *text)
{
    FILE *f = fopen(p, "wb");
    if (!f) fatal(p);
    if (fputs(text, f) < 0 || fclose(f) != 0) fatal("write file");
}
static int has_content(const char *p, const char *text)
{
    char buf[128];
    FILE *f = fopen(p, "rb");
    if (!f) return 0;
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    return strcmp(buf, text) == 0;
}
static void current(char *out)
{
    if (!getcwd(out, PATH_MAX)) fatal("getcwd");
}
static void check_cwd(void)
{
    char path[PATH_MAX];
    W16 buf[PATH_MAX];
    current(path);
    U n = getcwd_(PATH_MAX, buf);
    CHECK(n == wlen(wide(path)));
    CHECK(weq(buf, wide(path)));
}
#define FAILS(expr, error) do { set_error(0); CHECK(!(expr)); U got_ = last_error(); CHECK(got_ == (U)(error)); \
    if (got_ != (U)(error)) dprintf(diag, "error %u, expected %u\n", got_, (U)(error)); } while (0)

#define SEC_RVA 0x1000u
#define SEC_RAW 0x200u
#define SEC_SIZE 0x4000u
#define FILE_SIZE (SEC_RAW + SEC_SIZE)
#define BASE64 0x140000000ull
#define BASE32 0x400000ull

typedef struct {
    uint8_t buf[FILE_SIZE];
    int is64;
    uint32_t opt_off, dir_off;
} synth;

static void w16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, (uint16_t)v); w16(p + 2, (uint16_t)(v >> 16)); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }

static uint8_t *at(synth *s, uint32_t rva) { return s->buf + SEC_RAW + (rva - SEC_RVA); }
static void put_ptr(synth *s, uint32_t rva, uint64_t v) { if (s->is64) w64(at(s, rva), v); else w32(at(s, rva), (uint32_t)v); }
static void put_str(synth *s, uint32_t rva, const char *str) { strcpy((char *)at(s, rva), str); }
static void set_dir(synth *s, int idx, uint32_t rva, uint32_t size)
{
    w32(s->buf + s->opt_off + s->dir_off + (uint32_t)idx * 8, rva);
    w32(s->buf + s->opt_off + s->dir_off + (uint32_t)idx * 8 + 4, size);
}

static void synth_init(synth *s, int is64)
{
    memset(s, 0, sizeof *s);
    s->is64 = is64;
    uint8_t *b = s->buf;
    b[0] = 'M'; b[1] = 'Z';
    w32(b + 0x3c, 0x40);
    memcpy(b + 0x40, "PE\0\0", 4);
    uint32_t optsz = is64 ? 240 : 224;
    w16(b + 0x44, is64 ? 0x8664 : 0x014c);
    w16(b + 0x46, 1);                 /* one section */
    w16(b + 0x54, (uint16_t)optsz);
    w16(b + 0x56, 0x0022);            /* executable image, large address aware */
    s->opt_off = 0x58;
    s->dir_off = is64 ? 112 : 96;
    uint8_t *o = b + s->opt_off;
    w16(o, is64 ? 0x20b : 0x10b);
    w32(o + 16, SEC_RVA);             /* entry point */
    if (is64) w64(o + 24, BASE64); else w32(o + 28, (uint32_t)BASE32);
    w32(o + 32, 0x1000);              /* SectionAlignment */
    w32(o + 36, 0x200);               /* FileAlignment */
    w16(o + 48, 6);
    w32(o + 56, 0x5000);              /* SizeOfImage */
    w32(o + 60, 0x200);               /* SizeOfHeaders */
    w16(o + 68, 3);                   /* console */
    w32(o + s->dir_off - 4, 16);
    uint8_t *sh = o + optsz;
    memcpy(sh, ".data", 6);
    w32(sh + 8, SEC_SIZE); w32(sh + 12, SEC_RVA); w32(sh + 16, SEC_SIZE); w32(sh + 20, SEC_RAW);
    w32(sh + 36, 0xC0000040u);
}


#define ILT 0x1080u
#define IAT 0x1100u
#define DATA 0x1400u
#define CODE 0x1800u

static uint32_t pc;
static int check_id;
static void emit(synth *s, const void *bytes, size_t n)
{
    if (CODE + pc + n > SEC_RVA + SEC_SIZE) { fprintf(stderr, "synthetic code too large\n"); exit(1); }
    memcpy(at(s, CODE + pc), bytes, n);
    pc += (uint32_t)n;
}
static void e8(synth *s, uint8_t v) { emit(s, &v, 1); }
static void e32(synth *s, uint32_t v) { uint8_t b[4]; w32(b, v); emit(s, b, 4); }
static void op(synth *s, const uint8_t *b, size_t n) { emit(s, b, n); }
#define OP(...) do { const uint8_t code_[] = {__VA_ARGS__}; op(s, code_, sizeof code_); } while (0)

typedef struct { int kind; uint64_t value; uint32_t offset; } arg;
#define V(x) ((arg){0, (uint64_t)(x), 0})
#define S(x) ((arg){1, (uint64_t)(x), 0})
#define SO(x, o) ((arg){1, (uint64_t)(x), (o)})
#define Z V(0)

static void call(synth *s, int fn, arg a, arg b, arg c, arg d)
{
    const arg args[] = {a, b, c, d};
    static const uint8_t mov[][3] = {
        {0x48, 0xb9, 0}, {0x48, 0xba, 0}, {0x49, 0xb8, 0}, {0x49, 0xb9, 0}
    };
    static const uint8_t load[][4] = {
        {0x48, 0x8b, 0x8b, 0}, {0x48, 0x8b, 0x93, 0},
        {0x4c, 0x8b, 0x83, 0}, {0x4c, 0x8b, 0x8b, 0}
    };
    for (int i = 0; i < 4; i++) {
        if (args[i].kind == 1) {
            emit(s, load[i], 3);
            e32(s, (uint32_t)args[i].value);
            if (args[i].offset) {
                /* lea reg, [reg + offset] */
                static const uint8_t lea[][3] = {
                    {0x48, 0x8d, 0x89}, {0x48, 0x8d, 0x92},
                    {0x4d, 0x8d, 0x80}, {0x4d, 0x8d, 0x89}
                };
                emit(s, lea[i], 3);
                e32(s, args[i].offset);
            }
        } else if (args[i].kind == 2) {
            static const uint8_t lea[][3] = {
                {0x48, 0x8d, 0x8b}, {0x48, 0x8d, 0x93},
                {0x4c, 0x8d, 0x83}, {0x4c, 0x8d, 0x8b}
            };
            emit(s, lea[i], 3);
            e32(s, (uint32_t)args[i].value);
        } else {
            uint8_t v[8];
            w64(v, args[i].value);
            emit(s, mov[i], 2);
            emit(s, v, 8);
        }
    }
    OP(0xff, 0x93);
    e32(s, (uint32_t)((int)IAT - (int)DATA + fn * 8));
}

static void epilogue(synth *s) { OP(0x48, 0x83, 0xc4, 0x30, 0x5b, 0xc3); }
static void require(synth *s, uint8_t condition)
{
    e8(s, 0x0f); e8(s, condition);
    uint32_t patch = pc;
    e32(s, 0);
    e8(s, 0xb8); e32(s, (uint32_t)++check_id);
    epilogue(s);
    w32(at(s, CODE + patch), pc - (patch + 4));
}
#define EQ 0x84
#define NE 0x85
static void expect(synth *s, int value)
{
    OP(0x3d); e32(s, (uint32_t)value);
    require(s, EQ);
}
#define L(x) ((arg){2, (uint64_t)(x), 0})
#define C1(fn, a) call(s, fn, a, Z, Z, Z)
#define C2(fn, a, b) call(s, fn, a, b, Z, Z)

static void put_wide(synth *s, uint32_t offset, const char *text)
{
    const W16 *w = wide(text);
    for (size_t i = 0; i <= wlen(w); i++) w16(at(s, DATA + offset) + i * 2, w[i]);
}
static void expect_error(synth *s, int error)
{
    C1(GET_ERROR, Z);
    expect(s, error);
}

static void build(synth *s, int use_exit)
{
    synth_init(s, 1);
    pc = 0; check_id = 0;
    uint8_t *d = at(s, 0x1000);
    w32(d, ILT); w32(d + 12, 0x1040); w32(d + 16, IAT);
    w32(d + 20, ILT + GET_ERROR * 8);
    w32(d + 32, 0x1040);
    w32(d + 36, IAT + GET_ERROR * 8);
    put_str(s, 0x1040, "KERNEL32.dll");
    for (uint32_t i = 0; i < NAMES; i++) {
        if (i == TERMINATOR) continue;
        uint32_t name = 0x1200 + i * 0x20;
        put_str(s, name + 2, names[i]);
        put_ptr(s, ILT + i * 8, name);
        put_ptr(s, IAT + i * 8, name);
    }
    set_dir(s, 1, 0x1000, 60);

    put_wide(s, 0x000, "目录-😀");
    put_wide(s, 0x040, "入力.txt");
    put_wide(s, 0x0c0, "出力-😀.txt");
    put_wide(s, 0x100, "子目录");
    put_wide(s, 0x140, "移動");
    put_wide(s, 0x180, "..");
    OP(0x53, 0x48, 0x83, 0xec, 0x30, 0x48, 0x8d, 0x1d);
    e32(s, DATA - (CODE + pc + 4));

    C1(SET_ERROR, V(4321));
    C2(MKDIR, L(0x000), Z); expect(s, 1);
    expect_error(s, 4321);
    C2(MKDIR, L(0x000), Z); expect(s, 0); expect_error(s, 183);
    C1(SETCWD, L(0x000)); expect(s, 1);
    C2(GETCWD, V(0), Z);
    OP(0x85, 0xc0); require(s, NE);
    C2(GETCWD, V(1024), L(0x4000 - DATA));
    OP(0x85, 0xc0); require(s, NE);
    C2(MKDIR, L(0x100), Z); expect(s, 1);
    C2(MOVE, L(0x100), L(0x140)); expect(s, 1);
    C1(RMDIR, L(0x140)); expect(s, 1);
    C1(SETCWD, L(0x180)); expect(s, 1);
    C2(MOVE, L(0x040), L(0x0c0)); expect(s, 1);
    C1(RMDIR, L(0x000)); expect(s, 1);
    C1(DELETE, L(0x0c0)); expect(s, 1);
    C1(DELETE, L(0x0c0)); expect(s, 0); expect_error(s, 2);
    C1(SETCWD, L(0x000)); expect(s, 0);
    C2(MKDIR, L(0x000), Z); expect(s, 1);
    C1(SETCWD, L(0x000)); expect(s, 1);
    if (use_exit) C1(EXIT_PROCESS, V(7));
    OP(0x31, 0xc0);
    epilogue(s);
    w32(s->buf + s->opt_off + 16, CODE);
    w32(s->buf + s->opt_off + 240 + 36, 0xE0000060u);
}

static void run_image(synth *s, int mode)
{
    pe_image img; pe_loaded l; char err[256] = "";
    int parsed = pe_parse(&img, s->buf, sizeof s->buf, err, sizeof err);
    CHECK(parsed == 0);
    if (parsed) { dprintf(diag, "parse: %s\n", err); return; }
    pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                      .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
    int rc = pe_load(&img, &o, &l, err, sizeof err);
    if (mode == 2) {
        CHECK(rc != 0);
        if (!rc) pe_unload(&l);
        return;
    }
    CHECK(rc == 0);
    if (rc) { dprintf(diag, "load: %s\n", err); return; }
    CHECK(l.imports_bound == NAMES - 1 && l.imports_unresolved == 0);
    for (int i = 0; i < NAMES; i++) {
        if (i == TERMINATOR) continue;
        uint64_t bound;
        memcpy(&bound, l.base + IAT + (uint32_t)i * 8, 8);
        CHECK(bound == (uint64_t)(uintptr_t)res(dll_for(i), names[i]));
    }
    char before[PATH_MAX], after[PATH_MAX];
    current(before);
    make_file("入力.txt", "synthetic");
    int result = win32_run_exe(l.entry, "app");
    CHECK(result == (mode == 1 ? 7 : 0));
    if (result != (mode == 1 ? 7 : 0)) dprintf(diag, "synthetic program returned %d\n", result);
    current(after);
    CHECK(strcmp(before, after) == 0);
    CHECK(!exists("入力.txt") && !exists("出力-😀.txt"));
    CHECK(isdir("目录-😀"));
    CHECK(rmdir("目录-😀") == 0);
    pe_unload(&l);
}

static int count_entries(const char *path)
{
    DIR *d = opendir(path);
    if (!d) fatal("opendir");
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)))
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) n++;
    closedir(d);
    return n;
}

static void test_directories(const char *base)
{
    set_error(4321);
    CHECK(mkdir_(wide("目录-😀"), NULL) == 1);
    CHECK(last_error() == 4321);
    CHECK(isdir("目录-😀"));
    FAILS(mkdir_(wide("目录-😀"), NULL), 183);
    FAILS(mkdir_(wide("missing\\child"), NULL), 3);
    CHECK(!exists("missing"));
    int security = 0;
    FAILS(mkdir_(wide("secure"), &security), 50);
    CHECK(!exists("secure"));
    CHECK(mkdir_(wide("目录-😀\\子目录"), NULL) == 1);
    CHECK(isdir("目录-😀/子目录"));

    set_error(4321);
    CHECK(setcwd_(wide("目录-😀")) == 1);
    CHECK(last_error() == 4321);
    char path[PATH_MAX];
    current(path);
    U required = (U)wlen(wide(path)) + 1;
    W16 buf[PATH_MAX];
    for (size_t i = 0; i < PATH_MAX; i++) buf[i] = 0x5a5a;
    CHECK(getcwd_(0, NULL) == required);
    CHECK(getcwd_(required - 1, buf) == required);
    CHECK(buf[0] == 0x5a5a);
    FAILS(getcwd_(required, NULL), 87);
    set_error(4321);
    CHECK(getcwd_(required, buf) == required - 1);
    CHECK(weq(buf, wide(path)));
    CHECK(buf[required] == 0x5a5a);
    CHECK(last_error() == 4321);

    FAILS(rmdir_(wide(".")), 5);
    FAILS(rmdir_(wide(path)), 5);
    CHECK(setcwd_(wide("子目录")) == 1);
    check_cwd();
    CHECK(setcwd_(wide("..")) == 1);
    char now[PATH_MAX];
    current(now);
    CHECK(strcmp(now, path) == 0);
    CHECK(setcwd_(wide(base)) == 1);
    check_cwd();

    FAILS(rmdir_(wide("目录-😀")), 145);
    CHECK(isdir("目录-😀/子目录"));
    CHECK(move_(wide("目录-😀\\子目录"), wide("移動-😀")) == 1);
    CHECK(!exists("目录-😀/子目录") && isdir("移動-😀"));
    FAILS(move_(wide("移動-😀"), wide("目录-😀")), 183);
    CHECK(isdir("移動-😀") && isdir("目录-😀"));
    CHECK(!move_(wide("目录-😀"), wide("目录-😀\\inside")));
    CHECK(isdir("目录-😀"));
    CHECK(rmdir_(wide("移動-😀")) == 1);
    CHECK(rmdir_(wide("目录-😀")) == 1);
    FAILS(rmdir_(wide("目录-😀")), 2);

    make_file("plain", "plain");
    FAILS(mkdir_(wide("plain"), NULL), 183);
    FAILS(mkdir_(wide("plain\\child"), NULL), 3);
    FAILS(rmdir_(wide("plain")), 267);
    FAILS(delete_(wide(".")), 5);
    FAILS(setcwd_(wide("plain")), 267);
    FAILS(setcwd_(wide("missing")), 3);
    current(now);
    CHECK(strcmp(now, base) == 0);
    CHECK(delete_(wide("plain")) == 1);
}

static void test_files(void)
{
    make_file("文件-😀.txt", "first");
    make_file("existing", "second");
    set_error(4321);
    CHECK(move_(wide("文件-😀.txt"), wide("café-😀.txt")) == 1);
    CHECK(last_error() == 4321);
    CHECK(!exists("文件-😀.txt") && has_content("café-😀.txt", "first"));
    FAILS(move_(wide("café-😀.txt"), wide("existing")), 183);
    FAILS(move_(wide("café-😀.txt"), wide("café-😀.txt")), 183);
    CHECK(has_content("café-😀.txt", "first") && has_content("existing", "second"));
    FAILS(move_(wide("missing"), wide("new")), 2);
    FAILS(move_(wide("café-😀.txt"), wide("missing\\new")), 3);
    FAILS(delete_(wide("missing")), 2);
    FAILS(delete_(wide("missing\\file")), 3);
    FAILS(rmdir_(wide("missing\\dir")), 3);

    CHECK(chmod("café-😀.txt", 0444) == 0);
    FAILS(delete_(wide("café-😀.txt")), 5);
    CHECK(has_content("café-😀.txt", "first"));
    CHECK(chmod("café-😀.txt", 0644) == 0);

    void *(WINAPI *open_)(const W16 *, U, U, void *, U, U, void *) = res("kernel32.dll", "CreateFileW");
    int (WINAPI *close_)(void *) = res("kernel32.dll", "CloseHandle");
    void *h = open_(wide("café-😀.txt"), 0x80000000u, 1, NULL, 3, 0, NULL);
    CHECK(h != (void *)(intptr_t)-1);
    FAILS(delete_(wide("café-😀.txt")), 32);
    FAILS(move_(wide("café-😀.txt"), wide("new")), 32);
    CHECK(exists("café-😀.txt") && !exists("new"));
    CHECK(close_(h) == 1);
    h = open_(wide("café-😀.txt"), 0x80000000u, 1 | 4, NULL, 3, 0, NULL);
    CHECK(h != (void *)(intptr_t)-1);
    CHECK(move_(wide("café-😀.txt"), wide("shared")) == 1);
    CHECK(delete_(wide("shared")) == 1);
    CHECK(close_(h) == 1);

    CHECK(mkdir("target", 0700) == 0);
    CHECK(symlink("existing", "file-link") == 0);
    FAILS(rmdir_(wide("file-link")), 267);
    FAILS(move_(wide("existing"), wide("file-link")), 183);
    CHECK(delete_(wide("file-link")) == 1);
    CHECK(!exists("file-link") && has_content("existing", "second"));
    CHECK(symlink("target", "dir-link") == 0);
    CHECK(rmdir_(wide("dir-link")) == 1);
    CHECK(!exists("dir-link") && isdir("target"));
    CHECK(symlink("absent", "dangling") == 0);
    CHECK(delete_(wide("dangling")) == 1);
    CHECK(!exists("dangling"));
    CHECK(rmdir("target") == 0);
    CHECK(delete_(wide("existing")) == 1);
}

static void test_cross_device(void)
{
    make_file("source", "cross-device contents");
    CHECK(chmod("source", 0640) == 0);
    struct timespec times[2] = {{1000000, 123}, {1100000, 456}};
    CHECK(utimensat(AT_FDCWD, "source", times, 0) == 0);
    CHECK(mkdir("dest", 0700) == 0);

    forced_error = EXDEV;
    CHECK(move_(wide("source"), wide("dest\\文件-😀")) == 1);
    CHECK(forced_error == 0);
    CHECK(!exists("source") && has_content("dest/文件-😀", "cross-device contents"));
    struct stat st;
    CHECK(stat("dest/文件-😀", &st) == 0);
    CHECK((st.st_mode & 0777) == 0640);
    CHECK(st.st_mtim.tv_sec == 1100000 && st.st_mtim.tv_nsec == 456);

    make_file("source", "keep");
    forced_error = EXDEV;
    FAILS(move_(wide("source"), wide("dest\\文件-😀")), 183);
    CHECK(has_content("source", "keep") && has_content("dest/文件-😀", "cross-device contents"));
    CHECK(count_entries("dest") == 1);

    forced_error = EXDEV;
    FAILS(move_(wide("dest"), wide("other")), 17);
    CHECK(isdir("dest") && !exists("other"));

    CHECK(symlink("文件-😀", "link") == 0);
    forced_error = EXDEV;
    CHECK(move_(wide("link"), wide("dest\\link")) == 1);
    char target[64] = {0};
    ssize_t n = readlink("dest/link", target, sizeof target - 1);
    CHECK(n > 0 && strcmp(target, "文件-😀") == 0);
    CHECK(!exists("link"));

    forced_error = ENOSYS;
    FAILS(move_(wide("source"), wide("dest\\文件-😀")), 183);
    CHECK(has_content("source", "keep"));
    forced_error = ENOSYS;
    CHECK(move_(wide("source"), wide("fallback")) == 1);
    CHECK(!exists("source") && has_content("fallback", "keep"));

    /* Use a second filesystem when the host provides one. */
    char other[] = "/dev/shm/wcos-fs-XXXXXX";
    struct stat a, b;
    if (stat(".", &a) == 0 && mkdtemp(other)) {
        if (stat(other, &b) == 0 && a.st_dev != b.st_dev) {
            char dest[PATH_MAX];
            snprintf(dest, sizeof dest, "%s/実際-😀", other);
            CHECK(move_(wide("fallback"), wide(dest)) == 1);
            CHECK(!exists("fallback") && has_content(dest, "keep"));
            CHECK(move_(wide(dest), wide("fallback")) == 1);
            CHECK(has_content("fallback", "keep"));
            unlink(dest);
        }
        CHECK(rmdir(other) == 0);
    }

    CHECK(delete_(wide("fallback")) == 1);
    CHECK(delete_(wide("dest\\link")) == 1);
    CHECK(delete_(wide("dest\\文件-😀")) == 1);
    CHECK(rmdir_(wide("dest")) == 1);
}

static void invalid(const W16 *p, U error)
{
    FAILS(mkdir_(p, NULL), error);
    FAILS(rmdir_(p), error);
    FAILS(delete_(p), error);
    FAILS(move_(p, wide("new")), error);
    FAILS(move_(wide("valid"), p), error);
    FAILS(setcwd_(p), error);
}

static void test_invalid(const char *base)
{
    make_file("valid", "valid");
    const W16 empty[] = {0};
    const W16 high[] = {0xd800, 0};
    const W16 low[] = {0xdc00, 0};
    invalid(NULL, 3);
    invalid(empty, 3);
    invalid(high, 1113);
    invalid(low, 1113);
    invalid(wide("C:\\temp"), 50);
    invalid(wide("\\\\server\\share"), 50);

    W16 *longpath = malloc((PATH_MAX + 1) * sizeof *longpath);
    if (!longpath) fatal("malloc");
    for (size_t i = 0; i < PATH_MAX; i++) longpath[i] = 'a';
    longpath[PATH_MAX] = 0;
    invalid(longpath, 206);
    free(longpath);

    CHECK(mkdir("colon:dir", 0700) == 0);
    FAILS(setcwd_(wide("colon:dir")), 50);
    CHECK(mkdir("bad\xff", 0700) == 0);
    FAILS(setcwd_(wide("bad")), 3);
    /* A symlink gives the API a valid name for an invalid host directory. */
    CHECK(symlink("bad\xff", "bad-link") == 0);
    FAILS(setcwd_(wide("bad-link")), 50);
    char now[PATH_MAX];
    current(now);
    CHECK(strcmp(now, base) == 0);

    if (chdir("bad\xff")) fatal("chdir");
    FAILS(getcwd_(0, NULL), 1113);
    if (chdir(base)) fatal("chdir");

    CHECK(unlink("bad-link") == 0);
    CHECK(rmdir("bad\xff") == 0);
    CHECK(rmdir("colon:dir") == 0);

    if (mkdir("removed", 0700) == 0 && chdir("removed") == 0) {
        CHECK(rmdir("../removed") == 0);
        FAILS(getcwd_(0, NULL), 2);
        if (chdir(base)) fatal("chdir");
    } else fatal("removed directory");

    if (geteuid() != 0) {
        CHECK(mkdir("locked", 0700) == 0);
        make_file("locked/file", "locked");
        CHECK(chmod("locked", 0500) == 0);
        FAILS(mkdir_(wide("locked\\child"), NULL), 5);
        FAILS(delete_(wide("locked\\file")), 5);
        FAILS(move_(wide("valid"), wide("locked\\moved")), 5);
        CHECK(has_content("locked/file", "locked") && has_content("valid", "valid"));
        CHECK(chmod("locked", 0700) == 0);
        CHECK(delete_(wide("locked\\file")) == 1);
        CHECK(rmdir_(wide("locked")) == 1);
    }
    CHECK(delete_(wide("valid")) == 1);
}

static int remove_entry(const char *path, const struct stat *st, int type, struct FTW *ftw)
{
    (void)st; (void)type; (void)ftw;
    return remove(path);
}
typedef struct { pe_loaded *loaded; int matched[NAMES]; } external_ctx;

static int check_external(const pe_import *imp, void *ctx)
{
    external_ctx *c = ctx;
    for (int i = 0; i < TERMINATOR; i++) {
        if (!strcasecmp(imp->dll, "kernel32.dll") && !imp->by_ordinal && imp->name &&
            !strcmp(imp->name, names[i])) {
            uint64_t bound = 0;
            CHECK((size_t)imp->iat_rva + sizeof bound <= c->loaded->size);
            if ((size_t)imp->iat_rva + sizeof bound <= c->loaded->size)
                memcpy(&bound, c->loaded->base + imp->iat_rva, sizeof bound);
            CHECK(bound == (uint64_t)(uintptr_t)res("kernel32.dll", names[i]));
            c->matched[i]++;
        }
    }
    return 0;
}

/* Load an external image without executing it. */
static void test_external(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    if (fseek(f, 0, SEEK_END) != 0) exit(1);
    long size = ftell(f);
    if (size <= 0) exit(1);
    rewind(f);
    uint8_t *data = malloc((size_t)size);
    if (!data) exit(1);
    if (fread(data, 1, (size_t)size, f) != (size_t)size) exit(1);
    fclose(f);
    pe_image img; pe_loaded l; char err[256] = "";
    int parsed = pe_parse(&img, data, (size_t)size, err, sizeof err);
    CHECK(parsed == 0);
    if (!parsed) {
        pe_load_opts o = {.force_relocate = 1, .lenient = 1, .resolve = win32_resolve,
                          .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        CHECK(rc == 0);
        if (!rc) {
            external_ctx c = {.loaded = &l};
            CHECK(pe_foreach_import(&img, check_external, &c, err, sizeof err) > 0);
            for (int i = 0; i < TERMINATOR; i++) CHECK(c.matched[i] == 1);
            printf("external PE32+: %ld imports bound, %ld unresolved; not executed\n",
                   l.imports_bound, l.imports_unresolved);
            pe_unload(&l);
        } else fprintf(stderr, "external load: %s\n", err);
    }
    free(data);
}

int main(int argc, char **argv)
{
    static synth s;
    mkdir_ = res("kernel32.dll", "CreateDirectoryW");
    rmdir_ = res("kernel32.dll", "RemoveDirectoryW");
    delete_ = res("kernel32.dll", "DeleteFileW");
    move_ = res("kernel32.dll", "MoveFileW");
    getcwd_ = res("kernel32.dll", "GetCurrentDirectoryW");
    setcwd_ = res("kernel32.dll", "SetCurrentDirectoryW");
    last_error = res("kernel32.dll", "GetLastError");
    set_error = res("kernel32.dll", "SetLastError");

    void *(WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    void *(WINAPI *GetProc)(void *, const char *) = res("kernel32.dll", "GetProcAddress");
    void *m = GetModule("kernel32.dll");
    CHECK(m != NULL);
    for (int i = 0; i < TERMINATOR; i++) {
        void *p = res("kernel32.dll", names[i]);
        CHECK(win32_resolve("KERNEL32.DLL", names[i], 0, 0) == p);
        CHECK(m && GetProc(m, names[i]) == p);
        CHECK(win32_resolve("msvcrt.dll", names[i], 0, 0) == NULL);
        for (int j = i + 1; j < TERMINATOR; j++) CHECK(p != res("kernel32.dll", names[j]));
    }
    CHECK(win32_resolve("kernel32.dll", "CREATEDIRECTORYW", 0, 0) == NULL);

    char original[PATH_MAX], base[PATH_MAX];
    current(original);
    char dir[] = "/tmp/wcos-kernel32-fs-XXXXXX";
    if (!mkdtemp(dir)) fatal("mkdtemp");
    if (!realpath(dir, base) || chdir(base)) fatal("temporary directory");

    test_directories(base);
    test_files();
    test_cross_device();
    test_invalid(base);
    CHECK(count_entries(".") == 0);

    for (int mode = 0; mode < 2; mode++) {
        build(&s, mode);
        run_image(&s, mode);
    }
    build(&s, 0);
    put_str(&s, 0x1202, "WcosUnknown");
    run_image(&s, 2);

    if (chdir(original)) fatal("restore directory");
    CHECK(nftw(base, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);

    synth_init(&s, 0);
    pe_image img; pe_loaded l; char err[256] = "";
    int parsed = pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err);
    CHECK(parsed == 0);
    if (!parsed) {
        pe_load_opts o = {.resolve = win32_resolve, .quiet = 1};
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        CHECK(rc != 0);
        if (!rc) pe_unload(&l);
    }

    if (argc == 3 && !strcmp(argv[1], "--emit")) {
        build(&s, 1);
        FILE *f = fopen(argv[2], "wb");
        if (!f) { perror(argv[2]); exit(1); }
        CHECK(fwrite(s.buf, 1, sizeof s.buf, f) == sizeof s.buf);
        CHECK(fclose(f) == 0);
    }
    if (argc == 2) test_external(argv[1]);
    printf("test_win32_kernel32_fs: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
