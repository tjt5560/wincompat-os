/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for working KERNEL32 file position, time and attributes. */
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
#include <stddef.h>
#include <time.h>
#include <sys/xattr.h>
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

enum { SIZE, SEEK, END, TEMP, TIMES, SETATTR, CREATE, TERMINATOR,
       GET_ERROR, SET_ERROR, EXIT_PROCESS, CLOSE, ATTR, INFO, NAMES };
/* The second import descriptor starts at GET_ERROR. */
static const char *const names[NAMES] = {
    "GetFileSize", "SetFilePointer", "SetEndOfFile", "GetTempPathW",
    "SetFileTime", "SetFileAttributesW", "CreateFileW", NULL,
    "GetLastError", "SetLastError", "ExitProcess", "CloseHandle",
    "GetFileAttributesW", "GetFileInformationByHandle"
};
static const char *dll_for(int i) { (void)i; return "kernel32.dll"; }

typedef struct { U lo, hi; } FT;
typedef struct {
    U attributes;
    FT created, accessed, written;
    U size_high, size_low, reserved0, reserved1;
    W16 name[260];
    W16 alternate[14];
} FIND;
typedef struct {
    U attributes;
    FT created, accessed, written;
    U volume, size_high, size_low, links, index_high, index_low;
} INFO_DATA;

#define INVALID ((void *)(intptr_t)-1)
static U (WINAPI *size_)(void *, U *);
static U (WINAPI *seek_)(void *, int32_t, int32_t *, U);
static int (WINAPI *end_)(void *);
static U (WINAPI *temp_)(U, W16 *);
static int (WINAPI *times_)(void *, const FT *, const FT *, const FT *);
static int (WINAPI *setattr_)(const W16 *, U);
static U (WINAPI *attr_)(const W16 *);
static int (WINAPI *info_)(void *, INFO_DATA *);
static void *(WINAPI *open_)(const W16 *, U, U, void *, U, U, void *);
static int (WINAPI *close_)(void *);
static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);

static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);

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
static void make_file(const char *p, const char *text)
{
    FILE *f = fopen(p, "wb");
    if (!f) fatal(p);
    if (fputs(text, f) < 0 || fclose(f) != 0) fatal("write file");
}
static void current(char *out)
{
    if (!getcwd(out, PATH_MAX)) fatal("getcwd");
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

static void epilogue(synth *s) { OP(0x48, 0x83, 0xc4, 0x50, 0x5b, 0xc3); }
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


#define FD 0x2c00u
#define FI 0x2f00u
#define FH 0x3000u
#define CH 0x3010u

static void save(synth *s, uint32_t off) { OP(0x48, 0x89, 0x83); e32(s, off); }
static void mem_expect(synth *s, uint32_t off, uint32_t value)
{
    OP(0x81, 0xbb); e32(s, off); e32(s, value);
    require(s, EQ);
}
static void expect_handle(synth *s)
{
    OP(0x48, 0x83, 0xf8, 0xff); /* cmp rax, -1 */
    require(s, NE);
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

    put_wide(s, 0x000, "入力-😀.txt");
    put_wide(s, 0x040, "missing");
    w64(at(s, DATA + 0x100), 133000000000000000ULL);
    OP(0x53, 0x48, 0x83, 0xec, 0x50, 0x48, 0x8d, 0x1d);
    e32(s, DATA - (CODE + pc + 4));

    OP(0x48, 0xc7, 0x44, 0x24, 0x20); e32(s, 3);
    OP(0x48, 0xc7, 0x44, 0x24, 0x28); e32(s, 0x80);
    OP(0x48, 0xc7, 0x44, 0x24, 0x30); e32(s, 0);
    call(s, CREATE, L(0x000), V(0xC0000000u), V(7), Z);
    expect_handle(s); save(s, CH);

    C2(SIZE, S(CH), L(FI)); expect(s, 9);
    mem_expect(s, FI, 0);
    call(s, SEEK, S(CH), V(4), Z, V(0)); expect(s, 4);
    C1(END, S(CH)); expect(s, 1);
    C2(SIZE, S(CH), Z); expect(s, 4);
    call(s, SEEK, S(CH), V(2), Z, V(2)); expect(s, 6);
    C1(END, S(CH)); expect(s, 1);
    call(s, TIMES, S(CH), L(0x100), L(0x100), L(0x100)); expect(s, 1);
    C2(INFO, S(CH), L(FI)); expect(s, 1);
    mem_expect(s, FI + 4, (uint32_t)133000000000000000ULL);
    mem_expect(s, FI + 36, 6);
    C1(CLOSE, S(CH)); expect(s, 1);
    C2(SIZE, S(CH), Z); expect(s, -1); expect_error(s, 6);

    C2(SETATTR, L(0x000), V(0x21)); expect(s, 1);
    C1(ATTR, L(0x000)); expect(s, 0x21);
    C2(SETATTR, L(0x000), V(0x20)); expect(s, 1);
    C1(ATTR, L(0x000)); expect(s, 0x20);
    C2(SETATTR, L(0x040), V(0x80)); expect(s, 0); expect_error(s, 2);

    C2(TEMP, V(0), Z);
    OP(0x85, 0xc0); /* test eax, eax */
    require(s, NE);
    save(s, FH);
    call(s, TEMP, S(FH), L(0x400), Z, Z);
    /* The returned length must be one less than the required buffer size. */
    OP(0x83, 0xc0, 0x01); /* add eax, 1 */
    OP(0x3b, 0x83); e32(s, FH); /* cmp eax, [rbx + FH] */
    require(s, EQ);
    OP(0x8b, 0x83); e32(s, FH);
    OP(0x0f, 0xb7, 0x94, 0x43); e32(s, 0x400 - 4);
    /* movzx edx, word [rbx + rax*2 + 0x400 - 4] */
    OP(0x83, 0xfa, '/');
    require(s, EQ);

    if (use_exit) C1(EXIT_PROCESS, V(7));
    OP(0x31, 0xc0);
    epilogue(s);
    w32(s->buf + s->opt_off + 16, CODE);
    w32(s->buf + s->opt_off + 240 + 36, 0xE0000060u);
}

static int fd_count(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) fatal("fd directory");
    int n = 0;
    while (readdir(d)) n++;
    closedir(d);
    return n;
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
    int before = fd_count();
    make_file("入力-😀.txt", "synthetic");
    int result = win32_run_exe(l.entry, "app");
    CHECK(result == (mode == 1 ? 7 : 0));
    if (result != (mode == 1 ? 7 : 0)) dprintf(diag, "synthetic program returned %d\n", result);
    CHECK(fd_count() == before);
    CHECK(unlink("入力-😀.txt") == 0);
    pe_unload(&l);
}


static uint64_t ticks(FT t) { return ((uint64_t)t.hi << 32) | t.lo; }
static uint64_t unix_ticks(long sec, long ns)
{
    return ((uint64_t)sec + 11644473600ULL) * 10000000ULL + (uint64_t)ns / 100;
}

static FT ft(uint64_t v) { FT t = {(U)v, (U)(v >> 32)}; return t; }
static void *open_file(const char *p, U access)
{
    void *h = open_(wide(p), access, 7, NULL, 3, 0x80, NULL);
    CHECK(h != INVALID);
    return h;
}
static struct stat status(const char *p)
{
    struct stat st;
    if (lstat(p, &st) != 0) fatal(p);
    return st;
}
#define BAD(expr, error) do { set_error(0); U got_r_ = (U)(expr); U got_e_ = last_error(); \
    CHECK(got_r_ == 0xFFFFFFFFu); CHECK(got_e_ == (U)(error)); \
    if (got_r_ != 0xFFFFFFFFu || got_e_ != (U)(error)) \
        dprintf(diag, "result %u error %u, expected error %u\n", got_r_, got_e_, (U)(error)); } while (0)

static void test_positions(void)
{
    const char *name = "位置-😀.bin";
    make_file(name, "abcdef");
    void *h = open_file(name, 0xC0000000u);
    U high = 99;
    set_error(1234);
    CHECK(size_(h, &high) == 6 && high == 0);
    CHECK(last_error() == 0);
    CHECK(size_(h, NULL) == 6);
    CHECK(seek_(h, 2, NULL, 0) == 2);
    CHECK(seek_(h, 3, NULL, 1) == 5);
    CHECK(seek_(h, -1, NULL, 2) == 5);
    CHECK(seek_(h, 0, NULL, 1) == 5);

    int32_t sh = 0;
    BAD(seek_(h, -1, NULL, 0), 131);
    BAD(seek_(h, -6, NULL, 1), 131);
    BAD(seek_(h, -7, NULL, 2), 131);
    BAD(seek_(h, 0, NULL, 3), 87);
    CHECK(seek_(h, 0, NULL, 1) == 5);

    CHECK(seek_(h, 3, NULL, 0) == 3);
    CHECK(end_(h));
    CHECK(status(name).st_size == 3);
    CHECK(seek_(h, 0, NULL, 1) == 3);
    CHECK(seek_(h, 8, NULL, 0) == 8);
    CHECK(status(name).st_size == 3);
    CHECK(end_(h));
    CHECK(status(name).st_size == 8);
    char buf[8] = {0};
    int fd = open(name, O_RDONLY);
    CHECK(fd >= 0);
    CHECK(read(fd, buf, sizeof buf) == 8);
    CHECK(memcmp(buf, "abc\0\0\0\0\0", 8) == 0);
    close(fd);

    /* Sparse files exercise offsets beyond 32 bits without using much disk space. */
    CHECK(seek_(h, -1, &sh, 0) == 0xFFFFFFFFu);
    CHECK(sh == 0 && last_error() == 0);
    CHECK(end_(h));
    CHECK(size_(h, &high) == 0xFFFFFFFFu && high == 0 && last_error() == 0);
    CHECK(size_(h, NULL) == 0xFFFFFFFFu && last_error() == 0);

    sh = 2;
    CHECK(seek_(h, 5, &sh, 0) == 5 && sh == 2);
    CHECK(end_(h));
    CHECK(size_(h, &high) == 5 && high == 2);
    CHECK(size_(h, NULL) == 5);
    BAD(seek_(h, 0, NULL, 1), 87);
    sh = 0;
    CHECK(seek_(h, 0, &sh, 1) == 5 && sh == 2);

    sh = -2;
    CHECK(seek_(h, -5, &sh, 1) == 0 && sh == 1);
    sh = INT32_MAX;
    BAD(seek_(h, -1, &sh, 1), 534);
    CHECK(sh == INT32_MAX);
    sh = INT32_MIN;
    BAD(seek_(h, 0, &sh, 1), 131);
    CHECK(sh == INT32_MIN);
    sh = 0;
    CHECK(seek_(h, 0, &sh, 1) == 0 && sh == 1);
    CHECK(seek_(h, 0, NULL, 0) == 0);
    CHECK(end_(h));
    CHECK(status(name).st_size == 0);
    CHECK(close_(h));
    BAD(size_(h, NULL), 6);
    BAD(seek_(h, 0, NULL, 0), 6);
    FAILS(end_(h), 6);

    make_file("readonly", "data");
    void *r = open_file("readonly", 0x80000000u);
    CHECK(size_(r, NULL) == 4);
    CHECK(seek_(r, 1, NULL, 0) == 1);
    FAILS(end_(r), 5);
    FT t = ft(133000000000000000ULL);
    FAILS(times_(r, NULL, NULL, &t), 5);
    CHECK(status("readonly").st_size == 4);
    CHECK(close_(r));

    void *w = open_file("readonly", 0x40000000u);
    CHECK(seek_(w, 1, NULL, 0) == 1);
    CHECK(end_(w));
    CHECK(status("readonly").st_size == 1);
    CHECK(close_(w));
}

static void clear_temp(void)
{
    unsetenv("TMP"); unsetenv("TEMP"); unsetenv("USERPROFILE"); unsetenv("TMPDIR");
}
static void expect_temp(const char *expected)
{
    W16 out[PATH_MAX];
    for (size_t i = 0; i < PATH_MAX; i++) out[i] = 0xaaaa;
    const W16 *want = wide(expected);
    U n = (U)wlen(want);
    set_error(4321);
    CHECK(temp_(0, NULL) == n + 1);
    CHECK(temp_(n, out) == n + 1);
    CHECK(out[0] == 0xaaaa);
    CHECK(temp_(n + 1, out) == n);
    CHECK(weq(out, want));
    CHECK(out[n + 1] == 0xaaaa);
    CHECK(last_error() == 4321);
    CHECK(temp_(100, NULL) == 0 || n + 1 > 100);
    if (n + 1 <= 100) CHECK(last_error() == 87);
}

static void test_temp(const char *base)
{
    char expected[PATH_MAX * 2];
    clear_temp();
    expect_temp("/tmp/");
    setenv("TMPDIR", "/host-temp", 1);
    expect_temp("/host-temp/");
    setenv("USERPROFILE", "/profile", 1);
    expect_temp("/profile/");
    setenv("TEMP", "/second", 1);
    expect_temp("/second/");
    setenv("TMP", "/first/一時-😀", 1);
    expect_temp("/first/一時-😀/");
    setenv("TMP", "", 1);
    expect_temp("/second/");
    setenv("TMP", "/a//b/./c/../../d/", 1);
    expect_temp("/a/d/");
    setenv("TMP", "\\a\\b\\", 1);
    expect_temp("/a/b/");
    setenv("TMP", "/../../", 1);
    expect_temp("/");
    setenv("TMP", "relative/../child", 1);
    snprintf(expected, sizeof expected, "%s/child/", base);
    expect_temp(expected);
    setenv("TMP", ".", 1);
    snprintf(expected, sizeof expected, "%s/", base);
    expect_temp(expected);

    W16 out[PATH_MAX] = {0xaaaa};
    const char *bad[] = {"C:\\Temp", "\\\\server\\share", "\xff"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        setenv("TMP", bad[i], 1);
        set_error(0);
        CHECK(temp_(PATH_MAX, out) == 0);
        CHECK(last_error() == (i == 2 ? 1113u : 50u));
        CHECK(out[0] == 0xaaaa);
    }
    char *longpath = malloc(PATH_MAX + 2);
    if (!longpath) fatal("malloc");
    memset(longpath, 'a', PATH_MAX + 1);
    longpath[0] = '/';
    longpath[PATH_MAX] = 0;
    setenv("TMP", longpath, 1);
    set_error(0);
    CHECK(temp_(PATH_MAX, out) == 0 && last_error() == 206);
    longpath[PATH_MAX - 1] = 0;
    setenv("TMP", longpath, 1);
    CHECK(temp_(PATH_MAX, out) == 0 && last_error() == 206);
    free(longpath);

    setenv("TMP", "/wcos-temp-does-not-exist", 1);
    expect_temp("/wcos-temp-does-not-exist/");
    setenv("TMP", base, 1);
}

static void test_metadata(void)
{
    const char *name = "属性-😀.txt";
    make_file(name, "content");
    CHECK(chmod(name, 0754) == 0);
    void *h = open_file(name, 0xC0000000u);
    CHECK(seek_(h, 2, NULL, 0) == 2);

    FT c = ft(unix_ticks(1600000000, 123456700));
    FT a = ft(unix_ticks(1600000100, 200));
    FT w = ft(unix_ticks(1600000200, 999999900));
    FT zero = {0, 0};
    INFO_DATA before, after;
    CHECK(info_(h, &before));
    CHECK(times_(h, NULL, NULL, NULL));
    CHECK(times_(h, &zero, &zero, &zero));
    CHECK(info_(h, &after));
    CHECK(ticks(before.created) == ticks(after.created));
    CHECK(ticks(before.written) == ticks(after.written));

    CHECK(times_(h, NULL, &a, &w));
    struct stat st = status(name);
    CHECK(st.st_atim.tv_sec == 1600000100 && st.st_atim.tv_nsec == 200);
    CHECK(st.st_mtim.tv_sec == 1600000200 && st.st_mtim.tv_nsec == 999999900);
    CHECK(info_(h, &after));
    CHECK(ticks(before.created) == ticks(after.created));

    CHECK(times_(h, &c, NULL, NULL));
    CHECK(info_(h, &after));
    CHECK(ticks(after.created) == ticks(c));
    CHECK(ticks(after.accessed) == ticks(a));
    CHECK(ticks(after.written) == ticks(w));

    FT early = ft(unix_ticks(0, 0) - 10000000ULL);
    CHECK(times_(h, NULL, NULL, &early));
    st = status(name);
    CHECK(st.st_mtim.tv_sec == -1 && st.st_mtim.tv_nsec == 0);

    uint64_t invalid[] = {UINT64_MAX, UINT64_MAX - 1, UINT64_C(1) << 63};
    for (size_t i = 0; i < 3; i++) {
        FT bad = ft(invalid[i]);
        U error = i == 2 ? 87 : 50;
        FAILS(times_(h, &a, &w, &bad), error);
        FAILS(times_(h, &bad, NULL, NULL), error);
        CHECK(info_(h, &after));
        CHECK(ticks(after.created) == ticks(c));
        CHECK(ticks(after.written) == ticks(early));
    }
    CHECK(times_(h, &c, &a, &w));
    CHECK(seek_(h, 0, NULL, 1) == 2);

    CHECK(setattr_(wide(name), 0x01u | 0x20u));
    CHECK(attr_(wide(name)) == 0x21u);
    CHECK((status(name).st_mode & 07777) == 0554);
    int (WINAPI *del)(const W16 *) = res("kernel32.dll", "DeleteFileW");
    FAILS(del(wide(name)), 5);

    U all = 0x02u | 0x04u | 0x20u | 0x100u | 0x1000u | 0x2000u;
    CHECK(setattr_(wide(name), all));
    CHECK(attr_(wide(name)) == all);
    CHECK((status(name).st_mode & 07777) == 0754);
    CHECK(info_(h, &after));
    CHECK(after.attributes == all);

    void *(WINAPI *first)(const W16 *, FIND *) = res("kernel32.dll", "FindFirstFileW");
    int (WINAPI *findclose)(void *) = res("kernel32.dll", "FindClose");
    FIND f;
    void *search = first(wide(name), &f);
    CHECK(search != INVALID);
    if (search != INVALID) {
        CHECK(f.attributes == all);
        CHECK(ticks(f.created) == ticks(c));
        CHECK(findclose(search));
    }

    CHECK(setattr_(wide(name), 0x80u));
    CHECK(attr_(wide(name)) == 0x80u);
    CHECK(setattr_(wide(name), 0));
    CHECK(attr_(wide(name)) == 0x80u);
    CHECK(setattr_(wide(name), 0x80u | 0x20u));
    CHECK(attr_(wide(name)) == 0x20u);

    U unsupported[] = {0x10u, 0x40u, 0x200u, 0x400u, 0x800u, 0x4000u, 0xFFFFFFFFu};
    for (size_t i = 0; i < sizeof unsupported / sizeof unsupported[0]; i++) {
        FAILS(setattr_(wide(name), unsupported[i]), 50);
        CHECK(attr_(wide(name)) == 0x20u);
    }
    FAILS(setattr_(NULL, 0x80), 3);
    FAILS(setattr_(wide(""), 0x80), 3);
    FAILS(setattr_(wide("missing"), 0x80), 2);
    FAILS(setattr_(wide("missing-dir/file"), 0x80), 3);
    FAILS(setattr_(wide("C:\\file"), 0x80), 50);
    W16 badwide[] = {0xd800, 0};
    FAILS(setattr_(badwide, 0x80), 1113);

    CHECK(mkdir("folder", 0755) == 0);
    mode_t dirmode = status("folder").st_mode;
    CHECK(setattr_(wide("folder"), 0x10u | 0x02u | 0x01u));
    CHECK(attr_(wide("folder")) == (0x10u | 0x02u));
    CHECK(status("folder").st_mode == dirmode);

    CHECK(symlink(name, "link") == 0);
    FAILS(setattr_(wide("link"), 0x01), 50);
    CHECK(attr_(wide(name)) == 0x20u);
    CHECK(mkfifo("fifo", 0600) == 0);
    FAILS(setattr_(wide("fifo"), 0x01), 50);

    make_file(".hidden", "x");
    CHECK((attr_(wide(".hidden")) & 2u) != 0);
    CHECK(setattr_(wide(".hidden"), 0x20));
    CHECK(attr_(wide(".hidden")) == 0x20u);

    make_file("unreadable", "x");
    CHECK(chmod("unreadable", 0000) == 0);
    CHECK(setattr_(wide("unreadable"), 0x20));
    CHECK((status("unreadable").st_mode & 07777) == 0200);
    CHECK(chmod("unreadable", 0600) == 0);

    CHECK(rename(name, "renamed") == 0);
    CHECK(info_(h, &after));
    CHECK(ticks(after.created) == ticks(c));
    CHECK(close_(h));
    FAILS(times_(h, NULL, NULL, &w), 6);
}

static void test_invalid(void)
{
    int before = fd_count();
    void *(WINAPI *event)(void *, int, int, const W16 *) = res("kernel32.dll", "CreateEventW");
    void *e = event(NULL, 1, 0, NULL);
    CHECK(e != NULL);
    void *bad[] = {NULL, INVALID, (void *)(uintptr_t)0x123456, e};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        U high = 123;
        int32_t sh = 4;
        BAD(size_(bad[i], &high), 6);
        BAD(seek_(bad[i], 0, &sh, 0), 6);
        FAILS(end_(bad[i]), 6);
        FAILS(times_(bad[i], NULL, NULL, NULL), 6);
        CHECK(high == 123 && sh == 4);
    }
    CHECK(close_(e));

    int saved = dup(0);
    CHECK(saved >= 0);
    int pipes[2];
    CHECK(pipe(pipes) == 0);
    CHECK(dup2(pipes[0], 0) == 0);
    BAD(size_((void *)(uintptr_t)0x10, NULL), 1);
    BAD(seek_((void *)(uintptr_t)0x10, 0, NULL, 0), 1);
    close(pipes[0]); close(pipes[1]);

    make_file("redirected", "abc");
    int fd = open("redirected", O_RDWR);
    CHECK(fd >= 0 && dup2(fd, 0) == 0);
    close(fd);
    CHECK(size_((void *)(uintptr_t)0x10, NULL) == 3);
    CHECK(seek_((void *)(uintptr_t)0x10, 1, NULL, 0) == 1);
    CHECK(end_((void *)(uintptr_t)0x10));
    CHECK(status("redirected").st_size == 1);
    CHECK(dup2(saved, 0) == 0);
    close(saved);
    CHECK(fd_count() == before);
}

static int remove_entry(const char *path, const struct stat *st, int type, struct FTW *ftw)
{
    (void)path; (void)st; (void)type; (void)ftw;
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
            for (int i = 0; i < CREATE; i++) CHECK(c.matched[i] == 1);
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
    size_ = res("kernel32.dll", "GetFileSize");
    seek_ = res("kernel32.dll", "SetFilePointer");
    end_ = res("kernel32.dll", "SetEndOfFile");
    temp_ = res("kernel32.dll", "GetTempPathW");
    times_ = res("kernel32.dll", "SetFileTime");
    setattr_ = res("kernel32.dll", "SetFileAttributesW");
    attr_ = res("kernel32.dll", "GetFileAttributesW");
    info_ = res("kernel32.dll", "GetFileInformationByHandle");
    open_ = res("kernel32.dll", "CreateFileW");
    close_ = res("kernel32.dll", "CloseHandle");
    last_error = res("kernel32.dll", "GetLastError");
    set_error = res("kernel32.dll", "SetLastError");

    void *(WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    void *(WINAPI *GetProc)(void *, const char *) = res("kernel32.dll", "GetProcAddress");
    void *m = GetModule("kernel32.dll");
    CHECK(m != NULL);
    for (int i = 0; i <= SETATTR; i++) {
        void *p = res("kernel32.dll", names[i]);
        CHECK(win32_resolve("KERNEL32.DLL", names[i], 0, 0) == p);
        CHECK(m && GetProc(m, names[i]) == p);
        CHECK(win32_resolve("msvcrt.dll", names[i], 0, 0) == NULL);
        for (int j = i + 1; j <= SETATTR; j++) CHECK(p != res("kernel32.dll", names[j]));
    }
    CHECK(win32_resolve("kernel32.dll", "GETFILESIZE", 0, 0) == NULL);

    char original[PATH_MAX], base[PATH_MAX];
    current(original);
    char dir[] = "/tmp/wcos-kernel32-filepos-XXXXXX";
    if (!mkdtemp(dir)) fatal("mkdtemp");
    if (!realpath(dir, base) || chdir(base)) fatal("temporary directory");

    test_positions();
    test_temp(base);
    test_metadata();
    test_invalid();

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
    printf("test_win32_kernel32_filepos: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
