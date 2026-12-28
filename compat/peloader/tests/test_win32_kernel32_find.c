/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for working KERNEL32 file search and information. */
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

enum { FIRST, NEXT, FCLOSE, ATTR, INFO, CREATE, CLOSE, TERMINATOR, GET_ERROR, SET_ERROR, EXIT_PROCESS, NAMES };
static const char *const names[NAMES] = {
    "FindFirstFileW", "FindNextFileW", "FindClose", "GetFileAttributesW",
    "GetFileInformationByHandle", "CreateFileW", "CloseHandle", NULL,
    "GetLastError", "SetLastError", "ExitProcess"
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
_Static_assert(sizeof(FIND) == 592, "find data layout");
_Static_assert(offsetof(FIND, name) == 44, "find name layout");
_Static_assert(sizeof(INFO_DATA) == 52, "handle information layout");

#define INVALID ((void *)(intptr_t)-1)
static void *(WINAPI *first_)(const W16 *, FIND *);
static int (WINAPI *next_)(void *, FIND *);
static int (WINAPI *fclose_)(void *);
static U (WINAPI *attr_)(const W16 *);
static int (WINAPI *info_)(void *, INFO_DATA *);
static void *(WINAPI *open_)(const W16 *, U, U, void *, U, U, void *);
static int (WINAPI *close_)(void *);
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

    put_wide(s, 0x000, "*.TXT");
    put_wide(s, 0x040, "入力-😀.txt");
    put_wide(s, 0x0c0, "missing");
    const W16 *w = wide("入力-😀.txt");
    for (size_t i = 0; i <= wlen(w); i++) w16(at(s, DATA + 0x140) + i * 2, w[i]);
    OP(0x53, 0x48, 0x83, 0xec, 0x50, 0x48, 0x8d, 0x1d);
    e32(s, DATA - (CODE + pc + 4));

    C1(SET_ERROR, V(4321));
    C1(ATTR, L(0x040)); expect(s, 0x20);
    expect_error(s, 4321);
    C2(FIRST, L(0x000), L(FD)); expect_handle(s); save(s, FH);
    mem_expect(s, FD, 0x20);
    mem_expect(s, FD + 32, 9);
    for (uint32_t i = 0; i <= wlen(wide("入力-😀.txt")); i++) {
        OP(0x0f, 0xb7, 0x83); e32(s, FD + 44 + i * 2);
        expect(s, wide("入力-😀.txt")[i]);
    }
    C2(NEXT, S(FH), L(FD)); expect(s, 0); expect_error(s, 18);

    OP(0x48, 0xc7, 0x44, 0x24, 0x20); e32(s, 3);
    OP(0x48, 0xc7, 0x44, 0x24, 0x28); e32(s, 0x80);
    OP(0x48, 0xc7, 0x44, 0x24, 0x30); e32(s, 0);
    call(s, CREATE, L(0x040), V(0x80000000u), V(7), Z);
    expect_handle(s); save(s, CH);
    C2(INFO, S(CH), L(FI)); expect(s, 1);
    mem_expect(s, FI, 0x20);
    mem_expect(s, FI + 36, 9);
    mem_expect(s, FI + 40, 1);
    C2(INFO, S(FH), L(FI)); expect(s, 0); expect_error(s, 6);
    C1(FCLOSE, S(CH)); expect(s, 0); expect_error(s, 6);
    C1(CLOSE, S(CH)); expect(s, 1);
    C2(INFO, S(CH), L(FI)); expect(s, 0); expect_error(s, 6);
    C1(ATTR, L(0x0c0)); expect(s, -1); expect_error(s, 2);
    C1(FCLOSE, S(FH)); expect(s, 1);
    C1(FCLOSE, S(FH)); expect(s, 0); expect_error(s, 6);

    /* Leave a search open to verify that ending the program releases it. */
    C2(FIRST, L(0x000), L(FD)); expect_handle(s);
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

/* Expected names are NULL-terminated. */
static void search(const char *pattern, const char *const *expected)
{
    FIND f;
    set_error(4321);
    void *h = first_(wide(pattern), &f);
    size_t count = 0;
    while (expected[count]) count++;
    if (!count) {
        CHECK(h == INVALID);
        CHECK(last_error() == 2);
        if (h != INVALID) fclose_(h);
        return;
    }
    CHECK(h != INVALID);
    if (h == INVALID) { dprintf(diag, "search %s failed with %u\n", pattern, last_error()); return; }
    CHECK(last_error() == 4321);
    unsigned char seen[32] = {0};
    size_t got = 0;
    do {
        got++;
        int found = 0;
        for (size_t i = 0; i < count; i++) {
            if (!seen[i] && weq(f.name, wide(expected[i]))) {
                seen[i] = 1;
                found = 1;
                break;
            }
        }
        CHECK(found);
        if (!found) dprintf(diag, "unexpected result for search %s\n", pattern);
    } while (got < 100 && next_(h, &f));
    CHECK(got == count);
    CHECK(last_error() == 18);
    FAILS(next_(h, &f), 18);
    set_error(4321);
    CHECK(fclose_(h) == 1);
    CHECK(last_error() == 4321);
}
#define SEARCH(pattern, ...) do { const char *const e_[] = {__VA_ARGS__, NULL}; \
    CHECK(sizeof e_ / sizeof e_[0] <= 33); search(pattern, e_); } while (0)
#define NONE(pattern) do { const char *const e_[] = {NULL}; search(pattern, e_); } while (0)

static void find_fails(const W16 *pattern, FIND *out, U error)
{
    set_error(0);
    void *h = first_(pattern, out);
    CHECK(h == INVALID);
    U got = last_error();
    CHECK(got == error);
    if (got != error) dprintf(diag, "find error %u, expected %u\n", got, error);
    if (h != INVALID) fclose_(h);
}
static void attr_fails(const W16 *pattern, U error)
{
    set_error(0);
    CHECK(attr_(pattern) == 0xffffffffu);
    U got = last_error();
    CHECK(got == error);
    if (got != error) dprintf(diag, "attribute error %u, expected %u\n", got, error);
}

static void test_search(const char *base)
{
    CHECK(mkdir("目录-😀", 0700) == 0);
    make_file("目录-😀/Été-😀.TXT", "unicode");
    make_file("目录-😀/a.txt", "a");
    make_file("目录-😀/ab.txt", "ab");
    make_file("目录-😀/plain", "");
    make_file("目录-😀/[x].bin", "brackets");
    make_file("目录-😀/.hidden", "hidden");
    make_file("目录-😀/ЖУК.dat", "cyrillic");
    make_file("目录-😀/𐐀.dat", "supplementary");
    CHECK(mkdir("目录-😀/子目录", 0700) == 0);
    make_file("目录-😀/子目录/nested.txt", "nested");

    SEARCH("目录-😀\\*", ".", "..", "Été-😀.TXT", "a.txt", "ab.txt", "plain", "[x].bin",
           ".hidden", "ЖУК.dat", "𐐀.dat", "子目录");
    SEARCH("目录-😀/*.*", ".", "..", "Été-😀.TXT", "a.txt", "ab.txt", "plain", "[x].bin",
           ".hidden", "ЖУК.dat", "𐐀.dat", "子目录");
    SEARCH("目录-😀\\*.txt", "Été-😀.TXT", "a.txt", "ab.txt");
    SEARCH("目录-😀\\?.txt", "a.txt");
    SEARCH("目录-😀\\a?*.txt", "ab.txt");
    SEARCH("目录-😀\\été-?.txt", "Été-😀.TXT");
    SEARCH("目录-😀\\ж*к.DAT", "ЖУК.dat");
    SEARCH("目录-😀\\𐐨.dat", "𐐀.dat");
    SEARCH("目录-😀\\[x].bin", "[x].bin");
    SEARCH("目录-😀\\*a*b*t", "ab.txt");
    SEARCH("目录-😀\\PLAIN", "plain");
    SEARCH("目录-😀\\子目录", "子目录");
    SEARCH("目录-😀\\子目录\\*", ".", "..", "nested.txt");
    NONE("目录-😀\\*.missing");
    NONE("目录-😀\\missing");

    char absolute[PATH_MAX];
    snprintf(absolute, sizeof absolute, "%s/目录-😀/a*", base);
    SEARCH(absolute, "a.txt", "ab.txt");

    /* Exact spelling takes precedence on a case-sensitive host filesystem. */
    make_file("Case", "upper");
    make_file("case", "lower");
    SEARCH("Case", "Case");
    SEARCH("case", "case");
    SEARCH("cas?", "Case", "case");
    CHECK(unlink("Case") == 0 && unlink("case") == 0);

    /* Host names that are not valid UTF-8 are not returned as replacement names. */
    CHECK(mkdir("encoding", 0700) == 0);
    make_file("encoding/bad-\xff", "bad");
    make_file("encoding/good", "good");
    SEARCH("encoding/*", ".", "..", "good");
    CHECK(unlink("encoding/bad-\xff") == 0 && unlink("encoding/good") == 0);
    CHECK(rmdir("encoding") == 0);

    /* A search remains attached to the directory opened by FindFirstFileW. */
    FIND f, g;
    void *one = first_(wide("目录-😀\\*.txt"), &f);
    void *two = first_(wide("目录-😀\\子目录\\*.txt"), &g);
    CHECK(one != INVALID && two != INVALID && one != two);
    CHECK(chdir("目录-😀/子目录") == 0);
    int n = 1;
    while (one != INVALID && next_(one, &f)) n++;
    CHECK(n == 3);
    CHECK(chdir(base) == 0);
    CHECK(fclose_(one) == 1);
    CHECK(fclose_(two) == 1);

    /* Entries removed after the search starts are skipped. */
    CHECK(mkdir("changing", 0700) == 0);
    make_file("changing/f1", "1");
    make_file("changing/f2", "2");
    make_file("changing/f3", "3");
    one = first_(wide("changing\\f?"), &f);
    CHECK(one != INVALID);
    CHECK(unlink("changing/f1") == 0 && unlink("changing/f2") == 0 && unlink("changing/f3") == 0);
    if (one != INVALID) {
        FAILS(next_(one, &f), 18);
        CHECK(fclose_(one) == 1);
    }
    CHECK(rmdir("changing") == 0);
}

static void test_information(void)
{
    struct timespec times[2] = {{1000000, 123456700}, {1100000, 765432100}};
    const char *file = "目录-😀/Été-😀.TXT";
    CHECK(utimensat(AT_FDCWD, file, times, 0) == 0);

    struct { FIND data; uint8_t guard[16]; } guarded;
    memset(&guarded, 0x5a, sizeof guarded);
    void *search_h = first_(wide("目录-😀\\Été-😀.TXT"), &guarded.data);
    CHECK(search_h != INVALID);
    FIND *f = &guarded.data;
    CHECK(f->attributes == 0x20);
    CHECK(f->size_high == 0 && f->size_low == 7);
    CHECK(ticks(f->accessed) == unix_ticks(1000000, 123456700));
    CHECK(ticks(f->written) == unix_ticks(1100000, 765432100));
    CHECK(f->alternate[0] == 0 && f->reserved0 == 0 && f->reserved1 == 0);
    for (size_t i = 0; i < sizeof guarded.guard; i++) CHECK(guarded.guard[i] == 0x5a);

    void *h = open_(wide("目录-😀\\Été-😀.TXT"), 0xc0000000u, 7, NULL, 3, 0, NULL);
    CHECK(h != INVALID);
    struct { INFO_DATA data; uint8_t guard[16]; } out;
    memset(&out, 0x5a, sizeof out);
    set_error(4321);
    CHECK(info_(h, &out.data) == 1);
    CHECK(last_error() == 4321);
    struct stat st;
    CHECK(stat(file, &st) == 0);
    CHECK(out.data.attributes == 0x20);
    CHECK(out.data.size_high == 0 && out.data.size_low == 7);
    CHECK(out.data.links == 1);
    CHECK((((uint64_t)out.data.index_high << 32) | out.data.index_low) == (uint64_t)st.st_ino);
    CHECK(out.data.volume == ((U)(uint64_t)st.st_dev ^ (U)((uint64_t)st.st_dev >> 32)));
    CHECK(ticks(out.data.accessed) == ticks(f->accessed));
    CHECK(ticks(out.data.written) == ticks(f->written));
    CHECK(ticks(out.data.created) == ticks(f->created));
    struct statx sx;
    if (statx(AT_FDCWD, file, 0, STATX_BTIME, &sx) == 0 && (sx.stx_mask & STATX_BTIME))
        CHECK(ticks(out.data.created) == unix_ticks(sx.stx_btime.tv_sec, sx.stx_btime.tv_nsec));
    else
        CHECK(ticks(out.data.created) == 0);
    for (size_t i = 0; i < sizeof out.guard; i++) CHECK(out.guard[i] == 0x5a);

    CHECK(link(file, "hardlink") == 0);
    int fd = open(file, O_WRONLY);
    CHECK(fd >= 0);
    if (fd >= 0) {
        CHECK(ftruncate(fd, (off_t)4294967296LL + 3) == 0);
        CHECK(close(fd) == 0);
    }
    CHECK(info_(h, &out.data) == 1);
    CHECK(out.data.links == 2);
    CHECK(out.data.size_high == 1 && out.data.size_low == 3);
    INFO_DATA linked;
    void *lh = open_(wide("hardlink"), 0x80000000u, 7, NULL, 3, 0, NULL);
    CHECK(lh != INVALID);
    CHECK(info_(lh, &linked) == 1);
    CHECK(linked.index_high == out.data.index_high && linked.index_low == out.data.index_low);
    CHECK(linked.volume == out.data.volume);
    CHECK(close_(lh) == 1);

    FIND large;
    void *big = first_(wide("hardlink"), &large);
    CHECK(big != INVALID);
    CHECK(large.size_high == 1 && large.size_low == 3);
    CHECK(fclose_(big) == 1);

    set_error(4321);
    CHECK(attr_(wide("目录-😀")) == 0x10);
    CHECK(attr_(wide("目录-😀\\")) == 0x10);
    CHECK(attr_(wide(".")) == 0x10);
    CHECK(attr_(wide("/")) == 0x10);
    CHECK(last_error() == 4321);
    CHECK(attr_(wide("目录-😀\\.hidden")) == 0x22);
    CHECK(chmod(file, 0444) == 0);
    CHECK(attr_(wide(file)) == 0x21);
    CHECK(info_(h, &out.data) == 1 && out.data.attributes == 0x21);
    CHECK(chmod(file, 0644) == 0);

    CHECK(symlink("hardlink", "file-link") == 0);
    CHECK(symlink("目录-😀", "dir-link") == 0);
    CHECK(symlink("absent", "dangling") == 0);
    CHECK((attr_(wide("file-link")) & 0x410) == 0x400);
    CHECK((attr_(wide("dir-link")) & 0x410) == 0x410);
    CHECK((attr_(wide("dangling")) & 0x410) == 0x400);
    void *sym = first_(wide("dangling"), &large);
    CHECK(sym != INVALID);
    CHECK(large.attributes & 0x400);
    CHECK(large.reserved0 == 0xa000000cu);
    CHECK(fclose_(sym) == 1);

    /* An open handle still describes the file after its name is removed. */
    CHECK(unlink(file) == 0);
    CHECK(info_(h, &out.data) == 1);
    CHECK(out.data.links == 1);

    void *(WINAPI *event_)(void *, int, int, const W16 *) = res("kernel32.dll", "CreateEventW");
    void *event = event_(NULL, 1, 0, NULL);
    CHECK(event != NULL);
    void *bad[] = {NULL, INVALID, (void *)(uintptr_t)0x12345678, search_h, event};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        INFO_DATA before = out.data;
        FAILS(info_(bad[i], &out.data), 6);
        CHECK(memcmp(&before, &out.data, sizeof before) == 0);
    }
    void *bad_search[] = {NULL, INVALID, (void *)(uintptr_t)0x12345678, h, event};
    for (size_t i = 0; i < sizeof bad_search / sizeof bad_search[0]; i++) {
        FAILS(next_(bad_search[i], &large), 6);
        FAILS(fclose_(bad_search[i]), 6);
    }
    FAILS(close_(search_h), 6);
    FAILS(next_(search_h, NULL), 87);
    FAILS(info_(h, NULL), 87);
    CHECK(info_(h, &out.data) == 1);
    CHECK(close_(event) == 1);
    CHECK(fclose_(search_h) == 1);
    FAILS(fclose_(search_h), 6);
    FAILS(next_(search_h, &large), 6);
    CHECK(close_(h) == 1);
    FAILS(info_(h, &out.data), 6);

    void *fresh = first_(wide("hardlink"), &large);
    CHECK(fresh != INVALID && fresh != search_h);
    FAILS(fclose_(search_h), 6);
    CHECK(fclose_(fresh) == 1);

    CHECK(unlink("file-link") == 0 && unlink("dir-link") == 0 && unlink("dangling") == 0);
    CHECK(unlink("hardlink") == 0);
}

static void test_invalid(void)
{
    FIND f;
    find_fails(NULL, &f, 3);
    find_fails(wide(""), &f, 3);
    find_fails(wide("*"), NULL, 87);
    find_fails(wide("目录-😀\\"), &f, 123);
    find_fails(wide("/"), &f, 123);
    find_fails(wide("missing\\*"), &f, 3);
    find_fails(wide("hardlink-missing\\*"), &f, 3);
    find_fails(wide("目录-😀\\a.txt\\*"), &f, 3);
    find_fails(wide("目录*\\a.txt"), &f, 123);
    find_fails(wide("C:\\*"), &f, 50);
    find_fails(wide("\\\\server\\share\\*"), &f, 50);
    attr_fails(NULL, 3);
    attr_fails(wide(""), 3);
    attr_fails(wide("missing"), 2);
    attr_fails(wide("missing\\child"), 3);
    attr_fails(wide("目录-😀\\a.txt\\child"), 3);
    attr_fails(wide("C:\\file"), 50);
    const W16 bad[] = {0xd800, 0};
    find_fails(bad, &f, 1113);
    attr_fails(bad, 1113);

    static W16 longname[PATH_MAX + 1];
    for (size_t i = 0; i < PATH_MAX; i++) longname[i] = 'a';
    longname[PATH_MAX] = 0;
    find_fails(longname, &f, 206);
    attr_fails(longname, 206);

    int before = fd_count();
    void *handles[64];
    for (int i = 0; i < 64; i++) {
        handles[i] = first_(wide("*"), &f);
        CHECK(handles[i] != INVALID);
    }
    find_fails(wide("*"), &f, 4);
    for (int i = 0; i < 64; i++) CHECK(fclose_(handles[i]) == 1);
    for (int i = 0; i < 100; i++) find_fails(wide("no-such-file-*"), &f, 2);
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
    first_ = res("kernel32.dll", "FindFirstFileW");
    next_ = res("kernel32.dll", "FindNextFileW");
    fclose_ = res("kernel32.dll", "FindClose");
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
    for (int i = 0; i <= INFO; i++) {
        void *p = res("kernel32.dll", names[i]);
        CHECK(win32_resolve("KERNEL32.DLL", names[i], 0, 0) == p);
        CHECK(m && GetProc(m, names[i]) == p);
        CHECK(win32_resolve("msvcrt.dll", names[i], 0, 0) == NULL);
        for (int j = i + 1; j <= INFO; j++) CHECK(p != res("kernel32.dll", names[j]));
    }
    CHECK(win32_resolve("kernel32.dll", "FINDFIRSTFILEW", 0, 0) == NULL);

    char original[PATH_MAX], base[PATH_MAX];
    current(original);
    char dir[] = "/tmp/wcos-kernel32-find-XXXXXX";
    if (!mkdtemp(dir)) fatal("mkdtemp");
    if (!realpath(dir, base) || chdir(base)) fatal("temporary directory");

    test_search(base);
    test_information();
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
    printf("test_win32_kernel32_find: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
