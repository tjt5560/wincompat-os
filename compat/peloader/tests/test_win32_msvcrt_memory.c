/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for working MSVCRT memory and string functions. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <stdint.h>
#include <stdio.h>
#include <strings.h>
#include <wchar.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
typedef void *H;

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static void *res(const char *dll, const char *name)
{
    void *p = win32_resolve(dll, name, 0, 0);
    if (!p) { fprintf(stderr, "missing export %s!%s\n", dll, name); exit(1); }
    return p;
}

enum { MEMCPY, MEMMOVE, MEMSET, MEMCMP, STRLEN, STRCMP, WCSCMP, WCSSTR, NAMES };
static const char *const names[NAMES] = {
    "memcpy", "memmove", "memset", "memcmp", "strlen", "strcmp", "wcscmp", "wcsstr"
};

static void *(WINAPI *crt_copy)(void *, const void *, uint64_t);
static void *(WINAPI *crt_move)(void *, const void *, uint64_t);
static void *(WINAPI *crt_set)(void *, int, uint64_t);
static int (WINAPI *crt_cmp)(const void *, const void *, uint64_t);
static uint64_t (WINAPI *crt_len)(const char *);
static int (WINAPI *crt_scmp)(const char *, const char *);
static int (WINAPI *crt_wcmp)(const uint16_t *, const uint16_t *);
static uint16_t *(WINAPI *crt_wstr)(const uint16_t *, const uint16_t *);

static void test_memory(void)
{
    void *bad = mmap(NULL, 8192, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad == MAP_FAILED) { perror("mmap"); exit(1); }
    CHECK(crt_copy(NULL, NULL, 0) == NULL);
    CHECK(crt_move(NULL, NULL, 0) == NULL);
    CHECK(crt_set(NULL, 1, 0) == NULL);
    CHECK(crt_cmp(NULL, NULL, 0) == 0);
    CHECK(crt_copy(bad, bad, 0) == bad);
    CHECK(crt_move(NULL, bad, 0) == NULL);
    CHECK(crt_copy(bad, NULL, 0) == bad);
    CHECK(crt_set(bad, 1, 0) == bad);
    CHECK(crt_cmp(bad, NULL, 0) == 0);
    CHECK(crt_cmp(NULL, bad, 0) == 0);

    unsigned char original[64], actual[64], expected[64];
    for (size_t i = 0; i < sizeof original; i++) original[i] = (unsigned char)(i * 7 + 1);
    for (int kind = 0; kind < 2; kind++) {
        void *(WINAPI *fn)(void *, const void *, uint64_t) = kind ? crt_move : crt_copy;
        for (size_t src = 1; src < 32; src++) {
            for (size_t dst = 1; dst < 32; dst++) {
                for (size_t n = 0; n <= 32; n++) {
                    memcpy(actual, original, sizeof actual);
                    memcpy(expected, original, sizeof expected);
                    memmove(expected + dst, original + src, n);
                    CHECK(fn(actual + dst, actual + src, n) == actual + dst);
                    CHECK(memcmp(actual, expected, sizeof actual) == 0);
                }
            }
        }
    }

    const int values[] = {0, 1, 0x7f, 0x80, 0xff, 0x141, -1};
    for (size_t v = 0; v < sizeof values / sizeof values[0]; v++) {
        for (size_t n = 0; n <= 62; n++) {
            memcpy(actual, original, sizeof actual);
            memcpy(expected, original, sizeof expected);
            memset(expected + 1, values[v], n);
            CHECK(crt_set(actual + 1, values[v], n) == actual + 1);
            CHECK(memcmp(actual, expected, sizeof actual) == 0);
        }
    }

    const unsigned char a[] = {0x7f, 0x00, 0x80, 0xff};
    const unsigned char b[] = {0x7f, 0x00, 0x81, 0xff};
    CHECK(crt_cmp(a, b, 2) == 0);
    CHECK(crt_cmp(a, b, 4) == -1);
    CHECK(crt_cmp(b, a, 4) == 1);
    CHECK(crt_cmp(a, a, sizeof a) == 0);
    const unsigned char repeat[] = {'a', 'a', 'a', 'b'};
    CHECK(crt_cmp(repeat, repeat + 1, 2) == 0);
    CHECK(crt_cmp(repeat, repeat + 1, 3) == -1);
    CHECK(crt_cmp(repeat + 1, repeat, 3) == 1);

    /* Place exact-sized inputs immediately before an inaccessible page. */
    if (mprotect(bad, 4096, PROT_READ | PROT_WRITE) != 0) { perror("mprotect"); exit(1); }
    unsigned char *end = (unsigned char *)bad + 4096;
    for (size_t n = 1; n <= 32; n++) {
        unsigned char *x = malloc(n), *y = malloc(n);
        if (!x || !y) exit(1);
        memcpy(x, original, n);
        CHECK(crt_copy(y, x, n) == y && memcmp(y, x, n) == 0);
        CHECK(crt_move(end - n, x, n) == end - n);
        CHECK(crt_cmp(end - n, y, n) == 0);
        CHECK(crt_set(end - n, 'z', n) == end - n);
        end[-1] = 0;
        CHECK(crt_len((const char *)(end - n)) == n - 1);
        CHECK(crt_scmp((const char *)(end - n), (const char *)(end - n)) == 0);
        free(x);
        free(y);
    }
    munmap(bad, 8192);
}

static int sign(int v) { return (v > 0) - (v < 0); }

static void test_strings(void)
{
    const char *strings[] = {"", "a", "ab", "abc", "abd", "b", "\x7f", "\x80", "\xff", "a\xff"};
    size_t count = sizeof strings / sizeof strings[0];
    for (size_t i = 0; i < count; i++) {
        size_t n = strlen(strings[i]);
        char *s = malloc(n + 1);
        if (!s) exit(1);
        memcpy(s, strings[i], n + 1);
        CHECK(crt_len(s) == n);
        for (size_t j = 0; j < count; j++) {
            int expected = sign(strcmp(strings[i], strings[j]));
            CHECK(crt_scmp(s, strings[j]) == expected);
            uint16_t x[16] = {0}, y[16] = {0};
            for (size_t k = 0; k <= n; k++) x[k] = (unsigned char)strings[i][k];
            for (size_t k = 0; k <= strlen(strings[j]); k++) y[k] = (unsigned char)strings[j][k];
            CHECK(crt_wcmp(x, y) == expected);
        }
        free(s);
    }
    const char embedded[] = {'a', 'b', 0, 'c', 0};
    CHECK(crt_len(embedded) == 2);
    CHECK(crt_scmp(embedded, "ab") == 0);
    CHECK(crt_scmp("aaa", "aaa" + 1) == 1);

    const uint16_t hay[] = {'a', 0x0100, 'b', 0x0100, 0x0100, 'b', 0xd83d, 0xde00, 0xffff, 0, 'z', 0};
    const uint16_t n1[] = {0x0100, 'b', 0};
    const uint16_t n2[] = {0x0100, 0x0100, 'b', 0};
    const uint16_t n3[] = {0xd83d, 0xde00, 0xffff, 0};
    const uint16_t missing[] = {'z', 0};
    const uint16_t longer[] = {'a', 0x0100, 'b', 0x0100, 0x0100, 'b', 0xd83d, 0xde00, 0xffff, 'x', 0};
    const uint16_t empty[] = {0};
    CHECK(crt_wstr(hay, n1) == hay + 1);
    CHECK(crt_wstr(hay, n2) == hay + 3);
    CHECK(crt_wstr(hay, n3) == hay + 6);
    CHECK(crt_wstr(hay, missing) == NULL);
    CHECK(crt_wstr(hay, longer) == NULL);
    CHECK(crt_wstr(hay, empty) == hay);
    CHECK(crt_wstr(empty, empty) == empty);
    CHECK(crt_wstr(empty, n1) == NULL);
    CHECK(crt_wstr(hay, hay) == hay);
    CHECK(crt_wstr(hay, hay + 2) == hay + 2);
    CHECK(crt_wcmp(hay, hay) == 0);
    CHECK(crt_wcmp(hay + 9, empty) == 0);
    const uint16_t low[] = {0x00ff, 0}, high[] = {0x0100, 0}, top[] = {0xffff, 0};
    CHECK(crt_wcmp(low, high) == -1);
    CHECK(crt_wcmp(high, low) == 1);
    CHECK(crt_wcmp(top, high) == 1);
    CHECK(crt_wcmp(high, top) == -1);

    /* Exhaustive short wide strings, including partial matches and terminators. */
    uint16_t all[15][4] = {{0}};
    size_t total = 0;
    for (size_t len = 0; len <= 3; len++) {
        size_t variants = (size_t)1 << len;
        for (size_t v = 0; v < variants; v++) {
            for (size_t k = 0; k < len; k++) all[total][k] = (uint16_t)(0x0100 + ((v >> k) & 1));
            total++;
        }
    }
    for (size_t i = 0; i < total; i++) {
        for (size_t j = 0; j < total; j++) {
            wchar_t x[4], y[4];
            for (size_t k = 0; k < 4; k++) { x[k] = all[i][k]; y[k] = all[j][k]; }
            wchar_t *found = wcsstr(x, y);
            uint16_t *got = crt_wstr(all[i], all[j]);
            CHECK(found ? got == all[i] + (found - x) : got == NULL);
            CHECK(crt_wcmp(all[i], all[j]) == sign(wcscmp(x, y)));
        }
    }
}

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

enum { SRC = 0x000, DST = 0x020, OVER = 0x040, OVER2 = 0x060, HIGH = 0x080,
       LOW = 0x090, EMPTY = 0x0a0, WHAY = 0x100, WNEEDLE = 0x140,
       WEMPTY = 0x180, WHIGH = 0x1c0 };

typedef struct { int pointer; int value; } arg;
#define P(x) ((arg){1, (x)})
#define N(x) ((arg){0, (x)})
#define Z ((arg){0, 0})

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

static void lea(synth *s, int reg, int offset)
{
    /* reg: 0 = rcx, 1 = rdx, 2 = r8, 3 = r10; base is rbx. */
    static const uint8_t rex[] = {0x48, 0x48, 0x4c, 0x4c};
    static const uint8_t modrm[] = {0x8b, 0x93, 0x83, 0x93};
    const uint8_t op[] = {rex[reg], 0x8d, modrm[reg]};
    emit(s, op, sizeof op);
    e32(s, (uint32_t)offset);
}

static void call(synth *s, int fn, arg a, arg b, arg c)
{
    const arg args[] = {a, b, c};
    static const uint8_t mov[][2] = {{0x48, 0xb9}, {0x48, 0xba}, {0x49, 0xb8}};
    for (int i = 0; i < 3; i++) {
        if (args[i].pointer) lea(s, i, args[i].value);
        else {
            uint8_t v[8];
            w64(v, (uint64_t)(int64_t)args[i].value);
            emit(s, mov[i], 2);
            emit(s, v, 8);
        }
    }
    const uint8_t op[] = {0xff, 0x93};
    emit(s, op, 2);
    e32(s, (uint32_t)((int)IAT - (int)DATA + fn * 8));
}

static void epilogue(synth *s)
{
    const uint8_t op[] = {0x48, 0x83, 0xc4, 0x20, 0x5b, 0xc3};
    emit(s, op, sizeof op);
}

/* Continue if the preceding comparison satisfies the condition; otherwise return a unique failure code. */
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
#define NEGATIVE 0x88
#define GREATER 0x8f

static void expect(synth *s, int value)
{
    const uint8_t op[] = {0x48, 0x3d};
    emit(s, op, 2); e32(s, (uint32_t)value);
    require(s, EQ);
}
static void expect_ptr(synth *s, int offset)
{
    lea(s, 3, offset);
    const uint8_t op[] = {0x4c, 0x39, 0xd0};
    emit(s, op, sizeof op);
    require(s, EQ);
}
static void expect_sign(synth *s, int value)
{
    if (!value) { expect(s, 0); return; }
    const uint8_t op[] = {0x85, 0xc0};
    emit(s, op, 2);
    require(s, value < 0 ? NEGATIVE : GREATER);
}
static void expect_bytes(synth *s, int offset, const void *data, size_t n)
{
    const uint8_t *p = data;
    for (size_t i = 0; i < n; i++) {
        const uint8_t op[] = {0x80, 0xbb};
        emit(s, op, 2);
        e32(s, (uint32_t)(offset + (int)i));
        e8(s, p[i]);
        require(s, EQ);
    }
}
static void put_wide(synth *s, int offset, const uint16_t *v, size_t n)
{
    for (size_t i = 0; i < n; i++) w16(at(s, DATA + (uint32_t)offset + (uint32_t)i * 2), v[i]);
}

static void build(synth *s)
{
    synth_init(s, 1);
    pc = 0; check_id = 0;
    uint8_t *d = at(s, 0x1000);
    w32(d, ILT); w32(d + 12, 0x1040); w32(d + 16, IAT);
    put_str(s, 0x1040, "MSVCRT.dll");
    for (uint32_t i = 0; i < NAMES; i++) {
        uint32_t name = 0x1200 + i * 0x20;
        put_str(s, name + 2, names[i]);
        put_ptr(s, ILT + i * 8, name);
        put_ptr(s, IAT + i * 8, name);
    }
    set_dir(s, 1, 0x1000, 40);

    memcpy(at(s, DATA + SRC), "abc\0def", 8);
    memset(at(s, DATA + DST), 0x5a, 16);
    memcpy(at(s, DATA + OVER), "abcdefgh", 9);
    memcpy(at(s, DATA + OVER2), "abcdefgh", 9);
    *at(s, DATA + HIGH) = 0x80;
    *at(s, DATA + LOW) = 0x7f;
    const uint16_t hay[] = {'a', 0x0100, 'b', 0x0100, 'b', 0};
    const uint16_t needle[] = {0x0100, 'b', 0};
    const uint16_t high[] = {0xffff, 0};
    put_wide(s, WHAY, hay, sizeof hay / sizeof hay[0]);
    put_wide(s, WNEEDLE, needle, sizeof needle / sizeof needle[0]);
    put_wide(s, WHIGH, high, sizeof high / sizeof high[0]);

    const uint8_t prologue[] = {0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8d, 0x1d};
    emit(s, prologue, sizeof prologue);
    e32(s, DATA - (CODE + pc + 4));

    call(s, MEMCPY, Z, Z, Z); expect(s, 0);
    call(s, MEMMOVE, Z, Z, Z); expect(s, 0);
    call(s, MEMSET, Z, N(1), Z); expect(s, 0);
    call(s, MEMCMP, Z, Z, Z); expect(s, 0);

    call(s, MEMCPY, P(DST + 1), P(SRC), N(7)); expect_ptr(s, DST + 1);
    expect_bytes(s, DST, "\x5a" "abc\0def" "\x5a", 9);
    call(s, MEMCMP, P(DST + 1), P(SRC), N(7)); expect(s, 0);
    call(s, MEMCMP, P(HIGH), P(LOW), N(1)); expect_sign(s, 1);
    call(s, MEMCMP, P(LOW), P(HIGH), N(1)); expect_sign(s, -1);

    call(s, MEMMOVE, P(OVER + 2), P(OVER), N(6)); expect_ptr(s, OVER + 2);
    expect_bytes(s, OVER, "ababcdef", 9);
    call(s, MEMMOVE, P(OVER), P(OVER + 2), N(6)); expect_ptr(s, OVER);
    expect_bytes(s, OVER, "abcdefef", 9);
    call(s, MEMCPY, P(OVER2 + 1), P(OVER2), N(7)); expect_ptr(s, OVER2 + 1);
    expect_bytes(s, OVER2, "aabcdefg", 9);

    call(s, MEMSET, P(DST + 1), N(0x141), N(3)); expect_ptr(s, DST + 1);
    expect_bytes(s, DST, "\x5a" "AAA" "\0def", 8);

    call(s, STRLEN, P(SRC), Z, Z); expect(s, 3);
    call(s, STRLEN, P(EMPTY), Z, Z); expect(s, 0);
    call(s, STRCMP, P(SRC), P(SRC), Z); expect(s, 0);
    call(s, STRCMP, P(HIGH), P(LOW), Z); expect_sign(s, 1);
    call(s, STRCMP, P(EMPTY), P(SRC), Z); expect_sign(s, -1);

    call(s, WCSCMP, P(WHAY + 2), P(WNEEDLE), Z); expect_sign(s, 1);
    call(s, WCSCMP, P(WHAY + 6), P(WNEEDLE), Z); expect(s, 0);
    call(s, WCSCMP, P(WHIGH), P(WNEEDLE), Z); expect_sign(s, 1);
    call(s, WCSCMP, P(WNEEDLE), P(WHIGH), Z); expect_sign(s, -1);
    call(s, WCSSTR, P(WHAY), P(WNEEDLE), Z); expect_ptr(s, WHAY + 2);
    call(s, WCSSTR, P(WHAY), P(WEMPTY), Z); expect_ptr(s, WHAY);
    call(s, WCSSTR, P(WHAY), P(WHIGH), Z); expect(s, 0);

    e8(s, 0x31); e8(s, 0xc0); /* xor eax, eax */
    epilogue(s);
    w32(s->buf + s->opt_off + 16, CODE);
    w32(s->buf + s->opt_off + 240 + 36, 0xE0000060u);
}

static void run_image(uint8_t *data, size_t size, int mode)
{
    pe_image img; pe_loaded l; char err[256] = "";
    int parsed = pe_parse(&img, data, size, err, sizeof err);
    CHECK(parsed == 0);
    if (parsed) { fprintf(stderr, "parse: %s\n", err); return; }
    pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                      .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
    int rc = pe_load(&img, &o, &l, err, sizeof err);
    if (mode == 2) {
        CHECK(rc != 0);
        if (!rc) pe_unload(&l);
        return;
    }
    CHECK(rc == 0);
    if (rc) { fprintf(stderr, "load: %s\n", err); return; }
    CHECK(l.imports_bound == NAMES && l.imports_unresolved == 0);
    for (uint32_t i = 0; i < NAMES; i++) {
        uint64_t bound;
        memcpy(&bound, l.base + IAT + i * 8, 8);
        CHECK(bound == (uint64_t)(uintptr_t)res("msvcrt.dll", names[i]));
    }
    if (mode == 1) l.base[DATA + SRC] = 'x';
    int result = win32_run_exe(l.entry, "");
    if (mode == 1) CHECK(result != 0);
    else {
        CHECK(result == 0);
        if (result) fprintf(stderr, "synthetic program failed check %d\n", result);
    }
    pe_unload(&l);
}

typedef struct { pe_loaded *loaded; int matched[NAMES]; } external_ctx;

static int check_external(const pe_import *imp, void *ctx)
{
    external_ctx *c = ctx;
    for (int i = 0; i < NAMES; i++) {
        if (!strcasecmp(imp->dll, "msvcrt.dll") && !imp->by_ordinal && imp->name &&
            !strcmp(imp->name, names[i])) {
            uint64_t bound = 0;
            CHECK((size_t)imp->iat_rva + sizeof bound <= c->loaded->size);
            if ((size_t)imp->iat_rva + sizeof bound <= c->loaded->size)
                memcpy(&bound, c->loaded->base + imp->iat_rva, sizeof bound);
            CHECK(bound == (uint64_t)(uintptr_t)res("msvcrt.dll", names[i]));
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
            for (int i = 0; i < NAMES; i++) CHECK(c.matched[i] == 1);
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
    H (WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    H (WINAPI *GetModuleW)(const uint16_t *) = res("kernel32.dll", "GetModuleHandleW");
    H (WINAPI *GetProc)(H, const char *) = res("kernel32.dll", "GetProcAddress");
    U (WINAPI *last_error)(void) = res("kernel32.dll", "GetLastError");
    void (WINAPI *set_error)(U) = res("kernel32.dll", "SetLastError");

    H m = GetModule("msvcrt.dll");
    const uint16_t wide[] = {'M','S','V','C','R','T','.','D','L','L',0};
    CHECK(m != NULL);
    CHECK(GetModule("msvcrt") == m);
    CHECK(GetModuleW(wide) == m);
    for (int i = 0; i < NAMES; i++) {
        void *p = res("msvcrt.dll", names[i]);
        CHECK(win32_resolve("MSVCRT.DLL", names[i], 0, 0) == p);
        CHECK(m && GetProc(m, names[i]) == p);
        CHECK(win32_resolve("ucrtbase.dll", names[i], 0, 0) == NULL);
        CHECK(win32_resolve("msvcrt.dll", NULL, (uint16_t)(i + 1), 1) == NULL);
        for (int j = i + 1; j < NAMES; j++) CHECK(p != res("msvcrt.dll", names[j]));
    }
    CHECK(win32_resolve("msvcrt.dll", "Memcpy", 0, 0) == NULL);
    CHECK(win32_resolve("msvcrt.dll", "WcosUnknownFunction", 0, 0) == NULL);

    crt_copy = res("msvcrt.dll", "memcpy");
    crt_move = res("msvcrt.dll", "memmove");
    crt_set = res("msvcrt.dll", "memset");
    crt_cmp = res("msvcrt.dll", "memcmp");
    crt_len = res("msvcrt.dll", "strlen");
    crt_scmp = res("msvcrt.dll", "strcmp");
    crt_wcmp = res("msvcrt.dll", "wcscmp");
    crt_wstr = res("msvcrt.dll", "wcsstr");

    set_error(1234);
    test_memory();
    test_strings();
    CHECK(last_error() == 1234);

    build(&s);
    run_image(s.buf, sizeof s.buf, 0);
    run_image(s.buf, sizeof s.buf, 1);
    if (argc == 3 && !strcmp(argv[1], "--emit")) {
        FILE *f = fopen(argv[2], "wb");
        if (!f) { perror(argv[2]); exit(1); }
        CHECK(fwrite(s.buf, 1, sizeof s.buf, f) == sizeof s.buf);
        CHECK(fclose(f) == 0);
    }
    put_str(&s, 0x1202, "WcosUnknown");
    run_image(s.buf, sizeof s.buf, 2);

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
    if (argc == 2) test_external(argv[1]);
    printf("test_win32_msvcrt_memory: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
