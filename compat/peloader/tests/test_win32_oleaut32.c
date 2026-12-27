/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for oleaut32.dll strings and variants. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
typedef void *H;
typedef const uint16_t *W;

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

typedef struct {
    uint16_t vt, reserved[3];
    union {
        uint64_t u64;
        int64_t i64;
        int32_t i32;
        uint32_t u32;
        int16_t i16;
        float f;
        double d;
        uint16_t *str;
        unsigned char raw[16];
    } v;
} VAR;

#define HR(x) ((int32_t)(x))
#define BADTYPE HR(0x80020008U)
#define OVERFLOW HR(0x8002000AU)
#define MISMATCH HR(0x80020005U)
#define INVALID HR(0x80070057U)
#define NOMEM HR(0x8007000EU)

static const char *const names[] = {"SysAllocString", "SysFreeString", "VariantInit", "VariantClear", "VariantChangeType"};
static const uint16_t ordinals[] = {2, 6, 8, 9, 12};

static uint16_t *(WINAPI *Alloc)(W);
static void (WINAPI *Free)(uint16_t *);
static void (WINAPI *Init)(VAR *);
static int32_t (WINAPI *Clear)(VAR *);
static int32_t (WINAPI *Change)(VAR *, const VAR *, uint16_t, uint16_t);
static U (WINAPI *LastError)(void);

static uint16_t *wide(const char *s)
{
    static uint16_t buf[8][256];
    static unsigned slot;
    uint16_t *b = buf[slot++ % 8];
    size_t i = 0;
    for (; s[i]; i++) b[i] = (uint8_t)s[i];
    b[i] = 0;
    return b;
}

static int eq(const uint16_t *b, const char *s)
{
    if (!b) return 0;
    size_t i = 0;
    for (; s[i]; i++) if (b[i] != (uint8_t)s[i]) return 0;
    return b[i] == 0;
}

static U bytes(const uint16_t *b)
{
    U n;
    memcpy(&n, (const unsigned char *)b - 4, 4);
    return n;
}

static VAR empty(void)
{
    VAR v;
    Init(&v);
    return v;
}

static VAR i4(int32_t x)
{
    VAR v = empty();
    v.vt = 3;
    v.v.i32 = x;
    return v;
}

static VAR r8(double x)
{
    VAR v = empty();
    v.vt = 5;
    v.v.d = x;
    return v;
}

static VAR str(const char *s)
{
    VAR v = empty();
    v.vt = 8;
    v.v.str = Alloc(wide(s));
    CHECK(v.v.str != NULL);
    return v;
}

static void test_strings(void)
{
    CHECK(sizeof(VAR) == 24 && offsetof(VAR, v) == 8);
    CHECK(Alloc(NULL) == NULL);
    uint16_t *e = Alloc(wide(""));
    CHECK(e && bytes(e) == 0 && e[0] == 0);
    Free(e);

    uint16_t input[] = {'A', 0x00e9, 0xd83d, 0xde00, 0};
    uint16_t *a = Alloc(input);
    CHECK(a && a != input);
    CHECK(bytes(a) == 8 && memcmp(a, input, sizeof input) == 0);
    Free(a);
    Free(NULL);

    uint16_t foreign[4] = {0};
    Free(foreign);
    CHECK(LastError() == 6);

    VAR v;
    memset(&v, 0xa5, sizeof v);
    Init(&v);
    CHECK(v.vt == 0);
    CHECK(Clear(&v) == 0);
    CHECK(Clear(NULL) == INVALID);

    v = str("owned");
    v.v.str[1] = 0; /* BSTRs keep their stored length, including embedded NULs. */
    VAR copy = empty();
    CHECK(Change(&copy, &v, 0, 8) == 0);
    CHECK(copy.vt == 8 && copy.v.str != v.v.str);
    CHECK(bytes(copy.v.str) == 10 && memcmp(copy.v.str, v.v.str, 12) == 0);
    uint16_t *before = v.v.str;
    CHECK(Change(&v, &v, 0, 8) == 0 && v.v.str == before);
    CHECK(Clear(&v) == 0 && v.vt == 0);
    CHECK(Clear(&v) == 0);
    CHECK(Clear(&copy) == 0);

    v = empty();
    v.vt = 8;
    CHECK(Clear(&v) == 0);
    v.vt = 8;
    v.v.str = foreign;
    VAR saved = v;
    CHECK(Clear(&v) == INVALID && memcmp(&v, &saved, sizeof v) == 0);
}

static void expect_i4(const VAR *src, int32_t want)
{
    VAR d = empty();
    int32_t hr = Change(&d, src, 0, 3);
    CHECK(hr == 0 && d.vt == 3 && d.v.i32 == want);
}

static void test_conversions(void)
{
    VAR d = empty(), s = i4(-42);
    CHECK(Change(&d, &s, 0, 8) == 0 && d.vt == 8 && eq(d.v.str, "-42"));
    expect_i4(&d, -42);
    CHECK(Change(&d, &d, 0, 11) == 0 && d.vt == 11 && d.v.i16 == -1);
    CHECK(Change(&d, &d, 2, 8) == 0 && eq(d.v.str, "True"));
    CHECK(Change(&d, &d, 0, 11) == 0 && d.v.i16 == -1);
    CHECK(Change(&d, &d, 0, 8) == 0 && eq(d.v.str, "-1"));
    CHECK(Clear(&d) == 0);

    s = i4(0);
    CHECK(Change(&s, &s, 0, 11) == 0 && s.v.i16 == 0);
    CHECK(Change(&d, &s, 2, 8) == 0 && eq(d.v.str, "False"));
    CHECK(Clear(&d) == 0);

    s = r8(2.5); expect_i4(&s, 2);
    s = r8(3.5); expect_i4(&s, 4);
    s = r8(-2.5); expect_i4(&s, -2);
    s = r8(-3.5); expect_i4(&s, -4);
    s = r8(3.6); expect_i4(&s, 4);

    s = str("  +1.25e2 ");
    CHECK(Change(&d, &s, 0, 5) == 0 && d.vt == 5 && d.v.d == 125.0);
    CHECK(Change(&d, &d, 0, 4) == 0 && d.vt == 4 && d.v.f == 125.0f);
    CHECK(Change(&d, &d, 0, 8) == 0 && eq(d.v.str, "125"));
    CHECK(Clear(&d) == 0);
    CHECK(Clear(&s) == 0);

    s = str("18446744073709551615");
    CHECK(Change(&d, &s, 0, 21) == 0 && d.v.u64 == UINT64_MAX);
    CHECK(Change(&d, &d, 0, 8) == 0 && eq(d.v.str, "18446744073709551615"));
    CHECK(Clear(&d) == 0);
    CHECK(Clear(&s) == 0);

    s = str("-9223372036854775808");
    CHECK(Change(&d, &s, 0, 20) == 0 && d.v.i64 == INT64_MIN);
    CHECK(Change(&d, &d, 0, 8) == 0 && eq(d.v.str, "-9223372036854775808"));
    CHECK(Clear(&d) == 0);
    CHECK(Clear(&s) == 0);

    const uint16_t types[] = {2, 3, 4, 5, 11, 16, 17, 18, 19, 20, 21, 22, 23};
    for (size_t i = 0; i < sizeof types / sizeof types[0]; i++) {
        s = i4(1);
        CHECK(Change(&d, &s, 0, types[i]) == 0 && d.vt == types[i]);
        expect_i4(&d, types[i] == 11 ? -1 : 1);
        CHECK(Clear(&d) == 0);
    }

    s = empty();
    expect_i4(&s, 0);
    CHECK(Change(&d, &s, 0, 8) == 0 && eq(d.v.str, ""));
    CHECK(Clear(&d) == 0);
    s.vt = 1;
    CHECK(Change(&d, &s, 0, 1) == 0 && d.vt == 1);
    CHECK(Change(&d, &s, 0, 3) == MISMATCH);
    CHECK(Clear(&d) == 0);
}

static void test_failures(void)
{
    VAR d = str("keep"), saved = d;
    const uint16_t unsupported[] = {6, 7, 9, 10, 12, 13, 14, 36, 0x2008, 0x4003, 0xffff};
    VAR s = i4(5);
    for (size_t i = 0; i < sizeof unsupported / sizeof unsupported[0]; i++) {
        CHECK(Change(&d, &s, 0, unsupported[i]) == BADTYPE);
        CHECK(memcmp(&d, &saved, sizeof d) == 0);
        VAR bad = empty();
        bad.vt = unsupported[i];
        VAR bad_saved = bad;
        CHECK(Change(&d, &bad, 0, 3) == BADTYPE);
        CHECK(Change(&bad, &bad, 0, unsupported[i]) == BADTYPE);
        CHECK(Clear(&bad) == BADTYPE);
        CHECK(memcmp(&bad, &bad_saved, sizeof bad) == 0);
        CHECK(Change(&bad, &s, 0, 3) == BADTYPE);
        CHECK(memcmp(&d, &saved, sizeof d) == 0);
    }

    s = i4(256);
    CHECK(Change(&d, &s, 0, 17) == OVERFLOW);
    s = i4(-1);
    CHECK(Change(&d, &s, 0, 19) == OVERFLOW);
    s = r8(NAN);
    CHECK(Change(&d, &s, 0, 3) == OVERFLOW);
    s = r8(INFINITY);
    CHECK(Change(&d, &s, 0, 8) == OVERFLOW);
    s = r8(1e300);
    CHECK(Change(&d, &s, 0, 4) == OVERFLOW);
    CHECK(Change(&d, &s, 0, 20) == OVERFLOW);

    const char *bad_text[] = {"", "abc", "12x", "0x10", "nan", "inf", "1e", "--1"};
    for (size_t i = 0; i < sizeof bad_text / sizeof bad_text[0]; i++) {
        s = str(bad_text[i]);
        CHECK(Change(&d, &s, 0, 3) == MISMATCH);
        CHECK(Clear(&s) == 0);
    }
    s = str("1e999");
    CHECK(Change(&d, &s, 0, 5) == OVERFLOW);
    CHECK(Clear(&s) == 0);
    s = i4(1);
    CHECK(Change(NULL, &s, 0, 3) == INVALID);
    CHECK(Change(&d, NULL, 0, 3) == INVALID);
    CHECK(Change(&d, &s, 0x8000, 3) == INVALID);
    CHECK(memcmp(&d, &saved, sizeof d) == 0 && eq(d.v.str, "keep"));
    CHECK(Clear(&d) == 0);
}

static void test_limits(void)
{
    uint16_t *big = calloc(1024U * 1024U / 2U + 1U, sizeof *big);
    CHECK(big != NULL);
    if (!big) return;
    for (size_t i = 0; i < 1024U * 1024U / 2U; i++) big[i] = 'x';
    big[1024U * 1024U / 2U] = 0;
    uint16_t *max = Alloc(big);
    CHECK(max && bytes(max) == 1024U * 1024U);
    Free(max);

    uint16_t *longer = calloc(1024U * 1024U / 2U + 2U, sizeof *longer);
    CHECK(longer != NULL);
    if (longer) {
        for (size_t i = 0; i <= 1024U * 1024U / 2U; i++) longer[i] = 'y';
        CHECK(Alloc(longer) == NULL && LastError() == 8);
        free(longer);
    }

    uint16_t *held[32] = {0};
    size_t n = 0;
    while (n < 32 && (held[n] = Alloc(big)) != NULL) n++;
    CHECK(n == 15 && LastError() == 8);
    free(big);
    for (size_t i = 0; i < n; i++) Free(held[i]);

    static uint16_t *many[2048];
    for (size_t i = 0; i < 2048; i++) {
        many[i] = Alloc(wide(""));
        CHECK(many[i] != NULL);
    }
    CHECK(Alloc(wide("")) == NULL && LastError() == 8);
    VAR d = empty(), s = i4(7);
    d.vt = 8;
    d.v.str = many[0];
    VAR saved = d;
    CHECK(Change(&d, &s, 0, 8) == NOMEM);
    CHECK(memcmp(&d, &saved, sizeof d) == 0 && d.v.str[0] == 0);

    /* Free alternating entries and verify that the rest remain tracked. */
    for (size_t i = 0; i < 2048; i += 2) Free(many[i]);
    for (size_t i = 1; i < 2048; i += 2) {
        VAR v = empty();
        v.vt = 8;
        v.v.str = many[i];
        CHECK(Clear(&v) == 0);
    }
    uint16_t *again = Alloc(wide("again"));
    CHECK(again != NULL);
    Free(again);
}

static WINAPI U leak_entry(void)
{
    for (int i = 0; i < 2048; i++) {
        uint16_t *p = Alloc(wide(""));
        if (!p) return 1;
    }
    return 0;
}

#define SEC_RVA 0x1000u
#define SEC_RAW 0x200u
#define SEC_SIZE 0x1000u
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
    w32(o + 56, 0x2000);              /* SizeOfImage */
    w32(o + 60, 0x200);               /* SizeOfHeaders */
    w16(o + 68, 3);                   /* console */
    w32(o + s->dir_off - 4, 16);
    uint8_t *sh = o + optsz;
    memcpy(sh, ".data", 6);
    w32(sh + 8, SEC_SIZE); w32(sh + 12, SEC_RVA); w32(sh + 16, SEC_SIZE); w32(sh + 20, SEC_RAW);
    w32(sh + 36, 0xC0000040u);
}


#define IAT 0x1400u
#define ORDINARY_IAT 0x1c00u
static void build(synth *s)
{
    synth_init(s, 1);
    uint8_t *d = at(s, 0x1000);
    w32(d, 1);
    w32(d + 4, 0x1200);
    w32(d + 8, 0x1300);
    w32(d + 12, IAT);
    w32(d + 16, 0x1500);
    put_str(s, 0x1200, "KERNEL32.dll");
    put_ptr(s, 0x1500, 0x1600);
    put_ptr(s, 0x1508, 0x1640);
    w16(at(s, 0x1600), 1); put_str(s, 0x1602, "lstrlenA");
    w16(at(s, 0x1640), 2); put_str(s, 0x1642, "GetCurrentProcessId");
    put_ptr(s, IAT, BASE64 + 0x1b00);
    put_ptr(s, IAT + 8, BASE64 + 0x1b00);
    set_dir(s, PE_DIR_DELAY_IMPORT, 0x1000, 64);

    /* Ordinary import of the same API must receive the same shim. */
    uint8_t *o = at(s, 0x1800);
    w32(o, 0x1840);
    w32(o + 12, 0x1200);
    w32(o + 16, ORDINARY_IAT);
    put_ptr(s, 0x1840, 0x1600);
    set_dir(s, PE_DIR_IMPORT, 0x1800, 40);

    /* Relocate the original delay thunk pointer before binding. */
    w32(at(s, 0x1900), 0x1000);
    w32(at(s, 0x1904), 12);
    w16(at(s, 0x1908), (uint16_t)((PE_REL_DIR64 << 12) | (IAT - 0x1000)));
    w16(at(s, 0x190a), 0);
    set_dir(s, PE_DIR_BASERELOC, 0x1900, 12);

    /* Entry: return lstrlenA("delay"). */
    put_str(s, 0x1a80, "delay");
    uint8_t *c = at(s, 0x1a00);
    const uint8_t code[] = {
        0x48, 0x83, 0xec, 0x28,       /* sub rsp, 40 */
        0x48, 0x8d, 0x0d, 0, 0, 0, 0, /* lea rcx, [rip+disp] */
        0xff, 0x15, 0, 0, 0, 0,       /* call [rip+disp] */
        0x48, 0x83, 0xc4, 0x28,       /* add rsp, 40 */
        0xc3                          /* ret */
    };
    memcpy(c, code, sizeof code);
    w32(c + 7, 0x1a80 - (0x1a00 + 11));
    w32(c + 13, IAT - (0x1a00 + 17));
    w32(s->buf + s->opt_off + 16, 0x1a00);
    uint8_t *sh = s->buf + s->opt_off + 240;
    w32(sh + 36, 0xE0000060u);
}



static void test_delay(void)
{
    const uint16_t unknown[] = {0, 1, 4, 7, 10, 219, 65535};
    for (size_t k = 0; k < 5 + sizeof unknown / sizeof unknown[0] + 1; k++) {
        synth s; build(&s);
        int known = k < 5;
        uint16_t ord = known ? ordinals[k] : (k < 12 ? unknown[k - 5] : 2);
        const char *dll = k == 12 ? "SHLWAPI.dll" : "OLEAUT32.dll";
        put_str(&s, 0x1200, dll);
        uint64_t value = 0x8000000000000000ULL | ord;
        put_ptr(&s, 0x1500, value);
        put_ptr(&s, 0x1840, value);
        put_str(&s, 0x1642, "VariantInit");

        pe_image img; pe_loaded l; char err[256] = "";
        pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                          .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
        CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        if (!known) {
            CHECK(rc != 0);
            if (rc == 0) pe_unload(&l);
            continue;
        }
        CHECK(rc == 0);
        if (rc != 0) { fprintf(stderr, "load #%u: %s\n", (unsigned)ord, err); continue; }
        uint64_t a, b;
        memcpy(&a, l.base + IAT, 8);
        memcpy(&b, l.base + ORDINARY_IAT, 8);
        void *named = win32_resolve("oleaut32.dll", names[k], 0, 0);
        CHECK(named != NULL);
        CHECK(a == (uint64_t)(uintptr_t)named);
        CHECK(a == b);
        CHECK(l.delay_imports_bound == 2 && l.imports_unresolved == 0);
        pe_unload(&l);
    }
}

int main(void)
{
    void *fns[5];
    for (size_t i = 0; i < 5; i++) {
        fns[i] = win32_resolve("OLEAUT32.DLL", NULL, ordinals[i], 1);
        if (!fns[i]) { fprintf(stderr, "missing ordinal %u\n", (unsigned)ordinals[i]); return 1; }
    }
    Alloc = fns[0];
    Free = fns[1];
    Init = fns[2];
    Clear = fns[3];
    Change = fns[4];
    LastError = win32_resolve("kernel32.dll", "GetLastError", 0, 0);

    H (WINAPI *GetModule)(const char *) = win32_resolve("kernel32.dll", "GetModuleHandleA", 0, 0);
    H (WINAPI *GetProc)(H, const char *) = win32_resolve("kernel32.dll", "GetProcAddress", 0, 0);
    H m = GetModule("OLEAUT32.dll");
    CHECK(m != NULL);
    for (size_t i = 0; i < 5; i++) CHECK(m && GetProc(m, names[i]) == fns[i]);
    CHECK(win32_resolve("shlwapi.dll", NULL, 219, 1) == NULL);
    CHECK(win32_resolve("shlwapi.dll", NULL, 2, 1) == NULL);
    CHECK(win32_resolve("oleaut32.dll", NULL, 4, 1) == NULL);
    CHECK(win32_resolve("", NULL, 2, 1) == NULL);
    CHECK(win32_resolve(NULL, NULL, 2, 1) == NULL);

    test_strings();
    test_conversions();
    test_failures();
    test_limits();
    test_delay();

    /* Strings left by a program are released before the next run. */
    CHECK(win32_run_exe((void *)(uintptr_t)leak_entry, "") == 0);
    CHECK(win32_run_exe((void *)(uintptr_t)leak_entry, "") == 0);

    printf("test_win32_oleaut32: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
