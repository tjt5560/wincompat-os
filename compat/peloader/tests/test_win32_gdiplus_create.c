/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for fail-closed GDI+ creation and cloning shims. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <malloc.h>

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

static const struct { const char *dll, *name; } apis[] = {
    {"gdiplus.dll", "GdipCreateImageAttributes"},
    {"gdiplus.dll", "GdipCreateBitmapFromScan0"},
    {"gdiplus.dll", "GdipCreateBitmapFromGraphics"},
    {"gdiplus.dll", "GdipCreateBitmapFromGdiDib"},
    {"gdiplus.dll", "GdipCreateBitmapFromHBITMAP"},
    {"gdiplus.dll", "GdipCreateBitmapFromStream"},
    {"gdiplus.dll", "GdipCreatePath"},
    {"gdiplus.dll", "GdipCreateFont"},
    {"gdiplus.dll", "GdipCreateFontFamilyFromName"},
    {"gdiplus.dll", "GdipCreateFontFromDC"},
    {"gdiplus.dll", "GdipCreateFontFromLogfontA"},
    {"gdiplus.dll", "GdipCreateStringFormat"},
    {"gdiplus.dll", "GdipCreateRegion"},
    {"gdiplus.dll", "GdipCreateMatrix"},
    {"gdiplus.dll", "GdipCreateSolidFill"},
    {"gdiplus.dll", "GdipCreatePen1"},
    {"gdiplus.dll", "GdipCreatePen2"},
    {"gdiplus.dll", "GdipCreateHatchBrush"},
    {"gdiplus.dll", "GdipCreateFromHDC"},
    {"gdiplus.dll", "GdipCloneBrush"},
    {"gdiplus.dll", "GdipCloneImage"},
    {"gdiplus.dll", "GdipCloneStringFormat"}
};
#define NAMES (sizeof apis / sizeof apis[0])

static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);

#define NOTIMPL 6

static void test_calls(void)
{
    void *bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad == MAP_FAILED) { perror("mmap"); exit(1); }
    unsigned char *owned = malloc(32);
    if (!owned) exit(1);
    memset(owned, 0x5a, 32);
    void *inputs[] = {bad, NULL, owned};
    struct mallinfo2 before = mallinfo2();

    for (size_t i = 0; i < 3; i++) {
        void *in = inputs[i];
        struct { void *before, *out, *after; } o = {owned, owned, owned};
        {
            int32_t (WINAPI *fn)(void **out) = res("gdiplus.dll", "GdipCreateImageAttributes");
            o.out = owned;
            set_error(0);
            CHECK(fn(&o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(int32_t a0, int32_t a1, int32_t a2, int32_t a3, uint8_t * a4, void **out) = res("gdiplus.dll", "GdipCreateBitmapFromScan0");
            o.out = owned;
            set_error(0);
            CHECK(fn(i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : INT32_MAX, in, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : INT32_MAX, in, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(int32_t a0, int32_t a1, void * a2, void **out) = res("gdiplus.dll", "GdipCreateBitmapFromGraphics");
            o.out = owned;
            set_error(0);
            CHECK(fn(i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : INT32_MAX, in, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : INT32_MAX, in, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(const void * a0, void * a1, void **out) = res("gdiplus.dll", "GdipCreateBitmapFromGdiDib");
            o.out = owned;
            set_error(0);
            CHECK(fn(in, in, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(in, in, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(void * a0, void * a1, void **out) = res("gdiplus.dll", "GdipCreateBitmapFromHBITMAP");
            o.out = owned;
            set_error(0);
            CHECK(fn(in, in, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(in, in, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(void * a0, void **out) = res("gdiplus.dll", "GdipCreateBitmapFromStream");
            o.out = owned;
            set_error(0);
            CHECK(fn(in, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(in, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(int32_t a0, void **out) = res("gdiplus.dll", "GdipCreatePath");
            o.out = owned;
            set_error(0);
            CHECK(fn(i == 1 ? 0 : INT32_MAX, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(i == 1 ? 0 : INT32_MAX, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(const void * a0, float a1, int32_t a2, int32_t a3, void **out) = res("gdiplus.dll", "GdipCreateFont");
            o.out = owned;
            set_error(0);
            CHECK(fn(in, i == 1 ? 0.0f : -1.5f, i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : INT32_MAX, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(in, i == 1 ? 0.0f : -1.5f, i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : INT32_MAX, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(const uint16_t * a0, void * a1, void **out) = res("gdiplus.dll", "GdipCreateFontFamilyFromName");
            o.out = owned;
            set_error(0);
            CHECK(fn(in, in, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(in, in, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(void * a0, void **out) = res("gdiplus.dll", "GdipCreateFontFromDC");
            o.out = owned;
            set_error(0);
            CHECK(fn(in, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(in, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(void * a0, const void * a1, void **out) = res("gdiplus.dll", "GdipCreateFontFromLogfontA");
            o.out = owned;
            set_error(0);
            CHECK(fn(in, in, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(in, in, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(int32_t a0, uint16_t a1, void **out) = res("gdiplus.dll", "GdipCreateStringFormat");
            o.out = owned;
            set_error(0);
            CHECK(fn(i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : 0xffff, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : 0xffff, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(void **out) = res("gdiplus.dll", "GdipCreateRegion");
            o.out = owned;
            set_error(0);
            CHECK(fn(&o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(void **out) = res("gdiplus.dll", "GdipCreateMatrix");
            o.out = owned;
            set_error(0);
            CHECK(fn(&o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(uint32_t a0, void **out) = res("gdiplus.dll", "GdipCreateSolidFill");
            o.out = owned;
            set_error(0);
            CHECK(fn(i == 1 ? 0 : 0xffff, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(i == 1 ? 0 : 0xffff, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(uint32_t a0, float a1, int32_t a2, void **out) = res("gdiplus.dll", "GdipCreatePen1");
            o.out = owned;
            set_error(0);
            CHECK(fn(i == 1 ? 0 : 0xffff, i == 1 ? 0.0f : -1.5f, i == 1 ? 0 : INT32_MAX, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(i == 1 ? 0 : 0xffff, i == 1 ? 0.0f : -1.5f, i == 1 ? 0 : INT32_MAX, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(void * a0, float a1, int32_t a2, void **out) = res("gdiplus.dll", "GdipCreatePen2");
            o.out = owned;
            set_error(0);
            CHECK(fn(in, i == 1 ? 0.0f : -1.5f, i == 1 ? 0 : INT32_MAX, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(in, i == 1 ? 0.0f : -1.5f, i == 1 ? 0 : INT32_MAX, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(int32_t a0, uint32_t a1, uint32_t a2, void **out) = res("gdiplus.dll", "GdipCreateHatchBrush");
            o.out = owned;
            set_error(0);
            CHECK(fn(i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : 0xffff, i == 1 ? 0 : 0xffff, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(i == 1 ? 0 : INT32_MAX, i == 1 ? 0 : 0xffff, i == 1 ? 0 : 0xffff, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(void * a0, void **out) = res("gdiplus.dll", "GdipCreateFromHDC");
            o.out = owned;
            set_error(0);
            CHECK(fn(in, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(in, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(void * a0, void **out) = res("gdiplus.dll", "GdipCloneBrush");
            o.out = owned;
            set_error(0);
            CHECK(fn(in, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(in, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(void * a0, void **out) = res("gdiplus.dll", "GdipCloneImage");
            o.out = owned;
            set_error(0);
            CHECK(fn(in, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(in, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
        {
            int32_t (WINAPI *fn)(const void * a0, void **out) = res("gdiplus.dll", "GdipCloneStringFormat");
            o.out = owned;
            set_error(0);
            CHECK(fn(in, &o.out) == NOTIMPL);
            CHECK(last_error() == 50U);
            CHECK(o.before == owned && o.out == NULL && o.after == owned);
            set_error(0);
            CHECK(fn(in, NULL) == NOTIMPL);
            CHECK(last_error() == 50U);
        }
    }
    struct mallinfo2 after = mallinfo2();
    CHECK(before.uordblks == after.uordblks && before.hblkhd == after.hblkhd);
    for (size_t i = 0; i < 32; i++) CHECK(owned[i] == 0x5a);
    free(owned);
    munmap(bad, 4096);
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
    /* Each named API, a deferred drawing call, and an ordinal import. */
    for (size_t k = 0; k < NAMES + 2; k++) {
        size_t i = k < NAMES ? k : 0;
        synth s; build(&s);
        put_str(&s, 0x1200, apis[i].dll);
        put_str(&s, 0x1602, apis[i].name);
        put_str(&s, 0x1642, apis[i].name);
        if (k == NAMES) put_str(&s, 0x1602, "GdipDrawLine");
        if (k == NAMES + 1) {
            uint64_t ord = 0x8000000000000000ULL | 629;
            put_ptr(&s, 0x1500, ord);
            put_ptr(&s, 0x1840, ord);
        }
        pe_image img; pe_loaded l; char err[256] = "";
        pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                          .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
        CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        if (k >= NAMES) {
            CHECK(rc != 0);
            if (rc == 0) pe_unload(&l);
            continue;
        }
        CHECK(rc == 0);
        if (rc != 0) { fprintf(stderr, "load %zu: %s\n", k, err); continue; }
        uint64_t a, b;
        memcpy(&a, l.base + IAT, 8);
        memcpy(&b, l.base + ORDINARY_IAT, 8);
        CHECK(a == (uint64_t)(uintptr_t)res(apis[i].dll, apis[i].name));
        CHECK(a == b);
        CHECK(l.delay_imports_bound == 2 && l.imports_unresolved == 0);

        /* The synthetic entry passes one pointer argument as the output. */
        if (strcmp(apis[i].name, "GdipCreateImageAttributes") == 0 ||
            strcmp(apis[i].name, "GdipCreateRegion") == 0 ||
            strcmp(apis[i].name, "GdipCreateMatrix") == 0) {
            memset(l.base + 0x1a80, 0x5a, 16);
            set_error(0);
            CHECK((U)win32_run_exe(l.base + 0x1a00, "") == NOTIMPL);
            CHECK(last_error() == 50U);
            uint64_t out;
            memcpy(&out, l.base + 0x1a80, 8);
            CHECK(out == 0);
            for (size_t j = 8; j < 16; j++) CHECK(l.base[0x1a80 + j] == 0x5a);
        }
        pe_unload(&l);
    }
}

int main(void)
{
    last_error = res("kernel32.dll", "GetLastError");
    set_error = res("kernel32.dll", "SetLastError");
    H (WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    H (WINAPI *GetModuleW)(const uint16_t *) = res("kernel32.dll", "GetModuleHandleW");
    H (WINAPI *GetProc)(H, const char *) = res("kernel32.dll", "GetProcAddress");

    H m = GetModule("GDIPLUS.DLL");
    const uint16_t wide[] = {'g','d','i','p','l','u','s','.','d','l','l',0};
    CHECK(m != NULL);
    CHECK(GetModule("gdiplus") == m);
    CHECK(GetModuleW(wide) == m);
    CHECK(GetModule("gdi32.dll") != m);
    CHECK(GetModule("msimg32.dll") != m);
    for (size_t i = 0; i < NAMES; i++) {
        void *p = res("GDIPLUS.DLL", apis[i].name);
        CHECK(m && GetProc(m, apis[i].name) == p);
        CHECK(win32_resolve("gdi32.dll", apis[i].name, 0, 0) == NULL);
        CHECK(win32_resolve("kernel32.dll", apis[i].name, 0, 0) == NULL);
        CHECK(win32_resolve("gdiplus.dll", apis[i].name, 629, 1) == NULL);
        for (size_t k = i + 1; k < NAMES; k++)
            CHECK(p != res("gdiplus.dll", apis[k].name));
    }
    const char *deferred[] = {"GdipDrawLine", "GdipTranslateWorldTransform", "GdipSaveImageToFile",
        "GdipReleaseDC", "GdipSetWorldTransform", "GdipDeleteUnknown", "gdiplusstartup", ""};
    for (size_t i = 0; i < sizeof deferred / sizeof deferred[0]; i++) {
        CHECK(win32_resolve("gdiplus.dll", deferred[i], 0, 0) == NULL);
        CHECK(GetProc(m, deferred[i]) == NULL);
    }
    CHECK(win32_resolve("gdiplus.dll", NULL, 629, 1) == NULL);
    CHECK(win32_resolve(NULL, "GdiplusStartup", 0, 0) == NULL);
    CHECK(win32_resolve("", "GdiplusStartup", 0, 0) == NULL);

    test_calls();
    test_delay();
    printf("test_win32_gdiplus_create: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
