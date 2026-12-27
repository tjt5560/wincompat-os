/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for msimg32.dll drawing on memory bitmaps. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
typedef void *H;

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

typedef struct { int32_t x, y; uint16_t r, g, b, a; } V;
typedef struct { uint8_t op, flags, alpha, format; } Blend;
typedef struct {
    U size; int32_t width, height; uint16_t planes, bits;
    U compression, image; int32_t xp, yp; U used, important;
} Header;
typedef struct { H dc, bitmap; uint8_t *bits; int w, h, top; } Surface;

static void *res(const char *dll, const char *name)
{
    void *p = win32_resolve(dll, name, 0, 0);
    if (!p) { fprintf(stderr, "missing export %s!%s\n", dll, name); exit(1); }
    return p;
}

static H (WINAPI *CreateDC_)(H);
static H (WINAPI *CreateDIB)(H, const Header *, unsigned, void **, H, U);
static H (WINAPI *Select)(H, H);
static int (WINAPI *DeleteDC_)(H);
static int (WINAPI *DeleteObject_)(H);
static int (WINAPI *Gradient)(H, V *, U, void *, U, U);
static int (WINAPI *Alpha)(H, int, int, int, int, H, int, int, int, int, Blend);
static U (WINAPI *LastError)(void);
static void (WINAPI *SetError)(U);

static Header header(int w, int h, int top)
{
    Header b = {0};
    b.size = sizeof b; b.width = w; b.height = top ? -h : h;
    b.planes = 1; b.bits = 32;
    return b;
}

static Surface make(int w, int h, int top)
{
    Surface s = {0};
    void *bits = NULL;
    Header b = header(w, h, top);
    s.dc = CreateDC_(NULL);
    s.bitmap = CreateDIB(s.dc, &b, 0, &bits, NULL, 0);
    if (!s.dc || !s.bitmap || !bits) { fprintf(stderr, "surface creation failed\n"); exit(1); }
    CHECK(Select(s.dc, s.bitmap) != NULL);
    s.bits = bits; s.w = w; s.h = h; s.top = top;
    return s;
}

static void drop(Surface *s)
{
    CHECK(DeleteDC_(s->dc));
    CHECK(DeleteObject_(s->bitmap));
}

static uint8_t *px(Surface *s, int x, int y)
{
    int row = s->top ? y : s->h - 1 - y;
    return s->bits + ((size_t)row * (size_t)s->w + (size_t)x) * 4;
}

static void setpx(Surface *s, int x, int y, uint8_t b, uint8_t g, uint8_t r, uint8_t a)
{
    uint8_t *p = px(s, x, y);
    p[0] = b; p[1] = g; p[2] = r; p[3] = a;
}

static int ispx(Surface *s, int x, int y, int b, int g, int r, int a)
{
    uint8_t *p = px(s, x, y);
    return p[0] == b && p[1] == g && p[2] == r && p[3] == a;
}

static V vertex(int x, int y, int r, int g, int b)
{
    V v = {x, y, (uint16_t)(r << 8), (uint16_t)(g << 8), (uint16_t)(b << 8), 0};
    return v;
}

/* ---------------- builder: one-section PE32 / PE32+ ---------------- */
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

static void test_gradients(void)
{
    for (int top = 0; top <= 1; top++) {
        Surface s = make(5, 5, top);
        V v[2] = {vertex(0, 0, 0, 0, 0), vertex(5, 5, 250, 100, 50)};
        U rect[2] = {0, 1};
        CHECK(Gradient(s.dc, v, 2, rect, 1, 0));
        CHECK(ispx(&s, 0, 0, 0, 0, 0, 255));
        CHECK(ispx(&s, 1, 4, 10, 20, 50, 255));
        CHECK(ispx(&s, 4, 2, 40, 80, 200, 255));

        CHECK(Gradient(s.dc, v, 2, rect, 1, 1));
        CHECK(ispx(&s, 4, 0, 0, 0, 0, 255));
        CHECK(ispx(&s, 0, 3, 30, 60, 150, 255));

        V reversed[2] = {vertex(5, 5, 250, 100, 50), vertex(0, 0, 0, 0, 0)};
        CHECK(Gradient(s.dc, reversed, 2, rect, 1, 0));
        CHECK(ispx(&s, 1, 0, 10, 20, 50, 255));

        memset(s.bits, 0, 100);
        V clipped[2] = {vertex(-2, -2, 200, 100, 50), vertex(2, 2, 200, 100, 50)};
        CHECK(Gradient(s.dc, clipped, 2, rect, 1, 0));
        CHECK(ispx(&s, 0, 0, 50, 100, 200, 255));
        CHECK(ispx(&s, 1, 1, 50, 100, 200, 255));
        CHECK(ispx(&s, 2, 2, 0, 0, 0, 0));

        U tri[3] = {0, 1, 2};
        for (int reverse = 0; reverse < 2; reverse++) {
            memset(s.bits, 0, 100);
            V t[3] = {vertex(0, 0, 255, 0, 0), vertex(4, 0, 0, 255, 0), vertex(0, 4, 0, 0, 255)};
            if (reverse) { V tmp = t[1]; t[1] = t[2]; t[2] = tmp; }
            CHECK(Gradient(s.dc, t, 3, tri, 1, 2));
            CHECK(ispx(&s, 0, 0, 0, 0, 255, 255));
            CHECK(ispx(&s, 4, 0, 0, 255, 0, 255));
            CHECK(ispx(&s, 0, 4, 255, 0, 0, 255));
            CHECK(ispx(&s, 1, 1, 63, 63, 127, 255));
            CHECK(ispx(&s, 4, 4, 0, 0, 0, 0));
        }

        V extreme[3] = {vertex(INT_MIN, INT_MIN, 10, 20, 30),
                        vertex(INT_MAX, INT_MIN, 10, 20, 30),
                        vertex(INT_MAX, INT_MAX, 10, 20, 30)};
        CHECK(Gradient(s.dc, extreme, 3, tri, 1, 2));
        CHECK(ispx(&s, 0, 0, 30, 20, 10, 255));
        V corners[2] = {extreme[0], extreme[2]};
        CHECK(Gradient(s.dc, corners, 2, rect, 1, 1));

        /* A bad later primitive must leave the earlier one undrawn. */
        uint8_t before[100];
        memcpy(before, s.bits, sizeof before);
        U bad[4] = {0, 1, 0, 2};
        SetError(0);
        CHECK(!Gradient(s.dc, v, 2, bad, 2, 0));
        CHECK(LastError() == 87);
        CHECK(!memcmp(before, s.bits, sizeof before));
        U badtri[3] = {0, 1, 9};
        CHECK(!Gradient(s.dc, v, 2, badtri, 1, 2));
        CHECK(!Gradient(s.dc, NULL, 2, rect, 1, 0));
        CHECK(!Gradient(s.dc, v, 0, rect, 1, 0));
        CHECK(!Gradient(s.dc, v, 2, NULL, 1, 0));
        CHECK(!Gradient(s.dc, v, 2, rect, 0, 0));
        CHECK(!Gradient(s.dc, v, 2, rect, 1, 3));
        V flat[3] = {vertex(0, 0, 0, 0, 0), vertex(0, 3, 0, 0, 0), vertex(0, 4, 0, 0, 0)};
        CHECK(!Gradient(s.dc, flat, 3, rect, 1, 0));
        CHECK(!Gradient(s.dc, flat, 3, tri, 1, 2));
        CHECK(!memcmp(before, s.bits, sizeof before));

        SetError(0);
        CHECK(!Gradient(NULL, v, 2, rect, 1, 0));
        CHECK(LastError() == 6);
        CHECK(!Gradient(s.bitmap, v, 2, rect, 1, 0));
        CHECK(!Gradient((H)(intptr_t)-1, v, 2, rect, 1, 0));
        drop(&s);
        CHECK(!Gradient(s.dc, v, 2, rect, 1, 0));
    }
}

static void test_alpha(void)
{
    Surface src = make(2, 2, 0), dst = make(4, 4, 1);
    setpx(&src, 0, 0, 10, 20, 30, 255);
    setpx(&src, 1, 0, 0, 0, 0, 0);
    setpx(&src, 0, 1, 64, 32, 0, 128);
    setpx(&src, 1, 1, 100, 100, 100, 100);
    for (int i = 0; i < 16; i++) setpx(&dst, i % 4, i / 4, 200, 100, 50, 255);

    Blend opaque = {0, 0, 255, 0};
    Blend perpixel = {0, 0, 255, 1};
    CHECK(Alpha(dst.dc, 0, 0, 2, 2, src.dc, 0, 0, 2, 2, perpixel));
    CHECK(ispx(&dst, 0, 0, 10, 20, 30, 255));
    CHECK(ispx(&dst, 1, 0, 200, 100, 50, 255));
    CHECK(ispx(&dst, 0, 1, 164, 82, 25, 255));
    CHECK(ispx(&dst, 1, 1, 222, 161, 130, 255));
    CHECK(ispx(&dst, 2, 2, 200, 100, 50, 255));

    CHECK(Alpha(dst.dc, 0, 0, 4, 4, src.dc, 0, 0, 2, 2, opaque));
    CHECK(ispx(&dst, 0, 0, 10, 20, 30, 255));
    CHECK(ispx(&dst, 1, 1, 10, 20, 30, 255));
    CHECK(ispx(&dst, 2, 0, 0, 0, 0, 255));
    CHECK(ispx(&dst, 0, 3, 64, 32, 0, 255));
    CHECK(ispx(&dst, 3, 3, 100, 100, 100, 255));

    Blend half = {0, 0, 128, 0};
    memset(dst.bits, 0, 64);
    CHECK(Alpha(dst.dc, 0, 0, 1, 1, src.dc, 0, 0, 1, 1, half));
    CHECK(ispx(&dst, 0, 0, 5, 10, 15, 128));

    Blend zero = {0, 0, 0, 1};
    uint8_t before[64];
    memcpy(before, dst.bits, 64);
    CHECK(Alpha(dst.dc, 0, 0, 4, 4, src.dc, 0, 0, 2, 2, zero));
    CHECK(!memcmp(before, dst.bits, 64));

    /* Clipping keeps the source offset of the visible part. */
    memset(dst.bits, 0, 64);
    CHECK(Alpha(dst.dc, -1, -1, 2, 2, src.dc, 0, 0, 2, 2, opaque));
    CHECK(ispx(&dst, 0, 0, 100, 100, 100, 255));
    CHECK(ispx(&dst, 1, 0, 0, 0, 0, 0));
    CHECK(Alpha(dst.dc, INT_MIN, INT_MIN, INT_MAX, INT_MAX, src.dc, 0, 0, 2, 2, opaque));
    CHECK(Alpha(dst.dc, INT_MAX, INT_MAX, INT_MAX, INT_MAX, src.dc, 0, 0, 2, 2, opaque));

    memcpy(before, dst.bits, 64);
    SetError(0);
    CHECK(!Alpha(dst.dc, 0, 0, 0, 1, src.dc, 0, 0, 1, 1, opaque));
    CHECK(LastError() == 87);
    CHECK(!Alpha(dst.dc, 0, 0, 1, -1, src.dc, 0, 0, 1, 1, opaque));
    CHECK(!Alpha(dst.dc, 0, 0, 1, 1, src.dc, 0, 0, -1, 1, opaque));
    CHECK(!Alpha(dst.dc, 0, 0, 1, 1, src.dc, 0, 0, 1, 0, opaque));
    CHECK(!Alpha(dst.dc, 0, 0, 1, 1, src.dc, -1, 0, 1, 1, opaque));
    CHECK(!Alpha(dst.dc, 0, 0, 1, 1, src.dc, 0, -1, 1, 1, opaque));
    CHECK(!Alpha(dst.dc, 0, 0, 1, 1, src.dc, 1, 0, 2, 1, opaque));
    CHECK(!Alpha(dst.dc, 0, 0, 1, 1, src.dc, INT_MAX, 0, INT_MAX, 1, opaque));
    Blend bad[] = {{1, 0, 255, 0}, {0, 1, 255, 0}, {0, 0, 255, 2}};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        CHECK(!Alpha(dst.dc, 0, 0, 1, 1, src.dc, 0, 0, 1, 1, bad[i]));
    SetError(0);
    CHECK(!Alpha(NULL, 0, 0, 1, 1, src.dc, 0, 0, 1, 1, opaque));
    CHECK(LastError() == 6);
    CHECK(!Alpha(dst.dc, 0, 0, 1, 1, NULL, 0, 0, 1, 1, opaque));
    CHECK(!Alpha(dst.dc, 0, 0, 1, 1, src.bitmap, 0, 0, 1, 1, opaque));

    setpx(&src, 1, 1, 101, 0, 0, 100);
    CHECK(!Alpha(dst.dc, 0, 0, 2, 2, src.dc, 0, 0, 2, 2, perpixel));
    CHECK(!memcmp(before, dst.bits, 64));

    /* Overlapping copy within one bitmap reads the original pixels. */
    for (int x = 0; x < 4; x++) setpx(&dst, x, 0, (uint8_t)(x + 1), 0, 0, 255);
    CHECK(Alpha(dst.dc, 1, 0, 3, 1, dst.dc, 0, 0, 3, 1, opaque));
    CHECK(ispx(&dst, 0, 0, 1, 0, 0, 255));
    CHECK(ispx(&dst, 1, 0, 1, 0, 0, 255));
    CHECK(ispx(&dst, 2, 0, 2, 0, 0, 255));
    CHECK(ispx(&dst, 3, 0, 3, 0, 0, 255));

    drop(&src);
    CHECK(!Alpha(dst.dc, 0, 0, 1, 1, src.dc, 0, 0, 1, 1, opaque));
    drop(&dst);
}

static void test_objects(void)
{
    void *bits = (void *)(uintptr_t)1;
    Header b = header(2, 2, 1);
    CHECK(!CreateDC_((H)(uintptr_t)0x1234));
    H dc = CreateDC_(NULL), other = CreateDC_(dc);
    CHECK(dc && other && dc != other);

    V v[2] = {vertex(0, 0, 0, 0, 0), vertex(1, 1, 1, 1, 1)};
    U rect[2] = {0, 1};
    CHECK(!Gradient(dc, v, 2, rect, 1, 0));

    CHECK(!CreateDIB(dc, NULL, 0, &bits, NULL, 0) && !bits);
    CHECK(!CreateDIB(dc, &b, 0, NULL, NULL, 0));
    Header bad = b; bad.width = 0;
    CHECK(!CreateDIB(dc, &bad, 0, &bits, NULL, 0));
    bad = b; bad.height = INT_MIN;
    CHECK(!CreateDIB(dc, &bad, 0, &bits, NULL, 0));
    bad = b; bad.bits = 24;
    CHECK(!CreateDIB(dc, &bad, 0, &bits, NULL, 0));
    bad = b; bad.width = INT_MAX; bad.height = INT_MAX;
    CHECK(!CreateDIB(dc, &bad, 0, &bits, NULL, 0));
    CHECK(!CreateDIB(dc, &b, 1, &bits, NULL, 0));
    CHECK(!CreateDIB(dc, &b, 0, &bits, (H)(uintptr_t)1, 0));

    H bm = CreateDIB(dc, &b, 0, &bits, NULL, 0);
    CHECK(bm && bits);
    H original = Select(dc, bm);
    CHECK(original != NULL);
    CHECK(!Select(other, bm));
    CHECK(!DeleteObject_(bm));
    CHECK(!Select(dc, dc));
    CHECK(Select(dc, original) == bm);
    CHECK(Select(other, bm) == original);
    CHECK(DeleteDC_(other));
    CHECK(DeleteObject_(bm));
    CHECK(!DeleteObject_(bm));
    CHECK(!DeleteDC_(other));
    CHECK(DeleteDC_(dc));

    H many[64];
    int n = 0;
    while (n < 64) {
        H h = CreateDC_(NULL);
        if (!h) break;
        many[n++] = h;
    }
    CHECK(n == 64);
    CHECK(!CreateDC_(NULL));
    for (int i = 0; i < n; i++) CHECK(DeleteDC_(many[i]));

    /* Leaving objects allocated checks cleanup when a program exits. */
    (void)make(2, 2, 1);
}

static WINAPI U empty_entry(void) { return 0; }

static void test_delay(void)
{
    static const char *const names[] = {"GradientFill", "AlphaBlend", "TransparentBlt"};
    for (size_t k = 0; k < 3; k++) {
        synth s; build(&s);
        put_str(&s, 0x1200, "msimg32.dll");
        put_str(&s, 0x1602, names[k]);
        put_str(&s, 0x1642, "GradientFill");
        pe_image img; pe_loaded l; char err[256] = "";
        pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                          .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
        CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        if (k == 2) {
            CHECK(rc != 0);
            if (rc == 0) pe_unload(&l);
            continue;
        }
        CHECK(rc == 0);
        if (rc != 0) { fprintf(stderr, "load %s: %s\n", names[k], err); continue; }
        uint64_t a, b;
        memcpy(&a, l.base + IAT, 8);
        memcpy(&b, l.base + ORDINARY_IAT, 8);
        CHECK(a == (uint64_t)(uintptr_t)res("msimg32.dll", names[k]));
        CHECK(a == b);
        CHECK(l.delay_imports_bound == 2 && l.imports_unresolved == 0);
        pe_unload(&l);
    }
}

int main(void)
{
    CreateDC_ = res("gdi32.dll", "CreateCompatibleDC");
    CreateDIB = res("gdi32.dll", "CreateDIBSection");
    Select = res("gdi32.dll", "SelectObject");
    DeleteDC_ = res("gdi32.dll", "DeleteDC");
    DeleteObject_ = res("gdi32.dll", "DeleteObject");
    Gradient = res("msimg32.dll", "GradientFill");
    Alpha = res("msimg32.dll", "AlphaBlend");
    LastError = res("kernel32.dll", "GetLastError");
    SetError = res("kernel32.dll", "SetLastError");

    test_gradients();
    test_alpha();
    test_objects();
    test_delay();

    H (WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    H (WINAPI *GetProc)(H, const char *) = res("kernel32.dll", "GetProcAddress");
    H m = GetModule("MSIMG32.dll");
    CHECK(m && GetProc(m, "AlphaBlend") == (H)(uintptr_t)Alpha);
    CHECK(GetProc(m, "TransparentBlt") == NULL);
    H g = GetModule("gdi32");
    CHECK(g && GetProc(g, "CreateDIBSection") == (H)(uintptr_t)CreateDIB);
    CHECK(win32_resolve("msimg32.dll", NULL, 1, 1) == NULL);

    CHECK(win32_run_exe((void *)(uintptr_t)empty_entry, "") == 0);
    printf("test_win32_msimg32: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
