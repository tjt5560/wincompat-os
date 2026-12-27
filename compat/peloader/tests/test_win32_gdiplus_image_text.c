/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for fail-closed GDI+ image and text shims. */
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
#include <unistd.h>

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
    {"gdiplus.dll", "GdipGetImageGraphicsContext"},
    {"gdiplus.dll", "GdipMeasureString"},
    {"gdiplus.dll", "GdipWindingModeOutline"},
    {"gdiplus.dll", "GdipAddPathRectangleI"},
    {"gdiplus.dll", "GdipGetDC"},
    {"gdiplus.dll", "GdipReleaseDC"},
    {"gdiplus.dll", "GdipCreateHBITMAPFromBitmap"},
    {"gdiplus.dll", "GdipSaveImageToFile"},
    {"gdiplus.dll", "GdipMeasureCharacterRanges"},
    {"gdiplus.dll", "GdipImageRotateFlip"}
};
#define NAMES (sizeof apis / sizeof apis[0])

static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);

#define NOTIMPL 6

static void test_calls(void)
{
    void *bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad == MAP_FAILED) { perror("mmap"); exit(1); }
    unsigned char objects[9][18];
    struct mallinfo2 before = mallinfo2();

    /* Mode 0: separate buffers. Mode 1: inaccessible inputs.
       Mode 2: all pointers null. Modes 3-11: one output null, the others writable. */
    for (size_t i = 0; i < 12; i++) {
        {
            int32_t (WINAPI *fn)(void * a0, void ** a1) = res("gdiplus.dll", "GdipGetImageGraphicsContext");
            for (size_t j = 0; j < 9; j++) memset(objects[j], (int)(0x40 + j), sizeof objects[j]);
            set_error(0);
            CHECK(fn((i == 2 ? NULL : i == 1 ? bad : (void *)(objects[0] + 1)), (i == 2 || i == 4 ? NULL : (void *)(objects[1] + 1))) == NOTIMPL);
            CHECK(last_error() == 50U);
            for (size_t k = 0; k < sizeof objects[0]; k++)
                CHECK(objects[0][k] == (unsigned char)(0x40 + 0));
            for (size_t k = 0; k < sizeof objects[1]; k++)
                CHECK(objects[1][k] == ((i != 2 && i != 4 && k >= 1 && k <= 8) ? 0 : (unsigned char)(0x40 + 1)));
        }
        {
            int32_t (WINAPI *fn)(void * a0, const void * a1, int32_t a2, const void * a3, const void * a4, const void * a5, float * a6, int32_t * a7, int32_t * a8) = res("gdiplus.dll", "GdipMeasureString");
            for (size_t j = 0; j < 9; j++) memset(objects[j], (int)(0x40 + j), sizeof objects[j]);
            set_error(0);
            CHECK(fn((i == 2 ? NULL : i == 1 ? bad : (void *)(objects[0] + 1)), (i == 2 ? NULL : i == 1 ? bad : (void *)(objects[1] + 1)), i == 2 ? 0 : i == 1 ? -1 : 1, (i == 2 ? NULL : i == 1 ? bad : (void *)(objects[3] + 1)), (i == 2 ? NULL : i == 1 ? bad : (void *)(objects[4] + 1)), (i == 2 ? NULL : i == 1 ? bad : (void *)(objects[5] + 1)), (i == 2 || i == 9 ? NULL : (void *)(objects[6] + 1)), (i == 2 || i == 10 ? NULL : (void *)(objects[7] + 1)), (i == 2 || i == 11 ? NULL : (void *)(objects[8] + 1))) == NOTIMPL);
            CHECK(last_error() == 50U);
            for (size_t k = 0; k < sizeof objects[0]; k++)
                CHECK(objects[0][k] == (unsigned char)(0x40 + 0));
            for (size_t k = 0; k < sizeof objects[1]; k++)
                CHECK(objects[1][k] == (unsigned char)(0x40 + 1));
            for (size_t k = 0; k < sizeof objects[2]; k++)
                CHECK(objects[2][k] == (unsigned char)(0x40 + 2));
            for (size_t k = 0; k < sizeof objects[3]; k++)
                CHECK(objects[3][k] == (unsigned char)(0x40 + 3));
            for (size_t k = 0; k < sizeof objects[4]; k++)
                CHECK(objects[4][k] == (unsigned char)(0x40 + 4));
            for (size_t k = 0; k < sizeof objects[5]; k++)
                CHECK(objects[5][k] == (unsigned char)(0x40 + 5));
            for (size_t k = 0; k < sizeof objects[6]; k++)
                CHECK(objects[6][k] == ((i != 2 && i != 9 && k >= 1 && k <= 16) ? 0 : (unsigned char)(0x40 + 6)));
            for (size_t k = 0; k < sizeof objects[7]; k++)
                CHECK(objects[7][k] == ((i != 2 && i != 10 && k >= 1 && k <= 4) ? 0 : (unsigned char)(0x40 + 7)));
            for (size_t k = 0; k < sizeof objects[8]; k++)
                CHECK(objects[8][k] == ((i != 2 && i != 11 && k >= 1 && k <= 4) ? 0 : (unsigned char)(0x40 + 8)));
        }
        {
            int32_t (WINAPI *fn)(void * a0, void * a1, float a2) = res("gdiplus.dll", "GdipWindingModeOutline");
            for (size_t j = 0; j < 9; j++) memset(objects[j], (int)(0x40 + j), sizeof objects[j]);
            set_error(0);
            CHECK(fn((i == 2 ? NULL : i == 1 ? bad : (void *)(objects[0] + 1)), (i == 2 ? NULL : i == 1 ? bad : (void *)(objects[1] + 1)), i == 2 ? 0.0f : i == 1 ? -1.0f : 0.25f) == NOTIMPL);
            CHECK(last_error() == 50U);
            for (size_t k = 0; k < sizeof objects[0]; k++)
                CHECK(objects[0][k] == (unsigned char)(0x40 + 0));
            for (size_t k = 0; k < sizeof objects[1]; k++)
                CHECK(objects[1][k] == (unsigned char)(0x40 + 1));
            for (size_t k = 0; k < sizeof objects[2]; k++)
                CHECK(objects[2][k] == (unsigned char)(0x40 + 2));
        }
        {
            int32_t (WINAPI *fn)(void * a0, int32_t a1, int32_t a2, int32_t a3, int32_t a4) = res("gdiplus.dll", "GdipAddPathRectangleI");
            for (size_t j = 0; j < 9; j++) memset(objects[j], (int)(0x40 + j), sizeof objects[j]);
            set_error(0);
            CHECK(fn((i == 2 ? NULL : i == 1 ? bad : (void *)(objects[0] + 1)), i == 2 ? 0 : i == 1 ? -1 : 1, i == 2 ? 0 : i == 1 ? -1 : 1, i == 2 ? 0 : i == 1 ? -1 : 1, i == 2 ? 0 : i == 1 ? -1 : 1) == NOTIMPL);
            CHECK(last_error() == 50U);
            for (size_t k = 0; k < sizeof objects[0]; k++)
                CHECK(objects[0][k] == (unsigned char)(0x40 + 0));
            for (size_t k = 0; k < sizeof objects[1]; k++)
                CHECK(objects[1][k] == (unsigned char)(0x40 + 1));
            for (size_t k = 0; k < sizeof objects[2]; k++)
                CHECK(objects[2][k] == (unsigned char)(0x40 + 2));
            for (size_t k = 0; k < sizeof objects[3]; k++)
                CHECK(objects[3][k] == (unsigned char)(0x40 + 3));
            for (size_t k = 0; k < sizeof objects[4]; k++)
                CHECK(objects[4][k] == (unsigned char)(0x40 + 4));
        }
        {
            int32_t (WINAPI *fn)(void * a0, void ** a1) = res("gdiplus.dll", "GdipGetDC");
            for (size_t j = 0; j < 9; j++) memset(objects[j], (int)(0x40 + j), sizeof objects[j]);
            set_error(0);
            CHECK(fn((i == 2 ? NULL : i == 1 ? bad : (void *)(objects[0] + 1)), (i == 2 || i == 4 ? NULL : (void *)(objects[1] + 1))) == NOTIMPL);
            CHECK(last_error() == 50U);
            for (size_t k = 0; k < sizeof objects[0]; k++)
                CHECK(objects[0][k] == (unsigned char)(0x40 + 0));
            for (size_t k = 0; k < sizeof objects[1]; k++)
                CHECK(objects[1][k] == ((i != 2 && i != 4 && k >= 1 && k <= 8) ? 0 : (unsigned char)(0x40 + 1)));
        }
        {
            int32_t (WINAPI *fn)(void * a0, void * a1) = res("gdiplus.dll", "GdipReleaseDC");
            for (size_t j = 0; j < 9; j++) memset(objects[j], (int)(0x40 + j), sizeof objects[j]);
            set_error(0);
            CHECK(fn((i == 2 ? NULL : i == 1 ? bad : (void *)(objects[0] + 1)), (i == 2 ? NULL : i == 1 ? bad : (void *)(objects[1] + 1))) == NOTIMPL);
            CHECK(last_error() == 50U);
            for (size_t k = 0; k < sizeof objects[0]; k++)
                CHECK(objects[0][k] == (unsigned char)(0x40 + 0));
            for (size_t k = 0; k < sizeof objects[1]; k++)
                CHECK(objects[1][k] == (unsigned char)(0x40 + 1));
        }
        {
            int32_t (WINAPI *fn)(void * a0, void ** a1, uint32_t a2) = res("gdiplus.dll", "GdipCreateHBITMAPFromBitmap");
            for (size_t j = 0; j < 9; j++) memset(objects[j], (int)(0x40 + j), sizeof objects[j]);
            set_error(0);
            CHECK(fn((i == 2 ? NULL : i == 1 ? bad : (void *)(objects[0] + 1)), (i == 2 || i == 4 ? NULL : (void *)(objects[1] + 1)), i == 2 ? 0U : i == 1 ? UINT32_MAX : 0xff000000U) == NOTIMPL);
            CHECK(last_error() == 50U);
            for (size_t k = 0; k < sizeof objects[0]; k++)
                CHECK(objects[0][k] == (unsigned char)(0x40 + 0));
            for (size_t k = 0; k < sizeof objects[1]; k++)
                CHECK(objects[1][k] == ((i != 2 && i != 4 && k >= 1 && k <= 8) ? 0 : (unsigned char)(0x40 + 1)));
            for (size_t k = 0; k < sizeof objects[2]; k++)
                CHECK(objects[2][k] == (unsigned char)(0x40 + 2));
        }
        {
            int32_t (WINAPI *fn)(void * a0, const void * a1, const void * a2, const void * a3) = res("gdiplus.dll", "GdipSaveImageToFile");
            for (size_t j = 0; j < 9; j++) memset(objects[j], (int)(0x40 + j), sizeof objects[j]);
            set_error(0);
            CHECK(fn((i == 2 ? NULL : i == 1 ? bad : (void *)(objects[0] + 1)), (i == 2 ? NULL : i == 1 ? bad : (void *)(objects[1] + 1)), (i == 2 ? NULL : i == 1 ? bad : (void *)(objects[2] + 1)), (i == 2 ? NULL : i == 1 ? bad : (void *)(objects[3] + 1))) == NOTIMPL);
            CHECK(last_error() == 50U);
            for (size_t k = 0; k < sizeof objects[0]; k++)
                CHECK(objects[0][k] == (unsigned char)(0x40 + 0));
            for (size_t k = 0; k < sizeof objects[1]; k++)
                CHECK(objects[1][k] == (unsigned char)(0x40 + 1));
            for (size_t k = 0; k < sizeof objects[2]; k++)
                CHECK(objects[2][k] == (unsigned char)(0x40 + 2));
            for (size_t k = 0; k < sizeof objects[3]; k++)
                CHECK(objects[3][k] == (unsigned char)(0x40 + 3));
        }
        {
            int32_t (WINAPI *fn)(void * a0, const void * a1, int32_t a2, const void * a3, const void * a4, const void * a5, int32_t a6, void ** a7) = res("gdiplus.dll", "GdipMeasureCharacterRanges");
            for (size_t j = 0; j < 9; j++) memset(objects[j], (int)(0x40 + j), sizeof objects[j]);
            set_error(0);
            CHECK(fn((i == 2 ? NULL : i == 1 ? bad : (void *)(objects[0] + 1)), (i == 2 ? NULL : i == 1 ? bad : (void *)(objects[1] + 1)), i == 2 ? 0 : i == 1 ? -1 : 1, (i == 2 ? NULL : i == 1 ? bad : (void *)(objects[3] + 1)), (i == 2 ? NULL : i == 1 ? bad : (void *)(objects[4] + 1)), (i == 2 ? NULL : i == 1 ? bad : (void *)(objects[5] + 1)), i == 2 ? 0 : i == 1 ? -1 : 1, (i == 2 || i == 10 ? NULL : (void *)(objects[7] + 1))) == NOTIMPL);
            CHECK(last_error() == 50U);
            for (size_t k = 0; k < sizeof objects[0]; k++)
                CHECK(objects[0][k] == (unsigned char)(0x40 + 0));
            for (size_t k = 0; k < sizeof objects[1]; k++)
                CHECK(objects[1][k] == (unsigned char)(0x40 + 1));
            for (size_t k = 0; k < sizeof objects[2]; k++)
                CHECK(objects[2][k] == (unsigned char)(0x40 + 2));
            for (size_t k = 0; k < sizeof objects[3]; k++)
                CHECK(objects[3][k] == (unsigned char)(0x40 + 3));
            for (size_t k = 0; k < sizeof objects[4]; k++)
                CHECK(objects[4][k] == (unsigned char)(0x40 + 4));
            for (size_t k = 0; k < sizeof objects[5]; k++)
                CHECK(objects[5][k] == (unsigned char)(0x40 + 5));
            for (size_t k = 0; k < sizeof objects[6]; k++)
                CHECK(objects[6][k] == (unsigned char)(0x40 + 6));
            for (size_t k = 0; k < sizeof objects[7]; k++)
                CHECK(objects[7][k] == (unsigned char)(0x40 + 7));
        }
        {
            int32_t (WINAPI *fn)(void * a0, int32_t a1) = res("gdiplus.dll", "GdipImageRotateFlip");
            for (size_t j = 0; j < 9; j++) memset(objects[j], (int)(0x40 + j), sizeof objects[j]);
            set_error(0);
            CHECK(fn((i == 2 ? NULL : i == 1 ? bad : (void *)(objects[0] + 1)), i == 2 ? 0 : i == 1 ? -1 : 1) == NOTIMPL);
            CHECK(last_error() == 50U);
            for (size_t k = 0; k < sizeof objects[0]; k++)
                CHECK(objects[0][k] == (unsigned char)(0x40 + 0));
            for (size_t k = 0; k < sizeof objects[1]; k++)
                CHECK(objects[1][k] == (unsigned char)(0x40 + 1));
        }
    }
    {
        int32_t (WINAPI *measure)(void *, const void *, int32_t, const void *, const void *, const void *, float *, int32_t *, int32_t *) =
            res("gdiplus.dll", "GdipMeasureString");
        unsigned char box[16];
        int32_t a = 7, b = 8;
        memset(box, 0x5a, sizeof box);
        CHECK(measure(bad, bad, -1, bad, bad, bad, (float *)box, &a, &a) == NOTIMPL);
        CHECK(a == 0 && b == 8);
        for (size_t k = 0; k < sizeof box; k++) CHECK(box[k] == 0);
        a = 3;
        memset(box, 0x5a, sizeof box);
        CHECK(measure(bad, bad, -1, bad, bad, bad, (float *)box, (int32_t *)box, (int32_t *)(box + 12)) == NOTIMPL);
        for (size_t k = 0; k < sizeof box; k++) CHECK(box[k] == 0);
        CHECK(a == 3);
    }
    struct mallinfo2 after = mallinfo2();
    CHECK(before.uordblks == after.uordblks && before.hblkhd == after.hblkhd);
    munmap(bad, 4096);
}

static void test_save_files(void)
{
    int32_t (WINAPI *save)(void *, const void *, const void *, const void *) =
        res("gdiplus.dll", "GdipSaveImageToFile");
    char dir[] = "/tmp/wcos-gdiplus-save-XXXXXX";
    if (!mkdtemp(dir)) { perror("mkdtemp"); exit(1); }
    char existing[128], missing[128];
    snprintf(existing, sizeof existing, "%s/existing.png", dir);
    snprintf(missing, sizeof missing, "%s/missing.png", dir);
    FILE *f = fopen(existing, "wb");
    if (!f) { perror("fopen"); exit(1); }
    CHECK(fwrite("original", 1, 8, f) == 8);
    fclose(f);
    const char *paths[] = {existing, missing};
    for (size_t i = 0; i < 2; i++) {
        uint16_t wide[128] = {0};
        for (size_t k = 0; paths[i][k]; k++) wide[k] = (unsigned char)paths[i][k];
        set_error(0);
        CHECK(save(NULL, wide, NULL, NULL) == NOTIMPL);
        CHECK(last_error() == 50U);
    }
    f = fopen(existing, "rb");
    CHECK(f != NULL);
    if (f) {
        char data[16] = {0};
        size_t n = fread(data, 1, sizeof data, f);
        CHECK(n == 8 && memcmp(data, "original", 8) == 0);
        fclose(f);
    }
    CHECK(access(missing, F_OK) != 0);
    unlink(existing);
    unlink(missing);
    rmdir(dir);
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
    /* Pass the first argument and set all remaining arguments to zero. */
    const uint8_t code[] = {
        0x48, 0x83, 0xec, 0x48, 0x48, 0x8d, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x31, 0xd2, 0x45, 0x31, 0xc0,
        0x45, 0x31, 0xc9, 0x48, 0xc7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00, 0x48, 0xc7, 0x44, 0x24,
        0x28, 0x00, 0x00, 0x00, 0x00, 0x48, 0xc7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00, 0x00, 0x48, 0xc7,
        0x44, 0x24, 0x38, 0x00, 0x00, 0x00, 0x00, 0x48, 0xc7, 0x44, 0x24, 0x40, 0x00, 0x00, 0x00, 0x00,
        0xff, 0x15, 0x00, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x48, 0xc3,
    };
    memcpy(c, code, sizeof code);
    w32(c + 7, 0x1a80 - (0x1a00 + 11));
    w32(c + 66, IAT - (0x1a00 + 70));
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
        if (k == NAMES) put_str(&s, 0x1602, "GdipDrawEllipse");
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

        /* Execute a bound call whose first argument is an existing object. */
        {
            memset(l.base + 0x1a80, 0x5a, 16);
            set_error(0);
            CHECK((U)win32_run_exe(l.base + 0x1a00, "") == NOTIMPL);
            CHECK(last_error() == 50U);
            for (size_t j = 0; j < 16; j++) CHECK(l.base[0x1a80 + j] == 0x5a);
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
    const char *deferred[] = {"GdipDrawEllipse", "GdipFillEllipse", "GdipDrawArc",
        "GdipFillRectangle", "GdipDrawBezier", "GdipDeleteUnknown", "gdiplusstartup", ""};
    for (size_t i = 0; i < sizeof deferred / sizeof deferred[0]; i++) {
        CHECK(win32_resolve("gdiplus.dll", deferred[i], 0, 0) == NULL);
        CHECK(GetProc(m, deferred[i]) == NULL);
    }
    CHECK(win32_resolve("gdiplus.dll", NULL, 629, 1) == NULL);
    CHECK(win32_resolve(NULL, "GdiplusStartup", 0, 0) == NULL);
    CHECK(win32_resolve("", "GdiplusStartup", 0, 0) == NULL);

    test_calls();
    test_save_files();
    test_delay();
    printf("test_win32_gdiplus_image_text: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
