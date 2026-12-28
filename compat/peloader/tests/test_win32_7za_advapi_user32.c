/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for fail-closed 7za ordinary import shims. */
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
#include <strings.h>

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

static const struct { const char *dll, *name; U expected; } apis[] = {
    {"advapi32.dll", "OpenProcessToken", 0},
    {"advapi32.dll", "SystemFunction036", 0},
    {"advapi32.dll", "GetFileSecurityW", 0},
    {"advapi32.dll", "SetFileSecurityW", 0},
    {"advapi32.dll", "RegOpenKeyExW", 50U},
    {"advapi32.dll", "AdjustTokenPrivileges", 0},
    {"advapi32.dll", "LookupPrivilegeValueW", 0},
    {"advapi32.dll", "RegQueryValueExW", 50U},
    {"advapi32.dll", "RegCloseKey", 50U},
    {"user32.dll", "CharUpperW", 0},
    {"user32.dll", "CharPrevExA", 0}
};
#define NAMES (sizeof apis / sizeof apis[0])

static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);

static void test_calls(void)
{
    void *bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad == MAP_FAILED) { perror("mmap"); exit(1); }
    unsigned char objects[9][66];
    for (size_t j = 0; j < 9; j++) memset(objects[j], (int)(0x40 + j), sizeof objects[j]);
    struct mallinfo2 before = mallinfo2();

    /* Separate buffers, aliased buffers, inaccessible pointers, and null pointers. */
    for (size_t i = 0; i < 4; i++) {
        {
            int (WINAPI *fn)(void * a0, uint32_t a1, void * a2) = res("advapi32.dll", "OpenProcessToken");
            set_error(0);
            CHECK(fn((i == 0 ? (void *)(objects[0] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), i == 1 ? 0U : i == 2 ? UINT32_MAX : 1U, (i == 0 ? (void *)(objects[2] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL)) == 0);
            CHECK(last_error() == 50U);
            for (size_t j = 0; j < 9; j++)
                for (size_t k = 0; k < sizeof objects[j]; k++)
                    CHECK(objects[j][k] == (unsigned char)(0x40 + j));
        }
        {
            uint8_t (WINAPI *fn)(void * a0, uint32_t a1) = res("advapi32.dll", "SystemFunction036");
            set_error(0);
            CHECK(fn((i == 0 ? (void *)(objects[0] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), i == 1 ? 0U : i == 2 ? UINT32_MAX : 1U) == 0);
            CHECK(last_error() == 50U);
            for (size_t j = 0; j < 9; j++)
                for (size_t k = 0; k < sizeof objects[j]; k++)
                    CHECK(objects[j][k] == (unsigned char)(0x40 + j));
        }
        {
            int (WINAPI *fn)(const void * a0, uint32_t a1, void * a2, uint32_t a3, void * a4) = res("advapi32.dll", "GetFileSecurityW");
            set_error(0);
            CHECK(fn((i == 0 ? (void *)(objects[0] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), i == 1 ? 0U : i == 2 ? UINT32_MAX : 1U, (i == 0 ? (void *)(objects[2] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), i == 1 ? 0U : i == 2 ? UINT32_MAX : 1U, (i == 0 ? (void *)(objects[4] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL)) == 0);
            CHECK(last_error() == 50U);
            for (size_t j = 0; j < 9; j++)
                for (size_t k = 0; k < sizeof objects[j]; k++)
                    CHECK(objects[j][k] == (unsigned char)(0x40 + j));
        }
        {
            int (WINAPI *fn)(const void * a0, uint32_t a1, void * a2) = res("advapi32.dll", "SetFileSecurityW");
            set_error(0);
            CHECK(fn((i == 0 ? (void *)(objects[0] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), i == 1 ? 0U : i == 2 ? UINT32_MAX : 1U, (i == 0 ? (void *)(objects[2] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL)) == 0);
            CHECK(last_error() == 50U);
            for (size_t j = 0; j < 9; j++)
                for (size_t k = 0; k < sizeof objects[j]; k++)
                    CHECK(objects[j][k] == (unsigned char)(0x40 + j));
        }
        {
            int32_t (WINAPI *fn)(void * a0, const void * a1, uint32_t a2, uint32_t a3, void * a4) = res("advapi32.dll", "RegOpenKeyExW");
            set_error(0);
            CHECK(fn((i == 0 ? (void *)(objects[0] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), (i == 0 ? (void *)(objects[1] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), i == 1 ? 0U : i == 2 ? UINT32_MAX : 1U, i == 1 ? 0U : i == 2 ? UINT32_MAX : 1U, (i == 0 ? (void *)(objects[4] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL)) == 50);
            CHECK(last_error() == 50U);
            for (size_t j = 0; j < 9; j++)
                for (size_t k = 0; k < sizeof objects[j]; k++)
                    CHECK(objects[j][k] == (unsigned char)(0x40 + j));
        }
        {
            int (WINAPI *fn)(void * a0, int a1, void * a2, uint32_t a3, void * a4, void * a5) = res("advapi32.dll", "AdjustTokenPrivileges");
            set_error(0);
            CHECK(fn((i == 0 ? (void *)(objects[0] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), i == 1 ? 0 : i == 2 ? -1 : 1, (i == 0 ? (void *)(objects[2] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), i == 1 ? 0U : i == 2 ? UINT32_MAX : 1U, (i == 0 ? (void *)(objects[4] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), (i == 0 ? (void *)(objects[5] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL)) == 0);
            CHECK(last_error() == 50U);
            for (size_t j = 0; j < 9; j++)
                for (size_t k = 0; k < sizeof objects[j]; k++)
                    CHECK(objects[j][k] == (unsigned char)(0x40 + j));
        }
        {
            int (WINAPI *fn)(const void * a0, const void * a1, void * a2) = res("advapi32.dll", "LookupPrivilegeValueW");
            set_error(0);
            CHECK(fn((i == 0 ? (void *)(objects[0] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), (i == 0 ? (void *)(objects[1] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), (i == 0 ? (void *)(objects[2] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL)) == 0);
            CHECK(last_error() == 50U);
            for (size_t j = 0; j < 9; j++)
                for (size_t k = 0; k < sizeof objects[j]; k++)
                    CHECK(objects[j][k] == (unsigned char)(0x40 + j));
        }
        {
            int32_t (WINAPI *fn)(void * a0, const void * a1, void * a2, void * a3, void * a4, void * a5) = res("advapi32.dll", "RegQueryValueExW");
            set_error(0);
            CHECK(fn((i == 0 ? (void *)(objects[0] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), (i == 0 ? (void *)(objects[1] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), (i == 0 ? (void *)(objects[2] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), (i == 0 ? (void *)(objects[3] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), (i == 0 ? (void *)(objects[4] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), (i == 0 ? (void *)(objects[5] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL)) == 50);
            CHECK(last_error() == 50U);
            for (size_t j = 0; j < 9; j++)
                for (size_t k = 0; k < sizeof objects[j]; k++)
                    CHECK(objects[j][k] == (unsigned char)(0x40 + j));
        }
        {
            int32_t (WINAPI *fn)(void * a0) = res("advapi32.dll", "RegCloseKey");
            set_error(0);
            CHECK(fn((i == 0 ? (void *)(objects[0] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL)) == 50);
            CHECK(last_error() == 50U);
            for (size_t j = 0; j < 9; j++)
                for (size_t k = 0; k < sizeof objects[j]; k++)
                    CHECK(objects[j][k] == (unsigned char)(0x40 + j));
        }
        {
            void * (WINAPI *fn)(void * a0) = res("user32.dll", "CharUpperW");
            set_error(0);
            CHECK(fn((i == 0 ? (void *)(objects[0] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL)) == NULL);
            CHECK(last_error() == 50U);
            for (size_t j = 0; j < 9; j++)
                for (size_t k = 0; k < sizeof objects[j]; k++)
                    CHECK(objects[j][k] == (unsigned char)(0x40 + j));
        }
        {
            const void * (WINAPI *fn)(uint16_t a0, const void * a1, const void * a2, uint32_t a3) = res("user32.dll", "CharPrevExA");
            set_error(0);
            CHECK(fn((uint16_t)(i == 1 ? 0 : i == 2 ? UINT16_MAX : 1), (i == 0 ? (void *)(objects[1] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), (i == 0 ? (void *)(objects[2] + 1) : i == 1 ? (void *)(objects[0] + 1) : i == 2 ? bad : NULL), i == 1 ? 0U : i == 2 ? UINT32_MAX : 1U) == NULL);
            CHECK(last_error() == 50U);
            for (size_t j = 0; j < 9; j++)
                for (size_t k = 0; k < sizeof objects[j]; k++)
                    CHECK(objects[j][k] == (unsigned char)(0x40 + j));
        }
    }
    {
        void *(WINAPI *upper)(void *) = res("user32.dll", "CharUpperW");
        set_error(0);
        CHECK(upper((void *)(uintptr_t)'a') == NULL);
        CHECK(last_error() == 50U);
    }
    struct mallinfo2 after = mallinfo2();
    CHECK(before.uordblks == after.uordblks && before.hblkhd == after.hblkhd);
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


static void test_ordinary(void)
{
    /* Each named API, an unknown function, and an ordinal import. */
    for (size_t k = 0; k < NAMES + 2; k++) {
        size_t i = k < NAMES ? k : 0;
        synth s; build(&s);
        set_dir(&s, PE_DIR_DELAY_IMPORT, 0, 0);
        set_dir(&s, PE_DIR_BASERELOC, 0, 0);
        char upper[32];
        size_t n = strlen(apis[i].dll);
        for (size_t j = 0; j <= n; j++) upper[j] = (char)toupper((unsigned char)apis[i].dll[j]);
        put_str(&s, 0x1200, upper);
        put_str(&s, 0x1602, apis[i].name);
        if (k == NAMES) put_str(&s, 0x1602, "WcosUnknownFunction");
        if (k == NAMES + 1) put_ptr(&s, 0x1840, 0x8000000000000000ULL | 629);
        w32(at(&s, 0x1a00) + 13, ORDINARY_IAT - (0x1a00 + 17));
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
        uint64_t bound;
        memcpy(&bound, l.base + ORDINARY_IAT, 8);
        CHECK(bound == (uint64_t)(uintptr_t)res(apis[i].dll, apis[i].name));
        CHECK(l.imports_bound == 1 && l.delay_imports_bound == 0 && l.imports_unresolved == 0);
        memset(l.base + 0x1a80, 0x5a, 16);
        set_error(0);
        U result = (U)win32_run_exe(l.base + 0x1a00, "");
        CHECK(result == apis[i].expected);
        CHECK(last_error() == 50U);
        for (size_t j = 0; j < 16; j++) CHECK(l.base[0x1a80 + j] == 0x5a);
        pe_unload(&l);
    }
}

typedef struct {
    int count;
    int matched[NAMES];
    size_t expected;
    int single;
    int missing;
} resolve_ctx;

static int resolve_import(const pe_import *imp, void *ctx)
{
    resolve_ctx *c = ctx;
    void *fn = win32_resolve(imp->dll, imp->name, imp->hint_or_ordinal, imp->by_ordinal);
    c->count++;
    if (!fn) c->missing++;
    if (c->single) {
        if (!c->missing && fn) {
            CHECK(imp->name && strcmp(imp->name, apis[c->expected].name) == 0);
            CHECK(strcasecmp(imp->dll, apis[c->expected].dll) == 0);
            CHECK(fn == res(apis[c->expected].dll, apis[c->expected].name));
        }
    } else if (imp->name) {
        for (size_t i = 0; i < NAMES; i++) {
            if (strcasecmp(imp->dll, apis[i].dll) == 0 && strcmp(imp->name, apis[i].name) == 0) {
                CHECK(fn == res(apis[i].dll, apis[i].name));
                c->matched[i]++;
            }
        }
    }
    return 0;
}

/* PE32 images are parsed and their imports resolved statically; the loader executes only x86-64. */
static void test_pe32(void)
{
    for (size_t i = 0; i < NAMES; i++) {
        for (int mode = 0; mode < 4; mode++) {
            synth s; synth_init(&s, 0);
            int legacy = mode == 1;
            uint32_t add = legacy ? (uint32_t)BASE32 : 0;
            uint8_t *d = at(&s, 0x1000);
            w32(d, legacy ? 0 : 1);
            w32(d + 4, 0x1200 + add);
            w32(d + 8, 0x1300 + add);
            w32(d + 12, IAT + add);
            w32(d + 16, 0x1500 + add);
            char upper[32];
            size_t n = strlen(apis[i].dll);
            for (size_t j = 0; j <= n; j++) upper[j] = (char)toupper((unsigned char)apis[i].dll[j]);
            put_str(&s, 0x1200, upper);
            put_str(&s, 0x1602, mode == 2 ? "WcosUnknownFunction" : apis[i].name);
            uint32_t thunk = 0x1600 + add;
            if (mode == 3) thunk = 0x80000000u | 629u;
            w32(at(&s, 0x1500), thunk);
            w32(at(&s, IAT), (uint32_t)BASE32 + 0x1b00);
            w32(at(&s, IAT + 4), 0xa5a5a5a5u);
            set_dir(&s, PE_DIR_DELAY_IMPORT, 0x1000, 64);

            uint8_t *o = at(&s, 0x1800);
            w32(o, 0x1840);
            w32(o + 12, 0x1200);
            w32(o + 16, ORDINARY_IAT);
            w32(at(&s, 0x1840), mode == 3 ? thunk : 0x1600);
            set_dir(&s, PE_DIR_IMPORT, 0x1800, 40);

            pe_image img; pe_loaded l; char err[256] = "";
            int parsed = pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err);
            CHECK(parsed == 0);
            if (parsed != 0) { fprintf(stderr, "parse: %s\n", err); continue; }
            CHECK(!img.is64 && img.machine == PE_MACHINE_I386);
            for (int kind = 0; kind < 2; kind++) {
                resolve_ctx c = {.expected = i, .single = 1};
                long count = kind == 0 ? pe_foreach_delay_import(&img, resolve_import, &c, err, sizeof err)
                                       : pe_foreach_import(&img, resolve_import, &c, err, sizeof err);
                CHECK(count == 1 && c.count == 1);
                CHECK(c.missing == (mode >= 2 ? 1 : 0));
            }
            pe_load_opts opts = {.force_relocate = 1, .resolve = win32_resolve,
                                 .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
            int rc = pe_load(&img, &opts, &l, err, sizeof err);
            CHECK(rc != 0 && strstr(err, "only x86-64") != NULL);
            if (rc == 0) pe_unload(&l);
        }
    }
}

typedef struct {
    pe_loaded *loaded;
    int matched[NAMES];
} bound_ctx;

static int check_bound(const pe_import *imp, void *ctx)
{
    bound_ctx *c = ctx;
    if (!imp->name) return 0;
    for (size_t i = 0; i < NAMES; i++) {
        if (strcasecmp(imp->dll, apis[i].dll) == 0 && strcmp(imp->name, apis[i].name) == 0) {
            uint64_t bound = 0;
            CHECK((size_t)imp->iat_rva + sizeof bound <= c->loaded->size);
            if ((size_t)imp->iat_rva + sizeof bound <= c->loaded->size)
                memcpy(&bound, c->loaded->base + imp->iat_rva, sizeof bound);
            CHECK(bound == (uint64_t)(uintptr_t)res(apis[i].dll, apis[i].name));
            c->matched[i]++;
        }
    }
    return 0;
}

/* Optional: load an externally supplied x86-64 image, such as 7za.exe, without running it. */
static void test_external(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    CHECK(fseek(f, 0, SEEK_END) == 0);
    long size = ftell(f);
    if (size <= 0) { fclose(f); exit(1); }
    rewind(f);
    uint8_t *data = malloc((size_t)size);
    if (!data) { fclose(f); exit(1); }
    CHECK(fread(data, 1, (size_t)size, f) == (size_t)size);
    fclose(f);
    pe_image img; pe_loaded l; char err[256] = "";
    int parsed = pe_parse(&img, data, (size_t)size, err, sizeof err);
    CHECK(parsed == 0);
    if (parsed == 0) {
        CHECK(img.is64);
        resolve_ctx c = {0};
        long count = pe_foreach_import(&img, resolve_import, &c, err, sizeof err);
        CHECK(count > 0);
        for (size_t i = 0; i < NAMES; i++) CHECK(c.matched[i] == 1);
        pe_load_opts o = {.force_relocate = 1, .lenient = 1, .resolve = win32_resolve,
                          .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        CHECK(rc == 0);
        if (rc == 0) {
            bound_ctx bc = {.loaded = &l};
            CHECK(pe_foreach_import(&img, check_bound, &bc, err, sizeof err) == count);
            for (size_t i = 0; i < NAMES; i++) CHECK(bc.matched[i] == 1);
            pe_unload(&l);
        } else {
            fprintf(stderr, "external load: %s\n", err);
        }
        printf("external PE32+: %ld ordinary imports, %d unresolved\n", count, c.missing);
    }
    free(data);
}

int main(int argc, char **argv)
{
    last_error = res("kernel32.dll", "GetLastError");
    set_error = res("kernel32.dll", "SetLastError");
    H (WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    H (WINAPI *GetModuleW)(const uint16_t *) = res("kernel32.dll", "GetModuleHandleW");
    H (WINAPI *GetProc)(H, const char *) = res("kernel32.dll", "GetProcAddress");

    for (size_t i = 0; i < NAMES; i++) {
        void *p = res(apis[i].dll, apis[i].name);
        H m = GetModule(apis[i].dll);
        CHECK(m != NULL);
        CHECK(m && GetProc(m, apis[i].name) == p);
        uint16_t wide[32] = {0};
        for (size_t j = 0; apis[i].dll[j]; j++) wide[j] = (unsigned char)toupper((unsigned char)apis[i].dll[j]);
        CHECK(GetModuleW(wide) == m);
        CHECK(win32_resolve("gdiplus.dll", apis[i].name, 0, 0) == NULL);
        CHECK(win32_resolve(apis[i].dll, apis[i].name, 629, 1) == NULL);
        CHECK(win32_resolve(apis[i].dll, "WcosUnknownFunction", 0, 0) == NULL);
        for (size_t k = i + 1; k < NAMES; k++)
            CHECK(p != res(apis[k].dll, apis[k].name));
    }
    CHECK(GetModule("advapi32") == GetModule("ADVAPI32.DLL"));
    CHECK(GetModule("user32") == GetModule("USER32.DLL"));
    CHECK(GetModule("advapi32") != GetModule("user32"));

    test_calls();
    test_ordinary();
    test_pe32();
    if (argc == 2) test_external(argv[1]);
    printf("test_win32_7za_advapi_user32: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
