/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for binding delay-load imports; all PE images are generated at test time. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures, checks;
#define CHECK(c)                                                                                  \
    do {                                                                                          \
        checks++;                                                                                 \
        if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); }   \
    } while (0)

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

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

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

static uint64_t slot(const pe_loaded *l, uint32_t rva)
{
    uint64_t v;
    memcpy(&v, l->base + rva, 8);
    return v;
}

static void expect_rejected(synth *s, int lenient, const char *message)
{
    pe_image img;
    pe_loaded l;
    char err[256] = "";
    pe_load_opts o = {.force_relocate = 1, .lenient = lenient, .resolve = win32_resolve,
                      .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
    CHECK(pe_parse(&img, s->buf, sizeof s->buf, err, sizeof err) == 0);
    int rc = pe_load(&img, &o, &l, err, sizeof err);
    CHECK(rc != 0);
    CHECK(strstr(err, message) != NULL);
    if (rc == 0) pe_unload(&l);
    else CHECK(l.base == NULL && l.entry == NULL && l.delay_imports_bound == 0);
    if (rc == 0 || !strstr(err, message))
        fprintf(stderr, "expected rejection containing '%s', got rc=%d err='%s'\n", message, rc, err);
}

static void test_success(void)
{
    for (int reloc = 0; reloc < 2; reloc++) {
        synth s; build(&s);
        pe_image img; pe_loaded l; char err[256] = "";
        pe_load_opts o = {.force_relocate = reloc, .resolve = win32_resolve,
                          .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
        CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        CHECK(rc == 0);
        if (rc != 0) { fprintf(stderr, "load: %s\n", err); continue; }
        void *len = win32_resolve("kernel32.dll", "lstrlenA", 0, 0);
        void *pid = win32_resolve("kernel32.dll", "GetCurrentProcessId", 0, 0);
        CHECK(len != NULL && pid != NULL);
        CHECK(slot(&l, IAT) == (uint64_t)(uintptr_t)len);
        CHECK(slot(&l, IAT) == slot(&l, ORDINARY_IAT));
        CHECK(slot(&l, IAT + 8) == (uint64_t)(uintptr_t)pid);
        CHECK(l.imports_bound == 3 && l.delay_imports_bound == 2 && l.imports_unresolved == 0);
        if (reloc) CHECK(l.delta != 0 && l.relocs_applied == 1);
        CHECK(win32_run_exe(l.entry, "delay-test") == 5);
        pe_unload(&l);
        CHECK(l.base == NULL && l.delay_imports_bound == 0);
    }

    /* Case-insensitive DLL names, delay-only image, and other existing shims. */
    synth s; build(&s);
    set_dir(&s, PE_DIR_IMPORT, 0, 0);
    put_str(&s, 0x1200, "kernel32.DLL");
    pe_image img; pe_loaded l; char err[256] = "";
    pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve, .quiet = 1};
    CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
    int rc = pe_load(&img, &o, &l, err, sizeof err);
    CHECK(rc == 0);
    if (rc == 0) {
        CHECK(l.imports_bound == 2 && l.delay_imports_bound == 2);
        pe_unload(&l);
    }

    /* Legacy address-based descriptors are supported when the base fits in 32 bits. */
    build(&s);
    w64(s.buf + s.opt_off + 24, 0x400000);
    uint8_t *d = at(&s, 0x1000);
    w32(d, 0);
    w32(d + 4, 0x401200); w32(d + 8, 0x401300);
    w32(d + 12, 0x401400); w32(d + 16, 0x401500);
    put_ptr(&s, 0x1500, 0x401600); put_ptr(&s, 0x1508, 0x401640);
    CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
    rc = pe_load(&img, &o, &l, err, sizeof err);
    CHECK(rc == 0);
    if (rc == 0) {
        CHECK(l.delay_imports_bound == 2);
        CHECK(win32_run_exe(l.entry, "legacy") == 5);
        pe_unload(&l);
    }

    /* No delay directory: ordinary imports still work. */
    build(&s);
    set_dir(&s, PE_DIR_DELAY_IMPORT, 0, 0);
    CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
    rc = pe_load(&img, &o, &l, err, sizeof err);
    CHECK(rc == 0);
    if (rc == 0) {
        CHECK(l.imports_bound == 1 && l.delay_imports_bound == 0);
        pe_unload(&l);
    }
}

static void test_unresolved(void)
{
    for (int kind = 0; kind < 4; kind++) {
        synth s; build(&s);
        if (kind == 0) put_str(&s, 0x1642, "NoSuchApi");
        if (kind == 1) put_ptr(&s, 0x1508, (1ull << 63) | 42);
        if (kind == 2) {
            /* A second descriptor for an unavailable DLL. */
            uint8_t *d = at(&s, 0x1020);
            w32(d, 1); w32(d + 4, 0x1220); w32(d + 12, 0x1440); w32(d + 16, 0x1540);
            put_str(&s, 0x1220, "OTHER.dll");
            put_ptr(&s, 0x1540, 0x1600);
            set_dir(&s, PE_DIR_DELAY_IMPORT, 0x1000, 96);
        }
        pe_image img; pe_loaded l; char err[256] = "";
        CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
        pe_load_opts o = {.force_relocate = 1, .resolve = kind == 3 ? NULL : win32_resolve,
                          .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        CHECK(rc != 0);
        CHECK(strstr(err, "unresolved import(s)") != NULL);
        if (rc == 0) pe_unload(&l);
        else CHECK(l.base == NULL && l.entry == NULL);

        o.lenient = 1;
        rc = pe_load(&img, &o, &l, err, sizeof err);
        CHECK(rc == 0);
        if (rc == 0) {
            uint32_t target = kind == 2 ? 0x1440 : IAT + 8;
            CHECK(slot(&l, target) == (uint64_t)(uintptr_t)win32_unimplemented_stub());
            CHECK(l.imports_unresolved == (kind == 3 ? 3 : 1));
            CHECK(l.delay_imports_bound == (kind == 2 ? 3 : 2));
            if (kind != 3)
                CHECK(slot(&l, IAT) == (uint64_t)(uintptr_t)win32_resolve("kernel32.dll", "lstrlenA", 0, 0));
            pe_unload(&l);
        }
        o.unimplemented_stub = NULL;
        rc = pe_load(&img, &o, &l, err, sizeof err);
        CHECK(rc != 0 && strstr(err, "lenient mode requires unimplemented_stub") != NULL);
        if (rc == 0) pe_unload(&l);
        else CHECK(l.base == NULL);
    }

    /* Mixed ordinary and delay failures are both counted. */
    synth s; build(&s);
    put_str(&s, 0x1642, "NoSuchApi");
    put_ptr(&s, 0x1848, 0x1680);
    w16(at(&s, 0x1680), 0); put_str(&s, 0x1682, "AnotherMissingApi");
    expect_rejected(&s, 0, "2 unresolved import(s)");
}

static void test_malformed(void)
{
    for (int lenient = 0; lenient < 2; lenient++) {
        synth s;
        build(&s); set_dir(&s, PE_DIR_DELAY_IMPORT, 0x3000, 64);
        expect_rejected(&s, lenient, "delay import descriptor");

        build(&s); set_dir(&s, PE_DIR_DELAY_IMPORT, 0x1000, 0);
        expect_rejected(&s, lenient, "inconsistent delay import directory");

        build(&s); set_dir(&s, PE_DIR_DELAY_IMPORT, 0, 64);
        expect_rejected(&s, lenient, "inconsistent delay import directory");

        build(&s); w32(at(&s, 0x1000) + 16, 0);
        expect_rejected(&s, lenient, "no name table");

        build(&s); w32(at(&s, 0x1000) + 4, 0x3000);
        expect_rejected(&s, lenient, "bad DLL name");

        build(&s); put_ptr(&s, 0x1500, 0x3000);
        expect_rejected(&s, lenient, "bad hint/name");

        const uint32_t bad_iats[] = {0, 0x100, 0x1ffc, 0x2000, 0x3000, 0xfffffffcu};
        for (size_t i = 0; i < sizeof bad_iats / sizeof bad_iats[0]; i++) {
            build(&s); w32(at(&s, 0x1000) + 12, bad_iats[i]);
            expect_rejected(&s, lenient, "delay");
        }

        /* Unresolved entries with invalid slots must also fail. */
        build(&s); put_str(&s, 0x1642, "NoSuchApi");
        w32(at(&s, 0x1000) + 12, 0x3000);
        expect_rejected(&s, lenient, "delay import IAT slot");

        /* A valid first descriptor followed by an unreadable terminator. */
        build(&s);
        memmove(at(&s, 0x1fe0), at(&s, 0x1000), 32);
        set_dir(&s, PE_DIR_DELAY_IMPORT, 0x1fe0, 32);
        expect_rejected(&s, lenient, "delay import descriptor");
    }
}

static int emit(synth *s, const char *dir, const char *name)
{
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f) return 1;
    size_t n = fwrite(s->buf, 1, sizeof s->buf, f);
    int rc = fclose(f);
    return n == sizeof s->buf && rc == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--emit") == 0) {
        synth s; build(&s);
        int rc = emit(&s, argv[2], "good.exe");
        put_str(&s, 0x1602, "NoSuchApi");
        rc |= emit(&s, argv[2], "missing.exe");
        build(&s); w32(at(&s, 0x1000) + 12, 0x3000);
        rc |= emit(&s, argv[2], "malformed.exe");
        return rc;
    }
    test_success();
    test_unresolved();
    test_malformed();
    printf("test_delay_binding: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
