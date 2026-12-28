/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for working MSVCRT standard streams. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <unistd.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
static int checks, failures, diag = 2;
#define CHECK(c) do { checks++; if (!(c)) { failures++; dprintf(diag, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static void *res(const char *dll, const char *name)
{
    void *p = win32_resolve(dll, name, 0, 0);
    if (!p) { dprintf(diag, "missing export %s!%s\n", dll, name); exit(1); }
    return p;
}

enum { IOB, FFLUSH, FPUTC, FPUTS, FGETC, TERMINATOR, GET_ERROR, SET_ERROR, EXIT_PROCESS, NAMES };
static const char *const names[NAMES] = {
    "_iob", "fflush", "fputc", "fputs", "fgetc", NULL, "GetLastError", "SetLastError", "ExitProcess"
};
static const char *dll_for(int i) { return i < TERMINATOR ? "msvcrt.dll" : "kernel32.dll"; }

static unsigned char *iob;
static int (WINAPI *flush_)(void *);
static int (WINAPI *putc_)(int, void *);
static int (WINAPI *puts_)(const char *, void *);
static int (WINAPI *getc_)(void *);
static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);

static void *stream(int i) { return iob + i * 48; }
static int field(int i, int offset)
{
    int32_t v;
    memcpy(&v, iob + i * 48 + offset, sizeof v);
    return v;
}

static const unsigned char input[] = {'A', 0, 0x80, 0xff, 0x1a, '\r', '\n'};
static int saved[3];
static FILE *files[3];

static void fatal(const char *s) { dprintf(diag, "%s failed\n", s); exit(1); }

static void begin(const void *data, size_t n)
{
    fflush(NULL);
    for (int i = 0; i < 3; i++) {
        files[i] = tmpfile();
        if (!files[i]) fatal("tmpfile");
        saved[i] = fcntl(i, F_DUPFD_CLOEXEC, 10);
        if (saved[i] < 0) fatal("fcntl");
    }
    if (n && write(fileno(files[0]), data, n) != (ssize_t)n) fatal("write input");
    if (lseek(fileno(files[0]), 0, SEEK_SET) < 0) fatal("lseek");
    for (int i = 0; i < 3; i++)
        if (dup2(fileno(files[i]), i) < 0) fatal("dup2");
}

static void content(int i, const void *expected, size_t n)
{
    unsigned char buf[2048];
    off_t size = lseek(fileno(files[i]), 0, SEEK_END);
    ssize_t got = pread(fileno(files[i]), buf, sizeof buf, 0);
    CHECK(size == (off_t)n);
    CHECK(got == (ssize_t)n && n <= sizeof buf);
    if (got == (ssize_t)n && n <= sizeof buf) CHECK(memcmp(buf, expected, n) == 0);
}

static void end(void)
{
    for (int i = 0; i < 3; i++) {
        if (dup2(saved[i], i) < 0) fatal("restore");
        close(saved[i]);
        fclose(files[i]);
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

static void epilogue(synth *s) { OP(0x48, 0x83, 0xc4, 0x20, 0x5b, 0xc3); }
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
#define IO ((int64_t)IAT - (int64_t)DATA)
#define ST(i) ((arg){1, (uint64_t)IO, (uint32_t)((i) * 48)})
#define C1(fn, a) call(s, fn, a, Z, Z, Z)
#define C2(fn, a, b) call(s, fn, a, b, Z, Z)

static void field_check(synth *s, int i, int offset, int value)
{
    OP(0x4c, 0x8b, 0x93); e32(s, (uint32_t)IO);
    OP(0x41, 0x81, 0xba); e32(s, (uint32_t)(i * 48 + offset)); e32(s, (uint32_t)value);
    require(s, EQ);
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
    w32(d + 32, 0x1060);
    w32(d + 36, IAT + GET_ERROR * 8);
    put_str(s, 0x1040, "MSVCRT.dll");
    put_str(s, 0x1060, "KERNEL32.dll");
    for (uint32_t i = 0; i < NAMES; i++) {
        if (i == TERMINATOR) continue;
        uint32_t name = 0x1200 + i * 0x20;
        put_str(s, name + 2, names[i]);
        put_ptr(s, ILT + i * 8, name);
        put_ptr(s, IAT + i * 8, name);
    }
    set_dir(s, 1, 0x1000, 60);
    put_str(s, DATA + 0x20, "stdout message\r\n");
    put_str(s, DATA + 0x60, "stderr message");
    OP(0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8d, 0x1d);
    e32(s, DATA - (CODE + pc + 4));

    for (int i = 0; i < 3; i++) {
        field_check(s, i, 0x1c, i);
        field_check(s, i, 0x18, (i == 0 ? 1 : 2) | 4);
    }
    C1(SET_ERROR, V(1234));
    C2(FPUTS, L(0x20), ST(1)); expect(s, 0);
    C2(FPUTS, L(0x60), ST(2)); expect(s, 0);
    C2(FPUTS, L(0x90), ST(1)); expect(s, 0);
    C2(FPUTC, V(0x1ff), ST(1)); expect(s, 255);
    C2(FPUTC, V(0), ST(2)); expect(s, 0);

    /* Copy every input byte to both output streams until end-of-file. */
    uint32_t loop = pc;
    C1(FGETC, ST(0));
    OP(0x89, 0x83); e32(s, 0x100);
    OP(0x83, 0xf8, 0xff);
    OP(0x0f, 0x84);
    uint32_t done = pc; e32(s, 0);
    C2(FPUTC, S(0x100), ST(1));
    C2(FPUTC, S(0x100), ST(2));
    OP(0xe9); e32(s, loop - (pc + 4));
    w32(at(s, CODE + done), pc - (done + 4));

    field_check(s, 0, 0x18, 1 | 4 | 0x10);
    C1(FGETC, ST(0)); expect(s, -1);
    for (int i = 0; i < 3; i++) { C1(FFLUSH, ST(i)); expect(s, 0); }
    C1(FFLUSH, Z); expect(s, 0);
    field_check(s, 0, 0x18, 1 | 4 | 0x10);
    expect_error(s, 1234);

    const arg bad[] = {
        Z, V(1), ST(3), ST(19), ST(20),
        {1, (uint64_t)IO, 1}, {1, (uint64_t)IO, 49}
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        int error = i == 0 ? 87 : 6;
        C2(FPUTC, V('X'), bad[i]); expect(s, -1); expect_error(s, error);
        C2(FPUTS, L(0x20), bad[i]); expect(s, -1); expect_error(s, error);
        C1(FGETC, bad[i]); expect(s, -1); expect_error(s, error);
        if (i != 0) { C1(FFLUSH, bad[i]); expect(s, -1); expect_error(s, error); }
    }
    C2(FPUTC, V('X'), ST(0)); expect(s, -1); expect_error(s, 6);
    C2(FPUTS, L(0x20), ST(0)); expect(s, -1); expect_error(s, 6);
    C1(FGETC, ST(1)); expect(s, -1); expect_error(s, 6);
    C1(FGETC, ST(2)); expect(s, -1); expect_error(s, 6);
    C2(FPUTS, Z, ST(1)); expect(s, -1); expect_error(s, 87);
    field_check(s, 0, 0x18, 1 | 4 | 0x10 | 0x20);
    field_check(s, 1, 0x18, 2 | 4 | 0x20);
    field_check(s, 2, 0x18, 2 | 4 | 0x20);

    if (use_exit) C1(EXIT_PROCESS, V(7));
    OP(0x31, 0xc0);
    epilogue(s);
    w32(s->buf + s->opt_off + 16, CODE);
    w32(s->buf + s->opt_off + 240 + 36, 0xE0000060u);
}

static void run_image(synth *s, int mode, const void *data, size_t n)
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
    begin(data, n);
    int result = win32_run_exe(l.entry, "");
    CHECK(result == (mode == 1 ? 7 : 0));
    if (result != (mode == 1 ? 7 : 0)) dprintf(diag, "synthetic program returned %d\n", result);
    unsigned char out[512], errs[512];
    size_t a = 0, b = 0;
    memcpy(out, "stdout message\r\n", 16); a = 16; out[a++] = 255;
    memcpy(errs, "stderr message", 14); b = 14; errs[b++] = 0;
    if (n) {
        memcpy(out + a, data, n); memcpy(errs + b, data, n);
        a += n; b += n;
    }
    content(0, data, n);
    content(1, out, a);
    content(2, errs, b);
    end();
    for (int i = 0; i < 3; i++) CHECK(field(i, 0x18) == ((i == 0 ? 1 : 2) | 4));
    pe_unload(&l);
}

static void test_direct(void)
{
    unsigned char all[256];
    for (int i = 0; i < 256; i++) all[i] = (unsigned char)i;
    begin(all, sizeof all);
    set_error(4321);
    for (int i = 0; i < 256; i++) {
        int c = getc_(stream(0));
        CHECK(c == i);
        CHECK(putc_(i, stream(1)) == i);
        CHECK(putc_(i + 256, stream(2)) == i);
    }
    CHECK(last_error() == 4321);
    CHECK(getc_(stream(0)) == -1);
    CHECK(field(0, 0x18) & 0x10);
    CHECK(flush_(stream(0)) == 0);
    CHECK(getc_(stream(0)) == -1);
    content(1, all, sizeof all);
    content(2, all, sizeof all);
    end();

    /* Reset indicators by running an empty synthetic program later in main. */
}

static void test_failures(void)
{
    begin(NULL, 0);
    close(0);
    CHECK(getc_(stream(0)) == -1);
    CHECK(last_error() == 6);
    CHECK(field(0, 0x18) & 0x20);
    CHECK(!(field(0, 0x18) & 0x10));

    close(1);
    CHECK(putc_('a', stream(1)) == -1);
    CHECK(last_error() == 6);
    CHECK(puts_("abc", stream(1)) == -1);
    CHECK(flush_(stream(1)) == -1);
    CHECK(flush_(NULL) == -1);
    CHECK(field(1, 0x18) & 0x20);
    CHECK(puts_("still working", stream(2)) == 0);
    content(2, "still working", 13);
    end();

    begin(NULL, 0);
    int p[2];
    if (pipe(p) != 0) fatal("pipe");
    close(p[0]);
    CHECK(dup2(p[1], 2) == 2);
    close(p[1]);
    struct sigaction before, after_signal;
    sigaction(SIGPIPE, NULL, &before);
    CHECK(puts_("broken", stream(2)) == -1);
    CHECK(last_error() == 109);
    CHECK(putc_('x', stream(2)) == -1);
    CHECK(last_error() == 109);
    sigaction(SIGPIPE, NULL, &after_signal);
    CHECK(before.sa_handler == after_signal.sa_handler);
    CHECK(field(2, 0x18) & 0x20);
    close(2);
    CHECK(flush_(stream(2)) == -1);
    CHECK(flush_(NULL) == -1);
    end();
}

typedef struct { pe_loaded *loaded; int matched[NAMES]; } external_ctx;

static int check_external(const pe_import *imp, void *ctx)
{
    external_ctx *c = ctx;
    for (int i = 0; i < TERMINATOR; i++) {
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
    diag = fcntl(2, F_DUPFD_CLOEXEC, 10);
    if (diag < 0) return 1;
    iob = res("msvcrt.dll", "_iob");
    flush_ = res("msvcrt.dll", "fflush");
    putc_ = res("msvcrt.dll", "fputc");
    puts_ = res("msvcrt.dll", "fputs");
    getc_ = res("msvcrt.dll", "fgetc");
    last_error = res("kernel32.dll", "GetLastError");
    set_error = res("kernel32.dll", "SetLastError");

    void *(WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    void *(WINAPI *GetProc)(void *, const char *) = res("kernel32.dll", "GetProcAddress");
    void *m = GetModule("msvcrt.dll");
    CHECK(m != NULL);
    for (int i = 0; i < TERMINATOR; i++) {
        void *p = res("msvcrt.dll", names[i]);
        CHECK(win32_resolve("MSVCRT.DLL", names[i], 0, 0) == p);
        CHECK(m && GetProc(m, names[i]) == p);
        CHECK(win32_resolve("kernel32.dll", names[i], 0, 0) == NULL);
        for (int j = i + 1; j < TERMINATOR; j++) CHECK(p != res("msvcrt.dll", names[j]));
    }
    CHECK(win32_resolve("msvcrt.dll", "FGETC", 0, 0) == NULL);

    build(&s, 0);
    run_image(&s, 0, input, sizeof input);
    run_image(&s, 0, "", 0);
    if (argc == 3 && !strcmp(argv[1], "--emit")) {
        FILE *f = fopen(argv[2], "wb");
        if (!f) { perror(argv[2]); exit(1); }
        CHECK(fwrite(s.buf, 1, sizeof s.buf, f) == sizeof s.buf);
        CHECK(fclose(f) == 0);
    }
    put_str(&s, 0x1202, "WcosUnknown");
    run_image(&s, 2, NULL, 0);
    build(&s, 1);
    run_image(&s, 1, input, sizeof input);

    test_direct();
    run_image(&s, 1, input, sizeof input);
    test_failures();
    build(&s, 0);
    run_image(&s, 0, input, sizeof input);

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
    printf("test_win32_msvcrt_stdio: %d checks, %d failures\n", checks, failures);
    close(diag);
    return failures ? 1 : 0;
}
