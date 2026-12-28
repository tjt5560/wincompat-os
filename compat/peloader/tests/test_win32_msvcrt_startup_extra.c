/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for MSVCRT initial environment, startup settings and file descriptors. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/wait.h>
#include <unistd.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
extern char **environ;
static int checks, failures, diag = 2;
#define CHECK(c) do { checks++; if (!(c)) { failures++; dprintf(diag, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
static void fatal(const char *s) { dprintf(diag, "%s failed\n", s); exit(1); }

static void *res(const char *dll, const char *name)
{
    void *p = win32_resolve(dll, name, 0, 0);
    if (!p) { dprintf(diag, "missing export %s!%s\n", dll, name); exit(1); }
    return p;
}

enum { INITENV, SETMATH, COMMODE, FMODE, APPTYPE, ISATTY, OSFHANDLE,
       GETARGS, STRCMP, TERMINATOR, STDHANDLE, WRITEFILE, EXIT_PROCESS, NAMES };
static const char *const names[NAMES] = {
    "__initenv", "__setusermatherr", "_commode", "_fmode", "__set_app_type",
    "_isatty", "_get_osfhandle", "__getmainargs", "strcmp", NULL,
    "GetStdHandle", "WriteFile", "ExitProcess"
};
static const char *dll_for(int i) { return i < TERMINATOR ? "msvcrt.dll" : "kernel32.dll"; }

typedef int (WINAPI *math_fn)(void *);
static char ***initenv;
static int32_t *commode, *fmode;
static void (WINAPI *setmath)(math_fn);
static void (WINAPI *apptype)(int);
static int (WINAPI *isatty_)(int);
static intptr_t (WINAPI *osfhandle)(int);
static int (WINAPI *getargs)(int *, char ***, char ***, int, void *);
static void *(WINAPI *stdhandle)(U);
static int (WINAPI *writefile)(void *, const void *, U, U *, void *);
static int (WINAPI *readfile)(void *, void *, U, U *, void *);
static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);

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
static void put_str(synth *s, uint32_t rva, const char *str) { memcpy(at(s, rva), str, strlen(str) + 1); }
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

static void epilogue(synth *s) { OP(0x48, 0x83, 0xc4, 0x30, 0x5b, 0xc3); }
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
#define IO ((int64_t)IAT - (int64_t)DATA + IOB * 8)
#define ST(i) ((arg){1, (uint64_t)IO, (uint32_t)((i) * 48)})
#define C1(fn, a) call(s, fn, a, Z, Z, Z)
#define C2(fn, a, b) call(s, fn, a, b, Z, Z)

#define INIT1 0x4000u
#define INIT2 0x4200u
#define EXIT1 0x4400u
#define EXIT2 0x4600u
#define EXIT3 0x4800u
#define EXIT4 0x4a00u

#define STR_NEWLINE 0x100
#define STR_ENV 0x110
#define STR_INIT1 0x140
#define STR_INIT2 0x160
#define STR_MAIN 0x180
#define STR_EXIT1 0x1a0
#define STR_EXIT2 0x1c0
#define STR_EXIT3 0x1e0
#define STR_EXIT4 0x200

static void memop(synth *s, uint8_t rex, uint8_t opcode, uint8_t modrm, uint32_t offset)
{
    OP(rex, opcode, modrm);
    e32(s, offset);
}
static void store_rax(synth *s, uint32_t o) { memop(s, 0x48, 0x89, 0x83, o); }
static void load_rax(synth *s, uint32_t o) { memop(s, 0x48, 0x8b, 0x83, o); }
static void load_r10(synth *s, uint32_t o) { memop(s, 0x4c, 0x8b, 0x93, o); }
static void store_r10(synth *s, uint32_t o) { memop(s, 0x4c, 0x89, 0x93, o); }
static uint32_t branch(synth *s, uint8_t condition)
{
    OP(0x0f, condition);
    uint32_t p = pc;
    e32(s, 0);
    return p;
}
static void patch(synth *s, uint32_t p) { w32(at(s, CODE + p), pc - (p + 4)); }
static void jump(synth *s, uint32_t target)
{
    e8(s, 0xe9);
    e32(s, target - (pc + 4));
}
static void prologue(synth *s)
{
    OP(0x53, 0x48, 0x83, 0xec, 0x30, 0x48, 0x8d, 0x1d);
    e32(s, DATA - (CODE + pc + 4));
}

static void nonzero(synth *s) { OP(0x48, 0x85, 0xc0); require(s, NE); }
static uint32_t iat_off(int i) { return (uint32_t)((int)IAT - (int)DATA + i * 8); }

static void build(synth *s, int mode)
{
    synth_init(s, 1);
    pc = 0; check_id = 0;
    uint8_t *d = at(s, 0x1000);
    w32(d, ILT); w32(d + 12, 0x1040); w32(d + 16, IAT);
    w32(d + 20, ILT + STDHANDLE * 8);
    w32(d + 32, 0x1060);
    w32(d + 36, IAT + STDHANDLE * 8);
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
    put_str(s, DATA + 0x100, "WCOS_STARTUP_TEST=present");
    put_str(s, DATA + 0x140, "crt startup ok\n");

    prologue(s);
    /* Data imports point directly to the exported variables. */
    load_rax(s, iat_off(FMODE));
    OP(0x8b, 0x00); expect(s, 0x4000);
    load_rax(s, iat_off(COMMODE));
    OP(0x8b, 0x00); expect(s, 0);
    load_rax(s, iat_off(FMODE));
    OP(0xc7, 0x00); e32(s, 0x8000);
    load_rax(s, iat_off(COMMODE));
    OP(0xc7, 0x00); e32(s, 0x4000);

    load_rax(s, iat_off(INITENV));
    OP(0x48, 0x8b, 0x00); nonzero(s); store_rax(s, 0x20);
    uint32_t loop = pc;
    load_r10(s, 0x20);
    OP(0x4d, 0x8b, 0x12); /* mov r10, [r10] */
    OP(0x4d, 0x85, 0xd2); require(s, NE);
    store_r10(s, 0x28);
    C2(STRCMP, S(0x28), L(0x100));
    OP(0x85, 0xc0);
    uint32_t done = branch(s, EQ);
    memop(s, 0x48, 0x83, 0x83, 0x20); e8(s, 8);
    jump(s, loop);
    patch(s, done);

    call(s, GETARGS, L(0), L(8), L(16), Z); expect(s, 0);
    C1(SETMATH, L(0x4000 - (int)DATA));
    C1(SETMATH, Z);
    C1(APPTYPE, V(1));
    C1(ISATTY, V(1));
    OP(0x83, 0xf8, 0x01); /* cmp eax, 1 */
    require(s, 0x86);     /* jbe */
    C1(OSFHANDLE, V(1)); store_rax(s, 0x30);
    C1(STDHANDLE, V((uint32_t)-11));
    memop(s, 0x48, 0x3b, 0x83, 0x30); require(s, EQ);
    OP(0x48, 0xc7, 0x44, 0x24, 0x20); e32(s, 0);
    call(s, WRITEFILE, S(0x30), L(0x140), V(15), L(0x38)); expect(s, 1);
    C1(OSFHANDLE, V(99));
    OP(0x48, 0x83, 0xf8, 0xff); require(s, EQ);
    C1(ISATTY, V(99)); expect(s, 0);
    if (mode) C1(EXIT_PROCESS, V(23));
    OP(0x31, 0xc0);
    epilogue(s);

    pc = 0x4000 - CODE;
    OP(0x31, 0xc0, 0xc3);
    w32(s->buf + s->opt_off + 16, CODE);
    w32(s->buf + s->opt_off + 240 + 36, 0xE0000060u);
}

static void run_image(synth *s, int mode, int missing)
{
    pe_image img; pe_loaded l; char err[256] = "";
    int parsed = pe_parse(&img, s->buf, sizeof s->buf, err, sizeof err);
    CHECK(parsed == 0);
    if (parsed) { dprintf(diag, "parse: %s\n", err); return; }
    pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                      .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
    int rc = pe_load(&img, &o, &l, err, sizeof err);
    if (missing) {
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
    int result = win32_run_exe(l.entry, "app");
    CHECK(result == (mode ? 23 : 0));
    if (result != (mode ? 23 : 0)) dprintf(diag, "synthetic program returned %d\n", result);
    CHECK(*fmode == 0x4000 && *commode == 0);
    CHECK(*initenv == NULL);
    pe_unload(&l);
}

static int WINAPI math_a(void *p) { (void)p; return 1; }
static int WINAPI math_b(void *p) { (void)p; return 0; }

static void check_env(char **actual, char **expected)
{
    CHECK(actual != NULL);
    if (!actual) return;
    size_t i = 0;
    for (; expected && expected[i]; i++) {
        CHECK(actual[i] != NULL);
        if (!actual[i]) return;
        CHECK(!strcmp(actual[i], expected[i]));
        CHECK(actual[i] != expected[i]);
    }
    CHECK(actual[i] == NULL);
}

static void check_defaults(void)
{
    CHECK(*fmode == 0x4000);
    CHECK(*commode == 0);
    check_env(*initenv, environ);
}

static int direct_mode;
static void WINAPI exit_callback(void)
{
    check_env(*initenv, environ);
    CHECK(*fmode == 0x8000);
}

static WINAPI U direct_entry(void)
{
    check_defaults();
    int argc = 0;
    char **argv = NULL, **envp = NULL;
    char **initial = *initenv;
    CHECK(getargs(&argc, &argv, &envp, 0, NULL) == 0);
    check_env(envp, environ);
    CHECK(*initenv == initial);
    *fmode = 0x8000;
    *commode = 0x4000;
    setmath(math_a);
    setmath(math_b);
    setmath(NULL);
    set_error(0);
    for (int i = 0; i <= 2; i++) apptype(i);
    CHECK(last_error() == 0);
    apptype(3); CHECK(last_error() == 87);
    set_error(0);
    apptype(-1); CHECK(last_error() == 87);

    static char *changed[] = {"CHANGED=yes", NULL};
    char **saved = environ;
    environ = changed;
    CHECK(getargs(&argc, &argv, &envp, 0, NULL) == 0);
    check_env(envp, changed);
    CHECK(*initenv == initial);
    environ = saved;
    check_env(*initenv, saved);

    if (direct_mode == 1) {
        void *(WINAPI *onexit_)(void *) = res("msvcrt.dll", "_onexit");
        void (WINAPI *exit_)(int) = res("msvcrt.dll", "exit");
        CHECK(onexit_((void *)exit_callback) == (void *)exit_callback);
        exit_(31);
    }
    if (direct_mode == 2) {
        void (WINAPI *exit_)(U) = res("kernel32.dll", "ExitProcess");
        exit_(32);
    }
    return 0;
}

static WINAPI U reset_entry(void)
{
    check_defaults();
    return 0;
}

static void test_descriptors(void)
{
    int saved[3];
    for (int i = 0; i < 3; i++) {
        saved[i] = fcntl(i, F_DUPFD_CLOEXEC, 10);
        if (saved[i] < 0) fatal("duplicate standard descriptor");
    }
    int in[2], out[2];
    if (pipe(in) || pipe(out)) fatal("pipe");
    FILE *err = tmpfile();
    if (!err) fatal("tmpfile");
    CHECK(dup2(in[0], 0) == 0);
    CHECK(dup2(out[1], 1) == 1);
    CHECK(dup2(fileno(err), 2) == 2);

    for (int i = 0; i < 3; i++) {
        set_error(1234);
        errno = EDOM;
        CHECK(isatty_(i) == 0);
        CHECK(osfhandle(i) == (intptr_t)stdhandle((U)(-10 - i)));
        CHECK(last_error() == 1234);
        CHECK(errno == EDOM);
    }
    U n = 0;
    char buf[8] = {0};
    CHECK(write(in[1], "abc", 3) == 3);
    CHECK(readfile((void *)osfhandle(0), buf, 3, &n, NULL) == 1 && n == 3 && !memcmp(buf, "abc", 3));
    CHECK(writefile((void *)osfhandle(1), "xyz", 3, &n, NULL) == 1 && n == 3);
    memset(buf, 0, sizeof buf);
    CHECK(read(out[0], buf, 3) == 3 && !memcmp(buf, "xyz", 3));
    CHECK(writefile((void *)osfhandle(2), "err", 3, &n, NULL) == 1 && n == 3);
    CHECK(pread(fileno(err), buf, 3, 0) == 3 && !memcmp(buf, "err", 3));

    const int invalid[] = {-2, -1, 3, 64, INT_MIN, INT_MAX, in[1]};
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
        set_error(0);
        CHECK(isatty_(invalid[i]) == 0 && last_error() == 6);
        set_error(0);
        CHECK(osfhandle(invalid[i]) == -1 && last_error() == 6);
    }

    int master = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(master >= 0);
    if (master >= 0) {
        CHECK(grantpt(master) == 0);
        CHECK(unlockpt(master) == 0);
        char name[128];
        int rc = ptsname_r(master, name, sizeof name);
        CHECK(rc == 0);
        if (!rc) {
            int slave = open(name, O_RDWR | O_NOCTTY);
            CHECK(slave >= 0);
            if (slave >= 0) {
                for (int i = 0; i < 3; i++) {
                    CHECK(dup2(slave, i) == i);
                    CHECK(isatty_(i) == 1);
                    CHECK(osfhandle(i) == (intptr_t)stdhandle((U)(-10 - i)));
                }
                close(slave);
            }
        }
        close(master);
    }

    for (int i = 0; i < 3; i++) {
        close(i);
        set_error(1234);
        CHECK(osfhandle(i) == -2 && last_error() == 1234);
        CHECK(isatty_(i) == 0 && last_error() == 6);
    }
    for (int i = 0; i < 3; i++) {
        CHECK(dup2(saved[i], i) == i);
        close(saved[i]);
    }
    close(in[0]); close(in[1]); close(out[0]); close(out[1]);
    fclose(err);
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
    static char *small_env[] = {"WCOS_STARTUP_TEST=present", "OTHER=value", NULL};
    static char *empty_env[] = {NULL};
    char **original_env = environ;
    environ = small_env;

    initenv = res("msvcrt.dll", "__initenv");
    commode = res("msvcrt.dll", "_commode");
    fmode = res("msvcrt.dll", "_fmode");
    setmath = res("msvcrt.dll", "__setusermatherr");
    apptype = res("msvcrt.dll", "__set_app_type");
    isatty_ = res("msvcrt.dll", "_isatty");
    osfhandle = res("msvcrt.dll", "_get_osfhandle");
    getargs = res("msvcrt.dll", "__getmainargs");
    stdhandle = res("kernel32.dll", "GetStdHandle");
    writefile = res("kernel32.dll", "WriteFile");
    readfile = res("kernel32.dll", "ReadFile");
    last_error = res("kernel32.dll", "GetLastError");
    set_error = res("kernel32.dll", "SetLastError");

    void *(WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    void *(WINAPI *GetProc)(void *, const char *) = res("kernel32.dll", "GetProcAddress");
    void *m = GetModule("msvcrt.dll");
    CHECK(m != NULL);
    for (int i = 0; i < GETARGS; i++) {
        void *p = res("msvcrt.dll", names[i]);
        CHECK(win32_resolve("MSVCRT.DLL", names[i], 0, 0) == p);
        CHECK(m && GetProc(m, names[i]) == p);
        CHECK(win32_resolve("kernel32.dll", names[i], 0, 0) == NULL);
        for (int j = i + 1; j < GETARGS; j++) CHECK(p != res("msvcrt.dll", names[j]));
    }
    CHECK(win32_resolve("msvcrt.dll", "_FMODE", 0, 0) == NULL);

    check_defaults();
    for (direct_mode = 0; direct_mode < 3; direct_mode++) {
        const int expected[] = {0, 31, 32};
        CHECK(win32_run_exe((void *)direct_entry, "app") == expected[direct_mode]);
        CHECK(*fmode == 0x4000 && *commode == 0 && *initenv == NULL);
    }
    environ = empty_env;
    CHECK(win32_run_exe((void *)reset_entry, "app") == 0);
    environ = NULL;
    CHECK(win32_run_exe((void *)reset_entry, "app") == 0);
    environ = small_env;

    test_descriptors();
    for (int mode = 0; mode < 2; mode++) {
        build(&s, mode);
        run_image(&s, mode, 0);
    }
    build(&s, 1);
    if (argc == 3 && !strcmp(argv[1], "--emit")) {
        FILE *f = fopen(argv[2], "wb");
        if (!f) { perror(argv[2]); exit(1); }
        CHECK(fwrite(s.buf, 1, sizeof s.buf, f) == sizeof s.buf);
        CHECK(fclose(f) == 0);
    }
    put_str(&s, 0x1202, "WcosUnknown");
    run_image(&s, 0, 1);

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
    environ = original_env;
    printf("test_win32_msvcrt_startup_extra: %d checks, %d failures\n", checks, failures);
    close(diag);
    return failures ? 1 : 0;
}
