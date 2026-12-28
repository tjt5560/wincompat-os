/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for working MSVCRT startup and exit functions. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/wait.h>
#include <unistd.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
typedef void (WINAPI *callback)(void);
static int checks, failures, diag = 2;
#define CHECK(c) do { checks++; if (!(c)) { failures++; dprintf(diag, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
static void fatal(const char *s) { dprintf(diag, "%s failed\n", s); exit(1); }

static void *res(const char *dll, const char *name)
{
    void *p = win32_resolve(dll, name, 0, 0);
    if (!p) { dprintf(diag, "missing export %s!%s\n", dll, name); exit(1); }
    return p;
}

enum { GETARGS, INITTERM, ONEXIT, EXIT, QUICK, FPUTS, IOB, MALLOC, STRCMP,
       TERMINATOR, GET_ERROR, SET_ERROR, EXIT_PROCESS, NAMES };
static const char *const names[NAMES] = {
    "__getmainargs", "_initterm", "_onexit", "exit", "_exit", "fputs", "_iob",
    "malloc", "strcmp", NULL, "GetLastError", "SetLastError", "ExitProcess"
};
static const char *dll_for(int i) { return i < TERMINATOR ? "msvcrt.dll" : "kernel32.dll"; }

static int (WINAPI *getargs)(int *, char ***, char ***, int, void *);
static void (WINAPI *initterm)(callback *, callback *);
static callback (WINAPI *onexit_)(callback);
static void (WINAPI *exit_)(int);
static void (WINAPI *quick_)(int);
static void *(WINAPI *alloc_)(uint64_t);
static U (WINAPI *last_error)(void);

void __real_free(void *p);
void __wrap_free(void *p);
int __real_fflush(FILE *f);
int __wrap_fflush(FILE *f);

static void *watched[256];
static int freed[256], watched_count;
static int flush_stdout, flush_stderr;

void __wrap_free(void *p)
{
    if (p) {
        for (int i = 0; i < watched_count; i++)
            if (watched[i] == p && !freed[i]) freed[i] = 1;
    }
    __real_free(p);
}

int __wrap_fflush(FILE *f)
{
    if (f == stdout) flush_stdout++;
    if (f == stderr) flush_stderr++;
    return __real_fflush(f);
}

static void watch(void *p)
{
    if (!p) fatal("allocation");
    if (watched_count == 256) fatal("watch capacity");
    watched[watched_count] = p;
    freed[watched_count++] = 0;
}

static void check_freed(void)
{
    for (int i = 0; i < watched_count; i++) CHECK(freed[i]);
    watched_count = 0;
}

static int saved[2];
static FILE *files[2];

static void begin(void)
{
    fflush(NULL);
    for (int i = 0; i < 2; i++) {
        files[i] = tmpfile();
        if (!files[i]) fatal("tmpfile");
        saved[i] = fcntl(i + 1, F_DUPFD_CLOEXEC, 10);
        if (saved[i] < 0 || dup2(fileno(files[i]), i + 1) < 0) fatal("redirect");
    }
}

static void content(int i, const char *expected)
{
    char buf[4096];
    ssize_t n = pread(fileno(files[i - 1]), buf, sizeof buf - 1, 0);
    if (n < 0) fatal("read");
    buf[n] = 0;
    CHECK(strcmp(buf, expected) == 0);
    if (strcmp(buf, expected)) dprintf(diag, "stream %d: got [%s], expected [%s]\n", i, buf, expected);
}

static void end(void)
{
    fflush(NULL);
    for (int i = 0; i < 2; i++) {
        if (dup2(saved[i], i + 1) < 0) fatal("restore");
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
static void address(synth *s, uint32_t rva, uint32_t o)
{
    memop(s, 0x48, 0x8d, 0x83, rva - DATA);
    store_rax(s, o);
}
static void zero(synth *s, uint32_t o)
{
    memop(s, 0x48, 0xc7, 0x83, o);
    e32(s, 0);
}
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
static void print(synth *s, int str, int stream)
{
    C2(FPUTS, L(str), ST(stream));
    expect(s, 0);
}
static void allocate(synth *s)
{
    C1(MALLOC, V(64));
    OP(0x48, 0x85, 0xc0);
    require(s, NE);
    store_rax(s, 0x18);
}
static void register_cb(synth *s, uint32_t rva)
{
    address(s, rva, 0x38);
    C1(ONEXIT, S(0x38));
    memop(s, 0x48, 0x3b, 0x83, 0x38);
    require(s, EQ);
}
static void get_args(synth *s, int wildcards)
{
    address(s, DATA + 0x80, 0x38);
    load_rax(s, 0x38);
    OP(0x48, 0x89, 0x44, 0x24, 0x20);
    call(s, GETARGS, L(0), L(8), L(0x10), V(wildcards));
    expect(s, 0);
}

static void make_callback(synth *s, uint32_t rva, int str, int stream, uint32_t next)
{
    pc = rva - CODE;
    prologue(s);
    print(s, str, stream);
    allocate(s);
    if (next) register_cb(s, next);
    epilogue(s);
}

/* Modes: 0 normal exit, 1 immediate exit, 2 return, 3 ExitProcess. */
static void build(synth *s, int mode, int wildcards)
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

    put_str(s, DATA + STR_NEWLINE, "\n");
    put_str(s, DATA + STR_ENV, "WCOS_STARTUP_TEST=present");
    put_str(s, DATA + STR_INIT1, "init1\n");
    put_str(s, DATA + STR_INIT2, "init2\n");
    put_str(s, DATA + STR_MAIN, "main\n");
    put_str(s, DATA + STR_EXIT1, "exit1\n");
    put_str(s, DATA + STR_EXIT2, "exit2\n");
    put_str(s, DATA + STR_EXIT3, "exit3\n");
    put_str(s, DATA + STR_EXIT4, "exit4\n");

    make_callback(s, INIT1, STR_INIT1, 1, 0);
    make_callback(s, INIT2, STR_INIT2, 1, 0);
    make_callback(s, EXIT1, STR_EXIT1, 1, 0);
    make_callback(s, EXIT2, STR_EXIT2, 1, 0);
    make_callback(s, EXIT3, STR_EXIT3, 2, EXIT4);
    make_callback(s, EXIT4, STR_EXIT4, 1, 0);

    pc = 0;
    prologue(s);
    C1(SET_ERROR, V(4321));
    get_args(s, wildcards);
    C1(GET_ERROR, Z); expect(s, 4321);

    /* Print every argument and verify the terminating null pointer. */
    zero(s, 0x20);
    uint32_t loop = pc;
    load_rax(s, 0x20);
    memop(s, 0x48, 0x63, 0x8b, 0); /* movsxd rcx, dword [rbx] */
    OP(0x48, 0x39, 0xc8);         /* cmp rax, rcx */
    uint32_t done = branch(s, EQ);
    load_r10(s, 8);
    OP(0x4d, 0x8b, 0x14, 0xc2);   /* mov r10, [r10 + rax*8] */
    store_r10(s, 0x28);
    C2(FPUTS, S(0x28), ST(1)); expect(s, 0);
    print(s, STR_NEWLINE, 1);
    memop(s, 0x48, 0xff, 0x83, 0x20);
    jump(s, loop);
    patch(s, done);
    load_r10(s, 8);
    OP(0x4d, 0x8b, 0x14, 0xc2);
    OP(0x4d, 0x85, 0xd2);
    require(s, EQ);

    load_rax(s, 0x10);
    store_rax(s, 0x30);
    loop = pc;
    load_r10(s, 0x30);
    OP(0x4d, 0x8b, 0x12);         /* mov r10, [r10] */
    OP(0x4d, 0x85, 0xd2);
    require(s, NE);
    store_r10(s, 0x28);
    C2(STRCMP, S(0x28), L(STR_ENV));
    OP(0x85, 0xc0);               /* test eax, eax */
    done = branch(s, EQ);
    memop(s, 0x48, 0x83, 0x83, 0x30); e8(s, 8);
    jump(s, loop);
    patch(s, done);
    C2(FPUTS, S(0x28), ST(2)); expect(s, 0);
    print(s, STR_NEWLINE, 2);

    address(s, INIT1, 0x40);
    zero(s, 0x48);
    address(s, INIT2, 0x50);
    zero(s, 0x58);
    C2(INITTERM, L(0x40), L(0x60));
    C2(INITTERM, Z, Z);
    allocate(s);
    register_cb(s, EXIT1);
    register_cb(s, EXIT2);
    register_cb(s, EXIT3);
    print(s, STR_MAIN, 1);
    if (mode == 0) C1(EXIT, V(23));
    else if (mode == 1) C1(QUICK, V(29));
    else if (mode == 3) C1(EXIT_PROCESS, V(31));
    OP(0x31, 0xc0);
    epilogue(s);
    if (pc >= INIT1 - CODE) fatal("overlapping synthetic code");
    w32(s->buf + s->opt_off + 16, CODE);
    w32(s->buf + s->opt_off + 240 + 36, 0xE0000060u);
}

static void run_image(synth *s, int mode, const char *cmdline, const char *args, int missing)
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
    begin();
    int result = win32_run_exe(l.entry, cmdline);
    const int expected_codes[] = {23, 29, 0, 31};
    CHECK(result == expected_codes[mode]);
    if (result != expected_codes[mode]) dprintf(diag, "synthetic program returned %d\n", result);
    char out[2048];
    snprintf(out, sizeof out, "%sinit1\ninit2\nmain\n%s", args,
             mode == 0 ? "exit4\nexit2\nexit1\n" : "");
    content(1, out);
    content(2, mode == 0 ? "WCOS_STARTUP_TEST=present\nexit3\n" : "WCOS_STARTUP_TEST=present\n");
    end();
    pe_unload(&l);
}

static const char *const *expected_args;
static int expected_argc, direct_mode, wildcard_mode;
static char sequence[256];
static size_t sequence_len;

static void record(char c)
{
    if (sequence_len + 1 >= sizeof sequence) fatal("sequence");
    sequence[sequence_len++] = c;
    sequence[sequence_len] = 0;
}
static void WINAPI cb_a(void) { record('A'); watch(alloc_(32)); }
static void WINAPI cb_b(void) { record('B'); }
static void WINAPI cb_c(void)
{
    record('C');
    CHECK(onexit_(cb_b) == cb_b);
}
static void WINAPI cb_exit(void) { record('X'); exit_(41); }
static void WINAPI cb_quick(void) { record('Q'); quick_(42); }
static void WINAPI cb_flush(void)
{
    record('F');
    fputs("buffered stdout", stdout);
    fputs("buffered stderr", stderr);
}

static WINAPI U direct_entry(void)
{
    int argc = -1;
    char **argv = NULL, **envp = NULL;
    CHECK(getargs(NULL, &argv, &envp, 0, NULL) == -1);
    CHECK(last_error() == 87);
    CHECK(getargs(&argc, NULL, &envp, 0, NULL) == -1);
    CHECK(getargs(&argc, &argv, NULL, 0, NULL) == -1);
    CHECK(argc == -1 && argv == NULL && envp == NULL);

    int rc = getargs(&argc, &argv, &envp, wildcard_mode, NULL);
    CHECK(rc == 0);
    if (rc) return 99;
    CHECK(argc == expected_argc);
    watch(argv);
    for (int i = 0; i < argc; i++) {
        CHECK(argv[i] != NULL);
        if (argv[i]) {
            if (i < expected_argc) {
                CHECK(strcmp(argv[i], expected_args[i]) == 0);
                if (strcmp(argv[i], expected_args[i]))
                    dprintf(diag, "arg %d: got [%s], expected [%s]\n", i, argv[i], expected_args[i]);
            }
            watch(argv[i]);
        }
    }
    CHECK(argv[argc] == NULL);
    watch(envp);
    int found = 0;
    for (int i = 0; envp[i]; i++) {
        watch(envp[i]);
        if (!strcmp(envp[i], "WCOS_STARTUP_TEST=present")) found++;
    }
    CHECK(found == 1);

    int argc2 = 0;
    char **argv2 = NULL, **env2 = NULL;
    CHECK(getargs(&argc2, &argv2, &env2, wildcard_mode, NULL) == 0);
    CHECK(argc2 == argc && argv2 != argv);
    if (argv2) {
        watch(argv2);
        for (int i = 0; i < argc2; i++) watch(argv2[i]);
    }
    if (env2) {
        watch(env2);
        for (int i = 0; env2[i]; i++) watch(env2[i]);
    }

    CHECK(onexit_(NULL) == NULL);
    CHECK(last_error() == 87);
    initterm(NULL, NULL);
    callback table[] = {cb_b, NULL};
    initterm(table, table + 2);
    CHECK(strcmp(sequence, "B") == 0);
    sequence_len = 0; sequence[0] = 0;
    initterm(table + 1, table);
    CHECK(last_error() == 87);

    CHECK(onexit_(cb_a) == cb_a);
    CHECK(onexit_(cb_b) == cb_b);
    CHECK(onexit_(cb_c) == cb_c);
    watch(alloc_(128));
    if (direct_mode == 1) quick_(29);
    if (direct_mode == 2) return 0;
    if (direct_mode == 3) CHECK(onexit_(cb_exit) == cb_exit);
    if (direct_mode == 4) CHECK(onexit_(cb_quick) == cb_quick);
    if (direct_mode == 5) CHECK(onexit_(cb_flush) == cb_flush);
    exit_(23);
    return 99;
}

static void direct(const char *cmdline, const char *const *args, int n, int wildcards, int mode)
{
    expected_args = args;
    expected_argc = n;
    wildcard_mode = wildcards;
    direct_mode = mode;
    sequence_len = 0; sequence[0] = 0;
    begin();
    char outbuf[256], errbuf[256];
    if (mode == 5) {
        CHECK(setvbuf(stdout, outbuf, _IOFBF, sizeof outbuf) == 0);
        CHECK(setvbuf(stderr, errbuf, _IOFBF, sizeof errbuf) == 0);
    }
    flush_stdout = flush_stderr = 0;
    int result = win32_run_exe((void *)direct_entry, cmdline);
    const int codes[] = {23, 29, 0, 41, 42, 23};
    CHECK(result == codes[mode]);
    const char *expected = mode == 1 || mode == 2 ? "" :
                           mode == 3 ? "XCBBA" :
                           mode == 4 ? "Q" :
                           mode == 5 ? "FCBBA" : "CBBA";
    CHECK(strcmp(sequence, expected) == 0);
    if (strcmp(sequence, expected)) dprintf(diag, "callbacks: got [%s], expected [%s]\n", sequence, expected);
    if (mode == 5) {
        CHECK(flush_stdout > 0);
        CHECK(flush_stderr > 0);
        content(1, "buffered stdout");
        content(2, "buffered stderr");
        CHECK(setvbuf(stdout, NULL, _IONBF, 0) == 0);
        CHECK(setvbuf(stderr, NULL, _IONBF, 0) == 0);
    } else {
        content(1, "");
        content(2, "");
    }
    end();
    check_freed();
}

static WINAPI U many_entry(void)
{
    for (int i = 0; i < 100; i++) CHECK(onexit_(cb_b) == cb_b);
    exit_(5);
    return 99;
}

extern char **environ;
static WINAPI U empty_env_entry(void)
{
    char **saved_env = environ;
    char *empty[] = {NULL};
    environ = empty;
    int argc = 0;
    char **argv = NULL, **envp = NULL;
    CHECK(getargs(&argc, &argv, &envp, 0, NULL) == 0);
    environ = saved_env;
    CHECK(argc == 1 && argv && argv[0][0] == 0 && argv[1] == NULL);
    CHECK(envp && envp[0] == NULL);
    return 0;
}
static void WINAPI child_callback(void) { (void)write(1, "callback\n", 9); }

static void child_exit(int quick)
{
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) fatal("fork");
    if (!pid) {
        if (onexit_(child_callback) != child_callback) _exit(90);
        if (!alloc_(64)) _exit(91);
        if (quick) quick_(37);
        exit_(36);
        _exit(92);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == (quick ? 37 : 36));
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
    getargs = res("msvcrt.dll", "__getmainargs");
    initterm = res("msvcrt.dll", "_initterm");
    onexit_ = res("msvcrt.dll", "_onexit");
    exit_ = res("msvcrt.dll", "exit");
    quick_ = res("msvcrt.dll", "_exit");
    alloc_ = res("msvcrt.dll", "malloc");
    last_error = res("kernel32.dll", "GetLastError");
    if (setenv("WCOS_STARTUP_TEST", "present", 1)) fatal("setenv");

    /* Keep the environment small enough to track every returned string. */
    static char *small_env[] = {"WCOS_STARTUP_TEST=present", "OTHER=value", NULL};
    environ = small_env;

    void *(WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    void *(WINAPI *GetProc)(void *, const char *) = res("kernel32.dll", "GetProcAddress");
    void *m = GetModule("msvcrt.dll");
    CHECK(m != NULL);
    for (int i = 0; i < MALLOC; i++) {
        if (i == FPUTS || i == IOB) continue;
        void *p = res("msvcrt.dll", names[i]);
        CHECK(win32_resolve("MSVCRT.DLL", names[i], 0, 0) == p);
        CHECK(m && GetProc(m, names[i]) == p);
        CHECK(win32_resolve("kernel32.dll", names[i], 0, 0) == NULL);
        for (int j = i + 1; j < MALLOC; j++) CHECK(p != res("msvcrt.dll", names[j]));
    }
    CHECK(win32_resolve("msvcrt.dll", "EXIT", 0, 0) == NULL);

    for (int mode = 0; mode < 4; mode++) {
        build(&s, mode, 0);
        run_image(&s, mode, "app one \"two words\" \"\"", "app\none\ntwo words\n\n", 0);
    }

    const char *plain[] = {"app", "one", "two words", ""};
    for (int mode = 0; mode < 6; mode++)
        direct("app one \"two words\" \"\"", plain, 4, 0, mode);

    const char *empty[] = {""};
    direct(NULL, empty, 1, 0, 0);
    direct(" \t ", empty, 1, 0, 1);

    const char *case0[] = {"C:\\Program Files\\app.exe", "a b", "c\"d", "e\\\\", ""};
    direct("\"C:\\Program Files\\app.exe\"\t\"a b\" c\\\"d e\\\\ \"\"", case0, 5, 0, 0);
    const char *case1[] = {"app", "x\"y", "tail\\"};
    direct("app \"x\"\"y\" tail\\", case1, 3, 0, 0);
    const char *case2[] = {"app", "three\\\" quotes", "end"};
    direct("app \"three\\\\\\\" quotes\" end", case2, 3, 0, 0);

    char cwd[4096];
    if (!getcwd(cwd, sizeof cwd)) fatal("getcwd");
    char dir[] = "/tmp/wcos-startup-XXXXXX";
    if (!mkdtemp(dir)) fatal("mkdtemp");
    if (chdir(dir)) fatal("chdir");
    const char *filenames[] = {"b.txt", "a.txt", "[x]1.txt"};
    for (int i = 0; i < 3; i++) {
        FILE *f = fopen(filenames[i], "w");
        if (!f) fatal("create wildcard file");
        fclose(f);
    }
    const char *literal[] = {"*.exe", "*.txt", "none*"};
    const char *expanded[] = {"*.exe", "[x]1.txt", "a.txt", "b.txt", "none*"};
    const char *bracket[] = {"*.exe", "[x]1.txt"};
    direct("*.exe *.txt none*", literal, 3, 0, 0);
    direct("*.exe *.txt none*", expanded, 5, 1, 0);
    direct("*.exe [x]1.t?t", bracket, 2, 1, 0);
    for (int i = 0; i < 3; i++) CHECK(unlink(filenames[i]) == 0);
    if (chdir(cwd)) fatal("restore directory");
    CHECK(rmdir(dir) == 0);

    sequence_len = 0; sequence[0] = 0;
    CHECK(win32_run_exe((void *)many_entry, "app") == 5);
    CHECK(sequence_len == 100);
    CHECK(win32_run_exe((void *)empty_env_entry, "") == 0);

    begin();
    child_exit(0);
    content(1, "callback\n");
    end();
    begin();
    child_exit(1);
    content(1, "");
    end();

    build(&s, 0, 0);
    if (argc == 3 && !strcmp(argv[1], "--emit")) {
        FILE *f = fopen(argv[2], "wb");
        if (!f) { perror(argv[2]); exit(1); }
        CHECK(fwrite(s.buf, 1, sizeof s.buf, f) == sizeof s.buf);
        CHECK(fclose(f) == 0);
    }
    put_str(&s, 0x1202, "WcosUnknown");
    run_image(&s, 0, "", "", 1);
    build(&s, 1, 1);
    run_image(&s, 1, "app *.no-such-wcos-file", "app\n*.no-such-wcos-file\n", 0);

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
    printf("test_win32_msvcrt_startup: %d checks, %d failures\n", checks, failures);
    close(diag);
    return failures ? 1 : 0;
}
