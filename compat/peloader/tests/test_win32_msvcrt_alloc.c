/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for working MSVCRT allocation functions. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/wait.h>
#include <unistd.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
typedef void *H;

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

void *__real_malloc(size_t n);
void __real_free(void *p);
void *__wrap_malloc(size_t n);
void __wrap_free(void *p);

#define MAX_TRACKED 20000
static void *tracked[MAX_TRACKED];
static size_t tracked_count;
static int tracking;
static int fail_after = -1;

void *__wrap_malloc(size_t n)
{
    if (fail_after == 0) {
        fail_after = -1;
        return NULL;
    }
    if (fail_after > 0) fail_after--;
    void *p = __real_malloc(n);
    if (tracking && p) {
        size_t i;
        for (i = 0; i < tracked_count; i++) if (!tracked[i]) break;
        if (i == MAX_TRACKED) _exit(90);
        tracked[i] = p;
        if (i == tracked_count) tracked_count++;
    }
    return p;
}

void __wrap_free(void *p)
{
    if (p) {
        for (size_t i = 0; i < tracked_count; i++) {
            if (tracked[i] == p) { tracked[i] = NULL; break; }
        }
    }
    __real_free(p);
}

static size_t live(void)
{
    size_t n = 0;
    for (size_t i = 0; i < tracked_count; i++) if (tracked[i]) n++;
    return n;
}

static void *res(const char *dll, const char *name)
{
    void *p = win32_resolve(dll, name, 0, 0);
    if (!p) { fprintf(stderr, "missing export %s!%s\n", dll, name); exit(1); }
    return p;
}

enum { MALLOC, REALLOC, FREE, TERMINATOR, EXIT_PROCESS, APIS = 3, NAMES = 5 };
static const char *const names[NAMES] = {"malloc", "realloc", "free", "", "ExitProcess"};

static void *(WINAPI *crt_malloc)(uint64_t);
static void *(WINAPI *crt_realloc)(void *, uint64_t);
static void (WINAPI *crt_free)(void *);
static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);

static void reset_tracking(void)
{
    tracking = 0;
    memset(tracked, 0, sizeof tracked);
    tracked_count = 0;
}

static void test_allocations(void)
{
    set_error(1234);
    tracking = 1;
    crt_free(NULL);
    void *z1 = crt_malloc(0), *z2 = crt_malloc(0), *z3 = crt_realloc(NULL, 0);
    CHECK(z1 && z2 && z3);
    CHECK(z1 != z2 && z1 != z3 && z2 != z3);
    crt_free(z1); crt_free(z2); crt_free(z3);
    CHECK(live() == 0);

    unsigned char *p = crt_realloc(NULL, 16);
    CHECK(p != NULL);
    if (!p) exit(1);
    for (size_t i = 0; i < 16; i++) p[i] = (unsigned char)(i + 0x80);
    CHECK((uintptr_t)p % 16 == 0);

    const uint64_t sizes[] = {16, 17, 4096, 3, 1, 65536, 100000, 32};
    size_t previous = 16;
    for (size_t k = 0; k < sizeof sizes / sizeof sizes[0]; k++) {
        unsigned char *saved = __real_malloc(previous);
        if (!saved) exit(1);
        memcpy(saved, p, previous);
        unsigned char *q = crt_realloc(p, sizes[k]);
        CHECK(q != NULL);
        if (!q) exit(1);
        p = q;
        size_t common = previous < sizes[k] ? previous : (size_t)sizes[k];
        CHECK(memcmp(p, saved, common) == 0);
        CHECK((uintptr_t)p % 16 == 0);
        for (size_t i = common; i < sizes[k]; i++) p[i] = (unsigned char)(i * 3 + 1);
        previous = (size_t)sizes[k];
        __real_free(saved);
        CHECK(live() == 2);
    }
    CHECK(last_error() == 1234);

    unsigned char saved[32];
    memcpy(saved, p, sizeof saved);
    size_t before = live();
    for (int stage = 0; stage < 2; stage++) {
        set_error(0);
        fail_after = stage;
        CHECK(crt_malloc(64) == NULL);
        CHECK(fail_after == -1 && last_error() == 8);
        CHECK(live() == before);
        set_error(0);
        fail_after = stage;
        CHECK(crt_malloc(0) == NULL);
        CHECK(fail_after == -1 && last_error() == 8);
        CHECK(live() == before);
    }
    const uint64_t huge[] = {UINT64_MAX, UINT64_MAX - 1, UINT64_C(1) << 62};
    for (size_t i = 0; i < sizeof huge / sizeof huge[0]; i++) {
        set_error(0);
        CHECK(crt_malloc(huge[i]) == NULL);
        CHECK(last_error() == 8);
        set_error(0);
        CHECK(crt_realloc(p, huge[i]) == NULL);
        CHECK(last_error() == 8);
        CHECK(memcmp(p, saved, sizeof saved) == 0);
        CHECK(live() == before);
    }
    set_error(0);
    fail_after = 0;
    CHECK(crt_realloc(p, 128) == NULL);
    CHECK(fail_after == -1 && last_error() == 8);
    CHECK(memcmp(p, saved, sizeof saved) == 0);
    CHECK(live() == before);

    set_error(1234);
    unsigned char *q = crt_realloc(p, 64);
    CHECK(q != NULL);
    if (q) {
        CHECK(memcmp(q, saved, sizeof saved) == 0);
        p = q;
    }
    CHECK(crt_realloc(p, 0) == NULL);
    CHECK(live() == 0);

    void *many[3000];
    for (size_t i = 0; i < 3000; i++) {
        many[i] = crt_malloc(i % 64 + 1);
        CHECK(many[i] != NULL);
        if (many[i]) memset(many[i], (int)(i & 0xff), i % 64 + 1);
    }
    for (size_t i = 0; i < 3000; i += 2) { crt_free(many[i]); many[i] = NULL; }
    for (size_t i = 1; i < 3000; i += 2) {
        unsigned char *b = many[i];
        CHECK(b && b[0] == (unsigned char)(i & 0xff) && b[i % 64] == (unsigned char)(i & 0xff));
        crt_free(b);
    }
    CHECK(live() == 0);
    CHECK(last_error() == 1234);

    /* Archivers can request blocks larger than the KERNEL32 heap shim's 64 MiB limit. */
    uint64_t large = UINT64_C(65) * 1024 * 1024;
    unsigned char *big = crt_malloc(large);
    CHECK(big != NULL);
    if (big) {
        big[0] = 1;
        big[large - 1] = 2;
        crt_free(big);
    }
    CHECK(live() == 0);
    reset_tracking();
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

typedef struct { int kind; uint64_t value; } arg;
#define V(x) ((arg){0, (uint64_t)(x)})
#define S(x) ((arg){1, (uint64_t)(x)})
#define Z V(0)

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

static void call(synth *s, int fn, arg a, arg b)
{
    const arg args[] = {a, b};
    static const uint8_t mov[][2] = {{0x48, 0xb9}, {0x48, 0xba}};
    static const uint8_t load[][3] = {{0x48, 0x8b, 0x8b}, {0x48, 0x8b, 0x93}};
    for (int i = 0; i < 2; i++) {
        if (args[i].kind) {
            emit(s, load[i], 3);
            e32(s, (uint32_t)args[i].value);
        } else {
            uint8_t v[8];
            w64(v, args[i].value);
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

#define NE 0x85

static void save(synth *s, int slot)
{
    const uint8_t op[] = {0x48, 0x85, 0xc0};
    emit(s, op, sizeof op);
    require(s, NE);
    const uint8_t align[] = {0xa8, 0x0f};
    emit(s, align, sizeof align);
    require(s, EQ);
    const uint8_t store[] = {0x48, 0x89, 0x83};
    emit(s, store, sizeof store);
    e32(s, (uint32_t)slot);
}

static void load_slot(synth *s, int slot)
{
    const uint8_t op[] = {0x4c, 0x8b, 0x93};
    emit(s, op, sizeof op);
    e32(s, (uint32_t)slot);
}

static void write_byte(synth *s, int slot, int offset, uint8_t value)
{
    load_slot(s, slot);
    const uint8_t op[] = {0x41, 0xc6, 0x82};
    emit(s, op, sizeof op);
    e32(s, (uint32_t)offset);
    e8(s, value);
}

static void check_byte(synth *s, int slot, int offset, uint8_t value)
{
    load_slot(s, slot);
    const uint8_t op[] = {0x41, 0x80, 0xba};
    emit(s, op, sizeof op);
    e32(s, (uint32_t)offset);
    e8(s, value);
    require(s, EQ);
}

enum { END_RETURN, END_EXIT, END_DOUBLE_FREE, END_BAD_REALLOC };

static void build(synth *s, int ending)
{
    synth_init(s, 1);
    pc = 0; check_id = 0;
    uint8_t *d = at(s, 0x1000);
    w32(d, ILT); w32(d + 12, 0x1040); w32(d + 16, IAT);
    w32(d + 20, ILT + EXIT_PROCESS * 8);
    w32(d + 32, 0x1060);
    w32(d + 36, IAT + EXIT_PROCESS * 8);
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

    const uint8_t prologue[] = {0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8d, 0x1d};
    emit(s, prologue, sizeof prologue);
    e32(s, DATA - (CODE + pc + 4));

    call(s, FREE, Z, Z);
    call(s, MALLOC, V(0), Z); save(s, 0);
    call(s, MALLOC, V(0), Z); save(s, 8);
    load_slot(s, 0);
    const uint8_t cmp[] = {0x4c, 0x39, 0xd0};
    emit(s, cmp, sizeof cmp);
    require(s, NE);
    call(s, FREE, S(0), Z);
    call(s, FREE, S(8), Z);

    call(s, MALLOC, V(UINT64_MAX), Z); expect(s, 0);
    call(s, REALLOC, Z, V(8)); save(s, 0);
    for (int i = 0; i < 8; i++) write_byte(s, 0, i, (uint8_t)(0x41 + i));

    call(s, REALLOC, S(0), V(UINT64_MAX)); expect(s, 0);
    for (int i = 0; i < 8; i++) check_byte(s, 0, i, (uint8_t)(0x41 + i));

    call(s, REALLOC, S(0), V(4096)); save(s, 0);
    for (int i = 0; i < 8; i++) check_byte(s, 0, i, (uint8_t)(0x41 + i));
    write_byte(s, 0, 4095, 0x7f);
    check_byte(s, 0, 4095, 0x7f);

    call(s, REALLOC, S(0), V(3)); save(s, 0);
    for (int i = 0; i < 3; i++) check_byte(s, 0, i, (uint8_t)(0x41 + i));
    call(s, REALLOC, S(0), V(0)); expect(s, 0);

    call(s, MALLOC, V(32), Z); save(s, 8);
    call(s, FREE, S(8), Z);

    /* Leave allocations outstanding to verify cleanup at program end. */
    call(s, MALLOC, V(64), Z); save(s, 0);
    call(s, REALLOC, S(0), V(128)); save(s, 0);
    call(s, MALLOC, V(0), Z); save(s, 8);

    if (ending == END_EXIT) {
        call(s, EXIT_PROCESS, V(7), Z);
    } else if (ending == END_DOUBLE_FREE) {
        call(s, FREE, S(8), Z);
        call(s, FREE, S(8), Z);
    } else if (ending == END_BAD_REALLOC) {
        call(s, REALLOC, V(1), V(16));
    }
    e8(s, 0x31); e8(s, 0xc0);
    epilogue(s);
    w32(s->buf + s->opt_off + 16, CODE);
    w32(s->buf + s->opt_off + 240 + 36, 0xE0000060u);
}

static const char *dll_for(int i) { return i == EXIT_PROCESS ? "kernel32.dll" : "msvcrt.dll"; }

static void run_image(synth *s, int expected, int unknown)
{
    pe_image img; pe_loaded l; char err[256] = "";
    int parsed = pe_parse(&img, s->buf, sizeof s->buf, err, sizeof err);
    CHECK(parsed == 0);
    if (parsed) { fprintf(stderr, "parse: %s\n", err); return; }
    pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                      .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
    int rc = pe_load(&img, &o, &l, err, sizeof err);
    if (unknown) {
        CHECK(rc != 0);
        if (!rc) pe_unload(&l);
        return;
    }
    CHECK(rc == 0);
    if (rc) { fprintf(stderr, "load: %s\n", err); return; }
    CHECK(l.imports_bound == 4 && l.imports_unresolved == 0);
    for (int i = 0; i < NAMES; i++) {
        if (i == TERMINATOR) continue;
        uint64_t bound;
        memcpy(&bound, l.base + IAT + (uint32_t)i * 8, 8);
        CHECK(bound == (uint64_t)(uintptr_t)res(dll_for(i), names[i]));
    }
    reset_tracking();
    tracking = 1;
    int result = win32_run_exe(l.entry, "");
    tracking = 0;
    CHECK(result == expected);
    if (result != expected) fprintf(stderr, "synthetic program returned %d, expected %d\n", result, expected);
    CHECK(tracked_count > 0);
    CHECK(live() == 0);
    reset_tracking();
    pe_unload(&l);
}

typedef struct { pe_loaded *loaded; int matched[NAMES]; } external_ctx;

static int check_external(const pe_import *imp, void *ctx)
{
    external_ctx *c = ctx;
    for (int i = 0; i < APIS; i++) {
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
            for (int i = 0; i < APIS; i++) CHECK(c.matched[i] == 1);
            printf("external PE32+: %ld imports bound, %ld unresolved; not executed\n",
                   l.imports_bound, l.imports_unresolved);
            pe_unload(&l);
        } else fprintf(stderr, "external load: %s\n", err);
    }
    free(data);
}

static int direct_exit_child;
void __real__exit(int code) __attribute__((noreturn));
void __wrap__exit(int code) __attribute__((noreturn));

static void verify_exit_cleanup(void)
{
    tracking = 0;
    if (tracked_count == 0 || live() != 0) {
        fprintf(stderr, "allocations remained at process exit\n");
        _exit(91);
    }
    static const char msg[] = "process exit released allocations\n";
    if (write(STDOUT_FILENO, msg, sizeof msg - 1) < 0) _exit(92);
}

void __wrap__exit(int code)
{
    if (direct_exit_child) {
        direct_exit_child = 0;
        verify_exit_cleanup();
    }
    __real__exit(code);
}

static void test_child(const char *self, const char *mode)
{
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); exit(1); }
    if (pid == 0) {
        execl(self, self, mode, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == (!strcmp(mode, "--direct-exit") ? 9 : 0));
}

int main(int argc, char **argv)
{
    static synth s;
    crt_malloc = res("msvcrt.dll", "malloc");
    crt_realloc = res("msvcrt.dll", "realloc");
    crt_free = res("msvcrt.dll", "free");
    last_error = res("kernel32.dll", "GetLastError");
    set_error = res("kernel32.dll", "SetLastError");

    if (argc == 2 && (!strcmp(argv[1], "--host-exit") || !strcmp(argv[1], "--direct-exit"))) {
        if (atexit(verify_exit_cleanup) != 0) return 1;
        tracking = 1;
        void *p = crt_malloc(32);
        CHECK(p != NULL);
        if (p) CHECK(crt_realloc(p, 64) != NULL);
        CHECK(crt_malloc(0) != NULL);
        CHECK(live() == 4);
        if (failures) return 1;
        if (!strcmp(argv[1], "--direct-exit")) {
            void (WINAPI *exit_process)(U) = res("kernel32.dll", "ExitProcess");
            direct_exit_child = 1;
            exit_process(9);
        }
        return 0;
    }

    H (WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    H (WINAPI *GetProc)(H, const char *) = res("kernel32.dll", "GetProcAddress");
    H m = GetModule("MSVCRT.DLL");
    CHECK(m != NULL);
    for (int i = 0; i < APIS; i++) {
        void *p = res("msvcrt.dll", names[i]);
        CHECK(win32_resolve("MSVCRT.DLL", names[i], 0, 0) == p);
        CHECK(m && GetProc(m, names[i]) == p);
        CHECK(win32_resolve("ucrtbase.dll", names[i], 0, 0) == NULL);
        CHECK(win32_resolve("msvcrt.dll", NULL, (uint16_t)(i + 1), 1) == NULL);
        for (int j = i + 1; j < APIS; j++) CHECK(p != res("msvcrt.dll", names[j]));
    }
    CHECK(win32_resolve("msvcrt.dll", "Malloc", 0, 0) == NULL);
    CHECK(win32_resolve("msvcrt.dll", "WcosUnknownFunction", 0, 0) == NULL);

    test_allocations();
    build(&s, END_RETURN);
    run_image(&s, 0, 0);
    if (argc == 3 && !strcmp(argv[1], "--emit")) {
        FILE *f = fopen(argv[2], "wb");
        if (!f) { perror(argv[2]); exit(1); }
        CHECK(fwrite(s.buf, 1, sizeof s.buf, f) == sizeof s.buf);
        CHECK(fclose(f) == 0);
    }
    put_str(&s, 0x1202, "WcosUnknown");
    run_image(&s, 0, 1);

    build(&s, END_EXIT); run_image(&s, 7, 0);
    build(&s, END_DOUBLE_FREE); run_image(&s, 3, 0);
    build(&s, END_BAD_REALLOC); run_image(&s, 3, 0);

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

    test_child("/proc/self/exe", "--host-exit");
    test_child("/proc/self/exe", "--direct-exit");
    if (argc == 2) test_external(argv[1]);
    printf("test_win32_msvcrt_alloc: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
