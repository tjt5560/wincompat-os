/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for working KERNEL32 file mappings, semaphores and multiple-object waits. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <ftw.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <stddef.h>
#include <time.h>
#include <sys/statvfs.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <unistd.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
typedef uint16_t W16;
static int checks, failures, diag = 2;
#define CHECK(c) do { checks++; if (!(c)) { failures++; dprintf(diag, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
static void fatal(const char *s) { dprintf(diag, "%s failed\n", s); exit(1); }

static void *res(const char *dll, const char *name)
{
    void *p = win32_resolve(dll, name, 0, 0);
    if (!p) { dprintf(diag, "missing export %s!%s\n", dll, name); exit(1); }
    return p;
}

typedef void *H;
#define INVALID ((H)(intptr_t)-1)
enum { CREATE_MAP, OPEN_MAP, MAP_VIEW, UNMAP_VIEW, WAIT_MANY, CREATE_SEM, RELEASE_SEM, TERMINATOR,
       GET_ERROR, SET_ERROR, EXIT_PROCESS, CLOSE_HANDLE, WAIT_ONE, NAMES };
/* The second import descriptor starts at GET_ERROR. */
static const char *const names[NAMES] = {
    "CreateFileMappingW", "OpenFileMappingW", "MapViewOfFile", "UnmapViewOfFile",
    "WaitForMultipleObjects", "CreateSemaphoreW", "ReleaseSemaphore", NULL,
    "GetLastError", "SetLastError", "ExitProcess", "CloseHandle", "WaitForSingleObject"
};
static const char *dll_for(int i) { (void)i; return "kernel32.dll"; }

static H (WINAPI *create_map)(H, void *, U, U, U, const W16 *);
static H (WINAPI *open_map)(U, int, const W16 *);
static unsigned char *(WINAPI *map_view)(H, U, U, U, size_t);
static int (WINAPI *unmap_view)(const void *);
static U (WINAPI *wait_many)(U, const H *, int, U);
static H (WINAPI *create_sem)(void *, int32_t, int32_t, const W16 *);
static int (WINAPI *release_sem)(H, int32_t, int32_t *);
static H (WINAPI *create_file)(const W16 *, U, U, void *, U, U, H);
static int (WINAPI *close_handle)(H);
static H (WINAPI *create_event)(void *, int, int, const W16 *);
static int (WINAPI *set_event)(H);
static U (WINAPI *wait_one)(H, U);
static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);

/* Test inputs are valid UTF-8. */
static const W16 *wide(const char *s)
{
    static W16 ring[8][PATH_MAX];
    static unsigned index;
    W16 *out = ring[index++ % 8];
    size_t n = 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        uint32_t cp = *p++;
        int more = 0;
        if (cp >= 0xf0) { cp &= 7; more = 3; }
        else if (cp >= 0xe0) { cp &= 15; more = 2; }
        else if (cp >= 0xc0) { cp &= 31; more = 1; }
        while (more--) cp = (cp << 6) | (*p++ & 63u);
        if (n + 2 >= PATH_MAX) fatal("wide path");
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out[n++] = (W16)(0xd800 + (cp >> 10));
            out[n++] = (W16)(0xdc00 + (cp & 1023));
        } else out[n++] = (W16)cp;
    }
    out[n] = 0;
    return out;
}

static size_t wlen(const W16 *s) { size_t n = 0; while (s[n]) n++; return n; }
static void make_file(const char *p, const char *text)
{
    FILE *f = fopen(p, "wb");
    if (!f) fatal(p);
    if (fputs(text, f) < 0 || fclose(f) != 0) fatal("write file");
}
static void current(char *out)
{
    if (!getcwd(out, PATH_MAX)) fatal("getcwd");
}
#define FAILS(expr, error) do { set_error(0); CHECK(!(expr)); U got_ = last_error(); CHECK(got_ == (U)(error)); \
    if (got_ != (U)(error)) dprintf(diag, "error %u, expected %u\n", got_, (U)(error)); } while (0)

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

static void epilogue(synth *s) { OP(0x48, 0x83, 0xc4, 0x50, 0x5b, 0xc3); }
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
#define C1(fn, a) call(s, fn, a, Z, Z, Z)
#define C2(fn, a, b) call(s, fn, a, b, Z, Z)

static void put_wide(synth *s, uint32_t offset, const char *text)
{
    const W16 *w = wide(text);
    for (size_t i = 0; i <= wlen(w); i++) w16(at(s, DATA + offset) + i * 2, w[i]);
}
static void expect_error(synth *s, int error)
{
    C1(GET_ERROR, Z);
    expect(s, error);
}


static void store(synth *s, uint32_t off)
{
    OP(0x48, 0x89, 0x83); e32(s, off); /* mov [rbx+off], rax */
}
static void nonzero(synth *s)
{
    OP(0x48, 0x85, 0xc0);
    require(s, NE);
}
static void stack_value(synth *s, uint8_t off, uint32_t value)
{
    OP(0x48, 0xc7, 0x44, 0x24, off); e32(s, value);
}
static void stack_local(synth *s, uint8_t off, uint32_t local)
{
    OP(0x48, 0x8d, 0x83); e32(s, local);
    OP(0x48, 0x89, 0x44, 0x24, off);
}

static void build(synth *s, int use_exit)
{
    synth_init(s, 1);
    pc = 0; check_id = 0;
    uint8_t *d = at(s, 0x1000);
    w32(d, ILT); w32(d + 12, 0x1040); w32(d + 16, IAT);
    w32(d + 20, ILT + GET_ERROR * 8);
    w32(d + 32, 0x1040);
    w32(d + 36, IAT + GET_ERROR * 8);
    put_str(s, 0x1040, "KERNEL32.dll");
    for (uint32_t i = 0; i < NAMES; i++) {
        if (i == TERMINATOR) continue;
        uint32_t name = 0x1200 + i * 0x20;
        put_str(s, name + 2, names[i]);
        put_ptr(s, ILT + i * 8, name);
        put_ptr(s, IAT + i * 8, name);
    }
    set_dir(s, 1, 0x1000, 60);

    put_wide(s, 0x000, "synthetic-mapping-\xc3\xa9");
    put_wide(s, 0x080, "synthetic-semaphore");
    put_wide(s, 0x100, "missing-mapping");
    OP(0x53, 0x48, 0x83, 0xec, 0x50, 0x48, 0x8d, 0x1d);
    e32(s, DATA - (CODE + pc + 4));

    stack_value(s, 0x20, 128);
    stack_local(s, 0x28, 0x000);
    call(s, CREATE_MAP, V(UINT64_MAX), Z, V(4), Z); nonzero(s); store(s, 0x200);
    call(s, OPEN_MAP, V(4), Z, L(0x000), Z); nonzero(s); store(s, 0x208);

    stack_value(s, 0x20, 0);
    call(s, MAP_VIEW, S(0x200), V(2), Z, Z); nonzero(s); store(s, 0x210);
    OP(0xc6, 0x00, 0x5a); /* mov byte [rax], 0x5a */
    stack_value(s, 0x20, 16);
    call(s, MAP_VIEW, S(0x208), V(4), Z, Z); nonzero(s); store(s, 0x218);
    OP(0x0f, 0xb6, 0x00); expect(s, 0x5a);
    C1(CLOSE_HANDLE, S(0x200)); expect(s, 1);
    C1(CLOSE_HANDLE, S(0x208)); expect(s, 1);

    OP(0x48, 0x8b, 0x83); e32(s, 0x210);
    OP(0x0f, 0xb6, 0x00); expect(s, 0x5a);
    C1(UNMAP_VIEW, S(0x210)); expect(s, 1);
    C1(UNMAP_VIEW, S(0x218)); expect(s, 1);
    C1(UNMAP_VIEW, S(0x218)); expect(s, 0); expect_error(s, 487);
    call(s, OPEN_MAP, V(4), Z, L(0x100), Z); expect(s, 0); expect_error(s, 2);

    call(s, CREATE_SEM, Z, V(0), V(2), L(0x080)); nonzero(s); store(s, 0x220);
    call(s, CREATE_SEM, Z, V(1), V(1), Z); nonzero(s); store(s, 0x228);
    call(s, WAIT_MANY, V(2), L(0x220), V(1), Z); expect(s, 258);
    call(s, RELEASE_SEM, S(0x220), V(2), L(0x230), Z); expect(s, 1);
    OP(0x81, 0xbb); e32(s, 0x230); e32(s, 0); require(s, EQ);
    call(s, WAIT_MANY, V(2), L(0x220), V(1), Z); expect(s, 0);
    call(s, WAIT_MANY, V(2), L(0x220), V(0), Z); expect(s, 0);
    C2(WAIT_ONE, S(0x220), Z); expect(s, 258);
    call(s, RELEASE_SEM, S(0x220), V(3), Z, Z); expect(s, 0); expect_error(s, 298);
    C1(CLOSE_HANDLE, S(0x220)); expect(s, 1);
    C1(CLOSE_HANDLE, S(0x228)); expect(s, 1);

    if (use_exit) {
        /* Leave a mapping and a semaphore open to verify process cleanup. */
        stack_value(s, 0x20, 64);
        stack_value(s, 0x28, 0);
        call(s, CREATE_MAP, V(UINT64_MAX), Z, V(4), Z); nonzero(s);
        OP(0x48, 0x89, 0x83); e32(s, 0x200);
        stack_value(s, 0x20, 0);
        call(s, MAP_VIEW, S(0x200), V(2), Z, Z); nonzero(s);
        call(s, CREATE_SEM, Z, V(0), V(1), Z); nonzero(s);
        C1(EXIT_PROCESS, V(7));
    }
    OP(0x31, 0xc0);
    epilogue(s);
    w32(s->buf + s->opt_off + 16, CODE);
    w32(s->buf + s->opt_off + 240 + 36, 0xE0000060u);
}

static int fd_count(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) fatal("fd directory");
    int n = 0;
    while (readdir(d)) n++;
    closedir(d);
    return n;
}

static void run_image(synth *s, int mode)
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
    int before = fd_count();
    int result = win32_run_exe(l.entry, "app");
    CHECK(result == (mode == 1 ? 7 : 0));
    if (result != (mode == 1 ? 7 : 0)) dprintf(diag, "synthetic program returned %d\n", result);
    CHECK(fd_count() == before);
    pe_unload(&l);
}

#define WAIT_FAILS(expr, error) do { set_error(0); U result_ = (expr); CHECK(result_ == 0xffffffffu); \
    U got_ = last_error(); CHECK(got_ == (U)(error)); \
    if (got_ != (U)(error)) dprintf(diag, "wait error %u, expected %u\n", got_, (U)(error)); } while (0)

static H file_open(const char *path, U access)
{
    H h = create_file(wide(path), access, 7, NULL, 3, 0x80, NULL);
    CHECK(h != INVALID && h != NULL);
    return h;
}

static int address_permissions(const void *p, char out[5])
{
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) fatal("maps");
    char buf[512], line[1024];
    size_t n, used = 0;
    int found = 0;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) {
        for (size_t i = 0; i < n; i++) {
            if (buf[i] == '\n' || used == sizeof line - 1) {
                line[used] = 0;
                unsigned long long a, b;
                char perm[5];
                if (sscanf(line, "%llx-%llx %4s", &a, &b, perm) == 3 &&
                    (uintptr_t)p >= a && (uintptr_t)p < b) {
                    found = 1;
                    if (out) memcpy(out, perm, sizeof perm);
                }
                used = 0;
            } else line[used++] = buf[i];
        }
    }
    fclose(f);
    return found;
}

static int address_mapped(const void *p) { return address_permissions(p, NULL); }

static void test_anonymous(void)
{
    int before = fd_count();
    FAILS(open_map(4, 0, wide("shared-memory")), 2);
    H m = create_map(INVALID, NULL, 4, 0, 70000, wide("shared-memory"));
    CHECK(m != NULL);
    CHECK(last_error() == 0);
    H ro = open_map(4, 0, wide("shared-memory"));
    H rw = open_map(0xf001f, 0, wide("Local\\shared-memory"));
    CHECK(ro && rw && ro != m && rw != m && ro != rw);
    H again = create_map(INVALID, NULL, 4, 0, 10, wide("shared-memory"));
    CHECK(again != NULL);
    CHECK(last_error() == 183);
    FAILS(open_map(4, 0, wide("Shared-memory")), 2);

    unsigned char *a = map_view(m, 2, 0, 0, 0);
    unsigned char *b = map_view(rw, 6, 0, 0, 0);
    unsigned char *r = map_view(ro, 4, 0, 0, 0);
    unsigned char *c = map_view(ro, 1, 0, 0, 0);
    unsigned char *tail = map_view(m, 2, 0, 65536, 0);
    CHECK(a && b && r && c && tail);
    if (!a || !b || !r || !c || !tail) exit(1);
    unsigned char *views[] = {a, b, r, c, tail};
    for (size_t i = 0; i < 5; i++) CHECK((uintptr_t)views[i] % 65536 == 0);
    CHECK(a[0] == 0 && a[69999] == 0);
    a[0] = 11; a[69999] = 22;
    CHECK(b[0] == 11 && r[0] == 11 && c[0] == 11);
    CHECK(tail[69999 - 65536] == 22);
    tail[0] = 33;
    CHECK(a[65536] == 33);
    c[0] = 99;
    CHECK(c[0] == 99 && a[0] == 11);

    FAILS(map_view(ro, 2, 0, 0, 0), 5);
    FAILS(map_view(m, 2, 0, 4096, 1), 1132);
    FAILS(map_view(m, 2, 0, 131072, 0), 87);
    FAILS(map_view(m, 2, 1, 0, 0), 87);
    FAILS(map_view(m, 2, 0, 0, 70001), 8);
    FAILS(map_view(m, 2, 0, 65536, 4465), 8);
    FAILS(map_view(m, 0, 0, 0, 0), 87);
    FAILS(map_view(m, 0x24, 0, 0, 0), 50);
    FAILS(map_view(NULL, 4, 0, 0, 0), 6);
    FAILS(unmap_view(a + 1), 487);
    FAILS(unmap_view(NULL), 487);
    FAILS(open_map(4, 1, wide("shared-memory")), 50);
    FAILS(open_map(4, 0, NULL), 87);
    FAILS(open_map(0x24, 0, wide("shared-memory")), 50);
    WAIT_FAILS(wait_one(m, 0), 50);

    char perm[5] = {0};
    CHECK(address_permissions(r, perm) && !strcmp(perm, "r--s"));
    CHECK(address_permissions(a, perm) && !strcmp(perm, "rw-s"));
    CHECK(address_permissions(c, perm) && !strcmp(perm, "rw-p"));

    CHECK(close_handle(m)); CHECK(close_handle(ro));
    CHECK(close_handle(rw)); CHECK(close_handle(again));
    FAILS(map_view(m, 4, 0, 0, 0), 6);
    FAILS(close_handle(m), 6);
    CHECK(a[0] == 11 && tail[0] == 33);
    for (size_t i = 0; i < 5; i++) {
        CHECK(unmap_view(views[i]));
        CHECK(!address_mapped(views[i]));
    }
    FAILS(unmap_view(a), 487);
    FAILS(open_map(4, 0, wide("shared-memory")), 2);
    CHECK(fd_count() == before);

    H readonly = create_map(INVALID, NULL, 2, 0, 1, wide("read-only"));
    CHECK(readonly != NULL);
    FAILS(open_map(2, 0, wide("read-only")), 5);
    FAILS(map_view(readonly, 2, 0, 0, 0), 5);
    FAILS(create_map(INVALID, NULL, 4, 0, 1, wide("read-only")), 5);
    unsigned char *copy = map_view(readonly, 1, 0, 0, 1);
    CHECK(copy != NULL);
    if (copy) { copy[0] = 7; CHECK(unmap_view(copy)); }
    CHECK(close_handle(readonly));

    FAILS(create_map(INVALID, NULL, 4, 0, 0, NULL), 87);
    FAILS(create_map(INVALID, NULL, 4, 1, 0, NULL), 8);
    FAILS(create_map(INVALID, NULL, 0x40, 0, 1, NULL), 50);
    FAILS(create_map(INVALID, NULL, 0x01000002, 0, 1, NULL), 50);
    FAILS(create_map(INVALID, NULL, 0, 0, 1, NULL), 87);
    int security = 0;
    FAILS(create_map(INVALID, &security, 4, 0, 1, NULL), 50);
    FAILS(create_map(NULL, NULL, 4, 0, 1, NULL), 6);
    FAILS(create_map(INVALID, NULL, 4, 0, 1, wide("")), 87);
    FAILS(create_map(INVALID, NULL, 4, 0, 1, wide("bad\\name")), 87);
    W16 longname[262];
    for (size_t i = 0; i < 261; i++) longname[i] = 'x';
    longname[261] = 0;
    FAILS(create_map(INVALID, NULL, 4, 0, 1, longname), 206);
    CHECK(fd_count() == before);
}

static void test_files(void)
{
    int before = fd_count();
    make_file("data.bin", "abcdef");
    make_file("empty.bin", "");
    H f = file_open("data.bin", 0xc0000000u);
    H m = create_map(f, NULL, 0x08000004u, 0, 0, wide("file-map"));
    CHECK(m != NULL);
        CHECK(close_handle(f));
    unsigned char *a = map_view(m, 2, 0, 0, 0);
    CHECK(a != NULL);
    if (a) {
        CHECK(!memcmp(a, "abcdef", 6));
        a[1] = 'Z';
    }
    f = file_open("data.bin", 0x80000000u);
    H other = create_map(f, NULL, 2, 0, 0, NULL);
    CHECK(other != NULL);
    unsigned char *b = map_view(other, 4, 0, 0, 6);
    CHECK(b && b[1] == 'Z');
    FAILS(create_map(f, NULL, 4, 0, 0, NULL), 5);
    FAILS(create_map(f, NULL, 2, 0, 100, NULL), 1006);
    FAILS(create_map(m, NULL, 2, 0, 0, NULL), 6);
    if (b) CHECK(unmap_view(b));
    CHECK(close_handle(other));
    CHECK(close_handle(f));
    CHECK(close_handle(m));
    if (a) CHECK(unmap_view(a));

    char data[16] = {0};
    FILE *in = fopen("data.bin", "rb");
    CHECK(in != NULL);
    if (in) {
        CHECK(fread(data, 1, sizeof data, in) == 6);
        CHECK(!memcmp(data, "aZcdef", 6));
        fclose(in);
    }

    f = file_open("data.bin", 0xc0000000u);
    m = create_map(f, NULL, 4, 0, 65540, NULL);
    CHECK(m != NULL);
    struct stat st;
    CHECK(stat("data.bin", &st) == 0 && st.st_size == 65540);
    a = map_view(m, 2, 0, 65536, 4);
    CHECK(a != NULL);
    if (a) { CHECK(a[0] == 0); a[3] = 9; CHECK(unmap_view(a)); }
    CHECK(close_handle(m));
    CHECK(close_handle(f));

    f = file_open("empty.bin", 0xc0000000u);
    FAILS(create_map(f, NULL, 4, 0, 0, NULL), 1006);
    CHECK(close_handle(f));
    f = file_open("data.bin", 0x40000000u);
    FAILS(create_map(f, NULL, 2, 0, 0, NULL), 5);
    CHECK(close_handle(f));
    CHECK(fd_count() == before);
}

static void test_sync(void)
{
    FAILS(create_sem(NULL, -1, 2, NULL), 87);
    FAILS(create_sem(NULL, 0, 0, NULL), 87);
    FAILS(create_sem(NULL, 3, 2, NULL), 87);
    int security = 0;
    FAILS(create_sem(&security, 0, 1, NULL), 50);

    H s = create_sem(NULL, 1, 2, wide("semaphore-\xc3\xa9"));
    CHECK(s != NULL && last_error() == 0);
    H alias = create_sem(NULL, -5, 0, wide("semaphore-\xc3\xa9"));
    CHECK(alias != NULL && alias != s && last_error() == 183);
    FAILS(open_map(4, 0, wide("semaphore-\xc3\xa9")), 6);
    FAILS(create_map(INVALID, NULL, 4, 0, 16, wide("semaphore-\xc3\xa9")), 6);
    H m = create_map(INVALID, NULL, 4, 0, 16, wide("mapping-name"));
    FAILS(create_sem(NULL, 0, 1, wide("mapping-name")), 6);
    CHECK(close_handle(m));

    int32_t previous = -1;
    CHECK(release_sem(alias, 1, &previous) && previous == 1);
    previous = 77;
    FAILS(release_sem(s, 1, &previous), 298);
    CHECK(previous == 77);
    FAILS(release_sem(s, 0, NULL), 87);
    FAILS(release_sem(s, -1, NULL), 87);
    FAILS(release_sem(s, INT32_MAX, NULL), 298);
    CHECK(wait_one(s, 0) == 0);
    CHECK(wait_one(alias, 0) == 0);
    CHECK(wait_one(s, 0) == 258);

    H manual = create_event(NULL, 1, 1, NULL);
    H automatic = create_event(NULL, 0, 1, NULL);
    CHECK(manual && automatic);
    H list[3] = {automatic, manual, s};
    CHECK(wait_many(3, list, 1, 0) == 258);
    /* A failed wait-all must not consume the automatic event. */
    CHECK(wait_one(automatic, 0) == 0);
    CHECK(wait_one(automatic, 0) == 258);
    CHECK(set_event(automatic));
    CHECK(release_sem(s, 1, NULL));
    CHECK(wait_many(3, list, 1, 0xffffffffu) == 0);
    CHECK(wait_one(automatic, 0) == 258);
    CHECK(wait_one(s, 0) == 258);
    CHECK(wait_one(manual, 0) == 0);

    CHECK(set_event(automatic));
    CHECK(release_sem(s, 2, NULL));
    CHECK(wait_many(3, list, 0, 0) == 0);
    CHECK(wait_many(3, list, 0, 0) == 1);
    H reverse[2] = {s, manual};
    CHECK(wait_many(2, reverse, 0, 0) == 0);
    CHECK(wait_many(2, reverse, 0, 0) == 0);
    CHECK(wait_many(2, reverse, 0, 0) == 1);

    H one[1] = {s};
    CHECK(wait_many(1, one, 0, 0) == 258);
    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);
    CHECK(wait_many(1, one, 1, 15) == 258);
    clock_gettime(CLOCK_MONOTONIC, &end);
    long long elapsed = (long long)(end.tv_sec - start.tv_sec) * 1000000000LL + end.tv_nsec - start.tv_nsec;
    CHECK(elapsed >= 15000000LL);
    WAIT_FAILS(wait_many(1, one, 0, 0xffffffffu), 50);
    WAIT_FAILS(wait_many(1, one, 0, 60001), 50);

    WAIT_FAILS(wait_many(0, list, 0, 0), 87);
    WAIT_FAILS(wait_many(65, list, 0, 0), 87);
    WAIT_FAILS(wait_many(1, NULL, 0, 0), 87);
    H dup[2] = {manual, manual};
    WAIT_FAILS(wait_many(2, dup, 0, 0), 87);
    H aliases[2] = {s, alias};
    WAIT_FAILS(wait_many(2, aliases, 1, 0), 87);
    CHECK(set_event(automatic));
    H bad[2] = {automatic, NULL};
    WAIT_FAILS(wait_many(2, bad, 0, 0), 6);
    CHECK(wait_one(automatic, 0) == 0);

    make_file("wait.bin", "x");
    H f = file_open("wait.bin", 0x80000000u);
    H wrong[1] = {f};
    WAIT_FAILS(wait_many(1, wrong, 0, 0), 50);
    FAILS(release_sem(f, 1, NULL), 6);
    CHECK(close_handle(f));

    H many[64];
    for (int i = 0; i < 60; i++) {
        many[i] = create_sem(NULL, 0, 1, NULL);
        CHECK(many[i] != NULL);
    }
    FAILS(create_sem(NULL, 0, 1, wide("exhausted")), 4);
    CHECK(release_sem(many[59], 1, NULL));
    CHECK(wait_many(60, many, 0, 0) == 59);
    for (int i = 0; i < 60; i++) CHECK(close_handle(many[i]));

    CHECK(close_handle(s));
    CHECK(release_sem(alias, 1, NULL));
    CHECK(wait_one(alias, 0) == 0);
    CHECK(close_handle(alias));
    FAILS(release_sem(alias, 1, NULL), 6);
    H fresh = create_sem(NULL, 0, 1, wide("semaphore-\xc3\xa9"));
    CHECK(fresh != NULL && fresh != alias && last_error() == 0);
    CHECK(close_handle(fresh));
    CHECK(close_handle(manual));
    CHECK(close_handle(automatic));
}

static int remove_entry(const char *path, const struct stat *st, int type, struct FTW *ftw)
{
    (void)path; (void)st; (void)type; (void)ftw;
    return remove(path);
}
typedef struct { pe_loaded *loaded; int matched[NAMES]; } external_ctx;

static int check_external(const pe_import *imp, void *ctx)
{
    external_ctx *c = ctx;
    for (int i = 0; i < TERMINATOR; i++) {
        if (!strcasecmp(imp->dll, "kernel32.dll") && !imp->by_ordinal && imp->name &&
            !strcmp(imp->name, names[i])) {
            uint64_t bound = 0;
            CHECK((size_t)imp->iat_rva + sizeof bound <= c->loaded->size);
            if ((size_t)imp->iat_rva + sizeof bound <= c->loaded->size)
                memcpy(&bound, c->loaded->base + imp->iat_rva, sizeof bound);
            CHECK(bound == (uint64_t)(uintptr_t)res("kernel32.dll", names[i]));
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
            for (int i = 0; i < TERMINATOR; i++) {
                if (i == CREATE_MAP) CHECK(c.matched[i] <= 1);
                else CHECK(c.matched[i] == 1);
            }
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
    create_map = res("kernel32.dll", "CreateFileMappingW");
    open_map = res("kernel32.dll", "OpenFileMappingW");
    map_view = res("kernel32.dll", "MapViewOfFile");
    unmap_view = res("kernel32.dll", "UnmapViewOfFile");
    wait_many = res("kernel32.dll", "WaitForMultipleObjects");
    create_sem = res("kernel32.dll", "CreateSemaphoreW");
    release_sem = res("kernel32.dll", "ReleaseSemaphore");
    create_file = res("kernel32.dll", "CreateFileW");
    close_handle = res("kernel32.dll", "CloseHandle");
    create_event = res("kernel32.dll", "CreateEventW");
    set_event = res("kernel32.dll", "SetEvent");
    wait_one = res("kernel32.dll", "WaitForSingleObject");
    last_error = res("kernel32.dll", "GetLastError");
    set_error = res("kernel32.dll", "SetLastError");

    void *(WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    void *(WINAPI *GetProc)(void *, const char *) = res("kernel32.dll", "GetProcAddress");
    void *m = GetModule("kernel32.dll");
    CHECK(m != NULL);
    for (int i = 0; i < TERMINATOR; i++) {
        void *p = res("kernel32.dll", names[i]);
        CHECK(win32_resolve("KERNEL32.DLL", names[i], 0, 0) == p);
        CHECK(m && GetProc(m, names[i]) == p);
        CHECK(win32_resolve("msvcrt.dll", names[i], 0, 0) == NULL);
        for (int j = i + 1; j < TERMINATOR; j++) CHECK(p != res("kernel32.dll", names[j]));
    }
    CHECK(win32_resolve("kernel32.dll", "MAPVIEWOFFILE", 0, 0) == NULL);

    char original[PATH_MAX], base[PATH_MAX];
    current(original);
    char dir[] = "/tmp/wcos-kernel32-mapsync-XXXXXX";
    if (!mkdtemp(dir)) fatal("mkdtemp");
    if (!realpath(dir, base) || chdir(base)) fatal("temporary directory");

    test_anonymous();
    test_files();
    test_sync();

    for (int mode = 0; mode < 2; mode++) {
        build(&s, mode);
        run_image(&s, mode);
    }
    build(&s, 0);
    put_str(&s, 0x1202, "WcosUnknown");
    run_image(&s, 2);

    if (chdir(original)) fatal("restore directory");
    CHECK(nftw(base, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);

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

    if (argc == 3 && !strcmp(argv[1], "--emit")) {
        build(&s, 1);
        FILE *f = fopen(argv[2], "wb");
        if (!f) { perror(argv[2]); exit(1); }
        CHECK(fwrite(s.buf, 1, sizeof s.buf, f) == sizeof s.buf);
        CHECK(fclose(f) == 0);
    }
    if (argc == 2) test_external(argv[1]);
    printf("test_win32_kernel32_mapsync: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
