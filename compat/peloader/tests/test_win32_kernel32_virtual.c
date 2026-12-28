/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for working KERNEL32 virtual memory functions. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
typedef void *H;
#define PG 4096u
#define COMMIT 0x1000u
#define RESERVE 0x2000u
#define BOTH (COMMIT | RESERVE)
#define DECOMMIT 0x4000u
#define RELEASE 0x8000u

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

void *__real_mmap(void *, size_t, int, int, int, off_t);
void *__wrap_mmap(void *, size_t, int, int, int, off_t);
int __real_mprotect(void *, size_t, int);
int __wrap_mprotect(void *, size_t, int);
static int fail_mmap, fail_mprotect, wx_requests, monitor_wx;

void *__wrap_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
    if (monitor_wx && (prot & PROT_WRITE) && (prot & PROT_EXEC)) wx_requests++;
    if (fail_mmap) { fail_mmap = 0; errno = ENOMEM; return MAP_FAILED; }
    return __real_mmap(addr, len, prot, flags, fd, off);
}
int __wrap_mprotect(void *addr, size_t len, int prot)
{
    if (monitor_wx && (prot & PROT_WRITE) && (prot & PROT_EXEC)) wx_requests++;
    if (fail_mprotect) { fail_mprotect = 0; errno = ENOMEM; return -1; }
    return __real_mprotect(addr, len, prot);
}

static void *res(const char *dll, const char *name)
{
    void *p = win32_resolve(dll, name, 0, 0);
    if (!p) { fprintf(stderr, "missing export %s!%s\n", dll, name); exit(1); }
    return p;
}

enum { ALLOC, FREE, GET_ERROR, SET_ERROR, EXIT_PROCESS, NAMES };
static const char *const names[NAMES] = {
    "VirtualAlloc", "VirtualFree", "GetLastError", "SetLastError", "ExitProcess"
};
static void *(WINAPI *valloc_)(void *, uint64_t, U, U);
static int (WINAPI *vfree_)(void *, uint64_t, U);
static void *(WINAPI *real_valloc)(void *, uint64_t, U, U);
static int (WINAPI *real_vfree)(void *, uint64_t, U);
/* The loader itself may use other protections for image sections; monitor only these APIs. */
static WINAPI void *monitored_alloc(void *p, uint64_t n, U type, U prot)
{
    monitor_wx = 1;
    void *r = real_valloc(p, n, type, prot);
    monitor_wx = 0;
    return r;
}
static WINAPI int monitored_free(void *p, uint64_t n, U type)
{
    monitor_wx = 1;
    int r = real_vfree(p, n, type);
    monitor_wx = 0;
    return r;
}
static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);

/* Return the Linux permission string, or "xxxx" if the address is unmapped. */
static const char *perms(const void *p)
{
    static char result[5];
    strcpy(result, "xxxx");
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) { perror("/proc/self/maps"); exit(1); }
    char line[512];
    while (fgets(line, sizeof line, f)) {
        unsigned long long a, b;
        char m[5];
        if (sscanf(line, "%llx-%llx %4s", &a, &b, m) == 3 &&
            (uintptr_t)p >= a && (uintptr_t)p < b) {
            strcpy(result, m);
            break;
        }
    }
    fclose(f);
    return result;
}
static int has(const void *p, const char *expected) { return !strcmp(perms(p), expected); }

static int zero(const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++) if (p[i]) return 0;
    return 1;
}

static void alloc_fails(void *p, uint64_t n, U type, U prot, U error)
{
    set_error(0);
    void *r = valloc_(p, n, type, prot);
    CHECK(r == NULL);
    CHECK(last_error() == error);
    if (r || last_error() != error)
        fprintf(stderr, "VirtualAlloc type=%x prot=%x error=%u expected=%u\n", type, prot, last_error(), error);
}
static void free_fails(void *p, uint64_t n, U type, U error)
{
    set_error(0);
    CHECK(vfree_(p, n, type) == 0);
    CHECK(last_error() == error);
    if (last_error() != error)
        fprintf(stderr, "VirtualFree type=%x error=%u expected=%u\n", type, last_error(), error);
}

static void expect_fault(unsigned char *p, int write)
{
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); exit(1); }
    if (pid == 0) {
        signal(SIGSEGV, SIG_DFL);
        signal(SIGBUS, SIG_DFL);
        volatile unsigned char *v = p;
        if (write) *v = 1;
        else { unsigned char c = *v; (void)c; }
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && (WTERMSIG(status) == SIGSEGV || WTERMSIG(status) == SIGBUS));
}

static void test_memory(void)
{
    set_error(1234);
    unsigned char *p = valloc_(NULL, 3 * PG + 1, RESERVE, 4);
    CHECK(p != NULL);
    if (!p) exit(1);
    CHECK((uintptr_t)p % 65536 == 0);
    CHECK(last_error() == 1234);
    for (unsigned i = 0; i < 4; i++) CHECK(has(p + i * PG, "---p"));
    CHECK(has(p + 4 * PG, "xxxx"));
    expect_fault(p, 0);

    CHECK(valloc_(p + PG + 10, PG, COMMIT, 4) == p + PG);
    CHECK(last_error() == 1234);
    CHECK(has(p, "---p"));
    CHECK(has(p + PG, "rw-p"));
    CHECK(has(p + 2 * PG, "rw-p"));
    CHECK(has(p + 3 * PG, "---p"));
    CHECK(zero(p + PG, 2 * PG));
    memset(p + PG, 0x5a, 2 * PG);
    CHECK(valloc_(p + PG, 1, COMMIT, 2) == p + PG);
    CHECK(has(p + PG, "r--p"));
    CHECK(p[PG] == 0x5a);
    expect_fault(p + PG, 1);

    free_fails(p + PG, 0, RELEASE, 487);
    free_fails(p, PG, RELEASE, 87);
    free_fails(p + PG, 0, DECOMMIT, 87);
    free_fails(p + 3 * PG, PG + 1, DECOMMIT, 487);
    free_fails(p, UINT64_MAX, DECOMMIT, 487);
    free_fails(p, 0, 0, 87);
    free_fails(p, 0, DECOMMIT | RELEASE, 87);
    free_fails(NULL, 0, RELEASE, 487);
    int local = 0;
    free_fails(&local, 0, RELEASE, 487);
    alloc_fails(&local, 1, COMMIT, 4, 487);
    alloc_fails(p + 3 * PG, PG + 1, COMMIT, 4, 487);
    alloc_fails(p, UINT64_MAX, COMMIT, 4, 487);
    alloc_fails(p, 1, RESERVE, 4, 487);
    alloc_fails(p, 1, BOTH, 4, 487);
    alloc_fails(p, 1, COMMIT | 0x100000, 4, 87);

    set_error(1234);
    CHECK(vfree_(p + PG + 5, 1, DECOMMIT) == 1);
    CHECK(last_error() == 1234);
    CHECK(has(p + PG, "---p"));
    CHECK(has(p + 2 * PG, "rw-p"));
    CHECK(p[2 * PG] == 0x5a);
    expect_fault(p + PG, 0);
    CHECK(vfree_(p + PG, 1, DECOMMIT) == 1);
    CHECK(valloc_(p + PG, 1, COMMIT, 4) == p + PG);
    CHECK(zero(p + PG, PG));

    fail_mprotect = 1;
    alloc_fails(p, 4 * PG, COMMIT, 2, 8);
    CHECK(has(p, "---p"));
    CHECK(has(p + PG, "rw-p"));
    fail_mmap = 1;
    free_fails(p, 0, DECOMMIT, 8);
    CHECK(has(p + 2 * PG, "rw-p"));
    CHECK(p[2 * PG] == 0x5a);

    CHECK(vfree_(p, 0, DECOMMIT) == 1);
    for (unsigned i = 0; i < 4; i++) CHECK(has(p + i * PG, "---p"));
    CHECK(valloc_(p, 4 * PG, COMMIT, 4) == p);
    CHECK(zero(p, 4 * PG));
    CHECK(vfree_(p, 0, RELEASE) == 1);
    for (unsigned i = 0; i < 4; i++) CHECK(has(p + i * PG, "xxxx"));
    free_fails(p, 0, RELEASE, 487);
    alloc_fails(p, 1, COMMIT, 4, 487);

    /* Reuse the released address, rounding a fixed reservation down to 64 KiB. */
    unsigned char *fixed = valloc_(p + 100, PG, BOTH, 4);
    CHECK(fixed == p);
    if (fixed) {
        CHECK(zero(fixed, 2 * PG));
        CHECK(has(fixed + 2 * PG, "xxxx"));
        CHECK(vfree_(fixed, 0, RELEASE) == 1);
    }
    void *foreign = mmap(p, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    CHECK(foreign == p);
    if (foreign == p) {
        memset(foreign, 0x33, PG);
        alloc_fails(p, PG, BOTH, 4, 487);
        CHECK(((unsigned char *)foreign)[0] == 0x33);
        free_fails(foreign, 0, RELEASE, 487);
        CHECK(munmap(foreign, PG) == 0);
    }

    const U types[] = {COMMIT, RESERVE, BOTH, BOTH | 0x100000};
    for (size_t i = 0; i < sizeof types / sizeof types[0]; i++) {
        unsigned char *q = valloc_(NULL, 1, types[i], 4);
        CHECK(q != NULL);
        if (q) {
            CHECK((uintptr_t)q % 65536 == 0);
            CHECK(has(q, types[i] == RESERVE ? "---p" : "rw-p"));
            if (types[i] != RESERVE) CHECK(zero(q, PG));
            CHECK(vfree_(q, 0, RELEASE) == 1);
        }
    }

    const U protections[] = {1, 2, 4, 0x10, 0x20};
    const char *expected[] = {"---p", "r--p", "rw-p", "--xp", "r-xp"};
    for (size_t i = 0; i < sizeof protections / sizeof protections[0]; i++) {
        unsigned char *q = valloc_(NULL, PG, BOTH, protections[i]);
        CHECK(q != NULL);
        if (q) {
            CHECK(has(q, expected[i]));
            CHECK(vfree_(q, 0, RELEASE) == 1);
        }
        q = valloc_(NULL, PG, RESERVE, protections[i]);
        CHECK(q != NULL);
        if (q) {
            CHECK(has(q, "---p"));
            CHECK(valloc_(q, PG, COMMIT, protections[i]) == q);
            CHECK(has(q, expected[i]));
            CHECK(vfree_(q, 0, RELEASE) == 1);
        }
    }

    unsigned char *code = valloc_(NULL, PG, RESERVE, 4);
    CHECK(code != NULL);
    if (code) {
        CHECK(valloc_(code, PG, COMMIT, 4) == code);
        const unsigned char body[] = {0xb8, 42, 0, 0, 0, 0xc3};
        memcpy(code, body, sizeof body);
        CHECK(valloc_(code, PG, COMMIT, 0x20) == code);
        int (*fn)(void);
        void *ptr = code;
        memcpy(&fn, &ptr, sizeof fn);
        CHECK(fn() == 42);

        const U denied[] = {0x40, 0x80, 0x140, 0x180, 0x240, 0x440};
        for (size_t i = 0; i < sizeof denied / sizeof denied[0]; i++) {
            alloc_fails(NULL, PG, COMMIT, denied[i], 5);
            alloc_fails(NULL, PG, RESERVE, denied[i], 5);
            alloc_fails(NULL, PG, BOTH, denied[i], 5);
            alloc_fails(code, PG, COMMIT, denied[i], 5);
            CHECK(has(code, "r-xp"));
        }
        CHECK(vfree_(code, 0, RELEASE) == 1);
    }

    alloc_fails(NULL, 0, BOTH, 4, 87);
    alloc_fails(NULL, PG, 0, 4, 87);
    alloc_fails(NULL, PG, 0x100000, 4, 87);
    alloc_fails(NULL, PG, RELEASE, 4, 87);
    alloc_fails(NULL, PG, BOTH | 0x80000000u, 4, 87);
    alloc_fails(NULL, PG, 0x80000, 4, 50);
    alloc_fails(NULL, PG, BOTH | 0x20000000, 4, 50);
    alloc_fails(NULL, PG, BOTH, 0, 87);
    alloc_fails(NULL, PG, BOTH, 6, 87);
    alloc_fails(NULL, PG, BOTH, 0x80000004u, 87);
    alloc_fails(NULL, PG, BOTH, 8, 50);
    alloc_fails(NULL, PG, BOTH, 0x104, 50);
    alloc_fails(NULL, UINT64_MAX, BOTH, 4, 8);
    alloc_fails(NULL, UINT64_C(4) * 1024 * 1024 * 1024 + 1, RESERVE, 4, 8);
    alloc_fails((void *)(uintptr_t)1, PG, RESERVE, 4, 487);
    alloc_fails((void *)(UINTPTR_MAX - 10), 100, RESERVE, 4, 487);
    fail_mmap = 1;
    alloc_fails(NULL, PG, BOTH, 4, 8);
    fail_mmap = 1;
    alloc_fails((void *)(uintptr_t)0x600000000000ull, PG, BOTH, 4, 8);
    CHECK(wx_requests == 0);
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
        if (args[i].kind) {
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
    OP(0x48, 0x3d); e32(s, (uint32_t)value);
    require(s, EQ);
}
static void save(synth *s, int slot)
{
    OP(0x48, 0x85, 0xc0); require(s, NE);
    OP(0x48, 0xa9); e32(s, 0xffff); require(s, EQ);
    OP(0x48, 0x89, 0x83); e32(s, (uint32_t)slot);
}
static void expect_slot(synth *s, int slot, uint32_t offset)
{
    OP(0x4c, 0x8b, 0x93); e32(s, (uint32_t)slot);
    if (offset) { OP(0x4d, 0x8d, 0x92); e32(s, offset); }
    OP(0x4c, 0x39, 0xd0); require(s, EQ);
}
static void write_byte(synth *s, int slot, int offset, uint8_t value)
{
    OP(0x4c, 0x8b, 0x93); e32(s, (uint32_t)slot);
    OP(0x41, 0xc6, 0x82); e32(s, (uint32_t)offset); e8(s, value);
}
static void check_byte(synth *s, int slot, int offset, uint8_t value)
{
    OP(0x4c, 0x8b, 0x93); e32(s, (uint32_t)slot);
    OP(0x41, 0x80, 0xba); e32(s, (uint32_t)offset); e8(s, value);
    require(s, EQ);
}
static void expect_error(synth *s, int error)
{
    call(s, GET_ERROR, Z, Z, Z, Z);
    expect(s, error);
}

static void build(synth *s, int use_exit)
{
    synth_init(s, 1);
    pc = 0; check_id = 0;
    uint8_t *d = at(s, 0x1000);
    w32(d, ILT); w32(d + 12, 0x1040); w32(d + 16, IAT);
    put_str(s, 0x1040, "KERNEL32.dll");
    for (uint32_t i = 0; i < NAMES; i++) {
        uint32_t name = 0x1200 + i * 0x20;
        put_str(s, name + 2, names[i]);
        put_ptr(s, ILT + i * 8, name);
        put_ptr(s, IAT + i * 8, name);
    }
    set_dir(s, 1, 0x1000, 40);
    OP(0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8d, 0x1d);
    e32(s, DATA - (CODE + pc + 4));

    call(s, SET_ERROR, V(1234), Z, Z, Z);
    call(s, ALLOC, Z, V(3 * PG), V(RESERVE), V(4)); save(s, 0);
    expect_error(s, 1234);
    call(s, ALLOC, SO(0, PG + 3), V(10), V(COMMIT), V(4)); expect_slot(s, 0, PG);
    check_byte(s, 0, PG, 0);
    check_byte(s, 0, 2 * PG - 1, 0);
    write_byte(s, 0, PG, 0x5a);
    call(s, ALLOC, SO(0, PG), V(1), V(COMMIT), V(4)); expect_slot(s, 0, PG);
    check_byte(s, 0, PG, 0x5a);

    call(s, ALLOC, SO(0, PG), V(1), V(COMMIT), V(0x40)); expect(s, 0);
    expect_error(s, 5);
    call(s, ALLOC, Z, V(PG), V(BOTH), V(0x80)); expect(s, 0);
    expect_error(s, 5);
    call(s, ALLOC, Z, V(0), V(BOTH), V(4)); expect(s, 0);
    expect_error(s, 87);
    call(s, ALLOC, SO(0, 3 * PG), V(1), V(COMMIT), V(4)); expect(s, 0);
    expect_error(s, 487);
    check_byte(s, 0, PG, 0x5a);

    call(s, FREE, S(0), V(0), V(DECOMMIT), Z); expect(s, 1);
    call(s, ALLOC, S(0), V(3 * PG), V(COMMIT), V(4)); expect_slot(s, 0, 0);
    check_byte(s, 0, PG, 0);
    write_byte(s, 0, 3 * PG - 1, 0x7f);
    check_byte(s, 0, 3 * PG - 1, 0x7f);
    call(s, FREE, SO(0, PG), V(0), V(RELEASE), Z); expect(s, 0);
    expect_error(s, 487);
    call(s, FREE, S(0), V(0), V(RELEASE), Z); expect(s, 1);
    call(s, FREE, S(0), V(0), V(RELEASE), Z); expect(s, 0);
    expect_error(s, 487);

    call(s, ALLOC, Z, V(PG), V(COMMIT), V(4)); save(s, 8);
    check_byte(s, 8, 0, 0);
    write_byte(s, 8, 0, 1);
    call(s, FREE, S(8), V(0), V(RELEASE), Z); expect(s, 1);

    /* Leave a region allocated to verify cleanup when the program ends. */
    call(s, ALLOC, Z, V(PG), V(BOTH), V(4)); save(s, 16);
    if (use_exit) call(s, EXIT_PROCESS, V(7), Z, Z, Z);
    OP(0x31, 0xc0);
    epilogue(s);
    w32(s->buf + s->opt_off + 16, CODE);
    w32(s->buf + s->opt_off + 240 + 36, 0xE0000060u);
}

static void run_image(uint8_t *data, size_t size, int mode)
{
    pe_image img; pe_loaded l; char err[256] = "";
    int parsed = pe_parse(&img, data, size, err, sizeof err);
    CHECK(parsed == 0);
    if (parsed) { fprintf(stderr, "parse: %s\n", err); return; }
    pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                      .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
    int rc = pe_load(&img, &o, &l, err, sizeof err);
    if (mode == 2) {
        CHECK(rc != 0);
        if (!rc) pe_unload(&l);
        return;
    }
    CHECK(rc == 0);
    if (rc) { fprintf(stderr, "load: %s\n", err); return; }
    CHECK(l.imports_bound == NAMES && l.imports_unresolved == 0);
    for (uint32_t i = 0; i < NAMES; i++) {
        uint64_t bound;
        memcpy(&bound, l.base + IAT + i * 8, 8);
        CHECK(bound == (uint64_t)(uintptr_t)res("kernel32.dll", names[i]));
    }
    int result = win32_run_exe(l.entry, "");
    CHECK(result == (mode == 1 ? 7 : 0));
    if (result != (mode == 1 ? 7 : 0)) fprintf(stderr, "synthetic program returned %d\n", result);
    CHECK(l.base != NULL);
    uintptr_t leftover;
    memcpy(&leftover, l.base + DATA + 16, sizeof leftover);
    CHECK(leftover != 0);
    if (leftover) CHECK(perms((void *)leftover)[0] == 'x');
    pe_unload(&l);
}

typedef struct { pe_loaded *loaded; int matched[NAMES]; } external_ctx;

static int check_external(const pe_import *imp, void *ctx)
{
    external_ctx *c = ctx;
    for (int i = 0; i < NAMES; i++) {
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
            for (int i = 0; i < 2; i++) CHECK(c.matched[i] == 1);
            printf("external PE32+: %ld imports bound, %ld unresolved; not executed\n",
                   l.imports_bound, l.imports_unresolved);
            pe_unload(&l);
        } else fprintf(stderr, "external load: %s\n", err);
    }
    free(data);
}

static void *exit_memory;
static void verify_exit(void)
{
    if (!exit_memory || !has(exit_memory, "xxxx")) _exit(91);
}

int main(int argc, char **argv)
{
    static synth s;
    real_valloc = res("kernel32.dll", "VirtualAlloc");
    real_vfree = res("kernel32.dll", "VirtualFree");
    valloc_ = monitored_alloc;
    vfree_ = monitored_free;
    last_error = res("kernel32.dll", "GetLastError");
    set_error = res("kernel32.dll", "SetLastError");

    if (argc == 2 && !strcmp(argv[1], "--host-exit")) {
        if (atexit(verify_exit) != 0) return 1;
        exit_memory = valloc_(NULL, PG, BOTH, 4);
        if (!exit_memory) return 1;
        return 0;
    }

    H (WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    H (WINAPI *GetProc)(H, const char *) = res("kernel32.dll", "GetProcAddress");
    H m = GetModule("kernel32.dll");
    CHECK(m != NULL);
    for (int i = 0; i < NAMES; i++) {
        void *p = res("kernel32.dll", names[i]);
        CHECK(win32_resolve("KERNEL32.DLL", names[i], 0, 0) == p);
        CHECK(m && GetProc(m, names[i]) == p);
        for (int j = i + 1; j < NAMES; j++) CHECK(p != res("kernel32.dll", names[j]));
    }
    CHECK(win32_resolve("kernel32.dll", "virtualalloc", 0, 0) == NULL);
    CHECK(win32_resolve("msvcrt.dll", "VirtualAlloc", 0, 0) == NULL);

    test_memory();
    build(&s, 0);
    run_image(s.buf, sizeof s.buf, 0);
    if (argc == 3 && !strcmp(argv[1], "--emit")) {
        FILE *f = fopen(argv[2], "wb");
        if (!f) { perror(argv[2]); exit(1); }
        CHECK(fwrite(s.buf, 1, sizeof s.buf, f) == sizeof s.buf);
        CHECK(fclose(f) == 0);
    }
    put_str(&s, 0x1202, "WcosUnknown");
    run_image(s.buf, sizeof s.buf, 2);
    build(&s, 1);
    run_image(s.buf, sizeof s.buf, 1);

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

    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); exit(1); }
    if (pid == 0) {
        execl("/proc/self/exe", "/proc/self/exe", "--host-exit", (char *)NULL);
        _exit(127);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    CHECK(wx_requests == 0);
    if (argc == 2) test_external(argv[1]);
    printf("test_win32_kernel32_virtual: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
