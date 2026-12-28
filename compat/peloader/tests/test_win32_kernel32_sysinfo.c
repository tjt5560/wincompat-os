/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for working KERNEL32 system information, disk space and local time. */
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
#include <sched.h>
#include <sys/wait.h>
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

enum { SYSINFO, MEMORY, DISKEX, DISK, TOLOCAL, TOUTC, TERMINATOR,
       GET_ERROR, SET_ERROR, EXIT_PROCESS, NAMES };
/* The second import descriptor starts at GET_ERROR. */
static const char *const names[NAMES] = {
    "GetSystemInfo", "GlobalMemoryStatusEx", "GetDiskFreeSpaceExW", "GetDiskFreeSpaceW",
    "FileTimeToLocalFileTime", "LocalFileTimeToFileTime", NULL,
    "GetLastError", "SetLastError", "ExitProcess"
};
static const char *dll_for(int i) { (void)i; return "kernel32.dll"; }

typedef struct { U lo, hi; } FT;
typedef struct {
    uint16_t architecture, reserved;
    U page_size;
    void *minimum, *maximum;
    uintptr_t mask;
    U processors, type, granularity;
    uint16_t level, revision;
} SYS;
typedef struct {
    U length, load;
    uint64_t total_phys, avail_phys, total_commit, avail_commit;
    uint64_t total_virtual, avail_virtual, extended;
} MEM;

static void (WINAPI *sys_)(void *);
static int (WINAPI *mem_)(void *);
static int (WINAPI *diskex_)(const W16 *, void *, void *, void *);
static int (WINAPI *disk_)(const W16 *, void *, void *, void *, void *);
static int (WINAPI *tolocal_)(const FT *, FT *);
static int (WINAPI *toutc_)(const FT *, FT *);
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


#define FD 0x2c00u
#define FI 0x2f00u
#define FH 0x3000u
#define CH 0x3010u

static void mem_expect(synth *s, uint32_t off, uint32_t value)
{
    OP(0x81, 0xbb); e32(s, off); e32(s, value);
    require(s, EQ);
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

    put_wide(s, 0x000, "入力-😀");
    put_wide(s, 0x040, "missing");
    w32(at(s, DATA + 0x200), 64);
    uint64_t utc = 133000000000000123ULL;
    uint64_t local = utc + 19800ULL * 10000000ULL; /* UTC+05:30 */
    w64(at(s, DATA + 0x100), utc);
    OP(0x53, 0x48, 0x83, 0xec, 0x50, 0x48, 0x8d, 0x1d);
    e32(s, DATA - (CODE + pc + 4));

    C1(SYSINFO, L(0x300));
    mem_expect(s, 0x300, 9);
    mem_expect(s, 0x304, 4096);
    mem_expect(s, 0x328, 65536);

    C1(MEMORY, L(0x200)); expect(s, 1);
    mem_expect(s, 0x200, 64);
    C1(MEMORY, L(0x300)); expect(s, 0); expect_error(s, 87);

    call(s, DISKEX, L(0x000), L(0x400), L(0x408), L(0x410)); expect(s, 1);
    OP(0x48, 0x83, 0xbb); e32(s, 0x408); e8(s, 0); /* cmp qword [rbx+0x408], 0 */
    require(s, NE);
    call(s, DISKEX, L(0x040), L(0x400), Z, Z); expect(s, 0); expect_error(s, 2);

    OP(0x48, 0x8d, 0x83); e32(s, 0x42c); /* lea rax, [rbx+0x42c] */
    OP(0x48, 0x89, 0x44, 0x24, 0x20);   /* mov [rsp+0x20], rax */
    call(s, DISK, Z, L(0x420), L(0x424), L(0x428)); expect(s, 1);
    OP(0x81, 0xbb); e32(s, 0x42c); e32(s, 0);
    require(s, NE);

    C2(TOLOCAL, L(0x100), L(0x108)); expect(s, 1);
    mem_expect(s, 0x108, (uint32_t)local);
    mem_expect(s, 0x10c, (uint32_t)(local >> 32));
    C2(TOUTC, L(0x108), L(0x110)); expect(s, 1);
    mem_expect(s, 0x110, (uint32_t)utc);
    mem_expect(s, 0x114, (uint32_t)(utc >> 32));
    C2(TOUTC, Z, L(0x110)); expect(s, 0); expect_error(s, 87);

    if (use_exit) C1(EXIT_PROCESS, V(7));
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
    CHECK(mkdir("入力-😀", 0755) == 0);
    int result = win32_run_exe(l.entry, "app");
    CHECK(result == (mode == 1 ? 7 : 0));
    if (result != (mode == 1 ? 7 : 0)) dprintf(diag, "synthetic program returned %d\n", result);
    CHECK(fd_count() == before);
    CHECK(rmdir("入力-😀") == 0);
    pe_unload(&l);
}

static uint64_t ticks(FT t) { return ((uint64_t)t.hi << 32) | t.lo; }
static FT ft(uint64_t v) { FT t = {(U)v, (U)(v >> 32)}; return t; }

static void zone(const char *z)
{
    if (setenv("TZ", z, 1)) fatal("setenv");
    tzset();
}

static void test_system(void)
{
    struct { uint64_t before; SYS v; uint64_t after; } g;
    memset(&g, 0xa5, sizeof g);
    CHECK(sizeof(SYS) == 48);
    CHECK(offsetof(SYS, minimum) == 8);
    CHECK(offsetof(SYS, mask) == 24);
    CHECK(offsetof(SYS, processors) == 32);
    CHECK(offsetof(SYS, level) == 44);
    set_error(1234);
    sys_(&g.v);
    CHECK(last_error() == 1234);
    CHECK(g.before == UINT64_C(0xa5a5a5a5a5a5a5a5) && g.after == g.before);
    CHECK(g.v.architecture == 9 && g.v.reserved == 0);
    CHECK(g.v.page_size == (U)sysconf(_SC_PAGESIZE));
    CHECK((uintptr_t)g.v.minimum == 0x10000);
    CHECK((uintptr_t)g.v.maximum > (uintptr_t)&g);
    CHECK(g.v.processors >= 1 && g.v.processors <= 64);
    CHECK((U)__builtin_popcountll(g.v.mask) == g.v.processors);
    CHECK(g.v.type == 8664 && g.v.granularity == 65536);
    CHECK(g.v.level >= 6);
    FAILS((sys_(NULL), 0), 87);

    cpu_set_t saved, one;
    CPU_ZERO(&saved); CPU_ZERO(&one);
    int ok = sched_getaffinity(0, sizeof saved, &saved) == 0;
    CHECK(ok);
    if (ok) {
        int chosen = -1;
        for (int i = 0; i < CPU_SETSIZE; i++) if (CPU_ISSET(i, &saved)) { chosen = i; break; }
        CHECK(chosen >= 0);
        if (chosen >= 0) {
            CPU_SET(chosen, &one);
            CHECK(sched_setaffinity(0, sizeof one, &one) == 0);
            SYS v;
            sys_(&v);
            CHECK(v.processors == 1);
            CHECK(v.mask == (uintptr_t)1 << (chosen < 64 ? chosen : 0));
            CHECK(sched_setaffinity(0, sizeof saved, &saved) == 0);
        }
    }
}

static void test_memory(void)
{
    struct { uint64_t before; MEM v; uint64_t after; } g;
    memset(&g, 0x5a, sizeof g);
    CHECK(sizeof(MEM) == 64);
    CHECK(offsetof(MEM, total_phys) == 8);
    CHECK(offsetof(MEM, extended) == 56);
    FAILS(mem_(NULL), 87);
    g.v.length = 0;
    unsigned char snapshot[sizeof g];
    memcpy(snapshot, &g, sizeof g);
    FAILS(mem_(&g.v), 87);
    CHECK(!memcmp(snapshot, &g, sizeof g));
    g.v.length = 32;
    FAILS(mem_(&g.v), 87);
    g.v.length = 64;
    CHECK(mem_(&g.v) == 1);
    CHECK(g.before == UINT64_C(0x5a5a5a5a5a5a5a5a) && g.after == g.before);
    CHECK(g.v.length == 64 && g.v.load <= 100);
    uint64_t physical = (uint64_t)sysconf(_SC_PHYS_PAGES) * (uint64_t)sysconf(_SC_PAGESIZE);
    CHECK(g.v.total_phys == physical);
    CHECK(g.v.avail_phys > 0 && g.v.avail_phys <= g.v.total_phys);
    CHECK(g.v.total_commit >= g.v.avail_commit);
    CHECK(g.v.total_virtual > 0 && g.v.avail_virtual > 0);
    CHECK(g.v.avail_virtual <= g.v.total_virtual);
    CHECK(g.v.extended == 0);

    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        struct rlimit lim;
        if (getrlimit(RLIMIT_AS, &lim)) _exit(2);
        /* Keep enough address space for sanitizer runtimes. */
        unsigned long long pages = 0;
        FILE *f = fopen("/proc/self/statm", "r");
        if (!f || fscanf(f, "%llu", &pages) != 1) _exit(2);
        fclose(f);
        uint64_t cap = (uint64_t)pages * (uint64_t)sysconf(_SC_PAGESIZE) + UINT64_C(256) * 1024 * 1024;
        if (lim.rlim_cur != RLIM_INFINITY && cap > lim.rlim_cur) _exit(0);
        lim.rlim_cur = (rlim_t)cap;
        if (setrlimit(RLIMIT_AS, &lim)) _exit(2);
        MEM v = {.length = 64};
        if (!mem_(&v)) _exit(3);
        if (v.total_virtual != cap || v.avail_virtual > cap || v.total_commit > cap ||
            v.avail_commit > v.total_commit) _exit(4);
        _exit(0);
    }
    if (child > 0) {
        int status = 0;
        CHECK(waitpid(child, &status, 0) == child);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
}

static void check_disk(const char *input, const char *actual)
{
    struct statvfs fs;
    CHECK(statvfs(actual, &fs) == 0);
    uint64_t unit = fs.f_frsize ? fs.f_frsize : fs.f_bsize;
    unsigned char a[10], t[10], f[10];
    memset(a, 0xa5, sizeof a); memset(t, 0xa5, sizeof t); memset(f, 0xa5, sizeof f);
    const W16 *w = input ? wide(input) : NULL;
    CHECK(diskex_(w, a + 1, t + 1, f + 1) == 1);
    uint64_t av, total, free_n;
    memcpy(&av, a + 1, 8); memcpy(&total, t + 1, 8); memcpy(&free_n, f + 1, 8);
    CHECK(total == (uint64_t)fs.f_blocks * unit);
    CHECK(av <= free_n && free_n <= total);
    CHECK(a[0] == 0xa5 && a[9] == 0xa5 && t[0] == 0xa5 && t[9] == 0xa5 && f[0] == 0xa5 && f[9] == 0xa5);

    U per = 0, sector = 0, free_c = 0, total_c = 0;
    CHECK(disk_(w, &per, &sector, &free_c, &total_c) == 1);
    CHECK(per > 0 && sector > 0);
    uint64_t cluster = (uint64_t)per * sector;
    CHECK(cluster >= unit && cluster % unit == 0);
    CHECK((uint64_t)total_c * cluster <= total);
    CHECK(total - (uint64_t)total_c * cluster < cluster);
    CHECK(free_c <= total_c);
}

static void test_disk(const char *base)
{
    CHECK(mkdir("入力-😀", 0755) == 0);
    CHECK(symlink("入力-😀", "link") == 0);
    make_file("file", "data");
    check_disk(NULL, ".");
    check_disk(".", ".");
    check_disk("/", "/");
    check_disk(base, base);
    check_disk("入力-😀", "入力-😀");
    check_disk("link", "link");
    if (access("/dev/shm", R_OK) == 0) check_disk("/dev/shm", "/dev/shm");

    char path[PATH_MAX + 32];
    snprintf(path, sizeof path, "%s\\入力-😀\\", base);
    check_disk(path, "入力-😀");

    uint64_t only = 0;
    CHECK(diskex_(NULL, NULL, NULL, NULL) == 1);
    CHECK(diskex_(NULL, NULL, &only, NULL) == 1 && only > 0);
    CHECK(disk_(NULL, NULL, NULL, NULL, NULL) == 1);

    struct { const char *path; U error; } bad[] = {
        {"missing", 2}, {"missing/child", 3}, {"", 3}, {"file", 267},
        {"C:\\", 50}, {"\\\\server\\share\\", 50}
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        uint64_t a = 11, b = 12, c = 13;
        U d = 14, e = 15, f = 16, g = 17;
        FAILS(diskex_(wide(bad[i].path), &a, &b, &c), bad[i].error);
        FAILS(disk_(wide(bad[i].path), &d, &e, &f, &g), bad[i].error);
        CHECK(a == 11 && b == 12 && c == 13 && d == 14 && e == 15 && f == 16 && g == 17);
    }
    uint64_t a = 1;
    FAILS(diskex_(NULL, NULL, NULL, NULL) && diskex_(wide("missing"), &a, NULL, NULL), 2);
    W16 invalid[] = {0xd800, 0};
    FAILS(diskex_(invalid, NULL, NULL, NULL), 1113);
    FAILS(disk_(invalid, NULL, NULL, NULL, NULL), 1113);
    CHECK(unlink("file") == 0 && unlink("link") == 0 && rmdir("入力-😀") == 0);
}

static void test_time(void)
{
    const uint64_t max = UINT64_C(0x7fffffffffffffff);
    const uint64_t samples[] = {133000000000000123ULL, 134000000000000007ULL,
                                UINT64_C(11644473600) * 10000000ULL};
    struct { const char *tz; int fixed; int64_t offset; } zones[] = {
        {"UTC0", 1, 0}, {"IST-5:30", 1, 19800}, {"NPT-5:45", 1, 20700},
        {"EST5", 1, -18000}, {"America/Toronto", 0, 0}
    };
    for (size_t z = 0; z < sizeof zones / sizeof zones[0]; z++) {
        zone(zones[z].tz);
        int64_t offset = zones[z].offset;
        if (!zones[z].fixed) {
            time_t now = time(NULL);
            struct tm tm;
            CHECK(localtime_r(&now, &tm) != NULL);
            offset = tm.tm_gmtoff;
            CHECK(offset == -18000 || offset == -14400);
        }
        for (size_t i = 0; i < sizeof samples / sizeof samples[0]; i++) {
            FT in = ft(samples[i]), local = {0}, back = {0};
            uint64_t expected = (uint64_t)((int64_t)samples[i] + offset * 10000000LL);
            CHECK(tolocal_(&in, &local) == 1);
            CHECK(ticks(local) == expected);
            CHECK(toutc_(&local, &back) == 1);
            CHECK(ticks(back) == samples[i]);
        }
    }

    FT sentinel = {0x12345678, 0x23456789}, out = sentinel;
    FT zero = ft(0), high = ft(max), invalid = ft(UINT64_MAX);
    zone("EST5");
    FAILS(tolocal_(&zero, &out), 87);
    CHECK(ticks(out) == ticks(sentinel));
    FAILS(toutc_(&high, &out), 87);
    CHECK(ticks(out) == ticks(sentinel));
    CHECK(toutc_(&zero, &out) == 1 && ticks(out) == 18000ULL * 10000000ULL);
    zone("IST-5:30");
    out = sentinel;
    FAILS(toutc_(&zero, &out), 87);
    FAILS(tolocal_(&high, &out), 87);
    CHECK(ticks(out) == ticks(sentinel));
    zone("UTC0");
    CHECK(tolocal_(&zero, &out) == 1 && ticks(out) == 0);
    CHECK(toutc_(&high, &out) == 1 && ticks(out) == max);
    out = sentinel;
    FAILS(tolocal_(&invalid, &out), 87);
    FAILS(toutc_(&invalid, &out), 87);
    FAILS(tolocal_(NULL, &out), 87);
    FAILS(toutc_(NULL, &out), 87);
    FAILS(tolocal_(&zero, NULL), 87);
    FAILS(toutc_(&zero, NULL), 87);
    FAILS(tolocal_(&out, &out), 87);
    FAILS(toutc_(&out, &out), 87);
    CHECK(ticks(out) == ticks(sentinel));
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
    sys_ = res("kernel32.dll", "GetSystemInfo");
    mem_ = res("kernel32.dll", "GlobalMemoryStatusEx");
    diskex_ = res("kernel32.dll", "GetDiskFreeSpaceExW");
    disk_ = res("kernel32.dll", "GetDiskFreeSpaceW");
    tolocal_ = res("kernel32.dll", "FileTimeToLocalFileTime");
    toutc_ = res("kernel32.dll", "LocalFileTimeToFileTime");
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
    CHECK(win32_resolve("kernel32.dll", "GETSYSTEMINFO", 0, 0) == NULL);

    char original[PATH_MAX], base[PATH_MAX];
    current(original);
    char dir[] = "/tmp/wcos-kernel32-sysinfo-XXXXXX";
    if (!mkdtemp(dir)) fatal("mkdtemp");
    if (!realpath(dir, base) || chdir(base)) fatal("temporary directory");

    test_system();
    test_memory();
    test_disk(base);
    test_time();
    zone("IST-5:30");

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
    printf("test_win32_kernel32_sysinfo: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
