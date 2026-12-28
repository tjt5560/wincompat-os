/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for MSVCRT threads, KERNEL32 named events and processor affinity. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <dirent.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
typedef uint16_t W16;
typedef void *H;
typedef unsigned (WINAPI *thread_fn)(void *);
static int checks, failures, diag = 2;
#define CHECK(c) do { checks++; if (!(c)) { failures++; dprintf(diag, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
static void fatal(const char *s) { dprintf(diag, "%s failed\n", s); exit(1); }

static void *res(const char *dll, const char *name)
{
    void *p = win32_resolve(dll, name, 0, 0);
    if (!p) { dprintf(diag, "missing export %s!%s\n", dll, name); exit(1); }
    return p;
}

#define CURRENT_PROCESS ((H)(intptr_t)-1)
#define CURRENT_THREAD ((H)(intptr_t)-2)
#define INF 0xffffffffu
enum { BEGIN, RESUME, OPEN_EVENT, GET_AFF, SET_PROC_AFF, SET_THREAD_AFF, TERMINATOR,
       GET_ERROR, SET_ERROR, EXIT_PROCESS, CLOSE_HANDLE, WAIT_ONE, CREATE_EVENT, SET_EVENT, NAMES };
/* BEGIN comes from MSVCRT; all other imports come from KERNEL32. */
static const char *const names[NAMES] = {
    "_beginthreadex", "ResumeThread", "OpenEventW", "GetProcessAffinityMask",
    "SetProcessAffinityMask", "SetThreadAffinityMask", NULL,
    "GetLastError", "SetLastError", "ExitProcess", "CloseHandle", "WaitForSingleObject",
    "CreateEventW", "SetEvent"
};
static const char *dll_for(int i) { return i == BEGIN ? "msvcrt.dll" : "kernel32.dll"; }

static uintptr_t (WINAPI *begin)(void *, unsigned, thread_fn, void *, unsigned, unsigned *);
static U (WINAPI *resume)(H);
static H (WINAPI *open_event)(U, int, const W16 *);
static int (WINAPI *get_aff)(H, uintptr_t *, uintptr_t *);
static int (WINAPI *set_proc_aff)(H, uintptr_t);
static uintptr_t (WINAPI *set_thread_aff)(H, uintptr_t);
static H (WINAPI *create_event)(void *, int, int, const W16 *);
static int (WINAPI *set_event)(H);
static int (WINAPI *reset_event)(H);
static H (WINAPI *create_sem)(void *, int32_t, int32_t, const W16 *);
static int (WINAPI *release_sem)(H, int32_t, int32_t *);
static int (WINAPI *close_handle)(H);
static U (WINAPI *wait_one)(H, U);
static U (WINAPI *wait_many)(U, const H *, int, U);
static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);
static U (WINAPI *thread_id)(void);
static void (WINAPI *sleep_ms)(U);
static void (WINAPI *exit_process)(U);
static void (WINAPI *init_cs)(void *);
static void (WINAPI *enter_cs)(void *);
static void (WINAPI *leave_cs)(void *);
static void *(WINAPI *crt_malloc_fn)(uint64_t);
static void (WINAPI *crt_free_fn)(void *);

static const W16 *wide(const char *s)
{
    static W16 ring[8][300];
    static unsigned index;
    W16 *out = ring[index++ % 8];
    size_t n = 0;
    while (s[n] && n < 299) { out[n] = (unsigned char)s[n]; n++; }
    out[n] = 0;
    return out;
}
static size_t wlen(const W16 *s) { size_t n = 0; while (s[n]) n++; return n; }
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
    e32(s, (uint32_t)((int)(fn == BEGIN ? 0x1710u : IAT + (uint32_t)fn * 8) - (int)DATA));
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
    /* MSVCRT has its own lookup and address tables. */
    w32(d, 0x1700); w32(d + 12, 0x1060); w32(d + 16, 0x1710);
    w32(d + 20, ILT + RESUME * 8);
    w32(d + 32, 0x1070);
    w32(d + 36, IAT + RESUME * 8);
    w32(d + 40, ILT + GET_ERROR * 8);
    w32(d + 52, 0x1070);
    w32(d + 56, IAT + GET_ERROR * 8);
    put_str(s, 0x1060, "MSVCRT.dll");
    put_str(s, 0x1070, "KERNEL32.dll");
    for (uint32_t i = 0; i < NAMES; i++) {
        if (i == TERMINATOR) continue;
        uint32_t name = 0x1200 + i * 0x20;
        put_str(s, name + 2, names[i]);
        put_ptr(s, ILT + i * 8, name);
        put_ptr(s, IAT + i * 8, name);
    }
    put_ptr(s, 0x1700, 0x1200);
    put_ptr(s, 0x1710, 0x1200);
    set_dir(s, 1, 0x1000, 80);
    put_wide(s, 0x000, "synthetic-event");

    OP(0x53, 0x48, 0x83, 0xec, 0x50, 0x48, 0x8d, 0x1d);
    e32(s, DATA - (CODE + pc + 4));

    call(s, CREATE_EVENT, Z, V(1), Z, L(0x000)); nonzero(s); store(s, 0x200);
    call(s, OPEN_EVENT, V(0x1f0003), Z, L(0x000), Z); nonzero(s); store(s, 0x210);
    call(s, GET_AFF, V(UINT64_MAX), L(0x220), L(0x228), Z); expect(s, 1);
    call(s, SET_PROC_AFF, V(UINT64_MAX), S(0x220), Z, Z); expect(s, 1);

    stack_value(s, 0x20, 4);
    stack_local(s, 0x28, 0x230);
    /* The worker address is patched below. */
    uint32_t worker_patch = pc;
    call(s, BEGIN, Z, Z, L(0x1800), L(0));
    nonzero(s); store(s, 0x208);
    call(s, SET_THREAD_AFF, S(0x208), S(0x220), Z, Z); nonzero(s);
    C2(WAIT_ONE, S(0x208), Z); expect(s, 258);
    C2(WAIT_ONE, S(0x210), Z); expect(s, 258);
    C1(RESUME, S(0x208)); expect(s, 1);
    C2(WAIT_ONE, S(0x208), V(INF)); expect(s, 0);
    C2(WAIT_ONE, S(0x210), Z); expect(s, 0);
    C1(CLOSE_HANDLE, S(0x208)); expect(s, 1);
    C1(CLOSE_HANDLE, S(0x200)); expect(s, 1);
    C1(CLOSE_HANDLE, S(0x210)); expect(s, 1);

    /* Leave a suspended thread for the loader to clean up. */
    stack_value(s, 0x20, 4);
    stack_value(s, 0x28, 0);
    uint32_t second_patch = pc;
    call(s, BEGIN, Z, Z, L(0x1800), L(0));
    nonzero(s);
    if (use_exit) C1(EXIT_PROCESS, V(7));
    OP(0x31, 0xc0);
    epilogue(s);

    uint32_t worker = CODE + pc;
    OP(0x53, 0x48, 0x83, 0xec, 0x50, 0x48, 0x89, 0xcb); /* mov rbx, rcx */
    C1(SET_EVENT, S(0x200));
    OP(0x31, 0xc0);
    epilogue(s);

    uint32_t patches[2] = {worker_patch, second_patch};
    for (int i = 0; i < 2; i++) {
        uint8_t *p = at(s, CODE + patches[i] + 20);
        /* lea r8, [rbx + disp32] */
        CHECK(p[0] == 0x4c && p[1] == 0x8d && p[2] == 0x83);
        w32(p + 3, worker - DATA);
    }
    w32(s->buf + s->opt_off + 16, CODE);
    w32(s->buf + s->opt_off + 240 + 36, 0xE0000060u);
}

static int count_dir(const char *path)
{
    DIR *d = opendir(path);
    if (!d) fatal(path);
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
        memcpy(&bound, l.base + (i == BEGIN ? 0x1710u : IAT + (uint32_t)i * 8), 8);
        CHECK(bound == (uint64_t)(uintptr_t)res(dll_for(i), names[i]));
    }
    int result = win32_run_exe(l.entry, "app");
    CHECK(result == (mode == 1 ? 7 : 0));
    if (result != (mode == 1 ? 7 : 0)) dprintf(diag, "synthetic program returned %d\n", result);
    pe_unload(&l);
}

typedef struct {
    H gate, ready, done;
    atomic_int started;
    atomic_uint id;
    unsigned error;
} worker_state;

static WINAPI unsigned gated_worker(void *arg)
{
    worker_state *w = arg;
    atomic_store(&w->id, thread_id());
    set_error(w->error);
    atomic_store(&w->started, 1);
    if (w->ready) set_event(w->ready);
    if (w->gate) wait_one(w->gate, INF);
    if (last_error() != w->error) atomic_store(&w->started, -1);
    if (w->done) set_event(w->done);
    return 0;
}

static WINAPI unsigned simple_worker(void *arg)
{
    atomic_int *n = arg;
    if (n) atomic_fetch_add(n, 1);
    return 3;
}

static H start(thread_fn fn, void *arg, unsigned flags)
{
    H h = (H)begin(NULL, 0, fn, arg, flags, NULL);
    CHECK(h != NULL);
    return h;
}

static void join_close(H h)
{
    CHECK(wait_one(h, 5000) == 0);
    CHECK(close_handle(h) == 1);
}

static void test_events(void)
{
    H e = create_event(NULL, 1, 0, wide("NamedEvent"));
    CHECK(e != NULL && last_error() == 0);
    H again = create_event(NULL, 0, 1, wide("Local\\NamedEvent"));
    CHECK(again != NULL && again != e && last_error() == 183);
    H opened = open_event(0x1f0003, 0, wide("NamedEvent"));
    CHECK(opened != NULL);
    CHECK(wait_one(opened, 0) == 258);
    CHECK(set_event(opened) == 1);
    CHECK(wait_one(e, 0) == 0);
    CHECK(wait_one(again, 0) == 0);
    CHECK(reset_event(again) == 1);
    CHECK(wait_one(opened, 0) == 258);

    H waiter = open_event(0x100000, 0, wide("NamedEvent"));
    H modifier = open_event(2, 0, wide("NamedEvent"));
    CHECK(waiter && modifier);
    FAILS(set_event(waiter), 5);
    FAILS(reset_event(waiter), 5);
    set_error(0);
    CHECK(wait_one(modifier, 0) == INF && last_error() == 5);
    CHECK(set_event(modifier) == 1);
    CHECK(wait_one(waiter, 0) == 0);
    H generic = open_event(0x10000000u, 0, wide("NamedEvent"));
    CHECK(generic != NULL);

    FAILS(open_event(0x1f0003, 0, NULL), 87);
    FAILS(open_event(0x1f0003, 0, wide("")), 87);
    FAILS(open_event(0x1f0003, 0, wide("namedevent")), 2);
    FAILS(open_event(0x1f0003, 1, wide("NamedEvent")), 50);
    FAILS(open_event(0x400, 0, wide("NamedEvent")), 87);
    FAILS(open_event(0x1f0003, 0, wide("bad\\name")), 87);
    FAILS(create_event(NULL, 1, 0, wide("")), 87);
    int security = 0;
    FAILS(create_event(&security, 1, 0, wide("other")), 50);
    H sem = create_sem(NULL, 0, 1, wide("NamedSemaphore"));
    CHECK(sem != NULL);
    FAILS(open_event(0x1f0003, 0, wide("NamedSemaphore")), 6);
    FAILS(create_event(NULL, 1, 0, wide("NamedSemaphore")), 6);
    FAILS(create_sem(NULL, 0, 1, wide("NamedEvent")), 6);

    H all[] = {e, again, opened, waiter, modifier, generic, sem};
    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) CHECK(close_handle(all[i]) == 1);
    FAILS(open_event(0x1f0003, 0, wide("NamedEvent")), 2);
    FAILS(set_event(e), 6);

    H a = create_event(NULL, 0, 1, wide("AutoEvent"));
    H b = open_event(0x1f0003, 0, wide("AutoEvent"));
    CHECK(a && b);
    CHECK(close_handle(a) == 1);
    CHECK(wait_one(b, 0) == 0);
    CHECK(wait_one(b, 0) == 258);
    CHECK(close_handle(b) == 1);
}

static void test_threads(void)
{
    worker_state w = {0};
    w.gate = create_event(NULL, 1, 0, NULL);
    w.ready = create_event(NULL, 1, 0, NULL);
    w.done = create_event(NULL, 0, 0, NULL);
    w.error = 1234;
    unsigned id = 0;
    H h = (H)begin(NULL, 0, gated_worker, &w, 4, &id);
    CHECK(h != NULL);
    CHECK(id != 0 && id != thread_id());
    CHECK(wait_one(h, 0) == 258);
    sleep_ms(5);
    CHECK(atomic_load(&w.started) == 0);
    CHECK(resume(h) == 1);
    CHECK(wait_one(w.ready, 5000) == 0);
    CHECK(atomic_load(&w.id) == id);
    CHECK(resume(h) == 0);
    CHECK(resume(CURRENT_THREAD) == 0);
    set_error(99);
    CHECK(wait_one(h, 2) == 258);
    CHECK(last_error() == 99);
    H both[] = {h, w.done};
    CHECK(wait_many(2, both, 1, 0) == 258);
    CHECK(set_event(w.gate) == 1);
    CHECK(wait_many(2, both, 1, INF) == 0);
    CHECK(atomic_load(&w.started) == 1);
    CHECK(wait_one(h, 0) == 0);
    CHECK(wait_many(1, &h, 0, 0) == 0);
    H dup[] = {h, h};
    CHECK(wait_many(2, dup, 0, 0) == INF && last_error() == 87);
    FAILS(set_event(h), 6);
    CHECK(resume(h) == INF && last_error() == 5);
    CHECK(close_handle(h) == 1);
    CHECK(resume(h) == INF && last_error() == 6);
    CHECK(wait_one(h, 0) == INF && last_error() == 6);
    CHECK(resume(w.gate) == INF && last_error() == 6);
    CHECK(resume(NULL) == INF && last_error() == 6);
    CHECK(close_handle(w.gate) == 1);
    CHECK(close_handle(w.ready) == 1);
    CHECK(close_handle(w.done) == 1);

    int security = 0;
    FAILS(begin(NULL, 0, NULL, NULL, 0, NULL), 87);
    FAILS(begin(&security, 0, simple_worker, NULL, 0, NULL), 50);
    FAILS(begin(NULL, 0, simple_worker, NULL, 1, NULL), 87);

    atomic_int count = 0;
    h = (H)begin(NULL, 1024 * 1024, simple_worker, &count, 0x10000, NULL);
    CHECK(h != NULL); join_close(h);
    h = (H)begin(NULL, 4096, simple_worker, &count, 0, NULL);
    CHECK(h != NULL); join_close(h);
    CHECK(atomic_load(&count) == 2);

    /* Closing a thread handle does not stop the thread. */
    worker_state detached = {0};
    detached.gate = create_event(NULL, 1, 0, NULL);
    detached.done = create_event(NULL, 1, 0, NULL);
    h = start(gated_worker, &detached, 0);
    CHECK(close_handle(h) == 1);
    CHECK(set_event(detached.gate) == 1);
    CHECK(wait_one(detached.done, 5000) == 0);
    CHECK(close_handle(detached.gate) == 1);
    CHECK(close_handle(detached.done) == 1);

    for (int i = 0; i < 100; i++) {
        h = start(simple_worker, &count, 0);
        join_close(h);
    }
    CHECK(atomic_load(&count) == 102);
}

static _Alignas(16) unsigned char cs[64];
static int counter;

static WINAPI unsigned concurrent_worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 500; i++) {
        unsigned char *p = crt_malloc_fn(32);
        if (p) { memset(p, i & 255, 32); crt_free_fn(p); }
        enter_cs(cs);
        enter_cs(cs);
        counter++;
        leave_cs(cs);
        leave_cs(cs);
    }
    return 0;
}

typedef struct { H sem, event; } signal_state;
static WINAPI unsigned signal_worker(void *arg)
{
    signal_state *s = arg;
    sleep_ms(5);
    release_sem(s->sem, 1, NULL);
    set_event(s->event);
    return 0;
}

static void test_concurrency(void)
{
    init_cs(cs);
    counter = 0;
    H threads[4];
    for (int i = 0; i < 4; i++) threads[i] = start(concurrent_worker, NULL, 4);
    for (int i = 0; i < 4; i++) CHECK(resume(threads[i]) == 1);
    CHECK(wait_many(4, threads, 1, 10000) == 0);
    CHECK(counter == 2000);
    for (int i = 0; i < 4; i++) CHECK(close_handle(threads[i]) == 1);

    signal_state s;
    s.sem = create_sem(NULL, 0, 1, NULL);
    s.event = create_event(NULL, 0, 0, wide("cross-thread"));
    H opened = open_event(0x100000, 0, wide("cross-thread"));
    H h = start(signal_worker, &s, 0);
    CHECK(wait_one(opened, INF) == 0);
    CHECK(wait_one(s.sem, INF) == 0);
    join_close(h);
    CHECK(wait_one(opened, 1) == 258);
    set_error(0);
    CHECK(wait_one(opened, INF) == INF && last_error() == 50);
    CHECK(close_handle(opened) == 1);
    CHECK(close_handle(s.event) == 1);
    CHECK(close_handle(s.sem) == 1);
}

static cpu_set_t affinity_of(pid_t tid)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CHECK(sched_getaffinity(tid, sizeof set, &set) == 0);
    return set;
}

static void test_affinity(void)
{
    uintptr_t process = 0, system_mask = 0;
    CHECK(get_aff(CURRENT_PROCESS, &process, &system_mask) == 1);
    CHECK(process != 0 && process == system_mask);
    FAILS(get_aff(NULL, &process, &system_mask), 6);
    FAILS(get_aff(CURRENT_PROCESS, NULL, &system_mask), 998);
    FAILS(get_aff(CURRENT_PROCESS, &process, NULL), 998);
    FAILS(set_proc_aff(NULL, process), 6);
    FAILS(set_proc_aff(CURRENT_PROCESS, 0), 87);
    FAILS(set_thread_aff(NULL, process), 6);
    FAILS(set_thread_aff(CURRENT_THREAD, 0), 87);
    for (unsigned i = 0; i < 64; i++) {
        uintptr_t bit = (uintptr_t)1 << i;
        if (!(system_mask & bit)) {
            FAILS(set_proc_aff(CURRENT_PROCESS, bit), 87);
            FAILS(set_thread_aff(CURRENT_THREAD, bit), 87);
            break;
        }
    }

    uintptr_t first = system_mask & (~system_mask + 1);
    uintptr_t rest = system_mask & ~first;
    uintptr_t second = rest ? rest & (~rest + 1) : first;

    worker_state w = {0};
    w.gate = create_event(NULL, 1, 0, NULL);
    w.ready = create_event(NULL, 1, 0, NULL);
    unsigned id = 0;
    H h = (H)begin(NULL, 0, gated_worker, &w, 4, &id);
    CHECK(h != NULL);
    CHECK(set_thread_aff(h, second) == process);
    cpu_set_t actual = affinity_of((pid_t)id);
    CHECK(CPU_COUNT(&actual) == 1);
    CHECK(set_thread_aff(CURRENT_THREAD, first) == process);
    actual = affinity_of(0);
    CHECK(CPU_COUNT(&actual) == 1);
    uintptr_t p2 = 0, s2 = 0;
    CHECK(get_aff(CURRENT_PROCESS, &p2, &s2) == 1 && p2 == process && s2 == system_mask);

    CHECK(set_proc_aff(CURRENT_PROCESS, first) == 1);
    CHECK(get_aff(CURRENT_PROCESS, &p2, &s2) == 1 && p2 == first && s2 == system_mask);
    cpu_set_t main_set = affinity_of(0), worker_set = affinity_of((pid_t)id);
    CHECK(CPU_COUNT(&main_set) == 1 && CPU_EQUAL(&main_set, &worker_set));
    if (second != first) FAILS(set_thread_aff(h, second), 87);

    H inherited = start(simple_worker, NULL, 4);
    CHECK(set_thread_aff(inherited, first) == first);
    CHECK(resume(inherited) == 1);
    join_close(inherited);

    CHECK(set_proc_aff(CURRENT_PROCESS, system_mask) == 1);
    CHECK(resume(h) == 1);
    CHECK(wait_one(w.ready, 5000) == 0);
    CHECK(set_event(w.gate) == 1);
    CHECK(wait_one(h, 5000) == 0);
    FAILS(set_thread_aff(h, first), 5);
    CHECK(close_handle(h) == 1);
    CHECK(close_handle(w.gate) == 1);
    CHECK(close_handle(w.ready) == 1);
}

static WINAPI unsigned blocked_worker(void *arg)
{
    H e = arg;
    wait_one(e, INF);
    return 0;
}

static WINAPI unsigned sleeping_worker(void *arg)
{
    (void)arg;
    sleep_ms(INF);
    return 0;
}

static WINAPI unsigned exiting_worker(void *arg)
{
    (void)arg;
    exit_process(42);
    return 0;
}

static int cleanup_mode;
static WINAPI U cleanup_entry(void)
{
    H e = create_event(NULL, 1, 0, wide("cleanup-event"));
    if (!e) return 1;
    uintptr_t p = 0, sys = 0;
    if (!get_aff(CURRENT_PROCESS, &p, &sys)) return 2;
    if (!set_proc_aff(CURRENT_PROCESS, p & (~p + 1))) return 3;
    if (!begin(NULL, 0, blocked_worker, e, 0, NULL)) return 4;
    if (!begin(NULL, 0, sleeping_worker, NULL, 0, NULL)) return 5;
    if (!begin(NULL, 0, simple_worker, NULL, 4, NULL)) return 6;
    if (cleanup_mode == 1) exit_process(9);
    if (cleanup_mode == 2) {
        if (!begin(NULL, 0, exiting_worker, NULL, 0, NULL)) return 7;
        wait_one(e, INF);
        return 8;
    }
    return 0;
}

static void test_cleanup(void)
{
    cpu_set_t original = affinity_of(0);
    for (cleanup_mode = 0; cleanup_mode < 3; cleanup_mode++) {
        int result = win32_run_exe((void *)cleanup_entry, "cleanup");
        int expected = cleanup_mode == 0 ? 0 : cleanup_mode == 1 ? 9 : 42;
        CHECK(result == expected);
        if (result != expected) dprintf(diag, "cleanup mode %d returned %d\n", cleanup_mode, result);
        cpu_set_t now = affinity_of(0);
        CHECK(CPU_EQUAL(&original, &now));
        FAILS(open_event(0x1f0003, 0, wide("cleanup-event")), 2);
    }
}

typedef struct { pe_loaded *loaded; int matched[NAMES]; } external_ctx;
static int check_external(const pe_import *imp, void *ctx)
{
    external_ctx *c = ctx;
    for (int i = 0; i < TERMINATOR; i++) {
        if (!strcasecmp(imp->dll, dll_for(i)) && !imp->by_ordinal && imp->name &&
            !strcmp(imp->name, names[i])) {
            uint64_t bound = 0;
            CHECK((size_t)imp->iat_rva + sizeof bound <= c->loaded->size);
            if ((size_t)imp->iat_rva + sizeof bound <= c->loaded->size)
                memcpy(&bound, c->loaded->base + imp->iat_rva, sizeof bound);
            CHECK(bound == (uint64_t)(uintptr_t)res(dll_for(i), names[i]));
            c->matched[i]++;
        }
    }
    return 0;
}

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
#define BIND(var, dll, name) var = res(dll, name)
    BIND(begin, "msvcrt.dll", "_beginthreadex");
    BIND(resume, "kernel32.dll", "ResumeThread");
    BIND(open_event, "kernel32.dll", "OpenEventW");
    BIND(get_aff, "kernel32.dll", "GetProcessAffinityMask");
    BIND(set_proc_aff, "kernel32.dll", "SetProcessAffinityMask");
    BIND(set_thread_aff, "kernel32.dll", "SetThreadAffinityMask");
    BIND(create_event, "kernel32.dll", "CreateEventW");
    BIND(set_event, "kernel32.dll", "SetEvent");
    BIND(reset_event, "kernel32.dll", "ResetEvent");
    BIND(create_sem, "kernel32.dll", "CreateSemaphoreW");
    BIND(release_sem, "kernel32.dll", "ReleaseSemaphore");
    BIND(close_handle, "kernel32.dll", "CloseHandle");
    BIND(wait_one, "kernel32.dll", "WaitForSingleObject");
    BIND(wait_many, "kernel32.dll", "WaitForMultipleObjects");
    BIND(last_error, "kernel32.dll", "GetLastError");
    BIND(set_error, "kernel32.dll", "SetLastError");
    BIND(thread_id, "kernel32.dll", "GetCurrentThreadId");
    BIND(sleep_ms, "kernel32.dll", "Sleep");
    BIND(exit_process, "kernel32.dll", "ExitProcess");
    BIND(init_cs, "kernel32.dll", "InitializeCriticalSection");
    BIND(enter_cs, "kernel32.dll", "EnterCriticalSection");
    BIND(leave_cs, "kernel32.dll", "LeaveCriticalSection");
    BIND(crt_malloc_fn, "msvcrt.dll", "malloc");
    BIND(crt_free_fn, "msvcrt.dll", "free");

    void *(WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    void *(WINAPI *GetProc)(void *, const char *) = res("kernel32.dll", "GetProcAddress");
    for (int i = 0; i < TERMINATOR; i++) {
        void *p = res(dll_for(i), names[i]);
        void *m = GetModule(dll_for(i));
        CHECK(m && GetProc(m, names[i]) == p);
        CHECK(win32_resolve(i == BEGIN ? "kernel32.dll" : "msvcrt.dll", names[i], 0, 0) == NULL);
        for (int j = i + 1; j < TERMINATOR; j++) CHECK(p != res(dll_for(j), names[j]));
    }

    int before = count_dir("/proc/self/fd");
    test_events();
    test_threads();
    test_concurrency();
    test_affinity();
    test_cleanup();
    for (int mode = 0; mode < 2; mode++) {
        build(&s, mode);
        run_image(&s, mode);
    }
    build(&s, 0);
    put_str(&s, 0x1202, "WcosUnknown");
    run_image(&s, 2);
    CHECK(count_dir("/proc/self/fd") == before);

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
    printf("test_win32_kernel32_threads: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
