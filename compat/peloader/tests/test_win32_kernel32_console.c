/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for KERNEL32 console, code page and version functions. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
static int checks, failures, diag = 2;
#define CHECK(c) do { checks++; if (!(c)) { failures++; dprintf(diag, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
static void fatal(const char *s) { dprintf(diag, "%s failed\n", s); exit(1); }

static void *res(const char *dll, const char *name)
{
    void *p = win32_resolve(dll, name, 0, 0);
    if (!p) { dprintf(diag, "missing export %s!%s\n", dll, name); exit(1); }
    return p;
}

enum { SETMODE, SCREEN, CTRL, OEMCP, FILEOEM, VERSION, STDHANDLE, WRITEFILE, NAMES };
static const char *const names[NAMES] = {
    "SetConsoleMode", "GetConsoleScreenBufferInfo", "SetConsoleCtrlHandler",
    "GetOEMCP", "SetFileApisToOEM", "GetVersion", "GetStdHandle", "WriteFile"
};

typedef int (WINAPI *handler_fn)(U);
typedef struct {
    int16_t size_x, size_y, cursor_x, cursor_y;
    uint16_t attributes;
    int16_t left, top, right, bottom, max_x, max_y;
} screen_info;

static int (WINAPI *getmode)(void *, U *);
static int (WINAPI *setmode)(void *, U);
static int (WINAPI *screen)(void *, screen_info *);
static int (WINAPI *ctrl)(handler_fn, int);
static U (WINAPI *oemcp)(void);
static int (WINAPI *fileoem)(void);
static U (WINAPI *version)(void);
static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);
static void (WINAPI *sleep_)(U);

static void *const IN = (void *)0x10, *const OUT = (void *)0x11, *const ERR = (void *)0x12;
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
static void load_rax(synth *s, uint32_t o) { memop(s, 0x48, 0x8b, 0x83, o); }
static void prologue(synth *s)
{
    OP(0x53, 0x48, 0x83, 0xec, 0x30, 0x48, 0x8d, 0x1d);
    e32(s, DATA - (CODE + pc + 4));
}


static int synthetic_terminal;
static void build(synth *s, int mode)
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
    put_str(s, DATA + 0x100, "console ok\n");

    prologue(s);
    C1(OEMCP, Z); expect(s, 65001);
    C1(FILEOEM, Z); expect(s, 1);
    C1(VERSION, Z); expect(s, (int)((19043u << 16) | 10u));
    C2(CTRL, L(0x4000 - (int)DATA), V(1)); expect(s, 1);
    C2(CTRL, L(0x4000 - (int)DATA), V(0)); expect(s, 1);
    C2(CTRL, L(0x4000 - (int)DATA), V(0)); expect(s, 0);
    if (synthetic_terminal) {
        C2(SETMODE, V(0x10), V(7)); expect(s, 1);
        C2(SETMODE, V(0x11), V(7)); expect(s, 1);
        C2(SCREEN, V(0x11), L(0)); expect(s, 1);
        load_rax(s, 0); 
        OP(0x48, 0xc1, 0xe8, 0x20); /* shr rax, 32 */
        expect(s, (3 << 16) | 5);
    } else {
        C2(SCREEN, V(0x11), L(0)); expect(s, 0);
        C2(SETMODE, V(0x11), V(3)); expect(s, 0);
    }
    OP(0x48, 0xc7, 0x44, 0x24, 0x20); e32(s, 0);
    call(s, WRITEFILE, V(0x11), L(0x100), V(11), L(0x38)); expect(s, 1);
    OP(0xb8); e32(s, mode ? 23 : 0);
    epilogue(s);

    pc = 0x4000 - CODE;
    OP(0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3);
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
    CHECK(l.imports_bound == NAMES && l.imports_unresolved == 0);
    for (int i = 0; i < NAMES; i++) {
        uint64_t bound;
        memcpy(&bound, l.base + IAT + (uint32_t)i * 8, 8);
        CHECK(bound == (uint64_t)(uintptr_t)res("kernel32.dll", names[i]));
    }
    int result = win32_run_exe(l.entry, "app");
    CHECK(result == (mode ? 23 : 0));
    if (result != (mode ? 23 : 0)) dprintf(diag, "synthetic program returned %d\n", result);
    pe_unload(&l);
}

static int master = -1, slave = -1;
static int saved_std[3];
static struct termios original;

static size_t drain(char *out, size_t cap, const char *until)
{
    size_t n = 0;
    out[0] = 0;
    for (int i = 0; i < 100; i++) {
        struct pollfd p = {master, POLLIN, 0};
        int rc = poll(&p, 1, until ? 20 : 10);
        if (rc > 0 && (p.revents & POLLIN)) {
            if (n + 1 < cap) {
                ssize_t r = read(master, out + n, cap - n - 1);
                if (r > 0) n += (size_t)r;
                out[n] = 0;
            }
        }
        if (until) {
            if (strstr(out, until)) break;
        } else if (rc <= 0) break;
    }
    return n;
}

static void set_size(unsigned short cols, unsigned short rows)
{
    struct winsize ws = {.ws_row = rows, .ws_col = cols};
    if (ioctl(slave, TIOCSWINSZ, &ws) != 0) fatal("TIOCSWINSZ");
}

static void open_terminal(void)
{
    master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master < 0 || grantpt(master) || unlockpt(master)) fatal("open pseudo terminal");
    char *name = ptsname(master);
    if (!name) fatal("ptsname");
    slave = open(name, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (slave < 0) fatal("open slave");
    for (int i = 0; i < 3; i++) {
        saved_std[i] = fcntl(i, F_DUPFD_CLOEXEC, 20);
        if (saved_std[i] < 0 || dup2(slave, i) < 0) fatal("redirect standard stream");
    }
    struct termios t;
    if (tcgetattr(slave, &t)) fatal("tcgetattr");
    t.c_lflag |= ISIG | ICANON | ECHO;
    t.c_oflag |= OPOST | ONLCR;
    if (tcsetattr(slave, TCSANOW, &t)) fatal("tcsetattr");
    original = t;
    set_size(100, 30);
}

static void close_terminal(void)
{
    for (int i = 0; i < 3; i++) {
        if (dup2(saved_std[i], i) < 0) fatal("restore standard stream");
        close(saved_std[i]);
    }
    close(slave);
    close(master);
    slave = master = -1;
}

static int same_terminal(const struct termios *a, const struct termios *b)
{
    return a->c_iflag == b->c_iflag && a->c_oflag == b->c_oflag &&
           a->c_cflag == b->c_cflag && a->c_lflag == b->c_lflag &&
           a->c_cc[VMIN] == b->c_cc[VMIN] && a->c_cc[VTIME] == b->c_cc[VTIME];
}

static void check_restored(void)
{
    struct termios t;
    CHECK(tcgetattr(slave, &t) == 0);
    CHECK(same_terminal(&t, &original));
}

static int responder_mode;
static void *responder(void *arg)
{
    (void)arg;
    char out[256];
    drain(out, sizeof out, "\033[6n");
    CHECK(strstr(out, "\033[6n") != NULL);
    const char *reply = responder_mode ? "\033[999;999R" : "\033[4;8R";
    CHECK(write(master, reply, strlen(reply)) == (ssize_t)strlen(reply));
    return NULL;
}

static void query_screen(screen_info *info, int mode)
{
    pthread_t th;
    responder_mode = mode;
    if (pthread_create(&th, NULL, responder, NULL)) fatal("pthread_create");
    CHECK(screen(OUT, info) == 1);
    pthread_join(th, NULL);
}

static WINAPI U console_entry(void)
{
    U mode = 0xdead;
    struct termios t;
    char out[512];
    set_error(1234);
    CHECK(getmode(IN, &mode) && mode == 7);
    CHECK(getmode(OUT, &mode) && mode == 3);
    CHECK(last_error() == 1234);

    CHECK(setmode(IN, 0) == 1);
    CHECK(tcgetattr(slave, &t) == 0);
    CHECK(!(t.c_lflag & (ISIG | ICANON | ECHO)));
    CHECK(t.c_cc[VMIN] == 1 && t.c_cc[VTIME] == 0);
    CHECK(getmode(IN, &mode) && mode == 0);
    CHECK(write(master, "x", 1) == 1);
    struct pollfd p = {0, POLLIN, 0};
    CHECK(poll(&p, 1, 1000) == 1);
    char ch = 0;
    CHECK(read(0, &ch, 1) == 1 && ch == 'x');

    CHECK(setmode(IN, 2 | 0x200) == 1);
    CHECK(getmode(IN, &mode) && mode == (2 | 0x200));
    CHECK(tcgetattr(slave, &t) == 0 && (t.c_lflag & ICANON) && !(t.c_lflag & ECHO));
    CHECK(setmode(IN, 4) == 0 && last_error() == 87);
    CHECK(setmode(IN, 0x80000000u) == 0 && last_error() == 87);
    CHECK(setmode(IN, 0x10) == 0 && last_error() == 87);
    CHECK(getmode(IN, &mode) && mode == (2 | 0x200));
    CHECK(setmode(IN, 7) == 1);

    CHECK(setmode(OUT, 1 | 4 | 8) == 1);
    drain(out, sizeof out, "\033[?7l");
    CHECK(strstr(out, "\033[?7l") != NULL);
    CHECK(getmode(OUT, &mode) && mode == (1 | 4 | 8));
    CHECK(tcgetattr(slave, &t) == 0 && !(t.c_oflag & ONLCR));
    CHECK(setmode(OUT, 0x20) == 0 && last_error() == 87);
    CHECK(setmode(OUT, 2) == 1);
    drain(out, sizeof out, "\033[?7h");
    CHECK(strstr(out, "\033[?7h") != NULL);
    CHECK(getmode(OUT, &mode) && mode == 2);
    CHECK(tcgetattr(slave, &t) == 0 && !(t.c_oflag & OPOST) && (t.c_oflag & ONLCR));
    CHECK(setmode(OUT, 3) == 1);
    CHECK(setmode(ERR, 1) == 1);
    drain(out, sizeof out, "\033[?7l");

    struct { screen_info info; unsigned char guard[10]; } guarded;
    memset(&guarded, 0xa5, sizeof guarded);
    query_screen(&guarded.info, 0);
    screen_info *i = &guarded.info;
    CHECK(i->size_x == 100 && i->size_y == 30);
    CHECK(i->cursor_x == 7 && i->cursor_y == 3);
    CHECK(i->attributes == 7);
    CHECK(i->left == 0 && i->top == 0 && i->right == 99 && i->bottom == 29);
    CHECK(i->max_x == 100 && i->max_y == 30);
    for (size_t k = 0; k < sizeof guarded.guard; k++) CHECK(guarded.guard[k] == 0xa5);

    set_size(40, 10);
    query_screen(i, 1);
    CHECK(i->size_x == 40 && i->size_y == 10 && i->right == 39 && i->bottom == 9);
    CHECK(i->cursor_x == 39 && i->cursor_y == 9);

    CHECK(screen(IN, i) == 0 && last_error() == 6);
    CHECK(screen(OUT, NULL) == 0 && last_error() == 87);
    CHECK(screen(NULL, i) == 0 && last_error() == 6);

    /* Pending user input is preserved; no cursor query is sent. */
    CHECK(write(master, "keep\n", 5) == 5);
    p.fd = 0; p.revents = 0;
    CHECK(poll(&p, 1, 1000) == 1);
    CHECK(screen(OUT, i) == 1);
    CHECK(i->cursor_x == 0 && i->cursor_y == 0);
    drain(out, sizeof out, NULL);
    CHECK(strstr(out, "\033[6n") == NULL);
    char input[16] = {0};
    CHECK(read(0, input, sizeof input) == 5 && !memcmp(input, "keep\n", 5));

    set_size(0, 0);
    /* This terminal does not answer this query. */
    CHECK(screen(OUT, i) == 1);
    CHECK(i->size_x == 80 && i->size_y == 24);
    drain(out, sizeof out, NULL);
    CHECK(strstr(out, "\033[6n") != NULL);
    CHECK(screen(OUT, i) == 1);
    drain(out, sizeof out, NULL);
    CHECK(strstr(out, "\033[6n") == NULL);
    set_size(100, 30);
    CHECK(setmode(IN, 0) == 1);
    return 0;
}

static WINAPI U redirected_entry(void)
{
    screen_info i, before;
    memset(&i, 0x5a, sizeof i);
    before = i;
    void *bad[] = {NULL, (void *)(intptr_t)-1, (void *)0x9999, IN, OUT, ERR};
    for (size_t k = 0; k < sizeof bad / sizeof bad[0]; k++) {
        set_error(0);
        CHECK(setmode(bad[k], 3) == 0 && last_error() == 6);
        set_error(0);
        CHECK(screen(bad[k], &i) == 0 && last_error() == 6);
    }
    CHECK(!memcmp(&i, &before, sizeof i));

    set_error(321);
    CHECK(oemcp() == 65001);
    CHECK(fileoem() == 1);
    CHECK(fileoem() == 1);
    U v = version();
    CHECK((v & 0xff) == 10 && ((v >> 8) & 0xff) == 0);
    CHECK((v >> 16) == 19043 && !(v & 0x80000000u));
    CHECK(last_error() == 321);

    int (WINAPI *to_wide)(U, U, const char *, int, uint16_t *, int) = res("kernel32.dll", "MultiByteToWideChar");
    uint16_t wide[4] = {0};
    CHECK(to_wide(oemcp(), 0, "\xc3\xa9", -1, wide, 4) == 2);
    CHECK(wide[0] == 0x00e9 && wide[1] == 0);
    return 0;
}

static int sequence[16], sequence_len;
static U seen_event;
static pthread_t main_thread;
static int separate_thread;
static int first_result;

static void record(int value, U event)
{
    if (sequence_len < 16) sequence[sequence_len++] = value;
    seen_event = event;
    if (!pthread_equal(pthread_self(), main_thread)) separate_thread = 1;
}
static int WINAPI first(U event) { record(1, event); return 1; }
static int WINAPI second(U event) { record(2, event); return first_result; }
static int WINAPI remove_self(U event)
{
    record(3, event);
    CHECK(ctrl(remove_self, 0) == 1);
    return 1;
}
static int WINAPI decline(U event) { record(4, event); return 0; }

static void wait_calls(int count)
{
    for (int i = 0; i < 200; i++) {
        /* Sleep is a compatibility API and therefore synchronizes with the dispatcher. */
        sleep_(5);
        if (__atomic_load_n(&sequence_len, __ATOMIC_SEQ_CST) >= count) break;
    }
    sleep_(10);
    CHECK(sequence_len == count);
}

static void send_signal(int sig)
{
    CHECK(kill(getpid(), sig) == 0);
}

static void previous_handler(int sig) { (void)sig; }

static int handler_is(int sig, void (*fn)(int))
{
    struct sigaction a;
    return sigaction(sig, NULL, &a) == 0 && !(a.sa_flags & SA_SIGINFO) && a.sa_handler == fn;
}

static WINAPI U control_entry(void)
{
    sequence_len = 0;
    separate_thread = 0;
    CHECK(ctrl(first, 0) == 0 && last_error() == 87);
    CHECK(ctrl(NULL, 0) == 1);
    CHECK(handler_is(SIGINT, previous_handler));

    CHECK(ctrl(first, 1) == 1);
    CHECK(ctrl(second, 1) == 1);
    first_result = 0;
    send_signal(SIGINT);
    wait_calls(2);
    CHECK(sequence[0] == 2 && sequence[1] == 1 && seen_event == 0);
    CHECK(separate_thread);

    first_result = 1;
    send_signal(SIGQUIT);
    wait_calls(3);
    CHECK(sequence[2] == 2 && seen_event == 1);

    CHECK(ctrl(NULL, 1) == 1);
    send_signal(SIGINT);
    sleep_(50);
    CHECK(sequence_len == 3);
    send_signal(SIGQUIT);
    wait_calls(4);
    CHECK(sequence[3] == 2 && seen_event == 1);
    CHECK(ctrl(NULL, 0) == 1);

    CHECK(ctrl(second, 0) == 1);
    CHECK(ctrl(second, 0) == 0 && last_error() == 87);
    CHECK(ctrl(remove_self, 1) == 1);
    send_signal(SIGINT);
    wait_calls(5);
    CHECK(sequence[4] == 3);
    send_signal(SIGINT);
    wait_calls(6);
    CHECK(sequence[5] == 1);

    CHECK(ctrl(first, 0) == 1);
    CHECK(handler_is(SIGINT, previous_handler));
    CHECK(handler_is(SIGQUIT, SIG_DFL));
    CHECK(handler_is(SIGHUP, SIG_DFL));

    for (int i = 0; i < 32; i++) CHECK(ctrl(first, 1) == 1);
    CHECK(ctrl(first, 1) == 0 && last_error() == 8);
    /* Leave handlers registered to verify cleanup at the end of the run. */
    return 0;
}

static int unhandled_signal;
static WINAPI U unhandled_entry(void)
{
    sequence_len = 0;
    CHECK(ctrl(decline, 1) == 1);
    send_signal(unhandled_signal);
    for (int i = 0; i < 400; i++) sleep_(5);
    return 99;
}

static WINAPI U empty_entry(void)
{
    CHECK(handler_is(SIGINT, previous_handler));
    CHECK(ctrl(first, 0) == 0 && last_error() == 87);
    return 0;
}

typedef struct { pe_loaded *loaded; int matched[NAMES]; } external_ctx;
static int check_external(const pe_import *imp, void *ctx)
{
    external_ctx *c = ctx;
    for (int i = 0; i < STDHANDLE; i++) {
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
            for (int i = 0; i < STDHANDLE; i++) CHECK(c.matched[i] == 1);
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
    diag = fcntl(2, F_DUPFD_CLOEXEC, 20);
    if (diag < 0) return 1;
    main_thread = pthread_self();
    getmode = res("kernel32.dll", "GetConsoleMode");
    setmode = res("kernel32.dll", "SetConsoleMode");
    screen = res("kernel32.dll", "GetConsoleScreenBufferInfo");
    ctrl = res("kernel32.dll", "SetConsoleCtrlHandler");
    oemcp = res("kernel32.dll", "GetOEMCP");
    fileoem = res("kernel32.dll", "SetFileApisToOEM");
    version = res("kernel32.dll", "GetVersion");
    last_error = res("kernel32.dll", "GetLastError");
    set_error = res("kernel32.dll", "SetLastError");
    sleep_ = res("kernel32.dll", "Sleep");

    void *(WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    void *(WINAPI *GetProc)(void *, const char *) = res("kernel32.dll", "GetProcAddress");
    void *m = GetModule("kernel32.dll");
    CHECK(m != NULL);
    for (int i = 0; i < STDHANDLE; i++) {
        void *p = res("kernel32.dll", names[i]);
        CHECK(win32_resolve("KERNEL32.DLL", names[i], 0, 0) == p);
        CHECK(m && GetProc(m, names[i]) == p);
        CHECK(win32_resolve("msvcrt.dll", names[i], 0, 0) == NULL);
    }
    CHECK(sizeof(screen_info) == 22);

    struct sigaction prev, old_int, old_quit, old_hup;
    memset(&prev, 0, sizeof prev);
    sigemptyset(&prev.sa_mask);
    prev.sa_handler = previous_handler;
    CHECK(sigaction(SIGINT, &prev, &old_int) == 0);
    prev.sa_handler = SIG_DFL;
    CHECK(sigaction(SIGQUIT, &prev, &old_quit) == 0);
    CHECK(sigaction(SIGHUP, &prev, &old_hup) == 0);

    open_terminal();
    CHECK(win32_run_exe((void *)console_entry, "app") == 0);
    check_restored();
    char out[512];
    drain(out, sizeof out, NULL);
    CHECK(strstr(out, "\033[?7h") != NULL);
    close_terminal();

    CHECK(win32_run_exe((void *)control_entry, "app") == 0);
    CHECK(handler_is(SIGINT, previous_handler));
    CHECK(handler_is(SIGQUIT, SIG_DFL));
    CHECK(handler_is(SIGHUP, SIG_DFL));
    CHECK(win32_run_exe((void *)empty_entry, "app") == 0);

    const int signals[] = {SIGINT, SIGQUIT, SIGHUP};
    for (size_t i = 0; i < sizeof signals / sizeof signals[0]; i++) {
        unhandled_signal = signals[i];
        int result = win32_run_exe((void *)unhandled_entry, "app");
        CHECK((U)result == 0xC000013Au);
        CHECK(sequence_len == 1 && seen_event == (U)i);
        CHECK(handler_is(SIGINT, previous_handler));
    }

    int pipes[2];
    if (pipe2(pipes, O_CLOEXEC) != 0) fatal("pipe");
    int saved[3];
    fflush(NULL);
    for (int i = 0; i < 3; i++) {
        saved[i] = fcntl(i, F_DUPFD_CLOEXEC, 20);
        if (saved[i] < 0 || dup2(pipes[i == 0 ? 0 : 1], i) < 0) fatal("redirect pipe");
    }
    CHECK(win32_run_exe((void *)redirected_entry, "app") == 0);
    synthetic_terminal = 0;
    for (int mode = 0; mode < 2; mode++) {
        build(&s, mode);
        run_image(&s, mode, 0);
    }
    for (int i = 0; i < 3; i++) {
        if (dup2(saved[i], i) < 0) fatal("restore pipe");
        close(saved[i]);
    }
    close(pipes[1]);
    char data[64] = {0};
    ssize_t n = read(pipes[0], data, sizeof data - 1);
    CHECK(n == 22 && !memcmp(data, "console ok\nconsole ok\n", 22));
    close(pipes[0]);

    build(&s, 1);
    if (argc == 3 && !strcmp(argv[1], "--emit")) {
        FILE *f = fopen(argv[2], "wb");
        if (!f) { perror(argv[2]); exit(1); }
        CHECK(fwrite(s.buf, 1, sizeof s.buf, f) == sizeof s.buf);
        CHECK(fclose(f) == 0);
        char path[4096];
        int len = snprintf(path, sizeof path, "%s.tty", argv[2]);
        if (len < 0 || (size_t)len >= sizeof path) fatal("output path");
        synthetic_terminal = 1;
        build(&s, 1);
        f = fopen(path, "wb");
        if (!f) { perror(path); exit(1); }
        CHECK(fwrite(s.buf, 1, sizeof s.buf, f) == sizeof s.buf);
        CHECK(fclose(f) == 0);
    }
    synthetic_terminal = 0;
    build(&s, 0);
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

    sigaction(SIGINT, &old_int, NULL);
    sigaction(SIGQUIT, &old_quit, NULL);
    sigaction(SIGHUP, &old_hup, NULL);
    printf("test_win32_kernel32_console: %d checks, %d failures\n", checks, failures);
    close(diag);
    return failures ? 1 : 0;
}
