/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for offline, fail-closed wininet.dll shims. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
typedef void *H;
typedef const uint16_t *W;

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static void *res(const char *dll, const char *name)
{
    void *p = win32_resolve(dll, name, 0, 0);
    if (!p) { fprintf(stderr, "missing export %s!%s\n", dll, name); exit(1); }
    return p;
}

static const char *const names[] = {
    "InternetOpenW", "InternetConnectW", "HttpOpenRequestW", "HttpSendRequestA",
    "InternetOpenUrlW", "InternetReadFile", "HttpQueryInfoW", "InternetSetOptionW",
    "InternetGetLastResponseInfoA", "InternetCloseHandle"
};
#define NAMES (sizeof names / sizeof names[0])

static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);

#define FAILS(call) do { set_error(0); CHECK((call) == 0); CHECK(last_error() == 12163U); } while (0)

static void test_calls(void)
{
    H (WINAPI *Open)(W, U, W, W, U) = res("wininet.dll", "InternetOpenW");
    H (WINAPI *Connect)(H, W, uint16_t, W, W, U, U, uintptr_t) = res("wininet.dll", "InternetConnectW");
    H (WINAPI *Request)(H, W, W, W, W, const uint16_t **, U, uintptr_t) = res("wininet.dll", "HttpOpenRequestW");
    int (WINAPI *Send)(H, const char *, U, void *, U) = res("wininet.dll", "HttpSendRequestA");
    H (WINAPI *OpenUrl)(H, W, W, U, U, uintptr_t) = res("wininet.dll", "InternetOpenUrlW");
    int (WINAPI *ReadFile)(H, void *, U, U *) = res("wininet.dll", "InternetReadFile");
    int (WINAPI *Query)(H, U, void *, U *, U *) = res("wininet.dll", "HttpQueryInfoW");
    int (WINAPI *Option)(H, U, void *, U) = res("wininet.dll", "InternetSetOptionW");
    int (WINAPI *Response)(U *, char *, U *) = res("wininet.dll", "InternetGetLastResponseInfoA");
    int (WINAPI *Close)(H) = res("wininet.dll", "InternetCloseHandle");

    /* Inputs are never read: use inaccessible memory for every input pointer. */
    void *bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad == MAP_FAILED) { perror("mmap"); exit(1); }
    H fake = (H)(uintptr_t)0x1234;
    unsigned char out[16], expected[16];
    memset(out, 0x5a, sizeof out);
    memset(expected, 0x5a, sizeof expected);

    FAILS(Open(bad, 0, bad, bad, 0) != NULL);
    FAILS(Connect(fake, bad, 443, bad, bad, 3, 0, 0) != NULL);
    FAILS(Request(fake, bad, bad, bad, bad, bad, 0x00800000U, 0) != NULL);
    FAILS(Send(fake, bad, 8, bad, 8));
    FAILS(OpenUrl(fake, bad, bad, 8, 0, 0) != NULL);
    U count = 99;
    FAILS(ReadFile(fake, out, sizeof out, &count));
    CHECK(count == 0);
    U len = sizeof out, index = 7, error = 8;
    FAILS(Query(fake, 19, out, &len, &index));
    CHECK(len == sizeof out && index == 7);
    FAILS(Option(NULL, 2, bad, 4));
    FAILS(Option(fake, 2, bad, 4));
    FAILS(Response(&error, (char *)out, &len));
    CHECK(error == 8 && len == sizeof out);
    FAILS(Close(fake));
    CHECK(memcmp(out, expected, sizeof out) == 0);

    FAILS(Open(NULL, 1, NULL, NULL, 0) != NULL);
    FAILS(Connect(NULL, NULL, 0, NULL, NULL, 0, 0, 0) != NULL);
    FAILS(Request(NULL, NULL, NULL, NULL, NULL, NULL, 0, 0) != NULL);
    FAILS(Send(NULL, NULL, 0, NULL, 0));
    FAILS(OpenUrl(NULL, NULL, NULL, 0, 0, 0) != NULL);
    FAILS(ReadFile(NULL, NULL, 0, NULL));
    FAILS(Query(NULL, 0, NULL, NULL, NULL));
    FAILS(Option(NULL, 0, NULL, 0));
    FAILS(Response(NULL, NULL, NULL));
    FAILS(Close(NULL));
    munmap(bad, 4096);
}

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


static void test_delay(void)
{
    for (size_t k = 0; k <= NAMES; k++) {
        synth s; build(&s);
        put_str(&s, 0x1200, "WININET.dll");
        put_str(&s, 0x1642, "InternetCloseHandle");
        put_str(&s, 0x1602, k < NAMES ? names[k] : "InternetCrackUrlW");
        pe_image img; pe_loaded l; char err[256] = "";
        pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                          .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
        CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        if (k == NAMES) {
            CHECK(rc != 0);
            if (rc == 0) pe_unload(&l);
            continue;
        }
        CHECK(rc == 0);
        if (rc != 0) { fprintf(stderr, "load %s: %s\n", names[k], err); continue; }
        uint64_t a, b;
        memcpy(&a, l.base + IAT, 8);
        memcpy(&b, l.base + ORDINARY_IAT, 8);
        CHECK(a == (uint64_t)(uintptr_t)res("wininet.dll", names[k]));
        CHECK(a == b);
        CHECK(l.delay_imports_bound == 2 && l.imports_unresolved == 0);
        pe_unload(&l);
    }
}

/* Execute a synthetic image whose entry calls the bound delay import. */
static void test_execute(void)
{
    synth s; build(&s);
    put_str(&s, 0x1200, "wininet.dll");
    put_str(&s, 0x1602, "InternetCloseHandle");
    put_str(&s, 0x1642, "InternetCloseHandle");
    pe_image img; pe_loaded l; char err[256] = "";
    pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                      .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
    CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
    int rc = pe_load(&img, &o, &l, err, sizeof err);
    CHECK(rc == 0);
    if (rc != 0) { fprintf(stderr, "load: %s\n", err); return; }
    set_error(0);
    CHECK(win32_run_exe(l.base + 0x1a00, "") == 0);
    CHECK(last_error() == 12163U);
    pe_unload(&l);
}

int main(void)
{
    last_error = res("kernel32.dll", "GetLastError");
    set_error = res("kernel32.dll", "SetLastError");
    H (WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    H (WINAPI *GetModuleW)(W) = res("kernel32.dll", "GetModuleHandleW");
    H (WINAPI *GetProc)(H, const char *) = res("kernel32.dll", "GetProcAddress");
    H m = GetModule("WININET.dll");
    CHECK(m != NULL);
    CHECK(GetModule("wininet") == m);
    uint16_t wide[] = {'w','i','n','i','n','e','t','.','d','l','l',0};
    CHECK(GetModuleW(wide) == m);
    for (size_t i = 0; i < NAMES; i++) {
        void *p = res("WININET.DLL", names[i]);
        CHECK(m && GetProc(m, names[i]) == p);
        CHECK(win32_resolve("kernel32.dll", names[i], 0, 0) == NULL);
    }
    CHECK(win32_resolve("wininet.dll", "InternetCrackUrlW", 0, 0) == NULL);
    CHECK(win32_resolve("wininet.dll", "internetopenw", 0, 0) == NULL);
    CHECK(win32_resolve("wininet.dll", NULL, 1, 1) == NULL);
    CHECK(GetModule("winhttp.dll") == NULL);

    test_calls();
    test_delay();
    test_execute();
    printf("test_win32_wininet: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
