/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for fail-closed dialog, profile, power, disk and network shims. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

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

static const struct { const char *dll, *name; } apis[] = {
    {"comdlg32", "ChooseColorW"},
    {"comdlg32", "GetSaveFileNameW"},
    {"comdlg32", "GetOpenFileNameW"},
    {"userenv", "GetUserProfileDirectoryW"},
    {"powrprof", "CallNtPowerInformation"},
    {"virtdisk", "OpenVirtualDisk"},
    {"virtdisk", "CompactVirtualDisk"},
    {"mpr", "WNetAddConnection2W"}
};
#define NAMES (sizeof apis / sizeof apis[0])

static U (WINAPI *last_error)(void);
static void (WINAPI *set_error)(U);

#define EXPECT(call, expected) do { \
    set_error(0); \
    U result_ = (U)(call); \
    CHECK(result_ == (U)(expected)); \
    CHECK(last_error() == 50U); \
} while (0)

static void test_calls(void)
{
    int32_t (WINAPI *Color)(void *) = res("comdlg32.dll", "ChooseColorW");
    int32_t (WINAPI *Save)(void *) = res("comdlg32.dll", "GetSaveFileNameW");
    int32_t (WINAPI *OpenFile)(void *) = res("comdlg32.dll", "GetOpenFileNameW");
    int32_t (WINAPI *Profile)(H, uint16_t *, U *) = res("userenv.dll", "GetUserProfileDirectoryW");
    int32_t (WINAPI *Power)(int32_t, void *, U, void *, U) = res("powrprof.dll", "CallNtPowerInformation");
    U (WINAPI *OpenDisk)(void *, W, U, U, void *, H *) = res("virtdisk.dll", "OpenVirtualDisk");
    U (WINAPI *Compact)(H, U, void *, void *) = res("virtdisk.dll", "CompactVirtualDisk");
    U (WINAPI *Connect)(void *, W, W, U) = res("mpr.dll", "WNetAddConnection2W");

    void *bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad == MAP_FAILED) { perror("mmap"); exit(1); }
    H fake = (H)(uintptr_t)0x1234;
    union { uint16_t chars[128]; uint64_t align; } data, before;
    memset(&data, 0x5a, sizeof data);
    memset(&before, 0x5a, sizeof before);
    U size = 128;

    EXPECT(Color(data.chars), 0);
    EXPECT(Save(data.chars), 0);
    EXPECT(OpenFile(data.chars), 0);
    EXPECT(Profile(fake, data.chars, &size), 0);
    CHECK(size == 128);
    EXPECT(Profile(fake, NULL, &size), 0);
    CHECK(size == 128);
    EXPECT(Power(11, data.chars, sizeof data, data.chars, sizeof data), 0xC00000BBU);
    EXPECT(Compact(fake, 0, data.chars, data.chars), 50);
    EXPECT(Connect(data.chars, data.chars, data.chars, 0x00000008U), 50);
    CHECK(memcmp(&data, &before, sizeof data) == 0);

    /* Inaccessible inputs prove that the shims do not inspect caller data. */
    EXPECT(Color(bad), 0);
    EXPECT(Save(bad), 0);
    EXPECT(OpenFile(bad), 0);
    EXPECT(Profile(bad, bad, bad), 0);
    EXPECT(Power(0, bad, 8, bad, 8), 0xC00000BBU);
    EXPECT(Compact(bad, 0, bad, bad), 50);
    EXPECT(Connect(bad, bad, bad, UINT32_MAX), 50);
    H handle = fake;
    EXPECT(OpenDisk(bad, bad, UINT32_MAX, UINT32_MAX, bad, &handle), 50);
    CHECK(handle == NULL);

    EXPECT(Color(NULL), 0);
    EXPECT(Save(NULL), 0);
    EXPECT(OpenFile(NULL), 0);
    EXPECT(Profile(NULL, NULL, NULL), 0);
    EXPECT(Power(-1, NULL, 0, NULL, 0), 0xC00000BBU);
    EXPECT(OpenDisk(NULL, NULL, 0, 0, NULL, NULL), 50);
    EXPECT(Compact(NULL, 0, NULL, NULL), 50);
    EXPECT(Connect(NULL, NULL, NULL, 0), 50);

    /* An existing file used as a virtual disk must remain unchanged. */
    char path[] = "/tmp/wcos-failclosed-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) { perror("mkstemp"); exit(1); }
    CHECK(write(fd, "disk", 4) == 4);
    uint16_t wide_path[sizeof path];
    for (size_t i = 0; i < sizeof path; i++) wide_path[i] = (uint8_t)path[i];
    handle = fake;
    EXPECT(OpenDisk(data.chars, wide_path, 0, 0, NULL, &handle), 50);
    CHECK(handle == NULL);
    EXPECT(Compact((H)(intptr_t)(fd + 1), 0, NULL, NULL), 50);
    char content[8] = {0};
    CHECK(pread(fd, content, sizeof content, 0) == 4);
    CHECK(memcmp(content, "disk", 4) == 0);
    close(fd);
    unlink(path);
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
        size_t i = k < NAMES ? k : 0;
        char dll[64];
        snprintf(dll, sizeof dll, "%s.dll", apis[i].dll);
        synth s; build(&s);
        put_str(&s, 0x1200, dll);
        put_str(&s, 0x1602, k < NAMES ? apis[i].name : "ChooseColorA");
        put_str(&s, 0x1642, apis[i].name);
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
        if (rc != 0) { fprintf(stderr, "load %s: %s\n", apis[i].name, err); continue; }
        uint64_t a, b;
        memcpy(&a, l.base + IAT, 8);
        memcpy(&b, l.base + ORDINARY_IAT, 8);
        CHECK(a == (uint64_t)(uintptr_t)res(dll, apis[i].name));
        CHECK(a == b);
        CHECK(l.delay_imports_bound == 2 && l.imports_unresolved == 0);
        pe_unload(&l);
    }
}

/* Execute a synthetic image whose entry calls the bound delay import. */
static void test_execute(void)
{
    for (size_t i = 0; i < 3; i++) {
        synth s; build(&s);
        put_str(&s, 0x1200, "comdlg32.dll");
        put_str(&s, 0x1602, apis[i].name);
        put_str(&s, 0x1642, apis[i].name);
        pe_image img; pe_loaded l; char err[256] = "";
        pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                          .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
        CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        CHECK(rc == 0);
        if (rc != 0) { fprintf(stderr, "load: %s\n", err); continue; }
        set_error(0);
        CHECK(win32_run_exe(l.base + 0x1a00, "") == 0);
        CHECK(last_error() == 50U);
        pe_unload(&l);
    }
}

int main(void)
{
    last_error = res("kernel32.dll", "GetLastError");
    set_error = res("kernel32.dll", "SetLastError");
    H (WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    H (WINAPI *GetModuleW)(W) = res("kernel32.dll", "GetModuleHandleW");
    H (WINAPI *GetProc)(H, const char *) = res("kernel32.dll", "GetProcAddress");

    for (size_t i = 0; i < NAMES; i++) {
        char dll[64], upper[64];
        snprintf(dll, sizeof dll, "%s.dll", apis[i].dll);
        uint16_t wide[64];
        size_t j = 0;
        for (; dll[j]; j++) {
            upper[j] = (char)toupper((unsigned char)dll[j]);
            wide[j] = (uint8_t)upper[j];
        }
        upper[j] = 0;
        wide[j] = 0;
        H m = GetModule(upper);
        CHECK(m != NULL);
        CHECK(GetModule(apis[i].dll) == m);
        CHECK(GetModuleW(wide) == m);
        void *p = res(upper, apis[i].name);
        CHECK(m && GetProc(m, apis[i].name) == p);
        CHECK(win32_resolve("kernel32.dll", apis[i].name, 0, 0) == NULL);
        CHECK(win32_resolve(dll, NULL, 1, 1) == NULL);
        for (size_t k = 0; k < NAMES; k++) {
            if (strcmp(apis[i].dll, apis[k].dll) != 0) {
                char other[64];
                snprintf(other, sizeof other, "%s.dll", apis[k].dll);
                CHECK(GetModule(other) != m);
                CHECK(win32_resolve(other, apis[i].name, 0, 0) == NULL);
            }
        }
    }
    CHECK(win32_resolve("comdlg32.dll", "choosecolorw", 0, 0) == NULL);
    CHECK(win32_resolve("shlwapi.dll", NULL, 218, 1) == NULL);
    CHECK(win32_resolve("shlwapi.dll", "QISearchUnknown", 0, 0) == NULL);
    CHECK(win32_resolve("gdiplus.dll", "GdipDrawEllipse", 0, 0) == NULL);
    CHECK(win32_resolve("urlmon.dll", "URLDownloadToFileW", 0, 0) == NULL);
    CHECK(GetModule("wcos-unknown.dll") == NULL);

    test_calls();
    test_delay();
    test_execute();
    printf("test_win32_failclosed: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
