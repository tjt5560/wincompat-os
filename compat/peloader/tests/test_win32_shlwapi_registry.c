/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for shlwapi.dll registry and URL escaping functions. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static int32_t (WINAPI *Get)(H, W, W, U *, void *, U *);
static int32_t (WINAPI *Set)(H, W, W, U, const void *, U);
static int32_t (WINAPI *DelValue)(H, W, W);
static int32_t (WINAPI *DelKey)(H, W);
static int32_t (WINAPI *Escape)(W, uint16_t *, U *, U);

#define HK(x) ((H)(intptr_t)(int32_t)(x))
#define HKCU HK(0x80000001U)
#define HKLM HK(0x80000002U)

/* Rotating buffers keep several converted arguments alive in one call. */
static uint16_t *wide(const char *s)
{
    static uint16_t buf[16][2200];
    static unsigned slot;
    uint16_t *b = buf[slot++ % 16];
    size_t i = 0;
    for (; s[i]; i++) b[i] = (uint8_t)s[i];
    b[i] = 0;
    return b;
}

static int present(H root, const char *sub, const char *name)
{
    return Get(root, sub ? wide(sub) : NULL, name ? wide(name) : NULL, NULL, NULL, NULL) == 0;
}

static int32_t put(H root, const char *sub, const char *name, U value)
{
    return Set(root, sub ? wide(sub) : NULL, name ? wide(name) : NULL, 4, &value, sizeof value);
}

static WINAPI U writer_entry(void)
{
    CHECK(!present(HKCU, "Software\\App", "Value"));
    CHECK(put(HKCU, "Software\\App", "Value", 1) == 0);
    return 0;
}

static WINAPI U reader_entry(void)
{
    CHECK(!present(HKCU, "Software\\App", "Value"));
    return 0;
}

static void test_registry(void)
{
    U type = 99, size = 0, value = 0;
    CHECK(Get(HKCU, wide("Software\\App"), wide("Value"), &type, NULL, &size) == 2);

    uint16_t text[] = {'h', 0x00e9, 'l', 'l', 'o', 0};
    CHECK(Set(HKCU, wide("Software\\App"), wide("Title"), 1, text, sizeof text) == 0);
    CHECK(Get(HKCU, wide("software\\APP"), wide("TITLE"), &type, NULL, &size) == 0);
    CHECK(type == 1 && size == sizeof text);

    uint16_t out[16];
    memset(out, 0x5a, sizeof out);
    size = sizeof text - 1;
    CHECK(Get(HKCU, wide("Software\\App"), wide("Title"), &type, out, &size) == 234);
    CHECK(size == sizeof text && out[0] == 0x5a5a);
    CHECK(Get(HKCU, wide("Software\\App"), wide("Title"), NULL, out, &size) == 0);
    CHECK(size == sizeof text && !memcmp(out, text, sizeof text));
    CHECK(Get(HKCU, wide("Software\\App"), wide("Title"), &type, out, NULL) == 87);
    type = 0;
    CHECK(Get(HKCU, wide("Software\\App"), wide("Title"), &type, NULL, NULL) == 0 && type == 1);

    /* Stored data is a copy of the caller's buffer. */
    text[0] = 'X';
    size = sizeof out;
    CHECK(Get(HKCU, wide("Software\\App"), wide("Title"), NULL, out, &size) == 0 && out[0] == 'h');

    CHECK(put(HKCU, "Software\\App", "Title", 42) == 0);
    size = sizeof value;
    CHECK(Get(HKCU, wide("Software\\App"), wide("Title"), &type, &value, &size) == 0);
    CHECK(type == 4 && size == 4 && value == 42);

    /* Default values, root values and separate hives. */
    CHECK(put(HKCU, NULL, NULL, 7) == 0);
    size = sizeof value;
    CHECK(Get(HKCU, wide(""), wide(""), NULL, &value, &size) == 0 && value == 7);
    CHECK(!present(HKLM, NULL, NULL));
    const U roots[] = {0x80000000U, 0x80000001U, 0x80000002U, 0x80000003U, 0x80000005U, 0x80000007U};
    for (U i = 0; i < sizeof roots / sizeof roots[0]; i++)
        CHECK(put(HK(roots[i]), "Shared", "N", 100 + i) == 0);
    for (U i = 0; i < sizeof roots / sizeof roots[0]; i++) {
        size = sizeof value;
        CHECK(Get(HK(roots[i]), wide("Shared"), wide("N"), NULL, &value, &size) == 0);
        CHECK(value == 100 + i);
    }

    /* Unicode names are case-insensitive. */
    uint16_t upper[] = {0x00c9, 0x0416, 0}, lower[] = {0x00e9, 0x0436, 0};
    CHECK(Set(HKLM, upper, upper, 3, NULL, 0) == 0);
    size = 99;
    CHECK(Get(HKLM, lower, lower, &type, out, &size) == 0);
    CHECK(type == 3 && size == 0);
    CHECK(DelKey(HKLM, lower) == 0);

    /* Deleting a value leaves the key and its other values. */
    CHECK(put(HKCU, "Software\\App", "Other", 3) == 0);
    CHECK(DelValue(HKCU, wide("SOFTWARE\\app"), wide("title")) == 0);
    CHECK(!present(HKCU, "Software\\App", "Title"));
    CHECK(present(HKCU, "Software\\App", "Other"));
    CHECK(DelValue(HKCU, wide("Software\\App"), wide("Title")) == 2);
    CHECK(DelValue(HKCU, wide("Missing"), wide("Title")) == 2);
    CHECK(DelValue(HKCU, NULL, NULL) == 0);
    CHECK(!present(HKCU, NULL, NULL));

    /* Recursive deletion removes descendants but not similarly named siblings. */
    CHECK(put(HKCU, "Software\\App\\Child\\Grandchild", "A", 1) == 0);
    CHECK(put(HKCU, "Software\\App\\Second", "B", 2) == 0);
    CHECK(put(HKCU, "Software\\Application", "C", 3) == 0);
    CHECK(DelKey(HKCU, wide("software\\APP")) == 0);
    CHECK(!present(HKCU, "Software\\App", "Other"));
    CHECK(!present(HKCU, "Software\\App\\Child\\Grandchild", "A"));
    CHECK(!present(HKCU, "Software\\App\\Second", "B"));
    CHECK(present(HKCU, "Software\\Application", "C"));
    CHECK(DelKey(HKCU, wide("Software\\App")) == 2);
    CHECK(DelKey(HKCU, NULL) == 5);
    CHECK(DelKey(HKCU, wide("")) == 5);

    /* Invalid handles and malformed paths. */
    H bad[] = {NULL, (H)(uintptr_t)0x1234, (H)(uintptr_t)0x0000000180000001ULL};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        CHECK(put(bad[i], "A", "B", 1) == 6);
        CHECK(Get(bad[i], wide("A"), wide("B"), NULL, NULL, NULL) == 6);
        CHECK(DelValue(bad[i], wide("A"), wide("B")) == 6);
        CHECK(DelKey(bad[i], wide("A")) == 6);
    }
    CHECK(Set(HKCU, wide("Invalid\\New"), wide("V"), 3, NULL, 4) == 87);
    CHECK(put(HKCU, "\\Leading", "V", 1) == 87);
    CHECK(put(HKCU, "Double\\\\Slash", "V", 1) == 87);
    CHECK(put(HKCU, "Trailing\\", "V", 1) == 0);
    CHECK(present(HKCU, "Trailing", "V"));
    CHECK(Set(HKCU, wide("TooBig"), wide("V"), 3, &value, 0xffffffffU) == 8);
    CHECK(!present(HKCU, "TooBig", "V"));

    uint16_t *longname = malloc(17000 * sizeof *longname);
    CHECK(longname != NULL);
    if (longname) {
        for (int i = 0; i < 256; i++) longname[i] = 'a';
        longname[256] = 0;
        CHECK(Set(HKCU, longname, NULL, 4, &value, 4) == 87);
        for (int i = 0; i < 16000; i++) longname[i] = (i % 2) ? '\\' : 'a';
        longname[15999] = 0;
        U deep = 42;
        CHECK(Set(HKLM, longname, wide("Deep"), 4, &deep, 4) == 0);
        size = sizeof value;
        CHECK(Get(HKLM, longname, wide("Deep"), NULL, &value, &size) == 0 && value == 42);
        CHECK(DelKey(HKLM, wide("a")) == 0);
        free(longname);
    }

    /* Repeated replacement and deletion must release accounted memory. */
    U chunk = 8U * 1024U * 1024U;
    uint8_t *big = calloc(1, chunk);
    CHECK(big != NULL);
    if (big) {
        for (int i = 0; i < 12; i++)
            CHECK(Set(HKLM, wide("Big"), wide("V"), 3, big, chunk) == 0);
        int32_t rc = 0;
        int count = 0;
        while (rc == 0 && count < 20) {
            char name[16];
            snprintf(name, sizeof name, "V%d", count++);
            rc = Set(HKLM, wide("Big\\More"), wide(name), 3, big, chunk);
        }
        CHECK(rc == 8);
        CHECK(DelKey(HKLM, wide("Big")) == 0);
        CHECK(Set(HKLM, wide("Big"), wide("V"), 3, big, chunk) == 0);
        CHECK(DelValue(HKLM, wide("Big"), wide("V")) == 0);
        free(big);
    }
}

static void expect_url(const char *in, U flags, const char *want, int line)
{
    uint16_t out[512];
    U n = 512;
    int32_t rc = Escape(wide(in), out, &n, flags);
    checks++;
    uint16_t *w = wide(want);
    size_t len = strlen(want);
    if (rc != 0 || n != len || memcmp(out, w, (len + 1) * sizeof *out)) {
        failures++;
        fprintf(stderr, "FAIL line %d: UrlEscapeW(%s, 0x%x) rc=0x%x n=%u got=", line, in, flags, (unsigned)rc, n);
        if (rc == 0) for (U i = 0; i < n && i < 511; i++) fputc(out[i] < 128 ? out[i] : '?', stderr);
        fputc('\n', stderr);
    }
}
#define URL(in, flags, want) expect_url(in, flags, want, __LINE__)

static void test_url(void)
{
    const U percent = 0x1000, segment = 0x2000, utf8 = 0x40000, component = 0x80000;
    const U keep = 0x02000000, spaces = 0x04000000;
    const int32_t epointer = (int32_t)0x80004003U, einval = (int32_t)0x80070057U;

    URL("", 0, "");
    URL("abc-._~XYZ019", 0, "abc-._~XYZ019");
    URL("http://example.org/a b%20c?x=a b#f g", 0, "http://example.org/a%20b%20c?x=a b#f g");
    URL("^&`{}|][\"<>\\", 0, "%5E%26%60%7B%7D%7C%5D%5B%22%3C%3E%5C");
    URL("a\tb\x7f", 0, "a%09b%7F");
    URL("test/t%e<s t.asp?url=/{ex% ample</abc.asp?frame=true#fr%agment", spaces,
        "test/t%e<s%20t.asp?url=/{ex%%20ample</abc.asp?frame=true#fr%agment");
    URL("test/t%e<s t.asp?url=/{ex% ample</abc.asp?frame=true#fr%agment", spaces | keep,
        "test/t%e<s%20t.asp?url=/{ex% ample</abc.asp?frame=true#fr%agment");
    URL("test/t%e<s t.asp?url=/{ex% ample</abc.asp?frame=true#fr%agment", percent,
        "test/t%25e%3Cs%20t.asp?url=/{ex% ample</abc.asp?frame=true#fr%agment");
    URL("test/t%e<s t.asp", segment, "test%2Ft%e%3Cs%20t.asp");
    URL("a/b?c#d%e f", segment | percent, "a%2Fb%3Fc%23d%25e%20f");
    URL("http://user%40@example.org/p%q?x=%y", percent, "http://user%40@example.org/p%25q?x=%y");
    URL("a b#c d", spaces, "a%20b#c%20d");
    URL("a b#c d", spaces | keep, "a%20b#c d");
    URL("Az09-._~ /?&", component, "Az09-._~%20%2F%3F%26");

    uint16_t uni[] = {'a', 0x00e9, 0x20ac, 0xd83d, 0xde00, '?', 0x00e9, 0};
    uint16_t out[128];
    U n = 128;
    CHECK(Escape(uni, out, &n, 0) == 0);
    CHECK(n == 7 && !memcmp(out, uni, sizeof uni));
    n = 128;
    CHECK(Escape(uni, out, &n, utf8) == 0);
    const char *want = "a%C3%A9%E2%82%AC%F0%9F%98%80?";
    size_t wl = strlen(want);
    CHECK(n == wl + 1);
    for (size_t i = 0; i < wl; i++) CHECK(out[i] == (uint8_t)want[i]);
    CHECK(out[wl] == 0x00e9 && out[wl + 1] == 0);

    uint16_t bad1[] = {0xd800, 'a', 0}, bad2[] = {0xdc00, 0};
    n = 128;
    CHECK(Escape(bad1, out, &n, utf8) == einval);
    CHECK(Escape(bad2, out, &n, utf8) == einval);

    /* Buffer sizes are in UTF-16 characters and include the terminator. */
    n = 0;
    CHECK(Escape(wide("a b"), NULL, &n, 0) == epointer && n == 6);
    for (size_t i = 0; i < 128; i++) out[i] = 0x7777;
    n = 5;
    CHECK(Escape(wide("a b"), out, &n, 0) == epointer && n == 6 && out[0] == 0x7777);
    n = 6;
    CHECK(Escape(wide("a b"), out, &n, 0) == 0 && n == 5);
    CHECK(out[5] == 0 && out[6] == 0x7777);
    n = 0;
    CHECK(Escape(wide(""), out, &n, 0) == epointer && n == 1);
    CHECK(Escape(wide(""), out, &n, 0) == 0 && n == 0 && out[0] == 0);

    uint16_t inplace[16] = {'x', ' ', 'y', 0};
    n = 16;
    CHECK(Escape(inplace, inplace, &n, 0) == 0 && n == 5);
    CHECK(inplace[0] == 'x' && inplace[1] == '%' && inplace[2] == '2' && inplace[3] == '0' && inplace[4] == 'y');

    n = 128;
    CHECK(Escape(NULL, out, &n, 0) == epointer);
    CHECK(Escape(wide("a"), out, NULL, 0) == epointer);
    CHECK(Escape(wide("a"), out, &n, spaces | percent) == einval);
    CHECK(Escape(wide("a"), out, &n, spaces | segment) == einval);
    CHECK(Escape(wide("a"), out, &n, segment | keep) == einval);
    CHECK(Escape(wide("a"), out, &n, 1) == einval);

    uint16_t *limit = malloc(2086 * sizeof *limit);
    uint16_t *large = malloc((2084 * 9 + 1) * sizeof *large);
    CHECK(limit && large);
    if (limit && large) {
        for (int i = 0; i < 2084; i++) limit[i] = 0x20ac;
        limit[2084] = 0;
        n = 2084 * 9 + 1;
        CHECK(Escape(limit, large, &n, utf8) == 0 && n == 2084 * 9);
        limit[2084] = 'a';
        limit[2085] = 0;
        n = 2084 * 9 + 1;
        CHECK(Escape(limit, large, &n, utf8) == einval);
    }
    free(limit);
    free(large);
}

/* ---------------- builder: one-section PE32 / PE32+ ---------------- */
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
    static const char *const names[] = {"SHGetValueW", "SHSetValueW", "SHDeleteValueW", "SHDeleteKeyW", "UrlEscapeW"};
    for (size_t k = 0; k <= 6; k++) {
        synth s; build(&s);
        put_str(&s, 0x1200, "SHLWAPI.dll");
        put_str(&s, 0x1642, "SHGetValueW");
        if (k < 5) put_str(&s, 0x1602, names[k]);
        else {
            uint64_t ord = 0x8000000000000000ULL | (k == 5 ? 219 : 218);
            put_ptr(&s, 0x1500, ord);
            put_ptr(&s, 0x1840, ord);
        }
        pe_image img; pe_loaded l; char err[256] = "";
        pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                          .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
        CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        if (k > 5) {
            CHECK(rc != 0);
            if (rc == 0) pe_unload(&l);
            continue;
        }
        CHECK(rc == 0);
        if (rc != 0) { fprintf(stderr, "load %s: %s\n", k == 5 ? "QISearch" : names[k], err); continue; }
        uint64_t a, b;
        memcpy(&a, l.base + IAT, 8);
        memcpy(&b, l.base + ORDINARY_IAT, 8);
        CHECK(a == (uint64_t)(uintptr_t)res("shlwapi.dll", k == 5 ? "QISearch" : names[k]));
        CHECK(a == b);
        CHECK(l.delay_imports_bound == 2 && l.imports_unresolved == 0);
        pe_unload(&l);
    }
}

int main(void)
{
    Get = res("shlwapi.dll", "SHGetValueW");
    Set = res("shlwapi.dll", "SHSetValueW");
    DelValue = res("shlwapi.dll", "SHDeleteValueW");
    DelKey = res("shlwapi.dll", "SHDeleteKeyW");
    Escape = res("shlwapi.dll", "UrlEscapeW");

    test_registry();
    test_url();
    test_delay();

    H (WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    H (WINAPI *GetProc)(H, const char *) = res("kernel32.dll", "GetProcAddress");
    H m = GetModule("SHLWAPI.dll");
    CHECK(m && GetProc(m, "SHGetValueW") == (H)(uintptr_t)Get);
    CHECK(m && GetProc(m, "UrlEscapeW") == (H)(uintptr_t)Escape);
    CHECK(win32_resolve("kernel32.dll", "SHGetValueW", 0, 0) == NULL);

    /* Ordinal 219 is QISearch, not one of the registry or URL functions. */
    void *ord = win32_resolve("shlwapi.dll", NULL, 219, 1);
    CHECK(ord != (void *)(uintptr_t)Get && ord != (void *)(uintptr_t)Set &&
          ord != (void *)(uintptr_t)DelValue && ord != (void *)(uintptr_t)DelKey &&
          ord != (void *)(uintptr_t)Escape);

    /* The registry does not carry data from one program run to the next. */
    CHECK(win32_run_exe((void *)(uintptr_t)writer_entry, "") == 0);
    CHECK(win32_run_exe((void *)(uintptr_t)reader_entry, "") == 0);
    CHECK(put(HKCU, "Leftover", "V", 1) == 0); /* exit cleanup releases this */

    printf("test_win32_shlwapi_registry: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
