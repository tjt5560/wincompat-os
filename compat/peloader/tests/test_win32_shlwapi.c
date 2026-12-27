/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for SHLWAPI.dll path helpers. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define WINAPI __attribute__((ms_abi))
typedef uint16_t W;
typedef void *HANDLE;

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static void *res(const char *dll, const char *name)
{
    void *p = win32_resolve(dll, name, 0, 0);
    if (!p) { fprintf(stderr, "missing export %s!%s\n", dll, name); exit(1); }
    return p;
}

static W *wide(const char *s)
{
    static W ring[8][1024];
    static unsigned next;
    W *out = ring[next++ % 8];
    size_t i = 0;
    for (; s[i] && i < 1023; i++) out[i] = (unsigned char)s[i];
    out[i] = 0;
    return out;
}

static int eq(const W *a, const char *b)
{
    size_t i = 0;
    for (; b[i]; i++)
        if (a[i] != (unsigned char)b[i]) return 0;
    return a[i] == 0;
}

static int (WINAPI *Append)(W *, const W *);

static void append_case(const char *base, const char *more, const char *want, int line)
{
    W buf[261];
    for (size_t i = 0; i < 261; i++) buf[i] = 0xAAAA;
    W *b = wide(base);
    size_t n = 0;
    do { buf[n] = b[n]; } while (b[n++]);
    int ok = Append(buf, wide(more));
    checks++;
    if (!ok || !eq(buf, want) || buf[260] != 0xAAAA) {
        failures++;
        fprintf(stderr, "FAIL line %d: append '%s' + '%s', wanted '%s', ok=%d got='", line, base, more, want, ok);
        for (size_t i = 0; i < 260 && buf[i]; i++) fputc(buf[i] < 128 ? buf[i] : '?', stderr);
        fputs("'\n", stderr);
    }
}
#define APPEND(a, b, c) append_case(a, b, c, __LINE__)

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
    static const char *const names[] = {
        "PathFindFileNameA", "PathFindExtensionA", "PathIsRelativeW", "PathIsNetworkPathW",
        "PathAppendW", "PathFileExistsW", "PathMatchSpecW",
        "StrStrW", "StrStrIW", "StrRStrIW"
    };
    for (size_t k = 0; k < sizeof names / sizeof names[0]; k++) {
        synth s; build(&s);
        put_str(&s, 0x1200, "SHLWAPI.dll");
        put_str(&s, 0x1602, names[k]);
        put_str(&s, 0x1642, "PathFindFileNameA");
        pe_image img; pe_loaded l; char err[256] = "";
        pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                          .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
        CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        CHECK(rc == 0);
        if (rc != 0) { fprintf(stderr, "load %s: %s\n", names[k], err); continue; }
        uint64_t a, b, c;
        memcpy(&a, l.base + IAT, 8);
        memcpy(&b, l.base + ORDINARY_IAT, 8);
        memcpy(&c, l.base + IAT + 8, 8);
        CHECK(a == (uint64_t)(uintptr_t)res("shlwapi.dll", names[k]));
        CHECK(a == b);
        CHECK(c == (uint64_t)(uintptr_t)res("shlwapi.dll", "PathFindFileNameA"));
        CHECK(l.delay_imports_bound == 2 && l.imports_unresolved == 0);

        /* Execute the entry point through the second delay slot. */
        pe_unload(&l);
    }

    synth s; build(&s);
    put_str(&s, 0x1200, "SHLWAPI.dll");
    put_str(&s, 0x1602, "PathIsRelativeW");
    put_str(&s, 0x1642, "PathFindFileNameA");
    memset(at(&s, 0x1a80), 0, 16);
    w16(at(&s, 0x1a80), 'a');
    pe_image img; pe_loaded l; char err[256] = "";
    pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                      .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
    CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
    int rc = pe_load(&img, &o, &l, err, sizeof err);
    CHECK(rc == 0);
    if (rc == 0) {
        CHECK(win32_run_exe(l.entry, "shlwapi-test") == 1);
        pe_unload(&l);
    }

    /* Unsupported SHLWAPI functions remain unresolved and reject strict loads. */
    put_str(&s, 0x1642, "SHDeleteKeyW");
    CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
    rc = pe_load(&img, &o, &l, err, sizeof err);
    CHECK(rc != 0);
    if (rc == 0) pe_unload(&l);
}

static W *exact_wide(const char *s)
{
    size_t n = strlen(s);
    W *out = malloc((n + 1) * sizeof *out);
    if (!out) exit(1);
    for (size_t i = 0; i <= n; i++) out[i] = (unsigned char)s[i];
    return out;
}

static void test_strings(void)
{
    W *(WINAPI *Find)(const W *, const W *) = res("SHLWAPI.dll", "StrStrW");
    W *(WINAPI *FindI)(const W *, const W *) = res("SHLWAPI.dll", "StrStrIW");
    W *(WINAPI *FindRI)(const W *, const W *, const W *) = res("SHLWAPI.dll", "StrRStrIW");
    HANDLE (WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    void *(WINAPI *GetProc)(HANDLE, const char *) = res("kernel32.dll", "GetProcAddress");

    W *s = exact_wide("One two ONE two");
    W *n = exact_wide("two");
    CHECK(Find(s, n) == s + 4);
    CHECK(FindI(s, n) == s + 4);
    CHECK(FindRI(s, NULL, n) == s + 12);
    free(n);

    n = exact_wide("one");
    CHECK(Find(s, n) == NULL);
    CHECK(FindI(s, n) == s);
    CHECK(FindRI(s, NULL, n) == s + 8);
    CHECK(FindRI(s, s + 15, n) == s + 8);
    CHECK(FindRI(s, s + 8, n) == s + 8);
    CHECK(FindRI(s, s + 7, n) == s);
    CHECK(FindRI(s, s, n) == s);
    free(n);

    n = exact_wide("two");
    CHECK(FindRI(s, s + 3, n) == NULL);
    CHECK(FindRI(s, s + 4, n) == s + 4);
    CHECK(FindRI(s + 5, s + 4, n) == NULL);
    CHECK(FindRI(s + 5, s + 15, n) == s + 12);
    free(n);

    n = exact_wide("ONE two");
    CHECK(Find(s, n) == s + 8);
    CHECK(Find(s, s) == s);
    CHECK(FindRI(s, NULL, s) == s);
    free(n);

    n = exact_wide("One two ONE two!");
    CHECK(!Find(s, n) && !FindI(s, n) && !FindRI(s, NULL, n));
    free(n);

    W empty[] = {0};
    CHECK(!Find(s, empty) && !FindI(s, empty) && !FindRI(s, NULL, empty));
    CHECK(!Find(empty, s) && !FindI(empty, s) && !FindRI(empty, NULL, s));
    CHECK(!Find(empty, empty) && !FindI(empty, empty) && !FindRI(empty, NULL, empty));
    CHECK(!Find(NULL, s) && !FindI(NULL, s) && !FindRI(NULL, NULL, s));
    CHECK(!Find(s, NULL) && !FindI(s, NULL) && !FindRI(s, NULL, NULL));

    W overlap[] = {'A', 'a', 'A', 'a', 0};
    W aa[] = {'a', 'A', 0};
    CHECK(Find(overlap, aa) == overlap + 1);
    CHECK(FindI(overlap, aa) == overlap);
    CHECK(FindRI(overlap, NULL, aa) == overlap + 2);
    CHECK(FindRI(overlap, overlap + 1, aa) == overlap + 1);

    /* Latin, Greek, Cyrillic and fullwidth letters; surrogate pairs compare exactly. */
    W uni[] = {0x00C9, 0x00FF, ' ', 0x03A3, 0x03A9, ' ', 0x0416, 0x042F, ' ',
               0xFF21, ' ', 0xD83D, 0xDE00, 0};
    W uni_n[] = {0x00E9, 0x0178, 0};
    CHECK(!Find(uni, uni_n));
    CHECK(FindI(uni, uni_n) == uni);
    W greek[] = {0x03C2, 0x03C9, 0};
    CHECK(FindI(uni, greek) == uni + 3);
    W cyr[] = {0x0436, 0x044F, 0};
    CHECK(FindRI(uni, NULL, cyr) == uni + 6);
    W full[] = {0xFF41, 0};
    CHECK(FindI(uni, full) == uni + 9);
    W pair[] = {0xD83D, 0xDE00, 0};
    CHECK(Find(uni, pair) == uni + 11);
    CHECK(FindRI(uni, NULL, pair) == uni + 11);
    W mul[] = {0x00D7, 0}, div[] = {0x00F7, 0};
    CHECK(!FindI(mul, div));
    W dotless[] = {0x0131, 0}, ii[] = {'I', 0};
    CHECK(!FindI(dotless, ii));
    free(s);

    HANDLE m = GetModule("shlwapi.dll");
    CHECK(GetProc(m, "StrStrW") == (void *)(uintptr_t)Find);
    CHECK(GetProc(m, "StrStrIW") == (void *)(uintptr_t)FindI);
    CHECK(GetProc(m, "StrRStrIW") == (void *)(uintptr_t)FindRI);
    CHECK(win32_resolve("shlwapi.dll", "strstriw", 0, 0) == NULL);
    CHECK(win32_resolve("kernel32.dll", "StrStrW", 0, 0) == NULL);
}

int main(void)
{
    char *(WINAPI *FindName)(const char *) = res("shlwapi.dll", "PathFindFileNameA");
    char *(WINAPI *FindExt)(const char *) = res("shlwapi.dll", "PathFindExtensionA");
    int (WINAPI *IsRelative)(const W *) = res("shlwapi.dll", "PathIsRelativeW");
    int (WINAPI *IsNetwork)(const W *) = res("shlwapi.dll", "PathIsNetworkPathW");
    int (WINAPI *Exists)(const W *) = res("shlwapi.dll", "PathFileExistsW");
    int (WINAPI *Match)(const W *, const W *) = res("shlwapi.dll", "PathMatchSpecW");
    uint32_t (WINAPI *LastError)(void) = res("kernel32.dll", "GetLastError");
    HANDLE (WINAPI *GetModule)(const char *) = res("kernel32.dll", "GetModuleHandleA");
    HANDLE (WINAPI *GetModuleW)(const W *) = res("kernel32.dll", "GetModuleHandleW");
    void *(WINAPI *GetProc)(HANDLE, const char *) = res("kernel32.dll", "GetProcAddress");
    Append = res("shlwapi.dll", "PathAppendW");

    const char *p = "C:\\books\\manual.pdf";
    CHECK(FindName(p) == p + 9);
    p = "C:\\books/";
    CHECK(FindName(p) == p + strlen(p));
    p = "C:manual.pdf";
    CHECK(FindName(p) == p + 2);
    p = "manual.pdf";
    CHECK(FindName(p) == p);
    p = "";
    CHECK(FindName(p) == p);
    CHECK(FindName(NULL) == NULL);

    p = "C:\\dir.old\\archive.tar.gz";
    CHECK(strcmp(FindExt(p), ".gz") == 0);
    p = "C:\\dir.old\\README";
    CHECK(FindExt(p) == p + strlen(p));
    p = "file.";
    CHECK(FindExt(p) == p + 4);
    p = ".hidden";
    CHECK(FindExt(p) == p);
    CHECK(FindExt(NULL) == NULL);

    CHECK(IsRelative(wide("")));
    CHECK(IsRelative(wide("docs\\a")));
    CHECK(IsRelative(wide("..\\a")));
    CHECK(!IsRelative(wide("\\a")));
    CHECK(!IsRelative(wide("/a")));
    CHECK(!IsRelative(wide("C:\\a")));
    CHECK(!IsRelative(wide("d:a")));
    CHECK(!IsRelative(wide("\\\\server\\share")));

    CHECK(IsNetwork(wide("\\\\server\\share\\file")));
    CHECK(IsNetwork(wide("\\\\?\\UNC\\server\\share")));
    CHECK(!IsNetwork(wide("\\\\?\\C:\\file")));
    CHECK(!IsNetwork(wide("\\\\.\\device")));
    CHECK(!IsNetwork(wide("\\\\?\\U")));
    CHECK(!IsNetwork(wide("\\\\")));
    CHECK(!IsNetwork(wide("\\server")));
    CHECK(!IsNetwork(wide("C:\\file")));
    CHECK(!IsNetwork(NULL));

    APPEND("C:\\a", "b", "C:\\a\\b");
    APPEND("C:\\a\\", "b", "C:\\a\\b");
    APPEND("C:\\a", "\\b", "C:\\a\\b");
    APPEND("", "b\\c", "b\\c");
    APPEND("", "\\b", "\\b");
    APPEND("C:\\a", "", "C:\\a");
    APPEND("C:\\a\\b", "..\\c", "C:\\a\\c");
    APPEND("C:\\a", ".\\b\\", "C:\\a\\b\\");
    APPEND("C:\\a", "..\\..\\..", "C:\\");
    APPEND("a", "..\\..\\b", "..\\b");
    APPEND("..", "b", "..\\b");
    APPEND("a", "..", ".");
    APPEND("\\\\server\\share\\a", "..\\..\\b", "\\\\server\\share\\b");
    APPEND("a/b", "c/d", "a\\b\\c\\d");
    APPEND("C:", "file", "C:\\file");

    W buf[261];
    for (size_t i = 0; i < 261; i++) buf[i] = 0xAAAA;
    memcpy(buf, wide("dir\\sub"), 8 * sizeof(W));
    CHECK(Append(buf, buf + 4));
    CHECK(eq(buf, "dir\\sub\\sub"));

    for (size_t i = 0; i < 257; i++) buf[i] = 'x';
    buf[257] = 0;
    CHECK(Append(buf, wide("y"))); /* 257 + separator + 1 = 259 */
    CHECK(buf[257] == '\\' && buf[258] == 'y' && buf[259] == 0);
    W saved[261];
    memcpy(saved, buf, sizeof buf);
    CHECK(!Append(buf, wide("z")));
    CHECK(LastError() == 206);
    CHECK(memcmp(saved, buf, sizeof buf) == 0);
    CHECK(!Append(NULL, wide("z")));
    CHECK(LastError() == 87);
    CHECK(!Append(buf, NULL));

    CHECK(Match(wide("Report.PDF"), wide("*.txt;*.pdf")));
    CHECK(Match(wide("Report.PDF"), wide("*.txt; *.PDF")));
    CHECK(Match(wide("a1.c"), wide("a?.c")));
    CHECK(!Match(wide("a12.c"), wide("a?.c")));
    CHECK(Match(wide("abcabc"), wide("*abc*c")));
    CHECK(!Match(wide("abc"), wide("*abcd*")));
    CHECK(Match(wide(""), wide("*")));
    CHECK(!Match(wide("file"), wide("*.*")));
    CHECK(!Match(wide("file"), NULL));
    CHECK(!Match(NULL, wide("*")));
    W upper[] = {0xC9, 0}, lower[] = {0xE9, 0};
    CHECK(Match(upper, lower));

    char dir[] = "/tmp/wcos-shlwapi-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char file[512], missing[512];
    snprintf(file, sizeof file, "%s/file.txt", dir);
    snprintf(missing, sizeof missing, "%s/missing.txt", dir);
    FILE *f = fopen(file, "wb");
    CHECK(f != NULL);
    if (f) fclose(f);
    CHECK(Exists(wide(dir)));
    CHECK(Exists(wide(file)));
    W *back = wide(file);
    for (size_t i = 0; back[i]; i++) if (back[i] == '/') back[i] = '\\';
    CHECK(Exists(back));
    CHECK(!Exists(wide(missing)));
    CHECK(LastError() == 2);
    CHECK(!Exists(NULL));
    CHECK(!Exists(wide("")));
    CHECK(!Exists(wide("C:\\file")));
    CHECK(LastError() == 50);
    unlink(file);
    CHECK(!Exists(wide(file)));
    rmdir(dir);

    HANDLE m = GetModule("SHLWAPI.dll");
    CHECK(m != NULL);
    CHECK(GetModule("shlwapi") == m);
    CHECK(GetModuleW(wide("ShlWapi.dll")) == m);
    CHECK(GetProc(m, "PathAppendW") == (void *)(uintptr_t)Append);
    CHECK(GetProc(m, "SHDeleteKeyW") == NULL);
    CHECK(win32_resolve("kernel32.dll", "PathAppendW", 0, 0) == NULL);
    CHECK(win32_resolve("shlwapi.dll", "pathappendw", 0, 0) == NULL);
    CHECK(win32_resolve("shlwapi.dll", NULL, 219, 1) == NULL);

    test_strings();
    test_delay();
    printf("test_win32_shlwapi: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
