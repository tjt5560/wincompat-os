/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room tests for bcrypt.dll hash functions. */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WINAPI __attribute__((ms_abi))
typedef uint32_t U;
typedef int32_t S;
typedef uint16_t W;
typedef void *H;

#define INVALID_HANDLE ((S)0xC0000008u)
#define INVALID_PARAMETER ((S)0xC000000Du)
#define BUFFER_TOO_SMALL ((S)0xC0000023u)
#define NOT_SUPPORTED ((S)0xC00000BBu)
#define NOT_FOUND ((S)0xC0000225u)

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static void *res(const char *name)
{
    void *p = win32_resolve("bcrypt.dll", name, 0, 0);
    if (!p) { fprintf(stderr, "missing export bcrypt.dll!%s\n", name); exit(1); }
    return p;
}

static S (WINAPI *Open)(H *, const W *, const W *, U);
static S (WINAPI *Close)(H, U);
static S (WINAPI *GetProp)(H, const W *, uint8_t *, U, U *, U);
static S (WINAPI *Create)(H, H *, uint8_t *, U, uint8_t *, U, U);
static S (WINAPI *Data)(H, uint8_t *, U, U);
static S (WINAPI *Finish)(H, uint8_t *, U, U);
static S (WINAPI *Destroy)(H);

static W *wide(const char *s)
{
    static W ring[8][64];
    static unsigned next;
    W *out = ring[next++ % 8];
    size_t i = 0;
    for (; s[i] && i < 63; i++) out[i] = (unsigned char)s[i];
    out[i] = 0;
    return out;
}

static int unhex(const char *s, uint8_t *out, size_t cap)
{
    if (!strcmp(s, "-")) return 0;
    size_t n = strlen(s);
    if (n % 2 || n / 2 > cap) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return (int)(n / 2);
}

static void hex(const uint8_t *in, U n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (U i = 0; i < n; i++) { out[2*i] = digits[in[i] >> 4]; out[2*i+1] = digits[in[i] & 15]; }
    out[2*n] = 0;
}

/* Returns digest length, or -1 on an API error. */
static int compute(const char *alg, int hmac, uint8_t *key, U keylen,
                   uint8_t *data, U len, U chunk, uint8_t *out)
{
    H a = NULL, h = NULL;
    U size = 0, got = 0;
    int result = -1;
    if (Open(&a, wide(alg), NULL, hmac ? 8 : 0)) return -1;
    if (GetProp(a, wide("HashDigestLength"), (uint8_t *)&size, sizeof size, &got, 0) ||
        got != sizeof size || size > 64) goto done;
    uint8_t object[1024];
    if (Create(a, &h, object, sizeof object, hmac ? key : NULL, hmac ? keylen : 0, 0)) goto done;
    if (!chunk) chunk = len ? len : 1;
    for (U off = 0; off < len;) {
        U n = len - off < chunk ? len - off : chunk;
        if (Data(h, data + off, n, 0)) goto done;
        off += n;
    }
    if (Finish(h, out, size, 0)) goto done;
    result = (int)size;
done:
    if (h && Destroy(h)) result = -1;
    if (Close(a, 0)) result = -1;
    return result;
}

static void known(const char *alg, const char *msg, const char *want)
{
    uint8_t out[64];
    char got[129];
    int n = compute(alg, 0, NULL, 0, (uint8_t *)(uintptr_t)msg, (U)strlen(msg), 0, out);
    if (n >= 0) hex(out, (U)n, got); else got[0] = 0;
    checks++;
    if (n < 0 || strcmp(got, want)) {
        failures++;
        fprintf(stderr, "FAIL %s('%s'): got %s want %s\n", alg, msg, got, want);
    }
}

static int vector_stream(void)
{
    static char alg[32], keyhex[8192], datahex[65536];
    static uint8_t key[4096], data[32768];
    int hmac;
    unsigned chunk;
    while (scanf("%31s %d %u %8191s %65535s", alg, &hmac, &chunk, keyhex, datahex) == 5) {
        int kl = unhex(keyhex, key, sizeof key), dl = unhex(datahex, data, sizeof data);
        if (kl < 0 || dl < 0) return 2;
        uint8_t out[64];
        char encoded[129];
        int n = compute(alg, hmac, key, (U)kl, data, (U)dl, chunk, out);
        if (n < 0) return 1;
        hex(out, (U)n, encoded);
        puts(encoded);
    }
    return ferror(stdin) ? 2 : 0;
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
    static const char *const names[] = {
        "BCryptOpenAlgorithmProvider", "BCryptCloseAlgorithmProvider", "BCryptGetProperty",
        "BCryptCreateHash", "BCryptHashData", "BCryptFinishHash", "BCryptDestroyHash"
    };
    for (size_t k = 0; k <= sizeof names / sizeof names[0]; k++) {
        int unsupported = k == sizeof names / sizeof names[0];
        const char *name = unsupported ? "BCryptGenRandom" : names[k];
        synth s; build(&s);
        put_str(&s, 0x1200, "bcrypt.dll");
        put_str(&s, 0x1602, name);
        put_str(&s, 0x1642, "BCryptOpenAlgorithmProvider");
        pe_image img; pe_loaded l; char err[256] = "";
        pe_load_opts o = {.force_relocate = 1, .resolve = win32_resolve,
                          .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
        CHECK(pe_parse(&img, s.buf, sizeof s.buf, err, sizeof err) == 0);
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        if (unsupported) {
            CHECK(rc != 0);
            if (rc == 0) pe_unload(&l);
            continue;
        }
        CHECK(rc == 0);
        if (rc != 0) { fprintf(stderr, "load %s: %s\n", name, err); continue; }
        uint64_t a, b;
        memcpy(&a, l.base + IAT, 8);
        memcpy(&b, l.base + ORDINARY_IAT, 8);
        CHECK(a == (uint64_t)(uintptr_t)res(name));
        CHECK(a == b);
        CHECK(l.delay_imports_bound == 2 && l.imports_unresolved == 0);
        pe_unload(&l);
    }
}

static void test_errors(void)
{
    H a = (H)(uintptr_t)1, h = (H)(uintptr_t)1, bad = (H)(uintptr_t)0x1234;
    uint8_t out[80], before[80];
    memset(out, 0xA5, sizeof out);
    memcpy(before, out, sizeof out);
    U n = 99, value = 0;

    const char *unsupported[] = {"AES", "RSA", "RNG", "MD4", "SHA3-256", ""};
    for (size_t i = 0; i < sizeof unsupported / sizeof unsupported[0]; i++) {
        a = bad;
        CHECK(Open(&a, wide(unsupported[i]), NULL, 0) == NOT_FOUND);
        CHECK(a == NULL);
    }
    CHECK(Open(NULL, wide("SHA256"), NULL, 0) == INVALID_PARAMETER);
    CHECK(Open(&a, NULL, NULL, 0) == INVALID_PARAMETER);
    CHECK(Open(&a, wide("SHA256"), NULL, 1) == NOT_SUPPORTED && !a);
    CHECK(Open(&a, wide("SHA256"), wide("Other Provider"), 0) == NOT_FOUND && !a);
    CHECK(Open(&a, wide("SHA256"), wide("Microsoft Primitive Provider"), 0) == 0 && a);

    CHECK(GetProp(a, wide("HashDigestLength"), NULL, 0, &n, 0) == 0 && n == 4);
    CHECK(GetProp(a, wide("HashDigestLength"), out, 3, &n, 0) == BUFFER_TOO_SMALL && n == 4);
    CHECK(!memcmp(out, before, sizeof out));
    CHECK(GetProp(a, wide("HashDigestLength"), out, 0, &n, 0) == BUFFER_TOO_SMALL);
    CHECK(GetProp(a, wide("UnknownProperty"), out, sizeof out, &n, 0) == NOT_SUPPORTED && n == 0);
    CHECK(GetProp(a, NULL, out, sizeof out, &n, 0) == INVALID_PARAMETER);
    CHECK(GetProp(a, wide("ObjectLength"), out, sizeof out, NULL, 0) == INVALID_PARAMETER);
    CHECK(GetProp(a, wide("ObjectLength"), out, sizeof out, &n, 1) == INVALID_PARAMETER);
    CHECK(GetProp(a, wide("ObjectLength"), (uint8_t *)&value, 4, &n, 0) == 0 && value == 1024);
    CHECK(GetProp(a, wide("AlgorithmName"), out, sizeof out, &n, 0) == 0 && n == 14);
    CHECK(!memcmp(out, wide("SHA256"), 14));
    memcpy(out, before, sizeof out);

    uint8_t object[1024];
    CHECK(Create(a, NULL, NULL, 0, NULL, 0, 0) == INVALID_PARAMETER);
    CHECK(Create(a, &h, object, 1023, NULL, 0, 0) == INVALID_PARAMETER && !h);
    CHECK(Create(a, &h, NULL, 1024, NULL, 0, 0) == INVALID_PARAMETER && !h);
    CHECK(Create(a, &h, NULL, 0, NULL, 1, 0) == INVALID_PARAMETER && !h);
    CHECK(Create(a, &h, NULL, 0, object, 1, 0) == INVALID_PARAMETER && !h);
    CHECK(Create(a, &h, NULL, 0, NULL, 0, 1) == NOT_SUPPORTED && !h);
    CHECK(Create(bad, &h, NULL, 0, NULL, 0, 0) == INVALID_HANDLE && !h);
    CHECK(Create(NULL, &h, NULL, 0, NULL, 0, 0) == INVALID_HANDLE && !h);

    CHECK(Create(a, &h, NULL, 0, NULL, 0, 0) == 0 && h);
    CHECK(GetProp(h, wide("HashDigestLength"), (uint8_t *)&value, 4, &n, 0) == 0 && value == 32);
    CHECK(Data(a, out, 1, 0) == INVALID_HANDLE);
    CHECK(Finish(a, out, 32, 0) == INVALID_HANDLE);
    CHECK(Destroy(a) == INVALID_HANDLE);
    CHECK(Close(h, 0) == INVALID_HANDLE);
    CHECK(Create(h, &bad, NULL, 0, NULL, 0, 0) == INVALID_HANDLE && !bad);
    bad = (H)(uintptr_t)0x1234;

    CHECK(Data(h, NULL, 1, 0) == INVALID_PARAMETER);
    CHECK(Data(h, NULL, 0, 0) == 0);
    CHECK(Data(h, out, 1, 1) == INVALID_PARAMETER);
    CHECK(Finish(h, NULL, 32, 0) == INVALID_PARAMETER);
    CHECK(Finish(h, out, 31, 0) == INVALID_PARAMETER);
    CHECK(Finish(h, out, 33, 0) == INVALID_PARAMETER);
    CHECK(Finish(h, out, 32, 1) == INVALID_PARAMETER);
    CHECK(!memcmp(out, before, sizeof out));

    uint8_t abc[] = {'a', 'b', 'c'};
    CHECK(Data(h, abc, 3, 0) == 0);
    /* A hash owns its state, so it remains usable after its provider closes. */
    CHECK(Close(a, 1) == INVALID_PARAMETER);
    CHECK(Close(a, 0) == 0);
    CHECK(Close(a, 0) == INVALID_HANDLE);
    CHECK(Finish(h, out, 32, 0) == 0);
    char encoded[129];
    hex(out, 32, encoded);
    CHECK(!strcmp(encoded, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK(out[32] == 0xA5);
    CHECK(Data(h, abc, 3, 0) == INVALID_HANDLE);
    CHECK(Finish(h, out, 32, 0) == INVALID_HANDLE);
    CHECK(Destroy(h) == 0);
    CHECK(Destroy(h) == INVALID_HANDLE);
    CHECK(Data(h, abc, 3, 0) == INVALID_HANDLE);
    CHECK(Finish(h, out, 32, 0) == INVALID_HANDLE);

    H invalid[] = {NULL, bad, (H)(intptr_t)-1};
    for (size_t i = 0; i < 3; i++) {
        CHECK(Close(invalid[i], 0) == INVALID_HANDLE);
        CHECK(Destroy(invalid[i]) == INVALID_HANDLE);
        CHECK(Data(invalid[i], abc, 3, 0) == INVALID_HANDLE);
        CHECK(Finish(invalid[i], out, 32, 0) == INVALID_HANDLE);
        CHECK(GetProp(invalid[i], wide("ObjectLength"), out, sizeof out, &n, 0) == INVALID_HANDLE);
    }

    H a2 = NULL;
    CHECK(Open(&a2, wide("SHA256"), NULL, 0) == 0 && a2 != a);
    CHECK(Create(a2, &h, NULL, 0, NULL, 0, 0x20) == 0);
    uint8_t first[32], second[32];
    CHECK(Data(h, abc, 3, 0) == 0);
    CHECK(Finish(h, first, 32, 0) == 0);
    CHECK(Data(h, abc, 3, 0) == 0);
    CHECK(Finish(h, second, 32, 0) == 0);
    CHECK(!memcmp(first, second, 32) && !memcmp(first, out, 32));
    CHECK(Destroy(h) == 0);
    CHECK(Close(a2, 0) == 0);

    CHECK(Open(&a, wide("SHA1"), NULL, 8) == 0);
    CHECK(Create(a, &h, NULL, 0, abc, 3, 0x20) == 0);
    CHECK(Data(h, abc, 3, 0) == 0 && Finish(h, first, 20, 0) == 0);
    CHECK(Data(h, abc, 3, 0) == 0 && Finish(h, second, 20, 0) == 0);
    CHECK(!memcmp(first, second, 20));
    CHECK(Destroy(h) == 0);

    H handles[128];
    size_t count = 0;
    S rc = 0;
    while (count < 128) {
        rc = Open(&handles[count], wide("MD5"), NULL, 0);
        if (rc) { CHECK(handles[count] == NULL); break; }
        count++;
    }
    CHECK(rc == (S)0xC0000017u);
    for (size_t i = 0; i < count; i++) CHECK(Close(handles[i], 0) == 0);
    CHECK(Close(a, 0) == 0);
}

int main(int argc, char **argv)
{
    Open = res("BCryptOpenAlgorithmProvider");
    Close = res("BCryptCloseAlgorithmProvider");
    GetProp = res("BCryptGetProperty");
    Create = res("BCryptCreateHash");
    Data = res("BCryptHashData");
    Finish = res("BCryptFinishHash");
    Destroy = res("BCryptDestroyHash");
    if (argc == 2 && !strcmp(argv[1], "--vectors")) return vector_stream();

    known("MD5", "", "d41d8cd98f00b204e9800998ecf8427e");
    known("MD5", "abc", "900150983cd24fb0d6963f7d28e17f72");
    known("SHA1", "", "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    known("SHA1", "abc", "a9993e364706816aba3e25717850c26c9cd0d89d");
    known("SHA256", "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    known("SHA256", "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    known("SHA384", "abc", "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                           "8086072ba1e7cc2358baeca134c825a7");
    known("SHA512", "abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                           "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

    /* RFC 4231 test case 1 and RFC 2202 test case 1. */
    uint8_t key[20], out[64];
    memset(key, 0x0b, sizeof key);
    uint8_t msg[] = "Hi There";
    char encoded[129];
    int n = compute("SHA256", 1, key, sizeof key, msg, 8, 1, out);
    CHECK(n == 32);
    if (n == 32) {
        hex(out, 32, encoded);
        CHECK(!strcmp(encoded, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
    }
    n = compute("MD5", 1, key, 16, msg, 8, 1, out);
    CHECK(n == 16);
    if (n == 16) {
        hex(out, 16, encoded);
        CHECK(!strcmp(encoded, "9294727a3638bb1c13f48ef8158bfc9d"));
    }

    test_errors();
    test_delay();

    H (WINAPI *GetModule)(const char *) = win32_resolve("kernel32.dll", "GetModuleHandleA", 0, 0);
    H (WINAPI *GetProc)(H, const char *) = win32_resolve("kernel32.dll", "GetProcAddress", 0, 0);
    CHECK(GetModule && GetProc);
    if (GetModule && GetProc) {
        H m = GetModule("BCRYPT.dll");
        CHECK(m != NULL);
        CHECK(GetModule("bcrypt") == m);
        CHECK(GetProc(m, "BCryptCreateHash") == (H)(uintptr_t)Create);
        CHECK(GetProc(m, "BCryptGenRandom") == NULL);
    }
    CHECK(win32_resolve("kernel32.dll", "BCryptCreateHash", 0, 0) == NULL);
    CHECK(win32_resolve("bcrypt.dll", "bcryptcreatehash", 0, 0) == NULL);
    CHECK(win32_resolve("bcrypt.dll", NULL, 1, 1) == NULL);

    printf("test_win32_bcrypt: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
