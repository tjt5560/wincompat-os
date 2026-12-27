/* SPDX-License-Identifier: MPL-2.0 */
/*
 * Tests for the export, delay-import and TLS directory parsers (pe_foreach_export,
 * pe_foreach_delay_import, pe_tls_read).
 *
 * Every PE used here is generated at test time by the small builder below, so no third-party
 * binaries are needed or committed. Clean-room: layouts follow the public PE format description.
 *
 *   test_pe_dirs                   run the checks (also truncation + mutation sweeps; use the ASan build)
 *   test_pe_dirs --emit DIR        write the synthetic images to DIR (used by cli_tests.sh)
 */
#define _POSIX_C_SOURCE 200809L
#include "pe.h"
#include "win32.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures, checks;
#define CHECK(c)                                                                                  \
    do {                                                                                          \
        checks++;                                                                                 \
        if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); }   \
    } while (0)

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
static uint64_t base_of(const synth *s) { return s->is64 ? BASE64 : BASE32; }
static void put_ptr(synth *s, uint32_t rva, uint64_t v) { if (s->is64) w64(at(s, rva), v); else w32(at(s, rva), (uint32_t)v); }
static uint32_t tsz(const synth *s) { return s->is64 ? 8 : 4; }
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

/* ---- export directory: 4 table slots (base 10): [0] Alpha, [1] forwarder (no name), [2] Gamma, [3] unused ---- */
static void build_exports(synth *s)
{
    uint8_t *d = at(s, 0x1000);
    w32(d + 4, 0x12345678);
    w16(d + 8, 1); w16(d + 10, 2);
    w32(d + 12, 0x1200);              /* module name */
    w32(d + 16, 10);                  /* ordinal base */
    w32(d + 20, 4); w32(d + 24, 2);   /* functions, names */
    w32(d + 28, 0x1100); w32(d + 32, 0x1120); w32(d + 36, 0x1130);
    w32(at(s, 0x1100), 0x1400); w32(at(s, 0x1104), 0x1230); w32(at(s, 0x1108), 0x1500); w32(at(s, 0x110c), 0);
    w32(at(s, 0x1120), 0x1210); w32(at(s, 0x1124), 0x1220);
    w16(at(s, 0x1130), 0); w16(at(s, 0x1132), 2);
    put_str(s, 0x1200, "synth.dll"); put_str(s, 0x1210, "Alpha"); put_str(s, 0x1220, "Gamma"); put_str(s, 0x1230, "NTDLL.Beta");
    set_dir(s, PE_DIR_EXPORT, 0x1000, 0x300);
}

/* ---- delay imports. rva_based: Attributes bit 0 (modern); otherwise address-based fields. ---- */
static uint64_t dl_val(const synth *s, int rva_based, uint32_t rva) { return rva_based ? rva : base_of(s) + rva; }
static void build_delay_ex(synth *s, int rva_based)
{
    uint32_t t = tsz(s);
    for (int i = 0; i < 2; i++) {
        uint8_t *d = at(s, 0x1000 + (uint32_t)i * 32);
        w32(d, rva_based ? 1 : 0);
        w32(d + 4, (uint32_t)dl_val(s, rva_based, 0x1200 + (uint32_t)i * 0x10));
        w32(d + 8, (uint32_t)dl_val(s, rva_based, 0x1300));
        w32(d + 12, (uint32_t)dl_val(s, rva_based, 0x1400 + (uint32_t)i * 0x40));
        w32(d + 16, (uint32_t)dl_val(s, rva_based, 0x1500 + (uint32_t)i * 0x40));
    }
    put_str(s, 0x1200, "KERNEL32.dll"); put_str(s, 0x1210, "USERENV.dll");
    /* KERNEL32: ExitProcess (hint 5), ordinal 42 */
    put_ptr(s, 0x1500, dl_val(s, rva_based, 0x1600));
    put_ptr(s, 0x1500 + t, (s->is64 ? 1ull << 63 : 1ull << 31) | 42);
    w16(at(s, 0x1600), 5); put_str(s, 0x1602, "ExitProcess");
    /* USERENV: GetUserProfileDirectoryW (hint 9) */
    put_ptr(s, 0x1540, dl_val(s, rva_based, 0x1620));
    w16(at(s, 0x1620), 9); put_str(s, 0x1622, "GetUserProfileDirectoryW");
    set_dir(s, PE_DIR_DELAY_IMPORT, 0x1000, 3 * 32);
}
static void build_delay(synth *s) { build_delay_ex(s, 1); }
static void build_delay_va(synth *s) { build_delay_ex(s, 0); }

/* ---- TLS: raw data [base+0x1800, +0x1810), index at base+0x1900, two callbacks ---- */
static void build_tls(synth *s)
{
    uint64_t b = base_of(s);
    uint8_t *d = at(s, 0x1000);
    if (s->is64) {
        w64(d, b + 0x1800); w64(d + 8, b + 0x1810); w64(d + 16, b + 0x1900); w64(d + 24, b + 0x1200);
        w32(d + 32, 0x20); w32(d + 36, 0x300000);
        set_dir(s, PE_DIR_TLS, 0x1000, 40);
    } else {
        w32(d, (uint32_t)(b + 0x1800)); w32(d + 4, (uint32_t)(b + 0x1810)); w32(d + 8, (uint32_t)(b + 0x1900));
        w32(d + 12, (uint32_t)(b + 0x1200)); w32(d + 16, 0x20); w32(d + 20, 0x300000);
        set_dir(s, PE_DIR_TLS, 0x1000, 24);
    }
    put_ptr(s, 0x1200, b + 0x1400);
    put_ptr(s, 0x1200 + tsz(s), b + 0x1410);
}

/* ---------------- walkers used by the checks ---------------- */
typedef struct { int n; uint32_t ord[8]; char name[8][32]; char fwd[8][32]; uint32_t rva[8]; } exp_rec;
static int on_export(const pe_export *e, void *v)
{
    exp_rec *r = v;
    if (r->n < 8) {
        r->ord[r->n] = e->ordinal; r->rva[r->n] = e->rva;
        snprintf(r->name[r->n], 32, "%s", e->name ? e->name : "(null)");
        snprintf(r->fwd[r->n], 32, "%s", e->forwarder ? e->forwarder : "(null)");
    }
    r->n++;
    return 0;
}

typedef struct { int n; char dll[8][32]; char name[8][32]; int by_ord[8]; unsigned hint[8]; uint32_t iat[8]; } imp_rec;
static int on_imp(const pe_import *i, void *v)
{
    imp_rec *r = v;
    if (r->n < 8) {
        snprintf(r->dll[r->n], 32, "%s", i->dll);
        snprintf(r->name[r->n], 32, "%s", i->name ? i->name : "(null)");
        r->by_ord[r->n] = i->by_ordinal; r->hint[r->n] = i->hint_or_ordinal; r->iat[r->n] = i->iat_rva;
    }
    r->n++;
    return 0;
}

static size_t sink;
static int sink_export(const pe_export *e, void *v) { (void)v; sink += e->rva; if (e->name) sink += strlen(e->name); if (e->forwarder) sink += strlen(e->forwarder); return 0; }
static int sink_imp(const pe_import *i, void *v) { (void)v; sink += strlen(i->dll); if (i->name) sink += strlen(i->name); return 0; }

/* Run every directory walker on arbitrary bytes. Returns 1 if the image header parsed. */
static int walk_all(const uint8_t *d, size_t n)
{
    pe_image img;
    char err[128];
    if (pe_parse(&img, d, n, err, sizeof err) != 0) return 0;
    pe_export_info ei;
    pe_export_header(&img, &ei, err, sizeof err);
    if (ei.dll_name) sink += strlen(ei.dll_name);
    pe_foreach_export(&img, sink_export, NULL, err, sizeof err);
    pe_foreach_delay_import(&img, sink_imp, NULL, err, sizeof err);
    pe_tls_info t;
    pe_tls_read(&img, &t, err, sizeof err);
    sink += t.ncallbacks;
    return 1;
}

static int parse(synth *s, pe_image *img) { char e[128]; return pe_parse(img, s->buf, sizeof s->buf, e, sizeof e); }

static int stop_after_first(const pe_export *e, void *v) { on_export(e, v); return 1; }

/* ---------------- checks ---------------- */
static void test_exports(int is64)
{
    synth s; pe_image img; char err[200]; exp_rec r = {0}; pe_export_info ei;
    synth_init(&s, is64); build_exports(&s);
    CHECK(parse(&s, &img) == 0);
    CHECK(pe_export_header(&img, &ei, err, sizeof err) == 0);
    CHECK(ei.present && ei.dll_name && !strcmp(ei.dll_name, "synth.dll"));
    CHECK(ei.ordinal_base == 10 && ei.nfunctions == 4 && ei.nnames == 2 && ei.timestamp == 0x12345678);
    CHECK(ei.major_version == 1 && ei.minor_version == 2);
    CHECK(pe_foreach_export(&img, on_export, &r, err, sizeof err) == 3);
    CHECK(r.n == 3);
    CHECK(r.ord[0] == 10 && !strcmp(r.name[0], "Alpha") && !strcmp(r.fwd[0], "(null)") && r.rva[0] == 0x1400);
    CHECK(r.ord[1] == 11 && !strcmp(r.name[1], "(null)") && !strcmp(r.fwd[1], "NTDLL.Beta") && r.rva[1] == 0x1230);
    CHECK(r.ord[2] == 12 && !strcmp(r.name[2], "Gamma") && !strcmp(r.fwd[2], "(null)"));
    CHECK(pe_foreach_export(&img, NULL, NULL, err, sizeof err) == 3);

    /* the callback can stop the walk */
    exp_rec one = {0};
    CHECK(pe_foreach_export(&img, stop_after_first, &one, err, sizeof err) == 1 && one.n == 1);

    /* an image without the directory is "absent", not an error */
    synth e0; synth_init(&e0, is64);
    CHECK(parse(&e0, &img) == 0);
    CHECK(pe_export_header(&img, &ei, err, sizeof err) == 0 && !ei.present);
    CHECK(pe_foreach_export(&img, NULL, NULL, err, sizeof err) == 0);
}

static void expect_export_fail(const char *what, void (*mut)(synth *), int is64)
{
    synth s; pe_image img; char err[200] = ""; pe_export_info ei;
    synth_init(&s, is64); build_exports(&s); mut(&s);
    int ok = parse(&s, &img) == 0;
    long n = ok ? pe_foreach_export(&img, NULL, NULL, err, sizeof err) : 0;
    int hr = ok ? pe_export_header(&img, &ei, err, sizeof err) : 0;
    checks++;
    if (!ok || (n >= 0 && hr == 0)) { failures++; fprintf(stderr, "FAIL malformed export case not rejected: %s (parse=%d n=%ld hr=%d)\n", what, ok, n, hr); }
    else if (!err[0]) { failures++; fprintf(stderr, "FAIL no error message: %s\n", what); }
}
static void m_ord_range(synth *s) { w16(at(s, 0x1132), 9); }
static void m_many_names(synth *s) { w32(at(s, 0x1000) + 24, 0xffffffffu); }
static void m_many_funcs(synth *s) { w32(at(s, 0x1000) + 20, 0xffffffffu); }
static void m_fn_table_oob(synth *s) { w32(at(s, 0x1000) + 28, 0x1ff8); }
static void m_name_table_oob(synth *s) { w32(at(s, 0x1000) + 32, 0x7fff0000); }
static void m_ord_table_oob(synth *s) { w32(at(s, 0x1000) + 36, 0x1ffe); }
static void m_unterminated_fwd(synth *s) { memset(at(s, 0x1230), 'A', SEC_SIZE - 0x230); }
static void m_dir_small(synth *s) { set_dir(s, PE_DIR_EXPORT, 0x1000, 20); }
static void m_bad_modname(synth *s) { w32(at(s, 0x1000) + 12, 0x5000); }
static void m_bad_symname(synth *s) { w32(at(s, 0x1120), 0x6000); }
static void m_dir_oob(synth *s) { set_dir(s, PE_DIR_EXPORT, 0x1ff0, 0x300); }

static void test_exports_bad(void)
{
    for (int is64 = 0; is64 < 2; is64++) {
        expect_export_fail("name ordinal index >= functions", m_ord_range, is64);
        expect_export_fail("huge name count", m_many_names, is64);
        expect_export_fail("huge function count", m_many_funcs, is64);
        expect_export_fail("function table out of range", m_fn_table_oob, is64);
        expect_export_fail("name table out of range", m_name_table_oob, is64);
        expect_export_fail("ordinal table out of range", m_ord_table_oob, is64);
        expect_export_fail("unterminated forwarder", m_unterminated_fwd, is64);
        expect_export_fail("directory smaller than header", m_dir_small, is64);
        expect_export_fail("module name out of range", m_bad_modname, is64);
        expect_export_fail("symbol name out of range", m_bad_symname, is64);
        expect_export_fail("directory out of range", m_dir_oob, is64);
    }
}

static void test_delay(int is64, int rva_based)
{
    synth s; pe_image img; char err[200]; imp_rec r = {0};
    synth_init(&s, is64);
    if (rva_based) build_delay(&s); else build_delay_va(&s);
    CHECK(parse(&s, &img) == 0);
    long dn = pe_foreach_delay_import(&img, on_imp, &r, err, sizeof err);
    if (dn != 3) fprintf(stderr, "delay: is64=%d rva_based=%d n=%ld err=%s\n", is64, rva_based, dn, err);
    CHECK(dn == 3);
    uint32_t t = is64 ? 8 : 4;
    CHECK(r.n == 3);
    CHECK(!strcmp(r.dll[0], "KERNEL32.dll") && !strcmp(r.name[0], "ExitProcess") && !r.by_ord[0] && r.hint[0] == 5 && r.iat[0] == 0x1400);
    CHECK(!strcmp(r.dll[1], "KERNEL32.dll") && r.by_ord[1] && r.hint[1] == 42 && r.iat[1] == 0x1400 + t);
    CHECK(!strcmp(r.dll[2], "USERENV.dll") && !strcmp(r.name[2], "GetUserProfileDirectoryW") && r.hint[2] == 9 && r.iat[2] == 0x1440);
    /* the ordinary import walker must not see delay imports */
    CHECK(pe_foreach_import(&img, NULL, NULL, err, sizeof err) == 0);
    /* the resolver knows ExitProcess and GetUserProfileDirectoryW, but not other USERENV functions */
    CHECK(win32_resolve(r.dll[0], r.name[0], (uint16_t)r.hint[0], 0) != NULL);
    CHECK(win32_resolve(r.dll[2], r.name[2], (uint16_t)r.hint[2], 0) != NULL);
    CHECK(win32_resolve(r.dll[2], "GetUserProfileDirectoryA", 0, 0) == NULL);
}

static void expect_delay_fail(const char *what, void (*mut)(synth *), int is64, int rva_based)
{
    synth s; pe_image img; char err[200] = "";
    synth_init(&s, is64);
    if (rva_based) build_delay(&s); else build_delay_va(&s);
    mut(&s);
    int ok = parse(&s, &img) == 0;
    long n = ok ? pe_foreach_delay_import(&img, NULL, NULL, err, sizeof err) : 0;
    checks++;
    if (!ok || n >= 0) { failures++; fprintf(stderr, "FAIL malformed delay-import case not rejected: %s (parse=%d n=%ld)\n", what, ok, n); }
    else if (!err[0]) { failures++; fprintf(stderr, "FAIL no error message: %s\n", what); }
}
static void m_none(synth *s) { (void)s; }
static void m_dl_noterm(synth *s) { memset(at(s, 0x1040), 0x01, 0x40); }
static void m_dl_no_int(synth *s) { w32(at(s, 0x1000) + 16, 0); }
static void m_dl_bad_name(synth *s) { w32(at(s, 0x1000) + 4, 0x7fff0000u); }
static void m_dl_zero_name(synth *s) { w32(at(s, 0x1000) + 4, 0); }
static void m_dl_bad_thunk(synth *s) { put_ptr(s, 0x1500, 0x7ffffff0u); }
static void m_dl_noterm_thunks(synth *s) { memset(at(s, 0x1500), 0x44, 0x80); }
static void m_dl_int_oob(synth *s) { w32(at(s, 0x1000) + 16, 0x1ffe); }
static void m_dl_desc_oob(synth *s) { memcpy(at(s, 0x1fe0), at(s, 0x1000), 32); set_dir(s, PE_DIR_DELAY_IMPORT, 0x1fe0, 96); }

static void test_delay_bad(void)
{
    for (int is64 = 0; is64 < 2; is64++) {
        expect_delay_fail("table not terminated", m_dl_noterm, is64, 1);
        expect_delay_fail("no name table", m_dl_no_int, is64, 1);
        expect_delay_fail("DLL name out of range", m_dl_bad_name, is64, 1);
        expect_delay_fail("DLL name rva zero", m_dl_zero_name, is64, 1);
        expect_delay_fail("thunk name out of range", m_dl_bad_thunk, is64, 1);
        expect_delay_fail("thunks not terminated", m_dl_noterm_thunks, is64, 1);
        expect_delay_fail("name table straddles the section end", m_dl_int_oob, is64, 1);
        expect_delay_fail("descriptor table straddles the section end", m_dl_desc_oob, is64, 1);
        /* address-based layout: 32-bit fields cannot hold PE32+ addresses, so PE32+ rejects it */
        if (is64) expect_delay_fail("PE32+ with address-based descriptors", m_none, 1, 0);
        /* address-based variant: fields below ImageBase are rejected */
        expect_delay_fail("address below ImageBase", m_dl_bad_name, is64, 0);
        expect_delay_fail("thunk address below ImageBase", m_dl_bad_thunk, is64, 0);
    }
}

static void test_tls(int is64)
{
    synth s; pe_image img; pe_tls_info t; char err[200];
    synth_init(&s, is64); build_tls(&s);
    uint64_t b = base_of(&s);
    CHECK(parse(&s, &img) == 0);
    CHECK(pe_tls_read(&img, &t, err, sizeof err) == 0);
    CHECK(t.present && t.raw_start_va == b + 0x1800 && t.raw_end_va == b + 0x1810);
    CHECK(t.index_va == b + 0x1900 && t.callbacks_va == b + 0x1200);
    CHECK(t.zero_fill == 0x20 && t.characteristics == 0x300000 && t.raw_in_image);
    CHECK(t.ncallbacks == 2 && t.callbacks[0] == b + 0x1400 && t.callbacks[1] == b + 0x1410);

    synth none; synth_init(&none, is64);
    CHECK(parse(&none, &img) == 0);
    CHECK(pe_tls_read(&img, &t, err, sizeof err) == 0 && !t.present && t.ncallbacks == 0);

    /* no callback array at all is valid */
    synth nocb = s; w64(at(&nocb, 0x1000) + (is64 ? 24 : 12), 0);
    if (!is64) w32(at(&nocb, 0x1000) + 12, 0);
    CHECK(parse(&nocb, &img) == 0);
    CHECK(pe_tls_read(&img, &t, err, sizeof err) == 0 && t.present && t.ncallbacks == 0);
}

static void expect_tls_fail(const char *what, void (*mut)(synth *), int is64)
{
    synth s; pe_image img; pe_tls_info t; char err[200] = "";
    synth_init(&s, is64); build_tls(&s); mut(&s);
    int ok = parse(&s, &img) == 0;
    int r = ok ? pe_tls_read(&img, &t, err, sizeof err) : 0;
    checks++;
    if (!ok || r == 0) { failures++; fprintf(stderr, "FAIL malformed TLS case not rejected: %s (parse=%d)\n", what, ok); }
    else if (!err[0]) { failures++; fprintf(stderr, "FAIL no error message: %s\n", what); }
}
static void m_tls_small(synth *s) { set_dir(s, PE_DIR_TLS, 0x1000, 8); }
static void m_tls_oob(synth *s) { set_dir(s, PE_DIR_TLS, 0x1ff0, 40); }
static void m_tls_inverted64(synth *s) { w64(at(s, 0x1000), base_of(s) + 0x1900); }
static void m_tls_inverted32(synth *s) { w32(at(s, 0x1000), (uint32_t)base_of(s) + 0x1900); }
static void m_tls_cb_outside64(synth *s) { w64(at(s, 0x1000) + 24, 0x1000); }
static void m_tls_cb_outside32(synth *s) { w32(at(s, 0x1000) + 12, 0x1000); }
static void m_tls_cb_unterminated(synth *s) { memset(at(s, 0x1200), 0x41, SEC_SIZE - 0x200); }
static void m_tls_cb_at_end64(synth *s) { w64(at(s, 0x1000) + 24, base_of(s) + 0x1ff8); w64(at(s, 0x1ff8), 0x1234); }
static void m_tls_cb_at_end32(synth *s) { w32(at(s, 0x1000) + 12, (uint32_t)base_of(s) + 0x1ffc); w32(at(s, 0x1ffc), 0x1234); }

static void test_tls_bad(void)
{
    for (int is64 = 0; is64 < 2; is64++) {
        expect_tls_fail("directory smaller than the structure", m_tls_small, is64);
        expect_tls_fail("directory out of range", m_tls_oob, is64);
        expect_tls_fail("inverted raw range", is64 ? m_tls_inverted64 : m_tls_inverted32, is64);
        expect_tls_fail("callback array outside the image", is64 ? m_tls_cb_outside64 : m_tls_cb_outside32, is64);
        expect_tls_fail("callback array not terminated", m_tls_cb_unterminated, is64);
        expect_tls_fail("callback array runs off the section", is64 ? m_tls_cb_at_end64 : m_tls_cb_at_end32, is64);
    }
    /* the callback list is capped, with the capped entries still reported */
    synth s; pe_image img; pe_tls_info t; char err[200];
    synth_init(&s, 1); build_tls(&s); m_tls_cb_unterminated(&s);
    CHECK(parse(&s, &img) == 0);
    CHECK(pe_tls_read(&img, &t, err, sizeof err) == -1 && t.ncallbacks == PE_MAX_TLS_CALLBACKS);
}

/* ---------------- sweeps: every truncated prefix and seeded byte mutations ---------------- */
typedef void (*builder)(synth *);
static const struct { const char *name; builder b; } cases[] = {
    {"exports", build_exports}, {"delay", build_delay}, {"delay_va", build_delay_va}, {"tls", build_tls},
};

static void sweeps(void)
{
    uint32_t rng = 20261215;
    for (size_t c = 0; c < sizeof cases / sizeof *cases; c++) {
        for (int is64 = 0; is64 < 2; is64++) {
            synth s;
            synth_init(&s, is64);
            cases[c].b(&s);
            CHECK(walk_all(s.buf, sizeof s.buf) == 1);
            int parsed = 0;
            for (size_t len = 0; len <= sizeof s.buf; len++) {
                uint8_t *copy = malloc(len ? len : 1); /* exact-size heap block so ASan sees any overread */
                memcpy(copy, s.buf, len);
                parsed += walk_all(copy, len);
                free(copy);
            }
            CHECK(parsed >= 1);
            uint8_t *m = malloc(sizeof s.buf);
            for (int it = 0; it < 6000; it++) {
                memcpy(m, s.buf, sizeof s.buf);
                int flips = 1 + (int)((rng = rng * 1103515245u + 12345u) >> 16) % 6;
                for (int k = 0; k < flips; k++) {
                    rng = rng * 1103515245u + 12345u;
                    size_t pos = (rng >> 8) % (sizeof s.buf);
                    if ((rng >> 4) & 1) pos = SEC_RAW + (pos % 0x700); /* favour the directory structures */
                    rng = rng * 1103515245u + 12345u;
                    m[pos] = (uint8_t)(rng >> 16);
                }
                walk_all(m, sizeof s.buf);
            }
            free(m);
        }
    }
    CHECK(1);
}

/* ---- loader: a preferred base below 64 KiB (0 included) is never mapped there ----
 * A root runner whose kernel allows low mappings once really mapped an image at address 0
 * (UBSan null memcpy in pe_load). Such images must be relocated, or rejected when relocations
 * are stripped. On an unprivileged runner the old code fell back by luck, so the base check
 * below is what catches a regression on a root runner. */
static void test_low_base(void)
{
    const uint64_t lows[] = {0, 0x1000, 0xf000};
    for (unsigned i = 0; i < sizeof lows / sizeof *lows; i++) {
        for (int stripped = 0; stripped < 2; stripped++) {
            synth s;
            synth_init(&s, 1);
            w64(s.buf + s.opt_off + 24, lows[i]);
            if (stripped) w16(s.buf + 0x56, 0x0023); /* + IMAGE_FILE_RELOCS_STRIPPED */
            pe_image img;
            pe_loaded l;
            char err[256];
            pe_load_opts o = {.lenient = 1};
            CHECK(parse(&s, &img) == 0 && img.image_base == lows[i]);
            int rc = pe_load(&img, &o, &l, err, sizeof err);
            if (stripped) {
                CHECK(rc != 0 && strstr(err, "relocations are stripped") != NULL);
            } else {
                CHECK(rc == 0 && l.base != NULL && (uintptr_t)l.base >= 0x10000 && l.delta != 0);
                if (rc == 0) pe_unload(&l);
            }
        }
    }
}

/* ---- loader: a preferred base at or above 2^47 (4-level user limit) is never mapped there ----
 * Public CI (runner kernel with 5-level paging) mapped a fuzzed image at ImageBase 0x1000140000000
 * and ASan reported "unknown-crash: WRITE of size 512" in the header memcpy of pe_load, because its
 * shadow memory does not cover addresses >= 2^47. Such images must be relocated, or rejected when
 * relocations are stripped. The check is on the mapped address, so it holds on 4-level kernels too
 * (there the old code fell back only because mmap refused the address). */
static void test_high_base(void)
{
    /* 0x7ffffffff000 is below 2^47, but the page-rounded image (0x2000) crosses it. */
    const uint64_t highs[] = {0x1000140000000ull, 0x800000000000ull, 0x7ffffffff000ull, 0xffffffffff0000ull};
    for (unsigned i = 0; i < sizeof highs / sizeof *highs; i++) {
        for (int stripped = 0; stripped < 2; stripped++) {
            synth s;
            synth_init(&s, 1);
            w64(s.buf + s.opt_off + 24, highs[i]);
            if (stripped) w16(s.buf + 0x56, 0x0023); /* + IMAGE_FILE_RELOCS_STRIPPED */
            pe_image img;
            pe_loaded l;
            char err[256];
            pe_load_opts o = {.lenient = 1};
            CHECK(parse(&s, &img) == 0 && img.image_base == highs[i]);
            int rc = pe_load(&img, &o, &l, err, sizeof err);
            if (stripped) {
                CHECK(rc != 0 && strstr(err, "relocations are stripped") != NULL);
                if (rc == 0) pe_unload(&l);
            } else {
                CHECK(rc == 0 && l.base != NULL && (uint64_t)(uintptr_t)l.base < 0x800000000000ull &&
                      (uintptr_t)l.base >= 0x10000 && l.delta != 0);
                if (rc == 0) pe_unload(&l);
            }
        }
    }
    /* Just below the limit, with the whole image below 2^47: still usable as a preferred base
     * unless something else occupies it (then it is relocated, never mapped high). */
    {
        synth s;
        synth_init(&s, 1);
        w64(s.buf + s.opt_off + 24, 0x7fffff000000ull);
        pe_image img;
        pe_loaded l;
        char err[256];
        pe_load_opts o = {.lenient = 1};
        CHECK(parse(&s, &img) == 0);
        int rc = pe_load(&img, &o, &l, err, sizeof err);
        CHECK(rc == 0 && (uint64_t)(uintptr_t)l.base < 0x800000000000ull);
        if (rc == 0) pe_unload(&l);
    }
}


/* ---- overflow & boundary hardening regressions (imports, relocs, TLS, pe_rva_str) ---- */
static void test_overflow_and_boundary_hardening(void)
{
    char err[256];

    /* 1. pe_rva_str must honour size_of_headers when a BSS section overlaps headers (no uint32 underflow). */
    {
        synth s;
        synth_init(&s, 1);
        /* Point section 0 at RVA 0..0x200 with raw_size = 0 (BSS overlapping headers). */
        uint8_t *sh = s.buf + s.opt_off + 240;
        w32(sh + 8, 0x200);   /* VirtualSize */
        w32(sh + 12, 0);      /* VirtualAddress */
        w32(sh + 16, 0);      /* SizeOfRawData = 0 */
        w32(sh + 20, 0);      /* PointerToRawData */
        /* Fill tail of headers [0x1f0..0x200) with non-NUL bytes; byte at 0x200 is NUL. */
        memset(s.buf + 0x1f0, 'A', 0x10);
        s.buf[0x200] = 0;
        pe_image img;
        CHECK(parse(&s, &img) == 0);
        CHECK(pe_rva_str(&img, 0x1f0) == NULL);
        /* Placing a NUL inside headers makes it valid again. */
        s.buf[0x1ff] = 0;
        const char *ok_str = pe_rva_str(&img, 0x1f0);
        CHECK(ok_str != NULL && strlen(ok_str) == 15);
    }

    /* 2. pe_foreach_import: descriptor RVA, thunk name RVA, and ILT/IAT 32-bit wraparound fail closed. */
    {
        /* 2a. Descriptor RVA near 4 GiB (0xffffffec -> +20 wraps to 0). */
        synth s;
        synth_init(&s, 1);
        set_dir(&s, PE_DIR_IMPORT, 0xffffffecu, 40);
        pe_image img;
        CHECK(parse(&s, &img) == 0);
        CHECK(pe_foreach_import(&img, NULL, NULL, err, sizeof err) < 0);
    }
    {
        /* 2b. PE32+ Hint/Name thunk value 0xfffffffe (bit 63 clear, v + 2 wraps to 0 "MZ" in DOS header). */
        synth s;
        synth_init(&s, 1);
        uint8_t *desc = at(&s, 0x1000);
        w32(desc + 0, 0x1100);  /* ILT */
        w32(desc + 12, 0x1200); /* DLL name */
        w32(desc + 16, 0x1100); /* IAT */
        put_str(&s, 0x1200, "TEST.dll");
        w64(at(&s, 0x1100), 0xfffffffeull);
        set_dir(&s, PE_DIR_IMPORT, 0x1000, 40);
        pe_image img;
        CHECK(parse(&s, &img) == 0);
        CHECK(pe_foreach_import(&img, NULL, NULL, err, sizeof err) < 0);
    }
    {
        /* 2c. IAT RVA 0xfffffffc on PE32 so second thunk's iat + j*4 wraps past 4 GiB. */
        synth s;
        synth_init(&s, 0);
        uint8_t *desc = at(&s, 0x1000);
        w32(desc + 0, 0x1100);      /* ILT */
        w32(desc + 12, 0x1200);     /* DLL name */
        w32(desc + 16, 0xfffffffcu);/* IAT near 4 GiB */
        put_str(&s, 0x1200, "TEST.dll");
        w32(at(&s, 0x1100), 0x80000001u); /* ordinal 1 */
        w32(at(&s, 0x1104), 0x80000002u); /* ordinal 2 -> iat wraps! */
        set_dir(&s, PE_DIR_IMPORT, 0x1000, 40);
        pe_image img;
        CHECK(parse(&s, &img) == 0);
        CHECK(pe_foreach_import(&img, NULL, NULL, err, sizeof err) < 0 && strstr(err, "beyond 4 GiB") != NULL);
    }

    /* 3. pe_foreach_reloc: page + offset 32-bit wraparound fails closed; ABSOLUTE padding still allowed. */
    {
        synth s;
        synth_init(&s, 1);
        uint8_t *b = at(&s, 0x1000);
        w32(b + 0, 0xfffff800u); /* page near 4 GiB */
        w32(b + 4, 12);          /* block size: header (8) + 2 entries (4) */
        w16(b + 8, (uint16_t)((PE_REL_DIR64 << 12) | 0x900u)); /* 0xfffff800 + 0x900 wraps to 0x100 */
        w16(b + 10, 0);
        set_dir(&s, PE_DIR_BASERELOC, 0x1000, 12);
        pe_image img;
        CHECK(parse(&s, &img) == 0);
        CHECK(pe_foreach_reloc(&img, NULL, NULL, err, sizeof err) < 0 && strstr(err, "beyond 4 GiB") != NULL);

        /* Replacing the wrapping entry with PE_REL_ABSOLUTE padding succeeds cleanly. */
        w16(b + 8, 0);
        CHECK(parse(&s, &img) == 0);
        CHECK(pe_foreach_reloc(&img, NULL, NULL, err, sizeof err) == 2);
    }

    /* 4. pe_tls_read: image_base + size_of_image near UINT64_MAX must not wrap uint64_t. */
    {
        synth s;
        synth_init(&s, 1);
        uint64_t hi_base = 0xfffffffffffff000ull;
        w64(s.buf + s.opt_off + 24, hi_base);
        uint8_t *d = at(&s, 0x1000);
        w64(d + 0, hi_base);               /* raw_start_va */
        w64(d + 8, hi_base + 0x800ull);    /* raw_end_va inside image */
        w64(d + 16, 0);
        w64(d + 24, 0);                    /* no callbacks */
        set_dir(&s, PE_DIR_TLS, 0x1000, 40);
        pe_image img;
        pe_tls_info tls;
        CHECK(parse(&s, &img) == 0);
        CHECK(pe_tls_read(&img, &tls, err, sizeof err) == 0 && tls.present && tls.raw_in_image == 1);

        /* Low VA outside high image_base must report raw_in_image == 0. */
        w64(d + 0, 0x100ull);
        w64(d + 8, 0x200ull);
        CHECK(parse(&s, &img) == 0);
        CHECK(pe_tls_read(&img, &tls, err, sizeof err) == 0 && tls.present && tls.raw_in_image == 0);
    }
}

/* ---------------- --emit ---------------- */
static int is_safe_dir_path(const char *p)
{
    if (!p || !p[0]) return 0;
    int all_ws = 1;
    for (const unsigned char *c = (const unsigned char *)p; *c; c++) {
        if (*c < 0x20u || *c == 0x7fu) return 0;
        if (*c != ' ' && *c != '\t') all_ws = 0;
    }
    if (all_ws) return 0;
    if (!strcmp(p, "/dev") || !strncmp(p, "/dev/", 5) ||
        !strcmp(p, "/proc") || !strncmp(p, "/proc/", 6) ||
        !strcmp(p, "/sys") || !strncmp(p, "/sys/", 5)) return 0;
    const char *seg = p;
    while (*seg) {
        while (*seg == '/') seg++;
        if (!*seg) break;
        const char *end = seg;
        while (*end && *end != '/') end++;
        if ((size_t)(end - seg) == 2 && seg[0] == '.' && seg[1] == '.') return 0;
        seg = end;
    }
    char cur[1024];
    size_t len = strlen(p);
    if (len >= sizeof cur) return 0;
    memcpy(cur, p, len + 1);
    while (len > 1 && cur[len - 1] == '/') cur[--len] = '\0';
    struct stat dst;
    if (lstat(cur, &dst) != 0 || !S_ISDIR(dst.st_mode)) return 0;
    for (;;) {
        struct stat st;
        if (lstat(cur, &st) == 0) {
            if (S_ISLNK(st.st_mode) || S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode) ||
                S_ISBLK(st.st_mode) || S_ISCHR(st.st_mode)) return 0;
        }
        char *slash = strrchr(cur, '/');
        if (!slash) break;
        if (slash == cur) {
            cur[1] = '\0';
            struct stat rst;
            if (lstat(cur, &rst) == 0 && S_ISLNK(rst.st_mode)) return 0;
            break;
        }
        *slash = '\0';
    }
    return 1;
}

static void emit(const char *dir)
{
    if (!is_safe_dir_path(dir)) { fprintf(stderr, "test_pe_dirs: unsafe emit directory\n"); exit(2); }
    struct { const char *name; int is64; builder b; builder mut; } out[] = {
        {"exports64", 1, build_exports, NULL}, {"exports32", 0, build_exports, NULL},
        {"delay64", 1, build_delay, NULL}, {"delay32", 0, build_delay, NULL},
        {"delay_va64", 1, build_delay_va, NULL}, {"delay_va32", 0, build_delay_va, NULL},
        {"tls64", 1, build_tls, NULL}, {"tls32", 0, build_tls, NULL},
        {"bad_exports64", 1, build_exports, m_ord_range}, {"bad_exports32", 0, build_exports, m_unterminated_fwd},
        {"bad_delay64", 1, build_delay, m_dl_noterm}, {"bad_delay32", 0, build_delay, m_dl_bad_name},
        {"bad_tls64", 1, build_tls, m_tls_inverted64}, {"bad_tls32", 0, build_tls, m_tls_cb_unterminated},
    };
    for (size_t i = 0; i < sizeof out / sizeof *out; i++) {
        synth s;
        synth_init(&s, out[i].is64);
        out[i].b(&s);
        if (out[i].mut) out[i].mut(&s);
        char path[1024];
        int pw = snprintf(path, sizeof path, "%s/%s.exe", dir, out[i].name);
        if (pw < 0 || (size_t)pw >= sizeof path) { fprintf(stderr, "test_pe_dirs: path too long\n"); exit(2); }
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY, 0600);
        if (fd < 0) { fprintf(stderr, "cannot write %s\n", path); exit(2); }
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); fprintf(stderr, "non-regular target %s\n", path); exit(2); }
        size_t off = 0;
        while (off < sizeof s.buf) {
            ssize_t w = write(fd, s.buf + off, sizeof s.buf - off);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { close(fd); fprintf(stderr, "cannot write %s\n", path); exit(2); }
            off += (size_t)w;
        }
        if (close(fd) != 0) { fprintf(stderr, "cannot close %s\n", path); exit(2); }
    }
}

int main(int argc, char **argv)
{
    if (!argv) return 2;
    if (argc == 3 && argv[1] && argv[2] && !strcmp(argv[1], "--emit")) { emit(argv[2]); return 0; }
    if (argc != 1) { fprintf(stderr, "usage: test_pe_dirs [--emit DIR]\n"); return 2; }
    for (int is64 = 0; is64 < 2; is64++) { test_exports(is64); test_delay(is64, 1); if (!is64) test_delay(0, 0); test_tls(is64); }
    test_exports_bad();
    test_delay_bad();
    test_tls_bad();
    sweeps();
    test_low_base();
    test_high_base();
    test_overflow_and_boundary_hardening();
    (void)sink;
    printf("test_pe_dirs: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
