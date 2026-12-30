/* SPDX-License-Identifier: MPL-2.0 */
#define _XOPEN_SOURCE 700
/* wcos-peload: report on or run a PE image.
 *   wcos-peload [--report] [--run] [--force-relocate] [--lenient] [--coverage] [--json] FILE [args...]
 * --json prints the report (and, with --coverage, the Win32 coverage) as one JSON object
 * (schema "wcos-peload/report-v1", documented in README.md) instead of text.
 * When invoked as "wcos-binfmt" (binfmt_misc interpreter) it runs FILE. */
#include "pe.h"
#include "win32.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static int has_control_chars(const char *p)
{
    if (!p) return 1;
    for (const unsigned char *s = (const unsigned char *)p; *s; s++) {
        if (*s < 0x20 || *s == 0x7f) return 1;
    }
    return 0;
}

static int is_whitespace_only(const char *p)
{
    if (!p || !*p) return 1;
    for (const unsigned char *s = (const unsigned char *)p; *s; s++) {
        if (*s != ' ' && *s != '\t' && *s != '\n' && *s != '\r' && *s != '\v' && *s != '\f')
            return 0;
    }
    return 1;
}

static int is_forbidden_sys_path(const char *p)
{
    if (!p) return 1;
    while (p[0] == '/' && p[1] == '/') p++;
    char norm[PATH_MAX];
    size_t n = 0;
    for (const char *q = p; *q && n + 1 < sizeof norm; q++) {
        char ch = (*q == '\\') ? '/' : *q;
        if (ch == '/' && n > 0 && norm[n - 1] == '/') continue;
        norm[n++] = ch;
    }
    norm[n] = '\0';
    static const char *const prefixes[] = {"/dev", "/proc", "/sys"};
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        size_t len = strlen(prefixes[i]);
        if (strncmp(norm, prefixes[i], len) == 0 && (norm[len] == '\0' || norm[len] == '/'))
            return 1;
    }
    return 0;
}

static int has_dotdot_component(const char *p)
{
    if (!p || !*p) return 1;
    const char *s = p;
    while (*s) {
        while (*s == '/' || *s == '\\') s++;
        if (!*s) break;
        const char *e = s;
        while (*e && *e != '/' && *e != '\\') e++;
        if ((e - s) == 2 && s[0] == '.' && s[1] == '.') return 1;
        s = e;
    }
    return 0;
}

static int has_symlink_ancestor(const char *path)
{
    char buf[PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof buf) return 1;
    memcpy(buf, path, len + 1);
    for (;;) {
        char *slash = strrchr(buf, '/');
        if (!slash) break;
        if (slash == buf) break;
        *slash = '\0';
        if (buf[0] == '\0' || strcmp(buf, ".") == 0) break;
        struct stat st;
        if (lstat(buf, &st) != 0) {
            if (errno != ENOENT) return 1;
            continue;
        }
        if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) return 1;
    }
    return 0;
}

static uint8_t *slurp(const char *path, size_t *n)
{
    if (!path || !*path || !n || is_whitespace_only(path) || has_control_chars(path)) { errno = EINVAL; return NULL; }
    if (has_dotdot_component(path)) { errno = EACCES; return NULL; }
    if (is_forbidden_sys_path(path)) { errno = EACCES; return NULL; }
    if (has_symlink_ancestor(path)) { errno = ELOOP; return NULL; }
    struct stat lst;
    if (lstat(path, &lst) != 0) return NULL;
    if (S_ISLNK(lst.st_mode)) { errno = ELOOP; return NULL; }
    if (!S_ISREG(lst.st_mode)) { errno = S_ISDIR(lst.st_mode) ? EISDIR : EINVAL; return NULL; }
    if ((lst.st_mode & 0444) == 0) { errno = EACCES; return NULL; }
    char resolved[PATH_MAX];
    if (realpath(path, resolved) != NULL && is_forbidden_sys_path(resolved)) {
        errno = EACCES;
        return NULL;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0) { int e = errno; close(fd); errno = e; return NULL; }
    if (st.st_dev != lst.st_dev || st.st_ino != lst.st_ino) { close(fd); errno = ELOOP; return NULL; }
    if (!S_ISREG(st.st_mode)) { close(fd); errno = S_ISDIR(st.st_mode) ? EISDIR : EINVAL; return NULL; }
    if ((st.st_mode & 0444) == 0) { close(fd); errno = EACCES; return NULL; }
    if (st.st_size <= 0) { close(fd); errno = EINVAL; return NULL; }
    if ((uint64_t)st.st_size > PE_MAX_IMAGE_SIZE) { close(fd); errno = EFBIG; return NULL; }
    size_t want = (size_t)st.st_size, got = 0;
    uint8_t *buf = malloc(want);
    if (!buf) { close(fd); errno = ENOMEM; return NULL; }
    while (got < want) {
        ssize_t r = read(fd, buf + got, want - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            free(buf);
            close(fd);
            errno = e;
            return NULL;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != want) { free(buf); errno = EIO; return NULL; }
    *n = want;
    return buf;
}

typedef struct { const char *last_dll; int coverage; long ok, missing; } rep_ctx;

static int print_import(const pe_import *imp, void *vctx)
{
    rep_ctx *c = vctx;
    if (!c->last_dll || strcmp(c->last_dll, imp->dll) != 0) { printf("  %s\n", imp->dll); c->last_dll = imp->dll; }
    const char *mark = "";
    if (c->coverage) {
        int have = win32_resolve(imp->dll, imp->name, imp->hint_or_ordinal, imp->by_ordinal) != NULL;
        mark = have ? "  [implemented]" : "  [MISSING]";
        if (have) c->ok++; else c->missing++;
    }
    if (imp->by_ordinal) printf("    #%-5u (ordinal)  iat=0x%x%s\n", imp->hint_or_ordinal, imp->iat_rva, mark);
    else printf("    %-32s hint=%-4u iat=0x%x%s\n", imp->name, imp->hint_or_ordinal, imp->iat_rva, mark);
    return 0;
}

static int count_reloc(uint32_t rva, int type, void *vctx)
{
    (void)rva;
    long *counts = vctx;
    counts[type & 15]++;
    return 0;
}

/* Text-mode print of an untrusted string: non-printable bytes become \xNN. */
static void puts_safe(const char *s)
{
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        if (*p < 0x20 || *p >= 0x7f) printf("\\x%02x", *p);
        else putchar(*p);
    }
}

static int print_export(const pe_export *e, void *v)
{
    (void)v;
    printf("    #%-5u rva=0x%-8x ", e->ordinal, e->rva);
    if (e->name) puts_safe(e->name); else fputs("(ordinal only)", stdout);
    if (e->forwarder) { fputs("  -> ", stdout); puts_safe(e->forwarder); }
    putchar('\n');
    return 0;
}

/* Delay imports, exports and TLS (text mode). Sections are printed only when the directory exists. */
static void report_dirs(const pe_image *img, int coverage)
{
    char err[256];
    if (img->ndirs > PE_DIR_DELAY_IMPORT && img->dirs[PE_DIR_DELAY_IMPORT].size) {
        printf("Delay imports:\n");
        rep_ctx rc = {NULL, coverage, 0, 0};
        long n = pe_foreach_delay_import(img, print_import, &rc, err, sizeof err);
        if (n < 0) printf("  ERROR: %s\n", err);
        else printf("  total: %ld\n", n);
        if (coverage && n > 0)
            printf("Win32 delay-import coverage: %ld/%ld implemented by the WCOS M0 shim (%.0f%%)\n", rc.ok, n, 100.0 * rc.ok / n);
    }
    pe_export_info ei;
    int hr = pe_export_header(img, &ei, err, sizeof err);
    if (ei.present) {
        printf("Exports:\n");
        if (hr != 0) printf("  ERROR: %s\n", err);
        else {
            printf("  module ");
            if (ei.dll_name) puts_safe(ei.dll_name); else fputs("(unnamed)", stdout);
            printf(", ordinal base %u, %u function(s), %u name(s)\n", ei.ordinal_base, ei.nfunctions, ei.nnames);
            long n = pe_foreach_export(img, print_export, NULL, err, sizeof err);
            if (n < 0) printf("  ERROR: %s\n", err);
            else printf("  total: %ld\n", n);
        }
    }
    pe_tls_info tls;
    int tr = pe_tls_read(img, &tls, err, sizeof err);
    if (tls.present) {
        printf("TLS:\n");
        printf("  raw data 0x%llx..0x%llx%s, index at 0x%llx, zero fill %u, characteristics 0x%x\n",
               (unsigned long long)tls.raw_start_va, (unsigned long long)tls.raw_end_va, tls.raw_in_image ? "" : " (outside image)",
               (unsigned long long)tls.index_va, tls.zero_fill, tls.characteristics);
        printf("  callbacks array 0x%llx, %u callback(s)\n", (unsigned long long)tls.callbacks_va, tls.ncallbacks);
        for (uint32_t i = 0; i < tls.ncallbacks; i++) printf("    0x%llx\n", (unsigned long long)tls.callbacks[i]);
        if (tr != 0) printf("  ERROR: %s\n", err);
    }
}

static void report(const pe_image *img, int coverage)
{
    char err[256];
    printf("PE image: %s %s, %u section(s), subsystem %s %u.%u\n", img->is64 ? "PE32+" : "PE32",
           pe_machine_name(img->machine), img->nsections, pe_subsystem_name(img->subsystem),
           img->major_subsystem_version, img->minor_subsystem_version);
    printf("  ImageBase 0x%llx  SizeOfImage 0x%x  Entry RVA 0x%x  Characteristics 0x%04x  DllCharacteristics 0x%04x%s\n",
           (unsigned long long)img->image_base, img->size_of_image, img->entry_rva, img->characteristics,
           img->dll_characteristics, (img->characteristics & PE_FILE_DLL) ? "  [DLL]" : "");
    const pe_section *es = pe_section_for_rva(img, img->entry_rva);
    printf("  Entry point is in section %s\n", es ? es->name : "(none)");
    printf("Data directories:\n");
    for (uint32_t i = 0; i < img->ndirs; i++)
        if (img->dirs[i].size) printf("  %-12s rva=0x%-8x size=0x%x\n", pe_dir_name((int)i), img->dirs[i].rva, img->dirs[i].size);
    printf("Sections:\n  %-8s %-10s %-10s %-10s %-10s flags\n", "name", "vaddr", "vsize", "rawoff", "rawsize");
    for (unsigned i = 0; i < img->nsections; i++) {
        const pe_section *s = &img->sections[i];
        uint32_t ch = s->characteristics;
        printf("  %-8s 0x%08x 0x%08x 0x%08x 0x%08x %c%c%c\n", s->name, s->virtual_address, s->virtual_size, s->raw_offset,
               s->raw_size, (ch & PE_SCN_MEM_READ) ? 'R' : '-', (ch & PE_SCN_MEM_WRITE) ? 'W' : '-', (ch & PE_SCN_MEM_EXECUTE) ? 'X' : '-');
    }
    printf("Imports:\n");
    rep_ctx rc = {NULL, coverage, 0, 0};
    long ni = pe_foreach_import(img, print_import, &rc, err, sizeof err);
    if (ni < 0) printf("  ERROR: %s\n", err);
    else printf("  total: %ld\n", ni);
    if (coverage && ni > 0)
        printf("Win32 coverage: %ld/%ld imports implemented by the WCOS M0 shim (%.0f%%)\n", rc.ok, ni, 100.0 * rc.ok / ni);
    report_dirs(img, coverage);
    long counts[16] = {0};
    long nr = pe_foreach_reloc(img, count_reloc, counts, err, sizeof err);
    if (nr < 0) printf("Relocations: ERROR: %s\n", err);
    else printf("Relocations: %ld entries (DIR64=%ld HIGHLOW=%ld ABSOLUTE/pad=%ld)\n", nr, counts[PE_REL_DIR64], counts[PE_REL_HIGHLOW], counts[PE_REL_ABSOLUTE]);
}

/* ---- JSON report (--json) ------------------------------------------------------------------
 * All strings come from an untrusted image, so every byte outside printable ASCII is escaped as
 * \u00XX (bytes >= 0x80 are treated as Latin-1). The output is always valid UTF-8 JSON. */
static void json_str(const char *s)
{
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        if (*p == '"' || *p == '\\') printf("\\%c", *p);
        else if (*p == '\n') fputs("\\n", stdout);
        else if (*p == '\t') fputs("\\t", stdout);
        else if (*p < 0x20 || *p >= 0x7f) printf("\\u%04x", *p);
        else putchar(*p);
    }
    putchar('"');
}

typedef struct {
    const char *last_dll; int coverage; long ok, missing, dll_ok, dll_missing; int nfn, ndll;
} json_ctx;

static void json_close_dll(json_ctx *c)
{
    if (!c->last_dll) return;
    printf("]");
    if (c->coverage) printf(", \"implemented\": %ld, \"missing\": %ld", c->dll_ok, c->dll_missing);
    printf("}");
}

static int json_import(const pe_import *imp, void *vctx)
{
    json_ctx *c = vctx;
    if (!c->last_dll || strcmp(c->last_dll, imp->dll) != 0) {
        json_close_dll(c);
        printf("%s\n      {\"name\": ", c->ndll++ ? "," : "");
        json_str(imp->dll);
        printf(", \"functions\": [");
        c->last_dll = imp->dll; c->nfn = 0; c->dll_ok = c->dll_missing = 0;
    }
    printf("%s\n        {", c->nfn++ ? "," : "");
    if (imp->by_ordinal) printf("\"ordinal\": %u", imp->hint_or_ordinal);
    else { printf("\"name\": "); json_str(imp->name); printf(", \"hint\": %u", imp->hint_or_ordinal); }
    printf(", \"iat_rva\": %u", imp->iat_rva);
    if (c->coverage) {
        int have = win32_resolve(imp->dll, imp->name, imp->hint_or_ordinal, imp->by_ordinal) != NULL;
        printf(", \"implemented\": %s", have ? "true" : "false");
        if (have) { c->ok++; c->dll_ok++; } else { c->missing++; c->dll_missing++; }
    }
    printf("}");
    return 0;
}

typedef struct { int n; } jexp_ctx;
static int json_export(const pe_export *e, void *v)
{
    jexp_ctx *c = v;
    printf("%s\n      {\"ordinal\": %u, \"rva\": %u, \"name\": ", c->n++ ? "," : "", e->ordinal, e->rva);
    if (e->name) json_str(e->name); else printf("null");
    printf(", \"forwarder\": ");
    if (e->forwarder) json_str(e->forwarder); else printf("null");
    printf("}");
    return 0;
}

/* "delay_imports", "exports" and "tls" members (schema wcos-peload/report-v1, revision 2). */
static void json_dirs(const pe_image *img, int coverage, json_ctx *dj)
{
    char err[256];
    printf("  \"delay_imports\": {\n    \"dlls\": [");
    long nd = pe_foreach_delay_import(img, json_import, dj, err, sizeof err);
    json_close_dll(dj);
    printf("%s],\n    \"total\": %ld, \"error\": ", dj->ndll ? "\n    " : "", nd < 0 ? dj->ok + dj->missing : nd);
    if (nd < 0) json_str(err); else printf("null");
    printf("\n  },\n");

    pe_export_info ei;
    int hr = pe_export_header(img, &ei, err, sizeof err);
    printf("  \"exports\": {\"present\": %s, \"dll_name\": ", ei.present ? "true" : "false");
    if (ei.dll_name) json_str(ei.dll_name); else printf("null");
    printf(", \"timestamp\": %u, \"ordinal_base\": %u, \"number_of_functions\": %u, \"number_of_names\": %u,\n    \"functions\": [",
           ei.timestamp, ei.ordinal_base, ei.nfunctions, ei.nnames);
    jexp_ctx jx = {0};
    long ne = 0;
    if (hr == 0) ne = pe_foreach_export(img, json_export, &jx, err, sizeof err);
    printf("%s],\n    \"total\": %ld, \"error\": ", jx.n ? "\n    " : "", ne < 0 ? jx.n : ne);
    if (hr != 0 || ne < 0) json_str(err); else printf("null");
    printf("},\n");

    pe_tls_info t;
    int tr = pe_tls_read(img, &t, err, sizeof err);
    printf("  \"tls\": {\"present\": %s", t.present ? "true" : "false");
    if (t.present) {
        printf(", \"start_address_of_raw_data\": \"0x%llx\", \"end_address_of_raw_data\": \"0x%llx\", \"raw_data_size\": %llu, \"raw_data_in_image\": %s,\n"
               "    \"address_of_index\": \"0x%llx\", \"address_of_callbacks\": \"0x%llx\", \"size_of_zero_fill\": %u, \"characteristics\": %u,\n    \"callbacks\": [",
               (unsigned long long)t.raw_start_va, (unsigned long long)t.raw_end_va,
               (unsigned long long)(t.raw_end_va - t.raw_start_va), t.raw_in_image ? "true" : "false",
               (unsigned long long)t.index_va, (unsigned long long)t.callbacks_va, t.zero_fill, t.characteristics);
        for (uint32_t i = 0; i < t.ncallbacks; i++) printf("%s\"0x%llx\"", i ? ", " : "", (unsigned long long)t.callbacks[i]);
        printf("], \"error\": ");
        if (tr != 0) json_str(err); else printf("null");
    }
    printf("},\n");
    (void)coverage;
}

static void scrub_user_path(const char *path, char *out, size_t outsz);

static void report_json(const pe_image *img, const char *path, int coverage)
{
    char err[256];
    char safe_path[PATH_MAX];
    scrub_user_path(path, safe_path, sizeof safe_path);
    printf("{\n  \"schema\": \"wcos-peload/report-v1\",\n  \"schema_revision\": 2,\n  \"file\": ");
    json_str(safe_path);
    printf(",\n  \"format\": \"%s\", \"is64\": %s, \"machine\": ", img->is64 ? "PE32+" : "PE32", img->is64 ? "true" : "false");
    json_str(pe_machine_name(img->machine));
    printf(", \"machine_id\": %u,\n  \"subsystem\": ", img->machine);
    json_str(pe_subsystem_name(img->subsystem));
    printf(", \"subsystem_id\": %u, \"subsystem_version\": \"%u.%u\",\n", img->subsystem,
           img->major_subsystem_version, img->minor_subsystem_version);
    printf("  \"image_base\": \"0x%llx\", \"size_of_image\": %u, \"entry_rva\": %u,\n",
           (unsigned long long)img->image_base, img->size_of_image, img->entry_rva);
    printf("  \"characteristics\": %u, \"dll_characteristics\": %u, \"is_dll\": %s,\n  \"entry_section\": ",
           img->characteristics, img->dll_characteristics, (img->characteristics & PE_FILE_DLL) ? "true" : "false");
    const pe_section *es = pe_section_for_rva(img, img->entry_rva);
    if (es) json_str(es->name); else printf("null");
    printf(",\n  \"data_directories\": [");
    int nd = 0;
    for (uint32_t i = 0; i < img->ndirs; i++) {
        if (!img->dirs[i].size) continue;
        printf("%s\n    {\"index\": %u, \"name\": ", nd++ ? "," : "", i);
        json_str(pe_dir_name((int)i));
        printf(", \"rva\": %u, \"size\": %u}", img->dirs[i].rva, img->dirs[i].size);
    }
    printf("%s],\n  \"sections\": [", nd ? "\n  " : "");
    for (unsigned i = 0; i < img->nsections; i++) {
        const pe_section *s = &img->sections[i];
        uint32_t ch = s->characteristics;
        printf("%s\n    {\"name\": ", i ? "," : "");
        json_str(s->name);
        printf(", \"virtual_address\": %u, \"virtual_size\": %u, \"raw_offset\": %u, \"raw_size\": %u, "
               "\"characteristics\": %u, \"flags\": \"%c%c%c\"}",
               s->virtual_address, s->virtual_size, s->raw_offset, s->raw_size, ch,
               (ch & PE_SCN_MEM_READ) ? 'R' : '-', (ch & PE_SCN_MEM_WRITE) ? 'W' : '-', (ch & PE_SCN_MEM_EXECUTE) ? 'X' : '-');
    }
    printf("%s],\n  \"imports\": {\n    \"dlls\": [", img->nsections ? "\n  " : "");
    json_ctx jc = {0};
    jc.coverage = coverage;
    long ni = pe_foreach_import(img, json_import, &jc, err, sizeof err);
    json_close_dll(&jc);
    printf("%s],\n    \"total\": %ld, \"error\": ", jc.ndll ? "\n    " : "", ni < 0 ? jc.ok + jc.missing : ni);
    if (ni < 0) json_str(err); else printf("null");
    printf("\n  },\n");
    json_ctx dj = {0};
    dj.coverage = coverage;
    json_dirs(img, coverage, &dj);
    printf("  \"coverage\": ");
    if (coverage) {
        long total = jc.ok + jc.missing;
        printf("{\"resolver\": \"wcos-m0-shim\", \"resolver_exports\": %d, \"implemented\": %ld, \"missing\": %ld, \"total\": %ld, \"percent\": ",
               win32_export_count(), jc.ok, jc.missing, total);
        if (total > 0) printf("%.1f", 100.0 * jc.ok / total); else printf("null");
        printf(", \"complete\": %s, \"delay_implemented\": %ld, \"delay_missing\": %ld, \"delay_total\": %ld}",
               ni < 0 ? "false" : "true", dj.ok, dj.missing, dj.ok + dj.missing);
    } else printf("null");
    long counts[16] = {0};
    long nr = pe_foreach_reloc(img, count_reloc, counts, err, sizeof err);
    printf(",\n  \"relocations\": {\"total\": %ld, \"dir64\": %ld, \"highlow\": %ld, \"absolute\": %ld, \"error\": ",
           nr < 0 ? 0 : nr, counts[PE_REL_DIR64], counts[PE_REL_HIGHLOW], counts[PE_REL_ABSOLUTE]);
    if (nr < 0) json_str(err); else printf("null");
    printf("}\n}\n");
}

static int is_ascii_alpha(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int is_path_sep_or_delim(unsigned char c)
{
    return c == '/' || c == '\\' || c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
           c == '\'' || c == '"' || c == ')';
}

static int is_file_uri_authority_end(const char *base, const char *s)
{
    const char *p = s;
    while (p > base) {
        unsigned char c = (unsigned char)p[-1];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
            p--;
        } else {
            break;
        }
    }
    if (p - base < 7) return 0;
    const char *f = p - 7;
    static const char scheme[7] = "file://";
    for (size_t i = 0; i < 7; i++) {
        unsigned char a = (unsigned char)f[i];
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
        if (a != (unsigned char)scheme[i]) return 0;
    }
    return 1;
}

static int is_prefix_boundary(const char *base, const char *s)
{
    if (s == base) return 1;
    unsigned char prev = (unsigned char)s[-1];
    return prev == '/' || prev == '\\' || prev == ' ' || prev == '\t' || prev == '\'' ||
           prev == '"' || prev == '(' || prev == '[' || prev == '{' || prev == ':' ||
           is_file_uri_authority_end(base, s);
}

static int is_root_boundary(unsigned char c)
{
    return !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
             (c >= '0' && c <= '9') || c == '_' || c == '-');
}

static int match_win_users_prefix(const char *s, const char **after_user)
{
    if (!is_ascii_alpha((unsigned char)s[0]) || s[1] != ':') return 0;
    const char *q = s + 2;
    if (*q != '\\' && *q != '/') return 0;
    while (*q == '\\' || *q == '/') q++;
    static const char users[] = "users";
    for (size_t i = 0; i < 5; i++) {
        unsigned char c = (unsigned char)q[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
        if (c != (unsigned char)users[i]) return 0;
    }
    q += 5;
    if (*q != '\\' && *q != '/') return 0;
    while (*q == '\\' || *q == '/') q++;
    if (!*q || is_path_sep_or_delim((unsigned char)*q)) return 0;
    while (*q && !is_path_sep_or_delim((unsigned char)*q)) q++;
    *after_user = q;
    return 1;
}

static void scrub_user_path_raw(const char *path, char *out, size_t outsz)
{
    if (!out || outsz == 0) return;
    out[0] = '\0';
    if (!path) return;
    static const char *const prefixes[] = {"/home/", "/root/", "/Users/", "/run/media/", "/media/", "/mnt/"};
    const char *s = path;
    size_t pos = 0;
    while (*s && pos + 1 < outsz) {
        int matched = 0;
        if (is_prefix_boundary(path, s)) {
            const char *after = NULL;
            if (match_win_users_prefix(s, &after)) {
                const char *rep = "/<user-dir>";
                size_t rlen = strlen(rep);
                if (pos + rlen >= outsz) rlen = outsz - 1 - pos;
                memcpy(out + pos, rep, rlen);
                pos += rlen;
                s = after;
                matched = 1;
            }
            for (size_t k = 0; !matched && k < sizeof(prefixes) / sizeof(prefixes[0]); k++) {
                size_t plen = strlen(prefixes[k]);
                if (strncasecmp(s, prefixes[k], plen) == 0) {
                    const char *u = s + plen;
                    if (*u && !is_path_sep_or_delim((unsigned char)*u)) {
                        while (*u && !is_path_sep_or_delim((unsigned char)*u)) u++;
                        const char *rep = "/<user-dir>";
                        size_t rlen = strlen(rep);
                        if (pos + rlen >= outsz) rlen = outsz - 1 - pos;
                        memcpy(out + pos, rep, rlen);
                        pos += rlen;
                        s = u;
                        matched = 1;
                    }
                }
            }
            if (!matched && strncasecmp(s, "/root", 5) == 0 && is_root_boundary((unsigned char)s[5])) {
                const char *rep = "/<user-dir>";
                size_t rlen = strlen(rep);
                if (pos + rlen >= outsz) rlen = outsz - 1 - pos;
                memcpy(out + pos, rep, rlen);
                pos += rlen;
                if (s[5] == '/' || s[5] == '\\') {
                    const char *u = s + 6;
                    while (*u && !is_path_sep_or_delim((unsigned char)*u)) u++;
                    s = u;
                } else {
                    s += 5;
                }
                matched = 1;
            }
        }
        if (matched) continue;
        unsigned char c = (unsigned char)*s++;
        out[pos++] = (c < 0x20 || c >= 0x7f) ? '?' : (char)c;
    }
    out[pos] = '\0';
}

static int main_pct_hex_val(unsigned char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static int main_pct_is_pct_tok_delim(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
           c == '"' || c == '\'' || c == '(' || c == ')' ||
           c == '[' || c == ']' || c == '{' || c == '}' ||
           c == '<' || c == '>' || c == ',' || c == ';' || c == '=';
}

static void scrub_user_path(const char *src, char *dst, size_t dst_cap)
{
    if (!dst || dst_cap == 0) return;
    if (!src || (!strchr(src, '%') && !strchr(src, '\\') && !strchr(src, '&'))) {
        scrub_user_path_raw(src, dst, dst_cap);
        return;
    }

    char mid[2048];
    size_t mid_cap = sizeof(mid);
    size_t d = 0;
    const char *p = src;
    while (*p && d + 1 < mid_cap) {
        if (main_pct_is_pct_tok_delim((unsigned char)*p)) {
            mid[d++] = *p++;
            continue;
        }
        const char *tok_start = p;
        int has_special = 0;
        int in_amp = 0;
        while (*p) {
            unsigned char uc = (unsigned char)*p;
            if (uc == ';' && in_amp) {
                in_amp = 0;
                p++;
                continue;
            }
            if (main_pct_is_pct_tok_delim(uc)) break;
            if (uc == '%' || uc == '\\' || uc == '&') has_special = 1;
            if (uc == '&') {
                in_amp = 1;
            } else if (in_amp && !(uc == '#' || (uc >= '0' && uc <= '9') ||
                                   (uc >= 'A' && uc <= 'Z') || (uc >= 'a' && uc <= 'z'))) {
                in_amp = 0;
            }
            p++;
        }
        size_t tok_len = (size_t)(p - tok_start);
        const char *emit = tok_start;
        size_t emit_len = tok_len;
        char dec[512];
        char scrubbed[512];
        if (has_special && tok_len < sizeof(dec)) {
            memcpy(dec, tok_start, tok_len);
            dec[tok_len] = '\0';
            int any_changed = 0;
            for (int pass = 0; pass < 3; pass++) {
                char next_dec[512];
                size_t cur_len = strlen(dec);
                size_t di = 0;
                int pass_changed = 0;
                for (size_t k = 0; k < cur_len && di + 1 < sizeof(next_dec); ) {
                    if (dec[k] == '%') {
                        if (k + 5 < cur_len &&
                            (dec[k + 1] == 'u' || dec[k + 1] == 'U') &&
                            dec[k + 2] == '0' && dec[k + 3] == '0') {
                            int hi = main_pct_hex_val((unsigned char)dec[k + 4]);
                            int lo = main_pct_hex_val((unsigned char)dec[k + 5]);
                            if (hi >= 0 && lo >= 0) {
                                int val = (hi << 4) | lo;
                                if (val >= 0x20 && val <= 0x7E) {
                                    next_dec[di++] = (char)val;
                                    k += 6;
                                    pass_changed = 1;
                                    continue;
                                }
                            }
                        }
                        if (k + 2 < cur_len) {
                            int hi = main_pct_hex_val((unsigned char)dec[k + 1]);
                            int lo = main_pct_hex_val((unsigned char)dec[k + 2]);
                            if (hi >= 0 && lo >= 0) {
                                int val = (hi << 4) | lo;
                                if (val >= 0x20 && val <= 0x7E) {
                                    next_dec[di++] = (char)val;
                                    k += 3;
                                    pass_changed = 1;
                                    continue;
                                }
                            }
                        }
                    } else if (dec[k] == '&') {
                        if (k + 5 < cur_len &&
                            (dec[k + 1] == 'b' || dec[k + 1] == 'B') &&
                            (dec[k + 2] == 's' || dec[k + 2] == 'S') &&
                            (dec[k + 3] == 'o' || dec[k + 3] == 'O') &&
                            (dec[k + 4] == 'l' || dec[k + 4] == 'L') &&
                            dec[k + 5] == ';') {
                            next_dec[di++] = '\\';
                            k += 6;
                            pass_changed = 1;
                            continue;
                        }
                        if (k + 4 < cur_len &&
                            (dec[k + 1] == 's' || dec[k + 1] == 'S') &&
                            (dec[k + 2] == 'o' || dec[k + 2] == 'O') &&
                            (dec[k + 3] == 'l' || dec[k + 3] == 'L') &&
                            dec[k + 4] == ';') {
                            next_dec[di++] = '/';
                            k += 5;
                            pass_changed = 1;
                            continue;
                        }
                        if (k + 3 < cur_len && dec[k + 1] == '#') {
                            size_t q = k + 2;
                            int is_hex = 0;
                            if (dec[q] == 'x' || dec[q] == 'X') {
                                is_hex = 1;
                                q++;
                            }
                            size_t dstart = q;
                            unsigned int val = 0;
                            int overflow = 0;
                            while (q < cur_len && dec[q] != ';') {
                                int dv = is_hex ? main_pct_hex_val((unsigned char)dec[q])
                                                : ((dec[q] >= '0' && dec[q] <= '9') ? (dec[q] - '0') : -1);
                                if (dv < 0) { overflow = 1; break; }
                                if (val > 0x10000U) { overflow = 1; }
                                else { val = val * (is_hex ? 16U : 10U) + (unsigned int)dv; }
                                q++;
                            }
                            if (!overflow && q > dstart && q < cur_len && dec[q] == ';' &&
                                val >= 0x20U && val <= 0x7EU) {
                                next_dec[di++] = (char)val;
                                k = q + 1;
                                pass_changed = 1;
                                continue;
                            }
                        }
                    }
                    next_dec[di++] = dec[k++];
                }
                next_dec[di] = '\0';
                if (!pass_changed) break;
                memcpy(dec, next_dec, di + 1);
                any_changed = 1;
            }
            int matched = 0;
            if (any_changed) {
                scrub_user_path_raw(dec, scrubbed, sizeof(scrubbed));
                if (strcmp(dec, scrubbed) != 0) {
                    emit = scrubbed;
                    emit_len = strlen(scrubbed);
                    matched = 1;
                }
            }
            if (!matched && strchr(dec, '\\') != NULL) {
                int is_win_drive = ((((unsigned char)dec[0] >= 'A' && (unsigned char)dec[0] <= 'Z') ||
                                     ((unsigned char)dec[0] >= 'a' && (unsigned char)dec[0] <= 'z')) &&
                                    dec[1] == ':');
                if (!is_win_drive) {
                    char norm[512];
                    size_t nlen = strlen(dec);
                    for (size_t k = 0; k < nlen && k + 1 < sizeof(norm); k++) {
                        norm[k] = (dec[k] == '\\') ? '/' : dec[k];
                    }
                    norm[nlen < sizeof(norm) ? nlen : sizeof(norm) - 1] = '\0';
                    scrub_user_path_raw(norm, scrubbed, sizeof(scrubbed));
                    if (strcmp(norm, scrubbed) != 0) {
                        emit = scrubbed;
                        emit_len = strlen(scrubbed);
                    }
                }
            }
        }
        for (size_t k = 0; k < emit_len && d + 1 < mid_cap; k++) {
            mid[d++] = emit[k];
        }
    }
    mid[d] = '\0';
    scrub_user_path_raw(mid, dst, dst_cap);
}

static void usage(void)
{
    fprintf(stderr, "usage: wcos-peload [--report] [--coverage] [--json] [--run] [--force-relocate] [--lenient] FILE [args...]\n");
}

/*
 * Pre-run security gate (docs/security/PE_PRERUN_GATE.md).
 *
 * A build configured with -DWCOS_PE_GATE_PATH="\"/abs/pe_prerun_gate.py\"" runs that gate as a
 * separate process before mapping anything for --run (and for the wcos-binfmt entry). The
 * program runs only when the gate exits 0 with exactly one JSON line whose schema is
 * wcos-pe-prerun-gate-v1, decision "allow", reason "clean", and whose sha256 equals the SHA-256
 * of the bytes this process read and is about to map. Anything else, including a missing gate,
 * a crash, extra output or a timeout, blocks with exit 126 and one plain line. There is no
 * runtime flag or environment variable that skips the gate in such a build.
 * Builds without WCOS_PE_GATE_PATH (developer and unit-test builds) do not run a gate.
 */
#ifdef WCOS_PE_GATE_PATH
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <time.h>
#ifndef WCOS_PE_GATE_PYTHON
#define WCOS_PE_GATE_PYTHON "/usr/bin/python3"
#endif
#ifndef WCOS_PE_GATE_TIMEOUT_S
#define WCOS_PE_GATE_TIMEOUT_S 120
#endif
#define WCOS_PE_GATE_BLOCKED 126
#define WCOS_PE_GATE_MAX_OUT 65536

/* Copy the string value of top-level "key" from a one-line JSON object. Values with escapes
 * or longer than outn-1 are rejected (the fields we read never need them). */
static int gate_json_str(const char *line, const char *key, char *out, size_t outn)
{
    char pat[64];
    int k = snprintf(pat, sizeof pat, "\"%s\":", key);
    if (k <= 0 || (size_t)k >= sizeof pat) return -1;
    const char *p = strstr(line, pat);
    if (!p || strstr(p + 1, pat)) return -1;
    p += k;
    while (*p == ' ') p++;
    if (*p != '"') return -1;
    p++;
    size_t n = 0;
    while (p[n] && p[n] != '"') {
        if (p[n] == '\\' || (unsigned char)p[n] < 0x20 || n + 1 >= outn) return -1;
        n++;
    }
    if (p[n] != '"') return -1;
    memcpy(out, p, n);
    out[n] = '\0';
    return 0;
}

static int gate_is_reason_token(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > 32) return 0;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= 'a' && s[i] <= 'z') || s[i] == '_')) return 0;
    return 1;
}

static double gate_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Returns 0 when the program may run; otherwise fills reason and returns -1. */
static int prerun_gate(const char *path, const uint8_t *buf, size_t n, char *reason, size_t rn)
{
    snprintf(reason, rn, "gate_error");
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (dn < 0 || dup2(dn, 0) < 0 || dup2(pfd[1], 1) < 0 || dup2(dn, 2) < 0) _exit(127);
        char *argv[16];
        int a = 0;
        argv[a++] = (char *)WCOS_PE_GATE_PYTHON;
        argv[a++] = (char *)"-I";
        argv[a++] = (char *)WCOS_PE_GATE_PATH;
        argv[a++] = (char *)"check";
#ifdef WCOS_PE_GATE_DEFINITIONS
        argv[a++] = (char *)"--definitions";
        argv[a++] = (char *)WCOS_PE_GATE_DEFINITIONS;
        argv[a++] = (char *)"--keys";
        argv[a++] = (char *)WCOS_PE_GATE_KEYS;
#endif
        argv[a++] = (char *)"--with-imports";
        argv[a++] = (char *)"--";
        argv[a++] = (char *)path;
        argv[a] = NULL;
        char *envp[] = {(char *)"PATH=/usr/bin:/bin", (char *)"LC_ALL=C.UTF-8", NULL};
        execve(WCOS_PE_GATE_PYTHON, argv, envp);
        _exit(127);
    }
    close(pfd[1]);
    char *out = malloc(WCOS_PE_GATE_MAX_OUT + 1);
    size_t got = 0;
    int timed_out = 0, overflow = !out;
    double deadline = gate_now() + WCOS_PE_GATE_TIMEOUT_S;
    for (;;) {
        double left = deadline - gate_now();
        if (left <= 0) { timed_out = 1; break; }
        struct pollfd pf = {.fd = pfd[0], .events = POLLIN};
        int pr = poll(&pf, 1, (int)(left * 1000) + 1);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (pr == 0) continue;
        char tmp[4096];
        ssize_t r = read(pfd[0], tmp, sizeof tmp);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) break;
        if (!overflow && got + (size_t)r <= WCOS_PE_GATE_MAX_OUT) { memcpy(out + got, tmp, (size_t)r); got += (size_t)r; }
        else overflow = 1;
    }
    close(pfd[0]);
    int status = 0;
    if (timed_out) kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (timed_out) { snprintf(reason, rn, "gate_timeout"); free(out); return -1; }
    if (overflow) { free(out); return -1; }
    out[got] = '\0';
    if (WIFEXITED(status) && WEXITSTATUS(status) == 127 && got == 0) {
        snprintf(reason, rn, "gate_unavailable");
        free(out);
        return -1;
    }
    /* Exactly one line, no NUL bytes, ending in a newline. */
    if (got < 2 || out[got - 1] != '\n' || memchr(out, '\n', got - 1) || strlen(out) != got) { free(out); return -1; }
    out[got - 1] = '\0';
    char schema[40], decision[16], why[40], sha[72];
    if (out[0] != '{' || out[got - 2] != '}' ||
        gate_json_str(out, "schema", schema, sizeof schema) != 0 || strcmp(schema, "wcos-pe-prerun-gate-v1") != 0 ||
        gate_json_str(out, "decision", decision, sizeof decision) != 0 ||
        gate_json_str(out, "reason", why, sizeof why) != 0 || !gate_is_reason_token(why)) {
        free(out);
        return -1;
    }
    int sha_ok = gate_json_str(out, "sha256", sha, sizeof sha) == 0;
    free(out);
    int exited0 = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (!exited0 || strcmp(decision, "allow") != 0 || strcmp(why, "clean") != 0) {
        snprintf(reason, rn, "%s", strcmp(why, "clean") == 0 ? "gate_error" : why);
        return -1;
    }
    if (!sha_ok || strlen(sha) != 64) return -1;
    uint8_t d[32];
    char hex[65];
    win32_sha256(buf, n, d);
    for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", d[i]);
    if (strcmp(hex, sha) != 0) { snprintf(reason, rn, "hash_mismatch"); return -1; }
    return 0;
}
#endif

int main(int argc, char **argv)
{
    if (argc <= 0 || !argv || !argv[0]) { usage(); return 2; }
    int do_report = 0, do_run = 0, force_reloc = 0, lenient = 0, coverage = 0, json = 0, i = 1;
    const char *self = strrchr(argv[0], '/');
    self = self ? self + 1 : argv[0];
    if (strcmp(self, "wcos-binfmt") == 0) do_run = 1;
    for (; i < argc && argv[i] && argv[i][0] == '-' && argv[i][1] == '-'; i++) {
        if (!strcmp(argv[i], "--report")) do_report = 1;
        else if (!strcmp(argv[i], "--coverage")) do_report = coverage = 1;
        else if (!strcmp(argv[i], "--json")) do_report = json = 1;
        else if (!strcmp(argv[i], "--run")) do_run = 1;
        else if (!strcmp(argv[i], "--force-relocate")) force_reloc = 1;
        else if (!strcmp(argv[i], "--lenient")) lenient = 1;
        else { usage(); return 2; }
    }
    if (i >= argc) { usage(); return 2; }
    if (!do_run) do_report = 1;
    if (json && do_run) { fprintf(stderr, "wcos-peload: --json cannot be combined with --run\n"); return 2; }
    const char *path = argv[i];
    if (!path || !*path || is_whitespace_only(path) || has_control_chars(path)) {
        const char *m = "invalid file path";
        fprintf(stderr, "wcos-peload: %s\n", m);
        char safe_path[PATH_MAX];
        scrub_user_path(path ? path : "", safe_path, sizeof safe_path);
        if (json) { printf("{\"schema\": \"wcos-peload/report-v1\", \"file\": "); json_str(safe_path); printf(", \"error\": "); json_str(m); printf("}\n"); }
        return 2;
    }
    size_t n = 0;
    uint8_t *buf = slurp(path, &n);
    if (!buf) {
        const char *m = strerror(errno);
        char safe_path[PATH_MAX];
        scrub_user_path(path, safe_path, sizeof safe_path);
        fprintf(stderr, "wcos-peload: %s: %s\n", safe_path, m);
        if (json) { printf("{\"schema\": \"wcos-peload/report-v1\", \"file\": "); json_str(safe_path); printf(", \"error\": "); json_str(m); printf("}\n"); }
        return 2;
    }
    pe_image img;
    char err[256];
    if (pe_parse(&img, buf, n, err, sizeof err) != 0) {
        char safe_path[PATH_MAX];
        scrub_user_path(path, safe_path, sizeof safe_path);
        fprintf(stderr, "wcos-peload: %s: %s\n", safe_path, err);
        if (json) { printf("{\"schema\": \"wcos-peload/report-v1\", \"file\": "); json_str(safe_path); printf(", \"error\": "); json_str(err); printf("}\n"); }
        free(buf);
        return 2;
    }
    if (json && do_run) { fprintf(stderr, "wcos-peload: --json cannot be combined with --run\n"); free(buf); return 2; }
    if (do_report) { if (json) report_json(&img, path, coverage); else report(&img, coverage); }
    if (!do_run) { free(buf); return 0; }

#ifdef WCOS_PE_GATE_PATH
    {
        char why[48];
        if (prerun_gate(path, buf, n, why, sizeof why) != 0) {
            fprintf(stderr, "wcos-peload: blocked by security scan (%s)\n", why);
            free(buf);
            return WCOS_PE_GATE_BLOCKED;
        }
        if (getenv("WCOS_PELOAD_VERBOSE")) fprintf(stderr, "wcos-peload: pre-run security scan: clean\n");
    }
#endif
    pe_load_opts o = {.force_relocate = force_reloc, .lenient = lenient, .resolve = win32_resolve,
                      .unimplemented_stub = win32_unimplemented_stub()};
    pe_loaded l;
    if (pe_load(&img, &o, &l, err, sizeof err) != 0) { char safe_err[256]; scrub_user_path(err, safe_err, sizeof safe_err); fprintf(stderr, "wcos-peload: load failed: %s\n", safe_err); free(buf); return 2; }
    if (getenv("WCOS_PELOAD_VERBOSE"))
        fprintf(stderr, "wcos-peload: mapped at %p (delta %+lld, %ld relocs, %ld imports bound)\n", (void *)l.base,
                (long long)l.delta, l.relocs_applied, l.imports_bound);
    /* Build a Windows-style command line from the remaining args (overflow-safe). */
    char cmd[4096];
    size_t pos = 0;
    cmd[0] = '\0';
    for (int k = i; k < argc && pos + 1 < sizeof cmd; k++) {
        size_t alen = strlen(argv[k]);
        size_t avail = sizeof cmd - 1 - pos;
        if (alen > avail) alen = avail;
        memcpy(cmd + pos, argv[k], alen);
        pos += alen;
        if (k + 1 < argc && pos + 1 < sizeof cmd) cmd[pos++] = ' ';
        cmd[pos] = '\0';
    }
    int code = win32_run_exe(l.entry, cmd);
    pe_unload(&l);
    free(buf);
    return code;
}
