/* SPDX-License-Identifier: MPL-2.0 */
/*
 * Fuzz harness for the WCOS PE parser and loader (boundary: untrusted .exe/.dll bytes).
 *
 * Two ways to build (see the Makefile):
 *   make fuzz            standalone, deterministic mutation driver built with gcc + ASan/UBSan;
 *                        runs in smoke (seeded, so failures reproduce). No extra tools needed.
 *   make fuzz-libfuzzer  real coverage-guided libFuzzer binary; needs clang (not installed on the
 *                        reference box today, so the target prints SKIP when clang is missing).
 * Both use the same entry point, LLVMFuzzerTestOneInput, so any libFuzzer/AFL++ setup can reuse it.
 *
 * What is exercised per input: pe_parse, the import, delay-import, export, TLS and relocation walkers with every returned
 * pointer dereferenced, and pe_load (map + relocate + bind imports, lenient mode) followed by
 * pe_unload. The entry point is never executed. Any ASan/UBSan report, crash or hang fails the run.
 *
 * Clean-room: original code, written from the public PE format specification only.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pe.h"
#include "win32.h"

static size_t sink; /* keeps dereferences observable */

static int on_import(const pe_import *imp, void *ctx)
{
    (void)ctx;
    if (imp->dll) sink += strlen(imp->dll);
    if (imp->name) sink += strlen(imp->name);
    return 0;
}

static int on_export(const pe_export *e, void *ctx)
{
    (void)ctx;
    sink += e->rva;
    if (e->name) sink += strlen(e->name);
    if (e->forwarder) sink += strlen(e->forwarder);
    return 0;
}

static int on_reloc(uint32_t rva, int type, void *ctx)
{
    const pe_image *img = ctx;
    const uint8_t *p = pe_rva_ptr(img, rva, 1);
    if (p && type != PE_REL_ABSOLUTE) sink += *p;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!data) return 0;
    pe_image img;
    char err[256];
    if (pe_parse(&img, data, size, err, sizeof err) != 0) return 0;
    pe_foreach_import(&img, on_import, NULL, err, sizeof err);
    pe_foreach_reloc(&img, on_reloc, &img, err, sizeof err);
    pe_foreach_delay_import(&img, on_import, NULL, err, sizeof err);
    {
        pe_export_info ei;
        pe_export_header(&img, &ei, err, sizeof err);
        if (ei.dll_name) sink += strlen(ei.dll_name);
        pe_foreach_export(&img, on_export, NULL, err, sizeof err);
        pe_tls_info tls;
        pe_tls_read(&img, &tls, err, sizeof err);
        sink += tls.ncallbacks;
    }
    for (int i = 0; i < PE_NUM_DIRS; i++) {
        const uint8_t *p = pe_rva_ptr(&img, img.dirs[i].rva, img.dirs[i].size);
        if (p && img.dirs[i].size) sink += p[img.dirs[i].size - 1];
        (void)pe_section_for_rva(&img, img.dirs[i].rva);
        const char *s = pe_rva_str(&img, img.dirs[i].rva);
        if (s) sink += strlen(s);
    }
    /* Avoid multi-GiB mappings dominating the run time; the loader must still reject them cleanly
     * when they are small enough to try, and parse-level limits are covered above. */
    if (img.size_of_image <= (64u << 20)) {
        for (int force = 0; force < 2; force++) {
            pe_load_opts o = {.force_relocate = force, .lenient = 1, .resolve = win32_resolve,
                              .unimplemented_stub = win32_unimplemented_stub(), .quiet = 1};
            pe_loaded l;
            if (pe_load(&img, &o, &l, err, sizeof err) == 0) pe_unload(&l);
        }
    }
    return 0;
}

#ifdef WCOS_FUZZ_STANDALONE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static uint64_t rng_state;
static uint32_t rnd(void)
{
    rng_state = rng_state * 6364136223846793005ull + 1442695040888963407ull;
    return (uint32_t)(rng_state >> 33);
}

typedef struct { uint8_t *d; size_t n; } blob;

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

static int parse_positive_long(const char *s, long *out)
{
    if (!s || s[0] < '0' || s[0] > '9') return 0;
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v <= 0) return 0;
    *out = v;
    return 1;
}

static int parse_ull(const char *s, unsigned long long *out)
{
    if (!s || s[0] < '0' || s[0] > '9') return 0;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') return 0;
    *out = v;
    return 1;
}

static blob read_file(const char *path)
{
    blob b = {0};
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) return b;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > (off_t)(16u << 20)) {
        close(fd);
        return b;
    }
    size_t sz = (size_t)st.st_size;
    b.d = malloc(sz);
    if (!b.d) { close(fd); return b; }
    size_t off = 0;
    while (off < sz) {
        ssize_t r = read(fd, b.d + off, sz - off);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { free(b.d); b.d = NULL; close(fd); return b; }
        off += (size_t)r;
    }
    close(fd);
    b.n = off;
    return b;
}

static const uint32_t interesting[] = {0, 1, 2, 4, 0x7f, 0x80, 0xff, 0x100, 0xfff, 0x1000, 0xffff, 0x10000,
                                       0x7fffffff, 0x80000000u, 0xfffffff0u, 0xffffffffu};

/* Mutate a copy of seed into out (capacity cap); returns new length. Header and tables are favoured. */
static size_t mutate(const blob *seed, const blob *other, uint8_t *out, size_t cap)
{
    size_t n = seed->n < cap ? seed->n : cap;
    memcpy(out, seed->d, n);
    size_t span = n < 4096 ? n : 4096;
    int rounds = 1 + (int)(rnd() % 6);
    for (int r = 0; r < rounds && n > 8; r++) {
        if (span > n) span = n;
        size_t pos = (rnd() % 4) ? rnd() % span : rnd() % n;
        if (pos >= n) pos = n - 1;
        switch (rnd() % 7) {
        case 0: out[pos] = (uint8_t)rnd(); break;
        case 1: out[pos] ^= (uint8_t)(1u << (rnd() % 8)); break;
        case 2: if (pos + 4 <= n) { uint32_t v = interesting[rnd() % (sizeof interesting / sizeof *interesting)]; memcpy(out + pos, &v, 4); } break;
        case 3: if (pos + 2 <= n) { uint16_t v = (uint16_t)interesting[rnd() % 8]; memcpy(out + pos, &v, 2); } break;
        case 4: n = pos > 64 ? pos : 64; break; /* truncate */
        case 5: if (n + 16 < cap) { size_t k = 1 + rnd() % 16; memmove(out + pos + k, out + pos, n - pos); for (size_t i = 0; i < k; i++) out[pos + i] = (uint8_t)rnd(); n += k; } break;
        case 6: if (other->n > 0) { size_t len = 1 + rnd() % 256; size_t from = rnd() % other->n; if (from + len > other->n) len = other->n - from; if (pos + len > n) len = n - pos; memcpy(out + pos, other->d + from, len); } break;
        }
    }
    return n;
}

int main(int argc, char **argv)
{
    if (!argv || argc > 4) { fprintf(stderr, "usage: fuzz_pe [seed_dir [iterations [seed]]]\n"); return 2; }
    const char *dir = argc > 1 ? argv[1] : "fixtures/bin";
    if (!is_safe_dir_path(dir)) { fprintf(stderr, "fuzz_pe: unsafe seed directory\n"); return 2; }
    long iters = 30000;
    if (argc > 2 && !parse_positive_long(argv[2], &iters)) { fprintf(stderr, "fuzz_pe: invalid iterations\n"); return 2; }
    unsigned long long seed0 = 1214;
    if (argc > 3 && !parse_ull(argv[3], &seed0)) { fprintf(stderr, "fuzz_pe: invalid seed\n"); return 2; }
    rng_state = seed0;
    blob seeds[64];
    int ns = 0;
    DIR *d = opendir(dir);
    if (!d) { fprintf(stderr, "fuzz_pe: cannot open %s\n", dir); return 2; }
    struct dirent *e;
    while ((e = readdir(d)) && ns < 64) {
        size_t l = strlen(e->d_name);
        if (l < 5 || (strcmp(e->d_name + l - 4, ".exe") && strcmp(e->d_name + l - 4, ".dll"))) continue;
        char path[1024];
        int pw = snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
        if (pw < 0 || (size_t)pw >= sizeof path) continue;
        seeds[ns] = read_file(path);
        if (seeds[ns].n) ns++;
    }
    closedir(d);
    if (!ns) { fprintf(stderr, "fuzz_pe: no seed PE files in %s\n", dir); return 2; }
    for (int i = 0; i < ns; i++) LLVMFuzzerTestOneInput(seeds[i].d, seeds[i].n); /* unmutated seeds must be fine */
    alarm(300); /* a hang is a failure: SIGALRM kills the run */
    size_t cap = 1 << 20;
    uint8_t *buf = malloc(cap);
    if (!buf) { for (int i = 0; i < ns; i++) free(seeds[i].d); return 2; }
    long parsed = 0;
    for (long i = 0; i < iters; i++) {
        const blob *s = &seeds[rnd() % ns], *o = &seeds[rnd() % ns];
        size_t n = mutate(s, o, buf, cap);
        pe_image img; char err[64];
        if (pe_parse(&img, buf, n, err, sizeof err) == 0) parsed++;
        LLVMFuzzerTestOneInput(buf, n);
    }
    printf("fuzz_pe: %d seeds, %ld mutated inputs (%ld still parse), no sanitizer findings (seed %llu)\n",
           ns, iters, parsed, seed0);
    free(buf);
    for (int i = 0; i < ns; i++) free(seeds[i].d);
    (void)sink;
    return 0;
}
#endif
