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
                              .unimplemented_stub = win32_unimplemented_stub()};
            pe_loaded l;
            if (pe_load(&img, &o, &l, err, sizeof err) == 0) pe_unload(&l);
        }
    }
    return 0;
}

#ifdef WCOS_FUZZ_STANDALONE
#include <dirent.h>
#include <time.h>
#include <unistd.h>

static uint64_t rng_state;
static uint32_t rnd(void)
{
    rng_state = rng_state * 6364136223846793005ull + 1442695040888963407ull;
    return (uint32_t)(rng_state >> 33);
}

typedef struct { uint8_t *d; size_t n; } blob;

static blob read_file(const char *path)
{
    blob b = {0};
    FILE *f = fopen(path, "rb");
    if (!f) return b;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    b.d = malloc(n ? (size_t)n : 1);
    b.n = fread(b.d, 1, (size_t)n, f);
    fclose(f);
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
    const char *dir = argc > 1 ? argv[1] : "fixtures/bin";
    long iters = argc > 2 ? atol(argv[2]) : 30000;
    unsigned long long seed0 = argc > 3 ? strtoull(argv[3], NULL, 10) : 1214;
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
        snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
        seeds[ns] = read_file(path);
        if (seeds[ns].n) ns++;
    }
    closedir(d);
    if (!ns) { fprintf(stderr, "fuzz_pe: no seed PE files in %s\n", dir); return 2; }
    for (int i = 0; i < ns; i++) LLVMFuzzerTestOneInput(seeds[i].d, seeds[i].n); /* unmutated seeds must be fine */
    alarm(300); /* a hang is a failure: SIGALRM kills the run */
    size_t cap = 1 << 20;
    uint8_t *buf = malloc(cap);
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
    (void)sink;
    return 0;
}
#endif
