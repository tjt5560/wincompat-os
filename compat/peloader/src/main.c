#define _POSIX_C_SOURCE 200809L
/* wcos-peload: report on or run a PE image.
 *   wcos-peload [--report] [--run] [--force-relocate] [--lenient] [--coverage] FILE [args...]
 * When invoked as "wcos-binfmt" (binfmt_misc interpreter) it runs FILE. */
#include "pe.h"
#include "win32.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static uint8_t *slurp(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || st.st_size <= 0 || st.st_size > (1 << 30)) { fclose(f); errno = EFBIG; return NULL; }
    uint8_t *buf = malloc((size_t)st.st_size);
    if (buf && fread(buf, 1, (size_t)st.st_size, f) != (size_t)st.st_size) { free(buf); buf = NULL; }
    fclose(f);
    *n = (size_t)st.st_size;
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
    long counts[16] = {0};
    long nr = pe_foreach_reloc(img, count_reloc, counts, err, sizeof err);
    if (nr < 0) printf("Relocations: ERROR: %s\n", err);
    else printf("Relocations: %ld entries (DIR64=%ld HIGHLOW=%ld ABSOLUTE/pad=%ld)\n", nr, counts[PE_REL_DIR64], counts[PE_REL_HIGHLOW], counts[PE_REL_ABSOLUTE]);
}

static void usage(void)
{
    fprintf(stderr, "usage: wcos-peload [--report] [--coverage] [--run] [--force-relocate] [--lenient] FILE [args...]\n");
}

int main(int argc, char **argv)
{
    int do_report = 0, do_run = 0, force_reloc = 0, lenient = 0, coverage = 0, i = 1;
    const char *self = strrchr(argv[0], '/');
    self = self ? self + 1 : argv[0];
    if (strcmp(self, "wcos-binfmt") == 0) do_run = 1;
    for (; i < argc && argv[i][0] == '-' && argv[i][1] == '-'; i++) {
        if (!strcmp(argv[i], "--report")) do_report = 1;
        else if (!strcmp(argv[i], "--coverage")) do_report = coverage = 1;
        else if (!strcmp(argv[i], "--run")) do_run = 1;
        else if (!strcmp(argv[i], "--force-relocate")) force_reloc = 1;
        else if (!strcmp(argv[i], "--lenient")) lenient = 1;
        else { usage(); return 2; }
    }
    if (i >= argc) { usage(); return 2; }
    if (!do_run) do_report = 1;
    const char *path = argv[i];
    size_t n = 0;
    uint8_t *buf = slurp(path, &n);
    if (!buf) { fprintf(stderr, "wcos-peload: %s: %s\n", path, strerror(errno)); return 2; }
    pe_image img;
    char err[256];
    if (pe_parse(&img, buf, n, err, sizeof err) != 0) { fprintf(stderr, "wcos-peload: %s: %s\n", path, err); return 2; }
    if (do_report) report(&img, coverage);
    if (!do_run) return 0;

    pe_load_opts o = {.force_relocate = force_reloc, .lenient = lenient, .resolve = win32_resolve,
                      .unimplemented_stub = win32_unimplemented_stub()};
    pe_loaded l;
    if (pe_load(&img, &o, &l, err, sizeof err) != 0) { fprintf(stderr, "wcos-peload: load failed: %s\n", err); return 2; }
    if (getenv("WCOS_PELOAD_VERBOSE"))
        fprintf(stderr, "wcos-peload: mapped at %p (delta %+lld, %ld relocs, %ld imports bound)\n", (void *)l.base,
                (long long)l.delta, l.relocs_applied, l.imports_bound);
    /* Build a Windows-style command line from the remaining args. */
    char cmd[4096] = "";
    for (int k = i; k < argc; k++) {
        strncat(cmd, argv[k], sizeof cmd - strlen(cmd) - 2);
        if (k + 1 < argc) strncat(cmd, " ", sizeof cmd - strlen(cmd) - 1);
    }
    int code = win32_run_exe(l.entry, cmd);
    pe_unload(&l);
    free(buf);
    return code;
}
