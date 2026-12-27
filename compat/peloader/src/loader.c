/* SPDX-License-Identifier: MPL-2.0 */
/* WCOS PE image mapper: map sections, apply base relocations, bind imports,
 * set page protections. x86-64 (PE32+, AMD64) images only for execution. */
#define _GNU_SOURCE
#include "pe.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define PE_MIN_PREFERRED_BASE 0x10000ULL
/* Highest address a preferred base may use: the top of the 4-level paging user half (2^47). ASan's
 * shadow memory only covers 4-level user addresses, so an image mapped at or above 2^47 makes the
 * header memcpy look like a wild write (unknown-crash, seen on a public CI runner with 5-level
 * paging for ImageBase 0x1000140000000). Windows x64 user space also ends below 2^47. */
#define PE_MAX_PREFERRED_END 0x800000000000ULL

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

static int lfail(char *err, size_t n, const char *fmt, ...)
{
    if (err && n) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, n, fmt, ap);
        va_end(ap);
    }
    return -1;
}

typedef struct {
    pe_loaded *l;
    int64_t delta;
    char *err;
    size_t errlen;
    int bad;
} reloc_ctx;

static int apply_reloc(uint32_t rva, int type, void *vctx)
{
    reloc_ctx *c = vctx;
    if (type == PE_REL_ABSOLUTE) return 0;
    if (!c || !c->l || !c->l->base) return 1;
    if ((uint64_t)c->l->relocs_applied >= PE_MAX_RELOCS) {
        lfail(c->err, c->errlen, "relocation count exceeds limit (%u)", PE_MAX_RELOCS);
        c->bad = 1;
        return 1;
    }
    if (type == PE_REL_DIR64) {
        if ((uint64_t)rva > c->l->size || c->l->size - rva < 8) goto oob;
        uint64_t v;
        memcpy(&v, c->l->base + rva, 8);
        v += (uint64_t)c->delta;
        memcpy(c->l->base + rva, &v, 8);
    } else if (type == PE_REL_HIGHLOW) {
        if ((uint64_t)rva > c->l->size || c->l->size - rva < 4) goto oob;
        uint32_t v;
        memcpy(&v, c->l->base + rva, 4);
        v += (uint32_t)c->delta;
        memcpy(c->l->base + rva, &v, 4);
    } else {
        lfail(c->err, c->errlen, "unsupported relocation type %d at rva 0x%x", type, rva);
        c->bad = 1;
        return 1;
    }
    c->l->relocs_applied++;
    return 0;
oob:
    lfail(c->err, c->errlen, "relocation at rva 0x%x outside image", rva);
    c->bad = 1;
    return 1;
}

typedef struct {
    pe_loaded *l;
    const pe_load_opts *o;
    char *err;
    size_t errlen;
    int bad;
    const pe_image *img;
    int delay;
} import_ctx;

static int bind_import(const pe_import *imp, void *vctx)
{
    import_ctx *c = vctx;
    if (!c || !c->l || !c->l->base || !c->o || !imp || !imp->dll || (!imp->by_ordinal && !imp->name)) {
        if (c) { lfail(c->err, c->errlen, "malformed import entry"); c->bad = 2; }
        return 1;
    }
    if ((uint64_t)c->l->imports_bound >= PE_MAX_IMPORTS) {
        lfail(c->err, c->errlen, "import count exceeds limit (%u)", PE_MAX_IMPORTS);
        c->bad = 2;
        return 1;
    }
    void *fn = c->o->resolve ? c->o->resolve(imp->dll, imp->name, imp->hint_or_ordinal, imp->by_ordinal) : NULL;
    if (!fn) {
        c->l->imports_unresolved++;
        char sdll[128], sname[128];
        size_t di = 0, ni = 0;
        for (const unsigned char *q = (const unsigned char *)imp->dll; *q && di + 1 < sizeof sdll; q++)
            sdll[di++] = (*q < 0x20 || *q >= 0x7f) ? '?' : (char)*q;
        sdll[di] = '\0';
        if (!c->o->quiet) {
            if (imp->by_ordinal)
                fprintf(stderr, "wcos-peload: unresolved %simport %s!#%u\n", c->delay ? "delay " : "", sdll, imp->hint_or_ordinal);
            else {
                for (const unsigned char *q = (const unsigned char *)imp->name; *q && ni + 1 < sizeof sname; q++)
                    sname[ni++] = (*q < 0x20 || *q >= 0x7f) ? '?' : (char)*q;
                sname[ni] = '\0';
                fprintf(stderr, "wcos-peload: unresolved %simport %s!%s\n", c->delay ? "delay " : "", sdll, sname);
            }
        }
        if (!c->o->lenient) { c->bad = 1; return 0; } /* keep going to list them all */
        fn = c->o->unimplemented_stub;
        if (!fn) {
            lfail(c->err, c->errlen, "lenient mode requires unimplemented_stub");
            c->bad = 2;
            return 1;
        }
    }
    if (imp->iat_rva == 0 || (uint64_t)imp->iat_rva > c->l->size || c->l->size - imp->iat_rva < 8) {
        lfail(c->err, c->errlen, "IAT slot 0x%x outside image", imp->iat_rva);
        c->bad = 2;
        return 1;
    }
    uint64_t v = (uint64_t)(uintptr_t)fn;
    memcpy(c->l->base + imp->iat_rva, &v, 8);
    c->l->imports_bound++;
    return 0;
}

static int bind_delay_import(const pe_import *imp, void *vctx)
{
    import_ctx *c = vctx;
    if (!c || !c->l || !c->img || !imp) {
        if (c) { lfail(c->err, c->errlen, "malformed delay import entry"); c->bad = 2; }
        return 1;
    }
    /* Every delay-load slot, including an unresolved strict-mode one, must lie
     * inside a mapped section and outside the image headers. */
    const pe_section *s = pe_section_for_rva(c->img, imp->iat_rva);
    uint32_t vsz = s ? (s->virtual_size ? s->virtual_size : s->raw_size) : 0;
    if (!s || imp->iat_rva < c->img->size_of_headers ||
        (uint64_t)imp->iat_rva + 8 > (uint64_t)s->virtual_address + vsz ||
        (uint64_t)imp->iat_rva + 8 > c->img->size_of_image ||
        (uint64_t)imp->iat_rva + 8 > c->l->size) {
        lfail(c->err, c->errlen, "delay import IAT slot 0x%x outside image sections", imp->iat_rva);
        c->bad = 2;
        return 1;
    }
    long before = c->l->imports_bound;
    int rc = bind_import(imp, c);
    if (c->l->imports_bound != before) c->l->delay_imports_bound++;
    return rc;
}

static int prot_for(uint32_t ch)
{
    int p = 0;
    if (ch & PE_SCN_MEM_READ) p |= PROT_READ;
    if (ch & PE_SCN_MEM_WRITE) p |= PROT_WRITE;
    if (ch & PE_SCN_MEM_EXECUTE) p |= PROT_EXEC | PROT_READ;
    return p;
}

int pe_load(const pe_image *img, const pe_load_opts *o, pe_loaded *l, char *err, size_t errlen)
{
    if (!l) return lfail(err, errlen, "null output handle");
    memset(l, 0, sizeof *l);
    if (!img || !o || !img->data || img->size == 0 || img->size > PE_MAX_IMAGE_SIZE)
        return lfail(err, errlen, "null, empty, or oversized image or options");
    if (img->machine != PE_MACHINE_AMD64 || !img->is64)
        return lfail(err, errlen, "only x86-64 PE32+ images can be executed (machine %s)", pe_machine_name(img->machine));
    if (img->nsections > PE_MAX_SECTIONS)
        return lfail(err, errlen, "section count %u exceeds maximum (%u)", img->nsections, PE_MAX_SECTIONS);
    if (img->size_of_image == 0 || img->size_of_image > PE_MAX_IMAGE_SIZE)
        return lfail(err, errlen, "SizeOfImage 0x%x out of bounds (max %u)", img->size_of_image, PE_MAX_IMAGE_SIZE);
    long pg = sysconf(_SC_PAGESIZE);
    if (pg <= 0 || ((size_t)pg & ((size_t)pg - 1)) != 0)
        return lfail(err, errlen, "invalid host page size %ld", pg);
    size_t pg_sz = (size_t)pg;
    if ((size_t)img->size_of_image > SIZE_MAX - (pg_sz - 1))
        return lfail(err, errlen, "SizeOfImage page rounding overflow");
    size_t size = ((size_t)img->size_of_image + pg_sz - 1) & ~(pg_sz - 1);
    if (img->size_of_headers > img->size || img->size_of_headers > img->size_of_image || img->size_of_headers > size)
        return lfail(err, errlen, "SizeOfHeaders 0x%x exceeds file or image size", img->size_of_headers);
    if (img->entry_rva >= img->size_of_image || img->entry_rva >= size)
        return lfail(err, errlen, "entry RVA 0x%x outside image", img->entry_rva);
    void *want = (void *)(uintptr_t)img->image_base;
    void *base = MAP_FAILED;
    /* A preferred base in the first 64 KiB (0 included) is never used: page 0 must stay unmapped so a
     * NULL dereference faults, and a root runner whose kernel allows low mappings (seen under WSL2)
     * would otherwise really map the image at address 0. Such images are relocated like a taken base. */
    /* Only try the preferred base when the whole page-rounded image fits in [64 KiB, 2^47). */
    if (!o->force_relocate && img->image_base >= PE_MIN_PREFERRED_BASE &&
        img->image_base < PE_MAX_PREFERRED_END && size <= PE_MAX_PREFERRED_END - img->image_base) {
        base = mmap(want, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (base != MAP_FAILED && base != want) { munmap(base, size); base = MAP_FAILED; }
    }
    if (base == MAP_FAILED) {
        if (img->characteristics & PE_FILE_RELOCS_STRIPPED)
            return lfail(err, errlen, "preferred base 0x%llx unavailable and relocations are stripped",
                         (unsigned long long)img->image_base);
        base = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base == MAP_FAILED) return lfail(err, errlen, "mmap of %zu bytes failed", size);
    }
    if (base == NULL) { munmap(base, size); return lfail(err, errlen, "image mapped at address 0"); }
    l->base = base;
    l->size = size;
    l->delta = (int64_t)((uint64_t)(uintptr_t)base - img->image_base);

    memcpy(l->base, img->data, img->size_of_headers);
    for (unsigned i = 0; i < img->nsections; i++) {
        const pe_section *s = &img->sections[i];
        uint32_t n = s->raw_size;
        if (s->virtual_size && s->virtual_size < n) n = s->virtual_size;
        if (n) {
            if ((uint64_t)s->raw_offset > img->size || n > img->size - s->raw_offset) {
                lfail(err, errlen, "section %s raw data exceeds file size", s->name);
                goto fail;
            }
            if ((uint64_t)s->virtual_address > size || n > size - s->virtual_address) {
                lfail(err, errlen, "section %s virtual range exceeds image size", s->name);
                goto fail;
            }
            memcpy(l->base + s->virtual_address, img->data + s->raw_offset, n);
        }
    }

    if (l->delta) {
        reloc_ctx rc = {l, l->delta, err, errlen, 0};
        if (pe_foreach_reloc(img, apply_reloc, &rc, err, errlen) < 0 || rc.bad) goto fail;
    }

    import_ctx ic = {.l = l, .o = o, .err = err, .errlen = errlen, .img = img};
    if (pe_foreach_import(img, bind_import, &ic, err, errlen) < 0) goto fail;
    if (ic.bad == 2) goto fail;
    /* Bind delay-load imports eagerly through the same resolver, after relocations
     * and before final page protections. Malformed tables fail even in lenient mode. */
    ic.delay = 1;
    if (img->ndirs > PE_DIR_DELAY_IMPORT) {
        const pe_dir *dd = &img->dirs[PE_DIR_DELAY_IMPORT];
        if ((dd->rva == 0) != (dd->size == 0)) {
            lfail(err, errlen, "inconsistent delay import directory");
            goto fail;
        }
    }
    if (pe_foreach_delay_import(img, bind_delay_import, &ic, err, errlen) < 0) goto fail;
    if (ic.bad == 2) goto fail;
    if (ic.bad) {
        lfail(err, errlen, "%ld unresolved import(s); rerun with --lenient to bind them to a trap stub", l->imports_unresolved);
        goto fail;
    }

    /* Page protections. Headers read-only; each section per its flags.
     * Images with SectionAlignment < page size share pages between sections,
     * so they are left RWX (documented limitation). */
    if (img->section_alignment >= (uint32_t)pg_sz) {
        if ((size_t)img->size_of_headers > SIZE_MAX - (pg_sz - 1)) {
            lfail(err, errlen, "SizeOfHeaders page rounding overflow");
            goto fail;
        }
        size_t hdr_len = ((size_t)img->size_of_headers + pg_sz - 1) & ~(pg_sz - 1);
        if (hdr_len > size || (hdr_len && mprotect(l->base, hdr_len, PROT_READ) != 0)) {
            lfail(err, errlen, "mprotect failed for headers");
            goto fail;
        }
        for (unsigned i = 0; i < img->nsections; i++) {
            const pe_section *s = &img->sections[i];
            uint32_t vsz = s->virtual_size ? s->virtual_size : s->raw_size;
            if (!vsz) continue;
            if (((size_t)s->virtual_address & (pg_sz - 1)) != 0) {
                lfail(err, errlen, "section %s virtual address 0x%x not page-aligned", s->name, s->virtual_address);
                goto fail;
            }
            if ((size_t)vsz > SIZE_MAX - (pg_sz - 1)) {
                lfail(err, errlen, "section %s size rounding overflow", s->name);
                goto fail;
            }
            size_t len = ((size_t)vsz + pg_sz - 1) & ~(pg_sz - 1);
            if (len > size || (uint64_t)s->virtual_address > size - len) {
                lfail(err, errlen, "section %s mprotect range exceeds image size", s->name);
                goto fail;
            }
            if (mprotect(l->base + s->virtual_address, len, prot_for(s->characteristics)) != 0) {
                lfail(err, errlen, "mprotect failed for section %s", s->name);
                goto fail;
            }
        }
    } else {
        if (mprotect(l->base, size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
            lfail(err, errlen, "mprotect failed for unaligned image");
            goto fail;
        }
    }
    l->entry = l->base + img->entry_rva;
    return 0;
fail:
    pe_unload(l);
    return -1;
}

void pe_unload(pe_loaded *l)
{
    if (!l) return;
    if (l->base && l->size) munmap(l->base, l->size);
    l->base = NULL;
    l->size = 0;
    l->entry = NULL;
    l->delta = 0;
    l->relocs_applied = 0;
    l->imports_bound = 0;
    l->imports_unresolved = 0;
    l->delay_imports_bound = 0;
}
