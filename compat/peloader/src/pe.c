/* SPDX-License-Identifier: MPL-2.0 */
/* WCOS PE/COFF parser. Clean-room, from the published PE Format spec only. */
#include "pe.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }

static int fail(char *err, size_t n, const char *fmt, ...)
{
    if (err && n) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, n, fmt, ap);
        va_end(ap);
        err[n - 1] = '\0';
        for (size_t i = 0; err[i] != '\0'; i++) {
            unsigned char c = (unsigned char)err[i];
            if (c < 0x20U || c == 0x7fU) err[i] = '?';
        }
    }
    return -1;
}

static int is_pow2(uint32_t v) { return v && !(v & (v - 1)); }

int pe_parse(pe_image *img, const uint8_t *d, size_t n, char *err, size_t errlen)
{
    if (!img || !d) return fail(err, errlen, "null image or input buffer");
    memset(img, 0, sizeof *img);
    img->data = d;
    img->size = n;
    if (n > PE_MAX_IMAGE_SIZE) return fail(err, errlen, "file size %zu exceeds maximum (%u)", n, PE_MAX_IMAGE_SIZE);
    if (n < 64) return fail(err, errlen, "file too small for a DOS header (%zu bytes)", n);
    if (d[0] != 'M' || d[1] != 'Z') return fail(err, errlen, "missing MZ signature");
    uint32_t lfanew = rd32(d + 0x3c);
    if ((uint64_t)lfanew + 24 > n) return fail(err, errlen, "e_lfanew 0x%x points outside the file", lfanew);
    if (memcmp(d + lfanew, "PE\0\0", 4) != 0) return fail(err, errlen, "missing PE\\0\\0 signature at 0x%x", lfanew);
    img->e_lfanew = lfanew;

    const uint8_t *fh = d + lfanew + 4; /* COFF file header, 20 bytes */
    img->machine = rd16(fh);
    img->nsections = rd16(fh + 2);
    img->timestamp = rd32(fh + 4);
    uint16_t optsz = rd16(fh + 16);
    img->characteristics = rd16(fh + 18);

    uint64_t opt_off = (uint64_t)lfanew + 24;
    if (optsz < 2 || opt_off > n || optsz > n - opt_off) return fail(err, errlen, "optional header truncated (size %u)", optsz);
    const uint8_t *oh = d + opt_off;
    uint16_t magic = rd16(oh);
    uint32_t dir_off;
    if (magic == 0x20b) {
        if (optsz < 112) return fail(err, errlen, "PE32+ optional header too small (%u)", optsz);
        img->is64 = 1;
        img->image_base = rd64(oh + 24);
        dir_off = 112;
    } else if (magic == 0x10b) {
        if (optsz < 96) return fail(err, errlen, "PE32 optional header too small (%u)", optsz);
        img->is64 = 0;
        img->image_base = rd32(oh + 28);
        dir_off = 96;
    } else {
        return fail(err, errlen, "unknown optional header magic 0x%x", magic);
    }
    img->entry_rva = rd32(oh + 16);
    img->section_alignment = rd32(oh + 32);
    img->file_alignment = rd32(oh + 36);
    img->major_subsystem_version = rd16(oh + 48);
    img->minor_subsystem_version = rd16(oh + 50);
    img->size_of_image = rd32(oh + 56);
    img->size_of_headers = rd32(oh + 60);
    img->subsystem = rd16(oh + 68);
    img->dll_characteristics = rd16(oh + 70);
    uint32_t nrva = rd32(oh + dir_off - 4);
    if (nrva > PE_NUM_DIRS) nrva = PE_NUM_DIRS;
    if ((uint64_t)dir_off + (uint64_t)nrva * 8 > optsz) return fail(err, errlen, "data directories exceed optional header");
    img->ndirs = nrva;
    for (uint32_t i = 0; i < nrva; i++) {
        img->dirs[i].rva = rd32(oh + dir_off + i * 8);
        img->dirs[i].size = rd32(oh + dir_off + i * 8 + 4);
    }

    if (!is_pow2(img->section_alignment) || !is_pow2(img->file_alignment))
        return fail(err, errlen, "section/file alignment not a power of two (0x%x/0x%x)", img->section_alignment, img->file_alignment);
    if (img->size_of_image == 0 || img->size_of_image > PE_MAX_IMAGE_SIZE)
        return fail(err, errlen, "implausible SizeOfImage 0x%x", img->size_of_image);
    if (img->size_of_headers > n || img->size_of_headers > img->size_of_image)
        return fail(err, errlen, "SizeOfHeaders 0x%x out of range", img->size_of_headers);

    if (img->nsections > PE_MAX_SECTIONS) return fail(err, errlen, "too many sections (%u)", img->nsections);
    uint64_t sec_off = opt_off + optsz;
    if (sec_off > n || (uint64_t)img->nsections * 40 > n - sec_off) return fail(err, errlen, "section table truncated");
    for (unsigned i = 0; i < img->nsections; i++) {
        const uint8_t *s = d + sec_off + (size_t)i * 40;
        pe_section *ps = &img->sections[i];
        memcpy(ps->name, s, 8);
        ps->name[8] = 0;
        ps->virtual_size = rd32(s + 8);
        ps->virtual_address = rd32(s + 12);
        ps->raw_size = rd32(s + 16);
        ps->raw_offset = rd32(s + 20);
        ps->characteristics = rd32(s + 36);
        uint32_t vsz = ps->virtual_size ? ps->virtual_size : ps->raw_size;
        if ((uint64_t)ps->virtual_address + vsz > img->size_of_image)
            return fail(err, errlen, "section %u (%s) exceeds SizeOfImage", i, ps->name);
        if (ps->raw_size && (uint64_t)ps->raw_offset + ps->raw_size > n)
            return fail(err, errlen, "section %u (%s) raw data beyond end of file", i, ps->name);
    }
    if (img->entry_rva >= img->size_of_image) return fail(err, errlen, "entry point 0x%x outside image", img->entry_rva);
    return 0;
}

const pe_section *pe_section_for_rva(const pe_image *img, uint32_t rva)
{
    if (!img || img->nsections > PE_MAX_SECTIONS) return NULL;
    for (unsigned i = 0; i < img->nsections; i++) {
        const pe_section *s = &img->sections[i];
        uint32_t vsz = s->virtual_size ? s->virtual_size : s->raw_size;
        if (rva >= s->virtual_address && (uint64_t)rva < (uint64_t)s->virtual_address + vsz) return s;
    }
    return NULL;
}

const uint8_t *pe_rva_ptr(const pe_image *img, uint32_t rva, uint32_t len)
{
    if (!img || !img->data || img->size > PE_MAX_IMAGE_SIZE || img->size_of_image > PE_MAX_IMAGE_SIZE) return NULL;
    if ((uint64_t)rva + len > img->size_of_image) return NULL;
    if ((uint64_t)rva + len <= img->size_of_headers && (uint64_t)rva + len <= img->size)
        return img->data + rva;
    const pe_section *s = pe_section_for_rva(img, rva);
    if (!s) return NULL;
    uint64_t off_in = (uint64_t)rva - s->virtual_address;
    if (off_in + len > s->raw_size) return NULL; /* not file-backed (bss) */
    if ((uint64_t)s->raw_offset > img->size || off_in + len > img->size - s->raw_offset) return NULL;
    return img->data + s->raw_offset + off_in;
}

static int rva_add(uint32_t base, uint64_t add, uint32_t *out)
{
    uint64_t v = (uint64_t)base + add;
    if (v > 0xffffffffu) return -1;
    *out = (uint32_t)v;
    return 0;
}

const char *pe_rva_str(const pe_image *img, uint32_t rva)
{
    const uint8_t *p = pe_rva_ptr(img, rva, 1);
    if (!p) return NULL;
    size_t avail = (size_t)(img->data + img->size - p);
    if ((uint64_t)rva + 1 <= img->size_of_headers) {
        size_t in_hdr = img->size_of_headers - rva;
        if (in_hdr < avail) avail = in_hdr;
    } else {
        const pe_section *s = pe_section_for_rva(img, rva);
        if (!s) return NULL;
        uint32_t off_in = rva - s->virtual_address;
        if (off_in >= s->raw_size) return NULL;
        size_t in_sec = s->raw_size - off_in;
        if (in_sec < avail) avail = in_sec;
    }
    if (!memchr(p, 0, avail)) return NULL;
    return (const char *)p;
}

long pe_foreach_import(const pe_image *img, pe_import_cb cb, void *ctx, char *err, size_t errlen)
{
    if (!img) return fail(err, errlen, "null image");
    if (img->ndirs <= PE_DIR_IMPORT || img->dirs[PE_DIR_IMPORT].size == 0) return 0;
    uint32_t rva = img->dirs[PE_DIR_IMPORT].rva;
    uint32_t tsz = img->is64 ? 8 : 4;
    long count = 0;
    for (uint32_t i = 0; i < 4096; i++) {
        uint32_t drva;
        if (rva_add(rva, (uint64_t)i * 20, &drva) != 0) return fail(err, errlen, "import descriptor %u beyond 4 GiB", i);
        const uint8_t *desc = pe_rva_ptr(img, drva, 20);
        if (!desc) return fail(err, errlen, "import descriptor %u unreadable", i);
        static const uint8_t zero[20];
        if (memcmp(desc, zero, 20) == 0) return count;
        uint32_t ilt = rd32(desc), name_rva = rd32(desc + 12), iat = rd32(desc + 16);
        if (!ilt) ilt = iat;
        if (!ilt || !iat) return fail(err, errlen, "import descriptor %u: missing ILT or IAT", i);
        const char *dll = pe_rva_str(img, name_rva);
        if (!dll) return fail(err, errlen, "import descriptor %u: bad DLL name rva 0x%x", i, name_rva);
        int terminated = 0;
        for (uint32_t j = 0; j < 65536; j++) {
            uint32_t trva, irva;
            if (rva_add(ilt, (uint64_t)j * tsz, &trva) != 0 || rva_add(iat, (uint64_t)j * tsz, &irva) != 0)
                return fail(err, errlen, "%s: thunk %u beyond 4 GiB", dll, j);
            const uint8_t *t = pe_rva_ptr(img, trva, tsz);
            if (!t) return fail(err, errlen, "%s: thunk %u unreadable", dll, j);
            uint64_t v = img->is64 ? rd64(t) : rd32(t);
            if (!v) { terminated = 1; break; }
            pe_import imp = { .dll = dll, .iat_rva = irva };
            int ord = img->is64 ? (int)(v >> 63) : (int)(v >> 31);
            if (ord) {
                imp.by_ordinal = 1;
                imp.hint_or_ordinal = (uint16_t)(v & 0xffff);
            } else {
                uint32_t str_rva;
                if (v > 0xffffffffu || rva_add((uint32_t)v, 2, &str_rva) != 0)
                    return fail(err, errlen, "%s: thunk %u has invalid name rva", dll, j);
                const uint8_t *hn = pe_rva_ptr(img, (uint32_t)v, 2);
                imp.name = pe_rva_str(img, str_rva);
                if (!hn || !imp.name) return fail(err, errlen, "%s: thunk %u bad hint/name", dll, j);
                imp.hint_or_ordinal = rd16(hn);
            }
            if ((uint64_t)count >= PE_MAX_IMPORTS)
                return fail(err, errlen, "import count exceeds limit (%u)", PE_MAX_IMPORTS);
            count++;
            if (cb && cb(&imp, ctx)) return count;
        }
        if (!terminated) return fail(err, errlen, "%s: import thunk table not terminated", dll);
    }
    return fail(err, errlen, "import table not terminated");
}

long pe_foreach_reloc(const pe_image *img, pe_reloc_cb cb, void *ctx, char *err, size_t errlen)
{
    if (!img) return fail(err, errlen, "null image");
    if (img->ndirs <= PE_DIR_BASERELOC || img->dirs[PE_DIR_BASERELOC].size == 0) return 0;
    uint32_t rva = img->dirs[PE_DIR_BASERELOC].rva, size = img->dirs[PE_DIR_BASERELOC].size;
    long count = 0;
    uint32_t off = 0;
    while (off <= size && size - off >= 8) {
        uint32_t brva, erva;
        if (rva_add(rva, off, &brva) != 0) return fail(err, errlen, "reloc block at +0x%x beyond 4 GiB", off);
        const uint8_t *b = pe_rva_ptr(img, brva, 8);
        if (!b) return fail(err, errlen, "reloc block at +0x%x unreadable", off);
        uint32_t page = rd32(b), bs = rd32(b + 4);
        if (bs < 8 || bs > size - off) return fail(err, errlen, "reloc block at +0x%x has bad size %u", off, bs);
        uint32_t n = (bs - 8) / 2;
        if (n && rva_add(brva, 8, &erva) != 0) return fail(err, errlen, "reloc entries at +0x%x beyond 4 GiB", off);
        const uint8_t *e = n ? pe_rva_ptr(img, erva, n * 2) : NULL;
        if (n && !e) return fail(err, errlen, "reloc entries at +0x%x unreadable", off);
        for (uint32_t k = 0; k < n; k++) {
            uint16_t v = rd16(e + k * 2);
            int type = v >> 12;
            uint32_t trva = 0;
            if (type != PE_REL_ABSOLUTE && rva_add(page, v & 0xfff, &trva) != 0)
                return fail(err, errlen, "reloc entry %u at +0x%x target beyond 4 GiB", k, off);
            if ((uint64_t)count >= PE_MAX_RELOCS)
                return fail(err, errlen, "relocation count exceeds limit (%u)", PE_MAX_RELOCS);
            count++;
            if (cb && cb(trva, type, ctx)) return count;
        }
        off += bs;
    }
    return count;
}

/* ---------------- export / delay-import / TLS directories ---------------- */

/* Virtual address -> RVA; 0 on success. */
static int va_to_rva(const pe_image *img, uint64_t va, uint32_t *rva)
{
    if (va < img->image_base) return -1;
    uint64_t d = va - img->image_base;
    if (d >= img->size_of_image) return -1;
    *rva = (uint32_t)d;
    return 0;
}

int pe_export_header(const pe_image *img, pe_export_info *o, char *err, size_t errlen)
{
    if (!img || !o) return fail(err, errlen, "null image or export info");
    memset(o, 0, sizeof *o);
    if (img->ndirs <= PE_DIR_EXPORT || img->dirs[PE_DIR_EXPORT].size == 0) return 0;
    o->present = 1;
    uint32_t rva = img->dirs[PE_DIR_EXPORT].rva;
    if (img->dirs[PE_DIR_EXPORT].size < 40) return fail(err, errlen, "export directory too small (%u bytes)", img->dirs[PE_DIR_EXPORT].size);
    const uint8_t *d = pe_rva_ptr(img, rva, 40);
    if (!d) return fail(err, errlen, "export directory at 0x%x unreadable", rva);
    o->timestamp = rd32(d + 4);
    o->major_version = rd16(d + 8);
    o->minor_version = rd16(d + 10);
    uint32_t name_rva = rd32(d + 12);
    o->ordinal_base = rd32(d + 16);
    o->nfunctions = rd32(d + 20);
    o->nnames = rd32(d + 24);
    uint32_t fn_rva = rd32(d + 28), nm_rva = rd32(d + 32), ord_rva = rd32(d + 36);
    if (name_rva) {
        o->dll_name = pe_rva_str(img, name_rva);
        if (!o->dll_name) return fail(err, errlen, "export directory: bad module name rva 0x%x", name_rva);
    }
    if (o->nfunctions > PE_MAX_EXPORTS) return fail(err, errlen, "export directory: %u functions (limit %u)", o->nfunctions, PE_MAX_EXPORTS);
    if (o->nnames > PE_MAX_EXPORTS) return fail(err, errlen, "export directory: %u names (limit %u)", o->nnames, PE_MAX_EXPORTS);
    if ((uint64_t)o->nfunctions * 4 > UINT32_MAX || (uint64_t)o->nnames * 4 > UINT32_MAX)
        return fail(err, errlen, "export table byte length overflow");
    if (o->nfunctions && !pe_rva_ptr(img, fn_rva, o->nfunctions * 4)) return fail(err, errlen, "export address table at 0x%x unreadable", fn_rva);
    if (o->nnames && !pe_rva_ptr(img, nm_rva, o->nnames * 4)) return fail(err, errlen, "export name table at 0x%x unreadable", nm_rva);
    if (o->nnames && !pe_rva_ptr(img, ord_rva, o->nnames * 2)) return fail(err, errlen, "export ordinal table at 0x%x unreadable", ord_rva);
    return 0;
}

long pe_foreach_export(const pe_image *img, pe_export_cb cb, void *ctx, char *err, size_t errlen)
{
    pe_export_info info;
    if (pe_export_header(img, &info, err, errlen) != 0) return -1;
    if (!info.present || info.nfunctions == 0) return 0;
    const uint8_t *dir = pe_rva_ptr(img, img->dirs[PE_DIR_EXPORT].rva, 40);
    if (!dir) return fail(err, errlen, "export directory unreadable");
    uint32_t fn_rva = rd32(dir + 28), nm_rva = rd32(dir + 32), ord_rva = rd32(dir + 36);
    const uint8_t *fn = pe_rva_ptr(img, fn_rva, info.nfunctions * 4);
    const uint8_t *nm = info.nnames ? pe_rva_ptr(img, nm_rva, info.nnames * 4) : NULL;
    const uint8_t *ord = info.nnames ? pe_rva_ptr(img, ord_rva, info.nnames * 2) : NULL;
    if (!fn || (info.nnames && (!nm || !ord))) return fail(err, errlen, "export tables unreadable");
    uint32_t *name_of = calloc(info.nfunctions, sizeof *name_of); /* name RVA per table index, 0 = none */
    if (!name_of) return fail(err, errlen, "out of memory");
    long count = -1;
    for (uint32_t k = 0; k < info.nnames; k++) {
        uint32_t idx = rd16(ord + k * 2), nrva = rd32(nm + k * 4);
        if (idx >= info.nfunctions) { fail(err, errlen, "export name %u: ordinal index %u >= %u functions", k, idx, info.nfunctions); goto out; }
        if (!pe_rva_str(img, nrva)) { fail(err, errlen, "export name %u: bad name rva 0x%x", k, nrva); goto out; }
        if (!name_of[idx]) name_of[idx] = nrva; /* first name wins if a table lists an index twice */
    }
    uint32_t dir_rva = img->dirs[PE_DIR_EXPORT].rva, dir_size = img->dirs[PE_DIR_EXPORT].size;
    count = 0;
    for (uint32_t i = 0; i < info.nfunctions; i++) {
        uint32_t frva = rd32(fn + i * 4);
        if (!frva) continue; /* unused ordinal slot */
        if ((uint64_t)info.ordinal_base + i > UINT32_MAX) {
            fail(err, errlen, "export %u: ordinal overflow", i);
            count = -1;
            goto out;
        }
        pe_export ex = {.ordinal = info.ordinal_base + i, .rva = frva};
        if (name_of[i]) ex.name = pe_rva_str(img, name_of[i]);
        if (frva >= dir_rva && (uint64_t)frva < (uint64_t)dir_rva + dir_size) {
            ex.forwarder = pe_rva_str(img, frva);
            if (!ex.forwarder) { fail(err, errlen, "export %u: unterminated forwarder string at 0x%x", i, frva); count = -1; goto out; }
        }
        count++;
        if (cb && cb(&ex, ctx)) goto out;
    }
out:
    free(name_of);
    return count;
}

/* Delay-import fields are RVAs when Attributes bit 0 is set, otherwise virtual addresses. */
static int dl_field(const pe_image *img, uint32_t attrs, uint64_t v, uint32_t *out)
{
    if (attrs & 1) {
        if (v > 0xffffffffu) return -1;
        *out = (uint32_t)v;
        return 0;
    }
    if (v == 0) { *out = 0; return 0; }
    return va_to_rva(img, v, out);
}

long pe_foreach_delay_import(const pe_image *img, pe_import_cb cb, void *ctx, char *err, size_t errlen)
{
    if (!img) return fail(err, errlen, "null image");
    if (img->ndirs <= PE_DIR_DELAY_IMPORT || img->dirs[PE_DIR_DELAY_IMPORT].size == 0) return 0;
    uint32_t rva = img->dirs[PE_DIR_DELAY_IMPORT].rva;
    uint32_t tsz = img->is64 ? 8 : 4;
    long count = 0;
    static const uint8_t zero[32];
    for (uint32_t i = 0; i < 4096; i++) {
        uint32_t drva;
        if (rva_add(rva, (uint64_t)i * 32, &drva) != 0) return fail(err, errlen, "delay import descriptor %u beyond 4 GiB", i);
        const uint8_t *desc = pe_rva_ptr(img, drva, 32);
        if (!desc) return fail(err, errlen, "delay import descriptor %u unreadable", i);
        if (memcmp(desc, zero, 32) == 0) return count;
        uint32_t attrs = rd32(desc), name_rva, iat, ilt;
        if (dl_field(img, attrs, rd32(desc + 4), &name_rva) != 0 || dl_field(img, attrs, rd32(desc + 12), &iat) != 0 ||
            dl_field(img, attrs, rd32(desc + 16), &ilt) != 0)
            return fail(err, errlen, "delay import descriptor %u: address outside the image", i);
        const char *dll = name_rva ? pe_rva_str(img, name_rva) : NULL;
        if (!dll) return fail(err, errlen, "delay import descriptor %u: bad DLL name rva 0x%x", i, name_rva);
        if (!ilt) return fail(err, errlen, "%s: delay import descriptor has no name table", dll);
        int terminated = 0;
        for (uint32_t j = 0; j < 65536; j++) {
            uint32_t trva, irva;
            if (rva_add(ilt, (uint64_t)j * tsz, &trva) != 0 || rva_add(iat, (uint64_t)j * tsz, &irva) != 0)
                return fail(err, errlen, "%s: delay thunk %u beyond 4 GiB", dll, j);
            const uint8_t *t = pe_rva_ptr(img, trva, tsz);
            if (!t) return fail(err, errlen, "%s: delay thunk %u unreadable", dll, j);
            uint64_t v = img->is64 ? rd64(t) : rd32(t);
            if (!v) { terminated = 1; break; }
            pe_import imp = {.dll = dll, .iat_rva = irva};
            if (img->is64 ? (int)(v >> 63) : (int)(v >> 31)) {
                imp.by_ordinal = 1;
                imp.hint_or_ordinal = (uint16_t)(v & 0xffff);
            } else {
                uint32_t hn_rva;
                if (dl_field(img, attrs, v, &hn_rva) != 0) return fail(err, errlen, "%s: delay thunk %u has invalid name rva", dll, j);
                const uint8_t *hn = pe_rva_ptr(img, hn_rva, 2);
                uint32_t str_rva;
                if (rva_add(hn_rva, 2, &str_rva) != 0) return fail(err, errlen, "%s: delay thunk %u bad hint/name", dll, j);
                imp.name = pe_rva_str(img, str_rva);
                if (!hn || !imp.name) return fail(err, errlen, "%s: delay thunk %u bad hint/name", dll, j);
                imp.hint_or_ordinal = rd16(hn);
            }
            if ((uint64_t)count >= PE_MAX_IMPORTS)
                return fail(err, errlen, "delay import count exceeds limit (%u)", PE_MAX_IMPORTS);
            count++;
            if (cb && cb(&imp, ctx)) return count;
        }
        if (!terminated) return fail(err, errlen, "%s: delay import thunk table not terminated", dll);
    }
    return fail(err, errlen, "delay import table not terminated");
}

int pe_tls_read(const pe_image *img, pe_tls_info *t, char *err, size_t errlen)
{
    if (!img || !t) return fail(err, errlen, "null image or tls info");
    memset(t, 0, sizeof *t);
    if (img->ndirs <= PE_DIR_TLS || img->dirs[PE_DIR_TLS].size == 0) return 0;
    t->present = 1;
    uint32_t need = img->is64 ? 40 : 24, rva = img->dirs[PE_DIR_TLS].rva;
    if (img->dirs[PE_DIR_TLS].size < need) return fail(err, errlen, "TLS directory too small (%u bytes, need %u)", img->dirs[PE_DIR_TLS].size, need);
    const uint8_t *d = pe_rva_ptr(img, rva, need);
    if (!d) return fail(err, errlen, "TLS directory at 0x%x unreadable", rva);
    if (img->is64) {
        t->raw_start_va = rd64(d); t->raw_end_va = rd64(d + 8); t->index_va = rd64(d + 16); t->callbacks_va = rd64(d + 24);
        t->zero_fill = rd32(d + 32); t->characteristics = rd32(d + 36);
    } else {
        t->raw_start_va = rd32(d); t->raw_end_va = rd32(d + 4); t->index_va = rd32(d + 8); t->callbacks_va = rd32(d + 12);
        t->zero_fill = rd32(d + 16); t->characteristics = rd32(d + 20);
    }
    if (t->raw_end_va < t->raw_start_va) return fail(err, errlen, "TLS raw data range is inverted (0x%llx > 0x%llx)",
                                                    (unsigned long long)t->raw_start_va, (unsigned long long)t->raw_end_va);
    t->raw_in_image = (t->raw_start_va >= img->image_base &&
                       (t->raw_end_va - img->image_base) <= (uint64_t)img->size_of_image);
    if (!t->callbacks_va) return 0;
    uint32_t cb_rva, tsz = img->is64 ? 8 : 4;
    if (va_to_rva(img, t->callbacks_va, &cb_rva) != 0) return fail(err, errlen, "TLS callback array address 0x%llx outside the image", (unsigned long long)t->callbacks_va);
    for (uint32_t i = 0; i <= PE_MAX_TLS_CALLBACKS; i++) {
        uint32_t erva;
        if (rva_add(cb_rva, (uint64_t)i * tsz, &erva) != 0) return fail(err, errlen, "TLS callback array beyond 4 GiB");
        const uint8_t *p = pe_rva_ptr(img, erva, tsz);
        if (!p) return fail(err, errlen, "TLS callback array entry %u unreadable", i);
        uint64_t v = img->is64 ? rd64(p) : rd32(p);
        if (!v) return 0;
        if (i == PE_MAX_TLS_CALLBACKS) break;
        t->callbacks[t->ncallbacks++] = v;
    }
    return fail(err, errlen, "TLS callback array has more than %d entries or is not terminated", PE_MAX_TLS_CALLBACKS);
}

const char *pe_machine_name(uint16_t m)
{
    switch (m) {
    case PE_MACHINE_I386: return "i386";
    case PE_MACHINE_AMD64: return "x86-64";
    case PE_MACHINE_ARM64: return "ARM64";
    default: return "unknown";
    }
}

const char *pe_subsystem_name(uint16_t s)
{
    switch (s) {
    case 1: return "native";
    case 2: return "windows-gui";
    case 3: return "windows-cui";
    case 10: return "efi-application";
    default: return "other";
    }
}

const char *pe_dir_name(int i)
{
    static const char *names[PE_NUM_DIRS] = {"Export", "Import", "Resource", "Exception", "Security", "BaseReloc",
                                             "Debug", "Architecture", "GlobalPtr", "TLS", "LoadConfig",
                                             "BoundImport", "IAT", "DelayImport", "CLR", "Reserved"};
    return (i >= 0 && i < PE_NUM_DIRS) ? names[i] : "?";
}
