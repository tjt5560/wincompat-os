/* WCOS PE/COFF parser. Clean-room, from the published PE Format spec only. */
#include "pe.h"

#include <stdarg.h>
#include <stdio.h>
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
    }
    return -1;
}

static int is_pow2(uint32_t v) { return v && !(v & (v - 1)); }

int pe_parse(pe_image *img, const uint8_t *d, size_t n, char *err, size_t errlen)
{
    memset(img, 0, sizeof *img);
    img->data = d;
    img->size = n;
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
    if (optsz < 2 || opt_off + optsz > n) return fail(err, errlen, "optional header truncated (size %u)", optsz);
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
    if (img->size_of_image == 0 || img->size_of_image > (1u << 30))
        return fail(err, errlen, "implausible SizeOfImage 0x%x", img->size_of_image);
    if (img->size_of_headers > n || img->size_of_headers > img->size_of_image)
        return fail(err, errlen, "SizeOfHeaders 0x%x out of range", img->size_of_headers);

    if (img->nsections > PE_MAX_SECTIONS) return fail(err, errlen, "too many sections (%u)", img->nsections);
    uint64_t sec_off = opt_off + optsz;
    if (sec_off + (uint64_t)img->nsections * 40 > n) return fail(err, errlen, "section table truncated");
    for (unsigned i = 0; i < img->nsections; i++) {
        const uint8_t *s = d + sec_off + i * 40;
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
    for (unsigned i = 0; i < img->nsections; i++) {
        const pe_section *s = &img->sections[i];
        uint32_t vsz = s->virtual_size ? s->virtual_size : s->raw_size;
        if (rva >= s->virtual_address && (uint64_t)rva < (uint64_t)s->virtual_address + vsz) return s;
    }
    return NULL;
}

const uint8_t *pe_rva_ptr(const pe_image *img, uint32_t rva, uint32_t len)
{
    if ((uint64_t)rva + len <= img->size_of_headers) return img->data + rva;
    const pe_section *s = pe_section_for_rva(img, rva);
    if (!s) return NULL;
    uint64_t off_in = (uint64_t)rva - s->virtual_address;
    if (off_in + len > s->raw_size) return NULL; /* not file-backed (bss) */
    return img->data + s->raw_offset + off_in;
}

const char *pe_rva_str(const pe_image *img, uint32_t rva)
{
    const uint8_t *p = pe_rva_ptr(img, rva, 1);
    if (!p) return NULL;
    size_t avail = (size_t)(img->data + img->size - p);
    const pe_section *s = pe_section_for_rva(img, rva);
    if (s) {
        size_t in_sec = s->raw_size - (rva - s->virtual_address);
        if (in_sec < avail) avail = in_sec;
    } else if ((size_t)(img->size_of_headers - rva) < avail) {
        avail = img->size_of_headers - rva;
    }
    if (!memchr(p, 0, avail)) return NULL;
    return (const char *)p;
}

long pe_foreach_import(const pe_image *img, pe_import_cb cb, void *ctx, char *err, size_t errlen)
{
    if (img->ndirs <= PE_DIR_IMPORT || img->dirs[PE_DIR_IMPORT].size == 0) return 0;
    uint32_t rva = img->dirs[PE_DIR_IMPORT].rva;
    uint32_t tsz = img->is64 ? 8 : 4;
    long count = 0;
    for (uint32_t i = 0; i < 4096; i++) {
        const uint8_t *desc = pe_rva_ptr(img, rva + i * 20, 20);
        if (!desc) return fail(err, errlen, "import descriptor %u unreadable", i);
        static const uint8_t zero[20];
        if (memcmp(desc, zero, 20) == 0) return count;
        uint32_t ilt = rd32(desc), name_rva = rd32(desc + 12), iat = rd32(desc + 16);
        if (!ilt) ilt = iat;
        const char *dll = pe_rva_str(img, name_rva);
        if (!dll) return fail(err, errlen, "import descriptor %u: bad DLL name rva 0x%x", i, name_rva);
        for (uint32_t j = 0; j < 65536; j++) {
            const uint8_t *t = pe_rva_ptr(img, ilt + j * tsz, tsz);
            if (!t) return fail(err, errlen, "%s: thunk %u unreadable", dll, j);
            uint64_t v = img->is64 ? rd64(t) : rd32(t);
            if (!v) break;
            pe_import imp = { .dll = dll, .iat_rva = iat + j * tsz };
            int ord = img->is64 ? (int)(v >> 63) : (int)(v >> 31);
            if (ord) {
                imp.by_ordinal = 1;
                imp.hint_or_ordinal = (uint16_t)(v & 0xffff);
            } else {
                if (v > 0xffffffffu) return fail(err, errlen, "%s: thunk %u has invalid name rva", dll, j);
                const uint8_t *hn = pe_rva_ptr(img, (uint32_t)v, 2);
                imp.name = pe_rva_str(img, (uint32_t)v + 2);
                if (!hn || !imp.name) return fail(err, errlen, "%s: thunk %u bad hint/name", dll, j);
                imp.hint_or_ordinal = rd16(hn);
            }
            count++;
            if (cb && cb(&imp, ctx)) return count;
        }
    }
    return fail(err, errlen, "import table not terminated");
}

long pe_foreach_reloc(const pe_image *img, pe_reloc_cb cb, void *ctx, char *err, size_t errlen)
{
    if (img->ndirs <= PE_DIR_BASERELOC || img->dirs[PE_DIR_BASERELOC].size == 0) return 0;
    uint32_t rva = img->dirs[PE_DIR_BASERELOC].rva, size = img->dirs[PE_DIR_BASERELOC].size;
    long count = 0;
    uint32_t off = 0;
    while (off + 8 <= size) {
        const uint8_t *b = pe_rva_ptr(img, rva + off, 8);
        if (!b) return fail(err, errlen, "reloc block at +0x%x unreadable", off);
        uint32_t page = rd32(b), bs = rd32(b + 4);
        if (bs < 8 || bs > size - off) return fail(err, errlen, "reloc block at +0x%x has bad size %u", off, bs);
        uint32_t n = (bs - 8) / 2;
        const uint8_t *e = pe_rva_ptr(img, rva + off + 8, n * 2);
        if (n && !e) return fail(err, errlen, "reloc entries at +0x%x unreadable", off);
        for (uint32_t k = 0; k < n; k++) {
            uint16_t v = rd16(e + k * 2);
            count++;
            if (cb && cb(page + (v & 0xfff), v >> 12, ctx)) return count;
        }
        off += bs;
    }
    return count;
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
