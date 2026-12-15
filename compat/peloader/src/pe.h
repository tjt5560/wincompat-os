/*
 * WCOS PE/COFF parser and loader -- public interface.
 *
 * Clean-room implementation written only from the published
 * "PE Format" specification (Microsoft Learn, docs/LEGAL_CLEANROOM.md lists the
 * allowed sources). No Windows or leaked source was consulted.
 *
 * Copyright (c) WCOS project contributors. License: see repository LICENSE.
 */
#ifndef WCOS_PE_H
#define WCOS_PE_H

#include <stddef.h>
#include <stdint.h>

#define PE_MAX_SECTIONS 96 /* Windows loader limit documented in the PE spec */
#define PE_NUM_DIRS 16

enum {
    PE_MACHINE_I386 = 0x014c,
    PE_MACHINE_AMD64 = 0x8664,
    PE_MACHINE_ARM64 = 0xaa64,
};

enum {
    PE_DIR_EXPORT = 0, PE_DIR_IMPORT = 1, PE_DIR_RESOURCE = 2, PE_DIR_EXCEPTION = 3,
    PE_DIR_SECURITY = 4, PE_DIR_BASERELOC = 5, PE_DIR_DEBUG = 6, PE_DIR_TLS = 9,
    PE_DIR_LOAD_CONFIG = 10, PE_DIR_IAT = 12, PE_DIR_DELAY_IMPORT = 13, PE_DIR_CLR = 14,
};

enum {
    PE_SCN_CNT_CODE = 0x00000020,
    PE_SCN_MEM_EXECUTE = 0x20000000,
    PE_SCN_MEM_READ = 0x40000000,
    PE_SCN_MEM_WRITE = 0x80000000u,
};

enum { PE_FILE_RELOCS_STRIPPED = 0x0001, PE_FILE_DLL = 0x2000 };

enum { PE_REL_ABSOLUTE = 0, PE_REL_HIGHLOW = 3, PE_REL_DIR64 = 10 };

typedef struct {
    char name[9];
    uint32_t virtual_size, virtual_address, raw_size, raw_offset, characteristics;
} pe_section;

typedef struct {
    uint32_t rva, size;
} pe_dir;

typedef struct {
    const uint8_t *data; /* whole file, borrowed */
    size_t size;
    uint32_t e_lfanew;
    uint16_t machine, nsections, characteristics, subsystem, dll_characteristics;
    uint32_t timestamp;
    int is64; /* 1 = PE32+, 0 = PE32 */
    uint64_t image_base;
    uint32_t entry_rva, size_of_image, size_of_headers, section_alignment, file_alignment;
    uint16_t major_subsystem_version, minor_subsystem_version;
    uint32_t ndirs;
    pe_dir dirs[PE_NUM_DIRS];
    pe_section sections[PE_MAX_SECTIONS];
} pe_image;

/* Parse headers. Returns 0 on success, -1 with a message in err on failure.
 * Never reads outside [data, data+size). */
int pe_parse(pe_image *img, const uint8_t *data, size_t size, char *err, size_t errlen);

/* Translate an RVA range to a pointer into the file image, or NULL if the
 * whole range is not backed by file bytes. */
const uint8_t *pe_rva_ptr(const pe_image *img, uint32_t rva, uint32_t len);

/* NUL-terminated string at rva, or NULL if unterminated / out of range. */
const char *pe_rva_str(const pe_image *img, uint32_t rva);

/* Section containing rva, or NULL. */
const pe_section *pe_section_for_rva(const pe_image *img, uint32_t rva);

typedef struct {
    const char *dll;   /* as written in the image, e.g. "KERNEL32.dll" */
    const char *name;  /* NULL when imported by ordinal */
    uint16_t hint_or_ordinal;
    int by_ordinal;
    uint32_t iat_rva;  /* where the loader writes the resolved address */
} pe_import;

typedef int (*pe_import_cb)(const pe_import *imp, void *ctx); /* nonzero = stop */
/* Returns number of imports visited, or -1 on malformed directory. */
long pe_foreach_import(const pe_image *img, pe_import_cb cb, void *ctx, char *err, size_t errlen);

typedef int (*pe_reloc_cb)(uint32_t rva, int type, void *ctx); /* nonzero = stop */
/* Returns number of relocation entries visited (including ABSOLUTE padding), or -1. */
long pe_foreach_reloc(const pe_image *img, pe_reloc_cb cb, void *ctx, char *err, size_t errlen);

const char *pe_machine_name(uint16_t machine);
const char *pe_subsystem_name(uint16_t subsystem);
const char *pe_dir_name(int index);

/* ---------------- loader (loader.c) ---------------- */

typedef void *(*pe_resolver)(const char *dll, const char *name, uint16_t ordinal, int by_ordinal);

typedef struct {
    int force_relocate;   /* do not try the preferred ImageBase */
    int lenient;          /* bind unknown imports to a trap stub instead of failing */
    pe_resolver resolve;
    void *unimplemented_stub; /* used when lenient */
} pe_load_opts;

typedef struct {
    uint8_t *base;
    size_t size;
    void *entry;
    int64_t delta;        /* base - preferred ImageBase */
    long relocs_applied;
    long imports_bound;
    long imports_unresolved;
} pe_loaded;

int pe_load(const pe_image *img, const pe_load_opts *opts, pe_loaded *out, char *err, size_t errlen);
void pe_unload(pe_loaded *l);

#endif
