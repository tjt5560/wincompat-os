/* SPDX-License-Identifier: MPL-2.0 */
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
#define PE_MAX_IMAGE_SIZE (512U * 1024U * 1024U) /* 512 MiB cap on SizeOfImage */
#define PE_MAX_RELOCS 262144U
#define PE_MAX_IMPORTS 65536U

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

/* ---------------- export, delay-import and TLS directories ----------------
 * All three walkers are bounds-checked like pe_foreach_import(): they return -1 with a message in
 * err on a malformed directory and never read outside the file. Counts are capped (see below). */

#define PE_MAX_EXPORTS 65536      /* ordinals are 16-bit */
#define PE_MAX_TLS_CALLBACKS 256

typedef struct {
    int present;               /* export directory exists (size != 0) */
    const char *dll_name;      /* the module's own name, or NULL */
    uint32_t timestamp, ordinal_base, nfunctions, nnames;
    uint16_t major_version, minor_version;
} pe_export_info;

typedef struct {
    uint32_t ordinal;          /* ordinal_base + table index */
    uint32_t rva;              /* code/data RVA; for a forwarder the RVA of the forwarder string */
    const char *name;          /* NULL when exported by ordinal only */
    const char *forwarder;     /* "DLL.Func" or "DLL.#N" when the entry is a forwarder, else NULL */
} pe_export;

typedef int (*pe_export_cb)(const pe_export *ex, void *ctx); /* nonzero = stop */

/* Fill *info from the export directory header. Returns 0 (present=0 when there is no directory)
 * or -1 if the header or one of its three tables is malformed. */
int pe_export_header(const pe_image *img, pe_export_info *info, char *err, size_t errlen);
/* Visit every non-empty export-table entry in ordinal order. Returns the number visited or -1. */
long pe_foreach_export(const pe_image *img, pe_export_cb cb, void *ctx, char *err, size_t errlen);

/* Delay-load import descriptors (data directory 13), reported with the same record as imports.
 * Both the RVA-based (Attributes bit 0 set) and the old address-based layout are understood. */
long pe_foreach_delay_import(const pe_image *img, pe_import_cb cb, void *ctx, char *err, size_t errlen);

typedef struct {
    int present;
    uint64_t raw_start_va, raw_end_va;   /* StartAddressOfRawData / EndAddressOfRawData (virtual addresses) */
    uint64_t index_va, callbacks_va;     /* AddressOfIndex / AddressOfCallBacks */
    uint32_t zero_fill, characteristics; /* SizeOfZeroFill, Characteristics (alignment in bits 20-23) */
    int raw_in_image;                    /* raw range lies inside [ImageBase, ImageBase+SizeOfImage] */
    uint32_t ncallbacks;
    uint64_t callbacks[PE_MAX_TLS_CALLBACKS]; /* virtual addresses, terminator excluded */
} pe_tls_info;

/* Parse the TLS directory (data directory 9). Returns 0 (present=0 if absent) or -1; on -1 the
 * fields parsed before the problem are still filled in. */
int pe_tls_read(const pe_image *img, pe_tls_info *tls, char *err, size_t errlen);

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
    int quiet;            /* suppress per-import unresolved stderr chatter (e.g. fuzzing) */
} pe_load_opts;

typedef struct {
    uint8_t *base;
    size_t size;
    void *entry;
    int64_t delta;        /* base - preferred ImageBase */
    long relocs_applied;
    long imports_bound;
    long imports_unresolved;
    long delay_imports_bound; /* included in imports_bound; includes lenient trap stubs */
} pe_loaded;

int pe_load(const pe_image *img, const pe_load_opts *opts, pe_loaded *out, char *err, size_t errlen);
void pe_unload(pe_loaded *l);

#endif
