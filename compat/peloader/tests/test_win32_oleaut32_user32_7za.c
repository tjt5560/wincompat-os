/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room sanitized unit and synthetic PE32+ tests for OLEAUT32 BSTR/Variant
 * ordinals 4/7/10 (SysAllocStringLen, SysStringLen, VariantCopy) and USER32
 * character helpers (CharUpperW, CharPrevExA) used by 7za.exe archive ops. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pe.h"
#include "win32.h"

#define WINAPI __attribute__((ms_abi))
typedef uint32_t DWORD;

typedef struct {
    uint16_t vt;
    uint16_t reserved[3];
    union {
        uint64_t align;
        unsigned char bytes[16];
    } value;
} test_variant;

typedef DWORD (WINAPI *fn_GetLastError)(void);
typedef uint16_t *(WINAPI *fn_SysAllocStringLen)(const uint16_t *, uint32_t);
typedef void (WINAPI *fn_SysFreeString)(uint16_t *);
typedef uint32_t (WINAPI *fn_SysStringLen)(const uint16_t *);
typedef void (WINAPI *fn_VariantInit)(test_variant *);
typedef int32_t (WINAPI *fn_VariantClear)(test_variant *);
typedef int32_t (WINAPI *fn_VariantCopy)(test_variant *, const test_variant *);
typedef uint16_t *(WINAPI *fn_CharUpperW)(uint16_t *);
typedef char *(WINAPI *fn_CharPrevExA)(uint16_t, const char *, const char *, uint32_t);

static int g_checks = 0;
static int g_fails = 0;

static void check(int cond, const char *what)
{
    g_checks++;
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", what);
        g_fails++;
    }
}

static void put16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

/* Synthetic PE32+ image importing OLEAUT32 ordinals 4 (SysAllocStringLen),
 * 7 (SysStringLen), 6 (SysFreeString), USER32 CharUpperW, and KERNEL32 ExitProcess. */
static int build_synthetic_pe(uint8_t **out_buf, size_t *out_len)
{
    const size_t file_size = 0x1000;
    uint8_t *img = calloc(1, file_size);
    if (!img) return -1;

    img[0] = 'M'; img[1] = 'Z';
    put32(img + 0x3C, 0x80);

    uint8_t *pe = img + 0x80;
    pe[0] = 'P'; pe[1] = 'E';
    put16(pe + 4, 0x8664);
    put16(pe + 6, 2);
    put16(pe + 20, 0xF0);
    put16(pe + 22, 0x0022);

    uint8_t *opt = pe + 24;
    put16(opt + 0, 0x20B);
    put32(opt + 16, 0x1000);
    put64(opt + 24, 0x140000000ULL);
    put32(opt + 32, 0x1000);
    put32(opt + 36, 0x200);
    put16(opt + 48, 6);
    put32(opt + 56, 0x3000);
    put32(opt + 60, 0x200);
    put16(opt + 68, 3);
    put32(opt + 108, 16);
    put32(opt + 112 + 8, 0x2000);
    put32(opt + 112 + 12, 80); /* 4 descriptors (oleaut32, user32, kernel32, null) */

    uint8_t *s0 = opt + 0xF0;
    memcpy(s0, ".text", 5);
    put32(s0 + 8, 0x200);
    put32(s0 + 12, 0x1000);
    put32(s0 + 16, 0x200);
    put32(s0 + 20, 0x200);
    put32(s0 + 36, 0x60000020);

    uint8_t *s1 = s0 + 40;
    memcpy(s1, ".rdata", 6);
    put32(s1 + 8, 0x400);
    put32(s1 + 12, 0x2000);
    put32(s1 + 16, 0x400);
    put32(s1 + 20, 0x400);
    put32(s1 + 36, 0xC0000040);

    uint8_t *rd = img + 0x400;
    /* Desc 0: OLEAUT32.dll (ordinals 4, 7, 6) */
    put32(rd + 0, 0x2060);  put32(rd + 12, 0x2100); put32(rd + 16, 0x2080);
    /* Desc 1: USER32.dll (CharUpperW) */
    put32(rd + 20, 0x20A0); put32(rd + 32, 0x2110); put32(rd + 36, 0x20B0);
    /* Desc 2: KERNEL32.dll (ExitProcess) */
    put32(rd + 40, 0x20C0); put32(rd + 52, 0x2120); put32(rd + 56, 0x20D0);

    put64(rd + 0x60, 0x8000000000000004ULL);
    put64(rd + 0x68, 0x8000000000000007ULL);
    put64(rd + 0x70, 0x8000000000000006ULL);
    put64(rd + 0x80, 0x8000000000000004ULL);
    put64(rd + 0x88, 0x8000000000000007ULL);
    put64(rd + 0x90, 0x8000000000000006ULL);

    put64(rd + 0xA0, 0x2140); put64(rd + 0xB0, 0x2140);
    put64(rd + 0xC0, 0x2160); put64(rd + 0xD0, 0x2160);

    memcpy(rd + 0x100, "OLEAUT32.dll", 13);
    memcpy(rd + 0x110, "USER32.dll", 11);
    memcpy(rd + 0x120, "KERNEL32.dll", 13);
    memcpy(rd + 0x142, "CharUpperW", 11);
    memcpy(rd + 0x162, "ExitProcess", 12);

    uint8_t *code = img + 0x200;
    size_t k = 0;
    /* push rbx; sub rsp, 0x20 */
    code[k++] = 0x53;
    code[k++] = 0x48; code[k++] = 0x83; code[k++] = 0xEC; code[k++] = 0x20;
    /* xor ecx, ecx; mov edx, 5; call SysAllocStringLen [0x2080] */
    code[k++] = 0x31; code[k++] = 0xC9;
    code[k++] = 0xBA; put32(code + k, 5); k += 4;
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x2080 - (0x1000 + k + 4))); k += 4;
    /* mov rbx, rax; test rbx, rbx; je fail */
    code[k++] = 0x48; code[k++] = 0x89; code[k++] = 0xC3;
    code[k++] = 0x48; code[k++] = 0x85; code[k++] = 0xDB;
    code[k++] = 0x74; size_t je1 = k++;
    /* mov rcx, rbx; call SysStringLen [0x2088] */
    code[k++] = 0x48; code[k++] = 0x89; code[k++] = 0xD9;
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x2088 - (0x1000 + k + 4))); k += 4;
    /* cmp eax, 5; jne fail */
    code[k++] = 0x83; code[k++] = 0xF8; code[k++] = 0x05;
    code[k++] = 0x75; size_t jne2 = k++;
    /* mov rcx, rbx; call SysFreeString [0x2090] */
    code[k++] = 0x48; code[k++] = 0x89; code[k++] = 0xD9;
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x2090 - (0x1000 + k + 4))); k += 4;
    /* mov ecx, 'q'; call CharUpperW [0x20B0] */
    code[k++] = 0xB9; put32(code + k, 'q'); k += 4;
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x20B0 - (0x1000 + k + 4))); k += 4;
    /* cmp eax, 'Q'; jne fail */
    code[k++] = 0x83; code[k++] = 0xF8; code[k++] = 'Q';
    code[k++] = 0x75; size_t jne3 = k++;
    /* mov ecx, 42; call ExitProcess [0x20D0] */
    code[k++] = 0xB9; put32(code + k, 42); k += 4;
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x20D0 - (0x1000 + k + 4))); k += 4;
    /* fail: */
    size_t fail_off = k;
    code[je1] = (uint8_t)(fail_off - (je1 + 1));
    code[jne2] = (uint8_t)(fail_off - (jne2 + 1));
    code[jne3] = (uint8_t)(fail_off - (jne3 + 1));
    code[k++] = 0xB9; put32(code + k, 99); k += 4;
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x20D0 - (0x1000 + k + 4))); k += 4;

    *out_buf = img;
    *out_len = file_size;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--emit") == 0) {
        uint8_t *buf = NULL;
        size_t len = 0;
        if (build_synthetic_pe(&buf, &len) != 0) return 2;
        FILE *f = fopen(argv[2], "wb");
        if (!f) { free(buf); return 3; }
        size_t wrote = fwrite(buf, 1, len, f);
        fclose(f);
        free(buf);
        return wrote == len ? 0 : 4;
    }

    fn_GetLastError pGetLastError = (fn_GetLastError)win32_resolve("KERNEL32.dll", "GetLastError", 0, 0);
    fn_SysAllocStringLen pAllocLen = (fn_SysAllocStringLen)win32_resolve("OLEAUT32.dll", NULL, 4, 1);
    fn_SysFreeString pFree = (fn_SysFreeString)win32_resolve("OLEAUT32.dll", NULL, 6, 1);
    fn_SysStringLen pLen = (fn_SysStringLen)win32_resolve("OLEAUT32.dll", NULL, 7, 1);
    fn_VariantInit pVInit = (fn_VariantInit)win32_resolve("OLEAUT32.dll", NULL, 8, 1);
    fn_VariantClear pVClear = (fn_VariantClear)win32_resolve("OLEAUT32.dll", NULL, 9, 1);
    fn_VariantCopy pVCopy = (fn_VariantCopy)win32_resolve("OLEAUT32.dll", NULL, 10, 1);
    fn_CharUpperW pCharUpperW = (fn_CharUpperW)win32_resolve("USER32.dll", "CharUpperW", 0, 0);
    fn_CharPrevExA pCharPrevExA = (fn_CharPrevExA)win32_resolve("USER32.dll", "CharPrevExA", 0, 0);

    check(pGetLastError && pAllocLen && pFree && pLen && pVInit && pVClear && pVCopy && pCharUpperW && pCharPrevExA,
          "resolve all 5 upgraded OLEAUT32/USER32 APIs and helpers");
    if (g_fails) return 1;

    /* 1. SysAllocStringLen + SysStringLen (embedded NULs, NULL src zero-fill, oversized rejection) */
    const uint16_t raw[] = {'7', 'z', 0, 'a', '!'};
    uint16_t *b1 = pAllocLen(raw, 5);
    check(b1 != NULL && pLen(b1) == 5, "SysAllocStringLen preserves embedded NUL length");
    if (b1) {
        check(memcmp(b1, raw, sizeof raw) == 0 && b1[5] == 0, "SysAllocStringLen copies payload + trailing NUL");
        pFree(b1);
    }
    uint16_t *b_zero = pAllocLen(NULL, 4);
    check(b_zero != NULL && pLen(b_zero) == 4, "SysAllocStringLen(NULL, 4) allocates 4-char zero BSTR");
    if (b_zero) {
        check(b_zero[0] == 0 && b_zero[1] == 0 && b_zero[2] == 0 && b_zero[3] == 0 && b_zero[4] == 0,
              "SysAllocStringLen(NULL, 4) zero-fills");
        pFree(b_zero);
    }
    check(pAllocLen(NULL, UINT32_MAX) == NULL, "SysAllocStringLen rejects oversized length");
    check(pLen(NULL) == 0, "SysStringLen(NULL) == 0");
    uint16_t untracked[] = {'x', 0};
    check(pLen(untracked) == 0 && pGetLastError() == 6U, "SysStringLen rejects untracked pointer");

    /* 2. VariantCopy (BSTR deep copy, overwrite existing BSTR, self-copy, invalid vt leaves dest untouched) */
    test_variant v1, v2, v_bad;
    pVInit(&v1); pVInit(&v2); pVInit(&v_bad);
    uint16_t *orig = pAllocLen(raw, 5);
    uint16_t *old_dest = pAllocLen(NULL, 2);
    v1.vt = 8; memcpy(v1.value.bytes, &orig, sizeof orig);
    v2.vt = 8; memcpy(v2.value.bytes, &old_dest, sizeof old_dest);
    check(pVCopy(&v2, &v1) == 0, "VariantCopy BSTR -> BSTR succeeds");
    uint16_t *copied = NULL;
    memcpy(&copied, v2.value.bytes, sizeof copied);
    check(copied != NULL && copied != orig && pLen(copied) == 5 && memcmp(copied, raw, sizeof raw) == 0,
          "VariantCopy deep-copies BSTR with embedded NULs");
    check(pVCopy(&v2, &v2) == 0, "VariantCopy self-copy is safe no-op");
    v_bad.vt = 0x7FFF;
    check(pVCopy(&v2, &v_bad) == (int32_t)0x80020008U, "VariantCopy rejects unsupported vt");
    uint16_t *still_there = NULL;
    memcpy(&still_there, v2.value.bytes, sizeof still_there);
    check(still_there == copied, "failed VariantCopy leaves dest untouched");
    check(pVClear(&v1) == 0 && pVClear(&v2) == 0, "VariantClear frees both BSTRs cleanly");

    /* 3. CharUpperW (single-char atom, in-place UTF-16 string, Latin-1, NULL) */
    check(pCharUpperW(NULL) == NULL, "CharUpperW(NULL) == NULL");
    check((uintptr_t)pCharUpperW((uint16_t *)(uintptr_t)'m') == (uintptr_t)'M', "CharUpperW single char atom");
    check((uintptr_t)pCharUpperW((uint16_t *)(uintptr_t)0x00E9U) == (uintptr_t)0x00C9U, "CharUpperW Latin-1 atom");
    uint16_t wstr[] = {'h', 'e', 'l', 'l', 'o', '.', 'z', 'i', 'p', 0};
    check(pCharUpperW(wstr) == wstr && wstr[0] == 'H' && wstr[6] == 'Z' && wstr[8] == 'P',
          "CharUpperW uppercases UTF-16 string in place");

    /* 4. CharPrevExA (ASCII, UTF-8 multi-byte, clamp at start, NULL) */
    const char *ascii = "abc";
    check(pCharPrevExA(1252, ascii, ascii + 3, 0) == ascii + 2, "CharPrevExA ASCII step back");
    check(pCharPrevExA(1252, ascii, ascii, 0) == ascii, "CharPrevExA clamps at start");
    const char utf8[] = {'a', (char)0xC3, (char)0xA9, 'b', 0}; /* "a\xc3\xa9b" */
    check(pCharPrevExA(65001, utf8, utf8 + 3, 0) == utf8 + 1, "CharPrevExA UTF-8 skips continuation byte");
    check(pCharPrevExA(65001, NULL, ascii, 0) == NULL && pGetLastError() == 87U,
          "CharPrevExA rejects NULL start");

    /* 5. Run synthetic PE32+ in-process */
    uint8_t *pe_buf = NULL;
    size_t pe_len = 0;
    check(build_synthetic_pe(&pe_buf, &pe_len) == 0, "build synthetic PE32+");
    if (pe_buf) {
        pe_image img;
        char err[256] = {0};
        check(pe_parse(&img, pe_buf, pe_len, err, sizeof err) == 0, "pe_parse synthetic PE32+");
        pe_load_opts opts = {.lenient = 0, .resolve = win32_resolve, .unimplemented_stub = win32_unimplemented_stub()};
        pe_loaded ld;
        memset(&ld, 0, sizeof ld);
        check(pe_load(&img, &opts, &ld, err, sizeof err) == 0, "pe_load synthetic PE32+");
        if (ld.base) {
            check(ld.imports_unresolved == 0, "synthetic PE32+ zero unresolved");
            check(win32_run_exe(ld.entry, "synth-oa-u32.exe") == 42, "synthetic PE32+ exited 42");
            pe_unload(&ld);
        }
        free(pe_buf);
    }

    printf("test_win32_oleaut32_user32_7za: %d checks, %d failures\n", g_checks, g_fails);
    return g_fails ? 1 : 0;
}
