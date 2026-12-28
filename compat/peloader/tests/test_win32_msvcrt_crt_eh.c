/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room unit and synthetic PE32+ tests for the final 10 MSVCRT CRT/EH
 * exports needed to bind 7za.exe (145/145): _cexit, _c_exit, __dllonexit,
 * _XcptFilter, ?terminate@@YAXXZ, _purecall, ??1type_info@@UEAA@XZ,
 * __C_specific_handler, __CxxFrameHandler, and _CxxThrowException. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pe.h"
#include "win32.h"

#define WINAPI __attribute__((ms_abi))
typedef uint32_t DWORD;
typedef int (WINAPI *crt_cb_t)(void);

typedef DWORD (WINAPI *fn_GetLastError)(void);
typedef crt_cb_t (WINAPI *fn_onexit)(crt_cb_t);
typedef void (WINAPI *fn_cexit)(void);
typedef void (WINAPI *fn_c_exit)(void);
typedef crt_cb_t (WINAPI *fn_dllonexit)(crt_cb_t, crt_cb_t **, crt_cb_t **);
typedef int (WINAPI *fn_XcptFilter)(unsigned long, void *);
typedef void (WINAPI *fn_terminate)(void);
typedef void (WINAPI *fn_purecall)(void);
typedef void (WINAPI *fn_type_info_dtor)(void *);
typedef DWORD (WINAPI *fn_seh_handler)(void *, void *, void *, void *);
typedef void (WINAPI *fn_cxx_throw)(void *, void *);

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

static int g_order[8];
static int g_order_n = 0;

static WINAPI int cb_one(void)
{
    if (g_order_n < 8) g_order[g_order_n++] = 1;
    return 0;
}

static WINAPI int cb_two(void)
{
    if (g_order_n < 8) g_order[g_order_n++] = 2;
    return 0;
}

static fn_terminate g_pTerminate = NULL;
static fn_purecall g_pPurecall = NULL;
static fn_cxx_throw g_pCxxThrow = NULL;

static WINAPI DWORD entry_call_terminate(void)
{
    g_pTerminate();
    return 99;
}

static WINAPI DWORD entry_call_purecall(void)
{
    g_pPurecall();
    return 99;
}

static WINAPI DWORD entry_call_cxx_throw(void)
{
    int dummy_exc = 42;
    g_pCxxThrow(&dummy_exc, NULL);
    return 99;
}

static void put16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

/* Minimal PE32+ image importing msvcrt.dll (_cexit, _XcptFilter, __C_specific_handler)
 * and KERNEL32.dll (ExitProcess), verifying return values and exiting 37. */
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
    put32(opt + 112 + 8, 0x2000);  /* Import Directory RVA */
    put32(opt + 112 + 12, 60);     /* 3 descriptors (msvcrt, kernel32, null) */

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

    /* .rdata layout (RVA 0x2000 -> offset 0x400):
     * 0x2000..0x203B: 3 IMAGE_IMPORT_DESCRIPTORs
     * 0x2040: msvcrt ILT (4 qwords)
     * 0x2060: msvcrt IAT (4 qwords) -> [0]=_cexit, [1]=_XcptFilter, [2]=__C_specific_handler
     * 0x2080: k32 ILT (2 qwords)
     * 0x2090: k32 IAT (2 qwords) -> [0]=ExitProcess
     * 0x20A0: "msvcrt.dll\0"
     * 0x20B0: "KERNEL32.dll\0"
     * 0x20C0: Hint/Name "_cexit"
     * 0x20D0: Hint/Name "_XcptFilter"
     * 0x20F0: Hint/Name "__C_specific_handler"
     * 0x2110: Hint/Name "ExitProcess"
     */
    uint8_t *rd = img + 0x400;
    /* Descriptor 0: msvcrt.dll */
    put32(rd + 0, 0x2040);
    put32(rd + 12, 0x20A0);
    put32(rd + 16, 0x2060);
    /* Descriptor 1: KERNEL32.dll */
    put32(rd + 20, 0x2080);
    put32(rd + 32, 0x20B0);
    put32(rd + 36, 0x2090);

    put64(rd + 0x40, 0x20C0);
    put64(rd + 0x48, 0x20D0);
    put64(rd + 0x50, 0x20F0);
    put64(rd + 0x60, 0x20C0);
    put64(rd + 0x68, 0x20D0);
    put64(rd + 0x70, 0x20F0);

    put64(rd + 0x80, 0x2110);
    put64(rd + 0x90, 0x2110);

    memcpy(rd + 0xA0, "msvcrt.dll", 11);
    memcpy(rd + 0xB0, "KERNEL32.dll", 13);
    memcpy(rd + 0xC2, "_cexit", 7);
    memcpy(rd + 0xD2, "_XcptFilter", 12);
    memcpy(rd + 0xF2, "__C_specific_handler", 21);
    memcpy(rd + 0x112, "ExitProcess", 12);

    uint8_t *code = img + 0x200;
    size_t k = 0;
    /* sub rsp, 0x28 */
    code[k++] = 0x48; code[k++] = 0x83; code[k++] = 0xEC; code[k++] = 0x28;
    /* xor ecx, ecx; xor edx, edx; call _XcptFilter [0x2068] */
    code[k++] = 0x31; code[k++] = 0xC9;
    code[k++] = 0x31; code[k++] = 0xD2;
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x2068 - (0x1000 + k + 4))); k += 4;
    /* test eax, eax; jne fail */
    code[k++] = 0x85; code[k++] = 0xC0;
    code[k++] = 0x75; size_t jne1 = k++;
    /* xor ecx, ecx; xor edx, edx; xor r8d, r8d; xor r9d, r9d; call __C_specific_handler [0x2070] */
    code[k++] = 0x31; code[k++] = 0xC9;
    code[k++] = 0x31; code[k++] = 0xD2;
    code[k++] = 0x45; code[k++] = 0x31; code[k++] = 0xC0;
    code[k++] = 0x45; code[k++] = 0x31; code[k++] = 0xC9;
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x2070 - (0x1000 + k + 4))); k += 4;
    /* cmp eax, 1; jne fail */
    code[k++] = 0x83; code[k++] = 0xF8; code[k++] = 0x01;
    code[k++] = 0x75; size_t jne2 = k++;
    /* call _cexit [0x2060] */
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x2060 - (0x1000 + k + 4))); k += 4;
    /* mov ecx, 37; call ExitProcess [0x2090] */
    code[k++] = 0xB9; put32(code + k, 37); k += 4;
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x2090 - (0x1000 + k + 4))); k += 4;
    /* fail: */
    size_t fail_off = k;
    code[jne1] = (uint8_t)(fail_off - (jne1 + 1));
    code[jne2] = (uint8_t)(fail_off - (jne2 + 1));
    code[k++] = 0xB9; put32(code + k, 99); k += 4;
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x2090 - (0x1000 + k + 4))); k += 4;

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
    fn_onexit pOnexit = (fn_onexit)win32_resolve("msvcrt.dll", "_onexit", 0, 0);
    fn_cexit pCexit = (fn_cexit)win32_resolve("msvcrt.dll", "_cexit", 0, 0);
    fn_c_exit pC_exit = (fn_c_exit)win32_resolve("msvcrt.dll", "_c_exit", 0, 0);
    fn_dllonexit pDllOnexit = (fn_dllonexit)win32_resolve("msvcrt.dll", "__dllonexit", 0, 0);
    fn_XcptFilter pXcptFilter = (fn_XcptFilter)win32_resolve("msvcrt.dll", "_XcptFilter", 0, 0);
    g_pTerminate = (fn_terminate)win32_resolve("msvcrt.dll", "?terminate@@YAXXZ", 0, 0);
    g_pPurecall = (fn_purecall)win32_resolve("msvcrt.dll", "_purecall", 0, 0);
    fn_type_info_dtor pTypeInfoDtor = (fn_type_info_dtor)win32_resolve("msvcrt.dll", "??1type_info@@UEAA@XZ", 0, 0);
    fn_seh_handler pCSpec = (fn_seh_handler)win32_resolve("msvcrt.dll", "__C_specific_handler", 0, 0);
    fn_seh_handler pCxxFrame = (fn_seh_handler)win32_resolve("msvcrt.dll", "__CxxFrameHandler", 0, 0);
    g_pCxxThrow = (fn_cxx_throw)win32_resolve("msvcrt.dll", "_CxxThrowException", 0, 0);

    check(pGetLastError != NULL, "resolve GetLastError");
    check(pOnexit != NULL, "resolve _onexit");
    check(pCexit != NULL, "resolve _cexit");
    check(pC_exit != NULL, "resolve _c_exit");
    check(pDllOnexit != NULL, "resolve __dllonexit");
    check(pXcptFilter != NULL, "resolve _XcptFilter");
    check(g_pTerminate != NULL, "resolve ?terminate@@YAXXZ");
    check(g_pPurecall != NULL, "resolve _purecall");
    check(pTypeInfoDtor != NULL, "resolve ??1type_info@@UEAA@XZ");
    check(pCSpec != NULL, "resolve __C_specific_handler");
    check(pCxxFrame != NULL, "resolve __CxxFrameHandler");
    check(g_pCxxThrow != NULL, "resolve _CxxThrowException");
    if (g_fails) return 1;

    /* 1. _cexit runs _onexit callbacks in LIFO order and returns */
    g_order_n = 0;
    check(pOnexit(cb_one) == cb_one, "_onexit registers cb_one");
    check(pOnexit(cb_two) == cb_two, "_onexit registers cb_two");
    pCexit();
    check(g_order_n == 2 && g_order[0] == 2 && g_order[1] == 1, "_cexit runs callbacks LIFO and returns");
    g_order_n = 0;
    pCexit();
    check(g_order_n == 0, "second _cexit does not re-run cleared callbacks");

    /* 2. _c_exit clears _onexit callbacks without invoking them */
    g_order_n = 0;
    check(pOnexit(cb_one) == cb_one, "_onexit registers cb_one before _c_exit");
    pC_exit();
    check(g_order_n == 0, "_c_exit does not run callbacks");
    pCexit();
    check(g_order_n == 0, "_cexit after _c_exit sees empty callback list");

    /* 3. __dllonexit validation and table growth */
    crt_cb_t *beg = NULL, *end = NULL;
    check(pDllOnexit(NULL, &beg, &end) == NULL && pGetLastError() == 87, "__dllonexit rejects NULL fn");
    check(pDllOnexit(cb_one, NULL, &end) == NULL && pGetLastError() == 87, "__dllonexit rejects NULL pbegin");
    check(pDllOnexit(cb_one, &beg, NULL) == NULL && pGetLastError() == 87, "__dllonexit rejects NULL pend");
    crt_cb_t dummy_slot = NULL;
    crt_cb_t *mismatch_b = &dummy_slot, *mismatch_e = NULL;
    check(pDllOnexit(cb_one, &mismatch_b, &mismatch_e) == NULL && pGetLastError() == 87,
          "__dllonexit rejects mismatched NULL begin/end");
    crt_cb_t *inv_b = &dummy_slot + 1, *inv_e = &dummy_slot;
    check(pDllOnexit(cb_one, &inv_b, &inv_e) == NULL && pGetLastError() == 87,
          "__dllonexit rejects inverted begin > end");

    check(pDllOnexit(cb_one, &beg, &end) == cb_one, "__dllonexit adds first entry");
    check(beg != NULL && (end - beg) == 1 && beg[0] == cb_one, "__dllonexit table has 1 entry");
    check(pDllOnexit(cb_two, &beg, &end) == cb_two, "__dllonexit adds second entry");
    check(beg != NULL && (end - beg) == 2 && beg[0] == cb_one && beg[1] == cb_two,
          "__dllonexit table grew to 2 entries preserving order");
    free(beg);

    /* 4. _XcptFilter, ??1type_info@@UEAA@XZ, __C_specific_handler, __CxxFrameHandler */
    check(pXcptFilter(0xC0000005u, NULL) == 0, "_XcptFilter returns EXCEPTION_CONTINUE_SEARCH (0)");
    uint8_t fake_ti[32] = {0};
    pTypeInfoDtor(NULL);
    pTypeInfoDtor(fake_ti);
    check(1, "??1type_info@@UEAA@XZ safe on NULL and object pointer");
    check(pCSpec(NULL, NULL, NULL, NULL) == 1u, "__C_specific_handler returns ExceptionContinueSearch (1)");
    check(pCxxFrame(NULL, NULL, NULL, NULL) == 1u, "__CxxFrameHandler returns ExceptionContinueSearch (1)");

    /* 5. ?terminate@@YAXXZ, _purecall, _CxxThrowException cleanly exit run with code 3 */
    check(win32_run_exe((void *)entry_call_terminate, "test-term.exe") == 3,
          "?terminate@@YAXXZ unwinds run with exit code 3");
    check(win32_run_exe((void *)entry_call_purecall, "test-pure.exe") == 3,
          "_purecall unwinds run with exit code 3");
    check(win32_run_exe((void *)entry_call_cxx_throw, "test-throw.exe") == 3,
          "_CxxThrowException unwinds run with exit code 3");

    /* 6. Run synthetic PE32+ in-process */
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
            int rc = win32_run_exe(ld.entry, "synth-crteh.exe");
            check(rc == 37, "synthetic PE32+ exited with 37");
            pe_unload(&ld);
        }
        free(pe_buf);
    }

    /* 7. Optional external PE32+ strict bind check (e.g. pinned 7za.exe; NEVER executed) */
    if (argc == 2) {
        FILE *f = fopen(argv[1], "rb");
        check(f != NULL, "open external PE32+");
        if (f) {
            fseek(f, 0, SEEK_END);
            long sz = ftell(f);
            fseek(f, 0, SEEK_SET);
            uint8_t *buf = malloc((size_t)sz);
            check(buf != NULL && (long)fread(buf, 1, (size_t)sz, f) == sz, "read external PE32+");
            fclose(f);
            if (buf) {
                pe_image img;
                char err[256] = {0};
                check(pe_parse(&img, buf, (size_t)sz, err, sizeof err) == 0, "pe_parse external PE32+");
                pe_load_opts opts = {.lenient = 0, .resolve = win32_resolve, .unimplemented_stub = win32_unimplemented_stub()};
                pe_loaded ld;
                memset(&ld, 0, sizeof ld);
                check(pe_load(&img, &opts, &ld, err, sizeof err) == 0, "strict pe_load external PE32+");
                if (ld.base) {
                    printf("external PE32+: %ld imports bound, %ld unresolved (strict); not executed\n",
                           ld.imports_bound, ld.imports_unresolved);
                    check(ld.imports_bound == 145, "external PE32+ 145 imports bound");
                    check(ld.imports_unresolved == 0, "external PE32+ 0 unresolved");
                    pe_unload(&ld);
                }
                free(buf);
            }
        }
    }

    printf("test_win32_msvcrt_crt_eh: %d checks, %d failures\n", g_checks, g_fails);
    return g_fails ? 1 : 0;
}
