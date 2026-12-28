/* SPDX-License-Identifier: MPL-2.0 */
/* Unit and synthetic PE32+ tests for KERNEL32 GetLargePageMinimum,
 * GetProcessTimes, GetModuleFileNameW, FormatMessageW, LoadLibraryW, and
 * FreeLibrary in wcos-peload. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pe.h"
#include "win32.h"

#define WINAPI __attribute__((ms_abi))
typedef uint32_t DWORD;
typedef int BOOL;
typedef void *HANDLE;

typedef struct {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
} TEST_FILETIME;

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond, msg)                                                                   \
    do {                                                                                   \
        g_checks++;                                                                        \
        if (!(cond)) {                                                                     \
            fprintf(stderr, "FAIL line %d: %s\n", __LINE__, (msg));                        \
            g_failures++;                                                                  \
        }                                                                                  \
    } while (0)

typedef DWORD(WINAPI *fn_GetLastError)(void);
typedef void(WINAPI *fn_SetLastError)(DWORD);
typedef HANDLE(WINAPI *fn_GetCurrentProcess)(void);
typedef HANDLE(WINAPI *fn_LocalFree)(HANDLE);
typedef HANDLE(WINAPI *fn_GetModuleHandleA)(const char *);
typedef HANDLE(WINAPI *fn_GetModuleHandleW)(const uint16_t *);
typedef void *(WINAPI *fn_GetProcAddress)(HANDLE, const char *);
typedef size_t(WINAPI *fn_GetLargePageMinimum)(void);
typedef BOOL(WINAPI *fn_GetProcessTimes)(HANDLE, TEST_FILETIME *, TEST_FILETIME *, TEST_FILETIME *, TEST_FILETIME *);
typedef DWORD(WINAPI *fn_GetModuleFileNameW)(HANDLE, uint16_t *, DWORD);
typedef DWORD(WINAPI *fn_FormatMessageW)(DWORD, const void *, DWORD, DWORD, uint16_t *, DWORD, void *);
typedef HANDLE(WINAPI *fn_LoadLibraryW)(const uint16_t *);
typedef BOOL(WINAPI *fn_FreeLibrary)(HANDLE);

static size_t wlen16(const uint16_t *s)
{
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

static int weq_ascii(const uint16_t *w, const char *a)
{
    size_t i = 0;
    while (a[i]) {
        if (w[i] != (uint16_t)(unsigned char)a[i]) return 0;
        i++;
    }
    return w[i] == 0;
}

static void ascii_to_w16(const char *a, uint16_t *w, size_t cap)
{
    size_t i = 0;
    while (a[i] && i + 1 < cap) {
        w[i] = (uint16_t)(unsigned char)a[i];
        i++;
    }
    w[i] = 0;
}

static uint64_t ft_to_u64(TEST_FILETIME ft)
{
    return ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
}

static void test_resolution(void)
{
    static const char *const names[] = {
        "GetLargePageMinimum",
        "GetProcessTimes",
        "GetModuleFileNameW",
        "FormatMessageW",
        "LoadLibraryW",
        "FreeLibrary",
    };
    fn_GetModuleHandleA get_mod = (fn_GetModuleHandleA)win32_resolve("kernel32.dll", "GetModuleHandleA", 0, 0);
    fn_GetProcAddress get_proc = (fn_GetProcAddress)win32_resolve("kernel32.dll", "GetProcAddress", 0, 0);
    CHECK(get_mod != NULL && get_proc != NULL, "GetModuleHandleA and GetProcAddress resolve");
    if (!get_mod || !get_proc) return;
    HANDLE hk = get_mod("KERNEL32.DLL");
    CHECK(hk != NULL, "GetModuleHandleA(KERNEL32.DLL) succeeds");
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        void *f1 = win32_resolve("kernel32.dll", names[i], 0, 0);
        void *f2 = win32_resolve("KERNEL32.DLL", names[i], 0, 0);
        void *f3 = get_proc(hk, names[i]);
        void *f4 = win32_resolve("msvcrt.dll", names[i], 0, 0);
        CHECK(f1 != NULL, "resolve kernel32 export");
        CHECK(f1 == f2 && f1 == f3, "case-insensitive and GetProcAddress match");
        CHECK(f4 == NULL, "not exported from msvcrt.dll");
    }
}

static void test_large_page_and_process_times(void)
{
    fn_GetLastError get_err = (fn_GetLastError)win32_resolve("kernel32.dll", "GetLastError", 0, 0);
    fn_SetLastError set_err = (fn_SetLastError)win32_resolve("kernel32.dll", "SetLastError", 0, 0);
    fn_GetCurrentProcess get_cur = (fn_GetCurrentProcess)win32_resolve("kernel32.dll", "GetCurrentProcess", 0, 0);
    fn_GetLargePageMinimum get_lp = (fn_GetLargePageMinimum)win32_resolve("kernel32.dll", "GetLargePageMinimum", 0, 0);
    fn_GetProcessTimes get_pt = (fn_GetProcessTimes)win32_resolve("kernel32.dll", "GetProcessTimes", 0, 0);
    CHECK(get_lp != NULL && get_pt != NULL, "GetLargePageMinimum and GetProcessTimes resolve");
    if (!get_lp || !get_pt) return;

    CHECK(get_lp() == 0, "GetLargePageMinimum reports 0 when large pages are unsupported");

    TEST_FILETIME c1 = {0}, e1 = {1, 1}, k1 = {0}, u1 = {0};
    HANDLE cur = get_cur();
    set_err(0);
    CHECK(get_pt((HANDLE)(uintptr_t)0x1234, &c1, &e1, &k1, &u1) == 0, "invalid process handle fails");
    CHECK(get_err() == 6u, "invalid process handle sets ERROR_INVALID_HANDLE");

    set_err(0);
    CHECK(get_pt(cur, NULL, &e1, &k1, &u1) == 0 && get_err() == 87u, "NULL creation ptr fails");
    set_err(0);
    CHECK(get_pt(cur, &c1, NULL, &k1, &u1) == 0 && get_err() == 87u, "NULL exit ptr fails");
    set_err(0);
    CHECK(get_pt(cur, &c1, &e1, NULL, &u1) == 0 && get_err() == 87u, "NULL kernel ptr fails");
    set_err(0);
    CHECK(get_pt(cur, &c1, &e1, &k1, NULL) == 0 && get_err() == 87u, "NULL user ptr fails");

    CHECK(get_pt(cur, &c1, &e1, &k1, &u1) == 1, "GetProcessTimes succeeds for current process");
    /* 2020-01-01 in FILETIME is ~132223104000000000 ticks */
    CHECK(ft_to_u64(c1) > UINT64_C(132223104000000000), "creation time is plausible UTC FILETIME");
    CHECK(ft_to_u64(e1) == 0, "exit time is zero for running process");

    volatile uint64_t sink = 0;
    for (uint64_t i = 0; i < 2000000ULL; i++) sink += i;
    (void)sink;

    TEST_FILETIME c2 = {0}, e2 = {0}, k2 = {0}, u2 = {0};
    CHECK(get_pt(cur, &c2, &e2, &k2, &u2) == 1, "second GetProcessTimes succeeds");
    CHECK(ft_to_u64(c2) == ft_to_u64(c1), "creation time stays stable");
    CHECK(ft_to_u64(k2) >= ft_to_u64(k1), "kernel time is monotonic");
    CHECK(ft_to_u64(u2) >= ft_to_u64(u1), "user time is monotonic");
}

static void test_module_filename_and_load_free(void)
{
    fn_GetLastError get_err = (fn_GetLastError)win32_resolve("kernel32.dll", "GetLastError", 0, 0);
    fn_SetLastError set_err = (fn_SetLastError)win32_resolve("kernel32.dll", "SetLastError", 0, 0);
    fn_GetModuleHandleA get_mod = (fn_GetModuleHandleA)win32_resolve("kernel32.dll", "GetModuleHandleA", 0, 0);
    fn_GetProcAddress get_proc = (fn_GetProcAddress)win32_resolve("kernel32.dll", "GetProcAddress", 0, 0);
    fn_GetModuleFileNameW get_mfn = (fn_GetModuleFileNameW)win32_resolve("kernel32.dll", "GetModuleFileNameW", 0, 0);
    fn_LoadLibraryW load_lib = (fn_LoadLibraryW)win32_resolve("kernel32.dll", "LoadLibraryW", 0, 0);
    fn_FreeLibrary free_lib = (fn_FreeLibrary)win32_resolve("kernel32.dll", "FreeLibrary", 0, 0);
    CHECK(get_mfn && load_lib && free_lib, "module APIs resolve");
    if (!get_mfn || !load_lib || !free_lib) return;

    uint16_t buf[512];
    memset(buf, 0xAB, sizeof buf);
    DWORD n = get_mfn(NULL, buf, 512);
    CHECK(n > 0 && n < 512 && wlen16(buf) == n, "GetModuleFileNameW(NULL) returns non-empty path");

    uint16_t self_buf[512];
    HANDLE hself = get_mod(NULL);
    DWORD n2 = get_mfn(hself, self_buf, 512);
    CHECK(n2 == n && memcmp(buf, self_buf, (n + 1) * sizeof(uint16_t)) == 0, "WIN32_HMOD_SELF matches NULL");

    HANDLE hk = get_mod("kernel32.dll");
    DWORD nk = get_mfn(hk, buf, 512);
    CHECK(nk == strlen("C:\\Windows\\System32\\kernel32.dll"), "kernel32 module filename length");
    CHECK(weq_ascii(buf, "C:\\Windows\\System32\\kernel32.dll"), "kernel32 module filename text");

    /* Truncation + guard check */
    uint16_t small[12];
    for (size_t i = 0; i < 12; i++) small[i] = 0x5A5Au;
    set_err(0);
    DWORD nt = get_mfn(hk, small, 8);
    CHECK(nt == 8u, "truncated GetModuleFileNameW returns nSize");
    CHECK(get_err() == 122u, "truncated GetModuleFileNameW sets ERROR_INSUFFICIENT_BUFFER");
    CHECK(small[7] == 0, "truncated buffer is NUL-terminated");
    CHECK(weq_ascii(small, "C:\\Wind"), "truncated prefix matches");
    CHECK(small[8] == 0x5A5Au && small[11] == 0x5A5Au, "guard words after nSize untouched");

    set_err(0);
    CHECK(get_mfn(hk, NULL, 16) == 0 && get_err() == 87u, "NULL buffer fails with ERROR_INVALID_PARAMETER");
    set_err(0);
    CHECK(get_mfn(hk, small, 0) == 0 && get_err() == 122u, "zero size fails with ERROR_INSUFFICIENT_BUFFER");
    set_err(0);
    CHECK(get_mfn((HANDLE)(uintptr_t)0x9999, buf, 512) == 0 && get_err() == 126u, "unknown module fails");

    /* LoadLibraryW / FreeLibrary */
    uint16_t wname[128];
    ascii_to_w16("KERNEL32.DLL", wname, 128);
    HANDLE h1 = load_lib(wname);
    CHECK(h1 == hk, "LoadLibraryW(KERNEL32.DLL) returns kernel32 handle");

    ascii_to_w16("C:\\Windows\\System32\\msvcrt", wname, 128);
    HANDLE hm = load_lib(wname);
    CHECK(hm == get_mod("msvcrt.dll") && hm != NULL, "LoadLibraryW strips Windows path and accepts stem");
    CHECK(get_proc(hm, "strlen") != NULL, "GetProcAddress works on LoadLibraryW handle");

    ascii_to_w16("/usr/lib/user32.dll", wname, 128);
    HANDLE hu = load_lib(wname);
    CHECK(hu == get_mod("user32.dll") && hu != NULL, "LoadLibraryW strips POSIX path");

    set_err(0);
    CHECK(load_lib(NULL) == NULL && get_err() == 87u, "LoadLibraryW(NULL) fails with ERROR_INVALID_PARAMETER");
    wname[0] = 0;
    set_err(0);
    CHECK(load_lib(wname) == NULL && get_err() == 87u, "LoadLibraryW(empty) fails with ERROR_INVALID_PARAMETER");

    ascii_to_w16("7z.dll", wname, 128);
    set_err(0);
    CHECK(load_lib(wname) == NULL && get_err() == 126u, "LoadLibraryW(unknown) fails with ERROR_MOD_NOT_FOUND");

    ascii_to_w16("C:\\Windows\\", wname, 128);
    set_err(0);
    CHECK(load_lib(wname) == NULL && get_err() == 126u, "LoadLibraryW(trailing slash) fails with ERROR_MOD_NOT_FOUND");

    wname[0] = 0x00E9u; wname[1] = 0;
    set_err(0);
    CHECK(load_lib(wname) == NULL && get_err() == 126u, "LoadLibraryW(non-ASCII) fails with ERROR_MOD_NOT_FOUND");

    CHECK(free_lib(h1) == 1, "FreeLibrary succeeds on kernel32");
    CHECK(free_lib(hm) == 1, "FreeLibrary succeeds on msvcrt");
    CHECK(free_lib(hu) == 1, "FreeLibrary succeeds on user32");

    set_err(0);
    CHECK(free_lib(NULL) == 0 && get_err() == 6u, "FreeLibrary(NULL) fails with ERROR_INVALID_HANDLE");
    set_err(0);
    CHECK(free_lib(hself) == 0 && get_err() == 6u, "FreeLibrary(self) fails with ERROR_INVALID_HANDLE");
    set_err(0);
    CHECK(free_lib((HANDLE)(uintptr_t)0x9999) == 0 && get_err() == 6u, "FreeLibrary(bogus) fails with ERROR_INVALID_HANDLE");
}

static void test_format_message(void)
{
    fn_GetLastError get_err = (fn_GetLastError)win32_resolve("kernel32.dll", "GetLastError", 0, 0);
    fn_SetLastError set_err = (fn_SetLastError)win32_resolve("kernel32.dll", "SetLastError", 0, 0);
    fn_LocalFree local_free = (fn_LocalFree)win32_resolve("kernel32.dll", "LocalFree", 0, 0);
    fn_FormatMessageW fmt = (fn_FormatMessageW)win32_resolve("kernel32.dll", "FormatMessageW", 0, 0);
    CHECK(fmt && local_free, "FormatMessageW and LocalFree resolve");
    if (!fmt || !local_free) return;

    const DWORD FM_ALLOC = 0x0100u;
    const DWORD FM_NOINS = 0x0200u;
    const DWORD FM_STR   = 0x0400u;
    const DWORD FM_HMOD  = 0x0800u;
    const DWORD FM_SYS   = 0x1000u;
    const DWORD FM_ARR   = 0x2000u;
    const DWORD FM_MAXW  = 0x00FFu;

    /* System message into caller buffer */
    uint16_t buf[256];
    DWORD n = fmt(FM_SYS | FM_NOINS, NULL, 2u, 0, buf, 256, NULL);
    CHECK(n > 0 && weq_ascii(buf, "The system cannot find the file specified.\r\n"), "system error 2 with CRLF");

    n = fmt(FM_SYS | FM_NOINS | FM_MAXW, NULL, 5u, 0, buf, 256, NULL);
    CHECK(n > 0 && weq_ascii(buf, "Access is denied."), "system error 5 without CRLF when MAX_WIDTH set");

    /* Allocate buffer + LocalFree */
    uint16_t *alloc_buf = NULL;
    n = fmt(FM_ALLOC | FM_SYS | FM_NOINS, NULL, 87u, 0, (uint16_t *)&alloc_buf, 0, NULL);
    CHECK(n > 0 && alloc_buf != NULL, "ALLOCATE_BUFFER returns non-NULL pointer");
    if (alloc_buf) {
        CHECK(weq_ascii(alloc_buf, "The parameter is incorrect.\r\n"), "allocated error 87 text matches");
        CHECK(local_free(alloc_buf) == NULL, "LocalFree frees FormatMessageW buffer");
    }

    /* Unknown system message ID */
    alloc_buf = (uint16_t *)(uintptr_t)0x1234;
    set_err(0);
    CHECK(fmt(FM_ALLOC | FM_SYS | FM_NOINS, NULL, 0xDEAD0001u, 0, (uint16_t *)&alloc_buf, 0, NULL) == 0,
          "unknown system message fails");
    CHECK(get_err() == 317u, "unknown system message sets ERROR_MR_MID_NOT_FOUND");
    CHECK(alloc_buf == NULL, "ALLOCATE_BUFFER zeroes output pointer on failure");

    /* FROM_HMODULE unsupported -> ERROR_MR_MID_NOT_FOUND */
    set_err(0);
    CHECK(fmt(FM_HMOD | FM_NOINS, NULL, 1u, 0, buf, 256, NULL) == 0 && get_err() == 317u,
          "FROM_HMODULE returns ERROR_MR_MID_NOT_FOUND");

    /* FROM_STRING with IGNORE_INSERTS */
    uint16_t tmpl[128];
    ascii_to_w16("keep %1 literal", tmpl, 128);
    n = fmt(FM_STR | FM_NOINS, tmpl, 0, 0, buf, 256, NULL);
    CHECK(n == 15u && weq_ascii(buf, "keep %1 literal"), "FROM_STRING with IGNORE_INSERTS");

    /* FROM_STRING with ARGUMENT_ARRAY */
    uint16_t arg1[32];
    ascii_to_w16("7za", arg1, 32);
    uintptr_t args[5] = {(uintptr_t)arg1, 42u, (uintptr_t)(intptr_t)-7, 0x2au, 0x2au};
    ascii_to_w16("%1: u=%2!u! d=%3!d! x=%4!x! X=%5!X! %% %t%b%n%0ignored", tmpl, 128);
    n = fmt(FM_STR | FM_ARR, tmpl, 0, 0, buf, 256, args);
    CHECK(weq_ascii(buf, "7za: u=42 d=-7 x=2a X=2A % \t \r\n"), "FROM_STRING expands inserts and stops at %0");
    CHECK(n == wlen16(buf), "returned length matches expanded wide length");

    /* Error cases */
    set_err(0);
    CHECK(fmt(FM_SYS | FM_NOINS, NULL, 2u, 0, NULL, 256, NULL) == 0 && get_err() == 87u, "NULL lpBuffer fails");
    set_err(0);
    CHECK(fmt(FM_STR | FM_NOINS, NULL, 0, 0, buf, 256, NULL) == 0 && get_err() == 87u, "NULL lpSource fails");
    set_err(0);
    CHECK(fmt(0, NULL, 0, 0, buf, 256, NULL) == 0 && get_err() == 87u, "no source flag fails");
    set_err(0);
    CHECK(fmt(FM_SYS | FM_NOINS, NULL, 2u, 0, buf, 4, NULL) == 0 && get_err() == 122u, "small buffer fails");
    ascii_to_w16("need %1", tmpl, 128);
    set_err(0);
    CHECK(fmt(FM_STR, tmpl, 0, 0, buf, 256, NULL) == 0 && get_err() == 87u, "missing argument array fails");
}

/* ── Synthetic PE32+ builder exercising all 6 new KERNEL32 exports ───────── */
static void put16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static uint8_t *build_synthetic_pe(size_t *out_len)
{
    static const char *const k32_imps[] = {
        "GetLargePageMinimum",
        "GetProcessTimes",
        "GetModuleFileNameW",
        "FormatMessageW",
        "LoadLibraryW",
        "FreeLibrary",
        "GetCurrentProcess",
        "LocalFree",
        "GetProcAddress",
        "ExitProcess",
    };
    const size_t n_imp = sizeof k32_imps / sizeof k32_imps[0];
    const size_t img_size = 0x4000;
    uint8_t *buf = calloc(1, img_size);
    if (!buf) return NULL;

    /* DOS + PE32+ headers */
    buf[0] = 'M'; buf[1] = 'Z';
    put32(buf + 0x3c, 0x80);
    memcpy(buf + 0x80, "PE\0\0", 4);
    put16(buf + 0x84, 0x8664); /* AMD64 */
    put16(buf + 0x86, 2);      /* 2 sections: .text, .rdata */
    put16(buf + 0x94, 0xF0);   /* OptionalHeader size */
    put16(buf + 0x96, 0x0022); /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE */

    uint8_t *opt = buf + 0x98;
    put16(opt + 0x00, 0x020B);       /* PE32+ */
    put32(opt + 0x10, 0x1000);       /* AddressOfEntryPoint */
    put64(opt + 0x18, 0x140000000ULL);
    put32(opt + 0x20, 0x1000);       /* SectionAlignment */
    put32(opt + 0x24, 0x1000);       /* FileAlignment */
    put16(opt + 0x28, 6);            /* OS version */
    put16(opt + 0x30, 6);            /* Subsystem version */
    put32(opt + 0x38, (uint32_t)img_size);
    put32(opt + 0x3C, 0x1000);       /* SizeOfHeaders */
    put16(opt + 0x44, 3);            /* IMAGE_SUBSYSTEM_WINDOWS_CUI */
    put32(opt + 0x6C, 16);           /* NumberOfRvaAndSizes */
    put32(opt + 0x70 + 8 * 1, 0x2000); /* Import directory RVA */
    put32(opt + 0x70 + 8 * 1 + 4, 40); /* Import directory size */

    uint8_t *sec = opt + 0xF0;
    memcpy(sec, ".text\0\0\0", 8);
    put32(sec + 8, 0x1000); put32(sec + 12, 0x1000);
    put32(sec + 16, 0x1000); put32(sec + 20, 0x1000);
    put32(sec + 36, 0x60000020);
    sec += 40;
    memcpy(sec, ".rdata\0\0", 8);
    put32(sec + 8, 0x2000); put32(sec + 12, 0x2000);
    put32(sec + 16, 0x2000); put32(sec + 20, 0x2000);
    put32(sec + 36, 0xC0000040);

    /* .rdata layout at RVA 0x2000 */
    const uint32_t idt_rva = 0x2000;
    const uint32_t ilt_rva = 0x2040;
    const uint32_t iat_rva = 0x2100;
    const uint32_t dll_rva = 0x2200;
    const uint32_t hnt_rva = 0x2220;

    put32(buf + idt_rva + 0, ilt_rva);
    put32(buf + idt_rva + 12, dll_rva);
    put32(buf + idt_rva + 16, iat_rva);
    memcpy(buf + dll_rva, "kernel32.dll", 13);

    uint32_t cur_hnt = hnt_rva;
    for (size_t i = 0; i < n_imp; i++) {
        put64(buf + ilt_rva + i * 8, cur_hnt);
        put64(buf + iat_rva + i * 8, cur_hnt);
        size_t slen = strlen(k32_imps[i]);
        put16(buf + cur_hnt, 0);
        memcpy(buf + cur_hnt + 2, k32_imps[i], slen + 1);
        cur_hnt = (cur_hnt + 2 + (uint32_t)slen + 2) & ~1u;
    }

    /* Constants in .rdata at 0x2600.. */
    const uint32_t w_k32_rva = 0x2600;
    const uint32_t s_getver_rva = 0x2640;
    const uint32_t ft_rva = 0x2700;       /* 4 * 8 bytes */
    const uint32_t mfn_rva = 0x2740;      /* 256 * 2 bytes */
    const uint32_t fmbuf_ptr_rva = 0x2940; /* 8 bytes */
    ascii_to_w16("kernel32.dll", (uint16_t *)(buf + w_k32_rva), 32);
    memcpy(buf + s_getver_rva, "GetVersion", 11);

    /* Emit x86-64 code at 0x1000 */
    uint8_t *code = buf + 0x1000;
    size_t pc = 0;
#define EMIT(...) do { const uint8_t b[] = {__VA_ARGS__}; memcpy(code + pc, b, sizeof b); pc += sizeof b; } while (0)
#define CALL_IAT(idx) do {                                                                 \
        uint32_t disp = (iat_rva + (uint32_t)(idx) * 8u) - (0x1000u + (uint32_t)pc + 6u);  \
        EMIT(0xFF, 0x15, (uint8_t)(disp), (uint8_t)(disp >> 8), (uint8_t)(disp >> 16), (uint8_t)(disp >> 24)); \
    } while (0)
#define LEA_RIP(reg_modrm, target_rva) do {                                                \
        uint32_t disp = (uint32_t)(target_rva) - (0x1000u + (uint32_t)pc + 7u);            \
        EMIT(0x48, 0x8D, (reg_modrm), (uint8_t)(disp), (uint8_t)(disp >> 8), (uint8_t)(disp >> 16), (uint8_t)(disp >> 24)); \
    } while (0)
#define LEA_RIP_R(rex, reg_modrm, target_rva) do {                                         \
        uint32_t disp = (uint32_t)(target_rva) - (0x1000u + (uint32_t)pc + 7u);            \
        EMIT((rex), 0x8D, (reg_modrm), (uint8_t)(disp), (uint8_t)(disp >> 8), (uint8_t)(disp >> 16), (uint8_t)(disp >> 24)); \
    } while (0)

    /* sub rsp, 0x58 (aligns stack to 16 mod 16 before calls + shadow + 3 stack args) */
    EMIT(0x48, 0x83, 0xEC, 0x58);

    /* 1. GetLargePageMinimum() == 0 */
    CALL_IAT(0);
    EMIT(0x48, 0x85, 0xC0);       /* test rax, rax */
    EMIT(0x0F, 0x85); size_t j1 = pc; EMIT(0, 0, 0, 0);

    /* 2. GetCurrentProcess() -> rcx, then GetProcessTimes(rcx, ft+0, ft+8, ft+16, ft+24) */
    CALL_IAT(6);
    EMIT(0x48, 0x89, 0xC1);       /* mov rcx, rax */
    LEA_RIP(0x15, ft_rva);        /* lea rdx, [rip+ft] */
    LEA_RIP_R(0x4C, 0x05, ft_rva + 8);  /* lea r8, [rip+ft+8] */
    LEA_RIP_R(0x4C, 0x0D, ft_rva + 16); /* lea r9, [rip+ft+16] */
    LEA_RIP(0x05, ft_rva + 24);   /* lea rax, [rip+ft+24] */
    EMIT(0x48, 0x89, 0x44, 0x24, 0x20); /* mov [rsp+0x20], rax */
    CALL_IAT(1);
    EMIT(0x85, 0xC0);             /* test eax, eax */
    EMIT(0x0F, 0x84); size_t j2 = pc; EMIT(0, 0, 0, 0);

    /* 3. GetModuleFileNameW(NULL, mfn, 256) > 0 */
    EMIT(0x31, 0xC9);             /* xor ecx, ecx */
    LEA_RIP(0x15, mfn_rva);       /* lea rdx, [rip+mfn] */
    EMIT(0x41, 0xB8, 0x00, 0x01, 0x00, 0x00); /* mov r8d, 256 */
    CALL_IAT(2);
    EMIT(0x85, 0xC0);
    EMIT(0x0F, 0x84); size_t j3 = pc; EMIT(0, 0, 0, 0);

    /* 4. FormatMessageW(0x1300, NULL, 2, 0, &fmbuf_ptr, 0, NULL) > 0 */
    EMIT(0xB9, 0x00, 0x13, 0x00, 0x00); /* mov ecx, 0x1300 (ALLOC|NOINS|SYS) */
    EMIT(0x31, 0xD2);                   /* xor edx, edx */
    EMIT(0x41, 0xB8, 0x02, 0x00, 0x00, 0x00); /* mov r8d, 2 */
    EMIT(0x45, 0x31, 0xC9);             /* xor r9d, r9d */
    LEA_RIP(0x05, fmbuf_ptr_rva);       /* lea rax, [rip+fmbuf_ptr] */
    EMIT(0x48, 0x89, 0x44, 0x24, 0x20); /* [rsp+0x20] = &fmbuf_ptr */
    EMIT(0x48, 0xC7, 0x44, 0x24, 0x28, 0, 0, 0, 0); /* [rsp+0x28] = 0 */
    EMIT(0x48, 0xC7, 0x44, 0x24, 0x30, 0, 0, 0, 0); /* [rsp+0x30] = NULL */
    CALL_IAT(3);
    EMIT(0x85, 0xC0);
    EMIT(0x0F, 0x84); size_t j4 = pc; EMIT(0, 0, 0, 0);

    /* LocalFree(*fmbuf_ptr) */
    LEA_RIP(0x05, fmbuf_ptr_rva);
    EMIT(0x48, 0x8B, 0x08);       /* mov rcx, [rax] */
    CALL_IAT(7);

    /* 5. LoadLibraryW(L"kernel32.dll") -> rbx, GetProcAddress(rbx, "GetVersion") != NULL, FreeLibrary(rbx) == 1 */
    LEA_RIP(0x0D, w_k32_rva);     /* lea rcx, [rip+w_k32] */
    CALL_IAT(4);
    EMIT(0x48, 0x85, 0xC0);
    EMIT(0x0F, 0x84); size_t j5 = pc; EMIT(0, 0, 0, 0);
    EMIT(0x48, 0x89, 0x44, 0x24, 0x40); /* save handle at [rsp+0x40] */
    EMIT(0x48, 0x89, 0xC1);             /* mov rcx, rax */
    LEA_RIP(0x15, s_getver_rva);        /* lea rdx, [rip+"GetVersion"] */
    CALL_IAT(8);
    EMIT(0x48, 0x85, 0xC0);
    EMIT(0x0F, 0x84); size_t j6 = pc; EMIT(0, 0, 0, 0);
    EMIT(0x48, 0x8B, 0x4C, 0x24, 0x40); /* mov rcx, [rsp+0x40] */
    CALL_IAT(5);
    EMIT(0x85, 0xC0);
    EMIT(0x0F, 0x84); size_t j7 = pc; EMIT(0, 0, 0, 0);

    /* Success: ExitProcess(29) */
    EMIT(0xB9, 29, 0, 0, 0);
    CALL_IAT(9);

    size_t fail_pc = pc;
    EMIT(0xB9, 99, 0, 0, 0);
    CALL_IAT(9);

    size_t jmps[] = {j1, j2, j3, j4, j5, j6, j7};
    for (size_t i = 0; i < sizeof jmps / sizeof jmps[0]; i++) {
        uint32_t rel = (uint32_t)(fail_pc - (jmps[i] + 4));
        put32(code + jmps[i], rel);
    }

#undef EMIT
#undef CALL_IAT
#undef LEA_RIP
#undef LEA_RIP_R

    *out_len = img_size;
    return buf;
}

static void test_synthetic_pe_run(void)
{
    size_t len = 0;
    uint8_t *buf = build_synthetic_pe(&len);
    CHECK(buf != NULL, "synthetic PE built");
    if (!buf) return;

    pe_image img;
    char err[256] = {0};
    CHECK(pe_parse(&img, buf, len, err, sizeof err) == 0, "synthetic PE parses");
    pe_load_opts opts = {.resolve = win32_resolve, .unimplemented_stub = win32_unimplemented_stub()};
    pe_loaded ld;
    CHECK(pe_load(&img, &opts, &ld, err, sizeof err) == 0, "synthetic PE loads cleanly");
    if (ld.base) {
        int rc = win32_run_exe(ld.entry, "/tmp/wcos-synthetic-modproc.exe --flag");
        CHECK(rc == 29, "synthetic PE exercises all 6 KERNEL32 exports and exits 29");
        pe_unload(&ld);
    }
    free(buf);
}

static void test_external_pe(const char *path)
{
    FILE *f = fopen(path, "rb");
    CHECK(f != NULL, "open external PE");
    if (!f) return;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    CHECK(sz > 0, "external PE non-empty");
    uint8_t *buf = malloc((size_t)sz);
    CHECK(buf != NULL, "alloc external PE");
    if (!buf) { fclose(f); return; }
    CHECK(fread(buf, 1, (size_t)sz, f) == (size_t)sz, "read external PE");
    fclose(f);

    pe_image img;
    char err[256] = {0};
    CHECK(pe_parse(&img, buf, (size_t)sz, err, sizeof err) == 0, "parse external PE");
    pe_load_opts opts = {.lenient = 1, .resolve = win32_resolve, .unimplemented_stub = win32_unimplemented_stub()};
    pe_loaded ld;
    CHECK(pe_load(&img, &opts, &ld, err, sizeof err) == 0, "lenient load external PE");
    if (ld.base) {
        printf("external PE32+: %ld imports bound, %ld unresolved; not executed\n",
               ld.imports_bound, ld.imports_unresolved);
        CHECK(ld.imports_bound == 145, "7za total imports bound == 145");
        CHECK(ld.imports_unresolved == 16, "7za unresolved imports == 16");
        pe_unload(&ld);
    }
    free(buf);
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--emit") == 0) {
        size_t len = 0;
        uint8_t *buf = build_synthetic_pe(&len);
        if (!buf) return 2;
        FILE *f = fopen(argv[2], "wb");
        if (!f) { free(buf); return 2; }
        int ok = (fwrite(buf, 1, len, f) == len);
        fclose(f);
        free(buf);
        return ok ? 0 : 2;
    }

    test_resolution();
    test_large_page_and_process_times();
    test_module_filename_and_load_free();
    test_format_message();
    test_synthetic_pe_run();
    if (argc == 2) test_external_pe(argv[1]);

    printf("test_win32_kernel32_module_proc: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
