/* SPDX-License-Identifier: MPL-2.0 */
/* Clean-room sanitized unit and synthetic PE32+ tests for the minimal per-thread
 * TEB that the loader exposes through the GS segment base. x64 PE code reads
 * the documented NT_TIB fields StackBase (gs:0x08), StackLimit (gs:0x10) and
 * Self (gs:0x30); the stack-probe helper in pinned archivers needs StackLimit. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "pe.h"
#include "win32.h"

#ifndef ARCH_GET_GS
#define ARCH_GET_GS 0x1004
#endif

#define WINAPI __attribute__((ms_abi))
typedef uint32_t DWORD;
typedef unsigned (WINAPI *thread_fn)(void *);
typedef uintptr_t (WINAPI *fn_beginthreadex)(void *, unsigned, thread_fn, void *, unsigned, unsigned *);
typedef DWORD (WINAPI *fn_WaitForSingleObject)(void *, DWORD);
typedef int (WINAPI *fn_CloseHandle)(void *);
typedef DWORD (WINAPI *fn_GetCurrentThreadId)(void);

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

/* GS-relative reads go through inline asm so sanitizers never instrument them. */
static uintptr_t gs_read(unsigned off)
{
    uintptr_t v;
    switch (off) {
    case 0x08: __asm__ volatile("movq %%gs:0x08, %0" : "=r"(v)); break;
    case 0x10: __asm__ volatile("movq %%gs:0x10, %0" : "=r"(v)); break;
    case 0x30: __asm__ volatile("movq %%gs:0x30, %0" : "=r"(v)); break;
    case 0x48: __asm__ volatile("movq %%gs:0x48, %0" : "=r"(v)); break;
    case 0x60: __asm__ volatile("movq %%gs:0x60, %0" : "=r"(v)); break;
    default: v = 0; break;
    }
    return v;
}

static unsigned long gs_base(void)
{
    unsigned long base = 1;
    if (syscall(SYS_arch_prctl, ARCH_GET_GS, &base) != 0) return 1;
    return base;
}

static fn_beginthreadex p_begin;
static fn_WaitForSingleObject p_wait;
static fn_CloseHandle p_close;
static fn_GetCurrentThreadId p_tid;

static uintptr_t g_main_self;
static volatile int g_thread_ok, g_thread_ran;

static int teb_fields_sane(void)
{
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
    uintptr_t base = gs_read(0x08), limit = gs_read(0x10), self = gs_read(0x30);
    int ok = 1;
    ok &= self != 0 && self == (uintptr_t)gs_base();
    ok &= base > sp;
    ok &= limit < base && (limit & 0xfffu) == 0;
    /* StackLimit is the stack floor, well below the current frame. */
    ok &= limit <= sp && sp - limit >= 0x10000u;
    ok &= gs_read(0x60) != 0;
    ok &= gs_read(0x48) == (uintptr_t)p_tid();
    return ok;
}

/* Emulates the guest stack-probe helper: if the target is below StackLimit
 * it stores a zero byte at every page from StackLimit down to the target.
 * With StackLimit at the page of an outer frame (the old behaviour) those
 * stores landed inside live frames; with StackLimit at the stack floor an
 * in-range target never probes. */
static __attribute__((noinline)) void guest_probe_emulation(size_t bytes)
{
    uintptr_t target = ((uintptr_t)__builtin_frame_address(0) - bytes) & ~(uintptr_t)0xfffu;
    uintptr_t r11 = gs_read(0x10);
    if (target >= r11) return;
    do {
        r11 -= 0x1000u;
        *(volatile uint8_t *)r11 = 0;
    } while (r11 != target);
}

static __attribute__((noinline)) int probe_spares_live_frames(void)
{
    volatile uint8_t live[3 * 0x1000];
    for (size_t i = 0; i < sizeof live; i++) live[i] = 0xa5;
    guest_probe_emulation(0x3000u);
    for (size_t i = 0; i < sizeof live; i++)
        if (live[i] != 0xa5) return 0;
    return 1;
}

static unsigned WINAPI thread_body(void *arg)
{
    (void)arg;
    g_thread_ran = 1;
    g_thread_ok = teb_fields_sane() && gs_read(0x30) != g_main_self && probe_spares_live_frames();
    return 0;
}

static DWORD WINAPI host_entry(void)
{
    check(teb_fields_sane(), "main-thread TEB: Self/StackBase/StackLimit/PEB/ClientId");
    check(probe_spares_live_frames(), "stack probe below the entry frame leaves live frames intact");
    g_main_self = gs_read(0x30);
    unsigned tid = 0;
    uintptr_t h = p_begin(NULL, 0, thread_body, NULL, 0, &tid);
    check(h != 0, "_beginthreadex succeeds");
    if (h) {
        check(p_wait((void *)h, 0xffffffffu) == 0, "worker joins");
        p_close((void *)h);
    }
    check(g_thread_ran, "worker thread ran");
    check(g_thread_ok, "worker thread has its own sane TEB");
    check(gs_read(0x30) == g_main_self, "main TEB unchanged after worker exit");
    return 5;
}

static void put16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static void emit(uint8_t *code, size_t *k, const uint8_t *bytes, size_t n)
{
    memcpy(code + *k, bytes, n);
    *k += n;
}

/* Synthetic PE32+ whose entry reads gs:0x30/0x08/0x10, walks a 256 KiB
 * page-by-page stack probe down from StackLimit, uses that stack, and exits 42
 * (99 on a failed check) through KERNEL32!ExitProcess. */
static int build_synthetic_pe(uint8_t **out_buf, size_t *out_len)
{
    const size_t file_size = 0x800;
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
    put32(opt + 112 + 12, 40);
    uint8_t *s0 = opt + 0xF0;
    memcpy(s0, ".text", 5);
    put32(s0 + 8, 0x200); put32(s0 + 12, 0x1000); put32(s0 + 16, 0x200); put32(s0 + 20, 0x200);
    put32(s0 + 36, 0x60000020);
    uint8_t *s1 = s0 + 40;
    memcpy(s1, ".rdata", 6);
    put32(s1 + 8, 0x200); put32(s1 + 12, 0x2000); put32(s1 + 16, 0x200); put32(s1 + 20, 0x400);
    put32(s1 + 36, 0xC0000040);

    uint8_t *rd = img + 0x400;
    put32(rd + 0, 0x2040); put32(rd + 12, 0x2080); put32(rd + 16, 0x2060);
    put64(rd + 0x40, 0x20A0);
    put64(rd + 0x60, 0x20A0);
    memcpy(rd + 0x80, "KERNEL32.dll", 13);
    memcpy(rd + 0xA2, "ExitProcess", 12);

    uint8_t *code = img + 0x200;
    size_t k = 0;
    static const uint8_t prologue[] = {
        0x53,                                     /* push rbx */
        0x48, 0x83, 0xEC, 0x20,                   /* sub rsp, 0x20 */
        0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0, 0, 0, /* mov rax, gs:[0x30] */
        0x65, 0x48, 0x8B, 0x0C, 0x25, 0x10, 0, 0, 0, /* mov rcx, gs:[0x10] */
        0x65, 0x48, 0x8B, 0x14, 0x25, 0x08, 0, 0, 0, /* mov rdx, gs:[0x08] */
        0x48, 0x8B, 0x18,                         /* mov rbx, [rax] (TEB readable) */
    };
    emit(code, &k, prologue, sizeof prologue);
    static const uint8_t t1[] = { 0x48, 0x85, 0xC0, 0x0F, 0x84 }; /* test rax,rax; jz rel32 */
    emit(code, &k, t1, sizeof t1); size_t jz = k; k += 4;
    static const uint8_t t2[] = { 0x48, 0x39, 0xD4, 0x0F, 0x83 }; /* cmp rsp,rdx; jae rel32 */
    emit(code, &k, t2, sizeof t2); size_t jae = k; k += 4;
    static const uint8_t probe_setup[] = {
        0x4C, 0x8D, 0x94, 0x24, 0x00, 0x00, 0xFC, 0xFF, /* lea r10, [rsp-0x40000] */
        0x49, 0x89, 0xCB,                               /* mov r11, rcx */
    };
    emit(code, &k, probe_setup, sizeof probe_setup);
    size_t loop = k;
    static const uint8_t l1[] = { 0x4D, 0x39, 0xD3, 0x76 }; /* cmp r11,r10; jbe done */
    emit(code, &k, l1, sizeof l1); size_t jbe = k++;
    static const uint8_t l2[] = {
        0x49, 0x81, 0xEB, 0x00, 0x10, 0x00, 0x00, /* sub r11, 0x1000 */
        0x41, 0xF6, 0x03, 0x00,                   /* test byte [r11], 0 */
        0xEB,                                     /* jmp loop */
    };
    emit(code, &k, l2, sizeof l2);
    code[k] = (uint8_t)(loop - (k + 1)); k++;
    code[jbe] = (uint8_t)(k - (jbe + 1));
    static const uint8_t use[] = {
        0x48, 0x81, 0xEC, 0x00, 0x00, 0x04, 0x00,             /* sub rsp, 0x40000 */
        0x48, 0xC7, 0x04, 0x24, 0x01, 0x00, 0x00, 0x00,       /* mov qword [rsp], 1 */
        0x48, 0x81, 0xC4, 0x00, 0x00, 0x04, 0x00,             /* add rsp, 0x40000 */
        0xB9, 42, 0, 0, 0,                                    /* mov ecx, 42 */
        0xFF, 0x15,                                           /* call [ExitProcess] */
    };
    emit(code, &k, use, sizeof use);
    put32(code + k, (uint32_t)(0x2060 - (0x1000 + k + 4))); k += 4;
    size_t fail = k;
    put32(code + jz, (uint32_t)(fail - (jz + 4)));
    put32(code + jae, (uint32_t)(fail - (jae + 4)));
    static const uint8_t f[] = { 0xB9, 99, 0, 0, 0, 0xFF, 0x15 };
    emit(code, &k, f, sizeof f);
    put32(code + k, (uint32_t)(0x2060 - (0x1000 + k + 4))); k += 4;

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
        FILE *fp = fopen(argv[2], "wb");
        if (!fp) { free(buf); return 3; }
        size_t wrote = fwrite(buf, 1, len, fp);
        fclose(fp);
        free(buf);
        return wrote == len ? 0 : 4;
    }

    p_begin = (fn_beginthreadex)win32_resolve("msvcrt.dll", "_beginthreadex", 0, 0);
    p_wait = (fn_WaitForSingleObject)win32_resolve("kernel32.dll", "WaitForSingleObject", 0, 0);
    p_close = (fn_CloseHandle)win32_resolve("kernel32.dll", "CloseHandle", 0, 0);
    p_tid = (fn_GetCurrentThreadId)win32_resolve("kernel32.dll", "GetCurrentThreadId", 0, 0);
    check(p_begin && p_wait && p_close && p_tid, "resolve thread helpers");
    if (g_fails) { printf("%d checks, %d failures\n", g_checks, g_fails); return 1; }

    check(gs_base() == 0, "GS base is 0 before running an EXE");
    for (int round = 0; round < 2; round++) {
        int rc = win32_run_exe((void *)host_entry, "teb-test");
        check(rc == 5, "host entry returns 5 through win32_run_exe");
        check(gs_base() == 0, "GS base restored to 0 after the EXE returns");
    }

    uint8_t *buf = NULL;
    size_t len = 0;
    check(build_synthetic_pe(&buf, &len) == 0 && len == 0x800, "synthetic PE builds");
    free(buf);

    printf("%d checks, %d failures\n", g_checks, g_fails);
    return g_fails ? 1 : 0;
}
