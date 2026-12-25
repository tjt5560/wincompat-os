/* SPDX-License-Identifier: MPL-2.0 */
/* Unit + robustness tests for the WCOS PE parser/loader.
 * Usage: test_pe <fixtures/bin dir> */
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures, checks;
#define CHECK(c)                                                                     \
    do {                                                                             \
        checks++;                                                                    \
        if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } \
    } while (0)

static int is_safe_path(const char *p)
{
    if (!p || !p[0]) return 0;
    int all_ws = 1;
    for (const unsigned char *c = (const unsigned char *)p; *c; c++) {
        if (*c < 0x20u || *c == 0x7fu) return 0;
        if (*c != ' ' && *c != '\t') all_ws = 0;
    }
    if (all_ws) return 0;
    if (!strcmp(p, "/dev") || !strncmp(p, "/dev/", 5) ||
        !strcmp(p, "/proc") || !strncmp(p, "/proc/", 6) ||
        !strcmp(p, "/sys") || !strncmp(p, "/sys/", 5)) return 0;
    const char *seg = p;
    while (*seg) {
        while (*seg == '/') seg++;
        if (!*seg) break;
        const char *end = seg;
        while (*end && *end != '/') end++;
        if ((size_t)(end - seg) == 2 && seg[0] == '.' && seg[1] == '.') return 0;
        seg = end;
    }
    char cur[1024];
    size_t len = strlen(p);
    if (len >= sizeof cur) return 0;
    memcpy(cur, p, len + 1);
    while (len > 1 && cur[len - 1] == '/') cur[--len] = '\0';
    for (;;) {
        struct stat st;
        if (lstat(cur, &st) == 0) {
            if (S_ISLNK(st.st_mode) || S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode) ||
                S_ISBLK(st.st_mode) || S_ISCHR(st.st_mode)) return 0;
        }
        char *slash = strrchr(cur, '/');
        if (!slash) break;
        if (slash == cur) {
            cur[1] = '\0';
            struct stat rst;
            if (lstat(cur, &rst) == 0 && S_ISLNK(rst.st_mode)) return 0;
            break;
        }
        *slash = '\0';
    }
    return 1;
}

static uint8_t *load_file(const char *dir, const char *name, size_t *n)
{
    char path[1024];
    int pw = snprintf(path, sizeof path, "%s/%s", dir, name);
    if (pw < 0 || (size_t)pw >= sizeof path || !is_safe_path(path)) {
        fprintf(stderr, "test_pe: unsafe or too-long fixture path\n");
        exit(2);
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) { fprintf(stderr, "cannot open %s\n", path); exit(2); }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > (off_t)(64u << 20)) {
        close(fd);
        fprintf(stderr, "test_pe: non-regular or oversized fixture %s\n", path);
        exit(2);
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *b = malloc(sz ? sz : 1);
    if (!b) { close(fd); exit(2); }
    size_t off = 0;
    while (off < sz) {
        ssize_t r = read(fd, b + off, sz - off);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { free(b); close(fd); exit(2); }
        off += (size_t)r;
    }
    close(fd);
    *n = sz;
    return b;
}

typedef struct { int k32_getstd, k32_write, k32_exit, total; } imp_seen;
static int see_import(const pe_import *imp, void *v)
{
    imp_seen *s = v;
    s->total++;
    if (imp->name && !strcmp(imp->name, "GetStdHandle")) s->k32_getstd = 1;
    if (imp->name && !strcmp(imp->name, "WriteFile")) s->k32_write = 1;
    if (imp->name && !strcmp(imp->name, "ExitProcess")) s->k32_exit = 1;
    return 0;
}
static int count_dir64(uint32_t rva, int type, void *v) { (void)rva; if (type == PE_REL_DIR64) (*(long *)v)++; return 0; }

static void test_parse_min(const uint8_t *b, size_t n)
{
    pe_image img;
    char err[256];
    CHECK(pe_parse(&img, b, n, err, sizeof err) == 0);
    CHECK(img.is64 == 1);
    CHECK(img.machine == PE_MACHINE_AMD64);
    CHECK(img.subsystem == 3);
    CHECK(img.nsections >= 2);
    CHECK(pe_section_for_rva(&img, img.entry_rva) != NULL);
    CHECK(pe_section_for_rva(&img, img.entry_rva)->characteristics & PE_SCN_MEM_EXECUTE);
    imp_seen s = {0};
    CHECK(pe_foreach_import(&img, see_import, &s, err, sizeof err) == s.total);
    CHECK(s.k32_getstd && s.k32_write && s.k32_exit);
    long d64 = 0;
    CHECK(pe_foreach_reloc(&img, count_dir64, &d64, err, sizeof err) > 0);
    CHECK(d64 >= 2); /* the two pointers in lines[] */
}

static void test_parse_crt(const char *dir)
{
    size_t n;
    uint8_t *b = load_file(dir, "hello_crt.exe", &n);
    pe_image img;
    char err[256];
    CHECK(pe_parse(&img, b, n, err, sizeof err) == 0);
    CHECK(img.is64 && img.machine == PE_MACHINE_AMD64);
    imp_seen s = {0};
    long ni = pe_foreach_import(&img, see_import, &s, err, sizeof err);
    CHECK(ni > 10);
    free(b);
    b = load_file(dir, "hello_crt32.exe", &n);
    CHECK(pe_parse(&img, b, n, err, sizeof err) == 0);
    CHECK(!img.is64 && img.machine == PE_MACHINE_I386);
    CHECK(pe_foreach_import(&img, NULL, NULL, err, sizeof err) > 10);
    pe_load_opts o = {.resolve = win32_resolve};
    pe_loaded l;
    CHECK(pe_load(&img, &o, &l, err, sizeof err) != 0); /* 32-bit exec unsupported, must fail cleanly */
    free(b);
}

static void test_rejects(void)
{
    pe_image img;
    char err[256];
    uint8_t junk[512] = {0};
    CHECK(pe_parse(&img, junk, sizeof junk, err, sizeof err) != 0);
    junk[0] = 'M'; junk[1] = 'Z'; junk[0x3c] = 0xff; junk[0x3d] = 0xff;
    CHECK(pe_parse(&img, junk, sizeof junk, err, sizeof err) != 0);
    CHECK(strstr(err, "e_lfanew") != NULL);
    CHECK(pe_parse(&img, junk, 10, err, sizeof err) != 0);
}

/* Every truncated prefix must be handled without out-of-bounds reads (run under ASan). */
static void test_truncation(const uint8_t *b, size_t n)
{
    int ok = 0;
    for (size_t len = 0; len <= n; len++) {
        uint8_t *c = malloc(len ? len : 1);
        if (!c) exit(2);
        if (len) memcpy(c, b, len);
        pe_image img;
        char err[256];
        if (pe_parse(&img, c, len, err, sizeof err) == 0) {
            ok++;
            pe_foreach_import(&img, NULL, NULL, err, sizeof err);
            pe_foreach_reloc(&img, NULL, NULL, err, sizeof err);
        }
        free(c);
    }
    CHECK(ok >= 1); /* at least the full file parses */
}

/* Deterministic mutation fuzz of header + table bytes. */
static void test_mutation(const uint8_t *b, size_t n)
{
    uint32_t seed = 12345;
    uint8_t *c = malloc(n ? n : 1);
    if (!c) exit(2);
    size_t span = n < 2048 ? n : 2048;
    for (int it = 0; it < 20000; it++) {
        memcpy(c, b, n);
        int flips = 1 + (int)((seed = seed * 1103515245u + 12345u) >> 16) % 8;
        for (int k = 0; k < flips; k++) {
            seed = seed * 1103515245u + 12345u;
            size_t pos = (seed >> 8) % span;
            seed = seed * 1103515245u + 12345u;
            c[pos] = (uint8_t)(seed >> 16);
        }
        pe_image img;
        char err[256];
        if (pe_parse(&img, c, n, err, sizeof err) == 0) {
            pe_foreach_import(&img, NULL, NULL, err, sizeof err);
            pe_foreach_reloc(&img, NULL, NULL, err, sizeof err);
        }
    }
    free(c);
    CHECK(1);
}

/* Load + run in a child so ExitProcess/crashes cannot take down the test runner. */
static int run_child(const uint8_t *b, size_t n, int force_reloc, int lenient, int64_t *delta_out)
{
    int pfd[2];
    fflush(NULL);
    if (pipe2(pfd, O_CLOEXEC) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        close(pfd[0]);
        pe_image img;
        char err[256];
        if (pe_parse(&img, b, n, err, sizeof err) != 0) _exit(200);
        pe_load_opts o = {.force_relocate = force_reloc, .lenient = lenient, .resolve = win32_resolve,
                          .unimplemented_stub = win32_unimplemented_stub()};
        pe_loaded l;
        if (pe_load(&img, &o, &l, err, sizeof err) != 0) { fprintf(stderr, "load: %s\n", err); _exit(201); }
        if (write(pfd[1], &l.delta, sizeof l.delta) != (ssize_t)sizeof l.delta) _exit(202);
        int code = win32_run_exe(l.entry, "test");
        _exit(code);
    }
    close(pfd[1]);
    if (read(pfd[0], delta_out, sizeof *delta_out) != (ssize_t)sizeof *delta_out) *delta_out = -1;
    close(pfd[0]);
    int st;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

int main(int argc, char **argv)
{
    if (argc > 2 || !argv) { fprintf(stderr, "usage: test_pe [fixtures_dir]\n"); return 2; }
    if (argc == 2 && (!argv[1] || !is_safe_path(argv[1]))) { fprintf(stderr, "test_pe: unsafe fixtures dir\n"); return 2; }
    const char *dir = argc > 1 ? argv[1] : "fixtures/bin";
    size_t n;
    uint8_t *b = load_file(dir, "hello_min.exe", &n);
    test_parse_min(b, n);
    test_parse_crt(dir);
    test_rejects();
    test_truncation(b, n);
    test_mutation(b, n);

    int64_t delta = 0;
    CHECK(run_child(b, n, 0, 0, &delta) == 42);
    printf("  run at preferred base: delta=%lld (0 = mapped at preferred ImageBase; non-zero = base was taken, image relocated)\n", (long long)delta);
    CHECK(run_child(b, n, 1, 0, &delta) == 42);
    CHECK(delta != 0);
    printf("  forced relocation: delta=%lld\n", (long long)delta);

    size_t un;
    uint8_t *u = load_file(dir, "unimpl.exe", &un);
    CHECK(run_child(u, un, 0, 0, &delta) == 201); /* strict: refuses to load */
    CHECK(run_child(u, un, 0, 1, &delta) == 3);   /* lenient: trap stub exits 3 */
    free(u);
    free(b);
    printf("test_pe: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
