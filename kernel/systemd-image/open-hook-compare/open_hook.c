/* SPDX-License-Identifier: MIT
 * Measures what a blocking file-open check costs. Allows everything; it is not a scanner.
 *   open_hook none|exec|open|hold DIR COMMAND [ARG...]        (needs root)
 * exec = FAN_OPEN_EXEC_PERM, open = FAN_OPEN_PERM, on the whole filesystem that holds DIR.
 * hold = open, but the first open of DIR/childstart.dll waits 2 s for its answer while all others get theirs at once.
 * Prints "HOOK mode=.. ms=.. events=.. pe=.. rc=.." where pe counts opened files that start with "MZ",
 * then one "HOOK-FILE count path" line for each file opened below DIR. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAXF 64
#define HOLD_MS 2000
#define MAX_PATH_LEN 511
#define MAX_ARGC 256
#define MAX_ARG_LEN 4096
static char names[MAXF][512];
static unsigned counts[MAXF], nfiles;

static void die(const char *what)
{
    fprintf(stderr, "open_hook: %s: %s\n", what, strerror(errno));
    exit(100);
}

static int is_whitespace_only(const char *s)
{
    if (!s || !s[0]) return 1;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p != ' ' && *p != '\t' && *p != '\n' && *p != '\r' && *p != '\v' && *p != '\f') {
            return 0;
        }
    }
    return 1;
}

static int has_control_chars(const char *s)
{
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) return 1;
    }
    return 0;
}

static int is_root_ident_char(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

static int is_root_after_boundary(unsigned char c)
{
    return c == '\0' || (!is_root_ident_char(c) && c != '-');
}

static int is_file_localhost_prefix(const char *in, const char *p)
{
    const size_t n = 16; /* strlen("file://localhost") */
    return (size_t)(p - in) >= n && strncasecmp(p - n, "file://localhost", n) == 0;
}

static int pct_hex_val(unsigned char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    return -1;
}

static int decode_pct_ascii(const char *in, char *out, size_t outsz)
{
    if (!in || !out || outsz == 0) return 0;
    size_t j = 0;
    int changed = 0;
    for (const char *p = in; *p && j + 1 < outsz; ) {
        if (p[0] == '%' && (p[1] == 'u' || p[1] == 'U') &&
            p[2] == '0' && p[3] == '0' && p[4] && p[5]) {
            int hi = pct_hex_val((unsigned char)p[4]);
            int lo = pct_hex_val((unsigned char)p[5]);
            if (hi >= 0 && lo >= 0) {
                unsigned char v = (unsigned char)((hi << 4) | lo);
                if (v >= 0x20 && v <= 0x7e) {
                    out[j++] = (char)v;
                    p += 6;
                    changed = 1;
                    continue;
                }
            }
        }
        if (p[0] == '%' && p[1] && p[2]) {
            int hi = pct_hex_val((unsigned char)p[1]);
            int lo = pct_hex_val((unsigned char)p[2]);
            if (hi >= 0 && lo >= 0) {
                unsigned char v = (unsigned char)((hi << 4) | lo);
                if (v >= 0x20 && v <= 0x7e) {
                    out[j++] = (char)v;
                    p += 3;
                    changed = 1;
                    continue;
                }
            }
        }
        if (p[0] == '&') {
            if (strncasecmp(p, "&bsol;", 6) == 0) {
                out[j++] = '\\';
                p += 6;
                changed = 1;
                continue;
            }
            if (strncasecmp(p, "&sol;", 5) == 0) {
                out[j++] = '/';
                p += 5;
                changed = 1;
                continue;
            }
            if (p[1] == '#') {
                const char *q = p + 2;
                int v = 0, digits = 0, base = 10;
                if (*q == 'x' || *q == 'X') {
                    base = 16;
                    q++;
                }
                while (*q && *q != ';' && digits < 4) {
                    int d = (base == 16) ? pct_hex_val((unsigned char)*q)
                                         : ((*q >= '0' && *q <= '9') ? (*q - '0') : -1);
                    if (d < 0) { digits = 0; break; }
                    v = v * base + d;
                    digits++;
                    q++;
                }
                if (digits > 0 && *q == ';' && v >= 0x20 && v <= 0x7e) {
                    out[j++] = (char)v;
                    p = q + 1;
                    changed = 1;
                    continue;
                }
            }
        }
        out[j++] = *p++;
    }
    out[j] = '\0';
    return changed;
}

static void scrub_user_path_once(const char *in, char *out, size_t outsz)
{
    if (!out || outsz == 0) return;
    if (!in) {
        out[0] = '\0';
        return;
    }
    static const char *const posix_names[] = {
        "home", "Users", "media", "mnt"
    };
    const char *rep = "/<user-dir>";
    size_t rep_len = strlen(rep);
    size_t j = 0;
    const char *p = in;
    while (*p && j + 1 < outsz) {
        int matched = 0;
        if (p[0] == '/' || p[0] == '\\') {
            const char *q = NULL;
            if (strncasecmp(p + 1, "run", 3) == 0 &&
                (p[4] == '/' || p[4] == '\\') &&
                strncasecmp(p + 5, "media", 5) == 0 &&
                (p[10] == '/' || p[10] == '\\')) {
                q = p + 11;
            } else {
                for (size_t k = 0; k < sizeof(posix_names) / sizeof(posix_names[0]); k++) {
                    size_t nlen = strlen(posix_names[k]);
                    if (strncasecmp(p + 1, posix_names[k], nlen) == 0 &&
                        (p[1 + nlen] == '/' || p[1 + nlen] == '\\')) {
                        q = p + 2 + nlen;
                        break;
                    }
                }
            }
            if (q) {
                while (*q && *q != '/' && *q != '\\' && *q != ' ' && *q != '\t' && *q != ':' && *q != '"' && *q != '\'') q++;
                for (size_t r = 0; r < rep_len && j + 1 < outsz; r++) out[j++] = rep[r];
                p = q;
                matched = 1;
            }
        }
        if (matched) continue;
        if ((p[0] == '/' || p[0] == '\\') &&
            strncasecmp(p + 1, "root", 4) == 0 &&
            (p == in || !is_root_ident_char((unsigned char)p[-1]) || is_file_localhost_prefix(in, p)) &&
            is_root_after_boundary((unsigned char)p[5])) {
            const char *q = p + 5;
            if (*q == '/' || *q == '\\') {
                q++;
                while (*q && *q != '/' && *q != '\\' && *q != ' ' && *q != '\t' &&
                       *q != ':' && *q != '"' && *q != '\'' && *q != ',' && *q != ';') {
                    q++;
                }
            }
            for (size_t r = 0; r < rep_len && j + 1 < outsz; r++) out[j++] = rep[r];
            p = q;
            continue;
        }
        if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' &&
            (p[2] == '\\' || p[2] == '/')) {
            const char *q = p + 2;
            while (*q == '\\' || *q == '/') q++;
            if (strncasecmp(q, "Users", 5) == 0 && (q[5] == '\\' || q[5] == '/')) {
                q += 5;
                while (*q == '\\' || *q == '/') q++;
                while (*q && *q != '\\' && *q != '/' && *q != ' ' && *q != '\t' && *q != ':' && *q != '"' && *q != '\'') q++;
                for (size_t r = 0; r < rep_len && j + 1 < outsz; r++) out[j++] = rep[r];
                p = q;
                continue;
            }
        }
        unsigned char c = (unsigned char)*p++;
        out[j++] = (c < 0x20 || c == 0x7f) ? ' ' : (char)c;
    }
    out[j] = '\0';
}

static void scrub_user_path(const char *in, char *out, size_t outsz)
{
    if (!out || outsz == 0) return;
    if (in && (strchr(in, '%') || strchr(in, '&'))) {
        char dec[1024];
        char dec_out[1024];
        char cur[1024];
        size_t cap = outsz < sizeof(dec) ? outsz : sizeof(dec);
        size_t cur_len = strlen(in);
        if (cur_len >= cap) cur_len = cap - 1;
        memcpy(cur, in, cur_len);
        cur[cur_len] = '\0';
        int any_decoded = 0;
        for (int pass = 0; pass < 4; pass++) {
            if (!decode_pct_ascii(cur, dec, cap)) break;
            any_decoded = 1;
            size_t dlen = strlen(dec);
            if (dlen >= cap) dlen = cap - 1;
            memcpy(cur, dec, dlen);
            cur[dlen] = '\0';
            if (!strchr(cur, '%') && !strchr(cur, '&')) break;
        }
        if (any_decoded) {
            scrub_user_path_once(cur, dec_out, cap);
            if (strcmp(dec_out, cur) != 0) {
                size_t len = strlen(dec_out);
                if (len >= outsz) len = outsz - 1;
                memcpy(out, dec_out, len);
                out[len] = '\0';
                return;
            }
        }
    }
    scrub_user_path_once(in, out, outsz);
}

static int has_dotdot_component(const char *path)
{
    const char *p = path;
    while (*p) {
        while (*p == '/' || *p == '\\') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != '/' && *p != '\\') p++;
        if ((size_t)(p - start) == 2 && start[0] == '.' && start[1] == '.') return 1;
    }
    return 0;
}

static int is_virtual_sys_path(const char *path)
{
    if (!path || (path[0] != '/' && path[0] != '\\')) return 0;
    while ((path[0] == '/' || path[0] == '\\') && (path[1] == '/' || path[1] == '\\')) path++;
    static const char *const prefixes[] = { "/dev", "/proc", "/sys" };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        size_t len = strlen(prefixes[i]);
        if (strncmp(path, prefixes[i], len) == 0 && (path[len] == '\0' || path[len] == '/')) {
            return 1;
        }
    }
    return 0;
}

static int has_symlink_ancestor(const char *path)
{
    char buf[PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(buf)) return 1;
    memcpy(buf, path, len + 1);
    while (len > 1) {
        struct stat st;
        if (lstat(buf, &st) == 0 && S_ISLNK(st.st_mode)) return 1;
        char *slash = strrchr(buf, '/');
        if (!slash || slash == buf) break;
        *slash = '\0';
        len = (size_t)(slash - buf);
    }
    return 0;
}

static int validate_safe_path(const char *label, const char *path, int expect_dir)
{
    if (!path || !path[0] || is_whitespace_only(path)) {
        fprintf(stderr, "open_hook: %s path must not be empty or whitespace\n", label);
        return -1;
    }
    if (strlen(path) > MAX_PATH_LEN) {
        fprintf(stderr, "open_hook: %s path too long\n", label);
        return -1;
    }
    if (has_control_chars(path)) {
        fprintf(stderr, "open_hook: control character in %s path refused\n", label);
        return -1;
    }
    char spath[PATH_MAX];
    scrub_user_path(path, spath, sizeof(spath));
    if (has_dotdot_component(path)) {
        fprintf(stderr, "open_hook: '..' traversal in %s path refused: %s\n", label, spath);
        return -1;
    }
    if (is_virtual_sys_path(path)) {
        fprintf(stderr, "open_hook: virtual system path in %s refused: %s\n", label, spath);
        return -1;
    }
    if (has_symlink_ancestor(path)) {
        fprintf(stderr, "open_hook: symlink or symlinked ancestor in %s refused: %s\n", label, spath);
        return -1;
    }
    char resolved[PATH_MAX];
    if (realpath(path, resolved) != NULL && is_virtual_sys_path(resolved)) {
        char sres[PATH_MAX];
        scrub_user_path(resolved, sres, sizeof(sres));
        fprintf(stderr, "open_hook: resolved virtual system path in %s refused: %s\n", label, sres);
        return -1;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        fprintf(stderr, "open_hook: cannot stat %s (%s): %s\n", label, spath, strerror(errno));
        return -1;
    }
    if (S_ISLNK(st.st_mode)) {
        fprintf(stderr, "open_hook: symlink in %s refused: %s\n", label, spath);
        return -1;
    }
    if (expect_dir) {
        if (!S_ISDIR(st.st_mode)) {
            fprintf(stderr, "open_hook: %s must be a directory: %s\n", label, spath);
            return -1;
        }
        if ((st.st_mode & 0444) == 0) {
            fprintf(stderr, "open_hook: unreadable %s directory refused: %s\n", label, spath);
            return -1;
        }
    } else {
        if (!S_ISREG(st.st_mode)) {
            fprintf(stderr, "open_hook: %s must be a regular file: %s\n", label, spath);
            return -1;
        }
        if ((st.st_mode & 0444) == 0) {
            fprintf(stderr, "open_hook: unreadable %s refused: %s\n", label, spath);
            return -1;
        }
        if (access(path, X_OK) != 0) {
            fprintf(stderr, "open_hook: %s must be executable: %s\n", label, spath);
            return -1;
        }
    }
    return 0;
}

static void note(const char *path)
{
    if (!path || !path[0] || has_control_chars(path)) return;
    unsigned i;
    for (i = 0; i < nfiles && strcmp(names[i], path); i++) ;
    if (i == MAXF) return;
    if (i == nfiles) {
        int w = snprintf(names[nfiles], sizeof names[0], "%s", path);
        if (w < 0 || (size_t)w >= sizeof names[0]) return;
        nfiles++;
    }
    if (counts[i] < UINT_MAX) counts[i]++;
}

static long ms_since(const struct timespec *a)
{
    struct timespec b;
    if (clock_gettime(CLOCK_MONOTONIC, &b) != 0) return 0;
    int64_t delta = (int64_t)(b.tv_sec - a->tv_sec) * 1000 + (int64_t)(b.tv_nsec - a->tv_nsec) / 1000000;
    if (delta < 0) return 0;
    if (delta > LONG_MAX) return LONG_MAX;
    return (long)delta;
}

static void allow(int fan, int fd)
{
    struct fanotify_response r = { .fd = fd, .response = FAN_ALLOW };
    ssize_t wr;
    do {
        wr = write(fan, &r, sizeof r);
    } while (wr < 0 && errno == EINTR);
    if (wr != (ssize_t)sizeof r) die("response");
    close(fd);
}

int main(int argc, char **argv)
{
    unsigned long events = 0, pe = 0;
    struct timespec a, h;
    int fan = -1, rc = 0, done = 0, held = -1;
    long held_ms = -1;
    pid_t child;

    umask(077);
    if (!argv || argc < 4 || argc > MAX_ARGC) {
        fprintf(stderr, "usage: open_hook none|exec|open|hold DIR COMMAND...\n");
        return 2;
    }
    for (int i = 1; i < argc; i++) {
        if (!argv[i] || strlen(argv[i]) > MAX_ARG_LEN) {
            fprintf(stderr, "open_hook: invalid or oversized argument at index %d\n", i);
            return 2;
        }
    }
    if (has_control_chars(argv[1])) {
        fprintf(stderr, "open_hook: bad mode\n");
        return 2;
    }
    int exec_mode = !strcmp(argv[1], "exec"), hold_mode = !strcmp(argv[1], "hold"),
        open_mode = hold_mode || !strcmp(argv[1], "open");
    if (!exec_mode && !open_mode && strcmp(argv[1], "none")) {
        fprintf(stderr, "open_hook: bad mode\n");
        return 2;
    }
    if (validate_safe_path("DIR", argv[2], 1) != 0) return 2;
    if (validate_safe_path("COMMAND", argv[3], 0) != 0) return 2;

    size_t dirlen = strlen(argv[2]);
    if (exec_mode || open_mode) {
        fan = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK,
                            O_RDONLY | O_CLOEXEC | O_LARGEFILE | O_NOCTTY | O_NONBLOCK);
        if (fan < 0) die("fanotify_init");
        if (fanotify_mark(fan, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, exec_mode ? FAN_OPEN_EXEC_PERM : FAN_OPEN_PERM,
                          AT_FDCWD, argv[2]) < 0) die("fanotify_mark");
    }
    if (clock_gettime(CLOCK_MONOTONIC, &a) != 0) die("clock_gettime");
    child = fork();
    if (child < 0) die("fork");
    if (child == 0) { execv(argv[3], argv + 3); _exit(127); }
    /* From here on this process opens no files, so it can't block on its own check. */
    while (!done) {
        if (fan < 0) {
            pid_t w;
            do { w = waitpid(child, &rc, 0); } while (w < 0 && errno == EINTR);
            if (w != child) die("waitpid");
            break;
        }
        struct pollfd p = { .fd = fan, .events = POLLIN };
        int prc = poll(&p, 1, 5);
        if (prc < 0 && errno != EINTR) die("poll");
        if (held >= 0 && ms_since(&h) >= HOLD_MS) { held_ms = ms_since(&h); allow(fan, held); held = -1; }
        for (;;) {
            char buf[8192] __attribute__((aligned(8)));
            ssize_t n = read(fan, buf, sizeof buf);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                break;
            }
            struct fanotify_event_metadata *m = (void *)buf;
            for (; FAN_EVENT_OK(m, n); m = FAN_EVENT_NEXT(m, n)) {
                char link[64], path[512], magic[2];
                if (m->metadata_len < sizeof(*m) || m->fd < 0) continue;
                if (events < ULONG_MAX) events++;
                if (pread(m->fd, magic, 2, 0) == 2 && magic[0] == 'M' && magic[1] == 'Z') {
                    if (pe < ULONG_MAX) pe++;
                }
                int lr = snprintf(link, sizeof link, "/proc/self/fd/%d", m->fd);
                int hold = 0;
                if (lr > 0 && (size_t)lr < sizeof link) {
                    ssize_t l = readlink(link, path, sizeof path - 1);
                    if (l > 0 && (size_t)l < sizeof path) {
                        path[l] = 0;
                        if (!strncmp(path, argv[2], dirlen) && path[dirlen] == '/') {
                            note(path);
                            hold = hold_mode && held < 0 && held_ms < 0 && !strcmp(path + dirlen, "/childstart.dll");
                        }
                    }
                }
                if (hold) {
                    held = m->fd;
                    if (clock_gettime(CLOCK_MONOTONIC, &h) != 0) die("clock_gettime");
                } else {
                    allow(fan, m->fd);
                }
            }
        }
        pid_t w = waitpid(child, &rc, WNOHANG);
        if (w < 0 && errno != EINTR) die("waitpid");
        done = (w == child);
    }
    long total = ms_since(&a);
    if (held >= 0) {
        close(held);
        held = -1;
    }
    if (fan >= 0) close(fan);          /* the kernel allows anything still waiting */
    rc = WIFEXITED(rc) ? WEXITSTATUS(rc) : 128 + WTERMSIG(rc);
    printf("HOOK mode=%s ms=%ld events=%lu pe=%lu rc=%d\n", argv[1],
           total, events, pe, rc);
    if (hold_mode) printf("HOOK-HELD ms=%ld\n", held_ms);
    for (unsigned i = 0; i < nfiles; i++) printf("HOOK-FILE %u %s\n", counts[i], names[i]);
    return rc;
}
