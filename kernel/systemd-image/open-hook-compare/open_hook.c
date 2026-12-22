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
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAXF 64
#define HOLD_MS 2000
static char names[MAXF][512];
static unsigned counts[MAXF], nfiles;

static void die(const char *what) { fprintf(stderr, "open_hook: %s: %s\n", what, strerror(errno)); exit(100); }

static void note(const char *path)
{
    unsigned i;
    for (i = 0; i < nfiles && strcmp(names[i], path); i++) ;
    if (i == MAXF) return;
    if (i == nfiles) snprintf(names[nfiles++], sizeof names[0], "%s", path);
    counts[i]++;
}

static long ms_since(const struct timespec *a)
{
    struct timespec b;
    clock_gettime(CLOCK_MONOTONIC, &b);
    return (long)((b.tv_sec - a->tv_sec) * 1000 + (b.tv_nsec - a->tv_nsec) / 1000000);
}

static void allow(int fan, int fd)
{
    struct fanotify_response r = { .fd = fd, .response = FAN_ALLOW };
    if (write(fan, &r, sizeof r) != sizeof r) die("response");
    close(fd);
}

int main(int argc, char **argv)
{
    unsigned long events = 0, pe = 0;
    struct timespec a, h;
    int fan = -1, rc = 0, done = 0, held = -1;
    long held_ms = -1;
    pid_t child;

    if (argc < 4) { fprintf(stderr, "usage: open_hook none|exec|open|hold DIR COMMAND...\n"); return 100; }
    int exec_mode = !strcmp(argv[1], "exec"), hold_mode = !strcmp(argv[1], "hold"),
        open_mode = hold_mode || !strcmp(argv[1], "open");
    if (!exec_mode && !open_mode && strcmp(argv[1], "none")) { fprintf(stderr, "open_hook: bad mode\n"); return 100; }
    size_t dirlen = strlen(argv[2]);
    if (exec_mode || open_mode) {
        fan = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK, O_RDONLY | O_CLOEXEC | O_LARGEFILE);
        if (fan < 0) die("fanotify_init");
        if (fanotify_mark(fan, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, exec_mode ? FAN_OPEN_EXEC_PERM : FAN_OPEN_PERM,
                          AT_FDCWD, argv[2]) < 0) die("fanotify_mark");
    }
    clock_gettime(CLOCK_MONOTONIC, &a);
    child = fork();
    if (child < 0) die("fork");
    if (child == 0) { execv(argv[3], argv + 3); _exit(127); }
    /* From here on this process opens no files, so it can't block on its own check. */
    while (!done) {
        if (fan < 0) {
            if (waitpid(child, &rc, 0) != child) die("waitpid");
            break;
        }
        struct pollfd p = { .fd = fan, .events = POLLIN };
        poll(&p, 1, 5);
        if (held >= 0 && ms_since(&h) >= HOLD_MS) { held_ms = ms_since(&h); allow(fan, held); held = -1; }
        for (;;) {
            char buf[8192] __attribute__((aligned(8)));
            ssize_t n = read(fan, buf, sizeof buf);
            if (n <= 0) break;
            struct fanotify_event_metadata *m = (void *)buf;
            for (; FAN_EVENT_OK(m, n); m = FAN_EVENT_NEXT(m, n)) {
                char link[64], path[512], magic[2];
                if (m->fd < 0) continue;
                events++;
                if (pread(m->fd, magic, 2, 0) == 2 && magic[0] == 'M' && magic[1] == 'Z') pe++;
                snprintf(link, sizeof link, "/proc/self/fd/%d", m->fd);
                int hold = 0;
                ssize_t l = readlink(link, path, sizeof path - 1);
                if (l > 0) {
                    path[l] = 0;
                    if (!strncmp(path, argv[2], dirlen) && path[dirlen] == '/') {
                        note(path);
                        hold = hold_mode && held < 0 && held_ms < 0 && !strcmp(path + dirlen, "/childstart.dll");
                    }
                }
                if (hold) { held = m->fd; clock_gettime(CLOCK_MONOTONIC, &h); }
                else allow(fan, m->fd);
            }
        }
        done = waitpid(child, &rc, WNOHANG) == child;
    }
    long total = ms_since(&a);
    if (fan >= 0) close(fan);          /* the kernel allows anything still waiting */
    rc = WIFEXITED(rc) ? WEXITSTATUS(rc) : 128 + WTERMSIG(rc);
    printf("HOOK mode=%s ms=%ld events=%lu pe=%lu rc=%d\n", argv[1],
           total, events, pe, rc);
    if (hold_mode) printf("HOOK-HELD ms=%ld\n", held_ms);
    for (unsigned i = 0; i < nfiles; i++) printf("HOOK-FILE %u %s\n", counts[i], names[i]);
    return rc;
}
