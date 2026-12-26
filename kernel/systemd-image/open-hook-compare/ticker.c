/* SPDX-License-Identifier: MIT
 * Stands in for a second running Windows app: ticker.exe SECONDS. One thread keeps asking wineserver for something,
 * the other only sleeps and reads the clock. Prints each one's longest gap, so a freeze shows up as a long gap. */
#include <windows.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

#define TICKER_DEFAULT_SECONDS 5UL
#define TICKER_MAX_SECONDS 3600UL
#define TICKER_MAX_ARG_LEN 16U
#define TICKER_ERR_SENTINEL 0xffffffffUL

static volatile ULONGLONG end;

static int parse_seconds(const char *s, unsigned long *out)
{
    if (!out || !s || !s[0]) return -1;
    size_t len = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        len++;
        if (len > TICKER_MAX_ARG_LEN) return -1;
    }
    errno = 0;
    char *ep = NULL;
    unsigned long v = strtoul(s, &ep, 10);
    if (errno == ERANGE || !ep || *ep != '\0' || v == 0 || v > TICKER_MAX_SECONDS) return -1;
    *out = v;
    return 0;
}

static DWORD WINAPI tick(void *server)
{
    ULONGLONG last = GetTickCount64(), now;
    DWORD worst = 0;
    while ((now = GetTickCount64()) < end) {
        if (now >= last) {
            ULONGLONG gap = now - last;
            if (gap >= TICKER_ERR_SENTINEL) gap = TICKER_ERR_SENTINEL - 1;
            if ((DWORD)gap > worst) worst = (DWORD)gap;
        }
        last = now;
        if (server) {
            HANDLE h = CreateEventW(NULL, TRUE, FALSE, NULL);
            if (!h) return TICKER_ERR_SENTINEL;
            CloseHandle(h);
        }
        Sleep(5);
    }
    return worst;
}

int main(int argc, char **argv)
{
    DWORD id = 0, asks = TICKER_ERR_SENTINEL, sleeps;
    unsigned long seconds = TICKER_DEFAULT_SECONDS;
    if (!argv || argc < 1) {
        fprintf(stderr, "usage: ticker.exe [SECONDS (1..%lu)]\n", TICKER_MAX_SECONDS);
        return 2;
    }
    if (argc > 2) {
        fprintf(stderr, "usage: ticker.exe [SECONDS (1..%lu)]\n", TICKER_MAX_SECONDS);
        return 2;
    }
    if (argc == 2 && (!argv[1] || parse_seconds(argv[1], &seconds) != 0)) {
        fprintf(stderr, "ticker: invalid SECONDS (expected 1..%lu)\n", TICKER_MAX_SECONDS);
        return 2;
    }
    ULONGLONG now = GetTickCount64();
    ULONGLONG dur = 1000ULL * (ULONGLONG)seconds;
    end = (now <= ULLONG_MAX - dur) ? (now + dur) : ULLONG_MAX;
    printf("TICK READY\n");
    fflush(stdout);
    HANDLE t = CreateThread(NULL, 0, tick, &id, 0, &id);
    if (!t) {
        fprintf(stderr, "ticker: CreateThread failed\n");
        return 1;
    }
    sleeps = tick(NULL);
    if (WaitForSingleObject(t, INFINITE) != WAIT_OBJECT_0 || !GetExitCodeThread(t, &asks)) {
        fprintf(stderr, "ticker: worker thread failed\n");
        CloseHandle(t);
        return 1;
    }
    CloseHandle(t);
    printf("TICK DONE server_gap_ms=%lu plain_gap_ms=%lu\n",
           (unsigned long)asks, (unsigned long)sleeps);
    return asks == TICKER_ERR_SENTINEL;
}
