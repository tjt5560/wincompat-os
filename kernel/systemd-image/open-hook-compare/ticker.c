/* SPDX-License-Identifier: MIT
 * Stands in for a second running Windows app: ticker.exe SECONDS. One thread keeps asking wineserver for something,
 * the other only sleeps and reads the clock. Prints each one's longest gap, so a freeze shows up as a long gap. */
#include <windows.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#define TICKER_DEFAULT_SECONDS 5UL
#define TICKER_MAX_SECONDS 3600UL
#define TICKER_ERR_SENTINEL 0xffffffffUL

static ULONGLONG end;

static int parse_seconds(const char *s, unsigned long *out)
{
    if (!s || !s[0] || s[0] < '0' || s[0] > '9') return -1;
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
    DWORD id, asks = TICKER_ERR_SENTINEL, sleeps;
    unsigned long seconds = TICKER_DEFAULT_SECONDS;
    if (argc > 2) {
        fprintf(stderr, "usage: ticker.exe [SECONDS (1..%lu)]\n", TICKER_MAX_SECONDS);
        return 2;
    }
    if (argc == 2 && parse_seconds(argv[1], &seconds) != 0) {
        fprintf(stderr, "ticker: invalid SECONDS (expected 1..%lu)\n", TICKER_MAX_SECONDS);
        return 2;
    }
    end = GetTickCount64() + 1000ULL * (ULONGLONG)seconds;
    printf("TICK READY\n");
    fflush(stdout);
    HANDLE t = CreateThread(NULL, 0, tick, &id, 0, &id);
    if (!t) return 1;
    sleeps = tick(NULL);
    if (WaitForSingleObject(t, INFINITE) != WAIT_OBJECT_0 || !GetExitCodeThread(t, &asks)) {
        CloseHandle(t);
        return 1;
    }
    CloseHandle(t);
    printf("TICK DONE server_gap_ms=%lu plain_gap_ms=%lu\n", asks, sleeps);
    return asks == TICKER_ERR_SENTINEL;
}
