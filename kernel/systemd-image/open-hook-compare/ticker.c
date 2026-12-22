/* SPDX-License-Identifier: MIT
 * Stands in for a second running Windows app: ticker.exe SECONDS. One thread keeps asking wineserver for something,
 * the other only sleeps and reads the clock. Prints each one's longest gap, so a freeze shows up as a long gap. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

static ULONGLONG end;

static DWORD WINAPI tick(void *server)
{
    ULONGLONG last = GetTickCount64(), now;
    DWORD worst = 0;
    while ((now = GetTickCount64()) < end) {
        if (now - last > worst) worst = (DWORD)(now - last);
        last = now;
        if (server) {
            HANDLE h = CreateEventW(NULL, TRUE, FALSE, NULL);
            if (!h) return 0xffffffff;
            CloseHandle(h);
        }
        Sleep(5);
    }
    return worst;
}

int main(int argc, char **argv)
{
    DWORD id, asks = 0, sleeps;
    end = GetTickCount64() + 1000ULL * (argc > 1 ? atoi(argv[1]) : 5);
    printf("TICK READY\n");
    fflush(stdout);
    HANDLE t = CreateThread(NULL, 0, tick, &id, 0, &id);
    if (!t) return 1;
    sleeps = tick(NULL);
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &asks);
    printf("TICK DONE server_gap_ms=%lu plain_gap_ms=%lu\n", asks, sleeps);
    return asks == 0xffffffff;
}
