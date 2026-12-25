/* SPDX-License-Identifier: MIT
 * Started by parent.exe. Exits with 7 so the parent can tell that this program really ran.
 * It stays up for 3 seconds so the guest check can read its scope. */
#include <windows.h>
#include <stdio.h>

#define CHILDSTART_SLEEP_MS 3000U
#define CHILDSTART_EXIT_CODE 7

int main(int argc, char **argv)
{
    (void)argv;
    if (argc != 1 || !argv || !argv[0]) return 2;
    printf("CHILDSTART child pid=%lu\n", (unsigned long)GetCurrentProcessId());
    fflush(stdout);
    Sleep(CHILDSTART_SLEEP_MS);
    return CHILDSTART_EXIT_CODE;
}
