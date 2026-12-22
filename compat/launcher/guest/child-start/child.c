/* SPDX-License-Identifier: MIT
 * Started by parent.exe. Exits with 7 so the parent can tell that this program really ran. */
#include <windows.h>
#include <stdio.h>

int main(void)
{
    printf("CHILDSTART child pid=%lu\n", GetCurrentProcessId());
    fflush(stdout);
    return 7;
}
