/* SPDX-License-Identifier: MIT
 * Started by parent.exe. Exits with 7 so the parent can tell that this program really ran.
 * It stays up for 3 seconds so the guest check can read its scope. */
#include <windows.h>
#include <stdio.h>

int main(void)
{
    printf("CHILDSTART child pid=%lu\n", GetCurrentProcessId());
    fflush(stdout);
    Sleep(3000);
    return 7;
}
