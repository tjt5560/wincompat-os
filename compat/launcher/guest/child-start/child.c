/* SPDX-License-Identifier: MIT
 * Started by parent.exe. Exits with 7 so the parent can tell that this program really ran.
 * It stays up for 3 seconds so the guest check can read its scope. */
#include <windows.h>
#include <stdio.h>

#define CHILDSTART_SLEEP_MS 3000U
#define CHILDSTART_MAX_SLEEP_MS 60000U
#define CHILDSTART_EXIT_CODE 7

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(CHILDSTART_SLEEP_MS > 0U && CHILDSTART_SLEEP_MS <= CHILDSTART_MAX_SLEEP_MS,
               "CHILDSTART_SLEEP_MS out of bounds");
_Static_assert(CHILDSTART_EXIT_CODE == 7, "CHILDSTART_EXIT_CODE must stay 7");
#endif

static int has_dotdot_component(const char *p)
{
    if (!p || !*p) return 1;
    const char *s = p;
    while (*s) {
        while (*s == '/' || *s == '\\') s++;
        if (!*s) break;
        const char *e = s;
        while (*e && *e != '/' && *e != '\\') e++;
        if ((e - s) == 2 && s[0] == '.' && s[1] == '.') return 1;
        s = e;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 1 || !argv || !argv[0]) return 2;
    if (!argv[0][0]) return 2;
    for (size_t i = 0; argv[0][i] != '\0'; i++) {
        unsigned char ch = (unsigned char)argv[0][i];
        if (ch < 0x20U || ch == 0x7fU) return 2;
    }
    if (has_dotdot_component(argv[0])) return 2;
    if (printf("CHILDSTART child pid=%lu\n", (unsigned long)GetCurrentProcessId()) < 0) return 1;
    if (fflush(stdout) != 0) return 1;
    Sleep(CHILDSTART_SLEEP_MS);
    return CHILDSTART_EXIT_CODE;
}
