/* SPDX-License-Identifier: MPL-2.0 */
/* Fixture: ordinary mingw-w64 CRT program. Parsed (not run) by the M0
 * loader; its import list is the coverage target for Compat M1. */
#include <stddef.h>
#include <stdio.h>

#define HELLO_CRT_MAX_ARGV0 255U

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(HELLO_CRT_MAX_ARGV0 >= 64U && HELLO_CRT_MAX_ARGV0 <= 1024U,
               "HELLO_CRT_MAX_ARGV0 out of bounds");
#endif

static void sanitize_argv0(const char *raw, char *out, size_t cap)
{
    size_t i = 0;
    size_t start = 0;
    size_t n = 0;
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!raw) return;
    /* Strip directory prefix so local filesystem paths never leak. */
    for (i = 0; raw[i] != '\0'; i++) {
        if (raw[i] == '/' || raw[i] == '\\') start = i + 1;
    }
    for (i = start; raw[i] != '\0' && n + 1 < cap; i++) {
        unsigned char ch = (unsigned char)raw[i];
        out[n++] = (ch >= 0x20U && ch != 0x7fU) ? (char)ch : '?';
    }
    out[n] = '\0';
}

int main(int argc, char **argv)
{
    char safe_argv0[HELLO_CRT_MAX_ARGV0 + 1U];
    const char *raw_argv0;
    if (argc < 0) return 2;
    raw_argv0 = (argc > 0 && argv != NULL && argv[0] != NULL) ? argv[0] : "";
    sanitize_argv0(raw_argv0, safe_argv0, sizeof(safe_argv0));
    if (printf("hello, world (argc=%d, argv0=%s)\n", argc, safe_argv0) < 0) return 1;
    if (fflush(stdout) != 0) return 1;
    return 0;
}
