/* SPDX-License-Identifier: MPL-2.0 */
/* Fixture: ordinary mingw-w64 CRT program. Parsed (not run) by the M0
 * loader; its import list is the coverage target for Compat M1. */
#include <stdio.h>

int main(int argc, char **argv)
{
    printf("hello, world (argc=%d, argv0=%s)\n", argc, argv[0]);
    return 0;
}
