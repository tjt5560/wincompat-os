/* SPDX-License-Identifier: MPL-2.0 */
/* Fixture: import-light console EXE, no CRT. Uses a static pointer table so
 * the image carries DIR64 base relocations, which the loader must apply when
 * it cannot map at the preferred ImageBase. Built with mingw-w64. */
#include <windows.h>

/* non-static and read through a volatile index so the compiler keeps the
 * table (and its absolute pointers) instead of folding it away */
const char *lines[] = {
    "Hello from a Windows PE executable, loaded by wcos-peload!\r\n",
    "pointer table resolved through base relocations: OK\r\n",
};

void __stdcall start(void)
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    if (out != NULL && out != INVALID_HANDLE_VALUE) {
        for (volatile unsigned i = 0; i < sizeof lines / sizeof lines[0]; i++) {
            const char *s = lines[i];
            if (s != NULL) {
                WriteFile(out, s, (DWORD)lstrlenA(s), &written, NULL);
            }
        }
    }
    ExitProcess(42);
}
