/* SPDX-License-Identifier: MPL-2.0 */
/* Fixture: GUI-subsystem EXE importing user32!MessageBoxA (no CRT). */
#include <windows.h>

void __stdcall start(void)
{
    int r = MessageBoxA(NULL, "WCOS can call user32 from a PE image.", "WCOS", MB_OK);
    ExitProcess(r == IDOK ? 0 : 1);
}
