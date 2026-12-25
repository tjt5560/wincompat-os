/* SPDX-License-Identifier: MPL-2.0 */
/* Fixture: calls an API the shim lacks (Beep); with --lenient the loader
 * binds it to a trap stub that exits with code 3. */
#include <windows.h>

void __stdcall start(void)
{
    (void)Beep(440, 10);
    ExitProcess(0);
}
