/* SPDX-License-Identifier: MPL-2.0 */
/* Fixture: calls an API the shim lacks (Beep); with --lenient the loader
 * binds it to a trap stub that exits with code 3. */
#include <windows.h>

#define UNIMPL_BEEP_FREQ_HZ 440U
#define UNIMPL_BEEP_DURATION_MS 10U

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(UNIMPL_BEEP_FREQ_HZ >= 37U && UNIMPL_BEEP_FREQ_HZ <= 32767U,
               "Beep frequency out of Win32 range");
_Static_assert(UNIMPL_BEEP_DURATION_MS >= 1U && UNIMPL_BEEP_DURATION_MS <= 60000U,
               "Beep duration out of bounds");
#endif

void __stdcall start(void)
{
    (void)Beep(440, 10);
    ExitProcess(0);
}
