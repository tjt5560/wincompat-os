/* SPDX-License-Identifier: MPL-2.0
 * wcos-hung.exe NAME.EXE: do the windows of this program respond?
 *
 * Prints one line: "wcos-hung: hung", "wcos-hung: responding" or "wcos-hung: unknown".
 * It says "hung" only if every visible window of every process with that name is hung, so one stuck copy beside
 * a working one gives "unknown". It only looks: it sends no messages and closes nothing. wcos-open runs it.
 */
#include <windows.h>
#include <stdio.h>
#include <wchar.h>

static const wchar_t *wanted;
static int hung, fine;

static BOOL CALLBACK look(HWND window, LPARAM unused)
{
    wchar_t path[1024], *name;
    DWORD pid = 0, size = 1024;
    HANDLE process;
    BOOL ok;

    (void)unused;
    if (!IsWindowVisible(window) || !GetWindowThreadProcessId(window, &pid)) return TRUE;
    if (!(process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid))) return TRUE;
    ok = QueryFullProcessImageNameW(process, 0, path, &size);
    CloseHandle(process);
    if (!ok) return TRUE;
    name = wcsrchr(path, L'\\');
    if (CompareStringOrdinal(name ? name + 1 : path, -1, wanted, -1, TRUE) != CSTR_EQUAL) return TRUE;
    if (IsHungAppWindow(window)) hung++;
    else fine++;
    return TRUE;
}

int wmain(int argc, wchar_t **argv)
{
    if (argc != 2) return 2;
    wanted = argv[1];
    if (!EnumWindows(look, 0)) return 1;
    puts(hung && !fine ? "wcos-hung: hung" : fine && !hung ? "wcos-hung: responding" : "wcos-hung: unknown");
    return 0;
}
