/* SPDX-License-Identifier: MPL-2.0
 * wcos-hung.exe NAME.EXE: do the windows of this program respond?
 *
 * Prints one line: "wcos-hung: hung", "wcos-hung: responding" or "wcos-hung: unknown".
 * It says "hung" only if every visible window of every process with that name is hung, so one stuck copy beside
 * a working one gives "unknown". It only looks: it sends no messages and closes nothing. wcos-open runs it.
 */
#include <windows.h>
#include <limits.h>
#include <stdio.h>
#include <wchar.h>

#define WCOS_HUNG_MAX_NAME 260

static const wchar_t *wanted;
static unsigned int hung, fine;

static int valid_exe_name(const wchar_t *s)
{
    if (!s || !s[0]) return 0;
    size_t len = 0;
    int all_ws = 1;
    for (; s[len]; len++) {
        wchar_t ch = s[len];
        if (len >= WCOS_HUNG_MAX_NAME) return 0;
        if (ch < 0x20 || ch == 0x7f || ch == L'\\' || ch == L'/' || ch == L':') return 0;
        if (ch != L' ') all_ws = 0;
    }
    if (all_ws) return 0;
    if (wcscmp(s, L".") == 0 || wcscmp(s, L"..") == 0) return 0;
    return 1;
}

static BOOL CALLBACK look(HWND window, LPARAM unused)
{
    wchar_t path[1024];
    const wchar_t *name, *bs, *fs;
    DWORD pid = 0, size = (DWORD)(sizeof path / sizeof path[0]);
    HANDLE process;
    BOOL ok;

    (void)unused;
    if (!IsWindowVisible(window) || !GetWindowThreadProcessId(window, &pid) || pid == 0) return TRUE;
    if (!(process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid))) return TRUE;
    path[0] = L'\0';
    ok = QueryFullProcessImageNameW(process, 0, path, &size);
    CloseHandle(process);
    if (!ok || size == 0 || size >= (DWORD)(sizeof path / sizeof path[0])) return TRUE;
    path[size] = L'\0';
    path[(sizeof path / sizeof path[0]) - 1] = L'\0';
    bs = wcsrchr(path, L'\\');
    fs = wcsrchr(path, L'/');
    name = (bs && (!fs || bs > fs)) ? (bs + 1) : (fs ? (fs + 1) : path);
    if (CompareStringOrdinal(name, -1, wanted, -1, TRUE) != CSTR_EQUAL) return TRUE;
    if (IsHungAppWindow(window)) {
        if (hung < UINT_MAX) hung++;
    } else {
        if (fine < UINT_MAX) fine++;
    }
    return TRUE;
}

int wmain(int argc, wchar_t **argv)
{
    if (!argv) return 2;
    if (argc != 2 || !argv[1] || !valid_exe_name(argv[1])) return 2;
    hung = 0;
    fine = 0;
    wanted = argv[1];
    if (!EnumWindows(look, 0)) return 1;
    puts(hung && !fine ? "wcos-hung: hung" : fine && !hung ? "wcos-hung: responding" : "wcos-hung: unknown");
    return 0;
}
