/* SPDX-License-Identifier: MIT
 * Loads childstart.dll, then starts child.exe with CreateProcessW, both from this program's own folder.
 * Purpose: see which kernel checks and launcher scans happen for a program and a DLL opened from inside Wine.
 * Exit 0 only if the DLL answered 42 and the child exited with 7. */
#include <windows.h>
#include <stdio.h>
#include <wchar.h>

#define CHILDSTART_WAIT_MS 120000U
#define CHILDSTART_MAX_WAIT_MS 300000U
#define CHILDSTART_EXPECTED_DLL_VAL 42
#define CHILDSTART_EXPECTED_EXIT 7U

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(CHILDSTART_WAIT_MS > 0U && CHILDSTART_WAIT_MS <= CHILDSTART_MAX_WAIT_MS,
               "CHILDSTART_WAIT_MS out of bounds");
_Static_assert(CHILDSTART_EXPECTED_DLL_VAL == 42, "CHILDSTART_EXPECTED_DLL_VAL must stay 42");
_Static_assert(CHILDSTART_EXPECTED_EXIT == 7U, "CHILDSTART_EXPECTED_EXIT must stay 7");
#endif

static int valid_sibling_name(const wchar_t *name)
{
    if (!name || !name[0]) return 0;
    size_t i = 0;
    for (; name[i]; i++) {
        if (i >= MAX_PATH) return 0;
        wchar_t ch = name[i];
        if (ch < 0x20 || ch == 0x7f || ch == L'\\' || ch == L'/' || ch == L':') return 0;
    }
    if (wcscmp(name, L".") == 0 || wcscmp(name, L"..") == 0) return 0;
    return 1;
}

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

static int has_dotdot_wpath(const wchar_t *p)
{
    if (!p || !p[0]) return 1;
    const wchar_t *s = p;
    while (*s) {
        while (*s == L'/' || *s == L'\\') s++;
        if (!*s) break;
        const wchar_t *e = s;
        while (*e && *e != L'/' && *e != L'\\') e++;
        if ((e - s) == 2 && s[0] == L'.' && s[1] == L'.') return 1;
        s = e;
    }
    return 0;
}

static int is_safe_regular_win_file(const wchar_t *path)
{
    if (!path || !path[0] || has_dotdot_wpath(path)) return 0;
#ifdef INVALID_FILE_ATTRIBUTES
    DWORD attrs = GetFileAttributesW(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return 0;
    if ((attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0U) return 0;
#endif
#ifdef FILE_FLAG_OPEN_REPARSE_POINT
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (GetFileType(h) != FILE_TYPE_DISK) {
        CloseHandle(h);
        return 0;
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0U) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
#endif
    return 1;
}

static int sibling(wchar_t *out, size_t out_cap, const wchar_t *name)
{
    if (!out || out_cap == 0 || !valid_sibling_name(name)) return 0;
    DWORD n = GetModuleFileNameW(NULL, out, (DWORD)out_cap);
    if (n == 0 || (size_t)n >= out_cap) return 0;
    for (DWORD i = 0; i < n; i++) {
        if (out[i] < 0x20 || out[i] == 0x7f) return 0;
    }
    if (has_dotdot_wpath(out)) return 0;
    while (n > 0 && out[n - 1] != L'\\' && out[n - 1] != L'/') n--;
    if (n == 0) return 0;
    size_t nlen = wcslen(name);
    if (nlen >= out_cap || (size_t)n > out_cap - 1 - nlen) return 0;
    wmemcpy(out + n, name, nlen);
    out[(size_t)n + nlen] = L'\0';
    return !has_dotdot_wpath(out);
}

int main(int argc, char **argv)
{
    wchar_t dll[MAX_PATH], exe[MAX_PATH];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HMODULE mod;
    FARPROC fn;
    DWORD code = 0;
    int value;

    if (argc != 1 || !argv || !argv[0]) return 2;
    if (!argv[0][0]) return 2;
    for (size_t i = 0; argv[0][i] != '\0'; i++) {
        unsigned char ch = (unsigned char)argv[0][i];
        if (ch < 0x20U || ch == 0x7fU) return 2;
    }
    if (has_dotdot_component(argv[0])) return 2;

    printf("CHILDSTART parent pid=%lu\n", (unsigned long)GetCurrentProcessId());
    fflush(stdout);
    if (!sibling(dll, MAX_PATH, L"childstart.dll") || !sibling(exe, MAX_PATH, L"child.exe")) {
        printf("CHILDSTART FAIL path\n");
        return 1;
    }
    if (!is_safe_regular_win_file(dll) || !is_safe_regular_win_file(exe)) {
        printf("CHILDSTART FAIL unsafe-sibling\n");
        return 1;
    }
    mod = LoadLibraryW(dll);
    fn = mod ? GetProcAddress(mod, "childstart_value") : NULL;
    if (!fn) {
        printf("CHILDSTART FAIL dll error=%lu\n", (unsigned long)GetLastError());
        if (mod) FreeLibrary(mod);
        return 2;
    }
    value = ((int (*)(void))(void (*)(void))fn)();
    printf("CHILDSTART dll value=%d\n", value);
    fflush(stdout);
    if (value != CHILDSTART_EXPECTED_DLL_VAL) {
        FreeLibrary(mod);
        return 2;
    }

    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    ZeroMemory(&pi, sizeof pi);
    if (!CreateProcessW(exe, NULL, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        printf("CHILDSTART FAIL start error=%lu\n", (unsigned long)GetLastError());
        FreeLibrary(mod);
        return 3;
    }
    if (WaitForSingleObject(pi.hProcess, CHILDSTART_WAIT_MS) != WAIT_OBJECT_0 || !GetExitCodeProcess(pi.hProcess, &code)) {
        printf("CHILDSTART FAIL wait\n");
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        FreeLibrary(mod);
        return 4;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    FreeLibrary(mod);
    printf("CHILDSTART child exit=%lu\n", (unsigned long)code);
    if (code != CHILDSTART_EXPECTED_EXIT) return 5;
    printf("CHILDSTART OK\n");
    return 0;
}
