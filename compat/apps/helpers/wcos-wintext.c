/* wcos-wintext: scriptable window check for the WCOS Wine guest tests.
 * Written by WCOS from the public Win32 API documentation (EnumWindows, GetWindowTextW,
 * EnumChildWindows, WM_GETTEXT, WM_CLOSE). Build:
 *   x86_64-w64-mingw32-gcc -O2 -municode -o wcos-wintext.exe wcos-wintext.c -luser32
 *
 * Usage: wcos-wintext.exe [--close] TITLE-SUBSTRING [TIMEOUT-SECONDS]
 * Waits (default 60 s) for a visible top-level window whose title contains TITLE-SUBSTRING,
 * then prints, as UTF-8:
 *   WINTEXT title=<window title>
 *   WINTEXT class=<window class>
 *   WINTEXT edit=<text of the first Edit/RichEdit child, CR/LF shown as \n>   (if any)
 * With --close it then posts WM_CLOSE to the window and waits up to 20 s for it to go away
 * (prints "WINTEXT closed=1" or "WINTEXT closed=0").
 * Exit: 0 found (and closed, with --close), 1 not found in time, 2 usage, 3 did not close. */
#define WIN32_LEAN_AND_MEAN
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static const wchar_t *g_want;
static HWND g_found;
static HWND g_edit;

static void put_utf8(const char *label, const wchar_t *w)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    char *s = malloc(n > 0 ? (size_t)n : 1);
    if (!s) return;
    if (n <= 0) s[0] = 0; else WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
    printf("WINTEXT %s=", label);
    for (char *p = s; *p; p++) {
        if (*p == '\r') continue;
        if (*p == '\n') fputs("\\n", stdout); else putchar(*p);
    }
    putchar('\n');
    free(s);
}

static BOOL CALLBACK top_cb(HWND h, LPARAM lp)
{
    (void)lp;
    wchar_t title[512];
    if (!IsWindowVisible(h)) return TRUE;
    if (GetWindowTextW(h, title, 512) <= 0) return TRUE;
    if (wcsstr(title, g_want)) { g_found = h; return FALSE; }
    return TRUE;
}

static BOOL CALLBACK child_cb(HWND h, LPARAM lp)
{
    (void)lp;
    wchar_t cls[128];
    if (GetClassNameW(h, cls, 128) > 0 && (_wcsicmp(cls, L"Edit") == 0 || wcsstr(cls, L"RichEdit") || wcsstr(cls, L"RICHEDIT"))) {
        g_edit = h;
        return FALSE;
    }
    return TRUE;
}

int wmain(int argc, wchar_t **argv)
{
    int i = 1, do_close = 0;
    if (i < argc && wcscmp(argv[i], L"--close") == 0) { do_close = 1; i++; }
    if (i >= argc) { fprintf(stderr, "usage: wcos-wintext [--close] TITLE-SUBSTRING [TIMEOUT-SECONDS]\n"); return 2; }
    g_want = argv[i++];
    int timeout = (i < argc) ? _wtoi(argv[i]) : 60;
    if (timeout <= 0) timeout = 60;
    for (int t = 0; t < timeout * 4 && !g_found; t++) {
        EnumWindows(top_cb, 0);
        if (!g_found) Sleep(250);
    }
    if (!g_found) { printf("WINTEXT found=0\n"); return 1; }
    wchar_t buf[512];
    printf("WINTEXT found=1\n");
    GetWindowTextW(g_found, buf, 512); put_utf8("title", buf);
    GetClassNameW(g_found, buf, 512); put_utf8("class", buf);
    EnumChildWindows(g_found, child_cb, 0);
    if (g_edit) {
        LRESULT n = SendMessageW(g_edit, WM_GETTEXTLENGTH, 0, 0);
        if (n > 1 << 20) n = 1 << 20;
        wchar_t *text = calloc((size_t)n + 1, sizeof(wchar_t));
        if (text) {
            SendMessageW(g_edit, WM_GETTEXT, (WPARAM)(n + 1), (LPARAM)text);
            put_utf8("edit", text);
            free(text);
        }
    }
    fflush(stdout);
    if (!do_close) return 0;
    PostMessageW(g_found, WM_CLOSE, 0, 0);
    for (int t = 0; t < 80; t++) {
        if (!IsWindow(g_found)) { printf("WINTEXT closed=1\n"); return 0; }
        Sleep(250);
    }
    printf("WINTEXT closed=0\n");
    return 3;
}
