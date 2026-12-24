/* SPDX-License-Identifier: MPL-2.0 */
/* WCOS minimal Win32 surface for the M0 PE loader prototype. */
#ifndef WCOS_WIN32_H
#define WCOS_WIN32_H
#include <stdint.h>

void *win32_resolve(const char *dll, const char *name, uint16_t ordinal, int by_ordinal);
void *win32_unimplemented_stub(void);
/* Run an EXE entry point; returns the process exit code (ExitProcess or return value). */
int win32_run_exe(void *entry, const char *cmdline);
/* Number of functions in the built-in export table (for coverage reports). */
int win32_export_count(void);
const char *win32_export_name(int i, const char **dll);
#endif
