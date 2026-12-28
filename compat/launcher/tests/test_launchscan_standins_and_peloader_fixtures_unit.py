#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit/contract tests for launch-scan stand-in scripts, win32.h, and PE loader fixtures.

Covers:
  - compat/launcher/guest/launch-scan-units/usr/libexec/wcos-launchscan/standin-wine
  - compat/launcher/guest/launch-scan-units/usr/libexec/wcos-launchscan/standin-wineserver
  - compat/peloader/src/win32.h (and ABI parity with win32.c)
  - compat/peloader/fixtures/src/{hello_crt.c,hello_min.c,msgbox.c,unimpl.c}

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
STANDIN_DIR = (
    REPO
    / "compat"
    / "launcher"
    / "guest"
    / "launch-scan-units"
    / "usr"
    / "libexec"
    / "wcos-launchscan"
)
STANDIN_WINE = STANDIN_DIR / "standin-wine"
STANDIN_WINESERVER = STANDIN_DIR / "standin-wineserver"
WIN32_H = REPO / "compat" / "peloader" / "src" / "win32.h"
WIN32_C = REPO / "compat" / "peloader" / "src" / "win32.c"
FIXTURES_DIR = REPO / "compat" / "peloader" / "fixtures"
FIXTURES_SRC = FIXTURES_DIR / "src"
FIXTURES_BIN = FIXTURES_DIR / "bin"
FIXTURES_MAKE = FIXTURES_DIR / "Makefile"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
    }
)

FORBIDDEN_SHELL_AND_C_NET_TOKENS = (
    "curl",
    "wget",
    "netcat",
    "socat",
    "http://",
    "https://",
    "winsock",
    "ws2_32",
    "wininet",
    "winhttp",
    "sys/socket.h",
    "netdb.h",
    "arpa/inet.h",
)


def _is_executable(path: Path) -> bool:
    return bool(path.stat().st_mode & stat.S_IXUSR)


class TestLaunchScanStandinsAndPeloaderFixtures(unittest.TestCase):
    def test_standin_wine_syntax_and_behavior(self) -> None:
        self.assertTrue(STANDIN_WINE.is_file(), f"missing {STANDIN_WINE}")
        self.assertTrue(_is_executable(STANDIN_WINE), "standin-wine must be executable")
        src = STANDIN_WINE.read_text(encoding="utf-8")
        self.assertTrue(src.startswith("#!/bin/sh\n"))
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("TEST ONLY", src)

        syntax = subprocess.run(
            ["sh", "-n", str(STANDIN_WINE)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        # Invoke with a representative Windows path and extra args.
        exe_arg = "/tmp/wcos-demo-app.exe"
        res = subprocess.run(
            [str(STANDIN_WINE), exe_arg, "--flag", "value"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stderr, "")
        line = res.stdout.strip()
        self.assertTrue(line.startswith("WCOS-LAUNCHSCAN-APP: started "), line)
        self.assertIn(f"uid={os.getuid()}", line)
        self.assertIn("cgroup=", line)
        self.assertTrue(line.endswith(f"exe={exe_arg}"), line)

        # Invoke with no arguments: still exits 0 and emits empty exe=.
        res_empty = subprocess.run(
            [str(STANDIN_WINE)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_empty.returncode, 0, res_empty.stderr)
        self.assertEqual(res_empty.stderr, "")
        self.assertTrue(res_empty.stdout.strip().endswith("exe="), res_empty.stdout)

    def test_standin_wineserver_syntax_and_behavior(self) -> None:
        self.assertTrue(STANDIN_WINESERVER.is_file(), f"missing {STANDIN_WINESERVER}")
        self.assertTrue(
            _is_executable(STANDIN_WINESERVER), "standin-wineserver must be executable"
        )
        src = STANDIN_WINESERVER.read_text(encoding="utf-8")
        self.assertTrue(src.startswith("#!/bin/sh\n"))
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("TEST ONLY", src)
        self.assertIn("sleep 900", src)

        syntax = subprocess.run(
            ["sh", "-n", str(STANDIN_WINESERVER)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        # Prepend a temporary mock `sleep` on PATH so no real `sleep 900` lingers.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            marker = tmp_path / "sleep_args.txt"
            mock_sleep = tmp_path / "sleep"
            mock_sleep.write_text(
                f"#!/bin/sh\nprintf '%s\\n' \"$*\" > \"{marker}\"\nexit 0\n",
                encoding="utf-8",
            )
            mock_sleep.chmod(0o755)

            env = dict(os.environ)
            env["PATH"] = f"{tmp_path}:{env.get('PATH', '/usr/bin:/bin')}"

            res = subprocess.run(
                [str(STANDIN_WINESERVER), "-p"],
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout, "")
            self.assertEqual(res.stderr, "")

            # Backgrounded mock `sleep` writes the marker almost instantaneously.
            deadline = time.monotonic() + 2.0
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(marker.exists(), "standin-wineserver did not invoke sleep")
            self.assertEqual(marker.read_text(encoding="utf-8").strip(), "900")

    def test_win32_h_header_and_abi_contract(self) -> None:
        self.assertTrue(WIN32_H.is_file(), f"missing {WIN32_H}")
        self.assertTrue(WIN32_C.is_file(), f"missing {WIN32_C}")

        hdr = WIN32_H.read_text(encoding="utf-8")
        impl = WIN32_C.read_text(encoding="utf-8")

        self.assertIn("SPDX-License-Identifier: MPL-2.0", hdr)
        self.assertIn("#ifndef WCOS_WIN32_H", hdr)
        self.assertIn("#define WCOS_WIN32_H", hdr)
        self.assertIn("#include <stdint.h>", hdr)
        self.assertIn("#endif", hdr)

        expected_decls = (
            "void *win32_resolve(const char *dll, const char *name, uint16_t ordinal, int by_ordinal);",
            "void *win32_unimplemented_stub(void);",
            "int win32_run_exe(void *entry, const char *cmdline);",
            "int win32_export_count(void);",
            "const char *win32_export_name(int i, const char **dll);",
        )
        for decl in expected_decls:
            self.assertIn(decl, hdr, f"missing declaration in win32.h: {decl}")
            # Verify the matching definition signature exists in win32.c.
            self.assertIn(decl[:-1], impl, f"missing definition in win32.c: {decl[:-1]}")

        # ABI contract in win32.c: Microsoft x64 calling convention and trap exit code 3.
        self.assertIn("__attribute__((ms_abi))", impl)
        self.assertIn("g_exit_code = 3;", impl)
        exports = re.findall(r'\{"([^"]+\.dll)",\s*"([^"]+)",', impl)
        self.assertEqual(len(exports), 387, f"unexpected export count: {exports}")
        self.assertEqual(len(set(exports)), len(exports), f"duplicate export entries: {exports}")
        export_pairs = set(exports)
        for needed in (
            ("kernel32.dll", "GetStdHandle"),
            ("kernel32.dll", "WriteFile"),
            ("kernel32.dll", "lstrlenA"),
            ("kernel32.dll", "ExitProcess"),
            ("kernel32.dll", "CreateFileW"),
            ("kernel32.dll", "WaitForSingleObject"),
            ("user32.dll", "MessageBoxA"),
            ("shlwapi.dll", "PathAppendW"),
            ("shlwapi.dll", "PathFileExistsW"),
            ("shlwapi.dll", "StrStrW"),
            ("shlwapi.dll", "StrStrIW"),
            ("shlwapi.dll", "StrRStrIW"),
            ("bcrypt.dll", "BCryptOpenAlgorithmProvider"),
            ("bcrypt.dll", "BCryptCloseAlgorithmProvider"),
            ("bcrypt.dll", "BCryptGetProperty"),
            ("bcrypt.dll", "BCryptCreateHash"),
            ("bcrypt.dll", "BCryptHashData"),
            ("bcrypt.dll", "BCryptFinishHash"),
            ("bcrypt.dll", "BCryptDestroyHash"),
            ("msimg32.dll", "GradientFill"),
            ("msimg32.dll", "AlphaBlend"),
            ("gdi32.dll", "CreateCompatibleDC"),
            ("gdi32.dll", "CreateDIBSection"),
            ("gdi32.dll", "SelectObject"),
            ("gdi32.dll", "DeleteDC"),
            ("gdi32.dll", "DeleteObject"),
            ("shlwapi.dll", "SHGetValueW"),
            ("shlwapi.dll", "SHSetValueW"),
            ("shlwapi.dll", "SHDeleteValueW"),
            ("shlwapi.dll", "SHDeleteKeyW"),
            ("shlwapi.dll", "UrlEscapeW"),
            ("wininet.dll", "InternetOpenW"),
            ("wininet.dll", "InternetConnectW"),
            ("wininet.dll", "HttpOpenRequestW"),
            ("wininet.dll", "HttpSendRequestA"),
            ("wininet.dll", "InternetOpenUrlW"),
            ("wininet.dll", "InternetReadFile"),
            ("wininet.dll", "HttpQueryInfoW"),
            ("wininet.dll", "InternetSetOptionW"),
            ("wininet.dll", "InternetGetLastResponseInfoA"),
            ("wininet.dll", "InternetCloseHandle"),
            ("oleaut32.dll", "SysAllocString"),
            ("oleaut32.dll", "SysFreeString"),
            ("oleaut32.dll", "VariantInit"),
            ("oleaut32.dll", "VariantClear"),
            ("oleaut32.dll", "VariantChangeType"),
            ("comdlg32.dll", "ChooseColorW"),
            ("comdlg32.dll", "GetSaveFileNameW"),
            ("comdlg32.dll", "GetOpenFileNameW"),
            ("userenv.dll", "GetUserProfileDirectoryW"),
            ("powrprof.dll", "CallNtPowerInformation"),
            ("virtdisk.dll", "OpenVirtualDisk"),
            ("virtdisk.dll", "CompactVirtualDisk"),
            ("mpr.dll", "WNetAddConnection2W"),
            ("shlwapi.dll", "QISearch"),
            ("urlmon.dll", "CoInternetGetSession"),
            ("uiautomationcore.dll", "UiaRaiseStructureChangedEvent"),
            ("uiautomationcore.dll", "UiaGetReservedNotSupportedValue"),
            ("uiautomationcore.dll", "UiaRaiseAutomationEvent"),
            ("uiautomationcore.dll", "UiaReturnRawElementProvider"),
            ("uiautomationcore.dll", "UiaHostProviderFromHwnd"),
            ("gdiplus.dll", "GdiplusStartup"),
            ("gdiplus.dll", "GdiplusShutdown"),
            ("gdiplus.dll", "GdipAlloc"),
            ("gdiplus.dll", "GdipFree"),
            ("gdiplus.dll", "GdipDeleteBrush"),
            ("gdiplus.dll", "GdipDeleteFont"),
            ("gdiplus.dll", "GdipDeleteFontFamily"),
            ("gdiplus.dll", "GdipDeleteGraphics"),
            ("gdiplus.dll", "GdipDeleteMatrix"),
            ("gdiplus.dll", "GdipDeletePath"),
            ("gdiplus.dll", "GdipDeletePen"),
            ("gdiplus.dll", "GdipDeleteRegion"),
            ("gdiplus.dll", "GdipDeleteStringFormat"),
            ("gdiplus.dll", "GdipDisposeImage"),
            ("gdiplus.dll", "GdipDisposeImageAttributes"),
            ("gdiplus.dll", "GdipCreateImageAttributes"),
            ("gdiplus.dll", "GdipCreateBitmapFromScan0"),
            ("gdiplus.dll", "GdipCreateBitmapFromGraphics"),
            ("gdiplus.dll", "GdipCreateBitmapFromGdiDib"),
            ("gdiplus.dll", "GdipCreateBitmapFromHBITMAP"),
            ("gdiplus.dll", "GdipCreateBitmapFromStream"),
            ("gdiplus.dll", "GdipCreatePath"),
            ("gdiplus.dll", "GdipCreateFont"),
            ("gdiplus.dll", "GdipCreateFontFamilyFromName"),
            ("gdiplus.dll", "GdipCreateFontFromDC"),
            ("gdiplus.dll", "GdipCreateFontFromLogfontA"),
            ("gdiplus.dll", "GdipCreateStringFormat"),
            ("gdiplus.dll", "GdipCreateRegion"),
            ("gdiplus.dll", "GdipCreateMatrix"),
            ("gdiplus.dll", "GdipCreateSolidFill"),
            ("gdiplus.dll", "GdipCreatePen1"),
            ("gdiplus.dll", "GdipCreatePen2"),
            ("gdiplus.dll", "GdipCreateHatchBrush"),
            ("gdiplus.dll", "GdipCreateFromHDC"),
            ("gdiplus.dll", "GdipCloneBrush"),
            ("gdiplus.dll", "GdipCloneImage"),
            ("gdiplus.dll", "GdipCloneStringFormat"),
            ("gdiplus.dll", "GdipGetImagePixelFormat"),
            ("gdiplus.dll", "GdipGetImageHorizontalResolution"),
            ("gdiplus.dll", "GdipGetPropertyItem"),
            ("gdiplus.dll", "GdipGetPropertyItemSize"),
            ("gdiplus.dll", "GdipGetImageHeight"),
            ("gdiplus.dll", "GdipGetImageWidth"),
            ("gdiplus.dll", "GdipGetFamily"),
            ("gdiplus.dll", "GdipGetFamilyName"),
            ("gdiplus.dll", "GdipGetLogFontW"),
            ("gdiplus.dll", "GdipGetFontHeight"),
            ("gdiplus.dll", "GdipGetClip"),
            ("gdiplus.dll", "GdipGetRegionHRgn"),
            ("gdiplus.dll", "GdipGetRegionBounds"),
            ("gdiplus.dll", "GdipGetStringFormatFlags"),
            ("gdiplus.dll", "GdipGetImageEncodersSize"),
            ("gdiplus.dll", "GdipGetImageEncoders"),
            ("gdiplus.dll", "GdipImageGetFrameCount"),
            ("gdiplus.dll", "GdipStringFormatGetGenericDefault"),
            ("gdiplus.dll", "GdipStringFormatGetGenericTypographic"),
            ("gdiplus.dll", "GdipGetGenericFontFamilySansSerif"),
            ("gdiplus.dll", "GdipImageSelectActiveFrame"),
            ("gdiplus.dll", "GdipSetPageUnit"),
            ("gdiplus.dll", "GdipCloneBitmapAreaI"),
            ("gdiplus.dll", "GdipSetInterpolationMode"),
            ("gdiplus.dll", "GdipSetSmoothingMode"),
            ("gdiplus.dll", "GdipBitmapLockBits"),
            ("gdiplus.dll", "GdipBitmapUnlockBits"),
            ("gdiplus.dll", "GdipSetCompositingQuality"),
            ("gdiplus.dll", "GdipBitmapSetResolution"),
            ("gdiplus.dll", "GdipSetStringFormatFlags"),
            ("gdiplus.dll", "GdipSetStringFormatAlign"),
            ("gdiplus.dll", "GdipSetSolidFillColor"),
            ("gdiplus.dll", "GdipSetImageAttributesWrapMode"),
            ("gdiplus.dll", "GdipSetTextRenderingHint"),
            ("gdiplus.dll", "GdipSetCompositingMode"),
            ("gdiplus.dll", "GdipSetStringFormatTrimming"),
            ("gdiplus.dll", "GdipSetStringFormatLineAlign"),
            ("gdiplus.dll", "GdipSetStringFormatMeasurableCharacterRanges"),
            ("gdiplus.dll", "GdipSetPropertyItem"),
            ("gdiplus.dll", "GdipSetPenDashStyle"),
            ("gdiplus.dll", "GdipTranslateWorldTransform"),
            ("gdiplus.dll", "GdipRotateWorldTransform"),
            ("gdiplus.dll", "GdipResetWorldTransform"),
            ("gdiplus.dll", "GdipScaleWorldTransform"),
            ("gdiplus.dll", "GdipSetWorldTransform"),
            ("gdiplus.dll", "GdipInvertMatrix"),
            ("gdiplus.dll", "GdipTranslateMatrix"),
            ("gdiplus.dll", "GdipTransformMatrixPoints"),
            ("gdiplus.dll", "GdipScaleMatrix"),
            ("gdiplus.dll", "GdipRotateMatrix"),
            ("gdiplus.dll", "GdipGetImageGraphicsContext"),
            ("gdiplus.dll", "GdipMeasureString"),
            ("gdiplus.dll", "GdipWindingModeOutline"),
            ("gdiplus.dll", "GdipAddPathRectangleI"),
            ("gdiplus.dll", "GdipGetDC"),
            ("gdiplus.dll", "GdipReleaseDC"),
            ("gdiplus.dll", "GdipCreateHBITMAPFromBitmap"),
            ("gdiplus.dll", "GdipSaveImageToFile"),
            ("gdiplus.dll", "GdipMeasureCharacterRanges"),
            ("gdiplus.dll", "GdipImageRotateFlip"),
            ("gdiplus.dll", "GdipDrawLine"),
            ("gdiplus.dll", "GdipDrawImageRectRect"),
            ("gdiplus.dll", "GdipDrawImageI"),
            ("gdiplus.dll", "GdipDrawString"),
            ("gdiplus.dll", "GdipFillPath"),
            ("gdiplus.dll", "GdipFillEllipseI"),
            ("gdiplus.dll", "GdipDrawImageRectRectI"),
            ("gdiplus.dll", "GdipDrawLineI"),
            ("gdiplus.dll", "GdipDrawRectangleI"),
            ("gdiplus.dll", "GdipFillRectangleI"),
            ("gdiplus.dll", "GdipDrawPath"),
            ("kernel32.dll", "GetFinalPathNameByHandleW"),
            ("kernel32.dll", "GetLogicalProcessorInformation"),
            ("kernel32.dll", "GetNativeSystemInfo"),
            ("kernel32.dll", "GetSystemTimes"),
            ("kernel32.dll", "GetTimeZoneInformationForYear"),
            ("kernel32.dll", "IsWow64Process"),
            ("kernel32.dll", "LocaleNameToLCID"),
            ("kernel32.dll", "ProcessIdToSessionId"),
            ("advapi32.dll", "RegDeleteKeyExW"),
            ("rpcrt4.dll", "UuidCreate"),
            ("crypt32.dll", "CertCloseStore"),
            ("crypt32.dll", "CertDuplicateCertificateContext"),
            ("crypt32.dll", "CertFindCertificateInStore"),
            ("crypt32.dll", "CertFindChainInStore"),
            ("crypt32.dll", "CertFreeCertificateContext"),
            ("crypt32.dll", "CertGetNameStringW"),
            ("crypt32.dll", "CertNameToStrW"),
            ("crypt32.dll", "CertOpenStore"),
            ("crypt32.dll", "CertOpenSystemStoreW"),
            ("crypt32.dll", "CryptDecodeObject"),
            ("crypt32.dll", "PFXImportCertStore"),
            ("uxtheme.dll", "BeginBufferedAnimation"),
            ("uxtheme.dll", "BeginBufferedPaint"),
            ("uxtheme.dll", "BufferedPaintInit"),
            ("uxtheme.dll", "BufferedPaintRenderAnimation"),
            ("uxtheme.dll", "BufferedPaintSetAlpha"),
            ("uxtheme.dll", "BufferedPaintStopAllAnimations"),
            ("uxtheme.dll", "BufferedPaintUnInit"),
            ("uxtheme.dll", "DrawThemeTextEx"),
            ("uxtheme.dll", "EndBufferedAnimation"),
            ("uxtheme.dll", "EndBufferedPaint"),
            ("uxtheme.dll", "OpenThemeDataForDpi"),
            ("user32.dll", "AdjustWindowRectExForDpi"),
            ("user32.dll", "AreDpiAwarenessContextsEqual"),
            ("user32.dll", "CloseGestureInfoHandle"),
            ("user32.dll", "GetDpiForWindow"),
            ("user32.dll", "GetGestureInfo"),
            ("user32.dll", "GetSystemMetricsForDpi"),
            ("user32.dll", "GetWindowDpiAwarenessContext"),
            ("user32.dll", "PhysicalToLogicalPoint"),
            ("user32.dll", "SetGestureConfig"),
            ("user32.dll", "SystemParametersInfoForDpi"),
            ("dwmapi.dll", "DwmDefWindowProc"),
            ("dwmapi.dll", "DwmExtendFrameIntoClientArea"),
            ("dwmapi.dll", "DwmGetColorizationColor"),
            ("dwmapi.dll", "DwmGetWindowAttribute"),
            ("dwmapi.dll", "DwmIsCompositionEnabled"),
            ("dwmapi.dll", "DwmSetWindowAttribute"),
            ("imm32.dll", "ImmAssociateContextEx"),
            ("imm32.dll", "ImmGetContext"),
            ("imm32.dll", "ImmGetConversionStatus"),
            ("imm32.dll", "ImmGetVirtualKey"),
            ("imm32.dll", "ImmIsIME"),
            ("imm32.dll", "ImmReleaseContext"),
            ("imm32.dll", "ImmSetConversionStatus"),
            ("imm32.dll", "ImmSetOpenStatus"),
            ("shcore.dll", "GetDpiForMonitor"),
            ("shcore.dll", "GetProcessDpiAwareness"),
            ("shcore.dll", "GetScaleFactorForMonitor"),
            ("shell32.dll", "SHCreateItemFromParsingName"),
            ("shell32.dll", "SHGetKnownFolderPath"),
            ("wtsapi32.dll", "WTSRegisterSessionNotification"),
            ("wtsapi32.dll", "WTSUnRegisterSessionNotification"),
            ("windowscodecs.dll", "WICConvertBitmapSource"),
            ("advapi32.dll", "OpenProcessToken"),
            ("advapi32.dll", "SystemFunction036"),
            ("advapi32.dll", "GetFileSecurityW"),
            ("advapi32.dll", "SetFileSecurityW"),
            ("advapi32.dll", "RegOpenKeyExW"),
            ("advapi32.dll", "AdjustTokenPrivileges"),
            ("advapi32.dll", "LookupPrivilegeValueW"),
            ("advapi32.dll", "RegQueryValueExW"),
            ("advapi32.dll", "RegCloseKey"),
            ("user32.dll", "CharUpperW"),
            ("user32.dll", "CharPrevExA"),
            ("oleaut32.dll", "SysAllocStringLen"),
            ("oleaut32.dll", "SysStringLen"),
            ("oleaut32.dll", "VariantCopy"),
            ("msvcrt.dll", "memcpy"),
            ("msvcrt.dll", "memmove"),
            ("msvcrt.dll", "memset"),
            ("msvcrt.dll", "memcmp"),
            ("msvcrt.dll", "strlen"),
            ("msvcrt.dll", "strcmp"),
            ("msvcrt.dll", "wcscmp"),
            ("msvcrt.dll", "wcsstr"),
            ("msvcrt.dll", "malloc"),
            ("msvcrt.dll", "realloc"),
            ("msvcrt.dll", "free"),
            ("kernel32.dll", "CompareFileTime"),
            ("kernel32.dll", "FileTimeToSystemTime"),
            ("kernel32.dll", "FileTimeToDosDateTime"),
            ("kernel32.dll", "DosDateTimeToFileTime"),
            ("kernel32.dll", "VirtualAlloc"),
            ("kernel32.dll", "VirtualFree"),
            ("msvcrt.dll", "_iob"),
            ("msvcrt.dll", "fflush"),
            ("msvcrt.dll", "fputc"),
            ("msvcrt.dll", "fputs"),
            ("msvcrt.dll", "fgetc"),
            ("msvcrt.dll", "__getmainargs"),
            ("msvcrt.dll", "_initterm"),
            ("msvcrt.dll", "_onexit"),
            ("msvcrt.dll", "exit"),
            ("msvcrt.dll", "_exit"),
            ("kernel32.dll", "CreateDirectoryW"),
            ("kernel32.dll", "RemoveDirectoryW"),
            ("kernel32.dll", "DeleteFileW"),
            ("kernel32.dll", "MoveFileW"),
            ("kernel32.dll", "GetCurrentDirectoryW"),
            ("kernel32.dll", "SetCurrentDirectoryW"),
            ("kernel32.dll", "FindFirstFileW"),
            ("kernel32.dll", "FindNextFileW"),
            ("kernel32.dll", "FindClose"),
            ("kernel32.dll", "GetFileAttributesW"),
            ("kernel32.dll", "GetFileInformationByHandle"),
            ("kernel32.dll", "GetFileSize"),
            ("kernel32.dll", "SetFilePointer"),
            ("kernel32.dll", "SetEndOfFile"),
            ("kernel32.dll", "GetTempPathW"),
            ("kernel32.dll", "SetFileTime"),
            ("kernel32.dll", "SetFileAttributesW"),
            ("kernel32.dll", "GetSystemInfo"),
            ("kernel32.dll", "GlobalMemoryStatusEx"),
            ("kernel32.dll", "GetDiskFreeSpaceExW"),
            ("kernel32.dll", "GetDiskFreeSpaceW"),
            ("kernel32.dll", "FileTimeToLocalFileTime"),
            ("kernel32.dll", "LocalFileTimeToFileTime"),
            ("kernel32.dll", "CreateFileMappingW"),
            ("kernel32.dll", "OpenFileMappingW"),
            ("kernel32.dll", "MapViewOfFile"),
            ("kernel32.dll", "UnmapViewOfFile"),
            ("kernel32.dll", "WaitForMultipleObjects"),
            ("kernel32.dll", "CreateSemaphoreW"),
            ("kernel32.dll", "ReleaseSemaphore"),
            ("msvcrt.dll", "_beginthreadex"),
            ("kernel32.dll", "ResumeThread"),
            ("kernel32.dll", "OpenEventW"),
            ("kernel32.dll", "GetProcessAffinityMask"),
            ("kernel32.dll", "SetProcessAffinityMask"),
            ("kernel32.dll", "SetThreadAffinityMask"),
            ("msvcrt.dll", "__initenv"),
            ("msvcrt.dll", "__setusermatherr"),
            ("msvcrt.dll", "_commode"),
            ("msvcrt.dll", "_fmode"),
            ("msvcrt.dll", "__set_app_type"),
            ("msvcrt.dll", "_isatty"),
            ("msvcrt.dll", "_get_osfhandle"),
            ("kernel32.dll", "SetConsoleMode"),
            ("kernel32.dll", "GetConsoleScreenBufferInfo"),
            ("kernel32.dll", "SetConsoleCtrlHandler"),
            ("kernel32.dll", "GetOEMCP"),
            ("kernel32.dll", "SetFileApisToOEM"),
            ("kernel32.dll", "GetVersion"),
            ("kernel32.dll", "GetLargePageMinimum"),
            ("kernel32.dll", "GetProcessTimes"),
            ("kernel32.dll", "GetModuleFileNameW"),
            ("kernel32.dll", "FormatMessageW"),
            ("kernel32.dll", "LoadLibraryW"),
            ("kernel32.dll", "FreeLibrary"),
            ("kernel32.dll", "MoveFileWithProgressW"),
            ("kernel32.dll", "CreateHardLinkW"),
            ("kernel32.dll", "FindFirstStreamW"),
            ("kernel32.dll", "FindNextStreamW"),
            ("kernel32.dll", "GetLogicalDriveStringsW"),
            ("kernel32.dll", "DeviceIoControl"),
            ("msvcrt.dll", "_cexit"),
            ("msvcrt.dll", "_c_exit"),
            ("msvcrt.dll", "__dllonexit"),
            ("msvcrt.dll", "_XcptFilter"),
            ("msvcrt.dll", "?terminate@@YAXXZ"),
            ("msvcrt.dll", "_purecall"),
            ("msvcrt.dll", "??1type_info@@UEAA@XZ"),
            ("msvcrt.dll", "__C_specific_handler"),
            ("msvcrt.dll", "__CxxFrameHandler"),
            ("msvcrt.dll", "_CxxThrowException"),
        ):
            self.assertIn(needed, export_pairs)
        # `Beep` is deliberately absent so unimpl.c exercises the trap stub.
        self.assertNotIn(("kernel32.dll", "Beep"), export_pairs)

        # Standalone C11 header syntax check when gcc is present on the host.
        gcc = shutil.which("gcc")
        if gcc:
            chk = subprocess.run(
                [
                    gcc,
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-fsyntax-only",
                    f"-I{WIN32_H.parent}",
                    "-x",
                    "c",
                    "-",
                ],
                input='#include "win32.h"\n',
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(chk.returncode, 0, chk.stderr)

    def test_peloader_fixture_sources_and_binaries_contract(self) -> None:
        fixture_specs = {
            "hello_crt.c": (
                "#include <stdio.h>",
                "int main(int argc, char **argv)",
                "printf(",
                "return 0;",
            ),
            "hello_min.c": (
                "#include <windows.h>",
                "const char *lines[]",
                "void __stdcall start(void)",
                "GetStdHandle(STD_OUTPUT_HANDLE)",
                "WriteFile(",
                "lstrlenA(",
                "ExitProcess(42);",
            ),
            "msgbox.c": (
                "#include <windows.h>",
                "void __stdcall start(void)",
                "MessageBoxA(",
                "MB_OK",
                "IDOK",
                "ExitProcess(",
            ),
            "unimpl.c": (
                "#include <windows.h>",
                "void __stdcall start(void)",
                "Beep(440, 10);",
                "ExitProcess(0);",
            ),
        }

        makefile_text = FIXTURES_MAKE.read_text(encoding="utf-8")
        for filename, tokens in fixture_specs.items():
            path = FIXTURES_SRC / filename
            self.assertTrue(path.is_file(), f"missing fixture source {path}")
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, filename)
            for tok in tokens:
                self.assertIn(tok, src, f"{filename} missing {tok!r}")
            self.assertIn(f"src/{filename}", makefile_text)

        expected_bins = (
            "hello_min.exe",
            "msgbox.exe",
            "unimpl.exe",
            "hello_crt.exe",
            "hello_crt32.exe",
        )
        for exe_name in expected_bins:
            self.assertIn(f"bin/{exe_name}", makefile_text)
            exe_path = FIXTURES_BIN / exe_name
            self.assertTrue(exe_path.is_file(), f"missing fixture binary {exe_path}")
            data = exe_path.read_bytes()
            self.assertGreater(len(data), 64, exe_name)
            self.assertEqual(data[:2], b"MZ", f"{exe_name} does not start with MZ header")

    def test_zero_network_invariants(self) -> None:
        # AST check on this test module itself.
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    self.assertNotIn(root, FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                self.assertNotIn(root, FORBIDDEN_NET_MODULES)

        # Static zero-network scan across all 7 covered targets.
        targets = (
            STANDIN_WINE,
            STANDIN_WINESERVER,
            WIN32_H,
            FIXTURES_SRC / "hello_crt.c",
            FIXTURES_SRC / "hello_min.c",
            FIXTURES_SRC / "msgbox.c",
            FIXTURES_SRC / "unimpl.c",
        )
        for path in targets:
            lower = path.read_text(encoding="utf-8").lower()
            for tok in FORBIDDEN_SHELL_AND_C_NET_TOKENS:
                self.assertNotIn(tok, lower, f"unexpected network token {tok!r} in {path}")


if __name__ == "__main__":
    unittest.main()
