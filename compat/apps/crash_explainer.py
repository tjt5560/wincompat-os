#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 7 (P7-22): Plain-language Windows/Wine crash explanation engine.

Translates raw Wine/Windows exit codes and stderr output into calm,
plain-language explanations and safe one-click profile fix suggestions.
- Zero telemetry (`telemetry_enabled: false`).
- Strict PII/secret redaction on all output excerpts (home paths, Windows user
  paths, emails, IPv4 addresses, and token-like strings).
- Never treats a normal clean exit (`exit_code == 0`) as a crash.
- Never suggests bypassing the security scanner on a scanner-blocked file.

Schema: wcos-crash-explanation-v1.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "wcos-crash-explanation-v1"
MAX_EXCERPT_CHARS = 512

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
UNIX_HOME_RE = re.compile(r"(?:/(?:home|Users)/[^/\s:\"'\)\]]+|/root(?:[\\/][^\\/\s:\"'\)\]]*)?(?![A-Za-z0-9_-]))", re.IGNORECASE)
RUN_MEDIA_USER_RE = re.compile(r"/run/media/[^/\s:\"']+", re.IGNORECASE)
MEDIA_USER_RE = re.compile(r"/media/[^/\s:\"']+", re.IGNORECASE)
MNT_USER_RE = re.compile(r"/(?:mnt|root)[\\/][^\\/\s:\"']+", re.IGNORECASE)
WIN_USER_RE = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\"']+", re.IGNORECASE)
_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s:\x27\x22\)\]]+|/root(?:[\\/][^\\/\s:\x27\x22\)\]]*)?(?![A-Za-z0-9_-])|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\x27\x22\)\]]+)",
    re.IGNORECASE,
)



def _scrub_pct_tokens(text: str, scrub_fn) -> str:
    if "%" not in text and "\\" not in text and "&" not in text:
        return text

    def _dec(m):
        tok = m.group(0)
        if "%" not in tok and "\\" not in tok and "&" not in tok:
            return tok
        decoded = tok
        if "%" in tok or "&" in tok:
            for _ in range(3):
                next_dec = decoded
                if "%" in next_dec:
                    next_dec = re.sub(
                        r"%[uU]00([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                    next_dec = re.sub(
                        r"%([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                if "&" in next_dec:
                    next_dec = re.sub(
                        r"&#(?:(\d{1,7})|[xX]([0-9A-Fa-f]{1,6}));",
                        lambda h: (
                            chr(int(h.group(1), 10) if h.group(1) else int(h.group(2), 16))
                            if 0x20 <= (int(h.group(1), 10) if h.group(1) else int(h.group(2), 16)) <= 0x7E
                            else h.group(0)
                        ),
                        next_dec,
                    )
                    next_dec = re.sub(r"&bsol;", lambda _h: "\\", next_dec, flags=re.IGNORECASE)
                    next_dec = re.sub(r"&sol;", "/", next_dec, flags=re.IGNORECASE)
                if next_dec == decoded:
                    break
                decoded = next_dec
        if decoded != tok:
            scrubbed = scrub_fn(decoded)
            if scrubbed != decoded:
                return scrubbed
        if "\\" in decoded and not (len(decoded) >= 2 and decoded[0].isalpha() and decoded[1] == ":"):
            norm = decoded.replace("\\", "/")
            scrubbed_norm = scrub_fn(norm)
            if scrubbed_norm != norm:
                return scrubbed_norm
        return tok

    return re.sub(r"(?:&#?[A-Za-z0-9]+;|[^\s\"'()\[\]{}<>,;=])+", _dec, text)

def _scrub_user_path_raw(text: object) -> str:
    return _USER_PATH_RE.sub("/<user-dir>", str(text))
TOKEN_RE = re.compile(r"\b(?:ghp_|gho_|ghu_|ghs_|sk-|pk_live_|sk_live_|Bearer\s+)[A-Za-z0-9._-]{6,}\b")
MISSING_DLL_RE = re.compile(
    r"(?:import_dll\s+Library|cannot\s+open\s+shared\s+object\s+file:?|missing\s+dll:?)\s+([A-Za-z0-9._-]+\.dll)",
    re.IGNORECASE,
)


def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

def scrub_pii(text: str, *, max_chars: int = MAX_EXCERPT_CHARS) -> str:
    """Scrub user paths, emails, IPv4 addresses, and token-like strings."""
    def _apply_pii_patterns(s: str) -> str:
        s = UNIX_HOME_RE.sub("/home/<user>", s)
        s = RUN_MEDIA_USER_RE.sub("/run/media/<user>", s)
        s = MEDIA_USER_RE.sub("/media/<user>", s)
        s = MNT_USER_RE.sub("/mnt/<user>", s)
        s = WIN_USER_RE.sub(r"C:\\Users\\<user>", s)
        s = EMAIL_RE.sub("<email>", s)
        s = IPV4_RE.sub("<ip>", s)
        s = TOKEN_RE.sub("<redacted-token>", s)
        return s

    cleaned = _scrub_pct_tokens(text, _apply_pii_patterns)
    cleaned = _apply_pii_patterns(cleaned)
    cleaned = "".join(ch if ch == "\n" or ord(ch) >= 0x20 else " " for ch in cleaned).strip()
    if len(cleaned) > max_chars:
        cleaned = cleaned[: max_chars - 3].rstrip() + "..."
    return cleaned


def explain_crash(
    *,
    app_id: str,
    exit_code: int,
    stderr_text: str = "",
    filename: str = "",
    gpu_tier: str = "Full",
) -> dict[str, Any]:
    """Analyze a Wine/Windows process exit and return a plain-language explanation."""
    lower = stderr_text.lower()
    fname_lower = filename.lower()
    excerpt = scrub_pii(stderr_text)

    base: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "app_id": app_id,
        "exit_code": exit_code,
        "is_crash": exit_code != 0,
        "category": "unknown-crash",
        "headline": "This Windows app closed unexpectedly.",
        "plain_explanation": (
            "The app stopped with an error before finishing. You can check the Compatibility Center "
            "or try switching its graphics or Windows version profile."
        ),
        "suggested_fixes": [],
        "detected_dlls": [],
        "redacted_excerpt": excerpt,
    }

    # 1) Normal clean close is NEVER counted as a crash.
    if exit_code == 0:
        base.update(
            {
                "is_crash": False,
                "category": "clean-exit",
                "headline": "App closed normally.",
                "plain_explanation": "The app exited cleanly with status 0; no crash occurred.",
                "suggested_fixes": [],
            }
        )
        return base

    # 2) Scanner-blocked file (never suggest bypassing the scan).
    if "blocked by scanner" in lower or "scan-blocked" in lower or "malware" in lower or "quarantined" in lower:
        base.update(
            {
                "category": "scanner-blocked",
                "headline": "Blocked by WCOS Security Center.",
                "plain_explanation": (
                    "The built-in security scanner stopped this file from running. "
                    "Review the alert in Security Center before trusting or deleting the file."
                ),
                "suggested_fixes": [
                    {
                        "id": "open-security-center",
                        "label": "Open Security Center",
                        "action": "navigate",
                        "target": "/security-status",
                    }
                ],
            }
        )
        return base

    # 3) MSI package unsupported by direct launcher.
    if fname_lower.endswith(".msi") or "msi-unsupported" in lower:
        base.update(
            {
                "category": "msi-unsupported",
                "headline": "MSI installer packages are not supported yet.",
                "plain_explanation": (
                    "WCOS currently launches standalone Windows .exe apps and installers. "
                    "Download a portable or standalone .exe build of this app instead."
                ),
                "suggested_fixes": [
                    {
                        "id": "check-compat-center",
                        "label": "Browse verified apps in Compatibility Center",
                        "action": "navigate",
                        "target": "/compatibility-center",
                    }
                ],
            }
        )
        return base

    # 4) DN-0003 Wayland desktop unavailable (exit 126).
    if exit_code == 126 and ("desktop unavailable" in lower or "wayland" in lower):
        base.update(
            {
                "category": "desktop-unavailable",
                "headline": "Desktop display session is unavailable.",
                "plain_explanation": (
                    "WCOS could not connect this app to the secure Wayland desktop socket. "
                    "Start the app from the WCOS desktop session instead of a background shell."
                ),
                "suggested_fixes": [],
            }
        )
        return base

    # 5) Vulkan / DXVK driver or virtual-GPU fallback needed.
    if (
        "vk_error" in lower
        or "failed to create vulkan" in lower
        or "dxvk" in lower
        or "vulkan-1.dll" in lower
        or (gpu_tier in ("virtual-basic", "Unsupported") and ("d3d" in lower or "direct3d" in lower))
    ):
        base.update(
            {
                "category": "vulkan-dxvk-fallback",
                "headline": "Graphics driver could not start Vulkan/DXVK.",
                "plain_explanation": (
                    "This app tried to use hardware Vulkan graphics (DXVK), which is not available "
                    "on the current display adapter. Switching this app to the WineD3D compatibility "
                    "renderer usually fixes the crash."
                ),
                "suggested_fixes": [
                    {
                        "id": "switch-to-wined3d",
                        "label": "Switch graphics backend to WineD3D",
                        "action": "compat_profile_set",
                        "args": {"app_id": app_id, "d3d_backend": "wined3d"},
                    }
                ],
            }
        )
        return base

    # 5b) 32-bit vs. 64-bit Wine prefix architecture mismatch.
    if (
        "winearch set to" in lower
        or "is a 64-bit installation" in lower
        or "is a 32-bit installation" in lower
        or "bad exe format for" in lower
        or "0xc000007b" in lower
        or "status_invalid_image_format" in lower
    ):
        base.update(
            {
                "category": "prefix-arch-mismatch",
                "headline": "32-bit and 64-bit app prefix mismatch.",
                "plain_explanation": (
                    "This app's 32-bit or 64-bit binary does not match the Wine prefix it was "
                    "launched in. Reinstall the app through the WCOS App Installer so it gets "
                    "a fresh prefix matching its architecture."
                ),
                "suggested_fixes": [
                    {
                        "id": "reinstall-clean-prefix",
                        "label": "Reinstall with a fresh matching prefix",
                        "action": "app_installer_reinstall",
                        "args": {"app_id": app_id},
                    }
                ],
            }
        )
        return base

    # 5c) Missing .NET / Wine Mono runtime without an explicit DLL line.
    if (
        "you must install .net" in lower
        or "wine mono is not installed" in lower
        or "cannot find .net" in lower
        or "clr error:" in lower
    ):
        dlls_dotnet = sorted({m.group(1).lower() for m in MISSING_DLL_RE.finditer(stderr_text)})
        base.update(
            {
                "category": "missing-dll",
                "headline": "A required Windows .NET runtime component is missing.",
                "plain_explanation": (
                    "This app requires the Windows .NET runtime (such as Wine Mono or .NET Desktop Runtime), "
                    "which is not installed in this app's offline prefix. Check the Compatibility Center for "
                    "verified portable builds or set the Windows 10 profile."
                ),
                "detected_dlls": dlls_dotnet or ["mscoree.dll"],
                "suggested_fixes": [
                    {
                        "id": "try-win10-profile",
                        "label": "Set Windows version profile to Windows 10",
                        "action": "compat_profile_set",
                        "args": {"app_id": app_id, "windows_version": "win10"},
                    }
                ],
            }
        )
        return base

    # 6) Missing Windows DLL / runtime library.
    dlls = sorted({m.group(1).lower() for m in MISSING_DLL_RE.finditer(stderr_text)})
    if dlls or "0xc0000135" in lower or "status_dll_not_found" in lower:
        dll_summary = ", ".join(dlls) if dlls else "a required Windows runtime library"
        base.update(
            {
                "category": "missing-dll",
                "headline": "A required Windows library (DLL) is missing.",
                "plain_explanation": (
                    f"This app could not find {dll_summary}. Some Windows apps expect a specific "
                    "Visual C++ runtime or Windows version setting."
                ),
                "detected_dlls": dlls,
                "suggested_fixes": [
                    {
                        "id": "try-win10-profile",
                        "label": "Set Windows version profile to Windows 10",
                        "action": "compat_profile_set",
                        "args": {"app_id": app_id, "windows_version": "win10"},
                    }
                ],
            }
        )
        return base

    # 7) Illegal instruction / CPU feature mismatch (e.g. AVX2 in emulated QEMU).
    if exit_code == 132 or "sigill" in lower or "0xc000001d" in lower or "illegal instruction" in lower:
        base.update(
            {
                "category": "cpu-instruction-mismatch",
                "headline": "App requires a CPU instruction not available on this machine.",
                "plain_explanation": (
                    "The app executed a processor instruction (such as AVX2) that the current CPU or "
                    "virtual machine does not expose. Try a 32-bit/non-AVX build or run on bare metal / KVM."
                ),
                "suggested_fixes": [],
            }
        )
        return base

    # 8) Out of memory.
    if exit_code == 137 or "0xc0000017" in lower or "status_no_memory" in lower or "out of memory" in lower:
        base.update(
            {
                "category": "out-of-memory",
                "headline": "The app ran out of available memory.",
                "plain_explanation": (
                    "WCOS closed this app because memory usage exceeded the available limit. "
                    "Close other open apps and try launching it again."
                ),
                "suggested_fixes": [],
            }
        )
        return base

    # 9) Sandbox or per-app permission denial.
    if (
        "permission denied" in lower
        or "access is denied" in lower
        or "landlock" in lower
        or "eacces" in lower
        or "eperm" in lower
    ):
        base.update(
            {
                "category": "permission-denied",
                "headline": "Access was blocked by app permissions.",
                "plain_explanation": (
                    "This app tried to access a folder, device, or network resource that is currently "
                    "denied. Review its permissions in Settings if you expect it to have access."
                ),
                "suggested_fixes": [
                    {
                        "id": "review-permissions",
                        "label": "Review app permissions",
                        "action": "navigate",
                        "target": "/settings-section/privacy-updates",
                    }
                ],
            }
        )
        return base

    # 9b) Read-only Live USB media or uninitialized Wine prefix.
    if (
        "read-only file system" in lower
        or "erofs" in lower
        or "is not owned by you" in lower
        or ("wineprefix" in lower and ("cannot" in lower or "missing" in lower or "not found" in lower or "failed" in lower))
    ):
        base.update(
            {
                "category": "prefix-uninitialized-or-readonly",
                "headline": "App could not write to its folder or Wine prefix.",
                "plain_explanation": (
                    "The app or its Wine prefix tried to write to a read-only Live USB folder or an "
                    "uninitialized prefix. Install or copy the app into your writable session prefix "
                    "and try launching it again."
                ),
                "suggested_fixes": [
                    {
                        "id": "reinstall-clean-prefix",
                        "label": "Install into a writable session prefix",
                        "action": "app_installer_reinstall",
                        "args": {"app_id": app_id},
                    }
                ],
            }
        )
        return base

    return base


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _raw_cli_path(raw: str) -> Path:
    if not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return Path(raw)


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="WCOS plain-language Windows/Wine crash explainer (P7-22)")
    ap.add_argument("--app-id", required=True)
    ap.add_argument("--exit-code", type=int, required=True)
    ap.add_argument("--stderr", default="", help="Stderr snippet to analyze")
    ap.add_argument("--stderr-file", type=_raw_cli_path, default=None, help="Optional file containing stderr text")
    ap.add_argument("--filename", default="", help="Optional executable filename")
    ap.add_argument("--gpu-tier", default="Full")
    return ap


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = _build_parser()
    args = ap.parse_args(argv)
    stderr_text = args.stderr
    if args.stderr_file is not None:
        sf = args.stderr_file
        _scrub = _scrub_user_path

        if ".." in sf.parts or ".." in str(sf).replace("\\", "/").split("/"):
            print(f"crash-explainer: error: refusing parent traversal: {_scrub(sf)}", file=sys.stderr)
            return 2
        if not str(sf).strip() or _has_control_chars(str(sf)) or "\x00" in str(sf):
            print(f"crash-explainer: error: refusing empty, whitespace-only, or control-character path: {_scrub(repr(str(sf)))}", file=sys.stderr)
            return 2
        for candidate in (str(sf), re.sub(r"/+", "/", str(sf)), os.path.abspath(str(sf)), str(sf.resolve(strict=False))):
            for prefix in ("/dev/", "/proc/", "/sys/"):
                if candidate == prefix.rstrip("/") or candidate.startswith(prefix):
                    print(f"crash-explainer: error: refusing system path: {_scrub(sf)}", file=sys.stderr)
                    return 2
        cur = Path(os.path.abspath(str(sf)))
        for anc in cur.parents:
            if anc == Path(anc.anchor):
                break
            try:
                ast_st = os.lstat(str(anc))
            except FileNotFoundError:
                continue
            except NotADirectoryError:
                print(f"crash-explainer: error: refusing non-directory ancestor: {_scrub(anc)}", file=sys.stderr)
                return 2
            except OSError as exc:
                print(f"crash-explainer: error: cannot inspect ancestor: {_scrub(exc)}", file=sys.stderr)
                return 2
            if stat.S_ISLNK(ast_st.st_mode):
                print(f"crash-explainer: error: refusing symlinked ancestor: {_scrub(anc)}", file=sys.stderr)
                return 2
            if not stat.S_ISDIR(ast_st.st_mode):
                print(f"crash-explainer: error: refusing non-directory ancestor: {_scrub(anc)}", file=sys.stderr)
                return 2
        try:
            t_st = os.lstat(str(sf))
        except FileNotFoundError:
            t_st = None
        except NotADirectoryError:
            print(f"crash-explainer: error: refusing non-directory ancestor in stderr file: {_scrub(sf)}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"crash-explainer: error: cannot inspect stderr file: {_scrub(exc)}", file=sys.stderr)
            return 2
        if t_st is not None:
            if stat.S_ISLNK(t_st.st_mode):
                print("crash-explainer: error: refusing symlink stderr file", file=sys.stderr)
                return 2
            if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
                print(f"crash-explainer: error: refusing special file stderr file: {_scrub(sf)}", file=sys.stderr)
                return 2
        try:
            flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOCTTY", 0)
            )
            fd = os.open(str(sf), flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    print(f"crash-explainer: error: refusing non-regular stderr file: {_scrub(sf)}", file=sys.stderr)
                    return 2
                if (st.st_mode & 0o444) == 0:
                    print(f"crash-explainer: error: refusing unreadable stderr file: {_scrub(sf)}", file=sys.stderr)
                    return 2
                raw = os.read(fd, 65536)
            finally:
                os.close(fd)
        except OSError as exc:
            print(f"crash-explainer: error: cannot read stderr file: {_scrub(exc)}", file=sys.stderr)
            return 2
        stderr_text = raw.decode("utf-8", errors="replace")
    res = explain_crash(
        app_id=args.app_id,
        exit_code=args.exit_code,
        stderr_text=stderr_text,
        filename=args.filename,
        gpu_tier=args.gpu_tier,
    )
    print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
