#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline, zero-network-import live-USB / first-boot Windows-app readiness verifier.

Validates the full tester path end-to-end in fixture / dry-run mode:
  1. binfmt_misc PE handler config (MZ -> /usr/bin/wcos-run with flag F, never raw wine)
     plus .exe / .msi XDG file-association wiring via wcos_firstboot.py.
  2. Offline Wine prefix readiness & network-suppression defaults (mscoree, mshtml,
     winemenubuilder.exe disabled; .wcos-offline marker; validate_prefix_dir() clean).
  3. End-to-end dry-run wiring across compat_center.json, installer_preflight.py, and
     compat_report.py for three tester scenarios:
       - known-good corpus app (e.g. putty-0.85)
       - known-Unstable entry (sqlitebrowser-3.13.1-x86, verified Works alternative)
       - unknown .exe (clean PE preflight, no fabricated alternative)
     confirming each produces the expected plain-language prompt and a valid
     privacy-verified feedback report JSON.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib
import re
import stat
import struct
import sys
import tempfile
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_BINFMT_CONF = REPO_ROOT / "kernel" / "systemd-image" / "wine" / "wcos-wine.binfmt.conf"
DEFAULT_COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "compat_center.json"

REQUIRED_OFFLINE_DLLS = ("mscoree", "mshtml", "winemenubuilder.exe")
MAX_CONF_BYTES = 64 * 1024
_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s:\x27\x22\)\]]+|/root(?:[\\/][^\\/\s:\x27\x22\)\]]*)?(?![A-Za-z0-9_-])|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\x27\x22\)\]]+)",
    re.IGNORECASE,
)
_USER_PATH_PII_RE = _USER_PATH_RE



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

def _scrub_user_paths_raw(text: object) -> str:
    return _USER_PATH_RE.sub("/<user-dir>", str(text))


def _scrub_user_paths(text: object) -> str:
    return _scrub_user_paths_raw(_scrub_pct_tokens(str(text), _scrub_user_paths_raw))

_scrub_user_path = _scrub_user_paths


def _load_module(name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token}")


def _strict_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _check_safe_path_boundary(path: pathlib.Path | str, label: str) -> pathlib.Path:
    raw = str(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: refusing empty, whitespace-only, or control-character path")
    p_obj = pathlib.Path(raw)
    if ".." in p_obj.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal {_scrub_user_path(raw)}")
    for candidate in (raw, re.sub(r"/+", "/", raw), os.path.abspath(raw), str(p_obj.resolve(strict=False))):
        for pref in ("/dev", "/proc", "/sys"):
            if candidate == pref or candidate.startswith(pref + "/"):
                raise ValueError(f"{label}: refusing system path {_scrub_user_path(raw)}")
    cur = pathlib.Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(ast_st.st_mode):
            raise ValueError(f"{label}: refusing symlinked ancestor {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(ast_st.st_mode):
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_path(anc)}")
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        return p_obj
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor in {_scrub_user_path(raw)}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label}: refusing symlink {_scrub_user_path(raw)}")
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise ValueError(f"{label}: refusing special file {_scrub_user_path(raw)}")
    return p_obj


def _read_regular_text(path: pathlib.Path, label: str, *, max_bytes: int = MAX_CONF_BYTES) -> str:
    _check_safe_path_boundary(path, label)
    st = os.lstat(str(path))
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label}: refusing symlink {_scrub_user_path(path)}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label}: refusing non-regular file {_scrub_user_path(path)}")
    if (st.st_mode & 0o444) == 0:
        raise ValueError(f"{label}: refusing unreadable file {_scrub_user_path(path)}")
    if st.st_size > max_bytes:
        raise ValueError(f"{label}: file exceeds {max_bytes} bytes")
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or (fst.st_mode & 0o444) == 0:
            raise ValueError(f"{label}: refusing unreadable file {_scrub_user_path(path)}")
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"{label}: file exceeds {max_bytes} bytes")
    return raw.decode("utf-8")


def verify_binfmt_config(binfmt_path: pathlib.Path = DEFAULT_BINFMT_CONF) -> dict[str, Any]:
    """Fail-closed verification of binfmt_misc PE handler config."""
    errors: list[str] = []
    try:
        text = _read_regular_text(binfmt_path, "binfmt_misc")
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return {"ok": False, "handler": None, "errors": [_scrub_user_paths(str(exc))]}

    rules = [
        ln.strip()
        for ln in text.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if len(rules) != 1:
        return {
            "ok": False,
            "handler": None,
            "errors": [f"expected exactly 1 binfmt_misc rule, found {len(rules)}"],
        }

    # Format: :name:type:offset:magic:mask:interpreter:flags
    parts = rules[0].split(":")
    if len(parts) != 8 or parts[0] != "":
        return {"ok": False, "handler": None, "errors": [f"malformed binfmt_misc rule: {rules[0]!r}"]}

    _empty, name, rtype, _offset, magic, _mask, interp, flags = parts
    if rtype != "M" or magic != "MZ":
        errors.append(f"rule {name!r} must match MZ magic (got type={rtype!r}, magic={magic!r})")
    if interp != "/usr/bin/wcos-run":
        errors.append(f"rule {name!r} must dispatch through /usr/bin/wcos-run (got {interp!r})")
    if "F" not in flags:
        errors.append(f"rule {name!r} missing fix-binary flag 'F' (got {flags!r})")

    return {"ok": len(errors) == 0, "handler": interp, "rule": rules[0], "errors": errors}


def verify_offline_firstboot_fixture(work_dir: pathlib.Path) -> dict[str, Any]:
    """Run offline Wine prefix + XDG file-association handoff in an isolated fixture dir."""
    errors: list[str] = []
    fb = _load_module("wcos_firstboot", REPO_ROOT / "compat" / "launcher" / "wcos_firstboot.py")

    home = work_dir / "home"
    prefix = home / ".wine"
    xdg_data = home / ".local" / "share"
    xdg_cfg = home / ".config"
    template = work_dir / "template-prefix"
    home.mkdir(parents=True, exist_ok=True)
    template.mkdir(parents=True, exist_ok=True)
    (template / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
    (template / "user.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
    (template / "drive_c").mkdir(exist_ok=True)

    # 1. Offline env check: must suppress Gecko/Mono/menubuilder (handles grouped 'mscoree,mshtml=;winemenubuilder.exe=d')
    env = fb.offline_wine_env(str(home), str(prefix))
    disabled_dlls: set[str] = set()
    for part in env.get("WINEDLLOVERRIDES", "").split(";"):
        if "=" in part:
            names, mode = part.split("=", 1)
            if mode.strip() in ("", "d"):
                for n in names.split(","):
                    if n.strip():
                        disabled_dlls.add(n.strip())
    for dll in REQUIRED_OFFLINE_DLLS:
        if dll not in disabled_dlls:
            errors.append(f"offline_wine_env missing {dll} suppression in WINEDLLOVERRIDES")

    # 2. Initialize offline prefix from template + write offline guardrails
    res_prefix = fb.init_offline_prefix(
        home=str(home),
        prefix=str(prefix),
        template_dir=str(template),
        wine_bin=None,
    )
    if not res_prefix.get("offline", {}).get("wrote_user_reg"):
        errors.append(f"init_offline_prefix did not write offline user.reg guardrails: {res_prefix}")
    fb.validate_prefix_dir(str(home), str(prefix))

    user_reg = (prefix / "user.reg").read_text(encoding="utf-8")
    for dll in REQUIRED_OFFLINE_DLLS:
        if f'"{dll}"=""' not in user_reg:
            errors.append(f"user.reg missing offline guardrail for {dll}")
    if not (prefix / ".wcos-offline").is_file():
        errors.append("missing .wcos-offline marker in initialized prefix")

    # 3. Install XDG .exe / .msi file associations
    res_assoc = fb.install_file_associations(xdg_data)
    desktop_path = pathlib.Path(res_assoc["desktop_file"])
    mimeapps_path = pathlib.Path(res_assoc["mimeapps"])
    if not desktop_path.is_file():
        errors.append("missing wcos-winexe.desktop")
    else:
        d_txt = desktop_path.read_text(encoding="utf-8")
        if "wcos-open" not in d_txt:
            errors.append("wcos-winexe.desktop does not route through wcos-open")
    if not mimeapps_path.is_file():
        errors.append("missing mimeapps.list")
    else:
        m_txt = mimeapps_path.read_text(encoding="utf-8")
        for mime in (
            "application/vnd.microsoft.portable-executable",
            "application/x-ms-dos-executable",
            "application/x-msi",
        ):
            if mime not in m_txt:
                errors.append(f"mimeapps.list missing association for {mime}")

    return {"ok": len(errors) == 0, "errors": errors}


def _make_synthetic_pe(machine: int, opt_magic: int, payload: bytes = b"") -> bytes:
    e_lfanew = 0x80
    buf = bytearray(e_lfanew + 64)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, e_lfanew + 4, machine)
    struct.pack_into("<H", buf, e_lfanew + 24, opt_magic)
    return bytes(buf) + payload


def verify_tester_scenarios(
    work_dir: pathlib.Path,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
) -> dict[str, Any]:
    """Dry-run 3 tester scenarios across compat_center.json, installer_preflight, and compat_report."""
    errors: list[str] = []
    pf_mod = _load_module("installer_preflight", REPO_ROOT / "compat" / "launcher" / "installer_preflight.py")
    rep_mod = _load_module("compat_report", REPO_ROOT / "compat" / "apps" / "compat_report.py")

    cc_raw = _read_regular_text(compat_center_path, "compat_center", max_bytes=4 * 1024 * 1024)
    cc = json.loads(cc_raw, parse_constant=_reject_json_constant, object_pairs_hook=_strict_json_pairs)
    if not isinstance(cc, dict) or not isinstance(cc.get("apps"), list):
        raise ValueError("compat_center: expected JSON object with list field apps")
    apps = cc["apps"]
    by_id: dict[str, Any] = {}
    for a in apps:
        if not isinstance(a, dict) or not isinstance(a.get("id"), str):
            raise ValueError("compat_center: malformed app entry")
        by_id[a["id"]] = a

    good_app = by_id.get("putty-0.85")
    unstable_app = by_id.get("sqlitebrowser-3.13.1-x86")
    if good_app is None:
        return {"ok": False, "scenarios": {}, "errors": ["missing known-good app putty-0.85"]}
    if unstable_app is None:
        return {"ok": False, "scenarios": {}, "errors": ["missing known-Unstable app sqlitebrowser-3.13.1-x86"]}

    fixtures = work_dir / "bins"
    fixtures.mkdir(parents=True, exist_ok=True)
    good_exe = fixtures / "putty.exe"
    good_exe.write_bytes(_make_synthetic_pe(pf_mod.IMAGE_FILE_MACHINE_AMD64, pf_mod.PE32PLUS_MAGIC))

    unstable_exe = fixtures / "DB Browser for SQLite.exe"
    unstable_exe.write_bytes(_make_synthetic_pe(pf_mod.IMAGE_FILE_MACHINE_I386, pf_mod.PE32_MAGIC))

    unknown_exe = fixtures / "CustomTool.exe"
    unknown_exe.write_bytes(_make_synthetic_pe(pf_mod.IMAGE_FILE_MACHINE_AMD64, pf_mod.PE32PLUS_MAGIC))

    scenarios_out: dict[str, Any] = {}

    # Scenario 1: Known-good corpus app
    pf_good = pf_mod.classify_installer(str(good_exe))
    prompt_good = pf_mod.build_graceful_prompt(pf_good, good_app, apps)
    rep_good = rep_mod.build_report_preview(
        app_id=good_app["id"],
        app_version=good_app["version"],
        wcos_version="0.1.0",
        wine_version="10.0",
        observed_status="works",
        gpu_tier="virtual-kms",
        comment="Launched cleanly on live USB test.",
    )
    if prompt_good["arch"] != "x64" or prompt_good["try_anyway_via"] != "wcos-run":
        errors.append(f"known-good scenario preflight mismatch: {prompt_good}")
    if rep_mod.verify_report_privacy(rep_good):
        errors.append("known-good scenario report failed privacy check")
    scenarios_out["known_good"] = {"prompt": prompt_good, "report": rep_good}

    # Scenario 2: Known-Unstable corpus app (sqlitebrowser-3.13.1-x86)
    pf_unst = pf_mod.classify_installer(str(unstable_exe))
    prompt_unst = pf_mod.build_graceful_prompt(pf_unst, unstable_app, apps)
    rep_unst = rep_mod.build_report_preview(
        app_id=unstable_app["id"],
        app_version=unstable_app["version"],
        wcos_version="0.1.0",
        wine_version="10.0",
        observed_status="unstable",
        failed_checks=["launch", "crash"],
        alternative_installed=True,
        gpu_tier="virtual-kms",
        comment="Crashed under emulation; used /home/tester/db.sqlite with sqlite3 instead.",
    )
    alt = prompt_unst.get("tested_alternative")
    if prompt_unst["arch"] != "x86" or prompt_unst["try_anyway_via"] != "wcos-run":
        errors.append(f"unstable scenario preflight mismatch: {prompt_unst}")
    if not alt or alt.get("id") != "sqlite-tools-3.55.0":
        errors.append(f"unstable scenario missing tested Works alternative sqlite-tools-3.55.0: {alt}")
    if "/home/tester" in rep_unst["comment"] or rep_mod.verify_report_privacy(rep_unst):
        errors.append("unstable scenario report leaked personal path or failed privacy check")
    scenarios_out["known_unstable"] = {"prompt": prompt_unst, "report": rep_unst}

    # Scenario 3: Unknown .exe
    pf_unk = pf_mod.classify_installer(str(unknown_exe))
    prompt_unk = pf_mod.build_graceful_prompt(pf_unk, None, apps)
    rep_unk = rep_mod.build_report_preview(
        app_id="unknown",
        app_version="unknown",
        wcos_version="0.1.0",
        wine_version="10.0",
        observed_status="works_with_issues",
        failed_checks=["dpi_scaling"],
        gpu_tier="Desktop-only",
        comment="Ran from C:\\Users\\Friend\\Downloads\\CustomTool.exe at 150% DPI.",
    )
    if prompt_unk["tested_alternative"] is not None:
        errors.append("unknown .exe must not fabricate a tested_alternative")
    if prompt_unk["try_anyway_via"] != "wcos-run":
        errors.append("unknown .exe must route through wcos-run")
    if "Friend" in rep_unk["comment"] or rep_mod.verify_report_privacy(rep_unk):
        errors.append("unknown .exe report leaked Windows user path or failed privacy check")
    scenarios_out["unknown_exe"] = {"prompt": prompt_unk, "report": rep_unk}

    return {"ok": len(errors) == 0, "scenarios": scenarios_out, "errors": errors}


def run_all_checks(
    *,
    binfmt_path: pathlib.Path = DEFAULT_BINFMT_CONF,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
) -> dict[str, Any]:
    """Run all live-USB / first-boot Windows-app readiness checks in a temp sandbox."""
    with tempfile.TemporaryDirectory(prefix="wcos-live-compat-") as td:
        root = pathlib.Path(td)
        res_binfmt = verify_binfmt_config(binfmt_path)
        res_fb = verify_offline_firstboot_fixture(root / "firstboot")
        res_scen = verify_tester_scenarios(root / "scenarios", compat_center_path=compat_center_path)

    all_errors = res_binfmt["errors"] + res_fb["errors"] + res_scen["errors"]
    return {
        "ok": len(all_errors) == 0,
        "binfmt": res_binfmt,
        "firstboot": res_fb,
        "scenarios": {k: {"arch": v["prompt"]["arch"], "try_anyway_via": v["prompt"]["try_anyway_via"], "tested_alternative": v["prompt"]["tested_alternative"]} for k, v in res_scen.get("scenarios", {}).items()},
        "errors": all_errors,
    }


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Offline live-USB / first-boot Windows-app readiness verifier.")
    ap.add_argument("--binfmt", type=str, default=str(DEFAULT_BINFMT_CONF))
    ap.add_argument("--compat-center", type=str, default=str(DEFAULT_COMPAT_CENTER))
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)
    try:
        binfmt_path = _check_safe_path_boundary(args.binfmt, "binfmt")
        cc_path = _check_safe_path_boundary(args.compat_center, "compat_center")
        res = run_all_checks(binfmt_path=binfmt_path, compat_center_path=cc_path)
    except (OSError, ValueError) as exc:
        print(f"live-compat-check: error: {_scrub_user_paths(str(exc))}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, indent=2, allow_nan=False))
    else:
        verdict = "PASS" if res["ok"] else "FAIL"
        print(
            f"LIVE-COMPAT-CHECK: {verdict} "
            f"(binfmt={res['binfmt']['ok']}, firstboot={res['firstboot']['ok']}, "
            f"scenarios={len(res['scenarios'])}, errors={len(res['errors'])})"
        )
        for err in res["errors"]:
            print(f"  - {_scrub_user_paths(err)}", file=sys.stderr)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
