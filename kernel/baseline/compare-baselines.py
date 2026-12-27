#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Compare one or more wcos.hardware_baseline.v1 JSON measurements and emit a Markdown report.

Usage:
  compare-baselines.py [options] FILE [FILE ...]
  (Each FILE may also be LABEL=PATH to set a custom row label.)

Options:
  --out PATH      Write the Markdown report to PATH (default: stdout)
  --check PATH    Compare generated Markdown against PATH; exit 1 with unified diff if stale
  --title TEXT    Report heading (default: "WCOS Hardware Baseline Report")
"""
import argparse
import difflib
import errno
import json
import math
import os
import re
import secrets
import stat
import sys
import tempfile
from pathlib import Path

SCHEMA_VERSION = "wcos.hardware_baseline.v1"


def infer_variant(data):
    path = ((data.get("metrics") or {}).get("disk_footprint") or {}).get("path") or ""
    base = os.path.basename(path).lower()
    if "wine" in base:
        return "wine"
    return "systemd"



USER_PATH_PII_RE = re.compile(
    r"""([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\]|[A-Za-z]:[/\\]+Users[/\\]+)[^/\\\s'"\,;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?:[/\\][^/\\\s'"\,;]*|(?![A-Za-z0-9_-]))""",
    re.IGNORECASE,
)


def _decode_pct_ascii(text: str) -> str:
    cur = text
    for _ in range(4):
        nxt = re.sub(
            r"(?i)%(?:u00)?([0-9A-Fa-f]{2})|&#(?:x([0-9A-Fa-f]{1,4})|([0-9]{1,4}));|&(bsol|sol);",
            lambda m: (
                chr(int(m.group(1), 16)) if (m.group(1) and 0x20 <= int(m.group(1), 16) <= 0x7E)
                else chr(int(m.group(2), 16)) if (m.group(2) and 0x20 <= int(m.group(2), 16) <= 0x7E)
                else chr(int(m.group(3), 10)) if (m.group(3) and 0x20 <= int(m.group(3), 10) <= 0x7E)
                else ("\\" if (m.group(4) or "").lower() == "bsol" else "/" if m.group(4) else m.group(0))
            ),
            cur,
        )
        if nxt == cur:
            break
        cur = nxt
    return cur


def _redact_user_path(text):
    _repl = lambda m: f"{m.group(1)}[REDACTED]" if m.group(1) else "/<user-dir>"
    raw = str(text)
    if "%" in raw or "&" in raw:
        dec = _decode_pct_ascii(raw)
        if dec != raw:
            dec_out = USER_PATH_PII_RE.sub(_repl, dec)
            if dec_out != dec:
                return dec_out
    out = USER_PATH_PII_RE.sub(_repl, raw)
    return out


def _is_readonly_target(directory):
    cur = Path(directory)
    while not os.path.lexists(str(cur)) and cur != cur.parent:
        cur = cur.parent
    try:
        lst = os.lstat(str(cur))
    except OSError:
        lst = None
    if lst is not None and not stat.S_ISLNK(lst.st_mode):
        if stat.S_ISDIR(lst.st_mode) and (stat.S_IMODE(lst.st_mode) & 0o222) == 0:
            return True
        try:
            st_vfs = os.statvfs(str(cur))
        except OSError:
            st_vfs = None
        if st_vfs is not None:
            flag = getattr(st_vfs, "f_flag", None)
            if isinstance(flag, int) and bool(flag & getattr(os, "ST_RDONLY", 1)):
                return True
    return False


def _best_effort_fchmod(fd, mode):
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            raise


FORBIDDEN_PREFIXES = ("/dev", "/proc", "/sys")
MAX_READ_BYTES = 8 * 1024 * 1024


def _assert_safe_path(raw_path, label="path"):
    s = str(raw_path)
    if not s.strip() or "\x00" in s or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s):
        raise ValueError(f"{label}: empty, NUL, or control-character path refused")
    p = Path(s)
    if ".." in p.parts or ".." in s.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: path traversal refused: {_redact_user_path(s)}")
    if p.is_symlink():
        raise ValueError(f"{label}: symlink refused: {_redact_user_path(s)}")
    for ancestor in p.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"{label}: symlinked ancestor refused: {ancestor}")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(f"{label}: non-directory ancestor refused: {ancestor}")
    for candidate in (s, s.replace("\\", "/"), os.path.normpath(s), str(p.resolve(strict=False))):
        norm = "/" + candidate.lstrip("/") if candidate.startswith("/") else candidate
        for forbidden in FORBIDDEN_PREFIXES:
            if norm == forbidden or norm.startswith(forbidden + "/"):
                raise ValueError(f"{label}: system path refused: {_redact_user_path(s)}")
    if os.path.lexists(s):
        st = os.lstat(s)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ValueError(f"{label}: special file refused: {_redact_user_path(s)}")
    return p


def _read_safe_text(raw_path, label="input", max_bytes=MAX_READ_BYTES):
    p = _assert_safe_path(raw_path, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(p), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: not a regular file: {p}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise ValueError(f"{label}: unreadable file permissions: {p}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte cap: {p}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"{label}: exceeded {max_bytes} byte cap: {p}")
    return raw.decode("utf-8")


def _strict_json_loads(raw_text, label="json"):
    def _no_dup(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"{label}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_const(tok):
        raise ValueError(f"{label}: non-standard JSON constant {tok!r}")

    return json.loads(raw_text, object_pairs_hook=_no_dup, parse_constant=_reject_const)


def _atomic_write_text(raw_path, text, mode=0o600):
    dest = _assert_safe_path(raw_path, "out")
    if dest.exists() and dest.is_dir():
        raise ValueError(f"out: refusing to overwrite directory: {dest}")
    if _is_readonly_target(dest.parent):
        raise PermissionError(errno.EROFS, "read-only output directory", str(dest.parent))
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if _is_readonly_target(dest.parent):
        raise PermissionError(errno.EROFS, "read-only output directory", str(dest.parent))
    tmp_name = str(dest.parent / f".wcos-cmp-{os.getpid()}-{secrets.token_hex(6)}.tmp")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(tmp_name, flags, mode)
    try:
        _best_effort_fchmod(fd, mode)
        raw = text.encode("utf-8")
        view = memoryview(raw)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"short write to {tmp_name}")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(dest))
    except Exception:
        if fd >= 0:
            os.close(fd)
        if os.path.lexists(tmp_name):
            os.unlink(tmp_name)
        raise


def load_entry(spec):
    label = None
    path = spec
    if "=" in spec and not os.path.exists(spec):
        maybe_label, maybe_path = spec.split("=", 1)
        if maybe_label and maybe_path:
            label, path = maybe_label, maybe_path
    data = _strict_json_loads(_read_safe_text(path, "input"), str(path))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected top-level JSON object")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"{path}: expected schema_version {SCHEMA_VERSION!r}, got {data.get('schema_version')!r}")
    for key in ("environment", "metrics", "checks", "target", "budgets"):
        val = data.get(key)
        if val is not None and not isinstance(val, dict):
            raise ValueError(f"{path}: field {key!r} must be a JSON object")
    metrics = data.get("metrics") or {}
    for mkey in ("boot_time", "idle_ram", "disk_footprint", "guest"):
        mval = metrics.get(mkey)
        if mval is not None and not isinstance(mval, dict):
            raise ValueError(f"{path}: metrics.{mkey} must be a JSON object")
    checks = data.get("checks") or {}
    for ckey in ("boot_time", "idle_ram", "disk_footprint"):
        cval = checks.get(ckey)
        if cval is not None and not isinstance(cval, dict):
            raise ValueError(f"{path}: checks.{ckey} must be a JSON object")
    env = data.get("environment") or {}
    variant = infer_variant(data)
    runner = env.get("runner", "unknown")
    accel = env.get("accel", "unknown")
    if not label:
        label = f"{variant} ({runner}/{accel})"
    if not str(label).strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in str(label)):
        raise ValueError(f"{path}: label must not be empty or contain control characters")
    for sec_name, sec_dict, num_keys in (
        ("budgets", data.get("budgets") or {}, ("idle_ram_max_mib", "disk_apparent_max_gib", "boot_multi_user_kvm_max_s")),
        ("metrics.boot_time", (data.get("metrics") or {}).get("boot_time") or {}, ("multi_user_guest_s", "boot_complete_guest_s")),
        ("metrics.idle_ram", (data.get("metrics") or {}).get("idle_ram") or {}, ("measured_mib",)),
        ("metrics.disk_footprint", (data.get("metrics") or {}).get("disk_footprint") or {}, ("footprint_gib", "allocated_mib")),
        ("checks.idle_ram", (data.get("checks") or {}).get("idle_ram") or {}, ("pct_of_min_target",)),
        ("checks.disk_footprint", (data.get("checks") or {}).get("disk_footprint") or {}, ("pct_of_min_target",)),
    ):
        for nk in num_keys:
            nv = sec_dict.get(nk)
            if nv is not None and (isinstance(nv, bool) or not isinstance(nv, (int, float)) or not math.isfinite(float(nv))):
                raise ValueError(f"{path}: {sec_name}.{nk} must be a finite number")
    return {
        "label": label,
        "path": path,
        "variant": variant,
        "runner": runner,
        "accel": accel,
        "data": data,
    }


def fmt_status(st):
    return str(st or "unknown").upper()


def fmt_boot(data):
    bt = (data.get("metrics") or {}).get("boot_time") or {}
    ck = (data.get("checks") or {}).get("boot_time") or {}
    mu = bt.get("multi_user_guest_s")
    bc = bt.get("boot_complete_guest_s")
    st = fmt_status(ck.get("status"))
    if mu is None:
        return f"n/a ({st})"
    if bc is not None:
        return f"{mu:.3f} s ({bc:.3f} s complete) [{st}]"
    return f"{mu:.3f} s [{st}]"


def fmt_ram(data):
    rm = (data.get("metrics") or {}).get("idle_ram") or {}
    ck = (data.get("checks") or {}).get("idle_ram") or {}
    val = rm.get("measured_mib")
    src = rm.get("source") or "unknown"
    pct = ck.get("pct_of_min_target")
    st = fmt_status(ck.get("status"))
    if val is None:
        return f"n/a ({st})"
    pct_s = f", {pct:.1f}%" if isinstance(pct, (int, float)) else ""
    return f"{val:.1f} MiB ({src}{pct_s}) [{st}]"


def fmt_disk(data):
    dk = (data.get("metrics") or {}).get("disk_footprint") or {}
    ck = (data.get("checks") or {}).get("disk_footprint") or {}
    vgib = dk.get("footprint_gib")
    amib = dk.get("allocated_mib")
    pct = ck.get("pct_of_min_target")
    st = fmt_status(ck.get("status"))
    if vgib is None:
        return f"n/a ({st})"
    alloc_s = f" / {amib:.1f} MiB alloc" if isinstance(amib, (int, float)) else ""
    pct_s = f" ({pct:.2f}%)" if isinstance(pct, (int, float)) else ""
    return f"{vgib:.3f} GiB{alloc_s}{pct_s} [{st}]"


def render_report(entries, title="WCOS Hardware Baseline Report"):
    if not entries:
        raise ValueError("at least one baseline JSON input is required")
    first = entries[0]["data"]
    target = first.get("target") or {}
    budgets = first.get("budgets") or {}
    ram_min = target.get("ram_min_mib", 4096)
    disk_min = target.get("storage_min_gib", 64)
    cpu_desc = target.get("cpu", "64-bit x86, about 2012 or newer")
    ram_budget = budgets.get("idle_ram_max_mib", 1024.0)
    disk_budget = budgets.get("disk_apparent_max_gib", 16.0)
    boot_budget = budgets.get("boot_multi_user_kvm_max_s", 30.0)

    lines = [
        f"# {title}",
        "",
        "Generated by `kernel/baseline/compare-baselines.py` from `wcos.hardware_baseline.v1` measurements.",
        "",
        "## Hardware Target & Pass/Fail Gates",
        f"- **Minimum target (`docs/roadmap/PHASES.md`):** {cpu_desc}, {ram_min} MiB RAM, {disk_min} GiB storage.",
        f"- **Boot time gate:** `multi-user.target` <= `{boot_budget:.1f} s` under KVM/bare-metal (`INFO` under TCG software emulation).",
        f"- **Idle RAM gate:** <= `{ram_budget:.1f} MiB` (budgeted inside the {ram_min} MiB minimum target).",
        f"- **Disk footprint gate:** <= `{disk_budget:.1f} GiB` virtual (budgeted inside the {disk_min} GiB minimum storage target).",
        "",
        "## Measurements",
        "",
        "| Run | Runner / Accel | Guest (Kernel / Bless) | Boot (`multi-user.target`) | Idle RAM | Disk Footprint | Overall |",
        "|---|---|---|---|---|---|---|",
    ]

    for e in entries:
        d = e["data"]
        env = d.get("environment") or {}
        guest = (d.get("metrics") or {}).get("guest") or {}
        kver = guest.get("kernel_version") or "unknown"
        bless = guest.get("bless_state") or "unknown"
        runner_accel = f"`{e['runner']}` / `{e['accel']}` ({env.get('vm_mem_mib', '?')} MiB, {env.get('vm_smp', '?')} vCPU)"
        overall = fmt_status(d.get("overall_status"))
        lines.append(
            f"| {e['label']} | {runner_accel} | `{kver}` / `{bless}` | "
            f"{fmt_boot(d)} | {fmt_ram(d)} | {fmt_disk(d)} | **{overall}** |"
        )

    # Compute Base (systemd) vs. Wine deltas for any matching (runner, accel) pair
    by_env = {}
    for e in entries:
        by_env.setdefault((e["runner"], e["accel"]), {})[e["variant"]] = e
    deltas = []
    for (runner, accel), variants in by_env.items():
        if "systemd" in variants and "wine" in variants:
            b = variants["systemd"]["data"]["metrics"]
            w = variants["wine"]["data"]["metrics"]
            b_mu = (b.get("boot_time") or {}).get("multi_user_guest_s")
            w_mu = (w.get("boot_time") or {}).get("multi_user_guest_s")
            b_ram = (b.get("idle_ram") or {}).get("measured_mib")
            w_ram = (w.get("idle_ram") or {}).get("measured_mib")
            b_vd = (b.get("disk_footprint") or {}).get("footprint_gib")
            w_vd = (w.get("disk_footprint") or {}).get("footprint_gib")
            b_ad = (b.get("disk_footprint") or {}).get("allocated_mib")
            w_ad = (w.get("disk_footprint") or {}).get("allocated_mib")
            parts = []
            if b_mu is not None and w_mu is not None:
                parts.append(f"boot `{w_mu - b_mu:+.3f} s`")
            if b_ram is not None and w_ram is not None:
                parts.append(f"idle RAM `{w_ram - b_ram:+.1f} MiB`")
            if b_vd is not None and w_vd is not None:
                ad_s = f" (`{w_ad - b_ad:+.1f} MiB` allocated)" if (b_ad is not None and w_ad is not None) else ""
                parts.append(f"disk `{w_vd - b_vd:+.3f} GiB` virtual{ad_s}")
            if parts:
                deltas.append(f"- **`{runner}` / `{accel}` (`wine` vs `systemd`):** " + ", ".join(parts) + ".")

    if deltas:
        lines.extend(["", "## Base (`systemd`) vs. Wine Deltas", ""] + deltas)

    lines.extend([
        "",
        "## Notes",
        "- TCG software-emulation boot times are recorded as `INFO` only; KVM/bare-metal runs gate the `<= 30.0 s` boot target.",
        "- All runs execute non-root on a per-run qcow2 overlay; base preview images are never modified.",
        "",
    ])
    return "\n".join(lines)


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Compare wcos.hardware_baseline.v1 JSON files into a Markdown report.")
    ap.add_argument("inputs", nargs="+", help="Baseline JSON file paths (or LABEL=PATH)")
    ap.add_argument("--out", help="Write Markdown report to this path")
    ap.add_argument("--check", help="Check that PATH matches the generated report; exit 1 with diff if stale")
    ap.add_argument("--title", default="WCOS Hardware Baseline Report", help="Report title")
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    for idx, tok in enumerate(raw_argv):
        if tok in {"--out", "--check"} and idx + 1 < len(raw_argv) and not raw_argv[idx + 1].strip():
            sys.stderr.write(f"compare-baselines: empty path argument refused for {tok}\n")
            return 2
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in {"--out", "--check"} and not val.strip():
                sys.stderr.write(f"compare-baselines: empty path argument refused for {flag}\n")
                return 2
    args = ap.parse_args(argv)

    if not isinstance(args.title, str) or not args.title.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in args.title):
        sys.stderr.write("compare-baselines: --title must not be empty or contain control characters\n")
        return 2
    try:
        entries = [load_entry(spec) for spec in args.inputs]
        report = render_report(entries, title=args.title)
    except (ValueError, TypeError, OSError, UnicodeDecodeError) as exc:
        sys.stderr.write(f"compare-baselines: {_redact_user_path(exc)}\n")
        return 2

    if args.check:
        try:
            _assert_safe_path(args.check, "check")
        except ValueError as exc:
            sys.stderr.write(f"compare-baselines: {_redact_user_path(exc)}\n")
            return 2
        if not os.path.isfile(args.check):
            sys.stderr.write(f"compare-baselines: --check target missing: {_redact_user_path(args.check)}\n")
            return 1
        try:
            existing = _read_safe_text(args.check, "check")
        except (ValueError, OSError, UnicodeDecodeError) as exc:
            sys.stderr.write(f"compare-baselines: {_redact_user_path(exc)}\n")
            return 2
        if existing != report:
            diff = difflib.unified_diff(
                existing.splitlines(keepends=True),
                report.splitlines(keepends=True),
                fromfile=_redact_user_path(args.check),
                tofile="generated",
            )
            sys.stdout.writelines(diff)
            return 1
        print(f"compare-baselines: OK ({_redact_user_path(args.check)} is up to date)")
        return 0

    if args.out:
        try:
            _atomic_write_text(args.out, report, mode=0o600)
        except (ValueError, OSError) as exc:
            sys.stderr.write(f"compare-baselines: {_redact_user_path(exc)}\n")
            return 2
        print(f"compare-baselines: wrote {_redact_user_path(args.out)}")
    else:
        sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
