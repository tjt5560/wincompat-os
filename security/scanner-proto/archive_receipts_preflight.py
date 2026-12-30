#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Read-only, host-only preflight for optional archive extraction receipts."""
from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import re
import stat
import sys
import warnings
from pathlib import Path, PurePosixPath

sys.dont_write_bytecode = True

DEFAULT_HOOK = "/usr/libexec/wcos/archive_scan_hook.py"
MAX_CALLER_BYTES = 128 * 1024 * 1024
SCAN_DIRS = (
    "/etc", "/run/systemd", "/usr/bin", "/usr/sbin", "/usr/libexec",
    "/usr/lib/wcos", "/usr/lib/systemd", "/usr/lib/tmpfiles.d",
    "/usr/local/bin", "/usr/local/sbin", "/usr/local/libexec",
    "/usr/share/applications", "/usr/share/wcos", "/usr/share/labwc",
    "/bin", "/sbin", "/lib/systemd", "/lib/tmpfiles.d",
)
LOADER = '''
def _load_extraction_receipts():
    import importlib.util

    here = Path(__file__).resolve().parent
    path = (INSTALLED_SCANNER.parent if here == INSTALLED_HOOK_DIR else here) / "app_receipts.py"
    spec = importlib.util.spec_from_file_location("_wcos_archive_app_receipts", path)
    if spec is None:
        raise ImportError("cannot load app receipts module")
    mod = importlib.util.module_from_spec(spec)
    with open(path, "rb") as f:
        source = f.read()
    exec(compile(source, str(path), "exec"), mod.__dict__)
    return mod
'''
REQUIRED = (
    "_read_lines_no_follow", "validate_receipt", "_strict_json_loads",
    "build_receipt", "append_receipt",
)


def _helpers():
    path = Path(__file__).resolve().with_name("broker_receipts_preflight.py")
    spec = importlib.util.spec_from_file_location("_wcos_archive_preflight_helpers", path)
    if spec is None:
        raise ImportError("cannot load preflight helpers")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bp = _helpers()
CheckError = bp.CheckError


def parse(root, path):
    data = root.read(path)
    st = root.info(path)
    if st is not None and not st.st_mode & 0o444:
        raise CheckError("invalid_file", "file is unreadable", path)
    try:
        tree = ast.parse(data, filename=path)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            compile(data, path, "exec", dont_inherit=True)
    except (SyntaxError, ValueError, RecursionError) as exc:
        raise CheckError("invalid_module", "Python module cannot be parsed", path) from exc
    return tree


def functions(tree):
    result = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name in result:
                result[node.name] = None
            else:
                result[node.name] = node
    return result


def path_constant(tree, name, hook):
    values = []
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id == name for t in targets):
                values.append(node.value)
    if len(values) == 1:
        v = values[0]
        if (isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id == "Path"
                and len(v.args) == 1 and not v.keywords
                and isinstance(v.args[0], ast.Constant) and isinstance(v.args[0].value, str)):
            return bp.guest_path(v.args[0].value)
    raise CheckError("unsupported_loader", f"cannot determine {name} in archive hook", hook)


def receipt_location(tree, hook):
    loader = functions(tree).get("_load_extraction_receipts")
    expected = ast.parse(LOADER).body[0]
    if loader is None or ast.dump(loader) != ast.dump(expected):
        raise CheckError("unsupported_loader", "archive hook has no supported extraction receipt loader", hook)
    installed = path_constant(tree, "INSTALLED_HOOK_DIR", hook)
    scanner = path_constant(tree, "INSTALLED_SCANNER", hook)
    here = PurePosixPath(hook).parent
    directory = PurePosixPath(scanner).parent if str(here) == installed else here
    return str(directory / "app_receipts.py")


def is_none(node):
    return isinstance(node, ast.Constant) and node.value is None


def hook_defaults(tree, hook):
    """Return True if a default enables receipts, False if both defaults disable them."""
    fs = functions(tree)
    library = fs.get("extract_and_scan_member")
    main = fs.get("main")
    cli = fs.get("_run_extract")
    if library is None or main is None or cli is None:
        raise CheckError("unsupported_hook", "archive hook lacks extraction receipt support", hook)

    defaults = []
    args = library.args
    for arg, default in zip(args.kwonlyargs, args.kw_defaults):
        if arg.arg == "receipts_store":
            defaults.append(default)

    options = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "add_argument"
                and any(isinstance(a, ast.Constant) and a.value == "--receipts-store" for a in node.args)):
            options.append(node)
    if len(defaults) != 1 or len(options) != 1 or options[0] not in list(ast.walk(main)):
        raise CheckError("unsupported_hook", "cannot determine archive extraction receipt defaults", hook)

    option = options[0]
    kw = {k.arg: k.value for k in option.keywords}
    if None in kw or "dest" in kw or "action" in kw:
        raise CheckError("unsupported_hook", "unsupported archive extraction receipt option", hook)
    defaults.append(kw.get("default", ast.Constant(value=None)))

    enabled = False
    for default in defaults:
        if is_none(default):
            continue
        if isinstance(default, ast.Constant) and isinstance(default.value, str):
            enabled = True
        else:
            raise CheckError("unsupported_hook", "archive extraction receipt default is not a constant", hook)

    # Detect other internal calls that supply a receipt store unconditionally.
    for name, fn in fs.items():
        if fn is None:
            continue
        for node in ast.walk(fn):
            if not isinstance(node, ast.Call):
                continue
            called = node.func.id if isinstance(node.func, ast.Name) else (
                node.func.attr if isinstance(node.func, ast.Attribute) else "")
            if called == "extract_and_scan_member":
                for k in node.keywords:
                    if k.arg == "receipts_store" and not is_none(k.value):
                        enabled = True
            if called == "set_defaults":
                for k in node.keywords:
                    if k.arg == "receipts_store" and not is_none(k.value):
                        enabled = True
            if called == "_write_extraction_receipt" and name not in (
                    "extract_and_scan_member", "_run_extract"):
                enabled = True

    expected_cli = ast.parse('store = getattr(args, "receipts_store", None)').body[0]
    expected_guard = ast.parse(
        "if store is None:\n    return _run_extract_unrecorded(args)").body[0]
    expected_lib = ast.parse(
        "if receipts_store is None:\n"
        "    return _extract_and_scan_member(\n"
        "        archive_path, member_name, staging_root=staging_root, scanner_fn=scanner_fn)").body[0]

    def body(fn):
        b = list(fn.body)
        if b and isinstance(b[0], ast.Expr) and isinstance(b[0].value, ast.Constant) and isinstance(b[0].value.value, str):
            b = b[1:]
        return [ast.dump(n) for n in b]

    if (body(cli)[:2] != [ast.dump(expected_cli), ast.dump(expected_guard)]
            or body(library)[:1] != [ast.dump(expected_lib)]):
        raise CheckError("unsupported_hook", "cannot verify that archive extraction receipts are optional", hook)
    return enabled


def check_receipts(root, path):
    tree = parse(root, path)
    fs = functions(tree)
    missing = [n for n in REQUIRED if not isinstance(fs.get(n), ast.FunctionDef)]
    names = set()
    for n in tree.body:
        if isinstance(n, ast.Assign):
            names.update(t.id for t in n.targets if isinstance(t, ast.Name))
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            names.add(n.target.id)
    if "DEFAULT_MAX_BYTES" not in names:
        missing.append("DEFAULT_MAX_BYTES")
    if missing:
        raise CheckError("invalid_module", "receipts module lacks required definitions: " + ", ".join(missing), path)


def resolve_guest(root, guest):
    """Resolve guest symlinks without leaving the staged root."""
    pending = list(PurePosixPath(guest).parts[1:])
    done = []
    links = 0
    while pending:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if done:
                done.pop()
            continue
        local = root.root.joinpath(*done, part)
        try:
            st = local.lstat()
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(st.st_mode):
            links += 1
            if links > 40:
                raise CheckError("unsafe_path", "too many symlinks", guest)
            target = os.readlink(local)
            if target.startswith("/"):
                done = []
            pending = list(PurePosixPath(target).parts[1:] if target.startswith("/")
                           else PurePosixPath(target).parts) + pending
            continue
        done.append(part)
    return "/" + "/".join(done)


def read_caller(root, path):
    local = root.root / path.lstrip("/")
    fd = os.open(local, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise CheckError("unsafe_path", "expected a regular file", path)
        if st.st_size > MAX_CALLER_BYTES:
            raise CheckError("invalid_file", "caller file is too large to inspect", path)
        data = f.read(MAX_CALLER_BYTES + 1)
    if len(data) > MAX_CALLER_BYTES:
        raise CheckError("invalid_file", "caller file is too large to inspect", path)
    return data


OPTION = re.compile(rb"(--re(?:c(?:e(?:i(?:p(?:t(?:s(?:-store)?)?)?)?)?)?)?)(?:=|[\s\"',;\x00]|$)")


def has_option(data):
    return bool(OPTION.search(data)) or b"receipts_store" in data


def references_hook(data, hook):
    return any(name in data for name in (
        b"archive_scan_hook", b"extract_and_scan_member",
        PurePosixPath(hook).name.encode()))


def active_text(data):
    if b"\x00" in data:
        return data
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data
    return "\n".join(line for line in text.splitlines()
                     if not line.lstrip().startswith(("#", ";"))).encode()


def enables(data, hook, path):
    if not references_hook(data, hook) or not has_option(data):
        return False

    if path.endswith(".py"):
        try:
            tree = ast.parse(data, filename=path)
        except (SyntaxError, ValueError, RecursionError):
            return True
        # Declaring an optional argument does not itself enable receipts.
        declarations = set()
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "add_argument"):
                declarations.update(id(a) for a in node.args)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                called = node.func.id if isinstance(node.func, ast.Name) else (
                    node.func.attr if isinstance(node.func, ast.Attribute) else "")
                if called == "extract_and_scan_member":
                    for k in node.keywords:
                        if k.arg == "receipts_store" and not is_none(k.value):
                            return True
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in declarations:
                value = node.value.encode("utf-8", "surrogatepass")
                if OPTION.search(value):
                    return True
        return False

    return has_option(active_text(data))


def scan_callers(root, hook, record):
    enabled = []
    seen_files = set()
    seen_dirs = set()
    archive_units = set()
    dropins = []

    def visit(guest):
        display = guest
        try:
            resolved = resolve_guest(root, guest)
            if resolved is None:
                return
            if resolved == "/dev/null":
                return
            if resolved == "/":
                raise CheckError("unsafe_path", "link to the staged root cannot be inspected", display)
            if any(resolved == p or resolved.startswith(p + "/") for p in ("/dev", "/proc", "/sys")):
                raise CheckError("unsafe_path", "link to a system path cannot be inspected", display)
            local = root.root / resolved.lstrip("/")
            st = local.lstat()
            if stat.S_ISDIR(st.st_mode):
                if resolved in seen_dirs:
                    return
                seen_dirs.add(resolved)
                with os.scandir(local) as it:
                    names = sorted(e.name for e in it)
                for name in names:
                    visit(resolved.rstrip("/") + "/" + name)
            elif stat.S_ISREG(st.st_mode):
                if resolved == hook or resolved in seen_files:
                    return
                seen_files.add(resolved)
                data = read_caller(root, resolved)
                name = PurePosixPath(display).name
                parent = PurePosixPath(display).parent.name
                if name.endswith(".service") and references_hook(active_text(data), hook):
                    archive_units.add(name)
                if parent.endswith(".service.d") and name.endswith(".conf"):
                    if has_option(active_text(data)):
                        dropins.append((display, parent[:-2], resolved))
                if enables(data, hook, resolved):
                    enabled.append(resolved)
                    record(CheckError("receipts_enabled",
                                      "staged caller enables archive extraction receipts", resolved))
        except CheckError as exc:
            record(exc)
        except OSError:
            record(CheckError("io_error", "cannot inspect staged caller", display))

    for directory in SCAN_DIRS:
        visit(directory)
    for display, unit, resolved in dropins:
        if unit in archive_units and resolved not in enabled:
            enabled.append(resolved)
            record(CheckError("receipts_enabled",
                              "service drop-in enables archive extraction receipts", display))
    return enabled


def check(raw_root, hook=DEFAULT_HOOK):
    issues = []

    def record(exc):
        issues.append({"code": exc.code, "path": exc.path, "message": str(exc)})

    report = {
        "result": "fail",
        "host_only": True,
        "archive_hook": hook,
        "receipts_module": None,
        "receipts_module_present": False,
        "receipts_enabled": None,
        "enabling_callers": [],
        "issues": issues,
    }
    try:
        root = bp.Root(bp.staged_root(raw_root))
        hook = bp.guest_path(hook)
        report["archive_hook"] = hook
    except (CheckError, OSError) as exc:
        record(exc if isinstance(exc, CheckError) else CheckError("io_error", "cannot inspect staged root"))
        report["result"] = "error"
        return report

    default_enabled = None
    try:
        tree = parse(root, hook)
    except CheckError as exc:
        record(exc)
        tree = None
    except OSError:
        record(CheckError("io_error", "cannot read archive hook", hook))
        tree = None

    if tree is not None:
        try:
            module = receipt_location(tree, hook)
            report["receipts_module"] = module
            check_receipts(root, module)
            report["receipts_module_present"] = True
        except CheckError as exc:
            record(exc)
        except OSError:
            record(CheckError("io_error", "cannot read receipts module", report["receipts_module"] or hook))
        try:
            default_enabled = hook_defaults(tree, hook)
            if default_enabled:
                record(CheckError("receipts_enabled", "archive hook enables extraction receipts by default", hook))
        except CheckError as exc:
            record(exc)

    callers = scan_callers(root, hook, record)
    report["enabling_callers"] = callers
    if default_enabled or callers:
        report["receipts_enabled"] = True
    elif default_enabled is False and not any(
            i["code"] in ("io_error", "unsafe_path") and i["path"] not in (hook, report["receipts_module"])
            or i["code"] == "invalid_file" and i["message"] == "caller file is too large to inspect"
            for i in issues):
        report["receipts_enabled"] = False

    report["result"] = "fail" if issues else "pass"
    return report


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", help="temporary staged root to inspect without changing it")
    parser.add_argument("--hook", default=DEFAULT_HOOK,
                        help="absolute path of the archive hook inside the staged root")
    args = parser.parse_args(argv)
    report = check(args.root, args.hook)
    print(json.dumps(report, indent=2, sort_keys=True))
    return {"pass": 0, "fail": 1, "error": 2}[report["result"]]


if __name__ == "__main__":
    raise SystemExit(main())
