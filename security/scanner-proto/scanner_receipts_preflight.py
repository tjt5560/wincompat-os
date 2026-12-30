#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Read-only, host-only preflight for scanner and broker command-line receipts."""
from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import re
import stat
import sys
from pathlib import Path, PurePosixPath

sys.dont_write_bytecode = True


def _helpers():
    path = Path(__file__).resolve().with_name("archive_receipts_preflight.py")
    spec = importlib.util.spec_from_file_location("_wcos_scanner_preflight_helpers", path)
    if spec is None:
        raise ImportError("cannot load preflight helpers")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ap = _helpers()
bp = ap.bp
CheckError = bp.CheckError

TARGETS = ("wcos_scan.py", "wcos_broker.py")
DEFAULT_TARGETS = tuple("/usr/lib/wcos/security/" + name for name in TARGETS)
SCAN_DIRS = tuple(dict.fromkeys(ap.SCAN_DIRS + (
    "/init", "/opt", "/usr/local/lib", "/usr/lib/environment.d",
    "/usr/lib/dbus-1", "/usr/share/dbus-1", "/usr/share/xdg",
    "/usr/lib/user", "/root", "/home",
)))
BIN_DIRS = (
    "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin",
    "/usr/local/sbin", "/usr/libexec", "/usr/local/libexec",
)
OPTION = re.compile(rb"--re(?:c(?:e(?:i(?:p(?:t(?:s(?:-store)?)?)?)?)?)?)(?=$|[^A-Za-z0-9_-])")
TARGET = re.compile(rb"wcos[_-](?:scan|broker)(?:\.py)?(?![A-Za-z0-9_-])")
UNRELATED = re.compile(
    rb"(?:security_center_status(?:\.py)?|archive_scan_hook(?:\.py)?|event_consumer(?:\.py)?)"
)
ABSOLUTE = re.compile(rb"(?<![A-Za-z0-9_.])/[A-Za-z0-9_@+.,:/-]+")
UNIT_SUFFIXES = (".service", ".socket", ".timer", ".target", ".path", ".mount", ".scope")


def option(data: bytes) -> bool:
    return bool(OPTION.search(data))


def boundary(name: str) -> re.Pattern:
    return re.compile(
        rb"(?<![A-Za-z0-9_.-])" + re.escape(name.encode("utf-8", "surrogateescape"))
        + rb"(?![A-Za-z0-9_-])"
    )


def constant_string(node):
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return node.value
        if isinstance(node.value, bytes):
            return node.value.decode("utf-8", "surrogateescape")
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = constant_string(node.left)
        right = constant_string(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def is_python(path: str, data: bytes) -> bool:
    if path.endswith(".py"):
        return True
    first = data.split(b"\n", 1)[0]
    return first.startswith(b"#!") and b"python" in first


def python_content(tree):
    ignored = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = node.body
            if (body and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)):
                ignored.add(id(body[0].value))
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "add_argument"):
            for arg in node.args:
                if isinstance(arg, ast.Constant) and arg.value == "--receipts-store":
                    ignored.add(id(arg))

    parts = []

    def visit(node):
        if id(node) in ignored:
            return
        value = constant_string(node)
        if value is not None:
            parts.append(value)
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                parts.append(node.module)
            parts.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.Name):
            if node.id in ("wcos_scan", "wcos_broker"):
                parts.append(node.id)
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(tree)
    return "\n".join(parts).encode("utf-8", "surrogatepass")


def json_content(data: bytes):
    try:
        text = data.decode("utf-8")
        parts = []

        def pairs(items):
            for key, value in items:
                parts.append(key)
            return dict(items)

        doc = json.loads(text, object_pairs_hook=pairs)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None

    def visit(value):
        if isinstance(value, str):
            parts.append(value)
        elif isinstance(value, list):
            for item in value:
                visit(item)
        elif isinstance(value, dict):
            for item in value.values():
                visit(item)

    try:
        visit(doc)
        return "\n".join(parts).encode("utf-8", "surrogatepass")
    except RecursionError:
        return None


def normalize(data: bytes) -> bytes:
    data = re.sub(rb"\\\r?\n", b" ", data)
    # Remove shell quoting that splits an option or command name.
    data = re.sub(rb"(?<=[A-Za-z0-9_-])(?:''|\"\")(?=[A-Za-z0-9_-])", b"", data)
    data = re.sub(
        rb"--(?:[A-Za-z0-9_-]*['\"][A-Za-z0-9_-]+)+",
        lambda m: m.group(0).replace(b"'", b"").replace(b'"', b""),
        data,
    )
    return data


def text_content(data: bytes) -> bytes:
    if b"\x00" in data:
        # Keep printable binary strings, which are enough to identify commands and options.
        return b"\n".join(re.findall(rb"[\x20-\x7e]{3,}", data))
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return b"\n".join(re.findall(rb"[\x20-\x7e]{3,}", data))
    lines = [line for line in text.splitlines()
             if not line.lstrip().startswith(("#", ";"))]
    return normalize("\n".join(lines).encode("utf-8"))


def implementation_defaults(tree):
    """Return whether this module defines the optional command-line flag, and if it enables it."""
    defines = False
    enabled = False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        called = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if called == "add_argument" and any(
                isinstance(a, ast.Constant) and a.value == "--receipts-store" for a in node.args):
            defines = True
            for kw in node.keywords:
                if kw.arg == "default" and not ap.is_none(kw.value):
                    enabled = True
                elif kw.arg is None:
                    enabled = True
        elif called == "set_defaults":
            for kw in node.keywords:
                if kw.arg == "receipts_store" and not ap.is_none(kw.value):
                    enabled = True
    if defines:
        for node in ast.walk(tree):
            if isinstance(node, (ast.List, ast.Tuple)):
                values = [constant_string(e) for e in node.elts]
                encoded = [v.encode("utf-8", "surrogatepass") for v in values if v is not None]
                if any(TARGET.search(v) for v in encoded) and any(option(v) for v in encoded):
                    enabled = True
    return defines, enabled


def check(raw_root):
    issues = []

    def record(exc):
        item = {"code": exc.code, "path": exc.path, "message": str(exc)}
        if item not in issues:
            issues.append(item)

    report = {
        "result": "fail",
        "host_only": True,
        "receipts_enabled": None,
        "enabling_callers": [],
        "files_checked": 0,
        "issues": issues,
    }
    try:
        root = bp.Root(bp.staged_root(raw_root))
    except (CheckError, OSError) as exc:
        record(exc if isinstance(exc, CheckError) else CheckError("io_error", "cannot inspect staged root"))
        report["result"] = "error"
        return report

    files = {}
    aliases = {}
    seen_dirs = set()

    def visit(guest):
        try:
            local_original = root.root / guest.lstrip("/")
            if local_original.is_symlink():
                resolved = ap.resolve_guest(root, guest)
                if resolved is not None:
                    aliases[guest] = resolved
            else:
                resolved = ap.resolve_guest(root, guest)
            if resolved is None or resolved == "/dev/null":
                return
            if resolved == "/":
                raise CheckError("unsafe_path", "link to the staged root cannot be inspected", guest)
            if any(resolved == p or resolved.startswith(p + "/") for p in ("/dev", "/proc", "/sys")):
                raise CheckError("unsafe_path", "link to a system path cannot be inspected", guest)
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
                return
            if not stat.S_ISREG(st.st_mode):
                raise CheckError("unsafe_path", "expected a regular file or directory", guest)
            if resolved in files:
                return
            if not st.st_mode & 0o444:
                raise CheckError("invalid_file", "file is unreadable", resolved)
            data = ap.read_caller(root, resolved)
            tree = None
            if is_python(resolved, data):
                try:
                    tree = ast.parse(data, filename=resolved)
                    content = normalize(python_content(tree))
                except (SyntaxError, ValueError, RecursionError):
                    content = text_content(data)
                    if option(content):
                        record(CheckError("invalid_module", "Python module cannot be parsed", resolved))
            elif resolved.endswith(".json"):
                decoded = json_content(data)
                content = text_content(data) if decoded is None else normalize(decoded)
            else:
                content = text_content(data)

            implementation = False
            if tree is not None and PurePosixPath(resolved).name in TARGETS:
                implementation, enabled = implementation_defaults(tree)
                if implementation and enabled:
                    enabling.add(resolved)
                    record(CheckError("receipts_enabled",
                                      "staged scanner or broker enables command-line receipts", resolved))
            first = data.split(b"\n", 1)[0]
            shell = first.startswith(b"#!") and any(
                s in first for s in (b"/sh", b"/bash", b"/dash", b" sh", b" bash", b" dash"))
            files[resolved] = {
                "content": content,
                "implementation": implementation,
                "shell": shell,
            }
        except CheckError as exc:
            record(exc)
        except OSError:
            record(CheckError("io_error", "cannot inspect staged file", guest))

    enabling = set()
    for directory in SCAN_DIRS:
        visit(directory)

    def canonical(path):
        if path in files:
            return path
        if path in aliases and aliases[path] in files:
            return aliases[path]
        return None

    # Track renamed launchers and wrappers that forward arguments to either command.
    wrapper_patterns = {}
    callers = set()
    for path, info in files.items():
        if not info["implementation"] and TARGET.search(info["content"]):
            callers.add(path)

    def add_wrapper(path):
        p = PurePosixPath(path)
        patterns = [boundary(path)]
        if p.name and p.name not in TARGETS:
            patterns.append(boundary(p.name))
        wrapper_patterns[path] = patterns

    for alias, resolved in aliases.items():
        if PurePosixPath(resolved).name in TARGETS:
            add_wrapper(alias)

    def combined_reference(data):
        if TARGET.search(data):
            return True
        return any(pattern.search(data) for patterns in wrapper_patterns.values() for pattern in patterns)

    changed = True
    while changed:
        changed = False
        for path, info in list(files.items()):
            if info["implementation"]:
                continue
            if path not in callers and combined_reference(info["content"]):
                callers.add(path)
                changed = True
            if path in callers and path not in wrapper_patterns:
                p = PurePosixPath(path)
                in_bin = any(str(p.parent) == d or str(p.parent).startswith(d + "/") for d in BIN_DIRS)
                if info["shell"] or in_bin:
                    add_wrapper(path)
                    for alias, resolved in aliases.items():
                        if resolved == path:
                            add_wrapper(alias)
                    changed = True

    def passes(data):
        for line in data.splitlines():
            # Separate shell commands, while keeping structured lists associated across lines.
            for segment in re.split(rb";|&&|\|\|", line):
                if not option(segment):
                    continue
                if combined_reference(segment):
                    return True
                if UNRELATED.search(segment):
                    continue
                return True
        return False

    def flag(path, message="staged caller passes --receipts-store to the scanner or broker"):
        enabling.add(path)
        record(CheckError("receipts_enabled", message, path))

    for path in sorted(callers):
        if passes(files[path]["content"]):
            flag(path)

    # Associate systemd drop-ins with the units they modify.
    units = {}
    for path in list(files) + list(aliases):
        p = PurePosixPath(path)
        if p.name.endswith(UNIT_SUFFIXES):
            resolved = canonical(path)
            if resolved is not None:
                units.setdefault(p.name, set()).add(resolved)

    dropins = {}
    for path in list(files) + list(aliases):
        p = PurePosixPath(path)
        parent = p.parent.name
        if not parent.endswith(".d") or not p.name.endswith(".conf"):
            continue
        scope = parent[:-2]
        if not scope.endswith(UNIT_SUFFIXES):
            continue
        resolved = canonical(path)
        if resolved is None:
            continue
        for unit, targets in units.items():
            match = unit == scope
            if scope in UNIT_SUFFIXES and unit.endswith(scope):
                match = True
            if "-" in scope:
                prefix, _, suffix = scope.rpartition(".")
                if prefix.endswith("-") and unit.startswith(prefix) and unit.endswith("." + suffix):
                    match = True
            if "@" in unit:
                base, _, rest = unit.partition("@")
                suffix = unit.rsplit(".", 1)[-1]
                if scope == f"{base}@.{suffix}":
                    match = True
            if match:
                for target in targets:
                    dropins.setdefault(target, set()).add(resolved)

    def referenced_configs(data):
        found = set()
        for match in ABSOLUTE.findall(data):
            try:
                guest = match.decode("utf-8")
            except UnicodeDecodeError:
                continue
            candidates = [guest]
            if "=" in guest:
                candidates.append(guest.split("=", 1)[1])
            for candidate in candidates:
                resolved = canonical(candidate)
                if resolved is not None and (
                        resolved.startswith("/etc/") or resolved.startswith("/run/")
                        or resolved.startswith("/usr/share/wcos/")
                        or resolved.startswith("/usr/lib/environment.d/")):
                    found.add(resolved)
        return found

    for path in sorted(callers):
        group = {path} | dropins.get(path, set())
        for member in sorted(group):
            content = files[member]["content"]
            if member != path and passes(content):
                flag(member, "service drop-in passes --receipts-store to the scanner or broker")
            for config in sorted(referenced_configs(content)):
                if config != member and not files[config]["implementation"]:
                    if passes(files[config]["content"]):
                        flag(config, "configuration passes --receipts-store to the scanner or broker")

    report["files_checked"] = len(files)
    report["enabling_callers"] = sorted(enabling)
    if enabling:
        report["receipts_enabled"] = True
    elif not issues:
        report["receipts_enabled"] = False
    report["result"] = "fail" if issues else "pass"
    return report


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", help="temporary staged root to inspect without changing it")
    args = parser.parse_args(argv)
    report = check(args.root)
    print(json.dumps(report, indent=2, sort_keys=True))
    return {"pass": 0, "fail": 1, "error": 2}[report["result"]]


if __name__ == "__main__":
    raise SystemExit(main())
