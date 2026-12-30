#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Read-only, host-only preflight for optional broker receipts in a temporary staged root."""
from __future__ import annotations

import argparse
import ast
import json
import os
import shlex
import stat
import sys
import tempfile
from pathlib import Path, PurePosixPath

sys.dont_write_bytecode = True

UNIT = "wcos-security-broker.service"
DEFAULT_BROKER = "/usr/lib/wcos/security/wcos_dbus.py"
DEFAULT_CONFIG = "/etc/wcos/security/broker.json"
DEFAULT_STORE = "/var/lib/wcos-security/receipts/receipts.jsonl"
MAX_BYTES = 4 * 1024 * 1024

# Highest priority first.
UNIT_DIRS = (
    "etc/systemd/system.control",
    "run/systemd/system.control",
    "run/systemd/transient",
    "run/systemd/generator.early",
    "etc/systemd/system",
    "etc/systemd/system.attached",
    "run/systemd/system",
    "run/systemd/system.attached",
    "run/systemd/generator",
    "usr/local/lib/systemd/system",
    "usr/lib/systemd/system",
    "lib/systemd/system",
    "run/systemd/generator.late",
)
TMPFILES_DIRS = ("etc/tmpfiles.d", "run/tmpfiles.d", "usr/local/lib/tmpfiles.d",
                 "usr/lib/tmpfiles.d", "lib/tmpfiles.d")
REQUIRED_FUNCTIONS = (
    "_read_lines_no_follow", "validate_receipt", "_strict_json_loads",
    "scrub_text", "normalize_app_id", "build_receipt", "append_receipt",
)
LIST_KEYS = {
    "ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths", "StateDirectory",
    "CacheDirectory", "LogsDirectory", "RuntimeDirectory",
}


class CheckError(Exception):
    def __init__(self, code: str, message: str, path: str = ""):
        super().__init__(message)
        self.code = code
        self.path = path


def guest_path(value: str) -> str:
    if not isinstance(value, str) or not value.startswith("/") or value.startswith("//"):
        raise CheckError("invalid_path", "expected an absolute guest path")
    if any(ord(c) < 32 or ord(c) == 127 for c in value) or ".." in value.split("/"):
        raise CheckError("invalid_path", "invalid guest path")
    return str(PurePosixPath(value))


def inside(path: str, parent: str) -> bool:
    return parent == "/" or path == parent or path.startswith(parent.rstrip("/") + "/")


def staged_root(raw: str) -> Path:
    if not raw or ".." in Path(raw).parts:
        raise CheckError("invalid_root", "invalid staged root")
    root = Path(os.path.abspath(raw))
    if root == Path("/"):
        raise CheckError("invalid_root", "the live root filesystem is refused")
    temps = {Path("/tmp"), Path("/var/tmp"), Path(os.path.abspath(tempfile.gettempdir()))}
    if not any(root != t and t in root.parents for t in temps):
        raise CheckError("invalid_root", "staged root must be a directory inside a temporary directory")
    for part in (*reversed(root.parents), root):
        try:
            st = part.lstat()
        except FileNotFoundError as exc:
            raise CheckError("invalid_root", "staged root does not exist") from exc
        if stat.S_ISLNK(st.st_mode):
            raise CheckError("invalid_root", "symlink in staged root path is refused")
    if not root.is_dir():
        raise CheckError("invalid_root", "staged root is not a directory")
    return root


class Root:
    def __init__(self, root: Path):
        self.root = root

    def local(self, guest: str) -> Path:
        return self.root / guest_path(guest).lstrip("/")

    def info(self, guest: str):
        """Return lstat for a guest path, refusing symlinks and non-directory ancestors."""
        guest = guest_path(guest)
        current = self.root
        parts = PurePosixPath(guest).parts[1:]
        if not parts:
            return current.lstat()
        walked = ""
        for i, part in enumerate(parts):
            current = current / part
            walked += "/" + part
            try:
                st = current.lstat()
            except FileNotFoundError:
                return None
            if stat.S_ISLNK(st.st_mode):
                raise CheckError("unsafe_path", "symlink is refused", walked)
            if i < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
                raise CheckError("unsafe_path", "ancestor is not a directory", walked)
            if i == len(parts) - 1:
                return st
        return None

    def read(self, guest: str) -> bytes:
        st = self.info(guest)
        if st is None:
            raise CheckError("missing_file", "required file is missing", guest)
        if not stat.S_ISREG(st.st_mode):
            raise CheckError("unsafe_path", "expected a regular file", guest)
        if st.st_size > MAX_BYTES:
            raise CheckError("invalid_file", "file is too large", guest)
        fd = os.open(self.local(guest), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise CheckError("unsafe_path", "expected a regular file", guest)
            data = f.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise CheckError("invalid_file", "file is too large", guest)
        return data

    def text(self, guest: str) -> str:
        try:
            return self.read(guest).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CheckError("invalid_file", "file is not UTF-8", guest) from exc

    def merged_alias(self, directory: str) -> bool:
        # Merged-/usr images link /lib to /usr/lib; the /usr/lib entry is already scanned.
        if directory.startswith("lib/"):
            lib = self.root / "lib"
            if lib.is_symlink():
                if os.readlink(lib) in ("usr/lib", "/usr/lib"):
                    return True
                raise CheckError("unsafe_path", "unexpected /lib symlink", "/lib")
        return False

    def entries(self, directory: str, suffix: str) -> list[str]:
        guest = "/" + directory
        st = self.info(guest)
        if st is None:
            return []
        if not stat.S_ISDIR(st.st_mode):
            raise CheckError("unsafe_path", "expected a directory", guest)
        return sorted(p.name for p in self.local(guest).iterdir() if p.name.endswith(suffix))


def logical_lines(text: str):
    pending = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith(";"):
            continue
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        yield pending + line
        pending = ""
    if pending:
        yield pending


def parse_unit(text: str, path: str, settings: dict) -> None:
    section = ""
    for line in logical_lines(text):
        line = line.strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if "=" not in line:
            raise CheckError("invalid_unit", "malformed unit line", path)
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if section != "Service":
            continue
        if key in LIST_KEYS:
            if not value:
                settings[key] = []
            else:
                try:
                    settings.setdefault(key, []).extend(shlex.split(value))
                except ValueError as exc:
                    raise CheckError("invalid_unit", "malformed quoting in unit", path) from exc
        elif key in ("ExecStart", "ProtectSystem", "ProtectHome", "User", "DynamicUser",
                     "RootDirectory", "RootImage", "BindPaths", "BindReadOnlyPaths",
                     "TemporaryFileSystem", "MountFlags"):
            if key == "ExecStart" and value and settings.get("ExecStart"):
                raise CheckError("unsupported_unit", "multiple ExecStart commands", path)
            settings[key] = value


def load_unit(root: Root) -> tuple[dict, list[str]]:
    unit = None
    for directory in UNIT_DIRS:
        if root.merged_alias(directory):
            continue
        candidate = f"/{directory}/{UNIT}"
        # A masked unit is commonly a symlink to /dev/null.
        parent = str(PurePosixPath(candidate).parent)
        if root.info(parent) is not None and root.local(candidate).is_symlink():
            raise CheckError("invalid_unit", "broker service is masked or is a symlink", candidate)
        if root.info(candidate) is not None:
            unit = candidate
            break
    if unit is None:
        raise CheckError("missing_service", "broker service is missing", f"/usr/lib/systemd/system/{UNIT}")

    name = UNIT[:-len(".service")]
    drop_dirs = [UNIT + ".d", "service.d"]
    pieces = name.split("-")
    for i in range(1, len(pieces)):
        drop_dirs.append("-".join(pieces[:i]) + "-.service.d")

    selected: dict[str, str] = {}
    for directory in UNIT_DIRS:
        if root.merged_alias(directory):
            continue
        for drop in drop_dirs:
            rel = f"{directory}/{drop}"
            for filename in root.entries(rel, ".conf"):
                selected.setdefault(filename, f"/{rel}/{filename}")

    files = [unit, *(selected[k] for k in sorted(selected))]
    settings: dict = {}
    for path in files:
        parse_unit(root.text(path), path, settings)
    return settings, files


def strict_json(data: str):
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError("duplicate key")
            out[k] = v
        return out

    def constant(_):
        raise ValueError("invalid constant")

    return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)


def check_module(root: Root, path: str, receipts: bool) -> None:
    data = root.read(path)
    try:
        tree = ast.parse(data, filename=path)
    except (SyntaxError, ValueError) as exc:
        raise CheckError("invalid_module", "Python module cannot be parsed", path) from exc
    if not receipts:
        return
    functions = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    names = set()
    for n in tree.body:
        if isinstance(n, ast.ImportFrom):
            names.update(a.asname or a.name.split(".")[0] for a in n.names)
        elif isinstance(n, ast.Import):
            names.update(a.asname or a.name.split(".")[0] for a in n.names)
        elif isinstance(n, ast.Assign):
            names.update(t.id for t in n.targets if isinstance(t, ast.Name))
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            names.add(n.target.id)
    missing = [n for n in REQUIRED_FUNCTIONS if n not in functions]
    missing += [n for n in ("Path", "DEFAULT_MAX_BYTES", "MAX_LABEL_LEN") if n not in names]
    if missing:
        raise CheckError("invalid_module", "receipts module lacks required definitions: " + ", ".join(missing), path)


def tmpfiles_rules(root: Root) -> dict[str, dict]:
    selected: dict[str, str] = {}
    for directory in TMPFILES_DIRS:
        if root.merged_alias(directory):
            continue
        for name in root.entries(directory, ".conf"):
            selected.setdefault(name, f"/{directory}/{name}")
    rules: dict[str, dict] = {}
    for name in sorted(selected):
        path = selected[name]
        for line in logical_lines(root.text(path)):
            line = line.strip()
            if not line:
                continue
            try:
                fields = shlex.split(line)
            except ValueError as exc:
                raise CheckError("invalid_tmpfiles", "malformed tmpfiles entry", path) from exc
            if len(fields) < 2:
                continue
            kind, target = fields[0], fields[1]
            if not target.startswith("/"):
                continue
            try:
                target = guest_path(target)
            except CheckError:
                continue
            rules.setdefault(target, {
                "type": kind,
                "mode": fields[2] if len(fields) > 2 else "-",
                "user": fields[3] if len(fields) > 3 else "-",
                "group": fields[4] if len(fields) > 4 else "-",
                "source": path,
            })
    return rules


def mount_path(value: str) -> tuple[str, bool]:
    optional = value.startswith("-")
    if optional:
        value = value[1:]
    if any(c in value for c in ("%", "$")) or not value.startswith("/"):
        raise CheckError("unsupported_unit", "unsupported path in broker service")
    return guest_path(value), optional


def boolean(value: str) -> bool:
    v = value.lower()
    if v in ("1", "yes", "true", "on", "y", "t"):
        return True
    if v in ("", "0", "no", "false", "off", "n", "f"):
        return False
    raise CheckError("unsupported_unit", "unsupported boolean in broker service")


def check_write(root: Root, settings: dict, store: str, issues: list) -> dict:
    def add(code: str, message: str, path: str = ""):
        issues.append({"code": code, "path": path, "message": message})

    directory = str(PurePosixPath(store).parent)
    result = {"store": store, "directory": directory, "writable": False,
              "directory_state": "missing", "tmpfiles": None}
    start = len(issues)
    rules = tmpfiles_rules(root)

    existing = root.info(directory)
    file_info = root.info(store)
    if existing is not None and not stat.S_ISDIR(existing.st_mode):
        raise CheckError("unsafe_path", "receipts directory is not a directory", directory)
    if file_info is not None:
        if not stat.S_ISREG(file_info.st_mode):
            raise CheckError("unsafe_path", "receipts store is not a regular file", store)
        if not file_info.st_mode & 0o444:
            add("store_unreadable", "existing receipts store is unreadable", store)

    # Determine which directories exist now or will be created by installed tmpfiles rules.
    created: set[str] = set()
    chain = [str(p) for p in reversed((PurePosixPath(directory), *PurePosixPath(directory).parents))]
    for p in chain:
        rule = rules.get(p)
        if rule and rule["type"] in ("d", "D", "v", "q", "Q"):
            created.add(p)

    def present(p: str) -> bool:
        if p in created:
            return True
        st = root.info(p)
        return st is not None and stat.S_ISDIR(st.st_mode)

    rule = rules.get(directory)
    if directory in created:
        result["tmpfiles"] = rule["source"]
        result["directory_state"] = "present" if existing is not None else "created_at_boot"
    elif existing is not None:
        result["directory_state"] = "present"

    if rule and rule["type"] in ("r", "R", "L", "L+", "f", "f+", "w", "w+"):
        add("unsafe_tmpfiles", "tmpfiles entry removes or replaces the receipts directory", directory)

    user = settings.get("User", "")
    if user not in ("", "root", "0") or boolean(settings.get("DynamicUser", "")):
        add("unsupported_user", "broker service does not run as root", directory)

    for key in ("RootDirectory", "RootImage", "BindPaths", "BindReadOnlyPaths", "TemporaryFileSystem"):
        if settings.get(key):
            add("unsupported_unit", f"cannot verify write access with {key}", directory)

    protect = settings.get("ProtectSystem", "no").lower()
    if protect == "strict":
        base_writable = False
    elif protect in ("yes", "true", "1", "on", "full"):
        protected = ["/usr", "/boot", "/efi"] + (["/etc"] if protect == "full" else [])
        base_writable = not any(inside(directory, p) for p in protected)
    elif protect in ("", "no", "false", "0", "off"):
        base_writable = True
    else:
        raise CheckError("unsupported_unit", "unsupported ProtectSystem value")

    # (path, writable, priority for equal paths). More specific mounts take precedence.
    mounts: list[tuple[str, bool, int]] = []
    for key in ("ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths"):
        for value in settings.get(key, []):
            p, optional = mount_path(value)
            if key == "ReadWritePaths":
                exists = present(p)
                if not exists:
                    st = root.info(p)
                    exists = st is not None
                if not exists and not optional:
                    add("missing_service_path", "required ReadWritePaths entry is missing and has no tmpfiles entry", p)
                if not exists:
                    continue
                mounts.append((p, True, 0))
            elif key == "ReadOnlyPaths":
                mounts.append((p, False, 1))
            else:
                mounts.append((p, False, 2))
                if inside(directory, p):
                    add("inaccessible_path", "broker service cannot access the receipts directory", p)

    for key, prefix in (("StateDirectory", "/var/lib/"), ("CacheDirectory", "/var/cache/"),
                        ("LogsDirectory", "/var/log/"), ("RuntimeDirectory", "/run/")):
        for value in settings.get(key, []):
            value = value.split(":", 1)[0]
            if not value or value.startswith("/") or ".." in value.split("/") or "%" in value:
                raise CheckError("unsupported_unit", f"unsupported {key} value")
            mounts.append((guest_path(prefix + value), True, 0))

    def service_writable(p: str) -> bool:
        matching = [m for m in mounts if inside(p, m[0])]
        if not matching:
            return base_writable
        matching.sort(key=lambda m: (len(PurePosixPath(m[0]).parts), m[2]))
        return matching[-1][1]

    # If the directory is absent, the broker must be able to create it in an existing parent.
    effective = directory
    if not present(directory):
        for p in reversed(chain[:-1]):
            if present(p):
                effective = p
                break

    allowed = service_writable(effective)
    if present(directory):
        allowed = service_writable(directory)
    if file_info is not None and not service_writable(store):
        allowed = False

    home = settings.get("ProtectHome", "no").lower()
    if any(inside(directory, p) for p in ("/home", "/root", "/run/user")):
        if home in ("yes", "true", "1", "on", "read-only", "tmpfs"):
            allowed = False
        elif home not in ("", "no", "false", "0", "off"):
            raise CheckError("unsupported_unit", "unsupported ProtectHome value")

    if any(inside(directory, p) for p in ("/dev", "/proc", "/sys")):
        allowed = False

    if not allowed:
        add("missing_write_permission", "broker service does not have write access to the receipts directory", directory)

    # Check the filesystem permissions of the directory that will receive writes.
    target = effective
    target_rule = rules.get(target) if target in created else None
    st = root.info(target)
    mode = stat.S_IMODE(st.st_mode) if st is not None else None
    owner_root = True
    if target_rule is not None:
        declared = target_rule["mode"]
        if declared not in ("-", ""):
            try:
                mode = int(declared.lstrip("~"), 8)
            except ValueError as exc:
                raise CheckError("invalid_tmpfiles", "invalid tmpfiles mode", target_rule["source"]) from exc
        elif mode is None:
            mode = 0o755
        if target_rule["user"] not in ("-", "", "root", "0"):
            owner_root = False
    if mode is not None:
        if not mode & 0o222:
            add("directory_not_writable", "receipts directory has no write permissions", target)
        if target == directory and mode & 0o022:
            add("directory_not_private", "receipts directory is writable by group or others", target)
    if not owner_root:
        add("directory_not_private", "tmpfiles gives the receipts directory to a non-root user", target)

    if root.local("/").exists() and os.statvfs(root.root).f_flag & os.ST_RDONLY:
        add("directory_not_writable", "staged filesystem is read-only", directory)

    result["writable"] = len(issues) == start
    return result


def check(raw_root: str) -> dict:
    issues: list[dict] = []

    def record(exc: CheckError):
        issues.append({"code": exc.code, "path": exc.path, "message": str(exc)})

    report = {
        "result": "fail",
        "host_only": True,
        "receipts_enabled": None,
        "broker": DEFAULT_BROKER,
        "receipts_module": str(PurePosixPath(DEFAULT_BROKER).parent / "app_receipts.py"),
        "service_files": [],
        "write_access": None,
        "issues": issues,
    }
    try:
        root = Root(staged_root(raw_root))
    except (CheckError, OSError) as exc:
        if isinstance(exc, CheckError):
            record(exc)
        else:
            record(CheckError("io_error", "cannot inspect staged root"))
        report["result"] = "error"
        return report

    broker, config = DEFAULT_BROKER, DEFAULT_CONFIG
    settings = None
    try:
        settings, files = load_unit(root)
        report["service_files"] = files
        try:
            args = shlex.split(settings.get("ExecStart", ""))
        except ValueError as exc:
            raise CheckError("invalid_unit", "malformed ExecStart") from exc
        brokers = [a for a in args if a.endswith("/wcos_dbus.py")]
        if len(brokers) != 1:
            raise CheckError("unsupported_unit", "cannot determine broker from ExecStart")
        broker = guest_path(brokers[0])
        found = []
        for i, arg in enumerate(args):
            if arg == "--config":
                if i + 1 >= len(args):
                    raise CheckError("invalid_unit", "ExecStart has no configuration path")
                found.append(args[i + 1])
            elif arg.startswith("--config="):
                found.append(arg.split("=", 1)[1])
        if len(found) != 1:
            raise CheckError("unsupported_unit", "cannot determine broker configuration from ExecStart")
        config = guest_path(found[0])
    except CheckError as exc:
        record(exc)
    except OSError:
        record(CheckError("io_error", "cannot read broker service"))

    module = str(PurePosixPath(broker).parent / "app_receipts.py")
    report["broker"] = broker
    report["receipts_module"] = module
    for path, is_receipts in ((broker, False), (module, True)):
        try:
            check_module(root, path, is_receipts)
        except CheckError as exc:
            record(exc)
        except OSError:
            record(CheckError("io_error", "cannot read module", path))

    store = DEFAULT_STORE
    try:
        try:
            cfg = strict_json(root.text(config))
        except ValueError as exc:
            raise CheckError("invalid_config", "broker configuration is not valid JSON", config) from exc
        if not isinstance(cfg, dict):
            raise CheckError("invalid_config", "broker configuration is not an object", config)
        value = cfg.get("receipts_store", "")
        if not isinstance(value, str):
            raise CheckError("invalid_config", "receipts_store must be a string", config)
        report["receipts_enabled"] = bool(value)
        if value:
            store = guest_path(value)
            record(CheckError("receipts_enabled", "broker receipts are enabled; this preflight requires them to remain disabled", config))
    except CheckError as exc:
        record(exc)
    except OSError:
        record(CheckError("io_error", "cannot read broker configuration", config))

    if settings is not None:
        try:
            report["write_access"] = check_write(root, settings, store, issues)
        except CheckError as exc:
            record(exc)
            report["write_access"] = {"store": store, "directory": str(PurePosixPath(store).parent),
                                      "writable": False, "directory_state": "unknown", "tmpfiles": None}
        except OSError:
            record(CheckError("io_error", "cannot inspect receipts directory"))

    report["result"] = "fail" if issues else "pass"
    return report


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", help="temporary staged root to inspect without changing it")
    args = parser.parse_args(argv)
    report = check(args.root)
    print(json.dumps(report, indent=2, sort_keys=True))
    return {"pass": 0, "fail": 1, "error": 2}[report["result"]]


if __name__ == "__main__":
    raise SystemExit(main())
