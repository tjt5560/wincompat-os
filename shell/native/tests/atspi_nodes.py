#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Print the accessibility tree of one running app as JSON, for live_shell_test.py.

It runs as its own process because pyatspi connects once, to the bus in its environment, and each
live check has its own bus. With --press it presses the first button of that name instead, and
exits with 1 if there is none.    atspi_nodes.py APP-NAME [--press BUTTON]
"""
import json
import re
import sys

MAX_DEPTH = 14
MAX_NODES = 4096
MAX_ARG_BYTES = 256
_USER_PATH_RE = re.compile(r"(?:[A-Za-z]:\\Users\\[^\\\s'\":,)]+|[/\\]root(?:[/\\][^\s'\":,;)\]]*|(?![A-Za-z0-9_-]))|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'\":,)]+)", re.IGNORECASE)


def _scrub_pii(text: str) -> str:
    raw = str(text)
    if "%" not in raw and "&" not in raw:
        return _USER_PATH_RE.sub("<user-path>", raw)
    cur = raw
    orig_starts = list(range(len(raw) + 1))
    for _ in range(4):
        if "%" not in cur and "&" not in cur:
            break
        decoded_chars = []
        step_starts = []
        changed = False
        i = 0
        n = len(cur)
        while i < n:
            if cur[i] == "%" and i + 5 < n:
                u6 = cur[i : i + 6].lower()
                if u6 == "%u005c":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if u6 == "%u002f":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if cur[i] == "&":
                e5 = cur[i : i + 5].lower()
                if e5 == "&#92;":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                if e5 in ("&#47;", "&sol;"):
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                e6 = cur[i : i + 6].lower()
                if e6 in ("&#x5c;", "&bsol;"):
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if e6 == "&#x2f;":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if i + 2 < n and cur[i] == "%":
                hex_pair = cur[i + 1 : i + 3]
                if all(ch in "0123456789abcdefABCDEF" for ch in hex_pair):
                    byte_val = int(hex_pair, 16)
                    if 0x20 <= byte_val < 0x7F:
                        decoded_chars.append(chr(byte_val))
                        step_starts.append(i)
                        i += 3
                        changed = True
                        continue
            decoded_chars.append(cur[i])
            step_starts.append(i)
            i += 1
        if not changed:
            break
        step_starts.append(n)
        cur = "".join(decoded_chars)
        orig_starts = [orig_starts[idx] for idx in step_starts]
    matches = list(_USER_PATH_RE.finditer(cur))
    if not matches:
        return raw
    out = []
    cursor = 0
    for m in matches:
        o_start = orig_starts[m.start()]
        o_end = orig_starts[m.end()]
        if o_start < cursor:
            continue
        out.append(raw[cursor:o_start])
        out.append("<user-path>")
        cursor = o_end
    out.append(raw[cursor:])
    return "".join(out)


def _validate_arg(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must not be empty")
    if label == "APP-NAME" and value.startswith("-"):
        raise ValueError(f"unknown option or invalid {label}")
    if len(value.encode("utf-8", errors="surrogateescape")) > MAX_ARG_BYTES:
        raise ValueError(f"{label} exceeds {MAX_ARG_BYTES} bytes")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} contains forbidden control characters")
    return value


def _parse_argv(argv: list[str]) -> tuple[str, str | None]:
    if len(argv) >= 2 and argv[1] in ("-h", "--help"):
        print("usage: atspi_nodes.py APP-NAME [--press BUTTON]")
        sys.exit(0)
    if len(argv) == 2:
        return _validate_arg(argv[1], "APP-NAME"), None
    if len(argv) == 4 and argv[2] == "--press":
        return _validate_arg(argv[1], "APP-NAME"), _validate_arg(argv[3], "--press")
    raise ValueError("usage: atspi_nodes.py APP-NAME [--press BUTTON]")


out = []
press = None
pyatspi = None


def walk(node, depth=0):
    if depth > 14 or len(out) >= MAX_NODES:
        return
    item = {"role": node.getRoleName(), "name": node.name, "text": None, "box": None}
    try:
        item["text"] = node.queryText().getText(0, -1)
    except Exception:  # noqa: BLE001
        pass
    try:
        e = node.queryComponent().getExtents(pyatspi.WINDOW_COORDS)
        item["box"] = [e.x, e.y, e.width, e.height]
    except Exception:  # noqa: BLE001
        pass
    out.append(item)
    if press is not None and item["name"] == press and "button" in item["role"]:
        node.queryAction().doAction(0)
        sys.exit(0)
    for child in node:
        if len(out) >= MAX_NODES:
            break
        if child is not None:
            walk(child, depth + 1)


def main(argv: list[str] | None = None) -> int:
    global press, pyatspi
    try:
        app_name, press = _parse_argv(sys.argv if argv is None else argv)
    except ValueError as exc:
        print(f"error: {_scrub_pii(exc)}", file=sys.stderr)
        return 2
    try:
        import pyatspi as _pyatspi
    except ImportError:
        print("SKIP: python3-pyatspi is not installed", file=sys.stderr)
        return 77
    pyatspi = _pyatspi
    out.clear()
    try:
        for app in pyatspi.Registry.getDesktop(0):
            if app is not None and app.name == app_name:
                walk(app)
    except Exception as exc:  # noqa: BLE001
        print(f"error: {_scrub_pii(exc)}", file=sys.stderr)
        return 1
    if press is not None:
        sys.exit(1)
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
