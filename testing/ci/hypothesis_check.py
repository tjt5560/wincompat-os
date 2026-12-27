#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hypothesis availability check (NEXT_ACTIONS 0.4). Run with the .venv-fuzz python.

Checks that hypothesis imports and that its engine really runs: a true property must pass, and a
deliberately false property must be reported as a failure (so a broken install cannot pass).
Exit: 0 pass | 1 failure | 2 invalid args | 77 hypothesis not installed
"""
import argparse
import os
import re
import sys

MIN_EXAMPLES = 1
MAX_EXAMPLES = 10_000
DEFAULT_EXAMPLES = 200


_PII_PATH_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)


def _scrub_pii(text: str) -> str:
    s = str(text)
    if "%" not in s and "&" not in s:
        return _PII_PATH_RE.sub("/<user-dir>", s)
    chars = list(s)
    starts = list(range(len(s)))
    ends = [i + 1 for i in range(len(s))]
    for _ in range(4):
        dec: list[str] = []
        nstarts: list[int] = []
        nends: list[int] = []
        i = 0
        n = len(chars)
        changed = False
        while i < n:
            if chars[i] == "%":
                if i + 5 < n and chars[i + 1] in ("u", "U"):
                    h4 = "".join(chars[i + 2 : i + 6])
                    if all(c in "0123456789abcdefABCDEF" for c in h4):
                        val = int(h4, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 5])
                            i += 6
                            changed = True
                            continue
                if i + 2 < n:
                    h = chars[i + 1] + chars[i + 2]
                    if h[0] in "0123456789abcdefABCDEF" and h[1] in "0123456789abcdefABCDEF":
                        val = int(h, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 2])
                            i += 3
                            changed = True
                            continue
            elif chars[i] == "&":
                semi = -1
                limit = min(n, i + 10)
                for j in range(i + 1, limit):
                    if chars[j] == ";":
                        semi = j
                        break
                    if chars[j] in ("&", " ", "\t", "\n", "\r"):
                        break
                if semi > i + 1:
                    ent = "".join(chars[i + 1 : semi])
                    ent_l = ent.lower()
                    rep = ""
                    if ent_l == "bsol":
                        rep = "\\"
                    elif ent_l == "sol":
                        rep = "/"
                    elif ent_l.startswith("#x") and len(ent_l) > 2 and all(c in "0123456789abcdef" for c in ent_l[2:]):
                        val = int(ent_l[2:], 16)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    elif ent_l.startswith("#") and len(ent_l) > 1 and ent_l[1:].isdigit():
                        val = int(ent_l[1:], 10)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    if rep:
                        dec.append(rep)
                        nstarts.append(starts[i])
                        nends.append(ends[semi])
                        i = semi + 1
                        changed = True
                        continue
            dec.append(chars[i])
            nstarts.append(starts[i])
            nends.append(ends[i])
            i += 1
        chars, starts, ends = dec, nstarts, nends
        if not changed:
            break
    decoded = "".join(chars)
    out: list[str] = []
    last = 0
    for m in _PII_PATH_RE.finditer(decoded):
        if m.start() == m.end():
            continue
        os_ = starts[m.start()]
        oe = ends[m.end() - 1]
        out.append(s[last:os_])
        out.append("/<user-dir>")
        last = oe
    out.append(s[last:])
    return "".join(out)


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)


def _validate_max_examples(value: int | str) -> int:
    if isinstance(value, str):
        if not value or not value.strip() or _has_control_chars(value) or not value.isascii() or not value.isdigit():
            raise ValueError(f"max-examples must be an ASCII integer ({MIN_EXAMPLES}..{MAX_EXAMPLES}), got {_scrub_pii(repr(value))}")
        value = int(value, 10)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("max-examples must be an integer")
    if value < MIN_EXAMPLES or value > MAX_EXAMPLES:
        raise ValueError(f"max-examples must be between {MIN_EXAMPLES} and {MAX_EXAMPLES}, got {value}")
    return value


def main(argv=None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Verify Hypothesis engine availability and failure detection.")
    ap.add_argument(
        "--max-examples",
        type=str,
        default=str(DEFAULT_EXAMPLES),
        help=f"bounded examples per property ({MIN_EXAMPLES}..{MAX_EXAMPLES}, default {DEFAULT_EXAMPLES})",
    )
    args = ap.parse_args(argv)
    try:
        max_examples = _validate_max_examples(args.max_examples)
    except ValueError as exc:
        print(f"hypothesis-check: ERROR {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2

    try:
        import hypothesis
        from hypothesis import HealthCheck, given, settings, strategies as st
        from hypothesis.errors import FailedHealthCheck  # noqa: F401
    except ImportError:
        print("SKIP: hypothesis-check: hypothesis not installed (run 'make fuzz-tools')")
        return 77
    except OSError as exc:
        print(f"hypothesis-check FAILED: could not import hypothesis: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 1

    ran = {"n": 0}

    @settings(
        max_examples=max_examples,
        database=None,
        deadline=None,
        suppress_health_check=list(HealthCheck),  # type: ignore[arg-type]
    )
    @given(st.binary())
    def roundtrip(data: bytes) -> None:
        ran["n"] += 1
        assert bytes.fromhex(data.hex()) == data

    @settings(
        max_examples=max_examples,
        database=None,
        deadline=None,
        suppress_health_check=list(HealthCheck),  # type: ignore[arg-type]
    )
    @given(st.lists(st.integers()))
    def must_fail(xs: list) -> None:
        assert 0 not in xs

    try:
        roundtrip()
    except Exception as e:  # noqa: BLE001
        print(f"hypothesis-check FAILED: true property rejected: {_scrub_pii(repr(e))}")
        return 1
    try:
        must_fail()
    except AssertionError:
        pass
    except Exception as e:  # noqa: BLE001
        print(f"hypothesis-check FAILED: unexpected error on false property: {_scrub_pii(repr(e))}")
        return 1
    else:
        print("hypothesis-check FAILED: false property was not caught")
        return 1
    if ran["n"] == 0:
        print("hypothesis-check FAILED: no examples generated")
        return 1
    print(f"hypothesis-check: OK (hypothesis {hypothesis.__version__}, {ran['n']} examples, "
          "false property caught)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
