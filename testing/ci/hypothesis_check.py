#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hypothesis availability check (NEXT_ACTIONS 0.4). Run with the .venv-fuzz python.

Checks that hypothesis imports and that its engine really runs: a true property must pass, and a
deliberately false property must be reported as a failure (so a broken install cannot pass).
Exit: 0 pass | 1 failure | 77 hypothesis not installed
"""
import sys

try:
    from hypothesis import HealthCheck, given, settings, strategies as st
    from hypothesis.errors import FailedHealthCheck  # noqa: F401
except ImportError:
    print("SKIP: hypothesis-check: hypothesis not installed (run 'make fuzz-tools')")
    sys.exit(77)

import hypothesis

ran = {"n": 0}


@settings(max_examples=200, database=None, deadline=None,
          suppress_health_check=list(HealthCheck))  # type: ignore[arg-type]
@given(st.binary())
def roundtrip(data: bytes) -> None:
    ran["n"] += 1
    assert bytes.fromhex(data.hex()) == data


@settings(max_examples=200, database=None, deadline=None,
          suppress_health_check=list(HealthCheck))  # type: ignore[arg-type]
@given(st.lists(st.integers()))
def must_fail(xs: list) -> None:
    assert 0 not in xs


def main() -> int:
    try:
        roundtrip()
    except Exception as e:  # noqa: BLE001
        print(f"hypothesis-check FAILED: true property rejected: {e!r}")
        return 1
    try:
        must_fail()
    except AssertionError:
        pass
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
