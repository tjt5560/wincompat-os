#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tiny client for the local PE scan service: ``pe_scan_client.py --socket S <file>``.

Opens the file without following symlinks, passes the descriptor to the service and prints the
JSON verdict. Exit codes match ``pe_prerun_gate.py``: 0 allow, 1 malicious, 3 unscannable,
2 every other block (including service down, timeout and malformed replies).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pe_scan_service as svc  # noqa: E402

check_fd = svc.check_fd
check_path = svc.check_path

if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(svc.main(["check", *sys.argv[1:]]))
