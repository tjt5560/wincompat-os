#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""wcos-update-install: install a definition set that wcos_update_check.py downloaded. Makes no connection.

Runs as root from wcos-update-install.service. The download folder belongs to an unprivileged account, so
everything in it is untrusted: DefinitionStore.apply() copies it with bounded reads and checks the
signature, every hash, the sequence number and the dates, compiles the rules, switches slots, and then
starts the sandboxed engine on the new set and requires it to detect a test file. If that fails it goes
back to the last good set, or to the image's own rules if there was none.

Exit codes: 0 installed, or nothing to install; 2 failed (the earlier set stays in use). One JSON object
on stdout. Doc: docs/security/UPDATE_CHECK.md
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import definitions as d  # noqa: E402
import wcos_update_check as u  # noqa: E402

DOWNLOAD_DIR = "/var/lib/wcos-update-check"


def _safe_remove_source(source: str) -> None:
    try:
        if os.path.islink(source) or os.path.isfile(source):
            os.unlink(source)
        elif os.path.isdir(source):
            shutil.rmtree(source, ignore_errors=True)
    except OSError:
        pass


def install(download_dir: str, store: str, keys_dir: str, health_check=d.engine_health_check) -> dict:
    for label, pth in (("download directory", download_dir), ("store directory", store), ("keys directory", keys_dir)):
        try:
            u._check_safe_path(pth, label)
        except OSError as e:
            raise d.DefinitionsError("bad_source", u._scrub_user_path(e)) from None
    if os.path.exists(download_dir) and not os.path.isdir(download_dir):
        raise d.DefinitionsError("bad_source", "download directory is not a directory")
    ready = os.path.join(download_dir, "ready")
    source = os.path.join(download_dir, "set")
    if os.path.islink(ready):
        try:
            os.unlink(ready)
        except OSError:
            pass
        _safe_remove_source(source)
        raise d.DefinitionsError("bad_source", "ready marker is a symlink")
    try:
        os.remove(ready)      # first: one download gets one try
    except FileNotFoundError:
        return {"state": "nothing_to_install"}
    except IsADirectoryError:
        _safe_remove_source(source)
        raise d.DefinitionsError("bad_source", "ready marker is a directory") from None
    try:
        if os.path.islink(source):
            raise d.DefinitionsError("bad_source", "download set is a symlink")
        if not os.path.isdir(source):
            raise d.DefinitionsError("bad_source", "download set is missing or not a directory")
        try:
            u._assert_writable_dir(store, "store directory")
        except OSError as e:
            raise d.DefinitionsError("io", u._scrub_user_path(e)) from None
        s = d.DefinitionStore(store, d.load_keys(keys_dir), health_check=health_check, builtin_fallback=True)
        return {"state": "installed", "version": s.apply(source)["version"]}
    finally:
        _safe_remove_source(source)


def main(argv=None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(prog="wcos-update-install", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--download-dir", default=DOWNLOAD_DIR)
    ap.add_argument("--store", default=u.STORE)
    ap.add_argument("--keys", default=u.KEYS)
    ap.add_argument("--status-file")
    a = ap.parse_args(argv)
    try:
        if a.status_file is not None:
            try:
                u._check_safe_path(a.status_file, "status file")
            except OSError as e:
                if "non-directory ancestor" not in str(e):
                    raise
        out, rc = install(a.download_dir, a.store, a.keys), 0
    except (d.DefinitionsError, OSError) as e:
        out, rc = {"state": "failed", "code": getattr(e, "code", "io"), "message": u._scrub_user_path(e)}, 2
    out["finished_at"] = d.fmt_ts(time.time())
    if a.status_file and out["state"] != "nothing_to_install":
        try:
            u._write_json(a.status_file, out)
        except OSError as e:
            print(f"wcos-update-install: cannot save the result: {u._scrub_user_path(e)}", file=sys.stderr)
    print(json.dumps(out, sort_keys=True, allow_nan=False))
    return rc


if __name__ == "__main__":
    sys.exit(main())
