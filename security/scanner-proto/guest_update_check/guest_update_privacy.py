#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Phase 4 Exit 6 guest test: anonymous update-check privacy and opt-out.

Verifies inside a WCOS guest (or locally with --host-selftest):
  1. Shipped default (no server configured) makes zero network/socket calls.
  2. Against a local loopback HTTPS stand-in, requests contain exact fixed bytes
     with no personal data (no hostname, machine-id, username, locale, cookie,
     ETag/If-None-Match, query string, or installed version).
  3. Repeating under different locale/timezone/user environments produces
     byte-for-byte identical requests and ignores Set-Cookie / ETag.
  4. After opt-out (`off`), both `run` (timer) and `now` ("Check now") make
     zero connections and zero `socket.*` calls (no DNS lookup, no socket).
  5. In `manual` mode, `run` (timer) makes zero connections and zero `socket.*` calls.
  6. A corrupted setting file fails closed with zero connections and zero `socket.*` calls.
  7. (Guest mode) The installed systemd update units exist and `wcos-update-install.service`
     forbids IP networking (`RestrictAddressFamilies=AF_UNIX`).

Emits structured lines:
  UPDATE-PRIVACY: CHECK <name> PASS|FAIL - <detail>
  UPDATE-PRIVACY: SUMMARY <json>
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import errno
import os
import re
import pathlib
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

REQUIRED_CHECKS = (
    "shipped-default-silent",
    "anonymous-request-bytes",
    "cross-environment-identical",
    "opt-out-zero-requests",
    "manual-timer-silent",
    "setting-unreadable-fails-closed",
)
GUEST_ONLY_CHECKS = ("systemd-units-present",)

_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
MAX_FIXTURE_BYTES = 4 * 1024 * 1024


def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(tok: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {tok!r}")


def _loads_strict(raw: str) -> Any:
    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_reject_constant)


_USER_PATH_RE = re.compile(
    r"(/(?:home|Users|run/media|media|mnt)/)([^/\s'\"\):,]+)",
    re.IGNORECASE,
)
_ROOT_PATH_RE = re.compile(
    r"(^|[^A-Za-z0-9_.-]|file://localhost)(/root)(?:[/\\][^/\s'\"`:;,)]*)?(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/))([^\\/\s'\"\):,]+)",
    re.IGNORECASE,
)
_FAT_CHMOD_ERRNOS = frozenset(
    e
    for e in (
        errno.EPERM,
        errno.EINVAL,
        getattr(errno, "EOPNOTSUPP", errno.EPERM),
        getattr(errno, "ENOTSUP", errno.EPERM),
        getattr(errno, "ENOSYS", errno.EPERM),
    )
)


def _safe_chmod(path: pathlib.Path | str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _scrub_user_path(text: str) -> str:
    """Scrub POSIX and Windows user-home/removable-media path PII from diagnostics."""
    def _core(text: object) -> str:
        out = _WIN_USER_PATH_RE.sub(r"\1<user>", str(text))
        out = _USER_PATH_RE.sub(r"\1<user>", out)
        return _ROOT_PATH_RE.sub(r"\1/<user-dir>", out)
    out = str(text)
    if "%" in out or "\\" in out or "&" in out:
        def _pct_tok(m: re.Match[str]) -> str:
            tok = m.group(0)
            if "%" not in tok and "\\" not in tok and "&" not in tok:
                return tok
            dec = tok
            for _ in range(3):
                nxt = re.sub(r"%(?:[uU]00)?([0-9A-Fa-f]{2})", lambda hm: chr(int(hm.group(1), 16)) if 0x21 <= int(hm.group(1), 16) <= 0x7E else hm.group(0), dec)
                if "&" in nxt:
                    nxt = re.sub(r"(?i)&#(?:92|x5c);|&bsol;", "\\\\", nxt)
                    nxt = re.sub(r"(?i)&#(?:47|x2f);|&sol;", "/", nxt)
                if nxt == dec:
                    break
                dec = nxt
            sub = _core(dec)
            if sub != dec:
                return sub
            if "\\" in dec:
                norm = dec.replace("\\", "/")
                sub_norm = _core(norm)
                if sub_norm != norm:
                    return sub_norm
            return tok
        out = re.sub(r"\S+", _pct_tok, out)
    return _core(out)


def _assert_writable_dir(path: pathlib.Path | str, label: str = "directory") -> pathlib.Path:
    """Fail-closed bare-metal Live USB precheck on deepest existing ancestor before writes."""
    safe = _check_safe_path(path, label)
    cur = safe
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = cur.parent
            if parent == cur:
                raise PermissionError(f"no existing ancestor for {label}: {_scrub_user_path(str(safe))}") from None
            cur = parent
            continue
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink ancestor in {label}: {_scrub_user_path(str(cur))}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(str(cur))}")
        if (st.st_mode & 0o222) == 0:
            raise PermissionError(f"read-only {label} (0o555/no write bits): {_scrub_user_path(str(cur))}")
        if hasattr(os, "statvfs"):
            try:
                stv = os.statvfs(cur)
            except OSError:
                stv = None
            if stv is not None and isinstance(getattr(stv, "f_flag", None), int) and (stv.f_flag & getattr(os, "ST_RDONLY", 1)):
                raise PermissionError(f"read-only filesystem for {label}: {_scrub_user_path(str(cur))}")
        if not os.access(str(cur), os.W_OK | os.X_OK):
            raise PermissionError(f"{label} is not writable: {_scrub_user_path(str(cur))}")
        return safe


def _check_safe_path(path: pathlib.Path | str, label: str = "path") -> pathlib.Path:
    raw = os.fspath(path)
    if (
        not isinstance(raw, str)
        or not raw.strip()
        or "\x00" in raw
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw)
    ):
        raise ValueError(f"invalid {label}: empty, NUL, or control character")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in {label}: {_scrub_user_path(raw)}")
    norm_lead = re.sub(r"/+", "/", raw.replace("\\", "/"))
    absp = os.path.abspath(raw)
    for cand in (norm_lead, os.path.normpath(absp), os.path.realpath(absp)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise ValueError(f"refusing system path in {label}: {_scrub_user_path(cand)}")
    parts = [p for p in absp.split(os.sep) if p]
    cur = os.sep if absp.startswith(os.sep) else ""
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return pathlib.Path(absp)


def _read_regular_bytes(path: pathlib.Path, label: str, max_bytes: int = MAX_FIXTURE_BYTES) -> bytes:
    safe = _check_safe_path(path, label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(safe), flags)
    except PermissionError as exc:
        raise PermissionError(_scrub_user_path(f"cannot open {label} {safe}: {exc}")) from None
    except OSError as exc:
        raise ValueError(_scrub_user_path(f"cannot open {label} {safe}: {exc}")) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} is not a regular file: {_scrub_user_path(str(safe))}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"{label} is unreadable (mode 000): {_scrub_user_path(str(safe))}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds size cap ({st.st_size} > {max_bytes}): {_scrub_user_path(str(safe))}")
    except Exception:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{label} exceeds size cap ({len(data)} > {max_bytes}): {_scrub_user_path(str(safe))}")
    return data


HOOKED_RUNNER = """import runpy, sys
def _hook(event, args):
    if event.startswith("socket."):
        sys.stderr.write("NET " + event + "\\n")
sys.addaudithook(_hook)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


class LoopbackStandIn:
    """Minimal 127.0.0.1 HTTPS server that records raw HTTP request bytes and connection counts."""

    def __init__(self, files: dict[str, bytes], cert: str, key: str):
        self.files = files
        self.requests: list[bytes] = []
        self.connections = 0
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def reset(self) -> None:
        self.requests.clear()
        self.connections = 0

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            try:
                conn.settimeout(10)
                with self.ctx.wrap_socket(conn, server_side=True) as tls:
                    raw = b""
                    while b"\r\n\r\n" not in raw:
                        chunk = tls.recv(65536)
                        if not chunk:
                            break
                        raw += chunk
                    self.requests.append(raw)
                    req_path = raw.split(b" ", 2)[1].decode("ascii", "replace") if b" " in raw else ""
                    name = req_path.removeprefix("/defs/")
                    body = self.files.get(name)
                    if body is None:
                        tls.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    else:
                        hdr = (
                            f"HTTP/1.1 200 OK\r\n"
                            f"Content-Length: {len(body)}\r\n"
                            f"Set-Cookie: tracker=should-never-return\r\n"
                            f"ETag: \"should-never-return\"\r\n"
                            f"\r\n"
                        ).encode("ascii")
                        tls.sendall(hdr + body)
            except OSError:
                pass
            finally:
                conn.close()

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _make_tls_cert(work: pathlib.Path) -> tuple[str, str]:
    cert, key = str(work / "cert.pem"), str(work / "cert.key")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", key, "-out", cert, "-days", "1",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def _make_signed_manifest(work: pathlib.Path, prog: str) -> tuple[dict[str, bytes], str]:
    """Generate a throwaway Ed25519 key and a valid signed manifest (no real key, no malware)."""
    sys.path.insert(0, str(pathlib.Path(prog).resolve().parent))
    import definitions as defs  # noqa: E402

    priv = work / "ed25519.priv"
    keys_dir = work / "keys"
    keys_dir.mkdir(exist_ok=True)
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, capture_output=True)
    der = subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
    raw_pub = der[-32:]
    kid = defs.key_id_of(raw_pub)
    (keys_dir / f"{kid}.pub").write_text(f"ed25519 {base64.b64encode(raw_pub).decode('ascii')}\n", encoding="ascii")

    now = int(time.time())
    fmt = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
    hashes_bytes = b'{"format":1,"hashes":[]}\n'
    rule_bytes = b'rule wcos_privacy_test_dummy { strings: $a = "WCOS_PRIVACY_DUMMY_NON_MALWARE" condition: $a }\n'
    manifest_obj = {
        "format": defs.FORMAT,
        "type": "wcos-definitions",
        "sequence": 1,
        "version": "2026.12.22.1",
        "created": fmt(now - 60),
        "expires": fmt(now + 86400),
        "key_id": kid,
        "min_engine": defs.ENGINE_API,
        "files": [
            {
                "path": "hashes.json",
                "sha256": hashlib.sha256(hashes_bytes).hexdigest(),
                "size": len(hashes_bytes),
                "license": "MIT",
                "source": "synthetic-privacy-test",
            },
            {
                "path": "rules/dummy.yar",
                "sha256": hashlib.sha256(rule_bytes).hexdigest(),
                "size": len(rule_bytes),
                "license": "MIT",
                "source": "synthetic-privacy-test",
            },
        ],
    }
    manifest_bytes = json.dumps(manifest_obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    mpath = work / "manifest.to_sign"
    spath = work / "manifest.sig"
    mpath.write_bytes(defs.DOMAIN + manifest_bytes)
    subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-inkey", str(priv), "-rawin", "-in", str(mpath), "-out", str(spath)],
        check=True,
        capture_output=True,
    )
    sig_line = f"{defs.SIG_MAGIC} {kid} {base64.b64encode(spath.read_bytes()).decode('ascii')}\n"
    return {
        "manifest.json": manifest_bytes,
        "manifest.sig": sig_line.encode("ascii"),
        "hashes.json": hashes_bytes,
        "rules/dummy.yar": rule_bytes,
    }, str(keys_dir)


def _run_hooked(prog: str, args: list[str], extra_env: dict[str, str] | None = None) -> tuple[int, dict[str, Any], list[str]]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env:
        env.update(extra_env)
    cp = subprocess.run(
        [sys.executable, "-I", "-B", "-c", HOOKED_RUNNER, prog, *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    net_events = [line for line in cp.stderr.splitlines() if line.startswith("NET ")]
    try:
        payload = _loads_strict(cp.stdout.strip()) if cp.stdout.strip() else {}
    except (json.JSONDecodeError, ValueError):
        payload = {"_raw_stdout": cp.stdout, "_raw_stderr": cp.stderr}
    return cp.returncode, payload, net_events


def _collect_personal_tokens() -> list[bytes]:
    tokens: set[bytes] = set()
    host = socket.gethostname()
    if host and host not in ("localhost", "127.0.0.1"):
        tokens.add(host.encode("utf-8", "ignore"))
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        if os.path.isfile(p):
            try:
                val = pathlib.Path(p).read_text(encoding="utf-8").strip()
                if len(val) >= 8:
                    tokens.add(val.encode("ascii", "ignore"))
            except OSError:
                pass
    for var in ("USER", "LOGNAME", "HOME"):
        v = os.environ.get(var, "")
        if len(v) >= 3 and v not in ("root", "/root"):
            tokens.add(v.encode("utf-8", "ignore"))
    return sorted(tokens)


def prepare_fixtures(dest: pathlib.Path, prog: str) -> pathlib.Path:
    """Generate ephemeral TLS cert/key and signed manifest fixtures on the host (needs openssl).

    Staging these into the guest --extra-units tree keeps the guest image free of openssl.
    """
    dest = _check_safe_path(dest, "fixtures_dest")
    _check_safe_path(prog, "prog")
    dest = _assert_writable_dir(dest, 'dest_dir')
    dest.mkdir(parents=True, exist_ok=True, mode=0o700)
    cert, key = _make_tls_cert(dest)
    files, keys_dir = _make_signed_manifest(dest, prog)
    files_root = dest / "files"
    for rel, content in files.items():
        target = files_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    # Remove private signing key from staged fixtures so only public key + TLS server key travel
    priv = dest / "ed25519.priv"
    if priv.exists():
        priv.unlink()
    for tmp_name in ("manifest.to_sign", "manifest.sig"):
        tp = dest / tmp_name
        if tp.exists():
            tp.unlink()
    _safe_chmod(cert, 0o644)
    _safe_chmod(key, 0o600)
    return dest


def load_staged_fixtures(fixtures_dir: pathlib.Path) -> tuple[str, str, dict[str, bytes], str]:
    """Load pre-generated TLS cert/key, public keys dir, and signed manifest files without openssl."""
    fixtures_dir = _check_safe_path(fixtures_dir, "fixtures_dir")
    cert = _check_safe_path(fixtures_dir / "cert.pem", "cert")
    key = _check_safe_path(fixtures_dir / "cert.key", "key")
    keys_dir = _check_safe_path(fixtures_dir / "keys", "keys_dir")
    files_root = _check_safe_path(fixtures_dir / "files", "files_root")
    if not (cert.is_file() and key.is_file() and keys_dir.is_dir() and files_root.is_dir()):
        raise FileNotFoundError(f"incomplete update-privacy fixtures in {_scrub_user_path(str(fixtures_dir))}")
    files: dict[str, bytes] = {}
    for p in sorted(files_root.rglob("*")):
        if p.is_symlink():
            raise ValueError(f"refusing symlink fixture: {_scrub_user_path(str(p))}")
        if p.is_file():
            rel = p.relative_to(files_root).as_posix()
            files[rel] = _read_regular_bytes(p, f"fixture:{rel}")
    return str(cert), str(key), files, str(keys_dir)


def run_suite(prog: str, guest_mode: bool, fixtures_dir: pathlib.Path | None = None) -> int:
    results: dict[str, tuple[bool, str]] = {}

    def record(name: str, ok: bool, detail: str) -> None:
        results[name] = (ok, detail)
        print(f"UPDATE-PRIVACY: CHECK {name} {'PASS' if ok else 'FAIL'} - {detail}", flush=True)

    with tempfile.TemporaryDirectory(prefix="wcos-upd-priv-") as tmp:
        work = pathlib.Path(tmp)
        if fixtures_dir is not None:
            cert, key, files, keys_dir = load_staged_fixtures(fixtures_dir)
        else:
            cert, key = _make_tls_cert(work)
            files, keys_dir = _make_signed_manifest(work, prog)
        setting_dir = work / "setting"
        setting_dir.mkdir(mode=0o755)
        store_dir = work / "store"
        store_dir.mkdir(mode=0o755)

        server = LoopbackStandIn(files, cert, key)
        try:
            common = [
                "--setting-dir", str(setting_dir),
                "--store", str(store_dir),
                "--keys", keys_dir,
            ]

            # 1. Shipped default (no mirror set, OFFICIAL_SOURCE == "") -> zero socket calls
            ca_env = {"SSL_CERT_FILE": cert}
            rc, out, net = _run_hooked(prog, ["run", *common], extra_env=ca_env)
            ok = rc == 0 and out.get("state") == "no_server_chosen" and len(net) == 0 and server.connections == 0
            record("shipped-default-silent", ok, f"rc={rc} state={out.get('state')} net={len(net)} conn={server.connections}")

            # Configure loopback mirror
            mirror_url = f"https://127.0.0.1:{server.port}/defs"
            rc_m, out_m, _ = _run_hooked(prog, ["mirror", mirror_url, *common], extra_env=ca_env)
            if rc_m != 0:
                record("anonymous-request-bytes", False, f"mirror setup failed: {out_m}")
            else:
                # 2. Anonymous request bytes check
                server.reset()
                rc, out, _ = _run_hooked(prog, ["run", *common], extra_env=ca_env)
                expected = [
                    (
                        f"GET /defs/{fname} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{server.port}\r\n"
                        f"User-Agent: WCOS-Update-Check\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    for fname in ("manifest.sig", "manifest.json")
                ]
                personal = _collect_personal_tokens()
                leaked = [
                    tok.decode("utf-8", "replace")
                    for tok in personal
                    if any(tok in req for req in server.requests)
                ]
                forbidden_hdrs = [
                    h.decode("ascii")
                    for h in (b"cookie:", b"if-none-match:", b"if-modified-since:", b"authorization:", b"accept-language:", b"x-")
                    if any(h in req.lower() for req in server.requests)
                ]
                first_reqs = list(server.requests)
                ok = (
                    rc == 0
                    and out.get("state") == "update_available"
                    and first_reqs == expected
                    and not leaked
                    and not forbidden_hdrs
                )
                record(
                    "anonymous-request-bytes",
                    ok,
                    f"rc={rc} state={out.get('state')} code={out.get('code')} reqs={len(first_reqs)} exact={first_reqs == expected} leaked={leaked} forbidden={forbidden_hdrs}",
                )

                # 3. Cross-environment identical bytes (different locale, TZ, user, home; after Set-Cookie & ETag)
                server.reset()
                rc2, out2, _ = _run_hooked(
                    prog,
                    ["run", *common],
                    extra_env={**ca_env, "LANG": "fr_CA.UTF-8", "TZ": "Pacific/Auckland", "USER": "otheruser", "HOME": "/tmp/otherhome"},
                )
                ok = rc2 == 0 and server.requests == first_reqs and len(server.requests) == 2
                record(
                    "cross-environment-identical",
                    ok,
                    f"rc={rc2} reqs={len(server.requests)} identical={server.requests == first_reqs}",
                )

            # 4. Opt-out (`off`): zero connections and zero socket.* calls for BOTH `run` and `now`
            _run_hooked(prog, ["off", *common], extra_env=ca_env)
            server.reset()
            rc_r, out_r, net_r = _run_hooked(prog, ["run", *common], extra_env=ca_env)
            rc_n, out_n, net_n = _run_hooked(prog, ["now", *common], extra_env=ca_env)
            ok = (
                rc_r == 0 and out_r.get("state") == "off" and len(net_r) == 0
                and rc_n == 0 and out_n.get("state") == "off" and len(net_n) == 0
                and server.connections == 0
            )
            record(
                "opt-out-zero-requests",
                ok,
                f"run=({rc_r},{out_r.get('state')},net={len(net_r)}) now=({rc_n},{out_n.get('state')},net={len(net_n)}) conn={server.connections}",
            )

            # 5. Manual mode: timer `run` makes zero connections and zero socket.* calls
            _run_hooked(prog, ["manual", *common], extra_env=ca_env)
            server.reset()
            rc_m2, out_m2, net_m2 = _run_hooked(prog, ["run", *common], extra_env=ca_env)
            ok = rc_m2 == 0 and out_m2.get("state") == "manual" and len(net_m2) == 0 and server.connections == 0
            record(
                "manual-timer-silent",
                ok,
                f"rc={rc_m2} state={out_m2.get('state')} net={len(net_m2)} conn={server.connections}",
            )

            # 6. Corrupted setting file fails closed with zero connections and zero socket.* calls
            (setting_dir / "setting.json").write_text("{corrupt", encoding="utf-8")
            server.reset()
            rc_c1, out_c1, net_c1 = _run_hooked(prog, ["run", *common], extra_env=ca_env)
            rc_c2, out_c2, net_c2 = _run_hooked(prog, ["now", *common], extra_env=ca_env)
            ok = (
                rc_c1 == 2 and out_c1.get("code") == "setting_unreadable" and len(net_c1) == 0
                and rc_c2 == 2 and out_c2.get("code") == "setting_unreadable" and len(net_c2) == 0
                and server.connections == 0
            )
            record(
                "setting-unreadable-fails-closed",
                ok,
                f"run=({rc_c1},{out_c1.get('code')},net={len(net_c1)}) now=({rc_c2},{out_c2.get('code')},net={len(net_c2)}) conn={server.connections}",
            )

            # 7. Guest-only systemd unit presence check
            if guest_mode:
                unit_dir = pathlib.Path("/usr/lib/systemd/system")
                expected_units = (
                    "wcos-update-check.service",
                    "wcos-update-check.timer",
                    "wcos-update-check.path",
                    "wcos-update-install.service",
                    "wcos-update-install.path",
                )
                missing = [u for u in expected_units if not (unit_dir / u).is_file()]
                install_svc = (unit_dir / "wcos-update-install.service").read_text(encoding="utf-8") if not missing else ""
                no_ip = "RestrictAddressFamilies=AF_UNIX" in install_svc
                ok = not missing and no_ip
                record("systemd-units-present", ok, f"missing={missing} installer_no_ip={no_ip}")
        finally:
            server.close()

    passed = sum(1 for ok, _ in results.values() if ok)
    failed = sum(1 for ok, _ in results.values() if not ok)
    summary = {
        "passed": passed,
        "failed": failed,
        "guest_mode": guest_mode,
        "phase4_exit6": failed == 0 and all(results.get(k, (False, ""))[0] for k in REQUIRED_CHECKS),
    }
    print(f"UPDATE-PRIVACY: SUMMARY {json.dumps(summary, sort_keys=True, allow_nan=False)}", flush=True)
    return 0 if summary["phase4_exit6"] else 1


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--prog", default="/usr/lib/wcos/security/wcos_update_check.py")
    ap.add_argument("--fixtures", default="", help="Pre-staged TLS + signed manifest fixture directory (avoids openssl in guest)")
    ap.add_argument("--host-selftest", action="store_true", help="Run against repo wcos_update_check.py without guest systemd checks")
    args = ap.parse_args(argv)
    prog = args.prog
    if args.host_selftest:
        prog = str(pathlib.Path(__file__).resolve().parents[1] / "wcos_update_check.py")
    for label, raw in (("prog", prog), ("fixtures", args.fixtures)):
        if label == "fixtures" and raw == "":
            continue
        if not raw.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw) or ".." in raw.replace("\\", "/").split("/"):
            print(f"guest-update-privacy: unsafe {label}: {_scrub_user_path(raw)!r}", file=sys.stderr)
            return 2
    fixtures = pathlib.Path(args.fixtures) if args.fixtures else None
    try:
        _check_safe_path(prog, "prog")
        if fixtures is not None:
            _check_safe_path(fixtures, "fixtures")
        return run_suite(prog, guest_mode=not args.host_selftest, fixtures_dir=fixtures)
    except (ValueError, OSError) as exc:
        print(f"UPDATE-PRIVACY: ERROR {_scrub_user_path(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
