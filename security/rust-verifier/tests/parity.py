#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Differential test: the Rust wcos-verify CLI against the Python reference verifier.

    PYTHONDONTWRITEBYTECODE=1 python3 security/rust-verifier/tests/parity.py [--bin PATH] [-v]

Builds definition sets with a throwaway Ed25519 key generated for this run (tests/defs_fixtures.py; nothing
is committed or kept), then runs each case through both verifiers:
  * no policy:   Python load_keys + verify_set        vs  wcos-verify defs --source S --keys K
  * policy:      Python DefinitionStore.apply (no-op validator, state.json holding the given
                 highest_sequence and last_time, clock = now)  vs  the same with --highest-sequence,
                 --last-time and --now
and requires the same verdict: "ok", or the same error code. Covers the Python test suite's cases,
every TightenedFormat case, and extra JSON/format edge cases. Without --bin, the CLI is built with
cargo (--offline --locked) into a temporary target directory.
Exit 0 when every case agrees, 1 on any difference, 2 on a setup error.
"""
import argparse
import base64
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(CRATE))
SP = os.path.join(REPO, "security", "scanner-proto")
sys.dont_write_bytecode = True
sys.path.insert(0, SP)
sys.path.insert(0, os.path.join(SP, "tests"))
import definitions as d  # noqa: E402
import defs_fixtures as fx  # noqa: E402

T0, DAY = fx.T0, fx.DAY


def python_verdict(src, keys_dir, policy):
    try:
        keys = d.load_keys(keys_dir)
        if policy is None:
            d.verify_set(src, keys)
        else:
            highest, last_time, now = policy
            root = tempfile.mkdtemp(prefix="wcos-parity-store-")
            try:
                with open(os.path.join(root, "state.json"), "w") as f:
                    json.dump({"v": 1, "active": None, "previous": None, "highest_sequence": highest,
                               "last_time": last_time, "slots": {}}, f)
                d.DefinitionStore(root, keys, now=lambda: now, validator=lambda _p: None).apply(src)
            finally:
                shutil.rmtree(root, ignore_errors=True)
        return "ok"
    except d.DefinitionsError as e:
        return e.code
    except OSError:
        return "io"


def rust_verdict(binary, src, keys_dir, policy):
    cmd = [binary, "defs", "--source", src, "--keys", keys_dir]
    if policy is not None:
        cmd += ["--highest-sequence", str(policy[0]), "--last-time", str(policy[1]), "--now", str(policy[2])]
    cp = subprocess.run(cmd, capture_output=True, timeout=60)
    err = cp.stderr.decode("utf-8", "replace")
    if cp.returncode == 0:
        return "ok" if cp.stdout.startswith(b"wcos-verify: ok ") and not err else f"bad-ok-output:{cp.stdout[:80]!r}"
    if cp.returncode in (1, 2) and not cp.stdout and err.startswith("wcos-verify: "):
        code = err[len("wcos-verify: "):].split(":", 1)[0]
        want_rc = 2 if code in ("io", "usage") else 1
        return code if cp.returncode == want_rc else f"{code}(exit {cp.returncode})"
    return f"unexpected(exit {cp.returncode}): {err[:120]!r}"


class Cases:
    def __init__(self, tmp):
        self.tmp = tmp
        crypto = d._backend_name() == "cryptography"
        self.key = fx.TestKey(use_openssl=not crypto)
        self.other = fx.TestKey(use_openssl=not crypto)
        self.keys_dir = os.path.join(tmp, "keys")
        self.key.write_pub(self.keys_dir)
        self.n = 0
        self.cases = []          # (label, src, keys_dir, policy)

    def new_dir(self):
        self.n += 1
        return os.path.join(self.tmp, f"s{self.n}")

    def add(self, label, src, keys_dir=None, policy=None):
        self.cases.append((label, src, keys_dir or self.keys_dir, policy))

    def make(self, label, policy=None, keys_dir=None, **kw):
        p = self.new_dir()
        kw.setdefault("sequence", 1)
        fx.make_set(p, self.key, **kw)
        self.add(label, p, keys_dir, policy)
        return p

    def sig_for(self, mb, key=None, domain=d.DOMAIN):
        key = key or self.key
        return f"{d.SIG_MAGIC} {self.key.key_id} {base64.b64encode(key.sign(domain + mb)).decode()}\n".encode()

    def raw(self, label, mb, sign=True, sig=None, **kw):
        """A set whose manifest.json is exactly mb (signed unless told otherwise)."""
        p = self.new_dir()
        fx.make_set(p, self.key, sequence=1, **kw)
        with open(os.path.join(p, "manifest.json"), "wb") as f:
            f.write(mb)
        if sig is not None or sign:
            with open(os.path.join(p, "manifest.sig"), "wb") as f:
                f.write(sig if sig is not None else self.sig_for(mb))
        self.add(label, p)
        return p

    def base(self):
        p = os.path.join(self.tmp, "base")
        if not os.path.isdir(p):
            fx.make_set(p, self.key, sequence=1)
        with open(os.path.join(p, "manifest.json"), "rb") as f:
            return json.loads(f.read())

    def doc_case(self, label, change, extra_rules=None):
        p = self.new_dir()
        fx.make_set(p, self.key, sequence=1, extra_rules=extra_rules)
        with open(os.path.join(p, "manifest.json"), "rb") as f:
            doc = json.loads(f.read())
        change(doc)
        mb = json.dumps(doc).encode()
        with open(os.path.join(p, "manifest.json"), "wb") as f:
            f.write(mb)
        with open(os.path.join(p, "manifest.sig"), "wb") as f:
            f.write(self.sig_for(mb))
        self.add(label, p)

    def text_case(self, label, edit):
        """Sign edit(json text of a valid manifest)."""
        p = self.new_dir()
        fx.make_set(p, self.key, sequence=1)
        with open(os.path.join(p, "manifest.json"), "rb") as f:
            doc = json.loads(f.read())
        t = edit(json.dumps(doc), doc)
        mb = t if isinstance(t, bytes) else t.encode()
        with open(os.path.join(p, "manifest.json"), "wb") as f:
            f.write(mb)
        with open(os.path.join(p, "manifest.sig"), "wb") as f:
            f.write(self.sig_for(mb))
        self.add(label, p)

    def keys_case(self, label, setup):
        kd = os.path.join(self.tmp, f"keys{self.n}-{len(self.cases)}")
        os.makedirs(kd)
        setup(kd)
        p = self.new_dir()
        fx.make_set(p, self.key, sequence=1)
        self.add(label, p, kd)

    def sig_case(self, label, sig_bytes):
        p = self.new_dir()
        fx.make_set(p, self.key, sequence=1)
        with open(os.path.join(p, "manifest.sig"), "wb") as f:
            f.write(sig_bytes)
        self.add(label, p)

    def tamper_case(self, label, fn):
        p = self.new_dir()
        fx.make_set(p, self.key, sequence=1, tamper_after=fn)
        self.add(label, p)


def noncanonical(b64):
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    i = len(b64.rstrip("=")) - 1
    for ch in alphabet:
        t = b64[:i] + ch + b64[i + 1:]
        if t != b64 and base64.b64decode(t, validate=True) == base64.b64decode(b64, validate=True):
            return t
    raise AssertionError("no non-canonical variant")


def build_cases(c):
    k = c.key
    c.make("valid set")
    c.make("valid set, sequence 2**53", sequence=2 ** 53)

    # --- test_strict_rejections
    strict = {
        "unknown top key": lambda m: m.update(extra=1),
        "missing key": lambda m: m.pop("expires"),
        "unknown file key": lambda m: m["files"][0].update(mode=1),
        "format 2": lambda m: m.update(format=2),
        "type": lambda m: m.update(type="other"),
        "sequence 0": lambda m: m.update(sequence=0),
        "sequence bool": lambda m: m.update(sequence=True),
        "sequence str": lambda m: m.update(sequence="1"),
        "sequence huge": lambda m: m.update(sequence=2 ** 60),
        "sequence 2**53+1": lambda m: m.update(sequence=2 ** 53 + 1),
        "version odd": lambda m: m.update(version="../x"),
        "bad time": lambda m: m.update(created="2026-12-14 12:00:00"),
        "expires before created": lambda m: m.update(expires=m["created"]),
        "validity too long": lambda m: m.update(expires="2030-01-01T00:00:00Z"),
        "key id": lambda m: m.update(key_id="XYZ"),
        "no files": lambda m: m.update(files=[]),
        "files not list": lambda m: m.update(files={}),
        "path traversal": lambda m: m["files"][0].update(path="rules/../../etc/x.yar"),
        "absolute path": lambda m: m["files"][0].update(path="/etc/x.yar"),
        "wrong dir": lambda m: m["files"][0].update(path="bin/x.yar"),
        "wrong ext": lambda m: m["files"][0].update(path="rules/x.sh"),
        "nested dir": lambda m: m["files"][0].update(path="rules/a/b.yar"),
        "dotfile": lambda m: m["files"][0].update(path="rules/.x.yar"),
        "nul": lambda m: m["files"][0].update(path="rules/a\x00.yar"),
        "dup path": lambda m: m["files"].append(dict(m["files"][0])),
        "size negative": lambda m: m["files"][0].update(size=-1),
        "size float": lambda m: m["files"][0].update(size=1.5),
        "size huge": lambda m: m["files"][0].update(size=2 ** 40),
        "sha short": lambda m: m["files"][0].update(sha256="ab"),
        "sha upper": lambda m: m["files"][0].update(sha256="A" * 64),
        "license odd": lambda m: m["files"][0].update(license="GPL 2; rm"),
        "source control char": lambda m: m["files"][0].update(source="x\ny"),
        "no hashes.json": lambda m: m["files"].pop(),
        "files not objects": lambda m: m.update(files=[1, 2]),
        "min_engine 0": lambda m: m.update(min_engine=0),
        "min_engine 99 (unsupported_engine)": lambda m: m.update(min_engine=99),
        "min_engine 1001": lambda m: m.update(min_engine=1001),
        "key_id of another key": lambda m: m.update(key_id=c.other.key_id),
        "too many files": lambda m: m.update(files=[{"path": f"rules/r{i}.yar", "size": 1, "sha256": "0" * 64,
                                                     "license": "MIT", "source": "s"} for i in range(d.MAX_FILES + 1)]),
        "null value": lambda m: m.update(version=None),
        "nested object value": lambda m: m.update(version={"a": [1]}),
    }
    for label, fn in strict.items():
        c.make("strict: " + label, mutate=fn)

    # --- test_raw_json_attacks (signed, so the parser is reached)
    t = json.dumps(c.base())
    for label, raw in {"duplicate key": t[:-1] + ', "sequence": 99}',
                       "NaN": t.replace('"sequence": 1', '"sequence": NaN'),
                       "Infinity": t.replace('"sequence": 1', '"sequence": Infinity'),
                       "-Infinity": t.replace('"sequence": 1', '"sequence": -Infinity'),
                       "float": t.replace('"sequence": 1', '"sequence": 1.0'),
                       "exponent": t.replace('"sequence": 1', '"sequence": 1e0'),
                       "array": "[1]", "string": '"x"', "empty": "", "deep": "[" * 100000 + "]" * 100000,
                       "trailing junk": t + "x", "null": "null", "trailing comma": t[:-1] + ",}",
                       "leading zero": t.replace('"sequence": 1', '"sequence": 01'),
                       "minus zero sequence": t.replace('"sequence": 1', '"sequence": -0'),
                       "single quotes": t.replace('"type"', "'type'"),
                       "trailing whitespace (accepted)": t + " \n\t\r",
                       "leading whitespace (accepted)": "\r\n\t " + t,
                       "vertical tab whitespace": "\x0b" + t,
                       "nbsp whitespace": "\u00a0" + t,
                       "escaped key (accepted)": t.replace('"format"', '"\\u0066ormat"'),
                       "escaped slash in path (accepted)": t.replace('"rules/wcos-test.yar"', '"rules\\/wcos-test.yar"'),
                       "uppercase hex escape (accepted)": t.replace('"type": "wcos-definitions"', '"type": "\\u0077COS-definitions"'.replace("COS", "cos")),
                       "invalid escape": t.replace('"wcos-definitions"', '"wcos\\x-definitions"'),
                       "raw tab in string": t.replace('"wcos-definitions"', '"wcos\t-definitions"'),
                       "duplicate key via escape": t[:-1] + ', "\\u0073equence": 1}',
                       "duplicate key in file entry": t.replace('"license": "CC0-1.0"', '"license": "CC0-1.0", "license": "MIT"', 1),
                       "huge integer": t.replace('"sequence": 1', '"sequence": ' + "9" * 5000),
                       "true literal typo": t.replace('"sequence": 1', '"sequence": tru'),
                       }.items():
        c.raw("raw: " + label, raw.encode())
    c.raw("raw: bad utf8", b"\xff")
    c.raw("raw: BOM", b"\xef\xbb\xbf" + t.encode())
    c.raw("raw: big (over 1 MiB)", b" " * (d.MAX_MANIFEST + 1))
    c.raw("raw: exactly 1 MiB with padding (accepted)", (t + " " * (d.MAX_MANIFEST - len(t))).encode())

    # --- signatures
    def flip(i):
        def f(dest):
            p = os.path.join(dest, "manifest.json")
            b = bytearray(open(p, "rb").read())
            b[i % len(b)] ^= 1
            open(p, "wb").write(bytes(b))
        return f
    for i in (0, 300, -1):
        c.tamper_case(f"sig: manifest byte {i} flipped", flip(i))

    def sig_flip(dest):
        p = os.path.join(dest, "manifest.sig")
        kid, sig = d.parse_sig_file(open(p, "rb").read())
        b = bytearray(sig)
        b[5] ^= 1
        open(p, "wb").write(f"{d.SIG_MAGIC} {kid} {base64.b64encode(bytes(b)).decode()}\n".encode())
    c.tamper_case("sig: signature byte flipped", sig_flip)

    def forged(dest):
        mb = open(os.path.join(dest, "manifest.json"), "rb").read()
        open(os.path.join(dest, "manifest.sig"), "wb").write(c.sig_for(mb, key=c.other))
    c.tamper_case("sig: forged by another key under our id", forged)

    def no_domain(dest):
        mb = open(os.path.join(dest, "manifest.json"), "rb").read()
        open(os.path.join(dest, "manifest.sig"), "wb").write(c.sig_for(mb, domain=b""))
    c.tamper_case("sig: signed without the domain prefix", no_domain)

    def other_domain(dest):
        mb = open(os.path.join(dest, "manifest.json"), "rb").read()
        open(os.path.join(dest, "manifest.sig"), "wb").write(c.sig_for(mb, domain=b"WCOS-DEFS-MANIFEST-v2\x00"))
    c.tamper_case("sig: signed with another domain string", other_domain)
    c.raw("sig: unsigned garbage manifest (signature checked first)", b"not json", sign=False)

    kid = k.key_id
    good = base64.b64encode(bytes(64)).decode()
    for label, b in {"empty": b"", "newline": b"\n", "no newline": f"{d.SIG_MAGIC} {kid} {good}".encode(),
                     "two newlines": f"{d.SIG_MAGIC} {kid} {good}\n\n".encode(),
                     "wrong magic": f"wrong {kid} {good}\n".encode(), "short kid": f"{d.SIG_MAGIC} {kid[:-1]} {good}\n".encode(),
                     "short sig": f"{d.SIG_MAGIC} {kid} {good[:-4]}\n".encode(), "bang": f"{d.SIG_MAGIC} {kid} !!!\n".encode(),
                     "utf16 bytes": b"\xff\xfe", "1000 x": b"x" * 1000, "double space": f"{d.SIG_MAGIC}  {kid} {good}\n".encode(),
                     "newline inside": f"{d.SIG_MAGIC} {kid}\n {good}\n".encode(), "CRLF": f"{d.SIG_MAGIC} {kid} {good}\r\n".encode(),
                     "upper kid": f"{d.SIG_MAGIC} {kid.upper()} {good}\n".encode(), "513 bytes": b"y" * 513,
                     "zero sig, right key": f"{d.SIG_MAGIC} {kid} {good}\n".encode(),
                     "unknown key id": f"{d.SIG_MAGIC} {c.other.key_id} {good}\n".encode()}.items():
        c.sig_case("sigfile: " + label, b)

    def noncanon_sig(dest):
        p = os.path.join(dest, "manifest.sig")
        kid2, sig = d.parse_sig_file(open(p, "rb").read())
        open(p, "wb").write(f"{d.SIG_MAGIC} {kid2} {noncanonical(base64.b64encode(sig).decode())}\n".encode())
    c.tamper_case("tightened: non-canonical base64 signature", noncanon_sig)

    # --- trust store
    pub64 = base64.b64encode(k.pub).decode()
    c.keys_case("keys: only another key (unknown_key)", lambda kd: c.other.write_pub(kd))
    c.keys_case("keys: revoked", lambda kd: (k.write_pub(kd), open(os.path.join(kd, kid + ".revoked"), "w").close()))
    c.keys_case("keys: revoked other key, ours fine", lambda kd: (k.write_pub(kd), c.other.write_pub(kd),
                                                                  open(os.path.join(kd, c.other.key_id + ".revoked"), "w").close()))
    c.keys_case("keys: rotation (two active keys, ours signs)", lambda kd: (k.write_pub(kd), c.other.write_pub(kd)))
    c.keys_case("keys: rotation (ours revoked, other active)", lambda kd: (k.write_pub(kd), c.other.write_pub(kd),
                                                                           open(os.path.join(kd, kid + ".revoked"), "w").close()))
    c.keys_case("keys: id does not match key", lambda kd: (k.write_pub(kd), open(os.path.join(kd, "0123456789abcdef.pub"), "w")
                                                           .write("ed25519 " + base64.b64encode(bytes(32)).decode() + "\n")))
    c.keys_case("keys: rsa key file", lambda kd: open(os.path.join(kd, kid + ".pub"), "w").write("rsa AAAA"))
    c.keys_case("keys: empty dir", lambda kd: None)
    c.keys_case("keys: other files ignored", lambda kd: (k.write_pub(kd), open(os.path.join(kd, "README"), "w").write("x")))
    c.keys_case("keys: bad name", lambda kd: (k.write_pub(kd), open(os.path.join(kd, "XYZ.pub"), "w").write("ed25519 " + pub64)))
    c.keys_case("keys: name with trailing newline", lambda kd: open(os.path.join(kd, kid + "\n.pub"), "w").write("ed25519 " + pub64))
    c.keys_case("keys: odd whitespace (accepted)", lambda kd: open(os.path.join(kd, kid + ".pub"), "w").write(f"\x1c ed25519\t\x0b{pub64}\x1f\r\n"))
    c.keys_case("keys: three tokens", lambda kd: open(os.path.join(kd, kid + ".pub"), "w").write(f"ed25519 {pub64} x"))
    c.keys_case("keys: non-canonical base64", lambda kd: open(os.path.join(kd, kid + ".pub"), "w").write(f"ed25519 {noncanonical(pub64)}\n"))
    c.keys_case("keys: 257 bytes", lambda kd: open(os.path.join(kd, kid + ".pub"), "w").write(f"ed25519 {pub64}" + " " * 300))
    c.keys_case("keys: non-ASCII", lambda kd: open(os.path.join(kd, kid + ".pub"), "wb").write(b"ed25519\xc2\xa0" + pub64.encode()))

    def symlinked_key(kd):
        out = os.path.join(c.tmp, f"outside-{len(c.cases)}.pub")
        open(out, "w").write("ed25519 " + pub64)
        os.symlink(out, os.path.join(kd, kid + ".pub"))
    c.keys_case("keys: symlinked key file", symlinked_key)
    p = c.new_dir()
    fx.make_set(p, k, sequence=1)
    c.add("keys: missing directory", p, os.path.join(c.tmp, "no-such-keys"))

    # --- apply-time policy
    for label, pol in {"policy ok": (0, 0, T0), "rollback equal": (1, 0, T0), "rollback lower": (5, 0, T0),
                       "expired": (0, 0, T0 + 30 * DAY), "just before expiry": (0, 0, T0 + 30 * DAY - 1),
                       "not yet valid": (0, 0, T0 - 2 * DAY - 1), "created exactly now+skew": (0, 0, T0 - 2 * DAY),
                       "clock behind": (0, T0 + DAY + 1, T0), "clock at skew": (0, T0 + DAY, T0),
                       "expired and rollback (expired first)": (9, 0, T0 + 40 * DAY),
                       "clock and rollback (clock first)": (9, T0 + 3 * DAY, T0)}.items():
        c.make("policy: " + label, policy=pol)

    def corrupt_file(dest):
        open(os.path.join(dest, "hashes.json"), "ab").write(b"x")
    p = c.new_dir()
    fx.make_set(p, k, sequence=3, tamper_after=corrupt_file)
    c.add("policy: passes, then a file mismatch", p, policy=(2, 0, T0))

    # --- files in the source
    def w(rel, data):
        def f(dest):
            open(os.path.join(dest, rel), "wb").write(data)
        return f

    def same_size(dest):
        p2 = os.path.join(dest, "rules/wcos-test.yar")
        b = bytearray(open(p2, "rb").read())
        b[0] ^= 1
        open(p2, "wb").write(bytes(b))

    def symlinked(dest):
        out = dest + ".outside"
        os.rename(os.path.join(dest, "hashes.json"), out)
        os.symlink(out, os.path.join(dest, "hashes.json"))

    def symlinked_dir(dest):
        out = dest + ".rules"
        os.rename(os.path.join(dest, "rules"), out)
        os.symlink(out, os.path.join(dest, "rules"))

    def dir_instead(dest):
        os.remove(os.path.join(dest, "hashes.json"))
        os.mkdir(os.path.join(dest, "hashes.json"))

    def fifo(dest):
        os.remove(os.path.join(dest, "hashes.json"))
        os.mkfifo(os.path.join(dest, "hashes.json"))

    def rules_file(dest):
        shutil.rmtree(os.path.join(dest, "rules"))
        open(os.path.join(dest, "rules"), "w").write("x")

    def manifest_symlink(dest):
        out = dest + ".manifest"
        os.rename(os.path.join(dest, "manifest.json"), out)
        os.symlink(out, os.path.join(dest, "manifest.json"))

    def manifest_dir(dest):
        os.remove(os.path.join(dest, "manifest.json"))
        os.mkdir(os.path.join(dest, "manifest.json"))

    def sig_missing(dest):
        os.remove(os.path.join(dest, "manifest.sig"))

    def sig_fifo(dest):
        os.remove(os.path.join(dest, "manifest.sig"))
        os.mkfifo(os.path.join(dest, "manifest.sig"))

    for label, fn in {"appended": w("rules/wcos-test.yar", b"rule x { condition: true }\n// much longer than before\n"),
                      "same size, other content": same_size, "truncated": w("hashes.json", b"{"),
                      "missing": lambda dest: os.remove(os.path.join(dest, "hashes.json")),
                      "symlinked file": symlinked, "symlinked dir": symlinked_dir, "directory instead of file": dir_instead,
                      "fifo": fifo, "rules is a file": rules_file, "manifest is a symlink": manifest_symlink,
                      "manifest is a directory": manifest_dir, "signature missing": sig_missing,
                      "signature is a fifo": sig_fifo,
                      "extra files ignored (accepted)": w("rules/extra.yar", b"rule e { condition: false }\n")}.items():
        c.tamper_case("files: " + label, fn)
    p = c.new_dir()
    fx.make_set(p, k, sequence=1)
    c.add("files: source directory missing", os.path.join(c.tmp, "no-such-src"))

    # --- TightenedFormat
    for field in ("version", "key_id", "created", "expires"):
        c.doc_case(f"tightened: trailing newline in {field}", lambda m, f=field: m.update({f: m[f] + "\n"}))
    for field in ("path", "sha256", "license", "source"):
        c.doc_case(f"tightened: trailing newline in {field}", lambda m, f=field: m["files"][0].update({f: m["files"][0][f] + "\n"}))
    for name, digits in (("fullwidth", "\uff12\uff10\uff12\uff16"), ("arabic", "\u0662\u0660\u0662\u0666")):
        for field in ("created", "expires"):
            c.doc_case(f"tightened: {name} digits in {field}", lambda m, f=field, dg=digits: m.update({f: dg + m[f][4:]}))
            c.text_case(f"tightened: raw {name} digits in {field}",
                        lambda t, m, f=field, dg=digits: t.replace(json.dumps(m[f]), '"' + dg + m[f][4:] + '"', 1))
    c.text_case("tightened: fullwidth digit as sequence", lambda t, m: t.replace(f'"sequence": {m["sequence"]}', '"sequence": \uff11', 1))
    src_json = json.dumps(c.base()["files"][0]["source"])
    for label, rep in {"surrogate in source": '"\\ud800"', "surrogate pair half": '"x\\ud83d"', "low surrogate": '"\\udc00"',
                       "high then non-low": '"\\ud83d\\u0041"', "valid pair (rejected by field rule)": '"\\ud83d\\ude00"'}.items():
        c.text_case("tightened: " + label, lambda t, m, r=rep: t.replace(src_json, r, 1))
    c.text_case("tightened: surrogate in version", lambda t, m: t.replace(f'"version": "{m["version"]}"', '"version": "\\udfff"', 1))
    c.text_case("tightened: surrogate key", lambda t, m: t[:-1] + ', "\\ud800": 1}')
    c.text_case("tightened: latin-1 byte", lambda t, m: t.encode("latin-1") + b"\xff")
    c.text_case("tightened: utf-16", lambda t, m: t.encode("utf-16"))
    c.text_case("tightened: overlong", lambda t, m: b'{"format": \xc0\xaf}')
    c.text_case("tightened: encoded surrogate bytes", lambda t, m: t.replace(src_json, '"', 1).encode()[:0] +
                t.encode().replace(src_json.encode(), b'"\xed\xa0\x80"', 1))
    for n in (99, 100, 101):
        for ext in (".yar", ".yara"):
            c.make(f"tightened: rule name {n}{ext}", extra_rules={"r" * n + ext: "rule r { condition: false }\n"})

    # --- extra format edges
    for label, fn in {"version 64 chars": lambda m: m.update(version="v" * 64), "version 65 chars": lambda m: m.update(version="v" * 65),
                      "version leading dot": lambda m: m.update(version=".1"), "license 64": lambda m: m["files"][0].update(license="L" * 64),
                      "license 65": lambda m: m["files"][0].update(license="L" * 65), "source 256": lambda m: m["files"][0].update(source="s" * 256),
                      "source 257": lambda m: m["files"][0].update(source="s" * 257), "source empty": lambda m: m["files"][0].update(source=""),
                      "source DEL": lambda m: m["files"][0].update(source="a\x7f"), "source non-ASCII": lambda m: m["files"][0].update(source="caf\u00e9"),
                      "validity exactly 120 days": lambda m: m.update(created="2026-12-01T00:00:00Z", expires="2027-03-31T00:00:00Z"),
                      "validity 120 days + 1 s": lambda m: m.update(created="2026-12-01T00:00:00Z", expires="2027-03-31T00:00:01Z"),
                      "leap day 2028": lambda m: m.update(created="2028-02-29T00:00:00Z", expires="2028-03-01T00:00:00Z"),
                      "no leap day 2027": lambda m: m.update(created="2027-02-29T00:00:00Z", expires="2027-03-01T00:00:00Z"),
                      "second 60": lambda m: m.update(created="2026-12-13T12:00:60Z"),
                      "hour 24": lambda m: m.update(created="2026-12-13T24:00:00Z"),
                      "year 0000": lambda m: m.update(created="0000-12-13T12:00:00Z"),
                      "lowercase z": lambda m: m.update(created=m["created"][:-1] + "z"),
                      "april 31": lambda m: m.update(created="2026-04-31T00:00:00Z", expires="2026-05-02T00:00:00Z"),
                      "format 2**31+1": lambda m: m.update(format=2 ** 31 + 1),
                      "type with newline": lambda m: m.update(type="wcos-definitions\n"),
                      "rules only, no hashes": lambda m: m.update(files=[m["files"][0]]),
                      "hashes only, no rules": lambda m: m.update(files=[m["files"][1]]),
                      "path .yar.yara": lambda m: m["files"][0].update(path="rules/a.yar.yara"),
                      "path uppercase ext": lambda m: m["files"][0].update(path="rules/A.YAR"),
                      }.items():
        c.doc_case("edge: " + label, fn)
    # listed paths that exist on disk, with matching content
    for label, rel in {"dotted rule name (accepted)": "rules/a.b-c_d.yar", "rule .yar.yara (accepted)": "rules/x.yar.yara"}.items():
        p = c.new_dir()
        fx.make_set(p, k, sequence=1, extra_rules={rel[len("rules/"):]: "rule z { condition: false }\n"})
        c.add("edge: " + label, p)


def build_bin(tmp):
    td = os.path.join(tmp, "target")
    env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
    env["CARGO_TARGET_DIR"] = td
    # cwd=CRATE so cargo reads .cargo/config.toml (vendored sources); config is found from the cwd.
    cp = subprocess.run(["cargo", "build", "--offline", "--locked", "--bin", "wcos-verify", "--manifest-path",
                         os.path.join(CRATE, "Cargo.toml")], env=env, cwd=CRATE, capture_output=True, text=True)
    if cp.returncode != 0:
        print(cp.stderr[-3000:])
        sys.exit(2)
    return os.path.join(td, "debug", "wcos-verify")



_PII_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,)\]]+"
    r"|(?:(?<=file://localhost)|(?<![A-Za-z0-9_.-]))/root(?:[/\\][^/\\\s'\"`:;,)\]]*)?(?![A-Za-z0-9_-])"
    r"|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,)\]]+)",
    re.IGNORECASE,
)
_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")


def _scrub_pii(text: object) -> str:
    def _core(text: object) -> str:
        return _PII_RE.sub("/<user-dir>", str(text))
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


def _validate_bin_path(path: str) -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise ValueError("invalid --bin path")
    if ".." in path.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in --bin: {path}")
    absp = os.path.abspath(path)
    for cand in (os.path.normpath(absp), os.path.realpath(absp)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise ValueError(f"refusing system path in --bin: {path}")
    try:
        st = os.lstat(absp)
    except OSError as e:
        raise ValueError(f"cannot access --bin {path}: {e.strerror or e}") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"--bin must be a regular non-symlink file: {path}")
    if (st.st_mode & 0o444) == 0:
        raise ValueError(f"--bin is not readable: {path}")
    return absp


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bin", help="wcos-verify binary (default: build it)")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    if a.bin is not None:
        try:
            _validate_bin_path(a.bin)
        except ValueError as e:
            print(f"parity: {_scrub_pii(e)}", file=sys.stderr)
            return 2
    tmp = tempfile.mkdtemp(prefix="wcos-parity-")
    try:
        binary = a.bin or build_bin(tmp)
        c = Cases(tmp)
        try:
            build_cases(c)
            agree, differ, accepted = 0, [], 0
            for label, src, keys_dir, policy in c.cases:
                py = python_verdict(src, keys_dir, policy)
                rs = rust_verdict(binary, src, keys_dir, policy)
                if py == rs:
                    agree += 1
                    accepted += py == "ok"
                    if a.verbose:
                        print(f"  same  {py:20} {label}")
                else:
                    differ.append((label, py, rs))
                    print(f"DIFFER  python={py} rust={rs}  {label}")
            print(f"parity: {len(c.cases)} cases, {agree} agree ({accepted} accepted, {agree - accepted} rejected), "
                  f"{len(differ)} differ")
            if differ:
                return 1
            rvb = os.path.join(SP, "tests", "test_rust_verifier_backend.py")
            env = dict(os.environ, WCOS_VERIFY_BIN=os.path.abspath(binary), PYTHONDONTWRITEBYTECODE="1")
            env.pop("WCOS_VERIFY_NO_BUILD", None)
            cp = subprocess.run([sys.executable, rvb], env=env, capture_output=True, text=True)
            if cp.returncode != 0:
                print(cp.stdout)
                print(cp.stderr)
                return 1
            return 0
        finally:
            c.key.cleanup()
            c.other.cleanup()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
