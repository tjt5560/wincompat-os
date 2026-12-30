#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify the read-only loaded firewall diagnostic with real nftables in a new network namespace.

Stage a new injection directory with --stage DIR, then inject it into a separate disposable
guest with --extra-units. Run without arguments as root to perform the same checks on the host.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import io
import importlib.util
import json
import os
import pwd
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
STAGED = (HERE / "manifest.json").exists()
PROTO = HERE if STAGED else HERE.parent
FIREWALL = HERE if STAGED else HERE.parents[1] / "firewall"
GUEST_DIR = Path("usr/local/lib/wcos-firewall-live-test")
UNIT = "wcos-firewall-live-test.service"
SCANNER_MODULES = (
    "security_system_check", "installer_image_verify", "live_usb_trust", "definitions",
    "archive_scan", "ipc", "quarantine", "sandbox", "wcos_broker", "wcos_scan",
)
FILES = tuple(name + ".py" for name in SCANNER_MODULES) + (
    "wcos_fw.py", "fw_policy.py", "verify_firewall_live.py",
)
CLONE_NEWNET = 0x40000000
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}

POLICY = """version = 1
[inbound]
allow_icmpv6_nd = true
allow_dhcp_client = true
[outbound]
default = "deny"
[wineserver]
network = "deny"
"""

LAST_RESORT = """add table inet wcos_fw
delete table inet wcos_fw
table inet wcos_fw {
	chain input {
		type filter hook input priority 0; policy drop;
		iifname "lo" accept
		ct state established,related accept
	}
}
"""


class CheckFailed(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


def say(message):
    print("FIREWALL-LIVE: " + message, flush=True)


def passed(name):
    say(f"CHECK {name} PASS")


def regular(path):
    require(stat.S_ISREG(os.lstat(path).st_mode), f"not a regular file: {path.name}")
    return path.read_bytes()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stage(destination):
    require(not STAGED, "stage from the source checkout, not from a staged bundle")
    dest = Path(os.path.abspath(destination))
    require(not os.path.lexists(dest), "staging destination already exists")
    for parent in dest.parents:
        require(not parent.is_symlink(), "staging destination has a symlink ancestor")
    require(dest.parent.is_dir(), "staging destination parent does not exist")
    files = {}
    for name in FILES:
        if name == "verify_firewall_live.py":
            source = HERE
        elif name in ("wcos_fw.py", "fw_policy.py"):
            source = FIREWALL
        else:
            source = PROTO
        files[name] = regular(source / name)
    unit = regular(HERE / UNIT)
    dest.mkdir(mode=0o755)
    try:
        os.chmod(dest, 0o755)

        def put(relative, data, mode=0o644):
            target = dest / relative
            current = dest
            for part in relative.parent.parts:
                current = current / part
                if not current.exists():
                    current.mkdir(mode=0o755)
                    os.chmod(current, 0o755)
            with open(target, "xb") as f:
                f.write(data)
                os.fchmod(f.fileno(), mode)

        for name, data in sorted(files.items()):
            put(GUEST_DIR / name, data, 0o755 if name == "verify_firewall_live.py" else 0o644)
        manifest = {name: digest(data) for name, data in sorted(files.items())}
        put(GUEST_DIR / "manifest.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
        put(Path("etc/systemd/system") / UNIT, unit)
    except BaseException:
        shutil.rmtree(dest)
        raise
    say(f"staged injection directory {dest}")


def verify_manifest():
    if not STAGED:
        return
    manifest = json.loads(regular(HERE / "manifest.json"))
    require(isinstance(manifest, dict) and set(manifest) == set(FILES), "invalid bundle manifest")
    for name, expected in manifest.items():
        require(digest(regular(HERE / name)) == expected, f"staged file changed: {name}")
    actual = set()
    for p in HERE.iterdir():
        require(not p.is_symlink() and p.is_file(), "unexpected entry in staged bundle")
        actual.add(p.name)
    require(actual == set(FILES) | {"manifest.json"}, "unexpected or missing files in staged bundle")
    passed("bundle-integrity")


def find_nft():
    path = shutil.which("nft", path=ENV["PATH"])
    require(path is not None, "nft is not installed")
    return path


def namespace():
    return os.readlink("/proc/self/ns/net")


def run(args, script=None, check=True, **kwargs):
    env = kwargs.pop("env", ENV)
    p = subprocess.run(args, input=script, capture_output=True, text=True, timeout=90,
                       env=env, cwd="/", check=False, **kwargs)
    if check:
        require(p.returncode == 0, f"{Path(args[0]).name} exited with {p.returncode}")
    return p


def clean_rules(value):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if key == "counter" and isinstance(item, dict):
                result[key] = {k: clean_rules(v) for k, v in item.items() if k not in ("packets", "bytes")}
            else:
                result[key] = clean_rules(item)
        return result
    if isinstance(value, list):
        return [clean_rules(item) for item in value]
    return value


def ruleset(nft):
    doc = json.loads(run([nft, "-j", "list", "ruleset"]).stdout)
    require(isinstance(doc, dict) and isinstance(doc.get("nftables"), list), "invalid nftables listing")
    return clean_rules([item for item in doc["nftables"] if "metainfo" not in item])


def file_snapshot(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISREG(st.st_mode):
        return (st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns, digest(path.read_bytes()))
    if stat.S_ISLNK(st.st_mode):
        return (st.st_mode, os.readlink(path))
    return (st.st_mode, st.st_uid, st.st_gid)


def installed_snapshot():
    paths = [Path("/etc/wcos/firewall.toml"), Path("/run/wcos/firewall.state")]
    state = Path("/var/lib/wcos/fw")
    paths.append(state)
    if state.is_dir() and not state.is_symlink():
        paths.extend(sorted(state.iterdir()))
    return {str(p): file_snapshot(p) for p in paths}


def load_firewall():
    sys.path.insert(0, str(FIREWALL))
    try:
        spec = importlib.util.spec_from_file_location("wcos_fw_verification", FIREWALL / "wcos_fw.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.pop(0)


class Verification:
    def __init__(self, root, nft):
        self.root = root
        self.nft = nft
        self.fw = load_firewall()
        self.policy = root / "policy.toml"
        self.policy.write_text(POLICY, encoding="utf-8")
        self.policy.chmod(0o644)
        self.cgroups = root / "cgroups"
        self.cgroups.mkdir(mode=0o755)
        self.cgroups.chmod(0o755)
        self.state = root / "state"
        self.bin = root / "bin"
        self.bin.mkdir()
        self.bin.chmod(0o755)
        self.log = root / "nft-calls.jsonl"
        self.log.touch(mode=0o666)
        self.log.chmod(0o666)
        wrapper = self.bin / "nft"
        wrapper.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            f"with open({str(self.log)!r}, 'a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            f"os.execv({nft!r}, [{nft!r}] + sys.argv[1:])\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        self.env = dict(ENV)
        self.env["PATH"] = str(self.bin) + ":" + ENV["PATH"]
        self.private = ("192.0.2.44", "2001:db8::44", "private-test-comment", "127.0.0.0", str(root))

    def apply(self, script):
        run([self.nft, "-f", "-"], script=script)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def local_files(self):
        return {
            str(p.relative_to(self.root)): file_snapshot(p)
            for p in sorted(self.root.rglob("*"))
            if p != self.log
        }

    def system_args(self, policy):
        return [
            sys.executable, "-I", "-B", str(PROTO / "security_system_check.py"),
            "--firewall-policy", str(policy),
            "--state-dir", str(self.root / "unused-security-state"),
            "--quarantine-dir", str(self.root / "unused-quarantine"),
            "--privacy-config", str(self.root / "unused-privacy.json"),
        ]

    def check(self, name, state, reason, policy=None, unprivileged=False):
        policy = self.policy if policy is None else policy
        before = ruleset(self.nft)
        files_before = self.local_files()
        start = len(self.calls())
        kwargs = {}
        if unprivileged:
            nobody = pwd.getpwnam("nobody")
            kwargs = dict(user=nobody.pw_uid, group=nobody.pw_gid, extra_groups=[])

        system = run(
            self.system_args(policy) + ["--json", "--firewall-live", "--firewall-cgroup-root", str(self.cgroups)],
            check=False, env=self.env, **kwargs)
        require(system.returncode in (0, 1), f"{name}: system check failed")
        report = json.loads(system.stdout)
        require("firewall_live" in report, f"{name}: system check omitted the diagnostic")
        live = report["firewall_live"]

        standalone = run(
            [sys.executable, "-I", "-B", str(FIREWALL / "wcos_fw.py"), "--json",
             "--cgroup-root", str(self.cgroups), "--state-dir", str(self.state),
             "diagnose", str(policy)],
            env=self.env, **kwargs)
        direct = json.loads(standalone.stdout)

        text = run(
            self.system_args(policy) + ["--firewall-live", "--firewall-cgroup-root", str(self.cgroups)],
            check=False, env=self.env, **kwargs)
        require(text.returncode == system.returncode, f"{name}: text and JSON exit codes differ")

        for result in (live, direct):
            require(result.get("schema") == "wcos.security_firewall_live.v1", f"{name}: unexpected schema")
            require((result.get("state"), result.get("reason")) == (state, reason),
                    f"{name}: expected {state}/{reason}, got {result.get('state')}/{result.get('reason')}")
            expected_status = "pass" if state == "matching" else "unknown" if state == "unknown" else "warn"
            require(result.get("status") == expected_status, f"{name}: unexpected status")
            encoded = json.dumps(result)
            for secret in self.private:
                require(secret not in encoded, f"{name}: diagnostic exposed private details")
        require(live == direct, f"{name}: system check and standalone diagnostic differ")
        line = f"Loaded firewall: {state} ({reason})"
        require(text.stdout.splitlines().count(line) == 1, f"{name}: unexpected text output")

        calls = self.calls()[start:]
        require(calls == [["list", "table", "inet", "wcos_fw"]] * 3,
                f"{name}: diagnostic ran an unexpected nft command")
        require(ruleset(self.nft) == before, f"{name}: diagnostic changed firewall rules")
        require(self.local_files() == files_before, f"{name}: diagnostic changed test files")
        passed(name)
        return report, system.returncode, text.stdout

    def default_check(self):
        before = ruleset(self.nft)
        start = len(self.calls())
        default = run(self.system_args(self.policy) + ["--json"], check=False, env=self.env)
        text = run(self.system_args(self.policy), check=False, env=self.env)
        require(default.returncode in (0, 1) and text.returncode == default.returncode,
                "default system check failed to run")
        report = json.loads(default.stdout)
        require("firewall_live" not in report and "Loaded firewall:" not in text.stdout,
                "default system check included the optional diagnostic")
        require(self.calls()[start:] == [], "default system check ran nft")
        require(ruleset(self.nft) == before, "default system check changed firewall rules")
        optional, rc, optional_text = self.check("matching", "matching", "policy_matches")
        optional.pop("firewall_live")
        require(optional == report and rc == default.returncode, "optional diagnostic changed the default report")
        require(optional_text == text.stdout + "Loaded firewall: matching (policy_matches)\n",
                "optional diagnostic changed the default text report")
        passed("default-report-unchanged")

    def run_all(self):
        # The namespace is new, so it must start without any firewall tables.
        require(ruleset(self.nft) == [], "new network namespace is not empty")
        self.apply("""table inet wcos_test_other {
	chain input {
		type filter hook input priority 10; policy accept;
		ip6 saddr 2001:db8::44 counter accept comment "private-test-comment"
	}
}
""")
        root = str(self.cgroups)
        policy = self.fw.fp.load_policy(str(self.policy))
        expected = self.fw.generate_for_root(policy, root)[0]
        fallback = self.fw.generate_for_root(self.fw.fallback_policy(), root)[0]

        self.check("missing-table", "missing", "table_missing")
        self.apply(expected)
        self.default_check()

        self.apply(fallback)
        self.check("builtin-fallback", "fallback", "builtin_fallback")
        self.apply(LAST_RESORT)
        self.check("last-resort-fallback", "fallback", "last_resort_fallback")

        invalid = self.root / "invalid.toml"
        invalid.write_text("invalid = [\n", encoding="utf-8")
        invalid.chmod(0o644)
        self.check("fallback-with-invalid-policy", "fallback", "last_resort_fallback", policy=invalid)

        self.apply(expected)
        lines = expected.splitlines(keepends=True)
        reduced = [line for line in lines if 'comment "in:loopback"' not in line]
        require(len(reduced) == len(lines) - 1, "could not prepare missing-rule case")
        self.apply("".join(reduced))
        self.check("missing-rule", "missing", "rules_missing")

        self.apply(expected)
        self.apply("flush table inet wcos_fw\n")
        self.check("empty-table", "missing", "rules_missing")

        self.apply(expected)
        self.apply("""add rule inet wcos_fw input ip saddr 192.0.2.44 accept comment "private-test-comment"
""")
        self.check("changed-extra-rule", "changed", "rules_changed")

        changed = expected.replace("hook input priority 0; policy drop;", "hook input priority 0; policy accept;")
        require(changed != expected, "could not prepare changed-policy case")
        self.apply(changed)
        self.check("changed-chain-policy", "changed", "rules_changed")

        self.apply(expected)
        self.check("unknown-unprivileged", "unknown", "permission_denied", unprivileged=True)
        self.check("unknown-invalid-policy", "unknown", "policy_unavailable", policy=invalid)
        self.check("unknown-missing-policy", "unknown", "policy_unavailable", policy=self.root / "absent.toml")

        before = ruleset(self.nft)
        unavailable = run(
            [sys.executable, "-I", "-B", str(FIREWALL / "wcos_fw.py"), "--json",
             "--nft", str(self.root / "absent-nft"), "--cgroup-root", root,
             "diagnose", str(self.policy)], env=self.env)
        result = json.loads(unavailable.stdout)
        require((result.get("state"), result.get("reason")) == ("unknown", "rules_unreadable"),
                "unavailable nft did not report unknown")
        require(ruleset(self.nft) == before, "unavailable nft diagnostic changed firewall rules")
        for secret in self.private:
            require(secret not in unavailable.stdout, "unavailable nft diagnostic exposed private details")
        passed("unknown-nft-unavailable")

        self.check("restored-matching", "matching", "policy_matches")


def inner(parent_namespace):
    require(os.geteuid() == 0, "firewall verification requires root")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(CLONE_NEWNET) != 0:
        error = ctypes.get_errno()
        raise CheckFailed(f"cannot create an isolated network namespace: {os.strerror(error)}")
    require(namespace() != parent_namespace, "network namespace isolation failed")
    passed("isolated-network-namespace")
    nft = find_nft()
    with tempfile.TemporaryDirectory(prefix="wcos-firewall-live-", dir="/tmp") as tmp:
        root = Path(tmp)
        # The unprivileged diagnostic must be able to traverse this directory.
        os.chmod(root, 0o755)
        Verification(root, nft).run_all()


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--stage", metavar="DIR", help="create a new --extra-units directory")
    group.add_argument("--guest", action="store_true", help="run the staged verification in a disposable guest")
    ap.add_argument("--inner", metavar="PARENT_NAMESPACE", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    def cancelled(signum, frame):
        raise CheckFailed(f"cancelled by signal {signum}")

    signal.signal(signal.SIGTERM, cancelled)
    try:
        if args.stage:
            stage(args.stage)
            return 0
        if args.inner:
            with contextlib.redirect_stdout(io.StringIO()):
                verify_manifest()
            signal.signal(signal.SIGALRM, cancelled)
            signal.alarm(480)
            inner(args.inner)
            return 0
        verify_manifest()
        if args.guest:
            require(STAGED, "--guest requires a staged bundle")
            require(os.geteuid() == 0, "--guest must run as root")
        if os.geteuid() != 0:
            say("RESULT PARTIAL: real nftables verification requires root; no firewall checks were run")
            return 3

        nft = find_nft()
        before = ruleset(nft)
        files_before = installed_snapshot()
        p = subprocess.Popen(
            [sys.executable, "-u", "-I", "-B", str(Path(__file__).resolve()), "--inner", namespace()])
        try:
            rc = p.wait(timeout=520)
        except BaseException:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                try:
                    p.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            raise
        require(ruleset(nft) == before, "firewall rules outside the isolated namespace changed")
        require(installed_snapshot() == files_before, "installed firewall files changed")
        require(rc == 0, f"isolated firewall verification failed with exit {rc}")
        passed("outer-firewall-unchanged")
        say("RESULT PASS")
        return 0
    except Exception as exc:
        say(f"RESULT FAIL: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
