#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit tests for the WCOS firewall (S4): policy parser, validation, injection attempts, generator golden
output, apply/rollback logic against a fake nft, nft -c syntax check and a real-kernel namespace test.

Set WCOS_FW_UPDATE_GOLDEN=1 to rewrite tests/golden/*.nft from examples/*.toml (review the diff!).
"""
import contextlib
import dataclasses
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FW = os.path.dirname(HERE)
sys.path.insert(0, FW)
import fw_policy as fp  # noqa: E402
import wcos_fw as fw  # noqa: E402
import cgroup2_fs  # noqa: E402

GOLDEN = os.path.join(HERE, "golden")
EXAMPLES = os.path.join(FW, "examples")
NFT_BIN = shutil.which("nft") or next((p for p in ("/usr/sbin/nft", "/sbin/nft") if os.path.exists(p)), None)
BASE = 'version = 1\n[outbound]\ndefault = "allow"\n'


def rd(p):
    with open(p, "rb") as f:
        return f.read()


def pol(extra="", base=BASE):
    return fp.parse_policy((base + extra).encode())


def rejects(testcase, data, code=None):
    with testcase.assertRaises(fp.PolicyError) as cm:
        fp.parse_policy(data if isinstance(data, bytes) else data.encode())
    if code:
        testcase.assertEqual(cm.exception.code, code, str(cm.exception))
    return cm.exception


class ParserTests(unittest.TestCase):
    def test_minimal_and_defaults(self):
        p = pol()
        self.assertEqual(p.outbound_default, "allow")
        self.assertFalse(p.allow_icmpv6_nd or p.allow_dhcp_client)
        self.assertTrue(p.log_drops)
        self.assertEqual((p.log_rate, p.log_burst, p.apps), (5, 10, ()))

    def test_full_policy(self):
        p = fp.parse_policy(rd(os.path.join(EXAMPLES, "default-allow.toml")))
        self.assertTrue(p.allow_icmpv6_nd and p.allow_dhcp_client)
        self.assertEqual([(a.id, a.action, a.cgroup) for a in p.apps], [
            ("telemetry-probe", "deny", "wcos.slice/app-telemetry-probe.scope"),
            ("browser", "allow", "wcos.slice/app-browser.scope"),
            ("installer", "prompt", "wcos.slice/app-installer.scope")])
        self.assertEqual({a.level for a in p.apps}, {2})

    def test_cgroup_override_and_level(self):
        a = pol('[[app]]\nid="r"\naction="allow"\ncgroup="system.slice/systemd-resolved.service"\n').apps[0]
        self.assertEqual((a.cgroup, a.level), ("system.slice/systemd-resolved.service", 2))
        self.assertEqual(pol('[[app]]\nid="r"\naction="allow"\ncgroup="top"\n').apps[0].level, 1)

    def test_fail_closed_structure(self):
        rejects(self, "", "missing-key")                                    # no version
        rejects(self, "version = 1\n", "missing-key")                       # no outbound.default
        rejects(self, 'version = 2\n[outbound]\ndefault = "allow"\n', "bad-version")
        rejects(self, 'version = "1"\n[outbound]\ndefault = "allow"\n', "bad-version")
        rejects(self, 'version = true\n[outbound]\ndefault = "allow"\n', "bad-version")
        rejects(self, 'version = 1\n[outbound]\ndefault = "maybe"\n', "bad-value")
        rejects(self, 'version = 1\n[outbound]\ndefault = true\n', "bad-value")
        rejects(self, BASE + "surprise = 1\n", "unknown-key")               # lands in [outbound]
        rejects(self, "surprise = 1\n" + BASE, "unknown-key")
        rejects(self, BASE + "[inbound]\nallow_everything = true\n", "unknown-key")
        rejects(self, BASE + '[logging]\nfile = "x"\n', "unknown-key")
        rejects(self, BASE + '[[app]]\nid="a"\naction="allow"\nextra=1\n', "unknown-key")
        rejects(self, BASE + '[[app]]\nid="a"\n', "missing-key")
        rejects(self, BASE + '[[app]]\naction="allow"\n', "missing-key")
        rejects(self, 'app = 5\nversion = 1\n[outbound]\ndefault = "allow"\n', "bad-type")
        rejects(self, 'version = 1\ninbound = 5\n[outbound]\ndefault = "allow"\n', "bad-type")

    def test_types_and_ranges(self):
        for k in ("allow_icmpv6_nd", "allow_dhcp_client"):
            for bad in ("1", '"true"', "0"):
                rejects(self, BASE + f"[inbound]\n{k} = {bad}\n", "bad-type")
        for k, lo, hi in (("rate_per_second", 1, 1000), ("burst", 1, 10000)):
            for bad in (lo - 1, hi + 1, -1, '"5"', "true", "1.5"):
                rejects(self, BASE + f"[logging]\n{k} = {bad}\n", "bad-value")
            pol(f"[logging]\n{k} = {lo}\n")
            pol(f"[logging]\n{k} = {hi}\n")
        rejects(self, BASE + "[logging]\nlog_drops = 1\n", "bad-type")

    def test_deny_mode(self):
        self.assertEqual(pol().deny_mode, "reject")                           # Security default (2026-12-14)
        self.assertEqual(fp.Policy("allow").deny_mode, "reject")
        self.assertEqual(fp.parse_policy(b'version = 1\n[outbound]\ndefault = "deny"\ndeny_mode = "drop"\n').deny_mode, "drop")
        for bad in ('"Reject"', '"block"', "true", "1", '""'):
            rejects(self, f'version = 1\n[outbound]\ndefault = "allow"\ndeny_mode = {bad}\n', "bad-value")

    def test_actions_and_duplicates(self):
        for bad in ("Allow", "block", "", "allow ", "accept"):
            rejects(self, BASE + f'[[app]]\nid="a"\naction="{bad}"\n', "bad-value")
        rejects(self, BASE + '[[app]]\nid="a"\naction="allow"\n[[app]]\nid="a"\naction="deny"\n', "duplicate")
        rejects(self, BASE + '[[app]]\nid="a"\naction="allow"\ncgroup="x/y"\n[[app]]\nid="b"\naction="deny"\ncgroup="x/y"\n', "duplicate")
        rejects(self, BASE + '[[app]]\nid="a"\naction="allow"\ncgroup="wcos.slice/app-b.scope"\n[[app]]\nid="b"\naction="deny"\n', "duplicate")

    def test_limits_and_encoding(self):
        rejects(self, b"x" * (fp.MAX_POLICY_BYTES + 1), "too-large")
        rejects(self, BASE.encode() + b"\xff\xfe", "bad-encoding")
        rejects(self, BASE.encode() + b"\x00", "bad-input")
        rejects(self, "version = [[[[", "bad-toml")
        rejects(self, "a = " + "[" * 5000 + "]" * 5000, "bad-toml")          # deep nesting must not crash the parser
        many = "".join(f'[[app]]\nid="a{i}"\naction="allow"\n' for i in range(fp.MAX_APPS + 1))
        rejects(self, BASE + many, "too-many-apps")
        pol("".join(f'[[app]]\nid="a{i}"\naction="allow"\n' for i in range(fp.MAX_APPS)))
        with self.assertRaises(fp.PolicyError):
            fp.parse_policy("version = 1")  # str, not bytes

    def test_load_policy_unreadable(self):
        with self.assertRaises(fp.PolicyError) as cm:
            fp.load_policy("/nonexistent/wcos-policy.toml")
        self.assertEqual(cm.exception.code, "unreadable")


HOSTILE = [
    '" ; flush ruleset ; "', '"; flush ruleset; #', 'x" counter accept comment "y', "x\ny", "x\r\ny", "x;y", "x y", "x'y", "x\\y",
    "x$(id)", "x\x60id\x60", "x{y}", "x|y", "x&y", "x#y", "x%y", "x*y", "x:y", "x\tz", "x\x00y", "x\x7fy", "\u00e9", "x\u202ey", "\u0430pp",
    " ", "/", "a//b", "/abs", "abs/", "../x", "a/../b", "a/./b", ".", "..", "a/.", "-lead", ".lead", "_lead", "@lead", "a/" + "b" * 129, "a b",
]


class InjectionTests(unittest.TestCase):
    def test_hostile_ids_rejected(self):
        for h in HOSTILE + ["UPPER", ""]:
            with self.subTest(id=h):
                with self.assertRaises(fp.PolicyError):
                    fp.validate_app_id(h)
                rejects(self, BASE + "[[app]]\nid = " + json.dumps(h) + '\naction = "allow"\n')
        for bad in (5, None, True, ["a"], b"a"):
            with self.assertRaises(fp.PolicyError):
                fp.validate_app_id(bad)
        with self.assertRaises(fp.PolicyError):
            fp.validate_app_id("a" * 49)
        fp.validate_app_id("a" * 48)

    def test_hostile_cgroups_rejected(self):
        for h in HOSTILE + [""]:
            with self.subTest(cgroup=h):
                with self.assertRaises(fp.PolicyError):
                    fp.validate_cgroup_path(h)
                rejects(self, BASE + '[[app]]\nid = "a"\naction = "allow"\ncgroup = ' + json.dumps(h) + "\n")
        for bad in (5, None, ["a"], b"a"):
            with self.assertRaises(fp.PolicyError):
                fp.validate_cgroup_path(bad)
        with self.assertRaises(fp.PolicyError):
            fp.validate_cgroup_path("/".join(["a"] * (fp.MAX_CGROUP_DEPTH + 1)))
        fp.validate_cgroup_path("/".join(["a"] * fp.MAX_CGROUP_DEPTH))
        with self.assertRaises(fp.PolicyError):
            fp.validate_cgroup_path("a" * (fp.MAX_CGROUP_LEN + 1))
        for ok in ("wcos.slice/app-x", "system.slice/user@1000.service", "UPPER/Mixed_case-1"):
            fp.validate_cgroup_path(ok)

    def test_toml_escapes_cannot_smuggle_characters(self):
        # TOML escapes decode to the real character, which the whitelist then rejects.
        for esc in (r"a\"b", r"a\nb", r"a\u0022b", r"a\u0027b", r"a\\b", r"a\u0000b", r"a\u007fb", r"a\u2028b"):
            rejects(self, BASE + '[[app]]\nid = "a"\naction = "allow"\ncgroup = "' + esc + '"\n')

    def test_generator_refuses_unsafe_values_even_if_parser_bypassed(self):
        for evil in ('x" counter accept\nflush ruleset #', 'a"b', "a\nb", "a;b", "a{b}"):
            p = fp.Policy("allow", apps=(fp.App("a", "allow", evil),))
            with self.assertRaises(fw.FirewallError):
                fw.generate(p)
        p = fp.Policy("allow", apps=(fp.App('a"; flush ruleset; "', "deny", "wcos.slice/app-a"),))
        with self.assertRaises(fw.FirewallError):
            fw.generate(p)  # the id lands in a comment tag and a log prefix: refused by the lint layer

    def test_lint_rejects_foreign_statements(self):
        good, _ = fw.generate(pol())
        fw.lint_script(good)
        bad_extras = [
            "flush ruleset", "delete table inet filter", "add table ip nat", "table ip nat {", 'include "/etc/x"',
            '\t\tip saddr 1.2.3.4 counter masquerade comment "x"', '\t\tjump foo comment "x"',
            '\t\tcounter accept comment "x"; flush ruleset', "\t\tcounter accept  # sneaky", "\t\tcounter accept", "\tchain forward {",
            "delete table inet wcos_fw\ndelete table inet wcos_fw",
        ]
        for extra in bad_extras:
            with self.subTest(extra=extra):
                with self.assertRaises(fw.FirewallError):
                    fw.lint_script(good + extra + "\n")
        with self.assertRaises(fw.FirewallError):
            fw.lint_script(good.replace("inet wcos_fw", "inet filter"))
        with self.assertRaises(fw.FirewallError):
            fw.lint_script(good.replace("counter accept comment", "counter dnat to 1.2.3.4 comment", 1))


class GeneratorTests(unittest.TestCase):
    def _golden(self, name):
        script, skipped = fw.generate(fp.load_policy(os.path.join(EXAMPLES, name + ".toml")))
        self.assertEqual(skipped, [])
        path = os.path.join(GOLDEN, name + ".nft")
        if os.environ.get("WCOS_FW_UPDATE_GOLDEN") == "1":
            with open(path, "w") as f:
                f.write(script)
        self.assertEqual(script, rd(path).decode(), f"generated ruleset differs from {path} (WCOS_FW_UPDATE_GOLDEN=1 to regenerate, then review)")

    def test_golden_default_allow(self):
        self._golden("default-allow")

    def test_golden_default_deny(self):
        self._golden("default-deny")

    def test_deterministic(self):
        p = fp.load_policy(os.path.join(EXAMPLES, "default-allow.toml"))
        self.assertEqual(fw.generate(p), fw.generate(p))

    def test_structure_invariants(self):
        for name in ("default-allow", "default-deny"):
            p = fp.load_policy(os.path.join(EXAMPLES, name + ".toml"))
            s, _ = fw.generate(p)
            rules = [l for l in s.split("\n") if l.startswith("\t\t") and "type filter" not in l]
            self.assertTrue(rules)
            for l in rules:
                self.assertRegex(l, r"(^|\s)counter\b", "every rule has a counter: " + l)
                self.assertRegex(l, r'comment "[a-z0-9_:.-]+"$')
            tags = fw.expected_tags(s)
            self.assertEqual(len(tags), len(rules))
            self.assertEqual(len(tags), len(set(tags)), "rule tags must be unique (status keys on them)")
            self.assertIn("policy drop;", s.split("chain output")[0])          # inbound default deny
            self.assertEqual(s.count("add table"), 1)
            for t in ("in:loopback", "in:established", "in:default-drop"):
                self.assertIn(t, tags)
            self.assertEqual(set(re.findall(r"^(?:add |delete )?table (\w+ \w+)", s, re.M)), {"inet wcos_fw"})

    def test_default_policy_verdicts(self):
        allow, _ = fw.generate(pol())
        deny, _ = fw.generate(pol(base='version = 1\n[outbound]\ndefault = "deny"\n'))
        self.assertIn("policy accept;", allow.split("chain output")[1])
        self.assertIn('counter accept comment "out:default-allow"', allow)
        self.assertIn("policy drop;", deny.split("chain output")[1])
        self.assertIn('counter reject with icmpx type admin-prohibited comment "out:default-deny"', deny)

    def test_options_off_and_logging_off(self):
        s, _ = fw.generate(pol("[logging]\nlog_drops = false\n"))
        self.assertNotIn("log prefix", s)
        self.assertNotIn("icmpv6", s)
        self.assertNotIn("dhcp", s)
        s, _ = fw.generate(pol("[inbound]\nallow_icmpv6_nd = true\nallow_dhcp_client = true\n[logging]\nrate_per_second = 7\nburst = 3\n"))
        self.assertIn("in:icmpv6-nd", s)
        self.assertIn("in:dhcp4-client", s)
        self.assertIn("limit rate 7/second burst 3 packets", s)

    def test_actions_map_to_verdicts(self):
        s, _ = fw.generate(pol('[[app]]\nid="a"\naction="allow"\n[[app]]\nid="d"\naction="deny"\n[[app]]\nid="p"\naction="prompt"\n'))
        self.assertIn('socket cgroupv2 level 2 "wcos.slice/app-a.scope" counter accept comment "out:app:a:allow"', s)
        self.assertIn('socket cgroupv2 level 2 "wcos.slice/app-d.scope" counter reject with icmpx type admin-prohibited comment "out:app:d:deny"', s)
        self.assertIn('log prefix "WCOS-FW-OUT-DENY app=d "', s)
        self.assertIn('socket cgroupv2 level 2 "wcos.slice/app-p.scope" counter reject with icmpx type admin-prohibited comment "out:app:p:prompt"', s)
        self.assertIn('log prefix "WCOS-FW-OUT-PROMPT app=p "', s)

    def test_reject_mode_only_changes_outbound_deny_verdicts(self):
        extra = '[[app]]\nid="d"\naction="deny"\n[[app]]\nid="p"\naction="prompt"\n[[app]]\nid="a"\naction="allow"\n'
        drop, _ = fw.generate(pol(extra, base='version = 1\n[outbound]\ndefault = "allow"\ndeny_mode = "drop"\n'))
        rej, _ = fw.generate(pol(extra))
        rej_explicit, _ = fw.generate(pol(extra, base='version = 1\n[outbound]\ndefault = "allow"\ndeny_mode = "reject"\n'))
        self.assertEqual(rej, rej_explicit)                            # omitted deny_mode == "reject"
        self.assertNotIn("reject", drop)
        r = "reject with icmpx type admin-prohibited"
        self.assertIn(f'app-d.scope" counter {r} comment "out:app:d:deny"', rej)
        self.assertIn(f'app-p.scope" counter {r} comment "out:app:p:prompt"', rej)
        self.assertEqual(rej.count("reject"), 3)                       # inbound keeps silent drop; allow untouched
        self.assertIn("in:default-drop", rej)
        deny, _ = fw.generate(pol(base='version = 1\n[outbound]\ndefault = "deny"\ndeny_mode = "reject"\n'))
        self.assertIn(f'counter {r} comment "out:default-deny"', deny)

    def test_missing_cgroups_are_skipped_and_reported(self):
        p = pol('[[app]]\nid="a"\naction="allow"\n[[app]]\nid="b"\naction="deny"\n')
        s, skipped = fw.generate(p, {"wcos.slice/app-a.scope"})
        self.assertEqual(skipped, [("b", "wcos.slice/app-b.scope")])
        self.assertIn("app:a:allow", s)
        self.assertNotIn("app:b", s)
        d = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(d, "wcos.slice/app-a.scope"))
            s, skipped = fw.generate(p, fw.cgroup_checker(d))
            self.assertEqual(skipped, [("b", "wcos.slice/app-b.scope")])
        finally:
            shutil.rmtree(d)


class FakeNft(fw.Nft):
    """In-memory stand-in for nft. The first apply() is the real apply; any later one is a rollback/restore."""

    def __init__(self):
        super().__init__("nft-fake")
        self.table = None
        self.foreign = "table inet other {\n}\n"   # must survive everything
        self.log = []
        self.n_apply = 0
        self.check_rc = 0
        self.apply_rc = 0          # main apply fails
        self.partial = False       # ... after mutating state (nft's transactions are atomic, but rollback must cope anyway)
        self.lie_verify = False    # post-apply listing disagrees with the script, until the next apply
        self.snapshot_fails = False
        self.restore_rc = 0

    def check(self, script):
        self.log.append(("check", script))
        return self.check_rc, "check error" if self.check_rc else ""

    def apply(self, script):
        self.log.append(("apply", script))
        fw.lint_script(script)  # every script that reaches nft, restores included, passes the grammar check
        first = self.n_apply == 0
        self.n_apply += 1
        if first and self.apply_rc:
            if self.partial:
                self.table = "table inet wcos_fw {\n\tchain input {\n\t}\n}\n"
            return self.apply_rc, "apply error"
        if not first:
            if self.restore_rc:
                return self.restore_rc, "restore error"
            self.lie_verify = False
        body = script.split("delete table inet wcos_fw\n", 1)[1]
        self.table = body if body.strip() else None
        return 0, ""

    def table_text(self):
        if self.snapshot_fails:
            raise fw.FirewallError("nft -j list ruleset failed: simulated")
        return self.table

    def ruleset_json(self):
        if self.snapshot_fails:
            raise fw.FirewallError("nft -j list ruleset failed: simulated")
        items = [{"table": {"family": "inet", "name": "other"}}]
        if self.table is not None:
            items.append({"table": {"family": "inet", "name": "wcos_fw"}})
            tags = fw.expected_tags(self.table)
            if self.lie_verify:
                tags = tags[:-1]
            for i, t in enumerate(tags):
                items.append({"rule": {"family": "inet", "table": "wcos_fw", "chain": "input", "comment": t, "expr": [{"counter": {"packets": i, "bytes": i * 10}}]}})
        return {"nftables": items}


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.state = tempfile.mkdtemp(prefix="wcos-fw-test-")
        self.addCleanup(shutil.rmtree, self.state, True)
        self.nft = FakeNft()
        self.old, _ = fw.generate(pol('[[app]]\nid="old"\naction="deny"\n'))
        self.new, _ = fw.generate(pol('[[app]]\nid="new"\naction="allow"\n'))

    def _installed(self, script):
        self.nft.table = script.split("delete table inet wcos_fw\n", 1)[1]

    def test_apply_replaces_table_in_one_transaction(self):
        res = fw.apply_script(self.nft, self.new, self.state)
        self.assertTrue(res["applied"])
        applies = [s for k, s in self.nft.log if k == "apply"]
        self.assertEqual(len(applies), 1)                                   # exactly one nft -f
        self.assertIn("add table inet wcos_fw\ndelete table inet wcos_fw\ntable inet wcos_fw {", applies[0])
        self.assertIn("app:new:allow", self.nft.table)
        self.assertFalse(res["had_previous"])
        self.assertTrue(os.path.exists(os.path.join(self.state, "current.nft")))

    def test_state_files_are_private_and_atomic(self):
        self._installed(self.old)
        fw.apply_script(self.nft, self.new, self.state)
        for n in ("previous.nft", "current.nft"):
            st = os.stat(os.path.join(self.state, n))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o600, n)
        self.assertEqual([f for f in os.listdir(self.state) if f.startswith(".tmp-")], [])
        self.assertIn("app:old:deny", rd(os.path.join(self.state, "previous.nft")).decode())

    def test_check_failure_changes_nothing(self):
        self._installed(self.old)
        before = self.nft.table
        self.nft.check_rc = 1
        with self.assertRaisesRegex(fw.FirewallError, "nothing was changed"):
            fw.apply_script(self.nft, self.new, self.state)
        self.assertEqual(self.nft.table, before)
        self.assertEqual([k for k, _ in self.nft.log], ["check"])
        self.assertFalse(os.path.exists(os.path.join(self.state, "previous.nft")))

    def test_snapshot_failure_aborts_before_touching_anything(self):
        self._installed(self.old)
        self.nft.snapshot_fails = True
        with self.assertRaisesRegex(fw.FirewallError, "cannot snapshot"):
            fw.apply_script(self.nft, self.new, self.state)
        self.assertEqual([k for k, _ in self.nft.log], ["check"])

    def test_nft_f_failure_keeps_previous_ruleset(self):
        self._installed(self.old)
        before = self.nft.table
        self.nft.apply_rc = 1
        with self.assertRaisesRegex(fw.FirewallError, "previous ruleset is unchanged"):
            fw.apply_script(self.nft, self.new, self.state)
        self.assertEqual(self.nft.table, before)
        self.assertEqual(self.nft.n_apply, 1)                               # no restore was needed
        self.assertFalse(os.path.exists(os.path.join(self.state, "current.nft")))

    def test_counter_drift_is_not_a_change(self):
        # live counters move between the snapshot and the post-failure listing; that alone must not trigger a restore
        self.assertTrue(fw.same_ruleset("a counter packets 3 bytes 9 x", "a counter packets 10 bytes 99 x"))
        self.assertFalse(fw.same_ruleset("a counter packets 3 bytes 9 x", "b counter packets 3 bytes 9 x"))
        self.assertFalse(fw.same_ruleset(None, "table inet wcos_fw {\n}\n"))
        self.assertTrue(fw.same_ruleset(None, None))
        self._installed(self.old)
        self.nft.apply_rc = 1
        orig = self.nft.table_text
        calls = []

        def drifting():
            t = orig()
            calls.append(1)
            return t.replace("counter", "counter packets %d bytes 1" % len(calls), 1) if t else t
        self.nft.table_text = drifting
        with self.assertRaisesRegex(fw.FirewallError, "previous ruleset is unchanged"):
            fw.apply_script(self.nft, self.new, self.state)
        self.assertEqual(self.nft.n_apply, 1)

    def test_partial_failure_is_restored(self):
        self._installed(self.old)
        before = self.nft.table
        self.nft.apply_rc = 1
        self.nft.partial = True
        with self.assertRaisesRegex(fw.FirewallError, "rolled back to the previous ruleset"):
            fw.apply_script(self.nft, self.new, self.state)
        self.assertEqual(self.nft.table, before)
        self.assertEqual(self.nft.n_apply, 2)

    def test_verification_failure_rolls_back(self):
        self._installed(self.old)
        before = self.nft.table
        self.nft.lie_verify = True
        with self.assertRaisesRegex(fw.FirewallError, "verification failed.*rolled back to the previous ruleset"):
            fw.apply_script(self.nft, self.new, self.state)
        self.assertEqual(self.nft.table, before)

    def test_verification_failure_without_previous_removes_table(self):
        self.nft.lie_verify = True
        with self.assertRaisesRegex(fw.FirewallError, r"rolled back \(table removed\)"):
            fw.apply_script(self.nft, self.new, self.state)
        self.assertIsNone(self.nft.table)

    def test_failed_rollback_is_reported_loudly(self):
        self._installed(self.old)
        self.nft.lie_verify = True
        self.nft.restore_rc = 1
        with self.assertRaisesRegex(fw.FirewallError, "ROLLBACK FAILED"):
            fw.apply_script(self.nft, self.new, self.state)

    def test_never_touches_other_tables(self):
        self._installed(self.old)
        fw.apply_script(self.nft, self.new, self.state)
        fw.remove_table(self.nft)
        for _, script in self.nft.log:
            self.assertEqual(set(re.findall(r"table (\w+ \w+)", script)), {"inet wcos_fw"})
            self.assertNotRegex(script, r"(?m)^\s*flush")
        self.assertEqual(self.nft.foreign, "table inet other {\n}\n")

    def test_rollback_command(self):
        self._installed(self.old)
        fw.apply_script(self.nft, self.new, self.state)
        self.assertIn("app:new", self.nft.table)
        res = fw.rollback(self.nft, self.state)
        self.assertTrue(res["rolled_back"])
        self.assertIn("app:old", self.nft.table)
        fw.rollback(self.nft, self.state)            # rolling back the rollback returns to the new table
        self.assertIn("app:new", self.nft.table)

    def test_rollback_to_absent_table(self):
        fw.apply_script(self.nft, self.new, self.state)
        res = fw.rollback(self.nft, self.state)
        self.assertFalse(res["table_present"])
        self.assertIsNone(self.nft.table)

    def test_rollback_refuses_tampered_state(self):
        p = os.path.join(self.state, "previous.nft")
        prefix = "add table inet wcos_fw\ndelete table inet wcos_fw\n"
        for text in ("flush ruleset\n", prefix + "flush ruleset\n", prefix + "table ip nat {\n}\n",
                     prefix + "table inet wcos_fw {\n}\ndelete table inet filter\n", "garbage"):
            with self.subTest(text=text):
                with open(p, "w") as f:
                    f.write(text)
                with self.assertRaises(fw.FirewallError):
                    fw.rollback(self.nft, self.state)
                self.assertEqual(self.nft.n_apply, 0)
        os.unlink(p)
        with self.assertRaisesRegex(fw.FirewallError, "no previous ruleset"):
            fw.rollback(self.nft, self.state)

    def test_apply_script_refuses_ungrammatical_script(self):
        with self.assertRaises(fw.FirewallError):
            fw.apply_script(self.nft, self.new + "flush ruleset\n", self.state)
        self.assertEqual(self.nft.log, [])


SAMPLE_JSON = {"nftables": [
    {"metainfo": {"version": "1.1.3"}},
    {"table": {"family": "inet", "name": "wcos_fw", "handle": 1}},
    {"chain": {"family": "inet", "table": "wcos_fw", "name": "input", "handle": 1}},
    {"rule": {"family": "inet", "table": "wcos_fw", "chain": "input", "handle": 3, "comment": "in:loopback",
              "expr": [{"match": {}}, {"counter": {"packets": 12, "bytes": 3400}}, {"accept": None}]}},
    {"rule": {"family": "inet", "table": "wcos_fw", "chain": "output", "handle": 4, "comment": "out:default-allow",
              "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"accept": None}]}},
    {"rule": {"family": "inet", "table": "wcos_fw", "chain": "output", "handle": 5, "expr": [{"accept": None}]}},
    {"table": {"family": "ip", "name": "wcos_fw", "handle": 9}},
    {"rule": {"family": "ip", "table": "wcos_fw", "chain": "x", "comment": "impostor", "expr": [{"counter": {"packets": 99, "bytes": 99}}]}},
    {"rule": {"family": "inet", "table": "filter", "chain": "input", "comment": "other", "expr": [{"counter": {"packets": 5, "bytes": 5}}]}},
]}


class StatusAndRunnerTests(unittest.TestCase):
    def test_counters_only_from_our_table(self):
        rows = fw.counters_from_json(SAMPLE_JSON)
        self.assertEqual(rows, [
            {"chain": "input", "tag": "in:loopback", "packets": 12, "bytes": 3400},
            {"chain": "output", "tag": "out:default-allow", "packets": 0, "bytes": 0},
            {"chain": "output", "tag": None, "packets": None, "bytes": None}])
        self.assertTrue(fw.our_table_exists(SAMPLE_JSON))
        self.assertFalse(fw.our_table_exists({"nftables": [{"table": {"family": "ip", "name": "wcos_fw"}}]}))

    def test_status_absent_table(self):
        n = FakeNft()
        self.assertEqual(fw.status(n), {"table": "inet wcos_fw", "present": False, "rules": []})

    def test_runner_arguments_no_shell_and_errors(self):
        calls = []

        def fake_run(argv, **kw):
            calls.append((argv, kw))
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(SAMPLE_JSON), stderr="")
        n = fw.Nft("/x/nft", run=fake_run)
        n.check("S1")
        n.apply("S2")
        n.ruleset_json()
        self.assertEqual([c[0] for c in calls], [["/x/nft", "-c", "-f", "-"], ["/x/nft", "-f", "-"], ["/x/nft", "-j", "list", "ruleset"]])
        for argv, kw in calls:
            self.assertIsInstance(argv, list)
            self.assertNotIn("shell", kw)
            self.assertIn("timeout", kw)
            self.assertEqual(kw["env"]["LC_ALL"], "C")
        self.assertEqual(calls[0][1]["input"], "S1")

        def boom(argv, **kw):
            raise subprocess.TimeoutExpired(argv, 1)
        with self.assertRaises(fw.FirewallError):
            fw.Nft("/x/nft", run=boom).check("x")
        with self.assertRaises(fw.FirewallError):
            fw.Nft("/nonexistent/nft").check("x")
        bad = lambda argv, **kw: subprocess.CompletedProcess(argv, 0, stdout="not json", stderr="")
        with self.assertRaises(fw.FirewallError):
            fw.Nft("/x/nft", run=bad).ruleset_json()
        shape = lambda argv, **kw: subprocess.CompletedProcess(argv, 0, stdout='{"nftables": 5}', stderr="")
        with self.assertRaises(fw.FirewallError):
            fw.Nft("/x/nft", run=shape).ruleset_json()


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = fw.main(list(args))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    def test_validate_and_generate(self):
        ex = os.path.join(EXAMPLES, "default-allow.toml")
        rc, out, _ = self.run_cli("validate", ex)
        self.assertEqual(rc, 0)
        self.assertIn("3 app rule(s)", out)
        rc, out, _ = self.run_cli("generate", ex)
        self.assertEqual(rc, 0)
        self.assertEqual(out, rd(os.path.join(GOLDEN, "default-allow.nft")).decode())

    def test_invalid_policy_exits_2(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "bad.toml")
        with open(p, "w") as f:
            f.write(BASE + '[[app]]\nid="a b"\naction="allow"\n')
        for cmd in ("validate", "generate", "check", "apply"):
            rc, out, err = self.run_cli("--state-dir", d, cmd, p)
            self.assertEqual(rc, 2, cmd)
            self.assertIn("invalid policy", err)
            self.assertEqual(out, "")
        rc, _, err = self.run_cli("validate", os.path.join(d, "missing.toml"))
        self.assertEqual(rc, 2)

    def test_strict_cgroups_fails_without_applying(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        rc, out, err = self.run_cli("--cgroup-root", d, "--nft", "/nonexistent/nft", "apply", "--strict-cgroups", os.path.join(EXAMPLES, "default-allow.toml"))
        self.assertEqual(rc, 1)
        self.assertIn("cgroup missing for", err)


def unshare_works():
    if not shutil.which("unshare"):
        return "unshare not installed"
    r = subprocess.run(["unshare", "-rn", "true"], capture_output=True, text=True)
    return None if r.returncode == 0 else "unshare -rn not permitted: " + r.stderr.strip()[:120]


def cgroupv2_gate(testcase, nft, literals, root=None):
    """Skip or fail before an nft 'socket cgroupv2' check, based on the functional probe.
    skip: the probe for the levels used fails while the control rule compiles (host nft/kernel problem).
    fail: the probe passes but a literal path used by the rules does not compile or does not exist."""
    decision, text = cgroup2_fs.probe(nft, literals, root)
    if decision == "skip":
        testcase.skipTest(text)
    if decision == "fail":
        testcase.fail(text)
    if text:
        print("  note " + text)


def script_literals(script):
    out = []
    for lvl, path in re.findall(r'socket cgroupv2 level (\d+) "([^"]*)"', script):
        if (int(lvl), path) not in out:
            out.append((int(lvl), path))
    return out


class NftSyntaxTests(unittest.TestCase):
    """'nft -c -f' inside 'unshare -rn' (needs no real privileges). Both example policies are checked with
    their fictional cgroups replaced by real, existing cgroup directories, because nft resolves the
    path at load time."""

    def test_generated_rulesets_pass_nft_check(self):
        if not NFT_BIN:
            self.skipTest("nft not installed")
        why = unshare_works()
        if why:
            self.skipTest(why)
        root = cgroup2_fs.cgroup_root()
        why = cgroup2_fs.cgroup2_problem(root)
        if why:
            self.skipTest(why)
        real = sorted(n for n in os.listdir(root) if os.path.isdir(os.path.join(root, n)) and fp.CG_COMPONENT_RE.match(n)) if os.path.isdir(root) else []
        checked, scripts = [], []
        for name in ("default-allow", "default-deny"):
            p = fp.load_policy(os.path.join(EXAMPLES, name + ".toml"))
            if len(real) < len(p.apps):
                self.skipTest(f"need {len(p.apps)} real cgroup dirs under {root}, found {len(real)}")
            p = dataclasses.replace(p, apps=tuple(dataclasses.replace(a, cgroup=real[i]) for i, a in enumerate(p.apps)))
            script, _, _, _ = fw.generate_for_root(p, root)
            scripts.append((name, script))
        lits = []
        for _, script in scripts:
            lits += [x for x in script_literals(script) if x not in lits]
        cgroupv2_gate(self, NFT_BIN, lits, root)
        for name, script in scripts:
            r = subprocess.run(["unshare", "-rn", NFT_BIN, "-c", "-f", "-"], input=script, capture_output=True, text=True)
            if r.returncode != 0:
                print("  " + cgroup2_fs.diagnostic(lits, root))
            self.assertEqual(r.returncode, 0, f"{name}: nft -c rejected the ruleset: {r.stderr}")
            checked.append(name)
        # sanity: the checker really rejects a broken script, so a pass above means something
        r = subprocess.run(["unshare", "-rn", NFT_BIN, "-c", "-f", "-"], input="table inet wcos_fw {\n\tchain c {\n\t\tnot-a-statement\n\t}\n}\n", capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        print(f"  nft -c -f accepted: {', '.join(checked)}")


class NetnsTests(unittest.TestCase):
    def test_real_kernel_in_user_net_namespace(self):
        if not NFT_BIN:
            self.skipTest("nft not installed")
        why = unshare_works()
        if why:
            self.skipTest(why)
        if not os.path.isdir("/sys/fs/cgroup") or not os.path.exists("/proc/self/cgroup"):
            self.skipTest("no cgroup2 hierarchy visible")
        why = cgroup2_fs.cgroup2_problem("/sys/fs/cgroup")
        if why:
            self.skipTest(why)
        # the netns probe matches on this process's own cgroup and on a second level-1 cgroup
        lits = []
        mine = None
        try:
            with open("/proc/self/cgroup") as _f:
                for line in _f:
                    if line.startswith("0::"):
                        mine = line.strip()[3:].strip("/")
        except OSError:
            pass
        if mine and fp.CG_COMPONENT_RE.match(mine.split("/")[0]):
            lits.append((len(mine.split("/")), mine))
        for n in cgroup2_fs.level1_dirs("/sys/fs/cgroup"):
            if not mine or n != mine.split("/")[0]:
                lits.append((1, n))
                break
        cgroupv2_gate(self, NFT_BIN, lits, "/sys/fs/cgroup")
        r = subprocess.run(["unshare", "-rn", sys.executable, os.path.join(HERE, "netns_probe.py")], capture_output=True, text=True, timeout=180)
        steps = [l[5:] for l in r.stdout.splitlines() if l.startswith("STEP ")]
        if r.returncode != 0 and not steps and ("nf_tables" in r.stderr or "Operation not supported" in r.stderr or "Operation not permitted" in r.stderr):
            self.skipTest("kernel refuses nftables in an unprivileged namespace: " + r.stderr.strip()[-160:])
        if r.returncode != 0:
            print("  " + cgroup2_fs.diagnostic(lits, "/sys/fs/cgroup"))
        self.assertEqual(r.returncode, 0, f"netns probe failed after {len(steps)} step(s)\n{r.stdout[-1500:]}\n{r.stderr[-1500:]}")
        self.assertIn("NETNS-PROBE-OK", r.stdout)
        print("  netns probe exercised (real nft + kernel, unshare -rn):")
        for s in steps:
            print("    - " + s)


USER_BASE = "user.slice/user-1000.slice/user@1000.service/wcos.slice"


class CgroupBaseTests(unittest.TestCase):
    """cgroup_base: system manager (default, level 2) or user manager (level 5); canonical app cgroup is
    '<cgroup_base>/app-<id>.scope' (systemd-run --scope --unit=app-<id>)."""

    def test_default_is_system_manager_base_level_2(self):
        p = pol('[[app]]\nid="browser"\naction="allow"\n')
        self.assertEqual(p.cgroup_base, "wcos.slice")
        self.assertEqual((p.apps[0].cgroup, p.apps[0].level), ("wcos.slice/app-browser.scope", 2))
        s, _ = fw.generate(p)
        self.assertIn('socket cgroupv2 level 2 "wcos.slice/app-browser.scope" counter accept', s)

    def test_explicit_system_base(self):
        p = fp.parse_policy((BASE + '[[app]]\nid="browser"\naction="deny"\n').replace("version = 1\n", 'version = 1\ncgroup_base = "wcos.slice"\n', 1).encode())
        self.assertEqual(p.apps[0].cgroup, "wcos.slice/app-browser.scope")

    def test_user_manager_base_level_5(self):
        text = f'version = 1\ncgroup_base = "{USER_BASE}"\n[outbound]\ndefault = "allow"\n[[app]]\nid = "browser"\naction = "deny"\n[[app]]\nid = "svc"\naction = "allow"\ncgroup = "system.slice/systemd-resolved.service"\n'
        p = fp.parse_policy(text.encode())
        self.assertEqual(p.cgroup_base, USER_BASE)
        self.assertEqual((p.apps[0].cgroup, p.apps[0].level), (USER_BASE + "/app-browser.scope", 5))
        self.assertEqual((p.apps[1].cgroup, p.apps[1].level), ("system.slice/systemd-resolved.service", 2))   # explicit cgroup is not rebased
        s, _ = fw.generate(p)
        self.assertIn(f'socket cgroupv2 level 5 "{USER_BASE}/app-browser.scope" counter reject with icmpx type admin-prohibited comment "out:app:browser:deny"', s)
        self.assertIn('socket cgroupv2 level 2 "system.slice/systemd-resolved.service" counter accept', s)
        fw.lint_script(s)

    def test_other_uids_and_nesting(self):
        for base, level in (("user.slice/user-0.slice/user@0.service/wcos.slice", 5),
                            ("user.slice/user-65534.slice/user@65534.service/apps.slice/wcos.slice", 6),
                            ("machine.slice/wcos.slice", 3)):
            p = fp.parse_policy(f'version = 1\ncgroup_base = "{base}"\n[outbound]\ndefault = "allow"\n[[app]]\nid="a"\naction="allow"\n'.encode())
            self.assertEqual((p.apps[0].cgroup, p.apps[0].level), (base + "/app-a.scope", level), base)

    def test_bad_bases_rejected(self):
        bad = ["/wcos.slice", "wcos.slice/", "../wcos.slice", "wcos.slice/../x.slice", "wcos.slice/..", "/sys/fs/cgroup/wcos.slice",
               "wcos.slice/app-x.scope", "wcos", "wcos.service", ".slice", "", "wcos slice", 'wcos.slice" ; flush ruleset ; "',
               "wcos.slice\n", "wcos\\slice", "wcos.slice/$x", "wcos.slices/x", "\u00e9.slice",
               "user.slice/user-abc.slice/user@1000.service/wcos.slice", "user.slice/user-1000.slice/user@abc.service/wcos.slice",
               "user.slice/user-.slice/wcos.slice", "user.slice/user@.service/wcos.slice", "user.slice/user-10a0.slice/wcos.slice",
               "user.slice/user-1000.slice/user@1000x.service/wcos.slice", "user.slice/user-\u0661\u0660\u0660\u0660.slice/wcos.slice",
               "/".join(["a.slice"] * 8)]
        for b in bad:
            with self.subTest(base=b):
                with self.assertRaises(fp.PolicyError) as cm:
                    fp.validate_cgroup_base(b)
                self.assertEqual(cm.exception.code, "bad-cgroup-base")
                rejects(self, f'version = 1\ncgroup_base = {json.dumps(b)}\n[outbound]\ndefault = "allow"\n', "bad-cgroup-base")
        for b in ("5", "true", "1.5", "[]", "{}"):
            rejects(self, f'version = 1\ncgroup_base = {b}\n[outbound]\ndefault = "allow"\n', "bad-cgroup-base")
        for ok in ("wcos.slice", USER_BASE, "user.slice/user-1000.slice/user@1000.service/wcos.slice"):
            self.assertEqual(fp.validate_cgroup_base(ok), ok)

    def test_duplicate_default_cgroups_under_base(self):
        rejects(self, BASE + f'[[app]]\nid="a"\naction="allow"\ncgroup="wcos.slice/app-b.scope"\n[[app]]\nid="b"\naction="deny"\n', "duplicate")


class AppIdTests(unittest.TestCase):
    def test_known_values(self):
        import hashlib
        for path in ("/usr/bin/7z.exe", "/home/u/My Apps/Notepad++.exe", "/home/u/\u30e1\u30e2\u5e33/\u30e1\u30e2\u5e33.exe", "/x/a b/My App (x86).EXE"):
            aid = fp.app_id_for_path(path)
            base = path.rsplit("/", 1)[-1]
            self.assertTrue(aid.endswith("-" + hashlib.sha256(path.encode("utf-8")).hexdigest()[:16]), (path, aid))
            fp.validate_app_id(aid)
            self.assertLessEqual(len(aid), 48)
        self.assertEqual(fp.app_id_for_path("/usr/bin/7z.exe"), "7z-exe-" + hashlib.sha256(b"/usr/bin/7z.exe").hexdigest()[:16])

    def test_unicode_spaces_and_odd_names(self):
        cases = {
            "/home/u/My Apps/Notepad++.exe": "notepad-exe-",
            "/home/u/\u30e1\u30e2\u5e33/\u30e1\u30e2\u5e33.exe": "exe-",           # non-ASCII letters are dropped -> 'exe'
            "/x/\u00c9diteur de texte.exe": "diteur-de-texte-exe-",
            "/x/UPPER Case.EXE": "upper-case-exe-",
            "/x/___": "app-___-",
            "/x/-abc.exe": "abc-exe-",
            "/x/.exe": "exe-",
            "/x/" + "A" * 100 + ".exe": "a" * 31 + "-",
            "/x/tab\there.exe": "tab-here-exe-",
            '/x/quote".exe': "quote-exe-",
            "/x/semi;colon$().exe": "semi-colon-exe-",
            "/x/under_score.exe": "under_score-exe-",
        }
        for path, prefix in cases.items():
            aid = fp.app_id_for_path(path)
            with self.subTest(path=path):
                self.assertTrue(aid.startswith(prefix), (aid, prefix))
                self.assertRegex(aid, r"\A[a-z0-9][a-z0-9_-]{0,30}-[0-9a-f]{16}\Z")
                fp.validate_app_id(aid)                                   # the policy whitelist accepts every generated id
                pol(f'[[app]]\nid = "{aid}"\naction = "deny"\n')          # ... and a policy can use it

    def test_long_name_starting_with_underscore_stays_within_48(self):
        for path in ("/x/" + "_" * 45 + ".exe", "/x/_" + "a" * 50, "/x/" + "_" * 39):
            aid = fp.app_id_for_path(path)
            self.assertLessEqual(len(aid), 48, aid)
            fp.validate_app_id(aid)

    def test_same_basename_different_paths_differ_and_stable(self):
        a, b = fp.app_id_for_path("/opt/a/app.exe"), fp.app_id_for_path("/opt/b/app.exe")
        self.assertNotEqual(a, b)
        self.assertEqual(a.split("-")[0], b.split("-")[0])
        self.assertEqual(a, fp.app_id_for_path("/opt/a/app.exe"))
        self.assertNotEqual(fp.app_id_for_path("/opt/a/App.exe"), a)       # the full path is hashed as given (case-sensitive)

    def test_unit_and_scope_paths(self):
        path = "/home/u/My Apps/Notepad++.exe"
        aid = fp.app_id_for_path(path)
        self.assertEqual(fp.app_unit_for_path(path), "app-" + aid)
        self.assertEqual(fp.app_scope_cgroup(path), f"wcos.slice/app-{aid}.scope")
        self.assertEqual(fp.app_scope_cgroup(path, USER_BASE), f"{USER_BASE}/app-{aid}.scope")
        with self.assertRaises(fp.PolicyError):
            fp.app_scope_cgroup(path, "../wcos.slice")

    def test_invalid_paths(self):
        for bad in ("", None, 5):
            with self.assertRaises(fp.PolicyError):
                fp.app_id_for_path(bad)
        with self.assertRaises(fp.PolicyError):
            fp.app_id_for_path("/x/a\x00b")

    def test_cli(self):
        rc, out, err = CliTests.run_cli(self, "app-id", "/home/u/My Apps/Notepad++.exe")
        self.assertEqual(rc, 0, err)
        aid = fp.app_id_for_path("/home/u/My Apps/Notepad++.exe")
        self.assertEqual(out, f"id={aid}\nunit=app-{aid}\nscope_unit=app-{aid}.scope\ncgroup=wcos.slice/app-{aid}.scope\nlevel=2\n")
        rc, out, err = CliTests.run_cli(self, "--json", "app-id", "/x/\u30e1\u30e2\u5e33.exe", "--cgroup-base", USER_BASE)
        self.assertEqual(rc, 0, err)
        doc = json.loads(out)
        self.assertEqual((doc["cgroup"], doc["level"]), (f"{USER_BASE}/app-{doc['id']}.scope", 5))
        rc, out, err = CliTests.run_cli(self, "app-id", "/x/a.exe", "--cgroup-base", "user.slice/user-abc.slice/wcos.slice")
        self.assertEqual(rc, 2)
        self.assertIn("bad-cgroup-base", err)

    def test_generated_ids_usable_in_policy_and_ruleset(self):
        aid = fp.app_id_for_path("/home/u/\u30e1\u30e2 \u5e33/App Name.exe")
        p = pol(f'cgroup_placeholder = 0\n'.replace("cgroup_placeholder = 0\n", "") + f'[[app]]\nid = "{aid}"\naction = "deny"\n')
        s, _ = fw.generate(p)
        self.assertIn(f'socket cgroupv2 level 2 "wcos.slice/app-{aid}.scope"', s)
        fw.lint_script(s)


class FallbackTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="wcos-fw-fb-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def run_cli(self, *args):
        return CliTests.run_cli(self, *args)

    def test_fallback_golden(self):
        s = fw.fallback_script()
        path = os.path.join(GOLDEN, "fallback.nft")
        if os.environ.get("WCOS_FW_UPDATE_GOLDEN") == "1":
            with open(path, "w") as f:
                f.write(s)
        self.assertEqual(s, rd(path).decode())
        rc, out, _ = self.run_cli("generate-fallback")
        self.assertEqual((rc, out), (0, s))
        # inbound default deny, loopback + established/related allowed, outbound allow, counters, rate-limited log, no app rules
        self.assertIn("hook input priority 0; policy drop;", s)
        self.assertIn("hook output priority 0; policy accept;", s)
        for t in ("in:loopback", "in:established", "in:log-drop", "in:default-drop", "out:loopback", "out:default-allow"):
            self.assertIn(f'comment "{t}"', s)
        self.assertNotIn("app-", s.split("chain output")[1])                  # no per-app rules
        self.assertIn('socket cgroupv2 level 2 "wcos.slice/wineserver.scope"', s)   # wineserver stays denied in the fallback
        self.assertNotIn("reject", s.split("chain input")[1].split("chain output")[0])
        rules = [l for l in s.split("\n") if l.startswith("\t\t") and "type filter" not in l]
        self.assertTrue(all(re.search(r"(^|\s)counter\b", l) for l in rules))
        self.assertEqual(set(re.findall(r"table (\w+ \w+)", s)), {"inet wcos_fw"})
        fw.lint_script(s)

    def _apply_with_fake(self, *args):
        fake = FakeNft()
        orig = fw.Nft
        fw.Nft = lambda binary=None: fake
        try:
            rc, out, err = self.run_cli("--state-dir", self.d, *args)
        finally:
            fw.Nft = orig
        return rc, out, err, fake

    def test_missing_policy_without_flag_still_exits_2(self):
        rc, out, err, fake = self._apply_with_fake("apply", os.path.join(self.d, "missing.toml"))
        self.assertEqual(rc, 2)
        self.assertEqual(fake.log, [])
        self.assertIsNone(fake.table)

    def test_missing_policy_with_flag_loads_fallback_exit_3(self):
        rc, out, err, fake = self._apply_with_fake("apply", "--fallback-on-error", os.path.join(self.d, "missing.toml"))
        self.assertEqual(rc, 3, err)
        self.assertIn("WARNING: FALLBACK firewall loaded (policy missing:", err)
        self.assertIn("fallback applied", out)
        self.assertIn("in:default-drop", fake.table)
        self.assertNotIn("socket cgroupv2", fake.table)

    def test_invalid_policy_with_flag_loads_fallback_exit_3(self):
        for name, text in (("bad.toml", BASE + '[[app]]\nid="a b"\naction="allow"\n'), ("garbage.toml", "not toml ["),
                           ("empty.toml", ""), ("nover.toml", '[outbound]\ndefault = "allow"\n')):
            p = os.path.join(self.d, name)
            with open(p, "w") as f:
                f.write(text)
            rc, out, err, fake = self._apply_with_fake("--json", "apply", "--fallback-on-error", p)
            self.assertEqual(rc, 3, (name, err))
            self.assertIn("policy invalid:", err)
            self.assertTrue(json.loads(out)["fallback"])
            self.assertIn("in:default-drop", fake.table)

    def test_directory_as_policy_is_invalid(self):
        rc, out, err, fake = self._apply_with_fake("apply", "--fallback-on-error", self.d)
        self.assertEqual(rc, 3)
        self.assertIn("policy invalid:", err)

    def test_valid_policy_with_flag_applies_normally(self):
        rc, out, err, fake = self._apply_with_fake("apply", "--fallback-on-error", os.path.join(EXAMPLES, "default-allow.toml"))
        self.assertEqual(rc, 0, err)
        self.assertNotIn("FALLBACK", err)
        self.assertIn("out:default-allow", fake.table)                        # app rules are skipped: their cgroups do not exist here
        self.assertIn("icmpv6-nd", fake.table)                              # the example policy, not the fallback (which has no nd/dhcp rules)

    def test_apply_fallback_subcommand(self):
        rc, out, err, fake = self._apply_with_fake("apply-fallback")
        self.assertEqual(rc, 0, err)
        self.assertIn("FALLBACK firewall loaded", err)
        self.assertIn("in:default-drop", fake.table)

    def test_fallback_apply_failure_exits_1_and_keeps_previous(self):
        fake = FakeNft()
        before = fake.table
        self.assertIsNone(before)                                   # boot: no table loaded yet
        fake.apply_rc = 1
        orig = fw.Nft
        fw.Nft = lambda binary=None: fake
        try:
            rc, out, err = self.run_cli("--state-dir", self.d, "apply", "--fallback-on-error", os.path.join(self.d, "missing.toml"))
        finally:
            fw.Nft = orig
        self.assertEqual(rc, 1)
        self.assertEqual(fake.table, before)

    def test_fallback_only_touches_our_table(self):
        rc, out, err, fake = self._apply_with_fake("apply", "--fallback-on-error", os.path.join(self.d, "missing.toml"))
        for _, script in fake.log:
            self.assertEqual(set(re.findall(r"table (\w+ \w+)", script)), {"inet wcos_fw"})
        self.assertEqual(fake.foreign, "table inet other {\n}\n")


class WineserverAndUnlistedTests(unittest.TestCase):
    """[wineserver] network (default deny) and unlisted_apps (default allow)."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="wcos-fw-cg-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.state = tempfile.mkdtemp(prefix="wcos-fw-st-")
        self.addCleanup(shutil.rmtree, self.state, True)

    def mk(self, *rels):
        for r in rels:
            os.makedirs(os.path.join(self.root, r), exist_ok=True)

    def test_defaults(self):
        p = pol()
        self.assertEqual(p.wineserver_network, "deny")
        self.assertEqual(p.unlisted_apps, "allow")

    def test_pure_generation_order_and_levels(self):
        s, _ = fw.generate(pol('[[app]]\nid="a"\naction="allow"\n'))
        out = s.split("chain output")[1]
        i_ws = out.index('level 2 "wcos.slice/wineserver.scope" counter reject')
        i_app = out.index('"wcos.slice/app-a.scope"')
        i_un = out.index('socket cgroupv2 level 1 "wcos.slice" counter accept comment "out:slice:unlisted:allow"')
        i_def = out.index('"out:default-allow"')
        self.assertTrue(i_ws < i_app < i_un < i_def, out)
        self.assertIn('log prefix "WCOS-FW-OUT-DENY wineserver "', out)

    def test_user_manager_base_levels(self):
        base = "user.slice/user-1000.slice/user@1000.service/wcos.slice"
        s, _ = fw.generate(fp.parse_policy(f'version = 1\ncgroup_base = "{base}"\n[outbound]\ndefault = "allow"\n'.encode()))
        self.assertIn(f'socket cgroupv2 level 5 "{base}/wineserver.scope" counter reject', s)
        self.assertIn(f'socket cgroupv2 level 4 "{base}" counter accept comment "out:slice:unlisted:allow"', s)

    def test_unlisted_deny_and_wineserver_allow(self):
        s, _ = fw.generate(fp.parse_policy(b'version = 1\nunlisted_apps = "deny"\n[outbound]\ndefault = "allow"\n[wineserver]\nnetwork = "allow"\n'))
        self.assertNotIn("wineserver", s)
        self.assertIn('socket cgroupv2 level 1 "wcos.slice" limit rate 5/second burst 10 packets counter log prefix "WCOS-FW-OUT-DENY unlisted " comment "out:slice:unlisted:deny:log"', s)
        self.assertIn('socket cgroupv2 level 1 "wcos.slice" counter reject with icmpx type admin-prohibited comment "out:slice:unlisted:deny"', s)
        s, _ = fw.generate(fp.parse_policy(b'version = 1\nunlisted_apps = "deny"\n[outbound]\ndefault = "allow"\ndeny_mode = "drop"\n'))
        self.assertIn('level 1 "wcos.slice" counter drop comment "out:slice:unlisted:deny"', s)
        self.assertIn('level 2 "wcos.slice/wineserver.scope" counter drop comment "out:wineserver:deny"', s)

    def test_bad_values_rejected(self):
        for v in ('"Allow"', '"block"', "true", "1"):
            rejects(self, f'version = 1\nunlisted_apps = {v}\n[outbound]\ndefault = "allow"\n', "bad-value")
            rejects(self, BASE + f'[wineserver]\nnetwork = {v}\n', "bad-value")
        rejects(self, BASE + '[wineserver]\nnetwork = "deny"\nfoo = 1\n', "unknown-key")
        rejects(self, BASE + 'wineserver = 3\n', "unknown-key")   # top-level non-table key: unknown before type check

    def test_apps_cannot_target_wineserver_scopes(self):
        for cg in ("wcos.slice/wineserver.scope", "wcos.slice/wineserver-1000.scope", "wcos.slice/wineserver-0.scope"):
            rejects(self, BASE + f'[[app]]\nid = "sneaky"\naction = "allow"\ncgroup = "{cg}"\n', "reserved-cgroup")
        pol('[[app]]\nid = "ok"\naction = "allow"\ncgroup = "wcos.slice/wineserver-abc.scope"\n')   # not a uid form: not reserved

    def test_discovery_only_existing_scopes(self):
        self.assertEqual(fw.discover_wineserver_scopes(self.root, "wcos.slice"), [])
        self.mk("wcos.slice/wineserver.scope", "wcos.slice/wineserver-1000.scope", "wcos.slice/wineserver-0.scope",
                "wcos.slice/wineserver-abc.scope", "wcos.slice/wineserver-.scope", "wcos.slice/wineserverx.scope",
                "wcos.slice/app-x.scope", "wcos.slice/wineserver-1000.service")
        with open(os.path.join(self.root, "wcos.slice/wineserver-7.scope"), "w") as f:
            f.write("")                                                   # a file, not a directory: ignored
        self.assertEqual(fw.discover_wineserver_scopes(self.root, "wcos.slice"),
                         ["wcos.slice/wineserver.scope", "wcos.slice/wineserver-0.scope", "wcos.slice/wineserver-1000.scope"])

    def test_generate_for_root(self):
        p = pol()
        s, skipped, scopes, slice_exists = fw.generate_for_root(p, self.root)
        self.assertEqual((scopes, slice_exists), ([], False))
        self.assertNotIn("wineserver", s)
        self.assertNotIn("out:slice:unlisted", s)
        self.mk("wcos.slice/wineserver-1000.scope")
        s, skipped, scopes, slice_exists = fw.generate_for_root(p, self.root)
        self.assertEqual((scopes, slice_exists), (["wcos.slice/wineserver-1000.scope"], True))
        self.assertIn('level 2 "wcos.slice/wineserver-1000.scope" counter reject', s)
        self.assertIn('log prefix "WCOS-FW-OUT-DENY wineserver-1000 "', s)
        self.assertNotIn('"wcos.slice/wineserver.scope"', s)
        self.assertIn("out:slice:unlisted:allow", s)
        fw.lint_script(s)

    def _cli(self, fake, *args):
        orig = fw.Nft
        fw.Nft = lambda binary=None: fake
        try:
            return CliTests.run_cli(self, "--cgroup-root", self.root, "--state-dir", self.state, *args)
        finally:
            fw.Nft = orig

    def test_cli_apply_loads_existing_wineserver_scopes(self):
        self.mk("wcos.slice/wineserver.scope", "wcos.slice/wineserver-1001.scope")
        rc, out, err = self._cli(FakeNft(), "apply", os.path.join(EXAMPLES, "default-allow.toml"))
        self.assertEqual(rc, 0, err)

    def test_cli_warns_when_no_wineserver_scope_exists(self):
        rc, out, err = self._cli(FakeNft(), "apply", os.path.join(EXAMPLES, "default-allow.toml"))
        self.assertEqual(rc, 0, err)
        self.assertIn("no wineserver scope exists", err)
        self.assertIn("unlisted_apps slice rule not loaded", err)

    # launcher contract: wcos_fw --cgroup-root R --json apply POLICY -> rc 0 and JSON with skipped_apps
    def test_launcher_json_contract_skipped_apps(self):
        aid = fp.app_id_for_path("/opt/apps/My App.exe")
        other = fp.app_id_for_path("/opt/apps/other.exe")
        self.mk(f"wcos.slice/app-{aid}.scope", "wcos.slice/wineserver.scope")
        policy = os.path.join(self.state, "firewall.toml")
        with open(policy, "w") as f:
            f.write(f'version = 1\n[outbound]\ndefault = "allow"\n[[app]]\nid = "{aid}"\naction = "deny"\n[[app]]\nid = "{other}"\naction = "deny"\n')
        rc, out, err = self._cli(FakeNft(), "--json", "apply", policy)
        self.assertEqual(rc, 0, err)
        doc = json.loads(out)
        self.assertIs(doc["applied"], True)
        self.assertIsInstance(doc["skipped_apps"], list)
        self.assertEqual(doc["skipped_apps"], [{"id": other, "cgroup": f"wcos.slice/app-{other}.scope"}])
        for e in doc["skipped_apps"]:
            self.assertEqual(set(e), {"id", "cgroup"})
            self.assertIsInstance(e["id"], str)
            self.assertIsInstance(e["cgroup"], str)
        # the launcher's own check: its cgroup / id must not appear in any skipped entry
        mine = f"wcos.slice/app-{aid}.scope"
        self.assertFalse(any(mine in str(x) or aid in str(x) for x in doc["skipped_apps"]))
        self.assertEqual(doc["wineserver_scopes"], ["wcos.slice/wineserver.scope"])
        # nothing skipped -> empty list, still present
        os.makedirs(os.path.join(self.root, f"wcos.slice/app-{other}.scope"))
        rc, out, err = self._cli(FakeNft(), "--json", "apply", policy)
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["skipped_apps"], [])

    def test_launcher_json_skipped_when_scope_missing(self):
        aid = fp.app_id_for_path("/opt/apps/My App.exe")
        policy = os.path.join(self.state, "firewall.toml")
        with open(policy, "w") as f:
            f.write(f'version = 1\n[outbound]\ndefault = "allow"\n[[app]]\nid = "{aid}"\naction = "allow"\n')
        rc, out, err = self._cli(FakeNft(), "--json", "apply", policy)
        self.assertEqual(rc, 0, err)
        skipped = json.loads(out)["skipped_apps"]
        mine = f"wcos.slice/app-{aid}.scope"
        self.assertTrue(any(mine in str(x) or aid in str(x) for x in skipped))   # launcher blocks the start


class UnlistedFollowsOutboundDefaultTests(unittest.TestCase):
    """unlisted_apps unset follows outbound.default; an explicit value overrides. A deny default must never be
    silently undone by a level-1 wcos.slice accept that precedes it."""

    @staticmethod
    def gen(default, unlisted=None, mode=None):
        t = "version = 1\n"
        if unlisted:
            t += f'unlisted_apps = "{unlisted}"\n'
        t += f'[outbound]\ndefault = "{default}"\n'
        if mode:
            t += f'deny_mode = "{mode}"\n'
        t += '[[app]]\nid = "a"\naction = "allow"\n'
        p = fp.parse_policy(t.encode())
        s, _ = fw.generate(p)
        return p, s.split("chain output")[1]

    L1 = 'socket cgroupv2 level 1 "wcos.slice"'
    REJECT = "reject with icmpx type admin-prohibited"

    def test_unset_allow_follows_allow(self):
        p, out = self.gen("allow")
        self.assertEqual(p.unlisted_apps, "allow")
        self.assertIn(self.L1 + ' counter accept comment "out:slice:unlisted:allow"', out)
        self.assertNotIn("unlisted:deny", out)
        self.assertLess(out.index("out:slice:unlisted:allow"), out.index("out:default-allow"))

    def test_unset_deny_follows_deny_reject_and_drop(self):
        for mode, verdict in ((None, self.REJECT), ("reject", self.REJECT), ("drop", "drop")):
            p, out = self.gen("deny", mode=mode)
            self.assertEqual(p.unlisted_apps, "deny")
            self.assertIn(f'{self.L1} counter {verdict} comment "out:slice:unlisted:deny"', out)
            self.assertNotIn("unlisted:allow", out)
            # no level-1 wcos.slice accept anywhere, in particular none before the default deny
            self.assertNotIn(self.L1 + " counter accept", out)
            # order: explicit app allow, then unlisted deny, then default deny
            self.assertLess(out.index('"out:app:a:allow"'), out.index('"out:slice:unlisted:deny"'))
            self.assertLess(out.index('"out:slice:unlisted:deny"'), out.index('"out:default-deny"'))

    def test_explicit_allow_under_deny_overrides(self):
        p, out = self.gen("deny", "allow")
        self.assertEqual(p.unlisted_apps, "allow")
        i_un = out.index(self.L1 + ' counter accept comment "out:slice:unlisted:allow"')
        self.assertLess(i_un, out.index('"out:default-deny"'))
        self.assertNotIn("unlisted:deny", out)

    def test_explicit_deny_under_allow_overrides(self):
        for mode, verdict in ((None, self.REJECT), ("drop", "drop")):
            p, out = self.gen("allow", "deny", mode)
            self.assertEqual(p.unlisted_apps, "deny")
            self.assertIn(f'{self.L1} counter {verdict} comment "out:slice:unlisted:deny"', out)
            self.assertNotIn("unlisted:allow", out)
            self.assertLess(out.index('"out:slice:unlisted:deny"'), out.index('"out:default-allow"'))

    def test_unset_and_explicit_same_as_default_are_identical(self):
        for d in ("allow", "deny"):
            self.assertEqual(self.gen(d)[1], self.gen(d, d)[1])

    def test_direct_policy_construction(self):
        self.assertEqual(fp.Policy(outbound_default="deny").unlisted_apps, "deny")
        self.assertEqual(fp.Policy(outbound_default="allow").unlisted_apps, "allow")
        self.assertEqual(fp.Policy(outbound_default="deny", unlisted_apps="allow").unlisted_apps, "allow")
        self.assertEqual(fw.fallback_policy().unlisted_apps, "allow")

    def test_fallback_unchanged(self):
        s, _ = fw.generate(fw.fallback_policy())
        self.assertIn("out:slice:unlisted:allow", s)

    def test_invalid_explicit_rejected_unset_accepted(self):
        rejects(self, 'version = 1\nunlisted_apps = "maybe"\n[outbound]\ndefault = "deny"\n', "bad-value")
        rejects(self, 'version = 1\nunlisted_apps = 0\n[outbound]\ndefault = "deny"\n', "bad-value")
        fp.parse_policy(b'version = 1\n[outbound]\ndefault = "deny"\n')

    def test_generated_deny_script_passes_lint(self):
        s, _ = fw.generate(fp.parse_policy(b'version = 1\n[outbound]\ndefault = "deny"\n'))
        fw.lint_script(s)


class BootOnlyFallbackUnitTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="wcos-fw-fb2-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def run_with(self, fake, *args):
        orig = fw.Nft
        fw.Nft = lambda binary=None: fake
        try:
            return CliTests.run_cli(self, "--state-dir", self.d, *args)
        finally:
            fw.Nft = orig

    def loaded(self):
        fake = FakeNft()
        old, _ = fw.generate(pol('[[app]]\nid="old"\naction="deny"\n'))
        fake.table = old.split("delete table inet wcos_fw\n", 1)[1]
        return fake

    def test_table_loaded_and_bad_policy_keeps_table_exit_2(self):
        for name, text in (("missing", None), ("bad.toml", "not toml ["), ("empty.toml", "")):
            fake = self.loaded()
            before = fake.table
            p = os.path.join(self.d, name if text is not None else "does-not-exist.toml")
            if text is not None:
                with open(p, "w") as f:
                    f.write(text)
            rc, out, err = self.run_with(fake, "apply", "--fallback-on-error", p)
            self.assertEqual(rc, 2, (name, err))
            self.assertIn("keeping the current ruleset", err)
            self.assertNotIn("FALLBACK firewall loaded", err)
            self.assertEqual(fake.table, before)
            self.assertEqual([k for k, _ in fake.log if k == "apply"], [])
            self.assertEqual(out, "")

    def test_no_table_and_bad_policy_loads_fallback_exit_3(self):
        rc, out, err = self.run_with(FakeNft(), "apply", "--fallback-on-error", os.path.join(self.d, "missing.toml"))
        self.assertEqual(rc, 3, err)

    def test_cannot_read_ruleset_changes_nothing_exit_1(self):
        fake = self.loaded()
        before = fake.table
        fake.snapshot_fails = True
        rc, out, err = self.run_with(fake, "apply", "--fallback-on-error", os.path.join(self.d, "missing.toml"))
        self.assertEqual(rc, 1)
        self.assertIn("cannot tell whether", err)
        self.assertEqual(fake.table, before)

    def test_table_loaded_valid_policy_applies(self):
        fake = self.loaded()
        rc, out, err = self.run_with(fake, "apply", "--fallback-on-error", os.path.join(EXAMPLES, "default-allow.toml"))
        self.assertEqual(rc, 0, err)
        self.assertIn("icmpv6-nd", fake.table)


class AppId16HexTests(unittest.TestCase):
    def test_vectors(self):
        import hashlib
        for path in ("/usr/bin/7z.exe", "/home/u/My Apps/Notepad++.exe", "/opt/wcos/\u30e1\u30e2\u5e33.exe", "/opt/wcos/" + "_" * 45 + ".exe"):
            aid = fp.app_id_for_path(path)
            self.assertEqual(aid.rsplit("-", 1)[1], hashlib.sha256(path.encode("utf-8")).hexdigest()[:16])
            self.assertLessEqual(len(aid), 48)
            fp.validate_app_id(aid)
        self.assertTrue(fp.app_id_for_path("/opt/wcos/" + "_" * 45 + ".exe").startswith("app-" + "_" * 27 + "-"))
        self.assertEqual(fp.APP_ID_HASH_HEX, 16)
        self.assertEqual(fp.MAX_APP_ID_NAME_LEN, 31)


class Cgroup2DetectionTests(unittest.TestCase):
    """The nft cgroup checks run only when the cgroup root really is cgroup2; elsewhere they skip."""

    def test_real_cgroup2_mount_is_recognised(self):
        if not os.path.isdir("/sys/fs/cgroup"):
            self.skipTest("/sys/fs/cgroup missing")
        why = cgroup2_fs.cgroup2_problem("/sys/fs/cgroup")
        if cgroup2_fs.mount_fstype("/sys/fs/cgroup") != "cgroup2":
            self.assertIsNotNone(why)
            self.skipTest(why)
        self.assertIsNone(why)

    def test_plain_directory_is_not_cgroup2(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "a", "b"))
        why = cgroup2_fs.cgroup2_problem(d)
        self.assertIsNotNone(why)
        self.assertIn("not a cgroup2 filesystem", why)
        self.assertIsNotNone(cgroup2_fs.cgroup2_problem(os.path.join(d, "missing")))

    def test_hybrid_layout_is_not_cgroup2(self):
        # /proc/self/mounts view of a hybrid host: tmpfs at /sys/fs/cgroup, cgroup2 only at unified/
        m = tempfile.NamedTemporaryFile("w", delete=False)
        self.addCleanup(os.unlink, m.name)
        m.write("tmpfs /sys/fs/cgroup tmpfs rw 0 0\n"
                "cgroup /sys/fs/cgroup/cpu cgroup rw,cpu 0 0\n"
                "cgroup2 /sys/fs/cgroup/unified cgroup2 rw 0 0\n")
        m.close()
        self.assertEqual(cgroup2_fs.mount_fstype("/sys/fs/cgroup", m.name), "tmpfs")
        self.assertEqual(cgroup2_fs.mount_fstype("/sys/fs/cgroup/unified/x", m.name), "cgroup2")

    def _fake_root(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for n in ("a", "b", "c", "d", "e"):
            os.makedirs(os.path.join(d, n))
        return d

    def test_nft_syntax_check_skips_without_cgroup2(self):
        d = self._fake_root()
        old = os.environ.get("WCOS_TEST_CGROUP_ROOT")
        os.environ["WCOS_TEST_CGROUP_ROOT"] = d
        self.addCleanup(lambda: os.environ.__setitem__("WCOS_TEST_CGROUP_ROOT", old) if old is not None
                        else os.environ.pop("WCOS_TEST_CGROUP_ROOT", None))
        t = NftSyntaxTests("test_generated_rulesets_pass_nft_check")
        res = unittest.TestResult()
        t.run(res)
        self.assertEqual(res.failures + res.errors, [])
        if not NFT_BIN or unshare_works():
            self.skipTest("nft or unshare unavailable; the earlier skip applies")
        self.assertEqual(len(res.skipped), 1, res.skipped)
        self.assertIn("not a cgroup2 filesystem", res.skipped[0][1])

    def test_nft_syntax_check_runs_on_real_cgroup2(self):
        if cgroup2_fs.cgroup2_problem("/sys/fs/cgroup"):
            self.skipTest("host has no cgroup2 at /sys/fs/cgroup")
        saved = os.environ.pop("WCOS_TEST_CGROUP_ROOT", None)
        if saved is not None:
            self.addCleanup(os.environ.__setitem__, "WCOS_TEST_CGROUP_ROOT", saved)
        t = NftSyntaxTests("test_generated_rulesets_pass_nft_check")
        res = unittest.TestResult()
        t.run(res)
        # Host-independent: the syntax check may skip only for a missing nft/unshare or because the
        # 'socket cgroupv2' probe failed (which levels it probes depends on the rules it generates).
        if res.skipped:
            self.assertEqual(len(res.skipped), 1, res.skipped)
            reason = res.skipped[0][1]
            self.assertTrue("cannot compile 'socket cgroupv2'" in reason or "nft not installed" in reason
                            or "unshare" in reason or "not a cgroup2 filesystem" in reason
                            or "real cgroup dirs" in reason, "unexpected skip: " + reason)
            return
        self.assertEqual(res.failures + res.errors, [])
        if NFT_BIN and not unshare_works():
            self.assertEqual(res.skipped, [], "must not skip when the cgroup2 host compiles 'socket cgroupv2'")


    def _run_syntax(self):
        t = NftSyntaxTests("test_generated_rulesets_pass_nft_check")
        res = unittest.TestResult()
        t.run(res)
        return res

    def _need_nft(self):
        if not NFT_BIN or unshare_works() or cgroup2_fs.cgroup2_problem("/sys/fs/cgroup"):
            self.skipTest("nft, unshare or cgroup2 unavailable")
        if any(os.environ.get(k) for k in ("WCOS_TEST_NFT_PROBE_FAIL", "WCOS_TEST_NFT_LITERAL_FAIL")):
            self.skipTest("a forced-probe variable is already set in the environment")

    def test_forced_probe_failure_skips(self):
        self._need_nft()
        with mock_env("WCOS_TEST_NFT_PROBE_FAIL", "1"):
            res = self._run_syntax()
            t = NetnsTests("test_real_kernel_in_user_net_namespace")
            res2 = unittest.TestResult()
            t.run(res2)
        self.assertEqual(res.failures + res.errors, [])
        self.assertEqual(len(res.skipped), 1, res.skipped)
        self.assertIn("host nft/kernel cannot compile 'socket cgroupv2' (probe:", res.skipped[0][1])
        self.assertEqual(res2.failures + res2.errors, [])
        self.assertEqual(len(res2.skipped), 1, res2.skipped)

    def test_level3_and_unprobed_levels_skip_when_probe_fails(self):
        self._need_nft()
        l1 = cgroup2_fs.level1_dirs("/sys/fs/cgroup")
        self.assertTrue(l1)
        with mock_env("WCOS_TEST_NFT_PROBE_FAIL", "1"):
            # Even when a literal is at depth 3 (e.g. su - user session scope) or an unprobed depth,
            # every probed level failing must return "skip", never a false "fail".
            dec, text = cgroup2_fs.probe(NFT_BIN, [(1, l1[0]), (3, "user.slice/user-1000.slice/session-c1.scope")],
                                         "/sys/fs/cgroup")
            self.assertEqual(dec, "skip", text)
            dec2, text2 = cgroup2_fs.probe(NFT_BIN, [(1, l1[0]), (9, "a/b/c/d/e/f/g/h/i")], "/sys/fs/cgroup")
            self.assertEqual(dec2, "skip", text2)

    def test_level_dirs_finds_arbitrary_depth(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "user.slice", "user-1000.slice", "session-c13.scope"))
            self.assertEqual(cgroup2_fs.level_dirs(1, tmp), ["user.slice"])
            self.assertEqual(cgroup2_fs.level_dirs(2, tmp), ["user.slice/user-1000.slice"])
            self.assertEqual(cgroup2_fs.level_dirs(3, tmp), ["user.slice/user-1000.slice/session-c13.scope"])
            self.assertEqual(cgroup2_fs.level_dirs(4, tmp), [])

    def test_forced_control_failure_does_not_skip(self):
        self._need_nft()
        with mock_env("WCOS_TEST_NFT_PROBE_FAIL", "control"):
            decision, text = cgroup2_fs.probe(NFT_BIN, [], "/sys/fs/cgroup")
            res = self._run_syntax()
        self.assertEqual(decision, "run")
        self.assertIn("not skipping", text)
        self.assertEqual(res.skipped, [], "a broken control rule must not cause a skip")

    def test_literal_path_failure_fails_not_skips(self):
        if not NFT_BIN or unshare_works() or cgroup2_fs.cgroup2_problem("/sys/fs/cgroup"):
            self.skipTest("nft, unshare or cgroup2 unavailable")
        saved_fail = os.environ.pop("WCOS_TEST_NFT_PROBE_FAIL", None)
        if saved_fail is not None:
            self.addCleanup(os.environ.__setitem__, "WCOS_TEST_NFT_PROBE_FAIL", saved_fail)
        # Force the level probes to pass so this runs the literal-path FAIL logic on every host,
        # including one whose kernel cannot compile 'socket cgroupv2' (the test PC).
        with mock_env("WCOS_TEST_NFT_PROBE_PASS", "1"), mock_env("WCOS_TEST_NFT_LITERAL_FAIL", "1"):
            res = self._run_syntax()
        self.assertEqual(res.skipped, [])
        self.assertEqual(len(res.failures), 1, res.failures)
        self.assertIn("path or cgroup namespace problem", res.failures[0][1])


    def test_literal_path_failure_under_no_nft_socket_kernel(self):
        """Regression guard for 60910f7: on a kernel lacking CONFIG_NFT_SOCKET, bad-cgroup-path
        checks under WCOS_TEST_NFT_PROBE_PASS=1 must return 'fail', never masked by 'skip'."""
        orig = cgroup2_fs._nft_check
        def no_socket_nft_check(nft, rule):
            if "socket cgroupv2" in rule:
                return 1, "/dev/stdin:3:3-25: Error: Could not process rule: No such file or directory"
            return 0, ""
        saved_fail = os.environ.pop("WCOS_TEST_NFT_PROBE_FAIL", None)
        if saved_fail is not None:
            self.addCleanup(os.environ.__setitem__, "WCOS_TEST_NFT_PROBE_FAIL", saved_fail)
        cgroup2_fs._nft_check = no_socket_nft_check
        self.addCleanup(setattr, cgroup2_fs, "_nft_check", orig)
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "wcos.slice"))
            # Without PROBE_PASS, a kernel lacking nft socket support skips cleanly
            dec_skip, txt_skip = cgroup2_fs.probe("/usr/sbin/nft", [(1, "nonexistent.slice")], tmp)
            self.assertEqual(dec_skip, "skip", txt_skip)
            # With PROBE_PASS=1, a nonexistent cgroup path fails closed (not masked by skip)
            with mock_env("WCOS_TEST_NFT_PROBE_PASS", "1"):
                dec_fail, txt_fail = cgroup2_fs.probe("/usr/sbin/nft", [(1, "nonexistent.slice")], tmp)
                self.assertEqual(dec_fail, "fail", txt_fail)
                self.assertIn("path does not exist", txt_fail)

    def test_probe_passes_on_this_host_or_reports_skip(self):
        self._need_nft()
        decision, text = cgroup2_fs.probe(NFT_BIN, [], "/sys/fs/cgroup")
        self.assertIn(decision, ("run", "skip"))
        if decision == "run":
            self.assertEqual(text, "")


class _Env:
    def __init__(self, k, v):
        self.k, self.v = k, v

    def __enter__(self):
        self.old = os.environ.get(self.k)
        os.environ[self.k] = self.v

    def __exit__(self, *a):
        if self.old is None:
            os.environ.pop(self.k, None)
        else:
            os.environ[self.k] = self.old


mock_env = _Env



class TestFirewallHardeningAudit(unittest.TestCase):
    def test_rollback_rejects_symlink_indented_forbidden_foreign_table_and_oversized(self):
        fake_nft = FakeNft()
        prefix = f"add table {fw.TABLE}\ndelete table {fw.TABLE}\n"
        with tempfile.TemporaryDirectory(prefix="wcos-fw-rb-") as tmp:
            # 1. Symlinked previous.nft
            real_prev = os.path.join(tmp, "real.nft")
            with open(real_prev, "w", encoding="utf-8") as f:
                f.write(prefix)
            prev = os.path.join(tmp, "previous.nft")
            os.symlink(real_prev, prev)
            with self.assertRaisesRegex(fw.FirewallError, "symlink"):
                fw.rollback(fake_nft, tmp)
            os.unlink(prev)

            # 2. Indented forbidden statements (flush, destroy, include, define, rename, reset)
            for stmt in (
                "  flush ruleset",
                "\tdestroy table inet other",
                '  include "/etc/passwd"',
                "  define x = 1",
                "  rename chain inet wcos_fw input x",
                "  reset counters table inet wcos_fw",
            ):
                with open(prev, "w", encoding="utf-8") as f:
                    f.write(prefix + f"table {fw.TABLE} {{\n{stmt}\n}}\n")
                with self.assertRaisesRegex(fw.FirewallError, "statements outside our table", msg=stmt):
                    fw.rollback(fake_nft, tmp)

            # 3. Second table declaration in body
            with open(prev, "w", encoding="utf-8") as f:
                f.write(prefix + f"table {fw.TABLE} {{\n}}\ntable inet other_tbl {{\n}}\n")
            with self.assertRaisesRegex(fw.FirewallError, "more than one table"):
                fw.rollback(fake_nft, tmp)

            # 4. Oversized previous.nft
            with open(prev, "w", encoding="utf-8") as f:
                f.write(prefix + (" " * (fw.MAX_SNAPSHOT_BYTES + 16)))
            with self.assertRaisesRegex(fw.FirewallError, "size limit"):
                fw.rollback(fake_nft, tmp)

    def test_apply_unwritable_state_dir_fails_closed_before_touching_nft(self):
        fake_nft = FakeNft()
        pol = fp.parse_policy(b'version = 1\n[outbound]\ndefault = "allow"\n')
        script, _ = fw.generate(pol)
        with tempfile.TemporaryDirectory(prefix="wcos-fw-ro-") as tmp:
            # Put a regular file where state_dir expects a directory -> OSError on makedirs/mkstemp
            blocker = os.path.join(tmp, "not-a-dir")
            with open(blocker, "w", encoding="utf-8") as f:
                f.write("x")
            with self.assertRaisesRegex(fw.FirewallError, "cannot write state file"):
                fw.apply_script(fake_nft, script, blocker)
            # Live nft table must never have been touched
            self.assertEqual(fake_nft.n_apply, 0)
            self.assertIsNone(fake_nft.table)

    def test_wcos_app_isolation_wineserver_precedence_and_reserved_scope_rejection(self):
        # App attempting to target wineserver.scope or wineserver-1001.scope must be rejected
        for bad_cg in ("wcos.slice/wineserver.scope", "wcos.slice/wineserver-1001.scope"):
            raw = (
                'version = 1\n[outbound]\ndefault = "allow"\n'
                f'[[app]]\nid = "Sneaky"\naction = "allow"\ncgroup = "{bad_cg}"\n'
            ).lower().encode()
            with self.assertRaises(fp.PolicyError) as ctx:
                fp.parse_policy(raw)
            self.assertEqual(ctx.exception.code, "reserved-cgroup")

        # Generated ruleset must place wineserver deny BEFORE per-app allow, and unlisted slice deny AFTER per-app rules
        pol = fp.parse_policy(
            b'version = 1\n'
            b'unlisted_apps = "deny"\n'
            b'[outbound]\ndefault = "allow"\ndeny_mode = "reject"\n'
            b'[wineserver]\nnetwork = "deny"\n'
            b'[[app]]\nid = "allowedapp"\naction = "allow"\n'
            b'[[app]]\nid = "blockedapp"\naction = "deny"\n'
        )
        script, skipped = fw.generate(pol)
        self.assertEqual(skipped, [])
        tags = fw.expected_tags(script)
        ws_idx = tags.index("out:wineserver:deny")
        allow_idx = tags.index("out:app:allowedapp:allow")
        deny_idx = tags.index("out:app:blockedapp:deny")
        unlisted_idx = tags.index("out:slice:unlisted:deny")
        self.assertLess(ws_idx, allow_idx)
        self.assertLess(allow_idx, unlisted_idx)
        self.assertLess(deny_idx, unlisted_idx)

if __name__ == "__main__":
    unittest.main(verbosity=1)
