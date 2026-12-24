#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fuzz target: firewall policy parser + ruleset generator.

Every input goes through parse_policy; it must return a Policy or raise PolicyError, nothing else. Every
accepted policy must satisfy the schema rules (whitelisted ids and cgroup paths, ranges, no duplicates)
and generate() must then produce a script that passes the line-grammar lint, is deterministic, names only
our own table and carries a counter and a unique tag on every rule. Rejection must never depend on timing.
"""
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
FW = os.path.dirname(HERE)
SP_TESTS = os.path.join(os.path.dirname(os.path.dirname(FW)), "security", "scanner-proto", "tests")
if not os.path.isdir(SP_TESTS):
    SP_TESTS = os.path.join(os.path.dirname(FW), "scanner-proto", "tests")
sys.path.insert(0, FW)
sys.path.insert(0, SP_TESTS)
import fuzz_common as fc  # noqa: E402
import fw_policy as fp  # noqa: E402
import wcos_fw as fw  # noqa: E402

os.environ.setdefault("WCOS_FUZZ_ITERATIONS", "12000")


def rd(name):
    with open(os.path.join(FW, "examples", name), "rb") as f:
        return f.read()


EX_ALLOW, EX_DENY = rd("default-allow.toml"), rd("default-deny.toml")
HOSTILE = ['x" ; flush ruleset ; "', "a\\nb", "../..", "a/../b", "/abs", "a b", "A" * 300, "wcos.slice/app-x", "\u0430", "x;y", "x{y}", "$(id)", "ok-id"]
ODD = ["true", "false", "0", "1", "-1", "99999999999999999999", "1.5", '""', '"allow"', '"deny"', '"prompt"', "[]", "{}", '"x"']


def structured():
    out = []
    base = (b'version = 1\n[inbound]\nallow_icmpv6_nd = true\nallow_dhcp_client = false\n[outbound]\ndefault = "deny"\n'
            b'[logging]\nlog_drops = true\nrate_per_second = 5\nburst = 10\n')
    for h in HOSTILE:
        j = h.replace("\\", "\\\\").replace('"', '\\"')
        out.append(base + f'[[app]]\nid = "{j}"\naction = "allow"\n'.encode())
        out.append(base + f'[[app]]\nid = "a"\naction = "deny"\ncgroup = "{j}"\n'.encode())
    for key in ("version", "default", "deny_mode", "rate_per_second", "burst", "log_drops", "allow_icmpv6_nd", "action", "id", "cgroup"):
        for v in ODD:
            out.append(re.sub(rb"(?m)^(%s) = .*$" % key.encode(), lambda m: m.group(1) + b" = " + v.encode(), EX_ALLOW + b"\n"))
    out.append(base + b"".join(f'[[app]]\nid = "a{i}"\naction = "allow"\n'.encode() for i in range(300)))
    return out


SEEDS = [EX_ALLOW, EX_DENY, b"", b"version = 1", b"[[app]]", b"[outbound]\ndefault = 'allow'\nversion = 1\n"] + structured()
ID_RE, CG_RE = fp.ID_RE, fp.CG_COMPONENT_RE
LINE_OK = re.compile(r"[\t -~]*")


def check_policy(p):
    assert isinstance(p, fp.Policy)
    assert p.outbound_default in ("allow", "deny") and p.deny_mode in ("drop", "reject")
    assert type(p.allow_icmpv6_nd) is bool and type(p.allow_dhcp_client) is bool and type(p.log_drops) is bool
    assert type(p.log_rate) is int and 1 <= p.log_rate <= 1000 and type(p.log_burst) is int and 1 <= p.log_burst <= 10000
    assert len(p.apps) <= fp.MAX_APPS
    ids, cgs = set(), set()
    for a in p.apps:
        assert ID_RE.match(a.id) and a.action in fp.ACTIONS
        parts = a.cgroup.split("/")
        assert 1 <= len(parts) <= fp.MAX_CGROUP_DEPTH and len(a.cgroup) <= fp.MAX_CGROUP_LEN
        assert all(CG_RE.match(c) and c not in (".", "..") and ".." not in c for c in parts)
        assert a.level == len(parts)
        assert a.id not in ids and a.cgroup not in cgs
        ids.add(a.id)
        cgs.add(a.cgroup)


def check_script(p, s, existing):
    fw.lint_script(s)
    assert s == fw.generate(p, existing)[0], "generation is not deterministic"
    tags = fw.expected_tags(s)
    assert len(tags) == len(set(tags)), "duplicate rule tags"
    rules = [l for l in s.split("\n") if l.startswith("\t\t") and "type filter" not in l]
    assert len(tags) == len(rules)
    for l in rules:
        assert re.search(r"(^|\s)counter\b", l) and LINE_OK.fullmatch(l), l
    assert "policy drop;" in s.split("chain output")[0]
    assert set(re.findall(r"^(?:add |delete )?table (\w+ \w+)", s, re.M)) == {"inet wcos_fw"}
    for a in p.apps:
        present = (existing is None) or (a.cgroup in existing)
        assert (f'"{a.cgroup}"' in s) == present, a


def check_accepted(p):
    check_policy(p)
    s, skipped = fw.generate(p)
    assert skipped == []
    check_script(p, s, None)
    if p.apps:   # partial cgroup availability: skipped apps vanish, the rest stays valid
        keep = {a.cgroup for a in p.apps[::2]}
        s2, skipped2 = fw.generate(p, keep)
        assert len(skipped2) == len(p.apps) - len(keep)
        check_script(p, s2, keep)


STATS = {"accepted": 0, "rejected": 0, "synth_accepted": 0}


def synth(data: bytes) -> bytes:
    """Grammar-driven policy text so the accepted path is exercised heavily, with an occasional hostile value."""
    import random
    import zlib
    rnd = random.Random(zlib.crc32(data))
    def val(good, bad, p=0.12):
        return rnd.choice(bad) if rnd.random() < p else rnd.choice(good)
    t = f'version = {val(["1"], ["2", "0", "true"], 0.03)}\n'
    t += f'[inbound]\nallow_icmpv6_nd = {val(["true", "false"], ["1"], 0.03)}\nallow_dhcp_client = {val(["true", "false"], ["0"], 0.03)}\n'
    t += f'[outbound]\ndefault = {val(["\"allow\"", "\"deny\""], ["\"x\""], 0.03)}\n'
    t += f'[logging]\nlog_drops = {val(["true", "false"], ["2"], 0.03)}\nrate_per_second = {val(["1", "5", "1000"], ["0", "1001", "-3"], 0.05)}\nburst = {val(["1", "10", "10000"], ["0", "10001"], 0.05)}\n'
    for i in range(rnd.randint(0, 12)):
        ident = val([f"app{i}", f"x-{rnd.randint(0, 99)}", "a_b"], HOSTILE)
        cg = rnd.choice(["wcos.slice/app-" + ident, "system.slice/svc.service", "a/b/c", "x"]) if rnd.random() < 0.5 else None
        t += f'[[app]]\nid = {json_s(ident)}\naction = {val(["\"allow\"", "\"deny\"", "\"prompt\""], ["\"Allow\"", "\"\""], 0.05)}\n'
        if cg is not None:
            t += f'cgroup = {json_s(val([cg], HOSTILE, 0.1))}\n'
    return t.encode()


def json_s(x):
    import json
    return json.dumps(x)


def fuzz_one(data: bytes) -> None:
    t0 = time.monotonic()
    try:
        p = fp.parse_policy(data)
    except fp.PolicyError as e:
        assert e.code and isinstance(str(e), str)
        STATS["rejected"] += 1
    else:
        STATS["accepted"] += 1
        check_accepted(p)
    try:
        p = fp.parse_policy(synth(data))
    except fp.PolicyError:
        pass
    else:
        STATS["synth_accepted"] += 1
        check_accepted(p)
    assert time.monotonic() - t0 < 5, "policy took too long"


def atheris_entry(data: bytes) -> None:
    import random
    if not data:
        return
    rnd = random.Random(int.from_bytes(data[1:9], "little"))
    fuzz_one(fc.mutate(rnd, SEEDS[data[0] % len(SEEDS)]) if len(data) < 64 else data)


if __name__ == "__main__":
    rc = fc.run("fuzz_fw_policy", fuzz_one if "--atheris" not in sys.argv else atheris_entry, SEEDS,
                __doc__.strip().splitlines()[0])
    print(f"  coverage of the accepted path: {STATS}")
    sys.exit(rc)
