#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Real-kernel exercise of the firewall, run INSIDE a user+net namespace (unshare -rn) by test_firewall.py.

Uses the real nft binary and the host's cgroup2 hierarchy: the "app" under test is this very process
(its own cgroup), a second existing cgroup is the non-matching app. A veth pair to a peer namespace
makes real input traffic possible (loopback is exempt). Prints one 'STEP' line per verified fact and
'NETNS-PROBE-OK' at the end; any failed assertion exits non-zero.
"""
import json
import os
import select
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
FW = os.path.dirname(HERE)
sys.path.insert(0, FW)
import fw_policy as fp  # noqa: E402
import wcos_fw as fw  # noqa: E402

NFT = None
for cand in ("/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft"):
    if os.path.exists(cand):
        NFT = cand
        break


def step(msg):
    print("STEP " + msg, flush=True)


def sh(*args, check=True):
    r = subprocess.run(args, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise AssertionError(f"{args}: rc={r.returncode} {r.stderr.strip()}")
    return r


def peer_main():
    """Peer namespace: veth1 10.99.0.2/24, UDP echo on :5000, and sends one datagram on request."""
    os.unshare(os.CLONE_NEWNET)
    print("PEER-READY %d" % os.getpid(), flush=True)
    while sh("ip", "link", "show", "veth1", check=False).returncode != 0:
        time.sleep(0.05)
    sh("ip", "link", "set", "lo", "up")
    sh("ip", "addr", "add", "10.99.0.2/24", "dev", "veth1")
    sh("ip", "link", "set", "veth1", "up")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.99.0.2", 5000))
    print("PEER-UP", flush=True)
    for line in sys.stdin:
        cmd = line.strip()
        if cmd == "send":
            t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            t.bind(("10.99.0.2", 7000))
            t.sendto(b"unsolicited", ("10.99.0.1", 6000))
            print("PEER-SENT", flush=True)
        elif cmd == "echo":
            s.settimeout(3)
            try:
                data, addr = s.recvfrom(100)
                s.sendto(b"reply:" + data, addr)
                print("PEER-ECHOED", flush=True)
            except socket.timeout:
                print("PEER-ECHO-TIMEOUT", flush=True)
        elif cmd == "quit":
            return


def own_cgroup():
    for line in open("/proc/self/cgroup"):
        if line.startswith("0::"):
            return line.strip()[3:].strip("/")
    return None


def other_cgroup(mine):
    for name in sorted(os.listdir("/sys/fs/cgroup")):
        p = os.path.join("/sys/fs/cgroup", name)
        if os.path.isdir(p) and name != mine.split("/")[0]:
            try:
                fp.validate_cgroup_path(name)
                return name
            except fp.PolicyError:
                pass
    return None


def counters(nft):
    return {r["tag"]: r["packets"] for r in fw.status(nft)["rules"]}


def write_policy(d, name, text):
    p = os.path.join(d, name)
    with open(p, "w") as f:
        f.write(text)
    return p


def fwcli(state, *args):
    r = subprocess.run([sys.executable, os.path.join(FW, "wcos_fw.py"), "--nft", NFT, "--state-dir", state, *args], capture_output=True, text=True)
    return r


def policy_text(default, apps, nd=True):
    s = f'version = 1\n[inbound]\nallow_icmpv6_nd = {str(nd).lower()}\nallow_dhcp_client = true\n[outbound]\ndefault = "{default}"\n'
    for aid, action, cg in apps:
        s += f'[[app]]\nid = "{aid}"\naction = "{action}"\ncgroup = "{cg}"\n'
    return s


def udp_send(dst, port, payload=b"ping", timeout=1.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(payload, (dst, port))
        return s, None
    except OSError as e:
        s.close()
        return None, e.errno


def main():
    assert NFT, "nft not installed"
    sh("ip", "link", "set", "lo", "up")
    mine = own_cgroup()
    assert mine and os.path.isdir("/sys/fs/cgroup/" + mine), f"own cgroup {mine!r} not visible under /sys/fs/cgroup"
    fp.validate_cgroup_path(mine)
    other = other_cgroup(mine)
    assert other, "need a second existing cgroup below /sys/fs/cgroup as the non-matching app"
    step(f"own cgroup {mine!r} (level {len(mine.split('/'))}), second cgroup {other!r}")

    nft = fw.Nft(NFT)
    # a table we do not own: must survive everything below untouched
    foreign = "table inet other_tbl {\n\tchain c {\n\t\ttype filter hook output priority 0; policy accept;\n\t\tcounter comment \"foreign\"\n\t}\n}\n"
    r = subprocess.run([NFT, "-f", "-"], input=foreign, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    foreign_before = subprocess.run([NFT, "list", "table", "inet", "other_tbl"], capture_output=True, text=True).stdout

    # veth pair to a peer namespace
    peer = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--peer"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    pid = int(peer.stdout.readline().split()[1])
    sh("ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1")
    sh("ip", "link", "set", "veth1", "netns", str(pid))
    sh("ip", "addr", "add", "10.99.0.1/24", "dev", "veth0")
    sh("ip", "link", "set", "veth0", "up")
    assert peer.stdout.readline().strip() == "PEER-UP"
    step("veth0 10.99.0.1 <-> peer namespace veth1 10.99.0.2 up")

    state = tempfile.mkdtemp(prefix="wcos-fw-state-")
    pdir = tempfile.mkdtemp(prefix="wcos-fw-pol-")

    # ---- 1. default allow; this process's cgroup is DENIED, the other cgroup is allowed
    pa = write_policy(pdir, "a.toml", policy_text("allow", [("selfapp", "deny", mine), ("otherapp", "allow", other)]))
    r = fwcli(state, "validate", pa); assert r.returncode == 0, r.stderr
    r = fwcli(state, "check", pa); assert r.returncode == 0, "nft -c (real kernel) rejected: " + r.stderr
    step("nft -c -f accepted the generated ruleset (real kernel, cgroupv2 paths resolved)")
    r = fwcli(state, "apply", pa); assert r.returncode == 0, r.stderr
    step("apply OK: " + r.stdout.strip())
    s, err = udp_send("10.99.0.2", 5000)
    assert s is None and err == 1, f"denied app must get EPERM, got {err}"
    c = counters(nft)
    assert c["out:app:selfapp:deny"] >= 1 and c["out:app:selfapp:deny:log"] >= 1, c
    assert c["out:app:otherapp:allow"] == 0 and c["out:default-allow"] == 0, c
    step(f"cgroup MATCH: deny rule hit (packets={c['out:app:selfapp:deny']}), sendto -> EPERM; non-matching allow rule stayed 0")
    s, err = udp_send("127.0.0.1", 9)
    assert s is not None, err
    assert counters(nft)["out:loopback"] >= 1
    step("loopback exempt from the app deny rule (out:loopback counted, sendto OK)")
    if s: s.close()

    # ---- 2. flip: this cgroup allowed, the other denied -> match on allow, non-match on deny, ct established reply
    pb = write_policy(pdir, "b.toml", policy_text("allow", [("selfapp", "allow", mine), ("otherapp", "deny", other)]))
    r = fwcli(state, "apply", pb); assert r.returncode == 0, r.stderr
    c0 = counters(nft)
    assert "out:app:selfapp:deny" not in c0, c0
    base_allow = c0["out:app:selfapp:allow"]   # usually 0; a stray packet from this cgroup right after the reload is tolerated
    peer.stdin.write("echo\n"); peer.stdin.flush()
    s, err = udp_send("10.99.0.2", 5000, b"hello", timeout=3)
    assert s is not None, f"allowed app must be able to send, got errno {err}"
    try:
        data, _ = s.recvfrom(100)
    except socket.timeout:
        raise AssertionError("no reply from peer (established/related path broken?)")
    assert data == b"reply:hello"
    assert peer.stdout.readline().strip() == "PEER-ECHOED"
    c = counters(nft)
    assert c["out:app:selfapp:allow"] > base_allow and c["out:app:otherapp:deny"] == 0 and c["out:default-allow"] == 0, (base_allow, c)
    assert c["in:established"] >= 1, c
    step(f"allow rule matched (packets={c['out:app:selfapp:allow']}); deny rule of the OTHER cgroup stayed 0; reply accepted via ct state (in:established={c['in:established']})")
    s.close()

    # ---- 3. unsolicited inbound is dropped and counted/logged (veth: not exempt like loopback)
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("10.99.0.1", 6000))
    rx.settimeout(1.0)
    peer.stdin.write("send\n"); peer.stdin.flush()
    assert peer.stdout.readline().strip() == "PEER-SENT"
    try:
        rx.recvfrom(100)
        raise AssertionError("unsolicited inbound datagram was delivered")
    except socket.timeout:
        pass
    c = counters(nft)
    assert c["in:default-drop"] >= 1 and c["in:log-drop"] >= 1, c
    step(f"inbound default-deny: unsolicited UDP not delivered; in:default-drop={c['in:default-drop']} in:log-drop={c['in:log-drop']}")
    rx.close()

    # ---- 4. default deny, this cgroup not listed -> EPERM + default-deny counter
    pc = write_policy(pdir, "c.toml", policy_text("deny", [("otherapp", "allow", other)]))
    r = fwcli(state, "apply", pc); assert r.returncode == 0, r.stderr
    s, err = udp_send("10.99.0.2", 5000)
    assert s is None and err == 1, err
    c = counters(nft)
    assert c["out:default-deny"] >= 1 and c["out:app:otherapp:allow"] == 0, c
    step(f"outbound default=deny: unlisted cgroup gets EPERM, out:default-deny={c['out:default-deny']}")

    # ---- 5. status CLI reads counters via nft -j list ruleset
    r = fwcli(state, "--json", "status"); assert r.returncode == 0, r.stderr
    doc = json.loads(r.stdout)
    assert doc["present"] and {x["tag"] for x in doc["rules"]} >= {"in:default-drop", "out:default-deny"}
    step(f"status --json lists {len(doc['rules'])} rules with counters")

    # ---- 6. rollback restores the previous table (policy B's rules)
    r = fwcli(state, "rollback"); assert r.returncode == 0, r.stderr
    after = counters(nft)
    assert "out:app:selfapp:allow" in after and "out:default-deny" not in after, sorted(after)
    step("rollback CLI restored the previous table (policy B rules back, default-deny rules gone)")

    # ---- 7. failed apply is atomic: break nft -f after the check step; live table must be unchanged
    class NoCheck(fw.Nft):
        def check(self, script):
            return 0, ""
    bad, _ = fw.generate(fp.parse_policy(policy_text("allow", [("ghost", "deny", "wcos.slice/app-ghost-" + str(os.getpid()))]).encode()), wineserver_scopes=[], slice_exists=False)
    live_before = nft.table_text()
    try:
        fw.apply_script(NoCheck(NFT), bad, state)
        raise AssertionError("apply of a ruleset with a missing cgroup must fail")
    except fw.FirewallError as e:
        msg = str(e)
    assert "previous ruleset is unchanged" in msg, msg
    assert fw.same_ruleset(nft.table_text(), live_before), "table changed after a failed nft -f"
    step("failed 'nft -f' (missing cgroup) left the live table unchanged (same rules; counters may only have moved)")

    # ---- 8. verification failure after a successful nft -f is rolled back for real
    pd = fw.generate(fp.parse_policy(policy_text("allow", [("selfapp", "deny", mine)]).encode()), wineserver_scopes=[], slice_exists=False)[0]
    class LyingVerify(fw.Nft):
        def ruleset_json(self):
            d = super().ruleset_json()
            if getattr(self, "armed", False):
                d["nftables"] = [i for i in d["nftables"] if "rule" not in i]
            return d
    lv = LyingVerify(NFT)
    live_b = fw.status(nft)["rules"]
    tags_b = [x["tag"] for x in live_b]
    lv.armed = False
    orig_apply = lv.apply
    def arm_after_apply(script, _o=orig_apply):
        rc = _o(script)
        if "selfapp:deny" in script:
            lv.armed = True
        else:
            lv.armed = False
        return rc
    lv.apply = arm_after_apply
    try:
        fw.apply_script(lv, pd, state)
        raise AssertionError("verification failure must raise")
    except fw.FirewallError as e:
        assert "rolled back to the previous ruleset" in str(e), str(e)
    lv.armed = False
    assert [x["tag"] for x in fw.status(nft)["rules"]] == tags_b, "previous rules not restored"
    step("post-apply verification failure -> real rollback; live rules identical to the previous table")

    # ---- 8b. deny_mode: drop leaves a TCP connect hanging, reject fails it fast
    def tcp_connect(timeout):
        t0 = time.monotonic()
        c = socket.socket()
        c.settimeout(timeout)
        try:
            c.connect(("10.99.0.2", 5001))
            return "connected", time.monotonic() - t0
        except socket.timeout:
            return "timeout", time.monotonic() - t0
        except OSError as e:
            return f"errno {e.errno} ({e.strerror})", time.monotonic() - t0
        finally:
            c.close()
    pm = policy_text("allow", [("selfapp", "deny", mine)])
    pdrop = write_policy(pdir, "drop.toml", pm.replace('default = "allow"', 'default = "allow"\ndeny_mode = "drop"'))
    prej = write_policy(pdir, "reject.toml", pm)   # deny_mode omitted -> Security default "reject"
    r = fwcli(state, "apply", pdrop); assert r.returncode == 0, r.stderr
    res, dt = tcp_connect(0.7)
    assert res == "timeout", f"deny_mode=drop: connect should hang, got {res}"
    r = fwcli(state, "apply", prej); assert r.returncode == 0, r.stderr
    res, dt = tcp_connect(3)
    assert res.startswith("errno") and dt < 1.0, f"deny_mode=reject: connect should fail fast, got {res} after {dt:.2f}s"
    c = counters(nft)
    assert c["out:app:selfapp:deny"] >= 1, c
    step(f"deny_mode: drop -> TCP connect hangs (timeout); reject -> fails in {dt:.2f}s with {res}")

    # ---- 8c. fallback is boot-only: with a table loaded, a missing/invalid policy + --fallback-on-error keeps it, exit 2
    pm_missing = os.path.join(pdir, "does-not-exist.toml")
    pbad = write_policy(pdir, "invalid.toml", 'version = 1\n[outbound]\ndefault = "allow"\n[[app]]\nid = "a b"\naction = "deny"\n')
    r = fwcli(state, "apply", pm_missing); assert r.returncode == 2, (r.returncode, r.stderr)
    step("apply of a missing policy WITHOUT --fallback-on-error still exits 2 and changes nothing")
    r = fwcli(state, "apply", pb); assert r.returncode == 0, r.stderr
    live_before = nft.table_text()
    tags_before = sorted(counters(nft))
    for bad_pol, kind in ((pm_missing, "missing"), (pbad, "invalid")):
        r = fwcli(state, "apply", "--fallback-on-error", bad_pol)
        assert r.returncode == 2, (kind, r.returncode, r.stdout, r.stderr)
        assert f"policy {kind}:" in r.stderr and "keeping the current ruleset" in r.stderr, r.stderr
        assert fw.same_ruleset(nft.table_text(), live_before), f"{kind} policy changed the loaded table"
        assert sorted(counters(nft)) == tags_before
    step("table loaded + missing/invalid policy + --fallback-on-error: exit 2, warning, live table unchanged (fallback is boot-only)")

    # ---- 8d. boot: no table loaded -> fallback is loaded, exit 3
    r = fwcli(state, "remove"); assert r.returncode == 0, r.stderr
    assert not fw.status(nft)["present"]
    r = fwcli(state, "apply", "--fallback-on-error", pm_missing)
    assert r.returncode == 3, (r.returncode, r.stdout, r.stderr)
    assert "WARNING: FALLBACK firewall loaded (policy missing:" in r.stderr, r.stderr
    c = counters(nft)
    assert "in:default-drop" in c and "out:default-allow" in c and not any(t.startswith("out:app:") for t in c), sorted(c)
    step("no table loaded + missing policy + --fallback-on-error: exit 3, warning on stderr, live table = fallback (no per-app rules)")
    s, err = udp_send("10.99.0.2", 5000)
    assert s is not None, f"fallback: outbound must be allowed, got errno {err}"
    s.close()
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("10.99.0.1", 6000))
    rx.settimeout(1.0)
    d0 = counters(nft)["in:default-drop"]
    peer.stdin.write("send\n"); peer.stdin.flush()
    assert peer.stdout.readline().strip() == "PEER-SENT"
    try:
        rx.recvfrom(100)
        raise AssertionError("fallback: unsolicited inbound datagram was delivered")
    except socket.timeout:
        pass
    rx.close()
    c = counters(nft)
    assert c["out:default-allow"] >= 1 and c["in:default-drop"] > d0, c
    step(f"fallback baseline enforced: outbound UDP allowed (out:default-allow={c['out:default-allow']}), unsolicited inbound dropped (in:default-drop={c['in:default-drop']})")
    r = fwcli(state, "remove"); assert r.returncode == 0, r.stderr
    r = fwcli(state, "apply", "--fallback-on-error", pbad)
    assert r.returncode == 3 and "policy invalid:" in r.stderr, (r.returncode, r.stderr)
    assert not any(t.startswith("out:app:") for t in counters(nft))
    step("no table loaded + invalid policy + --fallback-on-error: exit 3, fallback loaded")
    r = fwcli(state, "apply", "--fallback-on-error", pb); assert r.returncode == 0, r.stderr
    assert "out:app:selfapp:allow" in counters(nft)
    step("valid policy + --fallback-on-error: exit 0, the policy itself is applied")
    r = fwcli(state, "apply-fallback"); assert r.returncode == 0, r.stderr
    assert not any(t.startswith("out:app:") for t in counters(nft))
    step("apply-fallback: exit 0, fallback loaded (explicit request, regardless of the loaded table)")

    # ---- 8e. wineserver deny + unlisted_apps, using this process's own cgroup as a stand-in scope
    base = mine.rsplit("/", 1)[0] if "/" in mine else None
    leaf = mine.rsplit("/", 1)[-1]
    if base is None or not base.endswith(".slice"):
        step(f"SKIP wineserver/unlisted: own cgroup parent {base!r} is not a '*.slice' cgroup, cannot stand in for <base>/wineserver.scope")
    else:
        pw = write_policy(pdir, "ws.toml", f'version = 1\ncgroup_base = "{base}"\nunlisted_apps = "allow"\n[outbound]\ndefault = "allow"\n'
                          f'[[app]]\nid = "otherapp"\naction = "allow"\ncgroup = "{other}"\n')
        # rename isn't possible; instead point the wineserver match at our own leaf by generating directly
        pol_ws = fp.parse_policy(pw and open(pw, "rb").read())
        scopes = [mine]   # stand-in for <base>/wineserver.scope: the match only cares about the path
        script, _, = fw.generate(pol_ws, fw.cgroup_checker("/sys/fs/cgroup"), scopes, True)
        fw.apply_script(fw.Nft(NFT), script, state)
        s, err = udp_send("10.99.0.2", 5000)
        assert s is None and err == 1, f"wineserver stand-in must be denied (EPERM), got {err}"
        c = counters(nft)
        deny_tags = [t for t in c if t.endswith(":deny") and "wineserver" not in t]
        step(f"wineserver stand-in scope {mine!r} denied: sendto -> EPERM; counters {({t: c[t] for t in c if c[t]})}")
        # unlisted deny: own cgroup matched by the level-of-base rule on <base>
        pd = write_policy(pdir, "unl.toml", f'version = 1\ncgroup_base = "{base}"\nunlisted_apps = "deny"\n[outbound]\ndefault = "allow"\n[wineserver]\nnetwork = "allow"\n')
        r = fwcli(state, "apply", pd); assert r.returncode == 0, (r.returncode, r.stderr)
        s, err = udp_send("10.99.0.2", 5000)
        c = counters(nft)
        assert s is None and err == 1, f"unlisted_apps=deny must deny a process in the slice, got {err}"
        assert c.get("out:slice:unlisted:deny", 0) >= 1, c
        step(f"unlisted_apps=deny: process in {base!r} with no app rule denied by the level-{len(base.split('/'))} slice rule (counter {c['out:slice:unlisted:deny']})")
        pa2 = write_policy(pdir, "unl2.toml", f'version = 1\ncgroup_base = "{base}"\nunlisted_apps = "deny"\n[outbound]\ndefault = "allow"\n[wineserver]\nnetwork = "allow"\n'
                           f'[[app]]\nid = "selfapp"\naction = "allow"\ncgroup = "{mine}"\n')
        r = fwcli(state, "apply", pa2); assert r.returncode == 0, (r.returncode, r.stderr)
        s, err = udp_send("10.99.0.2", 5000)
        assert s is not None, f"explicit app allow must win over unlisted_apps=deny, got errno {err}"
        s.close()
        c = counters(nft)
        assert c["out:app:selfapp:allow"] >= 1 and c.get("out:slice:unlisted:deny", 0) == 0, c
        step("unlisted_apps=deny: an explicit per-app allow placed before the slice rule still lets the app out")
    foreign_mid = subprocess.run([NFT, "list", "table", "inet", "other_tbl"], capture_output=True, text=True).stdout
    assert 'comment "foreign"' in foreign_mid
    step("foreign table inet other_tbl untouched by the fallback loads")

    # ---- 9. remove deletes only our table
    r = fwcli(state, "remove"); assert r.returncode == 0, r.stderr
    assert not fw.status(nft)["present"]
    foreign_after = subprocess.run([NFT, "list", "table", "inet", "other_tbl"], capture_output=True, text=True).stdout
    assert "table inet other_tbl" in foreign_after and 'comment "foreign"' in foreign_after
    step("remove deleted only inet wcos_fw; foreign table inet other_tbl still present")

    peer.stdin.write("quit\n"); peer.stdin.flush()
    peer.wait(timeout=5)
    print("NETNS-PROBE-OK", flush=True)


if __name__ == "__main__":
    if "--peer" in sys.argv:
        peer_main()
    else:
        main()
