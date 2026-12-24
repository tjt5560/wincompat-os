#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Regression tests for the quarantine/scanner review findings (symlink restore, id collision, fsync
ordering, scan-to-quarantine TOCTOU, untrusted metadata, fail-closed rule loading, store errors)."""
import contextlib
import errno
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SP = os.path.dirname(HERE)
sys.path.insert(0, SP)
import quarantine as qm  # noqa: E402
import wcos_scan as ws  # noqa: E402

CONTENT = b"WCOS-SYNTHETIC-" + b"MALWARE-" + b"MARKER-" + b"z" * 64


def rd(p, mode="rb"):
    with open(p, mode) as f:
        return f.read()


def wr(p, data):
    with open(p, "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)


class Env(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.d = self._t.name
        self.store = os.path.join(self.d, "store")
        self.f = os.path.join(self.d, "victim.bin")
        wr(self.f, CONTENT)

    def quarantined(self):
        return qm.quarantine_file(self.f, self.store, [{"engine": "t", "name": "x"}])

    def set_meta(self, qid, **changes):
        p = os.path.join(self.store, qid + ".json")
        m = json.loads(rd(p))
        m.update(changes)
        wr(p, json.dumps(m))


class RestoreSymlinks(Env):                                   # finding 1
    def test_planted_symlink_at_old_temp_name_is_not_followed(self):
        meta = self.quarantined()
        precious = os.path.join(self.d, "precious.txt")
        wr(precious, b"do not touch")
        os.symlink(precious, self.f + ".wcos-restore-tmp")
        qm.restore_file(self.store, meta["id"])
        self.assertEqual(rd(precious), b"do not touch")
        self.assertEqual(rd(self.f), CONTENT)

    def test_symlink_at_target_is_replaced_not_followed(self):
        meta = self.quarantined()
        precious = os.path.join(self.d, "precious.txt")
        wr(precious, b"do not touch")
        os.symlink(precious, self.f)
        qm.restore_file(self.store, meta["id"], overwrite=True)
        self.assertEqual(rd(precious), b"do not touch")
        self.assertFalse(os.path.islink(self.f))
        self.assertEqual(rd(self.f), CONTENT)

    def test_no_clobber_is_atomic(self):
        meta = self.quarantined()
        real = os.path.lexists
        calls = []

        def racy(p):          # the target "appears" right after the pre-check said it was free
            if p == self.f and not calls:
                calls.append(1)
                wr(self.f, b"user made this meanwhile")
                return False
            return real(p)
        with mock.patch("os.path.lexists", side_effect=racy):
            with self.assertRaises(qm.QuarantineError):
                qm.restore_file(self.store, meta["id"])
        self.assertEqual(rd(self.f), b"user made this meanwhile")
        self.assertEqual(len(qm.list_quarantine(self.store)), 1)
        self.assertEqual([n for n in os.listdir(self.d) if n.startswith(".wcos-restore-")], [])


class IdCollision(Env):                                       # finding 2
    def test_collision_never_touches_existing_item(self):
        first = self.quarantined()
        blob = os.path.join(self.store, first["id"] + ".qbin")
        before = (rd(blob), rd(os.path.join(self.store, first["id"] + ".json")))
        wr(self.f, b"second file " + CONTENT)
        ids = iter([first["id"], first["id"], "20990101000000-cafef00d"])
        with mock.patch.object(qm, "_new_id", side_effect=lambda: next(ids)):
            second = qm.quarantine_file(self.f, self.store, [])
        self.assertEqual(second["id"], "20990101000000-cafef00d")
        self.assertEqual((rd(blob), rd(os.path.join(self.store, first["id"] + ".json"))), before)
        self.assertEqual(len(qm.list_quarantine(self.store)), 2)

    def test_collision_on_record_only_is_also_skipped(self):
        first = self.quarantined()
        os.remove(os.path.join(self.store, first["id"] + ".qbin"))     # blob gone, record remains
        wr(self.f, CONTENT)
        ids = iter([first["id"], "20990101000000-cafef00d"])
        with mock.patch.object(qm, "_new_id", side_effect=lambda: next(ids)):
            qm.quarantine_file(self.f, self.store, [])
        self.assertTrue(os.path.exists(os.path.join(self.store, first["id"] + ".json")))

    def test_exhausted_ids_fail_without_deleting_anything(self):
        first = self.quarantined()
        wr(self.f, CONTENT)
        with mock.patch.object(qm, "_new_id", return_value=first["id"]):
            with self.assertRaises(qm.QuarantineError):
                qm.quarantine_file(self.f, self.store, [])
        self.assertTrue(os.path.exists(self.f))
        self.assertEqual(len(qm.list_quarantine(self.store)), 1)
        self.assertEqual(qm.restore_file(self.store, first["id"], dest=os.path.join(self.d, "back")), os.path.join(self.d, "back"))


class Durability(Env):                                        # finding 3
    def test_store_dir_fsynced_before_original_is_unlinked(self):
        events = []
        real_fsync_dir, real_remove = qm._fsync_dir, os.remove
        with mock.patch.object(qm, "_fsync_dir", side_effect=lambda p: (events.append(("fsync", p)), real_fsync_dir(p))[1]):
            with mock.patch("os.remove", side_effect=lambda p: (events.append(("remove", p)), real_remove(p))[1]):
                self.quarantined()
        idx = events.index(("remove", self.f))
        self.assertGreaterEqual(sum(1 for e in events[:idx] if e == ("fsync", self.store)), 2)   # after blob, after record

    def test_restore_fsyncs_target_dir_before_dropping_store_entry(self):
        meta = self.quarantined()
        events = []
        real_fsync_dir, real_remove = qm._fsync_dir, os.remove
        with mock.patch.object(qm, "_fsync_dir", side_effect=lambda p: (events.append(("fsync", p)), real_fsync_dir(p))[1]):
            with mock.patch("os.remove", side_effect=lambda p: (events.append(("remove", p)), real_remove(p))[1]):
                qm.restore_file(self.store, meta["id"])
        first_store_remove = min(i for i, e in enumerate(events) if e[0] == "remove" and e[1].startswith(self.store))
        self.assertIn(("fsync", self.d), events[:first_store_remove])


class ScanToQuarantineToctou(Env):                            # finding 4
    def test_changed_content_is_not_quarantined(self):
        scanned = qm._sha256(CONTENT)
        wr(self.f, b"innocent replacement")
        with self.assertRaises(qm.QuarantineError):
            qm.quarantine_file(self.f, self.store, [], expect_sha256=scanned)
        self.assertEqual(rd(self.f), b"innocent replacement")
        self.assertEqual(os.listdir(self.store) if os.path.isdir(self.store) else [], [])

    def test_symlink_is_refused_and_target_untouched(self):
        real = os.path.join(self.d, "real.bin")
        os.rename(self.f, real)
        os.symlink(real, self.f)
        with self.assertRaises(qm.QuarantineError):
            qm.quarantine_file(self.f, self.store, [])
        self.assertEqual(rd(real), CONTENT)
        self.assertTrue(os.path.islink(self.f))

    def test_matching_digest_passes_and_scan_passes_its_digest(self):
        qm.quarantine_file(self.f, self.store, [], expect_sha256=qm._sha256(CONTENT))
        self.assertFalse(os.path.exists(self.f))

    def test_scan_cli_passes_its_digest_to_quarantine(self):
        wr(self.f, b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*")))
        seen = {}
        real = qm.quarantine_file

        def spy(path, store, det=None, expect_sha256=None):
            seen["sha"] = expect_sha256
            return real(path, store, det, expect_sha256=expect_sha256)
        with mock.patch.object(qm, "quarantine_file", side_effect=spy), contextlib.redirect_stdout(io.StringIO()):
            rc = ws.main(["scan", self.f, "--quarantine", "--store", self.store])
        self.assertEqual(rc, 1)
        self.assertRegex(seen["sha"], r"^[0-9a-f]{64}$")


class UntrustedMetadata(Env):                                 # finding 5
    def test_bad_records_are_rejected_cleanly(self):
        cases = {"path not str": {"original_path": 7}, "mode not int": {"mode": "0o644"},
                 "mode out of range": {"mode": 2 ** 40}, "uid negative": {"uid": -1},
                 "sha not hex": {"sha256": "zz"}, "sha not str": {"sha256": [1]},
                 "relative path": {"original_path": "relative/x"}, "nul in path": {"original_path": "/tmp/a\x00b"},
                 "mtime str": {"mtime_ns": "1"}, "detections junk": {"detections": [1, 2]},
                 "id mismatch": {"id": "someone-else"}}
        for label, change in cases.items():
            with self.subTest(label):
                m = self.quarantined()
                self.set_meta(m["id"], **change)
                with self.assertRaises(qm.QuarantineError):
                    qm.restore_file(self.store, m["id"])
                self.assertTrue(next(i for i in qm.list_quarantine(self.store) if i["id"] == m["id"]).get("corrupt"))
                for n in os.listdir(self.store):
                    os.remove(os.path.join(self.store, n))
                wr(self.f, CONTENT)

    def test_setuid_bits_from_metadata_are_dropped(self):
        m = self.quarantined()
        self.set_meta(m["id"], mode=0o4777)
        out = qm.restore_file(self.store, m["id"])
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode) & 0o7000, 0)

    def test_restore_into_the_store_is_refused(self):
        m = self.quarantined()
        with self.assertRaises(qm.QuarantineError):
            qm.restore_file(self.store, m["id"], dest=os.path.join(self.store, "x"))

    def test_bad_ids_are_rejected(self):
        for qid in ("", "../x", ".hidden", "a/b", "a\x00b", 5, None):
            with self.assertRaises(qm.QuarantineError):
                qm.restore_file(self.store, qid)


class FailClosedRules(Env):                                   # finding 6
    def run_scan(self, *args, **patch):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = ws.main(["scan", self.f, *args])
        return rc, out.getvalue(), err.getvalue()

    def test_missing_default_hashes_is_exit_2(self):
        with mock.patch.object(ws, "DEFAULT_HASHES", os.path.join(self.d, "nope.json")):
            rc, _o, e = self.run_scan()
        self.assertEqual(rc, 2)
        self.assertIn("not found", e)

    def test_missing_default_rules_is_exit_2(self):
        with mock.patch.object(ws, "DEFAULT_RULES", os.path.join(self.d, "nope.yar")):
            rc, _o, e = self.run_scan()
        self.assertEqual(rc, 2)

    def test_empty_rules_directory_is_exit_2(self):
        empty = os.path.join(self.d, "emptyrules")
        os.mkdir(empty)
        wr(os.path.join(empty, "notes.txt"), "not a rule")
        rc, _o, e = self.run_scan("--rules", empty)
        self.assertEqual(rc, 2)
        self.assertIn("no .yar", e)

    def test_explicit_rules_without_yara_is_exit_2(self):
        with mock.patch.object(ws, "yara", None):
            rc, _o, e = self.run_scan("--rules", ws.DEFAULT_RULES)
        self.assertEqual(rc, 2)


class StoreAndListErrors(Env):                                # findings 7, 8, 9
    def cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(SP, "wcos_scan.py"), *args], capture_output=True, text=True, timeout=60)

    def test_unusable_store_is_exit_2_without_traceback(self):
        blocker = os.path.join(self.d, "afile")
        wr(blocker, "x")
        cp = self.cli("scan", self.f, "--quarantine", "--store", os.path.join(blocker, "sub"))
        self.assertEqual(cp.returncode, 2, cp.stderr)
        self.assertNotIn("Traceback", cp.stderr)
        self.assertEqual(rd(self.f), CONTENT)

    def test_list_survives_missing_fields_and_deep_nesting(self):
        os.makedirs(self.store)
        wr(os.path.join(self.store, "20000101000000-aaaaaaaa.json"), json.dumps({"id": "20000101000000-aaaaaaaa"}))
        wr(os.path.join(self.store, "20000101000000-bbbbbbbb.json"), "[" * 200000 + "]" * 200000)
        wr(os.path.join(self.store, "20000101000000-cccccccc.json"), json.dumps({"id": "20000101000000-cccccccc", "detections": 5, "size": "x"}))
        good = self.quarantined()
        for extra in ([], ["--json"]):
            cp = self.cli("quarantine", "list", "--store", self.store, *extra)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertNotIn("Traceback", cp.stderr)
            self.assertIn(good["id"], cp.stdout)
        cp = self.cli("quarantine", "restore", "20000101000000-bbbbbbbb", "--store", self.store)
        self.assertEqual(cp.returncode, 2)
        self.assertNotIn("Traceback", cp.stderr)

    def test_store_and_files_are_private(self):
        m = self.quarantined()
        self.assertEqual(stat.S_IMODE(os.stat(self.store).st_mode), 0o700)
        for ext in (".json", ".qbin"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.store, m["id"] + ext)).st_mode), 0o600, ext)


class Room(Env):
    def refused(self, why):
        with self.assertRaisesRegex(qm.QuarantineError, why):
            self.quarantined()
        self.assertEqual((rd(self.f), os.listdir(self.store)), (CONTENT, []))

    def test_full_store_or_disk_leaves_the_file_in_place(self):
        with mock.patch.object(qm, "MAX_STORE_BYTES", len(CONTENT) - 1):
            self.refused("quarantine is full")
        with mock.patch.object(qm, "KEEP_FREE", 1 << 60):
            self.refused("would stay free")

    def test_earlier_items_count_and_are_kept(self):
        first = self.quarantined()
        wr(self.f, CONTENT)
        with mock.patch.object(qm, "MAX_STORE_BYTES", 2 * len(CONTENT)):     # its record takes room too
            with self.assertRaisesRegex(qm.QuarantineError, "quarantine is full"):
                self.quarantined()
        self.assertEqual([i["id"] for i in qm.list_quarantine(self.store)], [first["id"]])

    def test_huge_file_is_refused_before_it_is_read(self):
        os.truncate(self.f, 1 << 40)          # sparse
        with self.assertRaisesRegex(qm.QuarantineError, "quarantine is full"):
            self.quarantined()

    def test_dn0006_defaults_128mib_cap_and_200mib_floor(self):
        self.assertEqual(qm.MAX_STORE_BYTES, 128 << 20)
        self.assertEqual(qm.KEEP_FREE, 200 << 20)

    def test_exact_free_space_floor_boundary_and_fail_closed(self):
        fake_exact = mock.Mock(f_frsize=1, f_bavail=(200 << 20) + len(CONTENT))
        fake_short = mock.Mock(f_frsize=1, f_bavail=(200 << 20) + len(CONTENT) - 1)
        with mock.patch("os.statvfs", return_value=fake_short):
            self.refused("would stay free")
        with mock.patch("os.statvfs", return_value=fake_exact):
            m = self.quarantined()
            self.assertEqual(m["size"], len(CONTENT))

    def test_store_usage_accounting_and_delete_reclaims_quota(self):
        first = self.quarantined()
        u1 = qm.store_usage(self.store)
        self.assertEqual(u1["entry_count"], 1)
        self.assertEqual(u1["orphan_count"], 0)
        self.assertGreater(u1["used_bytes"], len(CONTENT))
        self.assertEqual(u1["max_store_bytes"], qm.MAX_STORE_BYTES)
        self.assertEqual(u1["keep_free_bytes"], qm.KEEP_FREE)

        # Tight cap blocks a second item until the first is deleted
        wr(self.f, CONTENT)
        tight_cap = u1["used_bytes"] + len(CONTENT) - 1
        with mock.patch.object(qm, "MAX_STORE_BYTES", tight_cap):
            with self.assertRaisesRegex(qm.QuarantineError, "quarantine is full"):
                self.quarantined()
            self.assertEqual(rd(self.f), CONTENT)
            qm.delete_file(self.store, first["id"])
            u_after = qm.store_usage(self.store)
            self.assertEqual(u_after["used_bytes"], 0)
            self.assertEqual(u_after["entry_count"], 0)
            second = self.quarantined()
            self.assertEqual(second["size"], len(CONTENT))

    def test_cleanup_orphans_reclaims_space_without_touching_valid_entries(self):
        valid = self.quarantined()
        orphan_name = "20261222220000-deadbeef.qbin"
        orphan_path = os.path.join(self.store, orphan_name)
        other_path = os.path.join(self.store, "notes.txt")
        wr(orphan_path, b"X" * 4096)
        wr(other_path, b"keep")

        u_before = qm.store_usage(self.store)
        self.assertEqual(u_before["entry_count"], 1)
        self.assertEqual(u_before["orphan_count"], 1)

        removed = qm.cleanup_orphans(self.store)
        self.assertEqual(removed, [orphan_name])
        self.assertFalse(os.path.exists(orphan_path))
        self.assertTrue(os.path.exists(other_path))
        self.assertEqual([i["id"] for i in qm.list_quarantine(self.store)], [valid["id"]])

        u_after = qm.store_usage(self.store)
        self.assertEqual(u_after["orphan_count"], 0)
        self.assertEqual(u_after["used_bytes"], u_before["used_bytes"] - 4096)

    def test_statvfs_error_and_negative_size_fail_closed(self):
        with mock.patch("os.statvfs", side_effect=OSError(errno.EIO, "disk read error")):
            self.refused("cannot measure quarantine store")
        qm.ensure_store(self.store)
        with self.assertRaisesRegex(qm.QuarantineError, "negative size"):
            qm.check_room(self.store, -1)
        with self.assertRaisesRegex(qm.QuarantineError, "negative size"):
            qm.check_room(self.store, 0, meta_bytes=-1)

    def test_enospc_mid_write_cleans_up_partial_files_and_keeps_original(self):
        real_write_new = qm._write_new
        calls = {"n": 0}

        def fail_on_meta(path, payload, created):
            calls["n"] += 1
            if path.endswith(".json.tmp"):
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_write_new(path, payload, created)

        with mock.patch.object(qm, "_write_new", side_effect=fail_on_meta):
            with self.assertRaisesRegex(qm.QuarantineError, "could not write quarantine entry"):
                self.quarantined()
        self.assertEqual(rd(self.f), CONTENT)
        self.assertEqual(os.listdir(self.store), [])


class ExitCodes(Env):
    """Project-owner decision 2026-12-14 (fail-closed): per-file error verdicts and failed quarantines exit 2."""

    def run_scan(self, *extra, fake=None, qerr=None):
        out, err = io.StringIO(), io.StringIO()
        patches = []
        if fake is not None:
            patches.append(mock.patch.object(ws, "scan_file", side_effect=fake))
        if qerr:
            patches.append(mock.patch.object(qm, "quarantine_file", side_effect=qm.QuarantineError(qerr)))
        with contextlib.ExitStack() as st:
            for p in patches:
                st.enter_context(p)
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = ws.main(["scan", self.f, "--store", self.store, "--rules", os.path.join(SP, "rules"),
                              "--hashes", os.path.join(SP, "rules", "hashes.json"), *extra])
        return rc, out.getvalue()

    def verdict(self, v, **kw):
        return lambda path, *a, **k: dict({"path": path, "verdict": v, "detections": [], "sha256": None}, **kw)

    def test_error_verdict_exits_2(self):
        rc, out = self.run_scan(fake=self.verdict("error", reason="unreadable"))
        self.assertEqual(rc, 2)
        self.assertIn("ERROR", out)

    def test_error_wins_over_detection(self):
        self.assertEqual(ws.exit_code([{"verdict": "malicious"}, {"verdict": "error"}]), 2)

    def test_failed_quarantine_exits_2_and_is_reported(self):
        det = self.verdict("malicious", sha256="0" * 64, detections=[{"engine": "t", "name": "X"}])
        rc, out = self.run_scan("--quarantine", fake=det, qerr="disk full")
        self.assertEqual(rc, 2)
        self.assertIn("QUARANTINE FAILED", out)
        self.assertIn("disk full", out)

    def test_other_codes_unchanged(self):
        self.assertEqual(self.run_scan(fake=self.verdict("clean"))[0], 0)
        self.assertEqual(self.run_scan(fake=self.verdict("skipped"))[0], 0)
        self.assertEqual(self.run_scan(fake=self.verdict("unscannable"))[0], 3)
        self.assertEqual(self.run_scan(fake=self.verdict("malicious", detections=[{"engine": "t", "name": "X"}]))[0], 1)
        self.assertEqual(self.run_scan("--quarantine", fake=self.verdict("clean"))[0], 0)

    def test_broker_cli_uses_the_same_rule(self):
        import wcos_broker as wb
        cases = [([{"verdict": "clean"}], 0), ([{"verdict": "unscannable"}], 3), ([{"verdict": "malicious"}], 1),
                 ([{"verdict": "error"}], 2), ([{"verdict": "malicious", "quarantine_error": "x"}], 2),
                 ([{"verdict": "malicious"}, {"verdict": "error"}], 2), ([], 0)]
        for res, want in cases:
            self.assertEqual(wb.exit_code(res), want, res)



class TestQuarantineSymlinkAndTraversalAudit(unittest.TestCase):
    def test_ensure_store_refuses_symlink_store(self):
        with tempfile.TemporaryDirectory(prefix="wcos-qsym-") as tmp:
            target = os.path.join(tmp, "target")
            os.mkdir(target, 0o755)
            os.chmod(target, 0o755)
            link = os.path.join(tmp, "store-link")
            os.symlink(target, link)
            with self.assertRaisesRegex(qm.QuarantineError, "symlink"):
                qm.ensure_store(link)
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o755)

    def test_original_path_traversal_and_trailing_slash_rejected(self):
        with tempfile.TemporaryDirectory(prefix="wcos-qtrav-") as tmp:
            store = os.path.join(tmp, "store")
            sample = os.path.join(tmp, "bad.bin")
            with open(sample, "wb") as f:
                f.write(b"sample")
            meta = qm.quarantine_file(sample, store)
            meta_path = os.path.join(store, meta["id"] + ".json")
            for bad_path in (
                os.path.join(tmp, "a", "..", "escaped.bin"),
                tmp + os.sep,
                "/",
            ):
                tampered = dict(meta, original_path=bad_path)
                with open(meta_path, "w", encoding="utf-8") as f:
                    json.dump(tampered, f)
                with self.assertRaisesRegex(qm.QuarantineError, "bad original_path"):
                    qm.restore_file(store, meta["id"])

    def test_symlinked_meta_and_blob_in_store_rejected(self):
        with tempfile.TemporaryDirectory(prefix="wcos-qlink-") as tmp:
            store = os.path.join(tmp, "store")
            sample = os.path.join(tmp, "bad.bin")
            with open(sample, "wb") as f:
                f.write(b"payload")
            meta = qm.quarantine_file(sample, store)
            qid = meta["id"]
            blob_path = os.path.join(store, qid + ".qbin")
            meta_path = os.path.join(store, qid + ".json")

            # Replace .qbin with symlink to real blob elsewhere -> must refuse
            moved_blob = os.path.join(tmp, "moved.qbin")
            os.replace(blob_path, moved_blob)
            os.symlink(moved_blob, blob_path)
            with self.assertRaisesRegex(qm.QuarantineError, "unreadable"):
                qm.restore_file(store, qid)
            os.unlink(blob_path)
            os.replace(moved_blob, blob_path)

            # Replace .json with symlink -> restore refuses and list_quarantine marks corrupt
            moved_meta = os.path.join(tmp, "moved.json")
            os.replace(meta_path, moved_meta)
            os.symlink(moved_meta, meta_path)
            with self.assertRaisesRegex(qm.QuarantineError, "unreadable or corrupt"):
                qm.restore_file(store, qid)
            items = qm.list_quarantine(store)
            self.assertEqual(len(items), 1)
            self.assertTrue(items[0].get("corrupt"))

    def test_restore_into_store_via_symlinked_dest_parent_rejected(self):
        with tempfile.TemporaryDirectory(prefix="wcos-qdest-") as tmp:
            store = os.path.join(tmp, "store")
            sample = os.path.join(tmp, "bad.bin")
            with open(sample, "wb") as f:
                f.write(b"payload")
            meta = qm.quarantine_file(sample, store)
            alias = os.path.join(tmp, "alias-to-store")
            os.symlink(store, alias)
            with self.assertRaisesRegex(qm.QuarantineError, "quarantine store"):
                qm.restore_file(store, meta["id"], dest=os.path.join(alias, "sneaky.bin"))

if __name__ == "__main__":
    unittest.main(verbosity=1)
