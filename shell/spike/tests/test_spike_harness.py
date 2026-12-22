#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fast offline tests for the ADR-0003 spike harness and scoring (no toolkits, no compositor).

    python3 shell/spike/tests/test_spike_harness.py
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SPIKE, "harness"))
import scoring  # noqa: E402
import spike_harness  # noqa: E402


class TestStats(unittest.TestCase):
    def test_median_odd_even(self):
        self.assertEqual(scoring.median([3, 1, 2]), 2)
        self.assertEqual(scoring.median([4, 1, 2, 3]), 2.5)

    def test_median_ignores_none_and_empty(self):
        self.assertEqual(scoring.median([None, 5]), 5)
        self.assertIsNone(scoring.median([]))

    def test_p95_nearest_rank(self):
        self.assertEqual(scoring.p95(list(range(1, 21))), 19)
        self.assertEqual(scoring.p95([7]), 7)
        self.assertEqual(scoring.p95(list(range(1, 101))), 95)
        self.assertIsNone(scoring.p95([]))


class TestBands(unittest.TestCase):
    def test_startup_bands_match_rubric(self):
        self.assertEqual(scoring.band_points("C1", 300), 10)
        self.assertEqual(scoring.band_points("C1", 300.1), 7)
        self.assertEqual(scoring.band_points("C1", 600), 7)
        self.assertEqual(scoring.band_points("C1", 1200), 4)
        self.assertEqual(scoring.band_points("C1", 2500), 1)
        self.assertEqual(scoring.band_points("C1", 2500.5), 0)

    def test_memory_and_cpu_bands(self):
        self.assertEqual(scoring.band_points("C2", 60), 10)
        self.assertEqual(scoring.band_points("C2", 251), 0)
        self.assertEqual(scoring.band_points("C3", 90), 10)
        self.assertEqual(scoring.band_points("C4", 0.2), 10)
        self.assertEqual(scoring.band_points("C4", 1.0), 7)
        self.assertEqual(scoring.band_points("C4", 3.1), 0)
        self.assertEqual(scoring.band_points("C5", 33.3), 7)
        self.assertEqual(scoring.band_points("C6", 100), 7)
        self.assertEqual(scoring.band_points("C12", 120), 4)

    def test_missing_value_scores_zero(self):
        self.assertEqual(scoring.band_points("C1", None), 0)
        self.assertEqual(scoring.share_points(None), 0)


class TestScoring(unittest.TestCase):
    def test_weights_sum_to_100(self):
        self.assertEqual(sum(scoring.WEIGHTS.values()), 100)
        self.assertEqual(set(scoring.WEIGHTS), set(scoring.NAMES))

    def test_perfect_candidate(self):
        m = {"startup_ms_median": 100, "pss_mib_median": 30, "rss_mib_median": 50,
             "idle_cpu_pct_median": 0.0, "frame_p95_ms": 16.7, "search_p95_ms": 10,
             "atspi_share": 1.0, "rtl_points": 10, "ime_points": 10,
             "foreign_toplevel_points": 10, "scaling_share": 1.0, "footprint_mib": 10,
             "licence_points": 10, "maintenance_points": 10}
        r = scoring.score_candidate("x", m, {g: True for g in scoring.GATES})
        self.assertEqual(r["weighted_total"], 100)
        self.assertTrue(r["eligible"])
        self.assertEqual(r["untested_criteria"], [])

    def test_untested_is_listed_and_scores_zero(self):
        r = scoring.score_candidate("x", {}, {g: True for g in scoring.GATES})
        self.assertEqual(r["weighted_total"], 0)
        self.assertEqual(len(r["untested_criteria"]), len(scoring.WEIGHTS))

    def test_failed_or_untested_gate_makes_ineligible(self):
        gates = {g: True for g in scoring.GATES}
        gates["G2"] = False
        self.assertFalse(scoring.score_candidate("a", {}, gates)["eligible"])
        gates["G2"] = None
        r = scoring.score_candidate("a", {}, gates)
        self.assertFalse(r["eligible"])
        self.assertEqual(r["gates_untested"], ["G2"])

    def test_ranking_excludes_ineligible_and_breaks_ties_on_accessibility(self):
        ok = {g: True for g in scoring.GATES}
        bad = dict(ok, G4=False)
        a = scoring.score_candidate("a", {"rtl_points": 0}, ok)
        b = scoring.score_candidate("b", {"rtl_points": 5}, ok)  # +2.5 weighted
        c = scoring.score_candidate("c", {"startup_ms_median": 1}, bad)
        a["weighted_total"], b["weighted_total"] = 50.0, 52.0
        r = scoring.rank([a, b, c])
        self.assertEqual(r["order"], ["b", "a"])
        self.assertIn("c", r["ineligible"])


class TestRawMetrics(unittest.TestCase):
    def test_metrics_from_raw(self):
        raw = {"startup": [{"startup_ms": v} for v in (10, 20, 30)],
               "mem_idle": [{"pss_mib": 40, "rss_mib": 80, "idle_cpu_pct": 0.1}],
               "scroll": [{"frames_ms": [16.0, 17.0, 40.0]}],
               "search": [{"search_ms": [5.0, 9.0]}], "non_final": True}
        m = spike_harness.metrics_from_raw(raw, {"rtl_points": 5})
        self.assertEqual(m["startup_ms_median"], 20)
        self.assertEqual(m["pss_mib_median"], 40)
        self.assertEqual(m["frame_p95_ms"], 40.0)
        self.assertAlmostEqual(m["frame_share_over_33ms"], 1 / 3)
        self.assertEqual(m["search_p95_ms"], 9.0)
        self.assertEqual(m["rtl_points"], 5)
        self.assertIsNone(m["atspi_share"])
        self.assertTrue(m["non_final"])

    def test_score_dir_without_toolkits(self):
        with tempfile.TemporaryDirectory() as d:
            raw = {"startup": [{"startup_ms": 100}], "mem_idle": [], "scroll": [], "search": []}
            with open(os.path.join(d, "gtk.json"), "w") as f:
                json.dump(raw, f)
            manual = os.path.join(d, "manual.json")
            with open(manual, "w") as f:
                json.dump({"gtk": {"gates": {"G1": True}}}, f)
            self.assertEqual(spike_harness.score_dir(d, manual), 0)
            with open(os.path.join(d, "scores.json")) as f:
                s = json.load(f)
            self.assertEqual(s["results"][0]["candidate"], "gtk")
            self.assertFalse(s["results"][0]["eligible"])


class TestEdges(unittest.TestCase):
    LINE = "[1.0] {Default Queue}  -> zwlr_layer_surface_v1#%d.%s(%d)\n"

    def log(self, bar, zone, popup):
        return (self.LINE % (30, "set_anchor", bar) + self.LINE % (30, "set_exclusive_zone", zone)
                + self.LINE % (40, "set_anchor", popup))

    def test_each_edge_accepts_only_its_own_anchors(self):
        logs = {e: self.log(*v) for e, v in spike_harness.EDGES.items()}
        for edge in spike_harness.EDGES:
            for other, log in logs.items():
                self.assertEqual(spike_harness.check_edge_log(edge, log)["ok"], edge == other,
                                 (edge, other))

    def test_wrong_zone_or_no_layer_surface_fails(self):
        self.assertFalse(spike_harness.check_edge_log("left", self.log(7, 48, 5))["ok"])
        self.assertFalse(spike_harness.check_edge_log("bottom", "")["ok"])

    def test_g6_is_a_gate(self):
        self.assertIn("G6", scoring.GATES)


class TestProcHelpers(unittest.TestCase):
    def test_memory_of_self(self):
        m = spike_harness.tree_mem_kib(os.getpid())
        self.assertGreater(m["rss_kib"], 0)
        self.assertGreater(m["pss_kib"], 0)
        self.assertLessEqual(m["pss_kib"], m["rss_kib"] + 1)

    def test_cpu_ticks_and_sockets_of_self(self):
        self.assertIsNotNone(spike_harness.cpu_ticks(os.getpid()))
        self.assertIsInstance(spike_harness.ip_sockets(os.getpid()), list)

    def test_rubric_committed_and_synthetic_rule(self):
        with open(os.path.join(SPIKE, "RUBRIC.md")) as f:
            text = f.read()
        self.assertIn("exclusive zone 48", text)
        words = ["Aurora", "Basalt", "Cedar", "Delta", "Ember", "Fjord", "Garnet", "Harbor",
                 "Indigo", "Juniper", "Kestrel", "Lumen", "Meadow", "Nimbus", "Orchard", "Pebble"]
        for w in words:
            self.assertIn(w, text)
        items = [f"App {i:04d} {words[i % 16]}" for i in range(2000)]
        self.assertEqual(items[0], "App 0000 Aurora")
        self.assertEqual(items[1999], "App 1999 Pebble")
        self.assertEqual(len(set(items)), 2000)



class TestGtkRsCandidate(unittest.TestCase):
    """Added 2026-12-22 with the Rust rewrite of the GTK prototype (gtk-rs)."""

    def test_gtk_rs_binary_is_registered(self):
        self.assertIn("gtk-rs", spike_harness.BINARIES)
        self.assertTrue(spike_harness.BINARIES["gtk-rs"].endswith(
            os.path.join("gtk-rs", "gtk-rs-build", "release", "spike-gtk-rs")))
        for cand in ("gtk", "qt"):
            self.assertIn(cand, spike_harness.BINARIES)

    def test_removed_iced_prototype_is_gone(self):
        self.assertNotIn("iced", spike_harness.BINARIES)
        self.assertFalse(os.path.exists(os.path.join(spike_harness.SPIKE, "iced", "Cargo.toml")))

    def _heavy(self, lines):
        from unittest import mock
        out = "  PID ARGS\n" + "\n".join(lines) + "\n"
        fake = mock.Mock(stdout=out)
        with mock.patch.object(spike_harness.subprocess, "run", return_value=fake):
            return spike_harness.heavy_jobs()

    def test_builds_count_as_heavy_jobs(self):
        for line in ("12 cargo build --release", "13 /home/u/.rustup/toolchains/x/bin/rustc --crate-name a",
                     "14 /usr/libexec/gcc/x86_64-linux-gnu/14/cc1 -quiet a.c", "15 cc -O2 a.c",
                     "16 ninja -C build", "17 cmake --build build", "18 qemu-system-x86_64 -m 1G"):
            self.assertEqual(len(self._heavy([line])), 1, line)

    def test_idle_processes_are_not_heavy_jobs(self):
        lines = ["20 labwc", "21 python3 shell/spike/harness/spike_harness.py --candidates gtk",
                 "22 bash -c echo success", "23 /usr/bin/xfce4-terminal" ]
        self.assertEqual(self._heavy(lines), [])


if __name__ == "__main__":
    unittest.main(verbosity=1)
