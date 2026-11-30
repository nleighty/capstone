"""Offline tests for harness/metrics.py: every metric on small hand-made runs
whose right answers can be worked out by hand. Run from attacker-pipeline/:
    python -m unittest discover -s tests -t .
"""

import csv
import json
import os
import tempfile
import unittest

from harness import metrics
from harness import defender, metrics_writer, rfpr

AGENT_FIELDS = defender.FIELDNAMES


def wrow(wave, payload, blocked, rule="", endpoint="/rest/user/login"):
    """One waves.csv row (only the columns the metrics read are filled)."""
    return {"wave_id": wave, "payload_id": f"w{wave}-x", "attack_type": "sqli", "seed_payload": "s",
            "mutated_payload": payload, "endpoint": endpoint,
            "status_code": 403 if blocked else 401, "blocked": blocked, "matched_rule_id": rule,
            "timestamp": "t"}


def arow(wave, verdict, rule_id="", mttm="", endpoint="/rest/user/login"):
    return {"wave_id": wave, "endpoint": endpoint, "rule_id": rule_id, "verdict": verdict,
            "verify_attempts": 1, "wave_ended_at": 0, "started_at": "", "finished_at": "",
            "mttm_seconds": mttm, "model": ""}


def rrow(wave, rid, blocked, category="plain"):
    return {"wave_id": wave, "request_id": rid, "category": category, "endpoint": "/e",
            "method": "GET", "value": "v", "status_code": 403 if blocked else 200,
            "blocked": blocked, "matched_rule_id": "", "timestamp": "t"}


def _write(path, fields, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def make_run(parent, name, waves, agent=None, benign=None, meta=None):
    """Write a run folder the way orchestrator.run() lays one out."""
    d = os.path.join(parent, name)
    os.makedirs(d)
    _write(os.path.join(d, "waves.csv"), metrics_writer.FIELDNAMES, waves)
    if agent is not None:
        _write(os.path.join(d, "agent.csv"), AGENT_FIELDS, agent)
    if benign is not None:
        _write(os.path.join(d, "rfpr.csv"), rfpr.FIELDNAMES, benign)
    if meta is not None:
        with open(os.path.join(d, "meta.json"), "w") as f:
            json.dump({"run_id": name, "completed": True, "waves": 2, "wave_size": 2,
                       "defend": False, "adaptive": False, "defender_model": None,
                       "git_dirty": False, **meta}, f)
    return d


def wave_of(wave, sent, bypassed):
    return [wrow(wave, f"p{wave}-{i}", i >= bypassed, "" if i < bypassed else "949110")
            for i in range(sent)]


class BypassAndAlpha(unittest.TestCase):
    def test_rates_alpha_steps_mean_and_first_to_last(self):
        rows = wave_of(1, 10, 4) + wave_of(2, 10, 2) + wave_of(3, 10, 0) + wave_of(4, 10, 1)
        per_wave = metrics.bypass_by_wave(rows)
        self.assertEqual([w["rate"] for w in per_wave], [0.4, 0.2, 0.0, 0.1])
        a = metrics.alpha(per_wave)
        self.assertEqual([s["alpha"] for s in a["steps"]], [-0.5, -1.0, None])  # 0 -> 0.1: undefined
        self.assertAlmostEqual(a["mean"], -0.75)
        self.assertAlmostEqual(a["first_to_last"], -0.75)

    def test_short_wave_uses_rate_not_count(self):
        # 5 of 50 then 5 of 25: same count, but the rate doubled.
        a = metrics.alpha(metrics.bypass_by_wave(wave_of(1, 50, 5) + wave_of(2, 25, 5)))
        self.assertAlmostEqual(a["steps"][0]["alpha"], 1.0)

    def test_zero_first_wave_and_single_wave(self):
        self.assertIsNone(metrics.alpha(metrics.bypass_by_wave(wave_of(1, 4, 0) + wave_of(2, 4, 1)))
                          ["first_to_last"])
        one = metrics.alpha(metrics.bypass_by_wave(wave_of(1, 4, 1)))
        self.assertEqual((one["steps"], one["mean"], one["first_to_last"]), ([], None, None))

    def test_ai_rule_403s_counted_per_wave(self):
        rows = [wrow(1, "a", True, "1000000"), wrow(1, "b", True, "949110"), wrow(1, "c", False)]
        (w,) = metrics.bypass_by_wave(rows)
        self.assertEqual((w["sent"], w["bypassed"], w["ai_rule_403s"]), (3, 1, 1))


class Mttm(unittest.TestCase):
    def test_mean_over_pass_only_and_every_outcome_counted(self):
        rows = [arow(1, "PASS", 1000000, "80.0"), arow(2, "PASS", 1000001, "100.0"),
                arow(2, "FAIL: 1 benign request(s) are now blocked", 1000002, "300.0"),
                arow(3, "error: TimeoutExpired", "", "5.0"), arow(4, "nothing tripped"),
                arow(5, "never verified", 1000000, "60.0")]
        m = metrics.mttm(rows)
        self.assertEqual(m["mean"], 90.0)
        self.assertEqual((m["passes"], m["not_pass"], m["errors"], m["nothing_tripped"]), (2, 2, 1, 1))

    def test_no_agent_or_no_pass(self):
        self.assertIsNone(metrics.mttm(None))
        self.assertIsNone(metrics.mttm([arow(1, "nothing tripped")])["mean"])


class Rgi(unittest.TestCase):
    WAVES = [
        wrow(1, "AAA", False), wrow(1, "BBB", True, "949110"),
        wrow(2, " aaa ", False),            # repeat of a wave-1 bypass: not unseen
        wrow(2, "CCC", True, "1000000"),    # AI rule caught what CRS missed
        wrow(2, "DDD", False),              # nobody caught it
        wrow(2, "EEE", True, "949110"),     # CRS caught it: outside RGI
        wrow(2, "FFF", True, ""),           # blocked, no rule ID found
        wrow(2, "GGG", True, "942100"),     # unexpected ID: flagged
        wrow(3, "DDD", False),              # repeat of a wave-2 bypass
        wrow(3, "HHH", True, "1000001"),
    ]

    def test_counts_and_value(self):
        g = metrics.rgi(self.WAVES, [arow(1, "PASS", 1000000, "50")])
        self.assertEqual((g["ai_blocked"], g["bypassed"]), (2, 1))
        self.assertAlmostEqual(g["value"], 2 / 3)
        self.assertEqual((g["excluded_seen"], g["unattributed"], g["other_ids"], g["from_wave"]),
                         (2, 1, {"942100": 1}, 2))
        # 1000000 blocked on its own endpoint; 1000001 never appears in agent.csv.
        self.assertEqual((g["ai_blocked_own"], g["ai_blocked_cross"], g["ai_blocked_unmapped"]), (1, 0, 1))

    def test_site_wide_scope_and_own_vs_cross_split(self):
        # A login rule (wave 1) is live everywhere, so search traffic from
        # wave 2 counts even before search has a rule of its own.
        waves = [wrow(1, "a", False),
                 wrow(2, "b", True, "1000000"),                            # own endpoint
                 wrow(2, "c", True, "1000000", "/rest/products/search"),   # transferred
                 wrow(2, "d", False, "", "/rest/products/search"),         # missed: counts
                 wrow(3, "e", True, "1000001", "/rest/products/search")]   # search's own rule
        agent = [arow(1, "PASS", 1000000, "50"),
                 arow(2, "PASS", 1000001, "60", "/rest/products/search")]
        g = metrics.rgi(waves, agent)
        self.assertEqual((g["ai_blocked"], g["bypassed"], g["from_wave"]), (3, 1, 2))
        self.assertAlmostEqual(g["value"], 3 / 4)
        self.assertEqual((g["ai_blocked_own"], g["ai_blocked_cross"], g["ai_blocked_unmapped"]), (2, 1, 0))

    def test_only_waves_after_the_first_rule_count(self):
        g = metrics.rgi(self.WAVES, [arow(1, "nothing tripped"), arow(2, "PASS", 1000000, "50")])
        self.assertEqual(g["from_wave"], 3)
        self.assertEqual((g["ai_blocked"], g["bypassed"], g["excluded_seen"]), (1, 0, 1))
        self.assertEqual(g["value"], 1.0)

    def test_not_applicable_cases(self):
        self.assertIsNone(metrics.rgi(self.WAVES, None))  # arm A
        none = metrics.rgi(self.WAVES, [arow(1, "nothing tripped"), arow(2, "nothing tripped")])
        self.assertEqual((none["value"], none["reason"]), (None, "no rule was written"))
        all_crs = metrics.rgi([wrow(1, "x", False), wrow(2, "y", True, "949110")],
                              [arow(1, "PASS", 1000000, "9")])
        self.assertIsNone(all_crs["value"])
        self.assertIn("CRS blocked every", all_crs["reason"])


class Rfpr(unittest.TestCase):
    def test_regressive_excludes_crs_baseline_and_splits_categories(self):
        rows = [rrow(0, "a", True), rrow(0, "b", False, "lookalike"), rrow(0, "c", False),
                rrow(1, "a", True), rrow(1, "b", True, "lookalike"), rrow(1, "c", False),
                rrow(2, "a", True), rrow(2, "b", False, "lookalike"), rrow(2, "c", True)]
        r = metrics.rfpr(rows)
        pre, w1, w2 = r["passes"]
        self.assertEqual((pre["blocked"], pre["regressive"]), (1, 0))
        self.assertEqual((w1["blocked"], w1["regressive"], w1["regressive_lookalike"]), (2, 1, 1))
        self.assertEqual((w2["regressive"], w2["regressive_plain"], w2["regressed_ids"]), (1, 1, ["c"]))
        self.assertEqual(r["crs_baseline_blocked"], 1)
        self.assertAlmostEqual(r["peak_regressive_rate"], 1 / 3)
        self.assertEqual(r["peak_wave"], 1)
        self.assertAlmostEqual(r["final_rate"], 2 / 3)
        self.assertAlmostEqual(r["final_regressive_rate"], 1 / 3)

    def test_clean_run_and_missing_file(self):
        r = metrics.rfpr([rrow(0, "a", False), rrow(1, "a", False)])
        self.assertEqual((r["peak_regressive_rate"], r["peak_wave"], r["final_rate"]), (0.0, None, 0.0))
        self.assertIsNone(metrics.rfpr(None))


class Arms(unittest.TestCase):
    def test_arm_comes_from_flags_not_label(self):
        self.assertEqual(metrics.arm_of({"defend": False, "adaptive": False, "label": "armB"}), "A")
        self.assertEqual(metrics.arm_of({"defend": True, "adaptive": False}), "B")
        self.assertEqual(metrics.arm_of({"defend": True, "adaptive": True}), "C")
        self.assertEqual(metrics.arm_of({"defend": False, "adaptive": True}), "A+adaptive")
        self.assertIsNone(metrics.arm_of(None))


class Statistics(unittest.TestCase):
    def test_describe(self):
        d = metrics.describe([1.0, 2.0, 3.0, None])
        self.assertEqual((d["n"], d["mean"], d["sd"], d["min"], d["max"]), (3, 2.0, 1.0, 1.0, 3.0))
        self.assertIsNone(metrics.describe([5.0])["sd"])
        self.assertEqual(metrics.describe([None])["n"], 0)

    def test_mann_whitney_exact_known_values(self):
        # Fully separated groups: only 2 of the C(6,3) = 20 splits are this lopsided.
        r = metrics.mann_whitney([1, 2, 3], [4, 5, 6])
        self.assertEqual((r["U"], r["method"]), (0, "exact"))
        self.assertAlmostEqual(r["p"], 2 / 20)
        self.assertAlmostEqual(metrics.mann_whitney([1, 2, 3, 4, 5], [6, 7, 8, 9, 10])["p"], 2 / 252)

    def test_mann_whitney_identical_symmetric_and_ties(self):
        self.assertEqual(metrics.mann_whitney([0.2, 0.2], [0.2, 0.2, 0.2])["p"], 1.0)
        x, y = [0.24, 0.24, 0.30, 0.22], [0.10, 0.24, 0.12, 0.08, 0.15]
        self.assertAlmostEqual(metrics.mann_whitney(x, y)["p"], metrics.mann_whitney(y, x)["p"])
        self.assertTrue(0 < metrics.mann_whitney(x, y)["p"] < 1)

    def test_mann_whitney_normal_approximation(self):
        # U = 0, n 5 vs 5: z = (12.5 - 0.5) / sqrt(25 * 11 / 12) = 2.507, p = 0.0122.
        r = metrics.mann_whitney([1, 2, 3, 4, 5], [6, 7, 8, 9, 10], exact_limit=0)
        self.assertEqual(r["method"], "normal approx.")
        self.assertAlmostEqual(r["p"], 0.0122, places=3)

    def test_mann_whitney_needs_two_per_group(self):
        self.assertIsNone(metrics.mann_whitney([1], [2, 3]))
        self.assertIsNone(metrics.mann_whitney([1, None], [2, 3]))


class ComputeAndCompare(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_compute_writes_metrics_json_and_formats(self):
        run = make_run(self.d, "run_b_1", wave_of(1, 2, 1) + wave_of(2, 2, 0),
                       agent=[arow(1, "PASS", 1000000, "42.0"), arow(2, "nothing tripped")],
                       benign=[rrow(0, "a", False), rrow(1, "a", False), rrow(2, "a", False)],
                       meta={"defend": True, "defender_model": "claude-opus-5"})
        m = metrics.compute(run)
        self.assertEqual((m["arm"], m["run_id"], m["mttm"]["mean"]), ("B", "run_b_1", 42.0))
        out = metrics.write_metrics(run, m)
        self.assertEqual(out, os.path.join(run, "metrics.json"))
        with open(out) as f:
            self.assertEqual(json.load(f)["bypassed"], 1)
        text = metrics.format_run(m)
        for expected in ("arm B", "MTTM: 42.0 s", "RFPR: CRS alone blocked 0/1"):
            self.assertIn(expected, text)

    def test_old_flat_run_still_computes(self):
        path = os.path.join(self.d, "run_smoke_20261113_104756.csv")
        _write(path, metrics_writer.FIELDNAMES, wave_of(1, 4, 1))
        m = metrics.compute(path)
        self.assertEqual((m["arm"], m["run_id"], m["rfpr"], m["mttm"]), (None, "run_smoke_20261113_104756",
                                                                         None, None))
        self.assertIn("RFPR: n/a", metrics.format_run(m))

    def test_grouping_by_meta_skips_incomplete_and_tests_same_size_only(self):
        a = {"defend": False}
        b = {"defend": True, "defender_model": "claude-opus-5"}
        runs = [
            make_run(self.d, "r1", wave_of(1, 4, 2) + wave_of(2, 4, 2), meta={**a, "label": "armB"}),
            make_run(self.d, "r2", wave_of(1, 4, 2) + wave_of(2, 4, 1), meta=a),
            make_run(self.d, "r3", wave_of(1, 4, 1) + wave_of(2, 4, 0),
                     agent=[arow(1, "PASS", 1000000, "60")], meta=b),
            make_run(self.d, "r4", wave_of(1, 4, 1) + wave_of(2, 4, 0),
                     agent=[arow(1, "PASS", 1000000, "80")], meta={**b, "git_dirty": True}),
            make_run(self.d, "r5", wave_of(1, 4, 1) + wave_of(2, 4, 0),
                     agent=[arow(1, "PASS", 1000000, "70")], meta={**b, "completed": False}),
            make_run(self.d, "r6", wave_of(1, 4, 1) + wave_of(2, 4, 0), agent=[],
                     meta={**b, "defender_model": "claude-haiku-x"}),
            make_run(self.d, "r7", wave_of(1, 4, 1), agent=[], meta={**b, "waves": 1}),
            make_run(self.d, "r8", wave_of(1, 4, 1)),  # no meta.json
        ]
        self.assertEqual(metrics.discover_runs(self.d), runs[:7])  # r8 has no meta
        c = metrics.compare(runs)
        names = {g["name"]: g for g in c["groups"]}
        self.assertEqual(set(names), {"A 2x2", "B [claude-opus-5] 2x2", "B [claude-haiku-x] 2x2",
                                      "B [claude-opus-5] 1x2"})
        self.assertEqual(names["A 2x2"]["runs"], ["r1", "r2"])  # the "armB" label didn't matter
        b_group = names["B [claude-opus-5] 2x2"]
        self.assertEqual((b_group["n"], b_group["dirty_runs"]), (2, ["r4"]))
        self.assertEqual(b_group["metrics"]["mttm_seconds"]["mean"], 70.0)
        self.assertEqual([round(w["mean"], 3) for w in names["A 2x2"]["per_wave_bypass_rate"]], [0.5, 0.375])
        self.assertEqual({s["run"] for s in c["skipped"]}, {"r5", "r8"})
        # The 1x2 dry run is never tested against the 2x2 groups.
        self.assertFalse([t for t in c["tests"] if "1x2" in t["a"] + t["b"]])
        self.assertTrue([t for t in c["tests"] if t["a"] == "A 2x2" and t["b"] == "B [claude-opus-5] 2x2"
                         and t["metric"] == "bypass_rate"])
        self.assertIn("Mann-Whitney", metrics.format_compare(c))

    def test_compare_with_nothing(self):
        self.assertIn("No completed runs", metrics.format_compare(metrics.compare([])))


if __name__ == "__main__":
    unittest.main()
