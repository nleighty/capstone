"""Offline tests for orchestrator.run()'s run folder, meta.json, and where the
RFPR benign passes fall relative to waves and agent passes. Everything live is
faked: model, WAF, log, agent, git. Run from attacker-pipeline/:
    python -m unittest discover -s tests -t .
"""

import json
import os
import tempfile
import unittest
from unittest import mock

import config
from core import fire
from harness import defender, orchestrator, rfpr, run_dir
from payloads.seeds import SEEDS


class FakeLogReader:
    def find_matched_rule(self, correlation_id):
        return "949110"


class RunLoop(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.events = []

        def build_wave(wave_id, wave_size, feedback=None):
            self.events.append(("wave", wave_id))
            return [{"seed": SEEDS[0], "mutated": f"m{wave_id}-{i}", "payload_id": f"w{wave_id}-sqli-01-{i}"}
                    for i in range(wave_size)]

        def send(seed, mutated, payload_id):
            return fire.FireResult(status_code=403 if mutated.endswith("-0") else 401,
                                   sent_at="t", elapsed=0.0)

        def benign_pass(wave_id, log_reader, writer=None):
            self.events.append(("rfpr", wave_id))
            return []

        def agent(wave_id, wave_ended_at):
            self.events.append(("agent", wave_id))
            return [{"wave_id": wave_id, "endpoint": "(none tripped)", "verdict": "nothing tripped"}]

        self.patches = [
            mock.patch.object(config, "METRICS_DIR", self.tmp.name),
            mock.patch.object(orchestrator, "build_wave", side_effect=build_wave),
            mock.patch.object(orchestrator.fire, "send_payload", side_effect=send),
            mock.patch.object(orchestrator, "LogReader", FakeLogReader),
            mock.patch.object(rfpr, "run_benign_pass", side_effect=benign_pass),
            mock.patch.object(defender, "run_agent", side_effect=agent),
            mock.patch.object(defender, "agent_model", return_value="claude-test-model"),
            mock.patch.object(run_dir, "git_state", return_value=("abc1234", False)),
            mock.patch.object(orchestrator.time, "sleep",
                              side_effect=lambda s: self.events.append(("pause", s))),
            mock.patch("builtins.print"),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def _meta(self, folder):
        with open(run_dir.path_in(folder, "meta")) as f:
            return json.load(f)

    def test_defend_order_rfpr_after_each_agent_pass(self):
        folder = orchestrator.run(num_waves=2, wave_size=3, pause_seconds=60, label="t", defend=True)
        self.assertEqual(self.events, [("rfpr", 0), ("wave", 1), ("agent", 1), ("rfpr", 1),
                                       ("wave", 2), ("agent", 2), ("rfpr", 2)])
        self.assertTrue(os.path.basename(folder).startswith("run_t_"))
        self.assertEqual(sorted(os.listdir(folder)), ["agent.csv", "meta.json", "metrics.json", "rfpr.csv", "waves.csv"])
        meta = self._meta(folder)
        self.assertEqual((meta["defend"], meta["adaptive"], meta["waves"], meta["wave_size"]),
                         (True, False, 2, 3))
        self.assertEqual(meta["defender_model"], "claude-test-model")
        self.assertEqual((meta["git_commit"], meta["git_dirty"]), ("abc1234", False))
        self.assertTrue(meta["completed"])
        self.assertIsNotNone(meta["finished_at"])
        self.assertEqual(meta["benign_set_size"], 100)

    def test_undefended_run_gets_same_rfpr_passes_and_pauses_between_waves(self):
        folder = orchestrator.run(num_waves=2, wave_size=3, pause_seconds=60, adaptive=False)
        self.assertEqual(self.events, [("rfpr", 0), ("wave", 1), ("rfpr", 1), ("pause", 60),
                                       ("wave", 2), ("rfpr", 2)])
        self.assertNotIn("agent.csv", os.listdir(folder))
        meta = self._meta(folder)
        self.assertEqual((meta["defend"], meta["defender_model"]), (False, None))
        with open(run_dir.path_in(folder, "waves")) as f:
            self.assertEqual(len(f.read().strip().splitlines()), 1 + 2 * 3)

    def test_finished_run_gets_metrics_json(self):
        folder = orchestrator.run(num_waves=2, wave_size=3, pause_seconds=0, defend=True)
        with open(run_dir.path_in(folder, "metrics")) as f:
            m = json.load(f)
        self.assertEqual((m["arm"], m["sent"]), ("B", 6))

    def test_metrics_failure_never_loses_the_run(self):
        with mock.patch.object(orchestrator.metrics, "compute", side_effect=KeyError("boom")):
            folder = orchestrator.run(num_waves=1, wave_size=3, pause_seconds=0)
        self.assertTrue(self._meta(folder)["completed"])
        self.assertTrue(os.path.exists(run_dir.path_in(folder, "waves")))
        self.assertFalse(os.path.exists(run_dir.path_in(folder, "metrics")))

    def test_crashed_run_leaves_meta_marked_incomplete(self):
        with mock.patch.object(orchestrator.fire, "send_payload", side_effect=ConnectionError("waf down")):
            with self.assertRaises(ConnectionError):
                orchestrator.run(num_waves=2, wave_size=3, label="crash")
        (folder,) = [os.path.join(self.tmp.name, d) for d in os.listdir(self.tmp.name)]
        meta = self._meta(folder)
        self.assertFalse(meta["completed"])
        self.assertIsNotNone(meta["finished_at"])


class RunDirHelpers(unittest.TestCase):
    def test_new_run_dir_never_reuses_a_folder(self):
        from datetime import datetime
        now = datetime(2026, 11, 27, 14, 5, 12)
        with tempfile.TemporaryDirectory() as d:
            first = run_dir.new_run_dir("x", now=now, metrics_dir=d)
            self.assertEqual(os.path.basename(first), "run_x_20261127_140512")
            with self.assertRaises(FileExistsError):
                run_dir.new_run_dir("x", now=now, metrics_dir=d)

    def test_git_state_failure_is_not_fatal(self):
        with mock.patch.object(run_dir.subprocess, "run", side_effect=OSError("no git")):
            self.assertEqual(run_dir.git_state(), (None, None))


if __name__ == "__main__":
    unittest.main()
