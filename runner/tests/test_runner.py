"""Offline tests for runner.py's command building and parsing.

Nothing real runs here: the tests check the Step objects the builders return
(argv, cwd, env, and the printed display line), the pure parsing helpers, and
that --dry-run never calls subprocess. Run from runner/:
    python3 -m unittest discover -s tests -t .
"""

import io
import json
import os
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from datetime import datetime
from unittest import mock

import runner


class RunCommand(unittest.TestCase):
    def test_defend_adaptive_builds_exact_run_py_call(self):
        (step,) = runner.run_steps(defend=True, adaptive=True)
        self.assertEqual(step.argv, [os.path.join(runner.ATTACKER_DIR, ".venv/bin/python"),
                                     "run.py", "--defend", "--adaptive"])
        self.assertEqual(step.cwd, runner.ATTACKER_DIR)
        self.assertEqual(step.env, {"PYTHONUNBUFFERED": "1"})
        self.assertTrue(step.display.endswith(
            "&& PYTHONUNBUFFERED=1 .venv/bin/python run.py --defend --adaptive"))

    def test_unset_options_are_omitted_so_config_defaults_apply(self):
        (step,) = runner.run_steps()
        self.assertEqual(step.argv[1:], ["run.py"])

    def test_all_options_pass_through_in_order(self):
        (step,) = runner.run_steps(waves=1, wave_size=5, pause=0, label="smoke",
                                   defend=True, adaptive=True)
        self.assertEqual(step.argv[1:], ["run.py", "--waves", "1", "--wave-size", "5",
                                         "--pause", "0", "--label", "smoke",
                                         "--defend", "--adaptive"])

    def test_pause_zero_is_kept(self):
        # 0 is falsy; it must still be passed, or run.py would wait 60 s.
        (step,) = runner.run_steps(pause=0)
        self.assertIn("--pause", step.argv)

    def test_adaptive_debug_sets_env(self):
        (step,) = runner.run_steps(adaptive=True, adaptive_debug=True)
        self.assertEqual(step.env["ADAPTIVE_DEBUG"], "1")
        self.assertIn("ADAPTIVE_DEBUG=1", step.display)

    def test_tee_appears_in_display(self):
        (step,) = runner.run_steps(tee="/tmp/x.txt")
        self.assertEqual(step.tee, "/tmp/x.txt")
        self.assertTrue(step.display.endswith("2>&1 | tee /tmp/x.txt"))

    def test_label_with_spaces_is_quoted(self):
        (step,) = runner.run_steps(label="my run")
        self.assertIn("--label 'my run'", step.display)

    def test_default_tee_path(self):
        p = runner.default_tee_path("smoke", datetime(2026, 11, 20, 9, 5, 7))
        self.assertEqual(p, os.path.join(runner.TRANSCRIPT_DIR, "smoke-20261120_090507.txt"))
        self.assertTrue(os.path.basename(runner.default_tee_path(None)).startswith("run-"))


class TeeTranscript(unittest.TestCase):
    def test_transcript_starts_with_command_then_output(self):
        # Runs a harmless stand-in child process (no Docker/Ollama/Claude).
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sub", "t.txt")  # also checks the folder gets created
            step = runner._step("stand-in", ["python3", "-c", "print('hello'); raise SystemExit(3)"],
                                tee=path)
            with redirect_stdout(io.StringIO()) as screen:
                res = runner._run_tee(step, dict(os.environ))
            with open(path) as f:
                lines = f.read().splitlines()
        self.assertTrue(lines[0].startswith("# "))           # timestamp
        self.assertEqual(lines[1], f"$ {step.display}")
        self.assertEqual(lines[3], "hello")                   # output follows a blank line
        self.assertEqual(screen.getvalue(), "hello\n")        # header is file-only
        self.assertEqual(res.returncode, 3)


class OtherCommands(unittest.TestCase):
    def test_up_down(self):
        (up,) = runner.compose_steps("up")
        (down,) = runner.compose_steps("down")
        self.assertEqual(up.argv, ["docker", "compose", "-f", runner.COMPOSE_FILE, "up", "-d"])
        self.assertEqual(down.argv[-1], "down")

    def test_reset_runs_reset_state_in_mcp_venv_then_reloads(self):
        reset, reload = runner.reset_steps()
        self.assertEqual(reset.cwd, runner.MCP_DIR)
        self.assertEqual(reset.argv, [os.path.join(runner.MCP_DIR, ".venv/bin/python"),
                                      "reset_state.py"])
        self.assertEqual(reload.argv, ["docker", "exec", "waf", "nginx", "-s", "reload"])

    def test_server_start_display_is_shell_equivalent(self):
        step = runner.server_start_step()
        self.assertEqual(step.argv[1:], ["server.py"])
        self.assertIn("PYTHONUNBUFFERED=1 .venv/bin/python server.py >", step.display)
        self.assertTrue(step.display.endswith("2>&1 &"))

    def test_test_steps_cover_three_subprojects_plus_runner(self):
        steps = runner.test_steps()
        self.assertEqual([n for n, _ in steps],
                         ["mcp-server", "defensive-agent", "attacker-pipeline", "runner"])
        for _name, step in steps[:3]:
            # Step.cwd is typed `str | None`; a venv step always sets it.
            assert step.cwd is not None
            self.assertEqual(step.argv[0], os.path.join(step.cwd, ".venv/bin/python"))
            self.assertEqual(step.argv[1:], ["-m", "unittest", "discover", "-s", "tests", "-t", "."])
        self.assertEqual(steps[3][1].argv[0], "python3")

    def test_metrics_step_runs_metrics_py_in_attacker_venv(self):
        step = runner.metrics_step("/m/run_x")
        self.assertEqual(step.argv, [os.path.join(runner.ATTACKER_DIR, ".venv/bin/python"),
                                     "metrics.py", "/m/run_x"])
        self.assertEqual(step.cwd, runner.ATTACKER_DIR)

    def test_compare_step_all_runs_or_explicit_list(self):
        self.assertEqual(runner.compare_step().argv[1:], ["metrics.py", "--compare"])
        self.assertEqual(runner.compare_step(["/a", "/b"]).argv[1:],
                         ["metrics.py", "--compare", "--runs", "/a", "/b"])

    def test_analyze_step_passes_explicit_csv(self):
        step = runner.analyze_step("/x/run_a.csv")
        self.assertEqual(step.argv[1:], ["analyze.py", "/x/run_a.csv"])
        self.assertEqual(step.cwd, runner.ATTACKER_DIR)

    def test_mcp_probe_uses_configured_url(self):
        self.assertEqual(runner.mcp_probe_step().argv[-1], runner.MCP_URL)


class Display(unittest.TestCase):
    def test_home_paths_shortened_but_runnable(self):
        home = os.path.expanduser("~")
        self.assertEqual(runner._short(os.path.join(home, "a", "b")), "~/a/b")
        self.assertEqual(runner._short("/etc/x"), "/etc/x")
        self.assertEqual(runner._quote("~/a b"), "~/'a b'")


class Parsers(unittest.TestCase):
    def test_docker_inspect(self):
        out = "/waf running healthy\n/juice-shop running \n"
        self.assertEqual(runner.parse_docker_inspect(out),
                         {"waf": "running healthy", "juice-shop": "running"})

    def test_ollama_model_matching(self):
        tags = '{"models": [{"name": "llama3:latest"}, {"name": "mistral:7b"}]}'
        self.assertTrue(runner.ollama_has_model(tags, "llama3"))
        self.assertFalse(runner.ollama_has_model(tags, "llama3.1"))
        self.assertFalse(runner.ollama_has_model("not json", "llama3"))

    def test_anthropic_key_never_returns_value(self):
        with tempfile.TemporaryDirectory() as d:
            env_file = os.path.join(d, ".env")
            with open(env_file, "w") as f:
                f.write('# comment\nANTHROPIC_API_KEY="sk-secret-123"\n')
            ok, where = runner.anthropic_key_status({}, env_file)
            self.assertTrue(ok)
            self.assertNotIn("sk-secret", where)
            ok, where = runner.anthropic_key_status({"ANTHROPIC_API_KEY": "sk-x"}, env_file)
            self.assertEqual((ok, where), (True, "environment"))

    def test_anthropic_key_empty_or_missing(self):
        with tempfile.TemporaryDirectory() as d:
            env_file = os.path.join(d, ".env")
            with open(env_file, "w") as f:
                f.write("ANTHROPIC_API_KEY=\n")
            self.assertFalse(runner.anthropic_key_status({}, env_file)[0])
            self.assertFalse(runner.anthropic_key_status({}, os.path.join(d, "nope"))[0])

    def test_latest_csv_by_mtime_skipping_agent_csv(self):
        with tempfile.TemporaryDirectory() as d:
            def touch(name, t):
                p = os.path.join(d, name)
                open(p, "w").close()
                os.utime(p, (t, t))
                return p
            now = time.time()
            touch("run_zzz_20260101_000000.csv", now - 100)   # sorts last by name, but older
            newest = touch("run_aaa_20261120_000000.csv", now - 10)
            touch("run_aaa_20261120_000000_agent.csv", now)    # newest file, wrong schema
            self.assertEqual(runner.latest_metrics_csv(d), newest)
            self.assertIsNone(runner.latest_metrics_csv(os.path.join(d, "empty")))

    def test_latest_csv_includes_run_folders(self):
        with tempfile.TemporaryDirectory() as d:
            flat = os.path.join(d, "run_old_20261120_000000.csv")
            open(flat, "w").close()
            os.utime(flat, (time.time() - 100,) * 2)
            os.makedirs(os.path.join(d, "run_new_20261127_000000"))
            waves = os.path.join(d, "run_new_20261127_000000", "waves.csv")
            open(waves, "w").close()
            self.assertEqual(runner.latest_metrics_csv(d), waves)

class CliAndDryRun(unittest.TestCase):
    def _main(self, argv):
        buf = io.StringIO()
        with mock.patch("subprocess.run") as run, mock.patch("subprocess.Popen") as popen, \
                redirect_stdout(buf):
            rc = runner.main(argv)
        self.assertFalse(run.called, f"{argv} ran a subprocess in dry-run")
        self.assertFalse(popen.called, f"{argv} started a process in dry-run")
        return rc, buf.getvalue()

    def test_dry_run_never_executes_anything(self):
        for argv in (["up"], ["down"], ["check"], ["reset"], ["reset", "--restart-server"],
                     ["server", "start"], ["server", "status"], ["test"],
                     ["run", "--defend", "--adaptive", "--tee"], ["compare"],
                     ["compare", "--runs", "/a"], ["metrics", "/m/run_x"],
                     ["summary", "/m/run_x"], ["trials", "3", "--label", "x", "--defend"]):
            rc, _ = self._main(argv + ["--dry-run"])
            self.assertEqual(rc, 0, argv)

    def test_dry_run_accepted_before_subcommand(self):
        rc, out = self._main(["--dry-run", "up"])
        self.assertIn("docker compose", out)

    def test_dry_run_check_never_shows_key(self):
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-should-not-appear"}):
            _, out = self._main(["check", "--dry-run"])
        self.assertNotIn("sk-should-not-appear", out)

    def test_dry_run_run_prints_preflight_and_command(self):
        _, out = self._main(["run", "--defend", "--adaptive", "--dry-run"])
        self.assertIn("curl -s -m 3 -o /dev/null", out)
        self.assertIn(".venv/bin/python run.py --defend --adaptive", out)

    def test_dry_run_summary_shows_metrics_then_analyze(self):
        _, out = self._main(["summary", "/m/run_x", "--dry-run"])
        self.assertLess(out.index("metrics.py /m/run_x"), out.index("analyze.py /m/run_x"))

    def test_parser_passes_run_options(self):
        a = runner.build_parser().parse_args(
            ["run", "--waves", "1", "--wave-size", "5", "--pause", "0", "--label", "x", "--tee"])
        self.assertEqual((a.waves, a.wave_size, a.pause, a.label, a.tee), (1, 5, 0, "x", ""))
        self.assertIsNone(runner.build_parser().parse_args(["run"]).tee)


class Trials(unittest.TestCase):
    """`trials`: judging a trial, the per-trial order, stop-on-first-bad, and
    the batch record. Nothing real runs; the steps are faked."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.mdir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def _run_folder(self, name, completed=True, verdicts=None):
        path = os.path.join(self.mdir, name)
        os.makedirs(path)
        with open(os.path.join(path, "meta.json"), "w") as f:
            json.dump({"completed": completed}, f)
        if verdicts is not None:
            with open(os.path.join(path, "agent.csv"), "w") as f:
                f.write("wave_id,verdict\n" + "".join(f"{i},{v}\n" for i, v in enumerate(verdicts)))
        return name

    def _judge(self, rc, before, after):
        return runner.judge_trial(rc, set(before), set(after), metrics_dir=self.mdir)

    def test_good_trial_including_a_real_not_pass_verdict(self):
        f = self._run_folder("run_armB_1", verdicts=["PASS", "nothing tripped", "FAIL: 1 benign"])
        self.assertEqual(self._judge(0, [], [f]), (f, None))

    def test_bad_trials(self):
        ok = self._run_folder("run_ok")
        incomplete = self._run_folder("run_inc", completed=False)
        errored = self._run_folder("run_err", verdicts=["PASS", "error: credit balance too low"])
        self.assertIn("exited with code 1", self._judge(1, [], [ok])[1])
        self.assertIn("found 0", self._judge(0, [ok], [ok])[1])
        self.assertIn("found 2", self._judge(0, [], [ok, incomplete])[1])
        self.assertIn("not marked completed", self._judge(0, [], [incomplete])[1])
        folder, why = self._judge(0, [], [errored])
        self.assertEqual(folder, errored)
        self.assertIn("1 agent pass(es) errored", why)
        self.assertIn("credit balance", why)

    def test_missing_meta_is_bad(self):
        os.makedirs(os.path.join(self.mdir, "run_nometa"))
        self.assertIn("meta.json", self._judge(0, [], ["run_nometa"])[1])

    def test_run_folders_ignores_files_and_other_dirs(self):
        self._run_folder("run_a")
        os.makedirs(os.path.join(self.mdir, "other"))
        open(os.path.join(self.mdir, "run_old.csv"), "w").close()
        open(os.path.join(self.mdir, "batch_x.json"), "w").close()
        self.assertEqual(runner.run_folders(self.mdir), {"run_a"})

    def _args(self, **kw):
        a = runner.build_parser().parse_args(["trials", "2", "--label", "t"] +
                                             (["--defend"] if kw.pop("defend", True) else []))
        a.dry_run = False
        for k, v in kw.items():
            setattr(a, k, v)
        return a

    def _one_trial(self, args, sudo_ok=True, run_rc=0):
        events = []
        new = self._run_folder("run_t_new")
        listings = iter([set(), {new}])

        def fake_execute(step, tag, dry_run, capture=False, check=False):
            events.append(step.argv[1] if "python" in step.argv[0] else step.argv[0])
            return mock.Mock(returncode=run_rc if "run.py" in step.argv else 0)

        with mock.patch.object(runner, "server_stop", side_effect=lambda a: events.append("stop") or 0), \
                mock.patch.object(runner, "server_start", side_effect=lambda a: events.append("start") or 0), \
                mock.patch.object(runner, "sudo_still_valid", side_effect=lambda: events.append("sudo?") or sudo_ok), \
                mock.patch.object(runner, "execute", side_effect=fake_execute), \
                mock.patch.object(runner, "run_folders", side_effect=lambda *a: next(listings)), \
                mock.patch.object(runner, "judge_trial",  # the real one, pointed at the temp dir
                                  side_effect=lambda rc, b, a: JUDGE(rc, b, a, metrics_dir=self.mdir)), \
                redirect_stdout(io.StringIO()):
            rec = runner.run_one_trial(args, 1, 2)
        return events, rec

    def test_trial_order_stop_sudo_reset_start_run(self):
        events, rec = self._one_trial(self._args())
        self.assertEqual(events, ["stop", "sudo?", "reset_state.py", "docker", "start", "run.py"])
        self.assertTrue(rec["ok"], rec)
        self.assertEqual(rec["folder"], "run_t_new")
        self.assertTrue(rec["transcript"].startswith("runner/state/transcripts/t-"))

    def test_undefended_trial_never_starts_the_server(self):
        events, _ = self._one_trial(self._args(defend=False))
        self.assertNotIn("start", events)

    def test_expired_sudo_stops_before_reset(self):
        events, rec = self._one_trial(self._args(), sudo_ok=False)
        self.assertEqual(events, ["stop", "sudo?"])
        self.assertFalse(rec["ok"])
        self.assertIn("sudo", rec["reason"])

    def _batch(self, outcomes, count=3):
        args = self._args()
        args.count = count
        calls = []

        def trial(a, n, total):
            calls.append(n)
            ok = outcomes[n - 1]
            return {"trial": n, "folder": f"run_t_{n}", "ok": ok,
                    "reason": None if ok else "run.py exited with code 1", "transcript": None,
                    "started_at": "s", "finished_at": "f", "minutes": 1.0}

        with mock.patch.object(runner, "trials_preflight",
                               return_value=(True, {"defender_model": "m", "git_commit": "abc",
                                                    "git_dirty": False})), \
                mock.patch.object(runner, "run_one_trial", side_effect=trial), \
                mock.patch.object(runner, "SudoKeepAlive"), \
                mock.patch.object(runner, "execute") as ex, \
                mock.patch.object(runner, "METRICS_DIR", self.mdir), \
                redirect_stdout(io.StringIO()) as out:
            with mock.patch.object(runner, "batch_path",
                                   side_effect=lambda label: os.path.join(self.mdir, "batch_t.json")):
                rc = runner.cmd_trials(args)
        with open(os.path.join(self.mdir, "batch_t.json")) as f:
            record = json.load(f)
        return rc, calls, record, ex, out.getvalue()

    def test_batch_stops_on_first_bad_trial_and_records_it(self):
        rc, calls, record, ex, out = self._batch([True, False, True])
        self.assertEqual((rc, calls), (1, [1, 2]))
        self.assertEqual(record["stopped_because"], "trial 2: run.py exited with code 1")
        self.assertEqual([t["ok"] for t in record["trials"]], [True, False])
        self.assertEqual((record["requested"], record["defender_model"], record["git_commit"]),
                         (3, "m", "abc"))
        self.assertIsNotNone(record["finished_at"])
        self.assertIn("runner.py trials 2 with the same options", out)
        self.assertIn("--compare", ex.call_args.args[0].argv)  # compare still runs at the end

    def test_full_batch_succeeds(self):
        rc, calls, record, _, _ = self._batch([True, True, True])
        self.assertEqual((rc, calls, record["stopped_because"]), (0, [1, 2, 3], None))

    def test_preflight_refuses_wrong_model_and_dirty_tree(self):
        def fake_execute(step, tag, dry_run, capture=False, check=False):
            out = {"rev-parse": "abc1234\n", "status": " M attacker-pipeline/core/fire.py\n"}
            for k, v in out.items():
                if k in step.argv:
                    return mock.Mock(returncode=0, stdout=v)
            if "-c" in step.argv:
                return mock.Mock(returncode=0, stdout="claude-other\n")
            return mock.Mock(returncode=0, stdout="")

        for allow_dirty, expect_ok in ((False, False), (True, False)):
            args = self._args(allow_dirty=allow_dirty)
            with mock.patch.object(runner, "readiness", return_value=[]), \
                    mock.patch.object(runner, "mcp_is_up", return_value=False), \
                    mock.patch.object(runner, "execute", side_effect=fake_execute) as ex, \
                    redirect_stdout(io.StringIO()) as out:
                ok, facts = runner.trials_preflight(args)
            self.assertEqual(ok, expect_ok)
            self.assertEqual((facts["git_commit"], facts["git_dirty"], facts["defender_model"]),
                             ("abc1234", True, "claude-other"))
            self.assertIn("expected claude-opus-5", out.getvalue())
            self.assertEqual("uncommitted" in out.getvalue(), not allow_dirty)
            # never asks for the sudo password when it isn't going to start
            self.assertFalse(any(c.args[0].argv[:2] == ["sudo", "-v"] for c in ex.call_args_list))

    def test_batch_file_written_atomically(self):
        path = os.path.join(self.mdir, "sub", "batch_x.json")
        runner.write_batch(path, {"a": 1})
        with open(path) as f:
            self.assertEqual(json.load(f), {"a": 1})
        self.assertEqual(os.listdir(os.path.dirname(path)), ["batch_x.json"])


JUDGE = runner.judge_trial


if __name__ == "__main__":
    unittest.main()
