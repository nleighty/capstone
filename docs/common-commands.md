# Common Commands

Day-to-day operation reference for the WAF environment, Ollama, and the attacker pipeline. For the
narrated advisor-demo script, see `docs/demo-walkthrough.md`; for what each piece actually is, see
`waf-defense/docs/Sprint1_Summary.md` and `attacker-pipeline/docs/Sprint2_Summary.md`.

## Runner (the easy way)

`runner/runner.py` wraps everything below in one tool. It needs only plain `python3` (it calls each
subproject's own venv). **Every subcommand prints the exact shell command(s) before running them**,
so this section and the manual sections below always agree. Add `--dry-run` to any subcommand to
print the commands without running anything, and `--help` to see its options.

A fresh closed-loop run, in order:
```bash
cd ~/capstone
python3 runner/runner.py check               # Docker, Ollama+llama3, MCP server, API key (OK/FAIL each)
python3 runner/runner.py up                  # only if Docker isn't up
python3 runner/runner.py reset               # clean slate; sudo prompts for your password
python3 runner/runner.py server start        # MCP server in the background; shows its startup lines
python3 runner/runner.py run --waves 3 --wave-size 20 --defend --label smoke --tee
python3 runner/runner.py summary             # newest run: per-wave bypasses, agent MTTM, analyze.py
```

| Command | Does |
|---|---|
| `up` / `down` | `docker compose up -d` / `down` for the WAF + Juice Shop |
| `check` | Read-only readiness report. The API key is reported as set/not set, never printed |
| `server start\|stop\|restart\|status\|log` | MCP server as a background process; PID + log in `runner/state/` (`log` follows it, Ctrl+C to stop following) |
| `reset [--restart-server]` | `reset_state.py` + `nginx -s reload`. `--restart-server` stops and restarts a runner-started server around the reset |
| `run [...]` | `attacker-pipeline/run.py`, same flags (`--waves --wave-size --pause --label --defend --adaptive`) plus `--adaptive-debug` (sets `ADAPTIVE_DEBUG=1`) and `--tee [PATH]` (save the console; default `runner/state/transcripts/<label>-<timestamp>.txt`). Unset flags use `config.py` defaults (5 waves × 50, 60 s pause). `--defend` checks the server is up first |
| `summary [RUN]` | The `metrics` table, then `analyze.py`'s bypass-pattern report. RUN = a run folder (`metrics/run_<label>_<ts>/`) or an old flat CSV. Default: newest run by time |
| `metrics [RUN]` | One run's evaluation metrics: bypass per wave, α, MTTM, RGI, RFPR (`attacker-pipeline/metrics.py`; also rewrites the run's `metrics.json`). Every run also prints this table when it finishes |
| `compare [--runs RUN ...]` | Groups completed runs into arms by their `meta.json` (A / B / C × model × size) and prints mean ± SD, min–max, the per-wave curve, and Mann–Whitney U p-values between arms; writes `metrics/comparison.json` |
| `trials N --label L [run flags] [--allow-dirty] [--expect-model M]` | Unattended batch of one arm: N times `server stop` → `reset` → `server start` (`--defend` only) → `run --tee`. Checks readiness, git (refuses uncommitted tracked changes unless `--allow-dirty`) and, with `--defend`, that the agent uses `claude-opus-5`; asks for the sudo password **once** up front and keeps it fresh in the background. **Stops at the first bad trial** (non-zero exit, incomplete `meta.json`, or an `error:` agent row); finished trials are kept, so rerun with the shortfall to top up. Writes `metrics/batch_<label>_<ts>.json` after every trial, then runs `compare`. Windows must not sleep during an overnight batch (WSL freezes with it) |
| `test` | All three subprojects' unit tests in their own venvs, plus the runner's; PASS/FAIL per suite |

Quick smoke test (what the old `--smoke-test` idea was for):
`python3 runner/runner.py run --waves 1 --wave-size 5 --pause 0 --label smoke`

The rest of this file is the **manual reference**: what the runner runs, for when you want to do a
step by hand or understand it.

---

Sections below are in the order you'd actually run them for a fresh test: infra up, MCP server up
(it reads logs from an offset captured at startup, so it must be running *before* traffic fires or
it silently misses everything already sitting in the logs), then fire traffic, then
inspect/act on it.

## Docker (WAF + Juice Shop)

Start:
```bash
docker compose -f ~/capstone/waf-defense/docker-compose.yml up -d
```
Status:
```bash
docker compose -f ~/capstone/waf-defense/docker-compose.yml ps
```
Stop, keeping containers (short break):
```bash
docker compose -f ~/capstone/waf-defense/docker-compose.yml stop
```
Resume stopped containers:
```bash
docker compose -f ~/capstone/waf-defense/docker-compose.yml start
```
Full teardown / clean slate (removes containers + network, not images — next `up -d` is still fast):
```bash
docker compose -f ~/capstone/waf-defense/docker-compose.yml down
```
Tail the live WAF log:
```bash
tail -f ~/capstone/waf-defense/logs/error.log
```
Manual known-payload sanity check (expect `403`):
```bash
curl -s -o /dev/null -w "status: %{http_code}\n" "http://localhost:8080/rest/products/search?q=<script>alert(1)</script>"
```

## Ollama

Installed via the official installer as a systemd service (`ollama.service`), backed by
`/usr/local/bin/ollama` — see `attacker-pipeline/docs/debug-notes-sprint2-log-granularity.md` for
the migration history (this WSL2 distro needed systemd enabled via `/etc/wsl.conf` first, since it
had none). The service is enabled, so it starts automatically whenever this WSL distro boots — no
manual `ollama serve` step needed day-to-day.

Status:
```bash
systemctl status ollama
```
Start / stop / restart (rarely needed — it's already running):
```bash
sudo systemctl start ollama
sudo systemctl stop ollama
sudo systemctl restart ollama
```
Tail the service log:
```bash
journalctl -u ollama -f
```
Confirm it's up and `llama3` is loaded:
```bash
curl -s http://localhost:11434/api/tags
```
Warm up the model once after starting (avoids a slow first call later):
```bash
curl -s http://localhost:11434/api/generate -d '{"model":"llama3","prompt":"hello","stream":false}'
```

## Resetting to a clean slate (do this before starting the server, not after firing a wave)

Clears `ai_generated_rules.conf`, truncates the WAF log files, and deletes the MCP server's
persisted breach-tally state (prompts for `sudo`, run from a real terminal, not
scripted/non-interactively):
```bash
cd ~/capstone/mcp-server
source .venv/bin/activate
python3 reset_state.py
docker exec waf nginx -s reload
```
Expect the server's startup warning `modsec_audit.log: no checkpoint, but file already has N bytes`
even right after a reset: the `waf` container's Docker healthcheck hits `/healthz` every 30s and
ModSecurity audit-logs each one, so the audit log is non-empty within seconds. That's harmless — the
warning only matters if attack traffic fired before the server started. Same for a stray manual
`curl` sanity check landing in `access.log`/`error.log` between the reset and the server start.

If `server.py` is already running when you do this, stop and restart it afterward — it only reads
the state file at startup, so a reset while it's running won't be picked up until it restarts.

Manual log truncation only, if you don't want the rest of `reset_state.py`'s cleanup (requires
`sudo` since the container writes these as its own `nginx` user, uid 101, via the bind mount):
```bash
sudo truncate -s 0 /home/nicle/capstone/waf-defense/logs/access.log /home/nicle/capstone/waf-defense/logs/error.log /home/nicle/capstone/waf-defense/logs/modsec_audit.log
```

## Running the MCP server

Start this **before** firing any traffic — it captures each log's starting offset at startup, so
anything already in the logs before it starts is silently skipped, not backfilled. Standalone
service, listens on `http://127.0.0.1:8000/mcp` (streamable-HTTP) until stopped:
```bash
cd ~/capstone/mcp-server
source .venv/bin/activate
python3 server.py
```
Prints a startup line per log noting the offset it's starting from — watch for it, especially a
"file already has N bytes" warning, which means traffic fired before this start and will be missed.

Exposes 7 tools to any MCP client: `read_waf_logs`, `get_breach_status`, `read_current_rule`,
`test_waf_configuration`, `write_idempotent_rule`, `reload_waf`, `verify_rule`. The first 5 are Sprint 3's original
set (see `mcp-server/docs/Sprint3_Summary.md`); `read_current_rule` was added in Sprint 4
(`defensive-agent/docs/Sprint4_Summary.md`) so the defensive agent can see what it's about to
overwrite before deciding whether to extend or replace an existing rule. `verify_rule` was added in
Sprint 4.5 (`defensive-agent/docs/Sprint4.5_Cleanup.md`): after a reload it replays the requests
recorded as bypasses plus a small benign set through the live WAF. **After pulling a change that
adds a tool, restart `server.py`** - the agent looks tools up by name and fails if the running
server predates them.

## Running the tests

All test suites are offline — no WAF/Docker/Ollama/network needed (they use temp files and
stub out the model/HTTP calls) — so they run regardless of whether the stack is up. Each
subproject has its own venv; run each from its own root (`-t .` sets the import base, which is
why the `cd` matters). A good run ends in `OK`; a failure prints a `FAIL:`/`ERROR:` block and a
final `FAILED` line.

MCP server (log parsing, rule writing, rule-verification logic):
```bash
cd ~/capstone/mcp-server
source .venv/bin/activate
python -m unittest discover -s tests -t .
```
Attacker pipeline (the `core/mutate.py` degenerate-variant filter):
```bash
cd ~/capstone/attacker-pipeline
source .venv/bin/activate
python -m unittest discover -s tests -t .
```
To run one test case while iterating, name it by module path, e.g.:
```bash
python -m unittest tests.test_rule_writer_and_verifier.Verifier
```
These do not prove a rule actually blocks anything — that is what the agent's `verify_rule` tool
does against the live WAF.

## Running the attacker pipeline

Fire this only after `server.py` (above) is already running:
```bash
cd ~/capstone/attacker-pipeline
source .venv/bin/activate
python3 run.py [--waves N] [--wave-size N] [--pause SECONDS] [--label TEXT] [--defend] [--adaptive]
```

| Flag | Default | Use |
|---|---|---|
| `--waves` | `config.NUM_WAVES` (5) | Number of attack waves to fire |
| `--wave-size` | `config.WAVE_SIZE` (50) | Payloads per wave |
| `--pause` | `config.WAVE_PAUSE_SECONDS` (60) | Seconds between waves |
| `--label` | none | Tags the output filename (`run_<label>_<timestamp>.csv`) — use for demo/rehearsal runs so they're never mistaken for real baseline data |
| `--defend` | off | Run the defensive agent after every wave (closed loop; MCP server must be running) |
| `--adaptive` | off | Feed each wave's per-seed results (403 vs. not) back into the next wave's mutation prompt. Black-box: status codes only, never the WAF's rules or logs. Wave 1 is open-loop. Off by default so the fixed attacker stays comparable |

Common invocations:
- Real baseline capture (defaults): `python3 run.py`
- Quick smoke test: `python3 run.py --waves 1 --wave-size 5 --pause 0`
- Advisor demo: `python3 run.py --waves 1 --label demo`
- **Closed loop (attack → defend → attack)**: `python3 run.py --defend` (MCP server must be running;
  `defensive-agent/.env` needs the API key). The agent runs after every wave; results go to
  `metrics/run_<id>_agent.csv`. Smoke version: `python3 run.py --waves 3 --wave-size 20 --defend --label smoke`
- **Adaptive attacker (learning vs. learning)**: `python3 run.py --defend --adaptive`. Smoke version:
  `python3 run.py --waves 3 --wave-size 20 --defend --adaptive --label adaptive`. To see the feedback
  each wave 2+ prompt carried (it isn't logged otherwise), prefix `ADAPTIVE_DEBUG=1` — it prints one
  `[mutate] adaptive: …` line per seed with its bypassed/blocked example counts.

For proposed-but-not-yet-built CLI flags, see `attacker-pipeline/docs/future-improvements.md`.

## Inspecting results by hand (`demo_client.py`)

A small interactive MCP client with a numbered menu over five of the server's seven tools
(`read_waf_logs`, `get_breach_status`, `test_waf_configuration`, `write_idempotent_rule`,
`reload_waf`; it predates `read_current_rule` and `verify_rule`, which it doesn't offer), for exercising them
manually without a live agent involved (e.g. isolating whether a tool call works on its own before
blaming the agent). Requires `server.py` already running:
```bash
cd ~/capstone/mcp-server
source .venv/bin/activate
python3 demo_client.py
```
Pick a tool by number, fill in the prompted arguments (blank keeps the default where one exists),
`q` to quit. For `read_waf_logs`, it calls `get_breach_status()` first and defaults `lines` to the
current total blocked-request count (floor of 50) instead of a fixed guess, so it won't silently
miss lines from a larger-than-expected wave. See `docs/demo-walkthrough-mcp.md` for a full
rehearsable script built around this client.

## Running the defensive agent

A single "dry run" pass: connects to the MCP server, checks every endpoint via
`get_breach_status()`, and for any that have tripped the breach threshold, autonomously runs
`read_waf_logs` (optional context) → `write_idempotent_rule` → `test_waf_configuration` →
`reload_waf` → `verify_rule` (revising up to 3 times if it fails), printing each step as it happens. Runs once and exits — this is a human-triggered dry
run, not a polling loop (see `defensive-agent/docs/Sprint4_Summary.md`). Requires `server.py`
already running and a wave already fired:
```bash
cd ~/capstone/defensive-agent
source .venv/bin/activate
python3 agent.py
```
Needs `ANTHROPIC_API_KEY` set in `defensive-agent/.env`, a gitignored file you create yourself
with one line: `ANTHROPIC_API_KEY=<your key>`. `config.py` loads it with python-dotenv at
startup. The same file can also set the optional overrides `config.py` reads, such as
`ANTHROPIC_MODEL` or `MCP_SERVER_URL`.

## Metrics output

Since 2026-11-27 each run writes its own folder, `attacker-pipeline/metrics/run_<label>_<timestamp>/`,
holding `waves.csv` (one row per payload), `agent.csv` (with `--defend`), `rfpr.csv` (the benign
passes), `meta.json` (how the run was started: flags, defender model, git commit, `completed`) and
`metrics.json` (see `harness/run_dir.py`). `runner trials` also writes `batch_<label>_<ts>.json`, and
`runner compare` writes `comparison.json`. **Metrics data is committed, not gitignored**: the
evaluation data goes in the public repo. The evaluation runs (arms A/B/C) are the `run_arm*` folders;
dry runs are archived in `metrics/dry_runs_archive/`. Older runs used flat `run_<id>.csv` files,
which the tools still read. The August Sprint 2 baseline (`run_baseline_20260809_140007.csv`) was deleted on
2026-11-27 as superseded by arm A; it's still in git history.

## Analyzing bypass patterns

What got through the WAF, and which obfuscation techniques correlate with bypassing (see
`docs/sprint-4.6-direction.md` §1):

```bash
cd ~/capstone/attacker-pipeline
python3 analyze.py                 # newest run in metrics/
python3 analyze.py metrics/run_armA_20261127_150055   # a specific run folder or CSV (or several, merged)
```
