# An Adaptive Defense Framework Against GenAI-Driven Web Payload Polymorphism Using MCP

Graduate capstone, COMPSCI 789, University of Wisconsin–Whitewater, Fall 2026.
Nic Leighty · Advisor: Dr. Jiazhen Zhou

Generative AI lets an attacker rewrite SQL-injection and XSS payloads faster than anyone can update
a web application firewall (WAF) by hand. This project builds a closed loop that pits an AI attacker
against an AI defender, and measures the result:

- **Attacker:** a local LLM (Llama-3 via Ollama) mutates 16 seed payloads and fires them in waves of
  50 at OWASP Juice Shop, through an Nginx + ModSecurity WAF running the OWASP Core Rule Set (CRS).
- **Defender:** after every wave, a Claude-powered LangGraph agent works through a custom
  [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server. It writes a new WAF rule,
  tests it, reloads the WAF, and verifies the rule against the recorded attacks and a set of benign
  requests. If verification fails, it revises the rule.
- **Evaluation:** a separate test harness scores each run on mean time to mitigation (MTTM), bypass
  decay (α), rule generality (RGI) and regressive false positives (RFPR).

Everything runs locally (Docker on WSL2). Only the defender's model calls go to the cloud.

## Results

30 trials, each 5 waves × 50 mutated payloads. Values are mean ± SD across trials.

| | A: CRS only (n = 5) | B: CRS + agent (n = 15) | C: CRS + agent vs. adaptive attacker (n = 10) |
|---|---|---|---|
| Bypass rate, whole run | 24.3% ± 1.7 | 8.9% ± 1.6 | 12.3% ± 1.9 |
| Bypass rate, last wave | 20.0% ± 1.4 | 2.5% ± 1.8 | 7.6% ± 4.5 |
| MTTM (wave end → verified rule) | — | 112 s ± 23 | 116 s ± 28 |
| RGI (unseen variants an AI rule caught that CRS missed) | — | 75% ± 10 | 70% ± 7 |
| Trials with a regressive false positive (1 of 100 benign) | 0 of 5 | 5 of 15 | 2 of 10 |

After Holm–Bonferroni correction (Mann–Whitney U, 11 tests), the bypass-rate differences hold:
- The agent beats CRS alone against both the fixed and the adaptive attacker.
- The adaptive attacker does better than the fixed one against the same agent.

MTTM, RGI and α show no significant differences. "Bypass" means the WAF didn't return a 403; it
doesn't mean the exploit succeeded. Full results, method and caveats:
[`docs/evaluation-plan.md`](docs/evaluation-plan.md). The raw per-trial data is committed under
[`attacker-pipeline/metrics/`](attacker-pipeline/metrics/).

## Repository map

| Path | What it is |
|---|---|
| [`waf-defense/`](waf-defense/) | Docker Compose environment: Juice Shop + the Nginx/ModSecurity/CRS WAF, and the file the agent writes rules into |
| [`attacker-pipeline/`](attacker-pipeline/) | Llama-3 payload mutation, attack firing, the test harness and the metrics (`harness/metrics.py`); seed and benign payloads in `payloads/` |
| [`mcp-server/`](mcp-server/) | The MCP server: 7 tools (read logs, breach status, read/write/test/reload rules, verify a rule) and per-endpoint breach tracking |
| [`defensive-agent/`](defensive-agent/) | The LangGraph + Claude agent that uses those tools |
| [`runner/`](runner/) | One command-line front end for the whole system (start, reset, run, compare results, batch trials) |
| [`docs/`](docs/) | Proposal, design notes, evaluation plan and results, meeting notes, demo scripts, the code-review notes, and the presentation |
| [`SECURITY.md`](SECURITY.md) | Trust model: what this lab setup does and doesn't protect |

Each subproject has its own `docs/` folder with sprint summaries and debugging notes.

## Running it

**Requirements:** Docker, [Ollama](https://ollama.com) with the `llama3` model, Python 3.10+, and
an Anthropic API key for the defensive agent.

1. **One-time setup.** Give each Python subproject (`attacker-pipeline/`, `mcp-server/`,
   `defensive-agent/`) its own virtual environment:
   ```bash
   cd attacker-pipeline && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
   ```
   Repeat for the other two.
2. **API key.** Put `ANTHROPIC_API_KEY=...` in `defensive-agent/.env`. That file is gitignored.
3. **Run.** From the repo root:
   ```bash
   python3 runner/runner.py check          # Docker, Ollama, MCP server, API key
   python3 runner/runner.py up             # start the WAF + Juice Shop
   python3 runner/runner.py reset          # clean slate (asks for sudo)
   python3 runner/runner.py server start   # MCP server in the background
   python3 runner/runner.py run --waves 3 --wave-size 20 --defend --label demo
   python3 runner/runner.py compare        # mean ± SD and tests across all completed runs
   ```

The runner prints every underlying command before running it. Add `--dry-run` to any command to see
what it would do without doing it. [`docs/common-commands.md`](docs/common-commands.md) has the full
reference, including the manual commands the runner wraps. All four test suites run offline with
`python3 runner/runner.py test`.

**This is a lab setup, not a production defense.** The MCP server has no authentication and relies
on listening only on loopback. See [`SECURITY.md`](SECURITY.md) before running it anywhere shared.

## How this was built

### AI acknowledgement

Written in the recommended format from the UWW Libraries guide
([Acknowledge Generative AI Use](https://libguides.uww.edu/AI/acknowledge-ai)):

- I acknowledge the use of Claude Code (https://claude.com/claude-code) to write, debug, review and
  document the software for this project. Its output was used in the project's code and
  documentation.
- I acknowledge the use of Gemini (https://gemini.google.com) for the initial system design. Its
  output was used as a starting point for the architecture.
- Prompts are not listed: there were too many across the project to list meaningfully. The
  standing instructions Claude Code worked under are in [`CLAUDE.md`](CLAUDE.md) (see below).
- Not covered by this statement: the Llama-3 attacker and the Claude defender agent are the system
  under study, described at the top of this README.

### How the work was split

I set the direction and made the design decisions; the reasoning behind them is recorded in
`docs/`. After the build sprints, I ran a dedicated code-review sprint: I walked the whole system
from concept down to individual lines, and that review found and fixed real bugs. The notes are in
[`docs/code-review/`](docs/code-review/). [`CLAUDE.md`](CLAUDE.md) is the AI assistant's working
instructions file: project context, conventions and documentation rules carried between sessions.
I kept it in the repo because it's part of how the work was done.
