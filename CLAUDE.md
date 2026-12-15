# Capstone Project

**Title:** An Adaptive Defense Framework Against GenAI-Driven Web Payload Polymorphism Using MCP
**Student:** Nic Leighty | **Advisor:** Jiazhen Zhou | **Semester:** Fall 2026 | **Credits:** 6
Full proposal: `docs/proposal/Proposal_20261004.pdf` (grant application with the evaluation plan + budget: `docs/proposal/Graduate_Research_Grant_Application_Project_Description.pdf`) (current — Claude on the defensive side;
architecture diagram also at `docs/proposal/diagram_20261004.png`). The original July versions
(`Proposal_20260703.pdf`, `diagram_20260609.png`) are kept alongside for history only.
`docs/proposal/Abstract_20261203.docx` is the abstract alone, updated to the finished system and
Tier 1 results (cut from the original `Proposal.docx` in OneDrive, so formatting matches).

## What this is
A self-healing WAF defense framework, orchestrated over MCP, that closes the loop between an
AI-driven attacker and an AI-driven defender:

- **Offensive side**: a local LLM (Ollama/Llama-3) obfuscates standard SQLi/XSS payloads into
  polymorphic variants and fires them at the target through the WAF.
- **Target + WAF**: OWASP Juice Shop behind an Nginx/ModSecurity (OWASP CRS) reverse proxy.
- **Defensive side**: a LangGraph agent, powered by Claude via the Anthropic API, that once a
  breach threshold is crossed reads WAF logs, identifies the mutation pattern, and writes a new
  idempotent WAF rule — via a custom Python MCP server (built on the official `mcp` SDK,
  `mcp-server/`) exposing: `read_waf_logs()`, `get_breach_status()`, `read_current_rule()`,
  `test_waf_configuration()`, `write_idempotent_rule()`, `reload_waf()`, `verify_rule()` (Sprint 4.5: replays
  recorded bypasses + a benign set against the live WAF). Using Claude here (vs. the
  proposal's default of Ollama/Llama-3 for both sides) is a Sprint 4 decision made with the advisor — see
  `docs/meeting-notes.md`, 2026-09-17 entry — that gives real independence between attacker and
  defender models; the offensive side stays on local Ollama/Llama-3 unchanged.
- **Evaluation**: an independent test harness scores each cycle on Mean Time to Mitigation (MTTM),
  Bypass Decay Rate (α, across attack waves of 50 payloads), Rule Generality Index (RGI — does a
  rule generalize to unseen variants, not just the one it was written for; **redefined 2026-11-13** as
  the AI rules' *added value over CRS*: share of unseen later-wave variants blocked by an AI rule
  (ID ≥ 1000000) that CRS let through — see `docs/post-review-fixes.md`, live-check result;
  scoped **site-wide**, since AI rules match on every URL, with an own- vs cross-endpoint breakdown —
  decided 2026-11-28, see `docs/evaluation-plan.md`, Dry runs), and Regressive False
  Positive Rate (RFPR, target 0% — patches must not break benign traffic).

Everything runs local/containerized (WSL2 host), zero budget, LLM-agnostic by design (defensive
side could swap to a different LLM via MCP; offensive side is intentionally hardcoded to the local
LLM since cloud LLMs guardrail against generating exploits).

## Timeline (see proposal for full detail/dates)
1. Environment Setup — Docker for WAF + Juice Shop, logging, rule-injection target ✅ **Sprint 1 done**
2. Attacker Pipeline & Test Harness — Ollama payload mutation, test orchestrator ✅ **Sprint 2 done**
3. MCP Server & Defenses — expose logs/rule-writing as MCP tools, threshold tracking ✅ **Sprint 3 done**
4. Agent Integration & Dry Runs — LangGraph agent wired to MCP tools, idempotent rule IDs
   ✅ **Sprint 4 done** — see `defensive-agent/docs/Sprint4_Summary.md`
4.5. Inserted clean-up sprint (prompt caching, linting, rule verification, auto-trigger question) —
   see `defensive-agent/docs/Sprint4.5_Cleanup.md`
4.6. Refinements & direction (degenerate-variant guard, bypass analyzer, SECURITY.md, prompt-
   injection/prod/automation analysis) ✅ **closed 2026-10-29** at a clean stopping point and merged
   to `main` — see `docs/sprint-4.6-direction.md` (top banner lists what's parked).
**Direction change (2026-10-29, after the end-of-4.6 advisor meeting):** feature work is paused.
The current phase is a **code-review / understanding sprint**: the student walks the whole system
concept → line-by-line on `main`, with Claude as tutor, not driver. The student leads execution and
direction; Claude explains, answers, and quizzes — it should not make code changes or pick next
steps unprompted during this phase. Any further build work (e.g. the parked agent auto-trigger
that Sprint 5 metrics depend on) is decided by the student based on how the review goes.
5. Automated Testing — multi-wave attack loops, collect MTTM/α/RGI/RFPR ✅ **Tier 1 done 2026-11-29**
   (arms A 5 / B 15 / C 10 trials; Holm-corrected results in `docs/evaluation-plan.md`, Results).
   Tier 2 (cross-model, threshold sensitivity) optional if time allows before 12-09.
6. Presentation, then report finalization. **Presentation 2026-12-09** (30 min: ~15 slides + ~15
   live demo); **first draft of the deck due 2026-12-04**. The report can finish after the
   presentation, which takes priority — see `docs/meeting-notes.md`, 2026-11-20 entry.

Timeline is agile/subject to change per the proposal — treat sprint summaries as the source of truth
over this list.

## Repo layout
- `README.md` (repo root) — the public front door, for graders and visitors: what the project is,
  the headline results table, a repo map, how to run it with the runner, and a "How this was built"
  note on AI assistance. Added 2026-12-02; keep its numbers in sync with
  `docs/evaluation-plan.md`.
- `SECURITY.md` (repo root) — the project's trust model: what the lab setup does and does not
  protect (MCP server is loopback-only with no auth; the `sudo`-to-wipe-logs property is an
  emergent Docker side effect, not enforced authz), and the minimum security deltas for a shared/
  prod environment. Written Sprint 4.6; pairs with `docs/sprint-4.6-direction.md` §6.
- `docs/` — project-wide material: the proposal, diagram, overall milestones, anything that spans
  subprojects.
  - `docs/design-notes.md` — pre-proposal architecture reasoning (threshold tracking approach,
    the Scoped Inclusion idempotency pattern, per-metric implementation notes, an early/superseded
    MCP server sketch, LLM-swapping approach). Read this before implementing the MCP server or the
    metrics/test-harness pieces — it's the "why" behind several proposal decisions.
  - `docs/meeting-notes.md` — advisor meeting log (scope decisions, meeting cadence, open questions
    raised by the advisor).
  - `docs/demo-walkthrough.md` — rehearsable, self-run script for demoing the offensive pipeline
    concept of operations to the advisor (or anyone else) without relying on an AI executing it live.
  - `docs/demo-walkthrough-mcp.md` — same pattern, for the Sprint 3 defensive MCP server. Written to
    run standalone (no attacker-pipeline dependency) or combined with a wave fired from the other
    walkthrough — see that doc for which to use.
  - `docs/demo-walkthrough-sprint4.5.md` — advisor-demo run-sheet for the Sprint 4.5 self-verifying
    defender (the `verify_rule` FAIL→revise→PASS loop, body capture + sample diversity, prompt
    caching, junk-mutation filter), with a captured transcript as the guaranteed centerpiece and a
    live run as an optional supplement.
  - `docs/sprint-4.6-direction.md` — status + advisor-discussion agenda for the
    `sprint-4.6-refinements` branch: the defender-side degenerate-variant fix (done), bypass-pattern
    analysis + stronger-payload direction, prompt-injection/MCP-value analysis, production direction,
    agent-automation options, and the security/trust-model posture. Spans all subprojects; read it
    for current pre-Sprint-5 thinking.
  - `docs/code-review/` — the post-4.6 code-review/understanding sprint. `README.md` holds the
    6-step plan, progress table, roles (student leads, Claude tutors), and open advisor items;
    each step gets its own chat and its own `stepN-<topic>.md` walkthrough notes file. A new
    review chat should read the README + the previous step's notes first.
  - `docs/advisor-meeting-2026-11-13.md` — run-sheet for presenting the code review, the
    post-review fixes, and the first live closed-loop smoke run to the advisor; includes the RGI
    attribution finding (949110 masks AI rules) as a discussion item and the planned runner CLI.
  - `docs/post-review-fixes.md` — what was built right after the code review (2026-11-13): the
    harness-driven agent auto-trigger (`run.py --defend`), per-endpoint threshold reset after a verified
    rule, the protected replay list against coverage loss, code-bound rule_id/endpoint in the agent, and
    balanced waves. Offline-tested; the live-check steps are at the bottom.
  - `docs/evaluation-plan.md` — the evaluation (objective 4) plan: arms A/B/C + the grant's second-tier
    studies, trial counts, cost, what must be built first (RFPR benign set, `runner metrics`,
    `runner trials`), and the results as they come in. Adapts the grant application's test plan
    (`docs/proposal/Graduate_Research_Grant_Application_Project_Description.pdf`, which also holds
    the $150 API budget).
  - `docs/presentation/` — the final presentation (2026-12-09). `deck-plan.md` holds the decisions
    (template, order, what's in/out), the current slide outline, and how to rebuild.
    The deck is the highest-numbered `Capstone_Presentation_DRAFT_vN.pptx` (v3 as of 2026-12-04:
    cue-card speaker notes with a per-slide time budget; older versions are superseded). `build/` holds the generator
    (`build_deck.py`; every number comes from `deck_data.py`, which reads the committed metrics),
    the UWW template assets, and `render.sh` (slide PNGs via real PowerPoint, for visual QA).
    Hand-editing started 2026-12-02, so the generator is frozen. `powerpoint-addin-context.md`
    is the brief to paste into Claude in PowerPoint.
  - `docs/report/` — the final written report (**due 2026-12-16**). `report-plan.md` holds the
    decisions (REU-template structure rebranded to UWW, 12 pt body, ≥10 pages, APA), the outline,
    and status. `build/` holds the v1 generator, which is frozen once Nic hand-edits. It has
    `build_report.py`, which edits the REU template's XML, `report_content.py`, which holds all
    the text, and `make_figures.py`. The live draft is in Nic's OneDrive capstone folder, outside
    the repo, and the final version gets copied in here.
  - `docs/common-commands.md` — day-to-day operation quick reference: a "Runner" section at the top
    (`runner/runner.py`), then the manual commands it wraps (Docker, Ollama, running the
    attacker pipeline, running the MCP server, running the defensive agent) spanning `waf-defense/`,
    `attacker-pipeline/`, `mcp-server/`, and `defensive-agent/`.
- `waf-defense/` — Docker environment (target app + ModSecurity WAF), logging, and the
  rule-injection target the defensive agent will write to.
  - `waf-defense/docs/` — sprint summaries, debug notes, and `future-improvements.md` (known issues
    left alone for now) specific to this subproject.
- `attacker-pipeline/` — the offensive pipeline: local Ollama payload mutation (`core/mutate.py`),
  attack firing against the WAF (`core/fire.py`), and the test orchestrator/harness that runs
  attack waves and writes baseline metrics (`harness/`). Seed payloads live in `payloads/seeds.py`, the RFPR benign set in
  `payloads/benign.py`. Since 2026-11-27 each run writes its own folder
  `attacker-pipeline/metrics/run_<label>_<timestamp>/` (`waves.csv`, `agent.csv`, `rfpr.csv`, `meta.json`;
  see `harness/run_dir.py`); older runs are flat `run_<id>.csv` files. Metrics data is committed, not
  gitignored (evaluation data goes in the public repo).
  - `attacker-pipeline/docs/` — sprint summaries, debug notes, and `future-improvements.md`
    (proposed-but-not-yet-built enhancements) specific to this subproject.
- `mcp-server/` — the defensive MCP server: exposes `read_waf_logs()`, `get_breach_status()`,
  `test_waf_configuration()`, `write_idempotent_rule()`, `reload_waf()`, `verify_rule()`
  (`core/rule_verifier.py`) as MCP tools over
  streamable-HTTP, plus per-endpoint breach-threshold tracking (`core/log_parser.py`) and an
  operator-only `reset_state.py` for clearing rules/logs between test runs. This is the future
  Sprint 4 defensive agent's tool layer, not the agent itself.
  - `mcp-server/tests/` — offline `unittest` regression tests (run from `mcp-server/`:
    `python -m unittest discover -s tests -t .`).
  - `mcp-server/docs/` — sprint summaries and debug notes specific to this subproject.
- `defensive-agent/` — the Sprint 4 defensive "brain": a LangGraph ReAct agent (Claude via
  `langchain-anthropic`) that connects to `mcp-server`'s tools over MCP (`langchain-mcp-adapters`),
  deterministically checks `get_breach_status()` and assigns each newly-seen endpoint a stable
  `rule_id` (`core/rule_registry.py` — code-owned, never left to the LLM, since that's what actually
  makes "static rule IDs" idempotent rather than hoped-for), then hands the LLM the evidence
  (`get_breach_status()`'s `sample_bypasses`, bucketed by attack family) to design and write a rule
  via `write_idempotent_rule` → `test_waf_configuration` → `reload_waf` → `verify_rule` (revise if it
  fails). Runs as a single pass (`agent.py`), either by hand or after every wave via the attacker harness's
  `run.py --defend` (`attacker-pipeline/harness/defender.py`, which starts it as a subprocess) — see
  `defensive-agent/docs/Sprint4_Summary.md` and `docs/post-review-fixes.md`. rule_id and endpoint are
  bound into the rule tools by code (`core/graph.py` `_bound_tools`), so the model never supplies them.
  - `defensive-agent/tests/` — offline `unittest` tests (run from `defensive-agent/`).
  - `defensive-agent/docs/` — sprint summaries and debug notes specific to this subproject.
    - `defensive-agent/docs/transcripts/` — saved verbatim agent-run transcripts kept as demo/
      reference artifacts (e.g. `sprint4.5-fail-revise-pass.txt`, the FAIL→revise→PASS run the
      Sprint 4.5 advisor demo walks through).
- `runner/` — the runner CLI (`runner.py`, built 2026-11-20, plan item 3 in
  `docs/post-review-fixes.md`): one standard-library-only front end for the whole system (`up`/`down`,
  `check`, `server start|stop|restart|status|log`, `reset`, `run`, `summary`, `metrics`, `compare`, `trials`
  (unattended N-trial batches, writes `metrics/batch_*.json`), `test`, plus `--dry-run`). The evaluation metrics math itself lives in `attacker-pipeline/harness/metrics.py`
  (CLI: `attacker-pipeline/metrics.py`); the runner only calls it.
  Prints every underlying shell command before running it, and calls each subproject's own venv
  Python without changing any subproject. `runner/state/` (gitignored) holds the background MCP
  server's PID/log and `run --tee` transcripts.
  - `runner/tests/` — offline tests of the command-building logic (run from `runner/`:
    `python3 -m unittest discover -s tests -t .`).
- Future subprojects (automated multi-wave testing / metrics, Sprint 5) will likely land as sibling
  directories here, each with their own `docs/` if needed.

## Where to look for current status
Don't treat this file as the status tracker — check the most recent sprint summary in the relevant
subproject's `docs/` folder (e.g. `waf-defense/docs/Sprint1_Summary.md`) for what's actually done
and what's next.

## Conventions
- Sprint summaries live in `<subproject>/docs/Sprint<N>_Summary.md`.
- Non-obvious implementation gotchas get their own debug-notes file rather than bloating the sprint
  summary (see `waf-defense/docs/debug-notes-sprint1-paths.md` for the pattern).
- Proposed-but-not-yet-built enhancements (not in scope for any current sprint) go in
  `<subproject>/docs/future-improvements.md`, not in a code comment alone or in an operational
  reference doc like `docs/common-commands.md` — keep "what to run" and "ideas for later" separate.
- **Code comments — moderate, not zero, not exhaustive.** This is a capstone project an advisor and
  graders will read, not a fast-moving production codebase, so lean toward more explanation than
  you would elsewhere: a short module-level docstring explaining what the file is/why it exists,
  docstrings on non-trivial functions/classes explaining intent (not just restating the signature),
  and inline comments wherever the *why* isn't obvious from the code alone (a design tradeoff, a
  workaround, a non-obvious ordering requirement). Skip comments that just restate what a
  well-named line already says. See `attacker-pipeline/core/mutate.py` or
  `attacker-pipeline/harness/orchestrator.py` for the target density.

## Organizing documentation — full latitude, no need to ask
I have standing permission to create new doc files/folders, rename or move existing ones, and split
or merge docs whenever the current structure stops fitting a growing project — no need to check
first. This is how `docs/design-notes.md`, `docs/meeting-notes.md`, and `docs/proposal/` came to
exist: raw/freeform notes in, organized structure and naming out, without being told exact
filenames or layout.

Guardrails while exercising that latitude:
- Creating, renaming, splitting, and merging docs needs no permission. Deleting content is
  different: if something looks stale, inaccurate, or superseded, flag it and ask which the user
  wants — annotate it in place (see the ⚠️ *superseded* notes in `docs/meeting-notes.md` for the
  pattern) or delete it outright. Don't decide that unilaterally either way.
- Whenever a doc is added, renamed, or moved, update the "Repo layout" section above in the same
  edit, so it never drifts out of sync with what's actually on disk.
- Say what changed and why in the same turn. Full latitude means not needing permission first, not
  operating silently — the user should always be able to see what got reorganized.

## Capture context automatically — don't wait to be asked
This project spans many chats, and only what's written to a file survives between them. So: when a
sprint wraps, a design decision gets made, an implementation deviates from the proposal, or a
non-trivial bug gets root-caused, write it down before the session ends — proactively, without
waiting for an explicit instruction to do so.
- Subproject-specific outcomes (a sprint finishing, an implementation choice scoped to one
  subproject, a debugging war story) → that subproject's `docs/` (a `Sprint<N>_Summary.md` update
  or a new debug-notes file).
- Project-wide decisions (scope changes, architecture pivots, a new subproject being added) →
  update this file directly.
Keep entries factual and concise — capture *what changed and why*, not a transcript of the
conversation. If unsure whether something's worth recording, err toward recording it: cheap to
ignore later, expensive to have lost.

Recommend switching to a different model/effort whenever prudent (specifying the recommended model/effort, of course).
