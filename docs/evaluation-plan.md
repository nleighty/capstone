# Evaluation plan (objective 4)

The source of truth for *what* gets run in the evaluation and *why*. It adapts the grant
application's test plan (`docs/proposal/Graduate_Research_Grant_Application_Project_Description.pdf`,
which also holds the $150 API budget) to the system as it actually stands on 2026-11-27, after the
code review, the post-review fixes, the adaptive attacker, and the runner CLI. Results get recorded
at the bottom of this file as the runs complete.

## What the grant committed to, and what changed

| Grant plan | Now | Why |
|---|---|---|
| Control = the August baseline (84/250 through, 34%) | **Rerun the control (arm A)** on the current attacker | The attacker changed since August (balanced waves, junk-variant filter), so the old 34% isn't a fair control anymore. CRS-only runs cost $0 in API. |
| Main experiment: 15 independent five-wave trials, 50 payloads/wave, means with spread | **Unchanged (arm B, `--defend`)** | This is the core result. |
| — | **Added: arm C, `--defend --adaptive`** | Advisor's "game theory" suggestion (2026-11-13), built 2026-11-19. Not in the grant; no extra line item, absorbed by the dry-run and contingency lines. |
| RGI = % of unseen variants blocked by earlier rules | **RGI = AI rules' added value over CRS** | Redefined 2026-11-13 (CRS's 949110 masks AI-rule matches); see `docs/design-notes.md`. |
| RFPR = benign requests blocked out of 100 sent after every WAF reload | **Unchanged, but not built yet** | Needs a 100-request benign set in the harness, kept *separate* from `verify_rule`'s small set so the metric isn't graded by what the agent iterated against. |
| Sensitivity study: per-endpoint vs. global breach threshold, 5 trials | **Second tier; needs code** | Only per-endpoint thresholds exist today. A global mode is a small mcp-server change. Run only if time allows before 12-09; otherwise report as future work. |
| Cross-model study: lower-cost Claude model, 10 trials | **Second tier; no code needed** | `ANTHROPIC_MODEL` env var in `defensive-agent/config.py` already swaps the model. |
| Timeline: trials Oct 28–Nov 10, report Nov 24 | **Trials 2026-11-27 → 12-03** | The code-review sprint (from 2026-10-29) and post-review fixes came first. Deck draft due 12-04, presentation 12-09. |

## Arms and trial counts

Every trial is 5 waves × 50 payloads, starting from a clean state (`runner reset`) with the MCP
server restarted.

| Arm | Command (per trial) | Trials | Claude cost (grant basis, ~$0.50/agent run) | Tier |
|---|---|---|---|---|
| A — fixed attacker, CRS only | `run --waves 5 --wave-size 50` | 5 | $0 | 1 |
| B — fixed attacker, CRS + agent | `run ... --defend` | 15 | ~$60 | 1 |
| C — adaptive attacker, CRS + agent | `run ... --defend --adaptive` | 5–10 | ~$20–40 | 1 |
| Cross-model (B with a cheaper model) | `ANTHROPIC_MODEL=<cheaper> run ... --defend` | 10 | ~$12 | 2 |
| Threshold sensitivity (B with a global threshold) | needs the global-threshold mode first | 5 | ~$20 | 2 |

Tier 1 is what the 12-04 deck draft needs. Tier 2 runs if there's time before 12-09.

**Time estimate:** the August baseline (250 payloads) took about 16 minutes. One agent run takes
about 1 minute, with up to 3 endpoints per wave. So one defended trial is roughly 20–30 minutes, and
Tier 1 comes to about 10–12 hours of unattended run time. Batches should run unattended (overnight).

**Keep the defender model fixed** for arms B and C (`claude-opus-5`, the model the $0.50/run figure
was measured on). Changing it mid-experiment would break the comparison.

## What has to be built before (or while) the runs go

1. **RFPR benign set:** 100 ordinary requests across the three endpoints, sent by the harness
   after every agent run (i.e. after every reload). Recorded per wave.
2. **`runner metrics`:** computes MTTM, α, RGI and RFPR from a run's CSVs, prints a table, saves a
   per-run summary, and can compare runs or arms (mean ± spread across trials).
3. **`runner trials`:** a batch loop that runs N trials of one arm, resetting state and restarting
   the server between trials, so an arm can run overnight.

### Built so far

**1. RFPR benign set ✅ (2026-11-27).** `attacker-pipeline/payloads/benign.py`: 100 fixed
requests (34 login, 33 search, 33 feedback), each endpoint about half *plain* and half *lookalike*
(benign text containing attack-like syntax: apostrophes, SQL words as English, quotes, `;`, `--`,
`#`, `<3`). `harness/rfpr.py` sends all 100 **before wave 1** (wave 0, CRS alone: the control)
and **after every wave**: after the agent pass in `--defend` runs, so a new rule is live and
verified, and right after the wave in arm A, so every arm gets the same passes. Requests carry
`_rfpr_id`, never `_wave_marker`, so the MCP server never counts them as attacker traffic (the
only side effect: a blocked one adds to `blocked_counts`, which is telemetry only). Kept disjoint
from `verify_rule`'s 12-request set, enforced by `tests/test_rfpr.py`. Definitions: RFPR per pass
= blocked / 100; **regressive** = blocked in that pass but not at wave 0. CRS's own false positives
(blocked at wave 0) are reported separately, not removed from the set, so the set isn't tuned to
what CRS passes.

**1b. Run folders + `meta.json` ✅ (2026-11-27).** Each run now writes
`attacker-pipeline/metrics/run_<label>_<timestamp>/` with `waves.csv`, `agent.csv` (`--defend`),
`rfpr.csv`, `meta.json`, and later `metrics.json`. `meta.json` records how the run was started
(`defend`, `adaptive`, waves, wave size, the **defender model** read from the agent's own config,
git commit + whether tracked code was modified, `completed`), so **arms are grouped by what
actually ran, not by a typed label**. `agent.csv` also gains a `model` column, reported by
`agent.py` per endpoint. Runs from before 2026-11-27 stay flat (`run_<id>.csv`); `analyze.py` and
the runner read both layouts. **Evaluation data is now committed**: the `metrics/*.csv` ignore
line was removed from `.gitignore` (the grant says the metrics data will be in the public repo).

Tests: attacker-pipeline 35 → 52, runner 27 → 30; all four suites pass.

**2. Metrics ✅ (2026-11-28).** All the math is in `attacker-pipeline/harness/metrics.py`, one place,
recomputed from a run's raw CSVs every time, so a definition change never needs a rerun. Every run
prints its table when it finishes and saves `metrics.json`. A metrics error can't lose a run:
it's caught, and the CSVs are already written by then. `runner metrics [RUN]` and
`runner summary [RUN]` show the table for any past run. **`runner compare`** groups every
completed run by its `meta.json` (arm × defender model × waves×size) and prints mean ± SD and
min–max per metric, the per-wave curve, and a Mann–Whitney U test between every pair of
same-size groups. It writes `attacker-pipeline/metrics/comparison.json` for charts. Incomplete runs and
runs without `meta.json` are listed as skipped, never averaged in. Runs with uncommitted code are
marked. `runner.py` lost its own copies of the bypass/RFPR math; it now calls `metrics.py`.

Definitions (one run = one trial):

| Metric | Per run | Notes |
|---|---|---|
| Bypass rate | non-403 / sent, per wave and overall | the convergence curve |
| α (bypass decay) | (B_n − B_{n−1}) / B_{n−1} per wave step, on rates; headline = mean of the defined steps, plus wave 1 → last change | a step after a 0-bypass wave is undefined and left out |
| MTTM | mean `mttm_seconds` over agent passes that ended **PASS** | "T_threshold" = the wave ending (the agent runs after each wave); passes ending FAIL, error, or never verified are counted, not averaged in |
| RGI | AI-blocked ÷ (AI-blocked + bypassed), over **unseen** variants in waves after the first agent pass that wrote a rule | "unseen" = not identical to any earlier bypass in the run (case-insensitive), a superset of what the agent could have seen. 403s with a blank or unexpected rule ID (anything but 949110 / ≥ 1000000) are counted and flagged, never guessed |
| RFPR | blocked / 100 per benign pass; **regressive** = blocked now but not at wave 0 | run headline: peak regressive and final rate; target 0% |

Tests: attacker-pipeline 52 → 75 (`tests/test_metrics.py`: each metric on hand-made runs with
hand-worked answers, Mann–Whitney against textbook values, grouping/skipping; `test_run_loop.py`:
`metrics.json` written, and a metrics crash doesn't lose the run), runner 30. All suites pass. Run
on the real arm A data, it reproduces the hand-computed 24.3% ± 1.7.

### How to read the numbers (plain-language guide)

- **Mean ± SD.** The mean is the average across trials. The SD (standard deviation) is how far a
  typical trial lands from that average. "24.3% ± 1.7" means most trials came out around 22–26%. A
  small SD means the result is consistent. Two arms whose ranges barely overlap are clearly
  different; heavy overlap means you need the test below.
- **Why trials vary at all:** Llama writes different payloads every trial, and the agent writes
  different rules. The SD measures that randomness.
- **Mann–Whitney U and p.** It answers *"could a gap this big between two arms happen by luck,
  if the arms were really the same?"* It lines up every trial from both arms in order and checks
  whether one arm's trials bunch up at one end. **p** is the chance of seeing a split at least that
  lopsided by luck alone. **p < 0.05** (under 5%) is the usual bar for "not just luck". It doesn't
  say *how big* the difference is; the means do that. It was chosen over a t-test because it
  doesn't assume the numbers follow a bell curve, which 5 trials can't show.
- **Don't over-read many p-values.** `compare` tests 5 headline metrics for each pair of arms. With
  many tests, one may cross 0.05 by luck. Trust a result that's consistent across related metrics
  (e.g. overall *and* last-wave bypass rate both lower).
- **With n = 5, p can't go below about 0.008** against n = 5 (or about 0.0001 against n = 15), so a
  p-value near those floors is as strong as the design allows.

## Results

*(filled in as arms complete. Numbers come from `runner compare`. Arm A's bypass rates were first
computed by hand, and `runner compare` reproduced them.)*

### Arm A — fixed attacker, CRS only (complete 2026-11-28)

5 trials × 5 waves × 50, all at commit `ad1cf39` with no local edits (`git_dirty: false`), all
`completed: true`. Run folders: `attacker-pipeline/metrics/run_armA_20261127_150055`, `…_152546`,
`…_20261128_012043`, `…_081351`, `…_092644`; transcripts in `runner/state/transcripts/armA-*.txt`.

| | Trial 1 | 2 | 3 | 4 | 5 | **Mean ± SD** |
|---|---|---|---|---|---|---|
| Bypassed (of 250) | 59 | 60 | 57 | 68 | 60 | 60.8 ± 4.2 |
| Bypass rate | 23.6% | 24.0% | 22.8% | 27.2% | 24.0% | **24.3% ± 1.7** |

Per wave, mean ± SD across the 5 trials: w1 25.6% ± 5.9, w2 26.4% ± 5.2, w3 25.6% ± 7.1,
w4 24.0% ± 5.1, w5 20.0% ± 1.4. The rate stays flat within noise, as expected with no defender
(nothing changes between waves except Llama's sampling). Single trials swing 16%–38% per wave,
which is why one trial couldn't serve as the control.

From `runner compare` (2026-11-28): **mean α −0.02 ± 0.08**, the no-defender control for α (rates
drift but don't decay). Per wave: w1 26%, w2 26%, w3 26%, w4 24%, w5 20%. Wave 5 came out at
18–22% in all five trials (SD 1.4, against 5–7 for the other waves). With n = 5 that may be chance,
and nothing in the setup changes at wave 5 (wave rotation shifts only 2 payloads per wave). But
it means **B and C's last wave should be compared with A's wave 5, not A's overall mean.** The
`last_wave_bypass_rate` metric already does that.

- **RFPR:** 0/100 benign blocked in all 30 passes (6 per trial). CRS alone has a 0% false-positive
  rate on this set, lookalikes included, so any benign block in arms B/C is a regression caused by
  an AI rule.
- **Attribution:** every 403 was attributed to `949110`. No AI-rule IDs, no blank IDs, no other IDs.
- **No short waves.** Each transcript has 21–34 `[mutate] WARNING: falling back to line-split
  parsing` lines: Llama returned malformed JSON (e.g. invalid `\x20` escapes), and the existing
  fallback parser recovered the variants. That's routine model noise, not a data problem.
- **This replaces the August baseline (84/250, 34%)**, which the student deleted as superseded
  (2026-11-27). The drop from 34% to 24% is consistent with the attacker changes since August
  (balanced waves now fire every seed evenly, and the junk-variant filter drops degenerate
  "bypasses" such as a lone `[`), so the two numbers aren't directly comparable.
