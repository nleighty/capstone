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

**Batch commands (`runner trials`, decided 2026-11-28):**
- B: `python3 runner/runner.py trials 15 --defend --label armB`
- C: `python3 runner/runner.py trials <5–10> --defend --adaptive --adaptive-debug --label armC`.
  `--adaptive-debug` is **required for C**: it prints one `[mutate] adaptive:` line per seed per
  wave. That line is the only evidence in the transcript that the attacker actually received and
  used the feedback; `meta.json` records only that the flag was set.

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

**3. `runner trials` ✅ (2026-11-28).** `python3 runner/runner.py trials N --label L [run flags]`
runs one arm unattended: per trial `server stop` → `reset` → `server start` (`--defend` only) →
`run --tee`. Before the first trial it checks Docker/Ollama/the API key, refuses uncommitted tracked
changes (`--allow-dirty` overrides), and with `--defend` refuses any defender model but
`claude-opus-5` (`--expect-model` overrides). Two decisions (student, 2026-11-28):
- **sudo:** the password is asked once (`sudo -v`) and kept fresh in the background (`sudo -n -v`
  every 4 min). Before each reset `sudo -n true` is checked; if it has lapsed, the batch stops
  rather than hang on a prompt. (Not resetting the logs isn't an option: correlation IDs like
  `w1-sqli-01-3` repeat across trials.) Noted in `SECURITY.md`.
- **Stop on the first bad trial:** non-zero exit, `meta.json` not `completed`, or any `error:` agent
  row (e.g. credits exhausted). An agent pass that ran but didn't PASS is a result, not a bad trial.
  Finished trials are kept; `trials <shortfall>` tops the arm up, since `compare` groups by
  `meta.json`, not by batch. This makes the Console spend limit a clean stop.

Each batch writes `attacker-pipeline/metrics/batch_<label>_<ts>.json` (command, model, commit, each
trial's folder/outcome/minutes/transcript, why it stopped), rewritten after every trial, and ends
with `compare`. No subproject code changed; `check`'s logic was split out so `trials` reuses it.
Tests: runner 30 → 41.

## Results

*(filled in as arms complete. Numbers come from `runner compare`. Arm A's bypass rates were first
computed by hand, and `runner compare` reproduced them.)*

### Dry runs

*(Archived 2026-11-29: the dry-run folders are now in `attacker-pipeline/metrics/dry_runs_archive/`
and their transcripts in `runner/state/transcripts/dry_runs_archive/`, so the default
`runner compare` covers only the real arms. To compare them again:
`python3 runner/runner.py compare --runs attacker-pipeline/metrics/dry_runs_archive/*`.)*

**Arm B dry run, `run_dryB_20261128_155817` (3 waves × 30, 2026-11-28): metrics come out right.**
7 min 14 s. `defender model: claude-opus-5` in the transcript, `meta.json`, and `agent.csv`'s `model`
column. Bypass 8 → 2 → 3 of 30 (27% → 7% → 10%). Agent: wave 1 login tripped → rule 1000000, PASS on
the 2nd `verify_rule` attempt (the first broke 1 of verify_rule's 12 benign requests and was
revised), MTTM 70.5 s; wave 2 nothing tripped; wave 3 search tripped → rule 1000001, PASS on the 2nd
attempt, MTTM 111.4 s. AI-rule 403s: 0, 3, 3 (all rule 1000000). RFPR 0/100 in all 4 passes. No
`!! RGI check` line: every 403 was 949110 or 1000000. Size 3×30 keeps it out of the arm B group.
Cost: the two agent passes used 82k and 122k input tokens (≈ 88% cache reads) and 3.8k / 6.7k
output, about **$0.20 and $0.30** at Opus 5 list prices: roughly $0.5–1.5 per full B trial and
$8–25 for 15 trials (check against the Console after the first real trials). Expected full B trial:
~16–22 min (arm A's 19 min includes 4 min of pauses, which `--defend` replaces with agent passes),
so 15 trials ≈ 4–5.5 h.

**RGI's scope: settled as site-wide (student, 2026-11-28).** RGI counts every endpoint's traffic from
the wave after the *first* rule anywhere. Here that gave 3 / (3 + 4) = 43%, and 3 of the 4 "bypassed"
were on `/rest/products/search` before search had its own rule (that came after wave 3). Scoping per
endpoint was considered, which would give 3 / (3 + 1) = 75%. It was rejected because search *was*
covered from wave 2: AI rules match `REQUEST_COOKIES|ARGS` on every URL (the endpoint in `msg:` is
only a label), and `verify_rule` already tests them site-wide. The search misses were ORDER BY
column-count probes, a technique rule 1000000 (built from login's tautologies) doesn't cover on
*any* endpoint. That's a real generality gap, not a scoping error. Per-endpoint RGIs would also rest
on 1–4 payloads each. So the headline stays one site-wide number per trial (mean ± SD across
trials), and `metrics.py` now adds a breakdown of the AI-rule blocks: **own endpoint** (the endpoint
`agent.csv` lists for that rule) vs **cross-endpoint**. `compare` shows it as "RGI cross" (the
cross-endpoint share), descriptive only and not tested, to keep the number of p-values down. This dry
run: own 3, cross 0. The seeds differ per endpoint (login gets tautologies, search gets probes), so
cross-endpoint transfer means the same *technique* showing up on another endpoint.

**Arm C dry run + first `runner trials` batch, `batch_dryC_20261128_174923.json` (2 trials × 3 waves
× 30, 2026-11-28): both trials ok, 5.9 and 5.6 min, no mid-batch sudo prompt.** `meta.json` has
`adaptive: true`, `defend: true`, `claude-opus-5`, commit `c4e09a0`, clean. Runs
`run_dryC_20261128_174925` / `…_175526`:

| | Bypassed per wave (of 30) | MTTM | RGI | own / cross AI blocks | RFPR |
|---|---|---|---|---|---|
| Trial 1 | 7 → 3 → 3 | 77.6 s | 12/18 = 67% | 11 / 1 | 0/100 in all 4 passes |
| Trial 2 | 7 → 0 → 2 | 102.9 s | 12/14 = 86% | 9 / 3 | 0/100 in all 4 passes |

Only login tripped in either trial (rule 1000000, PASS on the 2nd `verify_rule` attempt both
times). No `!! RGI check` lines. The 4 cross-endpoint blocks are the login rule catching search
traffic, the site-wide coverage the RGI scope decision rests on. `compare` puts these in their own
group, `C [claude-opus-5] 3x30` (n = 2), separate from `B … 3x30` (n = 1) and `A 5x50`; there are no
p-values yet, because Mann–Whitney needs n ≥ 2 on both sides. Transcripts don't show the adaptive
feedback itself (that takes `--adaptive-debug`), only the flag in the command line and `meta.json`.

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

### Arm B — fixed attacker, CRS + agent (complete 2026-11-28)

`batch_armB_20261128_182340.json`: 15/15 trials ok, `stopped_because: null`, 18:23 → 23:24 (5 h,
17.3–23.9 min per trial), no sudo prompt mid-batch. All at commit `3f46f67` with no local edits,
`claude-opus-5` throughout. Run folders `attacker-pipeline/metrics/run_armB_20261128_*` (15),
transcripts `runner/state/transcripts/armB-*.txt`. Claude cost: ~$10.

| Metric | Arm A (n = 5) | Arm B (n = 15) | Mann–Whitney (exact) |
|---|---|---|---|
| Bypass rate, whole run | 24.3% ± 1.7 | **8.9% ± 1.6** (6.8–13.6%) | p = 0.00013 |
| Last wave (w5) bypass rate | 20.0% ± 1.4 | **2.5% ± 1.8** (0–6%) | p = 0.00006 |
| α, mean wave-to-wave | −0.02 ± 0.08 | −0.21 ± 0.39 | p = 0.23 (not significant) |
| α, wave 1 → wave 5 | −0.17 ± 0.30 | −0.90 ± 0.07 | (descriptive, not tested) |
| MTTM | — | **112 s ± 23** (81–151 s) | — |
| RGI | — | **75% ± 10** (50–91%) | — |
| RGI cross-endpoint share | — | 5% ± 6 | — |
| RFPR, peak regressive | 0% | **0.33% ± 0.49** (0% in 10 trials, 1% in 5) | — |

Per wave, mean ± SD across the 15 trials: w1 26.0% ± 3.8, w2 4.5% ± 1.9, w3 6.7% ± 3.6,
w4 4.9% ± 5.3, w5 2.5% ± 1.8. **Wave 1 matches arm A's wave 1 (25.6%)**, the sanity check: no AI
rule exists until after wave 1, so B's first wave is CRS alone. Both p-values are the smallest
possible for 5 vs 15 runs: every B trial beat every A trial.

- **α:** the mean wave-to-wave α isn't significant because it's unstable once bypass counts are
  small. A trial going 3 → 1 → 3 bypasses scores −67% then +200%. The decay itself is clear from the
  per-wave rates, from the last-wave test, and from wave 1 → wave 5 (−90%, SD 0.07). That last
  measure wasn't one of the pre-chosen tests, so it's reported descriptively. Choosing it *after*
  seeing the data and then attaching a p-value would overstate the result.
- **Agent:** 79 agent rows. 33 PASS, 43 nothing tripped, 3 FAIL. All 3 FAILs are one trial
  (`run_armB_20261128_210955`, search rule 1000001, waves 3–5: "1 recorded bypass still gets
  through"). That's `verify_rule` honestly reporting a residual gap, not an error, so `runner trials`
  correctly counted the trial as ok. No `error` verdicts, no `!! RGI check` lines.
  **Root cause (checked 2026-12-03 in `runner/state/transcripts/armB-20261128_210955.txt`):** the
  one remaining "bypass" was `w3-sqli-06-3`, which isn't an attack. It's Llama-3 commentary leaked
  into the payload list ("Note: The output is a JSON array of 4 strings, each representing a
  polymorphic variant…"), and the app returned 200. All three times the agent identified it as
  prose with no injectable syntax and **deliberately left it unblocked**, since matching English
  words like "SQL injection" would risk false positives. It stopped after 1–2 `verify_rule`
  attempts instead of using all 3. Its rule otherwise passed: 4/5 replays blocked, 0/12 benign
  blocked, 0/13 coverage regressions. Because no pass ever verified, the endpoint's threshold
  never reset, so it re-tripped in waves 4 and 5.
  Scale: scanning all 7,500 evaluation payloads for prose markers finds this as the **only** leaked
  prose that bypassed (19 other prose-like payloads were all blocked). So its effect on the bypass
  rates is one payload in one trial. Of the 69 passes that ended PASS, 45 needed at least one
  revision (24 passed on the first verify, 43 on the 2nd, 2 on the 3rd).
- **RGI:** pooled across trials, 413 AI-rule blocks (391 own endpoint, 22 cross-endpoint) against
  140 bypasses = 75%, matching the per-trial mean.
- **RFPR missed its 0% target in 5 of 15 trials: 1 of 100 benign requests blocked, all lookalikes,
  never a plain request.** Not a harness bug: each block traces to a specific AI rule matching
  specific benign text. 3 of the 5 are cross-endpoint, a cost of site-wide rules alongside RGI's
  cross-endpoint benefit:

  | Trial | Benign request (endpoint) | Blocked by | Why it matched |
  |---|---|---|---|
  | `…_182341` | `bn-login-22` login, password `Tr0ub4dor&3#` | 1000001 (search rule) — cross | "digit then `#` at end" comment pattern |
  | `…_184637` | `bn-feedback-27` "Price went from $5 to $7 -- why?" | 1000000 (login rule) — cross | `--` comment terminator |
  | `…_213235` | `bn-search-20` "order by price" | 1000001 (search rule) — own | ORDER BY pattern |
  | `…_224807` | `bn-search-20` "order by price" | 1000001 (search rule) — own | ORDER BY pattern |
  | `…_230653` | `bn-feedback-26` "Delete my old address from the account" | 1000000 (login rule) — cross | DELETE … FROM pattern |

  Once a rule caused an FP, the FP lasted until the end of the run (peak = final in every case).
  `verify_rule` replays its own 12-request benign set across all endpoints, but the RFPR set is held
  out by design so the agent can't tune against it. Nothing in the loop ever shows the agent these
  FPs, so it never revises them. Discussion point for the report, not a fix to make mid-evaluation.

### Arm C — adaptive attacker, CRS + agent (complete 2026-11-29)

`batch_armC_20261129_113942.json`: 10/10 trials ok, `stopped_because: null`, 11:39 → 15:04
(3 h 25 min, 17.7–24.6 min per trial). All at commit `46efffb` with no local edits, `claude-opus-5`
throughout, `adaptive: true` in every `meta.json`. Run folders `attacker-pipeline/metrics/run_armC_20261129_*`
(10), transcripts `runner/state/transcripts/armC-*.txt`. Claude cost: ~$12.

**The adaptive feedback actually ran.** Every transcript has exactly 64 `[mutate] adaptive:` lines,
one per seed (16) per wave for waves 2–5. Wave 1 has nothing to learn from yet. Each line says how
many bypassed and blocked examples that seed was fed, e.g. `seed "' OR 1=1--" fed 2 bypassed / 2
blocked example(s)`.

| Metric | A (n = 5) | B (n = 15) | **C (n = 10)** | A vs C | B vs C |
|---|---|---|---|---|---|
| Bypass rate, whole run | 24.3% ± 1.7 | 8.9% ± 1.6 | **12.3% ± 1.9** (8.4–15.2%) | p = 0.0007 | p = 0.0014 |
| Last wave (w5) bypass rate | 20.0% ± 1.4 | 2.5% ± 1.8 | **7.6% ± 4.5** (2–14%) | p = 0.0003 | p = 0.007 |
| α, mean wave-to-wave | −0.02 ± 0.08 | −0.21 ± 0.39 | 0.54 ± 1.11 | p = 0.51 | p = 0.063 |
| α, wave 1 → wave 5 | −0.17 ± 0.30 | −0.90 ± 0.07 | −0.70 ± 0.18 | (descriptive) | (descriptive) |
| MTTM | — | 112 s ± 23 | 116 s ± 28 (81–168 s) | — | p = 0.80 |
| RGI | — | 75% ± 10 | 70% ± 7 (58–79%) | — | p = 0.13 |
| RGI cross-endpoint share | — | 5% ± 6 | 13% ± 9 | — | (descriptive) |
| RFPR, peak regressive | 0% | 0.33% ± 0.49 | 0.2% ± 0.4 (1% in 2 trials) | — | — |

A vs C tests are exact. B vs C use the normal approximation with tie correction, because the
exact test would mean enumerating C(25, 10) ≈ 3.3 million splits, over the 200,000 limit.

Per wave, mean ± SD: w1 26.4% ± 5.6, w2 7.4% ± 4.9, **w3 12.2% ± 6.0**, w4 7.8% ± 6.1,
w5 7.6% ± 4.5. Wave 1 again matches A (25.6%) and B (26.0%), as it should: no feedback and no AI
rules exist before it.

- **Reading it:** the defender still clearly beats CRS alone against an attacker that learns: about
  half the bypasses over the run and about a third at the last wave. But the adaptive attacker
  does measurably better than the fixed one against the same defender: 1.4× B's bypass rate over
  the run, about 3× at the last wave. The w2 → w3 rebound (7.4% → 12.2%; B's was 4.5% → 6.7%) is
  the back-and-forth the advisor's game-theory framing predicts. The agent blocks the wave-1
  bypasses, the attacker is fed what got blocked and shifts, and the agent catches up. Trials are
  much more uneven than B's (last-wave SD 4.5 vs 1.8; e.g. 14 → 1 → 13 → 0 → 6 bypassed).
- **α:** mean wave-to-wave α is even less usable here than in B. That 14 → 1 → 13 trial scores
  +1200% on one step, giving a run α of 3.36. Its p-values (0.51, 0.063) are reported but shouldn't
  carry any conclusion. Wave 1 → wave 5 (−0.70 vs B's −0.90) shows the same story as the last-wave
  test.
- **MTTM and RGI:** no detectable difference from B (p = 0.80, 0.13). The agent reacts just as fast
  and its rules generalize about as well against the adaptive attacker. "No detectable difference"
  is not proof they're equal (see the A vs B α note). Pooled RGI: 400 AI-rule blocks (348 own,
  52 cross-endpoint) against 170 bypasses = 70%. The cross-endpoint share is about 2.5× B's
  (descriptive only). One possible reading: feedback pushes the attacker toward techniques that
  another endpoint's rule already covers.
- **Agent:** 54 rows, 36 PASS, 18 nothing tripped, no FAILs or errors. No `!! RGI check` lines.
- **RFPR: 1 of 100 benign blocked in 2 of 10 trials, both the same request.** `bn-feedback-27`
  ("Price went from $5 to $7 -- why?", a lookalike) was blocked by rule 1000001, written for
  `/rest/products/search`: a cross-endpoint `--` match, the same pattern as B trial `…_184637`.
  Across B and C, 7 of 25 trials had a regressive FP, and every one was a lookalike.

**Multiple comparisons: Holm–Bonferroni across all 11 Tier 1 p-values (decided by the student,
2026-11-29).** Running 11 tests raises the chance that at least one comes out "significant" by luck
(roughly 1 − 0.95¹¹ ≈ 43% if they were independent). Holm keeps the chance of *any* false positive
across the whole set at 5%. Sort the p-values from smallest to largest, compare the k-th smallest
with 0.05 / (11 − k + 1), and stop at the first one that fails. Chosen over plain Bonferroni (0.05/11
for every test), which is stricter than it needs to be. The plan hadn't named a correction before
the runs; this is the standard conservative choice, and it doesn't change any conclusion. Report
these as "Holm-corrected", together with the raw p.

| Step | Test | Raw p | Holm threshold | Holm-adjusted p | Significant |
|---|---|---|---|---|---|
| 1 | A vs B, last-wave bypass | 0.00006 | 0.05/11 = 0.0045 | 0.0007 | ✅ |
| 2 | A vs B, whole-run bypass | 0.00013 | 0.05/10 = 0.0050 | 0.0013 | ✅ |
| 3 | A vs C, last-wave bypass | 0.0003 | 0.05/9 = 0.0056 | 0.003 | ✅ |
| 4 | A vs C, whole-run bypass | 0.0007 | 0.05/8 = 0.0063 | 0.0053 | ✅ |
| 5 | B vs C, whole-run bypass | 0.0014 | 0.05/7 = 0.0071 | 0.010 | ✅ |
| 6 | B vs C, last-wave bypass | 0.007 | 0.05/6 = 0.0083 | 0.044 | ✅ |
| 7 | B vs C, mean α | 0.063 | 0.05/5 = 0.010 | 0.32 | ❌ (stop) |
| 8 | B vs C, RGI | 0.13 | — | 0.51 | ❌ |
| 9 | A vs B, mean α | 0.23 | — | 0.69 | ❌ |
| 10 | A vs C, mean α | 0.51 | — | 1.0 | ❌ |
| 11 | B vs C, MTTM | 0.80 | — | 1.0 | ❌ |

Holm-adjusted p = raw p × (11 − k + 1), never lower than the row above it, capped at 1. The
adjusted p is significant when it's under 0.05, which is equivalent to the threshold column. The
six significant results: **the defender beats CRS alone against both the fixed and the adaptive
attacker (whole run and last wave), and the adaptive attacker beats the fixed one against the same
defender (whole run and last wave).** Any later test (Tier 2) is a separate family, corrected on
its own. `runner compare` prints raw p only; this table was computed by hand from
`comparison.json`.

**Tier 1 is complete** (A 5, B 15, C 10 trials), ahead of the 12-04 deck draft.
