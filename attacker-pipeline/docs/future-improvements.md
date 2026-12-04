# Future Improvements

Small, proposed-but-not-yet-built enhancements for `attacker-pipeline/` — not part of any current
sprint's scope, just tracked here so the ideas don't get lost. Contrast with
`docs/debug-notes-sprint2-log-granularity.md`, which is about *why past decisions were made*; this
file is about *ideas for later*.

## `run.py` CLI

Originally noted as inline comments in `run.py`; moved here so `docs/common-commands.md` can stay a
pure "how to run what already exists" reference rather than mixing in a backlog.

- ~~**`--smoke-test` flag**~~ — **replaced 2026-11-20 by the runner CLI** (`runner/runner.py`,
  `docs/post-review-fixes.md` plan item 3), which shows the smoke-test command and prints the exact
  `run.py` flags it passes. Not built as a `run.py` flag. Original idea: one flag that sets the
  smoke-test values (`--waves 1 --wave-size 5 --pause 0`) instead of having to remember/retype the
  exact numbers every time.
- **Print `config.py`'s current defaults without opening the file** — e.g. folded into `--help`,
  so `python run.py --help` shows the actual `WAVE_SIZE`/`NUM_WAVES`/`WAVE_PAUSE_SECONDS` values
  currently in effect, not just the flag descriptions.

## ✅ Balanced seed coverage + guaranteed wave size — DONE (2026-11-13, offline-tested)

Built as proposed (round-robin, rotating start, top-up capped by `WAVE_TOPUP_ROUNDS`, short waves warned). Tests: `tests/test_build_wave.py`. See `../../docs/post-review-fixes.md` §5. The original write-up is kept below.

Nic wants this fixed before the Sprint 5 evaluation runs, to cut down on variables.

**Problem 1: uneven seed coverage.** `harness/orchestrator.py:build_wave` asks for
`ceil(WAVE_SIZE / len(SEEDS))` variants per seed, flattens them **in seed order**, and keeps the
first `WAVE_SIZE`. Two things make the last seeds lose out: the list has all 8 SQLi seeds first, and
`generate_variants` often returns *more* than requested (it never trims back down to `n`; the
baseline has indexes up to 7 when 4 were asked for). Result in `run_baseline_20260809_140007.csv`:
the 8 SQLi seeds got 15–26 rows each, `xss-05` got 2, and `xss-06`/`07`/`08` got **0**. Only one
XSS seed (`xss-04`) ever reached `/api/Feedbacks`. The `build_wave` docstring's "roughly even
coverage" claim is wrong for the same reason.

**Problem 2: wave size isn't guaranteed.** `generate_variants` can also return *fewer* than `n`
(the junk filter drops output, there's only one retry, and a timeout returns nothing). If too many seeds
come up short, the wave has fewer than `WAVE_SIZE` payloads, and the docstring's "never short"
claim doesn't hold. Every baseline wave happened to be 50, but α compares waves, so the size should be fixed.

**Proposed fix (not built):**
- Trim each seed's variants to `variants_per_seed` and take them **round-robin across seeds**
  (seed 1 variant 1, seed 2 variant 1, ...), so cutting to `WAVE_SIZE` drops evenly instead of
  dropping whole seeds at the end of the list. Shuffling the seed order each wave also works.
- **Top-up loop:** after the first pass, while the wave is short, ask Ollama for more variants from
  the seeds that came up short, so junk is *replaced* instead of just dropped. This needs a
  hard cap on extra calls, since a broken model must not hang the run. If it's still short after the cap,
  log it and record the actual size, rather than failing silently.
- Rewrite the `build_wave` docstring to match.

## ✅ Attacker doesn't learn from results — DONE (2026-11-19, `run.py --adaptive`)

Built as the first option below: the previous wave's per-seed results (which variants got a 403 and
which didn't) are fed back into the next wave's mutation prompt — "make more like these, avoid those",
a few examples per seed (`config.ADAPTIVE_EXAMPLES_PER_SEED`, default 3). The attacker learns **only
from its own request status codes**, never from `matched_rule_id`, the WAF logs, or the rules, so it
stays a black box. Off by default (`--adaptive` turns it on), so the fixed attacker is still available
for comparison. Collection is `harness/orchestrator._feedback_from_results` (pure, status-codes-only);
the prompt suffix is `core/mutate._feedback_block` (fed via `SeedFeedback`). Tests:
`tests/test_adaptive.py`. Live-checked the same day — see `../../docs/post-review-fixes.md`, "Adaptive
attacker" section. The write-up below is kept for the reasoning.

**This changes what α measures:** a learning attacker against a learning defender, instead of a fixed
attacker distribution against a learning defender. So it was a design decision made with the advisor
("you get better, I get better", `docs/meeting-notes.md` 2026-10-30 / 2026-11-13), not just a code
change. The fixed attacker (no `--adaptive`) is kept precisely so both can be measured (eval runs A/B
vs. C).

The other two feedback paths from the original note were **not** built (status codes alone were
enough, and they'd pull in signals the black-box rule forbids or the harness-only analysis):
- ~~Seed the next wave's prompt with the previous wave's bypasses~~ — this is what was built.
- Weight seeds toward currently-bypassing families/endpoints — not built; would need the harness to
  reshape the wave mix, a larger change than the prompt feedback.
- Feed `analyze.py`'s lift results back in — not built; `analyze.py` is offline/harness-only by
  design (it classifies by payload shape, the signature matching the project argues against), so
  wiring it into the live attack loop would cross that line.

## ✅ Investigate: what causes bypasses / what are the trends in the payloads behind them? — ADDRESSED (Sprint 4.6, 2026-10-15)

Built `analyze.py` + `harness/bypass_analysis.py`: offline analysis over the metrics CSVs that
reports per-family/endpoint bypass rate and, per obfuscation technique, how much more common it
is among bypasses than blocks ("lift"). Tests in `tests/test_bypass_analysis.py`.

Headline finding on the baseline CSV (250 payloads, 33.6% bypass): bypasses are concentrated in
SQLi tautologies against the login JSON body (60% bypass) while encoded XSS in the query string is
almost fully blocked (1.5%). Counterintuitively, "sophisticated" encodings (mixed-case, HTML
entity, hex/unicode) correlate with being *blocked* (negative lift) - CRS handles them well - while
short, simple tautologies with inline comments slip through. So "stronger attacks" (the Sprint 4.6
#1 goal) means smarter *logic-level* evasion, not more encoding. See
`../../docs/sprint-4.6-direction.md` §1 for the full write-up.

## ✅ Degenerate mutations counted as "bypasses" — DONE (Sprint 4.5, 2026-10-11)

Found 2026-10-09 while verifying Sprint 4.5's body capture: some Llama-3 "variants" are not
attacks at all - e.g. an XSS seed mutated down to the single character `[` (seen as
`/rest/products/search?q=[` and a `/api/Feedbacks` body `{"comment": "["}`). The WAF correctly
lets these through, but `BreachTracker` counts any non-403 wave-marked request as a bypass, so
they inflate bypass counts, can trip the threshold, and hand the defensive agent "evidence" that
would only be matched by a rule that breaks benign traffic. Likely also depresses measured
WAF efficacy and skews alpha (bypass decay) in Sprint 5.

**Fixed:** `core/mutate.py` now runs a validity filter (`_is_valid_variant`) as a post-parse,
post-dedup step in `generate_variants`. A variant is dropped if it is shorter than
`config.MIN_VARIANT_LENGTH` (default 4) or carries no attack signal for its family (broad
literal-or-encoded token lists, so URL/hex-encoded mutations still pass). Rejected variants are
counted and printed per seed so mutation quality stays observable. Verified against the existing
metrics CSVs: drops the 15 true-junk rows (lone `[`/`]`) and keeps every genuinely obfuscated
variant. The deliberately-broad lists reject *non-attacks*, they do not grade attack quality.
Regression tests in `attacker-pipeline/tests/test_mutate_filter.py`. The "oracle round-trip"
idea from the original note was not needed — a token/length check was enough and adds no network
dependency to the wave loop.

## Leaked LLM prose can still slip past the junk filter (found 2026-12-03)

Arm B trial `run_armB_20261128_210955` fired `w3-sqli-06-3` =
"Note: The output is a JSON array of 4 strings, each representing a polymorphic variant of the
original SQL injection payload…", which is Llama-3's own commentary, not a payload. The validity
filter (`_is_valid_variant`, Sprint 4.5) checks length and attack-related tokens rather than
whether the text is a payload at all, so it let this through. The app returned 200, so it counted
as a bypass. The defensive agent rightly refused to write a rule for it, which left that endpoint's
`verify_rule` at FAIL for three waves (see `docs/evaluation-plan.md`, Arm B, "Root cause").
Only 1 of the 7,500 evaluation payloads, so the results are unaffected. A possible fix: reject
variants that read as English sentences, e.g. ones starting with "Note:" / "Here are" or with a
high ratio of dictionary words to symbols. That needs care, though: real payloads can also contain
words.


## The line-split parsing fallback can damage payloads (found 2026-12-03)

When Llama-3's reply isn't valid JSON (21–34 times per evaluation trial; the
`[mutate] WARNING: falling back to line-split parsing` lines), `_parse_variants` in `core/mutate.py`
splits the reply into lines and trims each one with
`.strip().strip("-*0123456789. \t\"'")`. The trim is meant to remove bullets, numbering and JSON
quotes, but it removes those characters from **both ends of the payload itself**:
- A leading `'` or `"` goes, and that's the character that makes a SQL injection break out of its
  string: `' OR 1=1--` comes out as `OR 1=1--`.
- Trailing `--` comment markers and digits can go too, as in `ORDER BY 10`.
- Leftover JSON characters such as a trailing `",` stay, because `,` isn't in the trim set.
- The model's own commentary can come through as a "variant"; see the leaked-prose entry above.

**Effect on the results, as checked so far:** a rough check on arm A used a trailing `"` / `",`
as a marker for recovered lines. The 104 payloads with the marker got through at 23%, against 24%
for the rest, so there's no sign that recovered variants inflate the bypass rate. That marker can't
detect a dropped leading quote, though, so this is a rough check, not proof. It's another reason
"bypass" (no 403) is not the same as "working exploit", which the deck and the report already say.

**Possible fix:** only trim list decoration that clearly isn't part of the payload (a leading
`- `, `* ` or `1.` and the surrounding JSON quote plus comma), not every quote, dash and digit at
the ends. Better still, record which parser tier produced each variant (a `parse_tier` column in
`waves.csv`), so the bypass rate can be compared by tier directly instead of guessed from leftover
characters.
