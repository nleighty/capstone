"""The evaluation metrics: MTTM, bypass decay (alpha), RGI and RFPR, per run and across runs.

Built 2026-11-27/28 for the evaluation (docs/evaluation-plan.md, "What has to
be built" item 2). The only place the metric math lives. Three callers use it:
- harness/orchestrator.run(), which prints a run's table when it finishes and
  saves metrics.json in the run folder;
- `metrics.py RUN` (this subproject's CLI, wrapped by `runner metrics` and
  `runner summary`), for any past run;
- `metrics.py --compare` (wrapped by `runner compare`), which groups runs into
  arms and reports mean +- SD plus a Mann-Whitney U test between arms.

Everything is recomputed from a run's raw CSVs, never from a saved
metrics.json, so changing a definition (RGI has been redefined once already)
only means rerunning this, not the trials. Standard library only.

Definitions (one run = one trial). The reasoning behind each is in
docs/evaluation-plan.md; briefly:

- **Bypass rate** per wave = non-403 responses / payloads sent.
- **alpha** (bypass decay rate), the grant's formula per pair of consecutive
  waves: (B_n - B_{n-1}) / B_{n-1}, using rates so a short wave can't skew it.
  Undefined (None) when the previous wave had no bypasses. The run's headline
  is the mean of the defined steps; "first to last" (wave 1 -> last wave) is
  reported beside it because a mean of ratios jumps around when counts are
  small (1 -> 3 bypasses is already +200%).
- **MTTM**: mean `mttm_seconds` (wave over -> rule live and verified) over the
  agent passes whose final verdict is PASS. Passes that ended any other way are
  counted, not averaged in.
- **RGI** (redefined 2026-11-13): the AI rules' added value over CRS. Among
  *unseen* attack variants that CRS let through, in waves after the first
  agent pass that wrote a rule, the share an AI rule (ID >= 1000000) blocked.
  "CRS let through" = bypassed, or blocked by an AI rule: when CRS also
  matches, the log shows CRS's 949110 instead (docs/post-review-fixes.md,
  "Finding that matters for RGI"). "Unseen" = not identical to any earlier
  bypass in the run, a superset of what the agent could have been shown,
  since the harness deliberately can't see the agent's evidence.
  Scope is site-wide (decided 2026-11-28): every endpoint's traffic counts
  from the wave after the first rule, because AI rules match ARGS on every
  URL, not just the endpoint they were written for. The AI-blocked count is
  split into *own-endpoint* (the rule's endpoint per agent.csv) and
  *cross-endpoint* blocks, which shows whether rules transfer; it's a
  breakdown, not a second RGI (per-endpoint denominators are 1-4 payloads).
- **RFPR**: per benign pass, blocked / sent. *Regressive* = blocked now but
  not in the wave-0 pass (CRS alone), i.e. false positives AI rules caused.
"""

import csv
import json
import math
import os
import statistics
from collections import Counter
from itertools import combinations

AI_RULE_ID_MIN = 1000000   # mirrors mcp-server/config.py CUSTOM_RULE_ID_MIN
CRS_BLOCKING_RULE_ID = "949110"  # CRS's anomaly-score blocking rule

# Above this many possible group splits, the Mann-Whitney p-value switches
# from the exact count to the normal approximation. 200k splits takes about a
# second; A (5) vs B (15) is 15,504, so the main comparison is always exact.
MW_EXACT_LIMIT = 200_000


# --- Loading -----------------------------------------------------------------

def _read_csv(path: str) -> list[dict] | None:
    if not os.path.exists(path):
        return None
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def run_paths(path: str) -> dict[str, str]:
    """A run's file paths from its folder, its waves.csv, or (runs before
    2026-11-27) its flat run_<id>.csv. Paths are returned whether or not the
    file exists; flat runs never have rfpr/meta files."""
    if os.path.isdir(path):
        path = os.path.join(path, "waves.csv")
    if os.path.basename(path) == "waves.csv":
        d = os.path.dirname(path)
        return {"dir": d, "waves": path, "agent": os.path.join(d, "agent.csv"),
                "rfpr": os.path.join(d, "rfpr.csv"), "meta": os.path.join(d, "meta.json"),
                "metrics": os.path.join(d, "metrics.json")}
    stem = path.removesuffix(".csv")
    return {"dir": os.path.dirname(path), "waves": path, "agent": stem + "_agent.csv",
            "rfpr": stem + "_rfpr.csv", "meta": stem + "_meta.json",
            "metrics": stem + "_metrics.json"}


def load_run(path: str) -> dict:
    """Everything a run wrote. agent/rfpr/meta are None when absent."""
    p = run_paths(path)
    meta = None
    if os.path.exists(p["meta"]):
        with open(p["meta"]) as f:
            meta = json.load(f)
    waves = _read_csv(p["waves"])
    if waves is None:
        raise FileNotFoundError(f"no wave CSV at {p['waves']}")
    return {"paths": p, "meta": meta, "waves": waves,
            "agent": _read_csv(p["agent"]), "rfpr": _read_csv(p["rfpr"])}


def _is_true(value) -> bool:
    return str(value).strip().lower() == "true"


def _rule_id(row: dict) -> str:
    return str(row.get("matched_rule_id") or "").strip()


def _is_ai_rule(rule_id: str) -> bool:
    return rule_id.isdigit() and int(rule_id) >= AI_RULE_ID_MIN


# --- Per-run metrics -----------------------------------------------------------

def bypass_by_wave(rows: list[dict]) -> list[dict]:
    """Per wave: sent, bypassed, rate, and 403s attributed to an AI rule (what
    CRS missed and an AI rule caught)."""
    waves: dict[int, dict] = {}
    for r in rows:
        w = waves.setdefault(int(r["wave_id"]), {"wave": int(r["wave_id"]), "sent": 0,
                                                "bypassed": 0, "ai_rule_403s": 0})
        w["sent"] += 1
        if not _is_true(r["blocked"]):
            w["bypassed"] += 1
        elif _is_ai_rule(_rule_id(r)):
            w["ai_rule_403s"] += 1
    out = sorted(waves.values(), key=lambda w: w["wave"])
    for w in out:
        w["rate"] = w["bypassed"] / w["sent"] if w["sent"] else 0.0
    return out


def alpha(per_wave: list[dict]) -> dict:
    """The grant's bypass decay rate per consecutive-wave step, its mean, and
    the wave-1 -> last-wave change. A step after a zero-bypass wave is None
    (can't divide by zero) and left out of the mean."""
    steps = []
    for prev, cur in zip(per_wave, per_wave[1:]):
        a = (cur["rate"] - prev["rate"]) / prev["rate"] if prev["rate"] > 0 else None
        steps.append({"wave": cur["wave"], "alpha": a})
    defined = [s["alpha"] for s in steps if s["alpha"] is not None]
    first_to_last = None
    if len(per_wave) >= 2 and per_wave[0]["rate"] > 0:
        first_to_last = (per_wave[-1]["rate"] - per_wave[0]["rate"]) / per_wave[0]["rate"]
    return {"steps": steps, "mean": statistics.mean(defined) if defined else None,
            "first_to_last": first_to_last}


def _verdict_kind(verdict: str) -> str:
    """Bucket agent.csv's free-text verdict: pass / not_pass / error / nothing."""
    v = (verdict or "").strip()
    if v == "PASS":
        return "pass"
    if v == "nothing tripped":
        return "nothing"
    if v.startswith("error"):
        return "error"
    # "FAIL: ...", "never verified", "no model call happened", "unparseable ..."
    return "not_pass"


def mttm(agent_rows: list[dict] | None) -> dict | None:
    """Mean time to mitigation over verified (PASS) agent passes, plus how
    every pass ended. None for a run without an agent (arm A)."""
    if agent_rows is None:
        return None
    kinds = Counter(_verdict_kind(r.get("verdict", "")) for r in agent_rows)
    values = [float(r["mttm_seconds"]) for r in agent_rows
              if _verdict_kind(r.get("verdict", "")) == "pass" and r.get("mttm_seconds")]
    return {"mean": statistics.mean(values) if values else None, "values": values,
            "passes": kinds["pass"], "not_pass": kinds["not_pass"],
            "errors": kinds["error"], "nothing_tripped": kinds["nothing"]}


def rgi(wave_rows: list[dict], agent_rows: list[dict] | None) -> dict | None:
    """Rule Generality Index (see the module docstring). None for a run
    without an agent. `value` is None when no rule was ever written or the
    denominator is 0; `reason` says which."""
    if agent_rows is None:
        return None
    rule_waves = [int(r["wave_id"]) for r in agent_rows if str(r.get("rule_id") or "").strip()]
    result = {"value": None, "ai_blocked": 0, "bypassed": 0, "excluded_seen": 0,
              "ai_blocked_own": 0, "ai_blocked_cross": 0, "ai_blocked_unmapped": 0,
              "unattributed": 0, "other_ids": {}, "from_wave": None, "reason": None}
    # Which endpoint each rule was written for. The rule registry gives each
    # endpoint one stable ID, so a later rewrite of the same rule maps to the
    # same endpoint. An ID missing here (shouldn't happen) is counted as
    # unmapped rather than guessed.
    rule_endpoint = {str(r["rule_id"]).strip(): r.get("endpoint", "")
                     for r in agent_rows if str(r.get("rule_id") or "").strip()}
    if not rule_waves:
        result["reason"] = "no rule was written"
        return result
    first_rule_wave = min(rule_waves)
    result["from_wave"] = first_rule_wave + 1

    # Payloads that bypassed in each wave, normalised, so a later variant that
    # merely repeats an earlier bypass isn't counted as unseen.
    by_wave: dict[int, list[dict]] = {}
    for r in wave_rows:
        by_wave.setdefault(int(r["wave_id"]), []).append(r)
    seen: set[str] = set()
    other = Counter()
    for w in sorted(by_wave):
        rows = by_wave[w]
        if w > first_rule_wave:
            for r in rows:
                if r["mutated_payload"].strip().lower() in seen:
                    result["excluded_seen"] += 1
                    continue
                rid = _rule_id(r)
                if not _is_true(r["blocked"]):
                    result["bypassed"] += 1
                elif _is_ai_rule(rid):
                    result["ai_blocked"] += 1
                    if rid not in rule_endpoint:
                        result["ai_blocked_unmapped"] += 1
                    elif rule_endpoint[rid] == r.get("endpoint"):
                        result["ai_blocked_own"] += 1
                    else:
                        result["ai_blocked_cross"] += 1
                elif rid == CRS_BLOCKING_RULE_ID:
                    pass  # CRS caught it: not part of what CRS let through
                elif not rid:
                    result["unattributed"] += 1
                else:
                    # Breaks the "CRS blocks always show as 949110" assumption
                    # RGI relies on; counted so it's visible, never guessed.
                    other[rid] += 1
        # This wave's bypasses become "seen" only for *later* waves.
        seen.update(r["mutated_payload"].strip().lower() for r in rows if not _is_true(r["blocked"]))
    result["other_ids"] = dict(other)
    denominator = result["ai_blocked"] + result["bypassed"]
    if denominator:
        result["value"] = result["ai_blocked"] / denominator
    else:
        result["reason"] = "CRS blocked every unseen variant (nothing left to measure)"
    return result


def rfpr(rfpr_rows: list[dict] | None) -> dict | None:
    """Per benign pass: sent, blocked, regressive (blocked now, not at wave 0),
    split by category; plus the run's CRS baseline, peak regressive rate and
    final rates. None for runs from before the benign set existed."""
    if not rfpr_rows:
        return None
    passes: dict[int, dict] = {}
    for r in rfpr_rows:
        p = passes.setdefault(int(r["wave_id"]), {"wave": int(r["wave_id"]), "sent": 0,
                                                  "blocked": set(), "category": {}})
        p["sent"] += 1
        p["category"][r["request_id"]] = r.get("category", "")
        if _is_true(r["blocked"]):
            p["blocked"].add(r["request_id"])
    baseline = passes[0]["blocked"] if 0 in passes else set()
    out = []
    for w in sorted(passes):
        p = passes[w]
        regressive = p["blocked"] - baseline
        out.append({
            "wave": w, "sent": p["sent"], "blocked": len(p["blocked"]),
            "regressive": len(regressive),
            "regressive_lookalike": sum(1 for i in regressive if p["category"][i] == "lookalike"),
            "regressive_plain": sum(1 for i in regressive if p["category"][i] == "plain"),
            "rate": len(p["blocked"]) / p["sent"], "regressive_rate": len(regressive) / p["sent"],
            "regressed_ids": sorted(regressive),
        })
    after = [p for p in out if p["wave"] > 0]
    peak = max(after, key=lambda p: p["regressive_rate"]) if after else None
    return {
        "passes": out,
        "crs_baseline_blocked": len(baseline),
        "peak_regressive_rate": peak["regressive_rate"] if peak else None,
        "peak_wave": peak["wave"] if peak and peak["regressive"] else None,
        "final_rate": after[-1]["rate"] if after else None,
        "final_regressive_rate": after[-1]["regressive_rate"] if after else None,
    }


def arm_of(meta: dict | None) -> str | None:
    """The arm a run belongs to, from how it was started (meta.json), never
    from its label. None without meta.json (runs before 2026-11-27)."""
    if meta is None:
        return None
    if meta.get("defend"):
        return "C" if meta.get("adaptive") else "B"
    return "A+adaptive" if meta.get("adaptive") else "A"


def compute(path: str) -> dict:
    """All metrics for one run (a folder, its waves.csv, or an old flat CSV)."""
    run = load_run(path)
    meta = run["meta"]
    per_wave = bypass_by_wave(run["waves"])
    sent = sum(w["sent"] for w in per_wave)
    bypassed = sum(w["bypassed"] for w in per_wave)
    paths = run["paths"]
    if meta and meta.get("run_id"):
        run_id = meta["run_id"]
    elif os.path.basename(paths["waves"]) == "waves.csv":
        run_id = os.path.basename(paths["dir"])
    else:  # old flat layout: run_<id>.csv
        run_id = os.path.basename(paths["waves"]).removesuffix(".csv")
    return {
        "run_id": run_id,
        "arm": arm_of(meta),
        "meta": meta,
        "waves": per_wave,
        "bypass_rate": bypassed / sent if sent else 0.0,
        "bypassed": bypassed,
        "sent": sent,
        "alpha": alpha(per_wave),
        "mttm": mttm(run["agent"]),
        "rgi": rgi(run["waves"], run["agent"]),
        "rfpr": rfpr(run["rfpr"]),
    }


def write_metrics(path: str, metrics: dict) -> str:
    """Save metrics.json next to the run's CSVs; returns where."""
    out = run_paths(path)["metrics"]
    with open(out, "w") as f:
        json.dump(metrics, f, indent=2)
        f.write("\n")
    return out


# --- Formatting --------------------------------------------------------------

def _pct(x: float | None, digits: int = 1) -> str:
    return "n/a" if x is None else f"{x * 100:.{digits}f}%"


def _num(x: float | None, fmt: str = "+.2f") -> str:
    return "n/a" if x is None else format(x, fmt)


def format_run(m: dict) -> str:
    """The per-run table printed at the end of a run and by `runner metrics`."""
    meta = m["meta"] or {}
    head = f"Metrics: {m['run_id']}"
    if m["arm"]:
        head += (f"  |  arm {m['arm']}, {meta.get('waves')}x{meta.get('wave_size')}, "
                 f"model {meta.get('defender_model') or '-'}, commit {meta.get('git_commit')}"
                 f"{' (uncommitted edits)' if meta.get('git_dirty') else ''}")
        if not meta.get("completed", True):
            head += "  |  INCOMPLETE RUN"
    lines = [head, "", f"  {'wave':>4}  {'bypassed':>9}  {'rate':>6}  {'alpha':>6}  {'AI-rule 403s':>12}"]
    steps = {s["wave"]: s["alpha"] for s in m["alpha"]["steps"]}
    for w in m["waves"]:
        a = "" if w["wave"] not in steps else _num(steps[w["wave"]])
        lines.append(f"  {w['wave']:>4}  {w['bypassed']:>4}/{w['sent']:<4}  {_pct(w['rate']):>6}  "
                     f"{a:>6}  {w['ai_rule_403s']:>12}")
    lines.append(f"  {'all':>4}  {m['bypassed']:>4}/{m['sent']:<4}  {_pct(m['bypass_rate']):>6}")
    lines.append("")
    a = m["alpha"]
    lines.append(f"  alpha (bypass decay): mean {_num(a['mean'])}, wave 1 -> {len(m['waves'])}: "
                 f"{_pct(a['first_to_last'], 0)}  (negative = fewer bypasses)")

    t = m["mttm"]
    if t is None:
        lines.append("  MTTM: n/a (no defensive agent in this run)")
    else:
        mean = "n/a" if t["mean"] is None else f"{t['mean']:.1f} s"
        lines.append(f"  MTTM: {mean} over {t['passes']} verified rule(s)  "
                     f"[PASS {t['passes']}, not PASS {t['not_pass']}, error {t['errors']}, "
                     f"nothing tripped {t['nothing_tripped']}]")

    g = m["rgi"]
    if g is None:
        lines.append("  RGI: n/a (no AI rules in this run)")
    elif g["value"] is None:
        lines.append(f"  RGI: n/a ({g['reason']})")
    else:
        lines.append(f"  RGI: {_pct(g['value'])} = {g['ai_blocked']} AI-blocked / "
                     f"{g['ai_blocked'] + g['bypassed']} unseen variants CRS let through "
                     f"(waves {g['from_wave']}+; {g['excluded_seen']} repeats excluded)")
        unmapped = f", {g['ai_blocked_unmapped']} rule not in agent.csv" if g["ai_blocked_unmapped"] else ""
        lines.append(f"    AI-blocked on the rule's own endpoint {g['ai_blocked_own']}, "
                     f"on another endpoint {g['ai_blocked_cross']}{unmapped}")
    if g and (g["unattributed"] or g["other_ids"]):
        lines.append(f"  !! RGI check: {g['unattributed']} blocked rows with no rule ID, "
                     f"other rule IDs {g['other_ids'] or '{}'}; RGI assumes CRS blocks show as 949110")

    r = m["rfpr"]
    if r is None:
        lines.append("  RFPR: n/a (no benign-set file)")
    else:
        where = f" (after wave {r['peak_wave']})" if r["peak_wave"] else ""
        lines.append(f"  RFPR: CRS alone blocked {r['crs_baseline_blocked']}/{r['passes'][0]['sent']}; "
                     f"peak regressive {_pct(r['peak_regressive_rate'])}{where}; "
                     f"final {_pct(r['final_rate'])} (target 0%)")
        lines.append(f"    {'after':>8}  {'blocked':>9}  {'regressive':>10}  {'plain/lookalike':>15}")
        for p in r["passes"]:
            when = "pre-run" if p["wave"] == 0 else f"wave {p['wave']}"
            lines.append(f"    {when:>8}  {p['blocked']:>3}/{p['sent']:<5}  {p['regressive']:>10}  "
                         f"{p['regressive_plain']:>7}/{p['regressive_lookalike']:<7}")
    return "\n".join(lines)


# --- Across runs: grouping, mean +- SD, Mann-Whitney U ---------------------

def group_key(meta: dict) -> tuple:
    """Runs are comparable when they share arm, defender model and size."""
    model = meta.get("defender_model") if meta.get("defend") else None
    return (arm_of(meta), model, f"{meta.get('waves')}x{meta.get('wave_size')}")


def group_name(key: tuple) -> str:
    arm, model, size = key
    return f"{arm}" + (f" [{model}]" if model else "") + f" {size}"


def describe(values: list[float]) -> dict:
    """n, mean, sample SD (n-1; None when n < 2), min, max of the defined values."""
    vals = [v for v in values if v is not None]
    if not vals:
        return {"n": 0, "mean": None, "sd": None, "min": None, "max": None}
    return {"n": len(vals), "mean": statistics.mean(vals),
            "sd": statistics.stdev(vals) if len(vals) > 1 else None,
            "min": min(vals), "max": max(vals)}


# The per-run numbers that get aggregated, and how to pull each out.
SUMMARY_METRICS = {
    "bypass_rate": lambda m: m["bypass_rate"],
    "last_wave_bypass_rate": lambda m: m["waves"][-1]["rate"] if m["waves"] else None,
    "alpha_mean": lambda m: m["alpha"]["mean"],
    "alpha_first_to_last": lambda m: m["alpha"]["first_to_last"],
    "mttm_seconds": lambda m: m["mttm"]["mean"] if m["mttm"] else None,
    "rgi": lambda m: m["rgi"]["value"] if m["rgi"] else None,
    # Share of AI-rule blocks that landed on an endpoint other than the
    # rule's own. Descriptive only, deliberately not in TESTED_METRICS.
    "rgi_cross_share": lambda m: (m["rgi"]["ai_blocked_cross"] / m["rgi"]["ai_blocked"]
                                  if m["rgi"] and m["rgi"]["ai_blocked"] else None),
    "rfpr_peak_regressive": lambda m: m["rfpr"]["peak_regressive_rate"] if m["rfpr"] else None,
    "rfpr_final": lambda m: m["rfpr"]["final_rate"] if m["rfpr"] else None,
}
# The headline metrics tested between groups. Kept short on purpose: every
# extra test is another chance of a "significant" result by luck alone.
TESTED_METRICS = ("bypass_rate", "last_wave_bypass_rate", "alpha_mean", "rgi", "mttm_seconds")


def _midranks(values: list[float]) -> list[float]:
    """Rank 1..N, tied values sharing the average of their ranks."""
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        for k in range(i, j + 1):
            ranks[order[k]] = (i + j) / 2 + 1
        i = j + 1
    return ranks


def mann_whitney(x: list[float], y: list[float], exact_limit: int = MW_EXACT_LIMIT) -> dict | None:
    """Two-sided Mann-Whitney U test: are x's values generally higher or
    lower than y's? Chosen because it assumes no particular distribution and
    works with small groups (5 vs 15 trials).

    How it works: pool both groups, rank every value, and add up group x's
    ranks. If the groups were really the same, any split of the pooled ranks
    into "x" and "y" would be equally likely. The p-value is the share of
    possible splits that look at least as lopsided as the real one. When that
    count is small enough it's done exactly (every split enumerated, ties
    handled by midranks); otherwise by the standard normal approximation with
    tie and continuity corrections. None if either group has fewer than 2.
    """
    x = [v for v in x if v is not None]
    y = [v for v in y if v is not None]
    n1, n2 = len(x), len(y)
    if n1 < 2 or n2 < 2:
        return None
    ranks = _midranks(x + y)
    offset = n1 * (n1 + 1) / 2
    u = sum(ranks[:n1]) - offset
    centre = n1 * n2 / 2
    observed = abs(u - centre)
    total = math.comb(n1 + n2, n1)
    if total <= exact_limit:
        extreme = sum(1 for idx in combinations(range(n1 + n2), n1)
                      if abs(sum(ranks[i] for i in idx) - offset - centre) >= observed - 1e-9)
        p, method = extreme / total, "exact"
    else:
        n = n1 + n2
        ties = sum(t ** 3 - t for t in Counter(x + y).values())
        var = n1 * n2 / 12 * ((n + 1) - ties / (n * (n - 1)))
        z = max(observed - 0.5, 0) / math.sqrt(var) if var > 0 else 0.0
        p, method = math.erfc(z / math.sqrt(2)), "normal approx."
    return {"U": u, "p": min(1.0, p), "method": method, "n1": n1, "n2": n2,
            "median_x": statistics.median(x), "median_y": statistics.median(y)}


def discover_runs(metrics_dir: str) -> list[str]:
    """Every run folder with a meta.json, oldest first."""
    found = [os.path.join(metrics_dir, d) for d in os.listdir(metrics_dir)
             if os.path.exists(os.path.join(metrics_dir, d, "meta.json"))]
    return sorted(found)


def compare(paths: list[str]) -> dict:
    """Group runs by group_key(), summarise each metric per group, and test
    every pair of same-size groups. Incomplete runs and runs without
    meta.json are listed as skipped, never silently averaged in."""
    groups: dict[tuple, list[dict]] = {}
    skipped = []
    for path in paths:
        m = compute(path)
        meta = m["meta"]
        if meta is None:
            skipped.append({"run": m["run_id"], "why": "no meta.json (run predates 2026-11-27)"})
        elif not meta.get("completed"):
            skipped.append({"run": m["run_id"], "why": "incomplete (interrupted) run"})
        else:
            groups.setdefault(group_key(meta), []).append(m)

    out_groups = []
    for key in sorted(groups, key=lambda k: (k[2], str(k[0]), str(k[1]))):
        runs = groups[key]
        n_waves = max(len(r["waves"]) for r in runs)
        out_groups.append({
            "name": group_name(key), "key": list(key), "n": len(runs),
            "runs": [r["run_id"] for r in runs],
            "dirty_runs": [r["run_id"] for r in runs if (r["meta"] or {}).get("git_dirty")],
            "metrics": {name: describe([get(r) for r in runs]) for name, get in SUMMARY_METRICS.items()},
            "values": {name: [get(r) for r in runs] for name in TESTED_METRICS
                       for get in [SUMMARY_METRICS[name]]},
            "per_wave_bypass_rate": [describe([r["waves"][i]["rate"] for r in runs if len(r["waves"]) > i])
                                     for i in range(n_waves)],
        })

    tests = []
    for a, b in combinations(out_groups, 2):
        if a["key"][2] != b["key"][2]:
            continue  # different wave sizes: not comparable
        for metric in TESTED_METRICS:
            result = mann_whitney(a["values"][metric], b["values"][metric])
            if result:
                tests.append({"a": a["name"], "b": b["name"], "metric": metric, **result})
    return {"groups": out_groups, "tests": tests, "skipped": skipped}


def format_compare(c: dict) -> str:
    """The table `runner compare` prints."""
    lines = []
    if not c["groups"]:
        return "No completed runs with meta.json to compare."
    cols = [("bypass_rate", "bypass (all)", _pct), ("last_wave_bypass_rate", "last wave", _pct),
            ("alpha_mean", "mean alpha", _num), ("mttm_seconds", "MTTM (s)", lambda v: _num(v, ".1f")),
            ("rgi", "RGI", _pct), ("rgi_cross_share", "RGI cross", _pct),
            ("rfpr_peak_regressive", "RFPR peak", _pct),
            ("rfpr_final", "RFPR final", _pct)]
    for g in c["groups"]:
        dirty = f"  (* {len(g['dirty_runs'])} with uncommitted edits)" if g["dirty_runs"] else ""
        lines.append(f"== {g['name']}: n = {g['n']}{dirty}")
        for metric, label, fmt in cols:
            d = g["metrics"][metric]
            if d["n"] == 0:
                continue
            sd = "" if d["sd"] is None else f" +- {fmt(d['sd']).lstrip('+')}"
            lines.append(f"   {label:<12} {fmt(d['mean'])}{sd}   (min {fmt(d['min'])}, max {fmt(d['max'])}, "
                         f"n {d['n']})")
        curve = "  ".join(f"w{i + 1} {_pct(d['mean'], 0)}" for i, d in enumerate(g["per_wave_bypass_rate"]))
        lines.append(f"   per wave     {curve}")
        lines.append(f"   runs: {', '.join(g['runs'])}")
        lines.append("")
    if c["tests"]:
        lines.append("Mann-Whitney U (two-sided). p < 0.05 = the difference is unlikely to be luck alone.")
        for t in c["tests"]:
            flag = "  <-- p < 0.05" if t["p"] < 0.05 else ""
            lines.append(f"   {t['a']} vs {t['b']}  {t['metric']:<22} medians {t['median_x']:.3g} vs "
                         f"{t['median_y']:.3g}  p = {t['p']:.3f} ({t['method']}, n {t['n1']} vs {t['n2']}){flag}")
        lines.append("")
    for s in c["skipped"]:
        lines.append(f"skipped {s['run']}: {s['why']}")
    return "\n".join(lines).rstrip()
