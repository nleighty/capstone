"""Every number the deck shows, read from the committed evaluation files.

Nothing here is typed in by hand: the arm summaries and Mann-Whitney p-values come from
`attacker-pipeline/metrics/comparison.json` (written by `runner compare`), and the per-seed,
agent-verdict and false-positive tallies are recomputed from the per-trial CSVs. That way the
slides can't drift from `docs/evaluation-plan.md`, and a reviewer can trace any number on a
slide back to a file. A few cross-checks against the hand-computed values in
evaluation-plan.md run at import time (see `_sanity_checks`), so a silent mismatch fails the
build instead of reaching a slide.
"""

import csv
import glob
import json
import os
from collections import Counter, defaultdict

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
METRICS = os.path.join(REPO, "attacker-pipeline", "metrics")


def _arm_of(group_name: str) -> str:
    # comparison.json names groups like "A 5x50" or "B [claude-opus-5] 5x50".
    return group_name.split()[0]


def _load_comparison():
    with open(os.path.join(METRICS, "comparison.json")) as f:
        d = json.load(f)
    groups = {_arm_of(g["name"]): g for g in d["groups"]}
    return groups, d["tests"]


GROUPS, TESTS = _load_comparison()


def metric(arm: str, name: str) -> dict:
    """{'n','mean','sd','min','max'} for one arm's headline metric."""
    return GROUPS[arm]["metrics"][name]


def per_wave(arm: str) -> list:
    """Per-wave bypass rate across the arm's trials: list of {'mean','sd',...}, waves 1..5."""
    return GROUPS[arm]["per_wave_bypass_rate"]


def per_trial(arm: str, name: str) -> list:
    """One value per trial (None where the metric is undefined for that trial)."""
    return GROUPS[arm]["values"][name]


def run_dirs(arm: str) -> list:
    return [os.path.join(METRICS, r) for r in GROUPS[arm]["runs"]]


# --- Holm-Bonferroni over the Tier 1 family ---------------------------------------------------
# The family is every test `runner compare` ran between the three arms (11 tests). Holm: sort
# ascending, multiply the k-th smallest by (m - k + 1), keep the sequence non-decreasing, cap at
# 1. Same procedure as the hand-computed table in docs/evaluation-plan.md.

METRIC_LABELS = {
    "bypass_rate": "Bypass rate, whole run",
    "last_wave_bypass_rate": "Bypass rate, last wave",
    "alpha_mean": "α, mean wave-to-wave",
    "rgi": "RGI",
    "mttm_seconds": "MTTM",
}


def holm_table() -> list:
    rows = [
        {"a": _arm_of(t["a"]), "b": _arm_of(t["b"]), "metric": t["metric"], "p": t["p"],
         "method": t["method"]}
        for t in TESTS
    ]
    rows.sort(key=lambda r: r["p"])
    m = len(rows)
    running = 0.0
    for k, r in enumerate(rows, start=1):
        running = max(running, min(1.0, r["p"] * (m - k + 1)))
        r["p_holm"] = running
        r["significant"] = running < 0.05
    return rows


# --- Arm A per-seed bypass rates (slide 2) ----------------------------------------------------

def seed_bypass_arm_a() -> list:
    """[(seed_id, seed_payload, endpoint, bypassed, sent)] over all 5 arm A trials.

    "Bypassed" = any status but 403, i.e. the WAF let it through. That is the project's
    definition of a bypass; it does not mean the exploit succeeded (many login variants got a
    401 from the app).
    """
    by, tot, info = Counter(), Counter(), {}
    for d in run_dirs("A"):
        with open(os.path.join(d, "waves.csv")) as f:
            for r in csv.DictReader(f):
                # payload_id is w<wave>-<family>-<nn>-<variant>, e.g. w1-sqli-08-2
                sid = "-".join(r["payload_id"].split("-")[1:3])
                info[sid] = (r["seed_payload"], r["endpoint"])
                tot[sid] += 1
                if r["status_code"] != "403":
                    by[sid] += 1
    return [(s, info[s][0], info[s][1], by[s], tot[s]) for s in sorted(tot)]


# --- Agent verdicts (slide 7) -----------------------------------------------------------------

def agent_verdicts(arm: str) -> Counter:
    c = Counter()
    for d in run_dirs(arm):
        with open(os.path.join(d, "agent.csv")) as f:
            for r in csv.DictReader(f):
                c[r["verdict"]] += 1
    return c


# --- Regressive false positives (slide 13) ----------------------------------------------------

def regressive_fps(arm: str) -> list:
    """Benign requests blocked after wave 0 that were not blocked at wave 0 (CRS alone).

    Returns one entry per (trial, request): the first pass it was blocked in, the rule that
    blocked it, and whether that rule was written for the same endpoint ("own") or another
    ("cross"), using agent.csv's rule_id -> endpoint mapping.
    """
    out = []
    for d in run_dirs(arm):
        rule_ep = {}
        with open(os.path.join(d, "agent.csv")) as f:
            for r in csv.DictReader(f):
                if r["rule_id"]:
                    rule_ep[r["rule_id"]] = r["endpoint"]
        blocked_at_0, seen = set(), set()
        with open(os.path.join(d, "rfpr.csv")) as f:
            rows = list(csv.DictReader(f))
        for r in rows:
            if r["wave_id"] == "0" and r["blocked"] == "True":
                blocked_at_0.add(r["request_id"])
        for r in rows:
            rid = r["request_id"]
            if r["wave_id"] != "0" and r["blocked"] == "True" and rid not in blocked_at_0 \
                    and rid not in seen:
                seen.add(rid)
                rule = r["matched_rule_id"]
                out.append({
                    "run": os.path.basename(d), "request_id": rid, "category": r["category"],
                    "endpoint": r["endpoint"], "value": r["value"], "rule_id": rule,
                    "rule_endpoint": rule_ep.get(rule, "?"),
                    "scope": "own" if rule_ep.get(rule) == r["endpoint"] else "cross",
                })
    return out


# --- Cross-checks against docs/evaluation-plan.md ----------------------------------------------

def _sanity_checks():
    assert round(metric("A", "bypass_rate")["mean"] * 100, 1) == 24.3
    assert round(metric("B", "bypass_rate")["mean"] * 100, 1) == 8.9
    assert round(metric("C", "bypass_rate")["mean"] * 100, 1) == 12.3
    assert [GROUPS[a]["n"] for a in "ABC"] == [5, 15, 10]
    holm = holm_table()
    assert len(holm) == 11 and sum(r["significant"] for r in holm) == 6
    seeds = seed_bypass_arm_a()
    assert sum(s[3] for s in seeds) == 304 and sum(s[4] for s in seeds) == 1250
    fps_b, fps_c = regressive_fps("B"), regressive_fps("C")
    assert len(fps_b) == 5 and len(fps_c) == 2
    assert all(fp["category"] == "lookalike" for fp in fps_b + fps_c)


_sanity_checks()

if __name__ == "__main__":
    for r in holm_table():
        print(r)
    print(agent_verdicts("B"), agent_verdicts("C"))
    for fp in regressive_fps("B") + regressive_fps("C"):
        print(fp)
