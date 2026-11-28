"""CLI for the evaluation metrics (harness/metrics.py has the math and the definitions).

Sibling to run.py (which produces a run) and analyze.py (bypass-pattern
analysis). Wrapped by the runner as `runner metrics` / `runner summary`
(one run) and `runner compare` (across runs).

Usage:
  python metrics.py RUN                 # one run's table; also (re)writes its metrics.json
  python metrics.py --compare           # every completed run in metrics/, grouped into arms
  python metrics.py --compare --runs RUN [RUN ...]   # only these runs
RUN is a run folder (metrics/run_<label>_<timestamp>/), its waves.csv, or an
old flat run_<id>.csv.
"""

import argparse
import json
import os
import sys

import config
from harness import metrics


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compute MTTM, alpha, RGI and RFPR.")
    parser.add_argument("run", nargs="?", help="a run folder or wave CSV")
    parser.add_argument("--compare", action="store_true", help="group runs into arms and compare them")
    parser.add_argument("--runs", nargs="+", help="with --compare: only these runs")
    args = parser.parse_args(argv)

    if args.compare:
        paths = args.runs or metrics.discover_runs(config.METRICS_DIR)
        result = metrics.compare(paths)
        print(metrics.format_compare(result))
        out = os.path.join(config.METRICS_DIR, "comparison.json")
        with open(out, "w") as f:
            json.dump(result, f, indent=2)
            f.write("\n")
        print(f"\ncomparison data written to {out}")
        return 0

    if not args.run:
        parser.error("give a run folder or CSV, or --compare")
    m = metrics.compute(args.run)
    print(metrics.format_run(m))
    # Old flat runs are left alone: they never had a run folder to write into.
    if os.path.basename(metrics.run_paths(args.run)["waves"]) == "waves.csv":
        print(f"\nmetrics written to {metrics.write_metrics(args.run, m)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
