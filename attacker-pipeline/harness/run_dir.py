"""Where one run's files live, and the run's self-description (meta.json).

Since 2026-11-27 (evaluation prep, docs/evaluation-plan.md) every run gets its
own folder instead of loose files in metrics/:

    metrics/run_<label>_<timestamp>/
        waves.csv     one row per fired payload        (harness/metrics_writer.py)
        agent.csv     one row per agent pass, --defend (harness/defender.py)
        rfpr.csv      one row per benign request sent  (harness/rfpr.py)
        meta.json     how the run was started          (this module)
        metrics.json  MTTM / alpha / RGI / RFPR         (computed afterwards)

Runs from before 2026-11-27 stay as flat `run_<id>.csv` / `run_<id>_agent.csv`
files; the readers (analyze.py, runner) accept both layouts.

Why meta.json exists: the CSVs record what happened, not how the run was
started. An arm B run (`--defend`) and an arm C run (`--defend --adaptive`)
produce identically shaped files, so without a record of the flags, sorting
runs into arms would depend on a label someone typed. meta.json is that
record, written by the run itself, so grouping can't be mistyped.
"""

import json
import os
import subprocess
from datetime import datetime

import config

FILES = {
    "waves": "waves.csv",
    "agent": "agent.csv",
    "rfpr": "rfpr.csv",
    "meta": "meta.json",
    "metrics": "metrics.json",
}


def new_run_dir(label: str | None = None, now: datetime | None = None,
                metrics_dir: str | None = None) -> str:
    """Create and return a fresh `run_<label>_<timestamp>/` folder. Fails
    (FileExistsError) rather than reuse a folder, so two runs started in the
    same second can never write into each other's files."""
    stamp = (now or datetime.now()).strftime("%Y%m%d_%H%M%S")
    name = f"run_{label}_{stamp}" if label else f"run_{stamp}"
    path = os.path.join(metrics_dir or config.METRICS_DIR, name)
    os.makedirs(path)
    return path


def path_in(run_dir: str, kind: str) -> str:
    """Path of one of the run's files, e.g. path_in(d, "rfpr")."""
    return os.path.join(run_dir, FILES[kind])


# Files a run changes as a side effect, so they don't count as "the code was
# modified" in git_state(): the agent rewrites the AI rules file on every
# --defend run, and metrics/ is this very run's output.
_GIT_IGNORE_FOR_DIRTY = (":!waf-defense/modsec-rules/ai_generated_rules.conf",
                         ":!attacker-pipeline/metrics")


def git_state(repo_root: str = config.REPO_ROOT) -> tuple[str | None, bool | None]:
    """(short commit hash, whether tracked code differs from it). Recorded in
    meta.json so each result can be traced to the code that produced it.
    (None, None) if git isn't available, which must never stop a run."""
    try:
        commit = subprocess.run(["git", "-C", repo_root, "rev-parse", "--short", "HEAD"],
                                capture_output=True, text=True, timeout=10, check=True).stdout.strip()
        status = subprocess.run(["git", "-C", repo_root, "status", "--porcelain",
                                 "--untracked-files=no", "--", ".", *_GIT_IGNORE_FOR_DIRTY],
                                capture_output=True, text=True, timeout=10, check=True).stdout
        return commit, bool(status.strip())
    except (OSError, subprocess.SubprocessError):
        return None, None


def write_meta(run_dir: str, meta: dict) -> None:
    """Write meta.json atomically (temp file + rename), since it's written
    once at the start and again at the end: a crash mid-write must not leave a
    half-written file that makes the run unreadable."""
    path = path_in(run_dir, "meta")
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(meta, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)
