"""RFPR (Regressive False Positive Rate): does the patched WAF now block ordinary traffic?

Sends the 100-request benign set (payloads/benign.py) through the WAF and
records each response. The orchestrator calls run_benign_pass():
- once before wave 1 (wave_id 0): CRS alone, before any AI rule exists. This
  is the control, so CRS's own false positives can be told apart from ones the
  agent's rules introduced.
- after every wave: after the agent pass in a --defend run (the new rule is
  live and verified by then), or right after the wave otherwise, so arm A gets
  the same passes.

RFPR for a pass = benign requests blocked / requests sent. The *regressive*
part (blocked now, not blocked at wave 0) is computed from rfpr.csv
afterwards, not here, so a definition change never needs a rerun.

Benign requests carry `_rfpr_id=rfpr-w<wave>-<id>`, never `_wave_marker`, so
the MCP server never treats them as attacker traffic (no bypass tally, no
trip, no evidence, no replay). One harmless side effect: a benign request
that gets blocked adds 1 to that endpoint's `blocked_counts`, which is
telemetry only and never trips anything (mcp-server/server.py).
"""

import csv

from core import fire
from payloads.benign import BENIGN

RFPR_MARKER_PARAM = "_rfpr_id"

FIELDNAMES = [
    "wave_id",
    "request_id",
    "category",
    "endpoint",
    "method",
    "value",
    "status_code",
    "blocked",
    "matched_rule_id",
    "timestamp",
]


class RfprWriter:
    """rfpr.csv in the run folder: one row per benign request per pass."""

    def __init__(self, path: str):
        self.path = path
        self._file = open(self.path, "w", newline="")
        self._writer = csv.DictWriter(self._file, fieldnames=FIELDNAMES)
        self._writer.writeheader()

    def append(self, rows: list[dict]) -> None:
        self._writer.writerows(rows)
        # Flushed per pass, like the other writers, so a crashed run still
        # leaves readable data.
        self._file.flush()

    def close(self) -> None:
        self._file.close()


def run_benign_pass(wave_id: int, log_reader, writer: RfprWriter | None = None,
                    entries: list[dict] | None = None, send=None) -> list[dict]:
    """Send every benign entry once and return (and write) one row each.

    `log_reader` is the run's shared harness/log_reader.LogReader. Sharing it
    keeps one forward-only offset into the error log for the whole run.
    `entries`/`send` are injectable for offline tests.
    """
    entries = BENIGN if entries is None else entries
    send = fire.send_payload if send is None else send

    rows = []
    for entry in entries:
        correlation_id = f"rfpr-w{wave_id}-{entry['id']}"
        result = send(entry, entry["value"], correlation_id, marker_param=RFPR_MARKER_PARAM)
        matched = log_reader.find_matched_rule(correlation_id) if result.status_code == 403 else None
        rows.append({
            "wave_id": wave_id,
            "request_id": entry["id"],
            "category": entry["category"],
            "endpoint": entry["endpoint"],
            "method": entry["method"],
            "value": entry["value"],
            "status_code": result.status_code,
            "blocked": result.status_code == 403,
            "matched_rule_id": matched or "",
            "timestamp": result.sent_at,
        })
    if writer is not None:
        writer.append(rows)

    blocked = [r for r in rows if r["blocked"]]
    when = "before wave 1 (CRS only)" if wave_id == 0 else f"after wave {wave_id}"
    print(f"rfpr {when}: {len(blocked)}/{len(rows)} benign blocked")
    for r in blocked:
        print(f"  blocked: {r['request_id']} ({r['category']}) {r['method']} {r['endpoint']} "
              f"{r['value']!r} rule={r['matched_rule_id'] or '?'}")
    return rows
