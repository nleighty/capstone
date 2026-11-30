"""Offline tests for the RFPR benign set (payloads/benign.py) and its sender
(harness/rfpr.py). No WAF needed: sending and log lookups are faked.
Run from attacker-pipeline/:  python -m unittest discover -s tests -t .
"""

import ast
import csv
import json
import os
import tempfile
import unittest
from collections import Counter
from unittest import mock
from urllib.parse import parse_qs

import config
from core import fire
from harness import rfpr
from payloads.benign import BENIGN

VERIFIER = os.path.join(config.REPO_ROOT, "mcp-server", "core", "rule_verifier.py")


def verify_rule_benign_set() -> list[tuple]:
    """mcp-server's verify_rule benign set, read from its source with `ast`.
    Nothing is imported from mcp-server (the subprojects share no code); only
    the `_BENIGN = {...}` literal is evaluated, with its one constant (_JSON)
    supplied."""
    with open(VERIFIER) as f:
        tree = ast.parse(f.read())
    for node in tree.body:
        target = getattr(node, "target", None) or (node.targets[0] if isinstance(node, ast.Assign) else None)
        if isinstance(target, ast.Name) and target.id == "_BENIGN":
            value = eval(compile(ast.Expression(node.value), VERIFIER, "eval"),
                         {"_JSON": "application/json"})
            return [e for entries in value.values() for e in entries]
    raise AssertionError("_BENIGN not found in rule_verifier.py")


def request_key(method, path, query: dict, body: dict | None):
    return (method, path, json.dumps(query, sort_keys=True), json.dumps(body, sort_keys=True))


class BenignSet(unittest.TestCase):
    def test_exactly_100_with_unique_ids(self):
        self.assertEqual(len(BENIGN), 100)
        self.assertEqual(len({e["id"] for e in BENIGN}), 100)

    def test_covers_three_endpoints_each_with_both_categories(self):
        per_endpoint = Counter(e["endpoint"] for e in BENIGN)
        self.assertEqual(set(per_endpoint), {"/rest/user/login", "/rest/products/search", "/api/Feedbacks"})
        self.assertTrue(all(n >= 33 for n in per_endpoint.values()), per_endpoint)
        for endpoint in per_endpoint:
            cats = Counter(e["category"] for e in BENIGN if e["endpoint"] == endpoint)
            self.assertEqual(set(cats), {"plain", "lookalike"}, endpoint)
            self.assertLessEqual(abs(cats["plain"] - cats["lookalike"]), 1, endpoint)

    def test_ids_are_never_substrings_of_each_other(self):
        # The WAF log is matched by substring (harness/log_reader.py).
        ids = [f"rfpr-w1-{e['id']}" for e in BENIGN] + [f"rfpr-w10-{e['id']}" for e in BENIGN]
        for a in ids:
            for b in ids:
                if a != b:
                    self.assertNotIn(a, b)

    def test_disjoint_from_verify_rules_benign_set(self):
        """RFPR must not be graded with the requests the agent iterates against."""
        theirs, their_values = set(), set()
        for _desc, method, uri, body, _ctype in verify_rule_benign_set():
            path, _, q = uri.partition("?")
            query = {k: v[0] for k, v in parse_qs(q).items()}
            theirs.add(request_key(method, path, query, body))
            their_values.update(query.values())
            their_values.update(str(v) for v in (body or {}).values())
        self.assertGreater(len(theirs), 5)  # sanity: the parse found the real set
        for e in BENIGN:
            if e["location"] == "query":
                key = request_key(e["method"], e["endpoint"], {e["field"]: e["value"]}, None)
            else:
                key = request_key(e["method"], e["endpoint"], {},
                                  {e["field"]: e["value"], **e["extra_fields"]})
            self.assertNotIn(key, theirs, e["id"])
            self.assertNotIn(e["value"], their_values, e["id"])


class FakeLogReader:
    def __init__(self, rule="1000000"):
        self.rule, self.asked = rule, []

    def find_matched_rule(self, correlation_id):
        self.asked.append(correlation_id)
        return self.rule


def fake_send(blocked_ids, calls):
    def send(entry, payload, correlation_id, marker_param="_wave_marker"):
        calls.append((entry["id"], payload, correlation_id, marker_param))
        return fire.FireResult(status_code=403 if entry["id"] in blocked_ids else 401,
                               sent_at="2026-11-27T00:00:00+00:00", elapsed=0.01)
    return send


class BenignPass(unittest.TestCase):
    def _pass(self, blocked_ids=(), wave_id=2, writer=None):
        calls, reader = [], FakeLogReader()
        with mock.patch("builtins.print"):
            rows = rfpr.run_benign_pass(wave_id, reader, writer, send=fake_send(set(blocked_ids), calls))
        return rows, calls, reader

    def test_sends_every_entry_once_with_rfpr_marker_never_wave_marker(self):
        rows, calls, _ = self._pass()
        self.assertEqual(len(rows), 100)
        self.assertEqual({c[0] for c in calls}, {e["id"] for e in BENIGN})
        self.assertTrue(all(c[3] == "_rfpr_id" for c in calls))
        self.assertTrue(all(c[2].startswith("rfpr-w2-") for c in calls))
        self.assertEqual([c[1] for c in calls], [e["value"] for e in BENIGN])

    def test_blocked_rows_get_rule_id_and_only_403s_hit_the_log(self):
        rows, _, reader = self._pass(blocked_ids={"bn-search-18"})
        blocked = [r for r in rows if r["blocked"]]
        self.assertEqual(len(blocked), 1)
        self.assertEqual((blocked[0]["request_id"], blocked[0]["matched_rule_id"], blocked[0]["category"]),
                         ("bn-search-18", "1000000", "lookalike"))
        self.assertEqual(reader.asked, ["rfpr-w2-bn-search-18"])
        self.assertTrue(all(r["matched_rule_id"] == "" for r in rows if not r["blocked"]))

    def test_writer_gets_csv_rows(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "rfpr.csv")
            w = rfpr.RfprWriter(path)
            self._pass(blocked_ids={"bn-login-01"}, wave_id=0, writer=w)
            w.close()
            with open(path, newline="") as f:
                rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 100)
        self.assertEqual(list(rows[0]), rfpr.FIELDNAMES)
        self.assertEqual({r["wave_id"] for r in rows}, {"0"})
        self.assertEqual([r["request_id"] for r in rows if r["blocked"] == "True"], ["bn-login-01"])


class FireMarkerParam(unittest.TestCase):
    """The real send_payload, with the HTTP session faked."""

    def _params_sent(self, entry, **kw):
        response = mock.Mock(status_code=200)
        with mock.patch.object(fire, "_session") as session:
            session.get.return_value = response
            session.request.return_value = response
            fire.send_payload(entry, entry.get("value", "x"), "id-1", **kw)
            call = session.get.call_args or session.request.call_args
        return call.kwargs["params"]

    def test_attack_traffic_keeps_wave_marker_by_default(self):
        params = self._params_sent(BENIGN[40])  # a query entry
        self.assertEqual(params["_wave_marker"], "id-1")

    def test_benign_post_and_get_carry_only_rfpr_id(self):
        for entry in (BENIGN[0], BENIGN[40], BENIGN[80]):  # login, search, feedback
            params = self._params_sent(entry, marker_param="_rfpr_id")
            self.assertNotIn("_wave_marker", params, entry["id"])
            self.assertEqual(params["_rfpr_id"], "id-1")


if __name__ == "__main__":
    unittest.main()
