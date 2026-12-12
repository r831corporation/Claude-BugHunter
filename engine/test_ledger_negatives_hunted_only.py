"""Ledger negatives may only come from items a hunt agent actually tested.

HISTORICAL NOTE: this file used to drive engine.hunt() end-to-end. Live hunt is
now fail-closed (`live-agents-disabled`) until agent/shell/MCP egress is contained
by AuthorizationPolicy, so the hunt->ledger path is dormant. These tests now pin
the fail-closed contract: a disabled hunt dispatches nothing, preserves the
worklist, and report() writes no negatives for items that were never sent. The
skip_decision/record_run units remain covered by the memory test files; restore
the end-to-end cases when live agents return.
"""
import json
import os
import tempfile
import unittest
from unittest import mock

import engine
import memory


def _write_scope(d, out_of_scope):
    p = os.path.join(d, "scope.json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump({"name": "ledger-demo", "in_scope": ["*.t.test"], "out_of_scope": out_of_scope,
                   "seeds": ["http://www.t.test"]}, f)
    return p


class LedgerNegativesOnlyForHuntedItems(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._env = mock.patch.dict(os.environ, {
            "BUGHUNTER_MEMORY_DIR": os.path.join(self.tmp.name, "memory")})
        self._env.start()

    def tearDown(self):
        self._env.stop()
        self.tmp.cleanup()

    def _engine(self, out_of_scope):
        e = engine.Engine(_write_scope(self.tmp.name, out_of_scope), self.tmp.name,
                          "m", 50, 1, 1, use_memory=True, parallel=1)
        e.eng.state["targets"] = [{"host": "www.t.test", "tech": ["nginx"]}]
        return e

    def _negatives(self):
        path = os.path.join(os.environ["BUGHUNTER_MEMORY_DIR"], "negatives.jsonl")
        return memory._read(path) if os.path.exists(path) else []

    def test_disabled_hunt_dispatches_nothing_and_preserves_worklist(self):
        hosts = [f"h{i}.t.test" for i in range(memory.DEAD_CLASS_THRESHOLD)]
        e = self._engine(hosts)   # every mapped host excluded from scope
        e.eng.add_surface([{"url": f"http://{h}/api?id=1", "param": "id", "vuln_class": "idor"}
                           for h in hosts])
        with mock.patch.object(e, "_hunt_agent", side_effect=AssertionError("must not hunt")):
            e.hunt()
        e.report()
        self.assertEqual(self._negatives(), [],
                         "a never-dispatched item was recorded as a negative")
        self.assertTrue(e.eng.worklist(), "disabled hunt consumed the worklist")
        d = memory.skip_decision("new.t.test", ["nginx"],
                                 {"url": "http://new.t.test/x", "param": "id", "vuln_class": "idor"})
        self.assertFalse(d["skip"], d)

    def test_disabled_hunt_with_clean_ledger_still_writes_no_negatives(self):
        e = self._engine([])
        e.eng.add_surface([{"url": "http://a.t.test/api?id=1", "param": "id", "vuln_class": "idor"}])
        with mock.patch.object(e, "_hunt_agent", side_effect=AssertionError("must not hunt")):
            e.hunt()
        e.report()
        self.assertEqual(self._negatives(), [],
                         "disabled hunt fabricated a negative for an untested item")

    def test_ledger_skipped_item_is_not_a_new_negative(self):
        mem = os.environ["BUGHUNTER_MEMORY_DIR"]
        for i in range(memory.DEAD_CLASS_THRESHOLD):
            memory.record_run(f"old-{i}", ["nginx"], [f"http://o{i}.t.test/x|id|idor"], [])
        before = len(memory._read(os.path.join(mem, "negatives.jsonl")))
        e = self._engine([])
        e.eng.add_surface([{"url": "http://b.t.test/api?id=1", "param": "id", "vuln_class": "idor"}])
        with mock.patch.object(e, "_hunt_agent", side_effect=AssertionError("must not hunt")):
            e.hunt()                                # disabled before any ledger skip
        e.report()
        self.assertEqual(len(memory._read(os.path.join(mem, "negatives.jsonl"))), before)


if __name__ == "__main__":
    unittest.main()
