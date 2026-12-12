import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import engine


class VerdictTests(unittest.TestCase):
    """Live hunt/validate agents are fail-closed until agent egress is contained.

    The old suite patched engine.A.run_agent to feed malformed verdicts through
    the JSON normalization. That path no longer exists: _hunt_agent/_validate_agent
    return a structured 'live-agents-disabled' result for any non-mock call, and
    mock mode reads canned verdicts. These tests pin that contract."""

    def setUp(self):
        self.runner = engine.Engine.__new__(engine.Engine)
        self.runner.mock = False
        self.runner.eng = SimpleNamespace(state={}, log=Mock())
        self.item = {"url": "https://example.test/", "vuln_class": "cors"}

    def test_live_hunt_fails_closed(self):
        result = self.runner._hunt_agent(self.item)
        self.assertEqual(result, {"vulnerable": False, "errored": True,
                                   "error": "live-agents-disabled"})

    def test_live_validate_fails_closed(self):
        result = self.runner._validate_agent(self.item)
        self.assertTrue(result["errored"])
        self.assertFalse(result["real"])
        self.assertEqual(result["reason"], "live-agents-disabled")

    def test_no_agent_dispatch_attribute_remains(self):
        # engine must not reach claude/MCP/subprocess through a module alias
        self.assertFalse(hasattr(engine, "A"))

    def test_mock_hunt_returns_canned_verdict(self):
        self.runner.mock = True
        canned = {"vulnerable": True, "severity": "high"}
        with patch.dict(engine.MOCK_HUNT, {(self.item["url"], "cors"): canned}):
            self.assertEqual(self.runner._hunt_agent(self.item), canned)

    def test_mock_validate_returns_canned_verdict(self):
        self.runner.mock = True
        canned = {"real": True, "severity": "medium"}
        with patch.dict(engine.MOCK_VALIDATE, {(self.item["url"], "cors"): canned}):
            self.assertEqual(self.runner._validate_agent(self.item), canned)

    def test_mock_defaults_are_safe(self):
        self.runner.mock = True
        self.assertEqual(self.runner._hunt_agent(self.item), {"vulnerable": False})
        self.assertEqual(self.runner._validate_agent(self.item),
                         {"real": False, "reason": "mock-default"})


if __name__ == "__main__":
    unittest.main()
