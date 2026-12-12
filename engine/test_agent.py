"""agent.run_agent is unconditionally disabled: agent shell/MCP egress is not
contained by AuthorizationPolicy, so there is no flag that re-enables it. These
tests pin that contract plus the offline extract_json parser."""
import inspect
import unittest

import agent


class RunAgentDisabledTests(unittest.TestCase):
    def test_always_returns_live_agents_disabled(self):
        for kwargs in ({}, {"skills_on": True}, {"model": "x"}, {"max_turns": 1}):
            with self.subTest(kwargs=kwargs):
                result = agent.run_agent("Synthetic task", **kwargs)
                self.assertEqual(result["error"], "live-agents-disabled")
                self.assertEqual(result["result"], "")

    def test_no_unsafe_reactivation_parameters(self):
        params = set(inspect.signature(agent.run_agent).parameters)
        self.assertNotIn("allow_unsafe_egress", params)
        self.assertNotIn("allow_mcp", params)

    def test_module_has_no_subprocess_or_mcp_surface(self):
        self.assertFalse(hasattr(agent, "subprocess"))
        self.assertFalse(hasattr(agent, "MCP_CONFIG"))
        self.assertFalse(hasattr(agent, "BURP_TOOLS"))
        self.assertFalse(hasattr(agent, "SHELL_TOOLS"))


class ExtractJsonTests(unittest.TestCase):
    def test_fenced_block_preferred(self):
        text = 'prose {"a": 1} more ```json\n[{"b": 2}]\n``` end'
        self.assertEqual(agent.extract_json(text), [{"b": 2}])

    def test_unfenced_last_container_wins(self):
        self.assertEqual(agent.extract_json('x {"a":1} y {"b":2}'), {"b": 2})

    def test_no_json_returns_none(self):
        self.assertIsNone(agent.extract_json("no json here"))
        self.assertIsNone(agent.extract_json(""))
        self.assertIsNone(agent.extract_json(None))

    def test_verdict_after_garbled_brace_survives(self):
        text = 'curl -d \'{"x":\' note ```json\n{"vulnerable": true}\n```'
        self.assertEqual(agent.extract_json(text), {"vulnerable": True})


if __name__ == "__main__":
    unittest.main()
