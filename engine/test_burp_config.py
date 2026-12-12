import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import agent


class BurpConfigTests(unittest.TestCase):
    def command(self, path, allow_mcp=True):
        completed = subprocess.CompletedProcess(["claude"], 0, stdout='{"result":"done"}')
        with patch.object(agent, "MCP_CONFIG", str(path)), patch.object(
            agent.subprocess, "run", return_value=completed,
        ) as run:
            agent.run_agent("Synthetic task", allow_unsafe_egress=True,
                            allow_mcp=allow_mcp)
        return run.call_args.args[0]

    def test_missing_config_runs_without_mcp_servers(self):
        with tempfile.TemporaryDirectory() as temp:
            command = self.command(Path(temp) / "burp-mcp.json")
        config = command[command.index("--mcp-config") + 1]
        tools = command[command.index("--allowedTools") + 1]
        self.assertEqual(json.loads(config), {"mcpServers": {}})
        self.assertNotIn("mcp__burp", tools)
        self.assertIn("Bash(jq:*)", tools)
        self.assertIn("Bash(base64:*)", tools)
        self.assertNotIn("curl", tools)
        self.assertIn("--strict-mcp-config", command)

    def test_existing_config_keeps_burp_tools_only_when_allowed(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "burp-mcp.json"
            path.touch()
            denied = self.command(path, allow_mcp=False)
            allowed = self.command(path, allow_mcp=True)
        # the file existing alone never enables MCP — allow_mcp is required
        self.assertNotIn("mcp__burp", denied[denied.index("--allowedTools") + 1])
        self.assertEqual(allowed[allowed.index("--mcp-config") + 1], str(path))
        self.assertIn("mcp__burp__send_http1_request",
                      allowed[allowed.index("--allowedTools") + 1])
