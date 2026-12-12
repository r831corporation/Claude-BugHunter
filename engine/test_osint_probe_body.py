"""Concurrent osint.probe calls must fingerprint their own response.

Probing now goes through transport.request (no curl temp files), so each call
already carries its own body — this pins that a shared/mocked transport still
attributes the right <title>/tech per host when probes run in parallel.
"""
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

import osint


class ProbeBodyTests(TestCase):
    def test_concurrent_fingerprints_use_their_own_response_body(self):
        hosts = ["one.example.test", "two.example.test"]

        def fake_request(url, **kw):
            host = url.split("/")[2]
            return SimpleNamespace(status=200, headers={},
                                   text=f"<title>{host}</title>",
                                   location=None, final_url=url, error=None)

        with patch.object(osint.T, "request", side_effect=fake_request), \
                ThreadPoolExecutor(2) as pool:
            results = list(pool.map(osint.probe, hosts))
        self.assertEqual([r["host"] for r in results], hosts)
        self.assertEqual([r["title"] for r in results], hosts)
