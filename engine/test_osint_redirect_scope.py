"""#274: OSINT probing must not follow redirects off-scope, and seed probing /
crawling must skip out-of-scope seeds. Redirects are walked one hop at a time
through transport.request; each hop is re-checked against the scope predicate
(and, in production, re-authorized by the policy) before it is requested."""
import unittest
from types import SimpleNamespace
from unittest import mock

import osint
from scope import Scope


def _reply(status, location=None):
    return SimpleNamespace(status=status, headers={"Server": "t"},
                           location=location, text="", final_url="", error=None)


class ProbeRedirect(unittest.TestCase):
    def test_offscope_redirect_target_never_requested(self):
        allow = Scope(["in.example.com"]).in_scope_host
        calls = []

        def fake_request(url, **kw):
            calls.append(url)
            if "in.example.com" in url:
                return _reply(302, "https://evil.com/x")
            return _reply(200)

        with mock.patch.object(osint.T, "request", side_effect=fake_request):
            osint.probe("in.example.com", allow=allow)
        self.assertFalse(any("evil.com" in c for c in calls),
                         "off-scope redirect target must not be requested")
        self.assertEqual(calls, ["https://in.example.com/"])


class ProbeHostsScope(unittest.TestCase):
    def test_offscope_hosts_filtered(self):
        scope = Scope(["in.example.com"])
        got = []
        with mock.patch.object(osint, "probe",
                               side_effect=lambda h, **k: got.append(h)):
            osint.probe_hosts(["in.example.com", "out.evil.com"],
                              log=lambda *a: None, scope=scope)
        self.assertIn("in.example.com", got)
        self.assertNotIn("out.evil.com", got)


if __name__ == "__main__":
    unittest.main()
