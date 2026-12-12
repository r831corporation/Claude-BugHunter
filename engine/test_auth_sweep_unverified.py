"""auth_enforcement_sweep must not call a sweep "verified" when nothing answered 401/403.

The sweep flags a declared-secured operation as broken when an unauthenticated
probe reaches the handler (200/201/202/204/422). Every other outcome fell into
the same success line, "N/N declared-secured op(s) correctly enforce auth
(401/403) — verified", including a 404 (wrong path), a 5xx, a redirect and no
response at all. A sweep that reached no handler, or probed nothing, read as a
passed access-control check.
"""
import unittest
from types import SimpleNamespace
from unittest import mock

import recon

BASE = "https://api.shop.test"
SPEC = {"security": [{"key": []}],
        "paths": {"/a": {"get": {}}, "/b": {"get": {}}, "/c": {"get": {}}}}


def _sweep(codes, spec=SPEC):
    """Run the sweep with each probe answering the next status in `codes`.

    Probes go through transport.request now, which returns a status for every
    outcome (0 = no response) instead of raising — so the fake is a flat table."""
    answers = iter(codes)
    logs = []

    def fake_request(url, **kwargs):
        return SimpleNamespace(status=next(answers))

    with mock.patch.object(recon.T, "request", fake_request), mock.patch("time.sleep"):
        broken = recon.auth_enforcement_sweep(spec, BASE, log=logs.append)
    return broken, "\n".join(logs)


class AuthSweepUnverified(unittest.TestCase):
    def test_all_401_403_is_verified(self):
        broken, log = _sweep([401, 403, 401])
        self.assertEqual(broken, [])
        self.assertIn("3/3 declared-secured op(s) correctly enforce auth (401/403) — verified", log)
        self.assertNotIn("NOT verified", log)

    def test_404s_are_not_verified(self):
        broken, log = _sweep([404, 404, 401])
        self.assertEqual(broken, [])
        self.assertNotIn("— verified", log)
        self.assertIn("1/3 declared-secured op(s) answered 401/403; 2 NOT verified (404 x2)", log)

    def test_no_response_and_5xx_are_not_verified(self):
        broken, log = _sweep([0, 503, 302])
        self.assertEqual(broken, [])
        self.assertNotIn("— verified", log)
        self.assertIn("0/3", log)
        self.assertIn("3 NOT verified (no response x1, 302 x1, 503 x1)", log)

    def test_broken_still_reported_with_unverified(self):
        broken, log = _sweep([200, 404, 401])
        self.assertEqual([b["url"] for b in broken], [BASE + "/a"])
        self.assertIn("1/3 declared-secured op(s) NOT auth-enforced", log)
        self.assertIn("1 NOT verified (404 x1)", log)

    def test_nothing_probed_is_not_verified(self):
        broken, log = _sweep([], spec={"paths": {"/open": {"get": {}}}})
        self.assertEqual(broken, [])
        self.assertNotIn("— verified", log)
        self.assertIn("no declared-secured op(s) probed", log)


if __name__ == "__main__":
    unittest.main()
