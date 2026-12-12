"""gau is disabled until its egress is contained, so it derives no roots and
never shells out. The historical-URL root logic it used to apply is covered by
osint.enumeration_roots (see test_osint_enumeration_roots.py); this file pins
the disabled contract."""
import unittest

import recon
from scope import Scope


class GauDisabledTests(unittest.TestCase):
    def test_gau_urls_returns_empty_and_logs_disabled(self):
        scope = Scope(["*.example.co.uk"], seeds=["https://app.example.co.uk/"])
        logs = []
        out = recon._gau_urls(scope, log=logs.append)
        self.assertEqual(out, {})
        self.assertTrue(any("gau disabled" in m for m in logs), logs)


if __name__ == "__main__":
    unittest.main()
