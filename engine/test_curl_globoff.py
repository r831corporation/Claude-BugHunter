"""Probes must reach the transport with the URL verbatim — brackets, braces and
brackets-in-query are never shell-expanded because probing no longer shells out
to curl (transport.py does pinned-IP HTTP in-process).

This replaces the old curl `-g`/`--` globoff tests: there is no argv to expand,
so the regression to guard is that the exact URL string is what gets authorized
and requested.
"""
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

import osint
import recon


def _resp(url, status=200, text="ok\n"):
    return SimpleNamespace(status=status, headers={}, text=text,
                           location=None, final_url=url, error=None)


class ProbeUrlVerbatimTests(TestCase):
    def test_recon_probe_passes_url_unchanged_to_transport(self):
        for url in (
            "https://app.example.test/items?filter[name]=x",
            "https://app.example.test/{a,b}/x",
            "https://app.example.test/f[1-50].js",
        ):
            with self.subTest(url=url):
                seen = []

                def fake_request(u, **kw):
                    seen.append(u)
                    return _resp(u)

                with patch.object(recon.T, "request", side_effect=fake_request):
                    self.assertEqual(recon._probe(url), (200, "ok\n"))
                self.assertEqual(seen, [url])

    def test_osint_probe_passes_host_url_unchanged_to_transport(self):
        seen = []

        def fake_request(u, **kw):
            seen.append(u)
            return _resp(u, text="<title>t</title>")

        with patch.object(osint.T, "request", side_effect=fake_request):
            got = osint.probe("[::1]")
        self.assertIsNotNone(got)
        self.assertEqual(seen[0], "https://[::1]/")

    def test_osint_enumeration_is_disabled(self):
        # crt.sh/subprocess enumeration is off until egress is contained; the
        # only contract left is that it returns the apex and does not shell out.
        names = osint.enumerate_subdomains("example.test", log=lambda *_: None)
        self.assertEqual(names, {"example.test"})
