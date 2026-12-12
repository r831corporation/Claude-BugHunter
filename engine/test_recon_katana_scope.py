"""katana crawl scope translation + disabled-by-default contract.

The active katana crawl is disabled until crawler egress is contained
(`_katana_urls` returns {} and never shells out). The pure scope-translation
helpers `_katana_scope` / `_katana_host_rule` are kept and tested here so the
crawl-scope guarantees survive for when crawling is re-enabled behind a
contained egress path: katana must never be handed a scope wider than the
engagement (its `-fs rdn` default would crawl excluded siblings).
"""
import re
import unittest

import recon
from scope import Scope


def _field_scope(scope):
    return recon._katana_scope(scope)


class KatanaCrawlScopeTests(unittest.TestCase):
    def test_narrow_scope_does_not_use_registered_domain(self):
        scope = Scope(["app.example.com"], seeds=["https://app.example.com/"])
        field_scope, _ = _field_scope(scope)
        self.assertIsNotNone(field_scope, "no -fs equivalent; katana defaults to rdn")
        self.assertNotIn(field_scope, ("fqdn", "dn"))
        self.assertIsNotNone(re.search(field_scope, "app.example.com"))
        self.assertIsNotNone(re.search(field_scope, "api.app.example.com"))
        self.assertIsNone(re.search(field_scope, "api.example.com"),
                          "crawler may request an out-of-scope sibling")

    def test_broad_scope_keeps_in_scope_subdomains(self):
        scope = Scope(["*.example.com"], seeds=["https://app.example.com/"])
        field_scope, out_scope = _field_scope(scope)
        self.assertIsNotNone(re.search(field_scope, "api.example.com"))
        self.assertIsNone(re.search(field_scope, "example.com"),
                          "a wildcard rule does not admit the apex")
        self.assertIsNone(out_scope)

    def test_deny_rule_is_passed_as_crawl_out_scope(self):
        scope = Scope(["*.example.com"], out_of_scope=["internal.example.com"],
                      seeds=["https://app.example.com/"])
        field_scope, out_scope = _field_scope(scope)
        self.assertIsNotNone(re.search(field_scope, "api.example.com"))
        self.assertIsNotNone(out_scope, "deny rule not enforced during the crawl")
        self.assertIsNotNone(re.search(out_scope, "https://internal.example.com/admin"))
        self.assertIsNotNone(re.search(out_scope, "https://a.internal.example.com/x"))
        self.assertIsNone(re.search(out_scope, "https://api.example.com/"))

    def test_untranslatable_rule_falls_back_to_exact_seed_host(self):
        cases = [
            Scope([r"re:^lab[0-9]+\.acme\.io$"], seeds=["https://lab1.acme.io/"]),
            Scope(["10.0.0.0/8"], seeds=["http://10.1.2.3:8080/"]),
            Scope(["*.example.com"], out_of_scope=[r"re:^admin\.example\.com$"],
                  seeds=["https://app.example.com/"]),
            Scope(["*.example.com"], out_of_scope=["10.0.0.0/8"],
                  seeds=["https://app.example.com/"]),
        ]
        for scope in cases:
            with self.subTest(rules=scope.in_scope, deny=scope.out_of_scope):
                field_scope, out_scope = _field_scope(scope)
                self.assertEqual(field_scope, "fqdn")
                self.assertIsNone(out_scope)

    def test_oversized_rule_set_falls_back_to_exact_host(self):
        rules = ["host%04d.example.com" % i for i in range(500)]
        scope = Scope(rules, seeds=["https://host0000.example.com/"])
        field_scope, _ = _field_scope(scope)
        self.assertEqual(field_scope, "fqdn")


class KatanaDisabledTests(unittest.TestCase):
    def test_katana_urls_is_disabled(self):
        scope = Scope(["app.example.com"], seeds=["https://app.example.com/"])
        logs = []
        out = recon._katana_urls(scope, log=logs.append)
        self.assertEqual(out, {})
        self.assertTrue(any("katana disabled" in m for m in logs), logs)


if __name__ == "__main__":
    unittest.main()
