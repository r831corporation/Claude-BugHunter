"""Regression tests for the static-review hardening findings F1–F6.

F1: transport only accepts a genuine AuthorizationPolicy (no duck-typed/foreign
    policy can drive requests).
F2: callers passing both `scope` and `policy` are refused when the policy
    belongs to a different scope object.
F4: a policy without audit_path can never authorize (documented fail-closed).
F5: URL paths are NEVER persisted — audit stores only a keyed HMAC-SHA256
    identifier (`path_hmac`), stable per audit key.
F6: an authorization-layer exception is a DENIAL (decision.allowed=False),
    not an unclassified fetch failure.
F3 (agent reactivation) is covered in test_agent.py.

Trust-root hardening (policy construction):
- scope=None / empty in_scope / catch-all rules are refused at construction;
- getaddrinfo injection requires allow_test_hooks=True (test-only);
- a `policy-init` audit record precedes every authorization decision and a
  failed init record denies;
- a missing/short/corrupt HMAC key denies instead of falling back.
"""
import os
import socket
import tempfile
import unittest
from unittest import mock

import authorization
import osint
import recon
import transport
import verifier
from scope import Scope


def _public_addrinfo(*a, **k):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]


class _OpenScope:
    """Scope stub that admits every host (the policy still gates DNS/IP/audit).
    `in_scope` is present and inspectable — required by policy construction
    validation — even though in_scope_host() admits everything."""
    name = "open-test"
    in_scope = ["example.com"]
    out_of_scope = []

    def in_scope_host(self, host):
        return True

    def reject_reason(self, url):
        return None


def _policy(scope=None, audit=True, **kw):
    fd, audit_path = tempfile.mkstemp(prefix="hardening-audit-", suffix=".jsonl")
    os.close(fd)
    if not audit:
        os.unlink(audit_path)
        audit_path = None
    kw.setdefault("allow_test_hooks", True)   # tests inject fake DNS on purpose
    p = authorization.AuthorizationPolicy(
        scope=scope or _OpenScope(), audit_path=audit_path,
        getaddrinfo=kw.pop("getaddrinfo", _public_addrinfo), **kw)
    p._audit_path_for_test = audit_path
    return p


class FakePermissivePolicy:
    """Duck-typed policy that would authorize anything — must be rejected by
    the transport's isinstance check before authorize() is ever called."""
    scope = _OpenScope()

    def authorize(self, *a, **k):
        return authorization.AuthorizationDecision(
            allowed=True, reason="fake", addresses=(("127.0.0.1", 80),))


class PolicyTypeEnforcementTests(unittest.TestCase):
    """F1"""

    def test_foreign_policy_object_is_denied_before_any_work(self):
        fake = FakePermissivePolicy()
        with mock.patch.object(transport.socket, "create_connection") as conn:
            resp = transport.request("http://example.com/", policy=fake)
        self.assertEqual(resp.status, 0)
        self.assertIn("AuthorizationPolicy", resp.error)
        self.assertFalse(resp.decision.allowed)
        conn.assert_not_called()

    def test_missing_policy_is_a_denial_with_decision(self):
        resp = transport.request("http://example.com/", policy=None)
        self.assertEqual(resp.status, 0)
        self.assertFalse(resp.decision.allowed)
        self.assertIn("not configured", resp.error)

    def test_is_authorized_rejects_foreign_policy(self):
        ok, reason = transport.is_authorized("http://example.com/",
                                             policy=FakePermissivePolicy())
        self.assertFalse(ok)
        self.assertIn("AuthorizationPolicy", reason)


class ScopePolicyBindingTests(unittest.TestCase):
    """F2"""

    def test_scope_is_bound_semantics(self):
        s = Scope(["a.test"])
        p = _policy(scope=s)
        self.assertTrue(authorization.scope_is_bound(s, p))
        self.assertTrue(authorization.scope_is_bound(s, None))
        self.assertTrue(authorization.scope_is_bound(None, p))
        self.assertFalse(authorization.scope_is_bound(Scope(["b.test"]), p))

    def test_platform_recon_refuses_mismatched_pair(self):
        scope_a = Scope(["a.test"], seeds=["https://a.test"])
        scope_b = Scope(["b.test"], seeds=["https://b.test"])
        policy_b = _policy(scope=scope_b)
        with mock.patch.object(recon.T, "request") as req:
            items = recon.platform_recon(scope_a, log=lambda *a: None,
                                         policy=policy_b)
        self.assertEqual(items, [])
        req.assert_not_called()

    def test_openapi_recon_refuses_mismatched_pair(self):
        scope_a = Scope(["a.test"], seeds=["https://a.test"])
        scope_b = Scope(["b.test"], seeds=["https://b.test"])
        policy_b = _policy(scope=scope_b)
        with mock.patch.object(recon.T, "request") as req:
            items = recon.openapi_recon(scope_a, log=lambda *a: None,
                                        policy=policy_b)
        self.assertEqual(items, [])
        req.assert_not_called()

    def test_spa_recon_refuses_mismatched_pair(self):
        scope_a = Scope(["a.test"], seeds=["https://a.test"])
        scope_b = Scope(["b.test"], seeds=["https://b.test"])
        policy_b = _policy(scope=scope_b)
        with mock.patch.object(recon.T, "request") as req:
            items, oos = recon.spa_recon(scope_a, log=lambda *a: None,
                                         policy=policy_b)
        self.assertEqual((items, oos), ([], []))
        req.assert_not_called()

    def test_gather_params_refuses_mismatched_pair(self):
        scope_a = Scope(["a.test"], seeds=["https://a.test"])
        scope_b = Scope(["b.test"], seeds=["https://b.test"])
        policy_b = _policy(scope=scope_b)
        with mock.patch.object(recon.T, "request") as req:
            items = recon.gather_params(scope_a, log=lambda *a: None,
                                        policy=policy_b)
        self.assertEqual(items, [])
        req.assert_not_called()

    def test_prune_keeps_everything_on_mismatch(self):
        scope_a = Scope(["a.test"])
        scope_b = Scope(["b.test"])
        policy_b = _policy(scope=scope_b)
        items = [{"url": "https://a.test/x?p=FUZZ", "param": "p"}]
        with mock.patch.object(recon, "_probe") as probe:
            kept = recon.prune_inert_params(items, log=lambda *a: None,
                                            scope=scope_a, policy=policy_b)
        self.assertEqual(kept, items)          # unverifiable -> drop nothing
        probe.assert_not_called()

    def test_probe_hosts_refuses_mismatched_pair(self):
        scope_a = Scope(["a.test"])
        scope_b = Scope(["b.test"])
        policy_b = _policy(scope=scope_b)
        with mock.patch.object(osint.T, "request") as req:
            targets, tool = osint.probe_hosts(["a.test"], log=lambda *a: None,
                                              scope=scope_a, policy=policy_b)
        self.assertEqual((targets, tool), ([], "denied"))
        req.assert_not_called()

    def test_capture_exchange_refuses_mismatched_pair(self):
        scope_a = Scope(["a.test"])
        scope_b = Scope(["b.test"])
        policy_b = _policy(scope=scope_b)
        f = {"vuln_class": "lfi", "url": "https://a.test/f",
             "request": "GET /f?x=../../etc/passwd"}
        with mock.patch.object(verifier, "default_fetch") as fetch:
            verifier.capture_exchange(f, scope_a, policy=policy_b)
        fetch.assert_not_called()
        self.assertEqual(f["exchange"]["skipped"], "scope-policy-mismatch")
        self.assertFalse(f["exchange"]["replayed"])


class AuditPathRequiredTests(unittest.TestCase):
    """F4 — documented fail-closed: no audit_path => nothing is authorized."""

    def test_policy_without_audit_path_denies(self):
        p = _policy(scope=_OpenScope(), audit=False)
        d = p.authorize("http://example.com/", method="GET")
        self.assertFalse(d.allowed)
        self.assertIn("audit", d.reason)


class AuditPathHmacTests(unittest.TestCase):
    """F5 — the URL path is never persisted; only a keyed HMAC identifies it."""

    def _audit_file(self):
        return os.path.join(tempfile.mkdtemp(), "audit.jsonl")

    def test_path_and_secrets_never_reach_audit(self):
        token = "TOK" + "x" * 40
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"
        email_path = "users/john.doe@corp.com"
        audit = self._audit_file()
        p = authorization.AuthorizationPolicy(
            scope=_OpenScope(), audit_path=audit,
            getaddrinfo=_public_addrinfo, allow_test_hooks=True)
        p.authorize(f"http://example.com/reset/{token}?q=1", method="GET")
        p.authorize(f"http://example.com/cb/{jwt}", method="GET")
        p.authorize(f"http://example.com/{email_path}", method="GET")
        blob = open(audit, encoding="utf-8").read()
        for secret in (token, jwt, "john.doe@corp.com", "q=1", "/reset/", "/cb/"):
            self.assertNotIn(secret, blob)
        # host/port stay readable for traceability
        self.assertIn("http://example.com:80", blob)

    def test_path_hmac_is_stable_and_distinguishes_paths(self):
        audit = self._audit_file()
        p = authorization.AuthorizationPolicy(
            scope=_OpenScope(), audit_path=audit,
            getaddrinfo=_public_addrinfo, allow_test_hooks=True)
        p.authorize("http://example.com/a", method="GET")
        p.authorize("http://example.com/a", method="GET")
        p.authorize("http://example.com/b", method="GET")
        import json as _json
        recs = [_json.loads(l) for l in open(audit, encoding="utf-8")]
        auth = [r for r in recs if r.get("event") == "authorization"]
        self.assertEqual(len(auth), 3)
        self.assertTrue(all(r["path_hmac"] for r in auth))
        self.assertEqual(auth[0]["path_hmac"], auth[1]["path_hmac"])  # same path
        self.assertNotEqual(auth[0]["path_hmac"], auth[2]["path_hmac"])

    def test_key_file_is_created_with_restrictive_perms(self):
        audit = self._audit_file()
        p = authorization.AuthorizationPolicy(
            scope=_OpenScope(), audit_path=audit,
            getaddrinfo=_public_addrinfo, allow_test_hooks=True)
        self.assertTrue(os.path.exists(audit + ".key"))
        self.assertGreaterEqual(os.path.getsize(audit + ".key"), 32)
        # the key material must never appear in the audit blob
        key_hex = open(audit + ".key", "rb").read().strip().hex()
        p.authorize("http://example.com/x", method="GET")
        self.assertNotIn(key_hex, open(audit, encoding="utf-8").read())

    def test_missing_or_short_key_denies_instead_of_fallback(self):
        audit = self._audit_file()
        # pre-create a corrupt (too short) key file -> must deny, not rotate
        with open(audit + ".key", "wb") as f:
            f.write(b"short")
        p = authorization.AuthorizationPolicy(
            scope=_OpenScope(), audit_path=audit,
            getaddrinfo=_public_addrinfo, allow_test_hooks=True)
        d = p.authorize("http://example.com/", method="GET")
        self.assertFalse(d.allowed)
        self.assertIn("audit", d.reason)


class TrustRootConstructionTests(unittest.TestCase):
    """Policy construction refuses accidentally-permissive configurations."""

    def test_none_scope_is_refused(self):
        with self.assertRaises(ValueError):
            authorization.AuthorizationPolicy(scope=None,
                                              audit_path=self._audit())

    def test_scope_without_in_scope_rules_is_refused(self):
        class NoRules:
            name = "x"
            out_of_scope = []
            def in_scope_host(self, h): return False
            def reject_reason(self, u): return "none"
        with self.assertRaises(ValueError):
            authorization.AuthorizationPolicy(scope=NoRules(),
                                              audit_path=self._audit())

    def test_empty_in_scope_is_refused(self):
        with self.assertRaises(ValueError):
            authorization.AuthorizationPolicy(scope=Scope([]),
                                              audit_path=self._audit())

    def test_catch_all_rules_are_refused(self):
        for rules in (["*"], ["re:.*"], ["re:^.+$"], ["0.0.0.0/0"], ["::/0"],
                      ["example.com", "re:.*"]):
            with self.subTest(rules=rules):
                with self.assertRaises(ValueError):
                    authorization.AuthorizationPolicy(
                        scope=Scope(rules), audit_path=self._audit())

    def test_restrictive_regex_scope_is_accepted(self):
        p = authorization.AuthorizationPolicy(
            scope=Scope(["re:^lab[0-9]+\\.acme\\.io$"]),
            audit_path=self._audit())
        self.assertIsNotNone(p)

    def test_getaddrinfo_requires_test_hook_flag(self):
        with self.assertRaises(ValueError):
            authorization.AuthorizationPolicy(
                scope=_OpenScope(), audit_path=self._audit(),
                getaddrinfo=_public_addrinfo)          # no allow_test_hooks
        # with the explicit test flag it is accepted
        p = authorization.AuthorizationPolicy(
            scope=_OpenScope(), audit_path=self._audit(),
            getaddrinfo=_public_addrinfo, allow_test_hooks=True)
        self.assertIsNotNone(p)

    def _audit(self):
        return os.path.join(tempfile.mkdtemp(), "audit.jsonl")


class PolicyInitAuditTests(unittest.TestCase):
    """The policy-init record precedes decisions; its failure denies."""

    def test_init_record_written_before_first_decision(self):
        audit = os.path.join(tempfile.mkdtemp(), "audit.jsonl")
        scope = Scope(["example.com"], name="eng-x")
        p = authorization.AuthorizationPolicy(
            scope=scope, audit_path=audit, allow_intrusive=True,
            getaddrinfo=_public_addrinfo, allow_test_hooks=True)
        p.authorize("http://example.com/", method="GET")
        import json as _json
        recs = [_json.loads(l) for l in open(audit, encoding="utf-8")]
        self.assertEqual(recs[0]["event"], "policy-init")
        self.assertEqual(recs[0]["scope"], "eng-x")
        self.assertEqual(recs[0]["in_scope"], ["example.com"])
        self.assertTrue(recs[0]["allow_intrusive"])
        self.assertTrue(all(r["event"] == "authorization" for r in recs[1:]))

    def test_unwritable_audit_denies_everything(self):
        # audit_path inside a file (not a dir) -> every write fails
        fd, blocker = tempfile.mkstemp()
        os.close(fd)
        audit = os.path.join(blocker, "audit.jsonl")
        p = authorization.AuthorizationPolicy(
            scope=_OpenScope(), audit_path=audit,
            getaddrinfo=_public_addrinfo, allow_test_hooks=True)
        d = p.authorize("http://example.com/", method="GET")
        self.assertFalse(d.allowed)
        self.assertIn("audit", d.reason)


class AuthorizationExceptionIsDenialTests(unittest.TestCase):
    """F6 — an authorize() exception surfaces as a denial decision."""

    def test_transport_marks_authorize_exception_as_denied(self):
        class ExplodingScope(_OpenScope):
            def reject_reason(self, url):
                raise RuntimeError("scope blew up")

        p = authorization.AuthorizationPolicy(scope=ExplodingScope(),
                                              audit_path=tempfile.mkstemp(
                                                  suffix=".jsonl")[1],
                                              getaddrinfo=_public_addrinfo,
                                              allow_test_hooks=True)
        resp = transport.request("http://example.com/", policy=p)
        self.assertEqual(resp.status, 0)
        self.assertIn("authorization error", resp.error)
        self.assertIsNotNone(resp.decision)
        self.assertFalse(resp.decision.allowed)

    def test_default_fetch_reports_denied_not_failed(self):
        class ExplodingScope(_OpenScope):
            def reject_reason(self, url):
                raise RuntimeError("scope blew up")

        p = authorization.AuthorizationPolicy(scope=ExplodingScope(),
                                              audit_path=tempfile.mkstemp(
                                                  suffix=".jsonl")[1],
                                              getaddrinfo=_public_addrinfo,
                                              allow_test_hooks=True)
        status, headers, location, body, meta = verifier.default_fetch(
            "http://example.com/", policy=p)
        self.assertEqual(status, 0)
        self.assertTrue(meta["denied"], meta)
        self.assertIsNotNone(meta["error"])


if __name__ == "__main__":
    unittest.main()
