"""default_fetch must keep the body of a 4xx/5xx response.

Fetches go through the central pinned-IP transport now, so this test stands up a
real local HTTP server and authorizes it via AuthorizationPolicy (loopback IP
literal covered by an in-scope rule + audit file). urllib/http.client surface
the body (a DB error page on a 500, a reflected payload on a 404) on the
response object and it has to reach the oracle.
"""
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import authorization
import verifier

_SQL_PAGE = b"<h1>Error</h1>You have an error in your SQL syntax near ''' at line 1"
_XSS_PAGE = b"<p>No page named <script>alert(1)</script> was found</p>"


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/item"):
            status, body = 500, _SQL_PAGE
        elif self.path.startswith("/go"):
            status, body = 302, b"moved"
        else:
            status, body = 404, _XSS_PAGE
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "https://evil.example/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _PolicyScope:
    """Scope stub for AuthorizationPolicy: only the loopback literal is in scope."""
    name = "loopback-test"
    in_scope = ["127.0.0.1"]
    out_of_scope = []

    def in_scope_host(self, host):
        return host == "127.0.0.1"

    def reject_reason(self, url):
        return None


class StdlibFetchKeepsErrorBody(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"
        fd, cls._audit_path = tempfile.mkstemp(prefix="verifier-audit-", suffix=".jsonl")
        os.close(fd)
        cls.policy = authorization.AuthorizationPolicy(
            scope=_PolicyScope(), audit_path=cls._audit_path)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        try:
            os.unlink(cls._audit_path)
        except OSError:
            pass

    def _run(self, vuln_class, request):
        f = {"vuln_class": vuln_class, "url": self.base + "/", "request": request}
        # scope and policy must be the same engagement: capture_exchange refuses
        # a mismatched pair before any request.
        verifier.capture_exchange(f, self.policy.scope, policy=self.policy)
        verifier.corroborate(f)
        return f

    def test_sqli_error_page_on_500_is_judged(self):
        f = self._run("sqli", "GET /item?id=1'")
        self.assertEqual(f["exchange"]["status"], 500)
        self.assertIn("SQL syntax", f["exchange"]["body_excerpt"])
        self.assertEqual(f["corroboration"], "confirmed", f["corroboration_signal"])

    def test_reflection_on_404_is_judged(self):
        f = self._run("xss", "GET /missing?p=<script>alert(1)</script>")
        self.assertEqual(f["exchange"]["status"], 404)
        self.assertEqual(f["corroboration"], "confirmed", f["corroboration_signal"])

    def test_redirect_location_still_read(self):
        f = self._run("open-redirect", "GET /go?next=https://evil.example/")
        self.assertEqual(f["exchange"]["status"], 302)
        self.assertEqual(f["corroboration"], "confirmed", f["corroboration_signal"])


if __name__ == "__main__":
    unittest.main()
