# -*- coding: utf-8 -*-
"""Transporte HTTP controlado para o Claude-BugHunter.

Todo request passa por `AuthorizationPolicy.authorize()` e conecta no IP
explicitamente aprovado (sem re-resolver DNS), preservando Host e TLS SNI do
host autorizado. Redirects nunca são seguidos automaticamente: cada salto exige
uma nova autorização.
"""
from __future__ import annotations

import http.client
import socket
import ssl
import zlib
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from authorization import AuthorizationDecision, AuthorizationPolicy

_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
DEFAULT_MAX_BYTES = 2_000_000
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
# Headers that must never cross an origin boundary on redirect (credential leak).
_SENSITIVE_HEADERS = {
    "authorization", "cookie", "proxy-authorization", "proxy-authenticate",
    "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
}


@dataclass
class TransportResponse:
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    text: str = ""
    url: str = ""
    final_url: str = ""
    method: str = "GET"
    location: Optional[str] = None
    peer_ip: Optional[str] = None
    truncated: bool = False
    error: Optional[str] = None
    decision: Optional[object] = None
    history: Tuple[dict, ...] = ()

    @property
    def status_code(self):
        return self.status

    @property
    def content(self):
        return self.body

    @property
    def ok(self):
        return 200 <= self.status < 300


def _header(headers, name):
    lname = name.lower()
    for k, v in (headers or {}).items():
        if k.lower() == lname:
            return v
    return None


def _host_header(host: str, port: int, scheme: str) -> str:
    h = host
    if ":" in h and not h.startswith("["):
        h = f"[{h}]"
    default = 443 if scheme == "https" else 80
    return h if port == default else f"{h}:{port}"


def _split_url(url: str):
    """urlsplit() com autoridade garantida para alvos sem scheme (`host/path`)."""
    if "://" in url or url.startswith("//"):
        return urlsplit(url)
    return urlsplit("//" + url)


def _origin(url: str):
    """(scheme, netloc) used to detect a cross-origin redirect for header stripping."""
    p = _split_url(url)
    return ((p.scheme or "http").lower(), (p.netloc or "").lower())


def _inflate(data: bytes, wbits: int, limit: int):
    """Decompress at most `limit` bytes. Returns (out, over_limit); `over_limit`
    is True when the stream had more output than the cap (decompression bomb)."""
    d = zlib.decompressobj(wbits)
    out = d.decompress(data, limit)
    # over_limit when output hit the cap (unconsumed_tail) OR the compressed
    # stream ended before its terminator (truncated/corrupt input -> eof False).
    over = bool(d.unconsumed_tail) or not d.eof
    return out, over


def _maybe_decompress(data: bytes, headers: Dict[str, str], limit: int):
    """Return (body, over_limit). The cap is enforced DURING decompression via
    decompressobj(max_length), so a small compressed payload cannot expand past
    `limit` in memory."""
    enc = (_header(headers, "content-encoding") or "").lower()
    if "gzip" in enc and data[:2] == b"\x1f\x8b":
        try:
            return _inflate(data, 31, limit)          # gzip wrapper
        except Exception:
            return data, False
    if "deflate" in enc:
        for wbits in (15, -15):                       # zlib wrapper, then raw deflate
            try:
                return _inflate(data, wbits, limit)
            except Exception:
                continue
        return data, False
    return data, False


def _decode(data: bytes, headers: Dict[str, str]) -> str:
    ctype = _header(headers, "content-type") or ""
    charset = "utf-8"
    if "charset=" in ctype.lower():
        charset = ctype.lower().split("charset=", 1)[1].split(";", 1)[0].strip() or "utf-8"
    try:
        return data.decode(charset, "replace")
    except (LookupError, ValueError):
        return data.decode("utf-8", "replace")


def _send_once(decision, method: str, url: str, headers, data,
               timeout, max_bytes) -> TransportResponse:
    parts = _split_url(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    req_headers = {str(k): str(v) for k, v in (headers or {}).items()}
    req_headers["Host"] = _host_header(decision.host, decision.port, decision.scheme)
    req_headers.setdefault("User-Agent", _UA)
    req_headers.setdefault("Accept-Encoding", "identity")

    body = data
    if isinstance(body, str):
        body = body.encode("utf-8")

    last_err = "no authorized address"
    for ip, port in decision.addresses or ():
        conn = None
        sock = None
        try:
            sock = socket.create_connection((ip, int(port)), timeout=timeout)
            if decision.scheme == "https":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=decision.host)
            conn = http.client.HTTPConnection(decision.host, decision.port,
                                              timeout=timeout)
            conn.sock = sock
            conn.request(method, path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read(max_bytes + 1)
            truncated = len(raw) > max_bytes
            if truncated:
                raw = raw[:max_bytes]
            hdrs = {}
            for k, v in resp.getheaders():
                hdrs.setdefault(k, v)
            raw, dec_over = _maybe_decompress(raw, hdrs, max_bytes)
            truncated = truncated or dec_over
            return TransportResponse(
                status=resp.status,
                headers=hdrs,
                body=raw,
                text=_decode(raw, hdrs),
                url=url,
                final_url=url,
                method=method,
                location=_header(hdrs, "location"),
                peer_ip=ip,
                truncated=truncated,
                decision=decision,
            )
        except (socket.timeout, TimeoutError) as e:
            last_err = f"timeout connecting to {ip}:{port}: {e}"
        except (ssl.SSLError, OSError, http.client.HTTPException, ValueError) as e:
            last_err = f"request to {ip}:{port} failed: {e}"
        finally:
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass
            try:
                if sock is not None:
                    sock.close()
            except Exception:
                pass
    return TransportResponse(
        status=0, headers={}, body=b"", text="", url=url, final_url=url,
        method=method, error=last_err, decision=decision,
    )


def _redirect_request(method: str, status: int, data):
    if status == 303 or (status in (301, 302) and method not in ("GET", "HEAD")):
        return "GET", None
    return method, data


def _denied(url: str, method: str, reason: str,
            history=()) -> TransportResponse:
    """A policy-level refusal is a DENIAL, not a fetch failure: it carries a real
    AuthorizationDecision(allowed=False) so callers can tell 'the policy said
    no' apart from 'the wire failed'."""
    return TransportResponse(
        status=0, headers={}, body=b"", text="", url=url, final_url=url,
        method=method, error=reason,
        decision=AuthorizationDecision(allowed=False, reason=reason,
                                       method=method),
        history=tuple(history))


def request(url: str, method: str = "GET", *, headers=None, data=None,
            timeout=15, max_bytes=DEFAULT_MAX_BYTES, max_redirects=0,
            policy=None, context="transport") -> TransportResponse:
    """Request HTTP/HTTPS autorizado. Redirects só acontecem se max_redirects>0 e
    cada salto passa por uma nova autorização (DNS/IP/auditoria) no loop."""
    pol = policy
    if pol is None:
        return _denied(url, (method or "GET").upper(),
                       "authorization policy is not configured")
    if not isinstance(pol, AuthorizationPolicy):
        return _denied(url, (method or "GET").upper(),
                       "policy is not an AuthorizationPolicy")

    current = url
    current_method = (method or "GET").upper()
    current_data = data
    current_headers = dict(headers or {})
    history = []
    redirects_left = max(0, int(max_redirects or 0))

    for _ in range(redirects_left + 1):
        try:
            decision = pol.authorize(current, method=current_method, context=context)
        except Exception as e:
            return _denied(current, current_method, f"authorization error: {e}",
                           history=history)
        if not decision.allowed:
            return TransportResponse(
                status=0, headers={}, body=b"", text="", url=current, final_url=current,
                method=current_method, error=decision.reason, decision=decision,
                history=tuple(history),
            )
        resp = _send_once(decision, current_method, current, current_headers,
                          current_data, timeout, max_bytes)
        resp.history = tuple(history)
        if resp.status in _REDIRECT_STATUSES and resp.location and redirects_left > 0:
            nxt = urljoin(current, resp.location)
            history.append({"url": current, "status": resp.status,
                            "location": resp.location})
            if _origin(nxt) != _origin(current):
                current_headers = {k: v for k, v in current_headers.items()
                                   if k.lower() not in _SENSITIVE_HEADERS}
            current_method, current_data = _redirect_request(current_method, resp.status,
                                                             current_data)
            if current_method == "GET":
                current_headers = {k: v for k, v in current_headers.items()
                                   if k.lower() not in ("content-length", "content-type")}
            current = nxt
            redirects_left -= 1
            continue
        return resp
    return resp


def get(url: str, **kwargs) -> TransportResponse:
    kwargs.setdefault("method", "GET")
    return request(url, **kwargs)


def is_authorized(target: str, scheme: Optional[str] = None, method: str = "GET",
                  check_dns: bool = True, check_ip: bool = True,
                  policy=None) -> Tuple[bool, str]:
    """Check de compatibilidade. Não substitui o transporte: authorize() sempre
    resolve DNS e exige IP aprovado + auditoria; check_dns/check_ip são ignorados."""
    pol = policy
    if pol is None:
        return False, "authorization policy is not configured"
    if not isinstance(pol, AuthorizationPolicy):
        return False, "policy is not an AuthorizationPolicy"
    decision = pol.authorize(target, method=method, scheme=scheme,
                             context="is_authorized")
    return decision.allowed, decision.reason
