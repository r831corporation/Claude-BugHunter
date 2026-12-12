#!/usr/bin/env python3
"""authorization.py — decisão central fail-closed para tráfego do engine.

`is_authorized()`/checks isolados não substituem o transporte: esta política
resolve o host, valida escopo/método e devolve os IPs efetivamente aprovados.
O transporte é obrigado a conectar em um desses IPs (sem re-resolver), preservando
Host e TLS SNI do host autorizado.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional, Tuple
from urllib.parse import urlsplit

from scope import _host_of, _match


ALLOWED_SCHEMES = ("http", "https")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
BLOCKED_METHODS = {"TRACE", "CONNECT", "TRACK"}
ALLOWED_METHODS = SAFE_METHODS | WRITE_METHODS


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    reason: str
    target: str = ""
    scheme: str = ""
    host: str = ""
    port: int = 0
    method: str = ""
    addresses: Tuple[Tuple[str, int], ...] = ()
    audited: bool = False
    context: str = ""

    def as_dict(self):
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "target": self.target,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "method": self.method,
            "addresses": [list(a) for a in self.addresses],
            "audited": self.audited,
            "context": self.context,
        }


def _is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def _now():
    return datetime.now(timezone.utc).isoformat()


def _audit_target(decision: "AuthorizationDecision") -> str:
    """scheme://host:port + path only — drops query/fragment/userinfo so tokens
    or PII in the URL are not persisted to the audit log. Host/port/scheme fields
    are already stored separately for traceability."""
    if not decision.host:
        return ""
    path = ""
    try:
        t = decision.target or ""
        norm = t if ("://" in t or t.startswith("//")) else "//" + t
        path = urlsplit(norm).path or ""
    except Exception:
        path = ""
    if path and not path.startswith("/"):
        path = "/" + path
    return f"{decision.scheme}://{decision.host}:{decision.port}{path}"


class AuthorizationPolicy:
    """Política fail-closed: sem escopo, sem DNS/IP aprovado, sem auditoria => nega."""

    _ALLOWED_SCHEMES = ALLOWED_SCHEMES
    _ALLOWED_METHODS = ALLOWED_METHODS

    def __init__(self, scope=None, audit_path=None, allow_intrusive=False,
                 getaddrinfo=None):
        self.scope = scope
        self.audit_path = audit_path
        self.allow_intrusive = bool(allow_intrusive)
        self._getaddrinfo = getaddrinfo or socket.getaddrinfo
        self._audit_lock = threading.Lock()

    # ------------------------------------------------------------------ parse
    def _parse(self, target: str, scheme: Optional[str]):
        t = (target or "").strip()
        if not t:
            return None, "empty target"
        has_scheme = "://" in t
        norm = t if (has_scheme or t.startswith("//")) else "//" + t
        try:
            u = urlsplit(norm)
        except ValueError as e:
            return None, f"could not parse target: {e}"
        url_scheme = (u.scheme or "").lower()
        if scheme is not None and url_scheme and url_scheme != (scheme or "").lower():
            return None, "explicit scheme conflicts with URL scheme"
        sch = (scheme or u.scheme or "http").lower()
        if sch not in ALLOWED_SCHEMES:
            return None, f"scheme '{sch}' is not allowed"
        try:
            if u.username is not None or u.password is not None:
                return None, "credentials in URL are not allowed"
            port = u.port
        except ValueError as e:
            return None, f"could not parse port: {e}"
        # _host_of expects the original target form (bare host or scheme URL),
        # not an already-prefixed '//host' authority.
        host_source = t[2:] if (not has_scheme and t.startswith("//")) else t
        host = _host_of(host_source)
        if not host:
            return None, "could not parse host"
        if port is None:
            port = 443 if sch == "https" else 80
        if port <= 0 or port > 65535:
            return None, "port out of range"
        return {"target": t, "scheme": sch, "host": host, "port": port}, None

    # ------------------------------------------------------------------ DNS/IP
    def _resolve(self, host: str, port: int, host_is_ip: bool):
        if host_is_ip:
            return [(host, port)], None
        try:
            infos = self._getaddrinfo(host, port, family=socket.AF_UNSPEC,
                                      type=socket.SOCK_STREAM)
        except Exception as e:
            return None, f"DNS resolution failed for {host}: {e}"
        out, seen = [], set()
        for info in infos or []:
            try:
                ip = str(info[4][0]).split("%", 1)[0]
                canon = str(ipaddress.ip_address(ip))
            except (ValueError, IndexError, TypeError):
                continue
            if canon not in seen:
                seen.add(canon)
                out.append((canon, port))
        if not out:
            return None, f"DNS returned no usable addresses for {host}"
        return out, None

    def _ip_allowed(self, ip: str, host_is_ip: bool):
        scope = self.scope
        # deny-wins also applies to resolved IPs: an out-of-scope CIDR must not
        # be rescued by the public-IP fallback below.
        if any(_match(p, ip) for p in getattr(scope, "out_of_scope", []) or []):
            return False, "resolved IP matches an out-of-scope rule"
        if host_is_ip:
            # Literal IP targets are authorized only by an explicit scope rule
            # (including private CIDRs for authorized labs).
            return (scope.in_scope_host(ip),
                    "IP literal is in scope" if scope.in_scope_host(ip)
                    else "IP literal matches no in-scope rule")
        if _is_public_ip(ip):
            return True, "resolved IP is public"
        if scope.in_scope_host(ip):
            return True, "resolved IP is covered by an in-scope CIDR/IP rule"
        return False, "resolved IP is not public and not covered by scope"

    # ------------------------------------------------------------------ audit
    def _audit(self, rec):
        if not self.audit_path:
            return False
        try:
            path = os.path.abspath(self.audit_path)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with self._audit_lock:
                with open(path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, sort_keys=True) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
            return True
        except Exception:
            return False

    def _finish(self, allowed: bool, reason: str, parsed=None, method="",
                addresses=(), context=""):
        parsed = parsed or {}
        decision = AuthorizationDecision(
            allowed=bool(allowed),
            reason=reason,
            target=parsed.get("target", ""),
            scheme=parsed.get("scheme", ""),
            host=parsed.get("host", ""),
            port=int(parsed.get("port") or 0),
            method=(method or "").upper(),
            addresses=tuple(addresses or ()),
            context=context or "",
        )
        rec = {
            "ts": _now(),
            "event": "authorization",
            "allowed": decision.allowed,
            "reason": decision.reason,
            "target": _audit_target(decision),
            "scheme": decision.scheme,
            "host": decision.host,
            "port": decision.port,
            "method": decision.method,
            "addresses": [list(a) for a in decision.addresses],
            "context": decision.context,
            "scope": getattr(self.scope, "name", None),
        }
        if self._audit(rec):
            return AuthorizationDecision(**{**decision.as_dict(), "audited": True})
        if decision.allowed:
            return AuthorizationDecision(
                False,
                f"audit failure (denied): {decision.reason}",
                target=decision.target, scheme=decision.scheme, host=decision.host,
                port=decision.port, method=decision.method,
                addresses=decision.addresses, audited=False, context=decision.context,
            )
        return AuthorizationDecision(**{**decision.as_dict(), "reason":
                                        f"{decision.reason}; audit failure"})

    # ------------------------------------------------------------------ main
    def authorize(self, target: str, method: str = "GET", *, scheme: Optional[str] = None,
                  context: str = "") -> AuthorizationDecision:
        method = (method or "GET").upper()
        parsed, err = self._parse(target, scheme)
        if err:
            return self._finish(False, err, method=method, context=context)

        if self.scope is None or not hasattr(self.scope, "in_scope_host"):
            return self._finish(False, "scope is not configured", parsed, method, context=context)

        if method in BLOCKED_METHODS:
            return self._finish(False, f"method '{method}' is always blocked", parsed, method, context=context)
        if method in WRITE_METHODS and not self.allow_intrusive:
            return self._finish(False, f"method '{method}' is intrusive and --allow-intrusive is off",
                                parsed, method, context=context)
        if method not in ALLOWED_METHODS:
            return self._finish(False, f"method '{method}' is not allowed", parsed, method, context=context)

        reason = self.scope.reject_reason(parsed["host"])
        if reason is not None:
            return self._finish(False, f"out of scope: {reason}", parsed, method, context=context)

        try:
            host_is_ip = ipaddress.ip_address(parsed["host"]) is not None
        except ValueError:
            host_is_ip = False

        addresses, err = self._resolve(parsed["host"], parsed["port"], host_is_ip)
        if err:
            return self._finish(False, err, parsed, method, context=context)

        for ip, port in addresses:
            ok, why = self._ip_allowed(ip, host_is_ip)
            if not ok:
                return self._finish(False, f"IP {ip} not authorized: {why}", parsed, method,
                                    addresses=addresses, context=context)

        return self._finish(True, "authorized", parsed, method, addresses=addresses, context=context)


# Compatibility shim used by older call sites: a check is not a transport, but it
# must still go through the same fail-closed decision (including DNS/IP/audit).
def is_authorized(policy: AuthorizationPolicy, target: str, method: str = "GET",
                  *, scheme: Optional[str] = None, context: str = "") -> Tuple[bool, str]:
    d = policy.authorize(target, method=method, scheme=scheme, context=context)
    return d.allowed, d.reason
