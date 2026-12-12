#!/usr/bin/env python3
"""
osint.py — deterministic OSINT / scope-expansion phase.

Given a domain, the FIRST step is discovering the in-scope footprint — subdomains,
live hosts, services, tech — not jumping straight to the apex page. Passive
enumeration subprocesses are disabled until their egress is contained; liveness
and tech probing go through transport.py. No LLM in enumeration (it's mechanical).

Liveness/tech probing goes through transport.py (AuthorizationPolicy + pinned IP).
Passive enumeration subprocesses are disabled until their egress is contained.
"""
import ipaddress
import re
from urllib.parse import urljoin, urlparse

import transport as T
from authorization import scope_is_bound

MAX_REDIRECTS = 5



def enumerate_subdomains(apex, log=print):
    """Passive subdomain enum is disabled until tool/third-party egress is contained."""
    log("osint: subdomain enumeration disabled — subprocess/third-party egress is not contained")
    return {apex}


def _fingerprint(headers, body):
    tech = []
    for h in ("server", "x-powered-by", "x-generator"):
        if headers.get(h):
            tech.append(headers[h])
    b = body[:8000].lower()
    for marker, name in [("/_next/", "Next.js"), ("__next_data__", "Next.js"), ("/_nuxt/", "Nuxt"),
                         ("ng-version", "Angular"), ("data-reactroot", "React"), ("wp-content", "WordPress"),
                         ("gatsby", "Gatsby"), ("cdn.shopify", "Shopify"), ("drupal-", "Drupal"),
                         ("readme.io", "ReadMe"), ("gitbook", "GitBook"), ("docusaurus", "Docusaurus")]:
        if marker in b and name not in tech:
            tech.append(name)
    return tech


def probe(host, timeout=12, allow=None, policy=None):
    """Probe https then http via transporte autorizado; return target dict or None.

    Redirects are walked one hop at a time: a hop is followed only when
    `allow(next_url)` holds AND transport.authorize() approves it (DNS/IP/audit),
    so a 30x to an excluded subdomain or a third-party host is never requested.
    `allow=None` follows nothing."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        visited = {url}
        for hop in range(MAX_REDIRECTS + 1):
            resp = T.request(url, method="GET", timeout=timeout, max_bytes=200_000,
                             max_redirects=0, headers={"Accept-Encoding": "identity"},
                             context="osint-probe", policy=policy)
            if resp.status == 0:
                break                               # dead/denied on this scheme — try the next
            status = resp.status
            headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
            loc = resp.location
            if status in (301, 302, 303, 307, 308) and loc:
                nxt = urljoin(url, loc)
                if allow and hop < MAX_REDIRECTS and nxt not in visited and allow(nxt):
                    url = nxt
                    visited.add(url)
                    continue                        # follow this one hop
                # not allowed (or no allow fn), a loop, or out of hops:
                # stop and report this hop as-is
            body = resp.text or ""
            title = (re.search(r'<title[^>]*>([^<]*)', body, re.I) or [None, ""])[1].strip()
            return {"host": host, "url": url, "status": status,
                    "server": headers.get("server", ""), "title": title[:70],
                    "tech": _fingerprint(headers, body)}
    return None



def probe_hosts(hosts, log=print, scope=None, policy=None):
    """Liveness + tech probe via transporte autorizado.

    PD httpx-toolkit/curl subprocesses are intentionally not used: their egress
    cannot be pinned to the authorized IP, so probing goes through transport.py.
    When `scope` is given, out-of-scope hosts are dropped before probing and
    redirects are followed only within scope. When both `scope` and `policy` are
    given, the policy must belong to that exact scope — a mismatched pair is
    refused before any request (fail closed)."""
    if not scope_is_bound(scope, policy):
        log("osint: scope/policy mismatch — refusing to probe "
            "(policy belongs to a different engagement scope)")
        return [], "denied"
    if scope is not None:
        hosts = [h for h in hosts if scope.in_scope_host(h)]
    allow = scope.in_scope_host if scope is not None else None
    targets = [probe(h, allow=allow, policy=policy) for h in hosts]
    return [t for t in targets if t], "transport"


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def enumeration_roots(scope):
    """Subdomain-enumeration roots taken from the authorized scope.

    Truncating a seed to its last two labels lands on the public suffix for
    multi-label TLDs (example.co.uk -> co.uk), so enumeration queried the whole
    suffix and the in-scope filter discarded everything. Instead: every domain
    rule in scope is a root; a seed covered by one uses the shortest covering
    root; an uncovered seed is enumerated as its full hostname. No suffix list.
    """
    domains = set()
    for p in scope.in_scope:
        p = p.strip().lower().rstrip(".")
        if p.startswith("*."):
            p = p[2:]
        if not p or "/" in p or ":" in p or p.startswith("re:") or "." not in p:
            continue
        if _is_ip(p):
            continue
        domains.add(p)
    roots = set(domains)
    for seed in scope.seeds:
        try:
            host = urlparse(seed if "://" in seed else "//" + seed).hostname
        except ValueError:
            continue
        if not host:
            continue
        host = host.lower().rstrip(".")
        if _is_ip(host):
            continue
        covering = [d for d in domains if host == d or host.endswith("." + d)]
        roots.add(min(covering, key=len) if covering else host)
    return sorted(roots)


def osint(scope, log=print, max_probe=80, policy=None):
    """Return live in-scope targets [{host,url,status,server,title,tech}]."""
    if not scope_is_bound(scope, policy):
        log("osint: scope/policy mismatch — refusing to run "
            "(policy belongs to a different engagement scope)")
        return []
    apexes = enumeration_roots(scope)
    log(f"osint: apex domain(s): {', '.join(apexes) or '(none)'}")

    subs = set()
    for apex in apexes:
        subs |= enumerate_subdomains(apex, log)
    in_scope = [s for s in sorted(subs) if scope.in_scope_host(s)]
    log(f"osint: {len(subs)} name(s) discovered -> {len(in_scope)} in scope; probing liveness + tech...")

    probed = in_scope[:max_probe]
    targets, tool = probe_hosts(probed, log, scope=scope, policy=policy)
    for t in targets:
        log(f"osint:   LIVE  {(t.get('host') or '?'):28s} [{t.get('status')}] "
            f"{('· ' + ', '.join(t['tech'])) if t.get('tech') else ''}")
    dead = len(probed) - len(targets)
    log(f"osint: {len(targets)} live target(s) via {tool}, {dead} dead/no-DNS "
        f"(decommissioned; verify before claiming takeover)")
    return targets


if __name__ == "__main__":
    # Standalone OSINT probing is disabled: there is no implicit scope/policy here.
    # Run through engine.py, which supplies an explicit Scope + AuthorizationPolicy.
    print("osint standalone probing is disabled; run via engine with an authorized scope")
