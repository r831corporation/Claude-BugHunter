# Engagement engine

A **decision-support engine**, not an autonomous robot. It maps a target's attack surface
deterministically, **categorizes it against the skill arsenal** (which `hunt-*` skill applies
where), and **shows you each stage live** — so you spend your expert 20% where the 80%
automation points. It does **not** try to test everything itself; active hunting is opt-in.

## Design principles
1. **Deterministic-first.** Breadth (recon, parameter discovery, secret scanning, service
   fingerprint, categorization) is plain Python + passive tooling — **`$0`, no agents, no
   rate-limit burn**. The LLM is reserved for the few judgment calls in the opt-in hunt.
2. **Map-first, hunting opt-in.** A default run stops at the **arsenal map** and hands off to
   you. Spend agents only when you choose (`--hunt`).
3. **Show every stage.** Each phase logs what it found, live, so you always know where to focus.
4. **Egress-enforced.** All network I/O goes through `transport.py`, which connects only to
   IPs authorized by `authorization.py` (fail-closed). Live agents, shell tools, MCP/Burp,
   and subprocess crawlers (`gau`/`katana`) are disabled until their egress is contained.
5. **Safe by construction.** Scope is a deterministic allowlist; agents run **read-only by
   default** with hard rules-of-engagement; a deterministic scope-audit flags any out-of-scope PoC.

```
            DEFAULT (deterministic, $0, no agents)        │  OPT-IN  (--hunt)
 recon ───▶ rank ───▶ map ──────────────────────────────▶│  hunt ─▶ validate ─▶ report
   │          │         └ surface → skill arsenal +       │   │         └ adversarial verifier (read-only)
   │          │           curl-first probes (arsenal.md)  │   └ curl-first agent per ranked (url,param,class), skills-off
   │          └ class-weight priority (secrets boosted)   │
   └ service/tech + JS endpoints + JS secrets + params (gau/katana disabled), categorized
```
> **OSINT (subdomain/asset enum) is a *separate* concern** — handled by Claude-OSINT, not the
> engine. The engine takes the in-scope seed target(s) and goes straight to deterministic recon.

| Piece | What it is |
|---|---|
| `scope.py` | deterministic allowlist (apex/wildcard/CIDR/regex; deny-wins; default-deny). Enforced at recon **and** hunt. |
| `authorization.py` | **fail-closed egress policy** — validates scheme/host/port, resolves DNS and requires every returned IP to be authorized, blocks intrusive methods by default, and denies on audit failure. Injected per `Engine` (no global mutable policy). |
| `transport.py` | **pinned-IP HTTP transport** — the only network path. Connects to the authorized IP while preserving `Host`/TLS SNI, re-authorizes every redirect hop, strips sensitive headers on cross-origin redirects, and bounds decompressed bodies. |
| `recon.py` | **deterministic recon** — per target: service/tech (JS markers), JS-bundle endpoint mining, **JS secret scanning** (AWS/GCP/Anthropic/OpenAI/Slack/GitHub/Stripe/EmailJS… keys, redacted), and input parameters discovered by in-scope probing — the `gau` (passive historical) and `katana` (active crawl) subprocess sources are **disabled** until their egress is contained. Noise-filtered, scope-filtered, multi-class categorized. No LLM in the find-step. |
| `skill_map.py` | **arsenal categorization** — maps each `(endpoint\|param, class)` → the specific `hunt-*` skill(s) **actually installed** in `~/.claude/skills`, plus a curl-first starter probe. Tech-stack skills (`hunt-nextjs`, `hunt-nodejs`…) mapped from the fingerprint. |
| `osint.py` | **separate/optional** — per-target service/tech probe over the authorized transport, reused by recon. Passive subdomain enumeration and standalone probing are disabled until egress is contained (run via `engine` with an authorized scope). |
| `state.py` | persistent, resumable engagement store (`state.json` + `evidence/` + `engine.log` + `arsenal.md` + `report.md`). |
| `agent.py` | headless `claude -p` dispatch + JSON extraction. **Disabled unconditionally** (`live-agents-disabled`) — the unsafe-egress/MCP reactivation path was **removed entirely**; it can only return in an architecture that proves egress containment. `extract_json` remains for offline use. |
| `engine.py` | the orchestrator: phases, scope enforcement, ranking, the map, parallel hunt/validate, candidate→confirm, report. |

## The map (the default deliverable)
`map` writes `arsenal.md` and logs every target live — for each endpoint/parameter: the attack
classes, the exact `hunt-*` skill(s) to open, and a ready-to-run curl. Example line:
```
map:   redirect_to   https://t/wp-login.php?redirect_to=FUZZ   ssrf→hunt-ssrf  lfi→hunt-lfi  open-redirect→hunt-open-redirect
```

## Run
```bash
# DEFAULT — deterministic map only ($0, no agents). Stops for you with arsenal.md:
python3 engine/engine.py --scope my-engagement.json
#   scope file = {name, in_scope, out_of_scope, seeds}; output in ~/.bughunter-engagements/<name>/

# OPT-IN — auto-test the mapped surface with agents (read-only, curl-first, parallel).
# NOTE: currently fails closed — live agents are disabled until egress containment
# (`live-agents-disabled`). Burp MCP config alone does not enable anything.
cp engine/burp-mcp.json.example engine/burp-mcp.json   # only if you want Burp for OOB/blind
python3 engine/engine.py --scope my-engagement.json --hunt --parallel 3 --max-hunts 12
python3 engine/engine.py --scope my-engagement.json --hunt --allow-intrusive   # permit state-changing PoCs (off by default)

# dry-run the whole wiring with canned output (no agents, no budget):
python3 engine/engine.py --scope engine/engagement.example.json --base /tmp/eng --mock --hunt

# standalone recon (deterministic, no engine state):
python3 engine/recon.py https://target/ target.com
```
Key flags: `--hunt` (opt into agents) · `--allow-intrusive` (default OFF = read-only) ·
`--parallel N` (concurrent agents, default 3) · `--phases a,b,c` (explicit override) ·
`--use-memory` (opt-in cross-engagement ledger — reads AND writes) ·
`--use-metrics` (opt-in leak-proof generic hit-rate metrics).

## Safety
- **Fail-closed egress** — every network request is authorized by `AuthorizationPolicy`
  against the engagement `Scope` (scheme/host/port + all resolved IPs), transported only to
  the approved IP. Redirects re-authorize each hop; audit failure denies; intrusive methods
  are blocked unless explicitly allowed.
- **Policy ↔ scope binding** — any function that takes both a `scope` and a `policy`
  (`platform_recon`, `openapi_recon`, `spa_recon`, `gather_params`, `prune_inert_params`,
  `probe_hosts`, `osint`, `capture_exchange`) refuses the pair when the policy was built for
  a different scope object — an operation can never be authorized by a foreign policy.
- **Scope validated at construction** — `AuthorizationPolicy` raises `ValueError` for a
  missing scope, empty `in_scope`, or catch-all rules (`*`, `re:` patterns that match every
  host, `0.0.0.0/0`, `::/0`). An accidentally-permissive policy cannot be built.
- **Audit trail (`security-audit.jsonl`)** — lives in the engagement dir
  (`<base>/<name>/`). A `policy-init` record (scope name, `in_scope`, `out_of_scope`,
  `allow_intrusive`) is written **before** the first authorization decision; if it cannot
  be written, everything is denied. The URL **path is never persisted** — it can carry
  tokens, magic links or e-mails. Each decision stores `path_hmac`, an HMAC-SHA256 of the
  path that correlates repeated requests to the same path while the audit key is unchanged.
- **Audit key (`security-audit.jsonl.key`)** — created automatically next to the audit log
  (32 random bytes, mode `0600` where the OS supports it) on first use, or supplied via
  `audit_key=`. **Protect it like the audit log itself**: it is covered by `*.key` in
  `.gitignore`, must never be committed, and should only live in access-controlled storage.
  If the key is lost, old `path_hmac` values can never be recomputed — correlation with
  past records is gone (the records themselves remain). Rotate by deleting the audit file
  and its `.key` together. A missing, short or corrupt key — or any audit write failure —
  **denies authorization**; there is no fallback to an unkeyed hash.
- **`getaddrinfo` is test-only** — injecting a resolver requires `allow_test_hooks=True`;
  production code must leave it unset so real DNS is used.
- **`allow_intrusive` is explicit and audited** — POST/PUT/PATCH/DELETE stay blocked unless
  the operator passes the flag; the choice is recorded in `policy-init`.
- **Read-only by default** — hunt/validate agents are told: in-scope hosts only (never
  third-party, even to prove a finding), and no state-changing actions (no emails/writes/
  deletes/cache-purge, don't exercise exposed creds). `--allow-intrusive` lifts this.
- **Deterministic scope-audit** — every confirmed finding is checked for out-of-scope hosts in
  its PoC; any hit is flagged (⚠) in the report for review.
- **Calibrated severity** — the adversarial validator's severity (not the hunt's raw guess) is
  what's stored.
- **Data isolation by default** — cross-engagement persistence is opt-in. The autopilot
  ledger (`memory.py`: `findings.jsonl` / `negatives.jsonl` / `targets/<host>.json`, which
  hold hostnames + URLs) is only **read AND written** under `--use-memory`. A default run
  pools **nothing** target-identifying across engagements; per-engagement state lives and
  dies in `<base>/<name>/`. `--use-memory` makes persistent per-target recall (and
  `/pickup`) a knowing choice — it then captures host/URL exactly as before.
- **Leak-proof metrics (`--use-metrics`, `attack_metrics.py`)** — a separate opt-in store of
  **generic counters only**: attempts / successes / cost keyed by tech-stack signature +
  vuln-class (+ a generic technique category). It **never** stores a host, URL, payload, or
  body (fail-closed allowlist drops anything target-shaped). It only **ranks** class
  suggestions by past hit-rate for the operator — it never auto-fires, and scope, the
  corroborator, and the 7-Question gate still apply.

## Tests
```bash
cd engine && python -m unittest discover -s . -p "test_*.py"   # engine suite (396 tests)
cd .. && PYTHONPATH=".;engine" python -m unittest discover -s tests   # repo suite (260 tests)
```
All tests run offline with mocked transport/DNS — no external network, agents, MCPs or
live targets. Known limitations: two errors appear **only on Windows** — a socket reset
(`WinError 10053`) and a symlink privilege error (`WinError 1314`); both are environment
limitations pending confirmation on Linux CI, not regressions.

## Status
**Homologation milestone closed — 12/12/2026, commit `5472799`.** The technical
implementation of the fail-closed enforcement (authorization policy, pinned-IP
transport, disabled agent/enumerator egress, HMAC audit trail, trust-root
validation) is complete on the `homologacao` branch: static review passed with
documented low-severity caveats, the automated suite passed on Linux
(Python 3.9 and 3.12, `engine/` + `tests/`), and controlled functional
validation passed 25/25 loopback checks (scope, policy, redirects, subprocess
isolation, HMAC audit integrity, fail-closed behavior).

This is **NOT operational approval**: promotion to `main`, use in real
engagements, and reactivation of agents/MCP remain pending explicit decisions.
Promotion to `main` is manual.

## Why this and not more skills
The measured result (`eval/`): skills add ~0 capability on benchmarkable tasks — the base model
already exploits standard classes, and skills cost ~12–15k tokens/agent to load. The leverage is
here: turning that raw capability into a **safe, deterministic, skill-routing, operator-in-the-
loop** engine. Breadth is free and visible; you bring the judgment.
