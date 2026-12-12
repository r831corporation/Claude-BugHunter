#!/usr/bin/env python3
"""
agent.py — the engine's LLM dispatch. Only recon/hunt/validate are model-driven;
the orchestrator, scope, and state are deterministic code.

Engine = headless `claude -p`: skills auto-activate, Burp MCP is the hands. Agents
are asked to end with a fenced ```json``` block which we parse into structured data.

LIVE AGENT EXECUTION IS DISABLED. A subprocess/MCP agent's egress is not contained
by AuthorizationPolicy — no flag re-enables it in this version. Reintroduction
requires an architecture that proves egress containment first.
"""
import json
import os
import re

ENGINE = os.path.dirname(os.path.abspath(__file__))


def run_agent(task, skills_on=False, model="claude-sonnet-4-6", max_turns=40, timeout=600):
    """Dispatch an LLM agent — DISABLED, unconditionally.

    There is no opt-in flag: agent shell and MCP egress cannot be contained by
    AuthorizationPolicy, so allowing subprocess/MCP here would create an
    uncontrolled network path around the enforcement. Returns a structured
    error; deterministic engine phases do not depend on this function."""
    return {"result": "", "error": "live-agents-disabled", "duration_s": 0.0}


# What a JSON container looks like right after its opening bracket. A bracket
# not followed by one of these is prose (e.g. "payload {x"), not a container.
_OPENS_JSON = re.compile(r'\{\s*["}]|\[\s*(?:[\][{"0-9-]|true|false|null|NaN|Infinity)')


def extract_json(text):
    """Pull the last valid JSON array/object out of an agent reply."""
    if not text:
        return None
    blocks = re.findall(r"```(?:json\s*|\s*)(.*?)```", text, re.S)
    for block in reversed(blocks):
        try:
            value = json.loads(block.strip())
        except json.JSONDecodeError:
            continue
        if isinstance(value, (dict, list)):
            return value
    # No fence: scan every top-level JSON value and keep the last. A greedy
    # {.*} span breaks on any earlier brace (e.g. a curl payload in the prose).
    dec = json.JSONDecoder()
    last = None
    i = 0
    n = len(text)
    while i < n:
        if text[i] in "[{":
            if not _OPENS_JSON.match(text, i):
                # Skip a stray bracket in the prose. Treating it as a garbled
                # container would jump to the next close bracket, which can be
                # the verdict's own "}", and lose the verdict.
                i += 1
                continue
            try:
                value, end = dec.raw_decode(text, i)
            except (ValueError, RecursionError):
                # A top-level bracket that won't parse is either a garbled example
                # in the prose or a truncated container. If it has a matching close
                # bracket, skip past it and keep scanning — a valid verdict after it
                # must not be lost. If it has no close bracket it is genuinely
                # truncated, so stop rather than descend and mistake an inner
                # fragment for the verdict. (ValueError covers JSONDecodeError;
                # RecursionError comes from deeply nested input in the C scanner.)
                close = "}" if text[i] == "{" else "]"
                end = text.find(close, i + 1)
                if end == -1:
                    break
                i = end + 1
                continue
            if isinstance(value, (dict, list)):
                last = value
            i = end
        else:
            i += 1
    return last


if __name__ == "__main__":
    # offline self-test of the JSON extractor (no agent call)
    assert extract_json('blah ```json\n[{"a":1}]\n``` end') == [{"a": 1}]
    assert extract_json('text {"x": "y"} more') == {"x": "y"}
    assert extract_json("no json here") is None
    assert extract_json('first {"a":1} then ```json\n{"b":2}\n```') == {"b": 2}  # prefers fenced/last
    assert run_agent("anything")["error"] == "live-agents-disabled"
    print("agent.py extractor self-test: PASS")
