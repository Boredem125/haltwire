"""How often haltwire asks: questions per 100 actions of one project, from its audit log only.

An action is one tool call of an agent that the hook judged: allowed, refused or asked about. A
Codex patch over three files is judged, and counted, once per file. Notes about a call that has
its own record (a typosquat finding, the answer, what ran) are not actions.

A question is a call that made haltwire ask a person: held for `haltwire watch`, asked in the
agent's own window, or sent by the agent through haltwire's own tools. Repeating a call whose
question is still open is another action, but not another question.

Known inaccuracy: if the command folder changed before an approved command could run, that refusal
looks like a refused call and counts as one action too many.
"""
from __future__ import annotations

import json
import time

DAYS = 7
MIN_ACTIONS = 20
_ACTIONS = frozenset({
    "allowed", "observed", "denied", "rate_limited", "session_tool_allowed", "auto_allowed_remembered",
    "canary_taint_denied", "governance_denied", "escalate_redirect", "tool_call_grant_used"})
_QUESTIONS = frozenset({"shell_escalated", "tool_call_escalated", "native_prompt_shown"})
_ASKING_TOOLS = frozenset({
    "mcp__sandbox__run_privileged", "mcp__sandbox__request_path_access", "mcp__sandbox__fetch_url"})


def _is_action(record: dict) -> bool:
    event = record.get("event")
    if event == "tripwire_stop":  # the signed copy has no tool, the one for a tool's output no trip_kind
        return "tool" in record and "trip_kind" in record
    if event == "governance_unevaluated":  # otherwise the question has its own record
        return record.get("outcome") == "deny"
    return isinstance(event, str) and (event in _ACTIONS or event in _QUESTIONS)


def _question(record: dict, place: tuple) -> tuple | None:
    """What makes this question one question, or None if nobody was asked."""
    if record["event"] in _QUESTIONS:
        name = record.get("request_id") or record.get("tool_use_id")
        return ("id", str(name)) if name else place
    if record["event"] == "allowed" and str(record.get("tool")) in _ASKING_TOOLS:
        return place
    return None


def count(audit_dir, now: float | None = None) -> tuple[int, int, int]:
    """(actions, questions, unreadable lines) of the last 7 days."""
    now = time.time() if now is None else now
    start, actions, asked, damaged = now - DAYS * 86400, 0, set(), 0
    for file in sorted(audit_dir.glob("*/records.jsonl")):
        if file.stat().st_mtime < start:
            continue
        with file.open("rb") as lines:
            for number, line in enumerate(lines):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                    when = record.get("ts")
                except (ValueError, AttributeError, RecursionError):
                    damaged += 1
                    continue
                if type(when) not in (int, float) or not start <= when <= now + 60 or not _is_action(record):
                    continue
                actions += 1
                if name := _question(record, (str(file), number)):
                    asked.add(name)
    return actions, len(asked), damaged


def line(layout, policy, now: float | None = None) -> str:
    """The one line of `haltwire status`."""
    if not policy.audit.log_allowed:
        return "not known, this project's policy does not record allowed actions (audit.log_allowed)"
    try:
        actions, asked, damaged = count(layout.audit_dir, now)
    except OSError:
        return "not known, the audit log can't be read"
    note = f"; {damaged} damaged log line(s) not counted" if damaged else ""
    if actions < MIN_ACTIONS:
        return (f"too little data ({actions} actions in the last {DAYS} days, "
                f"at least {MIN_ACTIONS} needed{note})")
    return (f"{100 * asked / actions:.1f} per 100 actions in the last {DAYS} days "
            f"({asked} questions, {actions} actions{note})")
