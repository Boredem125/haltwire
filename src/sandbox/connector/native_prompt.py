"""Decide whether a held escalation may become permissionDecision "ask".

When Claude Code receives "ask" from a PreToolUse hook it shows its own Yes/No
prompt with the permissionDecisionReason as the question. This is lighter than
``haltwire watch`` and keeps the human inside the agent window.

All of the following must hold, or the existing hold (escalation to the queue)
is kept exactly as it was:

- The effective policy has native_prompt on.
- The payload is from interactive Claude Code (PreToolUse, CLAUDECODE and
  CLAUDE_PROJECT_DIR set, CLAUDE_CODE_ENTRYPOINT set and not starting with
  "sdk", a tool_use_id present).
- permission_mode is in the allowlist {default, auto, acceptEdits}.
- No agent_id (subagents keep the hold until tested).
- reason_code is in the ALLOWLIST of ordinary codes.
- Not requires_dual, not critical risk, no money floor hit, no canary or
  semantic taint, no governance violation, not a managed workspace.
- environment (policy.environment or SANDBOX_ENV through canonical_environment)
  is not prod.

Codex also sends PreToolUse and lets a call RUN when it gets "ask", so "ask"
must never go out unless the Claude checks pass. google_adapter payloads must
not get it either.
"""
from __future__ import annotations

import os
from typing import Any

from sandbox.connector.risk import canonical_environment

_PERMISSION_MODES = frozenset({"default", "auto", "acceptEdits"})

_REASON_ALLOWLIST = frozenset({
    "SHELL", "SHELL_UNRESOLVABLE", "WORKSPACE_RUNNER",
    "NETWORK", "WRITE_OUTSIDE",
})


def effective_native_prompt(policy: Any, versioned: bool) -> bool:
    """Whether native_prompt is effectively on for this policy and state.

    None means on only when the folder is unversioned, off when versioned.
    """
    val = getattr(policy, "native_prompt", None)
    if val is not None:
        return bool(val)
    return not versioned


def may_ask(
    *,
    policy: Any,
    versioned: bool,
    payload: dict[str, Any],
    reason_code: str,
    requires_dual: bool,
    risk: dict[str, Any] | None,
    money_floor_hit: bool,
    canary_tainted: bool,
    governance_violations: bool,
    semantic_tainted: bool = False,
    managed: bool = False,
) -> tuple[bool, str]:
    """Return (may_use_ask, reason) for a held escalation.

    When True, the hook should return permissionDecision "ask" instead of
    submitting to the queue. The reason string is the short text for the
    permissionDecisionReason shown in the Claude window.

    When False, the reason explains why (for audit / debug).
    """
    # 1. Policy check. In a managed folder only signed remote approvals count.
    if managed:
        return False, "managed workspace"
    if not effective_native_prompt(policy, versioned):
        return False, "native_prompt is off"

    # 2. Interactive Claude Code check
    hook_event = payload.get("hook_event_name", "")
    if hook_event != "PreToolUse":
        return False, f"hook_event_name is {hook_event!r}, not PreToolUse"

    if not os.environ.get("CLAUDECODE"):
        return False, "CLAUDECODE env not set"

    if not os.environ.get("CLAUDE_PROJECT_DIR"):
        return False, "CLAUDE_PROJECT_DIR env not set"

    entrypoint = os.environ.get("CLAUDE_CODE_ENTRYPOINT", "")
    if not entrypoint:
        return False, "CLAUDE_CODE_ENTRYPOINT not set"
    if entrypoint.startswith("sdk"):
        return False, f"CLAUDE_CODE_ENTRYPOINT starts with sdk ({entrypoint})"

    tool_use_id = payload.get("tool_use_id", "")
    if not tool_use_id:
        return False, "no tool_use_id"

    # 3. Permission mode check
    perm_mode = payload.get("permission_mode", "")
    if perm_mode not in _PERMISSION_MODES:
        return False, f"permission_mode {perm_mode!r} not in allowlist"

    # 4. No subagent
    agent_id = payload.get("agent_id", "")
    if agent_id:
        return False, "subagent (agent_id set)"

    # 5. Reason code check
    if reason_code not in _REASON_ALLOWLIST:
        return False, f"reason_code {reason_code!r} not in allowlist"

    # 6. Safety checks
    if requires_dual:
        return False, "requires dual control"

    band = (risk or {}).get("band", "")
    if band == "critical":
        return False, "critical risk"

    if money_floor_hit:
        return False, "money floor hit"

    if canary_tainted:
        return False, "canary taint active"

    if semantic_tainted:
        return False, "untrusted content tried to instruct the agent"

    if governance_violations:
        return False, "governance violation"

    # 7. Environment check
    if canonical_environment(getattr(policy, "environment", None)) == "prod":
        return False, "environment is prod"

    return True, ""
