"""The difference between two folder policies in plain words, for a person who has to decide."""
from __future__ import annotations

import json
from typing import Any

from sandbox.connector.policy_versions import loosened_fields

VERDICTS = {"allow": "allowed", "observe": "allowed and logged", "escalate": "a person is asked",
            "deny": "refused"}
LABELS = {
    "preset": "Template", "native_prompt": "Questions appear in the agent's own window",
    "environment": "Environment", "auto_allow": "Skip the agent's own permission questions",
    "deny_tools": "Tools that are refused", "dual_control": "Actions that need two reviewers",
    "unknown_tool_action": "Unknown tools", "escalation_timeout_seconds": "Seconds to wait for an answer",
    "triggers.shell": "Shell commands", "triggers.write_outside": "Writing outside the project",
    "triggers.network": "Network access", "triggers.read_outside": "Reading outside the project",
    "shell.allow_patterns": "Shell commands that need no question",
    "shell.deny_patterns": "Shell commands that are refused",
    "shell.allow_runners": "Programs that may run project code without a question",
    "shell.quiet": "Groups of harmless commands without a question",
    "shell.session_tools": "Tests and builds are agreed once per session",
    "shell.blocklist_action": "Dangerous shell commands",
    "read.allow_prefixes": "Outside folders that may be read", "read.deny_globs": "Files that may not be read",
    "write.allow_prefixes": "Outside folders that may be written",
    "write.deny_globs": "Files that may not be written",
    "network.allow_hosts": "Websites that need no question", "network.allow_search": "Web search needs no question",
    "network.allow_mcp_servers": "MCP servers that need no question",
    "output.scrub_secrets": "Secrets are removed from output", "audit.log_allowed": "Allowed calls are logged",
    "semantic.enabled": "Tool output is checked for hidden instructions",
    "semantic.governance_policy": "Governance policy file",
    "semantic.trusted_files": "Files that are not checked for hidden instructions",
    "limits.enabled": "Limits on the number of calls", "alerts.enabled": "Alerts",
    "governance.money_floor": "Payments always need a person",
    "keys.enrol": "How a new reviewer is added", "intent.enabled": "AI check of the agent's intent",
}
LOOSER = "LESS STRICT, or can't be compared"


def printable(text: str) -> str:
    """One line. A policy or path must not send control characters to the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def _value(value: Any) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value in (None, "", [], {}):
        return "none"
    if isinstance(value, str):
        return VERDICTS.get(value, value)
    return json.dumps(value, ensure_ascii=False)


def _items(values: list) -> str:
    return ", ".join(v if isinstance(v, str) else json.dumps(v, ensure_ascii=False) for v in values)


def _line(field: str, old: Any, new: Any) -> str:
    label = LABELS.get(field, f"Setting {field}")
    if isinstance(old, list) and isinstance(new, list):
        parts = []
        if added := [v for v in new if v not in old]:
            parts.append("the main project adds " + _items(added))
        if gone := [v for v in old if v not in new]:
            parts.append("the main project doesn't have " + _items(gone))
        return f"{label}: {'; '.join(parts) or 'different order'}"
    return f"{label}: {_value(old)} here, {_value(new)} in the main project"


def looser(old: dict, new: dict) -> set[str]:
    """Settings that get less strict, or changed without a stricter direction. Not the template's name."""
    return set(loosened_fields(old, new)) - {"preset"}


def difference(old: dict, new: dict) -> list[str]:
    """One line for each setting that changes when *new* replaces *old*, the looser ones first."""
    loose = looser(old, new)
    lines: list[tuple[bool, str]] = []

    def walk(a: Any, b: Any, field: str) -> None:
        if isinstance(a, dict) and isinstance(b, dict):
            for key in sorted(set(a) | set(b)):
                walk(a.get(key), b.get(key), f"{field}.{key}" if field else key)
        elif a != b:
            text = printable(_line(field, a, b))
            lines.append((field not in loose, text + (f"  ({LOOSER})" if field in loose else "")))

    walk(old, new, "")
    return [text for _, text in sorted(lines, key=lambda item: item[0])]
