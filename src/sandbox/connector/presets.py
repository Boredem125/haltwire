"""The policy templates behind ``haltwire init --preset`` (0.1.9).

A template only fills in a new policy.json. After that the file is the policy: it can be
tuned, versioned and compared like any other, and nothing reads the template again.

No template can switch off decoys, secret-leak checks, look-alike package checks, the
protection of hook files or the audit log. Those are not policy settings.
"""
from __future__ import annotations

from sandbox.connector.policy import FolderPolicy, default_policy

DEFAULT = "solo"

SUMMARY = {
    "solo": "one developer: reads, local git and new files run quietly; tests and builds ask once "
            "per session; installs, network, deletes and databases always ask",
    "team": "solo, plus two different reviewers for database changes and deployments; every answer "
            "is given in `haltwire watch` and signed",
    "strict": "only reading runs quietly; every other command, web page and MCP call asks in "
              "`haltwire watch`",
}


def build(name: str) -> FolderPolicy:
    """A new policy for the template *name*."""
    if name not in SUMMARY:
        raise ValueError(f"unknown template {name!r}; choose one of {', '.join(SUMMARY)}")
    policy = default_policy()
    policy.preset = name
    if name == "strict":
        policy.shell.quiet = ["inspect"]
        policy.native_prompt = False
        return policy
    policy.shell.quiet = ["inspect", "git_local", "files"]
    policy.shell.session_tools = True
    # An answer in the Claude window is not signed, so a team does not use it.
    policy.native_prompt = name == "solo"
    if name == "team":
        policy.dual_control = ["database_change", "deploy"]
    return policy
