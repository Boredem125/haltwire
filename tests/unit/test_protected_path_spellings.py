"""A protected file must be protected under every spelling Windows accepts for it.

Found in a review on 2026-12-20: up to 0.1.6 `.agents./hooks.json` and
`.gemini./settings.json` could be written, which switches haltwire off for that agent.
"""
from __future__ import annotations

import asyncio
import sys

import pytest

from sandbox.connector.classify import _match_deny_glob
from sandbox.connector.google_adapter import _touches_guard
from sandbox.connector.hook_eval import pre_tool_use
from sandbox.connector.install import init
from sandbox.connector.layout import FolderLayout

PROTECTED = [".claude/settings.local.json", ".claude/settings.json", ".agents/hooks.json",
             ".gemini/settings.json", ".codex/hooks.json", ".sandbox/policy.json"]


@pytest.fixture
def layout(tmp_path):
    init(tmp_path, claude=False, mcp=False)
    return FolderLayout(tmp_path)


def _spellings(path):
    a, b = path.split("/")
    return [path, f"{a}./{b}", f"{a} /{b}", f"{a}.../{b}", f"{a}/{b}.", f"{a}/{b} ", f"{a}/{b}::$DATA",
            f"{a}::$INDEX_ALLOCATION/{b}", f"{a}/./{b}", f"{a}/x/../{b}", f"src/../{a}./{b}",
            f"{a.upper()}/{b}", f"{a}\\{b}"]


@pytest.mark.parametrize("path", PROTECTED)
@pytest.mark.parametrize("tool", ["Write", "Edit"])
def test_every_spelling_is_denied(layout, path, tool):
    for spelling in _spellings(path):
        for target in (spelling, f"{layout.root}/{spelling}"):
            out = asyncio.run(pre_tool_use({
                "hook_event_name": "PreToolUse", "tool_name": tool, "cwd": str(layout.root),
                "session_id": "a", "tool_input": {
                    "file_path": target, "content": "{}", "old_string": "a", "new_string": "b"},
            }, layout))["hookSpecificOutput"]
            assert out.get("permissionDecision") == "deny", target


@pytest.mark.parametrize("path", ["src/agents/hooks.py", "docs/gemini.md", "codex.txt", ".agentsrc",
                                  "my.codex/x", ".env.example"])
def test_similar_names_are_not_affected(layout, path):
    out = asyncio.run(pre_tool_use({
        "hook_event_name": "PreToolUse", "tool_name": "Write", "cwd": str(layout.root),
        "session_id": "a", "tool_input": {"file_path": path, "content": "x"}}, layout))
    assert out["hookSpecificOutput"].get("permissionDecision") != "deny", path


def test_the_antigravity_guard_sees_through_the_spelling():
    for path in (".agents./hooks.json", ".gemini /settings.json", ".codex::$INDEX_ALLOCATION/hooks.json"):
        assert _touches_guard({"tool_name": "Write", "tool_input": {"file_path": path}}), path


@pytest.mark.skipif(sys.platform != "win32", reason="Windows file names")
@pytest.mark.parametrize("target", ["secrets/a.txt", "secrets./a.txt", "Secrets /a.txt", "secrets/a.txt.",
                                    "conf/prod.yml::$DATA"])
def test_a_users_own_deny_globs_hold_for_every_spelling(layout, target):
    globs = ["other/**", "secrets/**", "conf/*.yml"]
    assert _match_deny_glob(target, layout, globs, str(layout.root)) in globs[1:]


def test_deny_globs_still_match_only_what_they_name(layout):
    assert _match_deny_glob("src/a.py", layout, ["secrets/**", "*.pem"], str(layout.root)) is None
    assert _match_deny_glob("deep/key.pem", layout, ["secrets/**", "*.pem"], str(layout.root)) == "*.pem"
