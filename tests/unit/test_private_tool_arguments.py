import sys

import pytest

from sandbox.connector.classify import classify
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import default_policy


@pytest.fixture
def layout(tmp_path):
    layout = FolderLayout(tmp_path)
    layout.ensure_dirs()
    return layout


def decision(layout, tool, args, cwd=None):
    policy = default_policy()
    assert not policy.read.deny_globs
    policy.network.allow_mcp_servers = ["notes"]
    return classify(tool, args, policy, layout, cwd=cwd)


@pytest.mark.parametrize(("name", "args"), [
    ("NotebookRead", {"notebook_path": ".sandbox/originals/ab/cd"}),
    ("LS", {"path": ".sandbox/changes"}),
    ("LS", {"path": "D://project/.sandbox/changes/log.txt"}),
    ("LSP", {"filePath": ".sandbox/logs/activity.log"}),
    ("SendUserFile", {"files": [".sandbox/audit/session/records.jsonl"]}),
    ("Custom", {"data": [{"items": ["ok", ".sandbox/escalations/out/1"]}]}),
    ("mcp__notes__open", {"entry": {"location": r".SANDBOX.\STATE \task.txt::$DATA"}}),
    ("mcp__other__read", {"args": [r"SANDBO~1\ORIGIN~1\ab\blob"]}),
    ("mcp__sandbox__request_path_access", {"path": ".sandbox/tmp/request"}),
])
def test_private_tool_paths(layout, name, args):
    result = decision(layout, name, args)
    assert (result.verdict, result.reason_code) == ("deny", "SANDBOX_PROTECT")


def test_resolve_nested_paths(layout):
    (layout.root / "src").mkdir()
    target = layout.changes_dir / "a b.txt"
    target.write_text("sample", encoding="utf-8")
    for path in (str(target), target.as_uri(), "../.sandbox/changes/a b.txt"):
        assert decision(layout, "LSP", {"params": {"uri": path}}, str(layout.root / "src")).verdict == "deny"


def test_private_tool_directory_link(layout):
    link = layout.root / "alias"
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(layout.originals_dir), str(link))
    else:
        link.symlink_to(layout.originals_dir, target_is_directory=True)
    assert decision(layout, "Custom", {"data": ["alias/ab/cd"]}).verdict == "deny"


@pytest.mark.parametrize("text", [
    "Please explain .sandbox/changes/a.txt to me",
    "Please read .sandbox/originals/ab/cd",
    "This mentions .sandbox/changes and .sandbox/state/task.txt.",
    "Please explain .sandbox/changes/a.txt\nThanks",
    "docs/guide.md", ".sandbox/policy.json",
])
def test_mentions_are_not_paths(layout, text):
    assert decision(layout, "mcp__notes__save", {"message": text}).verdict == "allow"


def test_absolute_mention_is_text(layout):
    file = layout.logs_dir / "activity.log"
    file.write_bytes(b"sample")
    args = {"message": f"Please explain {file} to me."}
    assert decision(layout, "mcp__notes__save", args).verdict == "allow"


def test_full_tool_hook(layout):
    import asyncio
    from sandbox.connector.hook_eval import pre_tool_use
    from sandbox.connector.policy import save_policy

    save_policy(default_policy(), layout.policy_file)
    for name in ("NotebookRead", "LS", "LSP", "SendUserFile", "Unknown", "mcp__notes__open"):
        payload = {"tool_name": name, "tool_input": {"path": ".sandbox/originals/ab/cd"}}
        verdict = asyncio.run(pre_tool_use(payload, layout))["hookSpecificOutput"]
        assert verdict["permissionDecision"] == "deny"
        assert "SANDBOX_PROTECT" in verdict["permissionDecisionReason"]


def test_windows_spelling_and_filename_with_spaces(layout):
    path = r".sandbox. \changes\file with spaces.txt"
    assert decision(layout, "SendUserFile", {"files": [path]}).verdict == "deny"
