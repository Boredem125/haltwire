"""The agent's file tools must not read haltwire's private runtime data."""
from __future__ import annotations

import sys

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import restore_cmd
from sandbox.connector.classify import classify
from sandbox.connector.hook_eval import _snapshot_write_targets
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import default_policy


@pytest.fixture
def layout(tmp_path):
    folder = FolderLayout(tmp_path)
    folder.ensure_dirs()
    return folder


def check_private(layout, tool, **args):
    result = classify(tool, args, default_policy(), layout)
    assert (result.verdict, result.reason_code) == ("deny", "SANDBOX_PROTECT")


@pytest.mark.parametrize("target", [
    "originals/ab/blob", "changes/0001.txt", "escalations/pending/request.json",
    "escalations/out/output", "audit/session/records.jsonl", "logs/activity.log",
    "state/remembered.json", "state/task.txt", "tmp/queue.json",
])
def test_private_even_without_read_rules(layout, target):
    path = f".sandbox/{target}"
    check_private(layout, "Read", file_path=path)
    check_private(layout, "Grep", path=path, pattern="sample")
    check_private(layout, "Glob", pattern=path)


def test_snapshot_private_and_human_restore_still_works(layout):
    source = layout.root / ".env"
    source.write_bytes(b"sample\n")
    snapshot, = _snapshot_write_targets(
        {"tool_name": "Write", "tool_input": {"file_path": ".env"}}, layout
    )
    blob = layout.originals_dir / snapshot["original_hash"]
    policy = default_policy()
    policy.read.deny_globs = [".env"]
    result = classify("Read", {"file_path": str(blob)}, policy, layout)
    assert result.verdict == "deny"
    source.write_bytes(b"changed\n")
    restored = CliRunner().invoke(restore_cmd, [".env", str(layout.root)])
    assert restored.exit_code == 0, restored.output
    assert source.read_bytes() == b"sample\n"


@pytest.mark.parametrize("path", [
    r".SANDBOX. \Originals.\ab\blob::$DATA", r"SANDBO~1\ORIGIN~1\ab\blob",
    r".sandbox\CHANGES \note.txt", ".sandbox/other/../logs/activity.log",
])
def test_private_spellings(layout, path):
    check_private(layout, "Read", file_path=path)


def test_link_to_runtime_directory(layout):
    link = layout.root / "notes"
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(layout.changes_dir), str(link))
    else:
        link.symlink_to(layout.changes_dir, target_is_directory=True)
    (layout.changes_dir / "edit.txt").write_bytes(b"diff")
    check_private(layout, "Read", file_path="notes/edit.txt")
    check_private(layout, "Grep", path="notes", pattern="sample")
    check_private(layout, "Glob", path="notes", pattern="*.txt")
    check_private(layout, "Glob", pattern="notes/*.txt")
    check_private(layout, "Grep", glob="notes/*.txt", pattern="sample")


def test_public_policy_is_still_readable(layout):
    assert classify("Read", {"file_path": ".sandbox/policy.json"}, default_policy(), layout).verdict == "allow"
