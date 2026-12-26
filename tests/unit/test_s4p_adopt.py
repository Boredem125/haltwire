"""`haltwire init --adopt-main`: what it changes, what it keeps, and when it refuses."""
import asyncio
import json

from click.testing import CliRunner

from sandbox.cli.connector_cmds import restore_cmd, status_cmd
from sandbox.connector import keyhome, presets, tripwire, trust, workspace
from sandbox.connector.classify import classify
from sandbox.connector.memory import DecisionMemory
from sandbox.connector.policy import load_policy, save_policy
from sandbox.connector.policy_versions import enforced_policy
from sandbox.connector.queue import EscalationQueue
from tests.unit.s4p_fixture import (  # noqa: F401
    FolderLayout, adopt, backup, git, init, key_home, machine, pair, record, refused, start,
    worktree_adopt, worktrees,
)


def test_uses_main_policy_and_sets_old_data_aside(pair):
    main, tree = pair
    old = workspace.resolve_session(tree)
    assert enforced_policy(old)[0].preset == "strict"
    sha = backup(old, "file", b"old version")
    DecisionMemory(old.remembered, "s").remember("tool", "pytest", trigger="shell")
    (old.done_dir / "yes.json").write_text('{"request_id": "yes", "decision": "approved"}')
    kept = {p.relative_to(old.base): p.read_bytes() for p in old.base.rglob("*")
            if p.is_file() and "audit" not in p.parts}

    out = adopt(tree)
    assert "Tests and builds are agreed once per session: no here, yes in the main project" in out and "LESS STRICT" in out
    assert not (tree / ".sandbox").exists() and not (tree / ".haltwire-preserving").exists()
    new = workspace.resolve_session(tree)
    assert new.external and new.policy_owner.root == main
    assert enforced_policy(new)[0].preset == "solo"
    assert keyhome.read_pins(new) == keyhome.read_pins(FolderLayout(main))
    # later changes of the main policy count here too
    save_policy(presets.build("team"), FolderLayout(main).policy_file)
    assert load_policy(new.policy_file).preset == "team"
    # no approval came along
    assert not new.remembered.exists() and EscalationQueue(new).get("yes") is None

    archive = key_home() / "automatic" / worktree_adopt.hashlib.sha256(
        f"set aside {kept[next(p for p in kept if p.name == 'workspace_id')].decode().strip()}".encode()
    ).hexdigest() / ".sandbox"
    assert str(archive) in out
    assert {name: (archive / name).read_bytes() for name in kept} == kept
    assert "main_policy_adoption" in "".join(p.read_text() for p in archive.glob("audit/*/records.jsonl"))
    assert "main_policy_adopted" in "".join(p.read_text() for p in new.audit_dir.glob("*/records.jsonl"))

    result = CliRunner().invoke(restore_cmd, ["file", str(tree)])
    assert result.exit_code == 0 and "Warning" not in result.output, result.output
    assert (tree / "file").read_bytes() == b"old version"
    (tree / "file").write_bytes(b"x")
    assert CliRunner().invoke(restore_cmd, ["file", str(tree), "--sha", sha]).exit_code == 0
    # a newer version in the new store wins
    backup(new, "file", b"newer version")
    assert CliRunner().invoke(restore_cmd, ["file", str(tree)]).exit_code == 0
    assert (tree / "file").read_bytes() == b"newer version"
    status = json.loads(CliRunner().invoke(status_cmd, [str(tree), "--json"]).output)
    assert status["policy_shared"] and status["frozen"] is False and not status["damaged_records"]
    assert set(status["freeze_roots"]) == {str(main), str(tree)}


def test_backups_from_before_the_worktree_was_registered(pair):
    _, tree = pair
    backup(FolderLayout(tree), "file", b"without a checkout id")
    adopt(tree)
    out = CliRunner().invoke(restore_cmd, ["file", str(tree)])
    assert out.exit_code == 0, out.output
    assert (tree / "file").read_bytes() == b"without a checkout id"


def test_old_backups_do_not_use_up_the_space_for_new_ones(pair, monkeypatch):
    from sandbox.connector import recorder

    _, tree = pair
    backup(FolderLayout(tree), "file", b"x" * 5000)
    adopt(tree)
    monkeypatch.setattr(recorder, "TOTAL_LIMIT", 4000)
    new = workspace.resolve_session(tree)
    backup(new, "other", b"y" * 100)
    assert not (new.state_dir / "backup_skipped.txt").exists()


def test_second_adoption_after_a_new_own_policy(pair):
    """The store of the first adoption is set aside too. Its approvals don't come back."""
    _, tree = pair
    adopt(tree)
    first = workspace.resolve_session(tree)
    backup(first, "file", b"from the first store")
    (first.done_dir / "yes.json").write_text("{}")
    (first.state_dir / "canary_taint.json").write_text("{}")
    init(tree, "--no-claude", "--no-mcp", "--no-canaries", "--preset", "strict")
    assert "former" not in record(tree)
    assert not workspace.resolve_session(tree).external
    adopt(tree)
    new = workspace.resolve_session(tree)
    assert new.external and not (new.done_dir / "yes.json").exists()
    assert (new.state_dir / "canary_taint.json").exists()
    assert CliRunner().invoke(restore_cmd, ["file", str(tree)]).exit_code == 0
    assert (tree / "file").read_bytes() == b"from the first store"


def test_restore_names_old_data_that_was_exchanged(pair):
    _, tree = pair
    backup(FolderLayout(tree), "file", b"old version")
    adopt(tree)
    archive = next(p for p in (key_home() / "automatic").glob("*/.sandbox") if worktrees.is_archive(p.parent.name))
    (archive / "workspace_id").write_text("b" * 32)
    warnings = []
    list(worktrees.restore_stores(workspace.resolve_session(tree), warnings.append))
    assert warnings


def test_restore_after_the_worktree_was_removed(pair):
    main, tree = pair
    (main / "file").write_bytes(b"main")
    adopt(tree)
    git(main, "worktree", "remove", "--force", tree)
    layout = workspace.resolve_session(main)
    warnings = []
    stores = [(m.base, stale) for m, stale in worktrees.restore_stores(layout, warnings.append)]
    assert len(stores) == 3 and [s for _, s in stores] == [False, True, True] and not warnings


def test_anything_but_the_word_changes_nothing(pair):
    for answer in ("cancel\n", "\n", "yes\n", ""):
        refused(pair[1], answer=answer)


def test_no_terminal(pair, monkeypatch):
    monkeypatch.setattr(trust, "interactive", lambda: False)
    refused(pair[1], "Only a person can agree")


def test_other_options(pair):
    for option in (["--preset", "solo"], ["--replace-policy"], ["--global"], ["--no-mcp"]):
        out = init(pair[1], "--adopt-main", *option, ok=False, answer="adopt\n")
        assert "can't be combined" in out and (pair[1] / ".sandbox").exists()


AGENT_COMMANDS = [
    "haltwire init --adopt-main", "sandbox init . --adopt-main", "haltwire --adopt-main init",
    "python -m sandbox.cli init --adopt-main", "echo adopt | haltwire init --adopt-main",
    "cmd /c haltwire init --adopt-main", "npx haltwire init --adopt-main",
]


def test_an_agent_cannot_run_it(pair):
    layout = FolderLayout(pair[1])
    for preset in presets.SUMMARY:
        for command in AGENT_COMMANDS:
            result = classify("Bash", {"command": command}, presets.build(preset), layout, cwd=str(layout.root))
            assert result.verdict == "deny", (preset, command, result.verdict, result.reason)


def test_an_agent_cannot_touch_data_that_waits(pair):
    layout = FolderLayout(pair[0])
    for name in (".haltwire-preserving/x/policy.json", ".haltwire-preserving"):
        for tool, args in (("Write", {"file_path": str(pair[1] / name), "content": ""}),
                           ("Bash", {"command": f"rm -rf {(pair[1] / name).as_posix()}"})):
            assert classify(tool, args, presets.build("solo"), layout, cwd=str(pair[1])).verdict == "deny"


def test_a_session_obeys_the_main_policy(pair):
    from sandbox.connector.sessions import pre_tool_use

    main, tree = pair
    adopt(tree)
    start(tree)

    def call(tool, **args):
        out = asyncio.run(pre_tool_use("codex", {
            "hook_event_name": "PreToolUse", "cwd": str(tree), "session_id": "session-1",
            "tool_name": tool, "tool_input": args}))
        return out["hookSpecificOutput"].get("permissionDecision")

    assert call("Read", file_path=str(tree / "a")) != "deny"
    assert call("Bash", command="haltwire init --adopt-main") == "deny"
    tripwire.quarantine(FolderLayout(main), "s", {"kind": "test"})
    assert call("Read", file_path=str(tree / "a")) == "deny" or call("Bash", command="ls") == "deny"


def test_the_old_data_is_no_project_of_its_own(pair):
    from sandbox.connector import open_questions

    main, tree = pair
    adopt(tree)
    listed = {p.root: p for p in open_questions.projects()[0]}
    assert set(listed) == {main, tree} and not any(p.fault or p.gone for p in listed.values())
    assert listed[tree].base == workspace.resolve_session(tree).base


def test_review_restored_workspace_gets_a_new_archive(pair, tmp_path):
    import shutil

    _, tree = pair
    local = FolderLayout(tree)
    backup(local, "file", b"one")
    shutil.copytree(local.base, tmp_path / "saved")
    sha = backup(local, "file", b"two")
    adopt(tree)
    archives = key_home() / "automatic"
    first = next(p for p in archives.iterdir() if worktrees.is_archive(p.name))
    index = first / ".sandbox/originals/index.jsonl"
    before = index.read_bytes()
    shutil.copytree(tmp_path / "saved", local.base)
    init(tree, "--no-claude", "--no-mcp", "--no-canaries")
    adopt(tree)
    assert index.read_bytes() == before
    assert CliRunner().invoke(restore_cmd, ["file", str(tree), "--sha", sha]).exit_code == 0
    assert (tree / "file").read_bytes() == b"two"


def test_review_verify_bytes_before_removal(pair, monkeypatch):
    import os
    import pytest

    _, tree = pair
    note = tree / ".sandbox/state/note"
    note.write_bytes(b"old")
    rename = worktree_adopt._rename
    copy = worktree_adopt._copy

    def changed(source, target):
        if source.name == ".sandbox":
            stamp = note.stat().st_mtime_ns
            note.write_bytes(b"new")
            os.utime(note, ns=(stamp, stamp))
        rename(source, target)

    def full(source, target):
        if source.name == "note" and source.read_bytes() == b"new":
            raise OSError("full")
        copy(source, target)

    with monkeypatch.context() as patch:
        patch.setattr(worktree_adopt, "_rename", changed)
        patch.setattr(worktree_adopt, "_copy", full)
        with pytest.raises(OSError, match="full"):
            worktree_adopt.switch(worktree_adopt.look(tree))
    name = record(tree)["adopting"]
    assert (tree / ".haltwire-preserving" / name / "state/note").read_bytes() == b"new"
    adopt(tree)
    assert (key_home() / "automatic" / name / ".sandbox/state/note").read_bytes() == b"new"
