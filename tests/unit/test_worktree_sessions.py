"""Integration tests use Git only to construct disposable repositories."""
import asyncio
import json
import multiprocessing
import os
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import init_cmd, restore_cmd, status_cmd, unfreeze_cmd
from sandbox.connector import approval, hook_eval, keyhome, presets, tripwire, workspace
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import save_policy
from sandbox.connector.policy_versions import enforced_policy
from sandbox.connector.queue import EscalationQueue


def git(root, *args, data=None):
    return subprocess.run(["git", "-c", "core.hooksPath=NUL" if os.name == "nt" else "core.hooksPath=/dev/null",
                           "-C", str(root), *map(str, args)], input=data, capture_output=True,
                          check=True, timeout=20).stdout


def repo(root):
    root.mkdir()
    git(root, "init", "-q")
    git(root, "fast-import", "--quiet", data=(
        b"commit refs/heads/main\ncommitter Test <t@local> 1000000000 +0000\ndata 4\ntest\n\n"
        b"done\n"))
    git(root, "symbolic-ref", "HEAD", "refs/heads/main")
    return root


def add(main, name):
    path = main.parent / name
    git(main, "worktree", "add", "--detach", path, "HEAD")
    return path


@pytest.fixture
def family(tmp_path):
    main = repo(tmp_path / "main")
    return main, add(main, "left"), add(main, "right")


def init(root):
    with patch("sandbox.connector.install._resolve_shells", return_value={}):
        out = CliRunner().invoke(init_cmd, [str(root), "--no-claude", "--no-mcp", "--no-canaries"])
    assert out.exit_code == 0, out.output


def start(root, sid="parent", source="startup"):
    from sandbox.connector.sessions import resolve_event
    return resolve_event("codex", {"hook_event_name": "SessionStart", "source": source,
                                    "cwd": str(root), "session_id": sid})


def put(lo, name, data):
    p = lo.root / name
    p.write_bytes(data)
    event = {"tool_name": "Write", "tool_input": {"file_path": str(p)}, "cwd": str(lo.root)}
    if lo.pin:
        event["session_id"] = lo.pin["session"]
    hook_eval._snapshot_write_targets(event, lo)
    p.write_bytes(b"after")
    asyncio.run(hook_eval.post_tool_use(event, lo))


def submit(lo):
    return EscalationQueue(lo).submit({"request_id": "same", "root": str(lo.root),
        "kind": "tool_call", "tool_name": "mcp__files__open", "command": "read", "fingerprint": "fp"})


def approve(lo):
    return asyncio.run(approval.approve(lo, "same", "reviewer"))["status"]


def test_shared_policy_private_data_and_restore(family):
    main, left, right = family
    m = workspace.resolve_session(main)
    keyhome.write_pin(m, "bob", "11" * 32)
    with patch("subprocess.run", side_effect=AssertionError("resolver invoked a program")):
        a, b = workspace.resolve_session(left), workspace.resolve_session(right)
    assert a.policy_file == b.policy_file == m.policy_file
    assert keyhome.read_pins(a) == keyhome.read_pins(m)
    for attr in ("session_file", "state_dir", "remembered", "audit_dir", "changes_dir",
                 "originals_dir", "pending_dir", "done_dir"):
        assert len({getattr(lo, attr) for lo in (m, a, b)}) == 3
    save_policy(presets.build("strict"), m.policy_file)
    assert enforced_policy(a)[0].preset == "strict"
    put(a, "file", b"left")
    put(b, "file", b"right")
    runner = CliRunner()
    assert runner.invoke(restore_cmd, ["file", str(left)]).exit_code == 0
    assert (left / "file").read_bytes() == b"left" and (right / "file").read_bytes() == b"after"
    assert runner.invoke(restore_cmd, [str(right / "file"), str(left)]).exit_code
    assert list(a.changes_dir.glob("*.txt")) and list(b.changes_dir.glob("*.txt"))
    assert not (left / ".sandbox").exists()


def test_unknown_main_adoption_preserves_state(family):
    main, left, _ = family
    a = start(left)
    assert workspace.existing(main) is None
    assert enforced_policy(a)[0].preset == "solo"
    put(a, "file", b"original")
    submit(a)
    tripwire.quarantine(a, "s", {"kind": "test"})
    m = workspace.resolve_session(main)
    p = presets.build("solo")
    p.auto_allow = True
    save_policy(p, m.policy_file)
    from sandbox.connector.sessions import resolve_event
    continued = resolve_event("codex", {"hook_event_name": "PreToolUse", "cwd": str(left),
                                         "session_id": "parent"})
    assert not enforced_policy(continued)[0].auto_allow
    joined = start(left, "next")
    assert joined.policy_file == m.policy_file and joined.base == a.base
    assert tripwire.is_quarantined(m) and tripwire.is_quarantined(joined)
    assert EscalationQueue(joined).get("same")
    assert (joined.originals_dir / "index.jsonl").exists() and list(joined.audit_dir.rglob("records.jsonl"))


def test_reviewed_local_keeps_policy_but_shares_freeze(family):
    main, left, right = family
    init(main)
    m = workspace.resolve_session(main)
    b = workspace.resolve_session(right)
    assert b.policy_file == m.policy_file and keyhome.read_pins(b) == keyhome.read_pins(m)
    local = FolderLayout(left)
    local.ensure_dirs()
    save_policy(presets.build("strict"), local.policy_file)
    before = list(local.base.rglob("*"))
    with pytest.raises(workspace.WorkspaceError, match="haltwire init"):
        workspace.resolve_session(left)
    assert list(local.base.rglob("*")) == before
    with patch("sandbox.connector.trust.interactive", return_value=True):
        out = CliRunner().invoke(init_cmd, [str(left), "--no-claude", "--no-mcp", "--no-canaries"], input="keep\n")
    assert out.exit_code == 0, out.output
    a = workspace.resolve_session(left)
    assert a.policy_file == local.policy_file and enforced_policy(a)[0].preset == "strict"
    assert keyhome.workspace_key_dir(a) != keyhome.workspace_key_dir(m)
    tripwire.quarantine(a, "s", {"kind": "test"})
    assert all(tripwire.is_quarantined(x) for x in (m, b, a))
    runner = CliRunner()
    status = runner.invoke(status_cmd, [str(left), "--json"])
    info = json.loads(status.output)
    assert info["policy_shared"] is False and set(info["freeze_roots"]) == set(map(str, family))
    assert "own reviewed policy" in runner.invoke(status_cmd, [str(left)]).output.lower()
    args = [str(main), "--reviewer", approval.default_reviewer()]
    assert runner.invoke(unfreeze_cmd, args, input="n\n").exit_code
    assert tripwire.is_quarantined(b)
    cleared = runner.invoke(unfreeze_cmd, args, input="y\n")
    assert cleared.exit_code == 0 and all(str(p) in cleared.output for p in family), cleared.output
    assert not any(tripwire.is_quarantined(x) for x in (m, b, a))
    tripwire.quarantine(m, "s", {"kind": "test"})
    assert tripwire.is_quarantined(a)


@pytest.mark.parametrize("fault", ["copied", "gitdir", "commondir", "stale", "redirected", "symlink"])
def test_invalid_links(family, fault):
    main, left, right = family
    workspace.resolve_session(main)
    admin = main / ".git/worktrees/left"
    if fault == "copied":
        (left / ".git").unlink()
        shutil.copyfile(right / ".git", left / ".git")
    elif fault == "gitdir":
        (admin / "gitdir").write_text(str(right / ".git"))
    elif fault == "commondir":
        (admin / "commondir").write_text(str(right))
    elif fault == "stale":
        (admin / "gitdir").unlink()
    elif fault == "symlink":
        (admin / "gitdir").rename(admin / "real")
        try:
            (admin / "gitdir").symlink_to(admin / "real")
        except OSError:
            pytest.skip("cannot create symlinks")
    else:
        dest = admin.with_name("moved")
        admin.rename(dest)
        if sys.platform == "win32":
            import _winapi
            _winapi.CreateJunction(str(dest), str(admin))
        else:
            admin.symlink_to(dest, target_is_directory=True)
    with pytest.raises(workspace.WorkspaceError, match="(?i)worktree|git"):
        workspace.resolve_session(left)


def test_repository_kinds(tmp_path):
    main = repo(tmp_path / "main")
    m = workspace.resolve_session(main)
    nested = repo(main / "nested")
    git(main, "clone", "--shared", main, tmp_path / "shared")
    git(main, "clone", "--bare", main, tmp_path / "bare")
    git(main, "-c", "protocol.file.allow=always", "submodule", "add", tmp_path / "shared", "sub")
    for path in (nested, tmp_path / "shared", tmp_path / "bare", main / "sub"):
        lo = workspace.resolve_session(path)
        assert lo.root == path and lo.policy_file != m.policy_file


@pytest.mark.parametrize("action", ["move", "remove", "prune"])
def test_stale_worktree_and_reuse(family, action):
    main, left, _ = family
    m = workspace.resolve_session(main)
    a = workspace.resolve_session(left)
    submit(a)
    if action == "move":
        git(main, "worktree", "move", left, left.with_name("moved"))
    elif action == "remove":
        git(main, "worktree", "remove", left)
    else:
        shutil.rmtree(left)
        git(main, "worktree", "prune", "--expire", "now")
    assert approve(a) == "refused"
    assert not left.exists()
    assert workspace.resolve_session(main).base == m.base
    add(main, "left")
    new = workspace.resolve_session(left)
    assert new.base != a.base and EscalationQueue(new).get("same") is None
    assert approve(a) == "refused"


def test_managed_main_never_becomes_solo(family):
    main, left, _ = family
    m = workspace.resolve_session(main)
    (m.state_dir / "sync").mkdir()
    (m.state_dir / "sync/managed").touch()
    a = workspace.resolve_session(left)
    from sandbox.connector.sync.state import is_managed, is_locked
    assert is_managed(a) and is_locked(a)
    assert approve_after_submit(a) == "managed_refused"
    m.policy_file.unlink()
    with pytest.raises(workspace.WorkspaceError):
        workspace.resolve_session(left)


def approve_after_submit(lo):
    submit(lo)
    return approve(lo)


def _sibling(path, barrier, result):
    lo = start(path, path.name)
    submit(lo)
    barrier.wait(timeout=30)
    outcome = approve(lo)
    barrier.wait(timeout=30)
    tripwire.quarantine(lo, "s", {"kind": path.name})
    result.put((outcome, str(lo.done_dir), str(lo.policy_file)))


def test_sibling_processes(family):
    main, left, right = family
    m = workspace.resolve_session(main)
    ctx = multiprocessing.get_context("spawn")
    results, barrier = ctx.Queue(), ctx.Barrier(2)
    jobs = [ctx.Process(target=_sibling, args=(p, barrier, results)) for p in (left, right)]
    for job in jobs:
        job.start()
    for job in jobs:
        job.join(45)
        assert job.exitcode == 0
    rows = [results.get(timeout=5) for _ in jobs]
    assert len({r[1] for r in rows}) == 2
    assert all(r[0] == "executed" and r[2] == str(m.policy_file) for r in rows)
    assert tripwire.is_quarantined(m)
    for path in (left, right):
        lo = workspace.existing(path)
        assert EscalationQueue(lo).get("same")["root"] == str(path)
        payload = {"tool_name": "Write", "tool_input": {"file_path": str(path / "f")}, "cwd": str(path)}
        assert asyncio.run(hook_eval.pre_tool_use(payload, lo))["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_without_git_marker_cannot_drop_inherited_policy(family):
    main, left, _ = family
    workspace.resolve_session(main)
    a = workspace.resolve_session(left)
    (left / ".git").unlink()
    with pytest.raises(workspace.WorkspaceError, match="(?i)worktree"):
        workspace.resolve_session(left)
    with pytest.raises(workspace.WorkspaceError):
        workspace.validate_external(a)


def test_forged_pair_does_not_enroll_a_main(tmp_path):
    # Both pointers match. This is not a Git main repository.
    root, fake = tmp_path / "forged", tmp_path / "fake"
    root.mkdir()
    admin = fake / ".git/worktrees/tree"
    admin.mkdir(parents=True)
    (root / ".git").write_text("gitdir: " + str(admin))
    (admin / "commondir").write_text("../..")
    (admin / "gitdir").write_text(str(root / ".git"))
    with pytest.raises(workspace.WorkspaceError, match="(?i)worktree"):
        workspace.resolve_session(root)
    assert workspace.existing(fake) is None


def test_frozen_group_stops_existing_request(family):
    main, left, right = family
    workspace.resolve_session(main)
    a, b = start(left), start(right, "sibling")
    submit(a)
    tripwire.quarantine(b, "s", {"kind": "test"})
    assert approve(a) == "refused"
    assert not list(a.done_dir.glob("*.json"))


def test_nested_checkout_and_hardlink_restore(family):
    main, left, _ = family
    m = workspace.resolve_session(main)
    a = workspace.resolve_session(left)
    put(a, "file", b"left")
    p = left / "file"
    p.unlink()
    target = main / "target"
    target.write_bytes(b"main")
    p.hardlink_to(target)
    runner = CliRunner()
    assert runner.invoke(restore_cmd, ["file", str(left)]).exit_code
    assert target.read_bytes() == b"main"
    put(m, "file", b"before")
    sha = next(p for p in m.originals_dir.glob("??/*") if len(p.name) == 62)
    nested = add(main, "main/other")
    result = runner.invoke(restore_cmd, ["other/target", str(main), "--sha", sha.parent.name + sha.name])
    assert result.exit_code and not (nested / "target").exists()


def test_shared_key_does_not_replay_grants(family):
    from sandbox.connector.sessions import pre_tool_use
    main, left, right = family
    m = workspace.resolve_session(main)
    policy = presets.build("solo")
    policy.native_prompt = False
    policy.triggers.network = "escalate"
    save_policy(policy, m.policy_file)
    a, b = start(left), start(right, "sibling")

    def call(root, sid):
        event = {"tool_name": "mcp__docs__list", "tool_input": {}, "session_id": sid,
                 "cwd": str(root), "hook_event_name": "PreToolUse"}
        return asyncio.run(pre_tool_use("codex", event))["hookSpecificOutput"]["permissionDecision"]

    assert call(left, "parent") == "deny"
    rec, = EscalationQueue(a).list_pending()
    rid = rec["request_id"]
    assert asyncio.run(approval.approve(workspace.existing(left), rid, "bob"))["status"] == "executed"
    shutil.copyfile(a.done_dir / f"{rid}.json", b.done_dir / f"{rid}.json")
    assert call(right, "sibling") == "deny"
    start(left, "second")
    assert call(left, "second") == "deny"
    assert call(left, "parent") == "allow"
    assert call(left, "parent") == "deny"
    assert list(a.audit_dir.rglob("records.jsonl")) and list(b.audit_dir.rglob("records.jsonl"))


def test_group_reviewer_can_pin_and_clear_automatic_freeze(family):
    from sandbox.cli.keys_cmds import keys_pin
    main, left, right = family
    m = workspace.resolve_session(main)
    a = workspace.resolve_session(left)
    b = workspace.resolve_session(right)
    tripwire.quarantine(a, "audit", {"kind": "test"})
    runner = CliRunner()
    pinned = runner.invoke(keys_pin, ["kim", "--path", str(right)])
    assert pinned.exit_code == 0, pinned.output
    assert keyhome.get_pinned_key(m, "kim") == keyhome.get_pinned_key(a, "kim")
    cleared = runner.invoke(unfreeze_cmd, [str(right), "--reviewer", "kim"], input="yes\n")
    assert cleared.exit_code == 0, cleared.output
    assert not any(tripwire.is_quarantined(x) for x in (m, a, b))


def test_no_fallback_after_main_data_loss(family):
    main, left, _ = family
    m = workspace.resolve_session(main)
    a = workspace.resolve_session(left)
    m.base.parent.rename(m.base.parent.with_name("offline"))
    with pytest.raises(workspace.WorkspaceError):
        workspace.resolve_session(left)
    with pytest.raises(workspace.WorkspaceError):
        workspace.validate_external(a)


def test_moved_tree_cannot_silently_adopt_main(family):
    main, left, _ = family
    workspace.resolve_session(main)
    workspace.resolve_session(left)
    moved = left.with_name("new")
    git(main, "worktree", "move", left, moved)
    with pytest.raises(workspace.WorkspaceError, match="(?i)moved"):
        workspace.resolve_session(moved)


def test_untrusted_worktree_never_reads_project_runtime(family):
    main, left, _ = family
    workspace.resolve_session(main)
    local = FolderLayout(left)
    local.ensure_dirs()
    local.session_file.write_bytes(b"invalid")
    local.policy_file.write_bytes(b"invalid")
    with pytest.raises(workspace.WorkspaceError, match="haltwire init"):
        start(left)
    assert local.session_file.read_bytes() == b"invalid"
    assert not (keyhome.key_home_root() / "sessions").exists()


def test_late_replacement_of_target_before_restore(family):
    main, left, right = family
    workspace.resolve_session(main)
    a = workspace.resolve_session(left)
    put(a, "file", b"old")
    root = a.root
    original = Path.read_bytes

    def replace_after_read(p):
        data = original(p)
        if p.is_relative_to(a.originals_dir) and p.name != "index.jsonl":
            git(main, "worktree", "remove", "--force", left)
            add(main, "left")
        return data

    with patch.object(Path, "read_bytes", replace_after_read):
        result = CliRunner().invoke(restore_cmd, ["file", str(root)])
    assert result.exit_code and not (left / "file").exists(), result.output


def test_managed_registration_blocks_solo_when_data_is_missing(family):
    main, left, _ = family
    init(main)
    m = workspace.resolve_session(main)
    (keyhome.workspace_key_dir(m) / "managed").touch()
    m.base.rename(main / "offline")
    for path in (left, main):
        with pytest.raises(workspace.WorkspaceError, match="(?i)managed"):
            workspace.resolve_session(path)


def test_changed_owner_and_redirected_root_refused(family):
    main, left, _ = family
    workspace.resolve_session(main)
    with patch("sandbox.connector.worktrees._owned", return_value=False):
        with pytest.raises(workspace.WorkspaceError, match="owner"):
            workspace.resolve_session(left)


def test_group_change_during_confirmation_does_not_clear(family):
    main, left, right = family
    init(main)
    a = workspace.resolve_session(left)
    tripwire.quarantine(a, "s", {"kind": "test"})

    def confirm(*args, **kwargs):
        workspace.resolve_session(right)
        return True

    with patch("click.confirm", confirm):
        cmd = CliRunner().invoke(unfreeze_cmd, [str(main), "--reviewer", approval.default_reviewer()])
    assert cmd.exit_code != 0 and "changed" in cmd.output
    assert tripwire.is_quarantined(workspace.existing(main))


def test_real_git_worktree_policy_and_log_separation(family):
    from sandbox.connector.sessions import pre_tool_use
    main, left, right = family
    m = workspace.resolve_session(main)
    a, b = start(left, "alice"), start(right, "bob")
    for lo, sid in ((a, "alice"), (b, "bob")):
        lo.task_file.write_text(sid)
        lo.remembered.write_text(sid)
    assert a.task_file.read_text() != b.task_file.read_text()
    assert a.remembered.read_text() != b.remembered.read_text()
    payload = {"hook_event_name": "PreToolUse", "cwd": str(left), "session_id": "alice",
               "tool_name": "Read", "tool_input": {"file_path": "x"}}
    assert asyncio.run(pre_tool_use("codex", payload))["hookSpecificOutput"].get("permissionDecision") != "deny"
    stricter = presets.build("solo")
    stricter.deny_tools = ["Read"]
    save_policy(stricter, m.policy_file)
    assert asyncio.run(pre_tool_use("codex", payload))["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert (a.audit_dir / a.pin["generation"] / "records.jsonl").is_file()
    assert not (b.audit_dir / a.pin["generation"]).exists()


def test_torn_adoption_does_not_lose_freeze(family):
    main, left, _ = family
    a = start(left)
    tripwire.quarantine(a, "s", {"kind": "test"})
    workspace.resolve_session(main)
    from sandbox.connector import worktrees
    real = worktrees.write_json

    def crash(path, data):
        if path.parent.name == "worktrees" and path.suffix == ".json":
            raise OSError("interrupted before membership publication")
        return real(path, data)

    with patch.object(worktrees, "write_json", crash):
        with pytest.raises(workspace.WorkspaceError):
            start(left, "new")
    assert tripwire.is_quarantined(a)
    assert tripwire.is_quarantined(start(left, "retry"))


def test_registered_gitfile_cannot_become_a_plain_repo(family):
    main, left, _ = family
    workspace.resolve_session(main)
    workspace.resolve_session(left)
    (left / ".git").unlink()
    (left / ".git").mkdir()
    with pytest.raises(workspace.WorkspaceError, match="(?i)worktree"):
        workspace.resolve_session(left)


def test_legacy_reviewed_tree_approval_before_machine_use(family):
    _, left, _ = family
    init(left)
    local = FolderLayout(left)
    submit(local)
    assert approve(workspace.existing(left)) == "executed"


def test_shared_governance_uses_main_path(family):
    main, left, _ = family
    m = workspace.resolve_session(main)
    policy = presets.build("solo")
    policy.semantic.governance_policy = "rules.json"
    (main / "rules.json").write_text('{"clauses":[]}')
    save_policy(policy, m.policy_file)
    a = start(left)
    assert Path(enforced_policy(a)[0].semantic.governance_policy) == main / "rules.json"


def test_stale_launch_subfolder_refuses_same_session(tmp_path):
    main = repo(tmp_path / "main")
    sub = main / "launch"
    sub.mkdir()
    start(sub)
    sub.rename(main / "old")
    sub.mkdir()
    with pytest.raises(workspace.WorkspaceError):
        start(sub, source="resume")


def test_interrupted_first_join_keeps_frozen_main(family):
    from sandbox.connector import worktrees
    main, left, _ = family
    m = workspace.resolve_session(main)
    tripwire.quarantine(m, "s", {"kind": "test"})
    real = worktrees.write_json

    def interrupt(path, data):
        if path.name == "quarantine.json":
            raise OSError("simulated interruption copying the freeze")
        return real(path, data)

    with patch.object(worktrees, "write_json", interrupt):
        with pytest.raises(workspace.WorkspaceError):
            start(left)
    assert m.quarantine_flag.is_file()
    assert tripwire.is_quarantined(start(left))
