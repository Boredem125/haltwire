"""`haltwire init --adopt-main` refuses: the reason, the next command, and nothing changed."""
import json
import os
import time

import pytest
from click.testing import CliRunner

from sandbox.connector import keyhome, tripwire, workspace
from sandbox.connector.policy import load_policy, save_policy
from tests.unit.s4p_fixture import (  # noqa: F401
    FolderLayout, adopt, age, git, init, key_home, machine, pair, refused, start, worktree_adopt, worktrees,
)


def test_not_a_worktree(pair, tmp_path):
    out = init(pair[0], "--adopt-main", ok=False, answer="adopt\n")
    assert "not the top folder of a linked Git worktree" in out


def test_already_shared(pair):
    adopt(pair[1])
    assert "has no policy of its own" in init(pair[1], "--adopt-main", ok=False)


def test_worktree_not_reviewed(pair):
    _, tree = pair
    wsid = (tree / ".sandbox/workspace_id").read_text().strip()
    (key_home() / wsid / "trust.json").unlink()
    refused(tree, "has not been reviewed", f'haltwire init "{tree}"')


@pytest.mark.parametrize("state", ["untrusted", "automatic", "unknown"])
def test_main_not_reviewed(pair, state):
    main, tree = pair
    wsid = (main / ".sandbox/workspace_id").read_text().strip()
    if state == "untrusted":
        (key_home() / wsid / "trust.json").unlink()
    else:
        (main / ".sandbox").rename(main.parent / "gone")
        if state == "automatic":
            workspace.resolve_session(main)
    refused(tree, "main project", f'haltwire init "{main}"')


@pytest.mark.parametrize("damage", ["worktree", "group", "other id"])
def test_damaged_registration(pair, damage):
    main, tree = pair
    workspace.resolve_session(tree)
    if damage == "worktree":
        (key_home() / "worktrees" / (workspace._identity(tree) + ".json")).write_text("{")
        refused(tree, "Damaged worktree registration", f'haltwire init "{tree}"')
        return
    path = key_home() / "families" / workspace._identity(main) / "main.json"
    path.write_text("{" if damage == "group" else json.dumps({"root": str(main), "id": "b" * 32}))
    refused(tree, "damaged or out of date", f'haltwire init "{main}"')


@pytest.mark.parametrize("where", ["main", "tree", "group", "earlier store", "clearing"])
def test_frozen(pair, where):
    main, tree = pair
    if where in ("main", "tree"):
        tripwire.quarantine(FolderLayout(main if where == "main" else tree), "s", {"kind": "test"})
    elif where == "clearing":
        (tree / ".sandbox/state/quarantine.json.clearing").write_text("{}")
    else:
        group = key_home() / "families" / workspace._identity(main)
        if where == "earlier store":
            group = key_home() / "automatic" / worktrees.inspect(tree).identity / ".sandbox/state"
        group.mkdir(parents=True)
        (group / "quarantine.json").write_text("{}")
    refused(tree, "frozen", "haltwire unfreeze")


def test_open_question(pair):
    for folder in ("pending", "claimed"):
        question = pair[1] / ".sandbox/escalations" / folder / "q.json"
        question.write_text("{}")
        refused(pair[1], "open questions", f'haltwire watch "{pair[1]}"')
        question.unlink()


@pytest.mark.parametrize("side", [0, 1])
def test_policy_waits_for_a_second_reviewer(pair, side):
    from sandbox.connector import policy_versions as pv

    layout = FolderLayout(pair[side])
    looser = load_policy(layout.policy_file)
    looser.network.allow_hosts.append("example.com")
    assert pv.apply_edit(layout, looser, "ann", "x")["status"] == "proposed"
    refused(pair[1], "second reviewer", f'haltwire policy changes "{layout.root}"')


def test_another_reviewer_has_a_say(pair):
    main, tree = pair
    keyhome.write_pin(FolderLayout(tree), "bob", "11" * 32)
    refused(tree, "Another reviewer", "haltwire policy propose")
    # nothing gets less strict: there is nothing they have to agree to
    from sandbox.connector.policy_versions import replace
    replace(FolderLayout(main), load_policy(FolderLayout(tree).policy_file), "ann", "same")
    assert "Both policies are the same" in adopt(tree)


def test_running_session(pair):
    _, tree = pair
    start(tree)
    refused(tree, "session was active", "haltwire init --adopt-main")
    age(tree)
    adopt(tree)
    # the old session was only waiting: it never goes on under the other policy
    from sandbox.connector.sessions import resolve_event
    with pytest.raises(workspace.WorkspaceError):
        resolve_event("codex", {"hook_event_name": "PreToolUse", "cwd": str(tree), "session_id": "session-1"})
    assert start(tree, "session-2").external


@pytest.mark.parametrize("ago, ok", [(60, False), (3600, True)])
def test_session_without_a_pin(pair, ago, ok):
    from sandbox.connector.audit import FolderAudit

    layout = FolderLayout(pair[1])
    FolderAudit(layout.audit_dir, "s").append({"event": "allowed", "tool": "Bash", "ts": time.time() - ago})
    FolderAudit(layout.audit_dir, "s").append({"event": "workspace_trusted", "ts": time.time()})
    if ok:
        adopt(pair[1])
    else:
        refused(pair[1], "session was active")


def test_managed_worktree(pair):
    (pair[1] / ".sandbox/state/sync").mkdir()
    (pair[1] / ".sandbox/state/sync/managed").touch()
    refused(pair[1], "managed by an administrator")


def test_git_would_bring_it_back(pair):
    git(pair[1], "add", "-f", ".sandbox/policy.json")
    refused(pair[1], "Git tracks files", "rm -r --cached")


def test_change_while_the_question_is_open(pair, monkeypatch):
    main, tree = pair
    prompt = worktree_adopt._show

    def show_then_change(plan):
        prompt(plan)
        policy = load_policy(FolderLayout(main).policy_file)
        policy.network.allow_hosts.append("example.com")
        save_policy(policy, FolderLayout(main).policy_file)
        FolderLayout(main).policy_file.parent.joinpath("policy_history/head.json").unlink()

    monkeypatch.setattr(worktree_adopt, "_show", show_then_change)
    assert "changed in the meantime" in adopt(tree, ok=False)
    assert not workspace.resolve_session(tree).external


def test_no_space(pair, monkeypatch):
    from sandbox.connector import recorder

    monkeypatch.setattr(recorder, "FREE_RESERVE", 1 << 60)
    assert "Make room" in adopt(pair[1], ok=False)
    monkeypatch.undo()
    assert (pair[1] / ".sandbox/policy.json").exists()


def test_link_in_old_data(pair):
    outside = pair[1].parent / "outside"
    outside.write_text("secret")
    os.link(outside, pair[1] / ".sandbox/logs/link")
    assert "Unsafe haltwire data" in adopt(pair[1], ok=False)
    assert not workspace.resolve_session(pair[1]).external


# --- never an unprotected folder ----------------------------------------------------------------

def test_needs_a_machine_hook(pair, machine):
    machine["claude"] = ("absent", None, "")
    refused(pair[1], "Nothing would check this worktree", "haltwire init --global")
    machine["claude"] = ("unlocked", None, "open to this user")
    refused(pair[1], "open to this user", "haltwire init --global")
    machine["claude"] = ("locked", ("a", "b", "c"), "")
    machine["faults"]["claude"] = ["damaged launcher.py"]
    refused(pair[1], "damaged launcher.py")
    machine["faults"].clear()
    machine["codex"] = ("locked", "legacy", "")  # it does nothing in a folder without .sandbox
    refused(pair[1], "older haltwire", "haltwire init --codex-machine")


@pytest.mark.parametrize("option, text", [
    ("--claude", "uninstall --keep-data"), ("--mcp", "uninstall --keep-data"),
    ("--codex-hooks", "Nothing would check Codex"), ("--gemini", "Keep the policy"), ("--agy", "Keep the policy"),
])
def test_own_hooks_need_their_own_setup(pair, machine, option, text, monkeypatch):
    monkeypatch.setattr("sandbox.connector.install._version_warnings", lambda: [])
    keep = [o for o in ("--no-claude", "--no-mcp") if o != "--no-" + option[2:]]
    # init only writes a project hook as long as there is no machine-wide one.
    installed, machine["claude"] = machine["claude"], ("absent", None, "")
    init(pair[1], *keep, "--no-canaries", option)
    machine["claude"] = installed
    refused(pair[1], text)


def test_after_uninstall_keep_data(pair, monkeypatch):
    from sandbox.cli.connector_cmds import uninstall_cmd

    monkeypatch.setattr("sandbox.connector.install._version_warnings", lambda: [])
    init(pair[1], "--no-canaries")
    assert CliRunner().invoke(uninstall_cmd, [str(pair[1]), "--keep-data"]).exit_code == 0
    adopt(pair[1])
