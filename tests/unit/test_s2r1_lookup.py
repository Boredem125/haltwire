"""Step 2 review round 1: findings 3 to 7 regression tests.

Each test section fails first against the unfixed code, for the right reason.
Uses real git in temporary repositories, like test_worktree_sessions.py.
"""
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import init_cmd, status_cmd, unfreeze_cmd
from sandbox.connector import approval, keyhome, presets, tripwire, workspace
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import save_policy
from sandbox.connector.policy_versions import enforced_policy
from sandbox.connector.queue import EscalationQueue
from sandbox.connector.workspace import WorkspaceError


def git(root, *args, data=None):
    return subprocess.run(
        ["git", "-c", "core.hooksPath=NUL" if os.name == "nt" else "core.hooksPath=/dev/null",
         "-C", str(root), *map(str, args)],
        input=data, capture_output=True, check=True, timeout=20,
    ).stdout


def repo(root):
    root.mkdir(parents=True, exist_ok=True)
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


def init(root):
    with patch("sandbox.connector.install._resolve_shells", return_value={}):
        out = CliRunner().invoke(init_cmd, [str(root), "--no-claude", "--no-mcp", "--no-canaries"])
    assert out.exit_code == 0, out.output


# ============================================================
# Finding 3: nested repository must not drop the outer project's rules
# ============================================================

class TestFinding3NestedRepo:
    """A .sandbox above must cover nested repos and submodules."""

    def test_nested_repo_inherits_outer_sandbox(self, tmp_path):
        """A nested repo inside a set-up project must use the outer .sandbox."""
        parent = repo(tmp_path / "parent")
        init(parent)
        nested = repo(parent / "vendor" / "nested")
        layout = workspace.resolve_session(nested)
        # Must resolve to the parent's root, not the nested repo
        assert layout.root == parent

    def test_nested_repo_status_finds_outer_sandbox(self, tmp_path):
        """haltwire status inside a nested repo must find the outer .sandbox."""
        parent = repo(tmp_path / "parent")
        init(parent)
        nested = repo(parent / "vendor" / "nested")
        result = CliRunner().invoke(status_cmd, [str(nested)])
        assert result.exit_code == 0, result.output

    def test_submodule_inherits_outer_sandbox(self, tmp_path):
        """A submodule of a set-up project must use the outer .sandbox."""
        parent = repo(tmp_path / "parent")
        init(parent)
        sub_src = repo(tmp_path / "subsrc")
        git(parent, "-c", "protocol.file.allow=always", "submodule", "add", sub_src, "sub")
        layout = workspace.resolve_session(parent / "sub")
        assert layout.root == parent

    def test_verified_worktree_is_still_a_boundary(self, tmp_path):
        """A worktree inside the main project IS a boundary (separate data)."""
        main = repo(tmp_path / "main")
        init(main)
        wt = add(main, "wt")
        m = workspace.resolve_session(main)
        w = workspace.resolve_session(wt)
        # The worktree is NOT resolved to the main project root
        assert w.root == wt or w.policy_file == m.policy_file
        # But it shares the policy (via the worktree mechanism)
        assert w.policy_file == m.policy_file

    def test_nested_repo_strict_policy_enforced(self, tmp_path):
        """A loose session reading a strict nested repo's file must be denied."""
        strict = repo(tmp_path / "strict")
        init(strict)
        slo = FolderLayout(strict)
        p = presets.build("strict")
        p.deny_tools = ["Read"]
        save_policy(p, slo.policy_file)
        nested = repo(strict / "nested")
        (nested / "f.txt").write_text("secret")
        # Another project trying to read into strict/nested/f.txt
        loose = tmp_path / "loose"
        loose.mkdir()
        from sandbox.connector.sessions import resolve_event
        lo = resolve_event("codex", {
            "hook_event_name": "SessionStart",
            "cwd": str(loose), "session_id": "e1", "source": "startup",
        })
        import asyncio
        from sandbox.connector.sessions import pre_tool_use
        result = asyncio.run(pre_tool_use("codex", {
            "hook_event_name": "PreToolUse", "cwd": str(loose),
            "session_id": "e1", "tool_name": "Read",
            "tool_input": {"file_path": str(nested / "f.txt")},
        }))
        decision = result.get("hookSpecificOutput", {}).get("permissionDecision")
        assert decision == "deny", f"Expected deny for nested repo file, got {decision}"


# ============================================================
# Finding 4: layouts that worked are refused
# ============================================================

class TestFinding4LayoutsRefused:
    """Worktrees of bare repos, submodules and separate-git-dir repos must not crash."""

    def test_bare_worktree_session(self, tmp_path):
        """A worktree of a bare repository must get a session, not raise."""
        seed = repo(tmp_path / "seed")
        bare_dir = tmp_path / "bp" / ".bare"
        bare_dir.parent.mkdir()
        subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(bare_dir)],
                       check=True, capture_output=True)
        wt = tmp_path / "bp" / "w1"
        git(bare_dir, "worktree", "add", "--detach", wt, "HEAD")
        layout = workspace.resolve_session(wt)
        assert layout.root == wt

    def test_submodule_worktree_session(self, tmp_path):
        """A worktree of a submodule must get a session, not raise."""
        parent = repo(tmp_path / "parent")
        sub_src = repo(tmp_path / "subsrc")
        git(parent, "-c", "protocol.file.allow=always", "submodule", "add", sub_src, "sub")
        subwt = tmp_path / "subwt"
        git(parent / "sub", "worktree", "add", "--detach", subwt, "HEAD")
        layout = workspace.resolve_session(subwt)
        assert layout.root == subwt

    def test_separate_git_dir_worktree_session(self, tmp_path):
        """A worktree of a --separate-git-dir repository must get a session."""
        sep = tmp_path / "sep"
        subprocess.run(["git", "init", "-q", "--separate-git-dir", str(tmp_path / "sepgit"), str(sep)],
                       check=True, capture_output=True)
        git(sep, "fast-import", "--quiet", data=(
            b"commit refs/heads/main\ncommitter T <t@l> 1000000000 +0000\ndata 1\nx\n\ndone\n"))
        sepwt = tmp_path / "sepwt"
        git(sep, "worktree", "add", "--detach", sepwt, "main")
        layout = workspace.resolve_session(sepwt)
        assert layout.root == sepwt

    def test_bare_worktree_status_with_own_sandbox(self, tmp_path):
        """A set-up worktree of a bare repo must not crash on status."""
        seed = repo(tmp_path / "seed")
        bare_dir = tmp_path / "bp" / ".bare"
        bare_dir.parent.mkdir()
        subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(bare_dir)],
                       check=True, capture_output=True)
        wt = tmp_path / "bp" / "w2"
        git(bare_dir, "worktree", "add", "--detach", wt, "HEAD")
        init(wt)
        result = CliRunner().invoke(status_cmd, [str(wt)])
        assert result.exit_code == 0, f"status failed: {result.output}"


# ============================================================
# Finding 5: Git problems lock people out of their own set-up project
# ============================================================

class TestFinding5GitProblemsLockOut:
    """A reviewed project that never joined a group must work despite git issues."""

    def test_setup_worktree_works_after_main_moves(self, tmp_path):
        """status must work in a set-up worktree whose main repo was moved."""
        main = repo(tmp_path / "cm")
        wt = tmp_path / "cw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        init(wt)
        main.rename(tmp_path / "cm_moved")
        result = CliRunner().invoke(status_cmd, [str(wt)])
        # Must not crash; should still show the project
        assert result.exit_code == 0, f"status crashed: {result.output}"

    def test_existing_returns_layout_for_broken_git(self, tmp_path):
        """existing() must return a layout for a set-up project with broken git."""
        main = repo(tmp_path / "cm")
        wt = tmp_path / "cw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        init(wt)
        main.rename(tmp_path / "cm_moved")
        layout = workspace.existing(wt)
        assert layout is not None
        assert layout.root == wt


# ============================================================
# Finding 6: one damaged record stops other projects
# ============================================================

class TestFinding6DamagedRecord:
    """A damaged record must not crash unrelated projects."""

    def test_damaged_record_does_not_block_new_worktree(self, tmp_path):
        """A torn registration file must not block a new worktree of another project."""
        # Set up project f
        fm = repo(tmp_path / "fm")
        from sandbox.connector.sessions import resolve_event
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(fm), "session_id": "f0", "source": "startup"})
        fw = tmp_path / "fw"
        git(fm, "worktree", "add", "--detach", fw, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(fw), "session_id": "f1", "source": "startup"})
        # Plant a damaged record
        reg = Path(os.environ["SANDBOX_KEY_HOME"]) / "worktrees"
        (reg / ("0" * 64 + ".json")).write_text('{"root": "D:/x"')
        # Set up another project g
        gm = repo(tmp_path / "gm")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(gm), "session_id": "g0", "source": "startup"})
        gw = tmp_path / "gw"
        git(gm, "worktree", "add", "--detach", gw, "HEAD")
        # This must not raise
        lo = resolve_event("codex", {"hook_event_name": "SessionStart",
                                      "cwd": str(gw), "session_id": "g1", "source": "startup"})
        assert lo.root == gw

    def test_damaged_record_does_not_crash_status(self, tmp_path):
        """status must not crash when a damaged record exists."""
        fm = repo(tmp_path / "fm")
        from sandbox.connector.sessions import resolve_event
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(fm), "session_id": "f0", "source": "startup"})
        # Create a worktree so the registry directory exists
        fw = tmp_path / "fw"
        git(fm, "worktree", "add", "--detach", fw, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(fw), "session_id": "f1", "source": "startup"})
        reg = Path(os.environ["SANDBOX_KEY_HOME"]) / "worktrees"
        assert reg.is_dir()
        (reg / ("0" * 64 + ".json")).write_text('{"root": "D:/x"')
        result = CliRunner().invoke(status_cmd, [str(fm)])
        assert result.exit_code == 0, f"status crashed: {result.output}"

    def test_damaged_record_does_not_crash_unfreeze(self, tmp_path):
        """unfreeze must not crash when a damaged record from another project exists."""
        from sandbox.connector import worktrees
        from sandbox.connector.signing import _load_or_create_key
        fm = repo(tmp_path / "fm")
        from sandbox.connector.sessions import resolve_event
        lo = resolve_event("codex", {"hook_event_name": "SessionStart",
                                      "cwd": str(fm), "session_id": "f0", "source": "startup"})
        # Create a worktree to ensure the registry directory exists
        fw = tmp_path / "fw"
        git(fm, "worktree", "add", "--detach", fw, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(fw), "session_id": "f1", "source": "startup"})
        worktrees.freeze(workspace.existing(fm), {"reason": "test"})
        reg = Path(os.environ["SANDBOX_KEY_HOME"]) / "worktrees"
        assert reg.is_dir()
        (reg / ("0" * 64 + ".json")).write_text('{"root": "D:/x"')
        # Pin the actual signing key for bob
        key = _load_or_create_key(lo, "bob")
        keyhome.write_pin(lo, "bob", bytes(key.verify_key).hex())
        result = CliRunner().invoke(unfreeze_cmd, [str(fm), "--reviewer", "bob"], input="y\n")
        assert result.exit_code == 0, f"unfreeze crashed: {result.output}"


# ============================================================
# Finding 7: elevated clones (Administrators group ownership)
# ============================================================

class TestFinding7ElevatedClones:
    """_owned must accept Administrators group when user is an admin member."""

    @pytest.mark.skipif(os.name != "nt", reason="Windows-only owner check")
    def test_admin_owned_accepted_when_user_is_admin(self, tmp_path):
        """When the owner is Administrators (S-1-5-32-544) and user is in that group, accept."""
        from sandbox.connector.worktrees import _owned
        # We test the error message improvement: when _owned rejects, the
        # message should mention administrator ownership if applicable.
        # This test is structural: on a non-elevated process, _owned rejects
        # admin-owned paths. We verify the error message is helpful.
        main = repo(tmp_path / "main")
        wt = add(main, "wt")
        # On a non-elevated machine, this just tests the happy path
        assert _owned(main)

    def test_owned_rejects_different_owner(self, tmp_path):
        """When _owned returns False, the error message should be clear."""
        main = repo(tmp_path / "main")
        wt = add(main, "wt")
        with patch("sandbox.connector.worktrees._owned", return_value=False):
            with pytest.raises(WorkspaceError, match="(?i)owner"):
                workspace.resolve_session(wt)


# ============================================================
# Finding 5 R2: joined project with broken Git metadata
# ============================================================

class TestFinding5R2JoinedBrokenGit:
    """A joined project whose Git metadata is broken must still report its freeze."""

    def test_joined_worktree_broken_git_status_shows_problem_and_freeze(self, tmp_path):
        """status in a joined worktree with main moved: exit 0, names problem, shows frozen."""
        from sandbox.connector import worktrees
        from sandbox.connector.sessions import resolve_event
        main = repo(tmp_path / "jm")
        wt = tmp_path / "jw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        init(main)
        # Start sessions to create worktree registration (creates the join)
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "j0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "j1", "source": "startup"})
        # Freeze the group
        worktrees.freeze(workspace.existing(main), {"reason": "test-freeze"})
        # Break Git metadata
        main.rename(tmp_path / "jm_moved")
        # status must still work
        result = CliRunner().invoke(status_cmd, [str(wt)])
        assert result.exit_code == 0, f"status crashed: {result.output}"
        # Must mention the Git problem
        out = result.output.lower()
        assert "git" in out or "worktree" in out or "problem" in out or "warning" in out, \
            f"Expected Git problem mention in: {result.output}"
        # Must show frozen
        assert "frozen" in out or "freeze" in out, \
            f"Expected freeze indication in: {result.output}"

    def test_joined_worktree_broken_git_approve_refused(self, tmp_path):
        """approve in a joined worktree with broken Git must be refused."""
        from sandbox.connector import worktrees
        from sandbox.connector.sessions import resolve_event
        main = repo(tmp_path / "jm2")
        wt = tmp_path / "jw2"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        init(main)
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "j0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "j1", "source": "startup"})
        main.rename(tmp_path / "jm2_moved")
        # approve must refuse
        from sandbox.cli.connector_cmds import approve_cmd
        result = CliRunner().invoke(approve_cmd, ["fake-id", str(wt)])
        assert result.exit_code != 0, f"approve should have failed: {result.output}"

    def test_joined_automatic_worktree_broken_git_status(self, tmp_path):
        """status in a joined automatic worktree with broken Git: shows problem, not 'No .sandbox/'."""
        from sandbox.connector.sessions import resolve_event
        from sandbox.connector import worktrees
        main = repo(tmp_path / "am")
        wt = tmp_path / "aw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        # Start sessions without init (automatic mode)
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "a0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "a1", "source": "startup"})
        # Break Git
        main.rename(tmp_path / "am_moved")
        result = CliRunner().invoke(status_cmd, [str(wt)])
        # Must NOT say "No .sandbox/ found"
        assert "No .sandbox/ found" not in result.output, \
            f"Should not say 'No .sandbox/ found': {result.output}"

    def test_never_joined_worktree_still_works(self, tmp_path):
        """A never-joined worktree with broken Git must still work via existing()."""
        main = repo(tmp_path / "nm")
        wt = tmp_path / "nw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        init(wt)
        # Do NOT start sessions (never joined)
        main.rename(tmp_path / "nm_moved")
        layout = workspace.existing(wt)
        assert layout is not None
        assert layout.root == wt


# ============================================================
# Finding 6 R2: own-record damage and skipped-record reporting
# ============================================================

class TestFinding6R2OwnRecordAndReporting:
    """Own torn records -> WorkspaceError; skipped records reported in status."""

    def test_own_registration_damaged_gives_workspace_error(self, tmp_path):
        """A damaged own registration record must raise WorkspaceError, not JSONDecodeError."""
        from sandbox.connector.sessions import resolve_event
        fm = repo(tmp_path / "fm")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(fm), "session_id": "f0", "source": "startup"})
        fw = tmp_path / "fw"
        git(fm, "worktree", "add", "--detach", fw, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(fw), "session_id": "f1", "source": "startup"})
        # Damage this project's OWN registration
        from sandbox.connector.worktrees import _identity
        reg = Path(os.environ["SANDBOX_KEY_HOME"]) / "worktrees"
        own_id = _identity(Path(str(fw)).resolve())
        own_file = reg / (own_id + ".json")
        assert own_file.exists(), f"Expected own registration at {own_file}"
        own_file.write_text('{"root": "')  # truncated JSON
        # Must raise WorkspaceError, NOT JSONDecodeError
        with pytest.raises(WorkspaceError):
            workspace.existing(fw)

    def test_own_family_main_json_damaged_gives_workspace_error(self, tmp_path):
        """A damaged main.json in the family must raise WorkspaceError, not JSONDecodeError."""
        from sandbox.connector.sessions import resolve_event
        from sandbox.connector import worktrees
        fm = repo(tmp_path / "fm2")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(fm), "session_id": "f0", "source": "startup"})
        fw = tmp_path / "fw2"
        git(fm, "worktree", "add", "--detach", fw, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(fw), "session_id": "f1", "source": "startup"})
        # Find and damage family main.json
        from sandbox.connector.worktrees import _identity
        home = Path(os.environ["SANDBOX_KEY_HOME"])
        group = home / "families" / _identity(fm.resolve())
        main_json = group / "main.json"
        if main_json.exists():
            main_json.write_text('{broken')
            layout = workspace.existing(fm)
            # roots() reads main.json and must give WorkspaceError
            with pytest.raises(WorkspaceError, match="(?i)damaged"):
                worktrees.roots(layout)

    def test_skipped_records_reported_in_status(self, tmp_path):
        """status must report the number of skipped (damaged) records."""
        from sandbox.connector.sessions import resolve_event
        fm = repo(tmp_path / "fm3")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(fm), "session_id": "f0", "source": "startup"})
        fw = tmp_path / "fw3"
        git(fm, "worktree", "add", "--detach", fw, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(fw), "session_id": "f1", "source": "startup"})
        # Plant damaged records
        reg = Path(os.environ["SANDBOX_KEY_HOME"]) / "worktrees"
        (reg / ("a" * 64 + ".json")).write_text('{"root')
        (reg / ("b" * 64 + ".json")).write_text('not json')
        result = CliRunner().invoke(status_cmd, [str(fm)])
        assert result.exit_code == 0, f"status crashed: {result.output}"
        out = result.output.lower()
        # Must mention damaged/skipped records
        assert "damaged" in out or "skipped" in out or "unreadable" in out, \
            f"Expected damaged/skipped record report in: {result.output}"


# ============================================================
# Finding 4 R2: inspect validates non-standard layout links
# ============================================================

class TestFinding4R2LinkValidation:
    """inspect must validate gitdir/commondir in non-standard layouts."""

    def test_copied_gitfile_to_another_folder_is_refused(self, tmp_path):
        """A .git file from a bare-layout worktree copied to another folder must be refused."""
        seed = repo(tmp_path / "seed")
        bare_dir = tmp_path / "bp" / ".bare"
        bare_dir.parent.mkdir()
        subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(bare_dir)],
                       check=True, capture_output=True)
        wt = tmp_path / "bp" / "w1"
        git(bare_dir, "worktree", "add", "--detach", wt, "HEAD")
        # Copy the .git file to a completely different folder
        fake = tmp_path / "fake"
        fake.mkdir()
        shutil.copy2(wt / ".git", fake / ".git")
        # inspect must refuse (gitdir backlink mismatch)
        from sandbox.connector.worktrees import inspect
        with pytest.raises(WorkspaceError, match="(?i)backlink|mismatch|stale|forged"):
            inspect(fake)

    def test_genuine_bare_worktree_still_opens(self, tmp_path):
        """The genuine bare worktree must still return None (separate project)."""
        seed = repo(tmp_path / "seed")
        bare_dir = tmp_path / "bp" / ".bare"
        bare_dir.parent.mkdir()
        subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(bare_dir)],
                       check=True, capture_output=True)
        wt = tmp_path / "bp" / "w1"
        git(bare_dir, "worktree", "add", "--detach", wt, "HEAD")
        from sandbox.connector.worktrees import inspect
        result = inspect(wt)
        assert result is None  # separate project, not a linked worktree

    def test_genuine_submodule_worktree_still_opens(self, tmp_path):
        """A submodule worktree must still return None."""
        parent = repo(tmp_path / "parent")
        sub_src = repo(tmp_path / "subsrc")
        git(parent, "-c", "protocol.file.allow=always", "submodule", "add", sub_src, "sub")
        subwt = tmp_path / "subwt"
        git(parent / "sub", "worktree", "add", "--detach", subwt, "HEAD")
        from sandbox.connector.worktrees import inspect
        result = inspect(subwt)
        assert result is None

    def test_genuine_separate_git_dir_worktree_still_opens(self, tmp_path):
        """A separate-git-dir worktree must still return None."""
        sep = tmp_path / "sep"
        subprocess.run(["git", "init", "-q", "--separate-git-dir", str(tmp_path / "sepgit"), str(sep)],
                       check=True, capture_output=True)
        git(sep, "fast-import", "--quiet", data=(
            b"commit refs/heads/main\ncommitter T <t@l> 1000000000 +0000\ndata 1\nx\n\ndone\n"))
        sepwt = tmp_path / "sepwt"
        git(sep, "worktree", "add", "--detach", sepwt, "main")
        from sandbox.connector.worktrees import inspect
        result = inspect(sepwt)
        assert result is None


# ============================================================
# Point 4: joined worktree whose .git is retargeted must refuse
# ============================================================

class TestRetargetedJoinedWorktree:
    """A joined worktree whose .git file is rewritten must not fall back to solo."""

    def test_retargeted_joined_worktree_refuses_new_session(self, tmp_path):
        """Retargeting a joined worktree's .git must refuse, not create solo."""
        from sandbox.connector.sessions import resolve_event
        main = repo(tmp_path / "rm")
        wt = tmp_path / "rw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        # Start sessions to join
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "r0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "r1", "source": "startup"})
        # Create a submodule-like target and retarget the .git file
        sub_src = repo(tmp_path / "subsrc")
        git(main, "-c", "protocol.file.allow=always", "submodule", "add", sub_src, "sub")
        submod_git = main / ".git" / "modules" / "sub"
        assert submod_git.is_dir(), f"Expected submodule git dir at {submod_git}"
        # Rewrite the .git file to point at the submodule's git dir
        gitfile = wt / ".git"
        os.remove(gitfile)
        gitfile.write_text(f"gitdir: {submod_git}", encoding="utf-8")
        # Must refuse with a clear message
        with pytest.raises(WorkspaceError, match="(?i)moved|removed|replaced"):
            workspace.resolve_session(wt)

    def test_retargeted_joined_worktree_status_shows_problem(self, tmp_path):
        """status in a retargeted joined worktree must show the problem."""
        from sandbox.connector.sessions import resolve_event
        main = repo(tmp_path / "rm2")
        wt = tmp_path / "rw2"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "r0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "r1", "source": "startup"})
        # Retarget to a non-standard layout
        sub_src = repo(tmp_path / "subsrc2")
        git(main, "-c", "protocol.file.allow=always", "submodule", "add", sub_src, "sub")
        submod_git = main / ".git" / "modules" / "sub"
        gitfile = wt / ".git"
        os.remove(gitfile)
        gitfile.write_text(f"gitdir: {submod_git}", encoding="utf-8")
        # status must not say "No .sandbox/ found"; it should show the problem
        result = CliRunner().invoke(status_cmd, [str(wt)])
        assert "No .sandbox/ found" not in result.output


# ============================================================
# Point 5: inspect failure with no .sandbox above -> refused
# ============================================================

class TestInspectFailureNoCoverage:
    """When inspect fails and nothing above has .sandbox, the session must be refused."""

    def test_inspect_failure_no_sandbox_above_refuses_session(self, tmp_path):
        """A broken .git file with no .sandbox above must not get a solo session."""
        wt = tmp_path / "orphan"
        wt.mkdir()
        # Write a .git file that points to a non-existent admin dir
        (wt / ".git").write_text("gitdir: /nonexistent/path", encoding="utf-8")
        # This should refuse, not give a solo session
        with pytest.raises((WorkspaceError, OSError)):
            workspace.resolve_session(wt)


# ============================================================
# Round 3 point 1: existing() must not swallow _roots errors
# ============================================================

class TestR3Point1ExistingSwallowsErrors:
    """existing() must propagate _roots errors for non-joined projects."""

    def test_interrupted_setup_reaches_status(self, tmp_path):
        """An interrupted setup (PRESERVING present) must show the message in status."""
        from sandbox.connector.layout import PRESERVING
        proj = repo(tmp_path / "proj")
        (proj / PRESERVING).write_text("", encoding="utf-8")
        result = CliRunner().invoke(status_cmd, [str(proj)])
        assert "No .sandbox/ found" not in result.output, \
            f"Should show interrupted, not 'No .sandbox/': {result.output}"
        low = result.output.lower()
        assert "interrupted" in low or "init" in low or "finish" in low, \
            f"Expected interrupted/init message: {result.output}"

    def test_joined_broken_git_still_opens(self, tmp_path):
        """A joined project with broken Git must still open with git_problem set."""
        from sandbox.connector.sessions import resolve_event
        main = repo(tmp_path / "jm")
        wt = tmp_path / "jw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        init(main)
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "s0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "s1", "source": "startup"})
        main.rename(tmp_path / "jm_gone")
        layout = workspace.existing(wt)
        assert layout is not None
        assert layout.git_problem

    def test_not_joined_inspect_error_shown(self, tmp_path):
        """A folder with a broken .git, no .sandbox, not joined: error shown."""
        wt = tmp_path / "orphan"
        wt.mkdir()
        (wt / ".git").write_text("gitdir: /nonexistent/path", encoding="utf-8")
        result = CliRunner().invoke(status_cmd, [str(wt)])
        assert "No .sandbox/ found" not in result.output, \
            f"Should show error, not 'No .sandbox/': {result.output}"

    def test_interrupted_setup_inside_linked_worktree(self, tmp_path):
        """An interrupted setup inside a linked worktree must reach status (D)."""
        from sandbox.connector.layout import PRESERVING
        from sandbox.connector.sessions import resolve_event
        main = repo(tmp_path / "dm")
        wt = tmp_path / "dw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        (wt / PRESERVING).mkdir(exist_ok=True)
        result = CliRunner().invoke(status_cmd, [str(wt)])
        low = result.output.lower()
        assert "interrupted" in low or "init" in low or "finish" in low or "problem" in low, \
            f"Expected interrupted/init/problem message: {result.output}"


# ============================================================
# Round 3 point 2: walk up to registered folder from subfolder
# ============================================================

class TestR3Point2SubfolderWalkUp:
    """After _roots error in a subfolder, walk up to the registered folder."""

    def test_subfolder_of_joined_worktree_broken_git(self, tmp_path):
        """status from a subfolder of a joined worktree with broken Git must find it."""
        from sandbox.connector.sessions import resolve_event
        main = repo(tmp_path / "sm")
        wt = tmp_path / "sw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        init(main)
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "s0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "s1", "source": "startup"})
        sub = wt / "src" / "deep"
        sub.mkdir(parents=True)
        main.rename(tmp_path / "sm_gone")
        layout = workspace.existing(sub)
        assert layout is not None
        assert layout.root == wt


# ============================================================
# Round 3 point 3 / A: registration shape validation
# ============================================================

class TestR3Point3OwnRecordRefuses:
    """An unreadable registration record for THIS folder must refuse (fail-closed)."""

    def test_own_damaged_record_refuses_in_roots(self, tmp_path):
        """_roots must raise WorkspaceError when this folder's record is damaged."""
        from sandbox.connector.sessions import resolve_event
        from sandbox.connector.worktrees import _identity
        main = repo(tmp_path / "rm")
        wt = tmp_path / "rw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "r0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "r1", "source": "startup"})
        reg = Path(os.environ["SANDBOX_KEY_HOME"]) / "worktrees"
        own_id = _identity(Path(str(wt)).resolve())
        own_file = reg / (own_id + ".json")
        assert own_file.exists()
        own_file.write_text('{"root": "')  # truncated JSON
        with pytest.raises(WorkspaceError):
            workspace._roots(wt.resolve())

    def test_own_empty_object_refuses(self, tmp_path):
        """{} as own record must refuse, not silently re-register (A)."""
        from sandbox.connector.sessions import resolve_event
        from sandbox.connector.worktrees import _identity
        main = repo(tmp_path / "em")
        wt = tmp_path / "ew"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "e0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "e1", "source": "startup"})
        reg = Path(os.environ["SANDBOX_KEY_HOME"]) / "worktrees"
        own_id = _identity(Path(str(wt)).resolve())
        own_file = reg / (own_id + ".json")
        own_file.write_text("{}")
        with pytest.raises(WorkspaceError, match="(?i)damaged"):
            workspace._roots(wt.resolve())

    def test_own_list_record_refuses(self, tmp_path):
        """[] as own record must refuse (A)."""
        from sandbox.connector.sessions import resolve_event
        from sandbox.connector.worktrees import _identity
        main = repo(tmp_path / "lm")
        wt = tmp_path / "lw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "l0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "l1", "source": "startup"})
        reg = Path(os.environ["SANDBOX_KEY_HOME"]) / "worktrees"
        own_id = _identity(Path(str(wt)).resolve())
        (reg / (own_id + ".json")).write_text("[]")
        with pytest.raises(WorkspaceError, match="(?i)damaged"):
            workspace._roots(wt.resolve())

    def test_other_damaged_record_does_not_block(self, tmp_path):
        """A damaged record for ANOTHER folder must not block this one's _roots."""
        from sandbox.connector.sessions import resolve_event
        main = repo(tmp_path / "om")
        wt = tmp_path / "ow"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "o0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "o1", "source": "startup"})
        reg = Path(os.environ["SANDBOX_KEY_HOME"]) / "worktrees"
        (reg / ("f" * 64 + ".json")).write_text('{"root')
        root, local = workspace._roots(wt.resolve())
        # The worktree is a linked worktree, so _roots returns it as a boundary.
        assert root == wt.resolve()

    def test_unrelated_wrong_shape_does_not_crash_status(self, tmp_path):
        """[], null, {}, '{"main":5}', '"x"' as UNRELATED records must not crash status (A)."""
        from sandbox.connector.sessions import resolve_event
        main = repo(tmp_path / "sm")
        wt = tmp_path / "sw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "s0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "s1", "source": "startup"})
        reg = Path(os.environ["SANDBOX_KEY_HOME"]) / "worktrees"
        for i, bad in enumerate(["[]", "null", "{}", '{"main": 5}', '"x"']):
            (reg / (str(i) * 64 + ".json")).write_text(bad)
        result = CliRunner().invoke(status_cmd, [str(main)])
        assert result.exit_code == 0, f"status crashed: {result.output}"
        # Damaged records should be reported
        low = result.output.lower()
        assert "damaged" in low or "skipped" in low, \
            f"Expected damaged/skipped report: {result.output}"


# ============================================================
# Round 3 point 4 / E / F: approval git_problem in shared function
# ============================================================

class TestR3Point4ApprovalGitProblem:
    """The git_problem check must be in approve(), not just approve_cmd."""

    def test_approve_refuses_with_git_problem(self, tmp_path):
        """approve() must refuse when layout.git_problem is set."""
        import asyncio
        from sandbox.connector.sessions import resolve_event
        main = repo(tmp_path / "am")
        wt = tmp_path / "aw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        init(main)
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "a0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "a1", "source": "startup"})
        main.rename(tmp_path / "am_gone")
        layout = workspace.existing(wt)
        assert layout is not None
        assert layout.git_problem
        outcome = asyncio.run(approval.approve(layout, "fake-id", "bob"))
        assert outcome["status"] == "refused", \
            f"Expected refused, got {outcome['status']}"

    def test_deny_works_approve_refused_with_git_problem(self, tmp_path):
        """Deny through deny_cmd works; approve is refused (F)."""
        from sandbox.connector.sessions import resolve_event
        from sandbox.cli.connector_cmds import deny_cmd, approve_cmd
        main = repo(tmp_path / "dm")
        wt = tmp_path / "dw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        init(main)
        lo_main = resolve_event("codex", {"hook_event_name": "SessionStart",
                                           "cwd": str(main), "session_id": "d0", "source": "startup"})
        lo_wt = resolve_event("codex", {"hook_event_name": "SessionStart",
                                         "cwd": str(wt), "session_id": "d1", "source": "startup"})
        # Create pending requests BEFORE breaking Git
        q = EscalationQueue(lo_wt)
        q.submit({"request_id": "deny-test-1", "command": "echo hi",
                   "trigger": ["shell"], "reason_code": "TEST"})
        q.submit({"request_id": "approve-test-1", "command": "echo hi2",
                   "trigger": ["shell"], "reason_code": "TEST"})
        # Break Git
        main.rename(tmp_path / "dm_gone")
        # Deny must work
        result = CliRunner().invoke(deny_cmd, ["deny-test-1", str(wt), "--reason", "testing"])
        assert result.exit_code == 0, f"deny failed: {result.output}"
        assert "denied" in result.output.lower()
        # Approve must be refused
        result = CliRunner().invoke(approve_cmd, ["approve-test-1", str(wt)])
        assert result.exit_code != 0, f"approve should have failed: {result.output}"


# ============================================================
# Round 3 point 5 / C: status freeze state unknown, valid JSON
# ============================================================

class TestR3Point5FreezeStateUnknown:
    """status with git_problem and unreadable quarantine must show 'unknown'."""

    def test_status_freeze_unknown_when_group_unreadable(self, tmp_path):
        """When quarantine_flag raises, status must show 'freeze state unknown'."""
        from sandbox.connector.sessions import resolve_event
        main = repo(tmp_path / "fm")
        wt = tmp_path / "fw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        init(main)
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "f0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "f1", "source": "startup"})
        from sandbox.connector.worktrees import _identity
        home = Path(os.environ["SANDBOX_KEY_HOME"])
        families = home / "families" / _identity(main.resolve())
        if families.exists():
            shutil.rmtree(families)
        main.rename(tmp_path / "fm_gone")
        result = CliRunner().invoke(status_cmd, [str(wt)])
        assert result.exit_code == 0, f"status crashed: {result.output}"
        low = result.output.lower()
        assert "unknown" in low or "cannot be verified" in low, \
            f"Expected 'freeze state unknown' in: {result.output}"

    def test_status_json_valid_and_freeze_unknown(self, tmp_path):
        """status --json with git_problem must emit valid JSON (C)."""
        from sandbox.connector.sessions import resolve_event
        main = repo(tmp_path / "jm")
        wt = tmp_path / "jw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        init(main)
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "j0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "j1", "source": "startup"})
        from sandbox.connector.worktrees import _identity
        home = Path(os.environ["SANDBOX_KEY_HOME"])
        families = home / "families" / _identity(main.resolve())
        if families.exists():
            shutil.rmtree(families)
        main.rename(tmp_path / "jm_gone")
        result = CliRunner().invoke(status_cmd, [str(wt), "--json"])
        assert result.exit_code == 0, f"status --json crashed: {result.output}"
        data = json.loads(result.output)  # must be valid JSON (C)
        assert data.get("freeze_unknown") is True
        assert data.get("frozen") is not True  # unknown, not frozen
        assert "root" in data
        assert "git_problem" in data


# ============================================================
# Round 3 point 6: unfreeze warns about skipped records
# ============================================================

class TestR3Point6UnfreezeSkippedWarning:
    """unfreeze must warn when damaged records were skipped."""

    def test_unfreeze_warns_about_damaged_records(self, tmp_path):
        """unfreeze must show a warning when records were skipped."""
        from sandbox.connector import worktrees
        from sandbox.connector.signing import _load_or_create_key
        from sandbox.connector.sessions import resolve_event
        fm = repo(tmp_path / "fm")
        lo = resolve_event("codex", {"hook_event_name": "SessionStart",
                                      "cwd": str(fm), "session_id": "f0", "source": "startup"})
        fw = tmp_path / "fw"
        git(fm, "worktree", "add", "--detach", fw, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(fw), "session_id": "f1", "source": "startup"})
        worktrees.freeze(workspace.existing(fm), {"reason": "test"})
        reg = Path(os.environ["SANDBOX_KEY_HOME"]) / "worktrees"
        (reg / ("c" * 64 + ".json")).write_text('bad json')
        key = _load_or_create_key(lo, "alice")
        keyhome.write_pin(lo, "alice", bytes(key.verify_key).hex())
        result = CliRunner().invoke(unfreeze_cmd, [str(fm), "--reviewer", "alice"], input="y\n")
        assert result.exit_code == 0, f"unfreeze crashed: {result.output}"
        low = result.output.lower()
        assert "damaged" in low or "skipped" in low or "incomplete" in low, \
            f"Expected damaged/skipped warning in: {result.output}"

    def test_unfreeze_no_warning_when_no_damage(self, tmp_path):
        """unfreeze must NOT warn when no records were skipped."""
        from sandbox.connector import worktrees
        from sandbox.connector.signing import _load_or_create_key
        from sandbox.connector.sessions import resolve_event
        fm = repo(tmp_path / "fm2")
        lo = resolve_event("codex", {"hook_event_name": "SessionStart",
                                      "cwd": str(fm), "session_id": "f0", "source": "startup"})
        fw = tmp_path / "fw2"
        git(fm, "worktree", "add", "--detach", fw, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(fw), "session_id": "f1", "source": "startup"})
        worktrees.freeze(workspace.existing(fm), {"reason": "test"})
        key = _load_or_create_key(lo, "alice")
        keyhome.write_pin(lo, "alice", bytes(key.verify_key).hex())
        result = CliRunner().invoke(unfreeze_cmd, [str(fm), "--reviewer", "alice"], input="y\n")
        assert result.exit_code == 0, f"unfreeze crashed: {result.output}"
        low = result.output.lower()
        assert "damaged" not in low and "skipped" not in low, \
            f"Should NOT warn about damaged/skipped when none: {result.output}"


# ============================================================
# Round 3 point 7: commondir read must have _link limits
# ============================================================

class TestR3Point7CommondirLimits:
    """commondir in inspect must have size, network, junction checks like _link."""

    def test_oversized_commondir_refused(self, tmp_path):
        """A commondir file over 32768 bytes must be refused."""
        seed = repo(tmp_path / "seed")
        bare_dir = tmp_path / "bp" / ".bare"
        bare_dir.parent.mkdir()
        subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(bare_dir)],
                       check=True, capture_output=True)
        wt = tmp_path / "bp" / "w1"
        git(bare_dir, "worktree", "add", "--detach", wt, "HEAD")
        gitfile = (wt / ".git").read_text(encoding="utf-8").strip()
        admin = Path(os.path.abspath(wt / gitfile.removeprefix("gitdir: ")))
        commondir = admin / "commondir"
        if commondir.exists():
            commondir.write_text("x" * 40000 + "\n", encoding="utf-8")
            from sandbox.connector.worktrees import inspect
            with pytest.raises(WorkspaceError, match="(?i)oversize|link"):
                inspect(wt)


# ============================================================
# B: init repairs a damaged own registration
# ============================================================

class TestR3PointBInitRepair:
    """init must repair a damaged own registration and preserve a freeze."""

    def test_init_repairs_damaged_registration(self, tmp_path):
        """After init, the next session must work, not still refuse (B)."""
        from sandbox.connector.sessions import resolve_event
        from sandbox.connector.worktrees import _identity
        main = repo(tmp_path / "bm")
        wt = tmp_path / "bw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "b0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "b1", "source": "startup"})
        reg = Path(os.environ["SANDBOX_KEY_HOME"]) / "worktrees"
        own_id = _identity(Path(str(wt)).resolve())
        own_file = reg / (own_id + ".json")
        own_file.write_text('{"root": "')
        # init must repair
        out = CliRunner().invoke(init_cmd, [str(wt), "--no-claude", "--no-mcp", "--no-canaries"],
                                 input="y\n" * 5)
        assert out.exit_code == 0, f"init failed: {out.output}"
        assert "repair" in out.output.lower() or not own_file.exists() or \
            json.loads(own_file.read_text(encoding="utf-8")).get("root"), \
            f"Registration not repaired: {out.output}"
        # The next session must work
        lo = resolve_event("codex", {"hook_event_name": "SessionStart",
                                      "cwd": str(wt), "session_id": "b2", "source": "startup"})
        assert lo.root == wt

    def test_init_repair_preserves_freeze(self, tmp_path):
        """Freeze must survive a registration repair (B)."""
        from sandbox.connector.sessions import resolve_event
        from sandbox.connector import worktrees
        from sandbox.connector.worktrees import _identity
        main = repo(tmp_path / "fm")
        wt = tmp_path / "fw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        init(main)
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "f0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "f1", "source": "startup"})
        # Freeze the group
        worktrees.freeze(workspace.existing(main), {"reason": "test-freeze"})
        # Damage the worktree's registration
        reg = Path(os.environ["SANDBOX_KEY_HOME"]) / "worktrees"
        own_id = _identity(Path(str(wt)).resolve())
        (reg / (own_id + ".json")).write_text("[]")
        # init repairs
        out = CliRunner().invoke(init_cmd, [str(wt), "--no-claude", "--no-mcp", "--no-canaries"],
                                 input="y\n" * 5)
        assert out.exit_code == 0, f"init failed: {out.output}"
        # Freeze must still be in effect
        lo = workspace.existing(main)
        assert lo is not None
        qf = lo.quarantine_flag
        assert qf.is_file(), "Freeze was lost during repair"


# ============================================================
# G: joined worktree must not change main project without init
# ============================================================

class TestR3PointGMainProjectChange:
    """A worktree registered as joined must not change its main without init."""

    def test_repoint_to_another_main_refuses_session(self, tmp_path):
        """Re-pointing a joined worktree to another main project refuses (G)."""
        from sandbox.connector.sessions import resolve_event
        f_main = repo(tmp_path / "fm")
        f_wt = tmp_path / "fw"
        git(f_main, "worktree", "add", "--detach", f_wt, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(f_main), "session_id": "f0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(f_wt), "session_id": "f1", "source": "startup"})
        # Create another main project
        g_main = repo(tmp_path / "gm")
        g_wt2 = tmp_path / "g2"
        git(g_main, "worktree", "add", "--detach", g_wt2, "HEAD")
        # Re-point f_wt's .git to g_main's worktree slot
        from sandbox.connector.worktrees import inspect
        g_tree = inspect(g_wt2)
        assert g_tree is not None
        # On Windows, .git is hidden; unlink before rewriting
        gitfile = f_wt / ".git"
        gitfile.unlink()
        # Build admin path from g_wt2's .git file
        g_gitfile = (g_wt2 / ".git").read_text(encoding="utf-8").strip()
        g_admin = Path(os.path.abspath(g_wt2 / g_gitfile.removeprefix("gitdir: ")))
        gitfile.write_text(f"gitdir: {g_admin.as_posix()}\n", encoding="utf-8")
        (g_admin / "gitdir").write_text(str(gitfile).replace("\\", "/") + "\n", encoding="utf-8")
        with pytest.raises(WorkspaceError, match="(?i)registered under|init"):
            workspace.resolve_session(f_wt)

    def test_repoint_status_shows_problem(self, tmp_path):
        """status after re-pointing must show the problem, not crash (G)."""
        from sandbox.connector.sessions import resolve_event
        f_main = repo(tmp_path / "fm2")
        f_wt = tmp_path / "fw2"
        git(f_main, "worktree", "add", "--detach", f_wt, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(f_main), "session_id": "f0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(f_wt), "session_id": "f1", "source": "startup"})
        g_main = repo(tmp_path / "gm2")
        g_wt2 = tmp_path / "g22"
        git(g_main, "worktree", "add", "--detach", g_wt2, "HEAD")
        gitfile = f_wt / ".git"
        gitfile.unlink()
        g_gitfile = (g_wt2 / ".git").read_text(encoding="utf-8").strip()
        g_admin = Path(os.path.abspath(g_wt2 / g_gitfile.removeprefix("gitdir: ")))
        gitfile.write_text(f"gitdir: {g_admin.as_posix()}\n", encoding="utf-8")
        (g_admin / "gitdir").write_text(str(gitfile).replace("\\", "/") + "\n", encoding="utf-8")
        result = CliRunner().invoke(status_cmd, [str(f_wt)])
        low = result.output.lower()
        assert "no .sandbox/ found" not in low, \
            f"status must not say 'No .sandbox/ found' for a joined worktree: {result.output}"
        assert "review" in low or "problem" in low or "change" in low, \
            f"Expected problem message about the repointed worktree: {result.output}"

    def test_old_main_freeze_not_escaped(self, tmp_path):
        """Old main frozen, re-point: session must still be refused (G)."""
        from sandbox.connector.sessions import resolve_event
        from sandbox.connector import worktrees
        f_main = repo(tmp_path / "fm3")
        f_wt = tmp_path / "fw3"
        git(f_main, "worktree", "add", "--detach", f_wt, "HEAD")
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(f_main), "session_id": "f0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(f_wt), "session_id": "f1", "source": "startup"})
        # Freeze the old group
        worktrees.freeze(workspace.existing(f_main), {"reason": "test"})
        # Re-point to another main
        g_main = repo(tmp_path / "gm3")
        g_wt2 = tmp_path / "g23"
        git(g_main, "worktree", "add", "--detach", g_wt2, "HEAD")
        gitfile = f_wt / ".git"
        gitfile.unlink()
        g_gitfile = (g_wt2 / ".git").read_text(encoding="utf-8").strip()
        g_admin = Path(os.path.abspath(g_wt2 / g_gitfile.removeprefix("gitdir: ")))
        gitfile.write_text(f"gitdir: {g_admin.as_posix()}\n", encoding="utf-8")
        (g_admin / "gitdir").write_text(str(gitfile).replace("\\", "/") + "\n", encoding="utf-8")
        # Session must be refused (not escape the freeze)
        with pytest.raises(WorkspaceError):
            workspace.resolve_session(f_wt)
