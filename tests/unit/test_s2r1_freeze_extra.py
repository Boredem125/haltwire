"""Extra tests for step 2 round 2 freeze behaviour.

Items 1-10 from the round 2 brief. Each test goes through real entry points
(sessions.pre_tool_use, status_cmd, unfreeze_cmd, approval.approve).
"""
import asyncio
import json
import os
import shutil
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import init_cmd, status_cmd, unfreeze_cmd
from sandbox.connector import approval, keyhome, tripwire, workspace, worktrees
from sandbox.connector.layout import FolderLayout
from sandbox.connector.workspace import WorkspaceError


def git(root, *args, data=None):
    return subprocess.run(
        ["git", "-c", "core.hooksPath=NUL" if os.name == "nt" else "core.hooksPath=/dev/null",
         "-C", str(root), *map(str, args)],
        input=data, capture_output=True, check=True, timeout=20,
    ).stdout


def repo(root):
    root.mkdir()
    git(root, "init", "-q")
    git(root, "fast-import", "--quiet", data=(
        b"commit refs/heads/main\ncommitter Test <t@local> 1000000000 +0000\n"
        b"data 4\ntest\n\ndone\n"))
    git(root, "symbolic-ref", "HEAD", "refs/heads/main")
    return root


def init(root):
    with patch("sandbox.connector.install._resolve_shells", return_value={}):
        out = CliRunner().invoke(init_cmd, [str(root), "--no-claude", "--no-mcp",
                                             "--no-canaries"])
    assert out.exit_code == 0, out.output


# ---------------------------------------------------------------------------
# P10b: status --json frozen must be null when freeze_unknown is true
# ---------------------------------------------------------------------------

class TestP10bFrozenNull:
    """When freeze state is unknown, JSON 'frozen' must be null, not false."""

    def test_status_json_frozen_null_when_unknown(self, tmp_path):
        """P10b: 'frozen' must be null (not false) when 'freeze_unknown' is true."""
        from sandbox.connector.sessions import resolve_event
        main = repo(tmp_path / "pm")
        wt = tmp_path / "pw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        init(main)
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(main), "session_id": "p0", "source": "startup"})
        resolve_event("codex", {"hook_event_name": "SessionStart",
                                 "cwd": str(wt), "session_id": "p1", "source": "startup"})
        # Break the group directory so quarantine_flag raises
        from sandbox.connector.worktrees import _identity
        home = Path(os.environ["SANDBOX_KEY_HOME"])
        families = home / "families" / _identity(main.resolve())
        if families.exists():
            shutil.rmtree(families)
        # Move main away so git metadata breaks
        main.rename(tmp_path / "pm_gone")
        result = CliRunner().invoke(status_cmd, [str(wt), "--json"])
        assert result.exit_code == 0, f"status --json crashed: {result.output}"
        data = json.loads(result.output)
        assert data.get("freeze_unknown") is True, \
            f"Expected freeze_unknown=true, got {data}"
        assert data["frozen"] is None, \
            f"P10b: 'frozen' must be null when unknown, got {data['frozen']!r}"


# ---------------------------------------------------------------------------
# P2.4: apply_external refuses approvals when git_problem is set
# ---------------------------------------------------------------------------

class TestApplyExternalGitProblem:
    """A joined worktree with git_problem must refuse remote approvals
    but still apply remote denials."""

    def test_apply_external_refuses_approval_with_git_problem(self, tmp_path, monkeypatch):
        """Remote approval must be refused when git_problem is set."""
        from tests.security.test_m2_t12_remote import (
            _create_pending_request, _keygen, _setup_managed_workspace,
        )
        from tests.security.test_m2_t12b_review import _approvals

        bob, carol = _keygen(), _keygen()
        ctx = _setup_managed_workspace(
            tmp_path, monkeypatch,
            approver_sks=[(bob[0], bob[1], bob[2], "user-bob", "cli"),
                          (carol[0], carol[1], carol[2], "user-carol", "cli")])
        lay = ctx["lay"]
        rec = _create_pending_request(lay, "req-git-approve")
        approvals = _approvals(ctx, rec, "req-git-approve",
                               (bob[0], "user-bob"), (carol[0], "user-carol"))

        # Set git_problem to simulate broken Git metadata
        lay.git_problem = "Main project moved away"

        from sandbox.connector.approval import apply_external
        result = asyncio.run(apply_external(lay, "req-git-approve", approvals,
                                            clock=lambda: time.time()))
        assert result["status"] == "refused", \
            f"Remote approval must be refused with git_problem, got: {result}"
        assert "git" in result.get("reason", "").lower() or \
               "problem" in result.get("reason", "").lower(), \
            f"Refusal reason must mention git problem: {result}"

    def test_apply_external_allows_deny_with_git_problem(self, tmp_path, monkeypatch):
        """Remote deny must still be applied when git_problem is set."""
        from tests.security.test_m2_t12_remote import (
            _create_pending_request, _keygen, _make_remote_deny,
            _setup_managed_workspace,
        )

        bob, carol = _keygen(), _keygen()
        ctx = _setup_managed_workspace(
            tmp_path, monkeypatch,
            approver_sks=[(bob[0], bob[1], bob[2], "user-bob", "cli"),
                          (carol[0], carol[1], carol[2], "user-carol", "cli")])
        lay = ctx["lay"]
        rec = _create_pending_request(lay, "req-git-deny")
        deny = _make_remote_deny(
            carol[0], request_id="req-git-deny",
            command=rec["command"], fingerprint=rec["fingerprint"],
            policy_sequence=ctx["policy_sequence"],
            user_id="user-carol")

        # Set git_problem
        lay.git_problem = "Main project moved away"

        from sandbox.connector.approval import apply_external
        result = asyncio.run(apply_external(lay, "req-git-deny", [deny],
                                            clock=lambda: time.time()))
        # Deny should be applied (status "denied"), not refused
        assert result["status"] == "denied", \
            f"Remote deny must still apply with git_problem, got: {result}"


# ---------------------------------------------------------------------------
# Shared helpers for round 2 tests
# ---------------------------------------------------------------------------

def _add(main, name):
    path = main.parent / name
    git(main, "worktree", "add", "--detach", path, "HEAD")
    return path


def _start(root, sid="parent", source="startup"):
    from sandbox.connector.sessions import resolve_event
    return resolve_event("codex", {"hook_event_name": "SessionStart",
                                    "source": source, "cwd": str(root),
                                    "session_id": sid})


def _pin(layout, reviewer="bob"):
    from sandbox.connector.signing import ensure_signing_key
    keyhome.write_pin(layout, reviewer, ensure_signing_key(layout, reviewer))


@pytest.fixture
def family(tmp_path):
    """Main plus two worktrees, with sessions resolved to register the group."""
    main = repo(tmp_path / "main")
    left = _add(main, "left")
    right = _add(main, "right")
    workspace.resolve_session(main)
    workspace.resolve_session(left)
    workspace.resolve_session(right)
    return main, left, right


@contextmanager
def _membership_locked():
    _real = worktrees.exclusive

    @contextmanager
    def selective(path):
        if path.name == "membership.lock":
            raise OSError(36, "Resource temporarily unavailable")
        with _real(path):
            yield

    with patch.object(worktrees, "exclusive", selective):
        yield


def _call(root, sid, tool, args):
    from sandbox.connector import hook_eval
    payload = {"tool_name": tool, "tool_input": args,
               "cwd": str(root), "session_id": sid,
               "hook_event_name": "PreToolUse"}
    r = asyncio.run(hook_eval.pre_tool_use(payload, workspace.existing(root)))
    return r["hookSpecificOutput"]["permissionDecision"]


# ---------------------------------------------------------------------------
# Item 1: Bash refused after freeze with only local flag
# ---------------------------------------------------------------------------

class TestLocalFlagOnly:
    """When only the local flag could be written, the project must be frozen."""

    def test_bash_refused_after_local_only_freeze(self, family):
        main, left, right = family
        la = _start(left, "l1")
        real = worktrees.write_json

        def bad(p, d):
            if "families" in str(p):
                raise OSError(28, "No space left")
            return real(p, d)

        with patch.object(worktrees, "write_json", bad):
            worktrees.freeze(la, {"reason": "local_only"})

        assert _call(left, "l1", "Bash", {"command": "echo"}) == "deny"

    def test_status_agrees_with_local_only_freeze(self, family):
        main, left, right = family
        la = workspace.existing(left)
        real = worktrees.write_json

        def bad(p, d):
            if "families" in str(p):
                raise OSError(28, "No space left")
            return real(p, d)

        with patch.object(worktrees, "write_json", bad):
            worktrees.freeze(la, {"reason": "local_only"})

        result = CliRunner().invoke(status_cmd, [str(left), "--json"])
        assert result.exit_code == 0, result.output
        data = json.loads(result.output)
        assert data["frozen"] is True

    def test_unfreeze_clears_local_only_freeze(self, family):
        main, left, right = family
        la = workspace.existing(left)
        _pin(la)
        real = worktrees.write_json

        def bad(p, d):
            if "families" in str(p):
                raise OSError(28, "No space left")
            return real(p, d)

        with patch.object(worktrees, "write_json", bad):
            worktrees.freeze(la, {"reason": "local_only"})

        r = CliRunner().invoke(unfreeze_cmd, [str(left), "--reviewer", "bob"],
                               input="y\n")
        assert r.exit_code == 0, r.output
        assert worktrees.freeze_state(workspace.existing(left)) == "clear"


# ---------------------------------------------------------------------------
# Item 2: Unknown state
# ---------------------------------------------------------------------------

class TestUnknownState:
    """Unknown freeze state must deny hook, approve and broker."""

    def test_unknown_state_denied_by_hook(self, family):
        """A sibling whose group was removed after a freeze: state is unknown
        because we can't verify the group flag."""
        main, left, right = family
        _start(left, "l1")
        # Freeze via main so local flag is on main, not on left
        worktrees.freeze(workspace.existing(main), {"reason": "t"})
        group = worktrees.family(workspace.existing(left))
        # Remove the entire group dir AND the local flags on left
        shutil.rmtree(group)
        local_left = workspace.existing(left).state_dir / "quarantine.json"
        local_left.unlink(missing_ok=True)
        la = workspace.existing(left)
        assert worktrees.freeze_state(la) == "unknown"
        assert _call(left, "l1", "Bash", {"command": "echo"}) == "deny"

    def test_unknown_state_refused_by_approve(self, family):
        main, left, right = family
        la = workspace.existing(left)
        _pin(la)
        worktrees.freeze(workspace.existing(main), {"reason": "t"})
        group = worktrees.family(la)
        shutil.rmtree(group)
        local_left = la.state_dir / "quarantine.json"
        local_left.unlink(missing_ok=True)
        la2 = workspace.existing(left)
        result = asyncio.run(approval.approve(la2, "nope", "bob"))
        assert result["status"] == "refused"
        # Refusal can come from freeze_state check or git_problem check
        reason = result["reason"].lower()
        assert any(w in reason for w in ("unknown", "frozen", "git", "problem"))

    def test_unknown_state_shown_by_status_json(self, family):
        main, left, right = family
        worktrees.freeze(workspace.existing(main), {"reason": "t"})
        group = worktrees.family(workspace.existing(left))
        shutil.rmtree(group)
        # Remove all local flags so only the missing group makes it unknown
        for path in (main, left, right):
            lo = workspace.existing(path)
            (lo.state_dir / "quarantine.json").unlink(missing_ok=True)
            (lo.base / "tripwire_stop").unlink(missing_ok=True)
        result = CliRunner().invoke(status_cmd, [str(left), "--json"])
        assert result.exit_code == 0, result.output
        data = json.loads(result.output)
        assert data["freeze_unknown"] is True
        assert data["frozen"] is None

    def test_unknown_state_unfreeze_refuses(self, family):
        main, left, right = family
        la = workspace.existing(left)
        _pin(la)
        worktrees.freeze(workspace.existing(main), {"reason": "t"})
        group = worktrees.family(la)
        shutil.rmtree(group)
        local_left = la.state_dir / "quarantine.json"
        local_left.unlink(missing_ok=True)
        result = CliRunner().invoke(unfreeze_cmd, [str(left), "--reviewer", "bob"],
                                    input="y\n")
        assert result.exit_code != 0
        assert "unknown" in result.output.lower()


# ---------------------------------------------------------------------------
# Item 3: Second freeze during unfreeze survives
# ---------------------------------------------------------------------------

class TestSecondFreezeSurvives:
    """A second freeze that arrives during unfreeze must not be deleted."""

    def test_second_freeze_to_group_survives_unfreeze(self, family):
        main, left, right = family
        lc = workspace.existing(main)
        lcw = workspace.existing(left)
        _pin(lc)
        worktrees.freeze(lc, {"reason": "first"})

        from sandbox.connector.audit import FolderAudit
        orig = FolderAudit.append

        def inject_second_freeze(self_audit, record):
            orig(self_audit, record)
            if record.get("event") == "unfreeze":
                def no_lock(l):
                    raise OSError(36, "lock timeout")
                with patch.object(worktrees, "freeze_lock", no_lock):
                    worktrees.freeze(lcw, {"reason": "second"})

        with patch.object(FolderAudit, "append", inject_second_freeze):
            r = CliRunner().invoke(unfreeze_cmd, [str(main), "--reviewer", "bob"],
                                   input="y\n")

        # Unfreeze should fail (new freeze detected) or succeed but leave frozen
        for path in (main, left):
            assert tripwire.is_quarantined(workspace.existing(path)), \
                f"{path.name} must still be frozen after second freeze"

    def test_second_freeze_local_only_survives_unfreeze(self, family):
        main, left, right = family
        lc = workspace.existing(main)
        _pin(lc)
        worktrees.freeze(lc, {"reason": "first"})

        from sandbox.connector.audit import FolderAudit
        orig = FolderAudit.append

        def inject_local_freeze(self_audit, record):
            orig(self_audit, record)
            if record.get("event") == "unfreeze":
                local = workspace.existing(left).state_dir / "quarantine.json"
                local.parent.mkdir(parents=True, exist_ok=True)
                worktrees.write_json(local, {"reason": "second_local",
                                              "generation": "new_gen"})

        with patch.object(FolderAudit, "append", inject_local_freeze):
            r = CliRunner().invoke(unfreeze_cmd, [str(main), "--reviewer", "bob"],
                                   input="y\n")

        la = workspace.existing(left)
        assert tripwire.is_quarantined(la), \
            "Local-only second freeze must survive unfreeze"


# ---------------------------------------------------------------------------
# Item 4: Process killed between rename and delete
# ---------------------------------------------------------------------------

class TestKilledBetweenRenameAndDelete:
    """A process killed after renaming the flag aside must still read as frozen."""

    def test_aside_file_means_frozen(self, family):
        main, left, right = family
        la = workspace.existing(main)
        worktrees.freeze(la, {"reason": "test"})
        # Simulate: rename flag to .clearing but don't delete
        qf = la.state_dir / "quarantine.json"
        aside = qf.with_name(qf.name + worktrees._ASIDE_SUFFIX)
        os.replace(qf, aside)
        assert aside.is_file()
        assert not qf.is_file()
        # Must still read as frozen
        assert worktrees.freeze_state(workspace.existing(main)) == "frozen"

    def test_unfreeze_works_after_aside_cleanup(self, family):
        main, left, right = family
        la = workspace.existing(main)
        _pin(la)
        worktrees.freeze(la, {"reason": "test"})
        # Create an aside file (simulating interrupted unfreeze)
        qf = la.state_dir / "quarantine.json"
        aside = qf.with_name(qf.name + worktrees._ASIDE_SUFFIX)
        worktrees.write_json(aside, {"reason": "test"})
        qf.unlink(missing_ok=True)
        # Must still be frozen
        assert worktrees.freeze_state(workspace.existing(main)) == "frozen"
        # Unfreeze must clear it and exit 0
        r = CliRunner().invoke(unfreeze_cmd, [str(main), "--reviewer", "bob"],
                               input="y\n")
        assert r.exit_code == 0, f"unfreeze should exit 0, got {r.exit_code}: {r.output}"
        la2 = workspace.existing(main)
        assert worktrees.freeze_state(la2) == "clear", \
            "After unfreeze with aside file, state must be clear"


# ---------------------------------------------------------------------------
# Item 5: approve() catches reviewers.lock OSError
# ---------------------------------------------------------------------------

class TestApproveReviewersLock:
    """approve() must return refused when reviewers.lock times out."""

    def test_approve_refuses_on_lock_timeout(self, family):
        main, left, right = family
        la = workspace.existing(left)
        _pin(la)

        @contextmanager
        def lock_timeout(path):
            if path.name == "reviewers.lock":
                raise OSError(36, "Resource deadlock avoided")
            with worktrees.exclusive(path):
                yield

        with patch.object(workspace, "exclusive", lock_timeout):
            result = asyncio.run(approval.approve(la, "nope", "bob"))
        assert result["status"] == "refused"
        assert "lock" in result["reason"].lower()


# ---------------------------------------------------------------------------
# Item 4 (Q4): Solo project freeze-generation
# ---------------------------------------------------------------------------

class TestSoloFreezeGeneration:
    """freeze() must write freeze-generation for a project outside a group."""

    def test_solo_freeze_writes_generation(self, tmp_path):
        main = repo(tmp_path / "solo")
        init(main)
        la = workspace.existing(main)
        worktrees.freeze(la, {"reason": "test"})
        fg = la.state_dir / "freeze-generation"
        assert fg.is_file(), "freeze-generation must exist for a solo project"
        data = json.loads(fg.read_text(encoding="utf-8"))
        assert "id" in data

    def test_solo_scope_changes_after_freeze(self, tmp_path):
        from sandbox.connector.sessions import scope
        main = repo(tmp_path / "solo2")
        init(main)
        la = workspace.existing(main)
        before = scope(la)["revision"]
        worktrees.freeze(la, {"reason": "test"})
        after = scope(workspace.existing(main))["revision"]
        assert before != after, "scope revision must change after a solo freeze"


# ---------------------------------------------------------------------------
# Item 10: atomic explanation_id write
# ---------------------------------------------------------------------------

class TestAtomicExplanationId:
    """explanation_id must be written atomically to the local flag."""

    def test_explanation_id_written_to_local_flag(self, family):
        main, left, right = family
        la = _start(main, "m1")
        canaries = tripwire.mint("m1")
        tripwire.plant(main, canaries)
        state = la.state_dir / "canaries.json"
        state.parent.mkdir(parents=True, exist_ok=True)
        state.write_text(json.dumps(canaries), encoding="utf-8")

        payload = {"tool_name": "Read",
                   "tool_input": {"file_path": str(main / ".aws/credentials.bak")},
                   "cwd": str(main), "session_id": "m1",
                   "hook_event_name": "PreToolUse"}
        from sandbox.connector import hook_eval
        asyncio.run(hook_eval.pre_tool_use(payload, workspace.existing(main)))

        # The local flag should have explanation_id
        qf = la.state_dir / "quarantine.json"
        assert qf.is_file()
        data = json.loads(qf.read_text(encoding="utf-8"))
        assert "explanation_id" in data, \
            "explanation_id must be written to the local flag"


# ---------------------------------------------------------------------------
# Round 3 item 7: tests that round 2 left out
# ---------------------------------------------------------------------------

def _repoint(fw, g, name):
    """Repoint worktree fw to look like it belongs under g."""
    git(g, "worktree", "add", "--detach", fw.parent / name, "HEAD")
    adm = Path((fw.parent / name / ".git").read_text().strip()[8:])
    (fw / ".git").unlink()
    (fw / ".git").write_text("gitdir: " + adm.as_posix() + "\n")
    (adm / "gitdir").write_text((fw / ".git").as_posix() + "\n")


def _ini(w):
    """Run haltwire init and return (exit_code, filtered_lines)."""
    with patch("sandbox.connector.install._resolve_shells", return_value={}):
        o = CliRunner().invoke(init_cmd, [str(w), "--no-claude", "--no-mcp",
                                           "--no-canaries"], input="y\n" * 5)
    lines = [l.strip() for l in o.output.splitlines()
             if "registration" in l or "rozen" in l or l.startswith("Error")]
    return o.exit_code, lines


class TestInitRePointedWorktree:
    """init on a re-pointed worktree: success, and refused when the
    old group is frozen, unknown or missing."""

    def test_init_repoint_success(self, tmp_path):
        """Re-pointed worktree with healthy old group: init succeeds,
        record points to new main, state is clear, new session works."""
        main = repo(tmp_path / "am")
        wt = tmp_path / "aw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "a0")
        _start(wt, "a1")
        g2 = repo(tmp_path / "gm")
        _start(g2, "g0")
        _repoint(wt, g2, "g2")
        exit_code, lines = _ini(wt)
        assert exit_code == 0, f"init should succeed: {lines}"
        # Record must point to the new main
        from sandbox.connector.worktrees import _registry
        from sandbox.connector.workspace import _identity
        reg = _registry() / (_identity(wt.resolve()) + ".json")
        data = json.loads(reg.read_text(encoding="utf-8"))
        assert str(g2.resolve()) == str(Path(data["main"]).resolve()), \
            f"Record must point to new main {g2}, got {data['main']}"
        # State directly after init must be clear
        assert worktrees.freeze_state(workspace.existing(wt)) == "clear", \
            "State directly after re-point init must be clear"
        # A new session must work
        la = _start(wt, "a2")
        assert not tripwire.is_quarantined(la), \
            "New session on re-pointed worktree must not be frozen"

    def test_init_repoint_local_flag_carried(self, tmp_path):
        """Re-pointed worktree with only a local flag: init carries the flag."""
        main = repo(tmp_path / "bm")
        wt = tmp_path / "bw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "b0")
        _start(wt, "b1")
        real = worktrees.write_json

        def bad(p, d):
            if "families" in str(p):
                raise OSError(28, "full")
            return real(p, d)

        with patch.object(worktrees, "write_json", bad):
            worktrees.freeze(workspace.existing(wt), {"reason": "t"})
        g2 = repo(tmp_path / "gm2")
        _start(g2, "g0")
        _repoint(wt, g2, "g3")
        exit_code, lines = _ini(wt)
        assert exit_code == 0, f"init should succeed for local-only: {lines}"
        assert tripwire.is_quarantined(workspace.existing(wt)), \
            "worktree must still be frozen after init (flag carried)"

    def test_init_repoint_frozen_old_group_refused(self, tmp_path):
        """Re-pointed worktree with frozen old group: init must refuse."""
        main = repo(tmp_path / "cm")
        wt = tmp_path / "cw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "c0")
        _start(wt, "c1")
        # Freeze the entire group so the old group flag exists.
        worktrees.freeze(workspace.existing(main), {"reason": "group_frozen"})
        g2 = repo(tmp_path / "gm3")
        _start(g2, "g0")
        _repoint(wt, g2, "g5")
        exit_code, lines = _ini(wt)
        assert exit_code != 0, f"init must refuse re-pointed frozen group: {lines}"

    def test_init_repoint_missing_old_group_refused(self, tmp_path):
        """Re-pointed worktree with missing old group: init must refuse."""
        main = repo(tmp_path / "cm")
        wt = tmp_path / "cw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "c0")
        _start(wt, "c1")
        # Remove the old group directory
        group = worktrees.family(workspace.existing(main))
        shutil.rmtree(group)
        g2 = repo(tmp_path / "gm3")
        _start(g2, "g0")
        _repoint(wt, g2, "g4")
        exit_code, lines = _ini(wt)
        assert exit_code != 0, f"init must refuse re-pointed with missing group: {lines}"


class TestInitDamagedRecordFrozenGroup:
    """init on a damaged record in a frozen group: frozen at every moment."""

    def test_init_damaged_record_frozen_group_stays_frozen(self, tmp_path):
        """init must not lose a freeze when the record is damaged.
        The worktree must be frozen at the moment the record is replaced
        and still frozen at the end."""
        main = repo(tmp_path / "dm")
        wt = tmp_path / "dw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "d0")
        la = _start(wt, "d1")
        worktrees.freeze(workspace.existing(main), {"reason": "t"})
        # Damage the record
        from sandbox.connector.worktrees import _registry
        from sandbox.connector.workspace import _identity
        reg = _registry() / (_identity(wt.resolve()) + ".json")
        reg.write_text("[]")
        # Intercept write_json to check state at the moment a record write happens
        frozen_during_write = []
        real_wj = worktrees.write_json

        def spy(p, d):
            if str(p) == str(reg):
                frozen_during_write.append(
                    tripwire.is_quarantined(workspace.existing(wt)))
            return real_wj(p, d)

        with patch.object(worktrees, "write_json", spy):
            exit_code, lines = _ini(wt)
        assert tripwire.is_quarantined(workspace.existing(wt)), \
            "Must stay frozen after init with damaged record in frozen group"
        # At the moment the record was replaced, the project was still frozen
        if frozen_during_write:
            assert all(frozen_during_write), \
                "Must be frozen at the moment the record is replaced"

    def test_init_damaged_record_disk_error_stays_frozen(self, tmp_path):
        """init with a disk error: exit non-zero, record preserved, still frozen."""
        main = repo(tmp_path / "em")
        wt = tmp_path / "ew"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "e0")
        _start(wt, "e1")
        worktrees.freeze(workspace.existing(main), {"reason": "t"})
        from sandbox.connector.worktrees import _registry
        from sandbox.connector.workspace import _identity
        reg = _registry() / (_identity(wt.resolve()) + ".json")
        reg.write_text("[]")

        def no_write(p, d):
            raise OSError(28, "full")

        with patch.object(worktrees, "write_json", no_write):
            exit_code, lines = _ini(wt)
        assert exit_code != 0, \
            "init must exit non-zero when write fails on a frozen project"
        assert reg.exists(), \
            "Damaged record must not be deleted on disk error"
        assert tripwire.is_quarantined(workspace.existing(wt)), \
            "Worktree must still be frozen after disk error"




class TestScopeAfterFreezeAndUnfreeze:
    """R1: scope revision must differ after freeze AND unfreeze."""

    def test_solo_scope_changes_after_freeze_and_unfreeze(self, tmp_path):
        """R1: a solo project's scope must change after freeze+unfreeze."""
        from sandbox.connector.sessions import scope
        from sandbox.connector.signing import ensure_signing_key

        main = repo(tmp_path / "solo")
        init(main)
        la = workspace.existing(main)
        keyhome.write_pin(la, "bob", ensure_signing_key(la, "bob"))
        before = scope(la)["revision"]
        worktrees.freeze(la, {"reason": "t"})
        r = CliRunner().invoke(unfreeze_cmd, [str(main), "--reviewer", "bob"])
        assert r.exit_code == 0, r.output
        after = scope(workspace.existing(main))["revision"]
        assert before != after, \
            "scope revision must differ after freeze+unfreeze (R1)"

    def test_group_scope_changes_after_freeze_and_unfreeze(self, family):
        """R1b-d: group members' scope must change after freeze+unfreeze."""
        from sandbox.connector.sessions import scope

        main, left, right = family
        lm = workspace.existing(main)
        _pin(lm)
        before_m = scope(lm)["revision"]
        before_l = scope(workspace.existing(left))["revision"]
        worktrees.freeze(lm, {"reason": "t"})
        r = CliRunner().invoke(unfreeze_cmd, [str(main), "--reviewer", "bob"],
                               input="y\n")
        assert r.exit_code == 0, r.output
        after_m = scope(workspace.existing(main))["revision"]
        after_l = scope(workspace.existing(left))["revision"]
        assert before_m != after_m, "R1b: main scope must change"
        assert before_l != after_l, "R1c: worktree scope must change"


class TestAsideFileUnfreeze:
    """R2: aside files left by a killed unfreeze must be handled."""

    def test_solo_aside_file_frozen_then_unfrozen(self, tmp_path):
        """R2a-b: unfreeze handles .clearing file."""
        main = repo(tmp_path / "solo")
        init(main)
        la = workspace.existing(main)
        _pin(la)
        worktrees.freeze(la, {"reason": "t"})
        qf = la.state_dir / "quarantine.json"
        aside = qf.with_name(qf.name + ".clearing")
        os.replace(qf, aside)
        (la.base / "tripwire_stop").unlink(missing_ok=True)
        assert worktrees.freeze_state(workspace.existing(main)) == "frozen"
        r = CliRunner().invoke(unfreeze_cmd, [str(main), "--reviewer", "bob"])
        assert r.exit_code == 0, f"unfreeze failed: {r.output}"
        assert not tripwire.is_quarantined(workspace.existing(main)), \
            "R2b: must be clear after unfreeze"

    def test_aside_delete_fails_exits_nonzero(self, tmp_path):
        """R2e-f: when the aside file cannot be deleted, exit non-zero
        and the workspace stays frozen."""
        main = repo(tmp_path / "solo2")
        init(main)
        la = workspace.existing(main)
        _pin(la)
        worktrees.freeze(la, {"reason": "t"})

        real_unlink = Path.unlink

        def no_unlink(self, *a, **kw):
            if self.name.endswith(".clearing"):
                raise PermissionError(13, "in use")
            return real_unlink(self, *a, **kw)

        with patch.object(Path, "unlink", no_unlink):
            r = CliRunner().invoke(unfreeze_cmd, [str(main), "--reviewer", "bob"])
        assert r.exit_code != 0, \
            "R2e: must exit non-zero when aside delete fails"
        assert tripwire.is_quarantined(workspace.existing(main)), \
            "R2f: must stay frozen when aside delete fails"


class TestInitCarriesFreezeFromAutomatic:
    """R6: init must carry a freeze from automatic storage."""

    def test_automatic_project_freeze_survives_init(self, tmp_path):
        """R6a-c: a frozen automatic project stays frozen after init."""
        main = repo(tmp_path / "solo")
        _start(main, "s0")
        la = workspace.existing(main)
        worktrees.freeze(la, {"reason": "t"})
        assert tripwire.is_quarantined(la), "must be frozen"
        exit_code, lines = _ini(main)
        assert exit_code == 0, f"init failed: {lines}"
        la2 = workspace.existing(main)
        assert tripwire.is_quarantined(la2), \
            "R6b: freeze must survive init"

    def test_automatic_group_freeze_survives_init(self, tmp_path):
        """R6d-g: a frozen group stays frozen after init in a worktree
        and after init in the main."""
        main = repo(tmp_path / "gm")
        wt = tmp_path / "gw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "g0")
        _start(wt, "g1")
        worktrees.freeze(workspace.existing(main), {"reason": "t"})
        exit_code, _ = _ini(wt)
        assert exit_code == 0
        assert tripwire.is_quarantined(workspace.existing(wt)), \
            "R6e: worktree must stay frozen after init"
        exit_code, _ = _ini(main)
        assert exit_code == 0
        assert tripwire.is_quarantined(workspace.existing(main)), \
            "R6g: main must stay frozen after init"
        assert tripwire.is_quarantined(workspace.existing(wt)), \
            "R6g: worktree must stay frozen after init in main"


# ---------------------------------------------------------------------------
# Item 1 (S5c-S5e): init must never delete .sandbox on carry_freeze failure
# ---------------------------------------------------------------------------

class TestInitNeverDeletesSandbox:
    """When carry_freeze fails, init must not delete .sandbox."""

    def test_carry_freeze_failure_preserves_audit_log(self, tmp_path):
        """S5c-d: a person's audit log survives a carry_freeze failure."""
        main = repo(tmp_path / "k")
        init(main)
        la = workspace.existing(main)
        worktrees.freeze(la, {"reason": "old"})
        # Plant some audit data and policy, then clear the freeze
        audit_dir = la.audit_dir / "mine"
        audit_dir.mkdir(parents=True, exist_ok=True)
        (audit_dir / "records.jsonl").write_text("x", encoding="utf-8")
        (la.state_dir / "quarantine.json").unlink(missing_ok=True)
        (la.base / "tripwire_stop").unlink(missing_ok=True)

        real = worktrees.write_json

        def bad(p, d):
            if p.name.startswith("quarantine.json"):
                raise OSError(28, "full")
            return real(p, d)

        with patch.object(worktrees, "write_json", bad):
            exit_code, lines = _ini(main)
        assert (main / ".sandbox" / "audit" / "mine" / "records.jsonl").exists(), \
            "S5d: the person's audit log must survive carry_freeze failure"

    def test_carry_freeze_failure_preserves_policy(self, tmp_path):
        """S5e: policy file survives a carry_freeze failure."""
        main = repo(tmp_path / "k2")
        init(main)
        la = workspace.existing(main)
        worktrees.freeze(la, {"reason": "old"})
        (la.state_dir / "quarantine.json").unlink(missing_ok=True)
        (la.base / "tripwire_stop").unlink(missing_ok=True)

        real = worktrees.write_json

        def bad(p, d):
            if p.name.startswith("quarantine.json"):
                raise OSError(28, "full")
            return real(p, d)

        with patch.object(worktrees, "write_json", bad):
            exit_code, lines = _ini(main)
        assert FolderLayout(main).policy_file.exists(), \
            "S5e: policy must survive carry_freeze failure"

    def test_init_again_after_carry_freeze_failure_works(self, tmp_path):
        """After a carry_freeze failure, running init again must work."""
        main = repo(tmp_path / "retry")
        init(main)
        la = workspace.existing(main)
        worktrees.freeze(la, {"reason": "old"})
        (la.state_dir / "quarantine.json").unlink(missing_ok=True)
        (la.base / "tripwire_stop").unlink(missing_ok=True)

        real = worktrees.write_json
        fail_once = [True]

        def bad(p, d):
            if p.name.startswith("quarantine.json") and fail_once[0]:
                fail_once[0] = False
                raise OSError(28, "full")
            return real(p, d)

        with patch.object(worktrees, "write_json", bad):
            exit_code1, _ = _ini(main)
        # First run may fail; second must succeed
        exit_code2, lines2 = _ini(main)
        assert exit_code2 == 0, f"init again after failure must work: {lines2}"


# ---------------------------------------------------------------------------
# Item 2 (S5b): init removes carried flags after trust.record succeeds
# ---------------------------------------------------------------------------

class TestInitRemovesCarriedFlags:
    """After trust.record, init removes the flags that were carried from
    old storage, but only if their bytes still match."""

    def test_carried_flag_removed_after_init(self, tmp_path):
        """S5b: a freeze that a person cleared should not come back."""
        main = repo(tmp_path / "s5b")
        _start(main, "s0")
        la = workspace.existing(main)
        worktrees.freeze(la, {"reason": "old"})
        # init carries the freeze
        exit_code, _ = _ini(main)
        assert exit_code == 0
        la2 = workspace.existing(main)
        assert tripwire.is_quarantined(la2), "must be frozen after init"
        # Unfreeze
        _pin(la2)
        r = CliRunner().invoke(unfreeze_cmd, [str(main), "--reviewer", "bob"],
                               input="y\n")
        assert r.exit_code == 0, f"unfreeze failed: {r.output}"
        assert not tripwire.is_quarantined(workspace.existing(main))
        # Init again: the freeze must NOT come back
        exit_code2, _ = _ini(main)
        assert exit_code2 == 0
        assert not tripwire.is_quarantined(workspace.existing(main)), \
            "S5b: a cleared freeze must not come back after init"


# ---------------------------------------------------------------------------
# Item 4: check_repoint_before_init improvements
# ---------------------------------------------------------------------------

class TestCheckRepointExceptions:
    """check_repoint_before_init: OSError while checking old group must refuse."""

    def test_oserror_checking_old_group_refuses(self, tmp_path):
        """An OSError while checking the old group must refuse init."""
        main = repo(tmp_path / "cm")
        wt = tmp_path / "cw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "c0")
        _start(wt, "c1")
        g2 = repo(tmp_path / "gm3")
        _start(g2, "g0")
        _repoint(wt, g2, "g5")

        def bad(p):
            raise PermissionError(13, "denied")

        with patch.object(worktrees, "_any_flag_in", bad):
            exit_code, lines = _ini(wt)
        assert exit_code != 0, \
            "init must refuse when checking old group raises OSError"


# ---------------------------------------------------------------------------
# Item 5: freeze_clear error categories
# ---------------------------------------------------------------------------

class TestFreezeClearErrorCategories:
    """freeze_clear must distinguish lock timeout from audit failure."""

    def test_audit_failure_does_not_remove_flags(self, tmp_path):
        """S6a: when the audit log cannot be written, nothing is removed."""
        main = repo(tmp_path / "s6a")
        init(main)
        la = workspace.existing(main)
        _pin(la)
        worktrees.freeze(la, {"reason": "t"})

        from sandbox.connector.audit import FolderAudit

        def bad(self_audit, record):
            raise OSError(28, "audit disk full")

        with patch.object(FolderAudit, "append", bad):
            r = CliRunner().invoke(unfreeze_cmd,
                                   [str(main), "--reviewer", "bob"],
                                   input="y\n")
        assert r.exit_code != 0, "unfreeze must fail when audit is not writable"
        assert tripwire.is_quarantined(workspace.existing(main)), \
            "S6b: must stay frozen when audit log fails"


# ---------------------------------------------------------------------------
# Item 6: TUI action_unfreeze with unknown state
# ---------------------------------------------------------------------------

class TestTuiUnfreezeUnknownState:
    """Pressing u in the TUI while state is unknown must show a message,
    not raise WorkspaceError."""

    def test_tui_unfreeze_unknown_does_not_raise(self, tmp_path):
        """S6: TUI unfreeze on unknown state shows message, no exception."""
        main = repo(tmp_path / "tm")
        wt = tmp_path / "tw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "t0")
        _start(wt, "t1")
        worktrees.freeze(workspace.existing(main), {"reason": "t"})
        group = worktrees.family(workspace.existing(wt))
        shutil.rmtree(group)
        la = workspace.existing(wt)
        (la.state_dir / "quarantine.json").unlink(missing_ok=True)
        (la.base / "tripwire_stop").unlink(missing_ok=True)
        assert worktrees.freeze_state(la) == "unknown"

        # Simulate the TUI action_unfreeze path
        from sandbox.tui import app as tui_app
        msgs = []

        class FakeApp:
            _layout = la
            app = type("X", (), {
                "call_from_thread": staticmethod(lambda f, *a, **k: f(*a, **k)),
            })()

            def notify(self, msg, **kw):
                msgs.append(msg)

            def push_screen(self, *a, **kw):
                msgs.append("dialog opened")

            def _do_refresh(self):
                pass

        fake = FakeApp()
        # action_unfreeze takes the snapshot before showing the dialog.
        # With unknown state, it should not open the dialog.
        tui_app.HaltwireApp.action_unfreeze(fake)
        assert "dialog opened" not in msgs, \
            "S6: TUI must not open dialog when state is unknown"


# ---------------------------------------------------------------------------
# T2: init in worktrees whose main project was moved away
# ---------------------------------------------------------------------------

class TestInitMainMovedAway:
    """init must not fail when the main project was moved away (T2)."""

    def test_init_worktree_main_moved_away(self, tmp_path):
        """T2: init succeeds when the main project was moved away."""
        main = repo(tmp_path / "am")
        wt = tmp_path / "aw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "a0")
        _start(wt, "a1")
        # Move the main project away
        main.rename(tmp_path / "am_gone")
        exit_code, lines = _ini(wt)
        assert exit_code == 0, f"T2: init must not fail when main moved: {lines}"

    def test_init_folder_haltwire_never_seen(self, tmp_path):
        """T2b: init succeeds in a folder haltwire has never seen."""
        fresh = repo(tmp_path / "fresh")
        exit_code, lines = _ini(fresh)
        assert exit_code == 0, f"T2b: init in fresh folder must work: {lines}"

    def test_init_worktree_unreviewed_main(self, tmp_path):
        """T2c: init succeeds when the main project is merely unreviewed."""
        main = repo(tmp_path / "cm")
        wt = tmp_path / "cw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "c0")
        _start(wt, "c1")
        # init the worktree first (makes the main reviewed)
        init(wt)
        # Remove trust from the main so it is unreviewed
        from sandbox.connector import keyhome as _kh
        lay = workspace.existing(main)
        kdir = _kh.workspace_key_dir(lay)
        (kdir / "trust.json").unlink(missing_ok=True)
        # init in the worktree should still succeed
        exit_code, lines = _ini(wt)
        assert exit_code == 0, \
            f"T2c: init must not fail when main is unreviewed: {lines}"

    def test_frozen_worktree_main_moved_stays_frozen(self, tmp_path):
        """A frozen worktree whose main was moved must not read as clear."""
        main = repo(tmp_path / "fm")
        wt = tmp_path / "fw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "f0")
        _start(wt, "f1")
        worktrees.freeze(workspace.existing(main), {"reason": "t"})
        assert tripwire.is_quarantined(workspace.existing(wt))
        # Move the main
        main.rename(tmp_path / "fm_gone")
        # Init - it must not clear the freeze
        exit_code, _ = _ini(wt)
        la = workspace.existing(wt)
        fs = worktrees.freeze_state(la)
        assert fs != "clear", \
            "Frozen worktree whose main moved must not become clear"


# ---------------------------------------------------------------------------
# T4: init in main project must update group main.json
# ---------------------------------------------------------------------------

class TestInitUpdatesGroupMain:
    """init in a main project must update families/.../main.json (T4)."""

    def test_init_main_updates_group_main_json(self, tmp_path):
        """T4b: after init in main, worktree sessions still work."""
        main = repo(tmp_path / "am")
        wt = tmp_path / "aw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "a0")
        _start(wt, "a1")
        # Init in the main project (creates new workspace id)
        init(main)
        # A session in the worktree must work, not raise
        la = _start(wt, "a2")
        assert la is not None, \
            "T4b: worktree session must work after init in main"

    def test_init_main_worktree_session_after_reinit(self, tmp_path):
        """T4d-e: a second init in main does not break worktrees."""
        main = repo(tmp_path / "bm")
        wt = tmp_path / "bw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "b0")
        _start(wt, "b1")
        init(main)
        # Second init
        init(main)
        la = _start(wt, "b2")
        assert la is not None, \
            "T4e: worktree session must work after re-init in main"

    def test_frozen_group_stays_frozen_after_main_init(self, tmp_path):
        """T4f-g: init in main preserves the freeze for all members."""
        main = repo(tmp_path / "fm")
        wt = tmp_path / "fw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "f0")
        _start(wt, "f1")
        worktrees.freeze(workspace.existing(main), {"reason": "t"})
        assert tripwire.is_quarantined(workspace.existing(main))
        assert tripwire.is_quarantined(workspace.existing(wt))
        init(main)
        assert tripwire.is_quarantined(workspace.existing(main)), \
            "T4f: main must stay frozen after init"
        assert tripwire.is_quarantined(workspace.existing(wt)), \
            "T4g: worktree must stay frozen after init in main"


# ---------------------------------------------------------------------------
# Item 6 (round 6): _repoint_check must refuse missing old group inside lock
# ---------------------------------------------------------------------------

class TestRepointCheckMissingGroupInsideLock:
    """The repoint check must also refuse when the group disappears
    between the first check and the locked check."""

    def test_repoint_missing_group_inside_lock(self, tmp_path):
        """Group removed between first check and lock: init must refuse."""
        main = repo(tmp_path / "cm")
        wt = tmp_path / "cw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "c0")
        _start(wt, "c1")
        g2 = repo(tmp_path / "gm")
        _start(g2, "g0")

        group = worktrees.family(workspace.existing(main))
        # Repoint the worktree
        _repoint(wt, g2, "g5")
        # Remove the old group AFTER the first check would pass
        shutil.rmtree(group)
        exit_code, lines = _ini(wt)
        assert exit_code != 0, \
            "Init must refuse when old group disappears before locked check"


# ---------------------------------------------------------------------------
# R3b / T5: status after init for a worktree with automatic storage
# ---------------------------------------------------------------------------

class TestStatusAfterInitAutomatic:
    """After init carries a freeze from automatic storage, status must
    show frozen immediately, without needing a session first."""

    def test_status_frozen_after_init_healthy_main(self, tmp_path):
        """R3b: init carries local freeze, status shows frozen right after."""
        main = repo(tmp_path / "am")
        wt = tmp_path / "aw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "a0")
        _start(wt, "a1")
        # Freeze with only local flag
        real = worktrees.write_json

        def bad(p, d):
            if "families" in str(p):
                raise OSError(28, "full")
            return real(p, d)

        with patch.object(worktrees, "write_json", bad):
            worktrees.freeze(workspace.existing(wt), {"reason": "t"})
        exit_code, _ = _ini(wt)
        assert exit_code == 0, "init must succeed"
        assert tripwire.is_quarantined(workspace.existing(wt)), \
            "R3b: status must show frozen right after init"

    def test_status_frozen_after_init_main_moved(self, tmp_path):
        """T5e: even when the main project was moved away."""
        main = repo(tmp_path / "bm")
        wt = tmp_path / "bw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "b0")
        _start(wt, "b1")
        real = worktrees.write_json

        def bad(p, d):
            if "families" in str(p):
                raise OSError(28, "full")
            return real(p, d)

        with patch.object(worktrees, "write_json", bad):
            worktrees.freeze(workspace.existing(wt), {"reason": "t"})
        main.rename(tmp_path / "bm_gone")
        exit_code, _ = _ini(wt)
        assert exit_code == 0, "init must still succeed"
        assert tripwire.is_quarantined(workspace.existing(wt)), \
            "T5e: status must show frozen after init with moved main"

    def test_session_denied_after_init_with_freeze(self, tmp_path):
        """T5f: a session after init is denied when the worktree is frozen."""
        main = repo(tmp_path / "cm")
        wt = tmp_path / "cw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        _start(main, "c0")
        _start(wt, "c1")
        real = worktrees.write_json

        def bad(p, d):
            if "families" in str(p):
                raise OSError(28, "full")
            return real(p, d)

        with patch.object(worktrees, "write_json", bad):
            worktrees.freeze(workspace.existing(wt), {"reason": "t"})
        exit_code, _ = _ini(wt)
        assert exit_code == 0
        assert _call(wt, "c2", "Bash", {"command": "echo"}) == "deny", \
            "T5f: Bash must be denied in a frozen worktree after init"


# ---------------------------------------------------------------------------
# T6: damaged record + frozen group + unreviewed main
# ---------------------------------------------------------------------------

class TestDamagedRecordUnreviewedMain:
    """init must not turn a frozen worktree into joined=False when the
    main project is unreviewed."""

    def test_damaged_record_unreviewed_main_refuses(self, tmp_path):
        """T6: init refuses when main is unreviewed, record is unchanged."""
        main = repo(tmp_path / "dm")
        wt = tmp_path / "dw"
        git(main, "worktree", "add", "--detach", wt, "HEAD")
        # init the main so it has .sandbox (not just automatic)
        init(main)
        _start(wt, "d1")
        worktrees.freeze(workspace.existing(main), {"reason": "t"})
        from sandbox.connector.worktrees import _registry
        from sandbox.connector.workspace import _identity, storage
        reg = _registry() / (_identity(wt.resolve()) + ".json")
        reg.write_text("[]")
        # Remove trust from the main project so main_layout raises
        # "Unreviewed main project".
        lay_main = FolderLayout(main)
        wsid_file = lay_main.base / "workspace_id"
        if wsid_file.exists():
            home = storage(main)
            wsid_val = wsid_file.read_text(encoding="ascii").strip()
            trust_file = home / wsid_val / "trust.json"
            trust_file.unlink(missing_ok=True)
        exit_code, lines = _ini(wt)
        assert exit_code != 0, \
            f"T6: init must refuse when main is unreviewed: {lines}"
        assert tripwire.is_quarantined(workspace.existing(wt)), \
            "T6a: worktree must stay frozen"
