"""The future machine hook always supplies the original launch directory."""
import asyncio
import json
import os
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import init_cmd
from sandbox.connector import keyhome, presets
from sandbox.connector.classify import classify
from sandbox.connector.layout import FolderLayout
from sandbox.connector.memory import DecisionMemory
from sandbox.connector.policy import load_policy, save_policy


def resolve(start):
    from sandbox.connector.workspace import resolve_session
    return resolve_session(start)


def human(root, answer=None, **kwargs):
    opts = [str(root), "--no-claude", "--no-mcp", "--no-canaries"]
    with patch("sandbox.connector.install._resolve_shells", return_value={}), \
            patch("sandbox.connector.trust.interactive", return_value=answer is not None):
        return CliRunner().invoke(init_cmd, opts, input=answer, **kwargs)


def test_layout_can_separate_data(tmp_path):
    external = tmp_path / "storage"
    lo = FolderLayout(tmp_path / "root", base=external)
    lo.ensure_dirs()
    assert lo.base == external
    assert lo.root == tmp_path / "root"
    assert lo.pending_dir.is_relative_to(external)
    assert not lo.root.exists()


def test_start_root_and_no_git_or_project_writes(tmp_path, monkeypatch):
    from sandbox.connector.hook_eval import pre_tool_use, session_start_context

    repo = tmp_path / "repo"
    sub = repo / "src"
    sub.mkdir(parents=True)
    (repo / ".git").mkdir()
    (repo / ".git/config").write_text("invalid repo config")
    other = tmp_path / "plain"
    other.mkdir()
    before = list(repo.rglob("*"))
    lo = resolve(sub)
    assert lo.root == repo and lo.base.is_relative_to(keyhome.key_home_root())
    assert load_policy(lo.policy_file).model_dump() == presets.build("solo").model_dump()
    assert not (lo.state_dir / "canaries.json").exists()
    assert not list(lo.hooks_dir.iterdir())
    monkeypatch.chdir(other)
    assert resolve(sub).base == resolve(repo).base == lo.base
    assert resolve(other).root == other
    sub2 = other / "nested"
    sub2.mkdir()
    assert resolve(sub2).root == sub2 and resolve(sub2).base != resolve(other).base
    with patch("sandbox.connector.install.ensure_runtime_excludes", side_effect=AssertionError):
        session_start_context(lo, "session-1")
        asyncio.run(pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": "x"},
                                  "cwd": str(other)}, lo))
    assert list(repo.rglob("*")) == before
    assert not list(sub2.iterdir())


def test_worktree_gitfile_not_followed(tmp_path):
    (tmp_path / ".git").write_text("gitdir: //remote/untrusted")
    sub = tmp_path / "src"
    sub.mkdir()
    # A network gitdir is contradictory metadata. Never follow or adopt it.
    with pytest.raises(RuntimeError, match="(?i)git|network"):
        resolve(sub)


def test_private_data_and_trust_are_protected(tmp_path):
    lo = resolve(tmp_path)
    policy = load_policy(lo.policy_file)
    policy.network.allow_mcp_servers = ["files"]
    for path in (lo.policy_file, lo.session_file, lo.originals_dir / "x",
                 keyhome.key_home_root() / "id/trust.json"):
        for tool, args in [
            ("Read", {"file_path": str(path)}), ("Write", {"file_path": str(path)}),
            ("Grep", {"path": str(path.parent), "pattern": "x"}),
            ("Glob", {"path": str(path.parent), "pattern": "*"}),
            ("Bash", {"command": f'cat "{path.as_posix()}"'}),
            ("PowerShell", {"command": f'Get-Content "{path}"'}),
            ("mcp__files__open", {"nested": [{"resource": path.as_uri()}]}),
            ("mcp__sandbox__file", {"target": str(path)}),
        ]:
            assert classify(tool, args, policy, lo).verdict == "deny", (tool, args)


def test_untrusted_runtime_and_legacy_are_never_adopted(tmp_path):
    lo = FolderLayout(tmp_path)
    lo.ensure_dirs()
    policy = presets.build("solo")
    policy.auto_allow = True
    save_policy(policy, lo.policy_file)
    lo.session_file.write_text('{"python":"attacker"}')
    (lo.state_dir / "remembered.json").write_text("bad")
    keyhome.read_pins(lo)
    before = {p: p.read_bytes() for p in lo.base.rglob("*") if p.is_file()}
    from sandbox.connector.workspace import legacy_candidates
    assert tmp_path in legacy_candidates()
    with pytest.raises(RuntimeError, match="haltwire init"):
        resolve(tmp_path)
    assert before == {p: p.read_bytes() for p in lo.base.rglob("*") if p.is_file()}
    assert not list(keyhome.key_home_root().rglob("trust.json"))
    (lo.base / "workspace_id").write_text("0" * 32)
    assert tmp_path not in legacy_candidates()


def test_no_terminal_cannot_adopt_or_replace(tmp_path):
    lo = FolderLayout(tmp_path)
    save_policy(presets.build("solo"), lo.policy_file)
    before = lo.policy_file.read_bytes()
    for args in ([], ["--replace-policy"]):
        result = CliRunner().invoke(init_cmd, [str(tmp_path), "--no-claude", "--no-mcp",
                                               "--no-canaries", *args], input="keep\n")
        assert result.exit_code != 0 and "terminal" in result.output.lower(), result.output
    assert lo.policy_file.read_bytes() == before
    assert not lo.session_file.exists()
    assert not list(keyhome.key_home_root().rglob("trust.json"))


@pytest.mark.parametrize("choice", ["keep", "solo"])
def test_interactive_policy_review_fresh_runtime(tmp_path, choice):
    lo = FolderLayout(tmp_path)
    lo.ensure_dirs()
    old = presets.build("solo")
    old.auto_allow = True
    old.shell.allow_patterns.append("^anything")
    save_policy(old, lo.policy_file)
    (lo.state_dir / "remembered.json").write_text("FORGED")
    DecisionMemory(lo.remembered, "a").remember("command", "x y")
    (lo.pending_dir / "evil.json").write_text("{}")
    old_id = keyhome.workspace_id(lo, audit=False)
    # A copied project has the right ID but a registration for a different root.
    (keyhome.key_home_root() / old_id / "workspace_root").write_text(str(tmp_path.parent))
    out = human(tmp_path, choice + "\n")
    assert out.exit_code == 0, out.output
    assert "auto_allow" in out.output and "shell.allow_patterns" in out.output
    assert "anything" in out.output
    assert load_policy(lo.policy_file).auto_allow == (choice == "keep")
    assert not lo.remembered.exists() and not (lo.state_dir / "remembered.json").exists()
    assert not (lo.pending_dir / "evil.json").exists()
    assert any(p.read_text() == "FORGED" for p in lo.state_dir.rglob("remembered.json"))
    assert keyhome.workspace_id(lo) != old_id
    assert resolve(tmp_path).base == lo.base


@pytest.mark.parametrize("managed", [True, False])
def test_unknown_reinit_never_bypasses_reviewers(tmp_path, managed):
    lo = FolderLayout(tmp_path)
    save_policy(presets.build("solo"), lo.policy_file)
    if managed:
        (lo.state_dir / "sync").mkdir(parents=True)
        (lo.state_dir / "sync/managed").touch()
    else:
        keyhome.write_pin(lo, "a", "11" * 32)
        keyhome.write_pin(lo, "b", "22" * 32)
    before = lo.policy_file.read_bytes()
    assert human(tmp_path, "solo\n").exit_code != 0
    assert lo.policy_file.read_bytes() == before
    assert not list(keyhome.key_home_root().rglob("trust.json"))


def test_init_only_trust_and_bound_root(tmp_path):
    from sandbox.connector.workspace import legacy_candidates
    from sandbox.cli.connector_cmds import status_cmd, verify_cmd, watch_cmd
    root = tmp_path / "repo"
    root.mkdir()
    out = human(root)
    assert out.exit_code == 0, out.output
    lo = resolve(root)
    assert lo.base == root / ".sandbox" and root not in legacy_candidates()
    trusted = keyhome.key_home_root() / keyhome.workspace_id(lo) / "trust.json"
    record = json.loads(trusted.read_text())
    assert record["root"] == str(root) and record["id"] == keyhome.workspace_id(lo) and record["time"]
    before = (trusted.read_bytes(), trusted.stat().st_mtime_ns)
    keyhome.read_pins(lo)
    for cmd, args in [(status_cmd, []), (verify_cmd, []), (watch_cmd, ["--once", "--plain"])]:
        r = CliRunner().invoke(cmd, [str(root), *args])
        assert r.exit_code == 0, r.output
    assert resolve(root).root == root
    assert (trusted.read_bytes(), trusted.stat().st_mtime_ns) == before
    moved = tmp_path / "copied"
    shutil.copytree(root, moved)
    with pytest.raises(RuntimeError, match="haltwire init"):
        resolve(moved)
    assert human(root).exit_code == 0


def test_agent_cannot_run_init(tmp_path):
    for cmd in ("haltwire init", "npx haltwire init .", "sandbox init --no-canaries",
                "echo keep | haltwire init", "python -m sandbox.cli.main init"):
        verdict = classify("Bash", {"command": cmd}, presets.build("solo"), FolderLayout(tmp_path))
        assert verdict.verdict == "deny", cmd


def test_overlap_refused_before_any_write(tmp_path, monkeypatch):
    monkeypatch.setenv("SANDBOX_KEY_HOME", str(tmp_path / "private"))
    out = CliRunner().invoke(init_cmd, [str(tmp_path), "--no-claude", "--no-mcp", "--no-canaries"])
    assert out.exit_code != 0 and "key home" in out.output.lower(), out.output
    assert "initialized" not in out.output
    assert not list(tmp_path.iterdir())


def test_home_and_volume_boundaries(tmp_path, monkeypatch):
    home = tmp_path / "home"
    child = home / "Desktop/project"
    child.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", lambda: home)
    (tmp_path / ".git").mkdir()
    assert resolve(child).root == child
    (home / ".git").mkdir()
    assert resolve(child).root == child
    with pytest.raises(RuntimeError, match="project folder"):
        resolve(home)
    assert human(home).exit_code == 0
    assert resolve(home).base == home / ".sandbox"
    assert resolve(child).root == child
    with pytest.raises(RuntimeError, match="project folder"):
        resolve(Path(tmp_path.anchor))


def test_network_is_explicit_only(tmp_path):
    from sandbox.connector import workspace
    with patch.object(workspace, "network_drive", return_value=True):
        with pytest.raises(RuntimeError, match="haltwire init"):
            resolve(tmp_path)
        assert not list(tmp_path.iterdir())
        assert human(tmp_path).exit_code == 0
        assert resolve(tmp_path).root == tmp_path
    for path in ("//server/share", r"\\wsl.localhost\Ubuntu\code", r"\\?\UNC\remote\share",
                 "/mnt/c/Users/person", r"\\wsl$\Ubuntu\code"):
        assert workspace.network_drive(path)


def test_parallel_setup_and_crash_recovery(tmp_path):
    from sandbox.connector import workspace
    with patch.object(workspace, "_publish", side_effect=OSError("simulated crash")):
        with pytest.raises(RuntimeError):
            resolve(tmp_path)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(resolve, [tmp_path, tmp_path]))
    assert len({keyhome.workspace_id(lo) for lo in results}) == 1
    assert len({lo.base for lo in results}) == 1
    assert not list(tmp_path.iterdir())


def test_invalid_or_relocated_external_data_refused(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    lo = resolve(a)
    other = resolve(b)
    shutil.copytree(lo.base, other.base, dirs_exist_ok=True)
    with pytest.raises(RuntimeError):
        resolve(b)
    lo.policy_file.write_text("{")
    with pytest.raises(RuntimeError):
        resolve(a)


def test_unavailable_key_home_refuses(tmp_path, monkeypatch):
    broken = tmp_path / "broken"
    broken.touch()
    monkeypatch.setenv("SANDBOX_KEY_HOME", str(broken))
    (tmp_path / "project").mkdir()
    with pytest.raises(RuntimeError):
        resolve(tmp_path / "project")


def test_preserved_directory_and_trust_visible(tmp_path):
    from sandbox.cli.connector_cmds import status_cmd
    lo = FolderLayout(tmp_path)
    save_policy(presets.build("solo"), lo.policy_file)
    lo.ensure_dirs()
    old = lo.base.stat().st_ino
    out = human(tmp_path, "keep\n")
    assert out.exit_code == 0, out.output
    saved = lo.state_dir / "previous"
    assert saved.stat().st_ino == old
    assert str(saved) in out.output and "old backups" in out.output.lower()
    audit = "".join(p.read_text() for p in lo.audit_dir.rglob("records.jsonl"))
    assert "workspace_trusted" in audit and "previous" in audit
    status = CliRunner().invoke(status_cmd, [str(tmp_path), "--json"])
    assert json.loads(status.output)["trusted_at"]
    assert classify("Read", {"file_path": str(saved / "policy.json")},
                    presets.build("solo"), lo).verdict == "deny"


def test_interrupted_preservation_requires_review(tmp_path):
    lo = FolderLayout(tmp_path)
    save_policy(presets.build("solo"), lo.policy_file)
    lo.ensure_dirs()
    (lo.state_dir / "remembered.json").write_text("never load me")
    real = os.replace

    def interrupt(src, dest):
        real(src, dest)
        if Path(src) == lo.base:
            raise OSError("interrupted after archive")

    with patch("os.replace", interrupt):
        assert human(tmp_path, "keep\n").exit_code != 0
    with pytest.raises(RuntimeError):
        resolve(tmp_path)
    assert human(tmp_path).exit_code != 0
    assert human(tmp_path, "keep\n").exit_code == 0
    assert (lo.state_dir / "previous/state/remembered.json").read_text() == "never load me"
    assert not lo.remembered.exists() and not (lo.state_dir / "remembered.json").exists()


def test_indirect_init_invocations(tmp_path):
    for cmd in ("script -c 'haltwire init' /dev/null", "winpty npx haltwire@latest init",
                "python src/sandbox/cli/main.py init", "/usr/bin/haltwire init"):
        assert classify("Bash", {"command": cmd}, presets.build("solo"),
                        FolderLayout(tmp_path)).verdict == "deny", cmd


def test_reused_external_layout_cannot_change_root(tmp_path):
    from sandbox.connector.hook_eval import pre_tool_use
    lo = resolve(tmp_path)
    data = json.loads(lo.session_file.read_text())
    data["root"] = str(tmp_path.parent)
    lo.session_file.write_text(json.dumps(data))
    result = asyncio.run(pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": "x"},
                                       "cwd": str(tmp_path)}, lo))
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"



@pytest.mark.parametrize("restriction", ["managed", "multiple"])
def test_changed_id_does_not_remove_review_controls(tmp_path, restriction):
    lo = FolderLayout(tmp_path)
    save_policy(presets.build("solo"), lo.policy_file)
    original = keyhome.workspace_key_dir(lo)
    if restriction == "managed":
        (original / "managed").touch()
    else:
        keyhome.write_pin(lo, "a", "11" * 32)
        keyhome.write_pin(lo, "b", "22" * 32)
    (lo.base / "workspace_id").write_text("0" * 32)
    out = human(tmp_path, "solo\n")
    assert out.exit_code != 0 and ("managed" in out.output or "reviewer" in out.output)
    assert not (lo.state_dir / "previous").exists()


def test_stale_layout_refuses_start_and_followup(tmp_path):
    from sandbox.connector import hook_eval
    lo = resolve(tmp_path)
    lo.session_file.write_text('{"root":"different"}')
    with pytest.raises(RuntimeError):
        hook_eval.session_start_context(lo, "one")
    with pytest.raises(RuntimeError):
        asyncio.run(hook_eval.post_tool_use({"tool_name": "Read"}, lo))


def test_missing_network_share_mentions_explicit_setup():
    with patch.object(Path, "resolve", side_effect=OSError("unavailable")):
        with pytest.raises(RuntimeError, match="haltwire init"):
            resolve("//unavailable/share/repo")


def test_relative_start_checks_absolute_mount(tmp_path, monkeypatch):
    from sandbox.connector import workspace
    monkeypatch.chdir(tmp_path)
    with patch.object(workspace, "network_drive", side_effect=lambda path: not Path(path).is_absolute()):
        assert resolve(".").root == tmp_path


def test_unusable_external_state_rejected_on_lookup(tmp_path):
    lo = resolve(tmp_path)
    lo.state_dir.rename(lo.base / "state.saved")
    lo.state_dir.write_text("not a directory")
    with pytest.raises(RuntimeError):
        resolve(tmp_path)
    assert not list(tmp_path.iterdir())


def test_legacy_keep_in_place(tmp_path):
    from sandbox.cli.connector_cmds import restore_cmd, verify_cmd
    from sandbox.connector import hook_eval

    # Reproduce a registered, pinned 0.1.x project with no trust record.
    args = [str(tmp_path), "--no-claude", "--no-mcp"]
    runner = CliRunner()
    with patch("sandbox.connector.trust.record"), patch("sandbox.connector.install._resolve_shells", return_value={}):
        first = runner.invoke(init_cmd, args)
    assert first.exit_code == 0, first.output
    lo = FolderLayout(tmp_path)
    wsid = keyhome.workspace_id(lo, create=False)
    target = tmp_path / "a.txt"
    target.write_bytes(b"original")
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(target), "content": "edited"},
               "cwd": str(tmp_path)}
    asyncio.run(hook_eval.pre_tool_use(payload, lo))
    target.write_bytes(b"edited")
    old = [lo.state_dir / "canaries.json", tmp_path / ".env.backup",
           lo.base / "policy_history/log.jsonl", lo.originals_dir / "index.jsonl",
           *lo.audit_dir.rglob("records.jsonl")]
    before = {p: p.read_bytes() for p in old}
    from sandbox.connector import approval, tool_grants
    from sandbox.connector.queue import EscalationQueue

    fp = tool_grants.fingerprint("mcp__files__open", {"path": "a.txt"})
    rid = EscalationQueue(lo).submit({"kind": "tool_call", "tool_name": "mcp__files__open",
                                      "root": str(tmp_path), "command": "open", "fingerprint": fp})
    asyncio.run(approval.approve(lo, rid, approval.default_reviewer()))
    DecisionMemory(lo.remembered, "a").remember("command", "x y")
    saved = lo.remembered.read_text()
    (lo.state_dir / "remembered.json").write_text("saved")
    assert human(tmp_path, "cancel\n").exit_code != 0
    assert lo.remembered.read_text() == saved and (lo.state_dir / "remembered.json").read_text() == "saved"
    assert tool_grants.find_grant(lo, fp) is not None
    with patch("sandbox.connector.trust.interactive", return_value=True), \
            patch("sandbox.connector.install._resolve_shells", return_value={}):
        result = runner.invoke(init_cmd, args, input="keep\n")
    assert result.exit_code == 0, result.output
    assert keyhome.workspace_id(resolve(tmp_path)) == wsid
    assert "ran here" in result.output and "approved" in result.output
    assert not lo.remembered.exists() and not (lo.state_dir / "previous").exists()
    assert tool_grants.find_grant(lo, fp) is None
    assert (lo.done_dir / f"{rid}.json").exists()
    assert all(p.read_bytes().startswith(data) for p, data in before.items())
    verified = runner.invoke(verify_cmd, [str(tmp_path)])
    assert verified.exit_code == 0, verified.output
    restored = runner.invoke(restore_cmd, [target.name, str(tmp_path)])
    assert restored.exit_code == 0 and target.read_bytes() == b"original", restored.output
    read = {"tool_name": "Read", "tool_input": {"file_path": str(tmp_path / ".env.backup")},
            "cwd": str(tmp_path)}
    assert asyncio.run(hook_eval.pre_tool_use(read, lo))["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert lo.quarantine_flag.exists()


def test_frozen_solo_guidance(tmp_path):
    lo = FolderLayout(tmp_path)
    lo.ensure_dirs()
    save_policy(presets.build("solo"), lo.policy_file)
    lo.quarantine_flag.write_text("{}")
    out = human(tmp_path, "keep\n")
    assert out.exit_code and "haltwire unfreeze" in out.output and "administrator" not in out.output
    (lo.state_dir / "sync").mkdir()
    (lo.state_dir / "sync/managed").touch()
    assert "administrator" in human(tmp_path, "keep\n").output


@pytest.mark.parametrize("tool,args", [
    ("Bash", {"command": "mv .haltwire-preserving old"}),
    ("Bash", {"command": "rm -rf .haltwire-preserving"}),
    ("PowerShell", {"command": "Move-Item .HALTWIRE-preserving old"}),
    ("Write", {"file_path": ".haltwire-preserving/file"}),
    ("Edit", {"file_path": ".haltwire-preserving/file"}),
    ("Read", {"file_path": ".haltwire-preserving/file"}),
    ("Glob", {"pattern": ".haltwire-preserving/*"}),
    ("Grep", {"path": ".haltwire-preserving", "pattern": "file"}),
    ("mcp__files__move", {"nested": [{"source": ".haltwire-preserving"}]}),
    ("mcp__sandbox__file", {"target": "file:///repo/.haltwire-preserving/file"}),
])
def test_preserving_protected(tmp_path, tool, args):
    policy = presets.build("solo")
    policy.network.allow_mcp_servers = ["files"]
    assert classify(tool, args, policy, FolderLayout(tmp_path)).verdict == "deny"


@pytest.mark.parametrize("machine,symbol", [("arm64", "statfs"), ("x86_64", "statfs$INODE64")])
def test_macos_mount_flags(tmp_path, machine, symbol):
    import ctypes
    from unittest.mock import Mock
    from sandbox.connector import workspace

    def local(path, buf):
        assert path == os.fsencode(tmp_path)
        assert ctypes.sizeof(buf._obj) == 2168
        ctypes.c_uint32.from_buffer(buf._obj, 64).value = 0x1000
        return 0

    with patch("sys.platform", "darwin"), patch("platform.machine", return_value=machine), \
            patch("ctypes.CDLL") as lib, patch("os.statvfs", create=True) as vfs:
        vfs.return_value.f_flag = 0
        call = Mock(side_effect=local)
        setattr(lib.return_value, symbol, call)
        assert not workspace.network_drive(tmp_path)
        call.side_effect = None
        call.return_value = 0
        assert workspace.network_drive(tmp_path)
        call.return_value = -1
        assert workspace.network_drive(tmp_path)
        call.side_effect = OSError("unavailable")
        assert workspace.network_drive(tmp_path)


def test_wsl_uses_mount_type(monkeypatch):
    from unittest.mock import mock_open
    from sandbox.connector import workspace

    monkeypatch.setenv("WSL_DISTRO_NAME", "Ubuntu")
    mounts = "1 1 8:1 / / rw - ext4 /dev/sda rw\n"
    for fs in ("9p", "drvfs", "nfs4", "cifs", "fuse.sshfs"):
        mounts += f"2 1 0:1 / /home/{fs} rw - {fs} server rw\n"
    mounts += "3 1 0:2 / /private rw - fuse.gocryptfs local rw\n"
    with patch("sys.platform", "linux"), patch("builtins.open", mock_open(read_data=mounts)):
        assert not workspace.network_drive("/private/file")
        assert not workspace.network_drive("/home/project")
        assert not workspace.network_drive("/home/9project")
        assert not workspace.network_drive("/mnt/wsl/local")
        for path in ("/mnt/d/code", "/home/9p", "/home/drvfs", "/home/nfs4", "/home/cifs", "/home/fuse.sshfs"):
            assert workspace.network_drive(path)
    assert workspace.network_drive(r"\\wsl$\Ubuntu\home\project")
