import json
import shutil
import subprocess
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import status_cmd
from sandbox.connector import hook_eval, install
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import default_policy, save_policy

pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="requires Git")


def git(path, *args):
    return subprocess.check_output(["git", "-C", str(path), *args], text=True).strip()


def existing(root):
    folder = FolderLayout(root)
    folder.ensure_dirs()
    save_policy(default_policy(), folder.policy_file)
    for name in ["hooks/pre.py", "session.json", "policy_history/head.json", "workspace_id"]:
        path = folder.base / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"{}")
    return folder


@pytest.mark.parametrize("project", ["root", "sub", "worktree"])
async def test_upgrade_runtime_excludes(tmp_path, project):
    main = tmp_path / "main"
    main.mkdir()
    git(main, "init", "-q")
    root = main
    if project == "sub":
        root = main / "pkg [one]"
    if project == "worktree":
        # A linked worktree on an unborn branch. No commit required.
        root = tmp_path / "linked"
        root.mkdir()
        admin = main / ".git" / "worktrees" / "linked"
        admin.mkdir(parents=True)
        (root / ".git").write_text(f"gitdir: {admin.as_posix()}\n")
        (admin / "gitdir").write_text((root / ".git").as_posix() + "\n")
        (admin / "commondir").write_text("../..\n")
        (admin / "HEAD").write_text("ref: refs/heads/linked\n")
    layout = existing(root)
    exclude = main / ".git" / "info" / "exclude"
    exclude.parent.mkdir(exist_ok=True)
    exclude.write_bytes(b"# already here\r\nother")
    payload = {"tool_name": "Read", "tool_input": {"file_path": "README.md"}}
    await hook_eval.pre_tool_use(payload, layout)
    assert git(root, "ls-files", "--others", "--exclude-standard", "--", ".sandbox").splitlines() == [
        ".sandbox/policy.json"]
    content = exclude.read_bytes()
    assert content.startswith(b"# already here\r\nother\n")
    with patch("subprocess.run", wraps=subprocess.run) as run:
        await hook_eval.pre_tool_use(payload, layout)
        assert not [c for c in run.call_args_list if c.args[0][0] == "git"]
    assert exclude.read_bytes() == content


def test_init_excludes_with_canaries_off(tmp_path):
    git(tmp_path, "init", "-q")
    install.init(tmp_path, claude=False, mcp=False)
    assert git(tmp_path, "ls-files", "--others", "--exclude-standard", "--", ".sandbox") == ".sandbox/policy.json"


def test_tracked_runtime_warn_and_keep(tmp_path):
    git(tmp_path, "init", "-q")
    layout = existing(tmp_path)
    file = layout.base / "policy_history" / "head.json"
    git(tmp_path, "add", "-f", "--", ".sandbox/policy_history/head.json")
    before = git(tmp_path, "ls-files", "--stage")
    result = install.init(tmp_path, claude=False, mcp=False)
    assert any("tracked" in w and "policy_history/head.json" in w for w in result["warnings"])
    runner = CliRunner()
    assert "policy_history/head.json" in runner.invoke(status_cmd, [str(tmp_path)]).output
    info = json.loads(runner.invoke(status_cmd, [str(tmp_path), "--json"]).output)
    assert any("policy_history/head.json" in w for w in info["git_warnings"])
    assert before == git(tmp_path, "ls-files", "--stage")
    assert file.read_bytes() == b"{}"
