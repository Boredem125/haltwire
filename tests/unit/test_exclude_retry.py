import json
import os
import shutil
import subprocess
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import status_cmd
from sandbox.connector import hook_eval, install
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import default_policy, save_policy


@pytest.mark.skipif(not shutil.which("git"), reason="requires Git")
@pytest.mark.parametrize("mode", ["unsafe", "missing_git"])
async def test_exclude_failure_once_per_session(tmp_path, mode):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    layout = FolderLayout(tmp_path)
    layout.ensure_dirs()
    save_policy(default_policy(), layout.policy_file)
    exclude = tmp_path / ".git/info/exclude"
    exclude.parent.mkdir(exist_ok=True)
    exclude.write_bytes(b"# original\n")
    if mode == "unsafe":
        os.link(exclude, tmp_path / "other")

    async def read(sid):
        await hook_eval.pre_tool_use({"session_id": sid, "tool_name": "Read",
                                     "tool_input": {"file_path": "example"}}, FolderLayout(tmp_path))

    with patch.object(install, "_git_exclude_path", wraps=install._git_exclude_path) as probe:
        if mode == "missing_git":
            probe.return_value = None
        for sid in ["one", "one", "two", "one", "two", "two"]:
            await read(sid)
        assert probe.call_count == 2
    assert exclude.read_bytes() == b"# original\n"
    runner = CliRunner()
    assert "info/exclude" in runner.invoke(status_cmd, [str(tmp_path)]).output
    result = runner.invoke(status_cmd, [str(tmp_path), "--json"])
    assert any("info/exclude" in w for w in json.loads(result.output)["git_warnings"])
    if mode == "unsafe":
        (tmp_path / "other").unlink()
    await read("three")
    assert b".sandbox/session.json" in exclude.read_bytes()
    assert "info/exclude" not in runner.invoke(status_cmd, [str(tmp_path)]).output


async def test_session_start_and_tools_share_one_attempt(tmp_path):
    (tmp_path / ".git").mkdir()
    layout = FolderLayout(tmp_path)
    layout.ensure_dirs()
    save_policy(default_policy(), layout.policy_file)
    with patch.object(install, "_git_exclude_path", return_value=None) as probe:
        hook_eval.session_start_context(layout)
        for _ in range(3):
            await hook_eval.pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": "a"}}, layout)
        assert probe.call_count == 1
