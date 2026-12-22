import shutil
import subprocess
from unittest.mock import patch

import pytest

from sandbox.connector import hook_eval, retention
from sandbox.connector.audit import FolderAudit, session_ids
from sandbox.connector.broker import FolderBroker
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import default_policy, save_policy

PRIVATE = ("originals", "changes", "escalations", "audit", "logs", "state", "tmp")
NAMES = (".ignore", ".gitignore")


def assert_rules(layout):
    for folder in PRIVATE:
        for filename in NAMES:
            assert (layout.base / folder / filename).read_bytes().splitlines() == [b"*"]


def test_new_folder_helper_files_are_not_data(tmp_path):
    layout = FolderLayout(tmp_path)
    layout.ensure_dirs()
    assert_rules(layout)
    assert not session_ids(layout.audit_dir)
    assert not retention.plan(layout, default_policy().audit)
    audit = FolderAudit(layout.audit_dir, "demo")
    audit.append({"event": "sample"})
    assert audit.verify_chain()[0]
    assert session_ids(layout.audit_dir) == ["demo"]
    for folder in PRIVATE:
        rec = {"path": str(layout.base / folder)}
        output = FolderBroker()._execute_path_access(rec, "reviewer", "")["stdout"]
        assert ".ignore" not in output and ".gitignore" not in output


async def test_migration_precedes_first_snapshot(tmp_path):
    layout = FolderLayout(tmp_path)
    layout.base.mkdir()
    save_policy(default_policy(), layout.policy_file)
    (tmp_path / "sample").write_bytes(b"original")
    original = hook_eval._snapshot_write_targets

    def snapshot(payload, folder):
        assert_rules(folder)
        return original(payload, folder)

    payload = {"tool_name": "Write", "tool_input": {"file_path": "sample", "content": "new"}}
    with patch.object(hook_eval, "_snapshot_write_targets", side_effect=snapshot):
        await hook_eval.pre_tool_use(payload, layout)
    assert (layout.originals_dir / "index.jsonl").is_file()


@pytest.mark.parametrize("name", NAMES)
def test_old_rules_preserved_and_not_rewritten(tmp_path, name):
    layout = FolderLayout(tmp_path)
    layout.state_dir.mkdir(parents=True)
    path = layout.state_dir / name
    prior = b"# custom\r\nother"
    path.write_bytes(prior)
    layout.ensure_dirs()
    assert path.read_bytes().startswith(prior)
    assert path.read_bytes().splitlines() == [b"# custom", b"other", b"*"]
    files = [layout.base / folder / n for folder in PRIVATE for n in NAMES]
    stamps = [f.stat().st_mtime_ns for f in files]
    layout.ensure_dirs()
    assert [f.stat().st_mtime_ns for f in files] == stamps
    assert path.read_bytes().splitlines().count(b"*") == 1


@pytest.mark.parametrize("git_repo", [False, True])
async def test_real_hidden_search(tmp_path, git_repo):
    rg = shutil.which("rg")
    if not rg:
        pytest.skip("ripgrep is not installed")
    if git_repo:
        if not shutil.which("git"):
            pytest.skip("git is required for the repository case")
        subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    layout = FolderLayout(tmp_path)
    layout.base.mkdir()
    save_policy(default_policy(), layout.policy_file)
    # Simulate a folder initialized before ignore files were introduced.
    for folder in PRIVATE:
        path = layout.base / folder
        path.mkdir()
        (path / "example.txt").write_text("allow_prefixes", encoding="utf-8")
    await hook_eval.pre_tool_use({"tool_name": "Grep", "tool_input": {"pattern": "allow_prefixes"}}, layout)
    matches = subprocess.run([rg, "--hidden", "-l", "allow_prefixes", "."],
                             cwd=tmp_path, check=True, capture_output=True, text=True)
    assert [p.replace("\\", "/").removeprefix("./") for p in matches.stdout.splitlines()] == [
        ".sandbox/policy.json"
    ]
    if git_repo:
        visible = subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"],
                                          cwd=tmp_path, text=True).splitlines()
        assert ".sandbox/policy.json" in visible
        assert not any(p.endswith("example.txt") for p in visible)


def test_scanner_ignores_runtime_markers_only(tmp_path):
    from sandbox.connector.file_scan import SessionRecorder

    recorder = SessionRecorder(tmp_path)
    FolderLayout(tmp_path).ensure_dirs()
    (tmp_path / ".ignore").write_bytes(b"custom")
    assert recorder.scan_changes() == [{"path": ".ignore", "type": "created"}]


def test_prior_exception_does_not_reopen_a_private_file(tmp_path):
    layout = FolderLayout(tmp_path)
    layout.changes_dir.mkdir(parents=True)
    path = layout.changes_dir / ".ignore"
    path.write_bytes(b"*\n!private.txt\n")
    layout.ensure_dirs()
    assert path.read_bytes() == b"*\n!private.txt\n*\n"


def test_session_start_upgrades_existing_folder(tmp_path):
    layout = FolderLayout(tmp_path)
    layout.base.mkdir()
    save_policy(default_policy(), layout.policy_file)
    hook_eval.session_start_context(layout)
    assert_rules(layout)


def test_prompt_hook_protects_state_before_task(tmp_path, monkeypatch):
    import io
    import json
    import sys
    from sandbox.connector.hook_templates import USERPROMPTSUBMIT_STUB

    layout = FolderLayout(tmp_path)
    layout.base.mkdir()
    payload = json.dumps({"cwd": str(tmp_path), "prompt": "sample"})
    monkeypatch.setattr(sys, "stdin", io.StringIO(payload))
    with pytest.raises(SystemExit) as done:
        exec(USERPROMPTSUBMIT_STUB, {"__name__": "__main__"})
    assert done.value.code == 0
    assert (layout.state_dir / "task.txt").read_text() == "sample"
    assert_rules(layout)
