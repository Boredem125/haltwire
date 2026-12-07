"""Smoke tests for the connector CLI via click's CliRunner."""
from __future__ import annotations

import sys

from click.testing import CliRunner

from sandbox.cli.main import cli


def test_init_and_status(tmp_path):
    runner = CliRunner()
    r = runner.invoke(cli, ["init", str(tmp_path), "--no-claude"])
    assert r.exit_code == 0, r.output
    assert "initialized" in r.output

    r2 = runner.invoke(cli, ["status", str(tmp_path)])
    assert r2.exit_code == 0, r2.output
    assert "Pending:  0" in r2.output


def test_status_without_init_fails_cleanly(tmp_path):
    runner = CliRunner()
    r = runner.invoke(cli, ["status", str(tmp_path)])
    assert r.exit_code == 1
    assert "No .sandbox/" in r.output


def test_approve_runs_a_queued_command(tmp_path):
    from sandbox.connector.layout import FolderLayout
    from sandbox.connector.queue import EscalationQueue

    runner = CliRunner()
    runner.invoke(cli, ["init", str(tmp_path), "--no-claude"])

    queue = EscalationQueue(FolderLayout(tmp_path))
    # Named test-setup edit (T12c c2): fp_v=2, tool_name required by broker;
    # POSIX-form path for bash -c (T12c: broker runs through bash, not cmd.exe)
    from pathlib import Path as _P
    rid = queue.submit({
        "command": f"'{_P(sys.executable).as_posix()}' -c \"print(7)\"",
        "trigger": ["shell"], "root": str(tmp_path),
        "exec_cwd": str(tmp_path),
        "kind": "command", "tool_name": "Bash", "fp_v": 2,
        "script": None, "script_unbound": "", "script_preview": None,
    })

    r = runner.invoke(cli, ["approve", rid, str(tmp_path)])
    assert r.exit_code == 0, r.output
    assert "exit 0" in r.output
    assert queue.status(rid) == "done"
    assert "7" in (queue._layout.out_dir / f"{rid}.txt").read_text()


def test_init_prints_the_pinned_reviewer(tmp_path):
    """README promises `init` prints `reviewer:`; the pin is written earlier in
    init (policy baseline), so the line was skipped on every run."""
    r = CliRunner().invoke(cli, ["init", str(tmp_path), "--no-claude"])
    assert r.exit_code == 0, r.output
    assert "reviewer:" in r.output
