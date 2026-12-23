"""External runtime state, storage limits and cross-device approval/restore."""
import asyncio
import errno
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import restore_cmd, status_cmd, watch_cmd
from sandbox.connector import approval, hook_eval, recorder
from sandbox.connector.queue import EscalationQueue
from sandbox.connector.workspace import resolve_session


def payload(file):
    return {"tool_name": "Write", "tool_input": {"file_path": str(file), "content": "changed"},
            "cwd": str(file.parent)}


def snap(lo, file):
    return hook_eval._snapshot_write_targets(payload(file), lo)[0]


def test_cross_volume_restore_and_approval(tmp_path, monkeypatch):
    lo = resolve_session(tmp_path)
    assert "shells" in json.loads(lo.session_file.read_text())
    target = tmp_path / "file.txt"
    target.write_bytes(b"before")
    replace = os.replace
    moves = []

    def same_drive(src, dst):
        if Path(src).is_relative_to(tmp_path) != Path(dst).is_relative_to(tmp_path):
            raise OSError(errno.EXDEV, "two different drives")
        moves.append((src, dst))
        return replace(src, dst)

    monkeypatch.setattr(os, "replace", same_drive)
    assert snap(lo, target)["original_hash"]
    target.write_bytes(b"after")
    asyncio.run(hook_eval.post_tool_use(payload(target), lo))
    out = CliRunner().invoke(restore_cmd, ["file.txt", str(tmp_path)])
    assert out.exit_code == 0, out.output
    assert target.read_bytes() == b"before"
    queue = EscalationQueue(lo)
    rid = queue.submit({"kind": "tool_call", "tool_name": "Read", "root": str(tmp_path),
                        "command": "read file", "fingerprint": "test"})
    result = asyncio.run(approval.approve(lo, rid, "human"))
    assert result["status"] == "executed", result
    assert (lo.done_dir / f"{rid}.json").is_file()
    assert not (tmp_path / ".sandbox").exists()
    assert len(moves) >= 3


def test_skip_visible_and_no_stale_restore(tmp_path):
    lo = resolve_session(tmp_path)
    f = tmp_path / "file.txt"
    f.write_bytes(b"first")
    assert snap(lo, f)["original_hash"]
    f.write_bytes(b"second")
    with patch("shutil.disk_usage", return_value=SimpleNamespace(free=500 * 1024**2)):
        decision = asyncio.run(hook_eval.pre_tool_use(payload(f), lo))
    assert decision["hookSpecificOutput"].get("permissionDecision") != "deny"
    latest = json.loads((lo.originals_dir / "index.jsonl").read_text().splitlines()[-1])
    assert "free space" in latest["backup_skipped"]
    assert not latest["original_hash"]
    f.write_bytes(b"third")
    asyncio.run(hook_eval.post_tool_use(payload(f), lo))
    logs = [json.loads(line) for path in lo.audit_dir.rglob("records.jsonl")
            for line in path.read_text(encoding="utf-8").splitlines()]
    assert any(r["event"] == "backup_skipped" and "free space" in r["reason"] for r in logs)
    for cmd, args in ((status_cmd, []), (status_cmd, ["--json"]),
                      (watch_cmd, ["--plain", "--once"])):
        out = CliRunner().invoke(cmd, [str(tmp_path), *args])
        assert out.exit_code == 0 and "free space" in out.output, out.output
    assert hook_eval._read_last_original(lo, str(f))[0] is None
    journal = next(lo.changes_dir.glob("*.txt")).read_text(encoding="utf-8")
    assert "skipped" in journal.lower() and "sandbox restore" not in journal
    out = CliRunner().invoke(restore_cmd, [f.name, str(tmp_path)])
    assert out.exit_code != 0 and "free space" in out.output
    assert f.read_bytes() == b"third"


@pytest.mark.parametrize("scope", ["project", "total"])
def test_concurrent_storage_limit_and_dedup(tmp_path, monkeypatch, scope):
    first, second = tmp_path / "a", tmp_path / "b"
    first.mkdir()
    second.mkdir()
    a = resolve_session(first)
    b = a if scope == "project" else resolve_session(second)
    assert recorder.PROJECT_LIMIT == 100 * 1024**2
    assert recorder.TOTAL_LIMIT == 1024**3
    monkeypatch.setattr(recorder, scope.upper() + "_LIMIT", 6)
    paths = [a.root / "one", b.root / "two"]
    paths[0].write_bytes(b"alpha")
    paths[1].write_bytes(b"bravo")
    with patch("shutil.disk_usage", return_value=SimpleNamespace(free=1024**3)):
        with ThreadPoolExecutor(max_workers=2) as pool:
            records = list(pool.map(snap, [a, b], paths))
        kept = [i for i, rec in enumerate(records) if rec["original_hash"]]
        assert len(kept) == 1
        i = kept[0]
        assert scope in records[1-i]["backup_skipped"]
        lo = (a, b)[i]
        assert snap(lo, paths[i])["original_hash"] == records[i]["original_hash"]
        assert (lo.originals_dir / records[i]["original_hash"]).read_bytes() == paths[i].read_bytes()
        totals = a.base.parent.parent / "backup-usage.json"
        assert json.loads(totals.read_text())["total"] == 5
        # Race again with a populated cache and room for just one new byte.
        for path, data in zip(paths, (b"x", b"y")):
            path.write_bytes(data)
        with ThreadPoolExecutor(max_workers=2) as pool:
            records = list(pool.map(snap, [a, b], paths))
        assert sum(bool(r["original_hash"]) for r in records) == 1
        assert json.loads(totals.read_text())["total"] == 6
        assert sum(recorder._usage(p) for p in {a.originals_dir, b.originals_dir}) == 6


def test_per_file_limit_and_unchanged_explicit_layout(tmp_path):
    from sandbox.connector.layout import FolderLayout
    lo = resolve_session(tmp_path)
    f = tmp_path / "big"
    with f.open("wb") as handle:
        handle.truncate(10 * 1024**2 + 1)
    assert "size" in snap(lo, f)["backup_skipped"]
    explicit = FolderLayout(tmp_path / "plain")
    explicit.ensure_dirs()
    f = explicit.root / "file"
    f.write_text("example")
    with patch("shutil.disk_usage", return_value=SimpleNamespace(free=0)):
        assert snap(explicit, f)["original_hash"]


def test_managed_state_uses_data_directory(tmp_path):
    from sandbox.connector.sync import state
    from sandbox.connector import retention
    lo = resolve_session(tmp_path)
    sync = lo.state_dir / "sync"
    sync.mkdir()
    (sync / "managed").touch()
    assert state.is_managed(lo)
    state.write_server_time_state(lo, 42.0, 41.0)
    assert state.read_server_time_state(lo)
    (sync / "cursor.json").write_text('{"example": 1}')
    assert retention._load_cursor(lo) == {"example": 1}
    assert not list(tmp_path.iterdir())


def test_broker_uses_external_session(tmp_path):
    lo = resolve_session(tmp_path)
    session = json.loads(lo.session_file.read_text())
    queue = EscalationQueue(lo)
    request = {"kind": "command", "tool_name": "Bash", "fp_v": 2,
               "command": "echo test", "exec_cwd": str(tmp_path), "root": str(tmp_path)}
    rid = queue.submit(request)
    with patch("sandbox.connector.script_pin.resolve_shell",
               return_value=(None, "SHELL_UNAVAILABLE")) as resolver:
        result = asyncio.run(approval.approve(lo, rid, "human"))
    assert result["status"] == "refused"
    assert resolver.call_args.args[1] == session
    assert not list(tmp_path.iterdir())


def test_external_approval_rechecks_binding(tmp_path):
    lo = resolve_session(tmp_path)
    queue = EscalationQueue(lo)
    rid = queue.submit({"kind": "tool_call", "tool_name": "Read", "root": str(tmp_path),
                        "command": "read file", "fingerprint": "test"})
    lo.session_file.write_text('{"root":"different"}')
    result = asyncio.run(approval.approve(lo, rid, "human"))
    assert result["status"] == "refused"
    assert (lo.pending_dir / f"{rid}.json").exists()


def test_failed_snapshot_index_denies_edit(tmp_path):
    lo = resolve_session(tmp_path)
    f = tmp_path / "existing.txt"
    f.write_text("original")
    (lo.originals_dir / "index.jsonl").mkdir()
    decision = asyncio.run(hook_eval.pre_tool_use(payload(f), lo))
    assert decision["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "backup" in decision["hookSpecificOutput"]["permissionDecisionReason"]


def two_projects(tmp_path):
    for folder in ("a", "b"):
        (tmp_path / folder).mkdir()
    return resolve_session(tmp_path / "a"), resolve_session(tmp_path / "b")


def test_missing_other_originals_counts_zero(tmp_path, monkeypatch):
    a, b = two_projects(tmp_path)
    monkeypatch.setattr(recorder, "TOTAL_LIMIT", 5)
    f = b.root / "file"
    f.write_bytes(b"12345")
    assert snap(b, f)["original_hash"]
    b.originals_dir.rename(b.base / "missing")
    g = a.root / "file"
    g.write_bytes(b"abcde")
    assert snap(a, g)["original_hash"]


def test_unreadable_other_project_reserves_project_cap(tmp_path, monkeypatch):
    a, b = two_projects(tmp_path)
    monkeypatch.setattr(recorder, "PROJECT_LIMIT", 10)
    monkeypatch.setattr(recorder, "TOTAL_LIMIT", 16)
    (b.originals_dir / "aa").touch()  # cannot enumerate this bucket
    f = a.root / "file"
    f.write_bytes(b"123456")
    assert snap(a, f)["original_hash"]
    f.write_bytes(b"x")
    assert "total" in snap(a, f)["backup_skipped"]
    (b.originals_dir / "aa").unlink()
    assert snap(a, f)["original_hash"]


@pytest.mark.parametrize("broken", [None, "{", '{"total":0,"projects":{"bad":-1}}'])
def test_running_totals_recover_and_avoid_rescan(tmp_path, monkeypatch, broken):
    a, b = two_projects(tmp_path)
    monkeypatch.setattr(recorder, "TOTAL_LIMIT", 9)
    f = a.root / "file"
    f.write_bytes(b"12345")
    assert snap(a, f)["original_hash"]
    totals = a.base.parent.parent / "backup-usage.json"
    assert totals.is_file()
    g = b.root / "file"
    g.write_bytes(b"6789")
    with patch.object(recorder, "_usage", side_effect=AssertionError("walked blobs")):
        assert snap(b, g)["original_hash"]
        assert snap(b, g)["original_hash"]
    if broken is None:
        totals.unlink()
    else:
        totals.write_text(broken)
    g.write_bytes(b"x")
    assert "total" in snap(b, g)["backup_skipped"]
    assert json.loads(totals.read_text())["total"] == 9


def test_torn_index_warns_and_next_append_recovers(tmp_path):
    lo = resolve_session(tmp_path)
    f = tmp_path / "a"
    f.write_bytes(b"first")
    assert snap(lo, f)["original_hash"]
    index = lo.originals_dir / "index.jsonl"
    with index.open("ab") as out:
        out.write(b'{"rel_path":"a"\nnull\n{"truncated":"\xc3')
    f.write_bytes(b"changed")
    result = CliRunner().invoke(restore_cmd, ["a", str(tmp_path)])
    assert result.exit_code == 0 and "newer snapshot" in result.output.lower(), result.output
    assert f.read_bytes() == b"first"
    f.write_bytes(b"second")
    newest = snap(lo, f)
    assert json.loads(index.read_bytes().splitlines()[-1]) == newest
    assert recorder.last_snapshot(lo, "a")["sha256"] == newest["sha256"]
    with patch("shutil.disk_usage", return_value=SimpleNamespace(free=0)):
        f.write_bytes(b"third")
        assert snap(lo, f)["backup_skipped"]
    assert CliRunner().invoke(restore_cmd, ["a", str(tmp_path)]).exit_code != 0
    assert f.read_bytes() == b"third"


def test_backup_warning_names_file_time_and_clears(tmp_path):
    lo = resolve_session(tmp_path)
    f = tmp_path / "notes.txt"
    f.write_bytes(b"first")
    with patch("shutil.disk_usage", return_value=SimpleNamespace(free=0)):
        rec = snap(lo, f)
    warning = recorder.backup_warning(lo)
    assert f.name in warning and rec["timestamp"] in warning
    assert snap(lo, f)["original_hash"]
    assert not recorder.backup_warning(lo)


def test_recount_after_interrupted_publication(tmp_path, monkeypatch):
    lo = resolve_session(tmp_path)
    monkeypatch.setattr(recorder, "PROJECT_LIMIT", 6)
    f = lo.root / "f"
    f.write_bytes(b"abc")
    assert snap(lo, f)["original_hash"]
    f.write_bytes(b"def")
    with patch.object(recorder, "_save_usage", side_effect=OSError("interrupted")):
        failed = snap(lo, f)
    assert failed.get("backup_skipped") and not failed["original_hash"]
    f.write_bytes(b"g")
    assert "project" in snap(lo, f)["backup_skipped"]


@pytest.mark.skipif(os.name != "nt", reason="Windows supplies sizes in directory entries")
def test_cold_recount_uses_directory_entry_sizes(tmp_path, monkeypatch):
    bucket = tmp_path / "aa"
    bucket.mkdir()
    for i in range(20):
        (bucket / f"{i:062x}").write_bytes(b"abc")
    real = Path.lstat

    def no_per_blob_lookup(path, *args, **kwargs):
        assert path.parent != bucket, "extra filesystem lookup per blob"
        return real(path, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", no_per_blob_lookup)
    assert recorder._usage(tmp_path) == 60


def test_malformed_snapshot_fields_do_not_hide_valid_backup(tmp_path):
    lo = resolve_session(tmp_path)
    f = tmp_path / "report.txt"
    f.write_bytes(b"before")
    assert snap(lo, f)["original_hash"]
    with (lo.originals_dir / "index.jsonl").open("a", encoding="utf-8") as index:
        index.write('{"rel_path":"report.txt","sha256":42,"original_hash":true}\n')
    f.write_bytes(b"after")
    out = CliRunner().invoke(restore_cmd, [f.name, str(tmp_path)])
    assert out.exit_code == 0 and "newer snapshot" in out.output.lower(), out.output
    assert f.read_bytes() == b"before"
