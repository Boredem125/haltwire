from unittest.mock import patch

from sandbox.connector.recorder import FolderRecorder


def test_large_file_records_missing_backup(tmp_path):
    with (tmp_path / "large.bin").open("wb") as f:
        f.truncate(11_000_000)
    rec = FolderRecorder(tmp_path, originals_dir=tmp_path / "originals")
    snapshot = rec.snapshot_file("large.bin", "pre-edit snapshot")
    assert snapshot["size"] == 11_000_000
    assert snapshot["sha256"] is None and snapshot["original_hash"] is None
    assert snapshot["backup_skipped"] == "size limit exceeded"
    assert not rec.originals_dir.exists()


def test_targeted_recording_never_walks(tmp_path):
    (tmp_path / "target").write_bytes(b"sample")
    (tmp_path / "other").write_bytes(b"unrelated")
    with patch("os.walk", side_effect=AssertionError("walked repository")):
        rec = FolderRecorder(tmp_path, session_id="abc123", originals_dir=tmp_path / "backups")
        assert rec.snapshot_file("target")["original_hash"]
        assert rec.finalize_file("target")["sha256"]
    assert not (tmp_path / ".sandbox_logs").exists()
    assert not (tmp_path / ".trash").exists()
