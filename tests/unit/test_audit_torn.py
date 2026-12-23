import base64
import json
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import verify_cmd
from sandbox.connector.audit import FolderAudit, audit_error


@pytest.mark.parametrize("tail", [b'{"e":"torn', b'{"e": ', b'{"x":"' + b"a" * 20000,
                                  b'{"x":"\\u00', b'{"flag":tru'])
def test_recover_torn_bytes_and_verify_later_records(tmp_path, tail):
    audit = FolderAudit(tmp_path / ".sandbox/audit", "session")
    audit.append({"e": "good"})
    good = audit.records_file.read_bytes()
    audit.records_file.write_bytes(good + tail)
    for i in range(3):
        audit.append({"i": i})
    assert audit.records_file.read_bytes().startswith(good)
    first, tear, *later = audit.list_records()
    assert tear["event"] == "audit_tail_recovered"
    assert base64.b64decode(tear["torn_bytes_b64"]) == tail
    assert tear["previous_hash"] == first["record_hash"]
    assert later[0]["previous_hash"] == tear["record_hash"]
    assert [r["i"] for r in later] == [0, 1, 2]
    result = CliRunner().invoke(verify_cmd, [str(tmp_path), "--json"])
    report = json.loads(result.output)["sessions"]["session"]
    assert result.exit_code == 1 and "torn" in report["message"]
    assert report["records"] == 5 and report["head_hash"] == later[-1]["record_hash"]
    assert audit_error(audit.audit_dir)
    (tmp_path / ".sandbox/state/audit_error.txt").unlink()
    assert not audit_error(audit.audit_dir)
    assert not audit.verify_chain()[0]
    audit.records_file.write_bytes(audit.records_file.read_bytes().replace(b'"i": 2', b'"i": 3'))
    assert "content" in audit.verify_chain()[1]


@pytest.mark.parametrize("suffix", [b"", b"\n"])
def test_complete_tamper_not_repaired(tmp_path, suffix):
    audit = FolderAudit(tmp_path / "audit")
    audit.append({"e": "good"})
    bad = audit.records_file.read_bytes().rstrip().replace(b"good", b"evil") + suffix
    audit.records_file.write_bytes(bad)
    with pytest.raises(ValueError):
        audit.append({"e": "next"})
    assert audit.records_file.read_bytes() == bad


def test_failed_recovery_preserves_evidence(tmp_path):
    audit = FolderAudit(tmp_path / "audit")
    audit.append({"e": "good"})
    data = audit.records_file.read_bytes() + b'{"e":"partial'
    audit.records_file.write_bytes(data)
    with patch("os.replace", side_effect=OSError), pytest.raises(OSError):
        audit.append({"e": "next"})
    assert audit.records_file.read_bytes() == data


def test_short_lock_timeout_expires_without_clearing_storage_error(tmp_path):
    audit = FolderAudit(tmp_path / "audit")
    def blocked():
        with patch("time.monotonic", side_effect=[0, 2]), pytest.raises(TimeoutError):
            audit.append({"e": "busy"})
    audit._with_lock(blocked)
    assert audit_error(audit.audit_dir)
    audit.append({"e": "ok"})
    assert not audit_error(audit.audit_dir)
    with patch("os.fsync", side_effect=OSError), pytest.raises(OSError):
        audit.append({"e": "disk"})
    audit._with_lock(blocked)
    audit.append({"e": "ok"})
    assert "OSError" in audit_error(audit.audit_dir)
