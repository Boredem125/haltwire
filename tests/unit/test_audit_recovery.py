import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from click.testing import CliRunner

from sandbox.cli.connector_cmds import status_cmd
from sandbox.connector.audit import FolderAudit
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import default_policy, save_policy
from sandbox.tui.app import HaltwireApp


def test_long_and_unterminated_record(tmp_path):
    a = FolderAudit(tmp_path / "audit")
    a.records_file.touch()
    a.append({"command": "a" * 131072})
    a.append({"event": "second"})
    assert a.verify_chain()[0]
    a.records_file.write_bytes(a.records_file.read_bytes().rstrip())
    a.append({"event": "third"})
    assert a.verify_chain()[0]
    assert a.list_records()[-1]["chain_length"] == 3


@pytest.mark.parametrize("bad", [b"broken", b"{}", b"\xff", b"partial\n"])
def test_bad_tail_never_restarted(tmp_path, bad):
    a = FolderAudit(tmp_path / "audit")
    a.append({"event": "ok"})
    data = a.records_file.read_bytes() + bad
    a.records_file.write_bytes(data)
    with pytest.raises(ValueError):
        a.append({"event": "next"})
    assert a.records_file.read_bytes() == data


def test_unreadable_is_not_empty(tmp_path):
    a = FolderAudit(tmp_path / "audit")
    a.records_file.mkdir()
    with pytest.raises(OSError):
        a._load_chain()


def test_crashed_writer_releases_lock(tmp_path):
    a = FolderAudit(tmp_path / "audit")
    script = ("import os,sys; from pathlib import Path; "
              "from sandbox.connector.audit import FolderAudit; "
              "FolderAudit(Path(sys.argv[1]))._with_lock(os._exit, 0)")
    subprocess.run([sys.executable, "-c", script, str(a.audit_dir)], check=True,
                   env=dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2] / "src")))
    a.append({"event": "recovered"})
    assert a.verify_chain()[0]


def test_failed_write_visible(tmp_path):
    layout = FolderLayout(tmp_path)
    layout.ensure_dirs()
    save_policy(default_policy(), layout.policy_file)
    a = FolderAudit(layout.audit_dir)
    with patch("os.fsync", side_effect=OSError("storage failure")), pytest.raises(OSError):
        a.append({"event": "test"})
    runner = CliRunner()
    assert "AUDIT ERROR" in runner.invoke(status_cmd, [str(tmp_path)]).output
    assert json.loads(runner.invoke(status_cmd, [str(tmp_path), "--json"]).output)["audit_error"]
    app = Mock(_layout=layout)
    HaltwireApp._refresh_header(app)
    app.query_one.return_value.update.assert_any_call(" AUDIT ERROR ")
