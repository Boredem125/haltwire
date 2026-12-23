import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from sandbox.connector import install, quiet
from sandbox.connector.layout import FolderLayout


@pytest.mark.parametrize("probe", ["index", "exclude", "root", "config", "bash"])
def test_git_metadata_calls_disable_external_programs(tmp_path, probe):
    (tmp_path / ".git").mkdir()
    with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, b"", b"")) as run:
        if probe == "index":
            install.tracked_runtime_warnings(FolderLayout(tmp_path))
        elif probe == "exclude":
            install._git_exclude_path(tmp_path)
        elif probe == "root":
            install._git_toplevel(tmp_path)
        elif probe == "config":
            quiet._runs_programs(str(tmp_path))
        else:
            # shutil.which cannot act as Windows on another system.
            with patch("sys.platform", "win32"), patch("shutil.which", return_value=None):
                install._resolve_bash(tmp_path)
    args = run.call_args.args[0]
    assert "core.fsmonitor=false" in args and args[args.index("core.fsmonitor=false") - 1] == "-c"
    assert "--no-pager" in args
    assert Path(args[0]).is_absolute() and not Path(args[0]).is_relative_to(tmp_path)
    if probe != "config":
        assert f"core.hooksPath={os.devnull}" in args


def test_configuration_probe_still_notices_original_monitor(tmp_path):
    (tmp_path / ".git").mkdir()
    output = b"core.fsmonitor\n./monitor\0core.fsmonitor\nfalse\0"
    with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, output, b"")):
        assert quiet._runs_programs(str(tmp_path))
