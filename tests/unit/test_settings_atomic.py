from pathlib import Path
from unittest.mock import patch

import pytest

from sandbox.connector import install
from sandbox.connector.layout import FolderLayout


@pytest.fixture(params=[".claude/settings.local.json", ".claude/settings.json",
                        ".agents/hooks.json", ".gemini/settings.json", ".mcp.json"])
def settings(tmp_path, request):
    layout = FolderLayout(tmp_path)
    path = tmp_path / request.param
    path.parent.mkdir(exist_ok=True)
    merge = {
        ".agents/hooks.json": install.write_agy_hooks,
        ".gemini/settings.json": install.write_gemini_hooks,
        ".mcp.json": install.write_mcp_json,
    }.get(request.param, lambda folder: install._merge_settings(folder, folder.hooks_dir / "pre.py"))
    return path, lambda: merge(layout)


@pytest.mark.parametrize("data", [b'{"broken":', b"\xff", b"[]"])
def test_invalid_unchanged(settings, data):
    path, merge = settings
    path.write_bytes(data)
    with pytest.raises(install.InstallLayoutError, match=path.name):
        merge()
    assert path.read_bytes() == data


def test_read_error_unchanged(settings):
    path, merge = settings
    path.write_bytes(b'{"other":1}')
    with patch.object(Path, "read_text", side_effect=PermissionError), pytest.raises(
        install.InstallLayoutError, match=path.name
    ):
        merge()
    assert path.read_bytes() == b'{"other":1}'


def test_interrupted_replace(settings):
    path, merge = settings
    path.write_bytes(b'{"other":1}')
    with patch("os.replace", side_effect=OSError("busy")), pytest.raises(
        install.InstallLayoutError, match=path.name
    ):
        merge()
    assert path.read_bytes() == b'{"other":1}'
    assert list(path.parent.iterdir()) == [path]
