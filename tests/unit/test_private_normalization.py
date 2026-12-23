import sys
from unittest.mock import patch

import pytest

from sandbox.connector.classify import classify
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import default_policy


@pytest.mark.parametrize("tool", ["NotebookRead", "mcp__n__read"])
@pytest.mark.parametrize("path", [
    "no such/../.sandbox/changes/1.txt",
    r"no such\..\.sandbox\changes\1.txt",
    "a b c /x/../../.sandbox/changes/1.txt",
    "file://no%20such/%2e%2e/.sandbox/changes/1.txt",
    "file://{root}/zz.%20aa%20bb%20/../.sandbox/changes/1.txt",
    ".sandbox/changes/q.txt hello there. ok/../1.txt",
    "no such/../alias/1.txt",
])
def test_private_normalized_before_prose(tmp_path, tool, path):
    layout = FolderLayout(tmp_path)
    layout.ensure_dirs()
    (layout.changes_dir / "1.txt").write_bytes(b"private")
    if "alias" in path:
        link = tmp_path / "alias"
        if sys.platform == "win32":
            import _winapi
            _winapi.CreateJunction(str(layout.changes_dir), str(link))
        else:
            link.symlink_to(layout.changes_dir, target_is_directory=True)
    policy = default_policy()
    policy.network.allow_mcp_servers = ["n"]
    value = path.format(root=tmp_path.as_posix())
    # POSIX cannot stat the uncollapsed path when a parent is absent.
    with patch("pathlib.Path.lstat", side_effect=FileNotFoundError):
        out = classify(tool, {"args": [{"path": value}]}, policy, layout)
    assert (out.verdict, out.reason_code) == ("deny", "SANDBOX_PROTECT")
