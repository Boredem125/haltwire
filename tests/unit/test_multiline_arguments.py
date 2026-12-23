import os

import pytest

from sandbox.connector.read_deny import argument_hit


def check(root, value):
    return argument_hit({"messages": [{"text": value}]}, [".env", "*.pem"], str(root), str(root))


@pytest.mark.parametrize("message", [
    "Please update\nconfig/.env", "line one\nline two\n/.env", "see docs\nand then .env",
    "Please update\r\nconfig/.env",
])
def test_multiline_prose(tmp_path, message):
    assert not check(tmp_path, message)


@pytest.mark.parametrize("name", ["config/.env", "release.pem", "\nconfig/.env\n",
                                  "missing name\nfolder/../.env"])
def test_path_in_text_field(tmp_path, name):
    assert check(tmp_path, name)


@pytest.mark.skipif(os.name == "nt", reason="Windows forbids newlines in file names")
def test_literal_newline_in_existing_path(tmp_path):
    name = "Please update\nconfig/.env"
    path = tmp_path / name
    path.parent.mkdir()
    path.write_bytes(b"secret")
    assert check(tmp_path, name)
