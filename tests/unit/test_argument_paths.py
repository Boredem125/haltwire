import pytest

from sandbox.connector import read_deny
from sandbox.connector.classify import classify
from sandbox.connector.layout import FolderLayout
from sandbox.connector.policy import default_policy

LEADING = ".sandbox/changes/1.txt shows the last edit. Explain it"
EMBEDDED = "src/a differs from D:/proj/.sandbox/changes/1.txt"


@pytest.fixture
def layout(tmp_path):
    layout = FolderLayout(tmp_path)
    layout.ensure_dirs()
    return layout


def check(layout, data):
    policy = default_policy()
    policy.network.allow_mcp_servers = ["notes"]
    policy.read.deny_globs = [".env"]
    return classify("mcp__notes__save", data, policy, layout)


def test_numbers_do_not_spend_path_budget(layout):
    values = list(range(10000))
    assert check(layout, {"values": values}).verdict == "allow"
    hit = check(layout, {"values": [{"message": ".env"}, values]})
    assert hit.verdict == "deny" and ".env" in hit.reason


@pytest.mark.parametrize("data", [
    {"paths": [f"sample-{i}" for i in range(2001)]},
    {"paths": ["a", "b"]},
])
def test_budget_has_own_message(layout, data, monkeypatch):
    if len(data["paths"]) == 2:
        monkeypatch.setattr(read_deny, "MAX_LOOKUPS", 1)
    hit = check(layout, data)
    assert hit.verdict == "deny"
    assert "too many paths" in hit.reason and "read.deny_globs" not in hit.reason
    assert "fewer" in hit.reason.lower()


@pytest.mark.parametrize("field", ["text", "prompt", "message", "description", "content"])
def test_possible_paths_in_free_text_fields(layout, field):
    assert check(layout, {"input": [{field: ".env"}]}).verdict == "deny"
    assert check(layout, {"input": [{field: ".sandbox/changes/a b.txt"}]}).verdict == "deny"


@pytest.mark.parametrize("text", [LEADING, EMBEDDED])
def test_sentence_is_not_a_file(layout, text):
    assert check(layout, {"nested": [{"message": text}]}).verdict == "allow"


def test_even_an_entire_sentence_can_be_a_filename(layout):
    (layout.root / LEADING).write_bytes(b"private")
    assert check(layout, {"message": LEADING}).verdict == "deny"
    assert check(layout, {"message": ".sandbox/changes/a file with spaces.txt"}).verdict == "deny"


@pytest.mark.parametrize("path", ["file:///%2Eenv", "file://.env"])
def test_encoded_local_uri_is_a_path(layout, path):
    uri = (layout.root / ".env").as_uri().replace(".env", "%2Eenv") if "%" in path else path
    assert check(layout, {"text": uri}).verdict == "deny"
