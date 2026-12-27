from pathlib import Path

from sandbox.connector.signing import _SIGNED_FIELDS


def test_readme_signature_scope():
    readme = (Path(__file__).resolve().parents[2] / "docs/GUIDE.md").read_text(encoding="utf-8")
    assert "signed audit chain" not in readme
    assert "signed, hash-chained audit log" not in readme
    section = readme.split("## What haltwire signs\n", 1)[1].split("\n## ", 1)[0]
    for name in (*_SIGNED_FIELDS, "tripwire_stop", "unfreeze", "ai_explanation"):
        assert f"`{name}`" in section
    assert "--expect-head" in section and "verify-evidence" in section
    assert "unsigned" in section and "signing fails" in section
