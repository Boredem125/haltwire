"""Golden wire bytes from orjson 3.13.0 with OPT_SORT_KEYS, before migration."""
from __future__ import annotations

import json
import tomllib
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path

import pytest

from sandbox.audit.sink import AuditSink
from sandbox.models.audit import AuditFragment, AuditRecord, SessionSealRecord

FIXTURE = Path(__file__).with_name("audit_legacy.jsonl")
SID = "legacy"
STAMP = "2026-12-22T10:11:12.123456+00:00"


def fragment():
    return AuditFragment(
        request_id="r", session_id=SID, step_name="step", step_number=1,
        agent_name="test", timestamp_utc=STAMP,
        data={
            "z": [2**64 - 1, -(2**63), 2**53 + 1, True, None],
            "é": {"中": "😺\n\t\\\"1e-07", "a": ["e\u0301", "1e-05", "\x00"]},
            "a": [date(2024, 2, 29), time(9, 5, 4, 123), datetime(2024, 1, 1),
                  datetime(2024, 1, 1, tzinfo=timezone.utc),
                  datetime(2024, 1, 1, 1, 2, 3, 400, timezone(timedelta(hours=5, minutes=30)))],
            "floats": [-0.0, 1e-7, 1e-6, 1e-5, -1.2345678901234568e-5, 1e-4, 1e15,
                       1e16, 5e-324, 1.7976931348623157e308, float("inf"), float("nan")],
        },
    )


def records():
    for i, score in enumerate([1e-5, -1.2345678901234568e-7, 1e16]):
        yield AuditRecord(
            record_id=str(i), session_id=SID, agent_id="π", timestamp_utc=STAMP,
            action_type="READ", risk_tier="LOW", anomaly_score=score,
            total_pipeline_latency_ms=2**53 + 1, evaluator_versions={"β": "é", "a": "1e-05"},
        )


def seal():
    return SessionSealRecord(
        session_id=SID, reason="終了", total_requests=3, total_denies=0, total_hitl=0,
        session_duration_ms=123, summary_hash="", sealed_at_utc=STAMP,
    )


def test_no_orjson_dependency():
    project = Path(__file__).resolve().parents[2]
    config = tomllib.loads((project / "pyproject.toml").read_text(encoding="utf-8"))
    assert not any(dep.startswith("orjson") for dep in config["project"]["dependencies"])


async def test_wire_bytes_and_legacy_chain(tmp_path):
    *lines, expected_fragment, expected_seal = FIXTURE.read_bytes().splitlines()[:5]
    directory = tmp_path / SID
    directory.mkdir()
    path = directory / "records.jsonl"
    path.write_bytes(b"\n".join(lines) + b"\n")
    assert await AuditSink(str(tmp_path)).verify_chain(SID)

    fresh = tmp_path / "new"
    sink = AuditSink(str(fresh))
    for record in records():
        assert await sink.write(record)
    await sink.write_fragment(fragment())
    await sink.seal_session(SID, seal())
    assert (fresh / SID / "records.jsonl").read_bytes() == path.read_bytes()
    assert (fresh / SID / "fragments/r.json").read_bytes() == expected_fragment
    assert (fresh / SID / "seal.json").read_bytes() == expected_seal

    # Resume the actual legacy bytes and verify the combined chain after restart.
    assert await AuditSink(str(tmp_path)).write(next(records()))
    assert await AuditSink(str(tmp_path)).verify_chain(SID)


def test_hash_input_bytes():
    from sandbox.audit.sink import _audit_bytes

    rows = FIXTURE.read_bytes().splitlines()
    for record, line, expected in zip(records(), rows[:3], rows[5:8], strict=True):
        record.previous_record_hash = json.loads(line)["previous_record_hash"]
        assert _audit_bytes(record.model_dump(exclude={"record_hash"})) == expected
    assert _audit_bytes(seal().model_dump(exclude={"summary_hash"})) == rows[8]


@pytest.mark.parametrize("number", [2**64, -(2**63) - 1])
def test_out_of_range_integers_rejected(number):
    from sandbox.audit.sink import _audit_bytes

    with pytest.raises(TypeError):
        _audit_bytes({"nested": [number]})


def dated_values():
    return [datetime(2024, 1, 1, 1, 2, 3, 456, timezone(timedelta(microseconds=us)))
            for us in (-86399999999, -90000000, -29500000, -29000000, -1, 0, 29500000,
                       30000000, 90000000, 86399999999)]


def test_legacy_timezone_rounding():
    from sandbox.audit.sink import _audit_bytes

    assert _audit_bytes(dated_values()) == FIXTURE.read_bytes().splitlines()[9]


@pytest.mark.parametrize("invalid", [b"NaN", b"Infinity", b"-Infinity", b"1e400"])
async def test_invalid_numbers_are_not_verifiable(tmp_path, invalid):
    directory = tmp_path / SID
    directory.mkdir()
    line = b'{"record_hash":"bad","value":' + invalid + b'}\n'
    (directory / "records.jsonl").write_bytes(line)
    with pytest.raises(ValueError):
        await AuditSink(str(tmp_path)).verify_chain(SID)
