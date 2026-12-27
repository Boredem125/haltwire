"""docs/POLICY.md names every setting with its real default, and its examples are valid."""
import json
import re
from pathlib import Path

from pydantic import BaseModel

from sandbox.connector.policy import FolderPolicy
from sandbox.safety.command_actions import _ACTIONS

TEXT = (Path(__file__).resolve().parents[2] / "docs/POLICY.md").read_text(encoding="utf-8")


def settings(model, prefix=""):
    for name in type(model).model_fields:
        value = getattr(model, name)
        if isinstance(value, BaseModel):
            yield from settings(value, f"{prefix}{name}.")
        else:
            yield prefix + name, value


def rows():
    return re.findall(r"^\| `([a-z_.]+)` \| ([^|]+) \| ([^|]+) \|$", TEXT.split("## Every setting")[1], re.M)


def test_every_setting_is_documented_with_its_default():
    real = dict(settings(FolderPolicy()))
    assert sorted(name for name, _, _ in rows()) == sorted(real)
    for name, default, _ in rows():
        if default.startswith('`') and default not in ("`.sandbox`",):
            assert json.loads(default.strip("`")) == real[name], name


def test_the_examples_are_valid():
    examples = re.findall(r"```json\n(.*?)```", TEXT, re.S)
    assert examples
    for text in examples:
        data = json.loads(text)
        policy = FolderPolicy.model_validate(data).model_dump()
        for name, value in data.items():
            if isinstance(value, dict):
                assert set(value) <= set(policy[name])
                assert all(policy[name][key] == value[key] for key in value)
            else:
                assert policy[name] == value


def test_the_steps_for_two_people_exist():
    row = next(text for name, _, text in rows() if name == "dual_control")
    assert set(re.findall(r"`(\w+)`", row)) == {tag for tag, _, _ in _ACTIONS} | {"exfiltration"}
