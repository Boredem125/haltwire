"""Take members out of a JSON text and leave every other character as it is."""
from __future__ import annotations

import json
from json.decoder import scanstring

_SPACE = " \t\r\n"
_value = json.JSONDecoder().raw_decode


def unique_object(pairs: list[tuple]) -> dict:
    # Check even subtrees that cut will remove in one piece.
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"{key!r} is there twice")
        result[key] = value
    return result


def _skip(text: str, pos: int) -> int:
    while pos < len(text) and text[pos] in _SPACE:
        pos += 1
    return pos


def _members(text: str, pos: int) -> list[tuple]:
    """(key or index, start, start of the value, end) of each member of the container at *pos*."""
    named, result = text[pos] == "{", []
    pos = _skip(text, pos + 1)
    while text[pos] not in "]}":
        start, key = pos, len(result)
        if named:
            key, pos = scanstring(text, pos + 1)
            pos = _skip(text, _skip(text, pos) + 1)  # past the colon
        end = _value(text, pos)[1]
        result.append((key, start, pos, end))
        pos = _skip(text, end)
        if text[pos] == ",":
            pos = _skip(text, pos + 1)
    return result


def _ranges(text: str, pos: int, paths: list[tuple]) -> list[tuple[int, int]]:
    """What to delete. A member goes with the comma that would be left over."""
    members, result, kept = _members(text, pos), [], False
    for index, (key, start, value, end) in enumerate(members):
        below = [path[1:] for path in paths if path[0] == key]
        if () not in below:
            kept = True
            if below:
                result += _ranges(text, value, below)
        elif kept:
            result.append((members[index - 1][3], end))
        else:
            last = index + 1 == len(members)
            result.append((start, end if last else members[index + 1][1]))
    return result


def _without(data, paths: list[tuple]):
    """The same on parsed data, to check the text against."""
    named = isinstance(data, dict)
    result: list = []
    for key, value in data.items() if named else enumerate(data):
        below = [path[1:] for path in paths if path[0] == key]
        if () not in below:
            result.append((key, _without(value, below) if below else value))
    return dict(result) if named else [value for _, value in result]


def cut(text: str, paths: list[tuple]) -> str:
    """*text* without the members at *paths*, e.g. ("hooks", "PreToolUse", 0)."""
    start = _skip(text, 1 if text.startswith("\ufeff") else 0)
    expected = _without(json.loads(text[start:], object_pairs_hook=unique_object), paths)
    result, pos = [], 0
    for begin, end in _ranges(text, start, paths):
        result.append(text[pos:begin])
        pos = end
    new = "".join(result) + text[pos:]
    if json.loads(new[start:]) != expected:
        raise ValueError("this file can't be edited safely")
    return new
