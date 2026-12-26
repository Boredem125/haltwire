"""Taking members out of a JSON text without touching any other character."""
import json

import pytest

from sandbox.connector.json_cut import cut

ODD = ('\ufeff{ "a" : [ 1,\t{"x":"\\u00e9 ]}, "} ,2 , 3 ],\r\n\r\n   "b":{"k":null , "l":[]},'
       '\r\n  "c" : 1.50\r\n}\r\n\r\n')


@pytest.mark.parametrize("paths, expected", [
    ([("a", 0)], ODD.replace("1,\t", "")),
    ([("a", 1)], ODD.replace(',\t{"x":"\\u00e9 ]}, "}', "")),
    ([("a", 2)], ODD.replace(" ,2 , 3", " , 3", 1)),
    ([("a", 3)], ODD.replace(" , 3", "")),
    ([("a", 0), ("a", 1)], ODD.replace('1,\t{"x":"\\u00e9 ]}, "} ,', "")),
    ([("a", 2), ("a", 3)], ODD.replace(" ,2 , 3", "")),
    ([("a", 1, "x")], ODD.replace('"x":"\\u00e9 ]}, "', "")),
    ([("b", "k"), ("c",)], ODD.replace('"k":null , ', "").replace(',\r\n  "c" : 1.50', "")),
    ([("a",), ("b",), ("c",)], '\ufeff{ \r\n}\r\n\r\n'),
    ([], ODD),
])
def test_only_these_members_go(paths, expected):
    new = cut(ODD, paths)
    assert new == expected
    json.loads(new.removeprefix("\ufeff"))


@pytest.mark.parametrize("text", ['{"a": 1, "a": [2]}', '{"b": {"a": 1, "\\u0061": 2}}', '{"a": 1', "[", ""])
def test_a_text_with_two_meanings_is_refused(text):
    with pytest.raises((ValueError, IndexError)):
        cut(text, [("a",), ("b", "a")])


def test_review_duplicate_in_removed_object():
    with pytest.raises(ValueError, match="twice"):
        cut(r'{"hooks":{"a":1,"\u0061":2}}', [("hooks",)])
