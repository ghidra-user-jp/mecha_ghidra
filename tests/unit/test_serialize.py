"""JSON conversion that never fails, and structural truncation."""

from __future__ import annotations

import dataclasses
import enum
import json

from mecha_ghidra.api.models import Instruction, String, Symbol, Xref
from mecha_ghidra.runtime.serialize import fit_to_budget, json_text, to_jsonable, type_label
from mecha_ghidra.runtime.streams import BoundedText


class Color(enum.Enum):
    RED = 1


@dataclasses.dataclass
class Plain:
    name: str
    raw: object = None
    _private: int = 0


def test_scalars_and_containers():
    assert to_jsonable(None) is None
    assert to_jsonable(True) is True
    assert to_jsonable(3) == 3
    assert to_jsonable(2.5) == 2.5
    assert to_jsonable(float("inf")) == "inf"
    assert to_jsonable(b"\x01\xff") == "01ff"
    assert to_jsonable((1, [2, {3}])) == [1, [2, [3]]]
    assert to_jsonable({1: "a", (1, 2): "b", None: "c"}) == {"1": "a", "[1, 2]": "b", "null": "c"}
    assert to_jsonable(Color.RED) == "RED"
    assert to_jsonable(range(3)) == [0, 1, 2]


def test_dataclasses_drop_raw_and_private_fields():
    assert to_jsonable(Plain("x", raw=object(), _private=5)) == {"name": "x"}


def test_models_use_their_wire_form():
    xref = Xref(
        from_address=0x401000, to_address="EXTERNAL:0000002f", type="UNCONDITIONAL_CALL", function="main", is_call=True
    )
    assert to_jsonable(xref) == {
        "from_address": "0x401000",
        "to_address": "EXTERNAL:0000002f",
        "type": "UNCONDITIONAL_CALL",
        "function": "main",
        "is_call": True,
    }
    string = String(address=0x402000, value="hi", length=3, xrefs=[xref])
    assert to_jsonable(string)["xrefs"][0]["function"] == "main"
    assert to_jsonable(String(address=1, value="x", length=2, xrefs=[]))["xrefs"] == []
    assert "xrefs" not in to_jsonable(String(address=1, value="x", length=2))
    assert to_jsonable(Instruction(address=0x10, mnemonic="RET", text="RET", bytes="c3")) == "0x10: RET"
    assert to_jsonable(Symbol(name="f", address=16, kind="Function")) == {
        "name": "f",
        "address": "0x10",
        "kind": "Function",
    }


def test_unknown_objects_become_tagged_strings():
    class Weird:
        def __str__(self):
            raise RuntimeError("no str")

    assert "Weird" in to_jsonable(Weird())
    assert to_jsonable(object).startswith("<type>")
    json.dumps(to_jsonable([Weird(), lambda: 1, json]))


def test_cycles_and_depth_do_not_recurse_forever():
    loop: list = []
    loop.append(loop)
    assert "cycle" in to_jsonable(loop)[0]
    deep: list = []
    cursor = deep
    for _ in range(50):
        cursor.append([])
        cursor = cursor[0]
    json.dumps(to_jsonable(deep))


def test_generators_are_materialized():
    assert to_jsonable(i for i in "ab") == ["a", "b"]


def test_type_label():
    assert type_label([1, 2]) == "list[2]"
    assert type_label({"a": 1}) == "dict[1]"
    assert type_label("x") == "str"
    assert type_label(None) == "None"


def test_small_values_are_not_truncated():
    assert fit_to_budget([1, 2, 3], 100) == ([1, 2, 3], None)


def test_list_is_cut_to_whole_items():
    shown, info = fit_to_budget([{"n": i} for i in range(1000)], 200)
    assert info["kind"] == "list" and info["total_items"] == 1000
    assert info["shown_items"] == len(shown) > 0
    assert shown == [{"n": i} for i in range(len(shown))]
    assert len(json_text(shown)) <= 200
    assert "`_`" in info["hint"]


def test_string_is_cut_at_a_line_boundary():
    text = "\n".join(f"line {i}" for i in range(500))
    shown, info = fit_to_budget(text, 300)
    assert info["kind"] == "string" and info["total_chars"] == len(text)
    assert text.startswith(shown) and len(shown) <= 300
    assert shown.endswith(str(shown.count("\n")))  # ends on a complete line


def test_code_map_keeps_whole_functions_and_names_the_rest():
    code = {f"fn_{i}": "int f(void)\n{\n  return 1;\n}\n" * 3 for i in range(40)}
    shown, info = fit_to_budget(code, 400)
    assert info["kind"] == "dict" and info["total_items"] == 40
    assert 0 < info["shown_items"] < 40
    assert set(info["omitted_keys"]) == set(code) - set(shown)
    assert all(shown[name] == code[name] for name in list(shown)[: info["shown_items"] - 1])


def test_a_single_huge_item_is_cut_inside():
    shown, info = fit_to_budget(["x" * 5000], 300)
    assert info["shown_items"] == 1 and info["first_item"]["kind"] == "string"
    assert len(shown[0]) < 400


def test_nested_big_value_in_a_dict_is_cut_and_small_keys_survive():
    shown, info = fit_to_budget({"count": 3, "items": list(range(5000)), "tail": "end"}, 400)
    assert shown["count"] == 3
    assert info["cut_values"]["items"]["total_items"] == 5000
    assert len(shown["items"]) < 5000


def test_bounded_text_keeps_head_and_tail():
    buffer = BoundedText(100)
    for index in range(100):
        buffer.write(f"<{index}>")
    text = buffer.getvalue()
    assert buffer.truncated and text.startswith("<0><1>") and text.endswith("<99>")
    assert "characters omitted" in text
    short = BoundedText(100)
    short.write("abc")
    assert short.getvalue() == "abc" and not short.truncated
