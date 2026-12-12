"""JSON conversion that never fails, and structural truncation."""

from __future__ import annotations

import dataclasses
import enum
import json
from types import SimpleNamespace

import pytest

from mecha_ghidra.api.models import Instruction, String, Symbol, Xref
from mecha_ghidra.errors import ExecutionInterrupted, MechaError
from mecha_ghidra.runtime import serialize
from mecha_ghidra.runtime.serialize import IterationStats, fit_to_budget, json_text, to_jsonable, type_label, utf8_safe
from mecha_ghidra.runtime.streams import BoundedText
from mecha_ghidra.server.envelope import render_execution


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


def test_depth_limit_skips_container_contents_and_checks_deadline(monkeypatch):
    visited = []

    class Row:
        def __repr__(self):
            visited.append(self)
            return "row"

    deep = [Row()] * 100
    for _ in range(serialize.MAX_DEPTH):
        deep = [deep]
    converted = to_jsonable(deep)
    for _ in range(serialize.MAX_DEPTH):
        converted = converted[0]
    assert converted == "<list (max depth)>"
    assert not visited

    clock = iter([1.0, 3.0])
    monkeypatch.setattr(serialize, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    with pytest.raises(ExecutionInterrupted, match="timeout"):
        to_jsonable(deep, iterations=IterationStats(deadline=2.0))


def test_nested_tuple_keys_keep_distinct_names():
    data = {((1,),): "first", ((2,),): "second"}
    assert to_jsonable(data) == {"[[1]]": "first", "[[2]]": "second"}


def test_generators_are_materialized():
    assert to_jsonable(i for i in "ab") == ["a", "b"]


def test_escaped_surrogates_do_not_overwrite_literal_escape_keys():
    raw = {"\udcff": "invalid byte", r"\udcff": "literal", r"\\udcff": "escaped", "猫": ["\udc80"]}
    converted = to_jsonable(raw)
    assert converted == {r"\\\udcff": "invalid byte", r"\udcff": "literal", r"\\udcff": "escaped", "猫": [r"\udc80"]}
    assert list(converted.values()) == ["invalid byte", "literal", "escaped", [r"\udc80"]]
    assert utf8_safe(converted) == converted
    json_text(converted).encode("utf-8")


def test_surrogate_escaping_preserves_text_across_chunks():
    raw = "日" * 65_535 + "\udcff\udc80" + "語" * 140_000 + "\udc81"
    assert to_jsonable(raw) == raw.encode("utf-8", "backslashreplace").decode("utf-8")


def test_text_limit_counts_each_cached_escape_and_disambiguated_key(monkeypatch):
    raw = "\udcff"
    data = [{raw: raw, r"\udcff": raw}] * 2
    # Each row has 7 + 6 key characters and 6 + 6 value characters.
    monkeypatch.setattr(serialize, "MAX_RESULT_CHARS", 50)
    stats = IterationStats()
    output = to_jsonable(data, iterations=stats)
    assert stats.chars == 50
    assert output == [{r"\\udcff": r"\udcff", r"\udcff": r"\udcff"}] * 2
    assert output[0][r"\udcff"] is output[1][r"\udcff"]
    monkeypatch.setattr(serialize, "MAX_RESULT_CHARS", 49)
    with pytest.raises(MechaError, match="RESULT_TOO_LARGE"):
        to_jsonable(data)


def test_repeated_escaped_text_over_limit_preserves_last_result(run, monkeypatch):
    monkeypatch.setattr(serialize, "MAX_RESULT_CHARS", 100)
    assert run("42")["result"] == 42
    reply = run(r"['\udc80' * 5] * 10")
    assert reply["error"]["type"] == "RESULT_TOO_LARGE"
    assert run("_")["result"] == 42


@pytest.mark.parametrize("data", [{1: "integer", "1": "text"}, {"41": "hex", b"A": "bytes"}])
def test_distinct_keys_with_the_same_json_name_are_rejected(data):
    with pytest.raises(MechaError, match="RESULT_KEY_COLLISION"):
        to_jsonable(data)


def test_budget_measures_escaped_characters_without_encoding_the_whole_result(monkeypatch):
    row = '日\n\t\b\r\f\0\x01\\"' * 80
    data = to_jsonable([row] * 128)
    assert all(item is row for item in data)
    value = {"rows": data, "extra": [-4, 1.5, True, None, "漢字"]}
    size = len(json_text(value))

    def no_container_dump(item):
        assert not isinstance(item, (list, dict))
        return json_text(item)

    monkeypatch.setattr(serialize, "json_text", no_container_dump)
    shown, info = fit_to_budget(value, 256)
    assert info["total_chars"] == size
    assert len(json_text(shown)) <= 256


def test_chunked_string_sizes_and_large_negative_integers():
    number = -(1 << 16_384)
    value = to_jsonable({"long": "日" * 8191 + '\n\0"語' * 5000, number: [number]})
    assert value[hex(number)] == [hex(number)]
    shown, info = fit_to_budget(value, 256)
    assert info["total_chars"] == len(json_text(value))
    assert len(json_text(shown)) <= 256
    assert info["omitted_keys_more"] == 1


def test_iteration_limit_and_display_budget_are_independent(run, monkeypatch):
    monkeypatch.setattr(serialize, "MAX_ITERATED_ITEMS", 100)
    reply = run("iter(range(105))", max_output_chars=200)
    info = reply["truncated"]
    assert info["iteration_limit"] == info["kept_items"] == 100
    assert info["has_more"] and info["limited_iterators"] == 1
    assert "total_items" not in info and "full value" not in info["hint"]
    assert info["shown_items"] == len(reply["result"]) < 100
    assert "first 100 items" in render_execution(reply)
    assert run("len(_), _[-1]")["result"] == [100, 99]
    assert "truncated" not in run("iter(range(100))")


def test_iteration_limit_alone_and_nested_iterators(run, monkeypatch):
    monkeypatch.setattr(serialize, "MAX_ITERATED_ITEMS", 2)
    one = run("(i for i in range(3))")
    assert one["result"] == [0, 1] and one["truncated"]["has_more"]
    assert one["truncated"]["shown_items"] == 2
    nested = run("{'rows': [iter(range(3)), iter(range(4))]}")
    assert nested["result"] == {"rows": [[0, 1], [0, 1]]}
    assert nested["truncated"]["limited_iterators"] == 2
    assert "first 2 items" in render_execution(nested)
    assert run("_['rows'][1][-1]")["result"] == 1
    # A range itself can still be sliced past the conversion limit.
    assert "original range" in run("range(8)")["truncated"]["hint"]
    assert run("_[7]")["result"] == 7


def test_per_result_limit_stops_nested_iteration_and_keeps_edit_state(run, monkeypatch):
    monkeypatch.setattr(serialize, "MAX_RESULT_ITEMS", 30)
    assert run("42")["result"] == 42
    result = run("""
        def rows():
            try:
                for i in range(100):
                    yield iter(range(10))
            finally:
                print('closed')
        db.write('first', lambda: None)
        rows()
    """)
    assert result["status"] == "error" and result["error"]["type"] == "RESULT_TOO_LARGE"
    assert result["modified"] and result["changes"][0]["example"] == "first"
    assert result["stdout"] == "closed\n"
    assert run("_")["result"] == 42


def test_text_limit_covers_nested_hex_data_and_keys(monkeypatch):
    monkeypatch.setattr(serialize, "MAX_RESULT_CHARS", 8)
    data = memoryview(b"1234").cast("H")
    assert to_jsonable(data) == "31323334"
    for value in ({"a": data}, [b"ab", bytearray(b"cde")], ["abc", ["uvwxyz"]], 1 << 4096, "\udcff" * 2):
        with pytest.raises(MechaError, match="RESULT_TOO_LARGE"):
            to_jsonable(value)


def test_repeated_immutable_values_share_conversion_work(monkeypatch):
    monkeypatch.setattr(serialize, "MAX_ITERATED_ITEMS", 100)
    monkeypatch.setattr(serialize, "MAX_RESULT_ITEMS", 200)
    stats = IterationStats()
    repeated = [range(101)] * 8 + [b"x" * 8192] * 8
    converted = to_jsonable(repeated, iterations=stats)
    assert all(row is converted[0] for row in converted[:8])
    assert all(row is converted[-1] for row in converted[8:])
    shown, info = fit_to_budget(converted, 256, iterations=stats)
    assert info["limited_iterators"] == 8
    assert info["total_chars"] == len(json_text(converted))
    assert 0 < len(shown[0]) < 100 and len(json_text(shown)) <= 256


def test_separate_ranges_are_independent_in_the_iterator_snapshot(run):
    assert run("iter([range(3), range(3)])")["result"] == [[0, 1, 2], [0, 1, 2]]
    assert run("_[0][0] = 42\n_[1][0]")["result"] == 0


def test_cancel_is_checked_during_nested_iteration_and_closes_generator():
    seen = []

    def rows():
        try:
            for index in range(10):
                seen.append(index)
                yield range(serialize.CHECK_INTERVAL * 2)
        finally:
            seen.append("closed")

    def cancel():
        if seen:
            raise ExecutionInterrupted("cancelled")

    with pytest.raises(ExecutionInterrupted, match="cancelled"):
        to_jsonable(rows(), iterations=IterationStats(check_cancelled=cancel))
    assert seen == [0, "closed"]


@pytest.mark.parametrize("value", [[0] * 4096, "x" * 32_768], ids=["items", "string"])
def test_deadline_is_checked_while_measuring_json(monkeypatch, value):
    clock = iter([1.0, 3.0])
    monkeypatch.setattr(serialize, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    with pytest.raises(ExecutionInterrupted, match="timeout"):
        fit_to_budget(value, 256, iterations=IterationStats(deadline=2.0))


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


def test_oversize_keys_are_bounded_in_the_result_and_the_omission_notice(run):
    reply = run("{'a'*2000: 1, 'b'*2000: 2, 'short': 3}", max_output_chars=256)
    assert reply["result"] == {"short": 3}
    assert reply["truncated"]["omitted_keys_more"] == 2
    assert len(json_text(reply["truncated"])) < 256
    assert "2 keys omitted" in render_execution(reply)
    assert run("_['a'*2000] + _['b'*2000]")["result"] == 3
    value = {str(i) * 30: "huge" * 100 for i in range(200)}
    shown, info = fit_to_budget(value, 256)
    assert len(json_text(shown)) <= 256
    assert len(json_text(info["omitted_keys"])) <= 256
    assert len(shown) + len(info["omitted_keys"]) + info["omitted_keys_more"] == len(value)


def test_cut_dict_values_account_for_json_escaping():
    value = {"normal": ['"\x00\\\n' * 500]}
    shown, info = fit_to_budget(value, 200)
    assert len(json_text(shown)) <= 200
    assert info["cut_values"]["normal"]["first_item"]["kind"] == "string"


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
