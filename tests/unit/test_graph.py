"""Call graph labels must identify the same function at each end of every edge."""

from types import SimpleNamespace

from mecha_ghidra.api import database


def node(name, address, *callees):
    return SimpleNamespace(getName=lambda: name, getEntryPoint=lambda: address, getCalledFunctions=lambda _: callees)


def test_duplicate_function_names_are_qualified_on_nodes_and_edges(monkeypatch):
    left = node("run", "0010", node("helper", "0030"))
    right = node("run", "0020", node("helper", "0040"))
    root = node("main", "0000", right, left)
    monkeypatch.setattr(database, "to_function", lambda program, ref: ref)
    db = database.Database(SimpleNamespace(program=object(), monitor=object(), check_cancelled=lambda: None))
    assert db.callgraph(root, depth=2) == {
        "main": ["run@0010", "run@0020"],
        "run@0010": ["helper@0030"],
        "run@0020": ["helper@0040"],
    }


def test_a_literal_symbol_matching_a_generated_label_stays_distinct(monkeypatch):
    root = node("run", "0010", node("run", "0020"), node("run@0010", "0030"))
    monkeypatch.setattr(database, "to_function", lambda program, ref: ref)
    db = database.Database(SimpleNamespace(program=object(), monitor=object(), check_cancelled=lambda: None))
    graph = db.callgraph(root)
    assert len(graph) == 3
    assert graph["run@0010"] == []
    assert sorted(graph.values()) == [[], [], ["run@0010", "run@0020"]]
