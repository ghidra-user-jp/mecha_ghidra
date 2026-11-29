"""Every recipe the search index serves must run as shipped."""

from __future__ import annotations

import pytest

from mecha_ghidra.docs.index import recipe_requirements, recipe_sources, split_recipe

RECIPES = {name: split_recipe(source) for name, source in recipe_sources().items()}
RUNNABLE = [name for name, (_title, notes, _code) in RECIPES.items() if not recipe_requirements(notes) - {"write"}]


@pytest.mark.parametrize("name", RUNNABLE)
def test_recipe_runs(name, run):
    _title, notes, code = RECIPES[name]
    result = run(code, timeout=120)
    try:
        assert result["status"] == "ok", f"{name}: {result.get('error')}"
        assert result["result"] not in (None, [], {}), f"{name} returned nothing"
    finally:
        if "write" in recipe_requirements(notes):
            run(
                "while program.canUndo() and str(program.getUndoName()).startswith('Mecha: ') and str(program.getUndoName()) != 'Mecha: auto analysis':\n    db.undo()"
            )


def test_optional_recipes_need_their_feature():
    optional = set(RECIPES) - set(RUNNABLE)
    # shared_checkin runs in test_shared.py, the BSim ones in test_bsim.py.
    assert optional == {"gui_current_location", "gui_show", "shared_checkin", "bsim_similar", "bsim_register"}
