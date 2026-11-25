"""``db.gui``: the user's Ghidra window (GUI backend only).

The AI's program does not follow the user's tab, window or cursor: ``context``
tells what the user looks at (which may be another program), ``show`` points
them at a place in this one.  Neither changes the program.
"""

from __future__ import annotations

from typing import Any

from mecha_ghidra.api.refs import Ref, to_address


class Gui:
    """The user's Ghidra window."""

    def __init__(self, context: Any):
        self._context = context

    def context(self) -> dict:
        """What the user is looking at in Ghidra: tool, program, cursor address, function, selection, open dialogs."""
        self._context.check_cancelled()
        return self._context.backend.gui_context(self._context)

    def show(self, ref: Ref) -> dict:
        """Bring this program's tab to the front in Ghidra and move its listing to ``ref``; reports what was confirmed."""
        self._context.check_cancelled()
        address = to_address(self._context.program, ref)
        return self._context.backend.gui_show(self._context, address)

    def __repr__(self) -> str:
        return "<db.gui: context(), show(ref)>"


__all__ = ["Gui"]
