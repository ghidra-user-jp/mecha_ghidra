"""The GUI backend: Ghidra's own GUI, its project and its programs, shared live with MCP clients.

One runtime process per project holds CPython, the JVM, the real Ghidra GUI
and the MCP server (``runtime``).  A stdio client talks to it through a thin
relay (``relay``) that finds it in a per-user registry (``registry``).

Importing this package, or any module in it, never needs a JVM: Java classes
are imported inside the functions that use them.
"""
