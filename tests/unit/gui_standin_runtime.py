"""A process that registers as a project's GUI runtime and then only waits: what ``launch_runtime`` starts in
the JVM-free tests in place of ``mecha_ghidra.gui.runtime``."""

from __future__ import annotations

import sys
import time

from mecha_ghidra.gui.registry import ProjectRegistry, claim_runtime


def main(argv: list[str]) -> int:
    registry = ProjectRegistry(argv[argv.index("--project-location") + 1])
    registration = claim_runtime(registry, wait_for_launch=False)
    if registration is None:
        return 1
    registration.publish(
        endpoint="http://127.0.0.1:9/mcp", token=registration.token, read_only=False, log_file=str(registry.log_path)
    )
    sys.stdout.write("stand-in runtime registered\n")
    sys.stdout.flush()
    time.sleep(120)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
