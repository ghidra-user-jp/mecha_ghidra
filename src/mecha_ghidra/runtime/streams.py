"""Per-thread capture of ``print`` output.

Each open program runs model-written code on its own thread, so a
process-wide ``redirect_stdout`` would mix the output of concurrent calls.
One routing proxy replaces ``sys.stdout`` / ``sys.stderr`` for the life of the
server and sends each write to the capture registered for the calling thread,
or to the fallback stream when the thread has none.
"""

from __future__ import annotations

import sys
import threading
from typing import TextIO


class BoundedText:
    """Text buffer that keeps the head and the tail once ``limit`` is exceeded."""

    def __init__(self, limit: int):
        self.limit = max(0, limit)
        self._head_limit = self.limit * 3 // 5
        self._tail_limit = self.limit - self._head_limit
        self._head: list[str] = []
        self._head_len = 0
        self._tail = ""
        self.total = 0

    def write(self, text: str) -> int:
        if not text:
            return 0
        written = len(text)
        self.total += written
        room = self._head_limit - self._head_len
        if room > 0:
            self._head.append(text[:room])
            self._head_len += min(room, len(text))
            text = text[room:]
        if text and self._tail_limit:
            self._tail = (self._tail + text)[-self._tail_limit :]
        return written

    @property
    def truncated(self) -> bool:
        return self.total > self.limit

    def getvalue(self) -> str:
        head = "".join(self._head)
        if not self.truncated:
            return head + self._tail
        omitted = self.total - len(head) - len(self._tail)
        return f"{head}\n... [{omitted} characters omitted] ...\n{self._tail}"


class ThreadRoutedStream:
    """File-like object that writes to the calling thread's capture, if it has one."""

    def __init__(self, fallback: TextIO, name: str):
        self._fallback = fallback
        self._captures: dict[int, BoundedText] = {}
        self._lock = threading.Lock()
        self.name = name

    def attach(self, capture: BoundedText, thread_id: int | None = None) -> None:
        with self._lock:
            self._captures[thread_id or threading.get_ident()] = capture

    def detach(self, thread_id: int | None = None) -> None:
        with self._lock:
            self._captures.pop(thread_id or threading.get_ident(), None)

    def write(self, text: str) -> int:
        capture = self._captures.get(threading.get_ident())
        if capture is not None:
            capture.write(str(text))
            return len(text)
        return self._fallback.write(text)

    def flush(self) -> None:
        if threading.get_ident() not in self._captures:
            self._fallback.flush()

    def isatty(self) -> bool:
        return False

    def fileno(self) -> int:
        return self._fallback.fileno()

    @property
    def encoding(self) -> str:
        return getattr(self._fallback, "encoding", "utf-8") or "utf-8"

    @property
    def errors(self) -> str:
        return getattr(self._fallback, "errors", "replace") or "replace"

    @property
    def buffer(self):
        return self._fallback.buffer

    def writable(self) -> bool:
        return True

    def readable(self) -> bool:
        return False


_installed: tuple[ThreadRoutedStream, ThreadRoutedStream] | None = None
_install_lock = threading.Lock()


def install_routing(*, stdout_fallback: TextIO | None = None) -> tuple[ThreadRoutedStream, ThreadRoutedStream]:
    """Put the routing proxies in place as ``sys.stdout`` / ``sys.stderr``.

    The proxies keep the stream they replaced underneath, so uncaptured output
    goes where it went before and ``sys.stdout.buffer`` is still the real one
    (the stdio transport looks for fd 1 there).  Safe to call again: if
    something replaced ``sys.stdout`` since (a test runner's capture), the
    proxies move on top of the new stream.
    """
    global _installed
    with _install_lock:
        if _installed is None:
            out = ThreadRoutedStream(stdout_fallback or sys.stdout, "<stdout>")
            err = ThreadRoutedStream(sys.stderr, "<stderr>")
            _installed = (out, err)
        out, err = _installed
        if sys.stdout is not out:
            out._fallback = stdout_fallback or sys.stdout
            sys.stdout = out  # type: ignore[assignment]
        if sys.stderr is not err:
            err._fallback = sys.stderr
            sys.stderr = err  # type: ignore[assignment]
        return _installed


class CapturedOutput:
    """Context manager: capture this thread's stdout and stderr with a size bound."""

    def __init__(self, limit: int):
        self.stdout = BoundedText(limit)
        self.stderr = BoundedText(limit)
        self._streams: tuple[ThreadRoutedStream, ThreadRoutedStream] | None = None

    def __enter__(self) -> CapturedOutput:
        self._streams = install_routing()
        self._streams[0].attach(self.stdout)
        self._streams[1].attach(self.stderr)
        return self

    def __exit__(self, *_exc) -> None:
        if self._streams is not None:
            self._streams[0].detach()
            self._streams[1].detach()

    def share_with(self, thread_id: int) -> None:
        """Also capture ``thread_id`` (the Swing thread while it runs a write section)."""
        if self._streams is not None:
            self._streams[0].attach(self.stdout, thread_id)
            self._streams[1].attach(self.stderr, thread_id)

    def unshare(self, thread_id: int) -> None:
        if self._streams is not None:
            self._streams[0].detach(thread_id)
            self._streams[1].detach(thread_id)


__all__ = ["BoundedText", "CapturedOutput", "ThreadRoutedStream", "install_routing"]
