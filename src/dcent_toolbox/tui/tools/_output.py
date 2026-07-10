# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Stdout/stderr capture + line streaming for wrapped CLI calls.

The wrapped CLI handlers print directly to stdout (via ``print`` or a
``rich.Console``). We need to:

1. Capture the full output as a string for ``ToolResult.raw_output``.
2. Stream each completed line through an ``on_log`` callback in
   approximately real time.

The cheapest approach is to install a custom ``io.TextIOBase`` subclass
as ``sys.stdout`` (and ``sys.stderr``) for the duration of the call.
``contextlib.redirect_stdout`` does the swap but does not buffer
line-by-line; we wrap the buffer ourselves.

This module is *synchronous* — callers wrap the synchronous CLI call in
``asyncio.to_thread`` and post ``on_log`` calls back to the loop via the
``loop`` parameter passed to ``LineStream``.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import sys
from typing import Callable, Optional


class LineStream(io.TextIOBase):
    """A stdout-shaped sink that buffers writes into a single string and
    fires ``on_line`` for each newline-terminated chunk.

    Behaviour:
    - ``write(text)`` always succeeds and always returns ``len(text)``.
    - The full captured text is available via ``getvalue()`` at the end.
    - ``on_line`` (if provided) is called once per complete line. Partial
      lines (no trailing newline) are flushed when ``flush()`` runs or
      when the context exits.
    - If a ``loop`` is provided, ``on_line`` is scheduled with
      ``loop.call_soon_threadsafe`` — appropriate for synchronous code
      running in a worker thread that needs to drive callbacks on the
      main asyncio loop.
    """

    def __init__(
        self,
        on_line: Optional[Callable[[str], None]] = None,
        *,
        loop: Optional[asyncio.AbstractEventLoop] = None,
        mirror: Optional[io.TextIOBase] = None,
    ) -> None:
        super().__init__()
        self._buffer = io.StringIO()
        self._partial = ""
        self._on_line = on_line
        self._loop = loop
        self._mirror = mirror

    # ------------------------------------------------------------------
    # io.TextIOBase API
    # ------------------------------------------------------------------
    def writable(self) -> bool:  # pragma: no cover - trivial
        return True

    def isatty(self) -> bool:  # pragma: no cover - trivial
        return False

    def write(self, s: str) -> int:
        if not isinstance(s, str):
            s = str(s)
        if s:
            self._buffer.write(s)
            if self._mirror is not None:
                try:
                    self._mirror.write(s)
                except Exception:
                    pass
            if self._on_line is not None:
                self._emit_lines(s)
        return len(s)

    def flush(self) -> None:
        # Flush any trailing partial line.
        if self._partial and self._on_line is not None:
            self._dispatch(self._partial)
            self._partial = ""
        if self._mirror is not None:
            try:
                self._mirror.flush()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _emit_lines(self, chunk: str) -> None:
        combined = self._partial + chunk
        if "\n" not in combined:
            self._partial = combined
            return
        parts = combined.split("\n")
        # The last element is what comes after the final newline. If the
        # chunk ended with a newline, that element is "" — fine.
        self._partial = parts[-1]
        for line in parts[:-1]:
            self._dispatch(line)

    def _dispatch(self, line: str) -> None:
        callback = self._on_line
        if callback is None:
            return
        if self._loop is not None:
            try:
                self._loop.call_soon_threadsafe(callback, line)
            except RuntimeError:
                # Loop closed mid-flight — fall back to direct call.
                callback(line)
        else:
            callback(line)

    def getvalue(self) -> str:
        return self._buffer.getvalue()


@contextlib.contextmanager
def capture_output(
    on_line: Optional[Callable[[str], None]] = None,
    *,
    loop: Optional[asyncio.AbstractEventLoop] = None,
):
    """Redirect ``sys.stdout`` and ``sys.stderr`` to a single :class:`LineStream`.

    Yields the :class:`LineStream` instance so the caller can read
    ``getvalue()`` after the block exits.

    Existing ``rich.Console`` instances inside wrapped commands typically
    construct a ``Console`` at call time — they pick up the current
    ``sys.stdout``, so redirection works for them too.
    """

    stream = LineStream(on_line=on_line, loop=loop)
    saved_stdout = sys.stdout
    saved_stderr = sys.stderr
    sys.stdout = stream
    sys.stderr = stream
    try:
        yield stream
    finally:
        try:
            stream.flush()
        finally:
            sys.stdout = saved_stdout
            sys.stderr = saved_stderr
