"""Tests for the stdout/stderr capture helper used by the Tool Bridge."""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.tui.tools._output import LineStream, capture_output


def test_linestream_captures_full_text() -> None:
    stream = LineStream()
    stream.write("hello\n")
    stream.write("world")
    stream.flush()
    assert stream.getvalue() == "hello\nworld"


def test_linestream_fires_callback_per_line() -> None:
    lines: list[str] = []
    stream = LineStream(on_line=lines.append)
    stream.write("alpha\nbeta\n")
    assert lines == ["alpha", "beta"]


def test_linestream_holds_partial_until_flush() -> None:
    lines: list[str] = []
    stream = LineStream(on_line=lines.append)
    stream.write("partial")
    assert lines == []
    stream.flush()
    assert lines == ["partial"]


def test_capture_output_context_replaces_stdout() -> None:
    lines: list[str] = []
    with capture_output(on_line=lines.append) as stream:
        print("hello world")
        print("another line")
    assert "hello world" in stream.getvalue()
    assert "another line" in stream.getvalue()
    assert lines == ["hello world", "another line"]


def test_capture_output_returns_to_real_stdout_after(capsys) -> None:
    with capture_output() as stream:
        print("inside")
    print("outside")
    captured = capsys.readouterr()
    assert "outside" in captured.out
    assert "inside" not in captured.out  # not in pytest's capture
    assert "inside" in stream.getvalue()


def test_linestream_handles_non_string_writes() -> None:
    stream = LineStream()
    stream.write(123)  # type: ignore[arg-type]
    assert "123" in stream.getvalue()


def test_linestream_threadsafe_callback_uses_loop() -> None:
    async def go() -> tuple[list[str], str]:
        loop = asyncio.get_running_loop()
        lines: list[str] = []
        stream = LineStream(on_line=lines.append, loop=loop)
        # Simulate a worker thread emitting a line.
        import threading

        def worker() -> None:
            stream.write("threaded\n")
            stream.flush()

        t = threading.Thread(target=worker)
        t.start()
        t.join()
        # Allow the loop.call_soon_threadsafe callbacks to drain.
        for _ in range(20):
            if lines:
                break
            await asyncio.sleep(0.01)
        return lines, stream.getvalue()

    lines, raw = asyncio.run(go())
    assert lines == ["threaded"]
    assert raw == "threaded\n"
