# SPDX-License-Identifier: GPL-3.0-only
"""Byte/EOF and failure checks on fresh ordinary host output files."""
import os

import pytest

from dcent_toolbox.core import current_sd_copy as copy
from dcent_toolbox.core import current_sd_update as update
from dcent_toolbox.core.sparse_output import WINDOW, write_sparse_chunks

linux_copy = pytest.mark.skipif(not copy._backend_available(), reason="Linux anchored-file backend unavailable")


class StreamProxy:
    def __init__(self, stream):
        self.stream = stream

    def __getattr__(self, name):
        return getattr(self.stream, name)

    def __enter__(self):
        self.stream.__enter__()
        return self

    def __exit__(self, *args):
        return self.stream.__exit__(*args)


@pytest.mark.parametrize("raw", (
    b"", b"\0" * 12317,
    b"\0" * 4101 + bytes(range(256)) * 31 + b"\0" * 8199,
))
@pytest.mark.parametrize("chunk_bytes", (13, 4096, 4097))
def test_sparse_file_has_exact_bytes_and_eof_across_chunk_boundaries(tmp_path, raw, chunk_bytes):
    path = tmp_path / "image"
    chunks = (raw[at:at + chunk_bytes] for at in range(0, len(raw), chunk_bytes))
    with path.open("xb") as stream:
        write_sparse_chunks(stream, chunks)
        assert stream.tell() == len(raw)
    assert path.read_bytes() == raw and path.stat().st_size == len(raw)


def anchored_write(directory, name, chunks):
    before = set(os.listdir("/proc/self/fd"))
    try:
        with copy._resources() as resources:
            held = copy._Directory(directory)
            resources.append(held)
            copy._write(held, name, chunks)
    finally:
        assert set(os.listdir("/proc/self/fd")) == before


@linux_copy
def test_anchored_sparse_output_keeps_private_mode_and_never_overwrites(tmp_path):
    expected = b"head" + b"\0" * 8199
    anchored_write(tmp_path, "image", [expected])
    path = tmp_path / "image"
    assert path.read_bytes() == expected
    assert path.stat().st_mode & 0o777 == 0o600 and path.stat().st_nlink == 1
    with pytest.raises(FileExistsError):
        anchored_write(tmp_path, "image", [b"changed"])
    assert path.read_bytes() == expected


@pytest.mark.parametrize("answer", (None, 0, 1))
@linux_copy
def test_short_sparse_write_refuses_before_fsync_and_closes_all(tmp_path, monkeypatch, answer):
    original = copy.os.fdopen
    synced = []

    class Short(StreamProxy):
        def write(self, raw):
            self.stream.write(raw[:1])
            return answer

    monkeypatch.setattr(copy.os, "fdopen", lambda *args, **kwargs: Short(original(*args, **kwargs)))
    monkeypatch.setattr(copy.os, "fsync", lambda fd: synced.append(fd))
    with pytest.raises(ValueError, match="Short copied output write"):
        anchored_write(tmp_path, "partial", [b"nonzero"])
    assert not synced and (tmp_path / "partial").read_bytes() == b"n"


@linux_copy
def test_source_failure_preserves_the_complete_consumed_chunk_prefix(tmp_path):
    def chunks():
        yield b"first"
        yield b"\0" * 8192
        raise OSError("authored source refusal")

    with pytest.raises(OSError, match="source refusal"):
        anchored_write(tmp_path, "partial", chunks())
    assert (tmp_path / "partial").read_bytes() == b"first" + b"\0" * 8192


@linux_copy
def test_eof_truncate_refusal_propagates_before_sync(tmp_path, monkeypatch):
    original = copy.os.fdopen
    synced = []

    class Refuse(StreamProxy):
        def truncate(self, *_args):
            raise OSError("authored EOF refusal")

    monkeypatch.setattr(copy.os, "fdopen", lambda *args, **kwargs: Refuse(original(*args, **kwargs)))
    monkeypatch.setattr(copy.os, "fsync", lambda fd: synced.append(fd))
    with pytest.raises(OSError, match="EOF refusal"):
        anchored_write(tmp_path, "partial", [b"head", b"\0" * 19])
    assert not synced


@linux_copy
def test_projection_keeps_exact_odd_trailing_zero_eof_and_refuses_existing(tmp_path):
    expected = b"\0" * 8193 + b"\x9a\x02\x7f" + b"\0" * 4097
    update._write_projection(tmp_path, "image", expected)
    path = tmp_path / "image"
    assert path.read_bytes() == expected and path.stat().st_size == len(expected)
    assert path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        update._write_projection(tmp_path, "image", b"changed")
    assert path.read_bytes() == expected


def test_dense_nonzero_output_writes_are_bounded_and_coalesced(tmp_path):
    expected = b"\x91" * (2 * WINDOW + 17)
    lengths = []

    class Recording(StreamProxy):
        def write(self, raw):
            lengths.append(len(raw))
            return self.stream.write(raw)

    path = tmp_path / "dense"
    with path.open("xb") as stream:
        write_sparse_chunks(Recording(stream), [expected])
    assert path.read_bytes() == expected and lengths == [WINDOW, WINDOW, 17]
