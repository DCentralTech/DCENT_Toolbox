# SPDX-License-Identifier: GPL-3.0-only
"""Byte-exact sparse writes to an empty file or after a verified prefix.

The caller owns exclusive creation, inode/directory custody, sync and close.
This helper consumes all chunks and sets exact EOF after successful exhaustion.
It does not open paths, inspect input hole metadata or write devices.
"""
from __future__ import annotations

import os

BLOCK = 4096
WINDOW = 1024**2
ZERO_BLOCK = b'\0' * BLOCK
ZERO_WINDOW = b'\0' * WINDOW


def write_sparse_chunks(stream, chunks, *, start=0):
    """Write at zero in an empty file or at the end of a verified prefix."""
    total, pending = start, 0
    if start:
        stream.seek(start, os.SEEK_SET)

    def emit(body):
        nonlocal pending
        if pending:
            stream.seek(pending, os.SEEK_CUR)
            pending = 0
        if stream.write(body) != len(body):
            raise ValueError('Short copied output write')

    for raw in chunks:
        for start in range(0, len(raw), WINDOW):
            window = raw[start:start + WINDOW]
            total += len(window)
            if window == ZERO_WINDOW[:len(window)]:
                pending += len(window)
                continue
            nonzero = None
            for at in range(0, len(window), BLOCK):
                piece = window[at:at + BLOCK]
                if piece == ZERO_BLOCK[:len(piece)]:
                    if nonzero is not None:
                        emit(window[nonzero:at])
                        nonzero = None
                    pending += len(piece)
                elif nonzero is None:
                    if pending:
                        stream.seek(pending, os.SEEK_CUR)
                        pending = 0
                    nonzero = at
            if nonzero is not None:
                emit(window[nonzero:])
        # Preserve the complete consumed chunk if the next source read fails.
        if pending:
            stream.seek(total, os.SEEK_SET)
            if stream.truncate(total) != total:
                raise ValueError('Sparse output EOF truncation differs')
            pending = 0
    # Seeking alone does not establish EOF for all-zero/trailing-zero inputs.
    stream.seek(total, os.SEEK_SET)
    if stream.truncate(total) != total:
        raise ValueError('Sparse output EOF truncation differs')
