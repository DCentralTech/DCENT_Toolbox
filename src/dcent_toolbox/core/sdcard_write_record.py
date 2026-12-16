# SPDX-License-Identifier: GPL-3.0-only
"""Local receipts for an approved guided SD write."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile

from .beta_enrollment import enrollment_path


def _sync_directory(path: Path) -> None:
    if os.name != "nt":
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _save(path: Path, manifest: dict) -> None:
    payload = {"schema": "dcent-toolbox.sdcard-write-record/v1",
               "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "manifest": manifest}
    # Each approval owns a unique directory. Publish complete JSON by rename.
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".writing-") as work:
        staged = Path(work) / path.name
        with staged.open("xb") as stream:
            stream.write((json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        staged.replace(path)
        _sync_directory(path.parent)


def start_write_record(approved_preview: dict) -> Path:
    """Save the approved preview before the writer can open the device."""
    root = enrollment_path().parent / "sdcard-write-records"
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    record = Path(tempfile.mkdtemp(dir=root, prefix=f"{stamp}-"))
    _save(record / "plan.json", approved_preview)
    _sync_directory(root)
    return record


def finish_write_record(record: Path, outcome: dict) -> None:
    """Keep the writer's actual proof, including partial or refused writes."""
    _save(record / "result.json", outcome)
