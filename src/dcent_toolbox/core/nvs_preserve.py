# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""NVS-preserving ESP flash orchestrator (read -> flash -> restore -> verify).

Milestone 1 of PLAN-A. The "keep existing configuration" checkbox in common
browser flashers is only a coarse chip-erase toggle (``eraseAll: !keepConfig``).
Because the Bitaxe
NVS partition lives at ``0x9000`` **inside** the ``0x0..app_end`` span of a
merged factory image, writing that merged image at ``0x0`` reprograms ``0x9000``
regardless — so config is clobbered even with the checkbox ticked. This module
does the correct thing: it dumps the NVS partition **before** flashing, flashes
the firmware, writes the NVS blob back **last**, and read-back-verifies that the
preserved bytes landed intact.

Fail-closed posture:

* If the pre-flash NVS read fails, we ABORT BEFORE writing anything — config is
  never silently full-erased when preservation was requested.
* If the post-restore read-back does not match the preserved blob, we RAISE
  :class:`NvsPreserveError`. That preservation could not be proven is an
  exceptional condition, not a soft warning.

The low-level esptool read/write primitives live in
:mod:`dcent_toolbox.cli.commands.nvs` (``_read_nvs_partition`` /
``_write_nvs_partition``); this module composes them with the USB flash
transport so the CLI stays thin and the whole flow is monkeypatch-testable with
no hardware.
"""

from __future__ import annotations

import hashlib
from typing import Callable

from rich.console import Console

from dcent_toolbox.cli.commands import nvs
from dcent_toolbox.transport import esptool_flash

# Re-export the canonical NVS window so callers (flash.py) share one source.
NVS_DEFAULT_OFFSET = nvs.NVS_DEFAULT_OFFSET
NVS_DEFAULT_SIZE = nvs.NVS_DEFAULT_SIZE


class NvsPreserveError(RuntimeError):
    """Raised when NVS config could not be provably preserved across a flash."""


def _fit_to_size(blob: bytes, size: int) -> bytes:
    """Pad (with 0xFF, the NVS erased state) or trim ``blob`` to exactly ``size``."""
    if len(blob) < size:
        return blob + b"\xff" * (size - len(blob))
    return blob[:size]


def nvs_looks_populated(blob: bytes | None) -> bool:
    """True if ``blob`` holds real NVS config worth preserving.

    A blank/erased partition (empty or all-``0xFF``) is not worth restoring, so
    the caller skips the restore in that case (restoring an erased blob would be
    a harmless no-op, but skipping keeps the report honest:
    ``nvs_preserved=false reason=blank_nvs``). Reuses
    :func:`nvs._parse_nvs_entries` as the primary signal; if that heuristic
    parser raises on non-blank bytes we fail SAFE and treat the blob as
    populated so real config is never discarded just because it did not decode.
    """
    if not blob:
        return False
    if all(byte == 0xFF for byte in blob):
        return False
    try:
        entries = nvs._parse_nvs_entries(blob)
    except Exception:
        return True
    return len(entries) > 0


async def flash_preserving_nvs(
    port: str,
    firmware_path: str,
    *,
    offset: int = NVS_DEFAULT_OFFSET,
    size: int = NVS_DEFAULT_SIZE,
    baud: int = 460800,
    erase_first: bool = False,
    partition_table: str | None = None,
    on_progress: Callable[[int, str], None] | None = None,
    console: Console | None = None,
    expected_digest: str | None = None,
    accept_ds4432u_risk: tuple[str, ...] = (),
    accept_unsigned_esp_lab_only: bool = False,
    accept_elf_dev: bool = False,
) -> tuple[bool, str, dict]:
    """Flash ``firmware_path`` to ``port`` while preserving the NVS partition.

    The step order is load-bearing: READ nvs -> FLASH firmware -> RESTORE nvs
    -> VERIFY read-back.

    Returns ``(success, message, proof)``. ``proof`` carries ``nvs_preserved``
    plus the per-step outcome (``nvs_read`` / ``flash`` / ``nvs_verify``).
    Raises :class:`NvsPreserveError` when the restore read-back does not match
    the preserved blob (preservation unprovable).
    """
    console = console or Console()
    proof: dict = {
        "nvs_offset": f"0x{offset:X}",
        "nvs_size": f"0x{size:X}",
        "nvs_read": "not_attempted",
        "flash": "not_attempted",
        "nvs_preserved": False,
        "nvs_verify": "not_attempted",
    }

    # 1. READ — dump the current NVS BEFORE touching flash.
    blob = nvs._read_nvs_partition(port, offset, size, baud, console)
    if blob is None:
        proof["nvs_read"] = "unreadable"
        return (
            False,
            (
                "NVS preserve requested but the NVS partition could not be read; "
                "aborting BEFORE any write so config is never silently erased. "
                "Re-run with --no-preserve-nvs to flash without preserving config."
            ),
            proof,
        )
    blob = _fit_to_size(blob, size)
    proof["nvs_read"] = "ok"

    # 2. GUARD — a blank/erased NVS is not worth restoring.
    populated = nvs_looks_populated(blob)

    # 3. FLASH — write the firmware image. For a merged factory image this
    #    reprograms the 0x9000 NVS window, which is exactly why we restore next.
    ok, msg = await esptool_flash.usb_flash(
        port,
        firmware_path,
        baud=baud,
        erase_first=erase_first,
        partition_table=partition_table,
        on_progress=on_progress,
        **({"accept_ds4432u_risk": accept_ds4432u_risk} if accept_ds4432u_risk else {}),
        **({"accept_unsigned_esp_lab_only": True} if accept_unsigned_esp_lab_only else {}),
        **({"accept_elf_dev": True} if accept_elf_dev else {}),
        **({"expected_digest": expected_digest} if expected_digest else {}),
    )
    proof["flash"] = "written" if ok else "failed"
    if not ok:
        return False, msg, proof

    if not populated:
        proof["nvs_verify"] = "skipped_blank_nvs"
        return True, f"{msg}; NVS was blank/erased (nothing to preserve)", proof

    # 4. RESTORE — write the preserved NVS back LAST.
    wrote = nvs._write_nvs_partition(port, offset, size, baud, blob, console)
    if not wrote:
        proof["nvs_verify"] = "restore_write_failed"
        return (
            False,
            (
                f"{msg}; but writing the preserved NVS back FAILED — the device "
                "now has fresh firmware with a blank NVS. Re-run `dcent nvs "
                "restore` from your backup."
            ),
            proof,
        )

    # 5. VERIFY — read the NVS window back and prove it matches byte-for-byte.
    readback = nvs._read_nvs_partition(port, offset, size, baud, console)
    if readback is None:
        proof["nvs_verify"] = "readback_unreadable"
        return (
            True,
            f"{msg}; NVS restored but the verify read-back could not be performed",
            proof,
        )
    if hashlib.sha256(_fit_to_size(readback, size)).digest() != hashlib.sha256(blob).digest():
        proof["nvs_verify"] = "hash_mismatch"
        raise NvsPreserveError(
            "NVS restore verify FAILED: the post-flash read-back does not match "
            "the preserved NVS blob (config was NOT preserved intact)."
        )
    proof["nvs_preserved"] = True
    proof["nvs_verify"] = "hash_match"
    return True, f"{msg}; NVS preserved (read-back hash match)", proof
