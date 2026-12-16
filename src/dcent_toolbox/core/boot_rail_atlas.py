# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Read API over the generated boot-rail atlas (homer-omniboard lane feed).

The wave-13 BOOTLOADER-ATLAS lane added a boot/install authority row per
Antminer control board (boot-medium order, recovery entries, partition
layout, install rails) to the firmware repo's
``dcentrald-common/src/control_board_desc.rs``. This module is the toolbox's
read-only window onto that table, through the generated
``data/boot_rail_atlas.json`` (single generation point:
dcentos/scripts/export_boot_rail_atlas.py; the Rust table is
the source of truth — nothing here re-types an install fact).

Contract (same discipline as ``guided_install``):
* **Fail closed** on a missing or malformed atlas (:class:`BootRailError`).
* **Capability, never authority.** Rails/boot facts describe the board
  class. Per-sku install authority stays with the generated install-route
  catalog + hardware-enablement matrix; the Homer wizard joins those, not
  this table alone.
* **UNKNOWN travels verbatim.** ``unevidenced`` cells and empty lists are
  honest gaps exported from the Rust table — never coerced, never guessed.
* **Posture travels with the cell** (BC-04, BOOT-CHAIN-ADVERSARIAL §12.5).
  A boot order whose row evidence carries a desk-inference marker (zero
  boot receipts — the ``microbt-cb6`` row today) renders with that marker
  on every summary surface; a desk-inferred order must never render as a
  confident claim.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

SCHEMA_VERSION = 1
ATLAS_FILENAME = "boot_rail_atlas.json"

#: Every install-rail token the schema may carry (mirror of the Rust
#: InstallRails bits; kept in lockstep by test_boot_rail_atlas.py).
RAIL_TOKENS = (
    "sd-media",
    "sysupgrade",
    "capsule",
    "flasher",
    "vendor-web-ui",
    # G-017 install rail (GAP-TABLE Part 2.11): DCENT aml_autoscript USB
    # media via dcent aml-autoscript-install — distinct from the
    # usb-autoscript-restore recovery kind.
    "usb-autoscript",
)


class BootRailError(RuntimeError):
    """The boot-rail atlas is missing, malformed, or drifted."""


@dataclass(frozen=True)
class BootOrderStep:
    medium: str
    selection: str


@dataclass(frozen=True)
class RecoveryEntry:
    kind: str
    note: str


@dataclass(frozen=True)
class BootRailBoard:
    board_id: str
    board_numbers: tuple[str, ...]
    boot_order: tuple[BootOrderStep, ...]
    recovery: tuple[RecoveryEntry, ...]
    partitions: str
    install_rails: tuple[str, ...]
    serves: tuple[str, ...]
    evidence_tier: str
    evidence: str


def _atlas_path() -> Path:
    return Path(__file__).resolve().parent.parent / "data" / ATLAS_FILENAME


def _parse_board(raw: Any) -> BootRailBoard:
    if not isinstance(raw, dict):
        raise BootRailError("boot-rail atlas row is not an object")
    board_id = raw.get("board_id")
    if not isinstance(board_id, str) or not board_id:
        raise BootRailError("boot-rail atlas row without board_id")
    for field in ("boot_order", "recovery", "install_rails", "serves"):
        if not isinstance(raw.get(field), list):
            raise BootRailError(f"{board_id}: field '{field}' missing or not a list")
    unknown_rails = [
        rail for rail in raw["install_rails"] if rail not in RAIL_TOKENS
    ]
    if unknown_rails:
        raise BootRailError(
            f"{board_id}: unknown install-rail token(s) {unknown_rails}"
        )
    return BootRailBoard(
        board_id=board_id,
        board_numbers=tuple(raw.get("board_numbers", ())),
        boot_order=tuple(
            BootOrderStep(step["medium"], step["selection"])
            for step in raw["boot_order"]
        ),
        recovery=tuple(
            RecoveryEntry(entry["kind"], entry.get("note", ""))
            for entry in raw["recovery"]
        ),
        partitions=raw.get("partitions", "unevidenced"),
        install_rails=tuple(raw["install_rails"]),
        serves=tuple(raw["serves"]),
        evidence_tier=raw.get("evidence_tier", ""),
        evidence=raw.get("evidence", ""),
    )


def load_atlas() -> tuple[str, tuple[BootRailBoard, ...]]:
    """Return ``(source, boards)``; raises :class:`BootRailError` closed."""
    path = _atlas_path()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BootRailError(f"cannot read boot-rail atlas: {exc}") from exc
    if not isinstance(payload, dict):
        raise BootRailError("boot-rail atlas is not an object")
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise BootRailError(
            f"boot-rail atlas schema_version "
            f"{payload.get('schema_version')!r} != {SCHEMA_VERSION} — regenerate"
        )
    raw_boards = payload.get("boards")
    if not isinstance(raw_boards, list) or not raw_boards:
        raise BootRailError("boot-rail atlas field 'boards' missing or empty")
    boards = tuple(_parse_board(raw) for raw in raw_boards)
    ids = [board.board_id for board in boards]
    if len(set(ids)) != len(ids):
        raise BootRailError("duplicate board_id in boot-rail atlas")
    source = payload.get("source", "")
    if not isinstance(source, str) or not source:
        raise BootRailError("boot-rail atlas field 'source' missing")
    return source, boards


def boards_for_sku(sku: str) -> tuple[BootRailBoard, ...]:
    """Every boot-rail board whose board class serves the sku (atlas order)."""
    _, boards = load_atlas()
    return tuple(board for board in boards if sku in board.serves)


def rails_for_sku(sku: str) -> tuple[str, ...]:
    """Every install rail that can reach the sku, across serving boards,
    in canonical RAIL_TOKENS order. Empty tuple = no DCENT rail reaches it
    (an honest answer, never an error)."""
    seen = {rail for board in boards_for_sku(sku) for rail in board.install_rails}
    return tuple(rail for rail in RAIL_TOKENS if rail in seen)


def board_for_id(board_id: str) -> Optional[BootRailBoard]:
    _, boards = load_atlas()
    for board in boards:
        if board.board_id == board_id:
            return board
    return None


#: Evidence-text phrases that mark a row's ``boot_order`` as a desk inference
#: rather than an evidenced fact (BC-04: the ``microbt-cb6`` sd-card order is
#: the scope verdict's desk inference with ZERO boot receipts — the held H616
#: chain is secure-booted, so treating the cell as evidence would be our only
#: atlas-vs-reality divergence of ROM-fatal class). Kept phrase-for-phrase in
#: lockstep with ``render_install_guide.py``'s caveat trigger — every surface
#: that renders a boot-order cell must render the posture with it.
DESK_INFERENCE_MARKERS = ("desk inference", "ZERO boot receipts")


def is_desk_inference(board: BootRailBoard) -> bool:
    """True when the row's own evidence declares its boot order a desk
    inference (the order is a scope verdict, not a witnessed fact)."""
    return any(marker in board.evidence for marker in DESK_INFERENCE_MARKERS)


def summary_line(sku: str) -> str:
    """Homer-facing one-liner: boards + boot order + rails per sku. Unknown
    skus render an explicit open-gap marker — never an empty success."""
    boards = boards_for_sku(sku)
    if not boards:
        return f"{sku}: NO BOOT-RAIL BOARD (open gap)"
    parts = []
    for board in boards:
        order = " -> ".join(
            f"{step.medium}({step.selection})" for step in board.boot_order
        ) or "unevidenced"
        if is_desk_inference(board):
            # BC-04: the caveat rides the order cell itself, not a distant
            # prose paragraph — same posture render_install_guide.py appends.
            order += " [DESK INFERENCE — zero boot receipts]"
        rails = "|".join(board.install_rails) if board.install_rails else "none"
        parts.append(f"{board.board_id} [boot: {order}; rails: {rails}]")
    return f"{sku}: " + "; ".join(parts)
