# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Omniboard install rails — every admitted target, honestly classified.

Wave-13 INSTALL SUPREMACY (HOMER-OMNIBOARD lane, 2026-10-15). The wave-9
guided installer classified the routes the release train offers; this module
extends the classification to EVERY target in the generated
hardware-enablement matrix across the control-board classes (Zynq SD,
Amlogic OTA/capsule, BB flasher, CV1835, STM32MP15).

An **install rail** is one method of getting DCENT_OS onto (or in front of) a
board: over the network onto its own storage, from removable boot media, or
the recovery rail that brings a board back. Every rail of every target gets a
classification DERIVED from the enablement matrix row — never hand-typed per
model — plus the control-board-class identity from the generated control-board
atlas export (``data/control_board_atlas.json``, generated from
``dcentrald-common/src/control_board_desc.rs``).

Honesty contract
----------------
* ``NOT_APPLICABLE`` and lab-flag answers are honest answers: a CV1835 board
  has no SD rail at all (eMMC GPT layout, no SD path — the atlas says so),
  and a lab-only rail is real but hidden behind an operator
  risk-acknowledgement flag. Nothing is upgraded to look better.
* Classification is display + routing only. Execution authority remains the
  wave-9 join (``core.guided_install.compat_verdict``: route catalog x
  enablement matrix) and the standard install pipeline's own gates. A rail
  marked selectable here still passes through those before anything runs.
* The wizard NEVER auto-downloads: no rail carries a URL, and the publish
  note is the route catalog's ``publish_state`` verbatim (no signed image is
  published for any model yet — the standing wording law).

Boot-rail seam (parallel lane)
------------------------------
``boot_rail`` on each atlas row is RESERVED for the bootloader-atlas lane's
boot-rail authority table (``control_board_desc.rs`` descriptors, in flight
on a parallel branch). It is ``null`` in the export until that lane lands;
when it lands the exporter picks the descriptors up and this module renders
them verbatim as the board's rail authority — see the exporter's SEAM_NOTE.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from dcent_toolbox.core.dcentos_install_matrix import (
    HardwareEnablementRow,
    load_enablement_matrix,
    policy_for,
)

__all__ = [
    "AtlasBoard",
    "BoardClassCard",
    "OmniboardRail",
    "OmniboardPlan",
    "RAILS",
    "RAIL_NETWORK_INSTALL",
    "RAIL_EXTERNAL_MEDIA",
    "RAIL_RECOVERY",
    "CLASS_PUBLIC_BETA",
    "CLASS_PRODUCTION",
    "CLASS_LAB_ONLY",
    "CLASS_NOT_IMPLEMENTED",
    "CLASS_NOT_APPLICABLE",
    "CLASS_DENIED",
    "CLASS_EVIDENCE_ONLY",
    "CLASS_VERIFIED",
    "CLASS_PLAIN",
    "CLASS_SELECTABLE",
    "AtlasExportError",
    "load_control_board_atlas",
    "atlas_boards_for_target",
    "classify_network_install_rail",
    "classify_external_media_rail",
    "classify_recovery_rail",
    "board_class_card",
    "omniboard_plan_for",
    "omniboard_routing_matrix",
    "render_omniboard_lines",
]

# ── rail + classification vocabulary ─────────────────────────────────────────

#: Install over the network onto the board's own storage (capsule/sysupgrade).
RAIL_NETWORK_INSTALL = "network_install"
#: Boot/trial from removable media written on the operator's computer.
RAIL_EXTERNAL_MEDIA = "external_media"
#: The way back when an install goes wrong.
RAIL_RECOVERY = "recovery"

RAILS = (RAIL_NETWORK_INSTALL, RAIL_EXTERNAL_MEDIA, RAIL_RECOVERY)

CLASS_PUBLIC_BETA = "PUBLIC_BETA"
CLASS_PRODUCTION = "PRODUCTION"
CLASS_LAB_ONLY = "LAB_ONLY"
CLASS_NOT_IMPLEMENTED = "NOT_IMPLEMENTED"
CLASS_NOT_APPLICABLE = "NOT_APPLICABLE"
CLASS_DENIED = "DENIED"
CLASS_EVIDENCE_ONLY = "EVIDENCE_ONLY"
CLASS_VERIFIED = "VERIFIED"

CLASS_PLAIN = {
    CLASS_PUBLIC_BETA: "public beta — admitted for customers",
    CLASS_PRODUCTION: "production",
    CLASS_LAB_ONLY: "lab only — hidden behind an operator risk flag, not for customers yet",
    CLASS_NOT_IMPLEMENTED: "designed/staged but not built yet",
    CLASS_NOT_APPLICABLE: "does not exist for this board (and never will, by design)",
    CLASS_DENIED: "the rail exists but writing on it is currently refused",
    CLASS_EVIDENCE_ONLY: "evidence captured; the verified procedure is not finished",
    CLASS_VERIFIED: "verified recovery route",
}

#: Classifications the wizard may walk down (the wave-9 compat join still
#: gates execution). LAB_ONLY walks only behind the explicit risk
#: acknowledgement the guided flow already renders.
CLASS_SELECTABLE = frozenset({CLASS_PUBLIC_BETA, CLASS_PRODUCTION, CLASS_LAB_ONLY})

# ── control-board atlas (generated JSON consumer, fail closed) ──────────────


class AtlasExportError(ValueError):
    """The bundled control-board atlas export is absent or malformed."""


_ATLAS_FILENAME = "control_board_atlas.json"
_ATLAS_RAM_CLASSES = frozenset({"Mb512", "Mb228To512", "Unevidenced"})
_ATLAS_BOOT_MEDIA = frozenset(
    {
        "Nand",
        "NandWithSd",
        "Emmc",
        "EmmcWithSpiNor",
        "EmmcWithSd",
        "Unevidenced",
    }
)
_ATLAS_CHANNELS = frozenset({"NOT_YET", "SD_SWAP", "STOCK_UI_UPGRADE", "TOOLBOX_FLASH"})
_ATLAS_TIERS = frozenset(
    {"T0Public", "T1Corpus", "T2Held", "T3Emulated", "T4Witnessed"}
)

#: Plain-language storage wording for the non-verbose (Homer) render; the
#: technical token rides along in ``boot_media`` and the verbose lines.
_BOOT_MEDIA_PLAIN = {
    "Nand": "the miner's own internal storage (no card slot evidenced)",
    "NandWithSd": "internal storage plus an SD card slot it can start from",
    "Emmc": "internal storage only — no SD card path exists on this board",
    "EmmcWithSpiNor": "internal storage plus a separate small boot chip",
    "EmmcWithSd": "internal storage plus a microSD card slot",
    "Unevidenced": "storage not separately documented yet (honest gap)",
}


@dataclass(frozen=True)
class AtlasBoard:
    """One control-board class row (generated from control_board_desc.rs)."""

    id: str
    soc: str
    ram_class: str
    boot_media: str
    install_channels: tuple[str, ...]
    serves: tuple[str, ...]
    evidence_tier: str
    evidence: str
    #: RESERVED seam for the bootloader-atlas lane (null until it lands).
    boot_rail: Optional[dict[str, Any]] = None

    @property
    def boot_media_plain(self) -> str:
        return _BOOT_MEDIA_PLAIN.get(self.boot_media, self.boot_media)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "soc": self.soc,
            "ram_class": self.ram_class,
            "boot_media": self.boot_media,
            "install_channels": list(self.install_channels),
            "serves": list(self.serves),
            "evidence_tier": self.evidence_tier,
            "evidence": self.evidence,
            "boot_rail": self.boot_rail,
        }


def _atlas_path() -> Path:
    return Path(__file__).resolve().parents[1] / "data" / _ATLAS_FILENAME


def _parse_atlas_row(raw: Any, index: int) -> AtlasBoard:
    if not isinstance(raw, dict):
        raise AtlasExportError(f"boards[{index}] must be an object")
    text_fields = (
        "id",
        "soc",
        "ram_class",
        "boot_media",
        "evidence_tier",
        "evidence",
    )
    values: dict[str, str] = {}
    for name in text_fields:
        value = raw.get(name)
        if not isinstance(value, str) or not value.strip():
            raise AtlasExportError(f"boards[{index}].{name} must be a non-empty string")
        values[name] = value
    if values["ram_class"] not in _ATLAS_RAM_CLASSES:
        raise AtlasExportError(
            f"boards[{index}].ram_class has unknown value {values['ram_class']!r}"
        )
    if values["boot_media"] not in _ATLAS_BOOT_MEDIA:
        raise AtlasExportError(
            f"boards[{index}].boot_media has unknown value {values['boot_media']!r}"
        )
    if values["evidence_tier"] not in _ATLAS_TIERS:
        raise AtlasExportError(
            f"boards[{index}].evidence_tier has unknown value {values['evidence_tier']!r}"
        )
    channels = raw.get("install_channels")
    if not isinstance(channels, list) or not channels or any(
        not isinstance(item, str) or item not in _ATLAS_CHANNELS for item in channels
    ):
        raise AtlasExportError(
            f"boards[{index}].install_channels must be a non-empty list of known channels"
        )
    serves = raw.get("serves")
    if not isinstance(serves, list) or not serves or any(
        not isinstance(item, str) or not item.strip() for item in serves
    ):
        raise AtlasExportError(
            f"boards[{index}].serves must be a non-empty list of board targets"
        )
    boot_rail = raw.get("boot_rail")
    if boot_rail is not None and not isinstance(boot_rail, dict):
        raise AtlasExportError(
            f"boards[{index}].boot_rail must be null or an object (the reserved seam)"
        )
    return AtlasBoard(
        id=values["id"],
        soc=values["soc"],
        ram_class=values["ram_class"],
        boot_media=values["boot_media"],
        install_channels=tuple(channels),
        serves=tuple(serves),
        evidence_tier=values["evidence_tier"],
        evidence=values["evidence"],
        boot_rail=boot_rail,
    )


def load_control_board_atlas(path: Path | None = None) -> tuple[AtlasBoard, ...]:
    """Load the generated atlas export; every failure is fail-closed."""
    atlas_path = path or _atlas_path()
    try:
        raw = json.loads(atlas_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AtlasExportError(f"cannot load control-board atlas {atlas_path}: {exc}") from exc
    if not isinstance(raw, dict) or "boards" not in raw:
        raise AtlasExportError("control-board atlas root must carry a boards array")
    boards_raw = raw["boards"]
    if not isinstance(boards_raw, list) or not boards_raw:
        raise AtlasExportError("control-board atlas boards must be a non-empty array")
    boards = tuple(_parse_atlas_row(item, index) for index, item in enumerate(boards_raw))
    ids = [board.id for board in boards]
    if len(ids) != len(set(ids)):
        raise AtlasExportError("control-board atlas contains duplicate board ids")
    return boards


def atlas_boards_for_target(
    board_target: str, boards: tuple[AtlasBoard, ...] | None = None
) -> tuple[AtlasBoard, ...]:
    """Atlas rows serving one board target (multi-carrier products: several)."""
    rows = boards if boards is not None else _atlas_or_empty()
    token = (board_target or "").strip().lower()
    return tuple(board for board in rows if token in board.serves)


def _atlas_or_empty() -> tuple[AtlasBoard, ...]:
    try:
        return load_control_board_atlas()
    except AtlasExportError:
        return ()


# ── per-class presentation (families from the matrix; facts from the atlas) ─

_FAMILY_PRESENTATION = {
    "zynq": {
        "title": "the classic Bitmain control board (SD card + network installs)",
        "technical_name": "Xilinx Zynq (the SD + network class)",
        "media_prep": (
            "an SD card — write the board's trial image with 'dcent sdcard "
            "install --board-target <your-board> --payload <image> --device "
            "<card>' (dry-run it first). The network rail needs no media: it "
            "sends the install package over your LAN."
        ),
        "runbook": "install/control-board-zynq.md",
    },
    "amlogic": {
        "title": "the newer Bitmain control board (web-upgrade installs)",
        "technical_name": "Amlogic (the OTA/capsule class)",
        "media_prep": (
            "depends on the board — the stock web-UI upgrade channel takes a "
            "signed package file (no card); the SD burn-card path writes a "
            "vendor-layout image with 'dcent sdcard' or the class runbook's "
            "exact writer. Never raw-dd this board's own storage."
        ),
        "runbook": "install/control-board-amlogic.md",
    },
    "beaglebone": {
        "title": "the 'BB' Bitmain control board (flasher-card installs)",
        "technical_name": "BeagleBone-class (the BB flasher class)",
        "media_prep": (
            "the BB flasher card — a FAT boot partition the board loads from "
            "SD before anything on its own storage runs. Write it with the "
            "toolbox SD commands in the class runbook; the board's own "
            "storage is never touched by the trial."
        ),
        "runbook": "install/control-board-beaglebone.md",
    },
    "cvitek": {
        "title": "the 'CV' Bitmain control board (internal-storage installs only)",
        "technical_name": "Cvitek CV1835 (the eMMC class)",
        "media_prep": (
            "HONEST ANSWER: this board has no SD rail at all — its internal "
            "storage design makes an SD install impossible. What exists "
            "today is the evidence/internal-storage-bundle path in the class "
            "runbook; nothing here writes your board."
        ),
        "runbook": "install/control-board-cv1835.md",
    },
    "stm32mp15": {
        "title": "the BCB100 replacement control board (third-party)",
        "technical_name": "STM32MP15 / BCB100 (the replacement-board class)",
        "media_prep": (
            "HONEST ANSWER: the BCB100 research tree produces OpenWrt-style "
            "internal-storage and microSD images, but they are lab outputs, "
            "not customer media. The class runbook names exactly what exists "
            "and what does not."
        ),
        "runbook": "install/control-board-stm32mp15.md",
    },
    "whatsminer": {
        "title": "the MicroBT WhatsMiner control board (the held-lab class)",
        "technical_name": "MicroBT CB6 / Allwinner H616 (the WhatsMiner class)",
        "media_prep": (
            "HONEST ANSWER: the M60-class control board is a held lab unit "
            "that has never been contacted — every rail on it waits on the "
            "operator-gated Phase-0 bench (gate G-A). Nothing in this toolbox "
            "writes this board; the class runbook names the held evidence "
            "and the bench it is waiting for."
        ),
        "runbook": "install/control-board-whatsminer.md",
    },
    "k230": {
        "title": "the Canaan Avalon home-miner control board (the K230 class)",
        "technical_name": "Canaan Kendryte K230 / Avalon Nano 3S (the home-miner class)",
        "media_prep": (
            "HONEST ANSWER: neither K230 device has an SD-card route at all — "
            "the held stock image map is SPI-NAND only (Winbond W25N02KW), "
            "byte-proven from the whole-device stock sources. The toolbox "
            "lane for this target stays read-only research until the bench "
            "unit arrives; the class runbook names exactly what exists."
        ),
        "runbook": "install/control-board-k230.md",
    },
}

#: Matrix family -> atlas id prefix. The atlas is many-to-many (one product
#: sku can ship on several carriers), so the class card keeps ONLY the atlas
#: rows that match the target's OWN matrix family — the multi-carrier fact
#: stays visible as the cross-carrier count instead of silently picking a
#: different class than the exact board_target's policy row.
_FAMILY_ATLAS_PREFIX = {
    "zynq": "xilinx-",
    "amlogic": "amlogic-",
    "beaglebone": "ti-am335x-",
    "cvitek": "cvitek-",
    "stm32mp15": "stm32mp15-",
    "whatsminer": "microbt-",
    "k230": "canaan-",
}

_BOOT_RAIL_SEAM_SENTENCE = (
    "boot-rail authority table: not landed yet (parallel bootloader-atlas "
    "lane) — rail classifications above come from the hardware-enablement "
    "matrix"
)


@dataclass(frozen=True)
class BoardClassCard:
    """The control-board class behind one board target."""

    family: str
    class_title: str
    board_ids: tuple[str, ...]
    soc: str
    boot_media: str
    boot_media_plain: str
    install_channels: tuple[str, ...]
    evidence_tiers: tuple[str, ...]
    runbook_ref: str
    media_prep: str
    boot_rail_note: str = _BOOT_RAIL_SEAM_SENTENCE
    atlas_present: bool = True
    #: Vendor/class name for --verbose and machine output (never the plain copy).
    technical_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "family": self.family,
            "class_title": self.class_title,
            "technical_name": self.technical_name,
            "board_ids": list(self.board_ids),
            "soc": self.soc,
            "boot_media": self.boot_media,
            "boot_media_plain": self.boot_media_plain,
            "install_channels": list(self.install_channels),
            "evidence_tiers": list(self.evidence_tiers),
            "runbook_ref": self.runbook_ref,
            "media_prep": self.media_prep,
            "boot_rail_note": self.boot_rail_note,
            "atlas_present": self.atlas_present,
        }


def board_class_card(
    board_target: str,
    *,
    family: str = "",
    matrix_row: Optional[HardwareEnablementRow] = None,
    boards: tuple[AtlasBoard, ...] | None = None,
) -> BoardClassCard:
    """The class card for one target: family from the matrix, facts from the atlas.

    The atlas export is OPTIONAL CONTEXT here (an absent/malformed export
    must not brick detection for a board whose matrix row is fine): the card
    degrades to an honest 'atlas row not available' state instead of guessing
    a board class.
    """
    row = matrix_row
    if row is None:
        row = _matrix_row_or_none(board_target)
    fam = family or (row.family if row else "")
    presentation = _FAMILY_PRESENTATION.get(fam)
    if presentation is None:
        # Unknown family vocabulary: honest, fail-closed presentation.
        return BoardClassCard(
            family=fam,
            class_title="a control-board class this toolbox version does not "
            "recognize yet (honest gap — nothing is guessed)",
            technical_name=fam or "(unknown)",
            board_ids=(),
            soc="",
            boot_media="",
            boot_media_plain="unknown — the enablement matrix carries an unrecognized family",
            install_channels=(),
            evidence_tiers=(),
            runbook_ref="install/not-yet.md",
            media_prep="No class runbook exists for this family vocabulary.",
            atlas_present=False,
        )
    atlas_rows = atlas_boards_for_target(
        board_target, boards if boards is not None else _atlas_or_empty()
    )
    prefix = _FAMILY_ATLAS_PREFIX.get(fam, "")
    family_rows = tuple(
        board for board in atlas_rows if not prefix or board.id.startswith(prefix)
    )
    if family_rows:
        soc = "; ".join(dict.fromkeys(board.soc for board in family_rows))
        boot_media = family_rows[0].boot_media
        channels: tuple[str, ...] = ()
        for board in family_rows:
            channels += tuple(board.install_channels)
        channels = tuple(dict.fromkeys(channels))
        tiers = tuple(dict.fromkeys(board.evidence_tier for board in family_rows))
        note = (
            _BOOT_RAIL_SEAM_SENTENCE
            if all(board.boot_rail is None for board in family_rows)
            else "boot-rail authority table: LANDED — rendering the atlas descriptors"
        )
        return BoardClassCard(
            family=fam,
            class_title=presentation["title"],
            technical_name=presentation["technical_name"],
            board_ids=tuple(board.id for board in family_rows),
            soc=soc,
            boot_media=boot_media,
            boot_media_plain=family_rows[0].boot_media_plain,
            install_channels=channels,
            evidence_tiers=tiers,
            runbook_ref=presentation["runbook"],
            media_prep=presentation["media_prep"],
            boot_rail_note=note,
        )
    return BoardClassCard(
        family=fam,
        class_title=presentation["title"],
        technical_name=presentation["technical_name"],
        board_ids=(),
        soc="",
        boot_media="",
        boot_media_plain=(
            "no atlas row serves this exact board target yet (honest gap)"
            if not atlas_rows
            else "this product also shipped on other carriers — the atlas rows "
            "that serve it belong to other control-board classes than this "
            "target's own policy row (cross-carrier product; support follows "
            "the exact board target)"
        ),
        install_channels=(),
        evidence_tiers=(),
        runbook_ref=presentation["runbook"],
        media_prep=presentation["media_prep"],
        atlas_present=False,
    )


# ── rail classification (derived from the matrix row, never hand-typed) ──────


@dataclass(frozen=True)
class OmniboardRail:
    """One install rail with its honest, derived classification."""

    rail_id: str
    title: str
    description: str
    classification: str
    selectable: bool
    reasons: tuple[str, ...]
    next_command: str
    runbook_ref: str
    publish_note: str = ""

    @property
    def classification_plain(self) -> str:
        return CLASS_PLAIN.get(self.classification, self.classification)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rail_id": self.rail_id,
            "title": self.title,
            "description": self.description,
            "classification": self.classification,
            "classification_plain": self.classification_plain,
            "selectable": self.selectable,
            "reasons": list(self.reasons),
            "next_command": self.next_command,
            "runbook_ref": self.runbook_ref,
            "publish_note": self.publish_note,
        }


def _publish_note() -> str:
    """The catalog's publish state, verbatim — never a hand-typed claim."""
    try:
        from dcent_toolbox.core.guided_install import load_route_catalog

        publish_state, _rows = load_route_catalog()
    except Exception:  # noqa: BLE001 — catalog optional context here
        return "No signed DCENT_OS image is published for any model yet."
    return f"Publish state: {publish_state}"


_NO_SIGNED_IMAGE_NOTE = (
    "No signed image is published for any model yet — the wizard never "
    "downloads; you bring the file."
)


def classify_network_install_rail(
    row: HardwareEnablementRow, runbook_ref: str = ""
) -> OmniboardRail:
    """Network install rail: matrix update_mechanism/maturity/authorization."""
    title = "Install over your network (writes the miner's own storage)"
    description = (
        "The toolbox sends DCENT_OS to the miner over your network and it "
        "restarts into it. Needs no card; the miner's storage is rewritten."
    )
    base_reasons = (
        f"update_mechanism={row.update_mechanism}",
        f"update_maturity={row.update_maturity}",
        f"install_authorization={row.install_authorization}",
        f"public_beta_install={str(row.public_beta_install).lower()}",
        f"persistent_update_allowed={str(row.persistent_update_allowed).lower()}",
    )
    if row.update_mechanism == "none":
        return OmniboardRail(
            rail_id=RAIL_NETWORK_INSTALL,
            title=title,
            description=description,
            classification=CLASS_NOT_APPLICABLE,
            selectable=False,
            reasons=base_reasons
            + ("this board has no network-install mechanism at all",),
            next_command="",
            runbook_ref=runbook_ref,
        )
    if row.update_maturity == "not_implemented":
        return OmniboardRail(
            rail_id=RAIL_NETWORK_INSTALL,
            title=title,
            description=description,
            classification=CLASS_NOT_IMPLEMENTED,
            selectable=False,
            reasons=base_reasons + ("the install mechanism exists but is not built yet",),
            next_command="",
            runbook_ref=runbook_ref,
        )
    if row.install_authorization == "production":
        classification = CLASS_PRODUCTION
    elif row.install_authorization == "public_beta" and row.public_beta_install:
        classification = CLASS_PUBLIC_BETA
    elif row.install_authorization in ("public_beta", "lab_only"):
        # Real and built, but the registry has not promoted it to a
        # customer install (lab flag / risk acknowledgement territory).
        classification = CLASS_LAB_ONLY
    else:
        classification = CLASS_DENIED
    selectable = classification in CLASS_SELECTABLE
    next_command = ""
    if classification in (CLASS_PUBLIC_BETA, CLASS_PRODUCTION):
        next_command = "dcent install <miner-address> --guide"
    elif classification == CLASS_LAB_ONLY:
        next_command = (
            "lab rail — read the class runbook first; the guided flow "
            "asks for an explicit risk acknowledgement"
        )
    reasons = base_reasons
    if classification == CLASS_LAB_ONLY and row.install_authorization == "public_beta":
        reasons += (
            "authorization says public beta but public_beta_install=false — "
            "the registry has not promoted this target to a customer install",
        )
    return OmniboardRail(
        rail_id=RAIL_NETWORK_INSTALL,
        title=title,
        description=description,
        classification=classification,
        selectable=selectable,
        reasons=reasons,
        next_command=next_command,
        runbook_ref=runbook_ref,
        publish_note=_NO_SIGNED_IMAGE_NOTE if selectable else "",
    )


def classify_external_media_rail(
    row: HardwareEnablementRow, runbook_ref: str = ""
) -> OmniboardRail:
    """Removable-media rail: matrix external_media_* facets, verbatim."""
    title = "Try DCENT_OS from an SD/removable card (nothing on the miner changes)"
    description = (
        "Write a card on your computer, put it in the miner, and DCENT_OS "
        "runs from the card. Power off, remove the card — everything is "
        "exactly as before."
    )
    base_reasons = (
        f"external_media_mode={row.external_media_mode}",
        f"external_media_maturity={row.external_media_maturity}",
        f"external_media_authorization={row.external_media_authorization}",
        f"external_media_write_allowed={str(row.external_media_write_allowed).lower()}",
    )
    if row.external_media_mode == "none":
        return OmniboardRail(
            rail_id=RAIL_EXTERNAL_MEDIA,
            title=title,
            description=description,
            classification=CLASS_NOT_APPLICABLE,
            selectable=False,
            reasons=base_reasons
            + (
                "no DCENT_OS removable-media lane exists for this target "
                "(external_media_mode=none) — the board CLASS may still have "
                "a vendor SD path; that is hardware capability, not a "
                "DCENT_OS install rail",
            ),
            next_command="",
            runbook_ref=runbook_ref,
        )
    if (
        row.external_media_authorization == "public_beta"
        and row.external_media_write_allowed
    ):
        classification = CLASS_PUBLIC_BETA
    elif row.external_media_authorization == "production" and row.external_media_write_allowed:
        classification = CLASS_PRODUCTION
    elif row.external_media_authorization == "lab_only" and row.external_media_write_allowed:
        classification = CLASS_LAB_ONLY
    else:
        classification = CLASS_DENIED
    selectable = classification in CLASS_SELECTABLE
    next_command = ""
    if selectable:
        next_command = (
            "dcent sdcard guide   # then: dcent sdcard install "
            f"--board-target {row.board_target} --payload <image> --device <card> --dry-run"
        )
    return OmniboardRail(
        rail_id=RAIL_EXTERNAL_MEDIA,
        title=title,
        description=description,
        classification=classification,
        selectable=selectable,
        reasons=base_reasons,
        next_command=next_command,
        runbook_ref=runbook_ref,
        publish_note=_NO_SIGNED_IMAGE_NOTE if selectable else "",
    )


def classify_recovery_rail(
    row: HardwareEnablementRow, runbook_ref: str = ""
) -> OmniboardRail:
    """Recovery rail: the matrix recovery_maturity facet, verbatim."""
    title = "The way back (recovery, if an install ever goes wrong)"
    description = (
        "How you would bring this board back to its old firmware. The "
        "matrix states plainly whether that route is built."
    )
    reasons = (f"recovery_maturity={row.recovery_maturity}",)
    if row.recovery_maturity == "verified":
        classification = CLASS_VERIFIED
    elif row.recovery_maturity == "evidence_only":
        classification = CLASS_EVIDENCE_ONLY
    else:
        classification = CLASS_NOT_IMPLEMENTED
    next_command = ""
    if classification == CLASS_VERIFIED:
        next_command = "dcent revert <miner-address> --plan"
    elif classification == CLASS_EVIDENCE_ONLY:
        next_command = (
            "keep your backup; read the class runbook's recovery pointer "
            "before installing anything"
        )
    return OmniboardRail(
        rail_id=RAIL_RECOVERY,
        title=title,
        description=description,
        classification=classification,
        selectable=False,  # recovery is never an install path; it is stated, not chosen
        reasons=reasons,
        next_command=next_command,
        runbook_ref=runbook_ref,
    )


# ── the per-board omniboard plan ────────────────────────────────────────────


@dataclass(frozen=True)
class OmniboardPlan:
    """Class identity + honestly classified rails for one board target."""

    board_target: str
    class_card: BoardClassCard
    rails: tuple[OmniboardRail, ...]
    verify_lines: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "dcent-omniboard/1",
            "board_target": self.board_target,
            "class_card": self.class_card.to_dict(),
            "rails": [rail.to_dict() for rail in self.rails],
            "verify_lines": list(self.verify_lines),
        }


def _matrix_row_or_none(board_target: str) -> Optional[HardwareEnablementRow]:
    try:
        return policy_for(board_target, load_enablement_matrix())
    except Exception:  # noqa: BLE001 — fail closed on any matrix error
        return None


def omniboard_plan_for(board_target: str) -> Optional[OmniboardPlan]:
    """The full omniboard view for one target; None when the matrix has no row.

    Every classification is derived from that row — there is no per-model
    hand-typing anywhere in this function.
    """
    row = _matrix_row_or_none(board_target)
    if row is None:
        return None
    card = board_class_card(board_target, matrix_row=row)
    runbook = card.runbook_ref
    rails = (
        classify_network_install_rail(row, runbook_ref=runbook),
        classify_external_media_rail(row, runbook_ref=runbook),
        classify_recovery_rail(row, runbook_ref=runbook),
    )
    verify_lines = (
        "After any install: dcent verify <miner-address>",
        "Name the exact board any time: dcent fingerprint <miner-address>",
        "Class runbook (exact steps + what-good-looks-like): the "
        "control-board page for your miner's class, linked from the "
        "DCENT_OS install guide",
    )
    return OmniboardPlan(
        board_target=row.board_target,
        class_card=card,
        rails=rails,
        verify_lines=verify_lines,
    )


def omniboard_routing_matrix() -> tuple[dict[str, Any], ...]:
    """One routing row per enablement-matrix target — the omniboard census.

    This is the matrix the wizard tests pin: EVERY admitted target (all rows
    of the generated matrix, every control-board class) carries a
    classification for every rail. A target with no row here is a target the
    wizard silently dropped — the tests refuse that.
    """
    rows_out: list[dict[str, Any]] = []
    matrix_rows: tuple[HardwareEnablementRow, ...]
    try:
        matrix_rows = load_enablement_matrix()
    except Exception:  # noqa: BLE001 — fail closed on any matrix error
        return ()
    for row in matrix_rows:
        plan = omniboard_plan_for(row.board_target)
        assert plan is not None  # row came from the same load
        # Cross-carrier honesty: atlas rows that SERVE this target but belong
        # to a different control-board class than the target's own family row
        # (the S9k's BM1880 RISC-V alternate) stay OUT of the class card by
        # the family-purity law — the census must still match them, so they
        # ride as their own field instead of silently vanishing.
        cross_carrier = [
            board.id
            for board in atlas_boards_for_target(row.board_target)
            if board.id not in plan.class_card.board_ids
        ]
        rows_out.append(
            {
                "board_target": row.board_target,
                "family": row.family,
                "class_title": plan.class_card.class_title,
                "atlas_board_ids": list(plan.class_card.board_ids),
                "atlas_cross_carrier_ids": cross_carrier,
                "rails": {rail.rail_id: rail.classification for rail in plan.rails},
                "selectable_rails": [
                    rail.rail_id for rail in plan.rails if rail.selectable
                ],
            }
        )
    return tuple(rows_out)


# ── rendering (plain terminal lines, no color markup) ────────────────────────


def render_omniboard_lines(plan: OmniboardPlan, *, verbose: bool = False) -> list[str]:
    """The omniboard section for the guided render (control board + rails).

    Reading-level contract: the non-verbose copy is plain language only
    (vendor names, board ids, storage tokens and runbook filenames all ride
    behind ``--verbose``; the jargon scan in the wizard tests pins this).
    """
    lines: list[str] = []
    card = plan.class_card
    lines.append(f"  Your miner's control board: {card.class_title}")
    lines.append(f"  Storage on this board: {card.boot_media_plain}")
    if verbose:
        lines.append(f"      class: {card.technical_name}")
        if card.board_ids:
            lines.append(f"      atlas board id(s): {', '.join(card.board_ids)}")
            lines.append(f"      soc: {card.soc}")
            lines.append(f"      storage token: {card.boot_media}")
            lines.append(
                f"      proven channels: {', '.join(card.install_channels) or 'none yet'}"
            )
            lines.append(f"      evidence tier: {', '.join(card.evidence_tiers)}")
        lines.append(f"      {card.boot_rail_note}")
        lines.append(f"      class runbook: {card.runbook_ref}")
    lines.append("")
    lines.append("  The install rails for THIS exact board, honestly classified:")
    for rail in plan.rails:
        marker = "*" if rail.selectable else "-"
        lines.append(f"  {marker} {rail.title}")
        lines.append(f"      {rail.classification}: {rail.classification_plain}")
        if verbose:
            for reason in rail.reasons:
                lines.append(f"      fact: {reason}")
            lines.append(f"      runbook: {rail.runbook_ref}")
        if rail.next_command:
            lines.append(f"      next: {rail.next_command}")
        if rail.publish_note:
            lines.append(f"      {rail.publish_note}")
    lines.append("")
    lines.append(f"  Media prep for this class: {card.media_prep}")
    for line in plan.verify_lines:
        lines.append(f"  {line}")
    return lines
