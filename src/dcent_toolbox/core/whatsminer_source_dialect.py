# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Whatsminer (MicroBT) firmware source-dialect classification + model playbook.

Wave W-WM2 of the Whatsminer install campaign. Two offline, host-only
surfaces, both answering the operator's *"what is this firmware, and
what is the honest DCENT_OS install state for this model?"* question:

* **File dialect classification** — given a local firmware artifact,
  classify it into the container dialects the held corpus knows
  (stock Gen-1 / Gen-2a / Gen-2b, the incumbent third-party fat-mixed
  bundle, the stock CHIPSENIMA SD burn image, the Allwinner IMAGEWTY
  SD format, the incumbent RAR kit outer) using the shipped
  ``parsers/microbt_container.py`` vocabulary. Structural evidence
  only: a structural match proves the container family, never the
  payload authenticity or any install authority.
* **Per-model playbook** — advisor-style rows keyed off the 191-model
  spec CSV in dcentos-whatsminer (model, K-series chip id,
  hashboard geometry) joined live to the W-WM1 install-avenue lane
  states for the CB6/H616 board class.

Honesty contract (mirrors ``whatsminer_install_avenues``):

* **No device contact, no network contact, plan-only.** Classifying a
  file reads local bytes only. Nothing here authorizes execution.
* **Live-unit dialect is deliberately NOT claimed.** Held RE says
  incumbent-flashed units are file-tree-indistinguishable from stock
  except the ``btminer`` ELF, which the BTMiner API does not expose —
  so "which dialect is this live miner running?" stays
  ``not-typeable-from-api-today`` until a held witness exists.
* **Precedent is not authority.** Naming the incumbent's container
  shapes proves the rails accept third-party content; it grants
  DCENT nothing and no incumbent bytes are copied here.
"""

from __future__ import annotations

import csv as csvlib
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
import re
import stat
import struct
from typing import Any, Optional

from dcent_toolbox.core.whatsminer_install_avenues import (
    BOARD_CB6_H616,
    build_whatsminer_install_avenues,
)
from dcent_toolbox.parsers.microbt_container import (
    MAGIC_GEN1,
    MAGIC_GEN2,
    Generation,
)

WM_DIALECT_SCHEMA_VERSION = 1

# --- container dialects (held corpus) ----------------------------------------

DIALECT_STOCK_GEN1 = "stock-gen1-xor-gzip"
DIALECT_STOCK_GEN2A = "stock-gen2a-3soc-ecb"
DIALECT_STOCK_GEN2B = "stock-gen2b-single-soc-ab"
DIALECT_ASICDIP_FAT_MIXED = "incumbent-asicdip-fat-mixed"
DIALECT_CHIPSENIMA_SD = "stock-chipsenima-sd-burn-image"
DIALECT_IMAGEWTY_SD = "allwinner-imagewty-sd"
DIALECT_RAR_KIT = "outer-archive-rar-kit"
DIALECT_UNKNOWN = "unknown"

# 16-byte SD burn-image magic (SD_CARD_BUILD_PLAN.md §"chipsenima.py"):
_MAGIC_CHIPSENIMA = b"CHIPSENIMA_v1.0\x00"
_MAGIC_IMAGEWTY = b"IMAGEWTY"
_MAGIC_RAR = b"Rar!\x1a\x07"  # common RAR4/RAR5 signature prefix (6 bytes)

#: Structural match proves the container family only — never payload
#: authenticity, physical identity, or any install authority.
ATTRIBUTION_STRUCTURAL = "structural"
ATTRIBUTION_SHA_PINNED = "exact-sha-pinned"
ATTRIBUTION_UNATTRIBUTED = "unattributed"

_DIALECT_META: dict[str, dict[str, str]] = {
    DIALECT_STOCK_GEN1: {
        "source_attribution": "microbt-stock",
        "era": "2017-2020 (BT1000 H3+Zynq, H6 boards)",
        "readability": (
            "fully-readable-offline (XOR-0x78 over gzip(tar); "
            "decrypt_gen1 ships in parsers/microbt_container.py)"
        ),
        "install_lane": (
            "bt1000-h3-zynq/lanes + cb-h6os/lanes (research-decoded, "
            "no DCENT_OS build target)"
        ),
    },
    DIALECT_STOCK_GEN2A: {
        "source_attribution": (
            "microbt-stock (the incumbent ALL-Models kit reuses this "
            "container family for its legacy slots)"
        ),
        "era": "2022 M2x 3-SoC bundle (h3/h6os/h616)",
        "readability": (
            "structure-read; payloads AES-ECB with a fixed key — key "
            "unrecovered (BIBLE §11.2)"
        ),
        "install_lane": "cb-h6os/lanes (research-decoded, no build target)",
    },
    DIALECT_STOCK_GEN2B: {
        "source_attribution": "microbt-stock",
        "era": "2024-2025 M50/M60 single-SoC dual-A/B",
        "readability": (
            "structure-read; payloads chained AES, eFuse-bound "
            "(decrypt intentionally unimplemented)"
        ),
        "install_lane": (
            "cb6-h616/api-update-firmware — this is the container "
            "dialect the stock OTA updater accepts (Strategy B target)"
        ),
    },
    DIALECT_ASICDIP_FAT_MIXED: {
        "source_attribution": "incumbent-third-party-asicdip",
        "era": "held 2026 kit (AMS 112.4102 / 1.6.0.1)",
        "readability": (
            "structure-read; 5 legacy slots share the Gen-2 ECB fixed "
            "key (IOC-anchored), 2 slots chained AES — keys unrecovered"
        ),
        "install_lane": (
            "cb6-h616/source-asicdip — the incumbent-occupied source "
            "state (plaintext rootfs once decrypted at build time)"
        ),
    },
    DIALECT_CHIPSENIMA_SD: {
        "source_attribution": "microbt-stock",
        "era": "stock SD program (fully decoded)",
        "readability": (
            "header + 26-entry TOC plaintext; rootfs partitions LUKS1 "
            "AES-256-XTS with the key eFuse-derived (Phase-0 target)"
        ),
        "install_lane": "cb6-h616/sd-chipsenima (the stock SD burn rail)",
    },
    DIALECT_IMAGEWTY_SD: {
        "source_attribution": (
            "allwinner-sd-format — shared by stock PhoenixCard tooling "
            "and third-party kits; attribute by pinned hash only"
        ),
        "era": "held incumbent specimen: h616 boards after 2023-12-13",
        "readability": (
            "header + TOC plaintext; the held incumbent kit's rootfs is "
            "plaintext (SHA-pinned specimen, deep analyzer ships)"
        ),
        "install_lane": "cb6-h616/sd-imagewty (incumbent-proven third-party rail)",
    },
    DIALECT_RAR_KIT: {
        "source_attribution": (
            "outer-archive — the held incumbent kit ships this way; no "
            "RAR reader here (classify the inner image after extraction)"
        ),
        "era": "held incumbent kit outer (Rar5)",
        "readability": "not-parsed (no RAR reader; extraction is operator-side)",
        "install_lane": "cb6-h616/source-asicdip (kit packaging layer)",
    },
    DIALECT_UNKNOWN: {
        "source_attribution": "unattributed",
        "era": "",
        "readability": "not-a-recognized-whatsminer-container",
        "install_lane": "",
    },
}

#: Exact-identity pins for the two held incumbent artifacts whose full
#: SHA-256 the corpus records. Structural classification stays the
#: primary verdict; a pinned SHA upgrades attribution only, and a
#: disagreement between the two fails closed (table-rot tripwire).
_PINNED_ARTIFACTS: dict[str, dict[str, str]] = {
    "f4b64da0ba280d5396c9ad4603ffd9fdd331c5d8aa2dcf6e471a0bedc862ae22": {
        "dialect": DIALECT_RAR_KIT,
        "label": (
            "ASICDip Whatsminer M2x-M6x kit outer RAR (the vnish.farm "
            "Whatsminer channel redistributes this exact file)"
        ),
    },
    "f6a0f3f95c90aa20b091172f424a7ba43bf6e0e023b904689e95630b2b18c170": {
        "dialect": DIALECT_IMAGEWTY_SD,
        "label": (
            "ASICDip Whatsminer-ALL-Models 1.6.0.1 h616-after20231213 "
            "IMAGEWTY (deep analyzer: whatsminer_asicdip_recovery)"
        ),
    },
}

_MAX_FILE_BYTES = 1 * 1024 * 1024 * 1024
_READ_CHUNK = 1024 * 1024


class WhatsminerDialectError(ValueError):
    """The offline evidence boundary failed closed."""


# --- file classification ------------------------------------------------------

@dataclass(frozen=True)
class WhatsminerFirmwareDialectReport:
    """Structural dialect verdict for one local firmware artifact."""

    source_path: str
    size_bytes: int
    sha256: str
    dialect: str
    source_attribution: str
    attribution_state: str
    known_artifact_label: str
    parser_generation: str
    magic_hex: str
    magic_family: str
    entry_count: Optional[int]
    struct_version: Optional[str]
    build_unix: Optional[int]
    era: str
    readability: str
    install_lane: str
    evidence: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "dialect": self.dialect,
            "source_attribution": self.source_attribution,
            "attribution_state": self.attribution_state,
            "known_artifact_label": self.known_artifact_label,
            "parser_generation": self.parser_generation,
            "magic_hex": self.magic_hex,
            "magic_family": self.magic_family,
            "entry_count": self.entry_count,
            "struct_version": self.struct_version,
            "build_unix": self.build_unix,
            "era": self.era,
            "readability": self.readability,
            "install_lane": self.install_lane,
            "evidence": list(self.evidence),
            "device_contact": "none",
            "network_contact": "none",
            "plan_only": True,
            "authorizes_execution": False,
            "authenticity_proven": False,
            "note": (
                "Structural match proves the container family only — "
                "not payload authenticity, physical identity, or any "
                "install authority."
            ),
        }


_DIALECT_EVIDENCE: dict[str, tuple[str, ...]] = {
    DIALECT_STOCK_GEN1: (
        "src/dcent_toolbox/parsers/microbt_container.py (Generation.GEN1)",
        "research/whatsminer/STOCK_2019_FE0A_RE.md",
    ),
    DIALECT_STOCK_GEN2A: (
        "src/dcent_toolbox/parsers/microbt_container.py (Generation.GEN2_FAT)",
        "research/whatsminer/STOCK_2022_H33_RE.md",
    ),
    DIALECT_STOCK_GEN2B: (
        "src/dcent_toolbox/parsers/microbt_container.py (Generation.GEN3_SINGLE_SOC)",
        "research/whatsminer/STOCK_2025_H616_RE.md",
    ),
    DIALECT_ASICDIP_FAT_MIXED: (
        "src/dcent_toolbox/parsers/microbt_container.py (Generation.GEN3_FAT_MIXED)",
        "research/asicdip/ASICDIP_M2X_M6X_RE.md",
    ),
    DIALECT_CHIPSENIMA_SD: (
        "projects/dcentos-whatsminer/docs/SD_CARD_BUILD_PLAN.md (S14 tooling)",
        "research/whatsminer/SD_CARD_IMAGE_ANALYSIS.md",
    ),
    DIALECT_IMAGEWTY_SD: (
        "src/dcent_toolbox/core/whatsminer_asicdip_recovery.py",
        "research/asicdip/ASICDIP_M2X_M6X_RE.md",
    ),
    DIALECT_RAR_KIT: (
        "research/whatsminer/WAVE3_VNISH_WM_1_6_0_1_RE.md",
    ),
    DIALECT_UNKNOWN: (),
}


def _is_reparse_point(path_stat: os.stat_result) -> bool:
    attributes = getattr(path_stat, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse_flag)


def _classify_head(head: bytes) -> dict[str, Any]:
    """Pure structural dispatch over the file head (first ~256 bytes).

    Mirrors ``microbt_container.identify`` for the stock container
    family (the test suite pins the two dispatches in lockstep) and
    adds the sibling SD/archive magics the parser deliberately returns
    UNKNOWN for.
    """
    magic_family = ""
    if head[:16] == _MAGIC_CHIPSENIMA:
        return {"dialect": DIALECT_CHIPSENIMA_SD,
                "generation": Generation.UNKNOWN.value,
                "entry_count": None, "struct_version": None, "build_unix": None,
                "magic_family": "chipsenima"}
    if head[:8] == _MAGIC_IMAGEWTY:
        return {"dialect": DIALECT_IMAGEWTY_SD,
                "generation": Generation.UNKNOWN.value,
                "entry_count": None, "struct_version": None, "build_unix": None,
                "magic_family": "allwinner-livesuite"}
    if head[:6] == _MAGIC_RAR:
        return {"dialect": DIALECT_RAR_KIT, "generation": Generation.UNKNOWN.value,
                "entry_count": None, "struct_version": None, "build_unix": None,
                "magic_family": "rar"}
    if len(head) >= 4 and head[:4] == MAGIC_GEN1:
        build_unix = struct.unpack_from("<I", head, 0x04)[0] if len(head) >= 8 else None
        return {"dialect": DIALECT_STOCK_GEN1,
                "generation": Generation.GEN1.value,
                "entry_count": None, "struct_version": None,
                "build_unix": build_unix, "magic_family": "microbt-stock-outer"}
    if len(head) >= 0x1C and head[:4] == MAGIC_GEN2:
        magic_family = "microbt-stock-outer"
        entry_count = struct.unpack_from("<I", head, 0x14)[0]
        struct_version = struct.unpack_from("<I", head, 0x18)[0]
        build_unix = struct.unpack_from("<I", head, 0x08)[0]
        if entry_count == 3:
            return {"dialect": DIALECT_STOCK_GEN2A,
                    "generation": Generation.GEN2_FAT.value,
                    "entry_count": entry_count,
                    "struct_version": f"0x{struct_version:08x}",
                    "build_unix": build_unix, "magic_family": magic_family}
        if entry_count == 4:
            return {"dialect": DIALECT_STOCK_GEN2B,
                    "generation": Generation.GEN3_SINGLE_SOC.value,
                    "entry_count": entry_count,
                    "struct_version": f"0x{struct_version:08x}",
                    "build_unix": build_unix, "magic_family": magic_family}
        if entry_count == 7 and struct_version == 0x30:
            return {"dialect": DIALECT_ASICDIP_FAT_MIXED,
                    "generation": Generation.GEN3_FAT_MIXED.value,
                    "entry_count": entry_count,
                    "struct_version": f"0x{struct_version:08x}",
                    "build_unix": build_unix, "magic_family": magic_family}
        # Outer magic matches the stock family but the entry table is a
        # shape we have never held — refuse to guess, keep the evidence.
        return {"dialect": DIALECT_UNKNOWN, "generation": Generation.UNKNOWN.value,
                "entry_count": entry_count,
                "struct_version": f"0x{struct_version:08x}",
                "build_unix": build_unix, "magic_family": magic_family}
    return {"dialect": DIALECT_UNKNOWN, "generation": Generation.UNKNOWN.value,
            "entry_count": None, "struct_version": None, "build_unix": None,
            "magic_family": magic_family}


def classify_whatsminer_firmware(
    path: "os.PathLike[str] | str",
) -> WhatsminerFirmwareDialectReport:
    """Classify one local firmware artifact (host-only, fail-closed).

    Reads the head for structure and streams the full file for SHA-256
    (exact-identity pins for the two held incumbent artifacts). Refuses
    symlinks/reparse points, non-regular files, and files over 1 GiB.
    """
    source = Path(path)
    try:
        before = source.lstat()
    except OSError as exc:
        raise WhatsminerDialectError(f"firmware file is unavailable: {exc}") from exc
    if stat.S_ISLNK(before.st_mode) or _is_reparse_point(before):
        raise WhatsminerDialectError("firmware file symlink/reparse point refused")
    if not stat.S_ISREG(before.st_mode):
        raise WhatsminerDialectError("firmware path is not a regular file")
    if before.st_size > _MAX_FILE_BYTES:
        raise WhatsminerDialectError("firmware file exceeds the 1 GiB admission ceiling")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as exc:
        raise WhatsminerDialectError(f"firmware file open failed closed: {exc}") from exc
    try:
        head = os.read(descriptor, 256)
        digest = hashlib.sha256(head)
        size = len(head)
        while True:
            chunk = os.read(descriptor, _READ_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
        if size != before.st_size:
            raise WhatsminerDialectError("firmware file changed while reading")
    finally:
        os.close(descriptor)

    sha256 = digest.hexdigest()
    verdict = _classify_head(head)
    dialect = verdict["dialect"]
    meta = _DIALECT_META[dialect]

    attribution_state = ATTRIBUTION_STRUCTURAL if dialect != DIALECT_UNKNOWN else (
        ATTRIBUTION_UNATTRIBUTED
    )
    known_label = ""
    pinned = _PINNED_ARTIFACTS.get(sha256)
    if pinned is not None:
        if pinned["dialect"] != dialect:
            raise WhatsminerDialectError(
                "pinned-artifact dialect disagrees with structural "
                f"classification ({pinned['dialect']} vs {dialect}) — "
                "pinned table rot; refusing to continue"
            )
        attribution_state = ATTRIBUTION_SHA_PINNED
        known_label = pinned["label"]

    return WhatsminerFirmwareDialectReport(
        source_path=str(source),
        size_bytes=size,
        sha256=sha256,
        dialect=dialect,
        source_attribution=meta["source_attribution"],
        attribution_state=attribution_state,
        known_artifact_label=known_label,
        parser_generation=verdict["generation"],
        magic_hex=head[:8].hex(),
        magic_family=verdict["magic_family"],
        entry_count=verdict["entry_count"],
        struct_version=verdict["struct_version"],
        build_unix=verdict["build_unix"],
        era=meta["era"],
        readability=meta["readability"],
        install_lane=meta["install_lane"],
        evidence=_DIALECT_EVIDENCE[dialect],
    )


# --- 191-model spec CSV playbook ----------------------------------------------

#: The 191-model spec CSV lives in the sibling firmware project; both
#: projects share this repo, and the loader discovers the workspace
#: root the same way ``whatsminer_asicdip_recovery`` does.
CSV_RELATIVE = "projects/dcentos-whatsminer/docs/model_specs.csv"
_CSV_COLUMNS = (
    "Model",
    "Chip_ID",
    "Baud_Rate",
    "Boards",
    "Chips",
    "Columns",
    "Cool_Temp",
    "Fan_Size_cm",
)
PINNED_CSV_MODEL_COUNT = 191
_CHIP_ID_PATTERN = re.compile(r"^0x[0-9A-Fa-f]{4,6}$")

#: Per-chip-id facts, pinned to the corpus tables. Only 0x1978 carries
#: a held dcentrald driver-status statement; every other id is typed
#: but driver-unproven (Phase-3 scope), never "supported".
_CHIP_NOTES: dict[str, tuple[str, str]] = {
    "0x1968": (
        "KF1968/KF1973 family era — Samsung 5nm (M50/M50S/M30S++ VH-series)",
        "chip typed in corpus; no held dcentrald driver-status statement "
        "(Phase-3 scope)",
    ),
    "0x1973": (
        "KF1973/KF1973E — Samsung 5nm (M50/M53/M60 VJ-series)",
        "chip typed in corpus; no held dcentrald driver-status statement "
        "(Phase-3 scope)",
    ),
    "0x1978": (
        "KF1978/KF1978E — Samsung SF3E 3nm GAA (M50S/M60S/M56S++; speed "
        "bins K32A317/K88A318/K55A312)",
        "the pinned Phase-3 blocker: the dcentrald K-series driver fails "
        "closed on chip id 0x1978 today (lab M60S_VK10 class)",
    ),
    "0x1980": (
        "Gen 5 (corpus names it 'K55?' — official KF name unheld) — M60S "
        "VL-series, M61, M63, M64, M66",
        "chip typed in corpus; no held dcentrald driver-status statement "
        "(Phase-3 scope)",
    ),
    "0x1990": (
        "Gen 6 (corpus names it 'K88?' — official KF name unheld) — M60S++ "
        "VM-series, M76S/M78S/M79S/T66S++",
        "chip typed in corpus; no held dcentrald driver-status statement "
        "(Phase-3 scope)",
    ),
}

_BOARD_CLASS = BOARD_CB6_H616
_BOARD_IDENTITY_STATE = (
    "era-typed-from-corpus (M50/M60/M70 series = CB6/H616); "
    "revision-level identity proven only for held specimens — no live claim"
)

#: Lane ids whose states the playbook joins per model (W-WM1 module).
_LANE_FIRST_INSTALL = "cb6-h616/sd-chipsenima"
_LANE_OTA = "cb6-h616/api-update-firmware"


@dataclass(frozen=True)
class WhatsminerModelPlaybookRow:
    """One model's advisory row (CSV facts + joined lane states)."""

    model: str
    chip_id: str
    chip_family: str
    chip_status: str
    baud_rate: int
    boards: int
    chips: int
    columns: Optional[int]
    board_class: str
    board_identity_state: str
    first_install_state: str
    ota_state: str
    plan_command: str
    evidence: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "chip_id": self.chip_id,
            "chip_family": self.chip_family,
            "chip_status": self.chip_status,
            "baud_rate": self.baud_rate,
            "boards": self.boards,
            "chips": self.chips,
            "columns": self.columns,
            "board_class": self.board_class,
            "board_identity_state": self.board_identity_state,
            "first_install_state": self.first_install_state,
            "ota_state": self.ota_state,
            "plan_command": self.plan_command,
            "evidence": list(self.evidence),
            "device_contact": "none",
            "authorizes_execution": False,
        }


def _workspace_root() -> Path:
    for candidate in (Path.cwd(), *Path(__file__).resolve().parents):
        if (candidate / "knowledge-base").is_dir() and (
            candidate / "projects/dcent-toolbox"
        ).is_dir():
            return candidate
    raise WhatsminerDialectError("workspace root containing the model spec CSV was not found")


def load_whatsminer_model_specs(
    repo_root: Optional[Path] = None,
) -> list[dict[str, str]]:
    """Load and validate the 191-model spec CSV (fail-closed).

    Header must match the pinned column tuple; every row must carry a
    model and a well-formed chip id. Values are kept verbatim — an id
    the corpus does not hold elsewhere (e.g. the single ``0x19890``
    row) is surfaced as unheld, never silently rewritten.
    """
    root = Path(repo_root) if repo_root is not None else _workspace_root()
    csv_path = root / CSV_RELATIVE
    if not csv_path.is_file():
        raise WhatsminerDialectError(
            f"model spec CSV not found at {csv_path} (sibling project missing?)"
        )
    with open(csv_path, newline="", encoding="utf-8") as handle:
        reader = csvlib.DictReader(handle)
        if tuple(reader.fieldnames or ()) != _CSV_COLUMNS:
            raise WhatsminerDialectError(
                "model spec CSV header does not match the pinned columns"
            )
        rows: list[dict[str, str]] = []
        for raw in reader:
            model = (raw.get("Model") or "").strip()
            chip_id = (raw.get("Chip_ID") or "").strip()
            if not model:
                raise WhatsminerDialectError("model spec CSV row without a Model")
            if not _CHIP_ID_PATTERN.match(chip_id):
                raise WhatsminerDialectError(
                    f"model {model}: chip id {chip_id!r} is malformed (fail-closed)"
                )
            rows.append({column: (raw.get(column) or "").strip() for column in _CSV_COLUMNS})
    return rows


def _cb6_lane_states() -> dict[str, dict[str, str]]:
    """Join the CB6 lane states from the W-WM1 envelope (single source)."""
    envelope = build_whatsminer_install_avenues()
    states: dict[str, dict[str, str]] = {}
    for row in envelope["rows"]:
        if row["board"] == BOARD_CB6_H616:
            states[row["lane_id"]] = {
                "state": row["state"],
                "state_label": row["state_label"],
            }
    if _LANE_FIRST_INSTALL not in states or _LANE_OTA not in states:
        raise WhatsminerDialectError(
            "CB6 lane join failed — the W-WM1 avenue module no longer "
            "carries the sd-chipsenima/api-update-firmware lanes"
        )
    return states


def build_whatsminer_model_playbook(
    repo_root: Optional[Path] = None,
) -> dict[str, Any]:
    """Full offline playbook envelope for every model the spec CSV covers."""

    specs = load_whatsminer_model_specs(repo_root)
    lane_states = _cb6_lane_states()
    first_install = lane_states[_LANE_FIRST_INSTALL]["state"]
    ota_state_value = lane_states[_LANE_OTA]["state"]

    unheld: list[str] = []
    rows: list[WhatsminerModelPlaybookRow] = []
    for spec in specs:
        chip_id = spec["Chip_ID"]
        if chip_id in _CHIP_NOTES:
            chip_family, chip_status = _CHIP_NOTES[chip_id]
        else:
            chip_family = "unheld"
            chip_status = (
                "chip id not present anywhere else in the held corpus "
                "(possible vendor-CSV typo) — kept verbatim"
            )
            if chip_id not in unheld:
                unheld.append(chip_id)
        columns_raw = spec["Columns"]
        rows.append(
            WhatsminerModelPlaybookRow(
                model=spec["Model"],
                chip_id=chip_id,
                chip_family=chip_family,
                chip_status=chip_status,
                baud_rate=int(spec["Baud_Rate"]),
                boards=int(spec["Boards"]),
                chips=int(spec["Chips"]),
                columns=int(columns_raw) if columns_raw else None,
                board_class=_BOARD_CLASS,
                board_identity_state=_BOARD_IDENTITY_STATE,
                first_install_state=first_install,
                ota_state=ota_state_value,
                plan_command="dcent whatsminer-avenues --board cb6-h616",
                evidence=(
                    "projects/dcentos-whatsminer/docs/model_specs.csv",
                    "projects/dcentos-whatsminer/docs/ASIC_PROTOCOL_RE.md (K-series table)",
                    "projects/dcentos-whatsminer/docs/BINARY_RE.md (chip-id table)",
                    "src/dcent_toolbox/core/whatsminer_install_avenues.py (lane join)",
                ),
            )
        )
    rows.sort(key=lambda row: (row.chip_id, row.model))

    chip_counts: dict[str, int] = {}
    for row in rows:
        chip_counts[row.chip_id] = chip_counts.get(row.chip_id, 0) + 1

    return {
        "schema_version": WM_DIALECT_SCHEMA_VERSION,
        "kind": "whatsminer_model_playbook",
        "question": (
            "Which Whatsminer models does the held spec CSV cover, which "
            "K-series ASIC does each run, and what is the honest "
            "DCENT_OS install-lane state for that model's board class?"
        ),
        "csv_source": CSV_RELATIVE,
        "model_count": len(rows),
        "model_count_pin": PINNED_CSV_MODEL_COUNT,
        "model_count_matches_pin": len(rows) == PINNED_CSV_MODEL_COUNT,
        "csv_coverage_note": (
            "The CSV covers the modern M5x/M6x era only (the CB6/H616 "
            "class). Older families (H6os, BT1000 H3/Zynq) stay lane-typed "
            "in `dcent whatsminer-avenues` — they have no CSV rows and no "
            "DCENT_OS build target."
        ),
        "chip_id_counts": dict(
            sorted(chip_counts.items(), key=lambda item: (-item[1], item[0]))
        ),
        "unheld_chip_ids": unheld,
        "board_class_note": _BOARD_IDENTITY_STATE,
        "cb6_lane_states": lane_states,
        "live_unit_dialect_state": "not-typeable-from-api-today",
        "live_unit_dialect_note": (
            "Held RE: incumbent-flashed units are file-tree-indistinguishable "
            "from stock except the btminer ELF, which the BTMiner API does "
            "not expose. File-level classification (dcent whatsminer-dialect "
            "<file>) covers every container dialect in the corpus; live-unit "
            "dialect typing awaits a held witness (Phase 0 / API fingerprint)."
        ),
        "device_contact": "none",
        "network_contact": "none",
        "authorizes_execution": False,
        "plan_only": True,
        "precedent_not_authority": (
            "Naming the incumbent's container dialects is precedent, not "
            "authority: it proves the rails accept third-party content; it "
            "grants DCENT nothing and no incumbent bytes are copied into "
            "shipping code."
        ),
        "rows": [row.to_dict() for row in rows],
    }


__all__ = [
    "ATTRIBUTION_SHA_PINNED",
    "ATTRIBUTION_STRUCTURAL",
    "ATTRIBUTION_UNATTRIBUTED",
    "CSV_RELATIVE",
    "DIALECT_ASICDIP_FAT_MIXED",
    "DIALECT_CHIPSENIMA_SD",
    "DIALECT_IMAGEWTY_SD",
    "DIALECT_RAR_KIT",
    "DIALECT_STOCK_GEN1",
    "DIALECT_STOCK_GEN2A",
    "DIALECT_STOCK_GEN2B",
    "DIALECT_UNKNOWN",
    "PINNED_CSV_MODEL_COUNT",
    "WhatsminerDialectError",
    "WhatsminerFirmwareDialectReport",
    "WhatsminerModelPlaybookRow",
    "WM_DIALECT_SCHEMA_VERSION",
    "build_whatsminer_model_playbook",
    "classify_whatsminer_firmware",
    "load_whatsminer_model_specs",
]
