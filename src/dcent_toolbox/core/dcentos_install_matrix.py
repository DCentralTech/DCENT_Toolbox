# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Strict consumer of DCENT_OS's generated hardware-enablement policy.

Rust ``BoardDesc`` rows are the source of truth.  Their versioned JSON export
is bundled into the Toolbox wheel so safety decisions never depend on a sibling
monorepo checkout or a permissive hand-maintained fallback.

Unknown targets and unavailable/invalid policy fail closed.  The TSV matrix is
a human-readable documentation view and is deliberately not parsed here.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Iterable


ENABLEMENT_SCHEMA_VERSION = 4
_MATRIX_FILENAME = "hardware_enablement_matrix.json"
_ROW_FIELDS = frozenset(
    {
        "board_target",
        "family",
        "storage_topology",
        "update_mechanism",
        "update_maturity",
        "install_authorization",
        "recovery_maturity",
        "artifact_kind",
        "artifact_maturity",
        "external_media_mode",
        "external_media_maturity",
        "external_media_authorization",
        "external_media_write_allowed",
        "public_beta_install",
        "persistent_update_allowed",
        "transport",
    }
)
_STORAGE_TOPOLOGIES = frozenset(
    {"redundant_slots", "single_slot", "external_media_only", "unknown"}
)
_BOARD_FAMILIES = frozenset({"zynq", "beaglebone", "amlogic", "cvitek", "stm32mp15", "whatsminer", "k230"})
_TRANSPORTS = frozenset({"fpga_uio", "zynq_hybrid", "serial", "stock_fpga", "uart_trans", "none"})
_UPDATE_MECHANISMS = frozenset(
    {
        "zynq_ubi_fw_setenv",
        # am1-s9 only: the same U-Boot env A/B writer entered via the
        # CONDITIONAL (stock date < 2019-07-31) era-A stock-web-UI bootstrap
        # container (wave 16 stock-upgrade-re / wave 17 eraa-journey).
        "zynq_ubi_fw_setenv+stock_web_ui_era_a",
        "host_rootfs_window",
        "host_nvdata_ubifs",
        "cv1835_nvdata_overlay",
        "emmc_content_selector_evidence_only",
        "sd_image",
        "none",
    }
)
_SYSUPGRADE_MECHANISMS = frozenset(
    {
        "zynq_ubi_fw_setenv",
        "zynq_ubi_fw_setenv+stock_web_ui_era_a",
        "host_rootfs_window",
        "host_nvdata_ubifs",
        "cv1835_nvdata_overlay",
    }
)
_UPDATE_MATURITIES = frozenset({"not_implemented", "experimental", "production"})
_INSTALL_AUTHORIZATIONS = frozenset({"denied", "lab_only", "public_beta", "production"})
_RECOVERY_MATURITIES = frozenset({"not_implemented", "evidence_only", "verified"})
_ARTIFACT_KINDS = frozenset(
    {
        "none",
        "sysupgrade",
        "offline_analysis",
        "sdcard_payload",
        "runtime_bundle",
        "recovery_image",
        "rootfs_reference",
    }
)
_ARTIFACT_MATURITIES = frozenset(
    {"not_implemented", "experimental", "production"}
)
_EXTERNAL_MEDIA_MODES = frozenset({"none", "boot_only", "installer", "recovery"})
_EXTERNAL_MEDIA_MATURITIES = frozenset(
    {
        "not_implemented",
        "artifact_generated",
        "media_written",
        "boot_witnessed",
        "production",
    }
)


class EnablementMatrixError(ValueError):
    """The bundled policy is absent, malformed, or internally inconsistent."""


@dataclass(frozen=True)
class HardwareEnablementRow:
    board_target: str
    family: str
    storage_topology: str
    update_mechanism: str
    update_maturity: str
    install_authorization: str
    recovery_maturity: str
    artifact_kind: str
    artifact_maturity: str
    external_media_mode: str
    external_media_maturity: str
    external_media_authorization: str
    external_media_write_allowed: bool
    public_beta_install: bool
    persistent_update_allowed: bool
    transport: str

    @property
    def install_authorized(self) -> bool:
        return self.install_authorization != "denied"

    @property
    def installable_artifact(self) -> bool:
        return self.artifact_kind in {"sysupgrade", "sdcard_payload"}


def bundled_enablement_matrix_path() -> Path:
    return Path(__file__).resolve().parents[1] / "data" / _MATRIX_FILENAME


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    parsed: dict[str, Any] = {}
    for key, value in pairs:
        if key in parsed:
            raise EnablementMatrixError(f"duplicate JSON object key {key!r}")
        parsed[key] = value
    return parsed


def _required_string(raw: dict[str, Any], field: str, row_index: int) -> str:
    value = raw.get(field)
    if not isinstance(value, str) or not value or value != value.strip():
        raise EnablementMatrixError(
            f"targets[{row_index}].{field} must be a non-empty string with no surrounding whitespace"
        )
    return value


def _required_bool(raw: dict[str, Any], field: str, row_index: int) -> bool:
    value = raw.get(field)
    if type(value) is not bool:  # bool, not truthy integers or strings
        raise EnablementMatrixError(f"targets[{row_index}].{field} must be a JSON boolean")
    return value


def _require_member(value: str, allowed: frozenset[str], field: str, row_index: int) -> None:
    if value not in allowed:
        raise EnablementMatrixError(f"targets[{row_index}].{field} has unknown value {value!r}")


def _parse_row(raw: Any, row_index: int) -> HardwareEnablementRow:
    if not isinstance(raw, dict):
        raise EnablementMatrixError(f"targets[{row_index}] must be an object")
    fields = frozenset(raw)
    if fields != _ROW_FIELDS:
        missing = sorted(_ROW_FIELDS - fields)
        unknown = sorted(fields - _ROW_FIELDS)
        raise EnablementMatrixError(
            f"targets[{row_index}] schema mismatch: missing={missing}, unknown={unknown}"
        )

    strings = {
        field: _required_string(raw, field, row_index)
        for field in _ROW_FIELDS
        - {
            "external_media_write_allowed",
            "public_beta_install",
            "persistent_update_allowed",
        }
    }
    _require_member(strings["family"], _BOARD_FAMILIES, "family", row_index)
    _require_member(strings["transport"], _TRANSPORTS, "transport", row_index)
    _require_member(strings["storage_topology"], _STORAGE_TOPOLOGIES, "storage_topology", row_index)
    _require_member(strings["update_mechanism"], _UPDATE_MECHANISMS, "update_mechanism", row_index)
    _require_member(strings["update_maturity"], _UPDATE_MATURITIES, "update_maturity", row_index)
    _require_member(
        strings["install_authorization"],
        _INSTALL_AUTHORIZATIONS,
        "install_authorization",
        row_index,
    )
    _require_member(
        strings["recovery_maturity"], _RECOVERY_MATURITIES, "recovery_maturity", row_index
    )
    _require_member(strings["artifact_kind"], _ARTIFACT_KINDS, "artifact_kind", row_index)
    _require_member(
        strings["artifact_maturity"], _ARTIFACT_MATURITIES, "artifact_maturity", row_index
    )
    _require_member(
        strings["external_media_mode"],
        _EXTERNAL_MEDIA_MODES,
        "external_media_mode",
        row_index,
    )
    _require_member(
        strings["external_media_maturity"],
        _EXTERNAL_MEDIA_MATURITIES,
        "external_media_maturity",
        row_index,
    )
    _require_member(
        strings["external_media_authorization"],
        _INSTALL_AUTHORIZATIONS,
        "external_media_authorization",
        row_index,
    )

    row = HardwareEnablementRow(
        **strings,
        external_media_write_allowed=_required_bool(
            raw, "external_media_write_allowed", row_index
        ),
        public_beta_install=_required_bool(raw, "public_beta_install", row_index),
        persistent_update_allowed=_required_bool(raw, "persistent_update_allowed", row_index),
    )
    no_artifact = row.artifact_kind == "none"
    artifact_not_implemented = row.artifact_maturity == "not_implemented"
    if no_artifact != artifact_not_implemented:
        raise EnablementMatrixError(
            f"targets[{row_index}] artifact_kind and artifact_maturity contradict each other"
        )
    derived_persistent_update = (
        row.update_maturity != "not_implemented"
        and row.install_authorized
        and row.artifact_kind == "sysupgrade"
        and row.update_mechanism in _SYSUPGRADE_MECHANISMS
    )
    if row.persistent_update_allowed != derived_persistent_update:
        raise EnablementMatrixError(
            f"targets[{row_index}] persistent_update_allowed contradicts typed policy facets"
        )
    external_media_exists = row.external_media_mode != "none"
    external_media_implemented = row.external_media_maturity != "not_implemented"
    if external_media_exists != external_media_implemented:
        raise EnablementMatrixError(
            f"targets[{row_index}] external-media mode and maturity contradict each other"
        )
    if not external_media_exists and row.external_media_authorization != "denied":
        raise EnablementMatrixError(
            f"targets[{row_index}] absent external-media lane carries writer authority"
        )
    derived_external_media_write = (
        external_media_exists
        and external_media_implemented
        and row.external_media_authorization != "denied"
    )
    if row.external_media_write_allowed != derived_external_media_write:
        raise EnablementMatrixError(
            f"targets[{row_index}] external_media_write_allowed contradicts typed policy facets"
        )
    if row.public_beta_install and row.install_authorization not in {
        "public_beta",
        "production",
    }:
        raise EnablementMatrixError(
            f"targets[{row_index}] public_beta_install exceeds install_authorization"
        )
    return row


def load_enablement_matrix(path: Path | None = None) -> tuple[HardwareEnablementRow, ...]:
    matrix_path = path or bundled_enablement_matrix_path()
    try:
        raw = json.loads(
            matrix_path.read_text(encoding="utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (OSError, UnicodeError, json.JSONDecodeError, EnablementMatrixError) as exc:
        raise EnablementMatrixError(f"cannot load enablement matrix {matrix_path}: {exc}") from exc

    if not isinstance(raw, dict) or frozenset(raw) != {"schema", "targets"}:
        raise EnablementMatrixError(
            "enablement matrix root must contain exactly schema and targets"
        )
    if raw["schema"] != ENABLEMENT_SCHEMA_VERSION or type(raw["schema"]) is not int:
        raise EnablementMatrixError(
            f"unsupported enablement matrix schema {raw['schema']!r}; expected {ENABLEMENT_SCHEMA_VERSION}"
        )
    targets = raw["targets"]
    if not isinstance(targets, list) or not targets:
        raise EnablementMatrixError("enablement matrix targets must be a non-empty array")

    rows = tuple(_parse_row(item, index) for index, item in enumerate(targets))
    ids = [row.board_target for row in rows]
    if len(ids) != len(set(ids)):
        raise EnablementMatrixError("enablement matrix contains duplicate board_target rows")
    return rows


def policy_for(
    board_target: str, rows: Iterable[HardwareEnablementRow] | None = None
) -> HardwareEnablementRow | None:
    data = tuple(rows) if rows is not None else load_enablement_matrix()
    return next((row for row in data if row.board_target == board_target), None)


def public_beta_board_targets(
    rows: Iterable[HardwareEnablementRow] | None = None,
) -> tuple[str, ...]:
    data = tuple(rows) if rows is not None else load_enablement_matrix()
    return tuple(row.board_target for row in data if row.public_beta_install)


def persistent_update_allowed(
    board_target: str, rows: Iterable[HardwareEnablementRow] | None = None
) -> bool:
    row = policy_for(board_target, rows)
    return bool(row and row.persistent_update_allowed)


def external_media_write_allowed(
    board_target: str, rows: Iterable[HardwareEnablementRow] | None = None
) -> bool:
    """Return the independent removable-media writer authority for a target.

    This says only that Toolbox may write the declared external-media image to
    a removable device under the row's lab/public policy. It never authorizes
    NAND/eMMC mutation or target-side installation.
    """

    row = policy_for(board_target, rows)
    return bool(row and row.external_media_write_allowed)
