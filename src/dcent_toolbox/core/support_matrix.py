# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""
Machine-readable table of what firmwares, boards, and install routes
dcent-toolbox supports.

Two row kinds populate the matrix:
  - ``"backend"`` — a shipped vendor backend (e.g. stock-antminer, braiinsos,
    vnish, dcentos, bitaxe, whatsminer, canaan).  Sourced from the backend
    registry via :func:`iter_backend_metadata`.
  - ``"install"`` — a concrete install route (e.g. NAND flash, UBI replace,
    rootfs-window lab).  Sourced from the installer planner via
    :func:`iter_install_support_facts`.

The two public entry points are :func:`build_support_matrix` (returns a sorted
tuple of :class:`SupportMatrixRow`) and :func:`build_support_matrix_dict`
(wraps the same data in a ``{"schema_version": 1, "rows": [...]}`` envelope
suitable for JSON export).
"""

from __future__ import annotations

from dataclasses import dataclass

from dcent_toolbox.backends import iter_backend_metadata
from dcent_toolbox.core import generated_capability as capability_schema
from dcent_toolbox.core.board_catalog import (
    device_family_for_board_family,
    install_target_state_for_board_family,
)
from dcent_toolbox.core.installer import iter_install_support_facts

CANONICAL_SUPPORT_TIERS: tuple[str, ...] = tuple(
    member.value for member in capability_schema.SupportTier
)


@dataclass(frozen=True)
class SupportMatrixRow:
    """Single generated support row.

    ``kind`` is either ``"backend"`` (a registered vendor backend) or
    ``"install"`` (a concrete install route with board/planner metadata).
    Backend rows populate ``backend_id`` and leave board/route fields empty;
    install rows populate ``board_family``, ``board_target``, ``route_id``,
    and ``planner_outcome`` while leaving ``backend_id`` empty.
    """

    kind: str
    firmware: str
    backend_id: str = ""
    board_family: str = ""
    device_family: str = ""
    board_target: str = ""
    planner_outcome: str = ""
    route_id: str = ""
    install_method: str = ""
    is_dcent_os_install: bool = False
    install_target_state: str = ""
    install_availability: str = ""
    install_maturity: str = ""
    capabilities: tuple[str, ...] = ()
    transports: tuple[str, ...] = ()
    local_inputs: tuple[str, ...] = ()
    bundled_dependencies: tuple[str, ...] = ()
    proof_scope: str = ""
    notes: str = ""
    proof: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "firmware": self.firmware,
            "backend_id": self.backend_id,
            "board_family": self.board_family,
            "device_family": self.device_family,
            "board_target": self.board_target,
            "planner_outcome": self.planner_outcome,
            "route_id": self.route_id,
            "install_method": self.install_method,
            "is_dcent_os_install": self.is_dcent_os_install,
            "install_target_state": self.install_target_state,
            "install_availability": self.install_availability,
            "install_maturity": self.install_maturity,
            "capabilities": list(self.capabilities),
            "transports": list(self.transports),
            "local_inputs": list(self.local_inputs),
            "bundled_dependencies": list(self.bundled_dependencies),
            "proof_scope": self.proof_scope,
            "notes": self.notes,
            "proof": list(self.proof),
        }


def build_support_matrix() -> tuple[SupportMatrixRow, ...]:
    """Build deterministic support rows from live registry and planner facts."""
    rows: list[SupportMatrixRow] = []

    for firmware, metadata in iter_backend_metadata():
        rows.append(SupportMatrixRow(
            kind="backend",
            firmware=firmware.value,
            backend_id=metadata.backend_id,
            capabilities=metadata.capabilities,
            transports=metadata.transports,
            proof_scope="registry_metadata",
            notes="Generated from shipped backend registry metadata.",
            proof=("code:backend-registration",),
        ))

    for fact in iter_install_support_facts():
        rows.append(SupportMatrixRow(
            kind="install",
            firmware=fact.source_firmware,
            board_family=fact.board_family,
            device_family=device_family_for_board_family(fact.board_family),
            board_target=fact.board_target,
            planner_outcome=fact.planner_outcome,
            route_id=fact.route_id,
            install_method=fact.install_method,
            is_dcent_os_install=fact.is_dcent_os_install,
            install_target_state=(
                fact.install_target_state
                or install_target_state_for_board_family(fact.board_family)
            ),
            install_availability=fact.install_availability,
            install_maturity=fact.install_maturity,
            capabilities=fact.required_capabilities,
            transports=fact.transports,
            local_inputs=fact.local_inputs,
            bundled_dependencies=fact.bundled_dependencies,
            proof_scope=fact.proof_scope,
            notes=fact.notes,
            proof=fact.proof,
        ))

    return tuple(sorted(
        rows,
        key=lambda row: (
            row.kind,
            row.firmware,
            row.board_family,
            row.board_target,
            row.route_id,
            row.backend_id,
        ),
    ))


def build_support_matrix_dict() -> dict[str, object]:
    """Return machine-readable support matrix document."""
    rows = build_support_matrix()
    return {
        "schema_version": 2,
        "rows": [row.to_dict() for row in rows],
    }
