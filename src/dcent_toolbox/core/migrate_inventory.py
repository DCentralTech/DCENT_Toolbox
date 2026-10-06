# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Honest migrate-wizard inventory — ``dcent migrate --from <fw> --dry-run``.

Campaign lane C2 (internal development notes). The
campaign plan assumed "toolbox backends exist for stock/Braiins/LuxOS/VNish/
ePIC". This module inventories what ACTUALLY exists per source firmware and
reports implemented / partial / absent — it refuses unimplemented paths with
the reason instead of pretending.

What exists today (verified against the live backend registry,
``iter_backend_metadata`` — the same source the SUPPORT_MATRIX backend rows
are generated from):

* **Backends (management plane):** stock-antminer, braiinsos, luxos, vnish,
  dcentos (+ canaan, whatsminer, bitaxe). **ePIC: NO backend exists** — the
  ePIC UMC corpus we hold is RE evidence only
  (research/firmware-archive/epic-umcos/), never a management backend.
* **Config translation (local-only, file→file):** stock / vnish / braiinsos /
  luxos via ``dcent migrate-config`` (core/config_migration.py).
* **Revert to stock:** ``dcent install --revert-to-stock`` covers
  DCENT_OS / LuxOS / BraiinsOS / VNish sources.
* **Device-level "migrate wizard":** NOT IMPLEMENTED for any source. The
  nearest implemented device-level path is the chained onboarding
  ``dcent install <ip> --auto-unlock`` (custom-OS → stock → DCENT_OS cascade,
  supported targets only) and the C2 guided flow
  ``dcent install <ip> --image <path|model>``.

This command is a PLANNER: it contacts no miner in any mode and executes
nothing. The migration itself is operator-driven through the commands the
plan names (each keeps its own --dry-run / --yes discipline).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from dcent_toolbox.backends import iter_backend_metadata

#: Source firmwares the campaign plan names for the migrate wizard.
MIGRATE_SOURCES = ("stock", "braiinsos", "luxos", "vnish", "epic")

_FUND_URL = "https://d-central.tech/fund/"

_REVERT_SOURCES = ("dcentos", "luxos", "braiinsos", "vnish")

#: Sources core/config_migration.py can translate (verified against
#: _FORMAT_BY_SOURCE in that module).
_CONFIG_TRANSLATION_SOURCES = ("stock", "stock_bitmain", "vnish", "braiinsos", "luxos")


@dataclass(frozen=True)
class MigrateCapability:
    """One capability facet of the migrate path for a source firmware."""

    name: str
    #: implemented | partial | not_applicable | absent
    state: str
    detail: str
    command: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "state": self.state,
            "detail": self.detail,
            "command": self.command,
        }


@dataclass(frozen=True)
class MigrateFirmwareRow:
    """The honest per-source migrate inventory row."""

    firmware: str
    backend_id: str
    backend_state: str
    capabilities: tuple[MigrateCapability, ...] = ()
    overall: str = ""  # plannable | partial | refused
    refusal_reason: str = ""
    plan: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict:
        return {
            "firmware": self.firmware,
            "backend_id": self.backend_id,
            "backend_state": self.backend_state,
            "overall": self.overall,
            "refusal_reason": self.refusal_reason,
            "capabilities": [cap.to_dict() for cap in self.capabilities],
            "plan": list(self.plan),
        }


def _backend_ids() -> dict[str, str]:
    return {fw.value: md.backend_id for fw, md in iter_backend_metadata()}


def build_migrate_inventory() -> tuple[MigrateFirmwareRow, ...]:
    """Inventory every MIGRATE_SOURCES row from live registry facts."""
    backends = _backend_ids()
    rows: list[MigrateFirmwareRow] = []

    for fw in MIGRATE_SOURCES:
        backend_id = backends.get(fw, "")
        caps: list[MigrateCapability] = []

        if fw == "epic":
            caps.append(
                MigrateCapability(
                    name="backend",
                    state="absent",
                    detail=(
                        "no ePIC backend ships in this toolbox — the held "
                        "ePIC UMC corpus is internal RE evidence only "
                        "(research/firmware-archive/epic-umcos/), "
                        "not a management surface"
                    ),
                )
            )
            caps.append(
                MigrateCapability(
                    name="config_translation",
                    state="absent",
                    detail="no ePIC config translator exists",
                )
            )
            caps.append(
                MigrateCapability(
                    name="revert_to_stock",
                    state="not_applicable",
                    detail=(
                        "no ePIC backend, so no ePIC-source revert path; "
                        "ePIC's own tooling owns their rollback"
                    ),
                )
            )
            caps.append(
                MigrateCapability(
                    name="device_migrate_wizard",
                    state="absent",
                    detail="not implemented — recorded gap (C2 inventory)",
                )
            )
            rows.append(
                MigrateFirmwareRow(
                    firmware=fw,
                    backend_id="",
                    backend_state="absent",
                    capabilities=tuple(caps),
                    overall="refused",
                    refusal_reason=(
                        "ePIC migration is NOT implemented: the toolbox has "
                        "no ePIC backend, no ePIC config translator, and no "
                        "ePIC revert path. Nothing to drive — refusing "
                        "instead of pretending."
                    ),
                )
            )
            continue

        caps.append(
            MigrateCapability(
                name="backend",
                state="implemented",
                detail=(
                    f"management backend '{backend_id}' registered "
                    "(same registry the SUPPORT_MATRIX backend rows are "
                    "generated from)"
                ),
                command="dcent detect <ip>  # fingerprints the source",
            )
        )

        if fw in _CONFIG_TRANSLATION_SOURCES:
            caps.append(
                MigrateCapability(
                    name="config_translation",
                    state="implemented",
                    detail=(
                        "local-only file→file translation of pools + "
                        "best-effort tuning intent onto the DCENT_OS shape "
                        "(contacts no miner)"
                    ),
                    command=f"dcent migrate-config <config-file> --from {fw}",
                )
            )
        else:
            caps.append(
                MigrateCapability(
                    name="config_translation",
                    state="absent",
                    detail=f"no {fw} config translator exists",
                )
            )

        if fw in _REVERT_SOURCES:
            caps.append(
                MigrateCapability(
                    name="revert_to_stock",
                    state="implemented",
                    detail=(
                        "evidence-backed revert trigger to stock Bitmain "
                        "(guarded; --dry-run plan first, --yes to execute)"
                    ),
                    command=f"dcent install <ip> --revert-to-stock --source {fw} --dry-run",
                )
            )
        elif fw == "stock":
            caps.append(
                MigrateCapability(
                    name="revert_to_stock",
                    state="not_applicable",
                    detail="source is already stock Bitmain",
                )
            )

        caps.append(
            MigrateCapability(
                name="device_migrate_wizard",
                state="partial",
                detail=(
                    "no dedicated wizard; the implemented device-level path "
                    "is the guided install flow / the chained --auto-unlock "
                    "onboarding (custom OS -> stock -> DCENT_OS, supported "
                    "targets only)"
                ),
                command=(
                    "dcent install <ip> --image <path|model>   # guided flow\n"
                    "dcent install <ip> --auto-unlock --dry-run  # chained onboarding"
                ),
            )
        )

        plan: list[str] = []
        if fw in _CONFIG_TRANSLATION_SOURCES:
            plan.append(
                f"1. translate your pools/settings: "
                f"dcent migrate-config <config-file> --from {fw}"
            )
        if fw in _REVERT_SOURCES:
            plan.append(
                "2. (chained alternative) plan the custom-OS -> stock -> "
                "DCENT_OS cascade: dcent install <ip> --auto-unlock --dry-run"
            )
        else:
            plan.append(
                "2. plan the stock -> DCENT_OS install: "
                "dcent install <ip> --image <path|model>"
            )
        plan.append(
            "3. verify after install: dcent verify <ip> && dcent doctor <ip> "
            "(management_reachable_only is NOT install proof)"
        )

        rows.append(
            MigrateFirmwareRow(
                firmware=fw,
                backend_id=backend_id,
                backend_state="implemented",
                capabilities=tuple(caps),
                overall="plannable",
                plan=tuple(plan),
            )
        )

    return tuple(rows)


def migrate_row_for(firmware: str) -> MigrateFirmwareRow | None:
    token = (firmware or "").strip().lower()
    for row in build_migrate_inventory():
        if row.firmware == token:
            return row
    return None


def render_inventory_table() -> str:
    """Plain-text inventory for the CLI."""
    lines = [
        "DCENT_Toolbox migrate inventory (honest — what works, what does not):",
        "",
    ]
    for row in build_migrate_inventory():
        backend = row.backend_id or "(none)"
        lines.append(
            f"  {row.firmware:10s} backend={backend:16s} overall={row.overall:10s}"
        )
        for cap in row.capabilities:
            lines.append(f"      {cap.name:22s} {cap.state:14s} {cap.detail}")
        if row.refusal_reason:
            lines.append(f"      REFUSAL: {row.refusal_reason}")
    lines += [
        "",
        "The migrate command is a PLANNER: it contacts no miner and executes",
        "nothing. Every named command keeps its own --dry-run / --yes gates.",
        "",
        f"DCENT_OS is 0% fee by default — no mandatory fee, ever. {_FUND_URL}",
    ]
    return "\n".join(lines)
