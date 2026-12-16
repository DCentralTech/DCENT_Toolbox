# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Install route registry — single source for `dcent install --list-routes`.

Makes install routing transparent. Lists every route
declared by :func:`dcent_toolbox.core.installer.iter_install_support_facts`,
renders them in a table / markdown / JSON format, and offers a
did-you-mean fallback for typo'd `--route` keys.

Design contract:

* This module is a thin **read-only view** over the existing
  ``InstallSupportFact`` tuple — it does NOT redefine routes.
* No SSH, no live miner contact. All operations are local.
* The render helpers are deterministic so machine-readable output is
  stable across runs (sorted by route_id).
* ``find_route_by_id`` returns ``None`` (not an exception) on miss so
  callers can wrap it with a custom did-you-mean message.
* ``suggest_similar_route_ids`` uses ``difflib.get_close_matches`` so
  we don't pull in a Levenshtein dependency; supplements with simple
  containment for shorter typos.
"""

from __future__ import annotations

import csv
import difflib
import io
import json
from dataclasses import dataclass
from typing import Callable, Iterable, Literal

from dcent_toolbox.core.installer import (
    InstallSupportFact,
    iter_install_support_facts,
)
from dcent_toolbox.core.board_catalog import install_target_state_for_board_family


__all__ = [
    "RouteInfo",
    "list_routes",
    "render_route_table",
    "find_route_by_id",
    "suggest_similar_route_ids",
    "resolve_route_id",
    "list_route_aliases",
    "route_table_columns",
    "route_cell",
    "ROUTE_TABLE_COLUMNS_FULL",
    "ROUTE_TABLE_COLUMNS_COMPACT",
]


@dataclass(frozen=True)
class RouteInfo:
    """Operator-facing row for a single install route.

    One ``RouteInfo`` per ``InstallSupportFact``; the registry preserves
    the upstream metadata verbatim so route audits can compare the two.
    """

    route_id: str
    source_firmware: str
    board_family: str
    board_target: str
    planner_outcome: str
    install_method: str
    proof_scope: str
    required_capabilities: tuple[str, ...]
    transports: tuple[str, ...]
    local_inputs: tuple[str, ...]
    bundled_dependencies: tuple[str, ...]
    product_family: str
    is_dcent_os_install: bool
    install_target_state: str
    install_availability: str
    install_maturity: str
    notes: str
    proof: tuple[str, ...]

    @property
    def route_class(self) -> str:
        """Short operator category for route choice."""
        return _route_class(self)

    @property
    def route_choice_guidance(self) -> str:
        """Plain-language guidance for choosing this route."""
        return _route_choice_guidance(self)

    @property
    def recovery_first_step(self) -> str:
        """First command/action an operator should take before execution."""
        return _recovery_first_step(self)

    @property
    def artifact_guidance(self) -> str:
        """Artifact or media prerequisite guidance for this route."""
        return _artifact_guidance(self)

    @classmethod
    def from_fact(cls, fact: InstallSupportFact) -> "RouteInfo":
        return cls(
            route_id=fact.route_id,
            source_firmware=fact.source_firmware,
            board_family=fact.board_family,
            board_target=fact.board_target,
            planner_outcome=fact.planner_outcome,
            install_method=fact.install_method,
            proof_scope=fact.proof_scope,
            required_capabilities=tuple(fact.required_capabilities),
            transports=tuple(fact.transports),
            local_inputs=tuple(fact.local_inputs),
            bundled_dependencies=tuple(fact.bundled_dependencies),
            product_family=fact.product_family,
            is_dcent_os_install=fact.is_dcent_os_install,
            install_target_state=(
                fact.install_target_state
                or install_target_state_for_board_family(fact.board_family)
            ),
            install_availability=fact.install_availability,
            install_maturity=fact.install_maturity,
            notes=fact.notes,
            proof=tuple(fact.proof),
        )

    def to_dict(self) -> dict:
        from dcent_toolbox.core.crash_cut_consent import TARGETS, FLAG, WARNING
        return {
            "mining_consent_review": (
                {"flag": FLAG, "warning": WARNING, "check_running_image": True, "acknowledged": False}
                if self.board_target in TARGETS else None
            ),
            "route_id": self.route_id,
            "source_firmware": self.source_firmware,
            "board_family": self.board_family,
            "board_target": self.board_target,
            "planner_outcome": self.planner_outcome,
            "install_method": self.install_method,
            "proof_scope": self.proof_scope,
            "required_capabilities": list(self.required_capabilities),
            "transports": list(self.transports),
            "local_inputs": list(self.local_inputs),
            "bundled_dependencies": list(self.bundled_dependencies),
            "product_family": self.product_family,
            "is_dcent_os_install": self.is_dcent_os_install,
            "install_target_state": self.install_target_state,
            "install_enabled": self.install_target_state == "enabled",
            "install_availability": self.install_availability,
            "install_maturity": self.install_maturity,
            "experimental_acknowledgement": (
                "Required: type yes interactively or supply --yes after reviewing the plan."
                if self.install_maturity == "experimental"
                else "not_required"
            ),
            "notes": self.notes,
            "proof": list(self.proof),
            "route_class": self.route_class,
            "route_choice_guidance": self.route_choice_guidance,
            "recovery_first_step": self.recovery_first_step,
            "artifact_guidance": self.artifact_guidance,
        }


def _has_cap(route: RouteInfo, cap: str) -> bool:
    return cap in route.required_capabilities


def _route_class(route: RouteInfo) -> str:
    route_id = route.route_id
    if route.install_method == "esp32_ota_usb" or route.board_family == "esp32-s3":
        return "esp32_ota_usb"
    if _has_cap(route, "physical-sd-card") or "sd_first_boot" in route_id:
        return "sd_first_recovery"
    if route.install_method == "amlogic_rootfs_window":
        return "rootfs_window_lab"
    # Evidence-gap FIRST (before the lab-shape check): a route the planner
    # never commits a flash method for — no bench unit, no proven recovery —
    # must not be dressed up as ``guarded_lab`` (whose guidance implies it
    # becomes runnable once the named lab gate is met). A lab-SHAPED
    # evidence-gap route (``exact_target_lab_only`` proof or a ``-lab``
    # route_id) is surfaced as ``evidence_gap_lab`` so its guidance honestly
    # says "needs a bench unit", not "satisfy the lab gate".
    if route.planner_outcome == "evidence-gap":
        if route.proof_scope == "exact_target_lab_only" or route_id.endswith("-lab"):
            return "evidence_gap_lab"
        return "evidence_gap"
    if route.proof_scope == "exact_target_lab_only" or route_id.endswith("-lab"):
        return "guarded_lab"
    if route.planner_outcome == "runtime-only":
        return "runtime_only"
    if route.planner_outcome == "supported":
        return "persistent_supported"
    return "evidence_gap"


def _route_choice_guidance(route: RouteInfo) -> str:
    route_class = _route_class(route)
    if route_class == "esp32_ota_usb":
        return (
            "Choose for DCENT_OS for ESP / Bitaxe-class targets. Running "
            "devices can pin this route with `dcent install --route "
            f"{route.route_id} <ip> -f <update.bin> --dry-run`, or use "
            "`dcent ota update`; first flash uses USB serial with `dcent flash`."
        )
    if route_class == "sd_first_recovery":
        return (
            "Choose when the current path is physical SD boot or recovery; "
            "this is not a NAND writer."
        )
    if route_class == "rootfs_window_lab":
        return (
            "Choose only for restore_verified exact-target lab artifacts "
            "with root SSH; execution is write/readback/no-auto-reboot."
        )
    if route_class == "guarded_lab":
        return (
            "Choose only after the named lab gate, root SSH, and "
            "restore-verified evidence are present."
        )
    if route_class == "evidence_gap_lab":
        return (
            "Not executable yet - a bench unit is required. This lab-shaped "
            "route has no proven recovery/flash path; the planner never "
            "commits a flash method for it. Do not force it for install; "
            "it is a registry signpost until a unit and recovery proof exist."
        )
    if route_class == "runtime_only":
        return (
            "Choose for non-destructive runtime validation before any "
            "persistent NAND route exists."
        )
    if route_class == "persistent_supported":
        return (
            "Choose when detected firmware, board target, package, and "
            "preflight gates all match this supported route."
        )
    return (
        "Do not force this route for install; collect evidence or use the "
        "listed recovery/SD path first."
    )


def _recovery_first_step(route: RouteInfo) -> str:
    route_class = _route_class(route)
    if route_class == "esp32_ota_usb":
        return (
            "For first flash run `dcent flash --list-ports`, then "
            "`dcent flash --serial <port> -f <factory.bin> --dry-run`; "
            "for a running device dry-run `dcent install --route "
            f"{route.route_id} <ip> -f <update.bin> --dry-run`."
        )
    if route_class == "sd_first_recovery":
        return (
            "Run `dcent sdcard matrix`, validate/stage the board-specific "
            "payload, then dry-run `dcent sdcard write` against the SD device."
        )
    if route_class == "rootfs_window_lab":
        return (
            "Run `dcent backup prepare-lab <ip> --artifact-dir <dir>`, then "
            "`dcent backup amlogic-restore ...` until artifact_state is "
            "restore_verified."
        )
    if route_class == "guarded_lab":
        return (
            "Capture baseline, rollback, and restore evidence in the same "
            "artifact directory before rerunning install dry-run."
        )
    if route_class == "evidence_gap_lab":
        return (
            "Start with `dcent doctor <ip>`, `dcent fingerprint <ip>`, and "
            "`dcent install --list-routes --explain <ip>`; a bench unit and "
            "recovery proof are required before this route can execute."
        )
    if route_class == "runtime_only":
        return (
            "Run `dcent backup prepare-lab <ip> --artifact-dir <dir>` and "
            "validate runtime behavior before persistent planning."
        )
    if route_class == "persistent_supported":
        return (
            "Run `dcent install --dry-run --route "
            f"{route.route_id} <ip>` and prepare board-specific recovery media."
        )
    return (
        "Start with `dcent doctor <ip>`, `dcent fingerprint <ip>`, and "
        "`dcent install --list-routes --explain <ip>`."
    )


def _artifact_guidance(route: RouteInfo) -> str:
    route_class = _route_class(route)
    inputs = ", ".join(route.local_inputs) if route.local_inputs else "none"
    if route_class == "esp32_ota_usb":
        return (
            "Needs a board-specific DCENT_axe package: update.bin for OTA, "
            "factory.bin for USB serial, and a companion signed manifest whose "
            "boardTarget/deviceModel match the target. DCENT_OTA_PUBLIC_KEY_HEX "
            "must verify the manifest signatures before upload or USB write. Route "
            f"local inputs: {inputs}."
        )
    if route_class == "sd_first_recovery":
        return (
            "Needs a complete bootable SD image plus the physical removable "
            f"device. Route local inputs: {inputs}."
        )
    if route_class == "rootfs_window_lab":
        return (
            "Needs --firmware containing a uImage rootfs that fits the 40 MiB "
            "Amlogic window and --artifact-dir with restore_manifest.json "
            "showing restore_verified."
        )
    if route_class == "guarded_lab":
        return (
            "Needs the route-specific package and an identity-matched "
            "restore_verified artifact directory. Route local inputs: "
            f"{inputs}."
        )
    if route_class == "evidence_gap_lab":
        return (
            "No artifact authorizes install yet; this lab-shaped evidence-gap "
            "row is a registry signpost, not an executable artifact - a bench "
            f"unit and recovery proof are required first. Route local inputs: {inputs}."
        )
    if route_class == "runtime_only":
        return (
            "Needs a local runtime binary when not using the default bundled "
            f"path. Route local inputs: {inputs}."
        )
    if route_class == "persistent_supported":
        return (
            "Needs a package whose manifest family/target matches the detected "
            f"board. Route local inputs: {inputs}."
        )
    return (
        "No artifact authorizes install yet; evidence-gap rows are registry "
        "signposts, not executable artifacts."
    )


def list_routes() -> list[RouteInfo]:
    """Return every install route declared by the planner registry.

    Order: alphabetical by ``route_id`` for stable output. Use
    ``iter_install_support_facts`` order for legacy callers.
    """
    rows = [RouteInfo.from_fact(f) for f in iter_install_support_facts()]
    rows.sort(key=lambda r: r.route_id)
    return rows


def resolve_route_id(route_id: str) -> str:
    """Resolve additive aliases to canonical route ids (pass-through otherwise).

    S19k P0 aliases (do not rename existing ids):
      braiins-ssh-tmp → braiinsos-amlogic-s19k-runtime
      stock-bitmain-first-install → amlogic-s19k-stock-rootfs_window_lab
    """
    from dcent_toolbox.core.s19k_honesty import resolve_s19k_route_alias

    return resolve_s19k_route_alias(route_id)


def list_route_aliases() -> dict[str, str]:
    """Return additive route aliases (alias → canonical)."""
    from dcent_toolbox.core.s19k_honesty import S19K_ROUTE_ALIASES

    return dict(S19K_ROUTE_ALIASES)


def find_route_by_id(route_id: str) -> RouteInfo | None:
    """Return the route with ``route_id`` or ``None`` if not present.

    Match is exact + case-sensitive — install route_ids are canonical
    identifiers, not free text. Additive aliases are resolved first.
    """
    if not route_id:
        return None
    canonical = resolve_route_id(route_id)
    for fact in iter_install_support_facts(accept_risk=True):
        if fact.route_id == canonical:
            return RouteInfo.from_fact(fact)
    return None


def suggest_similar_route_ids(typo: str, limit: int = 3) -> list[str]:
    """Return up to ``limit`` route_id strings similar to ``typo``.

    Strategy: combine ``difflib.get_close_matches`` (Ratcliff-Obershelp
    cutoff 0.55) with simple substring containment for shorter typos.
    Deduplicate while preserving discovery order; cap at ``limit``.
    """
    if not typo:
        return []
    all_ids = [r.route_id for r in list_routes()]
    # Include additive aliases so did-you-mean can surface them.
    all_ids.extend(list_route_aliases().keys())
    suggestions: list[str] = []
    seen: set[str] = set()

    # Stage 1 — difflib's close matches; case-sensitive because route_ids
    # are canonical and lowercase-only.
    for hit in difflib.get_close_matches(typo, all_ids, n=limit, cutoff=0.55):
        if hit not in seen:
            seen.add(hit)
            suggestions.append(hit)
        if len(suggestions) >= limit:
            return suggestions

    # Stage 2 — case-insensitive substring containment for typos like
    # `am2-persistent` -> `braiinsos-am2-s19jpro-zynq-persistent-lab`.
    needle = typo.lower()
    for rid in all_ids:
        if needle in rid.lower() and rid not in seen:
            seen.add(rid)
            suggestions.append(rid)
        if len(suggestions) >= limit:
            return suggestions

    return suggestions


# Column name -> per-route cell accessor. Single source so the plain-text
# table here and the rich table in ``cli/commands/install.py`` stay in lockstep.
_COLUMN_ACCESSORS: dict[str, Callable[["RouteInfo"], str]] = {
    "route_id": lambda r: r.route_id,
    "class": lambda r: r.route_class,
    "source": lambda r: r.source_firmware,
    "family": lambda r: r.board_family,
    "target": lambda r: r.board_target,
    "outcome": lambda r: r.planner_outcome,
    "proof_scope": lambda r: r.proof_scope,
    "method": lambda r: r.install_method or "-",
    "install_state": lambda r: r.install_target_state,
    "availability": lambda r: r.install_availability,
    "maturity": lambda r: r.install_maturity,
}

# Full fidelity (always used by csv/md/json and by the ``--wide`` table).
ROUTE_TABLE_COLUMNS_FULL: tuple[str, ...] = (
    "route_id",
    "class",
    "source",
    "family",
    "target",
    "outcome",
    "install_state",
    "availability",
    "maturity",
    "proof_scope",
    "method",
)

# Compact default for the terminal ``table`` view — drops the rarely-needed
# source/family/method columns so the customer-critical decision columns
# (class / outcome / proof_scope) stay readable instead of eliding to ``…``
# at normal terminal widths. ``--wide`` restores the full set.
ROUTE_TABLE_COLUMNS_COMPACT: tuple[str, ...] = (
    "route_id",
    "class",
    "target",
    "outcome",
    "availability",
    "maturity",
    "proof_scope",
)


def route_table_columns(wide: bool = False) -> tuple[str, ...]:
    """Return the ordered column names for the terminal route table.

    ``wide=False`` (default) is the compact decision-column view; ``wide=True``
    is the full source/family/target/method set. csv/md/json are unaffected —
    they always carry full fidelity.
    """
    return ROUTE_TABLE_COLUMNS_FULL if wide else ROUTE_TABLE_COLUMNS_COMPACT


def route_cell(route: RouteInfo, column: str) -> str:
    """Return the string cell value for ``column`` of ``route``."""
    return _COLUMN_ACCESSORS[column](route)


def render_route_table(
    routes: list[RouteInfo],
    fmt: Literal["table", "md", "json", "csv"] = "table",
    wide: bool = False,
) -> str:
    """Render ``routes`` as a human-friendly table, markdown, JSON, or CSV.

    ``table``  — plain text columns (no rich; callers print to stdout).
                 Compact by default (drops source/family/method); ``wide=True``
                 restores the full column set.
    ``md``     — GitHub-flavoured markdown table (always full fidelity).
    ``json``   — pretty-printed JSON array of ``RouteInfo.to_dict()``.
    ``csv``    — RFC 4180 CSV (always full fidelity, ``wide`` ignored).

    ``wide`` only affects the terminal ``table`` view; csv/md/json keep full
    fidelity so machine-readable output is unchanged across runs.
    """
    if fmt == "json":
        return json.dumps([r.to_dict() for r in routes], indent=2)

    def cells(r: RouteInfo, columns: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(route_cell(r, c) for c in columns)

    if fmt == "csv":
        # csv stays full fidelity regardless of ``wide``.
        columns = ROUTE_TABLE_COLUMNS_FULL
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(columns)
        for r in routes:
            writer.writerow(cells(r, columns))
        return buf.getvalue().rstrip("\r\n")

    if fmt == "md":
        # markdown stays full fidelity (doc/copy-paste use).
        columns = ROUTE_TABLE_COLUMNS_FULL
        lines = ["| " + " | ".join(columns) + " |",
                 "| " + " | ".join("---" for _ in columns) + " |"]
        for r in routes:
            lines.append("| " + " | ".join(cells(r, columns)) + " |")
        return "\n".join(lines)

    # Default: plain-text table with auto-width columns. Compact unless wide.
    columns = route_table_columns(wide)
    header = columns
    rows = [cells(r, columns) for r in routes]
    widths = [len(h) for h in header]
    for row in rows:
        for i, value in enumerate(row):
            widths[i] = max(widths[i], len(value))

    def fmt_row(row: tuple[str, ...]) -> str:
        return "  ".join(value.ljust(widths[i]) for i, value in enumerate(row))

    out = [fmt_row(header), fmt_row(tuple("-" * w for w in widths))]
    out.extend(fmt_row(row) for row in rows)
    return "\n".join(out)
