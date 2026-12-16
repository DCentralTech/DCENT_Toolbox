# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Route classifier for the Install Wizard.

Given a (firmware_type, ASIC family, control board) tuple the
classifier returns one or more :class:`RoutePlan` entries describing
the available install paths. Each route declares prerequisites,
contraindications, and a risk level so the wizard's Step 2 can
highlight the recommended path without hiding the alternatives.

The route taxonomy mirrors what the planner / executor in
:mod:`dcent_toolbox.core.installer` accepts; we don't invent new
route keys here.

Reference the project docs routes (mirrored verbatim — do not paraphrase):

* am1-s9 stock Bitmain  → ``stock-s9-two-reboot`` via BraiinsOS bridge
* am1-s9 VNish-on-stock → ``stock-s9-two-reboot`` (NAND layout matches)
* am1-s9 VNish-on-BraiinsOS → UBI rootfs replace + overlay cleanup
* am1-s9 BraiinsOS      → UBI rootfs replace (safest)
* am1-s9 DCENT_OS       → A/B sysupgrade
* am2 family            → A/B sysupgrade (DCENT_OS) or BraiinsOS bridge
* am3-aml family        → CANONICAL control-board-replacement to am3-bb
                          (salvage-tier); LAB rootfs-window route gated
                          on artifact_state=restore_verified + root SSH
                          + supported planner outcome + uImage ≤40 MiB
* am3-bb-s19jpro        → physical SD-first boot; NAND install disabled
                          until SD recovery + backup + restore proof
* cv1835 family         → no install route; offline-analysis artifacts only

The lab unit (203.0.113.78) evidence-gap warning is surfaced by the
wizard's Step 4 (confirmation), not by the classifier — the
classifier is target-agnostic except for the per-route prerequisites.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Literal, Optional, Sequence

from dcent_toolbox.core.amlogic_install_cards import MODEL_INSTALL_CARDS


RiskLevel = Literal["safe", "lab", "salvage"]


@dataclass(frozen=True)
class RouteContext:
    """Inputs to the route classifier.

    Every field is optional because the wizard often runs before full
    fingerprinting completes. Missing data downgrades a route from
    ``recommended=True`` to ``recommended=False`` rather than dropping
    it — the operator still sees the option, just with explicit
    prerequisites still pending.
    """

    firmware_type: str = ""  # "stock" | "braiinsos" | "vnish" | "dcentos" | "luxos" | ""
    family: str = ""  # see catalog.KNOWN_FAMILIES
    asic: str = ""  # "bm1387" | "bm1362" | "bm1398" | ...
    hashboard_sku: str = ""  # "BHB42601" | "BHB42801" | ...
    control_board: str = ""  # "zynq-7007s" | "amlogic-a113d" | "cv1835" | "am335x-bb"
    host: str = ""  # IP or hostname; used by Step 4 lab unit gate
    has_root_ssh: bool = False
    artifact_state: str = ""  # "" | "raw" | "verified" | "restore_verified"
    package_family: str = ""  # the chosen artifact's family (for match check)


@dataclass(frozen=True)
class RoutePlan:
    """One install route plus its operator-facing metadata."""

    route_key: str  # planner vocabulary
    family: str  # the family this route targets
    label: str  # human-readable line
    risk: RiskLevel
    prerequisites: tuple[str, ...] = field(default_factory=tuple)
    contraindications: tuple[str, ...] = field(default_factory=tuple)
    recommended: bool = False
    install_args: dict = field(default_factory=dict)
    # The authoritative executor `route_id` this wizard route resolves to.
    # The wizard's `route_key` is its own operator-facing UX vocabulary
    # and is intentionally distinct from the executor/planner `route_id`
    # taxonomy in
    # :func:`dcent_toolbox.core.installer.iter_install_support_facts`.
    # `executor_route_id` is the binding contract between the two: it
    # MUST be a `route_id` that the planner actually knows about, so the
    # wizard can never offer (recommend) a route whose executor lane
    # doesn't exist. A `drift-guard` test (`test_install_routes.py`)
    # fails if any non-empty `executor_route_id` emitted here is absent
    # from `iter_install_support_facts()`.
    #
    # Empty string means "no single authoritative executor lane" — used
    # for routes that are NOT a planner-executable install (e.g. the
    # AMLCtrl control-board *hardware swap*, or an am1-s9 DCENT_OS A/B
    # refresh that has no shipped support fact yet). Such routes must
    # never be auto-`recommended` unless the planner resolves them at
    # plan-time; the drift-guard additionally asserts that every
    # `recommended=True` route carries a non-empty, valid
    # `executor_route_id`.
    executor_route_id: str = ""
    # Operator-facing explanation of why this route was emitted (or
    # skipped) for the given context. The
    # `dcent install --list-routes --explain <ip>` flow renders this
    # alongside the route to help operators see why each route did or
    # didn't fit a target. Set by `classify_routes` post-emission so the
    # per-family `_routes_*` helpers stay focused on classification.
    match_reason: str = ""
    # Hydrated from the authoritative executor registry by classify_routes.
    # These fields prevent the TUI from conflating an executable experimental
    # writer with a blank-method evidence signpost.
    install_availability: str = "unavailable"
    install_maturity: str = "not_applicable"


def replace_route_plan(plan: "RoutePlan", **overrides) -> "RoutePlan":
    """Frozen-dataclass-safe replacement helper.

    Wraps ``dataclasses.replace`` so callers that need to tag an
    already-built plan with a ``match_reason`` (or amend any other
    field) don't have to import ``dataclasses`` at every call site.
    """
    import dataclasses

    return dataclasses.replace(plan, **overrides)


# ---------------------------------------------------------------------------
# Per-family route catalogs
#
# Each routes function returns the ordered list of viable RoutePlans
# for the given context. The first one with recommended=True is the
# auto-pick.
# ---------------------------------------------------------------------------


def _routes_am1_s9(ctx: RouteContext) -> list[RoutePlan]:
    fw = (ctx.firmware_type or "").lower()
    out: list[RoutePlan] = []

    # Distinct VNish underlays must be matched BEFORE the bare "vnish"
    # branch, otherwise the (always-true) guard at the stock/vnish-on-
    # stock branch would swallow vnish-on-braiinsos.
    if fw in {"vnish-on-braiinsos", "vnish_braiinsos"}:
        out.append(
            RoutePlan(
                route_key="am1-vnish-on-braiinsos-cleanup",
                family="am1-s9",
                label="VNish-on-BraiinsOS → DCENT_OS (UBI replace + overlay cleanup)",
                risk="safe",
                prerequisites=(
                    "Root SSH access",
                    "VNish overlay artifacts will be removed",
                ),
                recommended=True,
                install_args={"source": "vnish"},
                executor_route_id="vnish-am1-s9-ubi_replace",
            )
        )
        return out

    if fw in {"vnish-on-stock", "vnish_stock"}:
        out.append(
            RoutePlan(
                route_key="stock-s9-two-reboot",
                family="am1-s9",
                label="VNish-on-stock → BraiinsOS bridge → DCENT_OS",
                risk="safe",
                prerequisites=(
                    "BraiinsOS SSH package available (bundled)",
                    "Network reachable; SSH on stock Bitmain still open",
                ),
                contraindications=("Two reboots required — total install takes 5-10 min",),
                recommended=True,
                install_args={"source": "auto"},
                # VNish-on-stock reuses the stock 3-partition two-reboot
                # adapter (NAND layout identical to stock Bitmain).
                executor_route_id="vnish-am1-s9-stock_phase1",
            )
        )
        return out

    if fw == "stock":
        # Stock Bitmain S9 — NAND layout uses BraiinsOS bridge.
        out.append(
            RoutePlan(
                route_key="stock-s9-two-reboot",
                family="am1-s9",
                label="Stock Bitmain → BraiinsOS bridge → DCENT_OS (two reboots)",
                risk="safe",
                prerequisites=(
                    "BraiinsOS SSH package available (bundled)",
                    "Network reachable; SSH on stock Bitmain still open",
                ),
                contraindications=("Two reboots required — total install takes 5-10 min",),
                recommended=True,
                install_args={"source": "auto"},
                executor_route_id="stock-am1-s9-stock_phase1",
            )
        )
        return out

    if fw == "vnish":
        # Bare "vnish" — detector could not disambiguate stock-vs-
        # BraiinsOS underlay. Both routes are technically possible but
        # neither is safe to auto-pick; surface them as a non-
        # recommended menu with the disambiguation contraindication.
        ambiguous = (
            "ambiguous VNish underlay — verify via fingerprint before "
            "proceeding (stock vs BraiinsOS NAND layouts differ)"
        )
        out.append(
            RoutePlan(
                route_key="stock-s9-two-reboot",
                family="am1-s9",
                label="VNish (assume stock underlay) → BraiinsOS → DCENT_OS",
                risk="safe",
                prerequisites=(
                    "BraiinsOS SSH package available (bundled)",
                    "Network reachable; SSH still open",
                ),
                contraindications=(ambiguous,),
                recommended=False,
                install_args={"source": "auto"},
                executor_route_id="vnish-am1-s9-stock_phase1",
            )
        )
        out.append(
            RoutePlan(
                route_key="am1-vnish-on-braiinsos-cleanup",
                family="am1-s9",
                label="VNish (assume BraiinsOS underlay) → UBI replace + cleanup",
                risk="safe",
                prerequisites=(
                    "Root SSH access",
                    "VNish overlay artifacts will be removed",
                ),
                contraindications=(ambiguous,),
                recommended=False,
                install_args={"source": "vnish"},
                executor_route_id="vnish-am1-s9-ubi_replace",
            )
        )
        return out

    if fw == "braiinsos":
        out.append(
            RoutePlan(
                route_key="am1-braiinsos-ubi-replace",
                family="am1-s9",
                label="BraiinsOS → DCENT_OS via UBI rootfs replace (safest)",
                risk="safe",
                prerequisites=(
                    "Root SSH access to BraiinsOS",
                    "Inactive UBI slot has matching volume layout",
                ),
                recommended=True,
                install_args={"source": "braiinsos"},
                executor_route_id="braiinsos-am1-s9-ubi_replace",
            )
        )
        return out

    if fw == "dcentos":
        out.append(
            RoutePlan(
                route_key="am1-dcentos-ab-sysupgrade",
                family="am1-s9",
                label="DCENT_OS → DCENT_OS via A/B slot swap (in-place)",
                risk="safe",
                prerequisites=(
                    "Inactive slot reachable",
                    "Manifest verified (Ed25519 signature)",
                ),
                # INST-5: there is no shipped am1-s9 DCENT_OS→DCENT_OS support
                # fact in iter_install_support_facts() yet, so this route
                # carries NO authoritative executor_route_id — it is a
                # planner-resolved-at-plan-time route (the wizard's plan step
                # runs the executor, which will surface evidence-gap if no
                # lane materialises). It is intentionally listed in
                # PLANNER_RESOLVED_ROUTE_KEYS below so the drift-guard test
                # treats the empty id as an *acknowledged* gap rather than a
                # silent one. Do not auto-recommend it until a real executor
                # lane exists.
                recommended=False,
                install_args={"source": "dcentos"},
                executor_route_id="",
            )
        )
        return out

    # Unknown firmware — show the safest fallback as a non-recommendation.
    out.append(
        RoutePlan(
            route_key="stock-s9-two-reboot",
            family="am1-s9",
            label="Auto-detect S9 firmware then bridge to DCENT_OS",
            risk="safe",
            prerequisites=("SSH reachable", "Firmware fingerprint not yet known"),
            recommended=False,
            install_args={"source": "auto"},
            executor_route_id="stock-am1-s9-stock_phase1",
        )
    )
    return out


# INST-5: the wizard's am2 family names map to the executor's canonical
# board_target — `am2-s19jpro` carries the disambiguating `-zynq` suffix
# at the planner level (it disambiguates from am3-bb-s19jpro / amlogic).
_AM2_FAMILY_TO_TARGET = {
    "am2-s17": "am2-s17",
    "am2-s17p": "am2-s17",
    "am2-s19": "am2-s19",
    "am2-s19pro": "am2-s19pro",
    "am2-s19jpro": "am2-s19jpro-zynq",
}


def _am2_runtime_route_id(family: str, source: str) -> str:
    """Authoritative executor route_id for an am2 runtime lane.

    The only test-backed am2 install lanes are runtime-only
    (`<source>-<target>-runtime`). DCENT_OS-source runtime exists only
    for am2-s19jpro-zynq; braiinsos-source runtime exists for all three
    targets. Anything else returns "" so the drift-guard forbids
    auto-recommending it.
    """
    target = _AM2_FAMILY_TO_TARGET.get(family, "")
    if not target or target == "am2-s17":
        return ""
    if source == "dcentos":
        return "dcentos-am2-s19jpro-zynq-runtime" if target == "am2-s19jpro-zynq" else ""
    # stock / vnish / auto all bridge to BraiinsOS first, landing on the
    # braiinsos-source runtime fact for the resolved target.
    return f"braiinsos-{target}-runtime"


def _am2_persistent_lab_route_id(family: str, source: str) -> str:
    target = _AM2_FAMILY_TO_TARGET.get(family, "")
    if target not in {"am2-s19pro", "am2-s19jpro-zynq"}:
        return ""
    if source not in {"braiinsos", "dcentos"}:
        return ""
    lab_target = "am2-s19pro-zynq" if target == "am2-s19pro" else target
    return f"{source}-{lab_target}-persistent-lab"


def _executor_route_outcome(route_id: str) -> str:
    """Resolve wizard availability from the authoritative route registry."""
    from dcent_toolbox.core.route_registry import find_route_by_id

    route = find_route_by_id(route_id)
    return route.planner_outcome if route is not None else "missing"


def _am2_persistent_lab_plan(ctx: RouteContext, family: str, source: str) -> RoutePlan | None:
    rid = _am2_persistent_lab_route_id(family, source)
    if not rid:
        return None
    planner_outcome = _executor_route_outcome(rid)
    historical_gates_ready = ctx.has_root_ssh and ctx.artifact_state == "restore_verified"
    ready = historical_gates_ready and planner_outcome == "supported"
    closure_gap = planner_outcome != "supported"
    return RoutePlan(
        route_key="am2-persistent-lab",
        family=family,
        label=(f"{source} -> DCENT_OS persistent A/B candidate (planner={planner_outcome})"),
        risk="lab",
        prerequisites=(
            f"root SSH access ({'present' if ctx.has_root_ssh else 'MISSING'})",
            f"artifact_state=restore_verified ({'OK' if ctx.artifact_state == 'restore_verified' else 'PENDING'})",
            f"planner_outcome=supported ({'OK' if not closure_gap else planner_outcome})",
            "Operator-signed package and board-specific recovery media prepared",
            "Persistent-lab opt-in flags accepted at execution time",
        ),
        contraindications=(
            "LAB ONLY - not a public fleet install route until signed artifact, rollback, and first-boot manageability gates close",
        )
        + (
            (
                "No executable first-install capsule/runtime closure exists for this source; the backend refuses before upload or write",
            )
            if closure_gap
            else ()
        ),
        recommended=ready,
        install_args={"source": source, "artifact_dir": ""},
        executor_route_id=rid,
    )


def _routes_am2(ctx: RouteContext, family: str) -> list[RoutePlan]:
    fw = (ctx.firmware_type or "").lower()
    out: list[RoutePlan] = []
    runtime_note = (
        "Runtime-only: stages DCENT_OS validation to /tmp and does NOT "
        "persistently install; the unit returns to its current firmware on reboot."
    )

    # The exact S17 donor now authorizes a host-built package-only artifact,
    # not execution on a miner.  The former S17 SSH runtime fact was scoped
    # through the S17 Pro BoardDesc and is intentionally gone.  Retain only
    # the stock-source evidence signpost; S17 Pro has no install route.
    if family == "am2-s17p":
        return []
    if family == "am2-s17":
        if fw != "stock":
            return []
        return [
            RoutePlan(
                route_key="stock-am2-s17-evidence-gap",
                family=family,
                label="Stock S17 AM2 evidence-gap signpost (no execution path)",
                risk="lab",
                prerequisites=(
                    "Exact held recovery analysis is available without device contact",
                    "Live runtime, cold-boot, rollback, and mining proof remain missing",
                ),
                contraindications=(
                    "Evidence-gap only - the package-only S17 artifact grants no SSH, update, or install authority",
                ),
                recommended=False,
                install_args={"source": "stock"},
                executor_route_id="stock-am2-s17-evidence-gap",
            )
        ]

    if family == "am2-s19":
        return [
            RoutePlan(
                route_key="stock-am2-s19-evidence-gap",
                family=family,
                label="Plain S19 AM2 evidence-gap signpost (no write path)",
                risk="lab",
                prerequisites=(
                    "Dedicated base-S19 bench evidence is missing",
                    "Exact model, SoC, HWID, /proc/mtd, cold boot, mining, and rollback proof required",
                ),
                contraindications=(
                    "Evidence-gap only - do not infer support from S19 Pro or S19j Pro",
                ),
                recommended=False,
                install_args={"source": "stock"},
                executor_route_id="stock-am2-s19-evidence-gap",
            )
        ]

    if fw == "dcentos":
        rid = _am2_runtime_route_id(family, "dcentos")
        out.append(
            RoutePlan(
                route_key="am2-sysupgrade-ab",
                family=family,
                label="DCENT_OS → DCENT_OS runtime validation (/tmp, non-persistent)",
                risk="safe",
                prerequisites=(
                    "Runtime binary/config available",
                    "Persistent AM2 beta route remains separately gated",
                ),
                contraindications=(runtime_note,),
                # INST-5: a DCENT_OS-source runtime fact exists only for
                # am2-s19jpro-zynq (`dcentos-am2-s19jpro-zynq-runtime`); for
                # am2-s17 / am2-s19pro there is no dcentos-source fact yet, so
                # `rid` is "" and this is a planner-resolved-at-plan-time
                # route (acknowledged in PLANNER_RESOLVED_ROUTE_KEYS). It is
                # recommended only when a real executor lane exists.
                recommended=bool(rid),
                install_args={"source": "dcentos"},
                executor_route_id=rid,
            )
        )
        lab = _am2_persistent_lab_plan(ctx, family, "dcentos")
        if lab is not None:
            out.append(lab)
        return out

    if fw in {"braiinsos", "stock", "vnish"}:
        rid = _am2_runtime_route_id(family, fw)
        out.append(
            RoutePlan(
                route_key="am2-braiins-bridge",
                family=family,
                label=(
                    f"{fw or 'auto'} → BraiinsOS bridge → "
                    "DCENT_OS runtime validation (/tmp, non-persistent)"
                ),
                risk="safe",
                prerequisites=(
                    "Root SSH to source firmware",
                    "Runtime binary/config available",
                ),
                contraindications=(runtime_note,),
                # Always a known braiinsos-source runtime lane for the three
                # canonical am2 targets — recommendation behaviour unchanged.
                recommended=True,
                install_args={"source": fw if fw in {"braiinsos", "vnish"} else "auto"},
                executor_route_id=rid,
            )
        )
        if fw == "braiinsos":
            lab = _am2_persistent_lab_plan(ctx, family, "braiinsos")
            if lab is not None:
                out.append(lab)
        return out

    # Unknown — fall back to auto bridge.
    out.append(
        RoutePlan(
            route_key="am2-braiins-bridge",
            family=family,
            label="Auto-detect → bridge → DCENT_OS runtime validation (/tmp, non-persistent)",
            risk="safe",
            prerequisites=("Firmware fingerprint not yet known",),
            contraindications=(runtime_note,),
            recommended=False,
            install_args={"source": "auto"},
            executor_route_id=_am2_runtime_route_id(family, "auto"),
        )
    )
    return out


def _amlogic_rootfs_window_route_id(family: str) -> str:
    route_ids = {
        "am3-aml-s19kpro": "amlogic-s19k-stock-rootfs_window_lab",
        "am3-aml-s21": "amlogic-s21-stock-rootfs_window_lab",
        "am3-aml-s21pro": "amlogic-s21pro-stock-rootfs_window_lab",
    }
    return route_ids.get((family or "").lower(), "")


def _routes_am3_aml(ctx: RouteContext, family: str) -> list[RoutePlan]:
    """Amlogic A113D carve-out — control-board-replacement OR rootfs-window
    lab route. NEVER any other path.

    Rootfs-window does NOT apply on AMLCtrl in production. The canonical
    install path is control-board-replacement to am3-bb (salvage-tier
    $120-160 BOM, NOT default fleet migration). The rootfs-window LAB
    route only exists for restore-verified lab artifacts and is fenced
    behind artifact_state + root SSH + supported planner outcome +
    uImage rootfs ≤40 MiB.
    """
    out: list[RoutePlan] = []

    card = MODEL_INSTALL_CARDS.get(family)
    if card is not None:
        # Local artifact tooling is usable; it does not supply a target writer.
        # Never bind Classic/A126/Plus120 to the six-MTD S19k mtd5 transaction.
        return [RoutePlan(
            route_key=f"{card.target}-install-preparation",
            family=family,
            label=f"{card.label}: local image and loader preparation",
            risk="lab",
            prerequisites=(card.factory_identity, card.storage, card.preparation),
            contraindications=(card.remaining, 'Local preparation does not install or boot a miner.'),
            recommended=False,
            install_args={"evidence_only": True},
            executor_route_id="",
        )]

    # Salvage-tier canonical (always shown).
    out.append(
        RoutePlan(
            route_key="am3-control-board-replacement",
            family="am3-bb-s19jpro",
            label=(
                "Amlogic carrier → AM335x BeagleBone-class carrier swap "
                "(SALVAGE-TIER, $120-160 BOM)"
            ),
            risk="salvage",
            prerequisites=(
                "Operator must opt-in: this is hardware swap, not flash",
                "Recovered miner targets BOM payback at ~$700-900 in ROI",
            ),
            contraindications=(
                "Hardware modification — NOT a default fleet migration path",
                "Stage1 NAND install on am3-bb still DISABLED until live "
                "/proc/mtd evidence is captured",
            ),
            recommended=False,
            install_args={"runtime_only": True},
            # A physical control-board swap is NOT a planner-executable
            # install lane — there is no support fact for it (the operator
            # changes hardware, then installs onto the new am3-bb carrier via
            # a separate flow). No authoritative executor_route_id.
            executor_route_id="",
        )
    )

    package_only = {
        "am3-aml-s19xp": (
            "S19 XP",
            "stock-amlogic-s19xp-evidence-gap",
            "Same-unit deployed hashboard and PIC/PSU identity",
        ),
        "am3-aml-s19jxp": (
            "S19j XP",
            "stock-amlogic-s19jxp-evidence-gap",
            "Same-unit BHB56804 deployment and PIC/PSU identity",
        ),
        "am3-aml-s21xp": (
            "S21 XP",
            "stock-amlogic-s21xp-evidence-gap",
            "Exact ttyS3/ttyS2/ttyS1 chain and production PIC protocol",
        ),
        "am3-aml-t21": (
            "T21",
            "amlogic-t21-stock-evidence-gap",
            "Controller-specific /proc/mtd and U-Boot environment evidence",
        ),
    }
    if family in package_only:
        model, route_key, identity_prerequisite = package_only[family]
        out.append(
            RoutePlan(
                route_key=route_key,
                family=family,
                label=(
                    f"{model} controller/topology reconstruction required before any "
                    "persistent install"
                ),
                risk="lab",
                prerequisites=(
                    identity_prerequisite,
                    f"Direct {model} storage identity and write/readback proof",
                    "Boot and rollback witness for the exact controller variant",
                ),
                contraindications=(
                    f"No {model} persistent-write geometry is admitted",
                    "The retained tar recipe is a non-installable package-format artifact",
                ),
                recommended=False,
                install_args={"evidence_only": True},
                executor_route_id="",
            )
        )
        return out

    # Lab rootfs-window route — gated.
    if family == "am3-aml-s19kpro":
        out.append(
            RoutePlan(
                route_key="amlogic-s19k-persistent-evidence-gap",
                family=family,
                label="S19k Pro persistent install remains fail-closed",
                risk="lab",
                prerequisites=(
                    "Full six-MTD verified backup and stock-restoration proof",
                    "Weak-ECC-safe NAND transaction and power-loss recovery proof",
                    "Firmware CLEAR_FOR_FLASH and ota-storage authority",
                ),
                contraindications=(
                    "The firmware installer deliberately keeps CLEAR_FOR_FLASH=false",
                    "The experimental sysupgrade artifact is not persistent-write authority",
                ),
                recommended=False,
                install_args={"evidence_only": True},
                executor_route_id="",
            )
        )
        return out

    lab_prereqs_met = ctx.has_root_ssh and ctx.artifact_state == "restore_verified"
    lab_prereqs = (
        f"root SSH access ({'present' if ctx.has_root_ssh else 'MISSING'})",
        f"artifact_state=restore_verified "
        f"({'OK' if ctx.artifact_state == 'restore_verified' else 'PENDING'})",
        "Supported planner outcome (verified at Plan step)",
        "uImage rootfs ≤ 40 MiB (Amlogic window 0x02800000)",
        "Package product family matches stock Amlogic",
    )
    lab_contras = (
        "LAB ONLY — not a fleet migration path",
        "No post-reboot management reachability proof",
    )
    if ctx.host == "203.0.113.78":
        lab_contras = lab_contras + (
            "lab unit is flagged as evidence-gap target in the project docs — "
            "operator must explicitly authorise (double-Y gate)",
        )

    route_id = _amlogic_rootfs_window_route_id(family)
    if not route_id:
        return out
    out.append(
        RoutePlan(
            route_key=route_id,
            family=family,
            label="Stock Amlogic → DCENT_OS via 40 MiB rootfs-window (LAB)",
            risk="lab",
            prerequisites=lab_prereqs,
            contraindications=lab_contras,
            recommended=lab_prereqs_met,
            install_args={
                "source": "stock",
                "artifact_dir": "",  # filled by wizard from package picker
            },
            executor_route_id=route_id,
        )
    )
    return out


def _routes_am3_bb(ctx: RouteContext) -> list[RoutePlan]:
    fw = (ctx.firmware_type or "").lower()
    out: list[RoutePlan] = []

    if fw in {"luxos", ""}:
        out.append(
            RoutePlan(
                route_key="luxos-am3-bb-uninstall-then-stock-sd_first_boot",
                family="am3-bb-s19jpro",
                label="LuxOS AM335x BB → stock restore → DCENT_OS physical SD-first boot",
                risk="lab",
                prerequisites=(
                    f"Root SSH to LuxOS ({'present' if ctx.has_root_ssh else 'MISSING'})",
                    "LuxOS /uninstall.sh available through dcent install --revert-to-stock",
                    "DCENT_OS am3-bb-s19jpro payload validates with dcent sdcard am3-bb-validate",
                    "Verified S19j Pro BB AM335x boot artifacts: MLO, u-boot.img, uImage, DTB",
                    "Physical SD media and SD-boot override on the bench",
                ),
                contraindications=(
                    "No NAND write in this route",
                    "Current payload tar is not bootable until boot artifacts are added",
                ),
                recommended=(fw == "luxos" and ctx.has_root_ssh),
                install_args={"revert_to_stock": True, "physical_sd_required": True},
                executor_route_id="luxos-am3-bb-uninstall-then-stock-sd_first_boot",
            )
        )

    if fw in {"stock", "stock_bitmain", "bitmain", ""}:
        out.append(
            RoutePlan(
                route_key="stock-am3-bb-sd_first_boot",
                family="am3-bb-s19jpro",
                label="Stock AM335x BB → DCENT_OS physical SD-first boot",
                risk="lab",
                prerequisites=(
                    "DCENT_OS am3-bb-s19jpro payload validates with dcent sdcard am3-bb-validate",
                    "Verified S19j Pro BB AM335x boot artifacts: MLO, u-boot.img, uImage, DTB",
                    "Physical SD media and SD-boot override on the bench",
                ),
                contraindications=(
                    "No NAND write in this route",
                    "Current payload tar is not bootable until boot artifacts are added",
                ),
                recommended=(fw in {"stock", "stock_bitmain", "bitmain"}),
                install_args={"physical_sd_required": True},
                executor_route_id="stock-am3-bb-sd_first_boot",
            )
        )

    if not out:
        out.append(
            RoutePlan(
                route_key="stock-am3-bb-sd_first_boot",
                family="am3-bb-s19jpro",
                label="AM335x BB carrier → DCENT_OS physical SD-first boot",
                risk="lab",
                prerequisites=(
                    "Confirm source firmware first",
                    "Validated am3-bb-s19jpro SD payload",
                    "Verified S19j Pro BB AM335x boot artifacts",
                ),
                contraindications=("No NAND write in this route",),
                recommended=False,
                install_args={"physical_sd_required": True},
                executor_route_id="stock-am3-bb-sd_first_boot",
            )
        )
    return out


# ---------------------------------------------------------------------------
# Public entrypoint
# ---------------------------------------------------------------------------


def _summarise_match_reason(ctx: RouteContext, plan: RoutePlan) -> str:
    """Build a per-route explanation tying ctx → recommended/risk.

    Format: ``matched: firmware=… + family=… [+ flags]`` for recommended
    plans, ``offered: firmware=… + family=… (not recommended; <reason>)``
    for non-recommended plans. Avoids parroting `route_key`; that is
    already in the column.
    """
    fw = ctx.firmware_type or "unknown"
    family = ctx.family or "unknown"
    flags: list[str] = []
    if ctx.has_root_ssh:
        flags.append("root-ssh")
    if ctx.artifact_state:
        flags.append(f"artifact={ctx.artifact_state}")
    if ctx.host:
        flags.append(f"host={ctx.host}")
    suffix = (" + " + " + ".join(flags)) if flags else ""

    if plan.recommended:
        return f"matched: firmware={fw} + family={family}{suffix}"

    # Pull the first contraindication for the "why-not" hint when present
    # — for example LAB routes will say "PENDING" when artifact_state is
    # missing.
    why_not = ""
    if plan.contraindications:
        why_not = f"; {plan.contraindications[0]}"
    elif plan.risk == "lab":
        why_not = "; lab-only route, prerequisites pending"
    elif plan.risk == "salvage":
        why_not = "; salvage-tier — operator must opt-in"

    return f"offered: firmware={fw} + family={family}{suffix} (not recommended{why_not})"


def classify_routes(ctx: RouteContext) -> list[RoutePlan]:
    """Return the available routes for ``ctx``, recommended first.

    Empty list means we cannot determine any route — typically because
    the family is unknown. The wizard treats that as a hard stop with
    a "missing fingerprint data, run `dcent detect <ip>` first" message
    (or, when the target fingerprints as a Bitaxe/ESP, an ESP-rail
    redirect).

    Every emitted ``RoutePlan`` is tagged with a ``match_reason`` string
    so ``dcent install --list-routes --explain <ip>`` can surface why
    each route did or didn't fit the target.
    """
    family = (ctx.family or "").strip().lower()
    exact_cards = {card.target: name for name, card in MODEL_INSTALL_CARDS.items()}
    family = exact_cards.get(family, family)
    if family == "am1-s9":
        plans = _routes_am1_s9(ctx)
    elif family in {"am2-s17", "am2-s17p", "am2-s19", "am2-s19pro", "am2-s19jpro"}:
        plans = _routes_am2(ctx, family)
    elif family in {
        "am3-aml-s19jpro",
        "am3-aml-s19jproa",
        "am3-aml-s19jproplus",
        "am3-aml-s19jxp",
        "am3-aml-s19xp",
        "am3-aml-s19kpro",
        "am3-aml-s21",
        "am3-aml-s21pro",
        "am3-aml-s21xp",
        "am3-aml-t21",
    }:
        plans = _routes_am3_aml(ctx, family)
    elif family == "am3-bb-s19jpro":
        plans = _routes_am3_bb(ctx)
    elif family.startswith("cv1835-"):
        return []
    else:
        return []

    # Sort: recommended first, then by risk ladder (safe < lab < salvage),
    # then alphabetical for determinism.
    risk_rank = {"safe": 0, "lab": 1, "salvage": 2}
    plans.sort(
        key=lambda p: (
            0 if p.recommended else 1,
            risk_rank.get(p.risk, 99),
            p.route_key,
        )
    )
    # Tag every emitted plan with a match_reason so callers (especially
    # the --list-routes --explain renderer) have a single string to
    # display alongside the route_key.
    from dcent_toolbox.core.route_registry import find_route_by_id

    hydrated: list[RoutePlan] = []
    for plan in plans:
        route = find_route_by_id(plan.executor_route_id) if plan.executor_route_id else None
        hydrated.append(replace_route_plan(
            plan,
            match_reason=_summarise_match_reason(ctx, plan),
            install_availability=(
                route.install_availability if route is not None else "unavailable"
            ),
            install_maturity=(
                route.install_maturity if route is not None else "not_applicable"
            ),
        ))
    plans = hydrated
    return plans


# ---------------------------------------------------------------------------
# INST-5 — authoritative-route_id binding + drift guard
# ---------------------------------------------------------------------------

# Wizard route_keys that intentionally carry an EMPTY `executor_route_id`
# because they have no single shipped support fact and are resolved by the
# planner at the wizard's plan step (which will honestly surface
# evidence-gap if no lane materialises). These are *acknowledged* gaps —
# the drift-guard test asserts that the ONLY route_keys allowed to emit an
# empty executor_route_id are the ones in this set, so a new route can
# never silently ship without either a real executor lane or an explicit
# entry here.
#
#   * am1-dcentos-ab-sysupgrade   — no am1-s9 DCENT_OS→DCENT_OS support
#                                   fact yet (installer-owned gap).
#   * am2-sysupgrade-ab           — DCENT_OS-source runtime fact exists
#                                   only for am2-s19jpro-zynq; am2-s17 /
#                                   am2-s19pro DCENT_OS units resolve at
#                                   plan time.
#   * am3-control-board-replacement — physical hardware swap, not a
#                                   planner-executable install lane.
PLANNER_RESOLVED_ROUTE_KEYS: frozenset[str] = frozenset(
    {
        "am1-dcentos-ab-sysupgrade",
        "am2-sysupgrade-ab",
        "am3-control-board-replacement",
        "amlogic-s19k-persistent-evidence-gap",
        "am3-s19jpro-aml-install-preparation",
        "am3-s19jproa-install-preparation",
        "am3-s19jproplus-install-preparation",
        "am3-s19xp-install-preparation",
        "am3-s19jxp-install-preparation",
    }
)


def authoritative_executor_route_ids() -> frozenset[str]:
    """Return the set of executor `route_id`s the planner actually knows.

    Sourced verbatim from
    :func:`dcent_toolbox.core.installer.iter_install_support_facts` — the
    single authoritative truth for which install lanes exist. The wizard's
    ``RoutePlan.executor_route_id`` must always be a member of this set
    (or empty). Import is local so this UI module stays importable even
    in stripped-down environments where the core installer isn't present
    (the guard degrades to an empty set rather than raising).
    """
    try:
        from ...core.installer import iter_install_support_facts
    except Exception:  # noqa: BLE001 — UI module must never hard-fail on import
        return frozenset()
    return frozenset(f.route_id for f in iter_install_support_facts())


def route_id_drift(plans: Iterable[RoutePlan]) -> list[RoutePlan]:
    """Return any plans whose non-empty `executor_route_id` is unknown.

    A non-empty drift list means the wizard is offering a route the
    executor would reject (no matching support fact) — the exact INST-5
    hazard. An empty `executor_route_id` is allowed (it means the route
    has no single authoritative lane and must not be auto-recommended;
    that invariant is enforced separately by the drift-guard test).
    """
    known = authoritative_executor_route_ids()
    if not known:
        # Core installer unavailable — cannot validate; treat as no drift
        # so the UI keeps working. (The test imports the real core, so the
        # CI drift-guard still runs against the authoritative set.)
        return []
    return [p for p in plans if p.executor_route_id and p.executor_route_id not in known]


__all__ = [
    "RoutePlan",
    "RiskLevel",
    "RouteContext",
    "classify_routes",
    "replace_route_plan",
    "authoritative_executor_route_ids",
    "route_id_drift",
    "PLANNER_RESOLVED_ROUTE_KEYS",
]
