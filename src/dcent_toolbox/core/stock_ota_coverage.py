# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Per-model stock→DCENT_OS OTA install coverage for Antminer S9→S21.

North Star question this module answers honestly, for every Antminer model
and control board the readiness roster knows: **"a customer is running
Bitmain stock firmware — can DCENT_Toolbox install DCENT_OS over the
network today, and if not, which single named piece is missing?"**

Design contract:

* **Derived, not asserted.** Every row is computed from the flash-readiness
  roster, the install-route registry, and the bundled hardware-enablement
  matrix. No hand-maintained verdicts that can drift.
* **Offline and plan-only.** No miner contact; every ``plan_command`` is a
  plan/dry-run form; nothing here authorizes execution.
* **Honest classes.** ``ota_executable`` is reserved for lanes whose writer
  route is planner-``supported`` from a stock source *and* stock access is
  normally obtainable (am1 S9 today). A network writer that exists but
  needs an unlock first is ``ota_after_unlock_lab`` — never "executable".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from dcent_toolbox.core.board_install_advisor import (
    FAMILY_AML,
    FAMILY_BB,
    FAMILY_CV,
    FAMILY_XIL,
)
from dcent_toolbox.core.dcentos_install_matrix import (
    HardwareEnablementRow,
    load_enablement_matrix,
)
from dcent_toolbox.core.flash_readiness import (
    S19_AMLOGIC_MANAGEMENT_MODELS,
    S19_CLASSIC_MANAGEMENT_TARGET,
    S19_PRO_AMLOGIC_MANAGEMENT_TARGET,
    FlashReadinessRow,
    SDCARD_STATE_NATIVE_MODEL_QUALIFIED,
    build_flash_readiness,
)
from dcent_toolbox.core.route_registry import RouteInfo, list_routes
from dcent_toolbox.core.s23_hydro_model_media import S19J_PRO_NOPIC_MODELS


OTA_SCHEMA_VERSION = 1

# read-only board_family (flash readiness / facts vocabulary) → advisor family
_ROW_FAMILY_TO_ADVISOR = {
    "am1": FAMILY_XIL,
    "am2": FAMILY_XIL,
    "am3-bb": FAMILY_BB,
    "amlogic": FAMILY_AML,
    "cv1835": FAMILY_CV,
}

# flash-readiness board_target → hardware-enablement matrix board_target.
# Only targets whose vocabularies differ need an entry; the consistency
# test refuses unmapped non-identical joins so this table cannot rot.
_S19J_PRO_NOPIC_QEMU_TARGETS = frozenset(profile.target for profile in S19J_PRO_NOPIC_MODELS)
_MATRIX_ALIASES: dict[str, str] = {
    "am1-s9": "am1-s9",
    "am2-s19jpro-zynq": "am2-s19j",
    "am2-s19pro": "am2-s19pro",
    "am2-s17p": "am2-s17p",
    "am3-bb": "am3-bb",
    "am3-bb-s19jpro": "am3-bb-s19jpro",
    **{target: target for target in S19_AMLOGIC_MANAGEMENT_MODELS
       if target not in (S19_PRO_AMLOGIC_MANAGEMENT_TARGET, S19_CLASSIC_MANAGEMENT_TARGET)
       and target not in _S19J_PRO_NOPIC_QEMU_TARGETS},
    "amlogic-s19j": "am3-s19jpro-aml",
    "amlogic-s19xp": "am3-s19xp",
    "amlogic-s19jxp": "am3-s19jxp",
    "amlogic-s19jproplus": "am3-s19jproplus",
    "amlogic-s19k": "am3-s19k",
    "amlogic-s21": "am3-s21",
    "amlogic-s21pro": "am3-s21pro",
    "amlogic-s21xp": "am3-s21xp",
    "amlogic-t21": "am3-t21",
    "cv1835-s19jpro": "cv1835-s19jpro",
}

# OTA coverage classes, ordered from best to worst.
OTA_EXECUTABLE = "ota_executable"
OTA_AFTER_UNLOCK_LAB = "ota_after_unlock_lab"
FIRST_INSTALL_CAPSULE_MISSING = "first_install_capsule_missing"
SD_FIRST_ONLY = "sd_first_only"
NATIVE_SD_ONLY = "native_sd_only"
NOT_SUPPORTED = "not_supported_policy_denied"
NO_BUILD_TARGET = "no_dcentos_build_target"
DCENT_DENIED_CV1835 = "dcent_denied_cv1835_swap_or_sd_downgrade"

_CLASS_ORDER = (
    OTA_EXECUTABLE,
    OTA_AFTER_UNLOCK_LAB,
    FIRST_INSTALL_CAPSULE_MISSING,
    SD_FIRST_ONLY,
    NATIVE_SD_ONLY,
    NOT_SUPPORTED,
    NO_BUILD_TARGET,
    DCENT_DENIED_CV1835,
)

_CLASS_LABELS = {
    OTA_EXECUTABLE: "OTA executable today (operator-gated capstone)",
    OTA_AFTER_UNLOCK_LAB: "Network writer ready (lab) — stock needs the unlock ladder first",
    FIRST_INSTALL_CAPSULE_MISSING: "Missing: authenticated first-install capsule + writer",
    SD_FIRST_ONLY: "SD-first only — NAND OTA lane typed, gated on cold-boot witness",
    NATIVE_SD_ONLY: "Signed native SD development path; stock OTA pending",
    NOT_SUPPORTED: (
        "Developer/Lab preview tier — not a public-beta OTA target "
        "(warn + --accept-risk where a writer and artifact exist)"
    ),
    NO_BUILD_TARGET: "No DCENT_OS build target for this SKU",
    DCENT_DENIED_CV1835: (
        "No DCENT_OS CV1835 build today — but the OTA-from-stock rail is "
        "NOT structurally impossible (challenge correction 2026-08-14: "
        "only the SD/boot rail is). Third parties install on CV stock "
        "through the userspace update rail; a DCENT lane is unbuilt, not "
        "impossible"
    ),
}

_CLASS_MISSING = {
    OTA_EXECUTABLE: (
        "Nothing code-side: publish the signed artifact at an immutable "
        "public HTTPS URL and run the witnessed live capstone "
        "(operator-gated)."
    ),
    OTA_AFTER_UNLOCK_LAB: (
        "Stock ships without root SSH. Run the unlock ladder first "
        "(pre-Mar-2024 stock: direct; locked Mar-2024..Aug-2025: USB-OTG "
        "downgrade or the third-party-published official-upgrade escape; "
        "post-Sept-2025 stock: third-party-published "
        "per-label unlock rail — FR-1.12/1.76/1.104 confirmed in the held "
        "RE corpus 2026-08-14; DCENT strategy modules are the engineering "
        "lane). "
        "Then take a restore-verified backup of the unit (dcent backup "
        "prepare-lab) and the OTA rail executes end-to-end (2026-08-15: "
        "`dcent ota update-fleet <ip> -f dcentos-sysupgrade-am3-<model>.tar "
        "--artifact-dir <restore_verified_dir>` — same guarded "
        "rootfs-window writer as `dcent install`, write + readback, NO "
        "auto-reboot); customer-graded OTA additionally needs live "
        "revert/restore proofs."
    ),
    FIRST_INSTALL_CAPSULE_MISSING: (
        "The authenticated, versioned first-install capsule and its writer "
        "for vendor/stock sources (typed evidence gap — the contract, "
        "offline inspector, and staged plan ship as `dcent "
        "am2-first-install`). The DCENT_OS self-update lane and the SD "
        "recovery image are the today-paths."
    ),
    SD_FIRST_ONLY: (
        "SD-first stays the policy lane: DCENT_OS has never cold-booted on "
        "BB metal and the enablement matrix keeps persistent_update_allowed"
        "=false. The NAND OTA lane is now TYPED (`dcent "
        "bb-nand-first-install` — contract, offline inspector, staged plan; "
        "industry-proven shape: ePIC writes the nvdata MTD window over the "
        "network with the mtd8 factory recovery preserved). The NAND "
        "writer stays blocked until the SD cold-boot witness, full backup "
        "+ restore proof, the signed capsule, and the policy flip land."
    ),
    NATIVE_SD_ONLY: (
        "Stock OTA needs an authenticated exact-board entry, writer and restore proof. "
        "An exact signed development SD image already supports local preparation and rollback."
    ),
    NOT_SUPPORTED: (
        "The hardware-enablement matrix has not promoted this target to the "
        "public beta (tier shown in install_tier_label). Operator policy "
        "2026-10-06: where a Toolbox writer route and an installable "
        "artifact exist, `dcent install` shows a risk warning and proceeds "
        "after `--accept-risk` (or a typed yes). Package-only targets whose "
        "producer marks the package non-installable (no storage geometry, "
        "rollback or recovery contract) still have nothing to write."
    ),
    NO_BUILD_TARGET: (
        "DCENT_OS has no build target or package for this SKU (no "
        "enablement-matrix row). Bringing it in is a firmware-project "
        "decision, not a toolbox gap."
    ),
    DCENT_DENIED_CV1835: (
        "DECOMPOSED 2026-08-14 (operator challenge; desk-proven on the "
        "held CV S19j Pro 20221226 stock rootfs): the SD/boot rail IS "
        "structurally impossible (BootROM eMMC-first; FIP guards the boot "
        "chain), but the OTA-from-stock rail is NOT — stock CV runs "
        "S67update-daemon (the /usr/sbin/daemons system()-listener "
        "family this toolbox already unlocks on BB tcp/22322) and the "
        "web upgrade.cgi hands update.bmu to daemonc with the "
        "verification key at etc/bitmain.pub, a FILESYSTEM file. VNish "
        "1.2.7 (build 2025-12-22) ships a CV S19j Pro installer whose "
        "bootos.sh runs ON the stock rootfs as a userspace overlay — "
        "stock kernel/boot chain untouched, so FIP is irrelevant to the "
        "install; ePIC's roster includes CVITek the same way; Bitmain's "
        "signed sd2nand-cvctrl SD recovery stays the stock "
        "restore/downgrade rail. The three DCENT gaps for this lane: "
        "(1) the foothold payload RE (CV daemons protocol/port — binary "
        "absent from the partial held extraction — or the daemonc BMU "
        "parser generation), (2) a DCENT_OS CV userspace package in the "
        "overlay shape (no build target today), (3) the boot hook. Until "
        "they land, the same-model control-board swap to XIL/BB/AML "
        "remains the working workaround — `dcent board-advisor --family "
        "cv`; unlock-side status `dcent stock-unlock plan --board-family "
        "cv` (re_pending)."
    ),
}

_CLASS_PLAN_COMMAND = {
    OTA_EXECUTABLE: "dcent install <ip> --plan",
    OTA_AFTER_UNLOCK_LAB: "dcent board-advisor --family aml",
    FIRST_INSTALL_CAPSULE_MISSING: (
        "dcent am2-first-install plan --board-target <am2-target> --source <layout>"
    ),
    SD_FIRST_ONLY: "dcent sdcard install --board-target am3-bb-s19jpro --dry-run",
    NOT_SUPPORTED: "dcent board-advisor --model <model>",
    NO_BUILD_TARGET: "dcent board-advisor --model <model>",
    DCENT_DENIED_CV1835: "dcent board-advisor --family cv",
}


@dataclass(frozen=True)
class StockOtaCoverageRow:
    """One (model, control board) answer to the North Star question."""

    model: str
    board_target: str
    row_family: str
    advisor_family: str
    ota_class: str
    matrix_target: str
    install_authorization: str
    readiness_verdict: str
    stock_route_ids: tuple[str, ...]
    plan_command: str

    @property
    def ota_class_label(self) -> str:
        return _CLASS_LABELS[self.ota_class]

    @property
    def missing_for_ota(self) -> str:
        return _CLASS_MISSING[self.ota_class]

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "board_target": self.board_target,
            "board_family": self.row_family,
            "advisor_family": self.advisor_family,
            "ota_class": self.ota_class,
            "ota_class_label": self.ota_class_label,
            "matrix_target": self.matrix_target,
            "install_authorization": self.install_authorization,
            "install_tier_label": _tier_label_for(self.install_authorization),
            "readiness_verdict": self.readiness_verdict,
            "stock_route_ids": list(self.stock_route_ids),
            "missing_for_ota": self.missing_for_ota,
            "plan_command": self.plan_command,
            "device_contact": "none",
            "authorizes_execution": False,
        }


def _tier_label_for(authorization: str) -> str:
    from dcent_toolbox.core.install_risk import tier_label

    if authorization == "no_matrix_row":
        return "Not available (no DCENT_OS build target)"
    return tier_label(authorization)


def validate_matrix_aliases(
    matrix_rows: Iterable[HardwareEnablementRow] | None = None,
) -> list[str]:
    """Return alias-table consistency problems (empty list = consistent)."""

    rows = tuple(matrix_rows) if matrix_rows is not None else load_enablement_matrix()
    known = {row.board_target for row in rows}
    problems: list[str] = []
    for source, target in sorted(_MATRIX_ALIASES.items()):
        if target not in known:
            problems.append(f"alias {source} -> {target}: no matrix row for target")
    return problems


def _stock_routes_for(
    row: FlashReadinessRow, routes: Iterable[RouteInfo]
) -> list[RouteInfo]:
    if row.board_target in S19_AMLOGIC_MANAGEMENT_MODELS:
        return []
    matched: list[RouteInfo] = []
    for route in routes:
        if route.source_firmware != "stock":
            continue
        if route.board_target == row.board_target:
            matched.append(route)
        elif row.board_family == "amlogic" and route.board_target == "amlogic-stock":
            matched.append(route)
    return matched


def _classify(
    row: FlashReadinessRow,
    stock_routes: list[RouteInfo],
    matrix_row: HardwareEnablementRow | None,
) -> str:
    if row.board_target in S19_AMLOGIC_MANAGEMENT_MODELS:
        return NOT_SUPPORTED
    family = row.board_family
    if family == "cv1835":
        return DCENT_DENIED_CV1835
    if family == "am3-bb":
        return SD_FIRST_ONLY if matrix_row is not None else NO_BUILD_TARGET
    if family == "amlogic":
        has_writer = any(
            route.planner_outcome == "supported"
            and route.install_method == "amlogic_rootfs_window"
            for route in stock_routes
        )
        # The writer exists for every matrix-backed AML target; without a
        # matrix row there is no package to write.
        if (
            has_writer
            and matrix_row is not None
            and matrix_row.persistent_update_allowed
        ):
            return OTA_AFTER_UNLOCK_LAB
        if matrix_row is not None and not matrix_row.persistent_update_allowed:
            return NOT_SUPPORTED
        return NO_BUILD_TARGET
    if family in ("am1", "am2"):
        if matrix_row is None:
            return NO_BUILD_TARGET
        if (
            row.sdcard_state == SDCARD_STATE_NATIVE_MODEL_QUALIFIED
            and matrix_row.external_media_write_allowed
            and not matrix_row.persistent_update_allowed
        ):
            return NATIVE_SD_ONLY
        if not matrix_row.install_authorized:
            return NOT_SUPPORTED
        has_xil_writer = any(
            route.planner_outcome == "supported" and route.install_method
            for route in stock_routes
        )
        if has_xil_writer and family == "am1":
            # The only planner-supported stock→DCENT_OS writer today is the
            # am1-s9 two-reboot phase1/phase2 pipeline; stock S9 access is
            # normally obtainable through the proven web-bypass cascade.
            return OTA_EXECUTABLE
        if has_xil_writer and family == "am2":
            # Supported am2 stock lanes do not exist; supported-looking
            # am2 rows are self-update only.
            return FIRST_INSTALL_CAPSULE_MISSING
        return FIRST_INSTALL_CAPSULE_MISSING
    return NO_BUILD_TARGET


def build_stock_ota_coverage() -> dict[str, Any]:
    """Full offline coverage envelope for every Antminer readiness row."""

    alias_problems = validate_matrix_aliases()
    if alias_problems:
        raise ValueError(f"matrix alias table inconsistent: {alias_problems}")

    matrix = load_enablement_matrix()
    matrix_by_target = {row.board_target: row for row in matrix}
    routes = list_routes()

    rows: list[StockOtaCoverageRow] = []
    for readiness in build_flash_readiness():
        if not readiness.model.lower().startswith("antminer"):
            continue
        matrix_target = (
            readiness.board_target
            if readiness.sdcard_state == SDCARD_STATE_NATIVE_MODEL_QUALIFIED
            else _MATRIX_ALIASES.get(readiness.board_target, "")
        )
        matrix_row = matrix_by_target.get(matrix_target) if matrix_target else None
        stock_routes = _stock_routes_for(readiness, routes)
        ota_class = _classify(readiness, stock_routes, matrix_row)
        rows.append(
            StockOtaCoverageRow(
                model=readiness.model,
                board_target=readiness.board_target,
                row_family=readiness.board_family,
                advisor_family=_ROW_FAMILY_TO_ADVISOR.get(readiness.board_family, ""),
                ota_class=ota_class,
                matrix_target=matrix_target,
                install_authorization=(
                    matrix_row.install_authorization if matrix_row else "no_matrix_row"
                ),
                readiness_verdict=readiness.verdict,
                stock_route_ids=tuple(route.route_id for route in stock_routes),
                plan_command=(
                    readiness.sdcard_commands[0]
                    if ota_class == NATIVE_SD_ONLY
                    else _CLASS_PLAN_COMMAND[ota_class]
                ),
            )
        )
    rows.sort(key=lambda r: (_CLASS_ORDER.index(r.ota_class), r.model, r.board_target))

    summary: dict[str, Any] = {}
    for ota_class in _CLASS_ORDER:
        class_rows = [row for row in rows if row.ota_class == ota_class]
        summary[ota_class] = {
            "label": _CLASS_LABELS[ota_class],
            "rows": len(class_rows),
            "models": sorted({row.model for row in class_rows}),
        }

    return {
        "schema_version": OTA_SCHEMA_VERSION,
        "kind": "stock_ota_coverage",
        "question": (
            "Can DCENT_Toolbox install DCENT_OS over the network onto a "
            "miner running Bitmain stock firmware, and if not, which "
            "single named piece is missing?"
        ),
        "device_contact": "none",
        "authorizes_execution": False,
        "plan_only": True,
        "parity_note": (
            "Braiins Toolbox / Luxor Commander install THEIR firmware from "
            "stock over the network; this matrix is DCENT's honest per-model "
            "answer for DCENT_OS, class by class."
        ),
        "rows": [row.to_dict() for row in rows],
        "summary": summary,
        "north_star_gaps": [
            {
                "ota_class": ota_class,
                "missing": _CLASS_MISSING[ota_class],
                "rows": summary[ota_class]["rows"],
            }
            for ota_class in _CLASS_ORDER
            if summary[ota_class]["rows"]
        ],
    }


__all__ = [
    "OTA_SCHEMA_VERSION",
    "StockOtaCoverageRow",
    "build_stock_ota_coverage",
    "validate_matrix_aliases",
]
