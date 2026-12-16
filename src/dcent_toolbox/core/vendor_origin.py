# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Vendor-origin install matrix and unified origin fingerprinting (lane C9).

`dcent install` must work FROM every known vendor firmware, not just stock.
Before this module, the "what is running here" answer lived in three
independent places, each with slightly different coverage:

* ``core/detector.py`` ``_detect_via_ssh`` — the ``dcent detect`` SSH probe
  (firmware label + SoC + DT model + ePIC ``/etc/hwrevision`` carrier);
* ``core/preflight.py`` ``GATHER_STATE_CMD`` — the install-pipeline SSH
  preflight (``FW_TYPE`` + ``SOC`` + per-origin corroboration such as
  ``VNISH_CGMINER_DETECTED``);
* the HTTP/API fingerprints in ``detector._detect_via_http`` /
  ``_detect_via_api`` (digest challenge, ``/api/v1/info``, Luci, BTMiner).

This module is the single declarative registry those surfaces are audited
against, plus the C9 origin x control-board-family install matrix derived
from the planner's own :class:`InstallSupportFact` registry. Everything
here is PURE and OFFLINE: no SSH, no HTTP, no sockets. The live probes stay
where they are, behind the existing dry-run/preflight architecture.

Honesty rules (root the project docs law — a driver is not an install claim):

* A matrix cell is GREEN only when the planner registry carries a
  ``supported`` persistent install fact for that (origin, family) pair.
  Runtime staging, lab routes and evidence-gap signposts are PARTIAL/RED.
* Revert-safety metadata describes what exists; it never upgrades a
  ``needs_recovery`` (live-validation-pending) route to an executed one.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from dcent_toolbox.core.preflight import MinerState, PreflightCheck, Severity

__all__ = [
    "OriginSignature",
    "OriginReading",
    "OriginRevertSafety",
    "OriginMatrixCell",
    "RowOriginEvidenceEntry",
    "RowOriginEvidence",
    "ROW_ORIGIN_IMAGE_HELD",
    "ROW_ORIGIN_STOCK_HELD",
    "ROW_ORIGIN_STOCK_CATALOG",
    "ROW_ORIGIN_NONE",
    "ORIGIN_SIGNATURES",
    "ORIGIN_REVERT_SAFETY",
    "ROW_ORIGIN_EVIDENCE",
    "MATRIX_ORIGINS",
    "MATRIX_BOARD_FAMILIES",
    "ORIGIN_FW_LABELS",
    "origin_reading_from_gather_state",
    "origin_reading_from_miner",
    "reconcile_origin_readings",
    "row_origin_evidence",
    "origin_coverage_scorecard",
    "render_row_origin_coverage_md",
    "build_origin_install_matrix",
    "cell_for",
    "render_matrix_md",
    "render_revert_safety_md",
]

#: Origin labels that carry install routes or detection identity on the five
#: Bitmain control-board families. Values are byte-identical to
#: ``FirmwareType`` members and to ``InstallSupportFact.source_firmware``
#: keys so the planner, the detector and this registry share one vocabulary.
MATRIX_ORIGINS: tuple[str, ...] = (
    "stock",
    "braiinsos",
    "vnish",
    "luxos",
    "epic_umcos",
    "dcentos",
)

#: The five Bitmain control-board families in the C9 charter. ``amlogic`` is
#: the toolbox board_family spelling of the am3 Amlogic carrier (the route
#: registry and board catalog use ``amlogic``; ``am3-bb`` is the BeagleBone
#: AM335x spelling, both historical and current).
MATRIX_BOARD_FAMILIES: tuple[str, ...] = ("am1", "am2", "amlogic", "am3-bb", "cv1835")

#: Every origin label the unified fingerprint registry knows, including the
#: non-Bitmain reference origins (kept out of MATRIX_ORIGINS but audited for
#: detection completeness).
ORIGIN_FW_LABELS: tuple[str, ...] = MATRIX_ORIGINS + (
    "stock_canaan",
    "stock_whatsminer",
    "dirtyos",
    "awesome",
    "bitaxe",
    "unknown",
)


# ---------------------------------------------------------------------------
# 1. Origin fingerprints — the unified "what is running here" registry
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class OriginSignature:
    """Declarative fingerprint + probe coverage for one origin firmware.

    The marker tuples are documentation-grade descriptions of the exact
    signatures the live probes test (see the cited modules); tests in
    ``tests/test_vendor_origin_detection.py`` pin the probe code against
    this registry so coverage cannot silently drift.
    """

    origin: str
    label: str
    ssh_markers: tuple[str, ...]
    http_markers: tuple[str, ...]
    #: Which live surfaces can name this origin today.
    surfaces: tuple[str, ...]
    #: True when ``GATHER_STATE_CMD`` emits this FW_TYPE (install preflight).
    gather_fw_type: bool
    notes: str = ""


ORIGIN_SIGNATURES: dict[str, OriginSignature] = {
    "stock": OriginSignature(
        origin="stock",
        label="Stock Bitmain (bmminer/cgminer)",
        ssh_markers=(
            "pidof bmminer",
            "pidof cgminer",
            "/usr/sbin/daemonc | /usr/sbin/update-daemon | /usr/sbin/updateporc.sh",
        ),
        http_markers=(
            "digest challenge: www-authenticate Digest + 'antminer configuration' on lighttpd",
            "root page contains 'antminer'",
            "CGMiner VERSION with BMMiner field or Type=Antminer...",
        ),
        surfaces=("detector-ssh", "detector-http", "detector-api", "gather-state"),
        gather_fw_type=True,
        notes="Origin-firmware for the whole install matrix.",
    ),
    "braiinsos": OriginSignature(
        origin="braiinsos",
        label="BraiinsOS+ (bosminer)",
        ssh_markers=(
            "/etc/bos_version",
            "pidof bosminer (bos model probing)",
        ),
        http_markers=(
            "/cgi-bin/luci/ page contains 'braiins'",
        ),
        surfaces=("detector-ssh", "detector-http", "gather-state"),
        gather_fw_type=True,
    ),
    "vnish": OriginSignature(
        origin="vnish",
        label="VNish (dashd / anthill)",
        ssh_markers=(
            "pidof dashd",
            "/etc/anthill_version",
            "/usr/bin/dashd | /usr/bin/monitor-ipsig",
            "Amlogic carrier: /usr/bin/cgminer AND /etc/init.d/S11board (VNISH_CGMINER_DETECTED)",
        ),
        http_markers=(
            "/api/v1/info payload with 'vnish' in fw_name/firmware/platform",
            "root page contains 'vnish'",
        ),
        surfaces=("detector-ssh", "detector-http", "gather-state"),
        gather_fw_type=True,
    ),
    "luxos": OriginSignature(
        origin="luxos",
        label="LuxOS (luxminer)",
        ssh_markers=(
            "pidof luxminer",
            "/config/luxminer.toml",
        ),
        http_markers=("root page contains 'luxos' or 'luxminer'",),
        surfaces=("detector-ssh", "detector-http", "gather-state"),
        gather_fw_type=True,
    ),
    "dirtyos": OriginSignature(
        origin="dirtyos", label="Dirty OS RC4", ssh_markers=("Exact /opt/dirty-os/dirty-mining-session digest",),
        http_markers=(), surfaces=("detector-ssh", "gather-state"), gather_fw_type=False,
        notes="One of five retained RC4 executables. A generic process list cannot select its writer.",
    ),
    "awesome": OriginSignature(
        origin="awesome", label="Awesome 1.2.6 (S19k Pro AML NAND)",
        ssh_markers=("Exact /etc/fw-info digest from the retained Awesome metadata",),
        http_markers=(), surfaces=("detector-ssh", "gather-state"), gather_fw_type=False,
        notes="Other builds remain uncertain. The mining binary also occurs in the VNish corpus.",
    ),
    "epic_umcos": OriginSignature(
        origin="epic_umcos",
        label="ePIC UMC OS (bms-miner)",
        ssh_markers=(
            '/etc/issue contains "ASIC RESISTANCE IS FUTILE" (26 B, corpus-partitioning)',
            "pidof bms-miner",
            "/etc/hwrevision names the ePIC carrier (antminer-xilinx-umcos-* / antminer-beagleboard-*)",
        ),
        http_markers=(),
        surfaces=("detector-ssh", "gather-state"),
        gather_fw_type=True,
        notes=(
            "DETECT_ONLY by design: no ePIC unit's /proc/mtd has ever been read; "
            "their NAND geometry (RAM initramfs FIT on Xilinx, one rewritten "
            "region, no A/B) is their own, so no install fact exists and the "
            "planner refuses. Detection must never imply installability."
        ),
    ),
    "dcentos": OriginSignature(
        origin="dcentos",
        label="DCENT_OS (dcentrald)",
        ssh_markers=(
            "/etc/dcentos-version",
            "/etc/dcentos/board_target + /etc/dcentos/board_family on-disk identity",
        ),
        http_markers=(
            "/api/system/info AxeOS-compatible payload with firmware=='DCENTos', "
            "dcentSwarm object, or deviceModel=='Antminer'",
        ),
        surfaces=("detector-ssh", "detector-http", "gather-state"),
        gather_fw_type=True,
        notes="Self-update origin (A/B slot swap), not a first-install origin.",
    ),
    "stock_canaan": OriginSignature(
        origin="stock_canaan",
        label="Stock Canaan/Avalon (cgminer + LuCI)",
        ssh_markers=(
            "/var/avalon | /etc/*avalon* | 'avalon' in /etc/issue",
        ),
        http_markers=(
            "root page contains 'avalon' or 'canaan'",
            "CGMiner VERSION PROD starts with 'AvalonMiner'",
        ),
        surfaces=("detector-ssh", "detector-http", "detector-api", "gather-state"),
        gather_fw_type=True,
        notes=(
            "Reference origin (Avalon K210/K230 hardware lines); outside the "
            "five Bitmain control-board families of the C9 charter."
        ),
    ),
    "stock_whatsminer": OriginSignature(
        origin="stock_whatsminer",
        label="Stock MicroBT WhatsMiner (BTMiner)",
        ssh_markers=(),
        http_markers=(
            "root page contains 'whatsminer' or 'microbt'",
            "BTMiner {'cmd':'get_version'} envelope on 4028",
            "BTMiner V3 length-prefixed device.info on 4433",
        ),
        surfaces=("detector-http", "detector-api"),
        gather_fw_type=False,
        notes="Reference origin (H616 hardware line); outside the C9 families.",
    ),
    "bitaxe": OriginSignature(
        origin="bitaxe",
        label="Bitaxe / ESP-Miner (AxeOS)",
        ssh_markers=(),
        http_markers=(
            "/api/system/info AxeOS payload without DCENT_OS distinguishing markers",
            "root page contains 'axeos' or 'bitaxe'",
        ),
        surfaces=("detector-http",),
        gather_fw_type=False,
        notes="ESP32 OTA/USB origin; managed by the axe rails, not SSH install.",
    ),
    "unknown": OriginSignature(
        origin="unknown",
        label="Unidentified",
        ssh_markers=(),
        http_markers=(),
        surfaces=(),
        gather_fw_type=True,
        notes="Fail-closed label: no facts, no routes, no writes.",
    ),
}


# ---------------------------------------------------------------------------
# 2. Pure origin readings + reconciliation (install preflight check)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class OriginReading:
    """One surface's answer to 'what firmware is running here'."""

    origin: str
    surface: str
    firmware_version: str = ""
    board_family: str = ""
    evidence: tuple[str, ...] = ()

    def describe(self) -> str:
        base = f"{self.origin}@{self.surface}"
        if self.board_family:
            base += f" family={self.board_family}"
        return base


def origin_reading_from_gather_state(state: MinerState) -> OriginReading:
    """Read the origin off a parsed GATHER_STATE preflight result.

    Pure: maps the preflight's ``FW_TYPE``/``SOC`` classification to the
    canonical origin vocabulary. No probe is run here.
    """
    fw = (state.firmware_type or "").strip() or "unknown"
    if fw not in ORIGIN_SIGNATURES:
        fw = "unknown"
    evidence = [f"gather:FW_TYPE={state.firmware_type or 'unknown'}"]
    if getattr(state, "soc", ""):
        evidence.append(f"gather:SOC={state.soc}")
    if getattr(state, "vnish_cgminer_detected", False):
        evidence.append("gather:VNISH_CGMINER_DETECTED=yes")
    return OriginReading(
        origin=fw,
        surface="gather-state",
        firmware_version=state.firmware_version or "",
        evidence=tuple(evidence),
    )


def origin_reading_from_miner(miner) -> OriginReading:
    """Read the origin off a detected :class:`Miner` (post-``detect_firmware``).

    Pure: consumes the detection result only.
    """
    firmware = getattr(miner, "firmware", None)
    origin = getattr(firmware, "value", str(firmware or "unknown")) or "unknown"
    if origin not in ORIGIN_SIGNATURES:
        origin = "unknown"
    platform = getattr(miner, "platform", None)
    evidence = []
    if platform is not None:
        for item in getattr(platform, "evidence", []) or []:
            evidence.append(f"detect:{item}")
    return OriginReading(
        origin=origin,
        surface="detector",
        firmware_version=getattr(miner, "firmware_version", "") or "",
        board_family=getattr(platform, "board_family", "") or "" if platform is not None else "",
        evidence=tuple(evidence),
    )


def destructive_origin_error(
    observations: dict[str, str], route_origin: str, assumed: str | None, acknowledged: bool, *, board_target: str = "",
) -> str:
    """Require separate origin confirmation on contradictory or unknown identity.

    An assumption can confirm the origin used by a technically eligible route.
    It cannot substitute for an identified layout, package or writer.
    """
    identified = {value for value in observations.values() if value and value != "unknown"}
    uncertain = not route_origin or route_origin == "unknown" or len(identified) > 1 or bool(identified & {"dirtyos", "awesome"})
    weak_stock = board_target == "am1-s9" and route_origin in {"stock", "vnish"}
    if not uncertain and not assumed and not weak_stock:
        return ""
    if assumed and acknowledged and assumed == route_origin and route_origin != "unknown":
        return ""
    evidence = ", ".join(f"{surface}={value}" for surface, value in observations.items())
    severity = "SEVERE: conflicting firmware markers. " if len(identified) > 1 else ""
    return (
        f"{severity}Firmware origin requires review ({evidence}). Before writing, select one target "
        "and confirm the route origin with --assume-origin <fw> and --accept-risk. "
        "A compatible identified route is required."
    )


def reconcile_origin_readings(
    primary: OriginReading, secondary: OriginReading
) -> list[PreflightCheck]:
    """Cross-check two origin readings into additive preflight checks.

    The install pipeline's authoritative source is the GATHER_STATE
    preflight (``primary``); the detector result (``secondary``) is the
    independent second opinion from ``dcent detect``'s probe set. Agreement
    is INFO; a conflict or an unidentified origin is a WARNING — never a
    BLOCKER, because the planner's own fail-closed fact matching already
    refuses unknown/mismatched origins. This adds evidence, never authority.
    """
    checks: list[PreflightCheck] = []
    if primary.origin == "unknown" and secondary.origin == "unknown":
        checks.append(
            PreflightCheck(
                severity=Severity.WARNING,
                label="Vendor origin unidentified",
                detail=(
                    "Neither the install preflight nor the detector could "
                    "fingerprint the running firmware (no FW_TYPE, no "
                    "signature match). The planner will refuse: no install "
                    "route exists for an unknown origin. Run `dcent detect "
                    "<ip>` and `dcent fingerprint <ip>` to collect evidence."
                ),
            )
        )
        return checks
    if primary.origin != "unknown" and secondary.origin != "unknown" and primary.origin != secondary.origin:
        checks.append(
            PreflightCheck(
                severity=Severity.WARNING,
                label="Vendor origin disagreement",
                detail=(
                    f"Install preflight says {primary.origin!r} "
                    f"({', '.join(primary.evidence) or 'no evidence lines'}) "
                    f"but detector says {secondary.origin!r}. The planner "
                    "follows the preflight; treat the disagreement as an "
                    "identity red flag before any write."
                ),
            )
        )
        return checks
    winner = primary if primary.origin != "unknown" else secondary
    safety = ORIGIN_REVERT_SAFETY.get(winner.origin)
    revert_line = ""
    if safety is not None:
        revert_line = f" Revert-to-origin posture: {safety.verdict} ({safety.summary()})."
    corroboration = (f"corroborated by {primary.surface} and {secondary.surface}"
                     if primary.origin == secondary.origin else f"identified only by {winner.surface}")
    checks.append(
        PreflightCheck(
            severity=Severity.INFO,
            label=f"Vendor origin: {winner.origin}",
            detail=(
                f"Running firmware identified as {winner.origin} "
                f"({ORIGIN_SIGNATURES[winner.origin].label}); {corroboration}.{revert_line}"
            ),
        )
    )
    return checks


# ---------------------------------------------------------------------------
# 3. Per-origin revert-safety metadata
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class OriginRevertSafety:
    """What happens to origin X if you install over it and then revert.

    Three independent questions, kept separate on purpose:

    * ``revert_to_stock_*`` — the evidence-backed UNINSTALL route for a unit
      still RUNNING origin X (``dcent install --revert-to-stock`` /
      ``--auto-unlock``); mirrors ``cli/commands/install.py::
      _revert_route_for_firmware`` and pinned to it by tests.
    * ``post_install_restore`` — which bare-IP stock-restore executors exist
      AFTER a DCENT_OS install (``dcent revert`` journey executor, the am1
      recovery transaction, packaged Amlogic backups); mirrors
      ``cli/commands/revert.py`` NO_EXECUTOR_GAP honestly.
    * ``origin_snapshot_capture`` — which install routes capture a verified
      origin snapshot BEFORE writing (the locked-install/revert custody
      contract), by board family.
    """

    origin: str
    revert_to_stock_route_id: str
    revert_transport: str
    revert_command: str
    revert_guard: str
    needs_recovery: bool
    post_install_restore: str
    origin_snapshot_capture: tuple[str, ...] = ()
    verdict: str = "not-built"
    notes: str = ""

    def summary(self) -> str:
        if self.verdict == "origin-already-stock":
            return "origin is stock; post-install restore only"
        if self.revert_transport == "none":
            return "no vendor revert route modeled"
        state = "live-validation-pending" if self.needs_recovery else "vendor uninstall route"
        return f"{self.revert_to_stock_route_id} ({state})"


#: Post-install bare-IP restore reality, quoted from the standing revert
#: command's own refusal (cli/commands/revert.py). One string, no drift.
_POST_INSTALL_RESTORE_WIRED = (
    "AM2 journey restore only (dcent revert --workspace; verified full-NAND "
    "backup + signed capsule, RAM recovery boot) plus the am1-s9 exact "
    "saved-stock SSH transaction (dcent recovery stock). Amlogic, CVitek and "
    "BeagleBone bare-IP restore executors are NOT built."
)


ORIGIN_REVERT_SAFETY: dict[str, OriginRevertSafety] = {
    "stock": OriginRevertSafety(
        origin="stock",
        revert_to_stock_route_id="",
        revert_transport="none",
        revert_command="",
        revert_guard="",
        needs_recovery=False,
        post_install_restore=_POST_INSTALL_RESTORE_WIRED,
        origin_snapshot_capture=(
            "am2: full-NAND stock8 backup + signed capsule (am2_stock_backup_capture, beta_journey)",
            "amlogic: packaged --backup-only capture, restore_verified artifact contract (s19k_aml_backup)",
            "am3-bb: full-partition SHA-256 backup in the nand-first-install plan (restore proof pending)",
            "am1: env/config backup manifest (stock_onramp_backup; NAND C4 write deferred upstream)",
        ),
        verdict="origin-already-stock",
        notes=(
            "Installing over stock: the origin snapshot is the whole safety "
            "story — see origin_snapshot_capture per family. CV1835 has no "
            "capture machinery (offline analysis only)."
        ),
    ),
    "braiinsos": OriginRevertSafety(
        origin="braiinsos",
        revert_to_stock_route_id="braiinsos-restore2factory-recovery",
        revert_transport="ssh",
        revert_command="miner run_recovery",
        revert_guard="command -v miner >/dev/null 2>&1 && command -v fw_setenv >/dev/null 2>&1",
        needs_recovery=True,
        post_install_restore=_POST_INSTALL_RESTORE_WIRED,
        origin_snapshot_capture=(
            "am1: braiinsos-am1-s9 route retains the rollback slot (ubi_replace path)",
            "am2: persistent-lab routes require restore-verified artifact dir before write",
        ),
        verdict="recovery-pending",
        notes=(
            "restore2factory.py recovery-mode entry is RE'd (core/braiins_revert) "
            "but the recovery-restore drive is NOT live-validated."
        ),
    ),
    "vnish": OriginRevertSafety(
        origin="vnish",
        revert_to_stock_route_id="vnish-firmware-remove",
        revert_transport="vnish_api",
        revert_command="remove_firmware || /usr/sbin/remove_firmware",
        revert_guard="command -v remove_firmware >/dev/null 2>&1 || [ -x /usr/sbin/remove_firmware ]",
        needs_recovery=False,
        post_install_restore=_POST_INSTALL_RESTORE_WIRED,
        origin_snapshot_capture=(
            "am1: vnish-on-stock rides the stock NAND layout (stock_phase1/ubi_replace routes)",
            "amlogic: --accept-vnish-aml-rootfs-window requires restore-verified artifact dir",
        ),
        verdict="vendor-uninstall",
        notes="dashd REST POST /api/v1/firmware/remove; rollback_committed only after a stock re-fingerprint.",
    ),
    "luxos": OriginRevertSafety(
        origin="luxos",
        revert_to_stock_route_id="luxos-uninstall.sh",
        revert_transport="ssh",
        revert_command="sh /uninstall.sh",
        revert_guard="[ -f /uninstall.sh ]",
        needs_recovery=False,
        post_install_restore=_POST_INSTALL_RESTORE_WIRED,
        origin_snapshot_capture=(
            "am3-bb: luxos-am3-bb-uninstall-then-stock-sd_first_boot models the two-stage lab unit path",
        ),
        verdict="vendor-uninstall",
        notes="LuxOS' own uninstall path; the AM3 BB route is two-stage by design (confirm stock, then SD boot).",
    ),
    "dcentos": OriginRevertSafety(
        origin="dcentos",
        revert_to_stock_route_id="dcentos-uninstall.sh",
        revert_transport="ssh",
        revert_command="sh /uninstall.sh --confirm-uninstall",
        revert_guard="[ -f /uninstall.sh ]",
        needs_recovery=False,
        post_install_restore=_POST_INSTALL_RESTORE_WIRED,
        origin_snapshot_capture=(
            "am2: A/B slot flip retains the prior slot (auto-revert ONLY on first-boot failure; no other automatic rollback is implied)",
        ),
        verdict="vendor-uninstall",
        notes="Self-update origin: the inactive slot is the rollback.",
    ),
    "epic_umcos": OriginRevertSafety(
        origin="epic_umcos",
        revert_to_stock_route_id="",
        revert_transport="none",
        revert_command="",
        revert_guard="",
        needs_recovery=False,
        post_install_restore=_POST_INSTALL_RESTORE_WIRED,
        origin_snapshot_capture=(),
        verdict="not-built",
        notes=(
            "No ePIC uninstall is modeled (held-corpus evidence only); no "
            "install fact exists, so no snapshot contract either. Detection "
            "labels the unit; it never authorizes a write."
        ),
    ),
    "stock_canaan": OriginRevertSafety(
        origin="stock_canaan",
        revert_to_stock_route_id="",
        revert_transport="none",
        revert_command="",
        revert_guard="",
        needs_recovery=False,
        post_install_restore=_POST_INSTALL_RESTORE_WIRED,
        origin_snapshot_capture=(),
        verdict="not-built",
        notes="Reference origin; Avalon management is clean-room HiveON RE, no install claim.",
    ),
}


# ---------------------------------------------------------------------------
# 4b. Per-registry-row origin evidence (C9 reconciliation, 2026-10-12)
# ---------------------------------------------------------------------------
#
# The install matrix above crosses ORIGIN x BOARD FAMILY; it cannot say
# anything about the 17 registry rows added after the C9 charter (the
# am-s9-family, am-hydro-rows and registry-c9 lanes took the registry
# 40 -> 57). None of those rows carries an ``InstallSupportFact`` — the
# matrix cells are unchanged — but each row DOES have an origin-detection
# story: which origin firmwares a unit of that model can run, evidenced by
# held vendor images/packages. This table records that story so detection,
# documentation and the planner agree on what "found running origin X"
# means for the new models. It confers NO install authority (C1 rule: no
# first_install flips, no route facts).

#: Exact-model origin-firmware evidence classes, most to least coverage.
ROW_ORIGIN_IMAGE_HELD = "vendor-image"  # full vendor package for THIS model held
ROW_ORIGIN_STOCK_HELD = "stock-image"  # Bitmain stock .bmu for THIS model held
ROW_ORIGIN_STOCK_CATALOG = "stock-catalog-only"  # stock named in catalog, not held
ROW_ORIGIN_NONE = "none"  # no exact-model image held


@dataclass(frozen=True)
class RowOriginEvidenceEntry:
    """One (row, origin) firmware-evidence pair."""

    origin: str
    evidence_class: str
    citation: str


@dataclass(frozen=True)
class RowOriginEvidence:
    """Origin-detection story for one registry row (post-C9-charter rows).

    ``entries`` name the origin firmwares a unit of ``board_target`` can be
    running with the strongest held evidence. The story is DETECTION
    coverage: a unit found running a listed origin fingerprints as that
    origin and the planner still refuses (no install fact exists for these
    rows; ``first_install_supported`` stays false).
    """

    board_target: str
    entries: tuple[RowOriginEvidenceEntry, ...]
    story: str


#: The 17 rows added after the C9 matrix charter (registry 40 -> 57):
#: am-s9-family (am1-t9, am1-s9d), am-hydro-rows (14 hydro/container/R4),
#: registry-c9 (am2-t19pro-hydro). Citations: the rows' own doc comments in
#: ``board_desc.rs`` and the VNish 1.3.5 acquisition ledger
#: (research/firmware-archive/acquisition-20260915/SHA256SUMS.txt,
#: canonical-verified).
ROW_ORIGIN_EVIDENCE: tuple[RowOriginEvidence, ...] = (
    RowOriginEvidence(
        board_target="am1-t9",
        entries=(
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_NONE,
                citation="no T9 firmware held at all (vnish-farm carries t9plus/ only; "
                "Bitmain GPL bmminer-mix covers S9/T9/R4 generically)",
            ),
        ),
        story="No exact-model image of ANY origin is held: a T9 unit fingerprints "
        "only at stock/vnish family level (bmminer/cgminer + SoC), never by model.",
    ),
    RowOriginEvidence(
        board_target="am1-s9d",
        entries=(
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnish 3.8.6 + 3.9.0 S9D images held (bmminer AES-encrypted; "
                "board_desc AM1_S9D_UNCONFIRMED_DATUMS)",
            ),
        ),
        story="VNish S9D images are held corpus evidence; stock S9D is not. A VNish "
        "S9D unit fingerprints via the standard vnish markers on the am1 family.",
    ),
    RowOriginEvidence(
        board_target="am1-r4",
        entries=(
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="Antminer-R4-xilinx-vnish-3.8.6-asicdip.tar held "
                "(firmware-archive/vnish-farm-2026-05-01; an S9-binary rebrand)",
            ),
        ),
        story="The only held R4 firmware is a VNish S9-binary rebrand — it settles the "
        "am1 carrier class only; stock R4 is not held.",
    ),
    RowOriginEvidence(
        board_target="am2-s21-hydro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="Antminer-S21-Hyd.-release-202405191051.bmu sha256 66ee4e64…1e69",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s21-hydro-xil-nand-v1.3.5.tar.gz sha256 f943394a…10a8",
            ),
        ),
        story="Both stock and VNish xil images held; a VNish S21 Hydro unit rides the "
        "am2 (Zynq) carrier — NOT the amlogic VNish markers.",
    ),
    RowOriginEvidence(
        board_target="am2-s21xp-hydro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="Antminer-S21-XP-Hyd.-release-202410111643.bmu sha256 383d5737…645a",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s21xp-hydro-xil-nand-v1.3.5.tar.gz sha256 6a8cfee2…25fd",
            ),
        ),
        story="Stock + VNish xil held; shares the zynq7007_HHB70XXX miner-type identity "
        "with the U3S21EXPH container image (stock_miner_type_identities).",
    ),
    RowOriginEvidence(
        board_target="am2-s21plus-hydro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="FR-1.23(251024-S21+ Hyd.).bmu sha256 b7ece471…8719 (held, not yet decoded)",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s21plus-hydro-xil-nand-v1.3.5.tar.gz sha256 cfceb189…65ed",
            ),
        ),
        story="Dual-carrier product class (the merge image carries zynq AND aml inners); "
        "only the xil side rides this row.",
    ),
    RowOriginEvidence(
        board_target="am2-s21e-xp-hydro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_CATALOG,
                citation="FR-1.56(260227-S21e XP Hyd.).bmu 18,148,362 B per the download-center catalog",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s21e-xp-hydro-xil-nand-v1.3.5.tar.gz sha256 d168e71d…1836",
            ),
        ),
        story="VNish xil is the only held exact-model image; chip stays RUNTIME-DISCOVERED.",
    ),
    RowOriginEvidence(
        board_target="am2-s19xp-hydro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="S19 XP Hyd merge image 30,881,274 B sha256 1c1ceb5f…4a3b",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s19xp-hydro-xil-nand-v1.3.5.tar.gz sha256 75f49c16…75ab",
            ),
        ),
        story="Wave-6 records a 1.2.6-era aml vendor line too — dual-carrier refusal kept "
        "on the row; only the xil side is evidenced here.",
    ),
    RowOriginEvidence(
        board_target="am2-s19pro-hydro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="factory-202206161349-transitional sha256 6af2fb93…95ed + 2024-02 release",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s19pro-hydro-xil-nand-v1.3.5.tar.gz sha256 a0445dbf…9e34 "
                "(plus the -120 binning variant sha256 ee05a923…25a6)",
            ),
        ),
        story="Stock + two VNish xil packages held; the row refutes the wave-6 BM1398 "
        "presumption (BM1362 hydro refresh).",
    ),
    RowOriginEvidence(
        board_target="am2-s19pro-plus-hydro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="Antminer-S19Pro+-Hydro-release-202303081530.bmu sha256 99a15af6…bd5",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s19pro-plus-hydro-xil-nand-v1.3.5.tar.gz sha256 238446ae…6430",
            ),
        ),
        story="Same HHB426xx machine DB as S19 Pro Hydro; distinct product row so a "
        "capture on one never promotes the other.",
    ),
    RowOriginEvidence(
        board_target="am2-s19-hydro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="Antminer-S19-Hydro-release-202212170935.bmu sha256 a96ca601…dc8 "
                "(topol.conf sha256 9baf4e82…6dbc: HHB28601, BM1398P 156/623/4, 4x104, interval 2)",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnish-original-s19-hydro-xil-sd-v1.2.0-rc4-install.tar.gz "
                "sha256 e679c4c8…b651",
            ),
        ),
        story="bm1370-ladder row (2026-10-12): the 2022 base S19 Hydro rides BM1398P "
        "hashboards — NOT the 2022-2024 S19 Pro Hydro's BM1362 refresh; distinct row "
        "so a capture on one never promotes the other.",
    ),
    RowOriginEvidence(
        board_target="cv1835-u3s19xpplush",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="FR-1.4(251215-U3S19XP+H).bmu sha256 4418fec8…84eae "
                "(fully decoded, frontier §9: CV1835 carrier, eMMC p1/p3/p4 map)",
            ),
        ),
        story="bm1370-ladder row (2026-10-12): the '+' container generation; the "
        "frontier §9 first-party carrier decode superseded the am-hydro-rows "
        "rejection. Hashboards stay RUNTIME-DISCOVERED (HHB68xxx topol = shared "
        "template); miner-type identity CVCtrl_HHB68XXX keys the detection seed.",
    ),
    RowOriginEvidence(
        board_target="am2-t19pro-hydro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="Antminer-T19-Pro-Hyd.-release-202404171359.bmu sha256 55caa742…b5dca",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-t19pro-hydro-xil-nand-v1.3.5.tar.gz sha256 e086b900…482f",
            ),
        ),
        story="registry-c9 row (2026-10-12): stock-DB-settled BM1366 (interval 1, 3x204) — "
        "NOT the air T19's BM1398; no T19 runtime may be borrowed.",
    ),
    RowOriginEvidence(
        board_target="am2-u3s21exph",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="FR-1.76(260202-U3S21EXPH).bmu sha256 861b0b22…8a7f5",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-u3s21exph-xil-nand-v1.3.5.tar.gz sha256 bee19dc2…b315",
            ),
        ),
        story="Container product; miner-type identity zynq7007_HHB70XXX shared with the "
        "S21 XP Hyd stock family (detection seed, not containment proof).",
    ),
    RowOriginEvidence(
        board_target="cv1835-u3s19xph",
        entries=(
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-u3s19xph-cv-nand-v1.3.5.tar.gz sha256 bd5c89e2…daa9d",
            ),
        ),
        story="The only exact-model image is the VNish CV1835 NAND package — the same "
        "functional-carrier evidence class as the cv1835-* family seeds; no Bitmain "
        "container image held.",
    ),
    RowOriginEvidence(
        board_target="amlogic-s21xpimm",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_CATALOG,
                citation="FR-1.38(251031-S21XP-Imm).bmu catalogued (not held); the "
                "adjacent base S21Imm-AML image 202408061155 IS held "
                "(asicminingsupplies-backup) but belongs to amlogic-s21imm (R1)",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s21xp-imm-aml-nand-v1.3.5.tar.gz sha256 f1c3e16a…e5ec "
                "(corrected 2026-10-13: this entry previously cited the BASE "
                "s21-imm package 35007aa1, which is the amlogic-s21imm row's "
                "evidence — exposed when R1 registered that row)",
            ),
        ),
        story="Immersion XP SKU on the amlogic carrier: the XP-imm VNish aml package "
        "is the exact-model image; the held stock image is the BASE S21Imm, "
        "not the XP SKU.",
    ),
    RowOriginEvidence(
        board_target="amlogic-s21imm",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="Antminer-S21Imm-AML-release-202408061155.bmu held "
                "(asicminingsupplies/s21-imm-aml-20240806, encrypted body "
                "undecoded); filename build stamp == the vendor stock_info "
                "release stamp (Aug 6 11:55 2024)",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s21-imm-aml-nand-v1.3.5.tar.gz sha256 35007aa1…9c4f "
                "(hwscan model DB decodes IHB68601 = BM1368 3x156 interval 1; "
                "awesome 1.2.6 DB agrees)",
            ),
        ),
        story="r-queue-rows R1 (2026-10-13): base-S21 immersion, two-vendor "
        "vendor-DB-settled BM1368 156/board — distinct from amlogic-s21xpimm "
        "(BM1370) and the air S21 (108/board).",
    ),
    RowOriginEvidence(
        board_target="amlogic-s21ehydro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_CATALOG,
                citation="FR-1.42(251016-S21e Hyd.).bmu 31,518,194 B per catalog",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s21e-hydro-aml-nand-v1.3.5.tar.gz sha256 12a87211…db22",
            ),
        ),
        story="The only AML-tagged S21 hydro; VNish aml markers apply; chip stays "
        "RUNTIME-DISCOVERED.",
    ),
    RowOriginEvidence(
        board_target="amlogic-s21proplus",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="FR-1.88(260814-S21-Pro+).bmu sha256 e60fbd13…34ed",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s21pro-plus-aml-nand-v1.3.5.tar.gz sha256 13e0c341…0445",
            ),
        ),
        story="2026 refresh on the S21 Pro board family — miner-type identity "
        "AMLCtrl_A3HB7060X resolved (stock_miner_type_identities seed).",
    ),
    RowOriginEvidence(
        board_target="amlogic-s21plusplus",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="FR-1.6(260630-S21++).bmu sha256 c0ab12a6…bfeb",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s21plus-plus-aml-nand-v1.3.5.tar.gz sha256 e8985c64…7076",
            ),
        ),
        story="2026 refresh on an AIR 707-family board — miner-type identity "
        "AMLCtrl_A3HB707XX resolved (stock_miner_type_identities seed).",
    ),
    RowOriginEvidence(
        board_target="am2-s19xp-plus-hydro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_CATALOG,
                citation="FR-1.27(251009-S19 XP+ Hyd.).bmu 18,170,306 B per catalog "
                "(MD5 c7ad3b0d…; not held)",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s19xp-plus-hydro-xil-nand-v1.3.5.tar.gz sha256 "
                "84e7c086…966e (hwscan DB: HHB68701/02/03 = BM1368 3x180 "
                "interval 1 — NOT the predecessor S19 XP Hydro's BM1366)",
            ),
        ),
        story="r-queue-rows R2 (2026-10-13): '+'-generation hydro, SINGLE-vendor "
        "decode (the awesome 1.2.6 DB predates the generation); the air XP+ "
        "sibling package (s19xp-plus aml, sha256 a94ee8c3…2a06) corroborates "
        "the BM1368 class on the other carrier.",
    ),
    RowOriginEvidence(
        board_target="am2-s19apro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_CATALOG,
                citation="Antminer-S19a-Pro-release-202212061831.bmu per catalog "
                "(MD5 0243217a…; not held; build stamp == the vendor "
                "stock_info release)",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s19apro-xil-nand-v1.3.5.tar.gz sha256 "
                "c68a3dfa…4912 (hwscan DB: BHB28501 = BM1398 3x100 "
                "interval 2; awesome 1.2.6 DB agrees)",
            ),
        ),
        story="r-queue-rows R3 (2026-10-13): Pro variant on its own BHB28501 "
        "board — distinct from the S19a row's BHB28611 72/chain.",
    ),
    RowOriginEvidence(
        board_target="am2-s19exp-hydro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_CATALOG,
                citation="FR-1.1(260127-S19e XP Hyd.).bmu 18,135,990 B per catalog "
                "(MD5 349a71fb…; not held)",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s19e-xp-hydro-xil-nand-v1.3.5.tar.gz sha256 "
                "5e7b6606…98ad (hwscan DB: H6HB56702 = BM1366 3x204 "
                "interval 1; awesome 1.2.6 DB agrees)",
            ),
        ),
        story="r-queue-rows R4 (2026-10-13): BM1366-class confirmed two-vendor; "
        "the H6HB56702 machine code shares a namespace with the S19 XP Hydro "
        "merge machine set (products stay unjoined).",
    ),
    RowOriginEvidence(
        board_target="am2-t19-hydro",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_CATALOG,
                citation="Antminer-T19-Hydro-release-202212121629.bmu per catalog "
                "(MD5 95334d11…; not held; build stamp == the vendor "
                "stock_info release)",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-t19-hydro-xil-nand-v1.3.5.tar.gz sha256 "
                "4153f8e1…91e5 (hwscan DB: HHB28602 = BM1398 4x104 "
                "interval 2; awesome 1.2.6 DB agrees)",
            ),
        ),
        story="r-queue-rows R5 (2026-10-13): base T19 Hydro rides the HHB286xx "
        "BM1398 hydro family (base S19 Hydro's topology twin) — NOT the T19 "
        "Pro Hydro's BM1366.",
    ),
    RowOriginEvidence(
        board_target="am3-s19jplus",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_CATALOG,
                citation="Antminer-S19j+-merge-release-20221226013227.bmu per catalog "
                "(MD5 b04abd99…; dual-carrier-class merge, not held)",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s19j-plus-aml-nand-v1.3.5.tar.gz sha256 "
                "492dfb05…14a8 (hwscan DB maps 'Antminer S19j+' to "
                "BHB42701 = BM1362 3x108 interval 2)",
            ),
            RowOriginEvidenceEntry(
                origin="awesome",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="awesome-s19j-plus-aml-nand-v1.2.6-install.tar.gz sha256 "
                "9d14853f…2244 (independent hwscan build maps S19j+ to "
                "BHB42701 with the same topology)",
            ),
        ),
        story="r-queue-rows R6 (2026-10-13): S19j+ identity adjudicated — the "
        "S19j-classic board (BHB42701) on the AML carrier; the am2-s19j-classic "
        "stock topol DB is the third, independent source for that board.",
    ),
    RowOriginEvidence(
        board_target="am2-s19proa",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_CATALOG,
                citation="Antminer-S19-Pro-A-merge-release-20221226124600.bmu per "
                "catalog (MD5 4506c001…; not held; build stamp == the "
                "vendor stock_info release)",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s19pro-a-xil-nand-v1.3.5.tar.gz sha256 "
                "6bfb2e47…7e8e (hwscan DB: BM1398 3x114 interval 2 — the "
                "air S19 Pro population; machine code is the placeholder "
                "BHBXXXX in BOTH vendor DBs)",
            ),
        ),
        story="r-queue-rows R7 (2026-10-13): chip/population vendor-settled but "
        "no real EEPROM code bound — board identity open; distinct from the "
        "Amlogic S19j Pro-A row.",
    ),
    RowOriginEvidence(
        board_target="am3-s19-88",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="Antminer-S19-merge-release-20221227070716.bmu 155,379,647 B "
                "HELD (three byte-identical copies sha256 b1af3d88…a7b0a under "
                "vnish-farm-2026-05-01/stock/x19/{s19,s19-88,s19-126}/; "
 "partition table ships AMLCtrl_BHB42801.bin + BBCtrl_BHB42801.bin + "
                "zynq7007_BHB42801.bin alongside zynq7007_NBS1902.bin; the "
                "filename stamp == the vendor stock_info release)",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s19-88-aml-nand-v1.3.5.tar.gz sha256 "
                "0369a7e8…c5570 (hwscan DB maps 'Antminer S19 (88)' to "
                "42801/BHB42801/21/31 = BM1362 3x88, 44 domains x 2, "
                "interval 2)",
            ),
            RowOriginEvidenceEntry(
                origin="awesome",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="awesome-s19-88-aml-nand-v1.2.6-install.tar.gz sha256 "
                "742a2a84…89dbf + the BB-carrier awesome-s19-88-bb-… "
                "d3782a41…4918f (independent hwscan build maps the same "
                "codes/topology; both fw-info files self-identify miner "
                "'Antminer S19 (88)')",
            ),
        ),
        story="s19-refresh-rows (2026-10-13): beyond-catalog S19 (88) refresh on "
        "the S19j-Pro merge-ladder 88-bin boards (BHB42801/21/31) — a retail "
        "product in both vendor DBs, never bound under the S19j Pro name "
        "(that binds only BHB426xx); NOT the am2-s19 row's BM1398 NBS1902.",
    ),
    RowOriginEvidence(
        board_target="am3-s19-126",
        entries=(
            RowOriginEvidenceEntry(
                origin="stock",
                evidence_class=ROW_ORIGIN_STOCK_HELD,
                citation="Antminer-S19-merge-release-20221227070716.bmu 155,379,647 B "
                "HELD (the same byte-identical merge generation, stored under "
                "the s19-126 model dir too; filename stamp == the vendor "
                "stock_info release)",
            ),
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s19-126-aml-nand-v1.3.5.tar.gz sha256 "
                "777f1f06…79dc2 (hwscan DB maps 'Antminer S19 (126)' to "
                "BHB42841 = BM1362 3x126, 42 domains x 3, interval 2)",
            ),
            RowOriginEvidenceEntry(
                origin="awesome",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="awesome-s19-126-aml-nand-v1.2.6-install.tar.gz sha256 "
                "c18e7bb9…17067 (independent hwscan build maps BHB42841 "
                "identically; fw-info self-identifies miner 'Antminer S19 "
                "(126)')",
            ),
        ),
        story="s19-refresh-rows (2026-10-13): beyond-catalog S19 (126) refresh — "
        "the 126-bin's BHB42841 slice sold under the S19 name; stock_info "
        "2832 W / 29.5 J/TH vs the 88-twin's 3250 W / 34.5 J/TH.",
    ),
    RowOriginEvidence(
        board_target="am3-s19xp-plus",
        entries=(
            RowOriginEvidenceEntry(
                origin="vnish",
                evidence_class=ROW_ORIGIN_IMAGE_HELD,
                citation="vnishru-s19xp-plus-aml-nand-v1.3.5.tar.gz sha256 "
                "a94ee8c3…2a06 (hwscan DB: BHB68707/09 = BM1368 3x108, "
                "12 domains x 9, interval 2, air — NOT the 2022 S19 XP's "
                "BM1366; stock_info names Bitmain's own FR-1.4(250726-"
                "S19-XP+) build)",
            ),
        ),
        story="silicon-rows R9 (2026-10-13): '+'-generation AIR sibling of the "
        "registered am2-s19xp-plus-hydro row (R2) — same vendor DB, same "
        "BM1368 class on both carriers; registered SINGLE-VENDOR under the "
        "R2 precedent (the awesome 1.2.6 DB predates the generation; no "
        "catalog page — the official FR-1.4 image is the second-source "
        "acquisition target).",
    ),
)


def row_origin_evidence(board_target: str) -> RowOriginEvidence | None:
    """Look up the origin-evidence story for a registry row."""
    for row in ROW_ORIGIN_EVIDENCE:
        if row.board_target == board_target:
            return row
    return None


def origin_coverage_scorecard() -> dict[str, int]:
    """Honest scorecard of the post-charter rows' origin-image coverage.

    Counts per (origin, evidence_class) across :data:`ROW_ORIGIN_EVIDENCE`.
    ``rows-with-no-exact-image`` counts rows whose strongest stock entry is
    catalog-only or absent (a unit of that model can still be fingerprinted
    at origin level — just never via a held exact-model image).
    """
    counts: dict[str, int] = {}
    no_exact_image = 0
    for row in ROW_ORIGIN_EVIDENCE:
        stock_classes = [e.evidence_class for e in row.entries if e.origin == "stock"]
        if not stock_classes or ROW_ORIGIN_STOCK_HELD not in stock_classes:
            no_exact_image += 1
        for entry in row.entries:
            key = f"{entry.origin}:{entry.evidence_class}"
            counts[key] = counts.get(key, 0) + 1
    counts["rows-total"] = len(ROW_ORIGIN_EVIDENCE)
    counts["rows-with-no-held-stock-image"] = no_exact_image
    return counts


def render_row_origin_coverage_md() -> str:
    """Render the per-row origin-evidence table as markdown."""
    lines = [
        "| board_target | origin | evidence | citation |",
        "|" + "---|" * 4,
    ]
    for row in ROW_ORIGIN_EVIDENCE:
        for entry in row.entries:
            lines.append(
                f"| {row.board_target} | {entry.origin} | {entry.evidence_class} "
                f"| {entry.citation} |"
            )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 5. The origin x control-board-family install matrix
# ---------------------------------------------------------------------------

#: Matrix cell outcomes, ordered from best to worst.
_CELL_OUTCOMES = ("supported", "runtime-only", "evidence-gap", "absent")

_OUTCOME_RANK = {name: rank for rank, name in enumerate(_CELL_OUTCOMES)}

#: Honest per-cell gap text when a route registry has no fact at all.
_ABSENT_CELL_GAPS: dict[tuple[str, str], str] = {
    ("epic_umcos", "am1"): "ePIC never shipped an am1/S9-class build (roster starts at S19 XP/S19j Pro); no held partition map for any family.",
    ("epic_umcos", "am2"): "ePIC Xilinx carrier exists in the held corpus, but no ePIC unit's /proc/mtd was ever read; a migration route would be a brick vector.",
    ("epic_umcos", "amlogic"): "ePIC Amlogic carrier exists in the held corpus, same partition-map evidence gap.",
    ("epic_umcos", "am3-bb"): "ePIC BeagleBoard carrier exists in the held corpus (their build is a feature flag on the BB build), same evidence gap.",
    ("epic_umcos", "cv1835"): "No ePIC CV1835 roster entry known.",
    ("luxos", "am1"): "LuxOS never shipped an am1/S9-class build; no fleet or corpus evidence of that combination.",
    ("luxos", "amlogic"): "No LuxOS Amlogic build observed in fleet or held corpus.",
    ("luxos", "cv1835"): "No LuxOS CV1835 build observed.",
    ("braiinsos", "am3-bb"): "No BraiinsOS BeagleBone build observed in fleet or held corpus.",
    ("braiinsos", "cv1835"): "No BraiinsOS CV1835 build observed.",
    ("vnish", "am3-bb"): "No VNish BeagleBone build observed (VNish covers Zynq + Amlogic carriers).",
    ("vnish", "cv1835"): "No VNish CV1835 build observed.",
    ("dcentos", "am1"): "am1 persistent self-update is SD-first (dcentos-sd-am1-s9 sd_first_boot) rather than a slot swap; no target_sysupgrade fact.",
    ("dcentos", "amlogic"): "Amlogic self-update rides dcent ota update-fleet (amlogic_rootfs_window), not dcent install target_sysupgrade facts.",
    ("dcentos", "am3-bb"): "No DCENT_OS am3-bb self-update fact (SD-first install lane owns the board).",
    ("dcentos", "cv1835"): "CV1835 is offline-analysis-only in the generated enablement policy.",
    ("stock", "cv1835"): "CV1835 board family is known to the selector (cv1835_emmc_install_transaction) but carries no install fact; offline analysis only.",
}


#: Concrete operator gates for supported cells (named in the cell gap so a
#: GREEN badge never reads as "ungated"). Keys are (origin, board_family).
_SUPPORTED_CELL_GATES: dict[tuple[str, str], str] = {
    ("stock", "am1"): "stock_phase1 two-reboot path; root SSH required.",
    ("stock", "amlogic"): (
        "rootfs-window lab route: restore_verified artifact + root SSH + "
        "matching stock/Amlogic route shape; non-root stock units (lab unit-class) "
        "stay not_ready evidence-gap."
    ),
    ("braiinsos", "am1"): "ubi_replace retains the rollback slot (no repartition).",
    ("vnish", "am1"): "VNish-on-stock rides the identical stock NAND layout (stock_phase1/ubi_replace).",
    ("vnish", "amlogic"): (
        "opt-in only: --accept-vnish-aml-rootfs-window + VnishCgminer state "
        "(cgminer + S11board) + restore-verified artifact + root SSH."
    ),
    ("dcentos", "am2"): "A/B slot swap (self-update); prior slot retained for rollback.",
}


@dataclass(frozen=True)
class OriginMatrixCell:
    """One (origin firmware x control-board family) install capability cell."""

    origin: str
    board_family: str
    route_ids: tuple[str, ...]
    best_outcome: str
    install_methods: tuple[str, ...]
    install_maturities: tuple[str, ...]
    revert: OriginRevertSafety
    detection_surfaces: tuple[str, ...]
    gap: str = ""
    #: Best maturity among the planner-supported facts ("supported" outranks
    #: "experimental"); empty when no supported fact exists.
    best_supported_maturity: str = ""

    @property
    def status(self) -> str:
        """GREEN / PARTIAL / RED operator summary.

        GREEN only for a persistent supported route (planner outcome
        ``supported``). Runtime-only staging and experimental/lab persistent
        routes are PARTIAL; evidence-gap signposts and absent cells are RED.
        """
        if self.best_outcome == "supported":
            # A supported fact may still be maturity=experimental (lab-tier
            # validation); the operator color stays green for planner-truth
            # but the maturity tuple keeps the honesty.
            return "GREEN"
        if self.best_outcome in ("runtime-only",):
            return "PARTIAL"
        return "RED"


def _facts_for_matrix() -> tuple:
    from dcent_toolbox.core.installer import iter_install_support_facts

    return iter_install_support_facts(accept_risk=True)


def build_origin_install_matrix(
    facts: Iterable | None = None,
) -> tuple[OriginMatrixCell, ...]:
    """Derive the C9 matrix from the planner's own route registry.

    Cells are code-derived so the doc, the registry and the planner cannot
    drift: route ids, outcomes, methods and maturities come straight from
    :func:`iter_install_support_facts`; detection surfaces from
    :data:`ORIGIN_SIGNATURES`; revert posture from
    :data:`ORIGIN_REVERT_SAFETY`. Facts whose board family is outside the
    five C9 families (esp32/avalon/innosilicon/whatsminer) are excluded —
    they belong to other hardware lines.
    """
    fact_rows = tuple(facts) if facts is not None else _facts_for_matrix()
    grouped: dict[tuple[str, str], list] = {}
    for fact in fact_rows:
        if fact.source_firmware not in MATRIX_ORIGINS:
            continue
        if fact.board_family not in MATRIX_BOARD_FAMILIES:
            continue
        grouped.setdefault((fact.source_firmware, fact.board_family), []).append(fact)

    cells: list[OriginMatrixCell] = []
    for origin in MATRIX_ORIGINS:
        safety = ORIGIN_REVERT_SAFETY.get(
            origin,
            OriginRevertSafety(
                origin=origin,
                revert_to_stock_route_id="",
                revert_transport="none",
                revert_command="",
                revert_guard="",
                needs_recovery=False,
                post_install_restore=_POST_INSTALL_RESTORE_WIRED,
            ),
        )
        signature = ORIGIN_SIGNATURES.get(origin)
        surfaces = signature.surfaces if signature else ()
        for family in MATRIX_BOARD_FAMILIES:
            rows = grouped.get((origin, family), [])
            if rows:
                route_ids = tuple(sorted({r.route_id for r in rows}))
                outcomes = {r.planner_outcome for r in rows}
                best = min(outcomes, key=lambda o: _OUTCOME_RANK.get(o, 99))
                methods = tuple(sorted({m for r in rows if (m := r.install_method)}))
                maturities = tuple(
                    sorted({m for r in rows if r.install_availability == "available" for m in [r.install_maturity]})
                )
                if best == "supported":
                    supported = [r for r in rows if r.planner_outcome == "supported"]
                    gap = (
                        "Persistent route planner-committed; maturity "
                        f"{'/'.join(maturities) or 'unvalidated'} (experimental = lab-tier validation only). "
                        f"Gate: {_SUPPORTED_CELL_GATES.get((origin, family), 'route gates apply.')}"
                    )
                    other = [r for r in route_ids if r not in {s.route_id for s in supported}]
                    if other:
                        gap += " Other routes in this cell: " + ", ".join(other) + "."
                elif best == "runtime-only":
                    gap = "No persistent route: /tmp runtime staging only; persistent writes are evidence-gap."
                else:
                    gap = "Signpost only: registry rows are evidence-gap; the planner never commits a flash method."
            else:
                route_ids = ()
                best = "absent"
                methods = ()
                maturities = ()
                gap = _ABSENT_CELL_GAPS.get(
                    (origin, family),
                    "No route fact and no observed fleet/corpus combination.",
                )
            supported_maturities = tuple(
                fact.install_maturity
                for fact in rows
                if fact.planner_outcome == "supported"
            )
            best_supported = (
                "supported" if "supported" in supported_maturities
                else (supported_maturities[0] if supported_maturities else "")
            )
            cells.append(
                OriginMatrixCell(
                    origin=origin,
                    board_family=family,
                    route_ids=route_ids,
                    best_outcome=best,
                    install_methods=methods,
                    install_maturities=maturities,
                    revert=safety,
                    detection_surfaces=surfaces,
                    gap=gap,
                    best_supported_maturity=best_supported,
                )
            )
    return tuple(cells)


def cell_for(
    origin: str, board_family: str, cells: Iterable[OriginMatrixCell] | None = None
) -> OriginMatrixCell | None:
    data = tuple(cells) if cells is not None else build_origin_install_matrix()
    for cell in data:
        if cell.origin == origin and cell.board_family == board_family:
            return cell
    return None


def render_matrix_md(cells: Iterable[OriginMatrixCell] | None = None) -> str:
    """Render the origin x family matrix as a GitHub-flavoured markdown table."""
    data = tuple(cells) if cells is not None else build_origin_install_matrix()
    header = "| origin \\ family | am1 Zynq | am2 Zynq | am3 Amlogic | am335x BB | CV1835 |"
    lines = [header, "|" + "---|" * 6]
    for origin in MATRIX_ORIGINS:
        row = [origin]
        for family in MATRIX_BOARD_FAMILIES:
            cell = cell_for(origin, family, data)
            if cell is None:
                row.append("RED absent")
                continue
            badge = {
                "GREEN": "GREEN",
                "PARTIAL": "PARTIAL",
                "RED": "RED",
            }[cell.status]
            if cell.best_outcome == "absent":
                row.append("RED")
            elif badge == "GREEN":
                best_maturity = cell.best_supported_maturity or "supported"
                row.append(f"GREEN ({best_maturity})")
            elif badge == "PARTIAL":
                row.append("PARTIAL (runtime-only)")
            else:
                row.append("RED (evidence-gap)")
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def render_revert_safety_md() -> str:
    """Render the per-origin revert-safety table as markdown."""
    lines = [
        "| origin | revert-to-stock route | transport | needs recovery | verdict |",
        "|" + "---|" * 5,
    ]
    for origin in MATRIX_ORIGINS:
        safety = ORIGIN_REVERT_SAFETY.get(origin)
        if safety is None:
            lines.append(f"| {origin} | (no metadata) | - | - | not-built |")
            continue
        lines.append(
            f"| {origin} | {safety.revert_to_stock_route_id or '-'} "
            f"| {safety.revert_transport} | {'yes' if safety.needs_recovery else 'no'} "
            f"| {safety.verdict} |"
        )
    return "\n".join(lines)
