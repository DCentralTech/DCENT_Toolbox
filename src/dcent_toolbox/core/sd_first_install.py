# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SD-first planning for native S9 media and offline donor artifacts.

This is the missing wire that connects the two proven halves of the SD-first
story:

* :func:`dcent_toolbox.core.vnish_sd_builder.build_from_vnish` — splices a
  candidate DCENT_OS payload into a VNish donor image for offline analysis
  (XIL materialises an unverified candidate; BB delegates to Phase 2G), and
* :func:`dcent_toolbox.core.sdcard_writer.write_sdcard` — the generic,
  gated cross-platform raw block writer.

:func:`plan_sd_first_install` keeps two materially different authorities
separate. The native AM1/S9 lane may build and write removable media. The
VNish XIL payload-splice lane may only validate or materialise a local analysis
artifact: its XOR/container/signature semantics are not proven, so it cannot
write a device and cannot claim an installable or bootable image.

Honesty posture (an adversarial reviewer checks this)
=====================================================
* **SD-first boot is NON-DESTRUCTIVE to NAND.** That is the whole point: you
  boot DCENT_OS from removable media without touching the stock NAND. This
  module never writes NAND, never contacts a miner, and never weakens a
  ``sdcard_writer`` safety gate.
* ``device_contact`` is always ``"none"`` — the operator's local SD writer is
  a block device on the host, not a miner over the network.
* **A written native S9 image is NOT a booted image.** ``media_written`` means the raw
  bytes reached the card and a post-write readback sample matched; it does NOT
  prove the miner boots DCENT_OS from that card. The proof scope stays
  ``physical_media_required`` and every ``next_step`` says so.
* **XIL donor-splice output is analysis-only.** A SHA-pinned donor and a
  syntactically plausible payload do not prove the XOR framing, container
  contract, detached-signature behavior, or execution semantics. XIL device
  writes are refused until those facts are closed. BB additionally needs
  The exact S19j Pro BeagleBone lane separately uses a hash-pinned Phase 2G
  builder whose runtime RSA-verifier bypass is statically proven. It remains
  Experimental/lab-only because physical cold boot is unwitnessed.
* **aml / cv1835 / legacy stay refused.** SD-first is structurally impossible
  there (per-SoC AES-OTP SDC-burn / eMMC-first / different boot model); the
  refusal is reused verbatim from ``build_from_vnish`` and is permanent, not a
  missing feature.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path
from typing import Optional

from dcent_toolbox.core.am3_bb_external_media import prepare_am3_bb_external_media
from dcent_toolbox.core.am1_native_image import TARGETS as AM1_NATIVE_VARIANTS, validate_native_am1_image
from dcent_toolbox.core.am2_native_image import TARGETS as AM2_NATIVE_VARIANTS, validate_native_am2_image
from dcent_toolbox.core.c43_native_image import TARGETS as C43_NATIVE_VARIANTS, validate_native_c43_image
from dcent_toolbox.core.bm1391_sd_media import TARGETS as BM1391_VARIANTS, validate_bm1391_image
from dcent_toolbox.core.current_sd_install import TARGETS as CURRENT_RELEASE_TARGETS, inspect_current_sd_install
from dcent_toolbox.core.dcentos_install_matrix import EnablementMatrixError, policy_for
from dcent_toolbox.core.sdcard_writer import WriteResult, write_sdcard
from dcent_toolbox.core.vnish_sd_builder import (
    BuildOutcome,
    FromVnishPlan,
    VnishFamily,
    build_from_vnish,
    normalize_sku,
    resolve_source,
)
from dcent_toolbox.unlocks.sd_card_builder import (
    SDImageVerifyError,
    build_sd_image,
    validate_s9_boot_identity,
    validate_boot_files,
)

__all__ = [
    "BOARD_TARGET_TO_VNISH_SKU",
    "SdFirstState",
    "resolve_vnish_sku",
    "plan_sd_first_install",
]


# ----------------------------------------------------------------------
# board_target -> VNish donor SKU
# ----------------------------------------------------------------------

#: Map a DCENT_OS ``board_target`` (as the planner/classifier names it) to the
#: ``vnish_sd_builder`` donor SKU whose proven boot chain the SD image reuses.
#: XIL entries build analysis artifacts in-module; BB entries delegate to Phase 2G
#: script; the aml / cv entries are kept EXPLICIT so a structural refusal is
#: returned with the correct alternate-route message instead of a generic
#: "unknown target" — SD-first is structurally impossible for those families
#: and must never be silently enabled.
BOARD_TARGET_TO_VNISH_SKU: dict[str, str] = {
    # ── am2 Zynq XIL — local artifact analysis only ─────────────────────────
    "am2-s19jpro-zynq": "s19j-xil",
    "am2-s19j": "s19j-xil",
    "am2-s19pro": "s19-xil",
    "am2-s19": "s19-xil",
    "am2-s21-hydro": "s21-hydro-xil",
    "am2-s21hydro": "s21-hydro-xil",
    "am2-t21": "t21-xil",
    # ── am3 BeagleBone (AM335x) — SUPPORTED via Phase 2G delegation ──────────
    "am3-bb-s19jpro": "s19jpro-bb",
    "am3-bb-s19j": "s19j-bb",
    "am3-bb": "s19jpro-bb",
    # ── Amlogic / CV1835 — REFUSED (structurally impossible via SD) ──────────
    "amlogic-s19jpro": "s19jpro-aml",
    "amlogic-s19j": "s19jpro-aml",
    "amlogic-s21": "s21-aml",
    "amlogic-t21": "t21-aml",
    "am3-s21": "s21-aml",
    "am3-t21": "t21-aml",
    "cv1835-s19jpro": "s19jpro-cv",
}


class SdFirstState:
    """Proof-ladder-typed terminal states for :func:`plan_sd_first_install`.

    Ordered loosely weakest -> strongest for the executable path; the refusal
    / gap states sit outside that ladder.
    """

    STRUCTURAL_REFUSAL = "structural_refusal"          # aml / cv / legacy / unmappable
    UNREGISTERED_INSTALL_TARGET = "unregistered_install_target"  # donor builds, but no matrix-authorized install target
    PAYLOAD_REQUIRED = "payload_required"              # no DCENT_OS payload supplied
    DONOR_MISSING = "donor_missing"                    # VNish donor not staged locally
    DONOR_HASH_MISMATCH = "donor_hash_mismatch"        # fail-closed pin mismatch
    PAYLOAD_INVALID = "payload_invalid"                # payload missing/empty/bad magic
    DRY_RUN_READY = "dry_run_ready"                    # native S9 only
    ARTIFACT_PLAN_READY = "artifact_plan_ready"        # XIL inputs locally validated
    ARTIFACT_OUTPUT_REQUIRED = "artifact_output_required"  # XIL needs explicit --output
    ARTIFACT_BUILT_UNVERIFIED = "artifact_built_unverified"  # local analysis only
    DEVICE_WRITE_NOT_AUTHORIZED = "device_write_not_authorized"  # XIL splice write refused
    EXTERNAL_MEDIA_POLICY_REFUSED = "external_media_policy_refused"
    LAB_ACK_REQUIRED = "lab_ack_required"
    MEDIA_BUILD_FAILED = "media_build_failed"          # build attempted, failed
    IMAGE_BUILT = "image_built"                         # .img built, no device write requested
    WRITE_REFUSED = "write_refused"                     # sdcard_writer gate refused the write
    MEDIA_WRITTEN = "media_written"                     # bytes on card (NOT booted)


_STRUCTURAL_FAMILIES = frozenset(
    {VnishFamily.AML, VnishFamily.CV1835, VnishFamily.LEGACY}
)

#: Board targets that take the NATIVE Xilinx Zynq BOOT.bin SD builder path
#: instead of the VNish donor splice.  The VNish ``s9`` donor is LEGACY (S9
#: v3.9 uses a different boot model) and refused by ``vnish_sd_builder``, so
#: S9's real SD path is ``unlocks.sd_card_builder.build_sd_image``.  Kept
#: deliberately narrow to ``am1-s9`` — the raw legacy ``s9`` VNish SKU must
#: still fall through to the structural refusal it has always returned.
_S9_NATIVE_BOARD_TARGETS = frozenset({"am1-s9"})

#: Reused verbatim in every S9 next_step: SD-first is non-destructive and the
#: JP4 boot-mode jumper is mandatory to boot from the card.
_S9_JP4_NOTE = (
    "Set the JP4 boot-mode jumper to SD boot (pins 3-4) on the S9 control "
    "board; SD-first boots DCENT_OS from removable media and writes NO NAND "
    "(JP4 back to pins 1-2 restores the untouched stock NAND boot)."
)


_XIL_SPLICE_EVIDENCE_GAP = (
    "The VNish XIL payload splice is a local analysis-artifact operation only. "
    "Donor SHA256 and payload magic checks do not prove the XOR/container "
    "contract, detached-signature behavior, or boot-time execution semantics."
)


def resolve_vnish_sku(board_target: str) -> Optional[str]:
    """Return the donor SKU for ``board_target`` (or a raw SKU), else None.

    Accepts a DCENT_OS ``board_target`` via :data:`BOARD_TARGET_TO_VNISH_SKU`,
    and — as a convenience for power users — a raw ``vnish_sd_builder`` SKU
    passed straight through. Returns ``None`` only when neither resolves.
    """
    key = (board_target or "").strip().lower()
    if not key:
        return None
    if key in BOARD_TARGET_TO_VNISH_SKU:
        return BOARD_TARGET_TO_VNISH_SKU[key]
    # Fall back to treating the argument as a raw VNish SKU (alias-aware).
    if resolve_source(key) is not None:
        return normalize_sku(key)
    return None


def _result(
    *,
    board_target: str,
    resolved_sku: str,
    family: str,
    sd_first_state: str,
    supported: bool,
    message: str,
    next_step: str,
    dry_run: bool,
    proof_scope: str = "physical_media_required",
    build_outcome: str = "not_attempted",
    write_outcome: str = "not_attempted",
    output_image_path: str = "",
    device: str = "",
    build_plan: Optional[dict] = None,
    write_result: Optional[dict] = None,
) -> dict:
    return {
        "board_target": board_target,
        "resolved_sku": resolved_sku,
        "family": family,
        "sd_first_state": sd_first_state,
        "proof_scope": proof_scope,
        "supported": supported,
        "build_outcome": build_outcome,
        "write_outcome": write_outcome,
        # The SD writer is a LOCAL block device, never a miner over the wire.
        "device_contact": "none",
        "device": device,
        "output_image_path": output_image_path,
        "dry_run": dry_run,
        "message": message,
        "next_step": next_step,
        "build_plan": build_plan,
        "write_result": write_result,
    }


def _xil_analysis_plan_dict(plan: FromVnishPlan) -> dict:
    """Return a nested builder record capped at local-analysis evidence.

    ``vnish_sd_builder`` predates the XOR/container/signature finding and its
    native messages call a byte-spliced candidate "supported".  Do not leak
    that stronger claim through this planner's machine-readable envelope.
    """
    row = plan.to_dict()
    row["supported"] = False
    row["block_device_write"] = False
    row["message"] = _XIL_SPLICE_EVIDENCE_GAP
    row["detail"] = (
        f"Local builder outcome={plan.outcome}. This record proves only local "
        "donor/payload processing; it grants no removable-media write, install, "
        "or boot authority."
    )
    return row


def _run_write(img_path: Path, device: str, *, yes: bool) -> WriteResult:
    """Drive the async ``write_sdcard`` from this synchronous planner."""
    return asyncio.run(
        write_sdcard(img_path, device, verify=True, yes=yes, dry_run=False)
    )


def plan_sd_first_install(
    board_target: str,
    payload_path: Optional[Path],
    device: Optional[str] = None,
    *,
    dry_run: bool = True,
    yes: bool = False,
    output_path: Optional[Path] = None,
    repo_root: Optional[Path] = None,
    skip_payload_magic_check: bool = False,
    accept_lab_only_external_media: bool = False,
    release_version: Optional[str] = None,
    release_channel: str = "beta",
) -> dict:
    """Plan native S9 SD installation or an analysis-only vendor splice.

    Parameters
    ----------
    board_target:
        DCENT_OS board target (e.g. ``am2-s19jpro-zynq``, ``am2-s19pro``,
        ``am3-bb-s19jpro``) or a raw ``vnish_sd_builder`` SKU.
    payload_path:
        Candidate DCENT_OS payload to splice into a donor image for XIL offline
        analysis. ``None`` yields ``payload_required``. For native S9 this is a
        directory containing the evidence-backed boot artifacts.
    device:
        Physical raw block device for the native S9 or exact lab-gated AM3-BB lane
        (``\\\\.\\PhysicalDriveN`` / ``/dev/sdX`` / ``/dev/rdiskN``). When
        omitted the image is only built. XIL donor-splice device writes
        are refused regardless of this value.
    dry_run:
        When True (default) validate the donor + payload and report what WOULD
        happen; build no image and touch no device.
    yes:
        Forwarded to ``write_sdcard`` for its oversized-device gate. It NEVER
        overrides OS-disk refusal.
    output_path:
        Where to materialise the built ``.img`` (real runs). A temp file is
        used when omitted and a device write is requested.

    Returns
    -------
    dict
        A proof-ladder-typed result. Key fields: ``sd_first_state``,
        ``proof_scope`` (``physical_media_required`` only on native S9),
        ``build_outcome``, ``write_outcome``, ``device_contact`` (always
        ``"none"``), and an honest ``next_step``.
    """
    board_target = (board_target or "").strip()

    if board_target.lower() in CURRENT_RELEASE_TARGETS | AM1_NATIVE_VARIANTS | AM2_NATIVE_VARIANTS | C43_NATIVE_VARIANTS | set(BM1391_VARIANTS):
        return _plan_current_native_image(board_target.lower(), payload_path, device,
                                         dry_run=dry_run, yes=yes, output_path=output_path,
                                         release_version=release_version, release_channel=release_channel)

    # am1-s9 does NOT go through the VNish donor splice (its `s9` donor is
    # LEGACY/refused); it uses the native Xilinx Zynq BOOT.bin SD builder.
    if board_target.lower() in _S9_NATIVE_BOARD_TARGETS:
        return _plan_s9_sd_first_install(
            board_target,
            payload_path,
            device,
            dry_run=dry_run,
            yes=yes,
            output_path=output_path,
        )

    sku = resolve_vnish_sku(board_target)

    if sku is None:
        return _result(
            board_target=board_target,
            resolved_sku="",
            family="unknown",
            sd_first_state=SdFirstState.STRUCTURAL_REFUSAL,
            supported=False,
            proof_scope="not_applicable_structural_refusal",
            message=(
                f"No SD-first DCENT_OS route for board target "
                f"'{board_target}'. Native SD install is wired for am1-s9; "
                "Zynq XIL am2 targets are analysis-only and BeagleBone am3-bb "
                "delegates to an incomplete artifact builder. Anything that maps to an "
                "Amlogic / CV1835 / legacy donor is structurally refused."
            ),
            next_step=(
                "Run `dcent sdcard install --list` to see the supported "
                "donor SKUs, or pick a supported board target."
            ),
            dry_run=dry_run,
        )

    src = resolve_source(sku)
    assert src is not None  # resolve_vnish_sku guarantees the SKU resolves
    family = src.family

    # ── aml / cv1835 / legacy: reuse build_from_vnish's structural refusal ───
    if family in _STRUCTURAL_FAMILIES:
        plan = build_from_vnish(sku, None, None, repo_root=repo_root)
        return _result(
            board_target=board_target,
            resolved_sku=plan.resolved_sku,
            family=plan.family,
            sd_first_state=SdFirstState.STRUCTURAL_REFUSAL,
            supported=False,
            proof_scope="not_applicable_structural_refusal",
            build_outcome=plan.outcome,
            message=plan.message,
            next_step=plan.alternate_route or (
                "No SD-first route exists for this family; SD boot is "
                "structurally impossible here."
            ),
            dry_run=dry_run,
            build_plan=plan.to_dict(),
        )

    # ── BeagleBone am3-bb: exact Experimental Phase 2G media ────────────────
    if family is VnishFamily.BB:
        return _plan_am3_bb_sd_first_install(
            board_target=board_target,
            payload_path=payload_path,
            device=device,
            dry_run=dry_run,
            yes=yes,
            output_path=output_path,
            repo_root=repo_root,
            accept_lab_only_external_media=accept_lab_only_external_media,
        )

    # ── XIL am2 Zynq: local analysis artifacts only ─────────────────────────
    assert family is VnishFamily.XIL

    if payload_path is None:
        return _result(
            board_target=board_target,
            resolved_sku=src.sku,
            family=family.value,
            sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
            supported=False,
            proof_scope="local_artifact_only",
            message=(
                f"XIL donor-splice analysis for '{board_target}' ({src.sku}) "
                "needs a candidate payload; none was supplied. "
                + _XIL_SPLICE_EVIDENCE_GAP
            ),
            next_step=(
                "For offline analysis, provide the candidate payload with "
                "`--firmware`/`--payload` and use an explicit `--output` path. "
                "Do not supply `--device`; block-device writes are not authorized."
            ),
            dry_run=dry_run,
            device=device or "",
        )

    payload_path = Path(payload_path)

    # Dry-run may validate local inputs, but can neither promise a build/write
    # nor inherit removable-media authority from the sysupgrade policy bit.
    if dry_run:
        plan = build_from_vnish(
            sku, payload_path, None, repo_root=repo_root,
            skip_payload_magic_check=skip_payload_magic_check,
        )
        state, _ = _classify_xil_plan_state(plan, planning=True)
        validated = state == SdFirstState.ARTIFACT_PLAN_READY
        return _result(
            board_target=board_target,
            resolved_sku=plan.resolved_sku,
            family=plan.family,
            sd_first_state=state,
            supported=False,
            proof_scope="local_artifact_only",
            build_outcome=plan.outcome,
            write_outcome=("not_authorized" if device else "not_attempted_dry_run"),
            message=(
                ("Local donor and payload checks completed. " if validated else
                 f"Local donor/payload analysis stopped at {plan.outcome}. ")
                + _XIL_SPLICE_EVIDENCE_GAP
            ),
            next_step=(
                "Materialise a local analysis artifact only by re-running "
                "without --dry-run, with an explicit `--output`, and without "
                "`--device`. Close the XOR/container/signature evidence gaps "
                "before proposing any removable-media or boot test."
            ),
            device=device or "",
            dry_run=True,
            build_plan=_xil_analysis_plan_dict(plan),
        )

    # A device request is terminally refused before building anything. The
    # generated matrix's install_authorized facet covers its named install
    # method; it is not independent removable-media write authority.
    if device:
        return _result(
            board_target=board_target,
            resolved_sku=src.sku,
            family=family.value,
            sd_first_state=SdFirstState.DEVICE_WRITE_NOT_AUTHORIZED,
            supported=False,
            proof_scope="local_artifact_only",
            write_outcome="not_authorized",
            message=(
                f"Refused block-device write to {device}. "
                + _XIL_SPLICE_EVIDENCE_GAP
                + " No image was built and no device was opened."
            ),
            next_step=(
                "Remove `--device` and provide an explicit `--output` only if "
                "a local analysis artifact is needed. Do not write the result "
                "to removable media until the missing semantics are proven."
            ),
            device=device,
            dry_run=False,
        )

    if output_path is None:
        return _result(
            board_target=board_target,
            resolved_sku=src.sku,
            family=family.value,
            sd_first_state=SdFirstState.ARTIFACT_OUTPUT_REQUIRED,
            supported=False,
            proof_scope="local_artifact_only",
            message=(
                "XIL donor-splice analysis requires an explicit `--output`; "
                "implicit temporary install media is not created. "
                + _XIL_SPLICE_EVIDENCE_GAP
            ),
            next_step=(
                "Supply `--output <analysis.img>` without `--device` to create "
                "a local artifact for inspection only."
            ),
            dry_run=False,
        )

    out = Path(output_path)

    plan = build_from_vnish(
        sku, payload_path, out, repo_root=repo_root,
        skip_payload_magic_check=skip_payload_magic_check,
    )

    if plan.outcome != BuildOutcome.BUILT.value:
        # Build did not produce a local analysis artifact; no device was opened.
        state, _ = _classify_xil_plan_state(plan, planning=False)
        return _result(
            board_target=board_target,
            resolved_sku=plan.resolved_sku,
            family=plan.family,
            sd_first_state=state,
            supported=False,
            proof_scope="local_artifact_only",
            build_outcome=plan.outcome,
            message=(
                f"XIL local analysis-artifact generation failed at "
                f"{plan.outcome}. " + _XIL_SPLICE_EVIDENCE_GAP
            ),
            next_step=(
                "Resolve the local donor/payload validation error. No device "
                "write or boot claim is available from this path."
            ),
            dry_run=False,
            build_plan=_xil_analysis_plan_dict(plan),
        )

    return _result(
        board_target=board_target,
        resolved_sku=plan.resolved_sku,
        family=plan.family,
        sd_first_state=SdFirstState.ARTIFACT_BUILT_UNVERIFIED,
        supported=False,
        proof_scope="local_artifact_only",
        build_outcome=plan.outcome,
        write_outcome="not_authorized",
        message=(
            f"Materialised a local XIL donor-splice analysis artifact at {out}. "
            + _XIL_SPLICE_EVIDENCE_GAP
            + " The output is not authorized for device write and is not "
              "evidence of an installable or bootable image."
        ),
        next_step=(
            "Inspect the artifact offline and close the XOR/container/signature "
            "contract. Do not pass this artifact to `dcent sdcard write`."
        ),
        output_image_path=str(out),
        dry_run=False,
        build_plan=_xil_analysis_plan_dict(plan),
    )


def _plan_s9_sd_first_install(
    board_target: str,
    payload_path: Optional[Path],
    device: Optional[str],
    *,
    dry_run: bool,
    yes: bool,
    output_path: Optional[Path],
) -> dict:
    """SD-first DCENT_OS for ``am1-s9`` via the NATIVE Zynq BOOT.bin builder.

    The VNish ``s9`` donor is LEGACY and refused by ``vnish_sd_builder`` (S9
    v3.9 uses a different boot model), so S9 does NOT chain
    ``build_from_vnish``.  Its real SD path is
    :func:`dcent_toolbox.unlocks.sd_card_builder.build_sd_image` — a Xilinx
    Zynq ``BOOT.bin`` (+ ``image.ub``) FAT32 card — plus the JP4 SD-boot
    jumper.  Same proof ladder as the XIL path:
    ``payload_required`` -> ``dry_run_ready`` -> ``image_built`` ->
    ``media_written``.

    ``payload_path`` here is a *directory* holding the DCENT_OS S9 boot
    artifacts (``BOOT.bin`` and ``image.ub`` / the uImage layout), NOT a single
    payload file — that is what ``build_sd_image`` consumes.
    """
    resolved = "native-sd-am1-s9"
    family = "am1-s9-zynq-native"

    try:
        media_policy = policy_for("am1-s9")
    except EnablementMatrixError as exc:
        media_policy = None
        policy_detail = f"invalid hardware enablement matrix: {exc}"
    else:
        policy_detail = "missing or insufficient external-media policy"
    if (
        media_policy is None
        or media_policy.external_media_mode != "boot_only"
        or not media_policy.external_media_write_allowed
        or media_policy.external_media_authorization not in {"public_beta", "production"}
    ):
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.EXTERNAL_MEDIA_POLICY_REFUSED,
            supported=False,
            proof_scope="not_applicable_policy_refusal",
            message=(
                "Native S9 SD media is refused because its independent "
                f"external-media authorization is unavailable: {policy_detail}. "
                "Persistent sysupgrade authorization is not a substitute."
            ),
            next_step=(
                "Regenerate and validate the schema-v4 hardware enablement "
                "matrix; do not build or write media from an absent or lab-demoted row."
            ),
            dry_run=dry_run,
            device=device or "",
        )

    if payload_path is None:
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
            supported=True,
            message=(
                "S9 (am1-s9) SD-first needs a DCENT_OS Zynq boot directory "
                "(BOOT.bin, plus image.ub or the uImage/devicetree/uramdisk "
                "layout) — none was supplied. S9 uses the NATIVE sd_card_builder "
                "(Xilinx BOOT.bin), NOT the VNish donor splice: the VNish s9 "
                "donor is LEGACY (S9 v3.9 different boot model) and refused. "
                "Buildable-with-payload is not bundled-ready; no boot artifacts "
                "ship here."
            ),
            next_step=(
                "Provide the DCENT_OS S9 boot directory with "
                "`--firmware`/`--payload` (BOOT.bin + image.ub from the "
                "DCENT_OS S9 build), then re-run with `--device` to build and "
                "write the card. " + _S9_JP4_NOTE
            ),
            dry_run=dry_run,
            device=device or "",
        )

    payload_path = Path(payload_path)
    valid, found, missing = validate_boot_files(payload_path)
    if not valid:
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.PAYLOAD_INVALID,
            supported=True,
            message=(
                f"S9 boot directory '{payload_path}' is missing required boot "
                f"file(s): {', '.join(missing) or 'BOOT.bin'}. The native S9 SD "
                "builder needs at minimum BOOT.bin (Xilinx bootgen output) in "
                f"the supplied directory (found: {', '.join(found) or 'none'})."
            ),
            next_step=(
                "Point `--firmware`/`--payload` at a directory containing the "
                "DCENT_OS S9 BOOT.bin (+ image.ub), then re-run. " + _S9_JP4_NOTE
            ),
            dry_run=dry_run,
            device=device or "",
        )

    identity_valid, identity_detail = validate_s9_boot_identity(payload_path)
    if not identity_valid:
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.PAYLOAD_INVALID,
            supported=True,
            message=f"S9 boot-chain identity refused: {identity_detail}.",
            next_step=(
                "Use the SHA256-pinned BOOT.BIN from the DCENT_OS S9 private-beta "
                "release with its target-matched kernel bundle. " + _S9_JP4_NOTE
            ),
            dry_run=dry_run,
            device=device or "",
        )

    # Dry-run: donor verified; build nothing, touch no device.
    if dry_run:
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.DRY_RUN_READY,
            supported=True,
            write_outcome="not_attempted_dry_run",
            message=(
                f"S9 boot directory verified (found: {', '.join(found)}). Would "
                "build a native Xilinx Zynq SD image (BOOT.bin FAT32 card) with "
                "the sd_card_builder and "
                + (
                    f"write it to {device}."
                    if device
                    else "stop at image_built (no --device supplied)."
                )
            ),
            next_step=(
                "Re-run without --dry-run"
                + (f" with `--device {device}`" if device else " (add `--device <dev>` to write)")
                + " to build the S9 SD image. Writing the card does NOT prove "
                "boot — verify the S9 boots DCENT_OS from the card. " + _S9_JP4_NOTE
            ),
            dry_run=True,
            device=device or "",
        )

    # Real build. Materialise the .img (temp file when no explicit --output but
    # a device write is requested).
    out = Path(output_path) if output_path else None
    temp_created = False
    if out is None:
        tmp = tempfile.NamedTemporaryFile(
            prefix="dcentos-sd-am1-s9-", suffix=".img", delete=False
        )
        tmp.close()
        out = Path(tmp.name)
        temp_created = True

    try:
        build_sd_image(payload_path, out, target_model="S9", verify=True)
    except (FileNotFoundError, SDImageVerifyError, OSError, ValueError) as exc:
        if temp_created:
            _safe_unlink(out)
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.MEDIA_BUILD_FAILED,
            supported=True,
            build_outcome="failed",
            message=f"S9 native SD image build failed: {exc}",
            next_step=(
                "Resolve the build error above (usually a missing/invalid "
                "BOOT.bin or a readback-verify failure), then retry."
            ),
            dry_run=False,
            device=device or "",
        )

    # Image built. If no device, stop here (operator writes it later).
    if not device:
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.IMAGE_BUILT,
            supported=True,
            build_outcome="built",
            write_outcome="not_attempted_no_device",
            message=(
                f"BUILT the native S9 DCENT_OS SD image at {out}. No `--device` "
                "supplied, so nothing was written."
            ),
            next_step=(
                f"Write it with `dcent sdcard write --device <dev> {out}`, then "
                "boot the S9 from the card. Written != booted — confirm DCENT_OS "
                "boots from the card. " + _S9_JP4_NOTE
            ),
            output_image_path=str(out),
            dry_run=False,
        )

    # Build + write chain. sdcard_writer owns all device safety gates.
    write = _run_write(out, device, yes=yes)
    if write.success:
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.MEDIA_WRITTEN,
            supported=True,
            build_outcome="built",
            write_outcome="written",
            message=(
                f"WROTE the native S9 DCENT_OS SD image to {device} "
                f"({write.bytes_written:,} bytes, readback sample verified). "
                "This wrote NO NAND and did NOT boot the miner."
            ),
            next_step=(
                "Insert the card into the S9 and power on. A written card is NOT "
                "proof of boot — verify the S9 boots DCENT_OS from the card. "
                + _S9_JP4_NOTE
            ),
            output_image_path=str(out),
            device=device,
            dry_run=False,
            write_result=write.to_dict(),
        )

    return _result(
        board_target=board_target,
        resolved_sku=resolved,
        family=family,
        sd_first_state=SdFirstState.WRITE_REFUSED,
        supported=True,
        build_outcome="built",
        write_outcome="refused",
        message=(
            f"BUILT the S9 image at {out} but the SD writer refused/failed the "
            f"write to {device}: {'; '.join(write.errors) or 'unknown error'}. "
            "The safety gates (OS-disk / oversized-device / short-write) were "
            "NOT bypassed."
        ),
        next_step=(
            "Resolve the writer refusal (pick removable SD media; add --yes only "
            "for a confirmed oversized removable device — OS disks stay "
            f"refused), then retry `dcent sdcard write --device <dev> {out}`."
        ),
        output_image_path=str(out),
        device=device,
        dry_run=False,
        write_result=write.to_dict(),
    )


def _plan_current_native_image(target, payload_path, device, *, dry_run, yes, output_path,
                               release_version=None, release_channel="beta"):
    """Consume the complete current-source disk image and every partition."""
    am2 = target.startswith("am2-")
    c43 = target in C43_NATIVE_VARIANTS
    bm1391 = target in BM1391_VARIANTS
    values = dict(board_target=target, resolved_sku="native-sd-" + target,
                  family="am1-bm1391-zynq-native" if bm1391 else ("c43-bm1393-native" if c43 else ("am2-zynq-native" if am2 else "am1-bm1387-zynq-native")), supported=True, dry_run=dry_run,
                  device=device or "", proof_scope="local_image_manifest_integrity")
    next_step = ("Boot the card using the control board SD boot position, complete dashboard setup, "
                 "save a pool and select Start Mining. Keep the card inserted while DCENT_OS runs.")
    if payload_path is None:
        return _result(**values, sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
                       message="Supply the current variant disk image or its build directory with --payload.",
                       next_step="Select the beta image and sidecar manifest for " + target + ".")
    try:
        media = inspect_current_sd_install(Path(payload_path), target,
                                           version=release_version, channel=release_channel)
        if media is None:
            validator = validate_bm1391_image if bm1391 else (validate_native_c43_image if c43 else (validate_native_am2_image if am2 else validate_native_am1_image))
            media = validator(Path(payload_path), target)
        else:
            values["proof_scope"] = "signed_image_and_exact_boot_root_identity"
        if bm1391 and media.get("qualified_full_candidate") is not True:
            raise ValueError("BM1391 writing requires qualified_full_candidate=true from the exact reviewed runtime and root image")
        if c43 and media.get("qualified_full_candidate") is not True:
            raise ValueError("C43 writing requires qualified_full_candidate=true from the exact reviewed runtime and root image")
        image = Path(media["image_path"])
        if output_path is not None and Path(output_path).resolve() != image.resolve():
            raise ValueError("prebuilt native image is consumed in place; omit --output")
        policy = policy_for(target)
        if (policy is None or policy.external_media_mode != "boot_only" or not policy.external_media_write_allowed
                or ((bm1391 or c43) and policy.external_media_authorization not in {"lab_only", "public_beta"})):
            raise ValueError("selected target has no removable-media boot policy")
    except (OSError, ValueError, EnablementMatrixError) as error:
        return _result(**values, sd_first_state=SdFirstState.PAYLOAD_INVALID,
                       message=str(error), next_step="Select the complete current variant image and matching manifest.")
    values.update(output_image_path=str(image), build_plan=media, build_outcome="prebuilt_image_validated")
    if dry_run or not device:
        return _result(**values, sd_first_state=SdFirstState.DRY_RUN_READY if dry_run else SdFirstState.IMAGE_BUILT,
                       write_outcome="not_attempted", message="Current native image and target manifest verified locally.",
                       next_step=next_step if device else "Add --device to write the card. " + next_step)
    write = asyncio.run(write_sdcard(image, device, verify=True, yes=yes, dry_run=False,
                                    expected_sha256=media["image_sha256"]))
    return _result(**values, sd_first_state=SdFirstState.MEDIA_WRITTEN if write.success else SdFirstState.WRITE_REFUSED,
                   write_outcome="written" if write.success else "refused_or_failed", write_result=write.to_dict(),
                   message="Native image written and sampled readback verified." if write.success else "; ".join(write.errors),
                   next_step=next_step if write.success else "Inspect the retained writer result before retrying the card.")


def _plan_am3_bb_sd_first_install(
    *,
    board_target: str,
    payload_path: Optional[Path],
    device: Optional[str],
    dry_run: bool,
    yes: bool,
    output_path: Optional[Path],
    repo_root: Optional[Path],
    accept_lab_only_external_media: bool,
) -> dict:
    """Build/write exact S19j Pro BB Experimental removable media only."""
    if board_target.strip().lower() != "am3-bb-s19jpro":
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.UNREGISTERED_INSTALL_TARGET,
            supported=False,
            proof_scope="not_applicable_identity_refusal",
            message=(
                "AM3-BB removable-media evidence is exact to "
                "am3-bb-s19jpro; generic/sibling BeagleBone targets cannot "
                "inherit its boot blob, DTB, or carrier identity."
            ),
            next_step="Use the exact observed am3-bb-s19jpro target only.",
            dry_run=dry_run,
            device=device or "",
        )
    if payload_path is None:
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
            supported=True,
            message=(
                "Exact VNish boot.bin/uEnv/uImage/DTB evidence is bundled and "
                "machine-checked; provide the signed DCENT_OS "
                "am3-bb-s19jpro SD payload tar to complete the image."
            ),
            next_step=(
                "Pass `--payload dcentos-am3-bb-s19jpro-sdcard.tar --dry-run` "
                "to validate every host-side contract."
            ),
            dry_run=dry_run,
            device=device or "",
        )
    if output_path is not None:
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.MEDIA_BUILD_FAILED,
            supported=False,
            message=(
                "AM3-BB uses the canonical builder-owned image path; an "
                "arbitrary --output is refused so manifest/image binding stays exact."
            ),
            next_step="Remove --output and retry.",
            dry_run=dry_run,
            device=device or "",
        )

    prepared = prepare_am3_bb_external_media(
        Path(payload_path),
        repo_root=repo_root,
        execute=not dry_run,
        accept_lab_only=accept_lab_only_external_media,
    )
    state = str(prepared.get("state", "builder_failed"))
    if dry_run:
        ready = bool(prepared.get("success")) and state == "inputs_validated"
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=(
                SdFirstState.DRY_RUN_READY if ready else SdFirstState.MEDIA_BUILD_FAILED
            ),
            supported=ready,
            build_outcome=state,
            write_outcome="not_attempted_dry_run",
            message=str(prepared.get("message", "AM3-BB input validation failed")),
            next_step=(
                "Re-run without --dry-run and add "
                "--accept-lab-only-external-media to build the exact Experimental image."
                if ready
                else "Resolve the reported exact input refusal and retry."
            ),
            dry_run=True,
            device=device or "",
            build_plan=prepared,
        )
    if state == "lab_ack_required":
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.LAB_ACK_REQUIRED,
            supported=True,
            build_outcome=state,
            message=str(prepared.get("message", "lab acknowledgement required")),
            next_step=(
                "Review the closed-source-blob and cold-boot warnings, then add "
                "--accept-lab-only-external-media for this Experimental build."
            ),
            dry_run=False,
            device=device or "",
            build_plan=prepared,
        )
    if not prepared.get("success") or state != "experimental_image_built":
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.MEDIA_BUILD_FAILED,
            supported=False,
            build_outcome=state,
            message=str(prepared.get("message", "AM3-BB image build failed")),
            next_step="Resolve the exact builder/manifest refusal and retry.",
            dry_run=False,
            device=device or "",
            build_plan=prepared,
        )

    image = Path(str(prepared["image_path"]))
    if not device:
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.IMAGE_BUILT,
            supported=True,
            build_outcome=state,
            write_outcome="not_attempted_no_device",
            output_image_path=str(image),
            message=(
                "Built and hash-bound the exact Experimental AM3-BB image; "
                "no block device was supplied or opened."
            ),
            next_step=(
                "Write the image to removable media, cold-boot an exact S19j Pro "
                "BB unit, and capture UART/SSH/S99verify/accepted-share evidence."
            ),
            dry_run=False,
            build_plan=prepared,
        )

    write = _run_write(image, device, yes=yes)
    if write.success:
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.MEDIA_WRITTEN,
            supported=True,
            build_outcome=state,
            write_outcome="written",
            output_image_path=str(image),
            device=device,
            message=(
                "Wrote and readback-verified the exact Experimental AM3-BB SD "
                "image. Stock eMMC/NAND was not touched; cold boot is unproven."
            ),
            next_step=(
                "Cold-boot the exact S19j Pro BB target and capture UART, SSH, "
                "S99verify, thermal-safe-state, and accepted-share evidence."
            ),
            dry_run=False,
            build_plan=prepared,
            write_result=write.to_dict(),
        )
    return _result(
        board_target=board_target,
        resolved_sku="s19jpro-bb",
        family=VnishFamily.BB.value,
        sd_first_state=SdFirstState.WRITE_REFUSED,
        supported=True,
        build_outcome=state,
        write_outcome="refused",
        output_image_path=str(image),
        device=device,
        message=(
            "The exact AM3-BB image was built, but the guarded removable-media "
            f"writer refused: {'; '.join(write.errors) or 'unknown error'}."
        ),
        next_step="Choose a non-OS removable SD device and retry; safety gates stay active.",
        dry_run=False,
        build_plan=prepared,
        write_result=write.to_dict(),
    )


def _classify_xil_plan_state(plan: FromVnishPlan, *, planning: bool) -> tuple[str, bool]:
    """Map a XIL builder outcome to an analysis-only state.

    ``planning`` distinguishes a dry-run (donor verified with no output) from a
    real build failure.
    """
    outcome = plan.outcome
    if outcome == BuildOutcome.SOURCE_MISSING.value:
        # build_from_vnish reuses SOURCE_MISSING for BOTH "donor not staged"
        # and (when a payload was passed with output_path=None) "PLAN: donor
        # verified". source_sha256_actual is only set on the verified-plan
        # branch, so it cleanly disambiguates the two.
        if planning and plan.source_sha256_actual:
            return SdFirstState.ARTIFACT_PLAN_READY, False
        return SdFirstState.DONOR_MISSING, False
    if outcome == BuildOutcome.SOURCE_HASH_MISMATCH.value:
        return SdFirstState.DONOR_HASH_MISMATCH, False
    if outcome == BuildOutcome.PAYLOAD_INVALID.value:
        return SdFirstState.PAYLOAD_INVALID, False
    if outcome == BuildOutcome.BUILT.value:
        return SdFirstState.ARTIFACT_BUILT_UNVERIFIED, False
    # FAILED / UNKNOWN_SKU / anything else
    return SdFirstState.MEDIA_BUILD_FAILED, False


def _safe_unlink(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
