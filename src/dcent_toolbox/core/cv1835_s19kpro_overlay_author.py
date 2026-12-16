# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CV1835 s19kpro overlay PACKAGE author — authoring + offline rehearsal only.

THE FROZEN PUBLIC CONTRACT for the s19kpro rail. Since the rail-
parameterized generalization (2026-11-07, the cv-author2 lane) this
module is a thin façade: every law below lives in
:mod:`dcent_toolbox.core.cv1835_overlay_author` (the shared author core
+ the per-rail held-donor descriptor table ``CV1835_STOCK_DONORS``);
this module binds that core to the s19kpro row and keeps the landed
names, signatures, and refusal messages. The evidence record:

The platform ground-truth rail's package composer (CVITEK-DONOR-RE §5b,
this lane): composes the DCENT persistent overlay PACKAGE for
``cv1835-s19kpro`` from the inputs our build system owns, welding every
input to a sha256 pin and the whole package to the REGISTERED admission
reference — then proves it on the desk (install-plan dry-run + offline
twin + SIG-span transparency + the admission probe contract simulated
clean). No device, no writes, no execution surface: the promotion gate
law below denies every execution path by construction.

The composition (the VNish 1.3.6 production shape, our fail-open entry
and no setuid — donor-RE §3/§4.3):

* ``runtime/dcent-cv-overlay.tar.gz`` — the staged runtime package
  (:func:`dcent_toolbox.core.cv_overlay_package.build_cv_overlay_package`
  output: overlay payload + the ``dcent_boot.sh`` runtime takeover + the
  structural uninstall + its manifest) that lands at ``/nvdata/dcentos``.
* ``p3-startup/startup-member.gz`` — the appended gzip'd newc member
  (``etc/init.d/S78dcentos``, mode 0755, fail-open body: exec the staged
  entry only if present + executable, else ``exit 0``) that rides p3
  BEYOND the SIG-signed first-member span.
* ``manifest.json`` — the typed manifest: ``board_target``, the admission
  reference it welds to, the appended-span geometry, and
  ``install_mode=authoring_denied``.

Inputs are held bytes or nothing: the stock p3 image must hash to the
reference registered in
:data:`dcent_toolbox.core.cv1835_overlay_admission.CV1835_STOCK_P3_REFERENCES`
(never a cross-model reference, never a guess); the runtime payload must
be a DCENT_OS cvitek rootfs-overlay export carrying the exact board
identity. Anything not held refuses with the gap named.

The SIG-span law this package rides (donor-RE §3.5, tier honest):
``cvi_verify`` hashes spans whose lengths come from the SIG-partition
image-size record, not the whole 32 MiB window — so an append strictly
beyond the stock first member is verify-transparent BY CONSTRUCTION.
Desk-tier law (disassembly + VNish production corroboration on 13 cells);
bench confirmation remains an admission-tier fact per unit (risk R5).

The promotion gate law (absolute, every artifact below carries it):
DESK-BUILD + OFFLINE-REHEARSAL now; EXECUTION-DENIED until the cv1835
promotion gate flips (dcentos/docs/CV1835_STATUS.md law: board
Unsupported, evidence-only) — and the stock-booted-unit NO case of the
trust-anchor verdict 6822c0fb1 stands regardless. No executor leg exists
in this module on purpose; the honest refusal stubs at the bottom name
the gate and refuse forever-until-flipped.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, NoReturn

from dcent_toolbox.core import cv1835_overlay_author as _core
from dcent_toolbox.core.cv1835_overlay_author import (
    Cv1835OverlayPackage,
    Cv1835StockDonorDescriptor,
    CV1835_STOCK_DONORS,
    HELD_COMPARISON_PACKAGE_REL,
    HELD_COMPARISON_PACKAGE_SHA256,
    VNISH_1_3_6_PRODUCTION_SHAPE,
)

__all__ = [
    "S19KPRO_BOARD_TARGET",
    "S19KPRO_COMPILE_TIME_LINE2",
    "INSTALL_MODE_AUTHORING_DENIED",
    "PROMOTION_GATE_DENIAL",
    "HELD_STOCK_DONOR_REL",
    "HELD_STOCK_DONOR_SHA256",
    "HELD_STOCK_DONOR_CORROBORATING_REL",
    "HELD_STOCK_MEMBER_NAME",
    "HELD_COMPARISON_PACKAGE_REL",
    "HELD_COMPARISON_PACKAGE_SHA256",
    "VNISH_1_3_6_PRODUCTION_SHAPE",
    "PACKAGE_MANIFEST_NAME",
    "RUNTIME_PACKAGE_MEMBER",
    "STARTUP_MEMBER_NAME",
    "Cv1835AuthorError",
    "HeldInputAbsentError",
    "AuthoringExecutionDeniedError",
    "Cv1835S19kproOverlayPackage",
    "held_s19kpro_stock_p3_image",
    "compose_cv1835_s19kpro_overlay_package",
    "rehearse_cv1835_s19kpro_overlay_authoring",
    "evaluate_sig_span_transparency",
    "simulated_clean_unit_observations",
    "vnish_production_comparison",
    "stage_package_to_device",
    "apply_startup_member_to_device",
]

S19KPRO_BOARD_TARGET = "cv1835-s19kpro"

# The same-build model discriminator (compile_time line 2, donor-RE §1 /
# CV-STOCK-P3-REFERENCES §2): attributes a unit to this cell. Kept welded
# to the admission module's registered row by the tests (and to the
# shared donor table by construction — both read the one row).
_S19KPRO_DONOR: Cv1835StockDonorDescriptor = CV1835_STOCK_DONORS[
    S19KPRO_BOARD_TARGET
]
S19KPRO_COMPILE_TIME_LINE2 = _S19KPRO_DONOR.compile_time_line2

INSTALL_MODE_AUTHORING_DENIED = _core.INSTALL_MODE_AUTHORING_DENIED
PROMOTION_GATE_DENIAL = _core.PROMOTION_GATE_DENIAL
PACKAGE_MANIFEST_NAME = _core.PACKAGE_MANIFEST_NAME
RUNTIME_PACKAGE_MEMBER = _core.RUNTIME_PACKAGE_MEMBER
STARTUP_MEMBER_NAME = _core.STARTUP_MEMBER_NAME

# --- Held-input pins (every input is held bytes or the gap is named) -------

# The platform ground-truth donor: the 2023-11-15 stock S19k Pro CV sd2nand
# tar whose minerfs.gz CIMG payload IS the stock p3 image this package
# appends beyond (CVITEK-DONOR-RE §1; sha verified this session).
HELD_STOCK_DONOR_REL = _S19KPRO_DONOR.donor_rel
HELD_STOCK_DONOR_SHA256 = _S19KPRO_DONOR.donor_sha256
# Independent provenance: the same tar held byte-identical under the farm
# corpus (CV-STOCK-P3-REFERENCES §6).
HELD_STOCK_DONOR_CORROBORATING_REL = _S19KPRO_DONOR.corroborating_rel
HELD_STOCK_MEMBER_NAME = _S19KPRO_DONOR.tar_member  # CIMG container member

# The exceptions and the span law are the shared core's, re-exported
# unchanged (identity preserved: isinstance across both modules works).
Cv1835AuthorError = _core.Cv1835AuthorError
HeldInputAbsentError = _core.HeldInputAbsentError
AuthoringExecutionDeniedError = _core.AuthoringExecutionDeniedError

# The package dataclass is the core's (the board_target field is additive
# at the tail; the landed construction sites — compose only — are shared).
Cv1835S19kproOverlayPackage = Cv1835OverlayPackage


def held_s19kpro_stock_p3_image(repo_root: Path | str) -> bytes:
    """Load the exact held stock p3 image for s19kpro, every pin verified.

    Chain of custody (read-only on research/): the held donor
    tar's whole-file sha256 must equal :data:`HELD_STOCK_DONOR_SHA256`;
    its ``minerfs.gz`` member must parse as the held CIMG v1 container
    (reuse of the complete existing format contract); and the CIMG payload
    — the exact bytes a stock unit carries on p3 — must hash to the
    REGISTERED admission reference with the registered first-member
    length. Any absence or mismatch refuses with the gap named; this
    loader never guesses, synthesizes, or cross-models. Delegates to
    :func:`dcent_toolbox.core.cv1835_overlay_author.held_stock_p3_image`.
    """
    return _core.held_stock_p3_image(repo_root, S19KPRO_BOARD_TARGET)


def _s19kpro_admission_reference(
    stock_p3_references: Mapping[str, str] | None,
    stock_p3_first_member_lengths: Mapping[str, int] | None,
) -> tuple[str, int]:
    """The (sha, L) this compose welds to — registered rows only.

    The two override mappings mirror the admission evaluator's override
    semantics: a test may re-pin this row's OWN entry (sha and its exact
    length together), never borrow another model's.
    """
    return _core._admission_reference(  # noqa: SLF001 - the landed seam
        S19KPRO_BOARD_TARGET,
        stock_p3_references,
        stock_p3_first_member_lengths,
    )


def compose_cv1835_s19kpro_overlay_package(
    stock_p3_image: bytes,
    payload_dir: Path | str,
    out_path: Path | str,
    *,
    version: str,
    stock_p3_references: Mapping[str, str] | None = None,
    stock_p3_first_member_lengths: Mapping[str, int] | None = None,
) -> Cv1835S19kproOverlayPackage:
    """Compose the DCENT overlay PACKAGE for cv1835-s19kpro (authoring tier).

    Delegates to
    :func:`dcent_toolbox.core.cv1835_overlay_author.compose_overlay_package`
    (the frozen contract's signature and refusal laws preserved; see that
    docstring for the full composition law).
    """
    return _core.compose_overlay_package(
        S19KPRO_BOARD_TARGET,
        stock_p3_image,
        payload_dir,
        out_path,
        version=version,
        stock_p3_references=stock_p3_references,
        stock_p3_first_member_lengths=stock_p3_first_member_lengths,
    )


def rehearse_cv1835_s19kpro_overlay_authoring(
    package: Cv1835S19kproOverlayPackage,
) -> dict[str, Any]:
    """The offline rehearsal: compose-proof, plan dry-run, span law, probe.

    Delegates to
    :func:`dcent_toolbox.core.cv1835_overlay_author.rehearse_overlay_authoring`.
    """
    return _core.rehearse_overlay_authoring(package)


# Rail-free laws re-exported as the same function objects.
evaluate_sig_span_transparency = _core.evaluate_sig_span_transparency
vnish_production_comparison = _core.vnish_production_comparison


def simulated_clean_unit_observations(
    stock_first_member_sha256: str,
) -> dict[str, Any]:
    """The probe outputs of a simulated clean-stock s19kpro unit.

    Desk simulation only (no bench claim); the compile_time line-2
    discriminator is the registered row's string. See the core docstring
    for the tier-honesty law.
    """
    return _core.simulated_clean_unit_observations(
        S19KPRO_BOARD_TARGET,
        stock_first_member_sha256=stock_first_member_sha256,
    )


def stage_package_to_device(*_args: Any, **_kwargs: Any) -> NoReturn:
    """EXECUTION-DENIED: no staging surface exists at the authoring tier."""
    _core.stage_package_to_device(S19KPRO_BOARD_TARGET)


def apply_startup_member_to_device(*_args: Any, **_kwargs: Any) -> NoReturn:
    """EXECUTION-DENIED: no p3 write surface exists at the authoring tier."""
    _core.apply_startup_member_to_device(S19KPRO_BOARD_TARGET)
