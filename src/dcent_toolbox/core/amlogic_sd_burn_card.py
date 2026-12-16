# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Amlogic AXG vendor-window SD auto-burn card composer (SD-ADV-C1 close).

The install-parity gap
----------------------
Every public Amlogic (``am3-aml``) target had **no SD-card install rail**
(SD-BUILDS-ADVERSARIAL §2.7, CRITICAL SD-ADV-C1): the public install path
was network-only (root SSH + restore-verified ``--artifact-dir`` + the
guarded rootfs-window writer), while VNish ships a two-step auto-burn card
for every AML SKU.  This module is the missing **host-side card producer**:
it composes the auto-burn card image for an AML target from held vendor
bytes.  The DEVICE burn stays the gated operator act — this module never
touches media hardware, executes vendor code, or contacts a device.

What the held corpus proves the card IS (decoded from the VNish
``SD-awesome-*-aml-sd-v1.2.6-install.zip`` corpus, all 14 archives
SHA-verified and pinned in
:mod:`dcent_toolbox.core.amlogic_sd_profiles`):

* A plain FAT volume with five files at the root:
  ``aml_autoscript`` (a U-Boot legacy script image, per-target),
  ``aml_boot_package.enc`` (per-target encrypted payload),
  ``aml_sdc_burn.ini`` (602 B, sha ``a37b0bd7…`` — byte-identical in
  EVERY SKU and identical to the held Bitmain stock archive's ini),
  ``aml_sdc_burn.UBOOT.ENC`` (in every SKU a 131-byte git-LFS *pointer*
  to the Bitmain stock burn loader — 818688 B, sha ``5438fb73…``, held
  for real in the Bitmain stock recovery archive), and
  ``aml_upgrade_package_enc.img`` (the burn payload — VNish's copy is
  22991024 B, sha ``be2a3e14…``, byte-identical across ALL SKUs).
* The burn **inputs** (ini + burn loader) are therefore target-INDEPENDENT
  vendor bytes; VNish's per-target differentiation lives entirely in the
  ``aml_autoscript``/``aml_boot_package.enc`` pair.  The burn payload slot
  differs only by whose platform-key-encrypted image rides it (Bitmain
  stock: 25188536 B sha ``3279fe28…``; VNish common: 22991024 B).
* The ini law (verbatim): ``[common] erase_bootloader=1, erase_flash=1,
  reboot=0`` and ``[burn_ex] package=aml_upgrade_package_enc.img`` — a
  destructive full-flash burn that halts (no auto reboot) on completion.

The OTP wall and the honest rail
--------------------------------
BOOT-CHAIN-ADVERSARIAL family 3: the Amlogic AXG ROM has no SD step in the
normal boot order (OTP-AES payload wall); the auto-burn card works through
the **stock SD-recovery/burn window** — the encrypted burn U-Boot
(``aml_sdc_burn.UBOOT.ENC``) that the window accepts and decrypts with the
platform key, which then executes the held ini and burns the package.  The
AMLSECU key-digest is fleet-global across Bitmain AND VNish (BC-06): no
third party — including us — can author a package the window will burn.
**Therefore our payload never rides the burn slot.**  The honest rail,
exactly matching what our network path does:

1. the card auto-burns the **stock** image (the held, SHA-pinned Bitmain
   burn inputs — the rank-1 ``am3aml-vendor-sd-recovery`` route's step 1).
   Resulting stock services and credentials require separate observation.
2. DCENT_OS is applied **post-install** through a network rail the
   target's storage profile admits (the card optionally carries the DCENT
   sysupgrade capsule as post-install material when a model-matched
   capsule law admits the target; the burn window never sees it). The stock
   card alone does not qualify a resulting unit's geometry, backup or DCENT
   installation; the separate network installer keeps its existing gates.

We do NOT invent an unsigned-package-burns story: the manifest carries
``dcent_payload_burned_by_window: false`` with the OTP-wall citation.

Storage-layout profile gate (SD-ADV-M6)
---------------------------------------
The burn card itself never runs a DCENT writer — the vendor window burns
the STOCK package with vendor bytes (``erase_flash=1`` rewrites the whole
flash from the package's own partition table), so the card cannot misapply
our mtd geometry itself. The live hazard is the card's POST-INSTALL step:
it names the network rootfs-window rail, whose mtd5 writer is
geometry-scoped to the exact S19k six-MTD stock-system layout
(``core/amlogic_window_geometry.py`` — ``six_mtd_write_guard``;
``amlogic_offline_transaction`` scopes the shared 0x05100000/0x02800000
window to S19K/S21). Classic/A126/Plus120 boards carry a seven-MTD layout
where mtd5 is config and mtd6 is nvdata and the six-MTD writer is
INCOMPATIBLE (``amlogic_install_cards.SEVEN_MTD_STORAGE``), and the S19 XP
class has no admitted persistent writer at all (``install_methods``:
amlogic-s19xp = DETECT_ONLY, "Runtime staging and persistent installation
are denied"). Every burn-card target therefore declares its storage
profile and its post-install DCENT rail truthfully; the plan refuses to
promise a writer the profile does not admit (see
``validate_storage_profile_gate``).

Honest scope
------------
* Held-bytes-only inputs with SHA pins; exclusive-create output; every
  refusal is loud.
* Exact held stock recovery tuples are registered for S19 XP, S21, S21 Pro
  and T21 for archive inspection. The S21, S21 Pro and T21 kits erase the
  bootloader and reboot automatically. Use the vendor SD/USB recovery
  procedure for those kits. The S19 XP card requires explicit confirmation
  of the model, board revision and full-flash erase risk before composition.
* Composed-card burn execution on the vendor window is NOT witnessed on
  our fleet (VNish's shipping cards are the structural evidence); the
  manifest says so.  Post-2025 boards may have the SD-recovery handler
  disabled (the ``bitmain_usb_switch`` route is the am3aml fallback).
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional

from dcent_toolbox.core import amlogic_stock_sd as stock
from dcent_toolbox.core.amlogic_sd_profiles import PROFILES as VNISH_SD_PROFILES
from dcent_toolbox.unlocks.sd_card_builder import (
    PARTITION_START_SECTOR,
    SECTOR_SIZE,
    _build_fat16,
    _fat_geometry,
    _write_fat32_file,
    _write_mbr,
)

__all__ = [
    "AML_BURN_CARD_SCHEMA",
    "CARD_IMAGE_BYTES",
    "CARD_MEMBER_INI",
    "CARD_MEMBER_LOADER",
    "CARD_MEMBER_PACKAGE",
    "CARD_MEMBER_MANIFEST",
    "CARD_MEMBER_README",
    "STOCK_INI_SHA256",
    "INI_LAW",
    "VENDOR_WINDOW_EVIDENCE",
    "OTP_WALL_NOTE",
    "AmlSdBurnCardError",
    "AmlBurnTargetSpec",
    "AML_BURN_CARD_TARGETS",
    "canonical_aml_burn_target",
    "aml_burn_target_matrix",
    "parse_ini_law",
    "default_stock_archive_path",
    "plan_aml_burn_card",
    "build_card_image_bytes",
    "compose_aml_burn_card",
    "operator_readme",
    "parse_fat16_members",
    "verify_aml_burn_card",
]


class AmlSdBurnCardError(ValueError):
    """A DCENT Amlogic SD burn-card boundary failed closed."""


AML_BURN_CARD_SCHEMA = "dcent-toolbox.amlogic-sd-burn-card/v1"

# ── Exact card members (the names the vendor window scans) ───────────────────
CARD_MEMBER_INI = "aml_sdc_burn.ini"
CARD_MEMBER_LOADER = "aml_sdc_burn.UBOOT.ENC"
CARD_MEMBER_PACKAGE = "aml_upgrade_package_enc.img"
CARD_MEMBER_MANIFEST = "DCENT-AML-BURN-CARD.json"
CARD_MEMBER_README = "DCENT-AML-BURN-README.txt"
BURN_SLOT_MEMBERS = (CARD_MEMBER_INI, CARD_MEMBER_LOADER, CARD_MEMBER_PACKAGE)

#: Fixed deterministic card size (32 MiB FAT16 — the same size/FAT-type
#: class as the am1 hand-rolled lane; the vendor burn set is ~25 MiB).
#: Refuses if members exceed the FAT16 data area.
CARD_IMAGE_BYTES = 32 * 1024 * 1024

#: The held vendor burn-recipe bytes: byte-identical in the Bitmain stock
#: archive and in every one of the 14 held VNish AML SD zips.
STOCK_INI_SHA256 = "a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744"

#: The vendor ini's key=value law, pinned from the held bytes.  The burn is
#: a destructive full-flash erase that halts (reboot=0) on completion.
INI_LAW: dict[str, str] = {
    "common.erase_bootloader": "1",
    "common.erase_flash": "1",
    "common.reboot": "0",
    "burn_ex.package": "aml_upgrade_package_enc.img",
}

#: The decoded vendor-window card structure (evidence table carried into
#: every manifest).  Per-target facts live in the profiled VNish zips;
#: the burn inputs (ini + loader) are target-independent held vendor bytes.
VENDOR_WINDOW_EVIDENCE: tuple[dict[str, Any], ...] = (
    {
        "member": CARD_MEMBER_INI,
        "law": "602 B, sha256 a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744",
        "target_independent": True,
        "note": "byte-identical across all 14 held VNish SD zips AND the held "
                "Bitmain stock recovery archive; [common] erase_bootloader=1, "
                "erase_flash=1, reboot=0; [burn_ex] package="
                "aml_upgrade_package_enc.img",
    },
    {
        "member": CARD_MEMBER_LOADER,
        "law": "818688 B, sha256 5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691",
        "target_independent": True,
        "note": "every VNish SD zip carries a 131-byte git-LFS pointer "
                "(sha256 a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5) "
                "resolving to exactly this Bitmain stock burn loader; the "
                "held Bitmain stock archive carries the real bytes (the "
                "content-addressed join amlogic_resolved_sd_inputs performs)",
    },
    {
        "member": CARD_MEMBER_PACKAGE,
        "law": "the burn payload slot: vendor-encrypted image only",
        "target_independent": "payload-holder only",
        "note": "VNish ships ONE common image (22991024 B, sha256 be2a3e147d0de0bd…) "
                "across every AML SKU; the held Bitmain stock archive's image "
                "is 25188536 B, sha256 3279fe28bbec1a23… — our card carries "
                "the STOCK image, never an authored one",
    },
    {
        "member": "aml_autoscript + aml_boot_package.enc",
        "law": "per-target vendor-window autoscript payload (VNish's OS)",
        "target_independent": False,
        "note": "NOT carried on our card: the decoded S21 autoscript "
                "(uImage 'Restore autoscript') fatloads aml_boot_package.enc "
                "to 0x2200000, rewrites the boot partition and setenv "
                "bootcmd — VNish's per-target differentiation lives here; "
                "our rail burns stock and applies DCENT post-install instead",
    },
)

OTP_WALL_NOTE = (
    "The Amlogic AXG ROM-level SDC-burn window only accepts "
    "platform-key-encrypted packages (OTP-AES / AMLSECU v0x905; the key "
    "digest is fleet-global across Bitmain AND VNish — BOOT-CHAIN-ADVERSARIAL "
    "BC-06). No third party can author a package the window will burn, so "
    "the DCENT payload never rides the burn slot: this card burns the STOCK "
    "image and DCENT_OS is applied post-install via the network "
    "rootfs-window rail (what the network install path already does)."
)


# ── Target table ─────────────────────────────────────────────────────────────
#: SD-ADV-M6 storage-layout profiles (the gate law; see the module
#: docstring section). A target registration without one of these two
#: profiles — and an explicit post-install DCENT rail truth — fails the
#: gate at plan time.
STORAGE_PROFILE_VENDOR_PACKAGE = (
    "vendor-package-defined-no-admitted-dcent-writer"
)
STORAGE_PROFILE_SEVEN_MTD = "classic-seven-mtd-six-mtd-writer-incompatible"
_KNOWN_STORAGE_PROFILES = (STORAGE_PROFILE_VENDOR_PACKAGE, STORAGE_PROFILE_SEVEN_MTD)

#: What an unadmitted post-install rail must tell the operator.
POST_INSTALL_RAIL_UNADMITTED_NOTE = (
    "This stock recovery card does not qualify the resulting unit's "
    "storage layout or grant a DCENT persistent write. Its deliverable is "
    "the STOCK restore. DCENT_OS installation requires the separate target "
    "network rail, exact-unit geometry checks and restore-verified backup; "
    "DETECT_ONLY targets remain refused by their existing installation policy."
)


@dataclass(frozen=True)
class AmlBurnTargetSpec:
    """One public AML target's burn-card admissibility (evidence-bound).

    ``storage_profile`` and ``post_install_dcent_rail`` are required on
    every registration (SD-ADV-M6): the storage-layout law and the
    post-install rail truth are target facts, never defaults.
    """

    canonical: str
    label: str
    aliases: tuple[str, ...]
    admitted: bool
    storage_profile: str
    post_install_dcent_rail: bool
    refusal: str = ""
    vendor_recovery_only: bool = False


_S19XP_HELD = (
    "Composed from the single held Bitmain AXG stock recovery archive "
    "(bitmain-axg-stock-recovery-1f15f0f5, sha256 1f15f0f5…, software "
    "strings hint S19-XP / BHB56XXX). exact_physical_model_proven=false: "
    "the operator must model-match the board revision against the vendor "
    "recovery documentation before inserting the card."
)
_UNHELD_REFUSAL = (
    "no held model-matched Bitmain stock burn package for this target "
    "in the registered recovery catalog. Admission "
    "requires acquiring the model-matched Bitmain recovery archive and "
    "registering its exact profile under core/amlogic_stock_recovery_profiles.py. "
    "Until then use the network rootfs-window install rail."
)
_VENDOR_RECOVERY_ROUTE = "Use the vendor SD/USB recovery procedure for the exact model and revision."
_VENDOR_RECOVERY_REFUSAL = (
    "This encrypted vendor stock kit erases the bootloader and entire flash, then reboots "
    "automatically. Toolbox cannot inspect its secure-boot effects. " + _VENDOR_RECOVERY_ROUTE
)
_S19XP_ERASE_WARNING = (
    "The S19 XP stock recovery card erases the bootloader and entire flash. Verify the "
    "physical controller, then supply --accept-s19xp-stock-erase, --confirm-model and "
    "--confirm-board-revision before composing."
)
#: SD-ADV-M6: the Classic seven-MTD targets are refused on input grounds
#: AND storage grounds — even with a model-matched archive, the post-install
#: rail's six-MTD mtd5 writer would brick their nvdata (mtd6) until a
#: seven-MTD-aware writer exists (amlogic_install_cards.SEVEN_MTD_STORAGE).
_SEVEN_MTD_REFUSAL = (
    _UNHELD_REFUSAL
    + " Storage-layout gate (SD-ADV-M6): this Classic-class board carries "
    "the seven-MTD layout (mtd5=config, mtd6=nvdata) — the network rail's "
    "six-MTD mtd5 writer is incompatible with it and would brick nvdata; "
    "a seven-MTD-aware post-install writer must exist before a burn card "
    "for this target can honestly name a DCENT install step."
)

AML_BURN_CARD_TARGETS: tuple[AmlBurnTargetSpec, ...] = (
    AmlBurnTargetSpec(
        canonical="am3-s19xp",
        label="Antminer S19 XP (Amlogic AXG, BHB568xx class)",
        aliases=("am3-s19xp", "am3-aml-s19xp", "s19xp"),
        admitted=True,
        storage_profile=STORAGE_PROFILE_VENDOR_PACKAGE,
        post_install_dcent_rail=False,
        refusal=_S19XP_HELD,
    ),
    AmlBurnTargetSpec(
        canonical="am3-s19jxp",
        label="Antminer S19j XP (Amlogic AXG, BHB56804)",
        aliases=("am3-s19jxp", "am3-aml-s19jxp", "s19jxp"),
        admitted=False,
        storage_profile=STORAGE_PROFILE_VENDOR_PACKAGE,
        post_install_dcent_rail=False,
        refusal=_UNHELD_REFUSAL,
    ),
    AmlBurnTargetSpec(
        canonical="am3-s19k",
        label="Antminer S19k Pro (Amlogic AXG, BHB569xx)",
        aliases=("am3-s19k", "am3-s19kpro", "am3-aml-s19kpro", "s19kpro"),
        admitted=False,
        storage_profile=STORAGE_PROFILE_VENDOR_PACKAGE,
        post_install_dcent_rail=False,
        refusal=_UNHELD_REFUSAL,
    ),
    AmlBurnTargetSpec(
        canonical="am3-s19jpro-aml",
        label="Antminer S19j Pro Classic AML (Amlogic AXG)",
        aliases=("am3-s19jpro-aml", "am3-aml-s19jpro", "s19jpro-aml"),
        admitted=False,
        storage_profile=STORAGE_PROFILE_SEVEN_MTD,
        post_install_dcent_rail=False,
        refusal=_SEVEN_MTD_REFUSAL,
    ),
    AmlBurnTargetSpec(
        canonical="am3-s19jproplus",
        label="Antminer S19j Pro+ (Amlogic AXG)",
        aliases=("am3-s19jproplus", "am3-aml-s19jproplus", "s19jproplus"),
        admitted=False,
        storage_profile=STORAGE_PROFILE_SEVEN_MTD,
        post_install_dcent_rail=False,
        refusal=_SEVEN_MTD_REFUSAL,
    ),
    AmlBurnTargetSpec(
        canonical="am3-s21",
        label="Antminer S21 (Amlogic AXG, BHB68)",
        aliases=("am3-s21", "am3-aml-s21", "s21"),
        admitted=False,
        storage_profile=STORAGE_PROFILE_VENDOR_PACKAGE,
        post_install_dcent_rail=False,
        refusal=_VENDOR_RECOVERY_REFUSAL,
        vendor_recovery_only=True,
    ),
    AmlBurnTargetSpec(
        canonical="am3-s21pro",
        label="Antminer S21 Pro (Amlogic AXG)",
        aliases=("am3-s21pro", "am3-aml-s21pro", "s21pro"),
        admitted=False,
        storage_profile=STORAGE_PROFILE_VENDOR_PACKAGE,
        post_install_dcent_rail=False,
        refusal=_VENDOR_RECOVERY_REFUSAL,
        vendor_recovery_only=True,
    ),
    AmlBurnTargetSpec(
        canonical="am3-s21xp",
        label="Antminer S21 XP (Amlogic AXG)",
        aliases=("am3-s21xp", "am3-aml-s21xp", "s21xp"),
        admitted=False,
        storage_profile=STORAGE_PROFILE_VENDOR_PACKAGE,
        post_install_dcent_rail=False,
        refusal=_UNHELD_REFUSAL,
    ),
    AmlBurnTargetSpec(
        canonical="am3-t21",
        label="Antminer T21 (Amlogic AXG)",
        aliases=("am3-t21", "am3-aml-t21", "t21"),
        admitted=False,
        storage_profile=STORAGE_PROFILE_VENDOR_PACKAGE,
        post_install_dcent_rail=False,
        refusal=_VENDOR_RECOVERY_REFUSAL,
        vendor_recovery_only=True,
    ),
)


def validate_storage_profile_gate(
    targets: tuple[AmlBurnTargetSpec, ...] = (),
) -> None:
    """SD-ADV-M6: fail closed on any registration that dodges the law.

    Every target must name a known storage-layout profile, declare its
    post-install DCENT rail as an explicit Boolean, and never admit a
    seven-MTD Classic target while pointing its post-install step at the
    six-MTD mtd5 writer (the incompatible-writer hazard the install cards
    themselves warn about). Called at plan time so a future registration
    cannot quietly skip the profile fields.
    """
    for spec in targets or AML_BURN_CARD_TARGETS:
        if spec.storage_profile not in _KNOWN_STORAGE_PROFILES:
            raise AmlSdBurnCardError(
                f"burn-card target {spec.canonical} declares unknown storage "
                f"profile {spec.storage_profile!r} (known: "
                + ", ".join(_KNOWN_STORAGE_PROFILES) + ")"
            )
        if type(spec.post_install_dcent_rail) is not bool:
            raise AmlSdBurnCardError(
                f"burn-card target {spec.canonical} must declare an explicit "
                "Boolean post_install_dcent_rail"
            )
        if (
            spec.storage_profile == STORAGE_PROFILE_SEVEN_MTD
            and spec.admitted
            and spec.post_install_dcent_rail
        ):
            raise AmlSdBurnCardError(
                f"burn-card target {spec.canonical} is Classic seven-MTD "
                "(mtd5=config, mtd6=nvdata): the six-MTD mtd5 rootfs-window "
                "writer is incompatible and must never be named as its "
                "post-install DCENT rail"
            )

_ALIAS_MAP: dict[str, AmlBurnTargetSpec] = {
    alias: spec for spec in AML_BURN_CARD_TARGETS for alias in spec.aliases
}


def canonical_aml_burn_target(target: str) -> AmlBurnTargetSpec:
    """Resolve a CLI target token to its spec; unknown tokens refuse."""
    key = (target or "").strip().lower()
    if key not in _ALIAS_MAP:
        known = ", ".join(sorted({spec.canonical for spec in AML_BURN_CARD_TARGETS}))
        raise AmlSdBurnCardError(
            f"unknown AML burn-card target {target!r} (known: {known})"
        )
    return _ALIAS_MAP[key]


def aml_burn_target_matrix() -> list[dict[str, Any]]:
    """The admitted/refused target matrix (every public AML target)."""
    return [
        {
            "target": spec.canonical,
            "label": spec.label,
            "admitted": spec.admitted,
            "storage_profile": spec.storage_profile,
            "post_install_dcent_rail": spec.post_install_dcent_rail,
            "detail": spec.refusal,
        }
        for spec in AML_BURN_CARD_TARGETS
    ]


# ── The vendor ini law ───────────────────────────────────────────────────────
def parse_ini_law(data: bytes, *, automatic_reboot: bool = False) -> dict[str, str]:
    """Strictly parse the held vendor burn ini into its key=value law.

    Accepts exactly the held recipe's shape (``[common]`` with its three
    erase/reboot keys, ``[burn_ex]`` with the package pointer); any
    divergence refuses.  The held ini carries GBK bytes inside COMMENT
    lines only — comments are skipped bytewise, and every structural line
    (section header, key=value) must be pure ASCII.  Used to pin the
    composed card's ini to the vendor law; never to author a new recipe.
    """
    if not isinstance(data, bytes) or not data:
        raise AmlSdBurnCardError("ini bytes required")
    law: dict[str, str] = {}
    section = ""
    for raw in data.split(b"\n"):
        line = raw.rstrip(b"\r").strip()
        if not line or line.startswith(b";"):
            continue  # comments may carry non-ASCII (the held GBK header)
        if any(byte > 0x7F for byte in line):
            raise AmlSdBurnCardError("structural ini line is not ASCII")
        text = line.decode("ascii")
        if text.startswith("[") and text.endswith("]"):
            section = text[1:-1].strip().lower()
            if section not in ("common", "burn_ex"):
                raise AmlSdBurnCardError(
                    f"ini section {section!r} outside the vendor law"
                )
            continue
        key, sep, value = text.partition("=")
        if not sep:
            raise AmlSdBurnCardError(f"ini line is not key=value: {text!r}")
        # S22-7 (ADVERSARIAL-S22 LOW): a wrong-then-right duplicated key
        # passed under last-win dict semantics even though the pinned
        # vendor recipe carries each key exactly once — duplicates refuse.
        name = f"{section}.{key.strip().lower()}"
        if name in law:
            raise AmlSdBurnCardError(
                f"duplicate ini key {name!r} — the vendor recipe pins each "
                "key exactly once"
            )
        law[name] = value.strip()
    if type(automatic_reboot) is not bool:
        raise AmlSdBurnCardError("automatic_reboot must be a Boolean")
    expected = {**INI_LAW, "common.reboot": "1" if automatic_reboot else "0"}
    if law != expected:
        raise AmlSdBurnCardError(
            f"ini key=value law differs from the pinned vendor recipe: {law!r}"
        )
    return law


# ── Held stock-source resolution ─────────────────────────────────────────────
_STOCK_ARCHIVE_RELATIVE = (
    "research/firmware-archive/bitmain-amlogic-downgrade/"
    "bitmain-amlogic-downgrade.zip"
)


def _checkout_root_from_module() -> Optional[Path]:
    """The checkout root this module's tree lives in (S22-6 walk-up).

    ``parents[N]`` indexing is brittle against checkout-depth changes —
    the old ``parents[6]`` indexed one level ABOVE the repo. The root is
    named by content instead: the first ancestor carrying both the
    ``projects/`` tree and a ``.git`` (a directory in the main checkout,
    a file in a linked worktree — both are checkout roots), robust at
    any depth and in worktree checkouts.
    """
    for parent in Path(__file__).resolve().parents:
        if (parent / "projects").is_dir() and (parent / ".git").exists():
            return parent
    return None


def _main_worktree_root(checkout_root: Path) -> Optional[Path]:
    """The MAIN checkout's root for a linked worktree (corpus fallback).

    The knowledge-base corpus is gitignored and disk-only — it does not
    ride linked worktrees — so a worktree run resolves the main
    checkout via the git common dir (the same pattern
    tests/stock_busybox_harness applies to the held stock busybox).
    """
    try:
        common = subprocess.run(
            ["git", "-C", str(checkout_root), "rev-parse", "--git-common-dir"],
            capture_output=True, text=True, timeout=15, check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    common_path = Path(common)
    if not common_path.is_absolute():
        common_path = checkout_root / common_path
    root = common_path.resolve().parent
    return root if root.is_dir() else None


def default_stock_archive_path(target: str | None = None) -> Optional[Path]:
    """Locate the held Bitmain stock archive (workspace corpus lookup).

    S22-6 (ADVERSARIAL-S22): the old ``parents[6]`` guess resolved one
    level above the repo, so the advertised default lookup NEVER worked
    on the canonical host (proven: None with the corpus present, and it
    fired before the per-target plan refusal). The root now resolves by
    walking up from this module (content-marked checkout root), with a
    git common-dir fallback to the MAIN checkout for linked-worktree
    runs — and when the corpus is absent everywhere the lookup returns
    None honestly; the CLI then refuses naming ``--stock-archive``
    (fail-closed, never a wrong-root guess).
    """
    relative = _STOCK_ARCHIVE_RELATIVE
    if target is not None:
        spec = canonical_aml_burn_target(target)
        if spec.canonical != "am3-s19xp":
            from dcent_toolbox.core.amlogic_stock_recovery_profiles import profile_for_target

            try:
                relative = profile_for_target(spec.canonical).relative_path
            except stock.AmlogicStockSdError:
                return None
    candidates: list[Path] = []
    env_root = os.environ.get("DCENT_WORKSPACE_ROOT")
    if env_root:
        candidates.append(Path(env_root))
    root = _checkout_root_from_module()
    if root is not None:
        candidates.append(root)
        main_root = _main_worktree_root(root)
        if main_root is not None and main_root != root:
            candidates.append(main_root)
    for candidate_root in candidates:
        candidate = candidate_root / relative
        if candidate.is_file():
            return candidate
    return None


def _admit_stock_burn_inputs(source: Path, *, target: str = "am3-s19xp") -> tuple[dict, dict[str, bytes]]:
    """Admit the exact held stock burn set via the reviewed stock admission.

    Binds the target archive's own admission law (exact SHA, member closure,
    package-internal cross-checks), original INI and original outer loader.
    The historical S19 XP tuple additionally joins the loader referenced
    by the older vendor SD-source profiles; it is not a universal loader.
    """
    try:
        # Package seam: the reviewed admission lives in amlogic_stock_sd;
        # re-implementing it here would fork the fail-closed law.
        analysis, payloads = stock._admit(Path(source), target=target)  # noqa: SLF001
    except stock.AmlogicStockSdError as exc:
        raise AmlSdBurnCardError(
            f"held stock archive refused admission: {exc}"
        ) from exc
    ini = payloads[CARD_MEMBER_INI]
    automatic_reboot = analysis["burn_effects"]["automatic_reboot"]
    if target == "am3-s19xp" and hashlib.sha256(ini).hexdigest() != STOCK_INI_SHA256:
        raise AmlSdBurnCardError(
            "stock archive ini is not the pinned vendor recipe"
        )
    parse_ini_law(ini, automatic_reboot=automatic_reboot)
    loader = payloads[CARD_MEMBER_LOADER]
    loader_sha = hashlib.sha256(loader).hexdigest()
    if target == "am3-s19xp" and loader_sha not in {profile.loader_sha256 for profile in VNISH_SD_PROFILES}:
        raise AmlSdBurnCardError(
            "stock burn loader is not the object the vendor window pins "
            f"(sha256 {loader_sha[:16]}… not in the profiled loader set)"
        )
    return analysis, payloads


# ── Plan ─────────────────────────────────────────────────────────────────────
def _operator_steps(image_name: str, post_install_admitted: bool, *, automatic_reboot: bool = False) -> list[str]:
    if post_install_admitted:
        step3 = (
            "3. (post-install) the board now runs the stock image; apply "
            "DCENT_OS via the network rootfs-window rail (root SSH + "
            "restore-verified backup; the same guarded writer the network "
            "install path uses)."
        )
    else:
        # SD-ADV-M6: no burn-card target has an admitted DCENT persistent
        # writer today; the card must not promise one (the mtd5
        # rootfs-window writer is scoped to the S19K/S21 six-MTD geometry).
        step3 = (
            "3. (post-install) the board now runs the stock image. DCENT_OS "
            "is applied only by a network rail this target's storage "
            "profile admits — a separate exact-unit installation and "
            "recovery contract is required. This card alone grants no DCENT "
            "persistent write. This card's deliverable is the STOCK restore."
        )
    return [
        "1. (host) verify + write the card image: "
        f"sha256sum {image_name}; dcent sdcard write {image_name} "
        "--device <sd-device> --expected-sha256 <sha> (or "
        f"dd if={image_name} of=/dev/sdX bs=4M conv=fsync).",
        "2. (device) insert the card and power the board through the "
        "stock SD-recovery/forced-burn entry: the vendor burn window loads "
        "the held aml_sdc_burn.UBOOT.ENC, reads the held "
        "aml_sdc_burn.ini (erase_bootloader=1, erase_flash=1, reboot="
        + ("1" if automatic_reboot else "0") + ") "
        "and burns the STOCK package — FULL FLASH ERASE, no on-card "
        "backup; " + (
            "the vendor recipe automatically reboots on completion (reboot=1)."
            if automatic_reboot else "the board halts at completion (reboot=0)."
        ),
        step3
        + " Post-2025 boards whose SD-recovery handler is disabled must "
        "use the am3aml bitmain_usb_switch fallback instead of this card.",
    ]


def plan_aml_burn_card(
    target: str,
    stock_archive: Path | str,
    *,
    capsule: Path | str | None = None,
) -> dict[str, Any]:
    """Fail-closed plan for one target's auto-burn card (no output created).

    Admits the target token, its exact held stock archive (exact SHA admission
    via the stock module) and — optionally — a DCENT sysupgrade capsule as
    post-install payload (model-matched via the capsule admission law; a
    capsule that does not admit is recorded and compose refuses).
    """
    spec = canonical_aml_burn_target(target)
    # SD-ADV-M6: the storage-layout gate runs at plan time so a future
    # target registration cannot skip the profile law.
    validate_storage_profile_gate()
    base: dict[str, Any] = {
        "schema": AML_BURN_CARD_SCHEMA,
        "target": spec.canonical,
        "target_label": spec.label,
        "storage_profile": spec.storage_profile,
        "post_install_dcent_rail_admitted": spec.post_install_dcent_rail,
        "post_install_rail_note": (
            "network rootfs-window rail (the guarded mtd5 writer)"
            if spec.post_install_dcent_rail
            else POST_INSTALL_RAIL_UNADMITTED_NOTE
        ),
        "device_contact": "none",
        "external_media_write_authorized": False,
        "vendor_execution_performed": False,
    }
    if spec.vendor_recovery_only:
        return {**base, "state": "plan_refused_vendor_recovery_only", "admitted": False,
                "refusal": spec.refusal, "reroute": _VENDOR_RECOVERY_ROUTE}
    if not spec.admitted:
        return {
            **base,
            "state": "plan_refused_target_inputs_unheld",
            "admitted": False,
            "refusal": spec.refusal,
            "reroute": (
                "network rootfs-window install rail (root SSH + "
                "restore-verified --artifact-dir), or acquire the "
                "model-matched Bitmain recovery archive and register its "
                "exact profile under core/amlogic_stock_sd.py"
            ),
        }

    archive = Path(stock_archive)
    if not archive.is_file():
        located = default_stock_archive_path(spec.canonical)
        hint = f" (workspace lookup found {located})" if located else ""
        return {
            **base,
            "state": "plan_refused_stock_archive_unheld",
            "admitted": False,
            "refusal": (
                f"held stock archive not found at {archive}{hint}; pass "
                "--stock-archive with the exact Bitmain recovery archive "
                "(sha256-pinned admission; no donor is fabricated)"
            ),
        }
    try:
        analysis, _payloads = _admit_stock_burn_inputs(archive, target=spec.canonical)
    except AmlSdBurnCardError as exc:
        return {
            **base,
            "state": "plan_refused_stock_archive_admission",
            "admitted": False,
            "refusal": str(exc),
        }

    # Optional DCENT post-install payload (never in the burn slot).
    capsule_row: dict[str, Any] = {
        "requested": capsule is not None,
        "rides": "post-install-only",
        "state": "not_requested",
        "failures": [],
    }
    if capsule is not None:
        from dcent_toolbox.core.aml_autoscript_install import admit_capsule_payload

        try:
            admission = admit_capsule_payload(Path(capsule), spec.canonical)
            capsule_row.update(
                {
                    "state": admission.state,
                    "board_target": admission.board_target,
                    "failures": list(admission.failures),
                    "root_sha256": admission.root_sha256,
                    "signature_state": admission.signature_state,
                }
            )
        except Exception as exc:  # noqa: BLE001 — recorded verbatim; compose refuses
            capsule_row.update(
                {"state": "capsule_admission_refused", "failures": [str(exc)]}
            )

    return {
        **base,
        "state": "plan_ready",
        "admitted": True,
        "stock_archive_path": str(archive),
        "capsule_path": str(capsule) if capsule is not None else None,
        "stock_profile": analysis["profile"],
        "stock_source_sha256": analysis["source_sha256"],
        "software_build_hint": analysis["software_build_hint"],
        "exact_physical_model_proven": analysis["exact_physical_model_proven"],
        "model_match_gate": spec.refusal,
        "compose_warning": _S19XP_ERASE_WARNING if spec.canonical == "am3-s19xp" else None,
        "burn_effects": dict(analysis["burn_effects"]),
        "image_pack_alignment": analysis.get("image_pack_alignment", 8),
        "outer_loader_matches_embedded_loader": analysis.get("outer_loader_matches_embedded_loader", True),
        "embedded_loader_sha256": analysis.get("embedded_loader_sha256"),
        "post_install_payload": capsule_row,
        "install_mode": {
            "name": "vendor_sdc_burn_stock_then_dcent_network_install",
            "destructive": True,
            "erase_flash": True,
            "reboot": analysis["burn_effects"]["automatic_reboot"],
            "on_card_backup": False,
            "dcent_payload_burned_by_window": False,
            "otp_wall_note": OTP_WALL_NOTE,
            "steps": _operator_steps("card.img", spec.post_install_dcent_rail,
                                     automatic_reboot=analysis["burn_effects"]["automatic_reboot"]),
        },
        "vendor_window_evidence": (
            [dict(row) for row in VENDOR_WINDOW_EVIDENCE] if spec.canonical == "am3-s19xp" else [
                {"member": name, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                 "archive_target": spec.canonical, "source_sha256": analysis["source_sha256"],
                 "target_independent": False}
                for name, body in sorted(_payloads.items())
            ]
        ),
        "burn_execution_witnessed_on_fleet": False,
    }


# ── Deterministic FAT16 card image ───────────────────────────────────────────
def build_card_image_bytes(
    members: Mapping[str, bytes], image_bytes: int = CARD_IMAGE_BYTES
) -> bytes:
    """Compose the FAT16 card image in memory (deterministic, pure Python).

    Reuses the battle-tested hand-rolled writer primitives from
    :mod:`dcent_toolbox.unlocks.sd_card_builder` (the SD-VALIDATE 2026-11-03
    LFN law lives there — forked writers are how that law breaks).  All
    members live at the FAT root, exactly like the vendor's cards.
    """
    if image_bytes % SECTOR_SIZE or image_bytes < 8 * 1024 * 1024:
        raise AmlSdBurnCardError(
            "card image size must be sector-aligned and >= 8 MiB"
        )
    empty = sorted(name for name, value in members.items() if not value)
    if empty:
        # The shared writer allocates no directory entry for zero-length
        # members; refusing beats silently dropping a pinned member.
        raise AmlSdBurnCardError(
            f"zero-length card members refused (writer drops them): {', '.join(empty)}"
        )
    part_sectors = image_bytes // SECTOR_SIZE - PARTITION_START_SECTOR
    fat_bits, sectors_per_cluster, fat_sectors = _fat_geometry(part_sectors)
    if fat_bits != 16:
        raise AmlSdBurnCardError("card geometry did not resolve to FAT16")
    # Capacity check against the resolved geometry before writing any file.
    reserved = 1
    root_sectors = 32
    data_bytes = (
        part_sectors - reserved - 2 * fat_sectors - root_sectors
    ) * SECTOR_SIZE
    if sum(len(value) for value in members.values()) > data_bytes - SECTOR_SIZE:
        raise AmlSdBurnCardError(
            "card members exceed the FAT16 data area; "
            "a larger card size is required"
        )
    img = bytearray(image_bytes)
    _write_mbr(img, image_bytes)
    _build_fat16(img, PARTITION_START_SECTOR, part_sectors)
    for name in sorted(members):
        _write_fat32_file(
            img, PARTITION_START_SECTOR, SECTOR_SIZE, name, members[name]
        )
    return bytes(img)


def operator_readme(plan: Mapping[str, Any]) -> str:
    """The on-card operator README (2-step instructions + the gates)."""
    steps = plan["install_mode"]["steps"]
    reboot = "1" if plan["burn_effects"]["automatic_reboot"] else "0"
    lines = [
        "DCENT Amlogic SD auto-burn card",
        "================================",
        f"Target: {plan['target']} ({plan['target_label']})",
        (
            f"Stock profile: {plan['stock_profile']} "
            f"(sha256 {plan['stock_source_sha256'][:16]}…)"
        ),
        "",
        "WHAT THIS CARD DOES (honest install mode)",
        "The stock U-Boot SD-recovery/burn window burns the STOCK Bitmain",
        f"image from this card: erase_bootloader=1, erase_flash=1, reboot={reboot}.",
        ("The original vendor recipe AUTOMATICALLY REBOOTS after burning."
         if reboot == "1" else "The original vendor recipe halts after burning."),
        "That is a FULL FLASH ERASE with no on-card backup. The DCENT",
        "payload is NOT burned by the window (the ROM OTP-AES wall only",
        "accepts platform-key-encrypted packages). DCENT_OS requires a",
        "separately admitted post-install network rootfs-window or other rail.",
        "",
        "OPERATOR STEPS",
        *[f"  {step}" for step in steps],
        "",
        "GATES",
        f"  - Model match: {plan['model_match_gate']}",
        "  - If the unit still boots, capture a verified backup first",
        "    (the network rail's --artifact-dir discipline).",
        "  - Post-2025 boards may have the SD-recovery handler disabled;",
        "    those need the am3aml bitmain_usb_switch fallback, not this card.",
        "",
        "Every burn-input byte on this card is a held vendor byte,",
        "SHA-256-pinned in DCENT-AML-BURN-CARD.json beside this file.",
        "",
        "Support DCENT: https://d-central.tech/fund/",
    ]
    return "\n".join(lines) + "\n"


def _refuse_non_host_output(output: Path) -> None:
    if output.is_dir():
        raise AmlSdBurnCardError("output path is a directory")
    if output.exists() or output.is_symlink():
        raise AmlSdBurnCardError(
            f"output must not already exist (exclusive create): {output}"
        )
    parent = output.parent
    try:
        resolved_parent = parent.resolve(strict=True)
    except OSError as exc:
        raise AmlSdBurnCardError(f"output parent unavailable: {exc}") from exc
    parent_stat = parent.lstat()
    if stat.S_ISLNK(parent_stat.st_mode) or not stat.S_ISDIR(parent_stat.st_mode):
        raise AmlSdBurnCardError("output parent must be a real host directory")
    text = str(resolved_parent).lower()
    if text == "/dev" or text.startswith("/dev/"):
        raise AmlSdBurnCardError("device namespace output refused")


def _write_exclusive(path: Path, data: bytes) -> None:
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise AmlSdBurnCardError(f"short host write: {path.name}")
            view = view[written:]
        os.fsync(descriptor)
        os.lseek(descriptor, 0, os.SEEK_SET)
        if os.read(descriptor, len(data) + 1) != data:
            raise AmlSdBurnCardError(f"host readback mismatch: {path.name}")
    finally:
        os.close(descriptor)


def _manifest_bytes(manifest: Mapping[str, Any]) -> bytes:
    return (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _capsule_member_bytes(capsule: Path) -> dict[str, bytes]:
    """Read the capsule's member bytes through the capsule admission seam."""
    from dcent_toolbox.core.aml_autoscript_install import _capsule_members

    _prefix, members = _capsule_members(Path(capsule))
    return members


def compose_aml_burn_card(
    plan: Mapping[str, Any], output: Path | str, *,
    accept_s19xp_stock_erase: bool = False, confirmed_model: str = "", confirmed_revision: str = "",
) -> dict[str, Any]:
    """Materialize the card .img (exclusive-create, verified, host-only).

    Requires an admitted plan (``state == "plan_ready"``, a post-install
    capsule that admitted when one was requested) and a fresh ordinary
    host output path.  The stock archive is RE-ADMITTED from its pinned
    path at compose time (the plan's pins are the cross-check — no stale
    bytes), the image plus manifest plus README are composed in memory,
    written with O_EXCL, independently verified through this module's own
    FAT reader, and a ``.json`` sidecar lands beside the image.  Never
    writes external media.
    """
    if plan.get("state") != "plan_ready" or not plan.get("admitted"):
        raise AmlSdBurnCardError(
            "refusing to compose from a non-admitted plan "
            f"(state={plan.get('state')!r}, refusal={plan.get('refusal')!r})"
        )
    # A saved plan carries the admission decision from the day it was made.
    spec = canonical_aml_burn_target(plan.get("target"))
    if not spec.admitted or spec.vendor_recovery_only:
        raise AmlSdBurnCardError(spec.refusal)
    if spec.canonical == "am3-s19xp":
        if (accept_s19xp_stock_erase is not True
                or not isinstance(confirmed_model, str)
                or confirmed_model.strip().casefold() not in {"s19 xp", "antminer s19 xp"}
                or not isinstance(confirmed_revision, str)
                or not confirmed_revision.strip()
                or confirmed_revision.strip().casefold() in {"unknown", "any", "n/a", "*"}):
            raise AmlSdBurnCardError(_S19XP_ERASE_WARNING)
    payload_row = plan.get("post_install_payload", {})
    if payload_row.get("requested") and payload_row.get("state") != "payload_admitted":
        raise AmlSdBurnCardError(
            "a post-install capsule was requested but did not admit: "
            + "; ".join(payload_row.get("failures") or ["unknown refusal"])
        )
    output = Path(output)
    _refuse_non_host_output(output)

    # Fresh admission of the held inputs at compose time (TOCTOU-bound).
    target = spec.canonical
    analysis, payloads = _admit_stock_burn_inputs(Path(plan["stock_archive_path"]), target=target)
    if analysis["source_sha256"] != plan["stock_source_sha256"]:
        raise AmlSdBurnCardError(
            "stock archive changed between plan and compose; re-plan"
        )
    if (plan.get("burn_effects") != analysis["burn_effects"]
            or plan.get("install_mode", {}).get("reboot") != analysis["burn_effects"]["automatic_reboot"]):
        raise AmlSdBurnCardError("plan's erase/reboot effects differ from the exact stock source")
    members: dict[str, bytes] = {
        name: payloads[name] for name in BURN_SLOT_MEMBERS
    }
    # Post-install capsule members ride flat, ``dcent-`` prefixed: the
    # vendor window scans its own aml_* names; ours stay visibly outside
    # that namespace and are applied by the network rail post-install.
    # S22-8 (ADVERSARIAL-S22 LOW, latent): unlike the stock archive above,
    # this capsule re-read is NOT sha-cross-checked against the plan —
    # unreachable today because admit_capsule_payload admits only
    # s19k-class targets while the only composable stock archive is
    # s19xp-hinted, so a capsule plan never reaches compose. When the
    # capsule law and the stock roster first overlap, record the capsule
    # FILE sha at plan time and refuse here on drift (the stock-archive
    # cross-check at analysis["source_sha256"] is the pattern).
    capsule_members: dict[str, bytes] = {}
    if plan.get("capsule_path"):
        capsule_members = _capsule_member_bytes(Path(plan["capsule_path"]))
        for name in sorted(capsule_members):
            if name.startswith("aml"):
                raise AmlSdBurnCardError(
                    f"capsule member collides with the vendor namespace: {name}"
                )
            members[f"dcent-{name}"] = capsule_members[name]

    manifest = {key: value for key, value in plan.items()}
    if target == "am3-s19xp":
        manifest["operator_confirmation"] = {
            "accepted_full_flash_erase": True, "model": confirmed_model.strip(),
            "board_revision": confirmed_revision.strip(),
        }
    manifest.pop("stock_archive_path", None)
    manifest.pop("capsule_path", None)
    readme_bytes = operator_readme(plan).encode("utf-8")
    manifest["members"] = {
        name: {
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "slot": (
                "vendor-burn-window"
                if name in BURN_SLOT_MEMBERS
                else "dcent-post-install"
            ),
        }
        for name, data in sorted(members.items())
    }
    manifest_bytes = _manifest_bytes(manifest)
    manifest["members"][CARD_MEMBER_MANIFEST] = {
        "bytes": len(manifest_bytes),
        "sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "slot": "operator-documentation",
    }
    manifest["members"][CARD_MEMBER_README] = {
        "bytes": len(readme_bytes),
        "sha256": hashlib.sha256(readme_bytes).hexdigest(),
        "slot": "operator-documentation",
    }

    image = build_card_image_bytes(
        {**members, CARD_MEMBER_MANIFEST: manifest_bytes,
         CARD_MEMBER_README: readme_bytes}
    )
    image_sha = hashlib.sha256(image).hexdigest()
    result = {
        **manifest,
        "state": "card_image_composed_and_verified",
        "output": str(output),
        "image_bytes": len(image),
        "image_sha256": image_sha,
    }
    _write_exclusive(output, image)
    try:
        verification = verify_aml_burn_card(output, result["members"],
                                          automatic_reboot=analysis["burn_effects"]["automatic_reboot"])
    except Exception:
        output.unlink(missing_ok=True)
        raise
    if verification["state"] != "card_verified":
        output.unlink(missing_ok=True)
        raise AmlSdBurnCardError(
            "composed card failed independent verification: "
            + "; ".join(verification["failures"])
        )
    sidecar = output.with_name(output.name + ".json")
    try:
        _write_exclusive(sidecar, _manifest_bytes(result))
    except Exception:
        # S22-9 (ADVERSARIAL-S22 LOW): the result contract is image AND
        # verification AND sidecar. A sidecar that cannot land exclusively
        # (e.g. a stale sidecar left without its image) takes the verified
        # image with it — a verified-but-sidecar-less image on disk is a
        # partial exclusive-create contract, and nothing downstream trusts
        # an image without its sidecar anyway.
        output.unlink(missing_ok=True)
        raise
    return {**result, "verification": verification, "sidecar": str(sidecar)}


# ── Independent verifier (the round-trip reader) ─────────────────────────────
def _sfn_checksum(short_name: bytes) -> int:
    total = 0
    for byte in short_name:
        total = (((total & 1) << 7) + (total >> 1) + byte) & 0xFF
    return total


def parse_fat16_members(image: bytes) -> dict[str, bytes]:
    """Independently parse the card FAT16 root (MBR/BPB/FAT chain/LFN).

    This is the verifier's own reader — deliberately NOT the writer's code
    path — so a compose→verify round-trip checks the bytes, not the
    builder's assumptions.
    """
    if not isinstance(image, (bytes, bytearray)):
        raise AmlSdBurnCardError("card image must be raw bytes")
    if len(image) < (PARTITION_START_SECTOR + 8) * SECTOR_SIZE:
        raise AmlSdBurnCardError("card image truncated below a filesystem")
    if image[510:512] != b"\x55\xaa":
        raise AmlSdBurnCardError("MBR signature missing")
    (
        mbr_status,
        _chs0, _chs1, _chs2,
        part_type,
        _chs3, _chs4, _chs5,
        lba_start,
        part_sectors,
    ) = struct.unpack_from("<BBBBBBBBII", image, 446)
    if mbr_status != 0x80 or part_type != 0x0E or lba_start != PARTITION_START_SECTOR:
        raise AmlSdBurnCardError(
            "MBR partition law differs "
            f"(status=0x{mbr_status:02x} type=0x{part_type:02x} lba={lba_start})"
        )
    if lba_start + part_sectors > len(image) // SECTOR_SIZE:
        raise AmlSdBurnCardError("partition extends beyond the image")

    base = lba_start * SECTOR_SIZE
    bps = struct.unpack_from("<H", image, base + 11)[0]
    if bps != SECTOR_SIZE:
        raise AmlSdBurnCardError("FAT bytes-per-sector is not 512")
    sectors_per_cluster = image[base + 13]
    reserved = struct.unpack_from("<H", image, base + 14)[0]
    num_fats = image[base + 16]
    root_entries = struct.unpack_from("<H", image, base + 17)[0]
    total_16 = struct.unpack_from("<H", image, base + 19)[0]
    fat_size = struct.unpack_from("<H", image, base + 22)[0]
    total_32 = struct.unpack_from("<I", image, base + 32)[0]
    if num_fats != 2 or not root_entries or not fat_size or not sectors_per_cluster:
        raise AmlSdBurnCardError("BPB is not the FAT16 law (dual FAT, fixed root)")
    if image[base + 54: base + 62] != b"FAT16   ":
        raise AmlSdBurnCardError("FAT16 filesystem label missing")
    total_sectors = total_16 or total_32
    if total_sectors != part_sectors:
        raise AmlSdBurnCardError("BPB total sectors disagrees with the partition")

    fat_offset = base + reserved * bps
    fat_bytes = fat_size * bps
    if (
        image[fat_offset : fat_offset + fat_bytes]
        != image[fat_offset + fat_bytes : fat_offset + 2 * fat_bytes]
    ):
        raise AmlSdBurnCardError("the two FAT copies differ")
    root_off = fat_offset + 2 * fat_bytes
    data_off = root_off + root_entries * 32
    cluster_bytes = sectors_per_cluster * bps

    members: dict[str, bytes] = {}
    pending_lfn: list[bytes] = []
    lfn_checksum: Optional[int] = None
    lfn_next = 0
    for index in range(root_entries):
        record = image[root_off + index * 32 : root_off + (index + 1) * 32]
        if record[0] == 0x00:
            break
        if record[0] == 0xE5:
            pending_lfn.clear()
            continue
        attr = record[11]
        if attr == 0x0F:
            seq = record[0] & 0x1F
            checksum = record[13]
            # A FAT consumer joins only the adjacent N|LAST,N-1,...,1
            # records followed by their checksum-bound short entry. Sorting
            # arbitrary ordinals can manufacture a filename the loader cannot
            # find (notably the boot-critical aml_sdc_burn.ini).
            if (
                not 1 <= seq <= 20
                or record[0] & 0xA0
                or record[12] != 0
                or record[26:28] != b"\x00\x00"
            ):
                raise AmlSdBurnCardError("invalid LFN entry metadata")
            if not pending_lfn:
                if not record[0] & 0x40:
                    raise AmlSdBurnCardError("LFN chain lacks LAST_LONG_ENTRY")
                lfn_checksum, lfn_next = checksum, seq
            elif record[0] & 0x40:
                raise AmlSdBurnCardError("LFN chain repeats LAST_LONG_ENTRY")
            if seq != lfn_next or checksum != lfn_checksum:
                raise AmlSdBurnCardError("LFN sequence or checksum differs")
            pending_lfn.append(record[1:11] + record[14:26] + record[28:32])
            lfn_next -= 1
            continue
        if attr & 0x08:  # volume label
            if pending_lfn:
                raise AmlSdBurnCardError("LFN chain interrupted by a volume label")
            pending_lfn.clear()
            continue
        short_name = bytearray(record[0:11])
        if short_name[0] == 0x05:
            short_name[0] = 0xE5
        first_cluster = struct.unpack_from("<H", record, 26)[0]
        size = struct.unpack_from("<I", record, 28)[0]
        checksum = _sfn_checksum(bytes(short_name))
        name: Optional[str] = None
        if pending_lfn:
            if lfn_next != 0 or checksum != lfn_checksum:
                raise AmlSdBurnCardError("LFN chain incomplete or short-name checksum differs")
            # Decode after joining UTF-16 units: a surrogate pair may span
            # two directory entries. Padding follows the first NUL unit.
            units = b"".join(reversed(pending_lfn))
            chars = [units[pos:pos + 2] for pos in range(0, len(units), 2)]
            if b"\x00\x00" in chars:
                end = chars.index(b"\x00\x00")
                if any(unit != b"\xff\xff" for unit in chars[end + 1:]):
                    raise AmlSdBurnCardError("LFN padding after terminator differs")
                chars = chars[:end]
            if not chars or len(chars) > 255 or b"\xff\xff" in chars:
                raise AmlSdBurnCardError("LFN name length or padding differs")
            try:
                name = b"".join(chars).decode("utf-16-le")
            except UnicodeDecodeError as exc:
                raise AmlSdBurnCardError("LFN name is not UTF-16LE") from exc
            pending_lfn.clear()
        if name is None:
            raw = bytes(short_name).decode("ascii", "replace")
            stem, tail = raw[:8].rstrip(), raw[8:].rstrip()
            name = f"{stem}.{tail}" if tail else stem
        if name in members:
            raise AmlSdBurnCardError(f"duplicate root member: {name}")
        if size == 0:
            members[name] = b""
            continue
        chain: list[int] = []
        cluster = first_cluster
        seen: set[int] = set()
        while 2 <= cluster < 0xFFF8:
            if cluster in seen:
                raise AmlSdBurnCardError(f"FAT chain loops at cluster {cluster}")
            seen.add(cluster)
            chain.append(cluster)
            cluster = struct.unpack_from("<H", image, fat_offset + cluster * 2)[0]
        if not chain:
            raise AmlSdBurnCardError(
                f"member {name} has a size but no cluster chain"
            )
        if len(chain) * cluster_bytes < size:
            raise AmlSdBurnCardError(
                f"member {name} chain ({len(chain)} clusters) "
                f"cannot hold {size} bytes"
            )
        body = bytearray()
        for cluster in chain:
            start = data_off + (cluster - 2) * cluster_bytes
            body += image[start : start + cluster_bytes]
        members[name] = bytes(body[:size])
    if pending_lfn:
        raise AmlSdBurnCardError("LFN chain has no associated short entry")
    return members


def verify_aml_burn_card(
    image_path: Path | str, expected_members: Mapping[str, Mapping[str, Any]],
    *, automatic_reboot: bool = False,
) -> dict[str, Any]:
    """Re-admit a composed card image against its member pins (local-only)."""
    path = Path(image_path)
    if not path.is_file() or path.is_symlink():
        return {
            "state": "card_refused_unreadable",
            "failures": [f"not a regular file: {path}"],
        }
    image = path.read_bytes()
    try:
        members = parse_fat16_members(image)
    except AmlSdBurnCardError as exc:
        return {"state": "card_refused_structure", "failures": [str(exc)]}

    failures: list[str] = []
    for name, pin in sorted(expected_members.items()):
        if name not in members:
            failures.append(f"card member missing: {name}")
            continue
        data = members[name]
        if len(data) != pin["bytes"]:
            failures.append(f"card member size differs: {name}")
        elif hashlib.sha256(data).hexdigest() != pin["sha256"]:
            failures.append(f"card member sha256 differs: {name}")
    if CARD_MEMBER_INI in members:
        try:
            parse_ini_law(members[CARD_MEMBER_INI], automatic_reboot=automatic_reboot)
        except AmlSdBurnCardError as exc:
            failures.append(f"card ini law refused: {exc}")
    unexpected = sorted(set(members) - set(expected_members))
    if unexpected:
        failures.append(
            f"unexpected card members present: {', '.join(unexpected)}"
        )
    if failures:
        return {"state": "card_refused", "failures": failures}
    return {
        "state": "card_verified",
        "members": sorted(members),
        "ini_law": {**INI_LAW, "common.reboot": "1" if automatic_reboot else "0"},
        "device_contact": "none",
        "burn_execution_witnessed": False,
    }
