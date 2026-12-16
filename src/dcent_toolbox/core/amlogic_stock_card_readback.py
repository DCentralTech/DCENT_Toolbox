# SPDX-License-Identifier: GPL-3.0-only
"""Verify an ordinary stock-only Amlogic burn image after local transfer."""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct

from dcent_toolbox.core import amlogic_sd_burn_card as card
from dcent_toolbox.core.artifact_contract import ArtifactInspectionError, parse_manifest_json
from dcent_toolbox.core.firmware_validator import SHA256_HEX_RE
from dcent_toolbox.core.native_sd_image import read_regular_snapshot


BOUNDARIES = {
    "device_contact": "none",
    "network_contact": "none",
    "external_media_write_authorized": False,
    "vendor_execution_performed": False,
    "burn_execution_witnessed": False,
}


def verify_stock_card(
    image_path: Path,
    *,
    board_target: str,
    stock_archive: Path,
    expected_image_sha256: str,
) -> dict:
    """Join the original image digest and separately admitted vendor bytes."""
    if not SHA256_HEX_RE.fullmatch(expected_image_sha256):
        raise ValueError("Expected image SHA-256 must come from an independently held original composer receipt")
    target = card.canonical_aml_burn_target(board_target)
    # Archived cards from a withdrawn kit still have an exact readback profile.
    if not (target.admitted or target.vendor_recovery_only):
        raise ValueError(f"{target.canonical}: {target.refusal}")
    image = read_regular_snapshot(image_path, card.CARD_IMAGE_BYTES, label="Amlogic stock card image")
    if len(image) != card.CARD_IMAGE_BYTES:
        raise ValueError("Amlogic stock card image must be exactly 32 MiB")
    image_sha256 = hashlib.sha256(image).hexdigest()
    if image_sha256 != expected_image_sha256.lower():
        raise ValueError("Complete stock card image SHA-256 differs from the independently held digest")

    analysis, vendor = card._admit_stock_burn_inputs(stock_archive, target=target.canonical)
    try:
        members = card.parse_fat16_members(image)
    except struct.error as exc:
        raise ValueError("Invalid FAT member allocation in the Amlogic stock card image") from exc
    if set(members) != {*card.BURN_SLOT_MEMBERS, card.CARD_MEMBER_MANIFEST, card.CARD_MEMBER_README}:
        raise ValueError("Stock-only FAT member roster differs from the Amlogic composer")

    vendor_roles = {}
    for name in card.BURN_SLOT_MEMBERS:
        data = members[name]
        if data != vendor[name]:
            raise ValueError(f"FAT member differs from the admitted stock archive: {name}")
        vendor_roles[name] = {
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "slot": "vendor-burn-window",
        }
    try:
        manifest = parse_manifest_json(members[card.CARD_MEMBER_MANIFEST], manifest_name=card.CARD_MEMBER_MANIFEST)
    except ArtifactInspectionError as exc:
        raise ValueError(str(exc)) from exc
    expected = {
        "schema": card.AML_BURN_CARD_SCHEMA,
        "target": target.canonical,
        "stock_profile": analysis["profile"],
        "stock_source_sha256": analysis["source_sha256"],
        "burn_effects": analysis["burn_effects"],
        "members": vendor_roles,
    }
    for field, expected_value in expected.items():
        if manifest.get(field) != expected_value:
            raise ValueError(f"Embedded stock card manifest differs for {field}")

    return {
        "state": "stock_burn_card_readback_verified",
        "board_target": target.canonical,
        "stock_profile": analysis["profile"],
        "stock_source_sha256": analysis["source_sha256"],
        "image_bytes": len(image),
        "image_sha256": image_sha256,
        "full_image_sha256_verified": True,
        "members": sorted(members),
        "vendor_roles": vendor_roles,
        "burn_effects": analysis["burn_effects"],
        "vendor_recovery_only": target.vendor_recovery_only,
        "recovery_guidance": target.refusal if target.vendor_recovery_only else "",
        **BOUNDARIES,
    }
