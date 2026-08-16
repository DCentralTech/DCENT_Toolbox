# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from dataclasses import replace
import hashlib
from pathlib import Path
import socket
import struct
import subprocess

import pytest

from dcent_toolbox.core.whatsminer_asicdip_recovery import (
    ASICDIP_WHATSMINER_IMAGEWTY_PROFILE,
    WhatsminerAsicdipError,
    _parse_exact_imagewty,
    _read_exact_source,
    analyze_whatsminer_asicdip_recovery,
)


REPO_ROOT = Path(__file__).resolve().parents[3]
SOURCE = REPO_ROOT / ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.source_relative


@pytest.fixture(scope="module")
def image_bytes() -> bytes:
    return SOURCE.read_bytes()


def test_exact_held_imagewty_is_integrity_and_recovery_recipe_evidence_only() -> None:
    analysis = analyze_whatsminer_asicdip_recovery(repo_root=REPO_ROOT)

    assert analysis.state == (
        "exact-held-imagewty-integrity-verified-all-recovery-authority-denied"
    )
    assert analysis.source_size_bytes == 82_381_840
    assert analysis.source_sha256 == (
        "f6a0f3f95c90aa20b091172f424a7ba43bf6e0e023b904689e95630b2b18c170"
    )
    assert analysis.image_magic == "IMAGEWTY"
    assert analysis.raw_format_version == "0x00000300"
    assert analysis.item_count == 36
    assert analysis.header_sha256 == (
        "ae16f34fee102b14dffe7fb60670ecdc3679ce804effe647e2bb35f65a6ad276"
    )
    assert analysis.table_sha256 == (
        "98981c2852e58f671d2ca8b36f6170801794cefe74e29b1b8e40846374940367"
    )
    assert analysis.additive_verifier_pairs_validated == 6
    assert analysis.exact_trailing_zero_bytes == 12
    assert analysis.components[28].subtype == "ROOTFS_FEX000000"
    assert analysis.components[28].data_offset == 0x854800
    assert analysis.components[28].packed_size_bytes == 52_428_800
    assert analysis.components[30].subtype == "FIT-IMAGE_FEX000"
    assert analysis.components[32].subtype == analysis.components[34].subtype
    assert analysis.distribution_vendor_label == "ASICDip (third party)"
    assert analysis.distribution_labels == (
        "WhatsMiner M2x/M3x/M5x/M6x",
        "H616 after 2023-12-13",
        "1 PSU",
    )
    assert analysis.distribution_label_state.startswith("filenames-and-held")
    assert analysis.outer_rar_size_bytes == 161_490_236
    assert analysis.outer_rar_sha256 == (
        "f4b64da0ba280d5396c9ad4603ffd9fdd331c5d8aa2dcf6e471a0bedc862ae22"
    )
    assert analysis.outer_rar_lineage_state.startswith("unverified-by-this-analyzer")
    assert analysis.integrity_state.startswith("exact-image-header-table")
    assert analysis.authentication_state.startswith("not-proven")
    assert "duplicate-slot-selection-unproven" in analysis.component_semantics_state
    assert analysis.exact_held_image_admitted is True
    assert analysis.image_structure_verified is True
    assert analysis.image_authenticity_verified is False
    assert analysis.outer_rar_lineage_verified is False
    assert analysis.microbt_stock_identity_proven is False
    assert analysis.physical_product_identity_proven is False
    assert analysis.controller_identity_proven is False
    assert analysis.active_slot_proven is False
    assert analysis.recovery_outcome_verified is False
    assert analysis.package_materialization_authorized is False
    assert analysis.new_toolbox_route_authorized is False
    assert analysis.operator_execution_authorized is False
    assert analysis.external_media_write_authorized is False
    assert analysis.device_write_authorized is False
    assert analysis.live_upgrade_authorized is False
    assert analysis.recovery_execution_authorized is False
    assert analysis.persistent_install_authorized is False
    assert analysis.dcent_payload_substitution_authorized is False
    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    assert analysis.dcent_build_target == ""


def test_unknown_target_is_refused_before_source_contact(tmp_path: Path) -> None:
    missing = tmp_path / ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.source_name

    with pytest.raises(WhatsminerAsicdipError, match="unsupported exact"):
        analyze_whatsminer_asicdip_recovery("guessed-whatsminer-model", missing)


def test_wrong_source_basename_is_refused() -> None:
    with pytest.raises(WhatsminerAsicdipError, match="basename"):
        analyze_whatsminer_asicdip_recovery(source=SOURCE.with_name("renamed.img"))


def test_wrong_outer_image_hash_is_refused_before_image_parse(tmp_path: Path) -> None:
    source = tmp_path / "synthetic.img"
    source.write_bytes(b"x")
    profile = replace(
        ASICDIP_WHATSMINER_IMAGEWTY_PROFILE,
        source_name="synthetic.img",
        source_size_bytes=1,
        source_sha256="0" * 64,
    )

    with pytest.raises(WhatsminerAsicdipError, match="source SHA256"):
        _read_exact_source(source, profile)


def test_source_symlink_is_refused(tmp_path: Path) -> None:
    link = tmp_path / ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.source_name
    try:
        link.symlink_to(SOURCE)
    except OSError:
        pytest.skip("symlinks unavailable")

    with pytest.raises(WhatsminerAsicdipError, match="symlink/reparse"):
        analyze_whatsminer_asicdip_recovery(source=link)


def _profile_with_component_hash(profile, data: bytearray, index: int):
    components = list(profile.components)
    component = components[index]
    payload = data[component.data_offset : component.data_offset + component.packed_size_bytes]
    components[index] = replace(component, sha256=hashlib.sha256(payload).hexdigest())
    return replace(profile, components=tuple(components))


def test_item_count_and_table_identity_mutations_are_refused(image_bytes: bytes) -> None:
    image = bytearray(image_bytes)
    struct.pack_into("<I", image, 0x3C, 35)
    with pytest.raises(WhatsminerAsicdipError, match="version/item count"):
        _parse_exact_imagewty(bytes(image), ASICDIP_WHATSMINER_IMAGEWTY_PROFILE)

    image = bytearray(image_bytes)
    image[0x400 + 16] ^= 1
    profile = replace(
        ASICDIP_WHATSMINER_IMAGEWTY_PROFILE,
        table_sha256=hashlib.sha256(image[0x400:0x9400]).hexdigest(),
    )
    with pytest.raises(WhatsminerAsicdipError, match="component identity"):
        _parse_exact_imagewty(bytes(image), profile)


def test_overlapping_component_geometry_is_refused_even_when_reprofiled(
    image_bytes: bytes,
) -> None:
    image = bytearray(image_bytes)
    first = ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.components[0]
    second = ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.components[1]
    struct.pack_into("<I", image, 0x400 + 0x400 + 0x134, first.data_offset)
    payload = image[first.data_offset : first.data_offset + second.packed_size_bytes]
    components = list(ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.components)
    components[1] = replace(
        second,
        data_offset=first.data_offset,
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    profile = replace(
        ASICDIP_WHATSMINER_IMAGEWTY_PROFILE,
        table_sha256=hashlib.sha256(image[0x400:0x9400]).hexdigest(),
        components=tuple(components),
    )

    with pytest.raises(WhatsminerAsicdipError, match="overlap or regress"):
        _parse_exact_imagewty(bytes(image), profile)


def test_luks_marker_and_additive_verifier_mutations_are_refused_when_reprofiled(
    image_bytes: bytes,
) -> None:
    image = bytearray(image_bytes)
    rootfs = ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.components[28]
    image[rootfs.data_offset] ^= 1
    profile = _profile_with_component_hash(ASICDIP_WHATSMINER_IMAGEWTY_PROFILE, image, 28)
    with pytest.raises(WhatsminerAsicdipError, match="format marker"):
        _parse_exact_imagewty(bytes(image), profile)

    image = bytearray(image_bytes)
    verifier = ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.components[25]
    image[verifier.data_offset] ^= 1
    profile = _profile_with_component_hash(ASICDIP_WHATSMINER_IMAGEWTY_PROFILE, image, 25)
    with pytest.raises(WhatsminerAsicdipError, match="additive verifier"):
        _parse_exact_imagewty(bytes(image), profile)


def test_component_hash_and_trailer_mutations_are_refused(image_bytes: bytes) -> None:
    image = bytearray(image_bytes)
    image[ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.components[0].data_offset] ^= 1
    with pytest.raises(WhatsminerAsicdipError, match="component identity"):
        _parse_exact_imagewty(bytes(image), ASICDIP_WHATSMINER_IMAGEWTY_PROFILE)

    image = bytearray(image_bytes)
    image[-1] = 1
    with pytest.raises(WhatsminerAsicdipError, match="trailing bytes"):
        _parse_exact_imagewty(bytes(image), ASICDIP_WHATSMINER_IMAGEWTY_PROFILE)


def test_analysis_does_not_use_network_process_or_any_writer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refused(*args: object, **kwargs: object) -> object:
        raise AssertionError("host-only IMAGEWTY analyzer attempted external action")

    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(subprocess, "run", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)

    analysis = analyze_whatsminer_asicdip_recovery(repo_root=REPO_ROOT)

    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    assert analysis.package_materialization_authorized is False
    assert analysis.operator_execution_authorized is False
    assert analysis.external_media_write_authorized is False
    assert analysis.device_write_authorized is False
    assert analysis.live_upgrade_authorized is False
    assert analysis.recovery_execution_authorized is False
    assert analysis.persistent_install_authorized is False
