# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Read-only preview of the original Bitmain T21 Amlogic recovery ZIP."""
from __future__ import annotations

from hashlib import sha1, sha256
from io import BytesIO
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from .amlogic_sd_burn_card import parse_ini_law
from .amlogic_stock_recovery_profiles import T21_OEM_PROFILE
from .amlogic_stock_sd import AmlogicStockSdError, _regular, inspect_image_pack

ARCHIVE_BYTES = T21_OEM_PROFILE.archive_bytes
ARCHIVE_SHA256 = T21_OEM_PROFILE.archive_sha256
OEM_RELEASE_URL = (
    "https://assets-product.bitmain.com.cn/shop-product-s3/firmware/"
    "13de8ca3-aad3-4bb2-ae0d-dfb9e8f58479/2024/03/28/12/t21-flash-card-aml.zip"
)
_ROOT = T21_OEM_PROFILE.root
_INI = "aml_sdc_burn.ini"
_LOADER = "aml_sdc_burn.UBOOT.ENC"
_PACK = "aml_upgrade_package_enc.img"
_MEMBERS = {name: size for name, size, _ in T21_OEM_PROFILE.members}
_PARTITIONS = ("_aml_dtb", "boot", "bootloader", "recovery")


def inspect_t21_amlogic_oem_recovery(source: Path) -> dict:
    """Verify known OEM bytes and read container metadata without writing a file."""
    raw = _regular(Path(source), ARCHIVE_BYTES)
    if len(raw) != ARCHIVE_BYTES or sha256(raw).hexdigest() != ARCHIVE_SHA256:
        raise AmlogicStockSdError("Exact March 2024 Bitmain T21 Amlogic ZIP required")

    # Match the complete OEM download before opening the ZIP. Use fixed
    # member names and bounded ordinary reads.
    try:
        with ZipFile(BytesIO(raw)) as archive:
            entries = archive.infolist()
            expected_names = {_ROOT, *(_ROOT + name for name in _MEMBERS)}
            if len(entries) != len(expected_names) or set(archive.namelist()) != expected_names:
                raise AmlogicStockSdError("Exact T21 recovery ZIP member roster differs")
            for name, size in _MEMBERS.items():
                if archive.getinfo(_ROOT + name).file_size != size:
                    raise AmlogicStockSdError("Exact T21 recovery ZIP member size differs")
            members = {name: archive.read(_ROOT + name) for name in _MEMBERS}
    except (BadZipFile, KeyError, RuntimeError) as exc:
        raise AmlogicStockSdError("Unable to read the exact T21 recovery ZIP") from exc

    law = parse_ini_law(members[_INI], automatic_reboot=True)
    pack = inspect_image_pack(members[_PACK], expected_alignment=T21_OEM_PROFILE.alignment)
    payloads = pack["payloads"]
    for name in _PARTITIONS:
        digest = sha1(payloads[("PARTITION", name)], usedforsecurity=False).hexdigest()
        if payloads[("VERIFY", name)] != f"sha1sum {digest}".encode("ascii"):
            raise AmlogicStockSdError(f"T21 recovery pack checksum differs for {name}")

    loader = payloads[("UBOOT.ENC", "aml_sdc_burn")]
    return {
        "schema": "dcent-toolbox.t21-amlogic-oem-recovery-preview/v1",
        "state": "t21_amlogic_oem_recovery_metadata_verified",
        "board_target": "am3-t21",
        "source": {"bytes": len(raw), "sha256": ARCHIVE_SHA256, "oem_url": OEM_RELEASE_URL},
        "bundle_alignment": T21_OEM_PROFILE.alignment,
        "bundle_item_offset_space": "aml-image-pack-relative",
        "bundle_items": pack["items"],
        "container_partition_checksums_verified": list(_PARTITIONS),
        "outer_loader_matches_embedded_loader": members[_LOADER] == loader,
        "declared_burn_effects": {
            "erase_bootloader": law["common.erase_bootloader"] == "1",
            "erase_flash": law["common.erase_flash"] == "1",
            "automatic_reboot": law["common.reboot"] == "1",
        },
        "stock_issuer_signature_verified": False,
        "stock_issuer_signature_state": "issuer-chain-unavailable-for-preview",
        "physical_controller_identity_verified": False,
        "physical_storage_geometry_verified": False,
        "boot_selector_verified": False,
        "rollback_verified": False,
        "output_created": False,
        "media_write_authorized": False,
        "device_boot_authorized": False,
        "install_authorized": False,
        "device_contact": "none",
        "network_contact": "none",
    }
