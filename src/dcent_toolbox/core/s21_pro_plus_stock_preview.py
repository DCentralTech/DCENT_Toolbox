# SPDX-License-Identifier: GPL-3.0-only
"""Preview pinned official S21 Pro+ BMUs and their opaque boot role declarations."""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path

from dcent_toolbox.bmu import BmuSingleHeader
from dcent_toolbox.bmu.amlsecu_boot import inspect_amlsecu_boot_layout
from dcent_toolbox.bmu.parser import SINGLE_BMU_HEADER_LEN

from . import current_sd_copy as ordinary
from .amlogic_stock_bmu import verify_rooted_amlogic_bmu

TARGET = "amlogic-s21proplus"
SUBTYPE = "AMLCtrl_A3HB7060X"
SUBTYPE_HASH = 0x55F1D49CEF9C579D
CATALOG_HASHBOARD = "A3HB70606"
_RELEASES = {
    (17085440, "fd73468963458ee99d5bcdef62a6783f3533e33dbf05acaf6efb5f9d0bc9645d"):
        ("20261109", "FR-1.106(261109-S21-Pro+).bmu"),
    (16811008, "e60fbd13e9c40e2a649a2667ef1ac3aaf98c2e96d8a4213671590fafe3a474ed"):
        ("20260814", "FR-1.88(260814-S21-Pro+).bmu"),
}
RELEASE_FILENAMES = dict(_RELEASES.values())
_MAX_BYTES = max(size for size, _ in _RELEASES)


def inspect_s21_pro_plus_stock(path):
    """Check exact source bytes, embedded signatures and boot metadata without exporting data."""
    ordinary._need(ordinary._backend_available(), "S21 Pro+ stock preview requires Linux ordinary-file custody")
    source = ordinary._canonical(Path(path).expanduser())
    with ordinary._resources() as resources:
        parent = ordinary._Directory(source.parent)
        resources.append(parent)
        held = ordinary._File(parent, source.name, _MAX_BYTES)
        resources.append(held)
        return inspect_held_s21_pro_plus_stock(held)


def inspect_held_s21_pro_plus_stock(held):
    """Apply the same pinned preview to an already-held ordinary BMU."""
    held_release = _RELEASES.get((held.size, held.sha))
    ordinary._need(held_release is not None, "Exact catalog-matched S21 Pro+ stock release bytes required")
    release, _ = held_release
    raw = b"".join(held.chunks())
    ordinary._need(sha256(raw).hexdigest() == held.sha, "Stock source readback differed")
    header = BmuSingleHeader.from_bytes(raw[:SINGLE_BMU_HEADER_LEN])
    ordinary._need(header.miner_type_hash == SUBTYPE_HASH and header.firmware_version == release,
                   "S21 Pro+ controller subtype or release differed")
    ordinary._need(len(header.files) == 1 and header.files[0].name == "datafile",
                   "Exact S21 Pro+ protected datafile expected")

    result = verify_rooted_amlogic_bmu(Path(f"/proc/self/fd/{held.fd}"), SUBTYPE)
    proof = result.single_bmu
    ordinary._need(proof is not None and proof.file_size == held.size and proof.size_check_ok
                   and proof.file_count_check_ok and proof.miner_type_match is True
                   and proof.miner_pem_well_formed and proof.master_signature_verified is True
                   and len(proof.components) == 1 and proof.components[0].signature_verified is True,
                   "S21 Pro+ master and datafile signatures must verify under the embedded key")

    entry = header.files[0]
    body = raw[entry.data_offset:entry.data_offset + entry.size]
    ordinary._need(len(body) == entry.size, "S21 Pro+ datafile extends beyond the verified source")
    layout = inspect_amlsecu_boot_layout(body)
    mapping = layout["android_mapping"]
    ordinary._need(mapping["complete"], "Exact Android and AMLSECU role declarations must agree")
    held.check()

    return {
        "state": "s21_pro_plus_stock_boot_metadata_verified",
        "board_target": TARGET, "stock_subtype": SUBTYPE, "stock_subtype_hash": f"0x{SUBTYPE_HASH:016x}",
        "catalog_hashboard": CATALOG_HASHBOARD, "physical_hashboard_verified": False,
        "physical_controller_identity_verified": False, "stock_release": release,
        "stock_bmu": {"bytes": held.size, "sha256": held.sha},
        "embedded_master_signature_verified": True, "embedded_datafile_signature_verified": True,
        "stock_issuer_signature_verified": proof.miner_pem_verified is True,
        "stock_issuer_root_id": proof.root_key_id, "normal_bmu_signature_status": result.overall_status(),
        "datafile": {"bytes": entry.size, "sha256": layout["source"]["sha256"], "sealed_roles": [
            {"name": row["name"], "declared_bytes": row["declared_bytes"]} for row in mapping["segments"]]},
        "boot_role_exported": False, "boot_payload_decrypted": False, "output_created": False,
        "resident_loader_admission_verified": False, "physical_boot_verified": False,
        "install_authorized": False, "device_contact": "none", "network_contact": "none",
    }
